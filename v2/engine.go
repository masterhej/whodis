package whodis

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

// Engine coordinates independent providers behind one public API.
type Engine struct {
	timeout           time.Duration
	timeoutExplicit   bool
	client            *Client
	registration      RegistrationProvider
	dns               DNSProvider
	diagnose          DiagnoseProvider
	investigation     InvestigationProvider
	limits            EngineLimits
	registrationSlots chan struct{}
}

type clientRegistrationProvider struct{ client *Client }

func (provider clientRegistrationProvider) Lookup(ctx context.Context, subject Subject, options LookupOptions) (RegistrationResult, error) {
	target := subject.Canonical
	if subject.RegistrationDomain != "" {
		target = subject.RegistrationDomain
	}
	result, err := provider.client.Lookup(ctx, target, options)
	if err != nil {
		return RegistrationResult{}, err
	}
	return registrationResult(result), nil
}

// NewEngine creates a domain-workstation engine without performing network
// activity. Nil providers are replaced by Whodis's built-in implementations.
func NewEngine(options EngineOptions) *Engine {
	timeout := options.Timeout
	timeoutExplicit := timeout > 0
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	client := options.Client
	if client == nil {
		client = NewClient(ClientOptions{Timeout: timeout, NetworkPolicy: options.NetworkPolicy})
	}
	registration := options.Registration
	if registration == nil {
		registration = clientRegistrationProvider{client: client}
	}
	dns := options.DNS
	if dns == nil {
		dns = newNativeDNSProvider(options.NetworkPolicy)
	}
	limits := options.Limits
	if limits.RegistrationConcurrency <= 0 {
		limits.RegistrationConcurrency = 4
	}
	if limits.ProbeConcurrency <= 0 {
		limits.ProbeConcurrency = 32
	}
	if limits.MaximumBatchItems <= 0 {
		limits.MaximumBatchItems = 10000
	}
	registrationSlots := make(chan struct{}, limits.RegistrationConcurrency)
	probeSlots := make(chan struct{}, limits.ProbeConcurrency)
	diagnose := options.Diagnose
	if diagnose == nil {
		diagnose = newNativeDiagnoseProvider(dns, options.NetworkPolicy, probeSlots)
	}
	investigation := options.Investigation
	if investigation == nil {
		investigation = newNativeInvestigationProvider(dns, registration, options.NetworkPolicy, options.Enrichments, registrationSlots, probeSlots)
	}
	return &Engine{
		timeout: timeout, timeoutExplicit: timeoutExplicit, client: client, registration: registration, dns: dns, diagnose: diagnose, investigation: investigation, limits: limits,
		registrationSlots: registrationSlots,
	}
}

const defaultInvestigateTimeout = 30 * time.Second

func (engine *Engine) defaultOperationTimeout(operation Operation) time.Duration {
	if engine.timeoutExplicit || engine.timeout != defaultTimeout {
		return engine.timeout
	}
	switch operation {
	case OperationDiagnose:
		return defaultDiagnoseTimeout
	case OperationInvestigate:
		return defaultInvestigateTimeout
	default:
		return engine.timeout
	}
}

// Close releases reusable transports owned by the engine.
func (engine *Engine) Close() error {
	if engine == nil {
		return nil
	}
	if closer, ok := engine.dns.(interface{ Close() error }); ok {
		_ = closer.Close()
	}
	if engine.client != nil {
		return engine.client.Close()
	}
	return nil
}

func isZeroDNSOptions(dns DNSOptions) bool {
	return len(dns.Types) == 0 && dns.Class == "" && len(dns.Resolvers) == 0 &&
		dns.Strategy == "" && dns.Recursive == nil && !dns.CheckingDisabled &&
		!dns.AuthoritativeOnly && dns.EDNS == (EDNSOptions{}) && dns.Transfer == (TransferOptions{}) &&
		!dns.Globalping && len(dns.GlobalpingLocations) == 0 && dns.GlobalpingLimit == 0 &&
		dns.GlobalpingToken == "" && dns.GlobalpingEndpoint == "" && dns.GlobalpingHTTPClient == nil
}

// WithDNSDefaults fills unspecified stage options from DNS. During an
// investigation, diagnosis inherits the effective investigation settings.
func (request Request) WithDNSDefaults() Request {
	if isZeroDNSOptions(request.Investigation.DNS) {
		request.Investigation.DNS = request.DNS
	}
	if isZeroDNSOptions(request.Diagnose.DNS) {
		if request.Operation == OperationInvestigate {
			request.Diagnose.DNS = request.Investigation.DNS
		} else {
			request.Diagnose.DNS = request.DNS
		}
	}
	return request
}

func stageContext(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	if limit > 0 {
		return context.WithTimeout(ctx, limit)
	}
	return ctx, func() {}
}

// Run performs exactly one requested operation. A successfully returned report
// may contain scoped errors alongside partial results; an error is reserved for
// invalid requests or a canceled/deadline-exceeded operation with no result.
func (engine *Engine) Run(ctx context.Context, request Request) (Report, error) {
	if engine == nil {
		return Report{}, lookupError(ErrorInvalidInput, "engine is nil", nil)
	}
	operation := request.Operation
	if operation == "" {
		operation = OperationRegistration
	}
	subject, err := ParseSubject(request.Target, operation)
	if err != nil {
		return Report{}, err
	}
	timeout := request.Timeout
	if timeout <= 0 {
		timeout = engine.defaultOperationTimeout(operation)
	}
	runContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	report := Report{SchemaVersion: ReportSchemaVersion, RequestID: request.ID, Operation: operation, Subject: subject, ObservedAt: time.Now().UTC()}
	emit := func(stage string) {
		if request.OnProgress != nil {
			request.OnProgress(ProgressEvent{RequestID: request.ID, Operation: operation, Target: subject.Canonical, Stage: stage})
		}
	}
	emit("started")
	request = request.WithDNSDefaults()
	registrationCtx, cancelRegistration := stageContext(runContext, request.StageTimeouts.Registration)
	defer cancelRegistration()
	dnsCtx, cancelDNS := stageContext(runContext, request.StageTimeouts.DNS)
	defer cancelDNS()
	if (operation == OperationDNSQuery || operation == OperationDNSCompare) && len(request.DNS.Types) == 0 && isReverseSubject(subject) {
		request.DNS.Types = []string{"PTR"}
	}
	switch operation {
	case OperationRegistration:
		result, lookupErr := engine.lookupRegistration(registrationCtx, subject, request.Registration)
		if lookupErr != nil {
			return Report{}, lookupErr
		}
		report.Registration = &result
	case OperationDNSQuery:
		report.DNS, err = engine.dns.Query(dnsCtx, subject.Canonical, request.DNS)
	case OperationDNSInventory:
		report.DNS, err = engine.dns.Inventory(dnsCtx, subject.Canonical, request.DNS)
	case OperationInspect:
		// Registration and DNS are deliberately independent. Inspect remains
		// useful when either the registry or DNS side is unavailable.
		registration, registrationErr, dnsResult, dnsErr := parallel2(
			func() (*RegistrationResult, error) {
				return engine.lookupRegistrationPtr(registrationCtx, subject, request.Registration)
			},
			func() (*DNSOperationResult, error) {
				return engine.dns.Inventory(dnsCtx, subject.RegistrationDomain, request.DNS)
			},
		)
		report.Registration, report.DNS = registration, dnsResult
		report.Errors = appendOperationError(report.Errors, OperationRegistration, "registration", registrationErr)
		report.Errors = appendOperationError(report.Errors, OperationDNSInventory, "dns", dnsErr)
	case OperationDNSCompare:
		report.DNS, err = engine.dns.Compare(dnsCtx, subject.Canonical, request.DNS)
	case OperationDNSTrace:
		report.DNS, err = engine.dns.Trace(dnsCtx, subject.Canonical, request.DNS)
	case OperationDNSTransfer:
		report.DNS, err = engine.dns.Transfer(dnsCtx, subject.Canonical, request.DNS)
	case OperationDiagnose:
		registration, registrationErr, diagnosis, diagnosisErr := parallel2(
			func() (*RegistrationResult, error) {
				return engine.lookupRegistrationPtr(registrationCtx, subject, request.Registration)
			},
			func() (*DiagnosisReport, error) {
				return engine.runDiagnosis(runContext, subject, request)
			},
		)
		report.Registration, report.Diagnosis = registration, diagnosis
		report.Errors = appendOperationError(report.Errors, OperationRegistration, "registration", registrationErr)
		report.Errors = appendOperationError(report.Errors, OperationDiagnose, "diagnose", diagnosisErr)
		hoistFindings(&report)
	case OperationInvestigate:
		if validationErr := ValidateInvestigationOptions(request.Investigation); validationErr != nil {
			return Report{}, lookupError(ErrorInvalidInput, validationErr.Error(), validationErr)
		}
		engine.runInvestigate(runContext, registrationCtx, cancel, subject, request, &report)
	default:
		return Report{}, lookupError(ErrorInvalidInput, "unknown operation "+string(operation), nil)
	}
	if operation == OperationInspect || operation == OperationDiagnose {
		appendDNSSECCrossCheckFindings(&report)
	}
	if err != nil {
		if report.DNS != nil || report.Diagnosis != nil || report.Investigation != nil {
			report.Errors = appendOperationError(report.Errors, operation, providerForOperation(operation), err)
		} else {
			return Report{}, err
		}
	}
	emit("completed")
	return report, nil
}

// RunBatch performs independent requests with bounded concurrency while
// preserving input order.
func (engine *Engine) RunBatch(ctx context.Context, batch BatchRequest) (BatchReport, error) {
	if engine == nil {
		return BatchReport{}, lookupError(ErrorInvalidInput, "engine is nil", nil)
	}
	if len(batch.Requests) == 0 {
		return BatchReport{}, lookupError(ErrorInvalidInput, "at least one request is required", nil)
	}
	if len(batch.Requests) > engine.limits.MaximumBatchItems {
		return BatchReport{}, lookupError(ErrorInvalidInput, fmt.Sprintf("batch contains %d requests; maximum is %d (use streaming for larger jobs)", len(batch.Requests), engine.limits.MaximumBatchItems), nil)
	}
	workers := batch.Workers
	if workers == 0 {
		workers = defaultBatchWorkers
	}
	if workers < 1 || workers > maximumBatchWorkers {
		return BatchReport{}, lookupError(ErrorInvalidInput, fmt.Sprintf("batch workers must be between 1 and %d", maximumBatchWorkers), nil)
	}
	if workers > len(batch.Requests) {
		workers = len(batch.Requests)
	}
	refreshedKinds := engine.coalesceBatchBootstrap(ctx, batch.Requests)
	result := BatchReport{SchemaVersion: ReportSchemaVersion, Reports: make([]Report, len(batch.Requests))}
	jobs := make(chan int)
	type completion struct {
		index  int
		report Report
		err    error
	}
	completed := make(chan completion, len(batch.Requests))
	var group sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := range jobs {
				request := batch.Requests[index]
				request.OnProgress = nil
				if kind, ok := requestBootstrapKind(request); ok && refreshedKinds[kind] {
					request.Registration.RefreshBootstrap = false
				}
				report, err := engine.Run(ctx, request)
				completed <- completion{index: index, report: report, err: err}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for index := range batch.Requests {
			select {
			case jobs <- index:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { group.Wait(); close(completed) }()

	done := 0
	for item := range completed {
		if item.err != nil {
			item.report = failedBatchReport(batch.Requests[item.index], item.err)
		}
		result.Reports[item.index] = item.report
		done++
		if batch.OnProgress != nil {
			batch.OnProgress(ProgressEvent{
				RequestID: item.report.RequestID,
				Operation: item.report.Operation,
				Target:    item.report.Subject.Canonical,
				Stage:     "completed",
				Index:     item.index,
				Completed: done,
				Total:     len(batch.Requests),
			})
		}
	}
	// If the parent context was canceled before every request could be queued,
	// preserve the one-report-per-request contract instead of returning zero
	// value holes that cannot be associated with their original targets.
	for index, report := range result.Reports {
		if report.SchemaVersion != 0 {
			continue
		}
		canceled := ctx.Err()
		if canceled == nil {
			canceled = context.Canceled
		}
		result.Reports[index] = failedBatchReport(batch.Requests[index], canceled)
	}
	return result, nil
}

// RunStream consumes requests incrementally and emits completed reports in
// completion order. Index preserves input attribution without materializing a
// complete BatchReport.
func (engine *Engine) RunStream(ctx context.Context, requests <-chan Request, options StreamOptions, emit func(StreamItem) error) error {
	if engine == nil {
		return lookupError(ErrorInvalidInput, "engine is nil", nil)
	}
	if requests == nil || emit == nil {
		return lookupError(ErrorInvalidInput, "stream requests and emit callback are required", nil)
	}
	workers := options.Workers
	if workers == 0 {
		workers = defaultBatchWorkers
	}
	if workers < 1 || workers > maximumBatchWorkers {
		return lookupError(ErrorInvalidInput, fmt.Sprintf("stream workers must be between 1 and %d", maximumBatchWorkers), nil)
	}
	streamContext, cancel := context.WithCancel(ctx)
	defer cancel()
	type indexedRequest struct {
		index   int
		request Request
	}
	jobs := make(chan indexedRequest)
	completed := make(chan StreamItem, workers)
	var group sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for job := range jobs {
				job.request.OnProgress = nil
				report, err := engine.Run(streamContext, job.request)
				if err != nil {
					report = failedBatchReport(job.request, err)
				}
				select {
				case completed <- StreamItem{Index: job.index, Report: report}:
				case <-streamContext.Done():
					return
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		index := 0
		for {
			select {
			case request, ok := <-requests:
				if !ok {
					return
				}
				select {
				case jobs <- indexedRequest{index: index, request: request}:
					index++
				case <-streamContext.Done():
					return
				}
			case <-streamContext.Done():
				return
			}
		}
	}()
	go func() {
		group.Wait()
		close(completed)
	}()
	for item := range completed {
		if err := emit(item); err != nil {
			cancel()
			for range completed {
			}
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return contextLookupError("stream", err)
	}
	return nil
}

type investigatePipelineResult struct {
	diagnosis        *DiagnosisReport
	diagnosisErr     error
	investigation    *InvestigationReport
	investigationErr error
}

func (engine *Engine) runDiagnosis(ctx context.Context, subject Subject, request Request) (*DiagnosisReport, error) {
	ctx, cancel := stageContext(ctx, request.StageTimeouts.Diagnose)
	defer cancel()
	return engine.diagnose.Diagnose(ctx, subject.Canonical, request.Diagnose)
}

func (engine *Engine) runInvestigate(runContext, registrationCtx context.Context, cancel context.CancelFunc, subject Subject, request Request, report *Report) {
	diagnoseCtx := runContext
	investigateCtx := runContext
	var prefetched *prefetchedWebObservation
	if nativeInv, ok := engine.investigation.(*nativeInvestigationProvider); ok {
		// A diagnosis deadline must not cancel the investigation's homepage fetch.
		_, nativeDiag := engine.diagnose.(*nativeDiagnoseProvider)
		if nativeDiag && request.StageTimeouts.Diagnose <= 0 && request.Investigation.HTTPClient == nil &&
			reflect.DeepEqual(request.Diagnose.DNS, request.Investigation.DNS) {
			shared := newSharedHomepageObservation(subject.Canonical)
			diagnoseCtx = withSharedHomepage(runContext, shared)
			investigateCtx = withSharedHomepage(runContext, shared)
		} else if request.StageTimeouts.Investigation <= 0 {
			prefetched = &prefetchedWebObservation{done: make(chan struct{})}
			investigateCtx = withPrefetchedWeb(runContext, prefetched)
			go func() {
				defer close(prefetched.done)
				prefetched.observation, prefetched.err = nativeInv.fetchWebWithSlot(
					runContext,
					webObservationEndpoints(subject.Canonical),
					request.Investigation.HTTPClient,
					request.Investigation.DNS,
				)
			}()
		}
	}
	if prefetched != nil {
		defer func() {
			cancel()
			<-prefetched.done
		}()
	}

	registration, registrationErr, pipeline, _ := parallel2(
		func() (*RegistrationResult, error) {
			return engine.lookupRegistrationPtr(registrationCtx, subject, request.Registration)
		},
		func() (investigatePipelineResult, error) {
			diagnosis, diagnosisErr := engine.runDiagnosis(diagnoseCtx, subject, request)
			stageCtx, cancelStage := stageContext(investigateCtx, request.StageTimeouts.Investigation)
			defer cancelStage()
			investigation, investigationErr := engine.investigation.Investigate(stageCtx, subject, diagnosis, request.Investigation)
			return investigatePipelineResult{
				diagnosis:        diagnosis,
				diagnosisErr:     diagnosisErr,
				investigation:    investigation,
				investigationErr: investigationErr,
			}, nil
		},
	)
	report.Registration = registration
	report.Diagnosis = pipeline.diagnosis
	report.Investigation = pipeline.investigation
	report.Errors = appendOperationError(report.Errors, OperationRegistration, "registration", registrationErr)
	report.Errors = appendOperationError(report.Errors, OperationDiagnose, "diagnose", pipeline.diagnosisErr)
	hoistFindings(report)
	report.Errors = appendOperationError(report.Errors, OperationInvestigate, "investigate", pipeline.investigationErr)
}

func parallel2[A, B any](first func() (A, error), second func() (B, error)) (A, error, B, error) {
	var firstValue A
	var firstErr error
	var secondValue B
	var secondErr error
	var group sync.WaitGroup
	group.Add(2)
	go func() {
		defer group.Done()
		firstValue, firstErr = first()
	}()
	go func() {
		defer group.Done()
		secondValue, secondErr = second()
	}()
	group.Wait()
	return firstValue, firstErr, secondValue, secondErr
}

func hoistFindings(report *Report) {
	if report.Diagnosis != nil && len(report.Diagnosis.Findings) > 0 {
		report.Findings = append(report.Findings, report.Diagnosis.Findings...)
		diagnosisValue := *report.Diagnosis
		diagnosisValue.Findings = nil
		report.Diagnosis = &diagnosisValue
	}
	if report.Investigation != nil && (len(report.Investigation.Findings) > 0 || len(report.Investigation.ProviderErrors) > 0) {
		report.Findings = append(report.Findings, report.Investigation.Findings...)
		report.Errors = append(report.Errors, report.Investigation.ProviderErrors...)
		investigationValue := *report.Investigation
		investigationValue.Findings = nil
		investigationValue.ProviderErrors = nil
		report.Investigation = &investigationValue
	}
}

// appendDNSSECCrossCheckFindings compares registry-published delegation
// signer data with the live DNSSEC records collected by inspect or diagnose.
// The inputs are independently optional: malformed or absent DNS records never
// make an otherwise useful partial report fail.
func appendDNSSECCrossCheckFindings(report *Report) {
	if report == nil || report.Registration == nil || report.Registration.Object.SecureDNS == nil || len(report.Registration.Object.SecureDNS.DSData) == 0 {
		return
	}
	rdapDS := make([]DNSSECDSInfo, 0, len(report.Registration.Object.SecureDNS.DSData))
	for _, record := range report.Registration.Object.SecureDNS.DSData {
		if record.KeyTag < 0 || record.KeyTag > 65535 || record.Algorithm < 0 || record.Algorithm > 255 || record.DigestType < 0 || record.DigestType > 255 {
			return
		}
		rdapDS = append(rdapDS, DNSSECDSInfo{KeyTag: uint16(record.KeyTag), Algorithm: uint8(record.Algorithm), DigestType: uint8(record.DigestType), Digest: record.Digest})
	}
	if len(rdapDS) == 0 {
		return
	}
	zone := report.Subject.RegistrationDomain
	if zone == "" {
		zone = firstNonEmpty(report.Registration.Object.Name, report.Subject.Canonical)
	}
	dnsDS, dnskeys, present := parseDNSSECDelegationRecords(zone, collectReportDNSSECRecords(report))
	if !present {
		return
	}
	findings := CrossCheckDNSSECDelegation(zone, rdapDS, dnsDS, dnskeys)
	report.Findings = appendUniqueReportFindings(report.Findings, findings...)
}

func collectReportDNSSECRecords(report *Report) []DNSRecord {
	var records []DNSRecord
	collect := func(result *DNSOperationResult) {
		if result == nil {
			return
		}
		if result.Inventory != nil {
			records = append(records, result.Inventory.Records...)
		}
		if result.Transfer != nil {
			records = append(records, result.Transfer.Records...)
		}
		for _, message := range result.Messages {
			records = append(records, message.Answer...)
			records = append(records, message.Authority...)
			records = append(records, message.Additional...)
		}
		for _, remote := range result.Remote {
			records = append(records, remote.Answers...)
		}
	}
	collect(report.DNS)
	if report.Diagnosis != nil {
		collect(report.Diagnosis.DNS)
		collect(report.Diagnosis.Delegation)
	}
	return uniqueDNSRecords(records)
}

func parseDNSSECDelegationRecords(zone string, records []DNSRecord) (dsRecords []DNSSECDSInfo, keys []DNSSECKeyInfo, present bool) {
	zone = normalizeDNSName(zone)
	if zone == "" {
		return nil, nil, false
	}
	for _, record := range records {
		recordType := strings.ToUpper(strings.TrimSpace(record.Type))
		if recordType != "DS" && recordType != "DNSKEY" {
			continue
		}
		if normalizeDNSName(record.Name) != zone {
			continue
		}
		parsed, err := mdns.NewRR(strings.TrimSpace(record.Name + " IN " + recordType + " " + record.Value))
		if err != nil {
			continue
		}
		switch value := parsed.(type) {
		case *mdns.DS:
			dsRecords = append(dsRecords, DNSSECDSInfo{KeyTag: value.KeyTag, Algorithm: value.Algorithm, DigestType: value.DigestType, Digest: value.Digest})
			present = true
		case *mdns.DNSKEY:
			keys = append(keys, DNSSECKeyInfo{KeyTag: value.KeyTag(), Algorithm: value.Algorithm, Flags: value.Flags, Protocol: value.Protocol, PublicKey: value.PublicKey})
			present = true
		}
	}
	return uniqueDNSSECDSInfo(dsRecords), uniqueDNSSECKeyInfo(keys), present
}

func uniqueDNSSECDSInfo(records []DNSSECDSInfo) []DNSSECDSInfo {
	seen := make(map[string]bool, len(records))
	result := make([]DNSSECDSInfo, 0, len(records))
	for _, record := range records {
		key := fmt.Sprintf("%d/%d/%d/%s", record.KeyTag, record.Algorithm, record.DigestType, strings.ToUpper(strings.Join(strings.Fields(record.Digest), "")))
		if !seen[key] {
			seen[key] = true
			result = append(result, record)
		}
	}
	return result
}

func uniqueDNSSECKeyInfo(records []DNSSECKeyInfo) []DNSSECKeyInfo {
	seen := make(map[string]bool, len(records))
	result := make([]DNSSECKeyInfo, 0, len(records))
	for _, record := range records {
		key := fmt.Sprintf("%d/%d/%d/%d/%s", record.KeyTag, record.Algorithm, record.Flags, record.Protocol, record.PublicKey)
		if !seen[key] {
			seen[key] = true
			result = append(result, record)
		}
	}
	return result
}

func appendUniqueReportFindings(current []Finding, additions ...Finding) []Finding {
	seen := make(map[string]bool, len(current)+len(additions))
	for _, finding := range current {
		seen[finding.ID+"\x00"+string(finding.Severity)+"\x00"+finding.Title+"\x00"+finding.Summary] = true
	}
	for _, finding := range additions {
		key := finding.ID + "\x00" + string(finding.Severity) + "\x00" + finding.Title + "\x00" + finding.Summary
		if !seen[key] {
			seen[key] = true
			current = append(current, finding)
		}
	}
	return current
}

func (engine *Engine) lookupRegistrationPtr(ctx context.Context, subject Subject, options LookupOptions) (*RegistrationResult, error) {
	value, err := engine.lookupRegistration(ctx, subject, options)
	if err != nil {
		return nil, err
	}
	return &value, nil
}

func (engine *Engine) coalesceBatchBootstrap(ctx context.Context, requests []Request) map[bootstrapKind]bool {
	if !engine.usesClientRegistration() || engine.client.cache == nil {
		return nil
	}
	needed := map[bootstrapKind]bool{}
	for _, request := range requests {
		if kind, ok := requestBootstrapKind(request); ok {
			needed[kind] = true
		}
	}
	if len(needed) == 0 {
		return nil
	}
	refreshed := make(map[bootstrapKind]bool, len(needed))
	for kind := range needed {
		if ctx.Err() != nil {
			break
		}
		if _, err := engine.client.cache.registry(ctx, kind, true, engine.timeout); err == nil {
			refreshed[kind] = true
		}
	}
	return refreshed
}

func requestBootstrapKind(request Request) (bootstrapKind, bool) {
	if !requestRefreshesRDAPBootstrap(request) {
		return "", false
	}
	operation := request.Operation
	if operation == "" {
		operation = OperationRegistration
	}
	subject, err := ParseSubject(request.Target, operation)
	if err != nil {
		return "", false
	}
	targetInput := subject.Canonical
	if subject.RegistrationDomain != "" {
		targetInput = subject.RegistrationDomain
	}
	target, err := ParseTarget(targetInput)
	if err != nil {
		return "", false
	}
	return rdapBootstrapKind(target), true
}

func (engine *Engine) usesClientRegistration() bool {
	provider, ok := engine.registration.(clientRegistrationProvider)
	return ok && provider.client != nil && provider.client == engine.client
}

func requestRefreshesRDAPBootstrap(request Request) bool {
	if !request.Registration.RefreshBootstrap || request.Registration.Server != "" {
		return false
	}
	switch request.Registration.Protocol {
	case "", ProtocolAuto, ProtocolRDAP:
	default:
		return false
	}
	switch request.Operation {
	case "", OperationRegistration, OperationInspect, OperationDiagnose, OperationInvestigate:
		return true
	default:
		return false
	}
}

func (engine *Engine) lookupRegistration(ctx context.Context, subject Subject, options LookupOptions) (RegistrationResult, error) {
	select {
	case engine.registrationSlots <- struct{}{}:
		defer func() { <-engine.registrationSlots }()
		return engine.registration.Lookup(ctx, subject, options)
	case <-ctx.Done():
		return RegistrationResult{}, contextLookupError("registration lookup", ctx.Err())
	}
}

func failedBatchReport(request Request, err error) Report {
	operation := request.Operation
	if operation == "" {
		operation = OperationRegistration
	}
	subject, parseErr := ParseSubject(request.Target, operation)
	if parseErr != nil {
		subject = Subject{Original: request.Target, Canonical: strings.TrimSpace(request.Target)}
	}
	return Report{
		SchemaVersion: ReportSchemaVersion,
		RequestID:     request.ID,
		Operation:     operation,
		Subject:       subject,
		ObservedAt:    time.Now().UTC(),
		Errors:        appendOperationError(nil, operation, providerForOperation(operation), err),
	}
}

func appendOperationError(current []OperationError, operation Operation, provider string, err error) []OperationError {
	if err == nil {
		return current
	}
	kind := ErrorUnavailable
	var typed *LookupError
	switch {
	case errors.Is(err, context.Canceled):
		kind = ErrorCanceled
	case errors.Is(err, context.DeadlineExceeded):
		kind = ErrorTimeout
	case errors.As(err, &typed):
		kind = typed.Kind
	}
	return append(current, OperationError{Operation: operation, Provider: provider, Kind: kind, Message: err.Error()})
}

func providerForOperation(operation Operation) string {
	if operation == OperationRegistration {
		return "registration"
	}
	if operation == OperationInspect {
		return "inspect"
	}
	if operation == OperationDiagnose {
		return "diagnose"
	}
	if operation == OperationInvestigate {
		return "investigate"
	}
	return "dns"
}

func isReverseSubject(subject Subject) bool {
	canonical := normalizeDNSName(subject.Canonical) + "."
	return strings.HasSuffix(canonical, ".in-addr.arpa.") || strings.HasSuffix(canonical, ".ip6.arpa.")
}
