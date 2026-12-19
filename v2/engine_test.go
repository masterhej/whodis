package whodis

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

type engineRegistrationFixture struct {
	result RegistrationResult
	err    error
}

type blockingRegistrationFixture struct{}

func (blockingRegistrationFixture) Lookup(ctx context.Context, _ Subject, _ LookupOptions) (RegistrationResult, error) {
	<-ctx.Done()
	return RegistrationResult{}, ctx.Err()
}

type gatedRegistrationFixture struct {
	started chan struct{}
	release <-chan struct{}
}

func (fixture gatedRegistrationFixture) Lookup(ctx context.Context, _ Subject, _ LookupOptions) (RegistrationResult, error) {
	select {
	case fixture.started <- struct{}{}:
	case <-ctx.Done():
		return RegistrationResult{}, ctx.Err()
	}
	select {
	case <-fixture.release:
		return RegistrationResult{}, nil
	case <-ctx.Done():
		return RegistrationResult{}, ctx.Err()
	}
}

func TestEngineCanceledBatchPreservesEveryInputSlot(t *testing.T) {
	engine := NewEngine(EngineOptions{
		Registration: blockingRegistrationFixture{},
		DNS:          engineDNSFixture{},
		Diagnose:     engineDiagnoseFixture{},
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	batch, err := engine.RunBatch(ctx, BatchRequest{Workers: 1, Requests: []Request{
		{Operation: OperationRegistration, Target: "one.example"},
		{Operation: OperationRegistration, Target: "two.example"},
		{Operation: OperationRegistration, Target: "three.example"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Reports) != 3 {
		t.Fatalf("reports = %d, want 3", len(batch.Reports))
	}
	for index, report := range batch.Reports {
		if report.SchemaVersion != ReportSchemaVersion || report.Subject.Canonical == "" || len(report.Errors) != 1 {
			t.Fatalf("report %d = %#v", index, report)
		}
	}
}

func TestNilEngineBatchReturnsError(t *testing.T) {
	var engine *Engine
	if _, err := engine.RunBatch(context.Background(), BatchRequest{Requests: []Request{{Target: "example.test"}}}); err == nil {
		t.Fatal("nil Engine.RunBatch did not return an error")
	}
}

func TestRegistrationCoalescingKeepsDifferentRequestTimeoutsIndependent(t *testing.T) {
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	engine := NewEngine(EngineOptions{
		Registration: gatedRegistrationFixture{started: started, release: release},
		DNS:          engineDNSFixture{},
		Diagnose:     engineDiagnoseFixture{},
	})
	defer engine.Close()

	done := make(chan error, 1)
	go func() {
		_, err := engine.RunBatch(context.Background(), BatchRequest{Workers: 2, Requests: []Request{
			{Operation: OperationRegistration, Target: "example.test", Timeout: time.Second},
			{Operation: OperationRegistration, Target: "example.test", Timeout: 2 * time.Second},
		}})
		done <- err
	}()
	for count := 0; count < 2; count++ {
		select {
		case <-started:
		case <-time.After(500 * time.Millisecond):
			close(release)
			t.Fatal("requests with different deadlines were incorrectly coalesced")
		}
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRegistrationCancellationDoesNotPoisonIndependentCaller(t *testing.T) {
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	engine := NewEngine(EngineOptions{
		Registration: gatedRegistrationFixture{started: started, release: release},
		DNS:          engineDNSFixture{},
		Diagnose:     engineDiagnoseFixture{},
	})
	defer engine.Close()

	firstContext, cancelFirst := context.WithCancel(context.Background())
	firstDone := make(chan error, 1)
	go func() {
		_, err := engine.Run(firstContext, Request{Operation: OperationRegistration, Target: "example.test", Timeout: time.Second})
		firstDone <- err
	}()
	select {
	case <-started:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("first registration lookup did not start")
	}

	secondDone := make(chan error, 1)
	go func() {
		_, err := engine.Run(context.Background(), Request{Operation: OperationRegistration, Target: "example.test", Timeout: time.Second})
		secondDone <- err
	}()
	select {
	case <-started:
	case <-time.After(500 * time.Millisecond):
		cancelFirst()
		close(release)
		t.Fatal("second registration lookup was coupled to the first")
	}

	cancelFirst()
	if err := <-firstDone; err == nil {
		t.Fatal("canceled registration lookup unexpectedly succeeded")
	}
	close(release)
	if err := <-secondDone; err != nil {
		t.Fatalf("independent registration lookup failed: %v", err)
	}
}

func (fixture engineRegistrationFixture) Lookup(context.Context, Subject, LookupOptions) (RegistrationResult, error) {
	return fixture.result, fixture.err
}

type engineDNSFixture struct {
	result *DNSOperationResult
	err    error
	target chan<- string
}

func (fixture engineDNSFixture) Query(context.Context, string, DNSOptions) (*DNSOperationResult, error) {
	return fixture.result, fixture.err
}
func (fixture engineDNSFixture) Inventory(_ context.Context, target string, _ DNSOptions) (*DNSOperationResult, error) {
	if fixture.target != nil {
		fixture.target <- target
	}
	return fixture.result, fixture.err
}
func (fixture engineDNSFixture) Compare(context.Context, string, DNSOptions) (*DNSOperationResult, error) {
	return fixture.result, fixture.err
}
func (fixture engineDNSFixture) Trace(context.Context, string, DNSOptions) (*DNSOperationResult, error) {
	return fixture.result, fixture.err
}
func (fixture engineDNSFixture) Transfer(_ context.Context, target string, _ DNSOptions) (*DNSOperationResult, error) {
	if fixture.target != nil {
		fixture.target <- target
	}
	return fixture.result, fixture.err
}

type engineDiagnoseFixture struct {
	result *DiagnosisReport
	err    error
}

func (fixture engineDiagnoseFixture) Diagnose(context.Context, string, DiagnoseOptions) (*DiagnosisReport, error) {
	return fixture.result, fixture.err
}

type engineInvestigationFixture struct {
	result    *InvestigationReport
	err       error
	diagnosis chan<- *DiagnosisReport
}

func (fixture engineInvestigationFixture) Investigate(_ context.Context, _ Subject, diagnosis *DiagnosisReport, _ InvestigationOptions) (*InvestigationReport, error) {
	if fixture.diagnosis != nil {
		fixture.diagnosis <- diagnosis
	}
	return fixture.result, fixture.err
}

func TestEngineInspectPreservesDNSWhenRegistrationFails(t *testing.T) {
	dnsResult := &DNSOperationResult{Mode: "inventory", Inventory: &DNSResult{Records: []DNSRecord{{Name: "example.test", Type: "A", Value: "192.0.2.1"}}}}
	engine := NewEngine(EngineOptions{
		Registration: engineRegistrationFixture{err: lookupError(ErrorUnavailable, "registry offline", nil)},
		DNS:          engineDNSFixture{result: dnsResult},
		Diagnose:     engineDiagnoseFixture{},
	})
	report, err := engine.Run(context.Background(), Request{Operation: OperationInspect, Target: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if report.SchemaVersion != ReportSchemaVersion || report.DNS != dnsResult || report.Registration != nil {
		t.Fatalf("unexpected partial report: %#v", report)
	}
	if len(report.Errors) != 1 || report.Errors[0].Operation != OperationRegistration {
		t.Fatalf("registration error was not scoped: %#v", report.Errors)
	}
}

func TestEngineDiagnosePreservesRegistrationWhenChecksFail(t *testing.T) {
	registration := RegistrationResult{Object: Object{Name: "example.test"}}
	diagnosis := &DiagnosisReport{Domain: "example.test", Findings: []Finding{{ID: "dns.inventory", Severity: SeverityError}}}
	engine := NewEngine(EngineOptions{
		Registration: engineRegistrationFixture{result: registration},
		DNS:          engineDNSFixture{},
		Diagnose:     engineDiagnoseFixture{result: diagnosis, err: errors.New("probe budget expired")},
	})
	report, err := engine.Run(context.Background(), Request{Operation: OperationDiagnose, Target: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if report.Registration == nil || report.Diagnosis == nil || len(report.Diagnosis.Findings) != 0 || len(report.Findings) != 1 {
		t.Fatalf("unexpected diagnosis report: %#v", report)
	}
	if len(report.Errors) != 1 || report.Errors[0].Operation != OperationDiagnose {
		t.Fatalf("diagnosis error was not retained: %#v", report.Errors)
	}
}

func TestEngineInvestigateComposesDiagnosisAndProviderErrors(t *testing.T) {
	diagnosis := &DiagnosisReport{Domain: "example.test", Findings: []Finding{{ID: "dns.inventory", Severity: SeverityPass}}}
	observedDiagnosis := make(chan *DiagnosisReport, 1)
	investigation := &InvestigationReport{
		Domain: "example.test", Summary: "Web: WordPress",
		Findings:       []Finding{{ID: "web.homepage.response", Severity: SeverityPass}},
		ProviderErrors: []OperationError{{Operation: OperationInvestigate, Provider: "otx", Kind: ErrorRateLimited, Message: "rate limited"}},
	}
	engine := NewEngine(EngineOptions{
		Registration:  engineRegistrationFixture{result: RegistrationResult{Object: Object{Name: "example.test"}}},
		DNS:           engineDNSFixture{},
		Diagnose:      engineDiagnoseFixture{result: diagnosis},
		Investigation: engineInvestigationFixture{result: investigation, diagnosis: observedDiagnosis},
	})
	report, err := engine.Run(context.Background(), Request{Operation: OperationInvestigate, Target: "example.test", Investigation: InvestigationOptions{RelatedLimit: 25}})
	if err != nil {
		t.Fatal(err)
	}
	if <-observedDiagnosis != diagnosis || report.Registration == nil || report.Diagnosis == nil || report.Investigation == nil || report.Investigation.Summary != "Web: WordPress" || len(report.Findings) != 2 {
		t.Fatalf("unexpected investigation report: %#v", report)
	}
	if len(report.Investigation.Findings) != 0 || len(report.Investigation.ProviderErrors) != 0 || len(report.Errors) != 1 || report.Errors[0].Provider != "otx" {
		t.Fatalf("provider errors were not lifted to the report: %#v", report)
	}
}

func TestEngineTurnsIPAddressIntoReverseDNSQuery(t *testing.T) {
	engine := NewEngine(EngineOptions{Registration: engineRegistrationFixture{}, DNS: engineDNSFixture{}, Diagnose: engineDiagnoseFixture{}})
	report, err := engine.Run(context.Background(), Request{Operation: OperationDNSQuery, Target: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	if report.Subject.Canonical != "1.2.0.192.in-addr.arpa." {
		t.Fatalf("reverse subject = %q", report.Subject.Canonical)
	}
}

func TestEnginePreservesExactDelegatedDNSZone(t *testing.T) {
	targets := make(chan string, 2)
	engine := NewEngine(EngineOptions{Registration: engineRegistrationFixture{}, DNS: engineDNSFixture{result: &DNSOperationResult{Mode: "inventory"}, target: targets}, Diagnose: engineDiagnoseFixture{}})
	for _, operation := range []Operation{OperationDNSInventory, OperationDNSTransfer} {
		if _, err := engine.Run(context.Background(), Request{Operation: operation, Target: "delegated.sub.example.com"}); err != nil {
			t.Fatal(err)
		}
		if target := <-targets; target != "delegated.sub.example.com" {
			t.Fatalf("%s target = %q", operation, target)
		}
	}
}

func TestEngineBatchAttributesInvalidDefaultRegistrationInput(t *testing.T) {
	engine := NewEngine(EngineOptions{Registration: engineRegistrationFixture{}, DNS: engineDNSFixture{}, Diagnose: engineDiagnoseFixture{}})
	batch, err := engine.RunBatch(context.Background(), BatchRequest{Requests: []Request{{Target: "not a target /"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Reports) != 1 || batch.Reports[0].Operation != OperationRegistration || batch.Reports[0].Subject.Original != "not a target /" || len(batch.Reports[0].Errors) != 1 || batch.Reports[0].Errors[0].Provider != "registration" {
		t.Fatalf("batch report = %#v", batch)
	}
}

func TestEngineStreamPreservesInputIndexes(t *testing.T) {
	engine := NewEngine(EngineOptions{Registration: engineRegistrationFixture{}, DNS: engineDNSFixture{}, Diagnose: engineDiagnoseFixture{}})
	requests := make(chan Request, 3)
	for _, target := range []string{"one.example", "two.example", "three.example"} {
		requests <- Request{Operation: OperationRegistration, Target: target}
	}
	close(requests)
	seen := map[int]string{}
	err := engine.RunStream(context.Background(), requests, StreamOptions{Workers: 2}, func(item StreamItem) error {
		seen[item.Index] = item.Report.Subject.Canonical
		return nil
	})
	if err != nil || seen[0] != "one.example" || seen[1] != "two.example" || seen[2] != "three.example" {
		t.Fatalf("stream = %#v, %v", seen, err)
	}
}

func TestEngineStreamStopsWhenEmitterFails(t *testing.T) {
	engine := NewEngine(EngineOptions{Registration: engineRegistrationFixture{}, DNS: engineDNSFixture{}, Diagnose: engineDiagnoseFixture{}})
	requests := make(chan Request, 8)
	for index := 0; index < cap(requests); index++ {
		requests <- Request{Operation: OperationRegistration, Target: "example.test"}
	}
	close(requests)
	wanted := errors.New("writer failed")
	if err := engine.RunStream(context.Background(), requests, StreamOptions{Workers: 4}, func(StreamItem) error { return wanted }); !errors.Is(err, wanted) {
		t.Fatalf("RunStream error = %v", err)
	}
}

func TestEngineStreamReturnsParentCancellation(t *testing.T) {
	engine := NewEngine(EngineOptions{Registration: blockingRegistrationFixture{}, DNS: engineDNSFixture{}, Diagnose: engineDiagnoseFixture{}})
	requests := make(chan Request, 1)
	requests <- Request{Operation: OperationRegistration, Target: "example.test", Timeout: time.Second}
	close(requests)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := engine.RunStream(ctx, requests, StreamOptions{Workers: 1}, func(StreamItem) error { return nil }); err == nil {
		t.Fatal("canceled stream returned nil")
	}
}

func TestAppendOperationErrorMapsContextCancellationAndDeadline(t *testing.T) {
	for _, test := range []struct {
		err  error
		want ErrorKind
	}{
		{context.Canceled, ErrorCanceled},
		{context.DeadlineExceeded, ErrorTimeout},
		{errors.New("resolver offline"), ErrorUnavailable},
	} {
		result := appendOperationError(nil, OperationDiagnose, "diagnose", test.err)
		if len(result) != 1 || result[0].Kind != test.want {
			t.Fatalf("appendOperationError(%v) = %#v, want kind %s", test.err, result, test.want)
		}
	}
}

func TestEngineDefaultDiagnoseAndInvestigateTimeoutsAreNotStarved(t *testing.T) {
	engine := NewEngine(EngineOptions{Registration: engineRegistrationFixture{}, DNS: engineDNSFixture{}, Diagnose: engineDiagnoseFixture{}, Investigation: engineInvestigationFixture{}})
	defer engine.Close()
	if got := engine.defaultOperationTimeout(OperationDiagnose); got != 20*time.Second {
		t.Fatalf("default diagnose timeout = %s", got)
	}
	if got := engine.defaultOperationTimeout(OperationInvestigate); got != 30*time.Second {
		t.Fatalf("default investigate timeout = %s", got)
	}
	if got := engine.defaultOperationTimeout(OperationRegistration); got != defaultTimeout {
		t.Fatalf("default registration timeout = %s", got)
	}

	explicit := NewEngine(EngineOptions{Timeout: defaultTimeout, Registration: engineRegistrationFixture{}, DNS: engineDNSFixture{}, Diagnose: engineDiagnoseFixture{}, Investigation: engineInvestigationFixture{}})
	defer explicit.Close()
	if got := explicit.defaultOperationTimeout(OperationDiagnose); got != defaultTimeout {
		t.Fatalf("explicit engine timeout was not preserved: %s", got)
	}
}

type deadlineDiagnoseFixture struct {
	deadlines chan<- time.Time
}

func (fixture deadlineDiagnoseFixture) Diagnose(ctx context.Context, domain string, _ DiagnoseOptions) (*DiagnosisReport, error) {
	if deadline, ok := ctx.Deadline(); ok {
		fixture.deadlines <- deadline
	}
	return &DiagnosisReport{Domain: domain}, nil
}

func TestEngineRequestTimeoutTakesPrecedenceOverOperationDefault(t *testing.T) {
	deadlines := make(chan time.Time, 1)
	engine := NewEngine(EngineOptions{Registration: engineRegistrationFixture{}, DNS: engineDNSFixture{}, Diagnose: deadlineDiagnoseFixture{deadlines: deadlines}, Investigation: engineInvestigationFixture{}})
	defer engine.Close()
	if _, err := engine.Run(context.Background(), Request{Operation: OperationDiagnose, Target: "example.test", Timeout: 3 * time.Second}); err != nil {
		t.Fatal(err)
	}
	remaining := time.Until(<-deadlines)
	if remaining <= 0 || remaining > 3*time.Second {
		t.Fatalf("request-scoped deadline remaining = %s", remaining)
	}
}

type signalingInvestigationFixture struct {
	started chan<- struct{}
	result  *InvestigationReport
}

func (fixture signalingInvestigationFixture) Investigate(_ context.Context, _ Subject, _ *DiagnosisReport, _ InvestigationOptions) (*InvestigationReport, error) {
	if fixture.started != nil {
		fixture.started <- struct{}{}
	}
	return fixture.result, nil
}

func TestEngineInvestigateOverlapsRegistrationWithDiagnoseAndInvestigate(t *testing.T) {
	regStarted := make(chan struct{}, 1)
	regRelease := make(chan struct{})
	invStarted := make(chan struct{}, 1)

	engine := NewEngine(EngineOptions{
		Registration:  gatedRegistrationFixture{started: regStarted, release: regRelease},
		DNS:           engineDNSFixture{},
		Diagnose:      engineDiagnoseFixture{result: &DiagnosisReport{Domain: "example.test"}},
		Investigation: signalingInvestigationFixture{started: invStarted, result: &InvestigationReport{Domain: "example.test", Summary: "Overlapped"}},
	})
	defer engine.Close()

	type runOutcome struct {
		report Report
		err    error
	}
	done := make(chan runOutcome, 1)
	go func() {
		report, err := engine.Run(context.Background(), Request{Operation: OperationInvestigate, Target: "example.test", Timeout: 5 * time.Second})
		done <- runOutcome{report: report, err: err}
	}()

	select {
	case <-invStarted:
	case <-time.After(time.Second):
		close(regRelease)
		t.Fatal("Investigate waited for Registration to finish instead of starting as soon as Diagnose completed")
	}

	close(regRelease)
	outcome := <-done
	if outcome.err != nil {
		t.Fatal(outcome.err)
	}
	if outcome.report.Registration == nil || outcome.report.Diagnosis == nil || outcome.report.Investigation == nil || outcome.report.Investigation.Summary != "Overlapped" {
		t.Fatalf("overlapped investigate report = %#v", outcome.report)
	}
}

func TestEngineBatchProgressReportsItemIndexForDuplicateTargets(t *testing.T) {
	engine := NewEngine(EngineOptions{
		Registration: engineRegistrationFixture{},
		DNS:          engineDNSFixture{},
		Diagnose:     engineDiagnoseFixture{},
	})
	defer engine.Close()

	var events []ProgressEvent
	batch, err := engine.RunBatch(context.Background(), BatchRequest{
		Workers: 2,
		Requests: []Request{
			{ID: "row-0", Operation: OperationRegistration, Target: "dup.example"},
			{ID: "row-1", Operation: OperationRegistration, Target: "dup.example"},
			{ID: "row-2", Operation: OperationRegistration, Target: "dup.example"},
		},
		OnProgress: func(event ProgressEvent) {
			events = append(events, event)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Reports) != 3 || len(events) != 3 {
		t.Fatalf("reports = %d, events = %d", len(batch.Reports), len(events))
	}
	seenIndexes := map[int]string{}
	for step, event := range events {
		if event.Completed != step+1 || event.Total != 3 || event.Stage != "completed" {
			t.Fatalf("event %d = %#v", step, event)
		}
		if _, dup := seenIndexes[event.Index]; dup {
			t.Fatalf("duplicate progress index %d in %#v", event.Index, events)
		}
		seenIndexes[event.Index] = event.RequestID
	}
	if seenIndexes[0] != "row-0" || seenIndexes[1] != "row-1" || seenIndexes[2] != "row-2" {
		t.Fatalf("progress index attribution = %#v", seenIndexes)
	}
}

type stubBatchRDAPAdapter struct{}

func (stubBatchRDAPAdapter) Protocol() Protocol { return ProtocolRDAP }

func (stubBatchRDAPAdapter) Lookup(_ context.Context, target Target, route RouteDecision) (Object, []Source, error) {
	return Object{Kind: target.Kind, Name: target.Canonical}, []Source{{Protocol: ProtocolRDAP, Endpoint: route.Endpoint}}, nil
}

func TestEngineBatchCoalescesRefreshBootstrapPerKind(t *testing.T) {
	var bootstrapHits atomic.Int32
	client := NewClient(ClientOptions{
		CacheDirectory: t.TempDir(),
		Adapters:       []ProtocolAdapter{stubBatchRDAPAdapter{}},
	})
	client.cache.httpClient = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		bootstrapHits.Add(1)
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     http.Header{"Cache-Control": {"max-age=3600"}},
			Body:       io.NopCloser(strings.NewReader(`{"version":"1.0","publication":"2026-01-01T00:00:00Z","services":[[["example"],["https://rdap.example.test/"]]]}`)),
			Request:    request,
		}, nil
	})}
	engine := NewEngine(EngineOptions{
		Client:   client,
		DNS:      engineDNSFixture{},
		Diagnose: engineDiagnoseFixture{},
	})
	defer engine.Close()

	requests := []Request{
		{Operation: OperationRegistration, Target: "one.example", Registration: LookupOptions{RefreshBootstrap: true}},
		{Operation: OperationRegistration, Target: "two.example", Registration: LookupOptions{RefreshBootstrap: true}},
		{Operation: OperationRegistration, Target: "three.example", Registration: LookupOptions{RefreshBootstrap: true}},
		{Operation: OperationRegistration, Target: "four.example", Registration: LookupOptions{RefreshBootstrap: true}},
		{Operation: OperationRegistration, Target: "five.example", Registration: LookupOptions{RefreshBootstrap: true}},
	}
	batch, err := engine.RunBatch(context.Background(), BatchRequest{Workers: 4, Requests: requests})
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Reports) != len(requests) {
		t.Fatalf("reports = %d, want %d", len(batch.Reports), len(requests))
	}
	for index, report := range batch.Reports {
		if len(report.Errors) != 0 || report.Registration == nil {
			t.Fatalf("report %d failed: %#v", index, report)
		}
	}
	if hits := bootstrapHits.Load(); hits != 1 {
		t.Fatalf("IANA bootstrap hits = %d, want 1", hits)
	}
	if !requests[0].Registration.RefreshBootstrap {
		t.Fatal("RunBatch mutated caller request slice")
	}
}

func TestEngineBatchCoalescesRefreshBootstrapMultiKind(t *testing.T) {
	var dnsHits, ipv4Hits, ipv6Hits atomic.Int32
	client := NewClient(ClientOptions{
		CacheDirectory: t.TempDir(),
		Adapters:       []ProtocolAdapter{stubBatchRDAPAdapter{}},
	})
	client.cache.httpClient = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		var body string
		switch {
		case strings.HasSuffix(request.URL.Path, "/dns.json"):
			dnsHits.Add(1)
			body = `{"version":"1.0","publication":"2026-01-01T00:00:00Z","services":[[["example"],["https://rdap.example.test/"]]]}`
		case strings.HasSuffix(request.URL.Path, "/ipv4.json"):
			ipv4Hits.Add(1)
			body = `{"version":"1.0","publication":"2026-01-01T00:00:00Z","services":[[["192.0.2.0/24"],["https://rdap.ipv4.test/"]]]}`
		case strings.HasSuffix(request.URL.Path, "/ipv6.json"):
			ipv6Hits.Add(1)
			body = `{"version":"1.0","publication":"2026-01-01T00:00:00Z","services":[[["2001:db8::/32"],["https://rdap.ipv6.test/"]]]}`
		default:
			return nil, errors.New("unexpected bootstrap path " + request.URL.Path)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     http.Header{"Cache-Control": {"max-age=3600"}},
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    request,
		}, nil
	})}
	engine := NewEngine(EngineOptions{
		Client:   client,
		DNS:      engineDNSFixture{},
		Diagnose: engineDiagnoseFixture{},
	})
	defer engine.Close()

	requests := []Request{
		{Operation: OperationRegistration, Target: "one.example", Registration: LookupOptions{RefreshBootstrap: true}},
		{Operation: OperationRegistration, Target: "two.example", Registration: LookupOptions{RefreshBootstrap: true}},
		{Operation: OperationRegistration, Target: "192.0.2.1", Registration: LookupOptions{RefreshBootstrap: true}},
		{Operation: OperationRegistration, Target: "192.0.2.2", Registration: LookupOptions{RefreshBootstrap: true}},
		{Operation: OperationRegistration, Target: "2001:db8::1", Registration: LookupOptions{RefreshBootstrap: true}},
		{Operation: OperationRegistration, Target: "2001:db8::2", Registration: LookupOptions{RefreshBootstrap: true}},
	}
	batch, err := engine.RunBatch(context.Background(), BatchRequest{Workers: 4, Requests: requests})
	if err != nil {
		t.Fatal(err)
	}
	for index, report := range batch.Reports {
		if len(report.Errors) != 0 || report.Registration == nil {
			t.Fatalf("report %d failed: %#v", index, report)
		}
	}
	if dnsHits.Load() != 1 || ipv4Hits.Load() != 1 || ipv6Hits.Load() != 1 {
		t.Fatalf("bootstrap hits = dns:%d ipv4:%d ipv6:%d, want 1 each", dnsHits.Load(), ipv4Hits.Load(), ipv6Hits.Load())
	}
	for index, req := range requests {
		if !req.Registration.RefreshBootstrap {
			t.Fatalf("caller request %d RefreshBootstrap was mutated", index)
		}
	}
}

func TestEngineBatchCoalesceRefreshFailurePreservesPerRequestRefresh(t *testing.T) {
	var dnsHits, ipv4Hits atomic.Int32
	client := NewClient(ClientOptions{
		CacheDirectory: t.TempDir(),
		Adapters:       []ProtocolAdapter{stubBatchRDAPAdapter{}},
	})
	client.cache.httpClient = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(request.URL.Path, "/dns.json"):
			dnsHits.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     http.Header{"Cache-Control": {"max-age=3600"}},
				Body:       io.NopCloser(strings.NewReader(`{"version":"1.0","publication":"2026-01-01T00:00:00Z","services":[[["example"],["https://rdap.example.test/"]]]}`)),
				Request:    request,
			}, nil
		case strings.HasSuffix(request.URL.Path, "/ipv4.json"):
			hit := ipv4Hits.Add(1)
			if hit == 1 {
				return &http.Response{
					StatusCode: http.StatusServiceUnavailable,
					Status:     "503 Service Unavailable",
					Header:     make(http.Header),
					Body:       http.NoBody,
					Request:    request,
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     http.Header{"Cache-Control": {"max-age=3600"}},
				Body:       io.NopCloser(strings.NewReader(`{"version":"1.0","publication":"2026-01-01T00:00:00Z","services":[[["192.0.2.0/24"],["https://rdap.ipv4.test/"]]]}`)),
				Request:    request,
			}, nil
		default:
			return nil, errors.New("unexpected bootstrap path " + request.URL.Path)
		}
	})}
	engine := NewEngine(EngineOptions{
		Client:   client,
		DNS:      engineDNSFixture{},
		Diagnose: engineDiagnoseFixture{},
	})
	defer engine.Close()

	requests := []Request{
		{Operation: OperationRegistration, Target: "one.example", Registration: LookupOptions{RefreshBootstrap: true}},
		{Operation: OperationRegistration, Target: "two.example", Registration: LookupOptions{RefreshBootstrap: true}},
		{Operation: OperationRegistration, Target: "192.0.2.1", Registration: LookupOptions{RefreshBootstrap: true}},
		{Operation: OperationRegistration, Target: "192.0.2.2", Registration: LookupOptions{RefreshBootstrap: true}},
	}
	// Workers: 1 ensures the first IPv4 request populates the bootstrap cache
	// before the second IPv4 request runs, proving the second IPv4 request kept
	// RefreshBootstrap=true after the coalesced IPv4 refresh failed.
	batch, err := engine.RunBatch(context.Background(), BatchRequest{Workers: 1, Requests: requests})
	if err != nil {
		t.Fatal(err)
	}
	for index, report := range batch.Reports {
		if len(report.Errors) != 0 || report.Registration == nil {
			t.Fatalf("report %d failed: %#v", index, report)
		}
	}
	if dnsHits.Load() != 1 {
		t.Fatalf("dns bootstrap hits = %d, want 1 (coalesced refresh succeeded)", dnsHits.Load())
	}
	if ipv4Hits.Load() != 3 {
		t.Fatalf("ipv4 bootstrap hits = %d, want 3 (1 failed coalesced + 2 per-request with RefreshBootstrap preserved)", ipv4Hits.Load())
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if refreshed := engine.coalesceBatchBootstrap(canceledCtx, requests); len(refreshed) != 0 {
		t.Fatalf("canceled coalesceBatchBootstrap marked kinds refreshed: %#v", refreshed)
	}
}

func TestEngineStreamClearsPerRequestOnProgress(t *testing.T) {
	engine := NewEngine(EngineOptions{
		Registration: engineRegistrationFixture{},
		DNS:          engineDNSFixture{},
		Diagnose:     engineDiagnoseFixture{},
	})
	defer engine.Close()

	var progressCalls atomic.Int32
	requests := make(chan Request, 2)
	for _, target := range []string{"one.example", "two.example"} {
		requests <- Request{
			Operation:  OperationRegistration,
			Target:     target,
			OnProgress: func(ProgressEvent) { progressCalls.Add(1) },
		}
	}
	close(requests)

	if err := engine.RunStream(context.Background(), requests, StreamOptions{Workers: 2}, func(StreamItem) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if progressCalls.Load() != 0 {
		t.Fatalf("stream invoked per-request OnProgress %d times", progressCalls.Load())
	}
}

type stageFixture struct {
	engineDNSFixture
	registration, dns, diagnose, investigation time.Duration
	diagnosisDNS, investigationDNS             DNSOptions
}

func remainingStageTime(ctx context.Context) time.Duration {
	deadline, _ := ctx.Deadline()
	return time.Until(deadline)
}
func (s *stageFixture) Lookup(ctx context.Context, _ Subject, _ LookupOptions) (RegistrationResult, error) {
	s.registration = remainingStageTime(ctx)
	return RegistrationResult{}, nil
}
func (s *stageFixture) Inventory(ctx context.Context, _ string, _ DNSOptions) (*DNSOperationResult, error) {
	s.dns = remainingStageTime(ctx)
	return &DNSOperationResult{}, nil
}
func (s *stageFixture) Diagnose(ctx context.Context, domain string, options DiagnoseOptions) (*DiagnosisReport, error) {
	s.diagnose = remainingStageTime(ctx)
	s.diagnosisDNS = options.DNS
	return &DiagnosisReport{Findings: []Finding{{Subject: domain, EvidenceRefs: []string{"/diagnosis/dns"}}}}, nil
}
func (s *stageFixture) Investigate(ctx context.Context, _ Subject, _ *DiagnosisReport, options InvestigationOptions) (*InvestigationReport, error) {
	s.investigation = remainingStageTime(ctx)
	s.investigationDNS = options.DNS
	return &InvestigationReport{}, nil
}

func TestEngineStageDeadlinesAndDNSDefaults(t *testing.T) {
	s := &stageFixture{}
	engine := NewEngine(EngineOptions{Registration: s, DNS: s, Diagnose: s, Investigation: s})
	defer engine.Close()
	req := Request{Operation: OperationInspect, Target: "example.test", Timeout: 5 * time.Second, DNS: DNSOptions{Resolvers: []string{"system"}}, StageTimeouts: StageTimeouts{Registration: time.Second, DNS: 2 * time.Second, Diagnose: 3 * time.Second, Investigation: time.Minute}}
	if _, err := engine.Run(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	for _, op := range []Operation{OperationDiagnose, OperationInvestigate} {
		req.Operation = op
		report, err := engine.Run(t.Context(), req)
		if err != nil || report.SchemaVersion != 6 || len(report.Findings) != 1 || report.Findings[0].Subject != req.Target || strings.Join(report.Findings[0].EvidenceRefs, ",") != "/diagnosis/dns" {
			t.Fatalf("%s: %#v %v", op, report, err)
		}
		if strings.Join(s.diagnosisDNS.Resolvers, ",") != "system" {
			t.Fatalf("%s diagnosis DNS %#v", op, s.diagnosisDNS)
		}
	}
	if strings.Join(s.investigationDNS.Resolvers, ",") != "system" {
		t.Fatalf("investigation DNS %#v", s.investigationDNS)
	}
	for _, stage := range []struct{ got, want time.Duration }{{s.registration, time.Second}, {s.dns, 2 * time.Second}, {s.diagnose, 3 * time.Second}, {s.investigation, 5 * time.Second}} {
		if stage.got > stage.want || stage.got < stage.want-500*time.Millisecond {
			t.Errorf("stage deadline in %v, want %v", stage.got, stage.want)
		}
	}
	req.Diagnose.DNS = DNSOptions{Class: "CH"}
	req.Investigation.DNS = DNSOptions{CheckingDisabled: true}
	if _, err := engine.Run(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if s.diagnosisDNS.Class != "CH" || !s.investigationDNS.CheckingDisabled || s.diagnosisDNS.Resolvers != nil || s.investigationDNS.Resolvers != nil {
		t.Fatal("explicit stage options overwritten")
	}
}

func TestInvestigateDNSPrecedence(t *testing.T) {
	empty := DNSOptions{Resolvers: []string{}, Types: []string{}, GlobalpingLocations: []string{}}
	req := Request{
		Operation:     OperationInvestigate,
		DNS:           DNSOptions{Class: "IN"},
		Diagnose:      DiagnoseOptions{DNS: empty},
		Investigation: InvestigationOptions{DNS: DNSOptions{Class: "CH"}},
	}
	got := req.WithDNSDefaults()
	if got.Diagnose.DNS.Class != "CH" || got.Investigation.DNS.Class != "CH" {
		t.Fatalf("diagnosis ignored investigation override: %#v", got)
	}
	req.Investigation.DNS = empty
	got = req.WithDNSDefaults()
	if got.Diagnose.DNS.Class != "IN" || got.Investigation.DNS.Class != "IN" {
		t.Fatalf("empty slices suppressed defaults: %#v", got)
	}
	req.Diagnose.DNS.Recursive = new(false)
	if req.WithDNSDefaults().Diagnose.DNS.Recursive == nil {
		t.Fatal("explicit recursion setting lost")
	}
}

type blockingStageDiagnosis struct{}

func (blockingStageDiagnosis) Diagnose(ctx context.Context, _ string, _ DiagnoseOptions) (*DiagnosisReport, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestStageTimeoutCancelsDiagnosisIndependently(t *testing.T) {
	stages := &stageFixture{}
	engine := NewEngine(EngineOptions{Registration: blockingRegistrationFixture{}, DNS: stages, Diagnose: blockingStageDiagnosis{}, Investigation: stages})
	defer engine.Close()
	report, err := engine.Run(t.Context(), Request{
		Operation: OperationInvestigate, Target: "example.test", Timeout: 2 * time.Second,
		StageTimeouts: StageTimeouts{Registration: 10 * time.Millisecond, Diagnose: 10 * time.Millisecond},
	})
	if err != nil || report.Investigation == nil || stages.investigation <= 0 || len(report.Errors) != 2 {
		t.Fatalf("investigation did not survive stage cancellation: %#v, %v", report, err)
	}
	for i, op := range []Operation{OperationRegistration, OperationDiagnose} {
		if report.Errors[i].Operation != op || report.Errors[i].Kind != ErrorTimeout {
			t.Errorf("expected %s timeout, got %#v", op, report.Errors[i])
		}
	}
}

func dnssecEngineFixture(t *testing.T) (RDAPSecureDNS, []DNSRecord) {
	t.Helper()
	key := &mdns.DNSKEY{Hdr: testHeader("example.test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256}
	if _, err := key.Generate(256); err != nil {
		t.Fatal(err)
	}
	ds := key.ToDS(mdns.SHA256)
	rdap := RDAPSecureDNS{DSData: []DSRecord{{KeyTag: int(ds.KeyTag), Algorithm: int(ds.Algorithm), DigestType: int(ds.DigestType), Digest: ds.Digest}}}
	records := []DNSRecord{
		{Name: "example.test", Type: "DS", Value: fmt.Sprintf("%d %d %d %s", ds.KeyTag, ds.Algorithm, ds.DigestType, ds.Digest)},
		{Name: "example.test", Type: "DNSKEY", Value: fmt.Sprintf("%d %d %d %s", key.Flags, key.Protocol, key.Algorithm, key.PublicKey)},
	}
	return rdap, records
}

func TestEngineCrossCheckDNSSECDelegationMatching(t *testing.T) {
	secureDNS, records := dnssecEngineFixture(t)
	registration := RegistrationResult{Object: Object{Name: "example.test", SecureDNS: &secureDNS}}
	dnsResult := &DNSOperationResult{Inventory: &DNSResult{Records: records}}

	inspectEngine := NewEngine(EngineOptions{Registration: engineRegistrationFixture{result: registration}, DNS: engineDNSFixture{result: dnsResult}, Diagnose: engineDiagnoseFixture{}})
	inspectReport, err := inspectEngine.Run(context.Background(), Request{Operation: OperationInspect, Target: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range inspectReport.Findings {
		if strings.HasPrefix(finding.ID, "dnssec.") {
			t.Fatalf("matching RDAP and DNSSEC delegation produced %#v", finding)
		}
	}

	diagnosis := &DiagnosisReport{Domain: "example.test", DNS: dnsResult}
	diagnoseEngine := NewEngine(EngineOptions{Registration: engineRegistrationFixture{result: registration}, DNS: engineDNSFixture{}, Diagnose: engineDiagnoseFixture{result: diagnosis}})
	diagnoseReport, err := diagnoseEngine.Run(context.Background(), Request{Operation: OperationDiagnose, Target: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range diagnoseReport.Findings {
		if strings.HasPrefix(finding.ID, "dnssec.rdap_ds") || strings.HasPrefix(finding.ID, "dnssec.ds_dnskey") {
			t.Fatalf("matching diagnose delegation produced %#v", finding)
		}
	}
}

func TestEngineCrossCheckDNSSECDelegationMismatch(t *testing.T) {
	secureDNS, records := dnssecEngineFixture(t)
	for index := range records {
		if records[index].Type != "DS" {
			continue
		}
		fields := strings.Fields(records[index].Value)
		records[index].Value = fields[0] + " " + fields[1] + " " + fields[2] + " 0011"
	}
	registration := RegistrationResult{Object: Object{Name: "example.test", SecureDNS: &secureDNS}}
	dnsResult := &DNSOperationResult{Inventory: &DNSResult{Records: records}}

	for _, test := range []struct {
		name      string
		operation Operation
		diagnosis *DiagnosisReport
	}{
		{name: "inspect", operation: OperationInspect},
		{name: "diagnose", operation: OperationDiagnose, diagnosis: &DiagnosisReport{Domain: "example.test", DNS: dnsResult}},
	} {
		t.Run(test.name, func(t *testing.T) {
			engine := NewEngine(EngineOptions{Registration: engineRegistrationFixture{result: registration}, DNS: engineDNSFixture{result: dnsResult}, Diagnose: engineDiagnoseFixture{result: test.diagnosis}})
			report, err := engine.Run(context.Background(), Request{Operation: test.operation, Target: "example.test"})
			if err != nil {
				t.Fatal(err)
			}
			counts := map[string]int{}
			for _, finding := range report.Findings {
				counts[finding.ID]++
			}
			if counts["dnssec.rdap_ds_mismatch"] != 1 || counts["dnssec.ds_dnskey_mismatch"] != 1 {
				t.Fatalf("cross-check findings = %#v", report.Findings)
			}
		})
	}
}

func TestEngineCrossCheckDNSSECDelegationIgnoresOutsideZone(t *testing.T) {
	secureDNS, records := dnssecEngineFixture(t)
	for _, record := range records {
		fields := strings.Fields(record.Value)
		if record.Type == "DS" {
			fields[3] = "0011"
		}
		for _, owner := range []string{"child.example.test", "test"} {
			records = append(records, DNSRecord{Name: owner, Type: record.Type, Value: strings.Join(fields, " ")})
		}
	}
	registration := RegistrationResult{Object: Object{Name: "example.test", SecureDNS: &secureDNS}}
	dnsResult := &DNSOperationResult{Inventory: &DNSResult{Records: records}}
	engine := NewEngine(EngineOptions{Registration: engineRegistrationFixture{result: registration}, DNS: engineDNSFixture{result: dnsResult}, Diagnose: engineDiagnoseFixture{}})

	report, err := engine.Run(context.Background(), Request{Operation: OperationInspect, Target: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range report.Findings {
		if finding.ID == "dnssec.rdap_ds_mismatch" || finding.ID == "dnssec.ds_dnskey_mismatch" {
			t.Fatalf("out-of-zone DNSSEC records produced %#v", finding)
		}
	}
}

func TestEngineCrossCheckDNSSECDelegationBoundsRDAPDS(t *testing.T) {
	secureDNS, records := dnssecEngineFixture(t)
	secureDNS.DSData[0].KeyTag = 65536
	secureDNS.DSData[0].Algorithm = 256
	secureDNS.DSData[0].DigestType = -1
	report := Report{
		Operation:    OperationInspect,
		Subject:      Subject{Canonical: "example.test", RegistrationDomain: "example.test"},
		Registration: &RegistrationResult{Object: Object{Name: "example.test", SecureDNS: &secureDNS}},
		DNS:          &DNSOperationResult{Inventory: &DNSResult{Records: records}},
	}

	appendDNSSECCrossCheckFindings(&report)
	for _, finding := range report.Findings {
		if strings.HasPrefix(finding.ID, "dnssec.") {
			t.Fatalf("out-of-range RDAP DS data produced %#v", finding)
		}
	}
}
