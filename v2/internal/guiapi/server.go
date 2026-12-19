package guiapi

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Alex9001/whodis/v2"
)

type engineRunner interface {
	RunBatch(context.Context, whodis.BatchRequest) (whodis.BatchReport, error)
}

type streamEngineRunner interface {
	RunStream(context.Context, <-chan whodis.Request, whodis.StreamOptions, func(whodis.StreamItem) error) error
}

type storedResult struct {
	reportBatch *whodis.BatchReport
	inputs      []string
	requests    []whodis.Request
	storedAt    time.Time
	bytes       int64
}

const (
	maximumGUIBatchItems     = 1000
	maximumActiveRuns        = 8
	maximumStoredResults     = 20
	maximumStoredResultBytes = 64 << 20
	maximumInlineFrameBytes  = 48 << 20
	storedResultTTL          = 30 * time.Minute
	rawFrameLimitMessage     = "raw response exceeds the desktop JSON-RPC frame limit; use the CLI raw export instead"
)

// Server exposes the Whodis engine to a desktop frontend over JSON-RPC.
type Server struct {
	version             string
	engine              engineRunner
	engineFactory       func(whodis.NetworkPolicy) engineRunner
	input               io.Reader
	output              io.Writer
	maxInlineFrameBytes int64
	snapshotDir          string
	cloudRangeStore      *whodis.CloudRangeStore
	cloudRangeHTTPClient *http.Client

	writeMutex    sync.Mutex
	stateMutex    sync.Mutex
	legacyClient  bool
	policyEngines map[whodis.NetworkPolicy]engineRunner
	cancels       map[string]context.CancelFunc
	results       map[string]storedResult
	resultIDs     []string
	resultBytes   int64
	nextToken     atomic.Uint64
	nextRun       atomic.Uint64
	writeFailed   chan struct{}
	writeErr      error
	group         sync.WaitGroup
}

// NewServerWithEngine constructs a protocol-v6 server with an explicitly
// injected operation engine. A failed output closes a closable input to
// interrupt pending reads. The caller owns the engine and streams otherwise.
func NewServerWithEngine(version string, engine engineRunner, input io.Reader, output, _ io.Writer) *Server {
	return &Server{
		version:       version,
		writeFailed:   make(chan struct{}),
		engine:        engine,
		input:         input,
		output:        output,
		policyEngines: make(map[whodis.NetworkPolicy]engineRunner),
		cancels:       make(map[string]context.CancelFunc),
		results:       make(map[string]storedResult),
	}
}

// SetEngineFactory configures a factory used to construct per-NetworkPolicy
// engines on demand when a run specifies a non-default NetworkPolicy.
// Created engines are cached by policy and closed when Serve returns.
func (server *Server) SetEngineFactory(factory func(whodis.NetworkPolicy) *whodis.Engine) {
	server.stateMutex.Lock()
	defer server.stateMutex.Unlock()
	if factory == nil {
		server.engineFactory = nil
		return
	}
	server.engineFactory = func(policy whodis.NetworkPolicy) engineRunner {
		engine := factory(policy)
		if engine == nil {
			return nil
		}
		return engine
	}
}

// Serve processes requests until input closes, then waits for active lookups.
func (server *Server) Serve() error {
	if server.engine == nil || server.input == nil || server.output == nil {
		return fmt.Errorf("GUI engine requires an operation engine, input, and output")
	}
	lines := make(chan []byte)
	readDone := make(chan error, 1)
	go func() {
		scanner := bufio.NewScanner(server.input)
		scanner.Buffer(make([]byte, 64<<10), 16<<20)
		for scanner.Scan() {
			line := append([]byte(nil), scanner.Bytes()...)
			select {
			case lines <- line:
			case <-server.writeFailed:
				return
			}
		}
		readDone <- scanner.Err()
	}()
	var readErr error
loop:
	for {
		select {
		case <-server.writeFailed:
			if closer, ok := server.input.(io.Closer); ok {
				_ = closer.Close()
			}
			break loop
		case readErr = <-readDone:
			break loop
		case line := <-lines:
			server.handleLine(line)
		}
	}
	server.cancelAll()
	server.group.Wait()
	server.closePolicyEngines()
	if server.writeErr != nil {
		return server.writeErr
	}
	return readErr
}

func (server *Server) handleLine(line []byte) {
	var fields map[string]json.RawMessage
	if !json.Valid(line) {
		server.writeError(json.RawMessage("null"), -32700, "invalid JSON", nil)
		return
	}
	if err := json.Unmarshal(line, &fields); err != nil {
		server.writeError(json.RawMessage("null"), -32600, "invalid JSON-RPC request", nil)
		return
	}
	req := request{ID: fields["id"], Params: fields["params"]}
	_ = json.Unmarshal(fields["jsonrpc"], &req.JSONRPC)
	_ = json.Unmarshal(fields["method"], &req.Method)
	server.handle(req)
}

// The envelope decoder has already checked JSON syntax. Keep numbers in their
// original representation so even large integer IDs round-trip exactly.
func validID(id json.RawMessage) bool {
	if len(id) == 0 || string(id) == "null" {
		return true
	}
	if id[0] == '"' {
		var value string
		return json.Unmarshal(id, &value) == nil && len(value) <= 256
	}
	return id[0] == '-' || (id[0] >= '0' && id[0] <= '9')
}

func (server *Server) handle(rpcRequest request) {
	params := rpcRequest.Params
	if !validID(rpcRequest.ID) || rpcRequest.JSONRPC != "2.0" || rpcRequest.Method == "" ||
		(len(params) != 0 && params[0] != '{' && params[0] != '[') {
		server.writeError(json.RawMessage("null"), -32600, "invalid JSON-RPC request", nil)
		return
	}
	switch rpcRequest.Method {
	case "hello":
		server.handleHello(rpcRequest.ID, rpcRequest.Params)
	case "parse":
		var params parseParams
		if err := decodeParams(rpcRequest.Params, &params); err != nil {
			server.writeError(rpcRequest.ID, -32602, err.Error(), nil)
			return
		}
		result, err := parseTarget(params.Input)
		if err != nil {
			server.writeError(rpcRequest.ID, -32602, err.Error(), nil)
			return
		}
		server.writeResult(rpcRequest.ID, result)
	case "run":
		var params runParams
		if err := decodeParams(rpcRequest.Params, &params); err != nil {
			server.writeError(rpcRequest.ID, -32602, err.Error(), nil)
			return
		}
		if server.engine == nil {
			server.writeError(rpcRequest.ID, -32601, "operation engine is unavailable", nil)
			return
		}
		if err := validateRunParams(params); err != nil {
			server.writeError(rpcRequest.ID, -32602, err.Error(), nil)
			return
		}
		server.startRun(rpcRequest.ID, params)
	case "cancel":
		var params cancelParams
		if err := decodeParams(rpcRequest.Params, &params); err != nil {
			server.writeError(rpcRequest.ID, -32602, err.Error(), nil)
			return
		}
		if len(params.RequestID) == 0 || !validID(params.RequestID) {
			server.writeError(rpcRequest.ID, -32602, "invalid request_id", nil)
			return
		}
		canceled := server.cancel(runKey(params.RequestID))
		server.writeResult(rpcRequest.ID, map[string]bool{"canceled": canceled})
	case "raw":
		server.handleRaw(rpcRequest.ID, rpcRequest.Params)
	case "export":
		var params exportParams
		if err := decodeParams(rpcRequest.Params, &params); err != nil {
			server.writeError(rpcRequest.ID, -32602, err.Error(), nil)
			return
		}
		stored, ok := server.loadResult(params.Token)
		if !ok {
			server.writeError(rpcRequest.ID, -32602, "unknown or expired result token", nil)
			return
		}
		var rendered exportResult
		var err error
		if stored.reportBatch == nil {
			server.writeError(rpcRequest.ID, -32602, "result is unavailable", nil)
			return
		}
		rendered, err = renderReportExport(*stored.reportBatch, params)
		if err != nil {
			server.writeError(rpcRequest.ID, -32602, err.Error(), nil)
			return
		}
		server.writeResult(rpcRequest.ID, rendered)
	case "snapshot.list", "snapshot.save", "snapshot.show", "snapshot.remove", "snapshot.export", "snapshot.import", "diff.run", "check.run":
		server.handleAuditRPC(rpcRequest)
	case "data.status", "data.refresh", "data.import":
		server.handleDataRPC(rpcRequest)
	default:
		server.writeError(rpcRequest.ID, -32601, "method not found", nil)
	}
}

func (server *Server) handleHello(id json.RawMessage, payload json.RawMessage) {
	params := helloParams{ProtocolVersion: ProtocolVersion}
	if err := decodeParams(payload, &params); err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	if params.ProtocolVersion < 5 {
		server.writeError(id, -32602, "unsupported protocol version; supported versions are 5 and 6", map[string]any{"supported_versions": []int{5, ProtocolVersion}})
		return
	}
	negotiated := min(params.ProtocolVersion, ProtocolVersion)
	server.stateMutex.Lock()
	server.legacyClient = negotiated == 5
	server.stateMutex.Unlock()
	server.writeResult(id, helloResult{
		ProtocolVersion:            negotiated,
		EngineVersion:              server.version,
		Capabilities:               helloCapabilities(),
		InvestigationLinkProviders: whodis.AvailableInvestigationLinkProviders(),
	})
}

func helloCapabilities() []string {
	return []string{
		"registration", "inspect", "dns_query", "dns_inventory", "dns_compare", "dns_trace", "dns_transfer",
		"diagnose", "investigate", "stack", "homepage_profile", "related", "research_links", "batch", "batch_retry",
		"progress", "cancel", "raw", "export", "schema_v5", "schema_v6", "streaming_items", "snapshots", "diff", "check",
		"cloud_ranges", "enrich_rpki", "enrich_ct", "privacy_export",
	}
}

func decodeParams(payload json.RawMessage, destination any) error {
	if len(payload) == 0 {
		payload = []byte("{}")
	}
	if err := json.Unmarshal(payload, destination); err != nil {
		return fmt.Errorf("invalid params: %w", err)
	}
	return nil
}

func validateRunParams(params runParams) error {
	if len(params.Targets) == 0 {
		return fmt.Errorf("at least one target is required")
	}
	if len(params.Targets) > maximumGUIBatchItems {
		return fmt.Errorf("desktop batches support at most %d targets; use the CLI streaming formats for larger jobs", maximumGUIBatchItems)
	}
	if (strings.TrimSpace(params.BaseToken) == "") != (len(params.ReplaceIndices) == 0) {
		return fmt.Errorf("base_token and replace_indices must be supplied together")
	}
	if len(params.ReplaceIndices) > 0 {
		if len(params.ReplaceIndices) != len(params.Targets) {
			return fmt.Errorf("replace_indices must match the number of retry targets")
		}
		seen := make(map[int]bool, len(params.ReplaceIndices))
		for _, index := range params.ReplaceIndices {
			if index < 0 || seen[index] {
				return fmt.Errorf("replace_indices must contain unique non-negative indexes")
			}
			seen[index] = true
		}
	}
	switch params.Operation {
	case whodis.OperationRegistration, whodis.OperationInspect, whodis.OperationDNSQuery, whodis.OperationDNSInventory,
		whodis.OperationDNSCompare, whodis.OperationDNSTrace, whodis.OperationDNSTransfer,
		whodis.OperationDiagnose, whodis.OperationInvestigate:
	default:
		return fmt.Errorf("unknown operation %q", params.Operation)
	}
	if params.Workers < 0 || params.Workers > 32 {
		return fmt.Errorf("workers must be between 1 and 32")
	}
	if params.TimeoutMS < 0 || params.TimeoutMS > int((10*time.Minute)/time.Millisecond) {
		return fmt.Errorf("timeout_ms must be between 1 and 600000")
	}
	if params.Protocol != "" {
		switch params.Protocol {
		case whodis.ProtocolAuto, whodis.ProtocolRDAP, whodis.ProtocolWHOIS, whodis.ProtocolRWHOIS:
		default:
			return fmt.Errorf("protocol must be auto, rdap, whois, or rwhois")
		}
	}
	if params.Fallback != "" {
		switch params.Fallback {
		case whodis.FallbackUnavailable, whodis.FallbackNone, whodis.FallbackAnyError:
		default:
			return fmt.Errorf("fallback must be unavailable, none, or any-error")
		}
	}
	protocol := params.Protocol
	if protocol == "" {
		protocol = whodis.ProtocolAuto
	}
	if protocol == whodis.ProtocolRWHOIS && strings.TrimSpace(params.Server) == "" {
		return fmt.Errorf("rwhois requires a server")
	}
	if strings.TrimSpace(params.Server) != "" && protocol == whodis.ProtocolAuto {
		return fmt.Errorf("a server requires an explicit protocol")
	}
	if err := whodis.ValidateDNSOptions(params.DNS); err != nil {
		return fmt.Errorf("invalid DNS options: %w", err)
	}
	if err := whodis.ValidateInvestigationOptions(params.Investigation); err != nil {
		return fmt.Errorf("invalid investigation options: %w", err)
	}
	if params.Operation != whodis.OperationInvestigate && hasInvestigationOptions(params.Investigation) {
		return fmt.Errorf("investigation options require the investigate operation")
	}
	for _, provider := range params.Investigation.Enrichments {
		switch strings.ToLower(strings.TrimSpace(provider)) {
		case "otx", "rpki", "ct":
		default:
			return fmt.Errorf("unknown enrichment provider %q", provider)
		}
	}
	return nil
}

func hasInvestigationOptions(options whodis.InvestigationOptions) bool {
	return len(options.Enrichments) > 0 || options.RelatedLimit != 0 || len(options.LinkProviders) > 0 ||
		strings.TrimSpace(options.ExternalLinkTemplate) != "" || strings.TrimSpace(options.OTXEndpoint) != "" ||
		options.CloudRanges || options.CloudRangesAutoRefresh || len(options.CloudRangeProviders) > 0
}

// Register cancellation before returning to the input loop so the next
// frame can cancel even a request that has not started network work yet.
func (server *Server) startCancelable(id json.RawMessage, work func(context.Context)) {
	requestID := runKey(id)
	if len(id) == 0 {
		requestID = fmt.Sprintf("notification:%d", server.nextRun.Add(1))
	}
	server.stateMutex.Lock()
	if len(server.cancels) >= maximumActiveRuns {
		server.stateMutex.Unlock()
		server.writeError(id, -32000, "too many active requests", nil)
		return
	}
	if _, exists := server.cancels[requestID]; exists {
		server.stateMutex.Unlock()
		server.writeError(id, -32600, "request id is already active", nil)
		return
	}
	runContext, cancel := context.WithCancel(context.Background())
	server.cancels[requestID] = cancel
	server.stateMutex.Unlock()
	server.group.Add(1)
	go func() {
		defer server.group.Done()
		defer server.removeCancel(requestID)
		defer cancel()
		work(runContext)
	}()
}

func (server *Server) startRun(id json.RawMessage, params runParams) {
	var retryBase *storedResult
	if params.BaseToken != "" {
		stored, found := server.loadResult(params.BaseToken)
		if !found || stored.reportBatch == nil {
			server.writeError(id, -32602, "unknown or expired base result token", nil)
			return
		}
		if len(stored.inputs) != len(stored.reportBatch.Reports) {
			server.writeError(id, -32602, "base result is incomplete", nil)
			return
		}
		for offset, index := range params.ReplaceIndices {
			if index >= len(stored.inputs) || stored.inputs[index] != params.Targets[offset] || stored.reportBatch.Reports[index].Operation != params.Operation {
				server.writeError(id, -32602, "retry targets do not match the base result", nil)
				return
			}
		}
		retryBase = &stored
	}

	runner, err := server.engineForPolicy(params.NetworkPolicy)
	if err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}

	server.stateMutex.Lock()
	legacy := server.legacyClient
	server.stateMutex.Unlock()

	server.startCancelable(id, func(runContext context.Context) {
		requests := server.runRequests(params)
		batch, err := server.executeRunBatch(runContext, runner, requests, params.Workers, id, legacy)
		if err != nil {
			server.writeLookupError(id, err)
			return
		}
		if id == nil {
			return
		}
		resultRequests := mergeRetryRequests(batch, requests, params, retryBase)
		batch, inputs := mergeRetryResult(batch, params, retryBase)
		token, storeErr := server.storeReportResult(batch, inputs, resultRequests)
		if storeErr != nil {
			server.writeLookupError(id, storeErr)
			return
		}
		result := server.buildRunResult(id, token, inputs, batch.Reports, runContext.Err() != nil)
		server.writeResult(id, result)
	})
}

func (server *Server) runRequests(params runParams) []whodis.Request {
	runNumber := server.nextRun.Add(1)
	timeout := 15 * time.Second
	if params.Operation == whodis.OperationInvestigate {
		timeout = 30 * time.Second
	}
	if params.TimeoutMS > 0 {
		timeout = time.Duration(params.TimeoutMS) * time.Millisecond
	}
	protocol := params.Protocol
	if protocol == "" {
		protocol = whodis.ProtocolAuto
	}
	fallback := params.Fallback
	if fallback == "" {
		fallback = whodis.FallbackUnavailable
	}
	investigation := params.Investigation
	if params.Operation == whodis.OperationInvestigate {
		investigation.DNS = params.DNS
		investigation.OTXToken = inheritedOTXToken(investigation.OTXEndpoint)
		if investigation.CloudRanges && investigation.CloudRangeStore == nil {
			investigation.CloudRangeStore = server.cloudRanges()
		}
	}
	requests := make([]whodis.Request, len(params.Targets))
	for index, target := range params.Targets {
		diagnose := params.Diagnose
		diagnose.Timeout = timeout
		diagnose.DNS = params.DNS
		request := whodis.Request{
			ID: fmt.Sprintf("run-%d-%d", runNumber, index), Operation: params.Operation,
			Target: target, Timeout: timeout, DNS: params.DNS, Diagnose: diagnose,
			Registration: whodis.LookupOptions{Protocol: protocol, Fallback: fallback, Server: strings.TrimSpace(params.Server), Timeout: timeout, RefreshBootstrap: params.RefreshBootstrap},
		}
		if params.Operation == whodis.OperationInvestigate {
			request.Investigation = investigation
		}
		requests[index] = request
	}
	return requests
}

func (server *Server) executeRunBatch(ctx context.Context, runner engineRunner, requests []whodis.Request, workers int, id json.RawMessage, legacy bool) (whodis.BatchReport, error) {
	// Protocol 5 clients only understand progress notifications.
	if legacy {
		return runner.RunBatch(ctx, whodis.BatchRequest{
			Requests: requests, Workers: workers,
			OnProgress: func(event whodis.ProgressEvent) { server.writeProgressNotification(id, event) },
		})
	}
	if streamer, ok := runner.(streamEngineRunner); ok {
		return server.executeStreamingRun(ctx, streamer, requests, workers, id)
	}
	return server.executeCallbackRun(ctx, runner, requests, workers, id)
}

func (server *Server) executeCallbackRun(ctx context.Context, runner engineRunner, requests []whodis.Request, workers int, id json.RawMessage) (whodis.BatchReport, error) {
	seen := make([]bool, len(requests))
	completionOrder := make([]int, 0, len(requests))
	batch, err := runner.RunBatch(ctx, whodis.BatchRequest{
		Requests: requests, Workers: workers,
		OnProgress: func(event whodis.ProgressEvent) {
			server.writeProgressNotification(id, event)
			if event.Stage == "completed" && event.Index >= 0 && event.Index < len(seen) && !seen[event.Index] {
				seen[event.Index] = true
				completionOrder = append(completionOrder, event.Index)
			}
		},
	})
	if err != nil {
		return whodis.BatchReport{}, err
	}
	completed := 0
	emit := func(index int) {
		if index < 0 || index >= len(batch.Reports) || index >= len(requests) {
			return
		}
		completed++
		server.writeItemNotification(id, index, completed, len(requests), requests[index].Target, batch.Reports[index])
	}
	for _, index := range completionOrder {
		emit(index)
	}
	for index := range batch.Reports {
		if index < len(seen) && !seen[index] {
			emit(index)
		}
	}
	return batch, nil
}

func (server *Server) executeStreamingRun(ctx context.Context, streamer streamEngineRunner, requests []whodis.Request, workers int, id json.RawMessage) (whodis.BatchReport, error) {
	reports := make([]whodis.Report, len(requests))
	emitted := make([]bool, len(requests))
	input := make(chan whodis.Request)
	streamContext, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		defer close(input)
		for _, request := range requests {
			select {
			case input <- request:
			case <-streamContext.Done():
				return
			}
		}
	}()

	completed := 0
	err := streamer.RunStream(streamContext, input, whodis.StreamOptions{Workers: workers}, func(item whodis.StreamItem) error {
		if item.Index < 0 || item.Index >= len(requests) {
			return fmt.Errorf("stream item index %d out of range", item.Index)
		}
		reports[item.Index] = item.Report
		emitted[item.Index] = true
		completed++
		operation, target := streamItemIdentity(item.Report, requests[item.Index])
		server.writeProgressNotification(id, whodis.ProgressEvent{
			RequestID: item.Report.RequestID, Operation: operation, Target: target, Stage: "completed",
			Index: item.Index, Completed: completed, Total: len(requests),
		})
		server.writeItemNotification(id, item.Index, completed, len(requests), requests[item.Index].Target, item.Report)
		return nil
	})
	if err != nil && ctx.Err() == nil {
		return whodis.BatchReport{}, err
	}
	missingErr := ctx.Err()
	if missingErr == nil {
		missingErr = context.Canceled
	}
	for index := range reports {
		if reports[index].SchemaVersion == 0 {
			reports[index] = failedRunReport(requests[index], missingErr)
		}
		if !emitted[index] {
			completed++
			server.writeItemNotification(id, index, completed, len(requests), requests[index].Target, reports[index])
		}
	}
	return whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: reports}, nil
}

func streamItemIdentity(report whodis.Report, request whodis.Request) (whodis.Operation, string) {
	operation := report.Operation
	if operation == "" {
		operation = request.Operation
	}
	target := report.Subject.Canonical
	if target == "" {
		target = report.Subject.Original
	}
	if target == "" {
		target = request.Target
	}
	return operation, target
}

func failedRunReport(request whodis.Request, err error) whodis.Report {
	operation := request.Operation
	if operation == "" {
		operation = whodis.OperationRegistration
	}
	subject, parseErr := whodis.ParseSubject(request.Target, operation)
	if parseErr != nil {
		subject = whodis.Subject{Original: request.Target, Canonical: strings.TrimSpace(request.Target)}
	}
	kind := whodis.ErrorUnavailable
	var lookupError *whodis.LookupError
	switch {
	case errors.Is(err, context.Canceled):
		kind = whodis.ErrorCanceled
	case errors.Is(err, context.DeadlineExceeded):
		kind = whodis.ErrorTimeout
	case errors.As(err, &lookupError):
		kind = lookupError.Kind
	}
	return whodis.Report{
		SchemaVersion: whodis.ReportSchemaVersion, RequestID: request.ID, Operation: operation, Subject: subject, ObservedAt: time.Now().UTC(),
		Errors: []whodis.OperationError{{Operation: operation, Provider: runProviderForOperation(operation), Kind: kind, Message: err.Error()}},
	}
}

func runProviderForOperation(operation whodis.Operation) string {
	switch operation {
	case whodis.OperationRegistration:
		return "registration"
	case whodis.OperationInspect:
		return "inspect"
	case whodis.OperationDiagnose:
		return "diagnose"
	case whodis.OperationInvestigate:
		return "investigate"
	default:
		return "dns"
	}
}

func (server *Server) writeProgressNotification(id json.RawMessage, event whodis.ProgressEvent) {
	if len(id) == 0 {
		return
	}
	server.writeNotification("progress", map[string]any{
		"request_id": id, "operation": event.Operation, "target": event.Target, "stage": event.Stage,
		"index": event.Index, "completed": event.Completed, "total": event.Total,
	})
}

func (server *Server) writeItemNotification(id json.RawMessage, index, completed, total int, input string, report whodis.Report) {
	if len(id) == 0 {
		return
	}
	items := reportItems([]string{input}, []whodis.Report{report})
	if len(items) == 0 {
		return
	}
	item := server.frameSafeNotificationItem(id, index, completed, total, items[0])
	server.writeNotification("item", itemNotificationParams(id, index, completed, total, item))
}

func itemNotificationParams(id json.RawMessage, index, completed, total int, item reportItem) map[string]any {
	return map[string]any{"request_id": id, "index": index, "completed": completed, "total": total, "item": item}
}

func (server *Server) frameSafeNotificationItem(id json.RawMessage, index, completed, total int, item reportItem) reportItem {
	rawBytes := rawSourcesContentBytes([]reportItem{item})
	if rawBytes == 0 {
		return item
	}
	if rawBytes > server.inlineFrameLimit() {
		return omitInlineRawSources([]reportItem{item})[0]
	}
	params := itemNotificationParams(id, index, completed, total, item)
	encoded, err := json.Marshal(notification{JSONRPC: "2.0", Method: "item", Params: params})
	if err == nil && int64(len(encoded))+1 <= server.inlineFrameLimit() {
		return item
	}
	return omitInlineRawSources([]reportItem{item})[0]
}

func (server *Server) handleRaw(id json.RawMessage, rawParamsPayload json.RawMessage) {
	var params rawParams
	if err := decodeParams(rawParamsPayload, &params); err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	stored, ok := server.loadResult(params.Token)
	if !ok {
		server.writeError(id, -32602, "unknown or expired result token", nil)
		return
	}
	if stored.reportBatch == nil {
		server.writeError(id, -32602, "result is unavailable", nil)
		return
	}
	if params.Index < 0 || params.Index >= len(stored.reportBatch.Reports) {
		server.writeError(id, -32602, "result index out of range", nil)
		return
	}
	report := stored.reportBatch.Reports[params.Index]
	input := report.Subject.Original
	if params.Index < len(stored.inputs) && stored.inputs[params.Index] != "" {
		input = stored.inputs[params.Index]
	}
	rawSources := extractRawSources(report)
	var rawBytes int64
	for _, source := range rawSources {
		rawBytes += int64(len(source.Content))
	}
	limit := server.inlineFrameLimit()
	if rawBytes > limit {
		server.writeError(id, -32000, rawFrameLimitMessage, nil)
		return
	}
	result := rawResult{
		Token:      params.Token,
		Index:      params.Index,
		Input:      input,
		RawSources: rawSources,
	}
	encoded, err := json.Marshal(response{JSONRPC: "2.0", ID: id, Result: result})
	if err != nil {
		server.writeError(id, -32000, fmt.Sprintf("could not encode raw response: %v", err), nil)
		return
	}
	if int64(len(encoded))+1 > limit {
		server.writeError(id, -32000, rawFrameLimitMessage, nil)
		return
	}
	server.writeResult(id, result)
}

func (server *Server) engineForPolicy(policy *whodis.NetworkPolicy) (engineRunner, error) {
	if policy == nil || (*policy == whodis.NetworkPolicy{}) {
		if server.engine == nil {
			return nil, fmt.Errorf("operation engine is unavailable")
		}
		return server.engine, nil
	}
	key := *policy
	server.stateMutex.Lock()
	if existing, ok := server.policyEngines[key]; ok {
		server.stateMutex.Unlock()
		return existing, nil
	}
	factory := server.engineFactory
	server.stateMutex.Unlock()
	if factory == nil {
		return nil, fmt.Errorf("custom network_policy is not supported by this engine")
	}
	created := factory(key)
	if created == nil {
		return nil, fmt.Errorf("operation engine is unavailable")
	}
	server.stateMutex.Lock()
	if existing, ok := server.policyEngines[key]; ok {
		server.stateMutex.Unlock()
		if closer, ok := created.(io.Closer); ok {
			_ = closer.Close()
		}
		return existing, nil
	}
	if server.policyEngines == nil {
		server.policyEngines = make(map[whodis.NetworkPolicy]engineRunner)
	}
	server.policyEngines[key] = created
	server.stateMutex.Unlock()
	return created, nil
}

func (server *Server) closePolicyEngines() {
	server.stateMutex.Lock()
	engines := server.policyEngines
	server.policyEngines = make(map[whodis.NetworkPolicy]engineRunner)
	server.stateMutex.Unlock()
	for _, engine := range engines {
		if closer, ok := engine.(io.Closer); ok {
			_ = closer.Close()
		}
	}
}

func (server *Server) inlineFrameLimit() int64 {
	if server.maxInlineFrameBytes > 0 {
		return server.maxInlineFrameBytes
	}
	return maximumInlineFrameBytes
}

func (server *Server) buildRunResult(id json.RawMessage, token string, inputs []string, reports []whodis.Report, canceled bool) runResult {
	items := reportItems(inputs, reports)
	result := runResult{Token: token, Items: items, Canceled: canceled}
	rawBytes := rawSourcesContentBytes(items)
	if rawBytes == 0 {
		return result
	}
	limit := server.inlineFrameLimit()
	if rawBytes > limit {
		result.Items = omitInlineRawSources(items)
		return result
	}
	encoded, err := json.Marshal(response{JSONRPC: "2.0", ID: id, Result: result})
	if err != nil || int64(len(encoded))+1 > limit {
		result.Items = omitInlineRawSources(items)
	}
	return result
}

func (server *Server) writeLookupError(id json.RawMessage, err error) {
	var lookupError *whodis.LookupError
	if errors.As(err, &lookupError) {
		server.writeError(id, -32000, lookupError.Error(), map[string]string{"kind": string(lookupError.Kind)})
		return
	}
	server.writeError(id, -32000, err.Error(), nil)
}

func runKey(id json.RawMessage) string {
	if len(id) > 0 && id[0] == '"' {
		var value string
		_ = json.Unmarshal(id, &value)
		return "string:" + value
	}
	return string(id)
}

func inheritedOTXToken(endpoint string) string {
	if endpoint = strings.TrimSpace(endpoint); endpoint != "" {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "https" || u.User != nil ||
			!(strings.EqualFold(u.Host, "otx.alienvault.com") || strings.EqualFold(u.Host, "otx.alienvault.com:443")) {
			return ""
		}
	}
	return os.Getenv("WHODIS_OTX_API_KEY")
}

func (server *Server) cancel(requestID string) bool {
	server.stateMutex.Lock()
	cancel, ok := server.cancels[requestID]
	server.stateMutex.Unlock()
	if ok {
		cancel()
	}
	return ok
}

func (server *Server) cancelAll() {
	server.stateMutex.Lock()
	cancels := make([]context.CancelFunc, 0, len(server.cancels))
	for _, cancel := range server.cancels {
		cancels = append(cancels, cancel)
	}
	server.stateMutex.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

func (server *Server) removeCancel(requestID string) {
	server.stateMutex.Lock()
	delete(server.cancels, requestID)
	server.stateMutex.Unlock()
}

func extractRawSources(report whodis.Report) []rawSource {
	if report.Registration == nil {
		return []rawSource{}
	}
	sources := make([]rawSource, 0, len(report.Registration.Sources))
	for _, source := range report.Registration.Sources {
		if source.Raw != "" {
			sources = append(sources, rawSource{Protocol: source.Protocol, Endpoint: source.Endpoint, Authority: source.Authority, Content: source.Raw})
		}
	}
	return sources
}

func rawSourcesContentBytes(items []reportItem) int64 {
	var total int64
	for _, item := range items {
		for _, source := range item.RawSources {
			total += int64(len(source.Content))
		}
	}
	return total
}

func omitInlineRawSources(items []reportItem) []reportItem {
	trimmed := append([]reportItem(nil), items...)
	for index := range trimmed {
		if len(trimmed[index].RawSources) > 0 {
			trimmed[index].RawSources = nil
			trimmed[index].RawOmitted = true
			trimmed[index].RawAvailable = true
		}
	}
	return trimmed
}

func batchRawBytes(batch whodis.BatchReport) int64 {
	var total int64
	for _, report := range batch.Reports {
		if report.Registration == nil {
			continue
		}
		for _, source := range report.Registration.Sources {
			total += int64(len(source.Raw))
		}
	}
	return total
}

func reportItems(inputs []string, reports []whodis.Report) []reportItem {
	items := make([]reportItem, len(reports))
	for index, report := range reports {
		input := report.Subject.Original
		if index < len(inputs) && inputs[index] != "" {
			input = inputs[index]
		}
		presentation := report
		items[index] = reportItem{Input: input, Report: presentation}
		if report.Registration == nil {
			continue
		}
		registration := *report.Registration
		registration.Sources = append([]whodis.Source(nil), report.Registration.Sources...)
		for sourceIndex := range registration.Sources {
			source := &registration.Sources[sourceIndex]
			if source.Raw != "" {
				items[index].RawSources = append(items[index].RawSources, rawSource{Protocol: source.Protocol, Endpoint: source.Endpoint, Authority: source.Authority, Content: source.Raw})
				source.Raw = ""
			}
		}
		items[index].RawAvailable = len(items[index].RawSources) > 0
		presentation.Registration = &registration
		items[index].Report = presentation
	}
	return items
}

func mergeRetryResult(batch whodis.BatchReport, params runParams, base *storedResult) (whodis.BatchReport, []string) {
	if base == nil {
		return batch, append([]string(nil), params.Targets...)
	}
	merged := append([]whodis.Report(nil), base.reportBatch.Reports...)
	for offset, index := range params.ReplaceIndices {
		if offset < len(batch.Reports) && !canceledRetrySlot(batch.Reports[offset]) {
			merged[index] = batch.Reports[offset]
		}
	}
	return whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: merged}, append([]string(nil), base.inputs...)
}

func mergeRetryRequests(batch whodis.BatchReport, requests []whodis.Request, params runParams, base *storedResult) []whodis.Request {
	if base == nil {
		return append([]whodis.Request(nil), requests...)
	}
	if len(base.requests) != len(base.inputs) || len(base.requests) == 0 {
		return nil
	}
	merged := append([]whodis.Request(nil), base.requests...)
	for offset, index := range params.ReplaceIndices {
		if offset < len(batch.Reports) && offset < len(requests) && index < len(merged) && !canceledRetrySlot(batch.Reports[offset]) {
			merged[index] = requests[offset]
		}
	}
	return merged
}

func canceledRetrySlot(report whodis.Report) bool {
	if report.Registration != nil || report.DNS != nil || report.Diagnosis != nil || report.Investigation != nil || len(report.Findings) != 0 || len(report.Errors) != 1 {
		return false
	}
	failure := report.Errors[0]
	return failure.Kind == whodis.ErrorCanceled || failure.Message == context.Canceled.Error()
}

func (server *Server) storeReportResult(batch whodis.BatchReport, inputs []string, requestSets ...[]whodis.Request) (string, error) {
	encoded, err := json.Marshal(batch)
	if err != nil {
		return "", fmt.Errorf("could not retain desktop result: %w", err)
	}
	size := int64(len(encoded)) + batchRawBytes(batch)
	var requests []whodis.Request
	if len(requestSets) > 0 && requestSets[0] != nil {
		requests = append([]whodis.Request(nil), requestSets[0]...)
		// Replay never needs credentials or a pointer to the active dataset.
		for i := range requests {
			requests[i].Investigation.OTXToken = ""
			requests[i].Investigation.CloudRangeStore = nil
		}
		encodedRequests, err := json.Marshal(requests)
		if err != nil {
			return "", fmt.Errorf("could not retain desktop requests: %w", err)
		}
		size += int64(len(encodedRequests))
	}
	if size > maximumStoredResultBytes {
		return "", fmt.Errorf("desktop result exceeds the 64 MiB retention limit; use CLI streaming output for this batch")
	}
	token := fmt.Sprintf("result-%d", server.nextToken.Add(1))
	server.stateMutex.Lock()
	defer server.stateMutex.Unlock()
	server.pruneResultsLocked(time.Now())
	for len(server.resultIDs) >= maximumStoredResults || (len(server.resultIDs) > 0 && server.resultBytes+size > maximumStoredResultBytes) {
		server.removeOldestResultLocked()
	}
	server.results[token] = storedResult{reportBatch: &batch, inputs: append([]string(nil), inputs...), requests: requests, storedAt: time.Now(), bytes: size}
	server.resultIDs = append(server.resultIDs, token)
	server.resultBytes += size
	return token, nil
}

func (server *Server) loadResult(token string) (storedResult, bool) {
	server.stateMutex.Lock()
	defer server.stateMutex.Unlock()
	server.pruneResultsLocked(time.Now())
	result, ok := server.results[token]
	return result, ok
}

func (server *Server) pruneResultsLocked(now time.Time) {
	for len(server.resultIDs) > 0 {
		oldest := server.results[server.resultIDs[0]]
		if now.Sub(oldest.storedAt) < storedResultTTL {
			break
		}
		server.removeOldestResultLocked()
	}
}

func (server *Server) removeOldestResultLocked() {
	if len(server.resultIDs) == 0 {
		return
	}
	oldestID := server.resultIDs[0]
	server.resultIDs = server.resultIDs[1:]
	server.resultBytes -= server.results[oldestID].bytes
	delete(server.results, oldestID)
}

func (server *Server) writeResult(id json.RawMessage, result any) {
	server.writeResponse(response{JSONRPC: "2.0", ID: id, Result: result})
}

func (server *Server) writeError(id json.RawMessage, code int, message string, data any) {
	server.writeResponse(response{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: message, Data: data}})
}

func (server *Server) writeResponse(message response) {
	if len(message.ID) != 0 {
		server.write(message)
	}
}

func (server *Server) writeNotification(method string, params any) {
	server.write(notification{JSONRPC: "2.0", Method: method, Params: params})
}

func (server *Server) write(message any) {
	server.writeMutex.Lock()
	defer server.writeMutex.Unlock()
	if server.writeErr == nil {
		server.writeErr = json.NewEncoder(server.output).Encode(message)
		if server.writeErr != nil {
			close(server.writeFailed)
		}
	}
}
