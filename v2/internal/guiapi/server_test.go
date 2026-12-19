package guiapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex9001/whodis/v2"
	"github.com/Alex9001/whodis/v2/audit"
)

type fakeEngine struct{}

func (fakeEngine) RunBatch(_ context.Context, request whodis.BatchRequest) (whodis.BatchReport, error) {
	reports := make([]whodis.Report, len(request.Requests))
	for index, item := range request.Requests {
		reports[index] = whodis.Report{
			SchemaVersion: whodis.ReportSchemaVersion,
			Operation:     item.Operation,
			Subject:       whodis.Subject{Original: item.Target, Canonical: item.Target, Kind: whodis.SubjectDNSName},
			DNS:           &whodis.DNSOperationResult{Mode: "query", Messages: []whodis.DNSMessage{{Name: item.Target, Type: "A", Rcode: "NOERROR"}}},
		}
		if request.OnProgress != nil {
			request.OnProgress(whodis.ProgressEvent{Operation: item.Operation, Target: item.Target, Stage: "completed", Index: index, Completed: index + 1, Total: len(request.Requests)})
		}
	}
	return whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: reports}, nil
}

type cancelAwareEngine struct {
	started  chan struct{}
	canceled chan struct{}
}

func (engine cancelAwareEngine) RunBatch(ctx context.Context, _ whodis.BatchRequest) (whodis.BatchReport, error) {
	close(engine.started)
	<-ctx.Done()
	close(engine.canceled)
	return whodis.BatchReport{}, ctx.Err()
}

func lastOutputLine(t *testing.T, output string) string {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) == 0 || lines[len(lines)-1] == "" {
		t.Fatalf("output does not contain a response line: %q", output)
	}
	return lines[len(lines)-1]
}

func TestServerHelloParseAndRun(t *testing.T) {
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":"hello-1","method":"hello"}`,
		`{"jsonrpc":"2.0","id":"parse-1","method":"parse","params":{"input":"https://example.com/path"}}`,
		`{"jsonrpc":"2.0","id":"run-1","method":"run","params":{"targets":["https://example.com/path"],"operation":"registration"}}`,
	}, "\n") + "\n"
	var output bytes.Buffer
	server := NewServerWithEngine("1.2.3", fakeEngine{}, strings.NewReader(input), &output, &bytes.Buffer{})
	if err := server.Serve(); err != nil {
		t.Fatalf("Serve() error = %v", err)
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("response lines = %d, want hello, parse, progress, item, run:\n%s", len(lines), output.String())
	}
	var run struct {
		Result runResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[4]), &run); err != nil {
		t.Fatal(err)
	}
	if run.Result.Token == "" || len(run.Result.Items) != 1 {
		t.Fatalf("run result = %+v", run.Result)
	}
}

func TestServerProtocolV6Run(t *testing.T) {
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":"hello-1","method":"hello"}`,
		`{"jsonrpc":"2.0","id":"run-1","method":"run","params":{"targets":["example.test"],"operation":"dns.query","dns":{"types":["A"]}}}`,
	}, "\n") + "\n"
	var output bytes.Buffer
	server := NewServerWithEngine("1.0.0", fakeEngine{}, strings.NewReader(input), &output, &bytes.Buffer{})
	if err := server.Serve(); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("response lines = %d, want hello, progress, item, run:\n%s", len(lines), output.String())
	}
	var hello struct {
		Result helloResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &hello); err != nil || hello.Result.ProtocolVersion != 6 {
		t.Fatalf("hello = (%+v, %v)", hello, err)
	}
	if !containsString(hello.Result.Capabilities, "investigate") || !containsString(hello.Result.Capabilities, "homepage_profile") || !containsString(hello.Result.Capabilities, "research_links") || !containsString(hello.Result.Capabilities, "schema_v5") || len(hello.Result.InvestigationLinkProviders) < 10 {
		t.Fatalf("hello capabilities = %#v", hello.Result.Capabilities)
	}
	var completed struct {
		Result runResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[3]), &completed); err != nil {
		t.Fatal(err)
	}
	if completed.Result.Token == "" || len(completed.Result.Items) != 1 || completed.Result.Items[0].Report.SchemaVersion != whodis.ReportSchemaVersion {
		t.Fatalf("run result = %+v", completed.Result)
	}
}

func TestValidateRunParamsKeepsEnrichmentExplicitAndInvestigationOnly(t *testing.T) {
	valid := runParams{
		Targets: []string{"example.test"}, Operation: whodis.OperationInvestigate,
		Investigation: whodis.InvestigationOptions{Enrichments: []string{"otx"}, RelatedLimit: 25, ExternalLinkTemplate: "off"},
	}
	if err := validateRunParams(valid); err != nil {
		t.Fatalf("valid investigation was rejected: %v", err)
	}
	invalid := []runParams{
		{Targets: []string{"example.test"}, Operation: whodis.OperationRegistration, Investigation: whodis.InvestigationOptions{RelatedLimit: 25}},
		{Targets: []string{"example.test"}, Operation: whodis.OperationRegistration, Investigation: whodis.InvestigationOptions{LinkProviders: []string{"all"}}},
		{Targets: []string{"example.test"}, Operation: whodis.OperationInvestigate, Investigation: whodis.InvestigationOptions{Enrichments: []string{"unknown"}}},
		{Targets: []string{"example.test"}, Operation: whodis.OperationInvestigate, Investigation: whodis.InvestigationOptions{LinkProviders: []string{"unknown"}}},
		{Targets: []string{"example.test"}, Operation: whodis.OperationInvestigate, Investigation: whodis.InvestigationOptions{ExternalLinkTemplate: "http://unsafe.example/{type}/{value}"}},
	}
	for _, params := range invalid {
		if err := validateRunParams(params); err == nil {
			t.Fatalf("invalid GUI params were accepted: %#v", params)
		}
	}
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func TestReportItemsExposeRawOnce(t *testing.T) {
	report := whodis.Report{
		SchemaVersion: whodis.ReportSchemaVersion,
		Operation:     whodis.OperationRegistration,
		Subject:       whodis.Subject{Original: "example.test", Canonical: "example.test"},
		Registration: &whodis.RegistrationResult{Sources: []whodis.Source{{
			Protocol: whodis.ProtocolWHOIS, Endpoint: "whois.example.test", Raw: "Domain Name: EXAMPLE.TEST\n",
		}}},
	}
	items := reportItems([]string{"example.test"}, []whodis.Report{report})
	if len(items) != 1 || len(items[0].RawSources) != 1 || items[0].RawSources[0].Content == "" {
		t.Fatalf("report items = %#v", items)
	}
	if items[0].Report.Registration.Sources[0].Raw != "" {
		t.Fatal("presentation report duplicated the raw response")
	}
	if report.Registration.Sources[0].Raw == "" {
		t.Fatal("stored report was mutated while preparing presentation")
	}
}

func TestMergeRetryResultPreservesSuccessfulReports(t *testing.T) {
	baseBatch := whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{
		{Operation: whodis.OperationRegistration, Subject: whodis.Subject{Canonical: "good.test"}},
		{Operation: whodis.OperationRegistration, Subject: whodis.Subject{Canonical: "failed.test"}, Errors: []whodis.OperationError{{Message: "offline"}}},
	}}
	base := &storedResult{reportBatch: &baseBatch, inputs: []string{"good.test", "failed.test"}}
	retried := whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{
		{Operation: whodis.OperationRegistration, Subject: whodis.Subject{Canonical: "failed.test"}},
	}}
	merged, inputs := mergeRetryResult(retried, runParams{Targets: []string{"failed.test"}, ReplaceIndices: []int{1}}, base)
	if len(merged.Reports) != 2 || merged.Reports[0].Subject.Canonical != "good.test" || merged.Reports[1].Subject.Canonical != "failed.test" || len(merged.Reports[1].Errors) != 0 {
		t.Fatalf("merged retry = %#v", merged)
	}
	if len(inputs) != 2 || inputs[0] != "good.test" || inputs[1] != "failed.test" {
		t.Fatalf("merged inputs = %#v", inputs)
	}
}

func TestServerRetryReturnsCompleteMergedBatch(t *testing.T) {
	var output bytes.Buffer
	server := NewServerWithEngine("test", fakeEngine{}, strings.NewReader(""), &output, &bytes.Buffer{})
	baseBatch := whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{
		{SchemaVersion: whodis.ReportSchemaVersion, Operation: whodis.OperationDNSQuery, Subject: whodis.Subject{Original: "good.test", Canonical: "good.test"}},
		{SchemaVersion: whodis.ReportSchemaVersion, Operation: whodis.OperationDNSQuery, Subject: whodis.Subject{Original: "failed.test", Canonical: "failed.test"}, Errors: []whodis.OperationError{{Message: "offline"}}},
	}}
	baseToken, err := server.storeReportResult(baseBatch, []string{"good.test", "failed.test"})
	if err != nil {
		t.Fatal(err)
	}
	params, err := json.Marshal(runParams{
		Targets: []string{"failed.test"}, Operation: whodis.OperationDNSQuery,
		BaseToken: baseToken, ReplaceIndices: []int{1},
	})
	if err != nil {
		t.Fatal(err)
	}
	server.handle(request{JSONRPC: "2.0", ID: json.RawMessage(`"retry-1"`), Method: "run", Params: params})
	server.group.Wait()
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("retry response lines = %d, want progress, item, and result:\n%s", len(lines), output.String())
	}
	var response struct {
		Result runResult `json:"result"`
		Error  *rpcError `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[2]), &response); err != nil {
		t.Fatal(err)
	}
	if response.Error != nil || response.Result.Token == "" || len(response.Result.Items) != 2 {
		t.Fatalf("retry response = %+v", response)
	}
	if response.Result.Items[0].Input != "good.test" || response.Result.Items[1].Input != "failed.test" || len(response.Result.Items[1].Report.Errors) != 0 {
		t.Fatalf("retry items = %#v", response.Result.Items)
	}
	stored, ok := server.loadResult(response.Result.Token)
	if !ok || stored.reportBatch == nil || len(stored.reportBatch.Reports) != 2 {
		t.Fatalf("merged export result was not retained: %#v", stored)
	}
}

func TestValidateRunParamsBoundsDesktopBatchesAndRetryIndexes(t *testing.T) {
	targets := make([]string, maximumGUIBatchItems+1)
	for index := range targets {
		targets[index] = "example.test"
	}
	if err := validateRunParams(runParams{Targets: targets, Operation: whodis.OperationRegistration}); err == nil {
		t.Fatal("oversized desktop batch was accepted")
	}
	if err := validateRunParams(runParams{Targets: []string{"example.test"}, Operation: whodis.OperationRegistration, BaseToken: "result-1"}); err == nil {
		t.Fatal("retry base without indexes was accepted")
	}
	if err := validateRunParams(runParams{Targets: []string{"one.test", "two.test"}, Operation: whodis.OperationRegistration, BaseToken: "result-1", ReplaceIndices: []int{1, 1}}); err == nil {
		t.Fatal("duplicate retry indexes were accepted")
	}
}

func TestStoredResultsExpireAndStayWithinCountLimit(t *testing.T) {
	server := NewServerWithEngine("test", fakeEngine{}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	batch := whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{{Operation: whodis.OperationRegistration}}}
	var first string
	for index := 0; index <= maximumStoredResults; index++ {
		token, err := server.storeReportResult(batch, []string{"example.test"})
		if err != nil {
			t.Fatal(err)
		}
		if index == 0 {
			first = token
		}
	}
	if len(server.resultIDs) != maximumStoredResults {
		t.Fatalf("stored result count = %d", len(server.resultIDs))
	}
	if _, ok := server.results[first]; ok {
		t.Fatal("oldest stored result was not evicted")
	}
	oldest := server.resultIDs[0]
	value := server.results[oldest]
	value.storedAt = time.Now().Add(-storedResultTTL - time.Second)
	server.results[oldest] = value
	if _, ok := server.loadResult(oldest); ok {
		t.Fatal("expired stored result remained available")
	}
}

func TestServerInputClosureCancelsActiveRuns(t *testing.T) {
	engine := cancelAwareEngine{started: make(chan struct{}), canceled: make(chan struct{})}
	input := strings.NewReader(`{"jsonrpc":"2.0","id":"run-1","method":"run","params":{"targets":["example.test"],"operation":"registration"}}` + "\n")
	server := NewServerWithEngine("test", engine, input, &bytes.Buffer{}, &bytes.Buffer{})
	done := make(chan error, 1)
	go func() { done <- server.Serve() }()
	select {
	case <-engine.started:
	case <-time.After(time.Second):
		t.Fatal("run did not start")
	}
	select {
	case <-engine.canceled:
	case <-time.After(time.Second):
		t.Fatal("input closure did not cancel active run")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRPCEnvelopeAndNotifications(t *testing.T) {
	for _, tc := range []struct {
		input, id string
		code      int
	}{
		{`{`, "null", -32700},
		{`[]`, "null", -32600},
		{`{"JSONRPC":"2.0","method":"hello"}`, "null", -32600},
		{`{"jsonrpc":"2.0","method":"hello","id":true}`, "null", -32600},
		{`{"jsonrpc":"2.0","method":"hello","id":{}}`, "null", -32600},
		{`{"jsonrpc":"2.0","method":"hello","params":5}`, "null", -32600},
		{`{"jsonrpc":"2.0","method":"hello","id":"` + strings.Repeat("é", 129) + `"}`, "null", -32600},
		{`{"jsonrpc":"2.0","method":"hello","id":"` + strings.Repeat("é", 128) + `"}`, `"` + strings.Repeat("é", 128) + `"`, 0},
		{`{"jsonrpc":"2.0","method":"hello","id":123456789012345678901234567890}`, "123456789012345678901234567890", 0},
		{`{"jsonrpc":"2.0","method":"hello","id":null}`, "null", 0},
		{`{"jsonrpc":"2.0","method":"hello"}`, "", 0},
		{`{"jsonrpc":"2.0","method":"unknown"}`, "", 0},
		{`{"jsonrpc":"2.0","method":"parse","params":{}}`, "", 0},
		{`{"jsonrpc":"2.0","method":"run","params":{"targets":["example.test"],"operation":"inspect"}}`, "", 0},
	} {
		var out bytes.Buffer
		s := NewServerWithEngine("test", fakeEngine{}, strings.NewReader(tc.input), &out, nil)
		if err := s.Serve(); err != nil {
			t.Fatal(err)
		}
		if tc.id == "" {
			if out.Len() != 0 {
				t.Errorf("notification emitted %s", &out)
			}
			continue
		}
		var r response
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		var code int
		if r.Error != nil {
			code = r.Error.Code
		}
		if string(r.ID) != tc.id || code != tc.code {
			t.Errorf("envelope %s: response %s", tc.input, &out)
		}
	}
}

type engineFunc func(context.Context, whodis.BatchRequest) (whodis.BatchReport, error)

func (f engineFunc) RunBatch(ctx context.Context, b whodis.BatchRequest) (whodis.BatchReport, error) {
	return f(ctx, b)
}

func TestEngineRequestIDsAndOTXOrigin(t *testing.T) {
	t.Setenv("WHODIS_OTX_API_KEY", "test-key")
	for _, tc := range []struct{ endpoint, key string }{
		{"", "test-key"},
		{"https://OTX.AlienVault.Com:443/api", "test-key"},
		{"https://otx.alienvault.com:8443/api", ""},
		{"http://otx.alienvault.com", ""},
		{"https://otx.alienvault.com.example.test", ""},
		{"https://otx.alienvault.com@example.test", ""},
	} {
		var req whodis.Request
		engine := engineFunc(func(_ context.Context, b whodis.BatchRequest) (whodis.BatchReport, error) {
			req = b.Requests[0]
			return whodis.BatchReport{}, nil
		})
		server := NewServerWithEngine("test", engine, nil, io.Discard, nil)
		server.startRun(json.RawMessage(`"`+strings.Repeat("z", 256)+`"`), runParams{Targets: []string{"example.test"}, Operation: whodis.OperationInvestigate, Investigation: whodis.InvestigationOptions{OTXEndpoint: tc.endpoint}})
		server.group.Wait()
		if req.ID == "" || len(req.ID) > 32 || req.Investigation.OTXToken != tc.key {
			t.Errorf("unexpected engine ID or token for %q", tc.endpoint)
		}
	}
}

func TestActiveRunLimit(t *testing.T) {
	engine := engineFunc(func(ctx context.Context, _ whodis.BatchRequest) (whodis.BatchReport, error) {
		<-ctx.Done()
		return whodis.BatchReport{}, ctx.Err()
	})
	var out bytes.Buffer
	server := NewServerWithEngine("test", engine, nil, &out, nil)
	for i := 0; i <= maximumActiveRuns; i++ {
		server.startRun(json.RawMessage(strconv.Itoa(i)), runParams{Targets: []string{"example.test"}})
	}
	var r response
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Error == nil || r.Error.Code != -32000 {
		t.Errorf("excess run response %s, %v", &out, err)
	}
	server.cancelAll()
	server.group.Wait()
}

type failingOutput struct{}

func (failingOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestWriteFailureStopsServeWithOpenInput(t *testing.T) {
	reader, writer := io.Pipe()
	defer writer.Close()
	engine := engineFunc(func(ctx context.Context, b whodis.BatchRequest) (whodis.BatchReport, error) {
		b.OnProgress(whodis.ProgressEvent{})
		<-ctx.Done()
		return whodis.BatchReport{}, ctx.Err()
	})
	server := NewServerWithEngine("test", engine, reader, failingOutput{}, nil)
	done := make(chan error, 1)
	go func() { done <- server.Serve() }()
	if _, err := io.WriteString(writer, `{"jsonrpc":"2.0","id":1,"method":"run","params":{"targets":["example.test"],"operation":"inspect"}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Serve did not return after failed progress write")
	}
}

func TestCanceledRetryPreservesUnexecutedSlot(t *testing.T) {
	old := whodis.Report{RequestID: "old", DNS: &whodis.DNSOperationResult{}}
	base := &storedResult{reportBatch: &whodis.BatchReport{Reports: []whodis.Report{old, old}}}
	canceled := whodis.Report{Errors: []whodis.OperationError{{Kind: whodis.ErrorUnavailable, Message: context.Canceled.Error()}}}
	partial := canceled
	partial.DNS = &whodis.DNSOperationResult{Mode: "query"}
	merged, _ := mergeRetryResult(whodis.BatchReport{Reports: []whodis.Report{canceled, partial}}, runParams{ReplaceIndices: []int{0, 1}}, base)
	if merged.Reports[0].RequestID != "old" || merged.Reports[1].DNS.Mode != "query" {
		t.Fatalf("merged reports %#v", merged.Reports)
	}
}

func TestStoreReportResultAccountsForRawBytes(t *testing.T) {
	server := NewServerWithEngine("test", fakeEngine{}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	chunk := strings.Repeat("r", 1<<20)

	makeBatch := func(megabytes int) whodis.BatchReport {
		sources := make([]whodis.Source, megabytes)
		for i := range sources {
			sources[i] = whodis.Source{Protocol: whodis.ProtocolWHOIS, Endpoint: "whois.example.test", Raw: chunk}
		}
		return whodis.BatchReport{
			SchemaVersion: whodis.ReportSchemaVersion,
			Reports: []whodis.Report{{
				SchemaVersion: whodis.ReportSchemaVersion,
				Operation:     whodis.OperationRegistration,
				Subject:       whodis.Subject{Original: "example.test", Canonical: "example.test"},
				Registration:  &whodis.RegistrationResult{Sources: sources},
			}},
		}
	}

	firstToken, err := server.storeReportResult(makeBatch(40), []string{"example.test"})
	if err != nil {
		t.Fatalf("40 MiB raw batch rejected: %v", err)
	}
	if server.resultBytes < 40<<20 {
		t.Fatalf("resultBytes = %d, want >= %d", server.resultBytes, 40<<20)
	}

	secondToken, err := server.storeReportResult(makeBatch(30), []string{"example.test"})
	if err != nil {
		t.Fatalf("30 MiB raw batch rejected: %v", err)
	}
	if _, ok := server.loadResult(firstToken); ok {
		t.Fatal("first 40 MiB raw result was not evicted when second 30 MiB raw result exceeded 64 MiB limit")
	}
	if _, ok := server.loadResult(secondToken); !ok {
		t.Fatal("second stored result missing")
	}

	if _, err := server.storeReportResult(makeBatch(65), []string{"example.test"}); err == nil {
		t.Fatal("batch exceeding 64 MiB due to Source.Raw was accepted")
	}
}

func TestServerOmitsOversizedInlineRawAndServesRawMethod(t *testing.T) {
	// Each item's raw payload (~1040 bytes, ~1275 bytes serialized) fits within
	// the test frame limit (2048 bytes), while the combined batch exceeds it so
	// run omits inline raw and clients fetch each item via the raw method.
	rawPayload := strings.Repeat("Domain Name: EXAMPLE.TEST\n", 40)
	engine := engineFunc(func(_ context.Context, req whodis.BatchRequest) (whodis.BatchReport, error) {
		reports := []whodis.Report{
			{
				SchemaVersion: whodis.ReportSchemaVersion,
				Operation:     req.Requests[0].Operation,
				Subject:       whodis.Subject{Original: req.Requests[0].Target, Canonical: req.Requests[0].Target},
				Registration: &whodis.RegistrationResult{Sources: []whodis.Source{{
					Protocol: whodis.ProtocolWHOIS, Endpoint: "whois.example.test", Authority: "example", Raw: rawPayload,
				}}},
			},
			{
				SchemaVersion: whodis.ReportSchemaVersion,
				Operation:     req.Requests[1].Operation,
				Subject:       whodis.Subject{Original: req.Requests[1].Target, Canonical: req.Requests[1].Target},
				DNS:           &whodis.DNSOperationResult{Mode: "query"},
			},
			{
				SchemaVersion: whodis.ReportSchemaVersion,
				Operation:     req.Requests[2].Operation,
				Subject:       whodis.Subject{Original: req.Requests[2].Target, Canonical: req.Requests[2].Target},
				Registration: &whodis.RegistrationResult{Sources: []whodis.Source{{
					Protocol: whodis.ProtocolWHOIS, Endpoint: "whois.example.test", Authority: "example", Raw: rawPayload,
				}}},
			},
		}
		return whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: reports}, nil
	})

	var out bytes.Buffer
	server := NewServerWithEngine("test", engine, strings.NewReader(""), &out, nil)
	server.maxInlineFrameBytes = 2048

	params, err := json.Marshal(runParams{Targets: []string{"raw.test", "dns.test", "raw2.test"}, Operation: whodis.OperationRegistration})
	if err != nil {
		t.Fatal(err)
	}
	server.handle(request{JSONRPC: "2.0", ID: json.RawMessage(`"run-raw"`), Method: "run", Params: params})
	server.group.Wait()

	var runResp struct {
		Result runResult `json:"result"`
		Error  *rpcError `json:"error"`
	}
	if err := json.Unmarshal([]byte(lastOutputLine(t, out.String())), &runResp); err != nil || runResp.Error != nil {
		t.Fatalf("run response = (%+v, %v), raw=%s", runResp, err, out.String())
	}
	if len(runResp.Result.Items) != 3 {
		t.Fatalf("items = %d, want 3", len(runResp.Result.Items))
	}
	if len(runResp.Result.Items[0].RawSources) != 0 || !runResp.Result.Items[0].RawOmitted || !runResp.Result.Items[0].RawAvailable {
		t.Fatalf("expected item 0 inline raw omitted with availability flag, got %+v", runResp.Result.Items[0])
	}
	if len(runResp.Result.Items[1].RawSources) != 0 || runResp.Result.Items[1].RawOmitted || runResp.Result.Items[1].RawAvailable {
		t.Fatalf("expected item 1 without raw flags, got %+v", runResp.Result.Items[1])
	}
	if len(runResp.Result.Items[2].RawSources) != 0 || !runResp.Result.Items[2].RawOmitted || !runResp.Result.Items[2].RawAvailable {
		t.Fatalf("expected item 2 inline raw omitted with availability flag, got %+v", runResp.Result.Items[2])
	}

	callRaw := func(id string, p rawParams) (rawResult, *rpcError) {
		out.Reset()
		payload, marshalErr := json.Marshal(p)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		server.handle(request{JSONRPC: "2.0", ID: json.RawMessage(`"` + id + `"`), Method: "raw", Params: payload})
		var resp struct {
			Result rawResult `json:"result"`
			Error  *rpcError `json:"error"`
		}
		if unmarshalErr := json.Unmarshal(out.Bytes(), &resp); unmarshalErr != nil {
			t.Fatalf("decode raw response %s: %v", out.String(), unmarshalErr)
		}
		return resp.Result, resp.Error
	}

	got0, rpcErr := callRaw("raw-0", rawParams{Token: runResp.Result.Token, Index: 0})
	if rpcErr != nil || got0.Input != "raw.test" || len(got0.RawSources) != 1 || got0.RawSources[0].Content != rawPayload {
		t.Fatalf("raw(0) = (%+v, %+v)", got0, rpcErr)
	}
	got1, rpcErr := callRaw("raw-1", rawParams{Token: runResp.Result.Token, Index: 1})
	if rpcErr != nil || got1.Input != "dns.test" || got1.RawSources == nil || len(got1.RawSources) != 0 {
		t.Fatalf("raw(1) = (%+v, %+v)", got1, rpcErr)
	}
	got2, rpcErr := callRaw("raw-2", rawParams{Token: runResp.Result.Token, Index: 2})
	if rpcErr != nil || got2.Input != "raw2.test" || len(got2.RawSources) != 1 || got2.RawSources[0].Content != rawPayload {
		t.Fatalf("raw(2) = (%+v, %+v)", got2, rpcErr)
	}
	if _, rpcErr = callRaw("raw-neg", rawParams{Token: runResp.Result.Token, Index: -1}); rpcErr == nil || rpcErr.Code != -32602 {
		t.Fatalf("expected -32602 for negative index, got %+v", rpcErr)
	}
	if _, rpcErr = callRaw("raw-oob", rawParams{Token: runResp.Result.Token, Index: 3}); rpcErr == nil || rpcErr.Code != -32602 {
		t.Fatalf("expected -32602 for out-of-range index, got %+v", rpcErr)
	}
	if _, rpcErr = callRaw("raw-bad-token", rawParams{Token: "missing", Index: 0}); rpcErr == nil || rpcErr.Code != -32602 {
		t.Fatalf("expected -32602 for unknown token, got %+v", rpcErr)
	}
}

func TestHandleRawRejectsEscapedResponseOverFrameLimit(t *testing.T) {
	// 26 MiB of quote+newline pairs fits well under the 64 MiB retention limit
	// and under 48 MiB raw bytes, but JSON escaping doubles it to ~52 MiB (> 48 MiB).
	escapedHeavyRaw := strings.Repeat("\"\n", 13<<20)
	engine := engineFunc(func(_ context.Context, req whodis.BatchRequest) (whodis.BatchReport, error) {
		return whodis.BatchReport{
			SchemaVersion: whodis.ReportSchemaVersion,
			Reports: []whodis.Report{{
				SchemaVersion: whodis.ReportSchemaVersion,
				Operation:     req.Requests[0].Operation,
				Subject:       whodis.Subject{Original: req.Requests[0].Target, Canonical: req.Requests[0].Target},
				Registration: &whodis.RegistrationResult{Sources: []whodis.Source{{
					Protocol: whodis.ProtocolWHOIS,
					Endpoint: "whois.example.test",
					Raw:      escapedHeavyRaw,
				}}},
			}},
		}, nil
	})

	var out bytes.Buffer
	server := NewServerWithEngine("test", engine, strings.NewReader(""), &out, nil)
	params, err := json.Marshal(runParams{Targets: []string{"heavy.test"}, Operation: whodis.OperationRegistration})
	if err != nil {
		t.Fatal(err)
	}
	server.handle(request{JSONRPC: "2.0", ID: json.RawMessage(`"run-heavy"`), Method: "run", Params: params})
	server.group.Wait()

	var runResp struct {
		Result runResult `json:"result"`
		Error  *rpcError `json:"error"`
	}
	if err := json.Unmarshal([]byte(lastOutputLine(t, out.String())), &runResp); err != nil || runResp.Error != nil {
		t.Fatalf("run response = (%+v, %v)", runResp, err)
	}
	var notification struct {
		Method string `json:"method"`
		Params struct {
			Item reportItem `json:"item"`
		} `json:"params"`
	}
	first, _, _ := strings.Cut(out.String(), "\n")
	if err := json.Unmarshal([]byte(first), &notification); err != nil {
		t.Fatal(err)
	}
	item := notification.Params.Item
	if notification.Method != "item" || !item.RawOmitted || !item.RawAvailable || len(item.RawSources) != 0 {
		t.Fatal("oversized raw source was not omitted from item notification")
	}
	if len(runResp.Result.Items) != 1 || !runResp.Result.Items[0].RawOmitted || !runResp.Result.Items[0].RawAvailable || len(runResp.Result.Items[0].RawSources) != 0 {
		t.Fatalf("expected inline raw omitted due to JSON escaping expansion, got %+v", runResp.Result.Items)
	}

	out.Reset()
	rawPayload, err := json.Marshal(rawParams{Token: runResp.Result.Token, Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	server.handle(request{JSONRPC: "2.0", ID: json.RawMessage(`"raw-heavy"`), Method: "raw", Params: rawPayload})

	if int64(out.Len()) > maximumInlineFrameBytes {
		t.Fatalf("handleRaw wrote oversized frame of %d bytes", out.Len())
	}
	var rawResp response
	if err := json.Unmarshal(out.Bytes(), &rawResp); err != nil {
		t.Fatalf("decode handleRaw error response %s: %v", out.String(), err)
	}
	if rawResp.Error == nil || rawResp.Error.Code != -32000 {
		t.Fatalf("expected -32000 frame-limit error, got %+v", rawResp)
	}
	if !strings.Contains(rawResp.Error.Message, "frame limit") || !strings.Contains(rawResp.Error.Message, "CLI") {
		t.Fatalf("unexpected frame-limit error message: %q", rawResp.Error.Message)
	}
}

type closablePolicyEngine struct {
	policy whodis.NetworkPolicy
	calls  atomic.Int32
	closed atomic.Int32
}

func (e *closablePolicyEngine) RunBatch(_ context.Context, req whodis.BatchRequest) (whodis.BatchReport, error) {
	e.calls.Add(1)
	reports := make([]whodis.Report, len(req.Requests))
	for i, item := range req.Requests {
		reports[i] = whodis.Report{
			SchemaVersion: whodis.ReportSchemaVersion,
			Operation:     item.Operation,
			Subject:       whodis.Subject{Original: item.Target, Canonical: item.Target},
		}
	}
	return whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: reports}, nil
}

func (e *closablePolicyEngine) Close() error {
	e.closed.Add(1)
	return nil
}

func TestServerPerRunNetworkPolicy(t *testing.T) {
	defaultEngine := &closablePolicyEngine{}
	var factoryCalls atomic.Int32
	created := map[whodis.NetworkPolicy]*closablePolicyEngine{}
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":"default-1","method":"run","params":{"targets":["a.test"],"operation":"registration"}}`,
		`{"jsonrpc":"2.0","id":"zero-1","method":"run","params":{"targets":["b.test"],"operation":"registration","network_policy":{}}}`,
		`{"jsonrpc":"2.0","id":"priv-1","method":"run","params":{"targets":["c.test"],"operation":"registration","network_policy":{"allow_private":true}}}`,
		`{"jsonrpc":"2.0","id":"priv-2","method":"run","params":{"targets":["d.test"],"operation":"registration","network_policy":{"allow_private":true}}}`,
		`{"jsonrpc":"2.0","id":"http-1","method":"run","params":{"targets":["e.test"],"operation":"registration","network_policy":{"allow_insecure_http":true}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	server := NewServerWithEngine("test", defaultEngine, strings.NewReader(input), &out, nil)
	server.engineFactory = func(policy whodis.NetworkPolicy) engineRunner {
		factoryCalls.Add(1)
		engine := &closablePolicyEngine{policy: policy}
		created[policy] = engine
		return engine
	}
	if err := server.Serve(); err != nil {
		t.Fatalf("Serve() error = %v", err)
	}

	if defaultEngine.calls.Load() != 2 {
		t.Fatalf("default engine calls = %d, want 2", defaultEngine.calls.Load())
	}
	if defaultEngine.closed.Load() != 0 {
		t.Fatalf("injected default engine should not be closed by Server, closed=%d", defaultEngine.closed.Load())
	}
	if factoryCalls.Load() != 2 {
		t.Fatalf("factory calls = %d, want 2 (cached per policy)", factoryCalls.Load())
	}
	privPolicy := whodis.NetworkPolicy{AllowPrivate: true}
	httpPolicy := whodis.NetworkPolicy{AllowInsecureHTTP: true}
	if created[privPolicy] == nil || created[privPolicy].calls.Load() != 2 || created[privPolicy].closed.Load() != 1 {
		t.Fatalf("private policy engine state = %+v", created[privPolicy])
	}
	if created[httpPolicy] == nil || created[httpPolicy].calls.Load() != 1 || created[httpPolicy].closed.Load() != 1 {
		t.Fatalf("http policy engine state = %+v", created[httpPolicy])
	}

	// Server without a factory rejects non-default NetworkPolicy explicitly.
	var noFactoryOut bytes.Buffer
	noFactory := NewServerWithEngine("test", defaultEngine,
		strings.NewReader(`{"jsonrpc":"2.0","id":"nf-1","method":"run","params":{"targets":["a.test"],"operation":"registration","network_policy":{"allow_private":true}}}`+"\n"),
		&noFactoryOut, nil)
	if err := noFactory.Serve(); err != nil {
		t.Fatalf("Serve() without factory error = %v", err)
	}
	var errResp response
	if err := json.Unmarshal(noFactoryOut.Bytes(), &errResp); err != nil || errResp.Error == nil || errResp.Error.Code != -32602 {
		t.Fatalf("expected -32602 without factory, got %s (%v)", noFactoryOut.String(), err)
	}
}

func invokeTestRPC(t *testing.T, server *Server, output *bytes.Buffer, id, method string, params any) (json.RawMessage, *rpcError) {
	t.Helper()
	output.Reset()
	payload, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	server.handle(request{JSONRPC: "2.0", ID: json.RawMessage(`"` + id + `"`), Method: method, Params: payload})
	server.group.Wait()
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
	}
	if err := json.Unmarshal(output.Bytes(), &envelope); err != nil {
		t.Fatalf("decode %s response %s: %v", method, output.String(), err)
	}
	return envelope.Result, envelope.Error
}

func TestHelloProtocolNegotiation(t *testing.T) {
	for _, tc := range []struct {
		params  string
		version int
		code    int
	}{
		{"", 6, 0}, {`{}`, 6, 0}, {`{"protocol_version":0}`, 0, -32602}, {`{"protocol_version":5}`, 5, 0}, {`{"protocol_version":6}`, 6, 0},
		{`{"protocol_version":99}`, 6, 0}, {`{"protocol_version":4}`, 0, -32602},
	} {
		var output bytes.Buffer
		server := NewServerWithEngine("test", fakeEngine{}, nil, &output, nil)
		server.handle(request{JSONRPC: "2.0", ID: json.RawMessage(`"hello"`), Method: "hello", Params: json.RawMessage(tc.params)})
		var envelope struct {
			Result helloResult `json:"result"`
			Error  *rpcError   `json:"error"`
		}
		if err := json.Unmarshal(output.Bytes(), &envelope); err != nil {
			t.Fatal(err)
		}
		code := 0
		if envelope.Error != nil {
			code = envelope.Error.Code
		}
		if code != tc.code || (tc.code == 0 && envelope.Result.ProtocolVersion != tc.version) {
			t.Fatalf("hello %s = version %d, error %+v", tc.params, envelope.Result.ProtocolVersion, envelope.Error)
		}
		if tc.code == 0 {
			for _, capability := range []string{"schema_v6", "streaming_items", "snapshots", "diff", "check", "cloud_ranges", "enrich_rpki", "enrich_ct", "privacy_export"} {
				if !containsString(envelope.Result.Capabilities, capability) {
					t.Fatalf("missing capability %s in %#v", capability, envelope.Result.Capabilities)
				}
			}
		}
	}
}

func TestServerProtocolV5Run(t *testing.T) {
	var output bytes.Buffer
	server := NewServerWithEngine("test", streamingFakeEngine{}, nil, &output, nil)
	_, rpcErr := invokeTestRPC(t, server, &output, "hello", "hello", helloParams{ProtocolVersion: 5})
	if rpcErr != nil {
		t.Fatal(rpcErr)
	}
	output.Reset()
	server.handleLine([]byte(`{"jsonrpc":"2.0","id":3,"method":"run","params":{"targets":["example.com"],"operation":"inspect"}}`))
	server.group.Wait()
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"method":"progress"`) || !strings.Contains(lines[0], `"index":0`) || !strings.Contains(lines[1], `"token":`) {
		t.Fatalf("unexpected v5 frames: %s", output.String())
	}
}

type streamingFakeEngine struct{}

func (streamingFakeEngine) RunBatch(ctx context.Context, batch whodis.BatchRequest) (whodis.BatchReport, error) {
	return fakeEngine{}.RunBatch(ctx, batch)
}

func (streamingFakeEngine) RunStream(_ context.Context, requests <-chan whodis.Request, _ whodis.StreamOptions, emit func(whodis.StreamItem) error) error {
	for request := range requests {
		index := streamRequestIndex(request.ID)
		subject, err := whodis.ParseSubject(request.Target, request.Operation)
		if err != nil {
			subject = whodis.Subject{Original: request.Target, Canonical: request.Target}
		}
		if err := emit(whodis.StreamItem{Index: index, Report: whodis.Report{SchemaVersion: whodis.ReportSchemaVersion, RequestID: request.ID, Operation: request.Operation, Subject: subject}}); err != nil {
			return err
		}
	}
	return nil
}

func streamRequestIndex(id string) int {
	position := strings.LastIndexByte(id, '-')
	if position < 0 {
		return 0
	}
	index, err := strconv.Atoi(id[position+1:])
	if err != nil {
		return 0
	}
	return index
}

func TestStreamingItemNotificationsAndProgressIndexZero(t *testing.T) {
	var output bytes.Buffer
	server := NewServerWithEngine("test", streamingFakeEngine{}, strings.NewReader(""), &output, nil)
	params, err := json.Marshal(runParams{Targets: []string{"first.test", "second.test"}, Operation: whodis.OperationRegistration})
	if err != nil {
		t.Fatal(err)
	}
	server.handle(request{JSONRPC: "2.0", ID: json.RawMessage(`"stream-run"`), Method: "run", Params: params})
	server.group.Wait()
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("stream output lines = %d, want progress/item pairs and final response:\n%s", len(lines), output.String())
	}
	var progress struct {
		Method string         `json:"method"`
		Params map[string]any `json:"params"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &progress); err != nil {
		t.Fatal(err)
	}
	index, exists := progress.Params["index"]
	if progress.Method != "progress" || !exists || index != float64(0) {
		t.Fatalf("first progress notification = %#v", progress)
	}
	var item struct {
		Method string `json:"method"`
		Params struct {
			Index     int        `json:"index"`
			Completed int        `json:"completed"`
			Total     int        `json:"total"`
			Item      reportItem `json:"item"`
		} `json:"params"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &item); err != nil {
		t.Fatal(err)
	}
	if item.Method != "item" || item.Params.Index != 0 || item.Params.Completed != 1 || item.Params.Total != 2 || item.Params.Item.Input != "first.test" {
		t.Fatalf("first item notification = %+v", item)
	}
	var final struct {
		Result runResult `json:"result"`
		Error  *rpcError `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[4]), &final); err != nil {
		t.Fatal(err)
	}
	if final.Error != nil || len(final.Result.Items) != 2 {
		t.Fatalf("final stream response = %+v", final)
	}
}

func TestValidateRunParamsAcceptsNewEnrichmentsAndCloudRanges(t *testing.T) {
	valid := runParams{Targets: []string{"example.test"}, Operation: whodis.OperationInvestigate, Investigation: whodis.InvestigationOptions{
		Enrichments: []string{"RPKI", "ct", "otx"}, CloudRanges: true, CloudRangesAutoRefresh: true, CloudRangeProviders: []string{"aws"},
	}}
	if err := validateRunParams(valid); err != nil {
		t.Fatalf("valid v6 investigation rejected: %v", err)
	}
	for _, params := range []runParams{
		{Targets: []string{"example.test"}, Operation: whodis.OperationInvestigate, Investigation: whodis.InvestigationOptions{Enrichments: []string{"bad"}}},
		{Targets: []string{"example.test"}, Operation: whodis.OperationRegistration, Investigation: whodis.InvestigationOptions{CloudRanges: true}},
	} {
		if err := validateRunParams(params); err == nil {
			t.Fatalf("invalid v6 investigation accepted: %#v", params)
		}
	}
}

func TestInvestigationCloudRangesAreOptIn(t *testing.T) {
	var got whodis.InvestigationOptions
	engine := engineFunc(func(ctx context.Context, b whodis.BatchRequest) (whodis.BatchReport, error) {
		got = b.Requests[0].Investigation
		return fakeEngine{}.RunBatch(ctx, b)
	})
	server := NewServerWithEngine("test", engine, nil, io.Discard, nil)
	store := whodis.NewCloudRangeStore(t.TempDir())
	server.SetCloudRangeStore(store)
	server.handleLine([]byte(`{"jsonrpc":"2.0","id":1,"method":"run","params":{"targets":["example.com"],"operation":"investigate","investigation":{"cloud_ranges":true,"cloud_ranges_auto_refresh":true,"cloud_range_providers":["aws"],"enrichments":["ct","rpki"]}}}`))
	server.group.Wait()
	if got.CloudRangeStore != store || !got.CloudRanges || !got.CloudRangesAutoRefresh || strings.Join(got.CloudRangeProviders, ",") != "aws" || strings.Join(got.Enrichments, ",") != "ct,rpki" {
		t.Fatal("investigation options were lost")
	}
	server.handleLine([]byte(`{"jsonrpc":"2.0","id":2,"method":"run","params":{"targets":["example.com"],"operation":"investigate"}}`))
	server.group.Wait()
	if got.CloudRangeStore != nil || got.CloudRanges || got.CloudRangesAutoRefresh {
		t.Fatal("a previous opt-in enabled cloud lookups on a later request")
	}
}

func guiSnapshotFixture(t *testing.T, target, registrar string) (whodis.Request, whodis.Report) {
	t.Helper()
	subject, err := whodis.ParseSubject(target, whodis.OperationInspect)
	if err != nil {
		t.Fatal(err)
	}
	request := whodis.Request{Operation: whodis.OperationInspect, Target: target}
	report := whodis.Report{
		SchemaVersion: whodis.ReportSchemaVersion,
		Operation:     whodis.OperationInspect,
		Subject:       subject,
		ObservedAt:    time.Now().UTC(),
		Registration: &whodis.RegistrationResult{Object: whodis.Object{
			Registrar: registrar,
			Status:    []string{"client transfer prohibited"},
			Events:    []whodis.Event{{Action: "expiration", Date: time.Now().UTC().Add(90 * 24 * time.Hour).Format(time.RFC3339)}},
		}},
		DNS: &whodis.DNSOperationResult{Inventory: &whodis.DNSResult{Records: []whodis.DNSRecord{{Name: subject.Canonical, Type: "NS", Value: "ns1.example.net."}}}},
	}
	return request, report
}

func storeGUISnapshotResult(t *testing.T, server *Server, registrar string) string {
	t.Helper()
	request, report := guiSnapshotFixture(t, "example.com", registrar)
	batch := whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{report}}
	token, err := server.storeReportResult(batch, []string{"example.com"}, []whodis.Request{request})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func decodeRPCResult[T any](t *testing.T, payload json.RawMessage) T {
	t.Helper()
	var result T
	if err := json.Unmarshal(payload, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestSnapshotLifecycleRPCs(t *testing.T) {
	var output bytes.Buffer
	server := NewServerWithEngine("test", streamingFakeEngine{}, nil, &output, nil)
	server.SetSnapshotDir(t.TempDir())
	server.handleLine([]byte(`{"jsonrpc":"2.0","id":"run","method":"run","params":{"targets":["example.com"],"operation":"inspect","timeout_ms":7500}}`))
	server.group.Wait()
	run := decodeRPCResult[struct {
		Result runResult `json:"result"`
	}](t, json.RawMessage(lastOutputLine(t, output.String())))
	token := run.Result.Token

	savedRaw, rpcErr := invokeTestRPC(t, server, &output, "save", "snapshot.save", snapshotSaveParams{Token: token, Label: "baseline"})
	if rpcErr != nil {
		t.Fatalf("snapshot.save error = %+v", rpcErr)
	}
	saved := decodeRPCResult[snapshotWriteResult](t, savedRaw)
	if saved.ID == "" || saved.Path == "" || saved.Metadata.Label != "baseline" || len(saved.Metadata.Targets) != 1 {
		t.Fatalf("snapshot.save result = %+v", saved)
	}

	listedRaw, rpcErr := invokeTestRPC(t, server, &output, "list", "snapshot.list", struct{}{})
	if rpcErr != nil {
		t.Fatalf("snapshot.list error = %+v", rpcErr)
	}
	listed := decodeRPCResult[struct {
		Snapshots []audit.Metadata `json:"snapshots"`
	}](t, listedRaw)
	if len(listed.Snapshots) != 1 || listed.Snapshots[0].ID != saved.ID {
		t.Fatalf("snapshot.list = %+v", listed)
	}

	shownRaw, rpcErr := invokeTestRPC(t, server, &output, "show", "snapshot.show", snapshotReferenceParams{Reference: "baseline"})
	if rpcErr != nil {
		t.Fatalf("snapshot.show error = %+v", rpcErr)
	}
	shown := decodeRPCResult[audit.Snapshot](t, shownRaw)
	if shown.ID != saved.ID || len(shown.Requests) != 1 || shown.Requests[0].Timeout != "7.5s" || len(shown.Batch.Reports) != 1 {
		t.Fatalf("snapshot.show = %+v", shown)
	}

	exportedRaw, rpcErr := invokeTestRPC(t, server, &output, "export", "snapshot.export", snapshotReferenceParams{Reference: saved.ID})
	if rpcErr != nil {
		t.Fatalf("snapshot.export error = %+v", rpcErr)
	}
	exported := decodeRPCResult[snapshotExportResult](t, exportedRaw)
	if exported.ID != saved.ID || exported.Filename != saved.ID+".whodis.json" || !strings.Contains(exported.Content, "baseline") {
		t.Fatalf("snapshot.export = %+v", exported)
	}

	removedRaw, rpcErr := invokeTestRPC(t, server, &output, "remove", "snapshot.remove", snapshotReferenceParams{Reference: saved.ID})
	if rpcErr != nil || !decodeRPCResult[map[string]bool](t, removedRaw)["removed"] {
		t.Fatalf("snapshot.remove = (%s, %+v)", removedRaw, rpcErr)
	}
	importedRaw, rpcErr := invokeTestRPC(t, server, &output, "import", "snapshot.import", snapshotImportParams{Content: exported.Content, Label: "imported"})
	if rpcErr != nil {
		t.Fatalf("snapshot.import error = %+v", rpcErr)
	}
	imported := decodeRPCResult[snapshotWriteResult](t, importedRaw)
	if imported.ID != saved.ID || imported.Metadata.Label != "imported" {
		t.Fatalf("snapshot.import = %+v", imported)
	}

	unsafe := shown
	unsafe.Requests[0].DNS.Globalping = true
	unsafeJSON, err := json.Marshal(unsafe)
	if err != nil {
		t.Fatal(err)
	}
	server.SetSnapshotDir(t.TempDir())
	_, rpcErr = invokeTestRPC(t, server, &output, "unsafe", "snapshot.import", snapshotImportParams{Content: string(unsafeJSON)})
	if rpcErr == nil || rpcErr.Code != -32602 {
		t.Fatalf("unsafe replay imported, error %+v", rpcErr)
	}
	_, rpcErr = invokeTestRPC(t, server, &output, "path", "snapshot.import", snapshotImportParams{Path: imported.Path})
	if rpcErr != nil {
		t.Fatalf("snapshot path import failed: %+v", rpcErr)
	}

	_, rpcErr = invokeTestRPC(t, server, &output, "bad-import", "snapshot.import", snapshotImportParams{Content: `{"snapshot_schema_version":99}`})
	if rpcErr == nil || rpcErr.Code != -32602 {
		t.Fatalf("invalid snapshot import accepted, error %+v", rpcErr)
	}
}

func putTestSnapshot(t *testing.T, store *audit.FileStore, label, registrar, hexSuffix string) audit.Snapshot {
	t.Helper()
	request, report := guiSnapshotFixture(t, "example.com", registrar)
	snapshot, err := audit.NewSnapshot([]whodis.Request{request}, whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{report}}, audit.GeneratorInfo{Name: "test"}, label)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.ID = snapshot.ID[:len(snapshot.ID)-8] + hexSuffix
	if _, err := store.Put(snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

type snapshotReplayEngine struct {
	registrar string
	t         *testing.T
}

func (engine snapshotReplayEngine) RunBatch(_ context.Context, batch whodis.BatchRequest) (whodis.BatchReport, error) {
	reports := make([]whodis.Report, len(batch.Requests))
	for index, request := range batch.Requests {
		_, report := guiSnapshotFixture(engine.t, request.Target, engine.registrar)
		report.Subject, _ = whodis.ParseSubject(request.Target, request.Operation)
		report.Operation = request.Operation
		report.RequestID = request.ID
		reports[index] = report
	}
	return whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: reports}, nil
}

func TestDiffRunSnapshotAndLiveRPCs(t *testing.T) {
	directory := t.TempDir()
	store, err := audit.NewFileStore(directory)
	if err != nil {
		t.Fatal(err)
	}
	putTestSnapshot(t, store, "before", "Before Registrar", "00000001")
	putTestSnapshot(t, store, "after", "After Registrar", "00000002")
	var output bytes.Buffer
	server := NewServerWithEngine("test", snapshotReplayEngine{registrar: "Live Registrar", t: t}, nil, &output, nil)
	server.SetSnapshotDir(directory)

	diffRaw, rpcErr := invokeTestRPC(t, server, &output, "diff", "diff.run", diffRunParams{Before: "before", After: "after", IncludeTTL: true})
	if rpcErr != nil {
		t.Fatalf("diff.run error = %+v", rpcErr)
	}
	changes := decodeRPCResult[audit.ChangeSet](t, diffRaw)
	if len(changes.Changes) == 0 || changes.Before.Label != "before" || changes.After.Label != "after" {
		t.Fatalf("snapshot diff = %+v", changes)
	}

	liveRaw, rpcErr := invokeTestRPC(t, server, &output, "live-diff", "diff.run", diffRunParams{Before: "before", Live: true})
	if rpcErr != nil {
		t.Fatalf("live diff.run error = %+v", rpcErr)
	}
	live := decodeRPCResult[audit.ChangeSet](t, liveRaw)
	if len(live.Changes) == 0 || live.Before.Label != "before" {
		t.Fatalf("live diff = %+v", live)
	}
}

func TestCheckRunTokenScrutinyPolicyAndBaseline(t *testing.T) {
	directory := t.TempDir()
	store, err := audit.NewFileStore(directory)
	if err != nil {
		t.Fatal(err)
	}
	putTestSnapshot(t, store, "baseline", "Registrar One", "00000003")
	var output bytes.Buffer
	server := NewServerWithEngine("test", fakeEngine{}, nil, &output, nil)
	server.SetSnapshotDir(directory)
	token := storeGUISnapshotResult(t, server, "Registrar One")
	policy := `policy_schema_version: 1
name: gui
rules:
  - id: transfer-lock
    type: required_status
    severity: warning
    config:
      value: client transfer prohibited
`
	result, rpcErr := invokeTestRPC(t, server, &output, "check", "check.run", checkRunParams{Token: token, Against: "baseline", Scrutiny: audit.ScrutinyStrict, PolicyYAML: policy})
	if rpcErr != nil {
		t.Fatalf("check.run error = %+v", rpcErr)
	}
	check := decodeRPCResult[audit.CheckReport](t, result)
	if check.Scrutiny != audit.ScrutinyStrict || check.Changes == nil {
		t.Fatalf("check.run report = %+v", check)
	}
	foundCustom := false
	for _, rule := range check.Results {
		if rule.RuleID == "transfer-lock" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatalf("custom policy rule missing from %+v", check.Results)
	}
	result, rpcErr = invokeTestRPC(t, server, &output, "saved-check", "check.run", checkRunParams{Snapshot: "baseline"})
	if rpcErr != nil || len(decodeRPCResult[audit.CheckReport](t, result).Subjects) != 1 {
		t.Fatalf("snapshot check failed: %s, %+v", result, rpcErr)
	}
}

const testAWSFeed = `{"prefixes":[{"ip_prefix":"93.184.216.0/24","service":"Hosting","region":"west"}]}`

func TestDataStatusRefreshAndImportRPCs(t *testing.T) {
	feed := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, testAWSFeed)
	}))
	defer feed.Close()
	store := whodis.NewCloudRangeStore(t.TempDir())
	var output bytes.Buffer
	server := NewServerWithEngine("test", fakeEngine{}, nil, &output, nil)
	server.SetCloudRangeStore(store)
	server.cloudRangeHTTPClient = feed.Client()

	statusRaw, rpcErr := invokeTestRPC(t, server, &output, "data-status", "data.status", struct{}{})
	if rpcErr != nil {
		t.Fatalf("data.status error = %+v", rpcErr)
	}
	status := decodeRPCResult[dataStatusResult](t, statusRaw)
	if !containsString(status.AvailableFeeds, "aws") {
		t.Fatalf("available feeds = %#v", status.AvailableFeeds)
	}

	policy := whodis.NetworkPolicy{AllowPrivate: true, AllowInsecureHTTP: true}
	refreshRaw, rpcErr := invokeTestRPC(t, server, &output, "data-refresh", "data.refresh", dataRefreshParams{
		Providers: []string{"aws"}, Endpoints: map[string]string{"aws": feed.URL}, NetworkPolicy: &policy, TimeoutMS: 5000,
	})
	if rpcErr != nil {
		t.Fatalf("data.refresh error = %+v", rpcErr)
	}
	refreshed := decodeRPCResult[dataRefreshResult](t, refreshRaw)
	if len(refreshed.Providers) == 0 || refreshed.Warnings == nil || len(refreshed.Warnings) != 0 {
		t.Fatalf("data.refresh providers = %+v", refreshed)
	}

	path := filepath.Join(t.TempDir(), "aws.json")
	if err := os.WriteFile(path, []byte(testAWSFeed), 0o600); err != nil {
		t.Fatal(err)
	}
	importedRaw, rpcErr := invokeTestRPC(t, server, &output, "data-import", "data.import", dataImportParams{Path: path, Provider: "aws"})
	if rpcErr != nil {
		t.Fatalf("data.import error = %+v", rpcErr)
	}
	imported := decodeRPCResult[struct {
		Providers []whodis.CloudRangeStatus `json:"providers"`
	}](t, importedRaw)
	if len(imported.Providers) == 0 {
		t.Fatalf("data.import providers = %+v", imported)
	}
}

func TestDataRefreshCancellation(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	feed := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		close(started)
		select {
		case <-release:
		case <-request.Context().Done():
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, testAWSFeed)
	}))
	defer feed.Close()
	defer close(release)
	var output bytes.Buffer
	server := NewServerWithEngine("test", fakeEngine{}, nil, &output, nil)
	server.SetCloudRangeStore(whodis.NewCloudRangeStore(t.TempDir()))
	server.cloudRangeHTTPClient = feed.Client()
	policy := whodis.NetworkPolicy{AllowPrivate: true, AllowInsecureHTTP: true}
	payload, err := json.Marshal(dataRefreshParams{Providers: []string{"aws"}, Endpoints: map[string]string{"aws": feed.URL}, NetworkPolicy: &policy, TimeoutMS: 30000})
	if err != nil {
		t.Fatal(err)
	}
	server.handle(request{JSONRPC: "2.0", ID: json.RawMessage(`"refresh-cancel"`), Method: "data.refresh", Params: payload})
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("refresh did not reach local test feed")
	}
	if !server.cancel(runKey(json.RawMessage(`"refresh-cancel"`))) {
		t.Fatal("refresh request was not registered for cancellation")
	}
	server.group.Wait()
	var envelope response
	if err := json.Unmarshal(output.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Error == nil {
		t.Fatalf("canceled refresh unexpectedly succeeded: %s", output.String())
	}
}
