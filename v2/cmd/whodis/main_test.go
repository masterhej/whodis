package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Alex9001/whodis/v2"
)

func TestParseArgsDetails(t *testing.T) {
	for _, format := range []string{"dashboard", "tree", "geekboys", "plain", "json", "yaml", "markdown", "raw"} {
		t.Run(format, func(t *testing.T) {
			options, err := parseArgs([]string{"example.com", "--" + format, "--details"})
			if err != nil {
				t.Fatalf("parseArgs() error = %v", err)
			}
			if !options.details || !options.formatSet || options.format != format {
				t.Fatalf("parseArgs() = %+v, want details and %s shortcut", options, format)
			}
			runtime := cliRuntime{
				getenv:        func(string) string { return "" },
				userConfigDir: func() (string, error) { return t.TempDir(), nil },
				isTerminal:    func(io.Writer) bool { return false },
			}
			if _, err := chooseFormat(options, &bytes.Buffer{}, runtime); err != nil {
				t.Fatalf("chooseFormat() error = %v", err)
			}
		})
	}
}

func TestParseArgsNoDetailsAndColorTracking(t *testing.T) {
	options, err := parseArgs([]string{"example.com", "--summary", "--color", "never"})
	if err != nil {
		t.Fatalf("parseArgs() error = %v", err)
	}
	if !options.detailsSet || options.details {
		t.Fatalf("details options = (set=%v, value=%v), want explicit summary", options.detailsSet, options.details)
	}
	if !options.colorSet || options.color != "never" {
		t.Fatalf("color options = (set=%v, value=%q), want explicit never", options.colorSet, options.color)
	}
}

func TestParseArgsDNSOptions(t *testing.T) {
	options, err := parseArgs([]string{"example.com"})
	if err != nil {
		t.Fatalf("parseArgs() error = %v", err)
	}
	if options.task != taskLookup || taskDNSMode(options.task) != whodis.DNSOff {
		t.Fatalf("default task = %q, want registration-only lookup", options.task)
	}

	for _, args := range [][]string{{"scan", "example.com"}, {"rdap", "scan", "example.com"}} {
		options, err = parseArgs(args)
		if err != nil || options.target != "example.com" || options.task != taskScan || taskDNSMode(options.task) != whodis.DNSScan {
			t.Fatalf("parseArgs(%q) = (%+v, %v), want target and scan mode", args, options, err)
		}
	}

	options, err = parseArgs([]string{"scan", "example.com", "--resolver", "1.1.1.1:5353"})
	if err != nil || options.task != taskScan || options.dnsResolver != "1.1.1.1:5353" {
		t.Fatalf("resolver DNS options = (%q, %q, %v), want scan and resolver", options.task, options.dnsResolver, err)
	}

	options, err = parseArgs([]string{"axfr", "example.com"})
	if err != nil || options.task != taskAXFR || taskDNSMode(options.task) != whodis.DNSAXFR {
		t.Fatalf("axfr command = (%q, %v), want axfr and no error", options.task, err)
	}

	for _, args := range [][]string{
		{"example.com", "--resolver", "1.1.1.1"},
		{"--dns", "example.com"},
		{"example.com", "--axfr"},
	} {
		if _, err := parseArgs(args); err == nil {
			t.Fatalf("parseArgs(%q) succeeded, want an error", args)
		}
	}
}

func TestParseArgsStructuredDNSAndDiagnose(t *testing.T) {
	options, err := parseArgs([]string{"dns", "query", "example.com", "A", "TYPE65", "--class", "IN", "--resolver", "udp://1.1.1.1", "--resolver", "https://dns.example/dns-query", "--strategy", "consensus", "--dnssec", "--nsid"})
	if err != nil {
		t.Fatal(err)
	}
	if options.task != taskDNSQuery || options.target != "example.com" || strings.Join(options.recordTypes, ",") != "A,TYPE65" || len(options.dnsResolvers) != 2 || options.resolverStrategy != whodis.ResolverConsensus || !options.edns.DNSSEC || !options.edns.NSID {
		t.Fatalf("DNS query options = %#v", options)
	}

	options, err = parseArgs([]string{"dns", "transfer", "example.com", "--ixfr", "--serial", "42", "--tls", "--tsig-name", "key.example", "--tsig-secret", "c2VjcmV0"})
	if err != nil {
		t.Fatal(err)
	}
	if options.task != taskDNSTransfer || options.transfer.Type != "IXFR" || options.transfer.Serial != 42 || !options.transfer.TLS {
		t.Fatalf("DNS transfer options = %#v", options)
	}

	options, err = parseArgs([]string{"diagnose", "example.com", "example.net", "--trace", "--remote"})
	if err != nil || options.task != taskDiagnose || len(options.targets) != 2 || !options.trace || !options.remote {
		t.Fatalf("diagnose options = (%#v, %v)", options, err)
	}

	options, err = parseArgs([]string{"diagnose", "example.com", "--remote", "--from", "US", "--limit", "2"})
	if err != nil || !options.remote || len(options.globalpingFrom) != 1 || options.globalpingLimit != 2 {
		t.Fatalf("remote diagnose options = (%#v, %v)", options, err)
	}
	if _, err = parseArgs([]string{"dns", "query", "example.com", "A", "--trace"}); err == nil {
		t.Fatal("dns query accepted diagnose-only --trace")
	}
}

func TestParseArgsInvestigateAndExplicitEnrichment(t *testing.T) {
	options, err := parseArgs([]string{"investigate", "example.com", "example.net", "--enrich", "otx", "--related-limit", "40", "--research-links", "otx,virustotal", "--investigation-link", "https://intel.example/{type}/{value}", "--otx-endpoint", "https://otx.example/api/v1"})
	if err != nil {
		t.Fatal(err)
	}
	if options.task != taskInvestigate || len(options.targets) != 2 || options.timeout != 30*time.Second || options.relatedLimit != 40 || strings.Join(options.enrichments, ",") != "otx" || strings.Join(options.linkProviders, ",") != "otx,virustotal" || options.otxEndpoint != "https://otx.example/api/v1" {
		t.Fatalf("investigate options = %#v", options)
	}
	for _, args := range [][]string{
		{"example.com", "--enrich", "otx"},
		{"investigate", "example.com", "--enrich", "unknown"},
		{"investigate", "example.com", "--research-links", "all,otx"},
		{"example.com", "--research-links", "core"},
		{"investigate", "example.com", "--enrich", "otx", "--save"},
		{"investigate", "example.com", "--investigation-link", "http://unsafe.example/{type}/{value}"},
		{"investigate", "example.com", "--otx-endpoint", "http://unsafe.example/api"},
	} {
		if _, err := parseArgs(args); err == nil {
			t.Fatalf("parseArgs(%q) succeeded, want an error", args)
		}
	}
	explicit, err := parseArgs([]string{"investigate", "example.com", "--timeout", "5s"})
	if err != nil || explicit.timeout != 5*time.Second {
		t.Fatalf("explicit investigation timeout = (%s, %v)", explicit.timeout, err)
	}
}

func TestRejectsOperationSpecificOptionsOnUnrelatedCommands(t *testing.T) {
	tests := [][]string{
		{"dns", "query", "example.com", "A", "--ixfr"},
		{"dns", "trace", "example.com", "A", "--globalping"},
		{"dns", "transfer", "example.com", "--tsig-algorithm", "hmac-sha256"},
	}
	for _, args := range tests {
		if _, err := parseArgs(args); err == nil {
			t.Fatalf("parseArgs(%q) succeeded, want an operation-specific option error", args)
		}
	}
}

func TestParseNoDNSSECOverride(t *testing.T) {
	options, err := parseArgs([]string{"dns", "query", "example.com", "A", "--no-dnssec"})
	if err != nil {
		t.Fatal(err)
	}
	if !options.dnssecSet || options.edns.DNSSEC {
		t.Fatalf("DNSSEC override = %#v", options)
	}
}

func TestParseExplicitCSVAndNDJSONFormats(t *testing.T) {
	for _, format := range []string{"csv", "ndjson"} {
		options, err := parseArgs([]string{"example.com", "--format", format})
		if err != nil || !options.formatSet || options.format != format {
			t.Fatalf("--format %s = (%+v, %v)", format, options, err)
		}
	}
}

func TestUsageIncludesDetailsAndDNS(t *testing.T) {
	var output bytes.Buffer
	printUsage(&output)
	for _, value := range []string{"inspect", "investigate", "--enrich otx", "dns transfer", "expires", "get <fields>", "--details", "--summary", "--resolver", "whodis config", "snapshot", "--format"} {
		if !strings.Contains(output.String(), value) {
			t.Fatalf("printUsage() output does not document %q:\n%s", value, output.String())
		}
	}
}

func TestResolveVersion(t *testing.T) {
	tests := []struct {
		name        string
		injected    string
		buildInfo   *debug.BuildInfo
		buildInfoOK bool
		want        string
	}{
		{
			name:        "injected release wins",
			injected:    "0.1.0",
			buildInfo:   &debug.BuildInfo{Main: debug.Module{Version: "v0.2.0"}},
			buildInfoOK: true,
			want:        "0.1.0",
		},
		{
			name:        "tagged go install uses module version",
			injected:    "dev",
			buildInfo:   &debug.BuildInfo{Main: debug.Module{Version: "v0.1.0"}},
			buildInfoOK: true,
			want:        "0.1.0",
		},
		{
			name:        "empty injected version uses module version",
			injected:    "",
			buildInfo:   &debug.BuildInfo{Main: debug.Module{Version: "v0.1.0"}},
			buildInfoOK: true,
			want:        "0.1.0",
		},
		{
			name:        "local build is development version",
			injected:    "dev",
			buildInfo:   &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}},
			buildInfoOK: true,
			want:        "dev",
		},
		{
			name:        "missing build information is development version",
			injected:    "dev",
			buildInfo:   nil,
			buildInfoOK: false,
			want:        "dev",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := resolveVersion(test.injected, test.buildInfo, test.buildInfoOK); got != test.want {
				t.Fatalf("resolveVersion() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestRunVersionUsesInjectedVersion(t *testing.T) {
	previousVersion := version
	version = "0.1.0"
	t.Cleanup(func() { version = previousVersion })

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	if exitCode := run([]string{"--version"}, &stdout, &stderr); exitCode != 0 {
		t.Fatalf("run() exit code = %d, want 0; stderr = %q", exitCode, stderr.String())
	}
	if got, want := stdout.String(), "whodis 0.1.0\n"; got != want {
		t.Fatalf("run() stdout = %q, want %q", got, want)
	}
	if stderr.Len() != 0 {
		t.Fatalf("run() stderr = %q, want empty output", stderr.String())
	}
}

func TestGeneratedShellCompletions(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"completion", shell}, &stdout, &stderr); code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), "diagnose") || !strings.Contains(stdout.String(), "resolver") || !strings.Contains(stdout.String(), "allow-snapshot-endpoints") {
			t.Fatalf("completion %s = (code %d, stdout %q, stderr %q)", shell, code, stdout.String(), stderr.String())
		}
	}
}

func TestFishCompletionUsesShortFlagSyntax(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"completion", "fish"}, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("fish completion = (%d, %q)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "complete -c whodis -s F\n") {
		t.Fatalf("fish completion lacks short -F entry:\n%s", stdout.String())
	}
	if strings.Contains(stdout.String(), "-l -F") {
		t.Fatalf("fish completion renders -F as a long option:\n%s", stdout.String())
	}
}

func TestParseArgsBatchSelectors(t *testing.T) {
	options, err := parseArgs([]string{"get", "expiration,registrar", "google.com", "yahoo.com", "--jobs", "6"})
	if err != nil {
		t.Fatalf("parseArgs() error = %v", err)
	}
	if got, want := strings.Join(options.targets, ","), "google.com,yahoo.com"; got != want {
		t.Fatalf("targets = %q, want %q", got, want)
	}
	if options.jobs != 6 || len(options.fields) != 2 || options.fields[0] != whodis.FieldExpiration || options.fields[1] != whodis.FieldRegistrar {
		t.Fatalf("batch options = %#v", options)
	}
}

func TestParseArgsProtocolTaskGrammar(t *testing.T) {
	tests := []struct {
		args     []string
		protocol whodis.Protocol
		task     cliTask
		server   string
		fields   []whodis.ProjectionField
	}{
		{args: []string{"whois", "scan", "example.com"}, protocol: whodis.ProtocolWHOIS, task: taskScan},
		{args: []string{"rdap", "expires", "google.com"}, protocol: whodis.ProtocolRDAP, task: taskExpires, fields: []whodis.ProjectionField{whodis.FieldExpiration}},
		{args: []string{"rwhois", "get", "status", "192.0.2.1", "--server", "rwhois.example.net"}, protocol: whodis.ProtocolRWHOIS, task: taskGet, server: "rwhois.example.net", fields: []whodis.ProjectionField{whodis.FieldStatus}},
	}
	for _, test := range tests {
		options, err := parseArgs(test.args)
		if err != nil {
			t.Fatalf("parseArgs(%q) error = %v", test.args, err)
		}
		if options.protocol != test.protocol || options.task != test.task || options.server != test.server || strings.Join(projectionNames(options.fields), ",") != strings.Join(projectionNames(test.fields), ",") {
			t.Fatalf("parseArgs(%q) = %+v, want protocol/task/server/fields %q/%q/%q/%q", test.args, options, test.protocol, test.task, test.server, test.fields)
		}
	}
}

func TestParseArgsRejectsLegacyFlagsWithoutHints(t *testing.T) {
	for _, arg := range []string{"--dns", "--axfr", "--expiration", "--protocol", "--fallback", "--refresh-bootstrap", "--no-details"} {
		_, err := parseArgs([]string{"example.com", arg})
		if err == nil || !strings.Contains(err.Error(), "unknown option "+arg) || strings.Contains(strings.ToLower(err.Error()), "instead") {
			t.Fatalf("parseArgs legacy %q error = %v, want generic unknown-option error", arg, err)
		}
	}
}

func TestParseArgsCommandConstraints(t *testing.T) {
	for _, args := range [][]string{
		{"rwhois", "example.com"},
		{"example.com", "--server", "whois.example.net"},
		{"whois", "example.com", "--server", "whois.example.net", "--strict"},
		{"whois", "example.com", "--refresh"},
		{"example.com", "--strict", "--try-both"},
		{"example.com", "--tree", "--json"},
		{"example.com", "--details", "--summary"},
	} {
		if _, err := parseArgs(args); err == nil {
			t.Fatalf("parseArgs(%q) succeeded, want error", args)
		}
	}
	if err := validateTaskTargets([]string{"8.8.8.8"}, taskScan); err == nil {
		t.Fatal("scan accepted an IP target, want a domain-only error")
	}
}

func TestParseArgsEscapesReservedTarget(t *testing.T) {
	options, err := parseArgs([]string{"whois", "--", "scan"})
	if err != nil || options.task != taskLookup || options.protocol != whodis.ProtocolWHOIS || len(options.targets) != 1 || options.targets[0] != "scan" {
		t.Fatalf("parseArgs escaped target = (%+v, %v), want WHOIS lookup for scan", options, err)
	}
}

func TestCommandHelp(t *testing.T) {
	for _, args := range [][]string{{"help", "scan"}, {"get", "--help"}, {"axfr", "--help"}} {
		var stdout, stderr bytes.Buffer
		if got := runWithRuntime(args, &stdout, &stderr, testRuntime(t.TempDir(), nil, false)); got != 0 || stdout.Len() == 0 || stderr.Len() != 0 {
			t.Fatalf("run(%q) = (%d, %q, %q), want command help", args, got, stdout.String(), stderr.String())
		}
	}
}

func TestAdvertisedCommandsAndOfflineGuidesHaveHelp(t *testing.T) {
	topics := []string{
		"registration", "inspect", "dns", "diagnose", "investigate", "pivot", "data", "explain", "check", "snapshot", "diff",
		"expires", "get", "config", "completion", "protocols", "formats", "advanced",
		"overview", "batch", "snapshots", "privacy", "troubleshooting",
	}
	for _, topic := range topics {
		var stdout, stderr bytes.Buffer
		if code := runWithRuntime([]string{"help", topic}, &stdout, &stderr, testRuntime(t.TempDir(), nil, false)); code != 0 || stdout.Len() == 0 || stderr.Len() != 0 {
			t.Fatalf("help %s = (%d, %q, %q)", topic, code, stdout.String(), stderr.String())
		}
	}
}

func TestAtomicOutputProtectsReplacesAndAbortsFiles(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "result.txt")
	if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openOutput(path, false, &bytes.Buffer{}); err == nil {
		t.Fatal("existing output was opened without --force")
	}
	written, commit, err := openOutput(path, true, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := written.Write([]byte("replacement")); err != nil || commit() != nil {
		t.Fatalf("write/commit = %v", err)
	}
	if payload, err := os.ReadFile(path); err != nil || string(payload) != "replacement" {
		t.Fatalf("replacement = %q, %v", payload, err)
	}
	aborted, _, err := openOutput(path, true, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aborted.Write([]byte("partial")); err != nil {
		t.Fatal(err)
	}
	abortOutput(aborted)
	if payload, err := os.ReadFile(path); err != nil || string(payload) != "replacement" {
		t.Fatalf("aborted output changed destination = %q, %v", payload, err)
	}
	matches, err := filepath.Glob(filepath.Join(directory, ".whodis-output-*.tmp"))
	if err != nil || len(matches) != 0 {
		t.Fatalf("temporary outputs = %#v, %v", matches, err)
	}
}

func TestAuditCommandHelp(t *testing.T) {
	tests := []struct {
		args []string
		want []string
	}{
		{args: []string{"snapshot", "list", "--help"}, want: []string{"snapshot list", "--json"}},
		{args: []string{"diff", "--help"}, want: []string{"--allow-snapshot-endpoints", "--markdown", "-o file"}},
		{args: []string{"check", "--help"}, want: []string{"--scrutiny", "--markdown", "-o file"}},
	}
	for _, test := range tests {
		var stdout, stderr bytes.Buffer
		if code := runWithRuntime(test.args, &stdout, &stderr, testRuntime(t.TempDir(), nil, false)); code != 0 || stderr.Len() != 0 {
			t.Fatalf("run(%q) = (%d, %q, %q), want command help", test.args, code, stdout.String(), stderr.String())
		}
		for _, value := range test.want {
			if !strings.Contains(stdout.String(), value) {
				t.Fatalf("run(%q) help does not include %q: %s", test.args, value, stdout.String())
			}
		}
	}
}

func projectionNames(fields []whodis.ProjectionField) []string {
	names := make([]string, len(fields))
	for index, field := range fields {
		names[index] = string(field)
	}
	return names
}

func TestResolveInputsReadsPipedTargets(t *testing.T) {
	runtime := cliRuntime{
		stdin:           strings.NewReader("# comment\ngoogle.com\n\nyahoo.com\n"),
		stdinIsTerminal: func() bool { return false },
	}
	inputs, err := resolveInputs(cliOptions{}, runtime)
	if err != nil {
		t.Fatalf("resolveInputs() error = %v", err)
	}
	if got, want := strings.Join(inputs, ","), "google.com,yahoo.com"; got != want {
		t.Fatalf("inputs = %q, want %q", got, want)
	}
}

type fakeRegistrationProvider struct {
	lookup func(ctx context.Context, subject whodis.Subject, options whodis.LookupOptions) (whodis.RegistrationResult, error)
}

func (provider fakeRegistrationProvider) Lookup(ctx context.Context, subject whodis.Subject, options whodis.LookupOptions) (whodis.RegistrationResult, error) {
	return provider.lookup(ctx, subject, options)
}

func fakeRegistrationResult(subject whodis.Subject, registrar string) whodis.RegistrationResult {
	kind := whodis.KindDomain
	switch subject.Kind {
	case whodis.SubjectIP, whodis.SubjectPrefix:
		kind = whodis.KindIP
	case whodis.SubjectASN:
		kind = whodis.KindASN
	}
	return whodis.RegistrationResult{
		Route: whodis.RouteDecision{
			Protocol:        whodis.ProtocolRDAP,
			Endpoint:        "https://rdap.example.test/" + subject.Canonical,
			DiscoverySource: "test",
			Reason:          "test",
		},
		Object: whodis.Object{
			Kind:        kind,
			Name:        subject.Canonical,
			Registrar:   registrar,
			Registry:    "Test Registry",
			Status:      []string{"active"},
			Events:      []whodis.Event{{Action: "registration", Date: "2020-01-01T00:00:00Z"}, {Action: "expiration", Date: "2030-01-01T00:00:00Z"}},
			Nameservers: []string{"ns1.example.test"},
			DNSSEC:      "unsigned",
		},
	}
}

func fakeEngineRuntime(t *testing.T, provider whodis.RegistrationProvider, limits whodis.EngineLimits) cliRuntime {
	t.Helper()
	rt := testRuntime(t.TempDir(), nil, false)
	rt.newEngine = func(options whodis.EngineOptions) *whodis.Engine {
		options.Registration = provider
		options.Limits = limits
		return whodis.NewEngine(options)
	}
	return rt
}

func TestCLIStreamingNDJSONAndCSVFormatParity(t *testing.T) {
	provider := fakeRegistrationProvider{
		lookup: func(_ context.Context, subject whodis.Subject, _ whodis.LookupOptions) (whodis.RegistrationResult, error) {
			return fakeRegistrationResult(subject, "Registrar-"+subject.Canonical), nil
		},
	}

	rt := fakeEngineRuntime(t, provider, whodis.EngineLimits{})
	code, ndjsonOut, stderr := runCLIForTest(t, rt, "--ndjson", "--jobs", "1", "alpha.test", "beta.test", "gamma.test")
	if code != 0 || stderr != "" {
		t.Fatalf("ndjson stream = (%d, %q, %q), want success with clean stderr", code, ndjsonOut, stderr)
	}
	lines := strings.Split(strings.TrimSpace(ndjsonOut), "\n")
	if len(lines) != 3 {
		t.Fatalf("ndjson line count = %d, want 3:\n%s", len(lines), ndjsonOut)
	}
	reports := make([]whodis.Report, 0, len(lines))
	for _, line := range lines {
		var report whodis.Report
		if err := json.Unmarshal([]byte(line), &report); err != nil {
			t.Fatalf("unmarshal ndjson line %q: %v", line, err)
		}
		reports = append(reports, report)
	}
	if reports[0].Subject.Canonical != "alpha.test" || reports[1].Subject.Canonical != "beta.test" || reports[2].Subject.Canonical != "gamma.test" {
		t.Fatalf("ndjson subjects = %q, %q, %q", reports[0].Subject.Canonical, reports[1].Subject.Canonical, reports[2].Subject.Canonical)
	}

	code, csvOut, stderr := runCLIForTest(t, rt, "--csv", "--jobs", "1", "alpha.test", "beta.test", "gamma.test")
	if code != 0 || stderr != "" {
		t.Fatalf("csv stream = (%d, %q, %q), want success with clean stderr", code, csvOut, stderr)
	}
	records, err := csv.NewReader(strings.NewReader(csvOut)).ReadAll()
	if err != nil {
		t.Fatalf("parse streamed csv: %v\n%s", err, csvOut)
	}
	if len(records) != 4 {
		t.Fatalf("csv rows = %d, want header + 3 rows", len(records))
	}

	var batchCSV bytes.Buffer
	if err := whodis.RenderBatchReport(&batchCSV, whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: reports}, whodis.FormatCSV, whodis.RenderOptions{}); err != nil {
		t.Fatalf("RenderBatchReport csv: %v", err)
	}
	wantRecords, err := csv.NewReader(&batchCSV).ReadAll()
	if err != nil {
		t.Fatalf("parse batch csv: %v", err)
	}
	if strings.Join(records[0], ",") != strings.Join(wantRecords[0], ",") {
		t.Fatalf("csv header mismatch:\ngot:  %v\nwant: %v", records[0], wantRecords[0])
	}
	for row := 1; row < len(records); row++ {
		// Normalize observed_at (column 17) because the two runs ran at different timestamps.
		records[row][17] = ""
		wantRecords[row][17] = ""
		if strings.Join(records[row], "|") != strings.Join(wantRecords[row], "|") {
			t.Fatalf("csv row %d mismatch:\ngot:  %v\nwant: %v", row, records[row], wantRecords[row])
		}
	}

	var usage bytes.Buffer
	printUsage(&usage)
	if !strings.Contains(usage.String(), "--resume") {
		t.Fatalf("printUsage() does not document --resume")
	}
}

func TestCLIStreamingBypassesMaximumBatchItemsAndCoalescesRefresh(t *testing.T) {
	var mu sync.Mutex
	refreshes := map[string]int{}
	provider := fakeRegistrationProvider{
		lookup: func(_ context.Context, subject whodis.Subject, options whodis.LookupOptions) (whodis.RegistrationResult, error) {
			if options.RefreshBootstrap {
				bucket := "dns"
				switch subject.Kind {
				case whodis.SubjectASN:
					bucket = "asn"
				case whodis.SubjectIP, whodis.SubjectPrefix:
					if strings.Contains(subject.Canonical, ":") {
						bucket = "ipv6"
					} else {
						bucket = "ipv4"
					}
				}
				mu.Lock()
				refreshes[bucket]++
				mu.Unlock()
			}
			return fakeRegistrationResult(subject, "Test"), nil
		},
	}
	limits := whodis.EngineLimits{MaximumBatchItems: 2}
	rt := fakeEngineRuntime(t, provider, limits)

	// Non-streaming JSON still enforces MaximumBatchItems via RunBatch.
	code, _, stderr := runCLIForTest(t, rt, "--json", "a.test", "b.test", "c.test", "d.test", "e.test")
	if code != 2 || !strings.Contains(stderr, "maximum is 2") {
		t.Fatalf("json over batch limit = (%d, %q), want exit 2 mentioning maximum is 2", code, stderr)
	}

	// Streaming NDJSON bypasses MaximumBatchItems and coalesces --refresh once per target kind.
	targets := []string{"a.test", "b.test", "192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2", "AS64500", "AS64501"}
	args := append([]string{"--ndjson", "--refresh", "--jobs", "2"}, targets...)
	code, stdout, stderr := runCLIForTest(t, rt, args...)
	if code != 0 || stderr != "" {
		t.Fatalf("ndjson stream over batch limit = (%d, %q)", code, stderr)
	}
	if lines := strings.Split(strings.TrimSpace(stdout), "\n"); len(lines) != len(targets) {
		t.Fatalf("ndjson emitted %d lines, want %d", len(lines), len(targets))
	}
	for _, bucket := range []string{"dns", "ipv4", "ipv6", "asn"} {
		if refreshes[bucket] != 1 {
			t.Fatalf("refresh count for %s = %d, want 1 (all=%v)", bucket, refreshes[bucket], refreshes)
		}
	}

	// Streaming CSV also bypasses MaximumBatchItems.
	code, csvOut, stderr := runCLIForTest(t, rt, "--csv", "--jobs", "2", "a.test", "b.test", "c.test", "d.test", "e.test")
	if code != 0 || stderr != "" {
		t.Fatalf("csv stream over batch limit = (%d, %q)", code, stderr)
	}
	if rows, err := csv.NewReader(strings.NewReader(csvOut)).ReadAll(); err != nil || len(rows) != 6 {
		t.Fatalf("csv rows = %d, err = %v, want header + 5 rows", len(rows), err)
	}
}

func TestCLISignalCancellationFlushesPartialStreamAndCancelsBatch(t *testing.T) {
	t.Run("streaming flushes partial output on signal cancel", func(t *testing.T) {
		for _, useOutputFile := range []bool{false, true} {
			name := "stdout"
			if useOutputFile {
				name = "file"
			}
			t.Run(name, func(t *testing.T) {
				var cancelSignal context.CancelFunc
				provider := fakeRegistrationProvider{
					lookup: func(ctx context.Context, subject whodis.Subject, _ whodis.LookupOptions) (whodis.RegistrationResult, error) {
						if subject.Canonical == "first.test" {
							return fakeRegistrationResult(subject, "First"), nil
						}
						cancelSignal()
						<-ctx.Done()
						return whodis.RegistrationResult{}, ctx.Err()
					},
				}
				rt := fakeEngineRuntime(t, provider, whodis.EngineLimits{})
				rt.signalContext = func(parent context.Context) (context.Context, context.CancelFunc) {
					ctx, cancel := context.WithCancel(parent)
					cancelSignal = cancel
					return ctx, cancel
				}

				outPath := filepath.Join(t.TempDir(), "partial.ndjson")
				args := []string{"--ndjson", "--jobs", "1", "first.test", "second.test", "third.test"}
				if useOutputFile {
					args = append([]string{"-o", outPath}, args...)
				}
				code, stdout, stderr := runCLIForTest(t, rt, args...)
				if code == 0 {
					t.Fatalf("canceled stream returned exit 0; stdout=%q stderr=%q", stdout, stderr)
				}
				content := stdout
				if useOutputFile {
					payload, err := os.ReadFile(outPath)
					if err != nil {
						t.Fatalf("partial output file missing after cancel: %v", err)
					}
					content = string(payload)
				}
				lines := strings.Split(strings.TrimSpace(content), "\n")
				if len(lines) != 1 {
					t.Fatalf("partial streamed lines = %d (%q), want 1 flushed report", len(lines), content)
				}
				var report whodis.Report
				if err := json.Unmarshal([]byte(lines[0]), &report); err != nil {
					t.Fatalf("partial line invalid JSON: %v", err)
				}
				if report.Subject.Canonical != "first.test" || len(report.Errors) != 0 {
					t.Fatalf("partial report = %+v, want completed first.test", report)
				}
			})
		}
	})

	t.Run("batch cancels cleanly without hanging", func(t *testing.T) {
		var cancelSignal context.CancelFunc
		provider := fakeRegistrationProvider{
			lookup: func(ctx context.Context, _ whodis.Subject, _ whodis.LookupOptions) (whodis.RegistrationResult, error) {
				cancelSignal()
				<-ctx.Done()
				return whodis.RegistrationResult{}, ctx.Err()
			},
		}
		rt := fakeEngineRuntime(t, provider, whodis.EngineLimits{})
		rt.signalContext = func(parent context.Context) (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(parent)
			cancelSignal = cancel
			return ctx, cancel
		}
		code, stdout, stderr := runCLIForTest(t, rt, "--json", "--jobs", "1", "first.test", "second.test")
		if code != 1 || stdout != "" || stderr == "" {
			t.Fatalf("canceled batch = (%d, %q, %q), want exit 1 with no partial json stdout", code, stdout, stderr)
		}
	})
}

func TestCLIResumeSkipsSucceededRetriesFailedAndPreservesLines(t *testing.T) {
	resumePath := filepath.Join(t.TempDir(), "run.ndjson")
	doneReport := whodis.Report{
		SchemaVersion: whodis.ReportSchemaVersion,
		Operation:     whodis.OperationRegistration,
		Subject:       whodis.Subject{Original: "done.test", Canonical: "done.test", Kind: whodis.SubjectRegistrableDomain, RegistrationDomain: "done.test"},
		ObservedAt:    time.Now().UTC(),
		Registration:  &whodis.RegistrationResult{Object: whodis.Object{Name: "done.test", Registrar: "Existing"}},
	}
	failedReport := whodis.Report{
		SchemaVersion: whodis.ReportSchemaVersion,
		Operation:     whodis.OperationRegistration,
		Subject:       whodis.Subject{Original: "retry.test", Canonical: "retry.test", Kind: whodis.SubjectRegistrableDomain, RegistrationDomain: "retry.test"},
		ObservedAt:    time.Now().UTC(),
		Errors:        []whodis.OperationError{{Operation: whodis.OperationRegistration, Provider: "registration", Kind: whodis.ErrorUnavailable, Message: "temporary"}},
	}
	otherOpReport := whodis.Report{
		SchemaVersion: whodis.ReportSchemaVersion,
		Operation:     whodis.OperationInspect,
		Subject:       whodis.Subject{Original: "otherop.test", Canonical: "otherop.test", Kind: whodis.SubjectRegistrableDomain, RegistrationDomain: "otherop.test"},
		ObservedAt:    time.Now().UTC(),
	}
	line1, _ := json.Marshal(doneReport)
	line2, _ := json.Marshal(failedReport)
	line3, _ := json.Marshal(otherOpReport)
	// Deliberately omit trailing newline to verify resume inserts one cleanly.
	initial := string(line1) + "\n" + string(line2) + "\n" + string(line3)
	if err := os.WriteFile(resumePath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var called []string
	provider := fakeRegistrationProvider{
		lookup: func(_ context.Context, subject whodis.Subject, _ whodis.LookupOptions) (whodis.RegistrationResult, error) {
			mu.Lock()
			called = append(called, subject.Canonical)
			mu.Unlock()
			return fakeRegistrationResult(subject, "Resumed"), nil
		},
	}
	rt := fakeEngineRuntime(t, provider, whodis.EngineLimits{})
	// Ensure --resume defaults format to ndjson even when WHODIS_FORMAT=json.
	rt.getenv = func(name string) string {
		if name == formatEnvironmentVariable {
			return "json"
		}
		return ""
	}

	code, stdout, stderr := runCLIForTest(t, rt, "--resume", resumePath, "--jobs", "1", "DONE.TEST", "retry.test", "otherop.test", "fresh.test")
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("resume run = (%d, %q, %q), want exit 0 with empty stdout/stderr", code, stdout, stderr)
	}
	if got, want := strings.Join(called, ","), "retry.test,otherop.test,fresh.test"; got != want {
		t.Fatalf("resumed targets = %q, want %q", got, want)
	}

	payload, err := os.ReadFile(resumePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(payload), initial+"\n") {
		t.Fatalf("resume clobbered existing lines or failed to insert separator newline:\n%s", payload)
	}
	allLines := strings.Split(strings.TrimSpace(string(payload)), "\n")
	if len(allLines) != 6 {
		t.Fatalf("resume file line count = %d, want 6:\n%s", len(allLines), payload)
	}
	for index, line := range allLines {
		var report whodis.Report
		if err := json.Unmarshal([]byte(line), &report); err != nil {
			t.Fatalf("resume file line %d invalid JSON: %v", index+1, err)
		}
	}

	// Second resume with matching -o should skip every target and make zero lookups.
	called = nil
	code, stdout, stderr = runCLIForTest(t, rt, "--resume", resumePath, "-o", resumePath, "done.test", "retry.test", "otherop.test", "fresh.test")
	if code != 0 || stdout != "" || stderr != "" || len(called) != 0 {
		t.Fatalf("all-completed resume = (%d, %q, %q, called=%v), want no-op exit 0", code, stdout, stderr, called)
	}

	// Reject invalid --resume flag combinations cleanly with exit code 2.
	invalidCases := [][]string{
		{"--resume", resumePath, "--save", "example.test"},
		{"--resume", resumePath, "--why", "test.finding", "example.test"},
		{"--resume", resumePath, "--bundle", filepath.Join(t.TempDir(), "evidence"), "example.test"},
		{"expires", "example.test", "--resume", resumePath},
		{"get", "registrar", "example.test", "--resume", resumePath},
		{"--resume", resumePath, "-o", filepath.Join(t.TempDir(), "other.ndjson"), "example.test"},
		{"--resume", resumePath, "-o", "-", "example.test"},
		{"--resume", resumePath, "--json", "example.test"},
		{"--resume", resumePath, "--csv", "example.test"},
		{"--resume", filepath.Join(t.TempDir(), "out.csv"), "-o", filepath.Join(t.TempDir(), "out.csv"), "example.test"},
	}
	for _, args := range invalidCases {
		// Use same path for the out.csv case so mismatch doesn't mask format validation.
		if strings.HasSuffix(args[1], "out.csv") {
			same := filepath.Join(t.TempDir(), "out.csv")
			args[1], args[3] = same, same
		}
		code, _, stderr := runCLIForTest(t, rt, args...)
		if code != 2 || stderr == "" {
			t.Fatalf("invalid resume args %v = (%d, %q), want exit 2", args, code, stderr)
		}
	}
}

func TestCLIResumeRedactStreamsSkipsAndAppendsRedactedReports(t *testing.T) {
	resumePath := filepath.Join(t.TempDir(), "run.ndjson")
	doneReport := whodis.Report{
		SchemaVersion: whodis.ReportSchemaVersion,
		Operation:     whodis.OperationRegistration,
		Subject:       whodis.Subject{Original: "done.test", Canonical: "done.test", Kind: whodis.SubjectRegistrableDomain, RegistrationDomain: "done.test"},
		ObservedAt:    time.Now().UTC(),
		Registration:  &whodis.RegistrationResult{Object: whodis.Object{Name: "done.test"}},
	}
	doneLine, err := json.Marshal(doneReport)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resumePath, doneLine, 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var called []string
	provider := fakeRegistrationProvider{lookup: func(_ context.Context, subject whodis.Subject, _ whodis.LookupOptions) (whodis.RegistrationResult, error) {
		mu.Lock()
		called = append(called, subject.Canonical)
		mu.Unlock()
		result := fakeRegistrationResult(subject, "Redacted Registrar")
		result.Object.Entities = []whodis.Entity{{Email: "admin@example.test", Phone: "+1 555 0100"}}
		result.Sources = []whodis.Source{{Protocol: whodis.ProtocolRDAP, Endpoint: "https://rdap.example.test/domain/" + subject.Canonical, Raw: "raw evidence"}}
		return result, nil
	}}
	rt := fakeEngineRuntime(t, provider, whodis.EngineLimits{})

	code, stdout, stderr := runCLIForTest(t, rt, "--resume", resumePath, "--redact", "--jobs", "1", "done.test", "fresh.test")
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("redacted resume = (%d, %q, %q), want clean success", code, stdout, stderr)
	}
	if got, want := strings.Join(called, ","), "fresh.test"; got != want {
		t.Fatalf("redacted resume targets = %q, want only %q", got, want)
	}

	payload, err := os.ReadFile(resumePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(payload), string(doneLine)+"\n") {
		t.Fatalf("redacted resume did not append after the existing unterminated line:\n%s", payload)
	}
	lines := strings.Split(strings.TrimSpace(string(payload)), "\n")
	if len(lines) != 2 {
		t.Fatalf("redacted resume line count = %d, want 2:\n%s", len(lines), payload)
	}
	var appended whodis.Report
	if err := json.Unmarshal([]byte(lines[1]), &appended); err != nil {
		t.Fatalf("appended redacted report is invalid JSON: %v", err)
	}
	if appended.Subject.Canonical != "fresh.test" || appended.Registration == nil || appended.Registration.Object.Registrar != "Redacted Registrar" {
		t.Fatalf("appended report lost technical registration data: %#v", appended)
	}
	if len(appended.Registration.Object.Entities) != 1 || appended.Registration.Object.Entities[0].Email != "" || appended.Registration.Object.Entities[0].Phone != "" {
		t.Fatalf("appended report entities were not redacted: %#v", appended.Registration.Object.Entities)
	}
	if len(appended.Registration.Sources) != 1 || appended.Registration.Sources[0].Raw != "" {
		t.Fatalf("appended report raw sources were not redacted: %#v", appended.Registration.Sources)
	}
	for _, secret := range []string{"admin@example.test", "555 0100", "raw evidence"} {
		if strings.Contains(lines[1], secret) {
			t.Fatalf("appended redacted line contains %q: %s", secret, lines[1])
		}
	}
}

func TestCLITerminalStderrProgressAndQuietPipes(t *testing.T) {
	provider := fakeRegistrationProvider{
		lookup: func(_ context.Context, subject whodis.Subject, _ whodis.LookupOptions) (whodis.RegistrationResult, error) {
			if subject.Canonical == "err.test" {
				return whodis.RegistrationResult{}, errors.New("lookup failed")
			}
			return fakeRegistrationResult(subject, "Test"), nil
		},
	}

	t.Run("terminal stderr receives progress and clears cleanly", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		rt := fakeEngineRuntime(t, provider, whodis.EngineLimits{})
		rt.progressInterval = time.Nanosecond
		rt.isTerminal = func(w io.Writer) bool { return w == &stderr }

		code := runWithRuntime([]string{"--ndjson", "--jobs", "1", "one.test", "two.test", "three.test"}, &stdout, &stderr, rt)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %q", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "whodis: ") || !strings.Contains(stderr.String(), "3/3") || !strings.HasSuffix(stderr.String(), "\r\x1b[K") {
			t.Fatalf("terminal stderr progress = %q, want progress updates cleared cleanly", stderr.String())
		}
		for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
			var report whodis.Report
			if err := json.Unmarshal([]byte(line), &report); err != nil {
				t.Fatalf("stdout polluted by progress: %v (%q)", err, line)
			}
		}
	})

	t.Run("non-terminal stderr emits no progress noise", func(t *testing.T) {
		rt := fakeEngineRuntime(t, provider, whodis.EngineLimits{})
		rt.progressInterval = time.Nanosecond
		code, _, stderr := runCLIForTest(t, rt, "--ndjson", "--jobs", "1", "one.test", "two.test")
		if code != 0 || stderr != "" {
			t.Fatalf("non-terminal run = (%d, %q), want clean stderr", code, stderr)
		}
	})

	t.Run("single target emits no progress even on terminal", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		rt := fakeEngineRuntime(t, provider, whodis.EngineLimits{})
		rt.progressInterval = time.Nanosecond
		rt.isTerminal = func(w io.Writer) bool { return w == &stderr }

		code := runWithRuntime([]string{"--ndjson", "one.test"}, &stdout, &stderr, rt)
		if code != 0 || stderr.Len() != 0 {
			t.Fatalf("single-target terminal run = (%d, %q), want clean stderr", code, stderr.String())
		}
	})
}

type fakeCLIDNSProvider struct {
	inventory *whodis.DNSOperationResult
}

func (provider fakeCLIDNSProvider) Query(context.Context, string, whodis.DNSOptions) (*whodis.DNSOperationResult, error) {
	return &whodis.DNSOperationResult{Mode: "query"}, nil
}
func (provider fakeCLIDNSProvider) Inventory(context.Context, string, whodis.DNSOptions) (*whodis.DNSOperationResult, error) {
	if provider.inventory != nil {
		return provider.inventory, nil
	}
	return &whodis.DNSOperationResult{Mode: "inventory"}, nil
}
func (provider fakeCLIDNSProvider) Compare(context.Context, string, whodis.DNSOptions) (*whodis.DNSOperationResult, error) {
	return &whodis.DNSOperationResult{Mode: "compare"}, nil
}
func (provider fakeCLIDNSProvider) Trace(context.Context, string, whodis.DNSOptions) (*whodis.DNSOperationResult, error) {
	return &whodis.DNSOperationResult{Mode: "trace"}, nil
}
func (provider fakeCLIDNSProvider) Transfer(context.Context, string, whodis.DNSOptions) (*whodis.DNSOperationResult, error) {
	return &whodis.DNSOperationResult{Mode: "transfer"}, nil
}

type fakeCLIDiagnoseProvider struct {
	report *whodis.DiagnosisReport
}

func (provider fakeCLIDiagnoseProvider) Diagnose(context.Context, string, whodis.DiagnoseOptions) (*whodis.DiagnosisReport, error) {
	return provider.report, nil
}

func powerCommandTestRuntime(t *testing.T, registration whodis.RegistrationProvider, dns whodis.DNSProvider, diagnosis whodis.DiagnoseProvider) cliRuntime {
	t.Helper()
	rt := fakeEngineRuntime(t, registration, whodis.EngineLimits{})
	rt.newEngine = func(options whodis.EngineOptions) *whodis.Engine {
		options.Registration = registration
		if dns != nil {
			options.DNS = dns
		}
		if diagnosis != nil {
			options.Diagnose = diagnosis
		}
		return whodis.NewEngine(options)
	}
	return rt
}

func cliPowerReportFixture() whodis.Report {
	return whodis.Report{
		SchemaVersion: whodis.ReportSchemaVersion,
		Operation:     whodis.OperationInspect,
		Subject:       whodis.Subject{Original: "example.test", Canonical: "example.test", Kind: whodis.SubjectRegistrableDomain},
		ObservedAt:    time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Registration: &whodis.RegistrationResult{Object: whodis.Object{
			Registrar:   "Example Registrar",
			Nameservers: []string{"ns1.example.test"},
			Entities:    []whodis.Entity{{Handle: "contact-1", Email: "admin@example.test"}},
		}},
		DNS: &whodis.DNSOperationResult{Inventory: &whodis.DNSResult{Records: []whodis.DNSRecord{
			{Type: "A", Value: "192.0.2.10"}, {Type: "MX", Value: "10 mail.example.test"},
		}}},
		Findings: []whodis.Finding{{
			ID: "test.finding", Severity: whodis.SeverityWarning, Title: "Test finding", Summary: "Evidence summary",
			Subject: "example.test", Evidence: map[string]string{"record": "192.0.2.10"}, EvidenceRefs: []string{"dns.inventory"},
		}},
	}
}

func TestPivotCommandReadsJSONBatchAndNDJSON(t *testing.T) {
	report := cliPowerReportFixture()
	batchPayload, err := json.Marshal(whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{report}})
	if err != nil {
		t.Fatal(err)
	}
	rt := testRuntime(t.TempDir(), nil, false)
	rt.stdin = bytes.NewReader(batchPayload)
	code, stdout, stderr := runCLIForTest(t, rt, "pivot", "--to", "ip,mx", "-i", "-")
	if code != 0 || stderr != "" || stdout != "192.0.2.10\nmail.example.test\n" {
		t.Fatalf("pivot batch = (%d, %q, %q)", code, stdout, stderr)
	}

	line, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	rt.stdin = bytes.NewReader(append(append([]byte{}, line...), '\n'))
	code, stdout, stderr = runCLIForTest(t, rt, "pivot", "--to", "ns", "-i", "-", "--json")
	if code != 0 || stderr != "" {
		t.Fatalf("pivot ndjson = (%d, %q, %q)", code, stdout, stderr)
	}
	var items []whodis.PivotItem
	if err := json.Unmarshal([]byte(stdout), &items); err != nil || len(items) != 1 || items[0].Value != "ns1.example.test" || items[0].FromTarget != "example.test" {
		t.Fatalf("pivot json items = %#v, err=%v, stdout=%q", items, err, stdout)
	}
}

func TestPivotCommandLiveInspectTarget(t *testing.T) {
	registration := fakeRegistrationProvider{lookup: func(_ context.Context, subject whodis.Subject, _ whodis.LookupOptions) (whodis.RegistrationResult, error) {
		return fakeRegistrationResult(subject, "Registrar"), nil
	}}
	dns := fakeCLIDNSProvider{inventory: &whodis.DNSOperationResult{Inventory: &whodis.DNSResult{Records: []whodis.DNSRecord{
		{Type: "A", Value: "192.0.2.10"}, {Type: "MX", Value: "10 mail.example.test"},
	}}}}
	rt := powerCommandTestRuntime(t, registration, dns, nil)
	code, stdout, stderr := runCLIForTest(t, rt, "pivot", "--to", "ip,mx", "example.test")
	if code != 0 || stderr != "" || stdout != "192.0.2.10\nmail.example.test\n" {
		t.Fatalf("live pivot = (%d, %q, %q)", code, stdout, stderr)
	}
}

func TestPivotCommandLiveFailureReportsTargetErrors(t *testing.T) {
	registration := fakeRegistrationProvider{lookup: func(_ context.Context, _ whodis.Subject, _ whodis.LookupOptions) (whodis.RegistrationResult, error) {
		return whodis.RegistrationResult{}, errors.New("lookup failed")
	}}
	rt := powerCommandTestRuntime(t, registration, fakeCLIDNSProvider{}, nil)
	code, stdout, stderr := runCLIForTest(t, rt, "pivot", "--to", "ip", "err.test")
	if code == 0 {
		t.Fatalf("failed live pivot returned exit 0 with stdout %q", stdout)
	}
	if !strings.Contains(stderr, "err.test") || !strings.Contains(stderr, "lookup failed") {
		t.Fatalf("failed live pivot stderr = %q, want target and lookup error", stderr)
	}
}

func TestExplainCommandReadsSavedReportAndReturnsThreeWhenAbsent(t *testing.T) {
	payload, err := json.Marshal(cliPowerReportFixture())
	if err != nil {
		t.Fatal(err)
	}
	rt := testRuntime(t.TempDir(), nil, false)
	rt.stdin = bytes.NewReader(payload)
	code, stdout, stderr := runCLIForTest(t, rt, "explain", "test.finding", "-i", "-", "--json")
	if code != 0 || stderr != "" {
		t.Fatalf("explain = (%d, %q, %q)", code, stdout, stderr)
	}
	var explanation findingExplanation
	if err := json.Unmarshal([]byte(stdout), &explanation); err != nil || explanation.ID != "test.finding" || explanation.Evidence["record"] != "192.0.2.10" || explanation.EvidenceRefs[0] != "dns.inventory" {
		t.Fatalf("explanation = %#v, err=%v, stdout=%q", explanation, err, stdout)
	}
	rt.stdin = bytes.NewReader(payload)
	code, _, _ = runCLIForTest(t, rt, "explain", "missing", "-i", "-")
	if code != 3 {
		t.Fatalf("missing explain exit = %d, want 3", code)
	}
}

func TestParsePowerUserFlags(t *testing.T) {
	options, err := parseArgs([]string{"investigate", "example.com", "--enrich", "otx,rpki", "--enrich", "ct", "--cloud-ranges", "--rpki-endpoint", "https://rpki.example", "--ct-endpoint", "https://ct.example", "--schema", "5", "-F", "subject.canonical,findings.*.id", "--why", "finding", "--bundle", "evidence.zip", "--redact"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(options.enrichments, ",") != "otx,rpki,ct" || !options.cloudRanges || options.rpkiEndpoint != "https://rpki.example" || options.ctEndpoint != "https://ct.example" || options.schemaVersion != 5 || len(options.fieldPaths) != 2 || options.whyFinding != "finding" || options.bundlePath != "evidence.zip" || !options.redact {
		t.Fatalf("power options = %#v", options)
	}
	options, err = parseArgs([]string{"investigate", "example.com", "--cloud-ranges", "--no-cloud-ranges"})
	if err != nil || options.cloudRanges || !options.cloudRangesSet {
		t.Fatalf("cloud override = %#v, %v", options, err)
	}
	for _, args := range [][]string{
		{"example.com", "--cloud-ranges"},
		{"investigate", "example.com", "--enrich", "unknown"},
		{"get", "expiration", "example.com", "--fields", "subject.canonical"},
		{"example.com", "--schema", "4"},
		{"example.com", "--fields", "bad..path"},
	} {
		if _, err := parseArgs(args); err == nil {
			t.Fatalf("parseArgs(%q) succeeded, want error", args)
		}
	}
}

func TestDotPathProjectionLiveOutputs(t *testing.T) {
	registration := fakeRegistrationProvider{lookup: func(_ context.Context, subject whodis.Subject, _ whodis.LookupOptions) (whodis.RegistrationResult, error) {
		return fakeRegistrationResult(subject, "Example Registrar"), nil
	}}
	rt := powerCommandTestRuntime(t, registration, fakeCLIDNSProvider{}, nil)
	code, stdout, stderr := runCLIForTest(t, rt, "example.test", "-F", "registration.object.registrar", "--plain")
	if code != 0 || stderr != "" || stdout != "Example Registrar\n" {
		t.Fatalf("plain projection = (%d, %q, %q)", code, stdout, stderr)
	}
	code, stdout, stderr = runCLIForTest(t, rt, "example.test", "-F", "subject.canonical,registration.object.registrar", "--csv")
	if code != 0 || stderr != "" {
		t.Fatalf("csv projection = (%d, %q, %q)", code, stdout, stderr)
	}
	rows, err := csv.NewReader(strings.NewReader(stdout)).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][0] != "example.test" || rows[1][2] != "Example Registrar" {
		t.Fatalf("csv projection rows = %#v, err=%v", rows, err)
	}
	code, stdout, stderr = runCLIForTest(t, rt, "example.test", "-F", "subject.canonical", "--ndjson")
	if code != 0 || stderr != "" || !strings.Contains(stdout, `"subject.canonical":"example.test"`) {
		t.Fatalf("ndjson projection = (%d, %q, %q)", code, stdout, stderr)
	}
}

func TestWhyLiveCommandPrintsFindingAndMissingReturnsThree(t *testing.T) {
	registration := fakeRegistrationProvider{lookup: func(_ context.Context, subject whodis.Subject, _ whodis.LookupOptions) (whodis.RegistrationResult, error) {
		return fakeRegistrationResult(subject, "Registrar"), nil
	}}
	diagnosis := fakeCLIDiagnoseProvider{report: &whodis.DiagnosisReport{Findings: []whodis.Finding{{
		ID: "tls.expiry", Severity: whodis.SeverityWarning, Title: "TLS expiry", Summary: "certificate expires", Evidence: map[string]string{"days": "20"},
	}}}}
	rt := powerCommandTestRuntime(t, registration, fakeCLIDNSProvider{}, diagnosis)
	code, stdout, stderr := runCLIForTest(t, rt, "diagnose", "example.test", "--why", "tls.expiry", "--json")
	if code != 0 || stderr != "" || !strings.Contains(stdout, `"id": "tls.expiry"`) || !strings.Contains(stdout, `"days": "20"`) {
		t.Fatalf("--why = (%d, %q, %q)", code, stdout, stderr)
	}
	code, _, _ = runCLIForTest(t, rt, "diagnose", "example.test", "--why", "missing")
	if code != 3 {
		t.Fatalf("--why missing exit = %d, want 3", code)
	}
}

func TestSchemaFiveAndEvidenceBundleCLI(t *testing.T) {
	registration := fakeRegistrationProvider{lookup: func(_ context.Context, subject whodis.Subject, _ whodis.LookupOptions) (whodis.RegistrationResult, error) {
		result := fakeRegistrationResult(subject, "Registrar")
		result.Object.Entities = []whodis.Entity{{Email: "admin@example.test"}}
		result.Sources = []whodis.Source{{Protocol: whodis.ProtocolRDAP, Endpoint: "https://rdap.example.test", Authority: "rdap.example.test", Raw: "raw evidence"}}
		return result, nil
	}}
	rt := powerCommandTestRuntime(t, registration, fakeCLIDNSProvider{}, nil)
	bundleDir := filepath.Join(t.TempDir(), "evidence")
	code, stdout, stderr := runCLIForTest(t, rt, "example.test", "--json", "--schema", "5", "--bundle", bundleDir)
	if code != 0 || stderr != "" {
		t.Fatalf("schema/bundle run = (%d, %q, %q)", code, stdout, stderr)
	}
	var batch whodis.BatchReport
	if err := json.Unmarshal([]byte(stdout), &batch); err != nil || batch.SchemaVersion != 5 || batch.Reports[0].SchemaVersion != 5 {
		t.Fatalf("schema 5 batch = %#v, err=%v", batch, err)
	}
	for _, name := range []string{"report.json", "manifest.json", filepath.Join("raw", "0-rdap-rdap.example.test.txt")} {
		if _, err := os.Stat(filepath.Join(bundleDir, name)); err != nil {
			t.Fatalf("bundle lacks %s: %v", name, err)
		}
	}
	code, _, stderr = runCLIForTest(t, rt, "example.test", "--json", "--bundle", bundleDir, "--redact", "--force")
	if code != 0 || stderr != "" {
		t.Fatalf("forced redacted directory bundle rewrite = (%d, %q)", code, stderr)
	}
	if _, err := os.Lstat(filepath.Join(bundleDir, "raw")); !os.IsNotExist(err) {
		t.Fatalf("forced redacted rewrite left stale raw evidence, stat error = %v", err)
	}

	zipPath := filepath.Join(t.TempDir(), "evidence.zip")
	code, _, stderr = runCLIForTest(t, rt, "example.test", "--json", "--bundle", zipPath, "--redact")
	if code != 0 || stderr != "" {
		t.Fatalf("redacted bundle run = (%d, %q)", code, stderr)
	}
	if _, err := os.Stat(zipPath); err != nil {
		t.Fatalf("redacted zip missing: %v", err)
	}
	code, _, _ = runCLIForTest(t, rt, "example.test", "--json", "--bundle", zipPath)
	if code != 1 {
		t.Fatalf("existing bundle without force exit = %d, want 1", code)
	}
}

func TestDataImportAndStatusUseInjectedCache(t *testing.T) {
	cacheRoot := t.TempDir()
	runtime := testRuntime(t.TempDir(), map[string]string{"WHODIS_CACHE_DIR": cacheRoot}, false)
	feedDir := t.TempDir()
	jsonFeed := filepath.Join(feedDir, "aws.json")
	if err := os.WriteFile(jsonFeed, []byte(`{"prefixes":[{"ip_prefix":"192.0.2.0/24","service":"JSONSERVICE"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	csvFeed := filepath.Join(feedDir, "custom.csv")
	if err := os.WriteFile(csvFeed, []byte("cidr,service,region\n198.51.100.0/24,CSVSERVICE,test-region\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, importFeed := range []struct {
		path     string
		provider string
	}{
		{jsonFeed, "aws"},
		{csvFeed, "custom"},
	} {
		code, stdout, stderr := runCLIForTest(t, runtime, "data", "import", importFeed.path, "--provider", importFeed.provider)
		if code != 0 || stderr != "" || !strings.Contains(stdout, "imported "+importFeed.provider) {
			t.Fatalf("data import %s = (%d, %q, %q)", importFeed.provider, code, stdout, stderr)
		}
	}

	code, stdout, stderr := runCLIForTest(t, runtime, "data", "status", "--json")
	if code != 0 || stderr != "" {
		t.Fatalf("data status = (%d, %q, %q)", code, stdout, stderr)
	}
	var status cloudRangeCacheStatus
	if err := json.Unmarshal([]byte(stdout), &status); err != nil {
		t.Fatalf("status JSON did not decode: %v\n%s", err, stdout)
	}
	if len(status.Providers) != 2 {
		t.Fatalf("status providers = %#v, want aws and custom", status.Providers)
	}
	byProvider := make(map[string]whodis.CloudRangeStatus, len(status.Providers))
	for _, provider := range status.Providers {
		byProvider[provider.Provider] = provider
	}
	for _, provider := range []string{"aws", "custom"} {
		entry := byProvider[provider]
		if entry.Count != 1 || entry.Source != "import:"+provider || entry.Updated.IsZero() {
			t.Fatalf("status for %s = %#v, want one imported prefix with update time", provider, entry)
		}
	}

	store := whodis.NewCloudRangeStore(filepath.Join(cacheRoot, "cloud-ranges"))
	jsonMatch, ok := store.Lookup(netip.MustParseAddr("192.0.2.10"))
	if !ok || jsonMatch.Provider != "aws" || jsonMatch.Service != "JSONSERVICE" {
		t.Fatalf("JSON import lookup = %#v, %v", jsonMatch, ok)
	}
	csvMatch, ok := store.Lookup(netip.MustParseAddr("198.51.100.10"))
	if !ok || csvMatch.Provider != "custom" || csvMatch.Service != "CSVSERVICE" || csvMatch.Region != "test-region" {
		t.Fatalf("CSV import lookup = %#v, %v", csvMatch, ok)
	}
}

func TestDataRefreshUsesProviderEndpointOverride(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"prefixes":[{"ip_prefix":"192.0.2.0/24"}]}`)
	}))
	defer server.Close()
	runtime := testRuntime(t.TempDir(), map[string]string{"WHODIS_CACHE_DIR": t.TempDir()}, false)
	runtime.httpClient = server.Client()
	code, stdout, stderr := runCLIForTest(t, runtime, "data", "refresh", "cloud-ranges", "--provider", "aws="+server.URL, "--allow-private")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "refreshed cloud ranges") {
		t.Fatalf("data refresh = (%d, %q, %q)", code, stdout, stderr)
	}
}
