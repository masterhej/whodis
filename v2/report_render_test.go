package whodis

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
	"time"
)

func TestRenderReportIncludesRemoteDNSAndUsesASCIIForPlain(t *testing.T) {
	report := Report{SchemaVersion: ReportSchemaVersion, Operation: OperationDNSQuery, Subject: Subject{Canonical: "example.test"}, DNS: &DNSOperationResult{
		Mode:   "query",
		Remote: []RemoteDNSMeasurement{{Location: "Seattle, US", Resolver: "1.1.1.1", Status: "finished", Answers: []DNSRecord{{Type: "A", Value: "192.0.2.1"}}}},
	}}
	var output bytes.Buffer
	if err := RenderReport(&output, report, FormatPlain, RenderOptions{Width: 72}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "Globalping DNS") || !strings.Contains(output.String(), "Seattle, US") || strings.ContainsAny(output.String(), "┌┬┐│") {
		t.Fatalf("plain report = %q", output.String())
	}
}

func TestRenderReportJSONUsesSchemaV6(t *testing.T) {
	report := Report{SchemaVersion: ReportSchemaVersion, Operation: OperationRegistration, Subject: Subject{Canonical: "example.test"}, Registration: &RegistrationResult{Object: Object{Name: "example.test"}}}
	report.Findings = []Finding{{Subject: "example.test", EvidenceRefs: []string{"/registration/object"}}}
	var output bytes.Buffer
	if err := RenderReport(&output, report, FormatJSON, RenderOptions{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `"schema_version": 6`) || !strings.Contains(output.String(), `"operation": "registration"`) || !strings.Contains(output.String(), `"subject": "example.test"`) || !strings.Contains(output.String(), `"evidence_refs"`) || !strings.Contains(output.String(), `"/registration/object"`) {
		t.Fatalf("JSON report = %s", output.String())
	}
}

func TestRenderBatchReportNDJSONAndCSV(t *testing.T) {
	reports := []Report{
		{SchemaVersion: ReportSchemaVersion, Operation: OperationRegistration, Subject: Subject{Canonical: "one.test", Kind: SubjectRegistrableDomain}, Registration: &RegistrationResult{Route: RouteDecision{Protocol: ProtocolRDAP}, Object: Object{Registrar: "One Registrar"}}},
		{SchemaVersion: ReportSchemaVersion, Operation: OperationDNSQuery, Subject: Subject{Canonical: "two.test", Kind: SubjectDNSName}, DNS: &DNSOperationResult{Messages: []DNSMessage{{Answer: []DNSRecord{{Name: "two.test", Type: "A", Value: "192.0.2.2"}}}}}},
	}
	batch := BatchReport{SchemaVersion: ReportSchemaVersion, Reports: reports}
	var ndjson bytes.Buffer
	if err := RenderBatchReport(&ndjson, batch, FormatNDJSON, RenderOptions{}); err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSpace(ndjson.String()), "\n"); len(lines) != 2 || !strings.Contains(lines[0], `"one.test"`) || !strings.Contains(lines[1], `"two.test"`) {
		t.Fatalf("NDJSON = %q", ndjson.String())
	}
	var csvOutput bytes.Buffer
	if err := RenderBatchReport(&csvOutput, batch, FormatCSV, RenderOptions{}); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&csvOutput).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || rows[0][0] != "TARGET" || rows[1][0] != "one.test" || rows[2][14] != "1" {
		t.Fatalf("CSV rows = %#v", rows)
	}
}

func TestReportCSVCountsUniqueRecordsAndFindings(t *testing.T) {
	record := DNSRecord{Name: "example.test", Type: "A", Value: "192.0.2.1"}
	finding := Finding{ID: "dns.inventory", Severity: SeverityPass, Title: "DNS inventory", Summary: "records found"}
	report := Report{
		SchemaVersion: ReportSchemaVersion,
		Operation:     OperationDiagnose,
		Subject:       Subject{Canonical: "example.test"},
		Findings:      []Finding{finding},
		Diagnosis: &DiagnosisReport{
			Findings: []Finding{finding},
			DNS:      &DNSOperationResult{Messages: []DNSMessage{{Answer: []DNSRecord{record, record}}}},
			Delegation: &DNSOperationResult{
				Transfer: &DNSResult{Records: []DNSRecord{record}},
				Remote:   []RemoteDNSMeasurement{{Answers: []DNSRecord{record}}},
			},
		},
	}
	var output bytes.Buffer
	if err := RenderReport(&output, report, FormatCSV, RenderOptions{}); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&output).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if rows[1][14] != "1" || strings.Count(rows[1][15], "DNS inventory") != 1 {
		t.Fatalf("CSV row = %#v", rows[1])
	}
}

func TestReportTableWrapsInsteadOfTruncating(t *testing.T) {
	report := Report{SchemaVersion: ReportSchemaVersion, Operation: OperationDNSQuery, Subject: Subject{Canonical: "example.test"}, Errors: []OperationError{{Operation: OperationDNSQuery, Kind: ErrorUnavailable, Message: "a deliberately long provider message whose final marker is PRESERVED"}}}
	var output bytes.Buffer
	if err := RenderReport(&output, report, FormatPretty, RenderOptions{Width: 42}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), "…") || !strings.Contains(output.String(), "PRESERVED") {
		t.Fatalf("wrapped output = %q", output.String())
	}
}

func TestRenderReportDeduplicatesInventoryTTLAging(t *testing.T) {
	report := Report{SchemaVersion: ReportSchemaVersion, Operation: OperationDNSInventory, Subject: Subject{Canonical: "example.test"}, DNS: &DNSOperationResult{
		Mode: "inventory",
		Inventory: &DNSResult{Records: []DNSRecord{
			{Name: "webmail.example.test", Type: "CNAME", TTL: 154, Value: "same-target.example.test"},
			{Name: "webmail.example.test", Type: "CNAME", TTL: 155, Value: "same-target.example.test"},
			{Name: "webmail.example.test", Type: "CNAME", TTL: 155, Value: "distinct-target.example.test"},
		}},
	}}
	var output bytes.Buffer
	if err := RenderReport(&output, report, FormatPretty, RenderOptions{Width: 120}); err != nil {
		t.Fatal(err)
	}
	if count := strings.Count(output.String(), "same-target.example.test"); count != 1 {
		t.Fatalf("aged inventory record occurs %d times, want once:\n%s", count, output.String())
	}
	if count := strings.Count(output.String(), "distinct-target.example.test"); count != 1 {
		t.Fatalf("distinct inventory record occurs %d times, want once:\n%s", count, output.String())
	}
}

func TestRenderReportMarkdownIncludesEveryWorkstationSection(t *testing.T) {
	report := Report{
		SchemaVersion: ReportSchemaVersion,
		Operation:     OperationDiagnose,
		Subject:       Subject{Canonical: "example.test"},
		DNS: &DNSOperationResult{
			Mode:        "compare",
			Differences: []DNSDifference{{Resolver: "second", Missing: []string{"A 192.0.2.1"}}},
			Trace:       []DNSTraceHop{{Zone: "test", Server: "root.test", Rcode: "NOERROR", DNSSEC: "secure"}},
			Transfer:    &DNSResult{Method: "AXFR", Complete: true, Records: []DNSRecord{{Name: "example.test", Type: "MX", Value: "10 mail.example.test"}}},
			Warnings:    []string{"DNS warning marker"},
		},
		Diagnosis: &DiagnosisReport{
			Domain:       "example.test",
			Reachability: []AddressProbe{{Address: "192.0.2.1", Network: "tcp", Method: "connect", Reachable: true}},
			HTTP:         []HTTPProbe{{URL: "https://example.test", Status: 200, Healthy: true}},
			TLS:          []TLSProbe{{ServerName: "example.test", Address: "192.0.2.1:443", Version: "TLS 1.3", NotAfter: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), Verified: true}},
			Mail:         []MailProbe{{Host: "mail.example.test", Reachable: true, STARTTLS: true}},
			Services:     []ServiceProbe{{Source: "SRV", Name: "_sip._tcp.example.test", Target: "sip.example.test", Port: 5061, Reachable: true}},
			Path:         []PathHop{{Hop: 1, Address: "192.0.2.254"}},
			Policies:     map[string][]string{"DMARC": {"p=reject"}},
			Warnings:     []string{"diagnosis warning marker"},
		},
		Errors: []OperationError{{Operation: OperationDiagnose, Provider: "diagnose", Kind: ErrorUnavailable, Message: "partial error marker"}},
	}
	var output bytes.Buffer
	if err := RenderReport(&output, report, FormatMarkdown, RenderOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"Resolver differences", "Delegation trace", "transfer", "DNS warning marker", "Reachability", "HTTP", "TLS", "Mail", "Advertised services", "Network path", "Mail policies", "diagnosis warning marker", "Partial errors", "partial error marker"} {
		if !strings.Contains(output.String(), marker) {
			t.Fatalf("Markdown omitted %q:\n%s", marker, output.String())
		}
	}
}

func TestRenderInvestigationAcrossHumanAndTabularFormats(t *testing.T) {
	report := Report{
		SchemaVersion: ReportSchemaVersion,
		Operation:     OperationInvestigate,
		Subject:       Subject{Canonical: "example.test", Kind: SubjectRegistrableDomain},
		Investigation: &InvestigationReport{
			Domain: "example.test", Summary: "Web: WordPress · Network: Amazon Web Services · DNS: Cloudflare DNS · Mail: Microsoft 365",
			Homepage: &HomepageProfile{
				URL: "https://example.test/", Status: 200, HTTPVersion: "HTTP/2.0", ContentEncoding: "br", DecodedBytes: 16 << 10, MarkupAnalyzed: true,
				HTMLMinification: HomepageMinificationLikely,
				Assets:           HomepageAssetProfile{Scripts: 4, PotentiallyBlockingScripts: 1, Stylesheets: 2, Images: 3, ThirdPartyOriginTotal: 2},
				Metadata:         HomepageMetadataProfile{Title: true, MetaDescription: true, CanonicalURL: "https://example.test/", Viewport: true, H1Count: 1, StructuredData: 1},
				Security:         HomepageSecurityProfile{HTTPS: true, HSTS: true, CSP: true, FrameProtection: true, NoSniff: true},
				Accessibility:    HomepageAccessibilityProfile{Language: true, ImagesMissingAlt: 1, FormControls: 2, FormControlsMissingLabel: 1},
			},
			Components: []StackComponent{
				{Category: StackWebApplication, Name: "WordPress", Role: "CMS", Version: "6.8", Traits: []string{"CMS"}, Basis: []string{"asset_path", "meta"}, Confidence: ConfidenceHigh, EvidenceTotal: 3, Evidence: []InvestigationEvidence{{Source: "http", Field: "markup", Value: "WordPress assets"}}},
				{Category: StackNetwork, Name: "Amazon Web Services", Role: "Network owner", Confidence: ConfidenceHigh},
				{Category: StackDNS, Name: "Cloudflare DNS", Role: "Authoritative DNS", Confidence: ConfidenceHigh},
				{Category: StackMail, Name: "Microsoft 365", Role: "Inbound mail", Confidence: ConfidenceHigh},
			},
			Networks:     []NetworkObservation{{Address: "192.0.2.1", Provider: "Amazon Web Services", Operator: "Amazon Technologies Inc."}},
			Related:      []RelatedObservation{{Provider: "otx", Hostname: "neighbor.test", Address: "192.0.2.1", Current: RelatedStale}},
			RelatedTotal: 7,
			Links:        []InvestigationLink{{Label: "AlienVault OTX", Type: "domain", Value: "example.test", URL: "https://otx.alienvault.com/indicator/domain/example.test"}},
		},
	}
	for _, format := range []Format{FormatPretty, FormatPlain, FormatMarkdown} {
		var output bytes.Buffer
		if err := RenderReport(&output, report, format, RenderOptions{Width: 100}); err != nil {
			t.Fatal(err)
		}
		for _, marker := range []string{"Stack summary", "Homepage observations", "HTML likely", "SEO basics", "Security headers", "Accessibility markers", "WordPress 6.8", "asset_path", "+2 more evidence", "Amazon", "Related", "neighbor.test", "Research links", "AlienVault OTX"} {
			if !strings.Contains(output.String(), marker) {
				t.Fatalf("%s output omitted %q:\n%s", format, marker, output.String())
			}
		}
	}
	var output bytes.Buffer
	if err := RenderReport(&output, report, FormatCSV, RenderOptions{}); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&output).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	columns := make(map[string]int)
	for index, name := range rows[0] {
		columns[name] = index
	}
	if rows[1][columns["STACK_SUMMARY"]] == "" || !strings.Contains(rows[1][columns["TECHNOLOGIES"]], "WordPress") || rows[1][columns["NETWORK_PROVIDER"]] != "Amazon Web Services" || rows[1][columns["RELATED_COUNT"]] != "7" || rows[1][columns["HOMEPAGE_URL"]] != "https://example.test/" || rows[1][columns["HOMEPAGE_STATUS"]] != "200" || !strings.Contains(rows[1][columns["HOMEPAGE_SUMMARY"]], "HTML likely") {
		t.Fatalf("investigation CSV row = %#v", rows[1])
	}
}

func TestMarkdownPreservesIXFRDeltaOrder(t *testing.T) {
	current := DNSRecord{Name: "zone.test", Type: "SOA", Value: "current"}
	prior := DNSRecord{Name: "zone.test", Type: "SOA", Value: "prior"}
	report := Report{Operation: OperationDNSTransfer, DNS: &DNSOperationResult{Transfer: &DNSResult{
		Method: "ixfr", Records: []DNSRecord{current, prior, {Name: "old.zone.test", Type: "A", Value: "192.0.2.1"}, current},
	}}}
	var buf bytes.Buffer
	if err := RenderReport(&buf, report, FormatMarkdown, RenderOptions{}); err != nil {
		t.Fatal(err)
	}
	want := "| transfer | zone.test | SOA | 0 | current |\n" +
		"| transfer | zone.test | SOA | 0 | prior |\n" +
		"| transfer | old.zone.test | A | 0 | 192.0.2.1 |\n" +
		"| transfer | zone.test | SOA | 0 | current |"
	if !strings.Contains(buf.String(), want) {
		t.Fatalf("IXFR rows missing or reordered:\n%s", buf.String())
	}
}

func schemaV6RenderFixture() Report {
	matched := true
	hstsMaxAge := uint64(31536000)
	expires := time.Date(2031, 5, 6, 7, 8, 9, 0, time.UTC)
	return Report{
		SchemaVersion: ReportSchemaVersion,
		Operation:     OperationInvestigate,
		Subject:       Subject{Canonical: "example.test", Kind: SubjectRegistrableDomain, RegistrationDomain: "example.test"},
		ObservedAt:    time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC),
		Registration: &RegistrationResult{Object: Object{
			Kind: KindDomain, Name: "example.test", Registrar: "Example Registrar", RegistrarIANAID: "4242",
			Entities:    []Entity{{Roles: []string{"registrar"}, Organization: "Example Registrar", Entities: []Entity{{Roles: []string{"abuse"}, Email: "abuse@example.test", Phone: "+1.555.0100"}}}},
			Redactions:  []Redaction{{Name: "Registrant Name", Reason: "privacy", Method: "replacementValue"}},
			SecureDNS:   &RDAPSecureDNS{DSData: []DSRecord{{KeyTag: 12345, Algorithm: 13, DigestType: 2, Digest: "FACE"}}},
			ParentLinks: []string{"https://rdap.parent.test/domain/example.test"},
		}},
		DNS: &DNSOperationResult{
			Mode:             "compare",
			DNSSECHygiene:    &DNSSECHygiene{WeakAlgorithms: []string{"RSASHA1 (5)"}, WeakDSDigests: []string{"SHA-1"}, ExcessiveNSEC3Iterations: true, MaxNSEC3Iterations: 10, NearExpirySignatures: []string{"example.test DNSKEY key 1 expires soon"}, CDSConsistency: "mismatch"},
			DelegationHealth: &DelegationHealth{Zone: "example.test", ParentNS: []string{"ns1.example.test"}, ChildNS: []string{"ns1.example.test"}, Glue: map[string][]string{"ns1.example.test": {"192.0.2.1"}}, Addresses: map[string][]string{"ns1.example.test": {"192.0.2.1"}}, SOASerials: map[string]uint32{"ns1.example.test": 42}, LameServers: []string{"ns2.example.test"}, TCPFailures: []string{"ns3.example.test"}, IPv6Available: true, Prefixes: []string{"192.0.2.0/24", "2001:db8::/48"}},
			ConsensusGroups:  []DNSConsensusGroup{{Name: "example.test", Type: "A", Class: "IN", Answers: []string{"example.test A 192.0.2.1"}, Resolvers: []string{"one", "two"}, Selected: true}},
			ConsensusSplit:   true,
			Messages: []DNSMessage{
				{Name: "secure.example.test", Type: "A", Resolver: "1.1.1.1:53", Transport: "udp", Rcode: "NOERROR", DNSSEC: "secure", Answer: []DNSRecord{{Name: "secure.example.test", Type: "A", Value: "192.0.2.10"}}},
				{Name: "insecure.example.test", Type: "A", Resolver: "https://cloudflare-dns.com/dns-query", Transport: "https", Rcode: "NOERROR", DNSSEC: "insecure"},
				{Name: "bogus.example.test", Type: "A", Resolver: "1.1.1.1:53", Transport: "udp", Rcode: "SERVFAIL", DNSSEC: "bogus"},
			},
		},
		Diagnosis: &DiagnosisReport{
			Domain:   "example.test",
			DNS:      &DNSOperationResult{Inventory: &DNSResult{Records: []DNSRecord{{Name: "example.test", Type: "MX", Value: "10 mail.example.test"}}}},
			SPF:      &SPFAnalysis{Lookups: 4, VoidLookups: 1, PermError: true, Error: "too many lookups", Terms: []string{"include:_spf.example.test"}},
			DMARC:    &DMARCAnalysis{Version: "DMARC1", Policy: "reject", SubdomainPolicy: "quarantine", Pct: 80, ADKIM: "s", ASPF: "r", ReportAuth: map[string]string{"reports.example.net": "authorized"}},
			NullMX:   true,
			TLSA:     []TLSAObservation{{Present: true, Name: "_443._tcp.example.test", Usage: 3, Selector: 1, MatchingType: 1, Authenticated: true, Matched: &matched}},
			Policies: map[string][]string{"mta_sts_policy": {"version: STSv1\nmode: enforce\nmx: mail.example.test\nmax_age: 86400"}},
			HTTP:     []HTTPProbe{{URL: "https://example.test", Status: 200, FinalURL: "https://example.test/", HSTSMaxAge: &hstsMaxAge, HSTSIncludeSubDomains: true, HSTSPreload: true, HTTP3: true}},
			TLS:      []TLSProbe{{ServerName: "example.test", Verified: false, Error: "certificate expired", Version: "TLS 1.3", Issuer: "CN=Test CA", Subject: "CN=example.test", DNSNames: []string{"example.test", "www.example.test"}, OCSPStapled: true, SCTCount: 2, NotAfter: expires}},
			RemoteProbes: []RemoteProbeMeasurement{
				{Type: "http", Location: "Frankfurt, DE", Status: "finished", StatusCode: 200, Raw: "HTTP/2 200"},
				{Type: "ping", Location: "Singapore, SG", Status: "finished", Raw: "1 packets transmitted"},
				{Type: "mtr", Location: "Seattle, US", Status: "finished", Raw: "mtr output"},
			},
		},
		Investigation: &InvestigationReport{
			Domain: "example.test", Summary: "schema v6 investigation",
			SecurityTxt: &SecurityTxtProfile{URL: "https://example.test/.well-known/security.txt", Contact: []string{"mailto:security@example.test"}, Expires: expires},
			Networks:    []NetworkObservation{{Address: "192.0.2.1", FCrDNS: "confirmed", Provider: "Example Hosting", CloudService: "Compute", CloudRegion: "eu-test-1", CloudPrefix: "192.0.2.0/24", OriginASN: "AS64496", RPKIStatus: "valid"}},
		},
		Findings: []Finding{
			{ID: "test.pass", Severity: SeverityPass, Title: "Pass check", Summary: "pass evidence"},
			{ID: "test.info", Severity: SeverityInfo, Title: "Info check", Summary: "info evidence"},
			{ID: "test.warning", Severity: SeverityWarning, Title: "Evidence check", Summary: "schema evidence", Evidence: map[string]string{"owner": "example.test", "detail": "proof excerpt|pipe"}},
			{ID: "test.error", Severity: SeverityError, Title: "Error check", Summary: "error evidence"},
		},
		Errors: []OperationError{{Operation: OperationInvestigate, Kind: ErrorUnavailable, Message: "partial failure"}},
	}
}

func requireColoredReportToken(t *testing.T, format Format, output, token, color string) {
	t.Helper()
	want := "\x1b[1;38;5;" + color + "m" + token + "\x1b[0m"
	if !strings.Contains(output, want) {
		t.Errorf("%s does not contain distinctly colored %s token %q", format, token, want)
	}
}

func requireColoredReportHeading(t *testing.T, format Format, output, heading string) {
	t.Helper()
	if format == FormatTree {
		heading = "├── " + heading
	}
	want := "\x1b[1;38;5;81m" + heading + "\x1b[0m"
	if !strings.Contains(output, want) {
		t.Errorf("%s does not contain title-styled heading %q", format, want)
	}
}

func reportTableBlockLine(line string) bool {
	if isReportTableRow(line) {
		return true
	}
	if strings.HasPrefix(line, "┌") || strings.HasPrefix(line, "├") || strings.HasPrefix(line, "└") || strings.HasPrefix(line, "+") {
		return reportBorderOnly(line)
	}
	return false
}

func assertReportTableAlignment(t *testing.T, format Format, output string) {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(stripANSI(output), "\n"), "\n")
	blocks := 0
	for start := 0; start < len(lines); {
		if !reportTableBlockLine(lines[start]) {
			start++
			continue
		}
		end := start
		for end < len(lines) && reportTableBlockLine(lines[end]) {
			end++
		}
		if end-start >= 3 {
			blocks++
			want := dashboardDisplayWidth(lines[start])
			for index := start; index < end; index++ {
				if got := dashboardDisplayWidth(lines[index]); got != want {
					t.Errorf("%s table line %d width = %d, want %d: %q", format, index+1, got, want, lines[index])
				}
			}
		}
		start = end
	}
	if blocks == 0 {
		t.Errorf("%s alignment check found no rendered table", format)
	}
}

func assertPrettyErrorRows(t *testing.T, output string) {
	t.Helper()
	headerFound := false
	dataFound := false
	for _, line := range strings.Split(output, "\n") {
		plain := stripANSI(line)
		if strings.Contains(plain, "Operation") && strings.Contains(plain, "Kind") && strings.Contains(plain, "Message") {
			headerFound = true
			if strings.Contains(line, "\x1b[38;5;196m") {
				t.Errorf("partial-error column header was colored red: %q", line)
			}
		}
		if strings.Contains(plain, "partial failure") {
			dataFound = true
			if !strings.HasPrefix(line, "\x1b[38;5;196m│") {
				t.Errorf("partial-error data row is not red: %q", line)
			}
		}
	}
	if !headerFound || !dataFound {
		t.Fatalf("partial-error table is incomplete; header=%t data=%t", headerFound, dataFound)
	}
}

func assertTreeErrorRows(t *testing.T, output string) {
	t.Helper()
	headingFound := false
	dataFound := false
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "├── Partial errors") {
			headingFound = true
			if !strings.HasPrefix(line, "\x1b[1;38;5;81m") || strings.HasPrefix(line, "\x1b[38;5;196m") {
				t.Errorf("tree partial-error heading does not use title style: %q", line)
			}
		}
		if strings.Contains(line, "Operation: investigate") {
			dataFound = true
			if !strings.HasPrefix(line, "\x1b[38;5;196m│   ") || !strings.Contains(line, " Operation: investigate") {
				t.Errorf("tree partial-error data row is not red: %q", line)
			}
		}
	}
	if !headingFound || !dataFound {
		t.Fatalf("tree partial-error section is incomplete; heading=%t data=%t", headingFound, dataFound)
	}
	if heading, ok := reportTreeHeading("└── Partial errors"); !ok || heading != "Partial errors" {
		t.Fatalf("tree branch heading was not recognized: %q, %t", heading, ok)
	}
}

func assertGeekBoysHeaderStyling(t *testing.T, output string) {
	t.Helper()
	lines := strings.Split(output, "\n")
	if len(lines) < 3 {
		t.Fatalf("geekboys output is incomplete: %q", output)
	}
	if !strings.HasPrefix(lines[0], "\x1b[38;5;31m+") {
		t.Errorf("geekboys top border does not use border style: %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "\x1b[1;38;5;81m| INVESTIGATE - example.test") {
		t.Errorf("geekboys title line does not use title style: %q", lines[1])
	}
	if !strings.HasPrefix(lines[2], "\x1b[38;5;31m+") {
		t.Errorf("geekboys bottom border does not use border style: %q", lines[2])
	}
}

func TestReportTerminalANSIContractAndTreePresentation(t *testing.T) {
	report := schemaV6RenderFixture()
	severities := []struct {
		token string
		color string
	}{
		{"PASS", "42"}, {"INFO", "45"}, {"WARNING", "220"}, {"ERROR", "196"},
	}
	dnssecStates := []struct {
		token string
		color string
	}{
		{"secure", "42"}, {"insecure", "220"}, {"bogus", "196"},
	}
	for _, format := range []Format{FormatPretty, FormatTree, FormatGeekBoys} {
		t.Run(string(format), func(t *testing.T) {
			var colored bytes.Buffer
			if err := RenderReport(&colored, report, format, RenderOptions{Color: "always", Width: 180}); err != nil {
				t.Fatal(err)
			}
			output := colored.String()
			if !strings.Contains(output, "\x1b[") {
				t.Fatalf("%s color=always emitted no ANSI:\n%s", format, output)
			}
			for _, heading := range []string{
				"DNS secure.example.test A via 1.1.1.1:53",
				"DNS insecure.example.test A via https://cloudflare-dns.com/dns-query",
			} {
				requireColoredReportHeading(t, format, output, heading)
			}
			for _, severity := range severities {
				requireColoredReportToken(t, format, output, severity.token, severity.color)
			}
			for _, state := range dnssecStates {
				requireColoredReportToken(t, format, output, state.token, state.color)
				coloredState := "\x1b[1;38;5;" + state.color + "m" + state.token + "\x1b[0m"
				if count := strings.Count(output, coloredState); count != 1 {
					t.Errorf("%s colored %s as a DNSSEC state %d times, want exactly once", format, state.token, count)
				}
			}
			for _, uncorrupted := range []string{"RDAP secure DNS", "secure.example.test"} {
				if !strings.Contains(output, uncorrupted) {
					t.Errorf("%s split %q with ANSI styling", format, uncorrupted)
				}
			}
			if count := strings.Count(output, "\x1b[1;38;5;42msecure\x1b[0m"); count != 1 {
				t.Errorf("%s colored secure as a DNSSEC state %d times, want exactly once", format, count)
			}
			plain := stripANSI(output)
			assertFitsDisplayWidth(t, plain, 180)
			if format == FormatTree {
				assertTreeErrorRows(t, output)
			} else {
				assertReportTableAlignment(t, format, output)
			}
			if format == FormatPretty {
				assertPrettyErrorRows(t, output)
			}
			if format == FormatGeekBoys {
				assertGeekBoysHeaderStyling(t, output)
			}

			var uncolored bytes.Buffer
			if err := RenderReport(&uncolored, report, format, RenderOptions{Color: "never", Width: 180}); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(uncolored.String(), "\x1b[") {
				t.Fatalf("%s color=never emitted ANSI: %q", format, uncolored.String())
			}

			var automatic bytes.Buffer
			if err := RenderReport(&automatic, report, format, RenderOptions{Color: "auto", Width: 180}); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(automatic.String(), "\x1b[") {
				t.Fatalf("%s color=auto emitted ANSI for a non-terminal writer: %q", format, automatic.String())
			}
		})
	}

	var tree bytes.Buffer
	if err := RenderReport(&tree, report, FormatTree, RenderOptions{Color: "never", Width: 120}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tree.String(), "├── ") || !strings.Contains(tree.String(), "└── ") || strings.ContainsAny(tree.String(), "┌┐┬") {
		t.Fatalf("report tree is not a genuine indented tree:\n%s", tree.String())
	}

	var plain bytes.Buffer
	if err := RenderReport(&plain, report, FormatPlain, RenderOptions{Color: "always", Width: 120}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain.String(), "\x1b[") {
		t.Fatalf("plain output emitted ANSI: %q", plain.String())
	}
}

func TestReportTerminalAndMarkdownRenderSchemaV6Sections(t *testing.T) {
	report := schemaV6RenderFixture()
	markers := []string{
		"Registrar IANA ID", "4242", "abuse@example.test", "+1.555.0100", "Redactions", "Registrant Name", "key tags 12345", "https://rdap.parent.test/domain/example.test",
		"DNSSEC hygiene", "RSASHA1", "SHA-1", "NSEC3", "CDS consistency", "Delegation health", "SOA serials", "Lame servers", "TCP failures", "Prefix diversity", "Resolver consensus", "consensus split",
		"SPF analysis", "Void lookups", "PermError", "DMARC policy", "reports.example.net=authorized", "MTA-STS", "mail.example.test=yes", "DANE TLSA", "Null MX",
		"CN=Test CA", "CN=example.test", "OCSP yes · SCT 2", "certificate expired", "max-age 31536000", "HTTP/3 advertised", "Globalping remote probes", "Frankfurt, DE", "mtr output",
		"security.txt", "mailto:security@example.test", "Network security attribution", "confirmed", "Compute", "eu-test-1", "192.0.2.0/24", "AS64496", "valid", "proof excerpt",
	}
	for _, format := range []Format{FormatPretty, FormatTree, FormatGeekBoys, FormatPlain, FormatMarkdown} {
		t.Run(string(format), func(t *testing.T) {
			var output bytes.Buffer
			if err := RenderReport(&output, report, format, RenderOptions{Color: "never", Width: 180}); err != nil {
				t.Fatal(err)
			}
			text := stripANSI(output.String())
			for _, marker := range markers {
				if !strings.Contains(text, marker) {
					t.Errorf("%s omitted %q:\n%s", format, marker, text)
				}
			}
		})
	}
}

func TestReportCSVSchemaV6ColumnsAndFormulaSanitization(t *testing.T) {
	header := ReportCSVHeader()
	wantPrefix := []string{"TARGET", "KIND", "REGISTRATION_DOMAIN", "OPERATION", "PROTOCOL", "AUTHORITY", "REGISTRAR", "REGISTRY", "REGISTERED", "UPDATED", "EXPIRES", "DNSSEC", "STATUS", "NAMESERVERS", "DNS_RECORDS", "FINDINGS", "ERRORS", "OBSERVED_AT", "STACK_SUMMARY", "TECHNOLOGIES", "NETWORK_PROVIDER", "DNS_PROVIDER", "MAIL_PROVIDER", "RELATED_COUNT", "HOMEPAGE_URL", "HOMEPAGE_STATUS", "HOMEPAGE_SUMMARY"}
	if len(header) != len(wantPrefix)+6 {
		t.Fatalf("header length = %d, want %d", len(header), len(wantPrefix)+6)
	}
	for index, want := range wantPrefix {
		if header[index] != want {
			t.Fatalf("header[%d] = %q, want %q", index, header[index], want)
		}
	}
	for index, want := range []string{"TLS_VERIFIED", "TLS_EXPIRES", "MAIL_AUTH", "CLOUD_RANGES", "RPKI_STATUS", "SECURITY_TXT"} {
		if header[len(wantPrefix)+index] != want {
			t.Fatalf("schema-v6 header[%d] = %q, want %q", len(wantPrefix)+index, header[len(wantPrefix)+index], want)
		}
	}

	report := schemaV6RenderFixture()
	report.Subject.Canonical = "=cmd|'/c calc'!A1"
	report.Registration.Object.Registrar = "+evil"
	row := ReportCSVRow(report)
	if row[0] != "'=cmd|'/c calc'!A1" || row[6] != "'+evil" {
		t.Fatalf("dangerous CSV cells were not sanitized: %#v", row)
	}
	for _, test := range []struct {
		cell string
		want string
	}{
		{"-x", "'-x"}, {"@x", "'@x"}, {"\tx", "'\tx"}, {"\rx", "'\rx"}, {"safe", "safe"},
	} {
		if got := sanitizeSpreadsheetCell(test.cell); got != test.want {
			t.Errorf("sanitizeSpreadsheetCell(%q) = %q, want %q", test.cell, got, test.want)
		}
	}
	columns := make(map[string]int)
	for index, name := range header {
		columns[name] = index
	}
	if row[columns["TLS_VERIFIED"]] != "false" || row[columns["TLS_EXPIRES"]] != "2031-05-06" || !strings.Contains(row[columns["MAIL_AUTH"]], "dmarc p=reject") || !strings.Contains(row[columns["CLOUD_RANGES"]], "Compute") || row[columns["RPKI_STATUS"]] != "valid" || !strings.Contains(row[columns["SECURITY_TXT"]], "security@example.test") {
		t.Fatalf("schema-v6 CSV values = %#v", row)
	}

	var output bytes.Buffer
	if err := RenderReport(&output, report, FormatCSV, RenderOptions{}); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&output).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || len(rows[1]) != len(header) || rows[1][0] != row[0] {
		t.Fatalf("rendered CSV rows = %#v", rows)
	}
}
func TestBatchCSVOutputsUseSpreadsheetSanitization(t *testing.T) {
	result := sampleResult()
	result.Object.Registrar = "+evil-registrar"
	batch := BatchResult{Items: []BatchItem{
		{Input: "=evil-target", Result: &result},
		{Input: "safe.test", Error: &BatchError{Kind: ErrorInvalidInput, Message: "invalid"}},
	}}

	var legacy bytes.Buffer
	if err := RenderBatch(&legacy, batch, FormatCSV, BatchRenderOptions{}); err != nil {
		t.Fatal(err)
	}
	legacyRows, err := csv.NewReader(&legacy).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(legacyRows) != 3 || legacyRows[1][0] != "'=evil-target" || legacyRows[1][2] != "'+evil-registrar" {
		t.Fatalf("legacy batch CSV rows = %#v", legacyRows)
	}

	var projected bytes.Buffer
	if err := RenderBatch(&projected, batch, FormatCSV, BatchRenderOptions{Fields: []ProjectionField{FieldRegistrar}}); err != nil {
		t.Fatal(err)
	}
	projectedRows, err := csv.NewReader(&projected).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(projectedRows) != 3 || projectedRows[1][0] != "'=evil-target" || projectedRows[1][1] != "'+evil-registrar" {
		t.Fatalf("projected batch CSV rows = %#v", projectedRows)
	}
}

func TestReportANSIWaitsForHeaderDividerBeforeColoringErrorRows(t *testing.T) {
	report := Report{Operation: OperationInvestigate, Subject: Subject{Canonical: "example.test"}, Errors: []OperationError{{Operation: OperationInvestigate, Kind: ErrorUnavailable, Message: "partial failure"}}}
	var output bytes.Buffer
	if err := RenderReport(&output, report, FormatPretty, RenderOptions{Color: "always", Width: 29}); err != nil {
		t.Fatal(err)
	}
	inErrors := false
	borderCount := 0
	wrappedHeader := false
	redData := false
	for _, line := range strings.Split(output.String(), "\n") {
		plain := stripANSI(line)
		if plain == "Partial errors" {
			inErrors = true
			continue
		}
		if !inErrors {
			continue
		}
		if reportBorderOnly(plain) {
			borderCount++
			continue
		}
		if !isReportTableRow(plain) {
			continue
		}
		if borderCount == 1 {
			wrappedHeader = wrappedHeader || strings.Contains(plain, "Operat")
			if strings.Contains(line, "\x1b[38;5;196m") {
				t.Fatalf("wrapped partial-error header line was colored red: %q", line)
			}
			continue
		}
		if (strings.Contains(plain, "partial") || strings.Contains(plain, "failure")) && strings.HasPrefix(line, "\x1b[38;5;196m") {
			redData = true
		}
	}
	if !wrappedHeader || !redData || borderCount < 3 {
		t.Fatalf("incomplete wrapped-header regression fixture: header=%t data=%t borders=%d\n%s", wrappedHeader, redData, borderCount, output.String())
	}
}

func TestSchemaV6RendererEdgeGuards(t *testing.T) {
	headingLines := []string{"", "DNS example.test A via resolver=one", "┌────────┐"}
	if !reportTableHeading(headingLines, 1) {
		t.Fatal("table heading containing '=' was not recognized")
	}
	headingLines[0] = "not blank"
	if reportTableHeading(headingLines, 1) {
		t.Fatal("table heading without a preceding blank line was recognized")
	}

	rows := dnssecHygieneRows(&DNSSECHygiene{WeakAlgorithms: []string{"RSASHA1 (5)"}})
	for _, row := range rows {
		if row[0] == "CDS consistency" {
			t.Fatalf("empty CDS consistency was rendered: %#v", rows)
		}
	}

	report := Report{Diagnosis: &DiagnosisReport{DMARC: &DMARCAnalysis{Policy: "reject"}}}
	value := reportMailAuthCSVValue(report)
	if strings.Contains(value, "sp=") {
		t.Fatalf("empty DMARC subdomain policy rendered in CSV mail auth value %q", value)
	}
	if !strings.Contains(value, "dmarc p=reject") {
		t.Fatalf("DMARC policy missing from CSV mail auth value %q", value)
	}
	dmarcRows := dmarcAnalysisRows(&DMARCAnalysis{Policy: "reject"})
	if len(dmarcRows) == 0 || strings.Contains(dmarcRows[0][1], "sp=") {
		t.Fatalf("empty DMARC subdomain policy rendered in analysis rows %#v", dmarcRows)
	}

	securityRows := networkSecurityRows([]NetworkObservation{
		{Address: "192.0.2.1"},
		{Address: "192.0.2.2", FCrDNS: "confirmed"},
	})
	if len(securityRows) != 1 || securityRows[0][0] != "192.0.2.2" {
		t.Fatalf("empty network security rows were not skipped: %#v", securityRows)
	}
}
