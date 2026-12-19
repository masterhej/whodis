package whodis

import (
	"strings"
	"testing"
	"time"
)

func pivotTestReport() Report {
	return Report{
		SchemaVersion: ReportSchemaVersion,
		Operation:     OperationInvestigate,
		Subject:       Subject{Original: "EXAMPLE.TEST", Canonical: "example.test", Kind: SubjectRegistrableDomain, RegistrationDomain: "example.test"},
		ObservedAt:    time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Registration: &RegistrationResult{Object: Object{
			Handle:      "domain-1",
			ASN:         "64500",
			Nameservers: []string{"NS1.EXAMPLE.TEST.", "ns1.example.test"},
			Entities:    []Entity{{Handle: "registrant-1", Entities: []Entity{{Handle: "nested-1"}}}},
		}},
		DNS: &DNSOperationResult{
			Inventory: &DNSResult{Records: []DNSRecord{
				{Type: "A", Value: "192.0.2.10"}, {Type: "AAAA", Value: "2001:db8::10"},
				{Type: "MX", Value: "10 MAIL.EXAMPLE.TEST."}, {Type: "NS", Value: "ns2.example.test."},
				{Type: "CNAME", Value: "cdn.example.test."}, {Type: "PTR", Value: "host.example.test."},
			}},
			Messages: []DNSMessage{{Answer: []DNSRecord{{Type: "A", Value: "192.0.2.10"}, {Type: "CNAME", Value: "answer.example.test"}}}},
		},
		Diagnosis: &DiagnosisReport{
			TLS:          []TLSProbe{{DNSNames: []string{"www.example.test", "example.test"}, NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}},
			Reachability: []AddressProbe{{Address: "192.0.2.10"}},
			HTTP:         []HTTPProbe{{Address: "2001:db8::10"}},
			Findings:     []Finding{{ID: "tls.expiry", Severity: SeverityWarning, Title: "Certificate expiry", Summary: "summary"}},
		},
		Investigation: &InvestigationReport{
			Networks: []NetworkObservation{{Address: "192.0.2.20", PTR: []string{"ptr.example.test."}, OriginASN: "AS64501"}},
			Related:  []RelatedObservation{{Hostname: "related.example.test."}},
		},
		Findings: []Finding{{ID: "root.finding", Severity: SeverityInfo, Title: "Root", Summary: "root"}},
	}
}

func pivotValues(items []PivotItem, kind string) []string {
	var values []string
	for _, item := range items {
		if item.Kind == kind {
			values = append(values, item.Value)
		}
	}
	return values
}

func joinedPivotValues(items []PivotItem, kind string) string {
	return strings.Join(pivotValues(items, kind), ",")
}

func TestExtractPivotsAllEvidenceKinds(t *testing.T) {
	items := ExtractPivots([]Report{pivotTestReport()}, []string{"all"})
	tests := map[string]string{
		"ip":      "192.0.2.10,2001:db8::10,192.0.2.20",
		"ns":      "ns1.example.test,ns2.example.test",
		"mx":      "mail.example.test",
		"asn":     "AS64500,AS64501",
		"handle":  "DOMAIN-1,REGISTRANT-1,NESTED-1",
		"san":     "www.example.test,example.test",
		"cname":   "cdn.example.test,answer.example.test",
		"ptr":     "host.example.test,ptr.example.test",
		"related": "related.example.test",
	}
	for kind, want := range tests {
		if got := joinedPivotValues(items, kind); got != want {
			t.Fatalf("%s pivots = %q, want %q (all=%#v)", kind, got, want, items)
		}
	}
	for _, item := range items {
		if item.Source == "" || item.FromTarget != "example.test" {
			t.Fatalf("pivot provenance incomplete: %#v", item)
		}
	}
}

func TestExtractPivotsFiltersKindsAndDeduplicatesCanonically(t *testing.T) {
	report := pivotTestReport()
	items := ExtractPivots([]Report{report, report}, []string{"ip,mx", "ns"})
	if got := joinedPivotValues(items, "ip"); got != "192.0.2.10,2001:db8::10,192.0.2.20" {
		t.Fatalf("ip pivots = %q", got)
	}
	if len(items) != len(deduplicatePivots(items)) {
		t.Fatalf("duplicate pivots returned: %#v", items)
	}
	for _, item := range items {
		switch item.Kind {
		case "ip", "mx", "ns":
		default:
			t.Fatalf("unrequested pivot kind in %#v", item)
		}
	}
	if got := joinedPivotValues(items, "mx"); got != "mail.example.test" {
		t.Fatalf("mx pivot canonicalization = %q", got)
	}
	if ExtractPivots([]Report{report}, []string{"unknown"}) != nil {
		t.Fatal("unknown pivot kind produced items")
	}
}

func TestProjectReportFieldsDotPathsIndicesAndWildcards(t *testing.T) {
	projected := ProjectReportFields(pivotTestReport(), []string{
		"subject.canonical",
		"registration.object.registrar",
		"diagnosis.tls.0.not_after",
		"findings.*.id",
		"diagnosis.findings.*.severity",
		"missing.path",
	})
	if projected["subject.canonical"] != "example.test" {
		t.Fatalf("subject projection = %#v", projected["subject.canonical"])
	}
	if projected["registration.object.registrar"] != nil {
		t.Fatalf("missing registrar projection = %#v", projected["registration.object.registrar"])
	}
	if projected["diagnosis.tls.0.not_after"] != "2027-01-01T00:00:00Z" {
		t.Fatalf("TLS projection = %#v", projected["diagnosis.tls.0.not_after"])
	}
	ids, ok := projected["findings.*.id"].([]any)
	if !ok || len(ids) != 1 || ids[0] != "root.finding" {
		t.Fatalf("wildcard ids = %#v", projected["findings.*.id"])
	}
	severities, ok := projected["diagnosis.findings.*.severity"].([]any)
	if !ok || len(severities) != 1 || severities[0] != "warning" {
		t.Fatalf("nested wildcard severities = %#v", projected["diagnosis.findings.*.severity"])
	}
	if projected["missing.path"] != nil {
		t.Fatalf("missing path = %#v", projected["missing.path"])
	}
}

func TestProjectReportFieldsNumericArrayAndArrayLeaf(t *testing.T) {
	projected := ProjectReportFields(pivotTestReport(), []string{
		"investigation.networks.0.origin_asn",
		"registration.object.nameservers",
		"dns.inventory.records.*.type",
	})
	if projected["investigation.networks.0.origin_asn"] != "AS64501" {
		t.Fatalf("numeric array projection = %#v", projected["investigation.networks.0.origin_asn"])
	}
	nameservers, ok := projected["registration.object.nameservers"].([]any)
	if !ok || len(nameservers) != 2 {
		t.Fatalf("array leaf projection = %#v", projected["registration.object.nameservers"])
	}
	types, ok := projected["dns.inventory.records.*.type"].([]any)
	if !ok || len(types) != 6 || types[0] != "A" || types[5] != "PTR" {
		t.Fatalf("record type wildcard projection = %#v", projected["dns.inventory.records.*.type"])
	}
}
