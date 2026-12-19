package guiapi

import (
	"encoding/csv"
	"slices"
	"strings"
	"testing"

	"github.com/Alex9001/whodis/v2"
)

func TestRenderExportCSVUsesNormalizedFieldsAndEscapesValues(t *testing.T) {
	batch := whodis.BatchResult{SchemaVersion: 1, Items: []whodis.BatchItem{{
		Input: "example.com",
		Result: &whodis.LookupResult{
			Route: whodis.RouteDecision{Protocol: whodis.ProtocolRDAP},
			Object: whodis.Object{
				Registrar: "Example, Inc.",
				Events:    []whodis.Event{{Action: "expiration", Date: "2030-01-02T03:04:05Z"}},
			},
		},
	}}}
	rendered, err := renderExport(batch, exportParams{Format: "csv"})
	if err != nil {
		t.Fatalf("renderExport() error = %v", err)
	}
	rows, err := csv.NewReader(strings.NewReader(rendered.Content)).ReadAll()
	if err != nil {
		t.Fatalf("CSV parse error = %v", err)
	}
	if len(rows) != 2 || len(rows[1]) != 5 {
		t.Fatalf("CSV rows = %#v", rows)
	}
	if rows[1][1] != "2030-01-02T03:04:05Z" || rows[1][2] != "Example, Inc." || rows[1][3] != "rdap" {
		t.Fatalf("CSV data row = %#v", rows[1])
	}
	if rendered.MIME != "text/csv" || rendered.Extension != "csv" {
		t.Fatalf("export metadata = %+v", rendered)
	}
}

func TestRenderExportRejectsUnknownField(t *testing.T) {
	_, err := renderExport(whodis.BatchResult{}, exportParams{Format: "csv", Fields: []string{"made-up"}})
	if err == nil {
		t.Fatal("renderExport() accepted an unknown field")
	}
}

func TestRenderReportExportCSVUsesCanonicalColumns(t *testing.T) {
	batch := whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{{
		Operation: whodis.OperationDiagnose,
		Subject:   whodis.Subject{Canonical: "example.com"},
		Registration: &whodis.RegistrationResult{Object: whodis.Object{
			Registrar: "Example, Inc.", Events: []whodis.Event{{Action: "expiration", Date: "2030-01-02T03:04:05Z"}},
		}},
		Diagnosis: &whodis.DiagnosisReport{Findings: []whodis.Finding{{ID: "dns.inventory", Severity: whodis.SeverityWarning, Title: "DNS inventory"}}, DNS: &whodis.DNSOperationResult{
			Inventory: &whodis.DNSResult{Records: []whodis.DNSRecord{{Name: "example.com", Type: "A", Value: "192.0.2.1"}}},
		}},
	}}}
	rendered, err := renderReportExport(batch, exportParams{Format: "csv"})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(rendered.Content)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || !slices.Equal(rows[0], whodis.ReportCSVHeader()) || rows[1][0] != "example.com" || rows[1][10] != "2030-01-02T03:04:05Z" || rows[1][6] != "Example, Inc." || rows[1][14] != "1" || rows[1][15] != "warning: DNS inventory" {
		t.Fatalf("CSV rows = %#v", rows)
	}
}

func TestSpreadsheetTextCells(t *testing.T) {
	for _, format := range []string{"csv", "tsv"} {
		for _, value := range []string{"=text", "+text", "-text", "@text", "\ttext", "\rtext"} {
			batch := whodis.BatchReport{Reports: []whodis.Report{{Subject: whodis.Subject{Canonical: value}, Registration: &whodis.RegistrationResult{Object: whodis.Object{Registrar: value}}}}}
			report, err := renderReportExport(batch, exportParams{Format: format})
			if err != nil {
				t.Fatal(err)
			}
			legacy, err := renderExport(whodis.BatchResult{Items: []whodis.BatchItem{{Input: value}}}, exportParams{Format: format})
			if err != nil {
				t.Fatal(err)
			}
			for i, rendered := range []exportResult{report, legacy} {
				reader := csv.NewReader(strings.NewReader(rendered.Content))
				if format == "tsv" {
					reader.Comma = '\t'
				}
				rows, err := reader.ReadAll()
				if err != nil {
					t.Fatal(err)
				}
				if rows[1][0] != "'"+value || (i == 0 && (!slices.Equal(rows[0], whodis.ReportCSVHeader()) || rows[1][6] != "'"+value || rows[1][14] != "0" || rows[1][16] != "")) {
					t.Fatalf("%s rows %#v", format, rows)
				}
			}
		}
	}
}

func TestPrivacyRedactedReportExport(t *testing.T) {
	batch := whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{{
		SchemaVersion: whodis.ReportSchemaVersion,
		Operation:     whodis.OperationInvestigate,
		Subject:       whodis.Subject{Original: "example.com", Canonical: "example.com"},
		Registration: &whodis.RegistrationResult{
			Route: whodis.RouteDecision{Protocol: whodis.ProtocolRDAP, Endpoint: "https://user:password@rdap.example.test/domain?token=abc#fragment"},
			Object: whodis.Object{Extras: map[string][]string{"Registrant Street": {"2 Example Street"}}, Entities: []whodis.Entity{{
				Email: "admin@example.com", Phone: "+1-555-0100", Address: []string{"1 Example Street"},
				Entities: []whodis.Entity{{Email: "nested@example.com"}},
			}}},
			Sources: []whodis.Source{{Protocol: whodis.ProtocolRDAP, Endpoint: "https://rdap.example.test/", Raw: "registry raw"}},
		},
		DNS: &whodis.DNSOperationResult{Messages: []whodis.DNSMessage{{Resolver: "10.0.0.1:53", Server: "10.0.0.1", Raw: []byte{1, 2, 3}, Error: "authorization=Bearer abc123; downstream Bearer def456"}, {Resolver: "https://resolver.example.test/private", Error: "access_token=hidden123"}}},
		Investigation: &whodis.InvestigationReport{SecurityTxt: &whodis.SecurityTxtProfile{Contact: []string{"tel:+15551234"}}, Components: []whodis.StackComponent{{
			Name: "Example", Evidence: []whodis.InvestigationEvidence{{Field: "Authorization", Value: "Bearer abc123"}},
		}}},
	}}}
	for _, format := range []string{"json", "yaml", "ndjson", "markdown", "plain", "csv", "tsv"} {
		rendered, err := renderReportExport(batch, exportParams{Format: format, PrivacyRedact: true})
		if err != nil {
			t.Fatalf("%s privacy export error = %v", format, err)
		}
		for _, sensitive := range []string{"admin@example.com", "nested@example.com", "+1-555-0100", "1 Example Street", "2 Example Street", "tel:+15551234", "10.0.0.1", "resolver.example.test", "hidden123", "AQID", "abc123", "def456", "user:password", "registry raw"} {
			if strings.Contains(rendered.Content, sensitive) {
				t.Fatalf("%s privacy export leaked %q:\n%s", format, sensitive, rendered.Content)
			}
		}
	}
	redacted, err := renderReportExport(batch, exportParams{Format: "json", PrivacyRedact: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(redacted.Content, "[redacted]") || !strings.Contains(redacted.Content, "[redacted-endpoint]") || strings.Contains(redacted.Content, "token=abc") {
		t.Fatalf("redaction markers missing from %s", redacted.Content)
	}
	if _, err := renderReportExport(batch, exportParams{Format: "raw", PrivacyRedact: true}); err == nil {
		t.Fatal("raw privacy export was accepted")
	}
}

func TestPrivacyRedactionDoesNotMutateSourceBatch(t *testing.T) {
	entity := whodis.Entity{Email: "admin@example.com", Phone: "+1-555-0100", Address: []string{"1 Example Street"}}
	batch := whodis.BatchReport{Reports: []whodis.Report{{Registration: &whodis.RegistrationResult{Object: whodis.Object{Entities: []whodis.Entity{entity}}}}}}
	if _, err := renderReportExport(batch, exportParams{Format: "json", PrivacyRedact: true}); err != nil {
		t.Fatal(err)
	}
	got := batch.Reports[0].Registration.Object.Entities[0]
	if got.Email != entity.Email || got.Phone != entity.Phone || got.Address[0] != entity.Address[0] {
		t.Fatalf("source batch was mutated: %+v", got)
	}
}
