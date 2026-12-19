package whodis

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func bundleTestBatch() BatchReport {
	return BatchReport{SchemaVersion: ReportSchemaVersion, Reports: []Report{{
		SchemaVersion: ReportSchemaVersion,
		Operation:     OperationInspect,
		Subject:       Subject{Original: "example.test", Canonical: "example.test", Kind: SubjectRegistrableDomain},
		ObservedAt:    time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Registration: &RegistrationResult{
			Object: Object{
				Name:        "example.test",
				Entities:    []Entity{{Handle: "contact-1", Email: "admin@example.test", Phone: "+1 555 0100", Address: []string{"1 Example Street"}, Entities: []Entity{{Email: "nested@example.test"}}}},
				Extras:      map[string][]string{"abuse-mailbox": {"abuse@example.test"}, "registry": {"Test Registry"}},
				Nameservers: []string{"ns1.example.test"},
			},
			Sources: []Source{{Protocol: ProtocolRDAP, Endpoint: "https://rdap.example.test/domain/example.test", Authority: "rdap.example.test", Raw: "{\"registry\":true}"}},
		},
		DNS: &DNSOperationResult{Messages: []DNSMessage{{Resolver: "udp://192.168.1.1:53", Server: "192.168.1.1:53", Answer: []DNSRecord{{Type: "A", Value: "192.0.2.1"}}}}},
		Investigation: &InvestigationReport{SecurityTxt: &SecurityTxtProfile{
			Contact: []string{"mailto:security@example.test", "https://example.test/security", "+1 555 0100"},
		}},
		Findings: []Finding{{ID: "test", Severity: SeverityInfo, Title: "technical", Evidence: map[string]string{"contact": "admin@example.test", "record": "192.0.2.1"}}},
	}}}
}

func manifestEntry(manifest BundleManifest, path string) BundleFile {
	for _, file := range manifest.Files {
		if file.Path == path {
			return file
		}
	}
	return BundleFile{}
}

func checksumPayload(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func TestWriteEvidenceBundleDirectoryWithManifestAndRawSource(t *testing.T) {
	destination := filepath.Join(t.TempDir(), "evidence")
	manifest, err := WriteEvidenceBundle(destination, bundleTestBatch(), BundleOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Redacted || manifest.WhodisVersion == "" || manifest.CreatedAt.Location() != time.UTC {
		t.Fatalf("manifest metadata = %#v", manifest)
	}
	reportPayload, err := os.ReadFile(filepath.Join(destination, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	rawName := "0-rdap-rdap.example.test.txt"
	rawPayload, err := os.ReadFile(filepath.Join(destination, "raw", rawName))
	if err != nil {
		t.Fatal(err)
	}
	if string(rawPayload) != "{\"registry\":true}" {
		t.Fatalf("raw payload = %q", rawPayload)
	}
	for path, payload := range map[string][]byte{"report.json": reportPayload, "raw/" + rawName: rawPayload} {
		entry := manifestEntry(manifest, path)
		if entry.SHA256 != checksumPayload(payload) || entry.Size != int64(len(payload)) {
			t.Fatalf("manifest entry for %s = %#v, payload size %d", path, entry, len(payload))
		}
	}
	manifestPayload, err := os.ReadFile(filepath.Join(destination, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var decoded BundleManifest
	if err := json.Unmarshal(manifestPayload, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Files) != 2 {
		t.Fatalf("decoded manifest files = %#v", decoded.Files)
	}
}

func TestWriteEvidenceBundleZipAndRefusesOverwrite(t *testing.T) {
	destination := filepath.Join(t.TempDir(), "evidence.zip")
	manifest, err := WriteEvidenceBundle(destination, bundleTestBatch(), BundleOptions{})
	if err != nil {
		t.Fatal(err)
	}
	archive, err := zip.OpenReader(destination)
	if err != nil {
		t.Fatal(err)
	}
	contents := map[string]string{}
	for _, file := range archive.File {
		reader, err := file.Open()
		if err != nil {
			_ = archive.Close()
			t.Fatal(err)
		}
		payload, err := io.ReadAll(reader)
		_ = reader.Close()
		if err != nil {
			_ = archive.Close()
			t.Fatal(err)
		}
		contents[file.Name] = string(payload)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"report.json", "manifest.json", "raw/0-rdap-rdap.example.test.txt"} {
		if _, exists := contents[name]; !exists {
			t.Fatalf("zip archive lacks %s; entries %#v", name, contents)
		}
	}
	entry := manifestEntry(manifest, "report.json")
	if entry.SHA256 != checksumPayload([]byte(contents["report.json"])) {
		t.Fatalf("zip report checksum mismatch: %#v", entry)
	}
	if _, err := WriteEvidenceBundle(destination, bundleTestBatch(), BundleOptions{}); err == nil {
		t.Fatal("existing zip destination was overwritten without Force")
	}
	if _, err := WriteEvidenceBundle(destination, bundleTestBatch(), BundleOptions{Force: true}); err != nil {
		t.Fatalf("forced zip rewrite: %v", err)
	}
}

func TestWriteEvidenceBundleRedactsPIIAndOmitsRaw(t *testing.T) {
	destination := filepath.Join(t.TempDir(), "redacted")
	manifest, err := WriteEvidenceBundle(destination, bundleTestBatch(), BundleOptions{Redact: true})
	if err != nil {
		t.Fatal(err)
	}
	if !manifest.Redacted || len(manifest.Files) != 1 || manifest.Files[0].Path != "report.json" {
		t.Fatalf("redacted manifest = %#v", manifest)
	}
	if _, err := os.Lstat(filepath.Join(destination, "raw")); !os.IsNotExist(err) {
		t.Fatalf("redacted bundle should omit empty raw directory, stat error = %v", err)
	}
	payload, err := os.ReadFile(filepath.Join(destination, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(payload)
	for _, secret := range []string{"admin@example.test", "nested@example.test", "abuse@example.test", "555 0100", "Example Street", "192.168.1.1", "registry\":true"} {
		if strings.Contains(text, secret) {
			t.Fatalf("redacted report contains %q:\n%s", secret, text)
		}
	}
	for _, preserved := range []string{"ns1.example.test", "192.0.2.1", "Test Registry", "https://example.test/security", "technical"} {
		if !strings.Contains(text, preserved) {
			t.Fatalf("redacted report lost technical value %q:\n%s", preserved, text)
		}
	}
}

func TestRedactBatchReportDoesNotMutateInput(t *testing.T) {
	batch := bundleTestBatch()
	redacted := RedactBatchReport(batch)
	entity := redacted.Reports[0].Registration.Object.Entities[0]
	if entity.Email != "" || entity.Phone != "" || len(entity.Address) != 0 || entity.Entities[0].Email != "" {
		t.Fatalf("entity was not redacted: %#v", entity)
	}
	original := batch.Reports[0].Registration.Object.Entities[0]
	if original.Email != "admin@example.test" || original.Phone == "" || len(original.Address) != 1 {
		t.Fatalf("input batch was mutated: %#v", original)
	}
	if redacted.Reports[0].DNS.Messages[0].Resolver != "[redacted]" {
		t.Fatalf("private resolver was not redacted: %#v", redacted.Reports[0].DNS.Messages[0])
	}
	if redacted.Reports[0].Investigation.SecurityTxt.Contact[0] != "https://example.test/security" {
		t.Fatalf("security contacts = %#v", redacted.Reports[0].Investigation.SecurityTxt.Contact)
	}
}

func TestWriteEvidenceBundleExistingDirectoryRules(t *testing.T) {
	destination := filepath.Join(t.TempDir(), "evidence")
	if err := os.MkdirAll(destination, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteEvidenceBundle(destination, bundleTestBatch(), BundleOptions{}); err != nil {
		t.Fatalf("empty existing directory should be usable: %v", err)
	}
	if _, err := WriteEvidenceBundle(destination, bundleTestBatch(), BundleOptions{}); err == nil {
		t.Fatal("non-empty evidence directory accepted without force")
	}
	if _, err := WriteEvidenceBundle(destination, bundleTestBatch(), BundleOptions{Force: true}); err != nil {
		t.Fatalf("forced directory rewrite: %v", err)
	}
}

func TestWriteEvidenceBundleForcedRedactionRemovesStaleRawFiles(t *testing.T) {
	destination := filepath.Join(t.TempDir(), "evidence")
	if _, err := WriteEvidenceBundle(destination, bundleTestBatch(), BundleOptions{}); err != nil {
		t.Fatal(err)
	}
	rawEntries, err := os.ReadDir(filepath.Join(destination, "raw"))
	if err != nil || len(rawEntries) == 0 {
		t.Fatalf("unredacted bundle raw entries = %#v, %v; want raw evidence", rawEntries, err)
	}

	manifest, err := WriteEvidenceBundle(destination, bundleTestBatch(), BundleOptions{Redact: true, Force: true})
	if err != nil {
		t.Fatalf("forced redacted rewrite: %v", err)
	}
	if !manifest.Redacted || len(manifest.Files) != 1 || manifest.Files[0].Path != "report.json" {
		t.Fatalf("forced redacted manifest = %#v", manifest)
	}
	rawEntries, err = os.ReadDir(filepath.Join(destination, "raw"))
	if err == nil {
		if len(rawEntries) != 0 {
			t.Fatalf("stale raw files remain after forced redaction: %#v", rawEntries)
		}
	} else if !os.IsNotExist(err) {
		t.Fatalf("could not inspect raw evidence directory after rewrite: %v", err)
	}
}

func TestRedactReportStripsDNSWireConsensusTraceAndRegistrationRoutes(t *testing.T) {
	report := Report{
		SchemaVersion: ReportSchemaVersion,
		Operation:     OperationDiagnose,
		Subject:       Subject{Canonical: "example.test", Kind: SubjectRegistrableDomain},
		Registration: &RegistrationResult{
			Route: RouteDecision{
				Protocol:   ProtocolRDAP,
				Endpoint:   "https://rdap.local/domain/example.test",
				Alternates: []string{"https://100.100.100.100/rdap/", "https://rdap.public.test/"},
			},
			FallbackFrom: &RouteDecision{
				Protocol:   ProtocolWHOIS,
				Endpoint:   "192.168.1.53:43",
				Alternates: []string{"whois.internal:43"},
			},
			Object: Object{
				Extras: map[string][]string{
					"abuse-mailbox": {"abuse@example.test"},
					"notes":         {"contact ops@example.test", "public-note"},
				},
			},
		},
		DNS: &DNSOperationResult{
			Messages: []DNSMessage{{
				Resolver: "100.100.100.100:53",
				Server:   "192.168.1.1:53",
				Raw:      []byte{0xde, 0xad, 0xbe, 0xef},
			}},
			ConsensusGroups: []DNSConsensusGroup{{
				Name:      "example.test",
				Type:      "A",
				Resolvers: []string{"192.168.1.1:53", "100.100.100.100:53", "1.1.1.1:53"},
			}},
			Trace: []DNSTraceHop{{
				Zone:   "example.test",
				Server: "192.168.1.1:53",
			}},
			Remote: []RemoteDNSMeasurement{{
				Resolver: "192.168.1.1",
				Raw:      "raw remote trace output",
			}},
		},
	}

	redacted := RedactReport(report)
	if redacted.Registration.Route.Endpoint != "[redacted]" || redacted.Registration.Route.Alternates[0] != "[redacted]" || redacted.Registration.Route.Alternates[1] != "https://rdap.public.test/" {
		t.Fatalf("registration route not redacted properly: %#v", redacted.Registration.Route)
	}
	if redacted.Registration.FallbackFrom.Endpoint != "[redacted]" || redacted.Registration.FallbackFrom.Alternates[0] != "[redacted]" {
		t.Fatalf("registration fallback route not redacted properly: %#v", redacted.Registration.FallbackFrom)
	}
	if _, exists := redacted.Registration.Object.Extras["abuse-mailbox"]; exists {
		t.Fatalf("empty redacted extra key should be deleted: %#v", redacted.Registration.Object.Extras)
	}
	if got := redacted.Registration.Object.Extras["notes"]; len(got) != 1 || got[0] != "public-note" {
		t.Fatalf("mixed extra notes should compact redacted items: %#v", got)
	}
	if len(redacted.DNS.Messages[0].Raw) != 0 || redacted.DNS.Messages[0].Resolver != "[redacted]" {
		t.Fatalf("DNS message raw/CGNAT resolver not redacted: %#v", redacted.DNS.Messages[0])
	}
	if got := redacted.DNS.ConsensusGroups[0].Resolvers; got[0] != "[redacted]" || got[1] != "[redacted]" || got[2] != "1.1.1.1:53" {
		t.Fatalf("DNS consensus group resolvers not redacted: %#v", got)
	}
	if redacted.DNS.Trace[0].Server != "[redacted]" {
		t.Fatalf("DNS trace server not redacted: %#v", redacted.DNS.Trace[0])
	}
	if redacted.DNS.Remote[0].Raw != "" || redacted.DNS.Remote[0].Resolver != "[redacted]" {
		t.Fatalf("DNS remote raw/resolver not redacted: %#v", redacted.DNS.Remote[0])
	}
}
