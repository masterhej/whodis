package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Alex9001/whodis/v2"
)

func snapshotFixture(t *testing.T, ttl uint32, records []whodis.DNSRecord) Snapshot {
	t.Helper()
	if records == nil {
		records = []whodis.DNSRecord{{Name: "example.test", Type: "NS", TTL: ttl, Value: "ns1.example.test"}}
	}
	request := whodis.Request{Operation: whodis.OperationInspect, Target: "example.test", Timeout: 20 * time.Second, DNS: whodis.DNSOptions{Transfer: whodis.TransferOptions{TSIGSecret: "secret"}}}
	batch := whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{{
		SchemaVersion: whodis.ReportSchemaVersion, RequestID: "transient", Operation: whodis.OperationInspect,
		Subject: whodis.Subject{Original: "example.test", Canonical: "example.test", Kind: whodis.SubjectRegistrableDomain, RegistrationDomain: "example.test"}, ObservedAt: time.Now().UTC(),
		Registration: &whodis.RegistrationResult{Object: whodis.Object{Events: []whodis.Event{{Action: "expiration", Date: time.Now().Add(10 * 24 * time.Hour).UTC().Format(time.RFC3339)}}}},
		DNS:          &whodis.DNSOperationResult{Mode: "inventory", Inventory: &whodis.DNSResult{Records: records}, Messages: []whodis.DNSMessage{{ID: 123, Duration: time.Second, Raw: []byte("wire")}}},
	}}}
	snapshot, err := NewSnapshot([]whodis.Request{request}, batch, GeneratorInfo{Name: "whodis", Version: "test"}, "baseline")
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestSnapshotSanitizesSecretsAndTransientDNSData(t *testing.T) {
	snapshot := snapshotFixture(t, 300, nil)
	if snapshot.Requests[0].DNS.Transfer.TSIGSecret != "" {
		t.Fatal("TSIG secret was retained")
	}
	message := snapshot.Batch.Reports[0].DNS.Messages[0]
	if message.ID != 0 || message.Duration != 0 || len(message.Raw) != 0 || snapshot.Batch.Reports[0].RequestID != "" {
		t.Fatalf("transient data retained: %#v", message)
	}
}

func TestFileStoreRoundTripAndPermissions(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	snapshot := snapshotFixture(t, 300, nil)
	path, err := store.Put(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Get("baseline")
	if err != nil || loaded.ID != snapshot.ID {
		t.Fatalf("loaded = %#v, err = %v", loaded, err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("snapshot mode = %v, err = %v", info.Mode().Perm(), err)
		}
	}
}

func TestFileStoreRejectsUnsafeSnapshotIdentity(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	snapshot := snapshotFixture(t, 300, nil)
	snapshot.ID = "../../outside"
	if _, err := store.Put(snapshot); err == nil {
		t.Fatal("Put accepted a path-traversing snapshot ID")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(store.Directory), "outside.whodis.json")); !os.IsNotExist(err) {
		t.Fatalf("unexpected file outside snapshot store: %v", err)
	}
}

func TestSnapshotRejectsUnsafeReplayOperations(t *testing.T) {
	for name, mutate := range map[string]func(*Snapshot){
		"zone transfer": func(snapshot *Snapshot) {
			snapshot.Requests[0].Operation = whodis.OperationDNSTransfer
			snapshot.Batch.Reports[0].Operation = whodis.OperationDNSTransfer
		},
		"remote diagnosis": func(snapshot *Snapshot) {
			snapshot.Requests[0].Diagnose.Remote = true
		},
		"path trace": func(snapshot *Snapshot) {
			snapshot.Requests[0].Diagnose.Trace = true
		},
	} {
		t.Run(name, func(t *testing.T) {
			snapshot := snapshotFixture(t, 300, nil)
			mutate(&snapshot)
			if _, err := snapshot.RequestsForReplay(); err == nil || !strings.Contains(err.Error(), "unsafe replay") {
				t.Fatalf("RequestsForReplay error = %v", err)
			}
		})
	}
}

func TestSnapshotInvestigationReplayIsLocalAndSchemaV4RemainsReadable(t *testing.T) {
	base := snapshotFixture(t, 300, nil)
	base.Requests[0].Operation = whodis.OperationInvestigate
	base.Requests[0].Investigation = ReplayInvestigationOptions{RelatedLimit: 40, LinkProviders: []string{"otx", "virustotal"}}
	base.Batch.Reports[0].Operation = whodis.OperationInvestigate
	requests, err := base.RequestsForReplay()
	if err != nil || len(requests) != 1 || requests[0].Investigation.RelatedLimit != 40 || strings.Join(requests[0].Investigation.LinkProviders, ",") != "otx,virustotal" || len(requests[0].Investigation.Enrichments) != 0 || requests[0].Investigation.OTXEndpoint != "" || requests[0].Investigation.OTXToken != "" {
		t.Fatalf("local investigation replay = %#v, %v", requests, err)
	}

	legacy := snapshotFixture(t, 300, nil)
	legacy.Batch.SchemaVersion = 4
	legacy.Batch.Reports[0].SchemaVersion = 4
	if _, err := legacy.RequestsForReplay(); err != nil {
		t.Fatalf("schema-v4 snapshot no longer replays: %v", err)
	}
}

func TestSnapshotRejectsThirdPartyInvestigationEnrichment(t *testing.T) {
	request := whodis.Request{Operation: whodis.OperationInvestigate, Target: "example.test", Investigation: whodis.InvestigationOptions{Enrichments: []string{"otx"}}}
	batch := snapshotFixture(t, 300, nil).Batch
	batch.Reports[0].Operation = whodis.OperationInvestigate
	if _, err := NewSnapshot([]whodis.Request{request}, batch, GeneratorInfo{Name: "whodis", Version: "test"}, ""); err == nil || !strings.Contains(err.Error(), "third-party") {
		t.Fatalf("NewSnapshot enrichment error = %v", err)
	}
}

func TestSnapshotRejectsMismatchedReportSubject(t *testing.T) {
	snapshot := snapshotFixture(t, 300, nil)
	snapshot.Batch.Reports[0].Subject.Canonical = "other.test"
	if _, err := snapshot.RequestsForReplay(); err == nil || !strings.Contains(err.Error(), "subject does not match") {
		t.Fatalf("RequestsForReplay error = %v", err)
	}
}

func TestSnapshotReplayRequiresTrustForCustomEndpoints(t *testing.T) {
	snapshot := snapshotFixture(t, 300, nil)
	snapshot.Requests[0].DNS.Resolvers = []string{"https://127.0.0.1/dns-query"}
	if _, err := snapshot.RequestsForReplay(); err == nil || !strings.Contains(err.Error(), "custom network endpoints") {
		t.Fatalf("safe replay error = %v", err)
	}
	requests, err := snapshot.RequestsForReplayWithOptions(ReplayOptions{AllowCustomEndpoints: true})
	if err != nil || len(requests) != 1 || len(requests[0].DNS.Resolvers) != 1 {
		t.Fatalf("trusted replay = %#v, %v", requests, err)
	}
}

func TestSnapshotSanitizesEndpointCredentials(t *testing.T) {
	request := whodis.Request{
		Operation: whodis.OperationInspect,
		Target:    "example.test",
		Registration: whodis.LookupOptions{
			Protocol: whodis.ProtocolRDAP,
			Server:   "https://user:secret@rdap.example.test/base?token=secret#fragment",
		},
		DNS: whodis.DNSOptions{Resolvers: []string{"https://user:secret@dns.example.test/dns-query?token=secret"}},
	}
	batch := snapshotFixture(t, 300, nil).Batch
	snapshot, err := NewSnapshot([]whodis.Request{request}, batch, GeneratorInfo{Name: "whodis", Version: "test"}, "")
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(snapshot.Requests[0])
	if strings.Contains(string(encoded), "secret") || strings.Contains(string(encoded), "token=") {
		t.Fatalf("credentials retained in %s", encoded)
	}
	if got := request.DNS.Resolvers[0]; got != "https://user:secret@dns.example.test/dns-query?token=secret" {
		t.Fatalf("NewSnapshot mutated the caller's request resolver: %q", got)
	}
}

func TestDiffIgnoresTTLAndOrderByDefault(t *testing.T) {
	before := snapshotFixture(t, 100, []whodis.DNSRecord{
		{Name: "example.test", Type: "NS", TTL: 100, Value: "ns1.example.test"},
		{Name: "example.test", Type: "A", TTL: 100, Value: "192.0.2.1"},
	})
	after := snapshotFixture(t, 200, []whodis.DNSRecord{
		{Name: "example.test", Type: "A", TTL: 200, Value: "192.0.2.1"},
		{Name: "example.test", Type: "NS", TTL: 200, Value: "ns1.example.test"},
	})
	changes, err := Diff(before, after, DiffOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(changes.Changes) != 0 {
		t.Fatalf("TTL/order produced changes: %#v", changes.Changes)
	}
	changes, err = Diff(before, after, DiffOptions{IncludeTTL: true})
	if err != nil || len(changes.Changes) == 0 {
		t.Fatalf("TTL-aware diff = %#v, %v", changes, err)
	}
}

func TestDiffCanonicalizesEquivalentRequestScope(t *testing.T) {
	before := snapshotFixture(t, 300, nil)
	after := snapshotFixture(t, 300, nil)
	before.Requests[0].Target = "EXAMPLE.TEST"
	before.Requests[0].DNS.Strategy = whodis.ResolverAll
	after.Requests[0].DNS.Strategy = whodis.ResolverAll
	before.Requests[0].DNS.Types = []string{"mx", "A"}
	before.Requests[0].DNS.Resolvers = []string{"system://z", "system://a"}
	after.Requests[0].DNS.Types = []string{"A", "MX"}
	after.Requests[0].DNS.Resolvers = []string{"system://a", "system://z"}
	changes, err := Diff(before, after, DiffOptions{})
	if err != nil || len(changes.Warnings) != 0 {
		t.Fatalf("equivalent scope diff = %#v, %v", changes, err)
	}
	if got := before.Requests[0].DNS.Types; len(got) != 2 || got[0] != "mx" || got[1] != "A" {
		t.Fatalf("Diff mutated the caller's DNS types: %#v", got)
	}
	if got := before.Requests[0].DNS.Resolvers; len(got) != 2 || got[0] != "system://z" || got[1] != "system://a" {
		t.Fatalf("Diff mutated the caller's DNS resolvers: %#v", got)
	}
}

func TestDiffRefusesIncompatibleRequestScope(t *testing.T) {
	before := snapshotFixture(t, 300, nil)
	after := snapshotFixture(t, 300, nil)
	before.Requests[0].DNS.Types = []string{"A"}
	after.Requests[0].DNS.Types = []string{"MX"}
	after.Batch.Reports[0].DNS.Inventory.Records = nil
	changes, err := Diff(before, after, DiffOptions{})
	if err != nil || len(changes.Changes) != 0 || len(changes.Warnings) != 1 {
		t.Fatalf("incompatible scope diff = %#v, %v", changes, err)
	}
}

func TestDiffDoesNotReportRemovalFromIncompleteProvider(t *testing.T) {
	before := snapshotFixture(t, 300, nil)
	after := snapshotFixture(t, 300, nil)
	after.Batch.Reports[0].DNS = nil
	after.Batch.Reports[0].Errors = []whodis.OperationError{{Operation: whodis.OperationDNSInventory, Provider: "dns", Kind: whodis.ErrorUnavailable, Message: "resolver timed out"}}
	changes, err := Diff(before, after, DiffOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(changes.Changes) != 0 || len(changes.Warnings) == 0 {
		t.Fatalf("incomplete-provider diff = %#v", changes)
	}
}

func TestScrutinyPromotesApproachingExpiration(t *testing.T) {
	snapshot := snapshotFixture(t, 300, nil)
	standard, err := Evaluate(snapshot.Batch, nil, EvaluateOptions{Scrutiny: ScrutinyStandard})
	if err != nil {
		t.Fatal(err)
	}
	strict, err := Evaluate(snapshot.Batch, nil, EvaluateOptions{Scrutiny: ScrutinyStrict})
	if err != nil {
		t.Fatal(err)
	}
	if standard.Summary.Failed != 0 || standard.Summary.Warnings == 0 {
		t.Fatalf("standard summary = %#v", standard.Summary)
	}
	if strict.Summary.Failed == 0 {
		t.Fatalf("strict summary = %#v", strict.Summary)
	}
}

func TestEvaluateAcceptsTopLevelFindingsWithoutDiagnosisDetails(t *testing.T) {
	snapshot := snapshotFixture(t, 300, nil)
	report := &snapshot.Batch.Reports[0]
	report.Findings = []whodis.Finding{{ID: "custom", Severity: whodis.SeverityError, Summary: "custom check failed"}}
	report.Diagnosis = nil
	result, err := Evaluate(snapshot.Batch, nil, EvaluateOptions{Scrutiny: ScrutinyStandard})
	if err != nil {
		t.Fatal(err)
	}
	if result.Summary.Failed == 0 {
		t.Fatalf("top-level finding was not evaluated: %#v", result)
	}
}

func TestEvaluateAttributesEveryPerReportResult(t *testing.T) {
	first := snapshotFixture(t, 300, nil).Batch.Reports[0]
	second := first
	second.Subject.Canonical = "second.example.test"
	second.Subject.Original = "second.example.test"
	second.Subject.RegistrationDomain = "example.test"
	batch := whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{first, second}}
	result, err := Evaluate(batch, nil, EvaluateOptions{Scrutiny: ScrutinyStandard})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]string{}
	for _, rule := range result.Results {
		if rule.ReportIndex == nil || rule.Subject == nil {
			t.Fatalf("unattributed rule = %#v", rule)
		}
		seen[*rule.ReportIndex] = rule.Subject.Canonical
	}
	if seen[0] != "example.test" || seen[1] != "second.example.test" {
		t.Fatalf("attribution = %#v", seen)
	}
}

func TestPolicyRejectsInvalidRuleConfiguration(t *testing.T) {
	policy := Policy{SchemaVersion: PolicySchemaVersion, Rules: []Rule{{
		ID: "expiry", Type: "minimum_registration_days", Severity: whodis.SeverityWarning,
		Config: json.RawMessage(`{"days":"thirty","typo":true}`),
	}}}
	if err := ValidatePolicy(policy); err == nil {
		t.Fatal("ValidatePolicy accepted invalid typed config")
	}
}

func TestEveryCustomPolicyRuleEvaluatesDeterministically(t *testing.T) {
	report := snapshotFixture(t, 300, []whodis.DNSRecord{
		{Name: "example.test", Type: "NS", Value: "ns1.example.test"},
		{Name: "example.test", Type: "MX", Value: "10 mail.example.test"},
		{Name: "example.test", Type: "A", Value: "192.0.2.10"},
	}).Batch.Reports[0]
	report.Registration.Object.Status = []string{"client transfer prohibited"}
	report.Registration.Object.DNSSEC = "signed"
	report.Diagnosis = &whodis.DiagnosisReport{
		DNS:      report.DNS,
		TLS:      []whodis.TLSProbe{{ServerName: "example.test", NotAfter: time.Now().Add(30 * 24 * time.Hour)}},
		Findings: []whodis.Finding{{ID: "notice", Severity: whodis.SeverityWarning, Summary: "review"}},
	}
	config := func(value string) json.RawMessage { return json.RawMessage(value) }
	policy := Policy{SchemaVersion: PolicySchemaVersion, Rules: []Rule{
		{ID: "registration-days", Type: "minimum_registration_days", Severity: whodis.SeverityWarning, Config: config(`{"days":5}`)},
		{ID: "status-required", Type: "required_status", Severity: whodis.SeverityError, Config: config(`{"value":"client transfer prohibited"}`)},
		{ID: "status-forbidden", Type: "forbidden_status", Severity: whodis.SeverityError, Config: config(`{"value":"server hold"}`)},
		{ID: "record-required", Type: "required_dns_record", Severity: whodis.SeverityError, Config: config(`{"type":"A","value":"192.0.2.10"}`)},
		{ID: "nameserver", Type: "expected_nameserver", Severity: whodis.SeverityError, Config: config(`{"value":"ns1.example.test"}`)},
		{ID: "mail", Type: "expected_mx", Severity: whodis.SeverityWarning, Config: config(`{"value":"mail.example.test"}`)},
		{ID: "dnssec", Type: "required_dnssec", Severity: whodis.SeverityWarning, Config: config(`{"state":"signed"}`)},
		{ID: "tls-days", Type: "minimum_tls_days", Severity: whodis.SeverityError, Config: config(`{"days":5}`)},
		{ID: "finding-level", Type: "maximum_finding_severity", Severity: whodis.SeverityError, Config: config(`{"severity":"warning"}`)},
		{ID: "allowed-change", Type: "allow_diff_path", Severity: whodis.SeverityInfo, Config: config(`{"path":"/reports/0/dns/*"}`)},
	}}
	result, err := Evaluate(whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{report}}, nil, EvaluateOptions{Scrutiny: ScrutinyBasic, Policy: &policy})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]CheckStatus{}
	for _, item := range result.Results {
		if strings.HasPrefix(item.RuleID, "registration.") || strings.HasPrefix(item.RuleID, "dns.") || strings.HasPrefix(item.RuleID, "diagnose.") || strings.HasPrefix(item.RuleID, "tls.") {
			continue
		}
		seen[item.RuleID] = item.Status
	}
	for _, id := range []string{"registration-days", "status-required", "status-forbidden", "record-required", "nameserver", "mail", "dnssec", "tls-days", "finding-level"} {
		if seen[id] != CheckPass {
			t.Fatalf("rule %s = %s; all results = %#v", id, seen[id], result.Results)
		}
	}
	if _, ok := seen["allowed-change"]; ok {
		t.Fatal("allow_diff_path produced a per-report result")
	}
}

func TestLoadPolicyRejectsUnknownYAMLFieldsAndAcceptsValidFile(t *testing.T) {
	directory := t.TempDir()
	validPath := filepath.Join(directory, "valid.yaml")
	valid := "policy_schema_version: 1\nname: production\nrules:\n  - id: expiry\n    type: minimum_registration_days\n    severity: warning\n    config:\n      days: 30\n"
	if err := os.WriteFile(validPath, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	policy, err := LoadPolicy(validPath)
	if err != nil || len(policy.Rules) != 1 || policy.Rules[0].ID != "expiry" {
		t.Fatalf("LoadPolicy = %#v, %v", policy, err)
	}
	invalidPath := filepath.Join(directory, "invalid.yaml")
	if err := os.WriteFile(invalidPath, []byte(valid+"unexpected: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicy(invalidPath); err == nil {
		t.Fatal("unknown top-level policy field was accepted")
	}
}

func TestAllowedDiffPathUsesExactAndPrefixPatterns(t *testing.T) {
	if !pathAllowed("/reports/0/dns/records/1", []string{"/reports/0/dns/*"}) {
		t.Fatal("prefix pattern did not allow matching path")
	}
	if pathAllowed("/reports/1/dns/records/1", []string{"/reports/0/dns/*"}) {
		t.Fatal("prefix pattern allowed unrelated path")
	}
}

func TestStoreRejectsExternalAndMismatchedSnapshots(t *testing.T) {
	store := FileStore{Directory: t.TempDir()}
	snapshot := snapshotFixture(t, 300, nil)
	original, err := store.Put(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(t.TempDir(), "explicit.json"), filepath.Join(store.Directory, "snap_20010101T000000Z_00000000.whodis.json")} {
		if err := os.WriteFile(path, payload, 0600); err != nil {
			t.Fatal(err)
		}
		explicit, err := ReadSnapshotFile(path)
		if err != nil || explicit.ID != snapshot.ID {
			t.Fatalf("explicit read %q: %v", path, err)
		}
		for _, ref := range []string{path, filepath.Base(path)} {
			if _, err := store.Get(ref); err == nil {
				t.Errorf("Get accepted %q", ref)
			}
			if err := store.Remove(ref); err == nil {
				t.Errorf("Remove accepted %q", ref)
			}
		}
	}
	items, err := store.List()
	if err != nil || len(items) != 1 || items[0].Path != original {
		t.Fatalf("list: %#v, %v", items, err)
	}
	if err := store.Remove(snapshot.Label); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentSnapshotPublication(t *testing.T) {
	store := FileStore{Directory: t.TempDir()}
	snapshot := snapshotFixture(t, 300, nil)
	results := make(chan error, 2)
	for _, label := range []string{"first", "second"} {
		value := snapshot
		value.Label = label
		go func() { _, err := store.Put(value); results <- err }()
	}
	first, second := <-results, <-results
	if (first == nil) == (second == nil) {
		t.Fatalf("publication errors = %v, %v", first, second)
	}
}

func TestStoreRejectsSymlinks(t *testing.T) {
	store := FileStore{Directory: t.TempDir()}
	snapshot := snapshotFixture(t, 300, nil)
	path := filepath.Join(store.Directory, snapshot.ID+".whodis.json")
	target := filepath.Join(t.TempDir(), "target.json")
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := store.Put(snapshot); err == nil {
		t.Fatal("replaced dangling symlink")
	}
	payload, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, payload, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSnapshotFile(path); err == nil {
		t.Fatal("read through symlink")
	}
	if _, err := store.Get(snapshot.ID); err == nil {
		t.Fatal("Get followed symlink")
	}
	if err := store.Remove(snapshot.ID); err == nil {
		t.Fatal("removed symlink")
	}
	if items, err := store.List(); err != nil || len(items) != 0 {
		t.Fatalf("list %#v: %v", items, err)
	}
}

func TestBoundedAuditFileReads(t *testing.T) {
	snapshot := snapshotFixture(t, 300, nil)
	data, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	store := FileStore{Directory: t.TempDir()}
	path := filepath.Join(store.Directory, snapshot.ID+".whodis.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, maxSnapshotBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(snapshot.ID); err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("oversized snapshot: %v", err)
	}
	if _, err := LoadPolicy(path); err == nil || !strings.Contains(err.Error(), "2097152") {
		t.Fatalf("oversized policy: %v", err)
	}
	if _, err := LoadPolicy(store.Directory); err == nil {
		t.Fatal("accepted directory policy")
	}
	if _, err := decodePolicy([]byte("policy_schema_version: 1\n---\npolicy_schema_version: 1\n")); err == nil {
		t.Fatal("accepted trailing YAML document")
	}
}

func TestSnapshotSanitizesEmbeddedErrorURLs(t *testing.T) {
	original := snapshotFixture(t, 300, nil)
	const message = `Get "https://private-user:password@resolver.test/query?key=secret": request failed`
	report := &original.Batch.Reports[0]
	report.Errors = []whodis.OperationError{{Message: message}}
	report.DNS.Messages[0].Error = message
	report.DNS.Warnings = []string{message}
	report.Diagnosis = &whodis.DiagnosisReport{HTTP: []whodis.HTTPProbe{{Error: message}}}
	requests, err := original.RequestsForReplay()
	if err != nil {
		t.Fatal(err)
	}
	saved, err := NewSnapshot(requests, original.Batch, GeneratorInfo{}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, snapshot := range []Snapshot{original.Sanitized(), saved} {
		data, err := json.Marshal(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"private-user", "password", "key=secret"} {
			if strings.Contains(string(data), secret) {
				t.Fatalf("snapshot retained %q", secret)
			}
		}
		if !strings.Contains(snapshot.Batch.Reports[0].Errors[0].Message, "https://resolver.test/query") {
			t.Fatal("lost sanitized endpoint")
		}
	}
	if report.Errors[0].Message != message {
		t.Fatal("mutated source error")
	}
}

func TestCustomPolicyMatchesOwnerAndRData(t *testing.T) {
	report := snapshotFixture(t, 300, []whodis.DNSRecord{
		{Name: "sub.example.test", Type: "NS", Value: "ns.sub.test"},
		{Name: "EXAMPLE.TEST.", Type: "NS", Value: "ns.test.example."},
		{Name: "sub.example.test", Type: "MX", Value: "10 other.test."},
		{Name: "example.test", Type: "MX", Value: "bad invalid.test."},
		{Name: "example.test", Type: "MX", Value: "10 mail.test."},
		{Name: "sub.example.test", Type: "A", Value: "192.0.2.1"},
		{Name: "example.test", Type: "TXT", Value: "Abc"},
	}).Batch.Reports[0]
	report.Findings = []whodis.Finding{{Severity: whodis.SeverityWarning}}
	for _, tc := range []struct {
		kind, config string
		want         CheckStatus
	}{
		{"expected_nameserver", `{"value":"NS.TEST.EXAMPLE"}`, CheckPass},
		{"expected_nameserver", `{"value":"ns.test"}`, CheckFail},
		{"expected_nameserver", `{"value":"ns.sub.test"}`, CheckFail},
		{"expected_mx", `{"value":"MAIL.TEST"}`, CheckPass},
		{"expected_mx", `{"value":"other.test"}`, CheckFail},
		{"expected_mx", `{"value":"invalid.test"}`, CheckFail},
		{"required_dns_record", `{"type":"mx","value":"20 mail.test"}`, CheckFail},
		{"required_dns_record", `{"type":"mx","value":"010 MAIL.TEST"}`, CheckPass},
		{"required_dns_record", `{"type":"A"}`, CheckFail},
		{"required_dns_record", `{"type":"TXT","value":"abc"}`, CheckFail},
		{"maximum_finding_severity", `{"severity":" WARNING "}`, CheckPass},
	} {
		rule := Rule{ID: "test", Type: tc.kind, Severity: whodis.SeverityError, Config: json.RawMessage(tc.config)}
		if err := validateRuleConfig(rule); err != nil {
			t.Fatal(err)
		}
		if got := evaluateCustomRule(report, rule); got.Status != tc.want {
			t.Errorf("%s %s = %s", tc.kind, tc.config, got.Status)
		}
	}
	if err := validateRuleConfig(Rule{Type: "required_dns_record", Config: json.RawMessage(`{"type":"A","value":123}`)}); err == nil {
		t.Fatal("accepted non-string value")
	}
}

func TestScopeDefaultsAndOrdering(t *testing.T) {
	left := snapshotFixture(t, 300, nil).Requests[0]
	right := left
	on := true
	right.DNS.Recursive = &on
	right.Timeout = "1s"
	right.DNS.Strategy = whodis.ResolverFirst
	left.DNS.Resolvers = []string{"first", "second"}
	right.DNS.Resolvers = []string{"first", "second"}
	assertSame := func(want bool) {
		t.Helper()
		a, err := canonicalRequestScope(left)
		if err != nil {
			t.Fatal(err)
		}
		b, err := canonicalRequestScope(right)
		if err != nil {
			t.Fatal(err)
		}
		if (a == b) != want {
			t.Fatalf("scopes: %s / %s", a, b)
		}
	}
	assertSame(true)
	right.DNS.Resolvers = []string{"second", "first"}
	assertSame(false)
	left.DNS.Resolvers, right.DNS.Resolvers = nil, nil
	left.Operation, right.Operation = whodis.OperationDNSTrace, whodis.OperationDNSTrace
	left.DNS.Types, right.DNS.Types = []string{"a", "mx"}, []string{"MX", "A"}
	assertSame(false)
}

func TestWholeInspectFailureIsUncertain(t *testing.T) {
	before := snapshotFixture(t, 300, nil)
	after := before.Sanitized()
	report := &after.Batch.Reports[0]
	report.Registration, report.DNS = nil, nil
	report.Errors = []whodis.OperationError{{Provider: "inspect", Operation: whodis.OperationInspect, Message: "incomplete"}}
	diff, err := Diff(before, after, DiffOptions{})
	if err != nil || len(diff.Changes) != 0 || len(diff.Warnings) == 0 {
		t.Fatalf("diff %#v, %v", diff, err)
	}
}

func TestRequiredDNSSECValidationAndBackwardCompatibility(t *testing.T) {
	if err := ValidatePolicy(Policy{
		SchemaVersion: PolicySchemaVersion,
		Rules: []Rule{{
			ID:       "bad-validation-state",
			Type:     "required_dnssec_validation",
			Severity: whodis.SeverityError,
			Config:   json.RawMessage(`{"state":"signed"}`),
		}},
	}); err == nil {
		t.Fatal("ValidatePolicy accepted invalid required_dnssec_validation state")
	}

	makeReport := func(regDNSSEC string, messageStates ...string) whodis.Report {
		report := snapshotFixture(t, 300, nil).Batch.Reports[0]
		report.Registration.Object.DNSSEC = regDNSSEC
		report.DNS.Messages = nil
		for _, state := range messageStates {
			report.DNS.Messages = append(report.DNS.Messages, whodis.DNSMessage{Name: "example.test", Type: "A", Rcode: "NOERROR", DNSSEC: state})
		}
		return report
	}

	cases := []struct {
		name     string
		ruleType string
		state    string
		report   whodis.Report
		want     CheckStatus
	}{
		{"validation secure passes with secure and indeterminate", "required_dnssec_validation", "secure", makeReport("unsigned", "indeterminate", "secure"), CheckPass},
		{"validation secure fails when any bogus present", "required_dnssec_validation", "secure", makeReport("signed", "secure", "bogus"), CheckFail},
		{"validation secure fails when insecure", "required_dnssec_validation", "secure", makeReport("signed", "insecure"), CheckFail},
		{"validation insecure passes when insecure", "required_dnssec_validation", "insecure", makeReport("", "insecure"), CheckPass},
		{"validation bogus passes when bogus expected", "required_dnssec_validation", "bogus", makeReport("", "bogus"), CheckPass},
		{"validation indeterminate passes when indeterminate expected", "required_dnssec_validation", "indeterminate", makeReport("", "indeterminate"), CheckPass},
		{"validation unknown when no messages", "required_dnssec_validation", "secure", makeReport("signed"), CheckUnknown},
		{"validation unknown when messages lack dnssec state", "required_dnssec_validation", "secure", makeReport("signed", ""), CheckUnknown},
		{"legacy required_dnssec signed passes", "required_dnssec", "signed", makeReport("signed"), CheckPass},
		{"legacy required_dnssec unsigned fails when signed", "required_dnssec", "unsigned", makeReport("signed"), CheckFail},
		{"required_dnssec secure evaluates local validation pass", "required_dnssec", "secure", makeReport("unsigned", "secure"), CheckPass},
		{"required_dnssec secure evaluates local validation bogus fail", "required_dnssec", "secure", makeReport("signed", "secure", "bogus"), CheckFail},
		{"required_dnssec secure returns unknown without messages", "required_dnssec", "secure", makeReport("signed"), CheckUnknown},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := Rule{ID: "dnssec-rule", Type: tc.ruleType, Severity: whodis.SeverityError, Config: json.RawMessage(`{"state":"` + tc.state + `"}`)}
			if err := validateRuleConfig(rule); err != nil {
				t.Fatalf("validateRuleConfig(%s): %v", tc.ruleType, err)
			}
			got := evaluateCustomRule(tc.report, rule)
			if got.Status != tc.want {
				t.Fatalf("got %s (%s), want %s", got.Status, got.Message, tc.want)
			}
		})
	}
}

func TestRequiredDNSRecordUnknownOnIncompleteInventory(t *testing.T) {
	rule := Rule{ID: "mx-check", Type: "expected_mx", Severity: whodis.SeverityError, Config: json.RawMessage(`{"value":"mail.example.test"}`)}
	nsRule := Rule{ID: "ns-check", Type: "expected_nameserver", Severity: whodis.SeverityError, Config: json.RawMessage(`{"value":"ns1.example.test"}`)}

	t.Run("dns operation error causes unknown", func(t *testing.T) {
		report := snapshotFixture(t, 300, nil).Batch.Reports[0]
		report.Errors = []whodis.OperationError{{Operation: whodis.OperationDNSInventory, Provider: "dns", Kind: whodis.ErrorUnavailable, Message: "resolver timed out"}}
		got := evaluateCustomRule(report, rule)
		if got.Status != CheckUnknown || got.Evidence["reason"] != "resolver timed out" {
			t.Fatalf("got %#v, want unknown with reason evidence", got)
		}
	})

	t.Run("nil dns with dns operation error surfaces reason evidence", func(t *testing.T) {
		report := snapshotFixture(t, 300, nil).Batch.Reports[0]
		report.DNS = nil
		report.Errors = []whodis.OperationError{{Operation: whodis.OperationDNSInventory, Provider: "dns", Kind: whodis.ErrorUnavailable, Message: "resolver timed out"}}
		got := evaluateCustomRule(report, rule)
		if got.Status != CheckUnknown || got.Evidence["reason"] != "resolver timed out" {
			t.Fatalf("got %#v, want unknown with reason evidence", got)
		}
	})

	t.Run("nil inventory with dns message error surfaces reason evidence", func(t *testing.T) {
		report := snapshotFixture(t, 300, nil).Batch.Reports[0]
		report.DNS.Inventory = nil
		report.DNS.Messages = []whodis.DNSMessage{{Name: "example.test", Type: "MX", Error: "i/o timeout"}}
		got := evaluateCustomRule(report, rule)
		if got.Status != CheckUnknown || got.Evidence["reason"] != "i/o timeout" {
			t.Fatalf("got %#v, want unknown with reason evidence", got)
		}
	})

	t.Run("errored dns message causes unknown", func(t *testing.T) {
		report := snapshotFixture(t, 300, nil).Batch.Reports[0]
		report.DNS.Messages = []whodis.DNSMessage{{Name: "example.test", Type: "MX", Error: "i/o timeout"}}
		if got := evaluateCustomRule(report, rule); got.Status != CheckUnknown {
			t.Fatalf("got %s, want unknown", got.Status)
		}
	})

	t.Run("servfail dns message causes unknown", func(t *testing.T) {
		report := snapshotFixture(t, 300, nil).Batch.Reports[0]
		report.DNS.Messages = []whodis.DNSMessage{{Name: "example.test", Type: "MX", Rcode: "SERVFAIL"}}
		if got := evaluateCustomRule(report, rule); got.Status != CheckUnknown {
			t.Fatalf("got %s, want unknown", got.Status)
		}
	})

	t.Run("partial inventory with warning-only dns failure causes unknown", func(t *testing.T) {
		report := snapshotFixture(t, 300, []whodis.DNSRecord{{Name: "example.test", Type: "NS", Value: "ns1.example.test"}}).Batch.Reports[0]
		report.DNS.Warnings = []string{"2 of 40 DNS inventory queries failed"}
		if got := evaluateCustomRule(report, rule); got.Status != CheckUnknown {
			t.Fatalf("missing MX with dns.Warnings got %s (%s), want unknown", got.Status, got.Message)
		}
		if got := evaluateCustomRule(report, nsRule); got.Status != CheckPass {
			t.Fatalf("present NS with dns.Warnings got %s, want pass", got.Status)
		}
	})

	t.Run("partial inventory with inventory.Warnings failure causes unknown", func(t *testing.T) {
		report := snapshotFixture(t, 300, []whodis.DNSRecord{{Name: "example.test", Type: "NS", Value: "ns1.example.test"}}).Batch.Reports[0]
		report.DNS.Inventory.Warnings = []string{"DNS query example.test MX failed: SERVFAIL"}
		if got := evaluateCustomRule(report, rule); got.Status != CheckUnknown {
			t.Fatalf("missing MX with inventory.Warnings got %s, want unknown", got.Status)
		}
	})

	t.Run("diagnosis warning-only inventory timeout causes unknown", func(t *testing.T) {
		report := snapshotFixture(t, 300, []whodis.DNSRecord{{Name: "example.test", Type: "NS", Value: "ns1.example.test"}}).Batch.Reports[0]
		report.Diagnosis = &whodis.DiagnosisReport{
			DNS:      report.DNS,
			Warnings: []string{"context deadline exceeded"},
		}
		report.DNS = nil
		if got := evaluateCustomRule(report, rule); got.Status != CheckUnknown {
			t.Fatalf("missing MX with diagnosis warning got %s, want unknown", got.Status)
		}
	})

	t.Run("benign wildcard and non-dns diagnosis warnings still fail missing record", func(t *testing.T) {
		report := snapshotFixture(t, 300, []whodis.DNSRecord{{Name: "example.test", Type: "NS", Value: "ns1.example.test"}}).Batch.Reports[0]
		report.DNS.Warnings = []string{"wildcard DNS answers detected during discovery"}
		report.Errors = []whodis.OperationError{{Operation: whodis.OperationRegistration, Provider: "registration", Kind: whodis.ErrorUnavailable, Message: "whois unavailable"}}
		report.Diagnosis = &whodis.DiagnosisReport{
			DNS:      report.DNS,
			Warnings: []string{"MTA-STS policy fetch failed: context deadline exceeded"},
		}
		if got := evaluateCustomRule(report, rule); got.Status != CheckFail {
			t.Fatalf("missing MX with non-failure warnings got %s (%s), want fail", got.Status, got.Message)
		}
	})
}

func TestRequiredDNSRecordResolverFallbackCorrelation(t *testing.T) {
	mxRule := Rule{ID: "mx-check", Type: "expected_mx", Severity: whodis.SeverityError, Config: json.RawMessage(`{"value":"mail.example.test"}`)}

	t.Run("timeout then NOERROR fallback for target returns fail for missing record", func(t *testing.T) {
		report := snapshotFixture(t, 300, []whodis.DNSRecord{{Name: "example.test", Type: "NS", Value: "ns1.example.test"}}).Batch.Reports[0]
		report.DNS.Messages = []whodis.DNSMessage{
			{Name: "EXAMPLE.TEST.", Type: "mx", Resolver: "1.1.1.1", Error: "i/o timeout"},
			{Name: "example.test", Type: "MX", Resolver: "8.8.8.8", Rcode: "NOERROR"},
		}
		if got := evaluateCustomRule(report, mxRule); got.Status != CheckFail {
			t.Fatalf("got %s (%s), want fail", got.Status, got.Message)
		}
	})

	t.Run("SERVFAIL then NXDOMAIN fallback for target returns fail even with empty inventory", func(t *testing.T) {
		report := snapshotFixture(t, 300, []whodis.DNSRecord{}).Batch.Reports[0]
		report.DNS.Messages = []whodis.DNSMessage{
			{Name: "example.test", Type: "MX", Resolver: "1.1.1.1", Rcode: "SERVFAIL"},
			{Name: "example.test.", Type: "MX", Resolver: "8.8.8.8", Rcode: "NXDOMAIN"},
		}
		if got := evaluateCustomRule(report, mxRule); got.Status != CheckFail {
			t.Fatalf("got %s (%s), want fail", got.Status, got.Message)
		}
	})

	t.Run("recovered fallback on unrelated question does not suppress fail", func(t *testing.T) {
		report := snapshotFixture(t, 300, []whodis.DNSRecord{{Name: "example.test", Type: "NS", Value: "ns1.example.test"}}).Batch.Reports[0]
		report.DNS.Messages = []whodis.DNSMessage{
			{Name: "example.test", Type: "A", Resolver: "1.1.1.1", Error: "i/o timeout"},
			{Name: "example.test", Type: "A", Resolver: "8.8.8.8", Rcode: "NOERROR"},
		}
		if got := evaluateCustomRule(report, mxRule); got.Status != CheckFail {
			t.Fatalf("got %s (%s), want fail", got.Status, got.Message)
		}
	})

	t.Run("usable target response still returns fail when unrelated question failed", func(t *testing.T) {
		report := snapshotFixture(t, 300, []whodis.DNSRecord{{Name: "example.test", Type: "NS", Value: "ns1.example.test"}}).Batch.Reports[0]
		report.DNS.Messages = []whodis.DNSMessage{
			{Name: "www.example.test", Type: "AAAA", Resolver: "1.1.1.1", Error: "i/o timeout"},
			{Name: "example.test", Type: "MX", Resolver: "1.1.1.1", Rcode: "NOERROR"},
		}
		if got := evaluateCustomRule(report, mxRule); got.Status != CheckFail {
			t.Fatalf("got %s (%s), want fail", got.Status, got.Message)
		}
	})

	t.Run("unrecovered target failures still return unknown when another question succeeded", func(t *testing.T) {
		report := snapshotFixture(t, 300, []whodis.DNSRecord{{Name: "example.test", Type: "NS", Value: "ns1.example.test"}}).Batch.Reports[0]
		report.DNS.Messages = []whodis.DNSMessage{
			{Name: "example.test", Type: "A", Resolver: "1.1.1.1", Rcode: "NOERROR"},
			{Name: "example.test", Type: "MX", Resolver: "1.1.1.1", Error: "i/o timeout"},
			{Name: "example.test", Type: "MX", Resolver: "8.8.8.8", Rcode: "SERVFAIL"},
		}
		got := evaluateCustomRule(report, mxRule)
		if got.Status != CheckUnknown || got.Evidence["reason"] != "i/o timeout" {
			t.Fatalf("got %#v, want unknown with i/o timeout reason", got)
		}
	})

	t.Run("unrecovered unrelated failure with no usable target response returns unknown", func(t *testing.T) {
		report := snapshotFixture(t, 300, []whodis.DNSRecord{{Name: "example.test", Type: "NS", Value: "ns1.example.test"}}).Batch.Reports[0]
		report.DNS.Messages = []whodis.DNSMessage{
			{Name: "www.example.test", Type: "AAAA", Resolver: "1.1.1.1", Error: "i/o timeout"},
		}
		got := evaluateCustomRule(report, mxRule)
		if got.Status != CheckUnknown || got.Evidence["reason"] != "i/o timeout" {
			t.Fatalf("got %#v, want unknown with i/o timeout reason", got)
		}
	})
}

func TestRequiredDNSRecordQueryModeAndWarningPrecedence(t *testing.T) {
	mxRule := Rule{ID: "mx-check", Type: "expected_mx", Severity: whodis.SeverityError, Config: json.RawMessage(`{"value":"mail.example.test"}`)}
	txtRule := Rule{ID: "spf-check", Type: "required_dns_record", Severity: whodis.SeverityWarning, Config: json.RawMessage(`{"type":"TXT","value":"v=spf1 -all"}`)}
	subject := whodis.Subject{Original: "example.test", Canonical: "example.test", Kind: whodis.SubjectDNSName}

	makeQueryReport := func(messages ...whodis.DNSMessage) whodis.Report {
		return whodis.Report{
			SchemaVersion: whodis.ReportSchemaVersion,
			Operation:     whodis.OperationDNSQuery,
			Subject:       subject,
			ObservedAt:    time.Now().UTC(),
			DNS: &whodis.DNSOperationResult{
				Mode:     "query",
				Messages: messages,
			},
		}
	}

	t.Run("query-mode nil inventory passes when record found in usable message answer", func(t *testing.T) {
		report := makeQueryReport(
			whodis.DNSMessage{
				Name:   "example.test",
				Type:   "MX",
				Rcode:  "NOERROR",
				Answer: []whodis.DNSRecord{{Name: "example.test.", Type: "MX", Value: "10 mail.example.test."}},
			},
			whodis.DNSMessage{
				Name:   "example.test",
				Type:   "TXT",
				Rcode:  "NOERROR",
				Answer: []whodis.DNSRecord{{Name: "example.test", Type: "TXT", Value: "v=spf1 -all"}},
			},
		)
		if got := evaluateCustomRule(report, mxRule); got.Status != CheckPass {
			t.Fatalf("mx query pass got %s (%s), want pass", got.Status, got.Message)
		}
		if got := evaluateCustomRule(report, txtRule); got.Status != CheckPass {
			t.Fatalf("txt query pass got %s (%s), want pass", got.Status, got.Message)
		}
	})

	t.Run("query-mode nil inventory fails when usable NOERROR or NXDOMAIN proves absence", func(t *testing.T) {
		noDataReport := makeQueryReport(whodis.DNSMessage{Name: "example.test", Type: "MX", Rcode: "NOERROR"})
		if got := evaluateCustomRule(noDataReport, mxRule); got.Status != CheckFail {
			t.Fatalf("NOERROR empty answer got %s (%s), want fail", got.Status, got.Message)
		}

		wrongValueReport := makeQueryReport(whodis.DNSMessage{
			Name:   "example.test",
			Type:   "MX",
			Rcode:  "NOERROR",
			Answer: []whodis.DNSRecord{{Name: "example.test", Type: "MX", Value: "10 other.example.test"}},
		})
		if got := evaluateCustomRule(wrongValueReport, mxRule); got.Status != CheckFail {
			t.Fatalf("NOERROR non-matching answer got %s (%s), want fail", got.Status, got.Message)
		}

		nxdomainReport := makeQueryReport(whodis.DNSMessage{Name: "example.test", Type: "MX", Rcode: "NXDOMAIN"})
		if got := evaluateCustomRule(nxdomainReport, mxRule); got.Status != CheckFail {
			t.Fatalf("NXDOMAIN got %s (%s), want fail", got.Status, got.Message)
		}
	})

	t.Run("query-mode nil inventory returns unknown when only unrelated record type was queried", func(t *testing.T) {
		report := makeQueryReport(whodis.DNSMessage{
			Name:   "example.test",
			Type:   "A",
			Rcode:  "NOERROR",
			Answer: []whodis.DNSRecord{{Name: "example.test", Type: "A", Value: "192.0.2.1"}},
		})
		if got := evaluateCustomRule(report, mxRule); got.Status != CheckUnknown {
			t.Fatalf("unrelated query type got %s (%s), want unknown", got.Status, got.Message)
		}
	})

	t.Run("usable target message is not overridden by unrelated diagnosis warnings or non-DNS diagnose errors", func(t *testing.T) {
		cases := []struct {
			name     string
			warnings []string
			dnsWarns []string
			errors   []whodis.OperationError
		}{
			{
				name:     "no DNSSEC warning",
				warnings: []string{"no DNSSEC"},
				dnsWarns: []string{"no DNSSEC"},
			},
			{
				name:     "TLS handshake deadline exceeded warning",
				warnings: []string{"TLS handshake deadline exceeded"},
			},
			{
				name:     "generic context deadline exceeded diagnosis warning",
				warnings: []string{"context deadline exceeded"},
			},
			{
				name:   "non-DNS diagnose provider error",
				errors: []whodis.OperationError{{Operation: whodis.OperationDiagnose, Provider: "diagnose", Kind: whodis.ErrorUnavailable, Message: "HTTP/TLS diagnosis failed"}},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				report := snapshotFixture(t, 300, []whodis.DNSRecord{{Name: "example.test", Type: "NS", Value: "ns1.example.test"}}).Batch.Reports[0]
				report.Operation = whodis.OperationDiagnose
				report.DNS.Messages = []whodis.DNSMessage{{Name: "example.test", Type: "MX", Rcode: "NOERROR"}}
				report.DNS.Warnings = tc.dnsWarns
				report.Diagnosis = &whodis.DiagnosisReport{
					DNS:      report.DNS,
					Warnings: tc.warnings,
				}
				report.DNS = nil
				report.Errors = tc.errors
				if got := evaluateCustomRule(report, mxRule); got.Status != CheckFail {
					t.Fatalf("got %s (%s), want fail", got.Status, got.Message)
				}
			})
		}
	})

	t.Run("usable target MX message short-circuits DNS operation errors", func(t *testing.T) {
		inventoryReport := snapshotFixture(t, 300, []whodis.DNSRecord{{Name: "example.test", Type: "NS", Value: "ns1.example.test"}}).Batch.Reports[0]
		inventoryReport.DNS.Messages = []whodis.DNSMessage{
			{Name: "example.test", Type: "MX", Rcode: "NOERROR"},
		}
		inventoryReport.Errors = []whodis.OperationError{
			{Operation: whodis.OperationDNSInventory, Provider: "dns", Kind: whodis.ErrorUnavailable, Message: "AAAA query timed out"},
		}
		if got := evaluateCustomRule(inventoryReport, mxRule); got.Status != CheckFail {
			t.Fatalf("NOERROR MX with DNS inventory OperationError got %s (%s), want fail", got.Status, got.Message)
		}

		queryReport := makeQueryReport(whodis.DNSMessage{
			Name:  "example.test",
			Type:  "MX",
			Rcode: "NXDOMAIN",
		})
		queryReport.Errors = []whodis.OperationError{
			{Operation: whodis.OperationDNSQuery, Provider: "dns", Kind: whodis.ErrorUnavailable, Message: "TXT query failed"},
		}
		if got := evaluateCustomRule(queryReport, mxRule); got.Status != CheckFail {
			t.Fatalf("NXDOMAIN MX with DNS query OperationError got %s (%s), want fail", got.Status, got.Message)
		}
	})

	t.Run("tightened warning classification ignores DNSSEC, no-error, and TLS warnings without target message", func(t *testing.T) {
		benignWarnings := []struct {
			name    string
			warning string
			fromDNS bool
		}{
			{"no DNSSEC in DNS warnings", "no DNSSEC", true},
			{"no DNSKEY in DNS warnings", "no DNSKEY found for zone", true},
			{"no error in DNS warnings", "DNS query returned no error", true},
			{"DNSSEC validation failed in DNS warnings", "DNSSEC validation failed: bogus signature", true},
			{"no DNSSEC in diagnosis warnings", "no DNSSEC", false},
			{"TLS handshake deadline exceeded in diagnosis warnings", "TLS handshake deadline exceeded", false},
			{"HTTP probe timed out in diagnosis warnings", "HTTP probe timed out", false},
		}
		for _, tc := range benignWarnings {
			t.Run(tc.name, func(t *testing.T) {
				report := snapshotFixture(t, 300, []whodis.DNSRecord{{Name: "example.test", Type: "NS", Value: "ns1.example.test"}}).Batch.Reports[0]
				if tc.fromDNS {
					report.DNS.Warnings = []string{tc.warning}
				} else {
					report.Diagnosis = &whodis.DiagnosisReport{DNS: report.DNS, Warnings: []string{tc.warning}}
					report.DNS = nil
				}
				if got := evaluateCustomRule(report, mxRule); got.Status != CheckFail {
					t.Fatalf("warning %q caused %s (%s), want fail", tc.warning, got.Status, got.Message)
				}
			})
		}

		incompleteWarnings := []struct {
			name    string
			warning string
			fromDNS bool
		}{
			{"no DNS resolver", "no DNS resolver configured", true},
			{"DNS query failed without rcode", "DNS query example.test MX failed: connection reset", true},
			{"DNS query error", "DNS query error: dial udp failed", false},
			{"diagnosis DoH https:// warning", `DNS query example.test MX failed: Get "https://dns.example/dns-query": context deadline exceeded`, false},
			{"diagnosis DoT tls: warning", "DNS query example.test MX failed: tls: handshake timeout", false},
			{"diagnosis delegation tls: warning", "delegation check failed: tls: handshake timeout", false},
		}
		for _, tc := range incompleteWarnings {
			t.Run(tc.name, func(t *testing.T) {
				report := snapshotFixture(t, 300, []whodis.DNSRecord{{Name: "example.test", Type: "NS", Value: "ns1.example.test"}}).Batch.Reports[0]
				if tc.fromDNS {
					report.DNS.Warnings = []string{tc.warning}
				} else {
					report.Diagnosis = &whodis.DiagnosisReport{DNS: report.DNS, Warnings: []string{tc.warning}}
					report.DNS = nil
				}
				if got := evaluateCustomRule(report, mxRule); got.Status != CheckUnknown {
					t.Fatalf("warning %q caused %s (%s), want unknown", tc.warning, got.Status, got.Message)
				}
			})
		}
	})

	t.Run("non-DNS diagnose operation errors do not suppress fail without per-type message", func(t *testing.T) {
		nonDNSErrors := []whodis.OperationError{
			{Operation: whodis.OperationDiagnose, Provider: "diagnose", Kind: whodis.ErrorUnavailable, Message: "HTTP/TLS diagnosis failed"},
			{Operation: whodis.OperationDiagnose, Provider: "", Kind: whodis.ErrorUnavailable, Message: "HTTPS probe timed out"},
			{Operation: whodis.OperationDiagnose, Provider: "diagnose", Kind: whodis.ErrorUnavailable, Message: "SMTP banner probe failed"},
			{Operation: whodis.OperationDiagnose, Provider: "diagnose", Kind: whodis.ErrorUnavailable, Message: "mail probe connection refused"},
			{Operation: whodis.OperationDiagnose, Provider: "diagnose", Kind: whodis.ErrorUnavailable, Message: "path trace timed out"},
		}
		for _, opErr := range nonDNSErrors {
			report := snapshotFixture(t, 300, []whodis.DNSRecord{{Name: "example.test", Type: "NS", Value: "ns1.example.test"}}).Batch.Reports[0]
			report.Operation = whodis.OperationDiagnose
			report.DNS.Messages = nil
			report.Diagnosis = &whodis.DiagnosisReport{DNS: report.DNS}
			report.DNS = nil
			report.Errors = []whodis.OperationError{opErr}
			if got := evaluateCustomRule(report, mxRule); got.Status != CheckFail {
				t.Fatalf("non-DNS diagnose error %q caused %s (%s), want fail", opErr.Message, got.Status, got.Message)
			}
		}

		dnsDiagnoseErrors := []whodis.OperationError{
			{Operation: whodis.OperationDiagnose, Provider: "diagnose", Kind: whodis.ErrorUnavailable, Message: `DNS inventory failed: Get "https://dns.example/dns-query": context deadline exceeded`},
			{Operation: whodis.OperationDiagnose, Provider: "diagnose", Kind: whodis.ErrorUnavailable, Message: "resolver 1.1.1.1:853 failed: tls: handshake timeout"},
			{Operation: whodis.OperationDiagnose, Provider: "", Kind: whodis.ErrorUnavailable, Message: "context deadline exceeded"},
		}
		for _, opErr := range dnsDiagnoseErrors {
			report := snapshotFixture(t, 300, []whodis.DNSRecord{{Name: "example.test", Type: "NS", Value: "ns1.example.test"}}).Batch.Reports[0]
			report.Operation = whodis.OperationDiagnose
			report.DNS.Messages = nil
			report.Diagnosis = &whodis.DiagnosisReport{DNS: report.DNS}
			report.DNS = nil
			report.Errors = []whodis.OperationError{opErr}
			if got := evaluateCustomRule(report, mxRule); got.Status != CheckUnknown {
				t.Fatalf("DNS-affecting diagnose error %q caused %s (%s), want unknown", opErr.Message, got.Status, got.Message)
			}
		}
	})
}

func TestEvaluateBuiltinsNormalizesDNSSECCaseInsensitively(t *testing.T) {
	findDNSSEC := func(results []RuleResult) (RuleResult, bool) {
		for _, item := range results {
			if item.RuleID == "dns.dnssec" {
				return item, true
			}
		}
		return RuleResult{}, false
	}

	secureReport := snapshotFixture(t, 300, nil).Batch.Reports[0]
	secureReport.DNS.Messages = []whodis.DNSMessage{{Name: "example.test", Type: "A", Rcode: "NOERROR", DNSSEC: " SECURE "}}
	secureEval, err := Evaluate(whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{secureReport}}, nil, EvaluateOptions{Scrutiny: ScrutinyStrict})
	if err != nil {
		t.Fatal(err)
	}
	if res, ok := findDNSSEC(secureEval.Results); !ok || res.Status != CheckPass {
		t.Fatalf("uppercase SECURE builtin dns.dnssec = %#v (found=%t), want pass", res, ok)
	}

	bogusReport := snapshotFixture(t, 300, nil).Batch.Reports[0]
	bogusReport.DNS.Messages = []whodis.DNSMessage{
		{Name: "example.test", Type: "A", Rcode: "NOERROR", DNSSEC: "Secure"},
		{Name: "example.test", Type: "MX", Rcode: "NOERROR", DNSSEC: "BOGUS"},
	}
	bogusEval, err := Evaluate(whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{bogusReport}}, nil, EvaluateOptions{Scrutiny: ScrutinyBasic})
	if err != nil {
		t.Fatal(err)
	}
	if res, ok := findDNSSEC(bogusEval.Results); !ok || res.Status != CheckFail || !strings.Contains(res.Message, "bogus") {
		t.Fatalf("uppercase BOGUS builtin dns.dnssec = %#v (found=%t), want fail bogus", res, ok)
	}
}

func TestMinimumTLSDaysReturnsUnknownWhenProbeHasZeroNotAfter(t *testing.T) {
	rule := Rule{ID: "tls-days", Type: "minimum_tls_days", Severity: whodis.SeverityWarning, Config: json.RawMessage(`{"days":14}`)}

	t.Run("single failed probe returns unknown", func(t *testing.T) {
		report := snapshotFixture(t, 300, nil).Batch.Reports[0]
		report.Diagnosis = &whodis.DiagnosisReport{
			TLS: []whodis.TLSProbe{{ServerName: "example.test", Error: "TLS probe blocked by network policy"}},
		}
		if got := evaluateCustomRule(report, rule); got.Status != CheckUnknown {
			t.Fatalf("got %s (%s), want unknown", got.Status, got.Message)
		}
	})

	t.Run("healthy probe alongside blocked probe returns unknown", func(t *testing.T) {
		report := snapshotFixture(t, 300, nil).Batch.Reports[0]
		report.Diagnosis = &whodis.DiagnosisReport{
			TLS: []whodis.TLSProbe{
				{ServerName: "example.test", NotAfter: time.Now().Add(45 * 24 * time.Hour)},
				{ServerName: "www.example.test", Error: "dial tcp: timeout"},
			},
		}
		if got := evaluateCustomRule(report, rule); got.Status != CheckUnknown {
			t.Fatalf("got %s (%s), want unknown", got.Status, got.Message)
		}
	})

	t.Run("expiring probe still fails alongside blocked probe", func(t *testing.T) {
		report := snapshotFixture(t, 300, nil).Batch.Reports[0]
		report.Diagnosis = &whodis.DiagnosisReport{
			TLS: []whodis.TLSProbe{
				{ServerName: "www.example.test", Error: "dial tcp: timeout"},
				{ServerName: "example.test", NotAfter: time.Now().Add(5 * 24 * time.Hour)},
			},
		}
		if got := evaluateCustomRule(report, rule); got.Status != CheckFail {
			t.Fatalf("got %s (%s), want fail", got.Status, got.Message)
		}
	})
}

func TestExpirationTimeMultiFormatAndEarliestConflictSelection(t *testing.T) {
	formats := []struct {
		raw  string
		want time.Time
	}{
		{"2028-03-15T10:20:30.123456Z", time.Date(2028, 3, 15, 10, 20, 30, 123456000, time.UTC)},
		{"2028-03-15T12:20:30+02:00", time.Date(2028, 3, 15, 10, 20, 30, 0, time.UTC)},
		{"2028-03-15T10:20:30Z", time.Date(2028, 3, 15, 10, 20, 30, 0, time.UTC)},
		{"2028-03-15 10:20:30 UTC", time.Date(2028, 3, 15, 10, 20, 30, 0, time.UTC)},
		{"2028-03-15 10:20:30", time.Date(2028, 3, 15, 10, 20, 30, 0, time.UTC)},
		{"2028-03-15", time.Date(2028, 3, 15, 0, 0, 0, 0, time.UTC)},
		{"15-Mar-2028", time.Date(2028, 3, 15, 0, 0, 0, 0, time.UTC)},
		{"15-MAR-2028", time.Date(2028, 3, 15, 0, 0, 0, 0, time.UTC)},
		{"15-mar-2028", time.Date(2028, 3, 15, 0, 0, 0, 0, time.UTC)},
		{"15-MARCH-2028", time.Date(2028, 3, 15, 0, 0, 0, 0, time.UTC)},
		{"2028.03.15", time.Date(2028, 3, 15, 0, 0, 0, 0, time.UTC)},
		{"2028/03/15", time.Date(2028, 3, 15, 0, 0, 0, 0, time.UTC)},
	}
	for _, tc := range formats {
		got := expirationTime([]whodis.Event{{Action: "Registry Expiry Date", Date: tc.raw}})
		if !got.Equal(tc.want) {
			t.Errorf("expirationTime(%q) = %s, want %s", tc.raw, got, tc.want)
		}
	}

	soon := time.Now().UTC().Add(5 * 24 * time.Hour).Truncate(time.Second)
	later := time.Now().UTC().Add(180 * 24 * time.Hour).Truncate(time.Second)
	report := snapshotFixture(t, 300, nil).Batch.Reports[0]
	report.Registration.Object.Events = []whodis.Event{
		{Action: "expiration", Date: later.Format("2006-01-02 15:04:05 UTC")},
		{Action: "registry expiry date", Date: soon.Format(time.RFC3339)},
	}
	rule := Rule{ID: "min-reg", Type: "minimum_registration_days", Severity: whodis.SeverityError, Config: json.RawMessage(`{"days":30}`)}
	custom := evaluateCustomRule(report, rule)
	if custom.Status != CheckFail {
		t.Fatalf("custom rule with conflicting earlier expiry = %s, want fail", custom.Status)
	}
	if custom.Evidence["expiration"] != soon.Format(time.RFC3339) {
		t.Fatalf("custom expiration evidence = %#v, want earliest %s", custom.Evidence, soon.Format(time.RFC3339))
	}
	if !strings.Contains(custom.Evidence["conflicting_expirations"], later.Format(time.RFC3339)) {
		t.Fatalf("missing conflicting_expirations evidence: %#v", custom.Evidence)
	}

	evaluated, err := Evaluate(whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{report}}, nil, EvaluateOptions{Scrutiny: ScrutinyStrict})
	if err != nil {
		t.Fatal(err)
	}
	foundBuiltin := false
	for _, item := range evaluated.Results {
		if item.RuleID == "registration.expiration" {
			foundBuiltin = true
			if item.Status != CheckFail || item.Evidence["expiration"] != soon.Format(time.RFC3339) || item.Evidence["conflicting_expirations"] == "" {
				t.Fatalf("builtin expiration result = %#v", item)
			}
		}
	}
	if !foundBuiltin {
		t.Fatal("builtin registration.expiration result missing")
	}

	sameDate, conflicts := resolveExpiration([]whodis.Event{
		{Action: "expiration", Date: "2028-03-15"},
		{Action: "expiry", Date: "2028-03-15T00:00:00Z"},
		{Action: "expiration", Date: "2028-03-15T00:00:00.000Z"},
	})
	if sameDate.IsZero() || len(conflicts) != 0 {
		t.Fatalf("identical dates in different formats produced conflicts: %s, %#v", sameDate, conflicts)
	}
	if ev := expirationEvidence(sameDate, conflicts); ev["expiration"] != "2028-03-15T00:00:00Z" || ev["conflicting_expirations"] != "" {
		t.Fatalf("whole-second evidence = %#v", ev)
	}

	subSecondEarliest, subSecondConflicts := resolveExpiration([]whodis.Event{
		{Action: "expiration", Date: "2028-03-15T10:20:30.750Z"},
		{Action: "expiry", Date: "2028-03-15T10:20:30.125Z"},
		{Action: "expiration", Date: "2028-03-15T12:20:30.125+02:00"},
	})
	wantSubSecond := time.Date(2028, 3, 15, 10, 20, 30, 125000000, time.UTC)
	if !subSecondEarliest.Equal(wantSubSecond) {
		t.Fatalf("sub-second earliest = %s, want %s", subSecondEarliest, wantSubSecond)
	}
	if len(subSecondConflicts) != 2 || subSecondConflicts[0] != "2028-03-15T10:20:30.125Z" || subSecondConflicts[1] != "2028-03-15T10:20:30.75Z" {
		t.Fatalf("sub-second conflicts = %#v", subSecondConflicts)
	}
	subSecondEvidence := expirationEvidence(subSecondEarliest, subSecondConflicts)
	if subSecondEvidence["expiration"] != "2028-03-15T10:20:30.125Z" || subSecondEvidence["conflicting_expirations"] != "2028-03-15T10:20:30.125Z, 2028-03-15T10:20:30.75Z" {
		t.Fatalf("sub-second evidence = %#v", subSecondEvidence)
	}
}

func TestDiffRetainsFindingIDAndIgnoresDNSMessageID(t *testing.T) {
	before := snapshotFixture(t, 300, nil)
	after := snapshotFixture(t, 300, nil)
	before.Batch.Reports[0].DNS.Messages[0].ID = 111
	after.Batch.Reports[0].DNS.Messages[0].ID = 222
	before.Batch.Reports[0].Findings = []whodis.Finding{{ID: "dns.dnssec", Severity: whodis.SeverityWarning, Summary: "check"}}
	after.Batch.Reports[0].Findings = []whodis.Finding{{ID: "dns.dnssec", Severity: whodis.SeverityWarning, Summary: "check"}}

	noDiff, err := Diff(before, after, DiffOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(noDiff.Changes) != 0 {
		t.Fatalf("DNS message ID change produced diff: %#v", noDiff.Changes)
	}

	after.Batch.Reports[0].Findings[0].ID = "tls.expiration"
	withFindingIDDiff, err := Diff(before, after, DiffOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(withFindingIDDiff.Changes) != 1 || withFindingIDDiff.Changes[0].Path != "/reports/example.test/inspect/findings" {
		t.Fatalf("Finding.ID change diff = %#v", withFindingIDDiff.Changes)
	}
	if !strings.Contains(withFindingIDDiff.Changes[0].Before[0], `"id":"dns.dnssec"`) || !strings.Contains(withFindingIDDiff.Changes[0].After[0], `"id":"tls.expiration"`) {
		t.Fatalf("Finding.ID missing in diff payload: %#v", withFindingIDDiff.Changes[0])
	}
}

func TestDiffDisambiguatesDuplicateCanonicalOperationEntries(t *testing.T) {
	makeDual := func(secondValue string, secondErr bool) Snapshot {
		reqA := whodis.Request{Operation: whodis.OperationDNSQuery, Target: "example.test", DNS: whodis.DNSOptions{Types: []string{"A"}}}
		reqMX := whodis.Request{Operation: whodis.OperationDNSQuery, Target: "example.test", DNS: whodis.DNSOptions{Types: []string{"MX"}}}
		subject := whodis.Subject{Original: "example.test", Canonical: "example.test", Kind: whodis.SubjectDNSName}
		repA := whodis.Report{
			SchemaVersion: whodis.ReportSchemaVersion, Operation: whodis.OperationDNSQuery, Subject: subject, ObservedAt: time.Now().UTC(),
			DNS: &whodis.DNSOperationResult{Mode: "query", Messages: []whodis.DNSMessage{{Name: "example.test", Type: "A", Rcode: "NOERROR", Answer: []whodis.DNSRecord{{Name: "example.test", Type: "A", Value: "192.0.2.1"}}}}},
		}
		repMX := whodis.Report{
			SchemaVersion: whodis.ReportSchemaVersion, Operation: whodis.OperationDNSQuery, Subject: subject, ObservedAt: time.Now().UTC(),
			DNS: &whodis.DNSOperationResult{Mode: "query", Messages: []whodis.DNSMessage{{Name: "example.test", Type: "MX", Rcode: "NOERROR", Answer: []whodis.DNSRecord{{Name: "example.test", Type: "MX", Value: secondValue}}}}},
		}
		if secondErr {
			repMX.DNS = nil
			repMX.Errors = []whodis.OperationError{{Operation: whodis.OperationDNSQuery, Provider: "dns", Kind: whodis.ErrorUnavailable, Message: "timeout"}}
		}
		snap, err := NewSnapshot([]whodis.Request{reqA, reqMX}, whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{repA, repMX}}, GeneratorInfo{Name: "whodis", Version: "test"}, "")
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}

	before := makeDual("10 mail1.example.test", false)
	after := makeDual("10 mail2.example.test", false)
	diff, err := Diff(before, after, DiffOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Changes) != 1 || diff.Changes[0].Path != "/reports/example.test/dns.query#2/dns/messages" {
		t.Fatalf("duplicate entry diff = %#v", diff.Changes)
	}

	afterFirstChangedSecondErrored := makeDual("10 mail1.example.test", true)
	afterFirstChangedSecondErrored.Batch.Reports[0].DNS.Messages[0].Answer[0].Value = "192.0.2.2"
	diffIsolated, err := Diff(before, afterFirstChangedSecondErrored, DiffOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(diffIsolated.Changes) != 1 || diffIsolated.Changes[0].Path != "/reports/example.test/dns.query/dns/messages" {
		t.Fatalf("error on #2 leaked into first entry: %#v", diffIsolated.Changes)
	}
}

func TestSnapshotPreservesEffectiveDNSOptionsStrictlyMatchingEngine(t *testing.T) {
	subject := whodis.Subject{Original: "example.test", Canonical: "example.test", Kind: whodis.SubjectRegistrableDomain, RegistrationDomain: "example.test"}
	makeBatch := func(op whodis.Operation) whodis.BatchReport {
		return whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{{
			SchemaVersion: whodis.ReportSchemaVersion, Operation: op, Subject: subject, ObservedAt: time.Now().UTC(),
		}}}
	}

	t.Run("diagnose preserves Diagnose.DNS when Request.DNS is empty", func(t *testing.T) {
		req := whodis.Request{
			Operation: whodis.OperationDiagnose,
			Target:    "example.test",
			Diagnose:  whodis.DiagnoseOptions{DNS: whodis.DNSOptions{Resolvers: []string{"https://dns.example.test/dns-query"}, EDNS: whodis.EDNSOptions{DNSSEC: true}}},
		}
		snap, err := NewSnapshot([]whodis.Request{req}, makeBatch(whodis.OperationDiagnose), GeneratorInfo{}, "")
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Requests[0].DNS.Resolvers) != 1 || snap.Requests[0].DNS.Resolvers[0] != "https://dns.example.test/dns-query" || !snap.Requests[0].DNS.EDNS.DNSSEC {
			t.Fatalf("snapshot Diagnose.DNS not preserved: %#v", snap.Requests[0].DNS)
		}
		replayed, err := snap.RequestsForReplayWithOptions(ReplayOptions{AllowCustomEndpoints: true})
		if err != nil || len(replayed[0].Diagnose.DNS.Resolvers) != 1 || replayed[0].Diagnose.DNS.Resolvers[0] != "https://dns.example.test/dns-query" {
			t.Fatalf("replayed Diagnose.DNS = %#v, %v", replayed, err)
		}
	})

	t.Run("v5 diagnose with empty Diagnose.DNS does not inherit top-level Request.DNS", func(t *testing.T) {
		req := whodis.Request{
			Operation: whodis.OperationDiagnose,
			Target:    "example.test",
			DNS:       whodis.DNSOptions{Resolvers: []string{"https://should-not-inherit.test/dns-query"}, Types: []string{"TXT"}},
		}
		legacy := makeBatch(whodis.OperationDiagnose)
		legacy.SchemaVersion, legacy.Reports[0].SchemaVersion = 5, 5
		snap, err := NewSnapshot([]whodis.Request{req}, legacy, GeneratorInfo{}, "")
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Requests[0].DNS.Resolvers) != 0 || len(snap.Requests[0].DNS.Types) != 0 {
			t.Fatalf("empty Diagnose.DNS inherited top-level Request.DNS: %#v", snap.Requests[0].DNS)
		}
		replayed, err := snap.RequestsForReplay()
		if err != nil {
			t.Fatalf("replay failed unexpectedly: %v", err)
		}
		if len(replayed[0].Diagnose.DNS.Resolvers) != 0 || len(replayed[0].DNS.Resolvers) != 0 {
			t.Fatalf("replayed Diagnose inherited top-level Request.DNS: %#v", replayed[0])
		}
	})

	t.Run("investigate preserves Investigation.DNS when Request.DNS is empty", func(t *testing.T) {
		req := whodis.Request{
			Operation:     whodis.OperationInvestigate,
			Target:        "example.test",
			Investigation: whodis.InvestigationOptions{DNS: whodis.DNSOptions{Resolvers: []string{"https://inv.example.test/dns-query"}}},
		}
		snap, err := NewSnapshot([]whodis.Request{req}, makeBatch(whodis.OperationInvestigate), GeneratorInfo{}, "")
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Requests[0].DNS.Resolvers) != 1 || snap.Requests[0].DNS.Resolvers[0] != "https://inv.example.test/dns-query" {
			t.Fatalf("snapshot Investigation.DNS not preserved: %#v", snap.Requests[0].DNS)
		}
		replayed, err := snap.RequestsForReplayWithOptions(ReplayOptions{AllowCustomEndpoints: true})
		if err != nil || len(replayed[0].Investigation.DNS.Resolvers) != 1 || replayed[0].Investigation.DNS.Resolvers[0] != "https://inv.example.test/dns-query" {
			t.Fatalf("replayed Investigation.DNS = %#v, %v", replayed, err)
		}
	})

	t.Run("v5 investigate with empty Investigation.DNS does not inherit Request.DNS or Diagnose.DNS", func(t *testing.T) {
		req := whodis.Request{
			Operation: whodis.OperationInvestigate,
			Target:    "example.test",
			DNS:       whodis.DNSOptions{Resolvers: []string{"https://top.example.test/dns-query"}},
			Diagnose:  whodis.DiagnoseOptions{DNS: whodis.DNSOptions{Resolvers: []string{"https://diag.example.test/dns-query"}}},
		}
		legacy := makeBatch(whodis.OperationInvestigate)
		legacy.SchemaVersion, legacy.Reports[0].SchemaVersion = 5, 5
		snap, err := NewSnapshot([]whodis.Request{req}, legacy, GeneratorInfo{}, "")
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Requests[0].DNS.Resolvers) != 0 {
			t.Fatalf("empty Investigation.DNS inherited DNS options: %#v", snap.Requests[0].DNS)
		}
		replayed, err := snap.RequestsForReplay()
		if err != nil {
			t.Fatalf("replay failed unexpectedly: %v", err)
		}
		if len(replayed[0].Investigation.DNS.Resolvers) != 0 || len(replayed[0].Diagnose.DNS.Resolvers) != 0 || len(replayed[0].DNS.Resolvers) != 0 {
			t.Fatalf("replayed Investigate inherited DNS options: %#v", replayed[0])
		}
	})
}

func TestSnapshotRejectsGlobalpingInNewSnapshotPutReadAndReplay(t *testing.T) {
	subject := whodis.Subject{Original: "example.test", Canonical: "example.test", Kind: whodis.SubjectRegistrableDomain, RegistrationDomain: "example.test"}
	makeBatch := func(op whodis.Operation) whodis.BatchReport {
		return whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{{
			SchemaVersion: whodis.ReportSchemaVersion, Operation: op, Subject: subject, ObservedAt: time.Now().UTC(),
		}}}
	}

	for name, req := range map[string]whodis.Request{
		"dns.query": {
			Operation: whodis.OperationDNSQuery, Target: "example.test",
			DNS: whodis.DNSOptions{Globalping: true},
		},
		"diagnose": {
			Operation: whodis.OperationDiagnose, Target: "example.test",
			Diagnose: whodis.DiagnoseOptions{DNS: whodis.DNSOptions{Globalping: true}},
		},
		"investigate": {
			Operation: whodis.OperationInvestigate, Target: "example.test",
			Investigation: whodis.InvestigationOptions{DNS: whodis.DNSOptions{Globalping: true}},
		},
	} {
		t.Run("NewSnapshot/"+name, func(t *testing.T) {
			if _, err := NewSnapshot([]whodis.Request{req}, makeBatch(req.Operation), GeneratorInfo{}, ""); err == nil {
				t.Fatalf("NewSnapshot accepted Globalping request for %s", name)
			}
		})
	}

	mutated := snapshotFixture(t, 300, nil)
	mutated.Requests[0].DNS.Globalping = true

	if _, err := mutated.RequestsForReplay(); err == nil || !strings.Contains(err.Error(), "unsafe replay") {
		t.Fatalf("RequestsForReplay error = %v", err)
	}

	store := FileStore{Directory: t.TempDir()}
	if _, err := store.Put(mutated); err == nil || !strings.Contains(err.Error(), "unsafe replay") {
		t.Fatalf("FileStore.Put error = %v", err)
	}

	payload, err := json.Marshal(mutated)
	if err != nil {
		t.Fatal(err)
	}
	filePath := filepath.Join(t.TempDir(), "globalping.whodis.json")
	if err := os.WriteFile(filePath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSnapshotFile(filePath); err == nil || !strings.Contains(err.Error(), "unsafe replay") {
		t.Fatalf("ReadSnapshotFile error = %v", err)
	}
}

func TestExamplePolicyLoadsAndDoesNotSuppressAllDNSDiffs(t *testing.T) {
	policy, err := LoadPolicy(filepath.Join("..", "..", "examples", "whodis-policy.yaml"))
	if err != nil {
		t.Fatalf("LoadPolicy(examples/whodis-policy.yaml): %v", err)
	}
	allowed := allowedDiffPaths(&policy)
	if pathAllowed("/reports/example.com/inspect/dns/inventory/records", allowed) {
		t.Fatalf("example policy suppresses DNS record diffs: %#v", allowed)
	}
}

func numberedSnapshotFixture(t *testing.T, index int, label string) Snapshot {
	t.Helper()
	snapshot := snapshotFixture(t, 300, nil)
	snapshot.ID = fmt.Sprintf("snap_20260101T0000%02dZ_%08x", index%60, index+1)
	snapshot.Label = label
	snapshot.CreatedAt = time.Date(2026, 1, 1, 0, 0, index, 0, time.UTC)
	return snapshot
}

func TestFileStoreIndexWarmHitAndSelfHealing(t *testing.T) {
	store := FileStore{Directory: t.TempDir()}
	snapA := numberedSnapshotFixture(t, 1, "first")
	snapB := numberedSnapshotFixture(t, 2, "second")
	if _, err := store.Put(snapA); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(snapB); err != nil {
		t.Fatal(err)
	}

	indexPath := filepath.Join(store.Directory, indexFilename)
	if runtime.GOOS != "windows" {
		info, err := os.Stat(indexPath)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("index file stat = (%v, %v), want mode 0600", info, err)
		}
	}

	// Warm hit after Put: List should reuse cached metadata without re-parsing snapshots.
	parses := 0
	items, err := store.list(func(string) { parses++ })
	if err != nil || len(items) != 2 || parses != 0 {
		t.Fatalf("warm list = (len=%d, parses=%d, err=%v), want (2, 0, nil)", len(items), parses, err)
	}
	if items[0].ID != snapB.ID || items[1].ID != snapA.ID {
		t.Fatalf("list ordering = (%s, %s), want (%s, %s)", items[0].ID, items[1].ID, snapB.ID, snapA.ID)
	}

	// Missing .index.json self-heals on next List.
	if err := os.Remove(indexPath); err != nil {
		t.Fatal(err)
	}
	parses = 0
	items, err = store.list(func(string) { parses++ })
	if err != nil || len(items) != 2 || parses != 2 {
		t.Fatalf("missing index rebuild = (len=%d, parses=%d, err=%v), want (2, 2, nil)", len(items), parses, err)
	}
	parses = 0
	if items, err = store.list(func(string) { parses++ }); err != nil || len(items) != 2 || parses != 0 {
		t.Fatalf("post-rebuild warm list = (len=%d, parses=%d, err=%v), want (2, 0, nil)", len(items), parses, err)
	}

	// Corrupt .index.json and unsupported version both self-heal silently.
	for _, corrupt := range []string{"{not-json", `{"version":999,"entries":{}}`} {
		if err := os.WriteFile(indexPath, []byte(corrupt), 0o600); err != nil {
			t.Fatal(err)
		}
		parses = 0
		items, err = store.list(func(string) { parses++ })
		if err != nil || len(items) != 2 || parses != 2 {
			t.Fatalf("corrupt index (%q) rebuild = (len=%d, parses=%d, err=%v), want (2, 2, nil)", corrupt, len(items), parses, err)
		}
		parses = 0
		if items, err = store.list(func(string) { parses++ }); err != nil || len(items) != 2 || parses != 0 {
			t.Fatalf("post-corrupt warm list = (len=%d, parses=%d, err=%v), want (2, 0, nil)", len(items), parses, err)
		}
	}
}

func TestFileStoreIndexInvalidatesOnModifiedMTimeAndSize(t *testing.T) {
	store := FileStore{Directory: t.TempDir()}
	snap := numberedSnapshotFixture(t, 1, "original")
	path, err := store.Put(snap)
	if err != nil {
		t.Fatal(err)
	}

	parses := 0
	if items, err := store.list(func(string) { parses++ }); err != nil || len(items) != 1 || parses != 0 {
		t.Fatalf("initial warm list = (len=%d, parses=%d, err=%v)", len(items), parses, err)
	}

	// Modifying mtime invalidates the cached entry.
	infoBefore, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	shifted := infoBefore.ModTime().Add(2 * time.Second)
	if err := os.Chtimes(path, shifted, shifted); err != nil {
		t.Fatal(err)
	}
	parses = 0
	if items, err := store.list(func(string) { parses++ }); err != nil || len(items) != 1 || parses != 1 {
		t.Fatalf("mtime-invalidated list = (len=%d, parses=%d, err=%v), want (1, 1, nil)", len(items), parses, err)
	}
	parses = 0
	if items, err := store.list(func(string) { parses++ }); err != nil || len(items) != 1 || parses != 0 {
		t.Fatalf("post-mtime warm list = (len=%d, parses=%d, err=%v), want (1, 0, nil)", len(items), parses, err)
	}

	// Modifying size (even with restored mtime) invalidates the cached entry.
	infoAfterMTime, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	snap.Label = "updated-longer-label"
	payload, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	payload = append(payload, '\n')
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, infoAfterMTime.ModTime(), infoAfterMTime.ModTime()); err != nil {
		t.Fatal(err)
	}
	parses = 0
	items, err := store.list(func(string) { parses++ })
	if err != nil || len(items) != 1 || parses != 1 || items[0].Label != "updated-longer-label" {
		t.Fatalf("size-invalidated list = (%#v, parses=%d, err=%v), want 1 re-parsed updated label", items, parses, err)
	}
	parses = 0
	if items, err := store.list(func(string) { parses++ }); err != nil || len(items) != 1 || parses != 0 {
		t.Fatalf("post-size warm list = (len=%d, parses=%d, err=%v), want (1, 0, nil)", len(items), parses, err)
	}
}

func TestFileStoreIndexReconcilesExternalAddAndDelete(t *testing.T) {
	store := FileStore{Directory: t.TempDir()}
	snapA := numberedSnapshotFixture(t, 1, "alpha")
	pathA, err := store.Put(snapA)
	if err != nil {
		t.Fatal(err)
	}

	// Externally add a snapshot file directly on disk.
	snapB := numberedSnapshotFixture(t, 2, "beta")
	payloadB, err := json.MarshalIndent(snapB, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	payloadB = append(payloadB, '\n')
	if err := os.WriteFile(filepath.Join(store.Directory, snapB.ID+".whodis.json"), payloadB, 0o600); err != nil {
		t.Fatal(err)
	}

	// Only snapB should be parsed; snapA remains a warm hit.
	var parsedIDs []string
	items, err := store.list(func(id string) { parsedIDs = append(parsedIDs, id) })
	if err != nil || len(items) != 2 || len(parsedIDs) != 1 || parsedIDs[0] != snapB.ID {
		t.Fatalf("external add reconcile = (len=%d, parsed=%v, err=%v), want only %s parsed", len(items), parsedIDs, err, snapB.ID)
	}

	// Externally delete snapA and verify List prunes it from .index.json without re-parsing snapB.
	if err := os.Remove(pathA); err != nil {
		t.Fatal(err)
	}
	parsedIDs = nil
	items, err = store.list(func(id string) { parsedIDs = append(parsedIDs, id) })
	if err != nil || len(items) != 1 || items[0].ID != snapB.ID || len(parsedIDs) != 0 {
		t.Fatalf("external delete reconcile = (%#v, parsed=%v, err=%v)", items, parsedIDs, err)
	}
	index, ok := store.loadIndex()
	if !ok || len(index.Entries) != 1 {
		t.Fatalf("pruned index = (%#v, ok=%v), want 1 entry", index, ok)
	}
	if _, exists := index.Entries[filepath.Base(pathA)]; exists {
		t.Fatalf("deleted snapshot %s remained in index", filepath.Base(pathA))
	}

	// Store.Remove also updates .index.json best-effort.
	if err := store.Remove(snapB.ID); err != nil {
		t.Fatal(err)
	}
	index, ok = store.loadIndex()
	if !ok || len(index.Entries) != 0 {
		t.Fatalf("index after Remove = (%#v, ok=%v), want 0 entries", index, ok)
	}
}

func TestFileStoreListReadOnlyDirectoryTolerance(t *testing.T) {
	store := FileStore{Directory: t.TempDir()}
	snap := numberedSnapshotFixture(t, 1, "readonly")
	if _, err := store.Put(snap); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(store.Directory, indexFilename)
	if err := os.Remove(indexPath); err != nil {
		t.Fatal(err)
	}

	// Make .index.json unwriteable even as root by placing a directory at its path.
	if err := os.Mkdir(indexPath, 0o700); err != nil {
		t.Fatal(err)
	}
	items, err := store.List()
	if err != nil || len(items) != 1 || items[0].ID != snap.ID {
		t.Fatalf("List with unwriteable index path = (%#v, %v), want 1 item and nil error", items, err)
	}
	if matches, globErr := filepath.Glob(filepath.Join(store.Directory, ".index-*.tmp")); globErr != nil || len(matches) != 0 {
		t.Fatalf("leftover index temp files = %#v, %v", matches, globErr)
	}
	if err := os.Remove(indexPath); err != nil {
		t.Fatal(err)
	}

	// Also verify read-only directory mode tolerance on Unix when non-root.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(store.Directory, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(store.Directory, 0o700) })
		items, err := store.List()
		if err != nil || len(items) != 1 || items[0].ID != snap.ID {
			t.Fatalf("List on 0500 directory = (%#v, %v), want 1 item and nil error", items, err)
		}
	}
}

func TestPublishSnapshotFileExclusiveFallback(t *testing.T) {
	unsupportedErrors := []struct {
		name string
		err  error
	}{
		{name: "ENOSYS", err: &os.LinkError{Op: "link", Old: "a", New: "b", Err: syscall.ENOSYS}},
		{name: "EPERM", err: &os.LinkError{Op: "link", Old: "a", New: "b", Err: syscall.EPERM}},
		{name: "EXDEV", err: &os.LinkError{Op: "link", Old: "a", New: "b", Err: syscall.EXDEV}},
		{name: "EOPNOTSUPP", err: &os.LinkError{Op: "link", Old: "a", New: "b", Err: syscall.EOPNOTSUPP}},
		{name: "ErrUnsupported", err: errors.ErrUnsupported},
	}
	for _, tc := range unsupportedErrors {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dest := filepath.Join(dir, "snap.whodis.json")
			payload := []byte(`{"id":"snap_20260101T000001Z_00000001"}` + "\n")
			linkFn := func(string, string) error { return tc.err }

			if err := publishSnapshotFile(filepath.Join(dir, "tmp"), dest, payload, linkFn); err != nil {
				t.Fatalf("publishSnapshotFile fallback failed: %v", err)
			}
			got, err := os.ReadFile(dest)
			if err != nil || string(got) != string(payload) {
				t.Fatalf("fallback file = (%q, %v), want %q", got, err, payload)
			}
			if runtime.GOOS != "windows" {
				info, err := os.Stat(dest)
				if err != nil || info.Mode().Perm() != 0o600 {
					t.Fatalf("fallback mode = (%v, %v), want 0600", info.Mode().Perm(), err)
				}
			}

			// Second publish to existing path must fail with os.ErrExist and preserve original content.
			err = publishSnapshotFile(filepath.Join(dir, "tmp"), dest, []byte("overwrite"), linkFn)
			if !errors.Is(err, os.ErrExist) {
				t.Fatalf("duplicate fallback error = %v, want os.ErrExist", err)
			}
			got, err = os.ReadFile(dest)
			if err != nil || string(got) != string(payload) {
				t.Fatalf("existing file was modified after ErrExist: %q, %v", got, err)
			}
		})
	}

	t.Run("non-unsupported link error does not fall back", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "snap.whodis.json")
		sentinel := errors.New("unexpected io error")
		err := publishSnapshotFile(filepath.Join(dir, "tmp"), dest, []byte("data"), func(string, string) error {
			return sentinel
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("publishSnapshotFile error = %v, want %v", err, sentinel)
		}
		if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
			t.Fatalf("unexpected file created on non-unsupported error: %v", statErr)
		}
	})
}

func TestSnapshotSupportedReportVersions(t *testing.T) {
	for _, version := range []int{4, 5, 6} {
		snapshot := snapshotFixture(t, 300, nil)
		snapshot.Batch.SchemaVersion = version
		snapshot.Batch.Reports[0].SchemaVersion = version
		if err := validateSnapshot(snapshot); err != nil {
			t.Errorf("v%d: %v", version, err)
		}
	}
}

func TestV6SnapshotInheritsDNS(t *testing.T) {
	for _, op := range []whodis.Operation{whodis.OperationDiagnose, whodis.OperationInvestigate} {
		batch := snapshotFixture(t, 300, nil).Batch
		batch.Reports[0].Operation = op
		req := whodis.Request{Operation: op, Target: "example.test", DNS: whodis.DNSOptions{Resolvers: []string{"https://resolver.example.test/dns-query"}}}
		snap, err := NewSnapshot([]whodis.Request{req}, batch, GeneratorInfo{}, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := snap.RequestsForReplay(); err == nil {
			t.Fatal("custom DNS replay allowed without opt-in")
		}
		replay, err := snap.RequestsForReplayWithOptions(ReplayOptions{AllowCustomEndpoints: true})
		if err != nil || len(replay) != 1 || strings.Join(replay[0].Diagnose.DNS.Resolvers, ",") != req.DNS.Resolvers[0] || strings.Join(replay[0].Investigation.DNS.Resolvers, ",") != req.DNS.Resolvers[0] {
			t.Fatalf("%s: %#v %v", op, replay, err)
		}
	}
}

func TestV6InvestigateSnapshotDNSConsistency(t *testing.T) {
	batch := snapshotFixture(t, 300, nil).Batch
	batch.Reports[0].Operation = whodis.OperationInvestigate
	req := whodis.Request{
		Operation: whodis.OperationInvestigate, Target: "example.test",
		DNS:           whodis.DNSOptions{Resolvers: []string{"system"}},
		Investigation: whodis.InvestigationOptions{DNS: whodis.DNSOptions{Resolvers: []string{"https://resolver.example.test/dns-query?secret=x"}}},
	}
	snap, err := NewSnapshot([]whodis.Request{req}, batch, GeneratorInfo{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snap.RequestsForReplay(); err == nil {
		t.Fatal("custom investigation endpoint replayed without opt-in")
	}
	replay, err := snap.RequestsForReplayWithOptions(ReplayOptions{AllowCustomEndpoints: true})
	if err != nil || len(replay) != 1 {
		t.Fatalf("replay: %#v, %v", replay, err)
	}
	for _, dns := range []whodis.DNSOptions{replay[0].Diagnose.DNS, replay[0].Investigation.DNS} {
		if strings.Join(dns.Resolvers, ",") != "https://resolver.example.test/dns-query" {
			t.Fatalf("replayed wrong DNS settings: %#v", dns)
		}
	}
	req.Diagnose.DNS = req.Investigation.DNS
	req.Diagnose.DNS.Strategy = whodis.ResolverFirst
	if _, err := NewSnapshot([]whodis.Request{req}, batch, GeneratorInfo{}, ""); err != nil {
		t.Fatalf("equivalent DNS scopes rejected: %v", err)
	}
	req.Investigation.DNS = req.DNS
	if _, err := NewSnapshot([]whodis.Request{req}, batch, GeneratorInfo{}, ""); err == nil || !strings.Contains(err.Error(), "Diagnose.DNS") {
		t.Fatalf("conflicting diagnosis endpoint silently discarded: %v", err)
	}
	req.Diagnose.DNS = whodis.DNSOptions{Globalping: true}
	if _, err := NewSnapshot([]whodis.Request{req}, batch, GeneratorInfo{}, ""); err == nil || !strings.Contains(err.Error(), "globalping") {
		t.Fatalf("globalping diagnosis: %v", err)
	}
}
