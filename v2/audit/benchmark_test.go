package audit

import (
	"fmt"
	"testing"
	"time"

	"github.com/Alex9001/whodis/v2"
)

func BenchmarkEvaluateThousandReports(b *testing.B) {
	report := whodis.Report{
		SchemaVersion: whodis.ReportSchemaVersion,
		Operation:     whodis.OperationInspect,
		Subject:       whodis.Subject{Canonical: "example.test"},
		Registration: &whodis.RegistrationResult{Object: whodis.Object{Events: []whodis.Event{{
			Action: "expiration", Date: time.Now().Add(365 * 24 * time.Hour).Format(time.RFC3339),
		}}}},
		DNS: &whodis.DNSOperationResult{Inventory: &whodis.DNSResult{Records: []whodis.DNSRecord{{Name: "example.test", Type: "NS", Value: "ns1.example.test"}}}},
	}
	reports := make([]whodis.Report, 1000)
	for index := range reports {
		reports[index] = report
	}
	batch := whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: reports}
	b.ReportAllocs()
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		if _, err := Evaluate(batch, nil, EvaluateOptions{Scrutiny: ScrutinyStandard}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFileStoreListWarm(b *testing.B) {
	store, err := NewFileStore(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	const count = 200
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for index := 0; index < count; index++ {
		request := whodis.Request{Operation: whodis.OperationInspect, Target: "example.test"}
		batch := whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{{
			SchemaVersion: whodis.ReportSchemaVersion,
			Operation:     whodis.OperationInspect,
			Subject:       whodis.Subject{Original: "example.test", Canonical: "example.test", Kind: whodis.SubjectRegistrableDomain, RegistrationDomain: "example.test"},
			ObservedAt:    base.Add(time.Duration(index) * time.Second),
		}}}
		snapshot, snapErr := NewSnapshot([]whodis.Request{request}, batch, GeneratorInfo{Name: "whodis", Version: "bench"}, "")
		if snapErr != nil {
			b.Fatal(snapErr)
		}
		snapshot.ID = fmt.Sprintf("snap_20260101T%02d%02d%02dZ_%08x", index/3600, (index/60)%60, index%60, index+1)
		snapshot.CreatedAt = base.Add(time.Duration(index) * time.Second)
		if _, putErr := store.Put(snapshot); putErr != nil {
			b.Fatal(putErr)
		}
	}
	if items, listErr := store.List(); listErr != nil || len(items) != count {
		b.Fatalf("warm setup List() = (len=%d, err=%v), want %d", len(items), listErr, count)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		items, listErr := store.List()
		if listErr != nil || len(items) != count {
			b.Fatalf("List() = (len=%d, err=%v), want %d", len(items), listErr, count)
		}
	}
}
