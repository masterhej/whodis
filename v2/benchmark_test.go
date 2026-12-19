package whodis

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"
)

func benchmarkReport() Report {
	return Report{
		SchemaVersion: ReportSchemaVersion,
		Operation:     OperationInvestigate,
		Subject:       Subject{Original: "example.com", Canonical: "example.com", Kind: SubjectRegistrableDomain},
		Registration:  &RegistrationResult{Object: Object{Name: "example.com", Status: []string{"client transfer prohibited"}}},
		DNS: &DNSOperationResult{Mode: "inventory", Inventory: &DNSResult{Records: []DNSRecord{
			{Name: "example.com", Type: "A", TTL: 300, Value: "93.184.216.34"},
			{Name: "example.com", Type: "MX", TTL: 300, Value: "10 mail.example.com"},
		}}},
		Investigation: &InvestigationReport{Domain: "example.com", Summary: "Web: WordPress · Hosting: Example", Components: []StackComponent{
			{Category: StackWebApplication, Name: "WordPress", Confidence: ConfidenceHigh, Summary: strings.Repeat("Evidence-backed technology summary. ", 8)},
		}},
	}
}

func BenchmarkNewEngine(b *testing.B) {
	warm := NewEngine(EngineOptions{})
	_ = warm.Close()
	b.ReportAllocs()
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		engine := NewEngine(EngineOptions{})
		_ = engine.Close()
	}
}

func benchmarkHomepageBody() []byte {
	body := []byte("<html><head><meta name=\"generator\" content=\"WordPress 6.8\"></head><body>" + strings.Repeat("<img src=\"/wp-content/uploads/a.jpg\">", 26000) + "</body></html>")
	if len(body) > maximumInvestigationBody {
		body = body[:maximumInvestigationBody]
	}
	return body
}

func BenchmarkHomepageAnalysisOneMiB(b *testing.B) {
	body := benchmarkHomepageBody()
	observation := webInvestigationObservation{URL: "https://example.com/", Status: 200, Body: body}
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		analyzeHomepage(observation)
	}
}

func BenchmarkHomepageParseOnly(b *testing.B) {
	body := benchmarkHomepageBody()
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		if _, err := html.Parse(bytes.NewReader(body)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHomepageMinificationOnly(b *testing.B) {
	body := benchmarkHomepageBody()
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		homepageMinification(body, false)
	}
}

func BenchmarkHomepageLooksLikeHTMLOnly(b *testing.B) {
	body := benchmarkHomepageBody()
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		if !homepageLooksLikeHTML("text/html", body) {
			b.Fatal("expected html")
		}
	}
}

func BenchmarkReportRenderers(b *testing.B) {
	report := benchmarkReport()
	for _, format := range []Format{FormatPretty, FormatTree, FormatJSON, FormatYAML, FormatMarkdown} {
		b.Run(string(format), func(b *testing.B) {
			b.ReportAllocs()
			for index := 0; index < b.N; index++ {
				var output bytes.Buffer
				if err := RenderReport(&output, report, format, RenderOptions{Width: 120}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkBatchFakeProvider(b *testing.B) {
	engine := NewEngine(EngineOptions{Registration: engineRegistrationFixture{}, DNS: engineDNSFixture{}, Diagnose: engineDiagnoseFixture{}})
	requests := make([]Request, 1000)
	for index := range requests {
		requests[index] = Request{Operation: OperationRegistration, Target: "example.test"}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		if _, err := engine.RunBatch(context.Background(), BatchRequest{Requests: requests, Workers: 4}); err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkBootstrapPayloads() (dnsPayload, ipv4Payload, ipv6Payload, asnPayload []byte) {
	var dnsServices, ipv4Services, ipv6Services, asnServices []string
	for i := 0; i < 200; i++ {
		dnsServices = append(dnsServices, fmt.Sprintf(`[["tld%d","sub.tld%d"],["https://rdap-%d.example/"]]`, i, i, i))
	}
	dnsServices = append(dnsServices, `[["com","net","org"],["https://rdap.verisign.example/"]]`)
	for i := 1; i <= 200; i++ {
		ipv4Services = append(ipv4Services, fmt.Sprintf(`[["%d.0.0.0/8"],["https://rdap-v4-%d.example/"]]`, i, i))
	}
	for i := 1; i <= 200; i++ {
		ipv6Services = append(ipv6Services, fmt.Sprintf(`[["2001:%x::/32"],["https://rdap-v6-%d.example/"]]`, i, i))
	}
	for i := 0; i < 200; i++ {
		start := i * 1000
		end := start + 999
		asnServices = append(asnServices, fmt.Sprintf(`[["%d-%d"],["https://rdap-asn-%d.example/"]]`, start, end, i))
	}
	wrap := func(services []string) []byte {
		return []byte(`{"version":"1.0","publication":"2026-01-01T00:00:00Z","services":[` + strings.Join(services, ",") + `]}`)
	}
	return wrap(dnsServices), wrap(ipv4Services), wrap(ipv6Services), wrap(asnServices)
}

func BenchmarkBootstrapColdDecodeAndMatch(b *testing.B) {
	dnsPayload, ipv4Payload, ipv6Payload, asnPayload := benchmarkBootstrapPayloads()
	domainTarget, _ := ParseTarget("www.example.com")
	ipv4Target, _ := ParseTarget("192.0.2.42")
	ipv6Target, _ := ParseTarget("2001:c8::42")
	asnTarget, _ := ParseTarget("AS150420")

	cases := []struct {
		name    string
		payload []byte
		target  Target
	}{
		{"dns", dnsPayload, domainTarget},
		{"ipv4", ipv4Payload, ipv4Target},
		{"ipv6", ipv6Payload, ipv6Target},
		{"asn", asnPayload, asnTarget},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				registry, err := decodeBootstrap(tc.payload)
				if err != nil {
					b.Fatal(err)
				}
				compiled := compileBootstrap(registry)
				if len(compiled.match(tc.target)) == 0 {
					b.Fatalf("no match for %s", tc.target.Canonical)
				}
			}
		})
	}
}

func BenchmarkBootstrapWarmCompiledMatch(b *testing.B) {
	dnsPayload, ipv4Payload, ipv6Payload, asnPayload := benchmarkBootstrapPayloads()
	cache := newBootstrapCache(b.TempDir())
	future := time.Now().Add(time.Hour)
	cache.write(bootstrapDNS, bootstrapCacheEntry{Payload: dnsPayload, Expires: future})
	cache.write(bootstrapIPv4, bootstrapCacheEntry{Payload: ipv4Payload, Expires: future})
	cache.write(bootstrapIPv6, bootstrapCacheEntry{Payload: ipv6Payload, Expires: future})
	cache.write(bootstrapASN, bootstrapCacheEntry{Payload: asnPayload, Expires: future})

	domainTarget, _ := ParseTarget("www.example.com")
	ipv4Target, _ := ParseTarget("192.0.2.42")
	ipv6Target, _ := ParseTarget("2001:c8::42")
	asnTarget, _ := ParseTarget("AS150420")

	cases := []struct {
		name   string
		kind   bootstrapKind
		target Target
	}{
		{"dns", bootstrapDNS, domainTarget},
		{"ipv4", bootstrapIPv4, ipv4Target},
		{"ipv6", bootstrapIPv6, ipv6Target},
		{"asn", bootstrapASN, asnTarget},
	}
	ctx := context.Background()
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				compiled, err := cache.compiled(ctx, tc.kind, false, time.Second)
				if err != nil {
					b.Fatal(err)
				}
				if len(compiled.match(tc.target)) == 0 {
					b.Fatalf("no match for %s", tc.target.Canonical)
				}
			}
		})
	}
}
