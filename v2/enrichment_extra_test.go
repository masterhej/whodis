package whodis

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestExtraEnrichmentsRequireExplicitNames(t *testing.T) {
	var calls atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var body string
		switch r.URL.Hostname() {
		case "example.test":
		case "ct.test":
			calls.Add(1)
			if r.URL.Query().Get("q") != "%.example.test" || r.URL.Query().Get("output") != "json" {
				t.Error(r.URL)
			}
			body = `[{"name_value":"old.example.test\nold.example.test\noutside.test","entry_timestamp":"2020-05-20T01:02:03"},{"common_name":"old.example.test"}]`
		case "ripe.test":
			calls.Add(1)
			switch r.URL.Path {
			case "/data/network-info/data.json":
				body = `{"data":{"asns":[15169],"prefix":"8.8.8.0/24"}}`
			case "/data/rpki-validation/data.json":
				if r.URL.Query().Get("resource") != "AS15169" || r.URL.Query().Get("prefix") != "8.8.8.0/24" {
					t.Error(r.URL)
				}
				body = `{"data":{"status":"invalid_asn"}}`
			default:
				t.Error(r.URL)
			}
		default:
			t.Error(r.URL)
		}
		return &http.Response{Request: r, StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	dns := investigationDNSFixture{query: func(name string, opts DNSOptions) (*DNSOperationResult, error) {
		if opts.Types[0] != "PTR" {
			t.Error("unexpected historical name query", name)
		}
		return nil, nil
	}}
	p := newNativeInvestigationProvider(dns, investigationRegistrationFixture{}, NetworkPolicy{}, nil, nil, nil)
	opts := InvestigationOptions{HTTPClient: client, RPKIEndpoint: "https://ripe.test/data", CTEndpoint: "https://ct.test/"}
	subject := Subject{Canonical: "example.test"}
	if _, err := p.Investigate(t.Context(), subject, rangeDiagnosis("8.8.8.8"), opts); err != nil || calls.Load() != 0 {
		t.Fatal(err, calls.Load())
	}
	opts.Enrichments = []string{"rpki", "ct", "ct"}
	report, err := p.Investigate(t.Context(), subject, rangeDiagnosis("8.8.8.8"), opts)
	if err != nil || calls.Load() != 3 || len(report.Related) != 1 || report.Related[0].Hostname != "old.example.test" || report.Related[0].Current != RelatedUnknown || report.Related[0].Source != opts.CTEndpoint || report.Related[0].RecordType != "historical-ct" || !hasFinding(report.Findings, "ct.history") {
		t.Fatal(err, report)
	}
	if n := report.Networks[0]; n.OriginASN != "AS15169" || n.RPKIStatus != "invalid" || !hasFinding(report.Findings, "network.rpki.invalid") {
		t.Fatal(n)
	}
}

func TestRPKIOfflineFallbackAndCTBounds(t *testing.T) {
	store := NewCloudRangeStore(t.TempDir())
	importRanges(t, store, "asn", "cidr,asn,as_name\n8.8.8.0/24,AS15169,Example")
	seed := InvestigationSeed{Subject: Subject{Canonical: "example.test"}, Addresses: []string{"8.8.8.8"}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			fmt.Fprint(w, strings.Repeat(" ", maximumEnrichmentResponse)+"[]")
			return
		}
		w.WriteHeader(503)
	}))
	defer server.Close()
	options := EnrichmentOptions{Endpoint: server.URL, HTTPClient: server.Client(), CloudRangeStore: store}
	p := rpkiEnrichmentProvider{networkPolicy: NetworkPolicy{AllowPrivate: true}}
	result, err := p.Enrich(t.Context(), seed, options)
	if err != nil || len(result.Warnings) != 1 || result.Routes[0].OriginASN != "AS15169" || result.Routes[0].RPKIStatus != "unknown" {
		t.Fatal(err, result)
	}
	ct := ctEnrichmentProvider(p)
	if _, err := ct.Enrich(t.Context(), seed, options); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatal(err)
	}
}

func TestProviderEndpointWhitespaceAndRPKIFailures(t *testing.T) {
	opts := InvestigationOptions{RPKIEndpoint: " https://ripe.test/data/ ", CTEndpoint: "\thttps://ct.test/\n"}
	if err := ValidateInvestigationOptions(opts); err != nil {
		t.Fatal(err)
	}
	var calls int
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Host != "ripe.test" || r.URL.Path != "/data/network-info/data.json" {
			t.Error(r.URL)
		}
		return &http.Response{StatusCode: 503, Body: http.NoBody}, nil
	})}
	p := rpkiEnrichmentProvider{}
	seed := InvestigationSeed{Addresses: []string{"8.8.8.8", "1.1.1.1"}}
	for _, invalid := range []string{"http://ripe.test", "https://user@ripe.test", "https://ripe.test/?x=y", "///"} {
		if _, err := p.Enrich(t.Context(), seed, EnrichmentOptions{Endpoint: invalid, HTTPClient: client}); err == nil || calls != 0 {
			t.Fatalf("%s: calls=%d err=%v", invalid, calls, err)
		}
	}
	result, err := p.Enrich(t.Context(), seed, EnrichmentOptions{Endpoint: opts.RPKIEndpoint, HTTPClient: client})
	if err == nil || calls != 2 || len(result.Warnings) != 2 {
		t.Fatal(err, calls, result)
	}
}
