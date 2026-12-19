package whodis

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const bootstrapFixture = `{"version":"1","publication":"2026-01-01T00:00:00Z","services":[[["com"],["https://rdap.example/"]]]}`

func bootstrapResponse(status int, body string, headers http.Header) *http.Response {
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: headers, Body: io.NopCloser(strings.NewReader(body))}
}

func TestBootstrapCacheUsesETagAndNotModified(t *testing.T) {
	requests := 0
	cache := newBootstrapCache(t.TempDir())
	cache.httpClient = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		if requests == 1 {
			return bootstrapResponse(http.StatusOK, bootstrapFixture, http.Header{"Etag": {"fixture"}, "Cache-Control": {"max-age=60"}}), nil
		}
		if request.Header.Get("If-None-Match") != "fixture" {
			t.Fatalf("If-None-Match = %q", request.Header.Get("If-None-Match"))
		}
		return bootstrapResponse(http.StatusNotModified, "", http.Header{"Cache-Control": {"max-age=120"}}), nil
	})}
	first, err := cache.registry(context.Background(), bootstrapDNS, true, time.Second)
	if err != nil || len(first.Services) != 1 {
		t.Fatalf("first registry = %#v, %v", first, err)
	}
	second, err := cache.registry(context.Background(), bootstrapDNS, true, time.Second)
	if err != nil || len(second.Services) != 1 || requests != 2 {
		t.Fatalf("second registry = %#v, %v; requests=%d", second, err, requests)
	}
}

func TestBootstrapCacheFallsBackToStaleValidPayload(t *testing.T) {
	cache := newBootstrapCache(t.TempDir())
	cache.write(bootstrapDNS, bootstrapCacheEntry{Payload: []byte(bootstrapFixture), Expires: time.Now().Add(-time.Hour)})
	cache.httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("offline")
	})}
	registry, err := cache.registry(context.Background(), bootstrapDNS, true, time.Second)
	if err != nil || len(registry.Services) != 1 {
		t.Fatalf("stale fallback = %#v, %v", registry, err)
	}
}

func TestBootstrapRejectsOversizedResponse(t *testing.T) {
	cache := newBootstrapCache(t.TempDir())
	cache.httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return bootstrapResponse(http.StatusOK, strings.Repeat(" ", (5<<20)+1), http.Header{}), nil
	})}
	if _, err := cache.registry(context.Background(), bootstrapDNS, true, time.Second); err == nil {
		t.Fatal("oversized bootstrap payload was accepted")
	}
}

func TestCompiledBootstrapReusesGenerationOnWarmAndNotModified(t *testing.T) {
	var requests atomic.Int32
	cache := newBootstrapCache(t.TempDir())
	cache.httpClient = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		count := requests.Add(1)
		if count == 1 {
			return bootstrapResponse(http.StatusOK, bootstrapFixture, http.Header{"Etag": {"gen-1"}, "Cache-Control": {"max-age=60"}}), nil
		}
		if request.Header.Get("If-None-Match") != "gen-1" {
			t.Errorf("If-None-Match = %q, want gen-1", request.Header.Get("If-None-Match"))
		}
		return bootstrapResponse(http.StatusNotModified, "", http.Header{"Cache-Control": {"max-age=120"}}), nil
	})}

	first, err := cache.compiled(context.Background(), bootstrapDNS, false, time.Second)
	if err != nil || first == nil || first.serviceCount != 1 {
		t.Fatalf("first compiled = %#v, %v", first, err)
	}
	second, err := cache.compiled(context.Background(), bootstrapDNS, false, time.Second)
	if err != nil || second != first || requests.Load() != 1 {
		t.Fatalf("warm compiled hit = (%p vs %p), err=%v, requests=%d", second, first, err, requests.Load())
	}
	third, err := cache.compiled(context.Background(), bootstrapDNS, true, time.Second)
	if err != nil || third != first || requests.Load() != 2 {
		t.Fatalf("304 compiled refresh = (%p vs %p), err=%v, requests=%d", third, first, err, requests.Load())
	}
}

func TestCompiledBootstrapFullPrefixContainmentAndFamilies(t *testing.T) {
	compiled := compileBootstrap(bootstrapRegistry{
		Version: "1.0",
		Services: [][][]string{
			{{"10.0.0.0/8"}, {"https://ten-wide.example/"}},
			{{"10.1.0.0/16"}, {"https://ten-narrow.example/"}},
			{{"192.0.2.0/24"}, {"https://testnet.example/"}},
			{{"2001:db8::/32"}, {"https://v6-wide.example/"}},
			{{"2001:db8:1::/48"}, {"https://v6-narrow.example/"}},
		},
	})

	cases := []struct {
		target string
		want   string
	}{
		{"10.1.2.3", "https://ten-narrow.example/"},
		{"10.3.0.1", "https://ten-wide.example/"},
		{"10.0.0.0/15", "https://ten-wide.example/"},
		{"192.0.2.42", "https://testnet.example/"},
		{"192.0.2.0/24", "https://testnet.example/"},
		{"192.0.2.128/25", "https://testnet.example/"},
		{"192.0.2.0/23", ""},
		{"192.0.0.0/16", ""},
		{"2001:db8:1::42", "https://v6-narrow.example/"},
		{"2001:db8:2::42", "https://v6-wide.example/"},
		{"2001:db8:1::/48", "https://v6-narrow.example/"},
		{"2001:db8::/31", ""},
	}
	for _, tc := range cases {
		target, err := ParseTarget(tc.target)
		if err != nil {
			t.Fatalf("ParseTarget(%q): %v", tc.target, err)
		}
		got := compiled.match(target)
		if tc.want == "" {
			if len(got) != 0 {
				t.Fatalf("match(%q) = %#v, want no match", tc.target, got)
			}
			continue
		}
		if len(got) != 1 || got[0] != tc.want {
			t.Fatalf("match(%q) = %#v, want [%q]", tc.target, got, tc.want)
		}
	}
}

func TestCompiledBootstrapASNIntervalsAndReverseDomains(t *testing.T) {
	compiled := compileBootstrap(bootstrapRegistry{
		Version: "1.0",
		Services: [][][]string{
			{{"64500-64510"}, {"https://range.example/"}},
			{{"64505-64505"}, {"https://singleton.example/"}},
			{{"15169"}, {"https://single.example/"}},
			{{"uk"}, {"https://uk.example/"}},
			{{"co.uk"}, {"https://couk.example/", "http://couk-http.example/"}},
			{{""}, {"https://root.example/"}},
		},
	})

	for _, tc := range []struct {
		input string
		want  []string
	}{
		{"AS64500", []string{"https://range.example/"}},
		{"AS64505", []string{"https://singleton.example/"}},
		{"AS64510", []string{"https://range.example/"}},
		{"AS64511", nil},
		{"AS15169", []string{"https://single.example/"}},
		{"a.b.co.uk", []string{"https://couk.example/", "http://couk-http.example/"}},
		{"org.uk", []string{"https://uk.example/"}},
		{"unknown.invalid", []string{"https://root.example/"}},
	} {
		target, err := ParseTarget(tc.input)
		if err != nil {
			t.Fatalf("ParseTarget(%q): %v", tc.input, err)
		}
		got := compiled.match(target)
		if !slices.Equal(got, tc.want) {
			t.Fatalf("match(%q) = %#v, want %#v", tc.input, got, tc.want)
		}
	}

	// Mutating a returned endpoint slice must not affect the compiled index.
	target, _ := ParseTarget("example.co.uk")
	first := compiled.match(target)
	first[0] = "https://mutated.example/"
	second := compiled.match(target)
	if second[0] != "https://couk.example/" {
		t.Fatalf("compiled endpoints mutated: %#v", second)
	}
}

func TestCompiledBootstrapConcurrentReadersAndSingleRefresh(t *testing.T) {
	var requests atomic.Int32
	gate := make(chan struct{})
	cache := newBootstrapCache(t.TempDir())
	cache.httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		requests.Add(1)
		<-gate
		return bootstrapResponse(http.StatusOK, bootstrapFixture, http.Header{"Cache-Control": {"max-age=60"}}), nil
	})}

	const workers = 16
	results := make([]*compiledBootstrap, workers)
	errs := make([]error, workers)
	var group sync.WaitGroup
	for i := 0; i < workers; i++ {
		i := i
		group.Add(1)
		go func() {
			defer group.Done()
			compiled, err := cache.compiled(context.Background(), bootstrapDNS, false, time.Second)
			results[i], errs[i] = compiled, err
			if err == nil {
				target, _ := ParseTarget("example.com")
				endpoints := compiled.match(target)
				if len(endpoints) != 1 || endpoints[0] != "https://rdap.example/" {
					errs[i] = errors.New("unexpected match result")
				}
			}
		}()
	}
	close(gate)
	group.Wait()

	if requests.Load() != 1 {
		t.Fatalf("concurrent cold bootstrap made %d HTTP requests, want 1", requests.Load())
	}
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d error: %v", i, errs[i])
		}
		if results[i] == nil || results[i] != results[0] {
			t.Fatalf("worker %d received distinct compiled generation", i)
		}
	}
}

func TestObjectTagBootstrap(t *testing.T) {
	client := NewClient(ClientOptions{CacheDirectory: t.TempDir()})
	defer client.Close()
	client.cache.httpClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != "https://data.iana.org/rdap/object-tags.json" {
			t.Errorf("unexpected registry %v", req.URL)
		}
		return bootstrapResponse(200, `{"version":"1.0","services":[
			[["APNIC"],["arin","RIPE"," "],["http://alt.test","https://rdap.test"]],
			[[],[" ARIN "],["https://duplicate.test"]],
			[["LACNIC"],["https://ignored.test"]]
		]}`, http.Header{}), nil
	})}
	for _, input := range []string{"ABC-ARIN", "org-test1-ripe", "RIPE-NCC-HM-MNT"} {
		route, err := client.Route(t.Context(), input, LookupOptions{})
		if err != nil || route.Endpoint != "https://rdap.test/" || !slices.Equal(route.Alternates, []string{"http://alt.test/"}) {
			t.Fatalf("route %s: %#v %v", input, route, err)
		}
	}
	if _, err := client.Route(t.Context(), "NIC-APNIC", LookupOptions{Protocol: ProtocolRDAP}); err == nil {
		t.Fatal("contact interpreted as a tag")
	}
	compiled, err := client.cache.compiled(t.Context(), bootstrapObjectTags, false, time.Second)
	if err != nil || len(compiled.objectTags) != 2 {
		t.Fatalf("expected only two nonempty tags, got %#v, %v", compiled, err)
	}
	if kind, ok := requestBootstrapKind(Request{Target: "ABC-ARIN", Registration: LookupOptions{RefreshBootstrap: true}}); !ok || kind != bootstrapObjectTags {
		t.Fatalf("refresh kind %q", kind)
	}
}
