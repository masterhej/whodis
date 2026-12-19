package whodis

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRegistrationRejectsScopedAddressesAndControlCharacters(t *testing.T) {
	for _, value := range []string{"fe80::1%eth0", "::1%test\r\nnext"} {
		if _, err := ParseSubject(value, OperationRegistration); err == nil {
			t.Fatal("accepted scoped subject")
		}
		if _, err := ParseTarget(value); err == nil {
			t.Fatal("accepted scoped target")
		}
	}
	if _, err := ParseSubject("https://[fe80::1%25eth0]/", OperationRegistration); err == nil {
		t.Fatal("accepted scoped URL")
	}
	for _, value := range []string{"test\n", "test\r", "test\x00", "test\x7f", "test\u0085"} {
		if _, err := (whoisAdapter{}).query(t.Context(), "", value, false); err == nil {
			t.Fatal("accepted control in WHOIS line")
		}
		if _, err := (rwhoisAdapter{}).queryConnection(t.Context(), nil, value); err == nil {
			t.Fatal("accepted control in RWhois line")
		}
		if _, err := (rwhoisAdapter{}).query(t.Context(), "rwhois://127.0.0.1:4321", value, false); err == nil {
			t.Fatal("accepted control before dialing RWhois")
		}
	}
}

func TestRegistrationFieldDeduplication(t *testing.T) {
	record := rdapRecord{Nameservers: []rdapNS{{LDHName: "NS1"}, {LDHName: "ns1"}, {LDHName: "ns2"}}}
	merged := mergeObjects(normalizeRDAP(KindDomain, record), Object{Nameservers: []string{"NS2", "ns3"}})
	if !slices.Equal(merged.Nameservers, []string{"NS1", "ns2", "ns3"}) {
		t.Fatal(merged)
	}
	whois := normalizeWHOIS(Target{Kind: KindDomain}, parseWHOIS("Name Server: NS1\nName Server: ns1\nName Server: ns2\n"))
	if !slices.Equal(whois.Nameservers, []string{"NS1", "ns2"}) {
		t.Fatal(whois)
	}
	rw := normalizeRWHOIS(Target{Kind: KindIP, Canonical: "192.0.2.3"}, parseRWHOIS("network:IP-Network:192.0.2.0/24\nnetwork:Status:active\nnetwork:Status:ACTIVE\n\nnetwork:Status:Active\n"))
	if !slices.Equal(rw.Status, []string{"active"}) || !slices.Equal(rw.Extras["network.status"], rw.Status) {
		t.Fatal(rw)
	}
}

func TestRDAPRelatedLinkAndIdentity(t *testing.T) {
	target := Target{Kind: KindDomain, Canonical: "example.test"}
	for _, path := range []string{"/?next=/domain/example.test", "/domain/example.test/other", "/domain/other.test", "/foo%2fdomain/example.test"} {
		if relatedRDAPResource("https://rdap.test"+path, target) {
			t.Fatal(path)
		}
	}
	if !relatedRDAPResource("https://rdap.test/service/domain/EXAMPLE.TEST", target) {
		t.Fatal("valid link")
	}
	primary := rdapRecord{LDHName: "example.test", ObjectClassName: "domain"}
	for _, other := range []rdapRecord{{LDHName: "else.test", ObjectClassName: "domain"}, {LDHName: "example.test", ObjectClassName: "entity"}, {ObjectClassName: "domain"}} {
		if sameRDAPObject(target, primary, other) {
			t.Fatal(other)
		}
	}
	ip := Target{Kind: KindIP, Canonical: "192.0.2.0/24"}
	network := rdapRecord{ObjectClassName: "ip network", StartAddress: "192.0.2.0", EndAddress: "192.0.2.255"}
	if !matchesRDAPTarget(ip, network) {
		t.Fatal("matching range")
	}
	network.EndAddress = "192.0.2.127"
	if matchesRDAPTarget(ip, network) {
		t.Fatal("partial range")
	}
	low, high := uint64(123), uint64(125)
	as := rdapRecord{ObjectClassName: "autnum", StartAutnum: &low, EndAutnum: &high}
	if !matchesRDAPTarget(Target{Kind: KindASN, Canonical: "124"}, as) || matchesRDAPTarget(Target{Kind: KindASN, Canonical: "126"}, as) {
		t.Fatal("autnum range")
	}
}

func TestRDAPStatusBeforeReadingBody(t *testing.T) {
	for status, kind := range map[int]ErrorKind{404: ErrorNotFound, 429: ErrorRateLimited} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "65536")
			w.WriteHeader(status)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}))
		client := NewClient(ClientOptions{Timeout: time.Second})
		_, _, err := (rdapAdapter{client: client}).fetchOnce(t.Context(), server.URL, false)
		client.Close()
		server.Close()
		var lookup *LookupError
		if !errors.As(err, &lookup) || lookup.Kind != kind {
			t.Fatalf("%d: %v", status, err)
		}
	}
}

func TestRWHOISRejectsMalformedCodesAndUnmatchedNetwork(t *testing.T) {
	for _, line := range []string{"%error", "%error xyz", "%error 000", "%error 20", "%error +23", "%error 1234", "%error230 230"} {
		if got := parseRWHOIS(line); got.ErrorCode != -1 {
			t.Fatal(line, got.ErrorCode)
		}
	}
	if parseRWHOIS("%error 230 No objects found").ErrorCode != 230 {
		t.Fatal("valid error")
	}
	records := parseRWHOIS("network:IP-Network:192.0.2.0/25\ncontact:ID:test\n").Records
	for _, value := range []string{"192.0.2.129", "192.0.2.0/24"} {
		if got := chooseRWHOISRecord(Target{Kind: KindIP, Canonical: value}, records); got != nil {
			t.Fatal(got)
		}
	}
}

func TestRWHOISReferralLimit(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	endpoint := "rwhois://" + listener.Addr().String()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 4; i++ {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			io.WriteString(conn, "%rwhois V-1.5\r\n")
			_, _ = bufio.NewReader(conn).ReadString('\n')
			fmt.Fprintf(conn, "%%referral %s/hop%d\r\n%%ok\r\n", endpoint, i)
			conn.Close()
		}
	}()
	a := rwhoisAdapter{client: &Client{timeout: time.Second, networkPolicy: NetworkPolicy{AllowPrivate: true}}}
	_, sources, err := a.Lookup(t.Context(), Target{Kind: KindIP, Canonical: "192.0.2.1"}, RouteDecision{Endpoint: endpoint, DiscoverySource: "command line"})
	if err == nil || len(sources) != 4 {
		t.Fatal(sources, err)
	}
	<-done
}

func TestOTXCredentialRedirectPolicy(t *testing.T) {
	for _, dest := range []string{"https://else.test", "https://otx.test:444", "http://otx.test", "https://otx.test/next", "https://otx.test:443/next"} {
		calls := 0
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return &http.Response{StatusCode: 302, Header: http.Header{"Location": {dest}}, Body: http.NoBody}, nil
			}
			if r.Header.Get("X-OTX-API-KEY") != "test-key" {
				t.Error("same-origin key missing")
			}
			return bootstrapResponse(200, "{}", nil), nil
		})}
		_, err := (&otxEnrichmentProvider{}).query(t.Context(), client, "https://otx.test", "8.8.8.8", 1, "test-key")
		allowed := strings.HasSuffix(dest, "/next")
		if (err == nil) != allowed || (calls == 2) != allowed || client.CheckRedirect != nil {
			t.Fatal(dest, calls, err)
		}
	}
}

func TestSTSPolicyFieldsAndRedirect(t *testing.T) {
	for _, policy := range []string{
		"version: STSv1\nmode: testing\nmx: *.test\nmax_age: 1",
		"version: STSv1\r\nmode: none\r\nmax_age: 0",
	} {
		if err := validateSTSPolicy(policy); err != nil {
			t.Fatal(err)
		}
	}
	for _, policy := range []string{
		"other: version: STSv1\nmode: none\nmax_age: 1",
		"version: STSv1\nmax_age: 0",
		"version: STSv1\nmode: none",
		"version: STSv1\nmode: none\nmax_age: -1",
		"version: STSv1\nmode: other\nmax_age: 1",
		"version: STSv1\nmode: testing\nmax_age: 1",
		"version: STSv1\nmode: none\nmode: none\nmax_age: 1",
	} {
		if validateSTSPolicy(policy) == nil {
			t.Fatal(policy)
		}
	}
	sts := newSTSClient(NetworkPolicy{AllowPrivate: true})
	if sts.CheckRedirect(&http.Request{URL: &url.URL{Scheme: "http", Host: "127.0.0.1"}}, nil) == nil {
		t.Fatal("accepted insecure redirect")
	}
	for _, client := range []*http.Client{sts, safeInvestigationHTTPClient(NetworkPolicy{})} {
		if !client.Transport.(*http.Transport).DisableKeepAlives {
			t.Fatal("short-lived transport keeps idle sockets")
		}
	}
}

func TestBootstrapCacheBoundsAndSymlink(t *testing.T) {
	cache := newBootstrapCache(t.TempDir())
	path := cache.path(bootstrapDNS)
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	// A valid JSON envelope followed by whitespace must still obey the cap.
	if _, err = file.WriteString("{\"payload\":{}}" + strings.Repeat(" ", 6<<20)); err != nil {
		t.Fatal(err)
	}
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.read(bootstrapDNS); ok {
		t.Fatal("accepted oversized cache")
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(cache.dir, "regular")
	if err = os.WriteFile(real, []byte("{\"payload\":{}}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(real, path); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, ok := cache.read(bootstrapDNS); ok {
		t.Fatal("accepted symlink")
	}
}

type reverseDNSFixture struct {
	engineDNSFixture
	name  string
	types []string
}

func (f *reverseDNSFixture) Query(_ context.Context, name string, o DNSOptions) (*DNSOperationResult, error) {
	f.name = name
	f.types = o.Types
	return &DNSOperationResult{}, nil
}
func (f *reverseDNSFixture) Compare(ctx context.Context, name string, o DNSOptions) (*DNSOperationResult, error) {
	return f.Query(ctx, name, o)
}

func TestReverseQueryAndCompareDefaults(t *testing.T) {
	f := &reverseDNSFixture{}
	e := NewEngine(EngineOptions{DNS: f})
	defer e.Close()
	for _, op := range []Operation{OperationDNSQuery, OperationDNSCompare} {
		for _, target := range []string{"1.2.3.4", "4.3.2.1.IN-ADDR.ARPA", "4.3.2.1.in-addr.arpa."} {
			_, err := e.Run(t.Context(), Request{Target: target, Operation: op})
			if err != nil || !slices.Equal(f.types, []string{"PTR"}) || f.name != "4.3.2.1.in-addr.arpa." {
				t.Fatal(f, err)
			}
		}
	}
}

func TestPlainRendererSanitizesFieldLabels(t *testing.T) {
	got := renderPlain(LookupResult{Object: Object{Extras: map[string][]string{"remote\x1b\nlabel": {"data"}}}})
	if strings.Contains(got, "\x1b") || !strings.Contains(got, "Extra remote label: data") {
		t.Fatal(got)
	}
}

func TestRDAPSingleASNOmittedEnd(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/autnum/123" {
			fmt.Fprintf(w, `{"objectClassName":"autnum","startAutnum":123,"links":[{"rel":"related","href":"http://%s/registrar/autnum/123"}]}`, req.Host)
			return
		}
		fmt.Fprint(w, `{"objectClassName":"autnum","startAutnum":123,"name":"example"}`)
	}))
	defer server.Close()
	client := NewClient(ClientOptions{NetworkPolicy: NetworkPolicy{AllowPrivate: true, AllowInsecureHTTP: true}})
	defer client.Close()
	result, err := client.Lookup(t.Context(), "AS123", LookupOptions{Protocol: ProtocolRDAP, Server: server.URL})
	if err != nil || result.Object.ASN != "AS123" || len(result.Sources) != 2 {
		t.Fatalf("single-ASN lookup = %+v, %v", result, err)
	}
	start, next := uint64(123), uint64(124)
	single := rdapRecord{ObjectClassName: "autnum", StartAutnum: &start}
	explicit := single
	explicit.EndAutnum = &start
	target := Target{Kind: KindASN, Canonical: "123"}
	if !sameRDAPObject(target, single, explicit) || !sameRDAPObject(target, explicit, single) {
		t.Fatal("explicit and implicit singleton bounds must match")
	}
	explicit.EndAutnum = &next
	if sameRDAPObject(target, single, explicit) || matchesRDAPTarget(Target{Kind: KindASN, Canonical: "124"}, single) {
		t.Fatal("missing endAutnum matched another ASN")
	}
}

func TestRDAPRejectsScopedRangeEndpoints(t *testing.T) {
	target := Target{Kind: KindIP, Canonical: "2001:db8::42"}
	for _, bounds := range [][2]string{{"2001:db8::1%eth0", "2001:db8::ff"}, {"2001:db8::1", "2001:db8::ff%eth0"}} {
		if matchesRDAPTarget(target, rdapRecord{ObjectClassName: "ip network", StartAddress: bounds[0], EndAddress: bounds[1]}) {
			t.Fatalf("accepted scoped range %v", bounds)
		}
	}
}

func TestRDAPOptionalSecureDNSDelegationSigned(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{name: "empty secureDNS leaves DNSSEC unknown", raw: `{"objectClassName":"domain","ldhName":"example.test","secureDNS":{}}`, want: ""},
		{name: "omitted secureDNS leaves DNSSEC unknown", raw: `{"objectClassName":"domain","ldhName":"example.test"}`, want: ""},
		{name: "explicit true normalizes to signed", raw: `{"objectClassName":"domain","ldhName":"example.test","secureDNS":{"delegationSigned":true}}`, want: "signed"},
		{name: "explicit false normalizes to unsigned", raw: `{"objectClassName":"domain","ldhName":"example.test","secureDNS":{"delegationSigned":false}}`, want: "unsigned"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var record rdapRecord
			if err := json.Unmarshal([]byte(tc.raw), &record); err != nil {
				t.Fatal(err)
			}
			if got := normalizeRDAP(KindDomain, record).DNSSEC; got != tc.want {
				t.Fatalf("DNSSEC = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestWrappedLookupErrorsUseErrorsAs(t *testing.T) {
	wrappedUnavailable := fmt.Errorf("wrapped: %w", lookupError(ErrorUnavailable, "registry down", nil))
	if !shouldFallback(wrappedUnavailable, FallbackUnavailable) {
		t.Fatal("wrapped unavailable LookupError should trigger fallback")
	}
	wrappedNotFound := fmt.Errorf("wrapped: %w", lookupError(ErrorNotFound, "missing", nil))
	if shouldFallback(wrappedNotFound, FallbackUnavailable) {
		t.Fatal("wrapped not-found LookupError should not trigger unavailable fallback")
	}
	wrappedProtocol := fmt.Errorf("wrapped: %w", lookupError(ErrorProtocol, "RWhois response line exceeded 1 MiB", nil))
	preserved := rwhoisReadError("could not read RWhois response", wrappedProtocol)
	var typed *LookupError
	if !errors.As(preserved, &typed) || typed.Kind != ErrorProtocol || !strings.Contains(typed.Message, "1 MiB") {
		t.Fatalf("rwhoisReadError() = %v, want preserved protocol LookupError", preserved)
	}
}

func TestRDAPPort43AvoidsRawJSONReparsing(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"objectClassName":"ip network","startAddress":"192.0.2.0","endAddress":"192.0.2.255","port43":"whois.example.test"}`)
	}))
	defer server.Close()

	client := NewClient(ClientOptions{Timeout: time.Second, CacheDirectory: t.TempDir()})
	defer client.Close()

	_, source, err := (rdapAdapter{client: client}).fetchOnce(t.Context(), server.URL+"/ip/192.0.2.1", false)
	if err != nil {
		t.Fatalf("fetchOnce() error = %v", err)
	}
	if source.Port43 != "whois.example.test" {
		t.Fatalf("Source.Port43 = %q, want whois.example.test", source.Port43)
	}
	// Corrupt Raw to prove rdapPort43 uses the captured Source.Port43 field
	// directly without unmarshaling Source.Raw JSON again.
	source.Raw = "{invalid json"
	if got := rdapPort43([]Source{source}); got != "whois.example.test" {
		t.Fatalf("rdapPort43() = %q, want whois.example.test", got)
	}
	serialized, err := json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serialized), "port43") || strings.Contains(string(serialized), "Port43") {
		t.Fatalf("Source JSON unexpectedly serialized Port43: %s", string(serialized))
	}
}

func TestEnrichRDAPWithRWHOISSkipsASNAndCachesNegativeIPProbes(t *testing.T) {
	var probes atomic.Int32
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = bufio.NewReader(c).ReadString('\n')
				probes.Add(1)
				_, _ = io.WriteString(c, "NetRange: 192.0.2.0 - 192.0.2.255\r\nNetName: TEST-NET\r\n")
			}(conn)
		}
	}()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	client := NewClient(ClientOptions{
		Timeout:        2 * time.Second,
		CacheDirectory: t.TempDir(),
		NetworkPolicy:  NetworkPolicy{AllowPrivate: true},
	})
	defer client.Close()
	client.rwhoisNegative.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	port43 := listener.Addr().String()
	sources := []Source{{Protocol: ProtocolRDAP, Endpoint: "https://rdap.example/ip/192.0.2.1", Port43: port43}}
	route := RouteDecision{Protocol: ProtocolRDAP, Endpoint: "https://rdap.example/"}

	// KindASN must never trigger RWhois port-43 probing.
	client.enrichRDAPWithRWHOIS(t.Context(), Target{Kind: KindASN, Canonical: "15169"}, Object{Kind: KindASN, Handle: "AS15169"}, sources, route)
	if probes.Load() != 0 {
		t.Fatalf("KindASN triggered %d RWhois probes, want 0", probes.Load())
	}

	// First KindIP lookup probes port43 once and caches the negative result.
	ipObject := Object{Kind: KindIP, Handle: "NET-192-0-2-0-1", CIDR: []string{"192.0.2.0/24"}}
	client.enrichRDAPWithRWHOIS(t.Context(), Target{Kind: KindIP, Canonical: "192.0.2.1"}, ipObject, sources, route)
	if probes.Load() != 1 {
		t.Fatalf("first KindIP probes = %d, want 1", probes.Load())
	}

	// A sibling IP in the same non-RWhois network reuses the negative cache entry.
	client.enrichRDAPWithRWHOIS(t.Context(), Target{Kind: KindIP, Canonical: "192.0.2.99"}, ipObject, sources, route)
	if probes.Load() != 1 {
		t.Fatalf("cached negative RWhois probes = %d, want 1", probes.Load())
	}

	// Caller cancellation must not poison the negative cache.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	canceledObject := Object{Kind: KindIP, Handle: "NET-CANCELED", CIDR: []string{"198.51.100.0/24"}}
	client.enrichRDAPWithRWHOIS(canceledCtx, Target{Kind: KindIP, Canonical: "198.51.100.1"}, canceledObject, sources, route)
	if client.rwhoisNegative.has(rwhoisNegativeKey(port43, canceledObject, Target{Kind: KindIP, Canonical: "198.51.100.1"})) {
		t.Fatal("canceled RWhois probe populated negative cache")
	}

	// Advancing past TTL allows probing again.
	clockMu.Lock()
	now = now.Add(rwhoisNegativeCacheTTL + time.Minute)
	clockMu.Unlock()
	client.enrichRDAPWithRWHOIS(t.Context(), Target{Kind: KindIP, Canonical: "192.0.2.99"}, ipObject, sources, route)
	if probes.Load() != 2 {
		t.Fatalf("post-TTL RWhois probes = %d, want 2", probes.Load())
	}
}

func TestLookupErrorMetadataAndPerAuthorityPacing(t *testing.T) {
	rateServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/domain/notfound") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer rateServer.Close()

	parsedURL, err := url.Parse(rateServer.URL)
	if err != nil {
		t.Fatal(err)
	}

	client := NewClient(ClientOptions{Timeout: 2 * time.Second, CacheDirectory: t.TempDir()})
	defer client.Close()

	_, _, err = (rdapAdapter{client: client}).fetchOnce(t.Context(), rateServer.URL+"/domain/rate.test", false)
	var typed *LookupError
	if !errors.As(err, &typed) {
		t.Fatalf("expected LookupError, got %v", err)
	}
	if typed.Kind != ErrorRateLimited || typed.Authority != parsedURL.Host || typed.RetryAfter != 2*time.Second {
		t.Fatalf("429 LookupError = %+v, want kind=rate_limited authority=%q retryAfter=2s", typed, parsedURL.Host)
	}
	// retryDelayForRDAPError must read typed.RetryAfter directly without parsing Message.
	typed.Message = "rate limited"
	if got := retryDelayForRDAPError(typed); got != 2*time.Second {
		t.Fatalf("retryDelayForRDAPError() = %s, want 2s", got)
	}

	// Lookup attaches Route metadata onto typed LookupError.
	route := RouteDecision{Protocol: ProtocolRDAP, Endpoint: rateServer.URL + "/", DiscoverySource: "command line"}
	notFoundClient := NewClient(ClientOptions{Timeout: 2 * time.Second, CacheDirectory: t.TempDir()})
	defer notFoundClient.Close()
	_, _, err = (rdapAdapter{client: notFoundClient}).Lookup(t.Context(), Target{Kind: KindDomain, Canonical: "notfound.test"}, route)
	if !errors.As(err, &typed) || typed.Kind != ErrorNotFound || typed.Authority != parsedURL.Host || typed.Route == nil || typed.Route.Endpoint != route.Endpoint {
		t.Fatalf("404 LookupError = %+v, want authority and route populated", typed)
	}

	// Per-authority pacer enforces cooldowns per host while respecting ctx cancellation.
	pacer := newAuthorityPacer()
	pacer.recordCooldown("rdap.limited.test", 80*time.Millisecond)

	startOther := time.Now()
	if err := pacer.wait(t.Context(), "rdap.other.test"); err != nil {
		t.Fatalf("unrelated authority blocked: %v", err)
	}
	if elapsed := time.Since(startOther); elapsed > 30*time.Millisecond {
		t.Fatalf("unrelated authority waited %s", elapsed)
	}

	shortCtx, cancelShort := context.WithTimeout(t.Context(), 15*time.Millisecond)
	defer cancelShort()
	if err := pacer.wait(shortCtx, "rdap.limited.test"); !errors.As(err, &typed) || typed.Kind != ErrorTimeout {
		t.Fatalf("canceled cooldown wait = %v, want timeout LookupError", err)
	}

	startLimited := time.Now()
	if err := pacer.wait(t.Context(), "rdap.limited.test"); err != nil {
		t.Fatalf("cooldown wait failed: %v", err)
	}
	if elapsed := time.Since(startLimited); elapsed < 40*time.Millisecond {
		t.Fatalf("rate-limited authority wait elapsed = %s, want cooldown pacing", elapsed)
	}
}

func TestIPRDAPCacheCoveringCIDRHitsAndCoalescing(t *testing.T) {
	var testNetHits atomic.Int32
	var coalescedHits atomic.Int32
	coalescedStarted := make(chan struct{}, 1)
	coalescedRelease := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/ip/198.51.100."):
			coalescedHits.Add(1)
			select {
			case coalescedStarted <- struct{}{}:
			default:
			}
			select {
			case <-coalescedRelease:
			case <-r.Context().Done():
				return
			}
			fmt.Fprint(w, `{"objectClassName":"ip network","handle":"NET-198-51-100","name":"COALESCED-NET","startAddress":"198.51.100.0","endAddress":"198.51.100.255","cidr0_cidrs":[{"v4prefix":"198.51.100.0","length":24}]}`)
		case strings.Contains(r.URL.Path, "192.0.2.0%2F23") || strings.Contains(r.URL.Path, "192.0.2.0/23"):
			testNetHits.Add(1)
			fmt.Fprint(w, `{"objectClassName":"ip network","handle":"NET-192-0-2-WIDE","name":"WIDE-NET","startAddress":"192.0.2.0","endAddress":"192.0.3.255","cidr0_cidrs":[{"v4prefix":"192.0.2.0","length":23}]}`)
		default:
			testNetHits.Add(1)
			fmt.Fprint(w, `{"objectClassName":"ip network","handle":"NET-192-0-2-0-1","name":"TEST-NET","startAddress":"192.0.2.0","endAddress":"192.0.2.255","cidr0_cidrs":[{"v4prefix":"192.0.2.0","length":24}]}`)
		}
	}))
	defer server.Close()

	client := NewClient(ClientOptions{
		Timeout:        2 * time.Second,
		CacheDirectory: t.TempDir(),
		NetworkPolicy:  NetworkPolicy{AllowPrivate: true, AllowInsecureHTTP: true},
	})
	defer client.Close()

	bootstrapJSON := fmt.Sprintf(`{"version":"1.0","publication":"2026-01-01T00:00:00Z","services":[[["192.0.2.0/23","198.51.100.0/24"],[%q]]]}`, server.URL+"/")
	client.cache.httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return bootstrapResponse(http.StatusOK, bootstrapJSON, http.Header{"Cache-Control": {"max-age=3600"}}), nil
	})}
	client.cache.write(bootstrapIPv4, bootstrapCacheEntry{Payload: []byte(bootstrapJSON), Expires: time.Now().Add(time.Hour)})

	first, err := client.Lookup(t.Context(), "192.0.2.1", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || first.Object.Name != "TEST-NET" || testNetHits.Load() != 1 {
		t.Fatalf("first IP lookup = (%+v, %v), hits=%d", first, err, testNetHits.Load())
	}

	// Sibling IP within cached 192.0.2.0/24 hits CIDR cache without network I/O.
	sibling, err := client.Lookup(t.Context(), "192.0.2.42", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || sibling.Query.Canonical != "192.0.2.42" || sibling.Object.Name != "TEST-NET" || testNetHits.Load() != 1 {
		t.Fatalf("sibling CIDR hit = (%+v, %v), hits=%d", sibling, err, testNetHits.Load())
	}

	// Narrower CIDR within cached 192.0.2.0/24 hits CIDR cache.
	subCIDR, err := client.Lookup(t.Context(), "192.0.2.0/26", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || subCIDR.Query.Canonical != "192.0.2.0/26" || subCIDR.Object.Name != "TEST-NET" || testNetHits.Load() != 1 {
		t.Fatalf("narrow CIDR hit = (%+v, %v), hits=%d", subCIDR, err, testNetHits.Load())
	}

	// Wider CIDR 192.0.2.0/23 must not match cached /24.
	wider, err := client.Lookup(t.Context(), "192.0.2.0/23", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || wider.Object.Name != "WIDE-NET" || testNetHits.Load() != 2 {
		t.Fatalf("wider CIDR lookup = (%+v, %v), hits=%d", wider, err, testNetHits.Load())
	}

	// RefreshBootstrap and explicit Server bypass the IP RDAP cache.
	if _, err := client.Lookup(t.Context(), "192.0.2.42", LookupOptions{Protocol: ProtocolAuto, RefreshBootstrap: true}); err != nil || testNetHits.Load() != 3 {
		t.Fatalf("RefreshBootstrap bypass err=%v, hits=%d", err, testNetHits.Load())
	}
	if _, err := client.Lookup(t.Context(), "192.0.2.42", LookupOptions{Protocol: ProtocolRDAP, Server: server.URL}); err != nil || testNetHits.Load() != 4 {
		t.Fatalf("explicit Server bypass err=%v, hits=%d", err, testNetHits.Load())
	}

	// Concurrent same-key coalescing preserves independent caller cancellation
	// and deadlines without poisoning other callers.
	type lookupOutcome struct {
		result LookupResult
		err    error
	}
	primaryCh := make(chan lookupOutcome, 1)
	go func() {
		res, lookupErr := client.Lookup(t.Context(), "198.51.100.1", LookupOptions{Protocol: ProtocolAuto})
		primaryCh <- lookupOutcome{result: res, err: lookupErr}
	}()

	select {
	case <-coalescedStarted:
	case <-time.After(time.Second):
		t.Fatal("primary coalesced lookup did not reach RDAP server")
	}

	coalesceKey := string(ProtocolAuto) + "|" + string(FallbackUnavailable) + "|198.51.100.1"
	waitForWaiters := func(want int) {
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			client.ipCache.mu.Lock()
			flight := client.ipCache.inflight[coalesceKey]
			count := 0
			if flight != nil {
				count = flight.waiters
			}
			client.ipCache.mu.Unlock()
			if count == want {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("inflight waiters did not reach %d", want)
	}

	cancelCtx, cancelCaller := context.WithCancel(t.Context())
	canceledErrCh := make(chan error, 1)
	go func() {
		_, lookupErr := client.Lookup(cancelCtx, "198.51.100.1", LookupOptions{Protocol: ProtocolAuto})
		canceledErrCh <- lookupErr
	}()
	waitForWaiters(2)
	cancelCaller()

	var typed *LookupError
	select {
	case cancelErr := <-canceledErrCh:
		if !errors.As(cancelErr, &typed) || typed.Kind != ErrorCanceled {
			t.Fatalf("canceled caller err = %v, want canceled", cancelErr)
		}
	case <-time.After(time.Second):
		close(coalescedRelease)
		t.Fatal("canceled caller did not return promptly")
	}

	shortCtx, cancelShort := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancelShort()
	if _, timeoutErr := client.Lookup(shortCtx, "198.51.100.1", LookupOptions{Protocol: ProtocolAuto}); !errors.As(timeoutErr, &typed) || typed.Kind != ErrorTimeout {
		close(coalescedRelease)
		t.Fatalf("short-deadline caller err = %v, want timeout", timeoutErr)
	}

	close(coalescedRelease)
	select {
	case primary := <-primaryCh:
		if primary.err != nil || primary.result.Object.Name != "COALESCED-NET" {
			t.Fatalf("independent coalesced caller = (%+v, %v)", primary.result, primary.err)
		}
	case <-time.After(time.Second):
		t.Fatal("independent coalesced caller did not complete")
	}
	if got := coalescedHits.Load(); got != 1 {
		t.Fatalf("coalesced server hits = %d, want 1", got)
	}
}

func TestRWHOISProbeTransientFailureDoesNotSuppressRecovery(t *testing.T) {
	// Start an RWhois server that will serve the enriched assignment once
	// port-43 WHOIS recovers.
	rwhoisListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rwhoisListener.Close()
	go func() {
		for {
			conn, acceptErr := rwhoisListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = io.WriteString(c, "%rwhois V-1.5\r\n")
				_, _ = bufio.NewReader(c).ReadString('\n')
				_, _ = io.WriteString(c, "network:IP-Network:192.0.2.0/24\r\nnetwork:Network-Name:RECOVERED-RWHOIS-NET\r\n%ok\r\n")
			}(conn)
		}
	}()

	// Reserve a loopback port and close it so the initial port-43 connection
	// fails transiently with connection refused.
	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port43Addr := reserved.Addr().String()
	if err := reserved.Close(); err != nil {
		t.Fatal(err)
	}

	rdapServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"objectClassName":"ip network","handle":"NET-192-0-2-0-1","name":"PARENT-RDAP-NET","startAddress":"192.0.2.0","endAddress":"192.0.2.255","cidr0_cidrs":[{"v4prefix":"192.0.2.0","length":24}],"port43":%q}`, port43Addr)
	}))
	defer rdapServer.Close()

	client := NewClient(ClientOptions{
		Timeout:        2 * time.Second,
		CacheDirectory: t.TempDir(),
		NetworkPolicy:  NetworkPolicy{AllowPrivate: true, AllowInsecureHTTP: true},
	})
	defer client.Close()

	bootstrapJSON := fmt.Sprintf(`{"version":"1.0","publication":"2026-01-01T00:00:00Z","services":[[["192.0.2.0/24"],[%q]]]}`, rdapServer.URL+"/")
	client.cache.write(bootstrapIPv4, bootstrapCacheEntry{Payload: []byte(bootstrapJSON), Expires: time.Now().Add(time.Hour)})

	// Lookup 1: port-43 connection fails; RDAP succeeds, but neither
	// rwhoisNegative nor ipCache.rwhoisChecked should suppress future probes.
	first, err := client.Lookup(t.Context(), "192.0.2.1", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || first.Route.Protocol != ProtocolRDAP || first.Object.Name != "PARENT-RDAP-NET" {
		t.Fatalf("first lookup with port43 down = (%+v, %v)", first, err)
	}
	negKey := rwhoisNegativeKey(port43Addr, first.Object, first.Query)
	if client.rwhoisNegative.has(negKey) {
		t.Fatal("transient port-43 connection failure populated rwhoisNegative cache")
	}

	// Bring port-43 WHOIS back online advertising the RWhois server.
	whoisListener, err := net.Listen("tcp", port43Addr)
	if err != nil {
		t.Fatalf("could not rebind port43 listener %s: %v", port43Addr, err)
	}
	defer whoisListener.Close()
	var whoisHits atomic.Int32
	go func() {
		for {
			conn, acceptErr := whoisListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = bufio.NewReader(c).ReadString('\n')
				whoisHits.Add(1)
				_, _ = io.WriteString(c, "NetRange: 192.0.2.0 - 192.0.2.255\r\nReferralServer: rwhois://"+rwhoisListener.Addr().String()+"\r\n")
			}(conn)
		}
	}()

	// Lookup 2: port-43 recovered; ProtocolAuto must probe again and enrich via RWhois.
	second, err := client.Lookup(t.Context(), "192.0.2.1", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || second.Route.Protocol != ProtocolRWHOIS || second.Object.Name != "RECOVERED-RWHOIS-NET" || whoisHits.Load() == 0 {
		t.Fatalf("recovered lookup = (%+v, %v), whoisHits=%d", second, err, whoisHits.Load())
	}
}

func TestIPRDAPCacheRefreshWinsAgainstInflightPreRefresh(t *testing.T) {
	var hits atomic.Int32
	preStarted := make(chan struct{})
	preRelease := make(chan struct{})
	var batchHits atomic.Int32
	batchPreStarted := make(chan struct{})
	batchPreRelease := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/ip/198.51.100."):
			if batchHits.Add(1) == 1 {
				close(batchPreStarted)
				select {
				case <-batchPreRelease:
				case <-r.Context().Done():
					return
				}
				fmt.Fprint(w, `{"objectClassName":"ip network","handle":"NET-STALE-BATCH","name":"STALE-BATCH","startAddress":"198.51.100.0","endAddress":"198.51.100.255","cidr0_cidrs":[{"v4prefix":"198.51.100.0","length":24}]}`)
				return
			}
			fmt.Fprint(w, `{"objectClassName":"ip network","handle":"NET-FRESH-BATCH","name":"FRESH-BATCH","startAddress":"198.51.100.0","endAddress":"198.51.100.255","cidr0_cidrs":[{"v4prefix":"198.51.100.0","length":24}]}`)
		default:
			if hits.Add(1) == 1 {
				close(preStarted)
				select {
				case <-preRelease:
				case <-r.Context().Done():
					return
				}
				fmt.Fprint(w, `{"objectClassName":"ip network","handle":"NET-STALE","name":"STALE-NET","startAddress":"192.0.2.0","endAddress":"192.0.2.255","cidr0_cidrs":[{"v4prefix":"192.0.2.0","length":24}]}`)
				return
			}
			fmt.Fprint(w, `{"objectClassName":"ip network","handle":"NET-FRESH","name":"FRESH-NET","startAddress":"192.0.2.0","endAddress":"192.0.2.255","cidr0_cidrs":[{"v4prefix":"192.0.2.0","length":24}]}`)
		}
	}))
	defer server.Close()

	client := NewClient(ClientOptions{
		Timeout:        2 * time.Second,
		CacheDirectory: t.TempDir(),
		NetworkPolicy:  NetworkPolicy{AllowPrivate: true, AllowInsecureHTTP: true},
	})
	defer client.Close()

	bootstrapJSON := fmt.Sprintf(`{"version":"1.0","publication":"2026-01-01T00:00:00Z","services":[[["192.0.2.0/24","198.51.100.0/24"],[%q]]]}`, server.URL+"/")
	client.cache.httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return bootstrapResponse(http.StatusOK, bootstrapJSON, http.Header{"Cache-Control": {"max-age=3600"}}), nil
	})}
	client.cache.write(bootstrapIPv4, bootstrapCacheEntry{Payload: []byte(bootstrapJSON), Expires: time.Now().Add(time.Hour)})

	type outcome struct {
		result LookupResult
		err    error
	}
	preCh := make(chan outcome, 1)
	go func() {
		res, err := client.Lookup(t.Context(), "192.0.2.1", LookupOptions{Protocol: ProtocolAuto})
		preCh <- outcome{result: res, err: err}
	}()

	select {
	case <-preStarted:
	case <-time.After(time.Second):
		t.Fatal("pre-refresh IP lookup did not reach server")
	}

	refreshed, err := client.Lookup(t.Context(), "192.0.2.1", LookupOptions{Protocol: ProtocolAuto, RefreshBootstrap: true})
	if err != nil || refreshed.Object.Name != "FRESH-NET" {
		close(preRelease)
		t.Fatalf("refresh lookup = (%+v, %v), want FRESH-NET", refreshed, err)
	}

	// Post-refresh lookup while pre-refresh is still in-flight must see FRESH-NET
	// and never join the stale pre-refresh flight.
	duringStale, err := client.Lookup(t.Context(), "192.0.2.1", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || duringStale.Object.Name != "FRESH-NET" || hits.Load() != 2 {
		close(preRelease)
		t.Fatalf("post-refresh cached lookup = (%+v, %v), hits=%d", duringStale, err, hits.Load())
	}

	close(preRelease)
	select {
	case pre := <-preCh:
		if pre.err != nil || pre.result.Object.Name != "STALE-NET" {
			t.Fatalf("pre-refresh lookup = (%+v, %v)", pre.result, pre.err)
		}
	case <-time.After(time.Second):
		t.Fatal("pre-refresh lookup did not complete")
	}

	// Late-completing pre-refresh flight must not overwrite the refreshed entry.
	afterStale, err := client.Lookup(t.Context(), "192.0.2.1", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || afterStale.Object.Name != "FRESH-NET" || hits.Load() != 2 {
		t.Fatalf("post-stale cached lookup = (%+v, %v), hits=%d", afterStale, err, hits.Load())
	}

	// Batch clear() while a flight is active must prevent post-clear workers
	// from joining the pre-clear flight and prevent stale overwrite.
	batchPreCh := make(chan outcome, 1)
	go func() {
		res, err := client.Lookup(t.Context(), "198.51.100.1", LookupOptions{Protocol: ProtocolAuto})
		batchPreCh <- outcome{result: res, err: err}
	}()
	select {
	case <-batchPreStarted:
	case <-time.After(time.Second):
		t.Fatal("pre-clear batch IP lookup did not reach server")
	}

	client.ipCache.clear()
	postClear, err := client.Lookup(t.Context(), "198.51.100.1", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || postClear.Object.Name != "FRESH-BATCH" {
		close(batchPreRelease)
		t.Fatalf("post-clear lookup = (%+v, %v), want FRESH-BATCH", postClear, err)
	}
	close(batchPreRelease)
	select {
	case <-batchPreCh:
	case <-time.After(time.Second):
		t.Fatal("pre-clear batch IP lookup did not complete")
	}
	afterBatchStale, err := client.Lookup(t.Context(), "198.51.100.1", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || afterBatchStale.Object.Name != "FRESH-BATCH" || batchHits.Load() != 2 {
		t.Fatalf("post-clear cached lookup = (%+v, %v), batchHits=%d", afterBatchStale, err, batchHits.Load())
	}
}

func TestIPRDAPCacheScopesCoveringCIDRByAuthority(t *testing.T) {
	var hitsA atomic.Int32
	serverA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hitsA.Add(1)
		// Deliberately returns an over-broad /24 that covers serverB's /25.
		fmt.Fprint(w, `{"objectClassName":"ip network","handle":"NET-AUTH-A","name":"AUTH-A-NET","startAddress":"192.0.2.0","endAddress":"192.0.2.255","cidr0_cidrs":[{"v4prefix":"192.0.2.0","length":24}]}`)
	}))
	defer serverA.Close()

	var hitsB atomic.Int32
	serverB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hitsB.Add(1)
		fmt.Fprint(w, `{"objectClassName":"ip network","handle":"NET-AUTH-B","name":"AUTH-B-NET","startAddress":"192.0.2.128","endAddress":"192.0.2.255","cidr0_cidrs":[{"v4prefix":"192.0.2.128","length":25}]}`)
	}))
	defer serverB.Close()

	client := NewClient(ClientOptions{
		Timeout:        2 * time.Second,
		CacheDirectory: t.TempDir(),
		NetworkPolicy:  NetworkPolicy{AllowPrivate: true, AllowInsecureHTTP: true},
	})
	defer client.Close()

	bootstrapJSON := fmt.Sprintf(
		`{"version":"1.0","publication":"2026-01-01T00:00:00Z","services":[[["192.0.2.0/24"],[%q]],[["192.0.2.128/25"],[%q]]]}`,
		serverA.URL+"/",
		serverB.URL+"/",
	)
	client.cache.write(bootstrapIPv4, bootstrapCacheEntry{Payload: []byte(bootstrapJSON), Expires: time.Now().Add(time.Hour)})

	resA1, err := client.Lookup(t.Context(), "192.0.2.1", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || resA1.Object.Name != "AUTH-A-NET" || hitsA.Load() != 1 {
		t.Fatalf("authority A first lookup = (%+v, %v), hitsA=%d", resA1, err, hitsA.Load())
	}
	resA2, err := client.Lookup(t.Context(), "192.0.2.2", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || resA2.Object.Name != "AUTH-A-NET" || hitsA.Load() != 1 {
		t.Fatalf("authority A cached sibling = (%+v, %v), hitsA=%d", resA2, err, hitsA.Load())
	}

	// 192.0.2.200 routes to authority B and must not be hijacked by authority A's
	// over-broad 192.0.2.0/24 cache entry.
	resB1, err := client.Lookup(t.Context(), "192.0.2.200", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || resB1.Object.Name != "AUTH-B-NET" || hitsB.Load() != 1 {
		t.Fatalf("authority B first lookup = (%+v, %v), hitsB=%d", resB1, err, hitsB.Load())
	}
	resB2, err := client.Lookup(t.Context(), "192.0.2.201", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || resB2.Object.Name != "AUTH-B-NET" || hitsB.Load() != 1 {
		t.Fatalf("authority B cached sibling = (%+v, %v), hitsB=%d", resB2, err, hitsB.Load())
	}
}

func TestRDAPRetryAfterPreservesCooldownWindowAndAttachRouteErrorIsImmutable(t *testing.T) {
	// Verify authorityPacer preserves server-supplied Retry-After beyond
	// maxRDAPRetryDelay while still enforcing the safety ceiling.
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	pacer := newAuthorityPacer()
	pacer.now = func() time.Time { return now }
	pacer.recordCooldown("rdap.cooldown.test", 30*time.Second)
	pacer.mu.Lock()
	gotUntil := pacer.cooldowns["rdap.cooldown.test"]
	pacer.mu.Unlock()
	if gotDelay := gotUntil.Sub(now); gotDelay != 30*time.Second {
		t.Fatalf("recorded cooldown = %s, want 30s", gotDelay)
	}
	pacer.recordCooldown("rdap.huge.test", 30*time.Minute)
	pacer.mu.Lock()
	gotHuge := pacer.cooldowns["rdap.huge.test"]
	pacer.mu.Unlock()
	if gotDelay := gotHuge.Sub(now); gotDelay != maxAuthorityCooldown {
		t.Fatalf("capped cooldown = %s, want %s", gotDelay, maxAuthorityCooldown)
	}

	// Verify attachRouteError returns a copy without mutating the original pointer.
	route := RouteDecision{
		Protocol:        ProtocolRDAP,
		Endpoint:        "https://rdap.example/",
		Alternates:      []string{"https://rdap-alt.example/"},
		DiscoverySource: "command line",
	}
	original := lookupError(ErrorRateLimited, "rate limited", nil)
	original.Authority = "rdap.example"
	original.RetryAfter = 30 * time.Second

	attached := attachRouteError(original, route)
	if original.Route != nil {
		t.Fatalf("attachRouteError mutated original *LookupError in place: %+v", original)
	}
	var typed *LookupError
	if !errors.As(attached, &typed) || typed == original || typed.Route == nil || typed.Route.Endpoint != route.Endpoint || typed.RetryAfter != 30*time.Second {
		t.Fatalf("attached LookupError = %+v, want immutable copy with route", attached)
	}

	wrapped := fmt.Errorf("outer context: %w", original)
	wrappedAttached := attachRouteError(wrapped, route)
	if original.Route != nil {
		t.Fatalf("attachRouteError mutated wrapped *LookupError in place: %+v", original)
	}
	if !errors.As(wrappedAttached, &typed) || typed == original || typed.Route == nil || typed.Route.Endpoint != route.Endpoint || !errors.Is(wrappedAttached, original) {
		t.Fatalf("wrapped attached LookupError = %+v, want immutable copy preserving cause", wrappedAttached)
	}

	// Integration test: a 429 with Retry-After: 30 records the full cooldown
	// window so a subsequent lookup with a short timeout exits cleanly on
	// context timeout without hitting the server a second time.
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()

	parsedURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}

	client := NewClient(ClientOptions{
		Timeout:        2 * time.Second,
		CacheDirectory: t.TempDir(),
		NetworkPolicy:  NetworkPolicy{AllowPrivate: true, AllowInsecureHTTP: true},
	})
	defer client.Close()

	firstStart := time.Now()
	_, err = client.Lookup(t.Context(), "first.example", LookupOptions{
		Protocol: ProtocolRDAP,
		Server:   server.URL,
		Fallback: FallbackNone,
	})
	if !errors.As(err, &typed) || typed.Kind != ErrorRateLimited || typed.RetryAfter != 30*time.Second || typed.Authority != parsedURL.Host || typed.Route == nil {
		t.Fatalf("first 429 lookup = %+v, want rate_limited with RetryAfter=30s and route", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("first lookup hits = %d, want 1", got)
	}
	if elapsed := time.Since(firstStart); elapsed > 2*time.Second {
		t.Fatalf("first lookup with Retry-After: 30 blocked for %s", elapsed)
	}

	shortCtx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	secondStart := time.Now()
	_, err = client.Lookup(shortCtx, "second.example", LookupOptions{
		Protocol: ProtocolRDAP,
		Server:   server.URL,
		Fallback: FallbackNone,
	})
	if !errors.As(err, &typed) || (typed.Kind != ErrorTimeout && typed.Kind != ErrorRateLimited) || typed.Route == nil {
		t.Fatalf("cooldown lookup = %+v, want timeout or rate_limited with route", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("subsequent lookup during 30s cooldown hit server %d times, want 1 total", got)
	}
	if elapsed := time.Since(secondStart); elapsed > 500*time.Millisecond {
		t.Fatalf("cooldown lookup with short timeout took %s", elapsed)
	}
}

func TestIPRDAPCacheDoesNotFallThroughToShorterPrefixWhenMoreSpecificIneligible(t *testing.T) {
	rwhoisListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rwhoisListener.Close()
	go func() {
		for {
			conn, acceptErr := rwhoisListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = io.WriteString(c, "%rwhois V-1.5\r\n")
				_, _ = bufio.NewReader(c).ReadString('\n')
				_, _ = io.WriteString(c, "network:IP-Network:10.1.2.0/24\r\nnetwork:Network-Name:CHILD-24-RWHOIS\r\n%ok\r\n")
			}(conn)
		}
	}()

	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port43Addr := reserved.Addr().String()
	if err := reserved.Close(); err != nil {
		t.Fatal(err)
	}

	var parentHits atomic.Int32
	var childHits atomic.Int32
	rdapServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/ip/10.1.2.") {
			childHits.Add(1)
			fmt.Fprintf(w, `{"objectClassName":"ip network","handle":"NET-10-1-2-0-24","name":"CHILD-24-NET","startAddress":"10.1.2.0","endAddress":"10.1.2.255","cidr0_cidrs":[{"v4prefix":"10.1.2.0","length":24}],"port43":%q}`, port43Addr)
			return
		}
		parentHits.Add(1)
		fmt.Fprint(w, `{"objectClassName":"ip network","handle":"NET-10-0-0-0-8","name":"PARENT-8-NET","startAddress":"10.0.0.0","endAddress":"10.255.255.255","cidr0_cidrs":[{"v4prefix":"10.0.0.0","length":8}]}`)
	}))
	defer rdapServer.Close()

	client := NewClient(ClientOptions{
		Timeout:        2 * time.Second,
		CacheDirectory: t.TempDir(),
		NetworkPolicy:  NetworkPolicy{AllowPrivate: true, AllowInsecureHTTP: true},
	})
	defer client.Close()

	bootstrapJSON := fmt.Sprintf(`{"version":"1.0","publication":"2026-01-01T00:00:00Z","services":[[["10.0.0.0/8"],[%q]]]}`, rdapServer.URL+"/")
	client.cache.write(bootstrapIPv4, bootstrapCacheEntry{Payload: []byte(bootstrapJSON), Expires: time.Now().Add(time.Hour)})

	// Cache child /24 with port43 transiently failing (rwhoisChecked == false).
	firstChild, err := client.Lookup(t.Context(), "10.1.2.1", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || firstChild.Object.Name != "CHILD-24-NET" || childHits.Load() != 1 {
		t.Fatalf("first child lookup = (%+v, %v), childHits=%d", firstChild, err, childHits.Load())
	}

	// Cache parent /8 with no port43 (rwhoisChecked == true).
	firstParent, err := client.Lookup(t.Context(), "10.9.9.9", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || firstParent.Object.Name != "PARENT-8-NET" || parentHits.Load() != 1 {
		t.Fatalf("first parent lookup = (%+v, %v), parentHits=%d", firstParent, err, parentHits.Load())
	}

	authority := canonicalAuthorityKey(rdapServer.URL + "/")
	client.ipCache.mu.Lock()
	parentEntry := client.ipCache.byPrefix[ipPrefixCacheKey{authority: authority, prefix: netip.MustParsePrefix("10.0.0.0/8")}]
	childEntry := client.ipCache.byPrefix[ipPrefixCacheKey{authority: authority, prefix: netip.MustParsePrefix("10.1.2.0/24")}]
	client.ipCache.mu.Unlock()
	if parentEntry == nil || !parentEntry.value.rwhoisChecked {
		t.Fatalf("parent /8 cache entry = %+v, want cached with rwhoisChecked=true", parentEntry)
	}
	if childEntry == nil || childEntry.value.rwhoisChecked {
		t.Fatalf("child /24 cache entry = %+v, want cached with rwhoisChecked=false", childEntry)
	}

	// While port43 is still down, another IP in /24 must miss cache and retry
	// RDAP rather than falling through to the cached parent /8.
	secondChild, err := client.Lookup(t.Context(), "10.1.2.2", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || secondChild.Object.Name != "CHILD-24-NET" || childHits.Load() != 2 {
		t.Fatalf("retry child lookup while port43 down = (%+v, %v), childHits=%d", secondChild, err, childHits.Load())
	}

	// Bring port43 WHOIS online advertising the RWhois server.
	whoisListener, err := net.Listen("tcp", port43Addr)
	if err != nil {
		t.Fatalf("could not rebind port43 listener %s: %v", port43Addr, err)
	}
	defer whoisListener.Close()
	var whoisHits atomic.Int32
	go func() {
		for {
			conn, acceptErr := whoisListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = bufio.NewReader(c).ReadString('\n')
				whoisHits.Add(1)
				_, _ = io.WriteString(c, "NetRange: 10.1.2.0 - 10.1.2.255\r\nReferralServer: rwhois://"+rwhoisListener.Addr().String()+"\r\n")
			}(conn)
		}
	}()

	// A ProtocolAuto lookup for an IP inside /24 must miss cache (not return /8),
	// retry RDAP + port43, and enrich via RWhois.
	recovered, err := client.Lookup(t.Context(), "10.1.2.3", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || recovered.Route.Protocol != ProtocolRWHOIS || recovered.Object.Name != "CHILD-24-RWHOIS" || childHits.Load() != 3 || whoisHits.Load() != 1 {
		t.Fatalf("recovered child lookup = (%+v, %v), childHits=%d, whoisHits=%d", recovered, err, childHits.Load(), whoisHits.Load())
	}

	// An IP outside /24 but inside /8 still hits the cached parent /8 entry.
	parentCached, err := client.Lookup(t.Context(), "10.9.9.10", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || parentCached.Object.Name != "PARENT-8-NET" || parentHits.Load() != 1 {
		t.Fatalf("sibling parent lookup = (%+v, %v), parentHits=%d", parentCached, err, parentHits.Load())
	}
}

func TestIPRDAPCachePreservesChildPrefixBarrierOnRWHOISEnrichment(t *testing.T) {
	var rwhoisHits atomic.Int32
	rwhoisListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rwhoisListener.Close()
	go func() {
		for {
			conn, acceptErr := rwhoisListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = io.WriteString(c, "%rwhois V-1.5\r\n")
				_, _ = bufio.NewReader(c).ReadString('\n')
				rwhoisHits.Add(1)
				_, _ = io.WriteString(c, "network:IP-Network:10.1.2.0/24\r\nnetwork:Network-Name:CHILD-24-RWHOIS\r\n%ok\r\n")
			}(conn)
		}
	}()

	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port43Addr := reserved.Addr().String()
	if err := reserved.Close(); err != nil {
		t.Fatal(err)
	}

	var parentHits atomic.Int32
	var childHits atomic.Int32
	rdapServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/ip/10.1.2.") {
			childHits.Add(1)
			fmt.Fprintf(w, `{"objectClassName":"ip network","handle":"NET-10-1-2-0-24","name":"CHILD-24-NET","startAddress":"10.1.2.0","endAddress":"10.1.2.255","cidr0_cidrs":[{"v4prefix":"10.1.2.0","length":24}],"port43":%q}`, port43Addr)
			return
		}
		parentHits.Add(1)
		fmt.Fprint(w, `{"objectClassName":"ip network","handle":"NET-10-0-0-0-8","name":"PARENT-8-NET","startAddress":"10.0.0.0","endAddress":"10.255.255.255","cidr0_cidrs":[{"v4prefix":"10.0.0.0","length":8}]}`)
	}))
	defer rdapServer.Close()

	client := NewClient(ClientOptions{
		Timeout:        2 * time.Second,
		CacheDirectory: t.TempDir(),
		NetworkPolicy:  NetworkPolicy{AllowPrivate: true, AllowInsecureHTTP: true},
	})
	defer client.Close()

	bootstrapJSON := fmt.Sprintf(`{"version":"1.0","publication":"2026-01-01T00:00:00Z","services":[[["10.0.0.0/8"],[%q]]]}`, rdapServer.URL+"/")
	client.cache.write(bootstrapIPv4, bootstrapCacheEntry{Payload: []byte(bootstrapJSON), Expires: time.Now().Add(time.Hour)})

	// Step 1: Cache parent /8 (no port43).
	parentRes, err := client.Lookup(t.Context(), "10.9.9.9", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || parentRes.Object.Name != "PARENT-8-NET" || parentHits.Load() != 1 {
		t.Fatalf("step 1 parent lookup = (%+v, %v), parentHits=%d", parentRes, err, parentHits.Load())
	}

	// Step 2: Look up 10.1.2.1 with port43 down.
	childDown, err := client.Lookup(t.Context(), "10.1.2.1", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || childDown.Route.Protocol != ProtocolRDAP || childDown.Object.Name != "CHILD-24-NET" || childHits.Load() != 1 {
		t.Fatalf("step 2 child lookup with port43 down = (%+v, %v), childHits=%d", childDown, err, childHits.Load())
	}

	// Step 3: Restore port43 with RWhois referral and re-lookup 10.1.2.1 (RWhois-enriched).
	whoisListener, err := net.Listen("tcp", port43Addr)
	if err != nil {
		t.Fatalf("could not rebind port43 listener %s: %v", port43Addr, err)
	}
	defer whoisListener.Close()
	var whoisHits atomic.Int32
	go func() {
		for {
			conn, acceptErr := whoisListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = bufio.NewReader(c).ReadString('\n')
				whoisHits.Add(1)
				_, _ = io.WriteString(c, "NetRange: 10.1.2.0 - 10.1.2.255\r\nReferralServer: rwhois://"+rwhoisListener.Addr().String()+"\r\n")
			}(conn)
		}
	}()

	enriched, err := client.Lookup(t.Context(), "10.1.2.1", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || enriched.Route.Protocol != ProtocolRWHOIS || enriched.Object.Name != "CHILD-24-RWHOIS" || childHits.Load() != 2 || whoisHits.Load() != 1 || rwhoisHits.Load() != 1 {
		t.Fatalf("step 3 enriched lookup = (%+v, %v), childHits=%d, whoisHits=%d, rwhoisHits=%d", enriched, err, childHits.Load(), whoisHits.Load(), rwhoisHits.Load())
	}

	// Exact lookup for 10.1.2.1 still hits its cached RWhois-enriched entry, while
	// 10.1.2.0/24 remains in byPrefix as an exact-only barrier.
	authority := canonicalAuthorityKey(rdapServer.URL + "/")
	client.ipCache.mu.Lock()
	barrier := client.ipCache.byPrefix[ipPrefixCacheKey{authority: authority, prefix: netip.MustParsePrefix("10.1.2.0/24")}]
	client.ipCache.mu.Unlock()
	if barrier == nil || !barrier.exactOnly {
		t.Fatalf("child /24 barrier entry = %+v, want non-nil exactOnly=true", barrier)
	}
	exactCached, err := client.Lookup(t.Context(), "10.1.2.1", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || exactCached.Route.Protocol != ProtocolRWHOIS || exactCached.Object.Name != "CHILD-24-RWHOIS" || childHits.Load() != 2 || whoisHits.Load() != 1 || rwhoisHits.Load() != 1 {
		t.Fatalf("exact cached lookup for 10.1.2.1 = (%+v, %v), childHits=%d, whoisHits=%d, rwhoisHits=%d", exactCached, err, childHits.Load(), whoisHits.Load(), rwhoisHits.Load())
	}

	// Step 4: Sibling lookup for 10.1.2.2 with ProtocolAuto must hit the /24
	// barrier, miss cache, and contact RDAP/RWhois instead of returning the /8.
	sibling, err := client.Lookup(t.Context(), "10.1.2.2", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || sibling.Route.Protocol != ProtocolRWHOIS || sibling.Object.Name != "CHILD-24-RWHOIS" || childHits.Load() != 3 || whoisHits.Load() != 2 || rwhoisHits.Load() != 2 {
		t.Fatalf("step 4 sibling lookup = (%+v, %v), childHits=%d, whoisHits=%d, rwhoisHits=%d", sibling, err, childHits.Load(), whoisHits.Load(), rwhoisHits.Load())
	}

	// An IP outside /24 still hits the cached parent /8 entry.
	parentAgain, err := client.Lookup(t.Context(), "10.9.9.10", LookupOptions{Protocol: ProtocolAuto})
	if err != nil || parentAgain.Object.Name != "PARENT-8-NET" || parentHits.Load() != 1 {
		t.Fatalf("parent sibling lookup = (%+v, %v), parentHits=%d", parentAgain, err, parentHits.Load())
	}
}

func TestRWHOISNegativeCacheGenerationFencingAndDeleteOnFound(t *testing.T) {
	rwhoisListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rwhoisListener.Close()
	go func() {
		for {
			conn, acceptErr := rwhoisListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = io.WriteString(c, "%rwhois V-1.5\r\n")
				_, _ = bufio.NewReader(c).ReadString('\n')
				_, _ = io.WriteString(c, "network:IP-Network:192.0.2.0/24\r\nnetwork:Network-Name:FENCED-RWHOIS\r\n%ok\r\n")
			}(conn)
		}
	}()

	var probeCount atomic.Int32
	preStarted := make(chan struct{})
	preRelease := make(chan struct{})
	foundStarted := make(chan struct{})
	foundRelease := make(chan struct{})

	whoisListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer whoisListener.Close()
	go func() {
		for {
			conn, acceptErr := whoisListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = bufio.NewReader(c).ReadString('\n')
				switch probeCount.Add(1) {
				case 1:
					close(preStarted)
					<-preRelease
					_, _ = io.WriteString(c, "NetRange: 192.0.2.0 - 192.0.2.255\r\nNetName: STALE-NO-RWHOIS\r\n")
				case 2:
					_, _ = io.WriteString(c, "NetRange: 192.0.2.0 - 192.0.2.255\r\nReferralServer: rwhois://"+rwhoisListener.Addr().String()+"\r\n")
				default:
					close(foundStarted)
					<-foundRelease
					_, _ = io.WriteString(c, "NetRange: 192.0.2.0 - 192.0.2.255\r\nReferralServer: rwhois://"+rwhoisListener.Addr().String()+"\r\n")
				}
			}(conn)
		}
	}()

	client := NewClient(ClientOptions{
		Timeout:        2 * time.Second,
		CacheDirectory: t.TempDir(),
		NetworkPolicy:  NetworkPolicy{AllowPrivate: true},
	})
	defer client.Close()

	port43 := whoisListener.Addr().String()
	target := Target{Kind: KindIP, Canonical: "192.0.2.1"}
	rdapObj := Object{Kind: KindIP, Handle: "NET-FENCE-1", CIDR: []string{"192.0.2.0/24"}}
	sources := []Source{{Protocol: ProtocolRDAP, Endpoint: "https://rdap.example/ip/192.0.2.1", Port43: port43}}
	route := RouteDecision{Protocol: ProtocolRDAP, Endpoint: "https://rdap.example/"}
	negKey := rwhoisNegativeKey(port43, rdapObj, target)

	// Start a pre-RefreshBootstrap probe that will eventually return a
	// definitive no-referral response.
	preDone := make(chan bool, 1)
	go func() {
		_, _, _, checked := client.enrichRDAPWithRWHOISOptions(t.Context(), target, rdapObj, sources, route, false)
		preDone <- checked
	}()

	select {
	case <-preStarted:
	case <-time.After(time.Second):
		t.Fatal("pre-refresh RWhois probe did not start")
	}

	// RefreshBootstrap deletes the key, advances generation, and succeeds via RWhois.
	refreshedObj, _, refreshedRoute, refreshedChecked := client.enrichRDAPWithRWHOISOptions(t.Context(), target, rdapObj, sources, route, true)
	if !refreshedChecked || refreshedRoute.Protocol != ProtocolRWHOIS || refreshedObj.Name != "FENCED-RWHOIS" {
		close(preRelease)
		t.Fatalf("refresh enrichment = (%+v, %+v, checked=%v), want RWhois FENCED-RWHOIS", refreshedObj, refreshedRoute, refreshedChecked)
	}

	// Unblock the stale pre-refresh probe; its older generation must not
	// repopulate the negative cache.
	close(preRelease)
	select {
	case checked := <-preDone:
		if !checked {
			t.Fatal("pre-refresh definitive no-referral probe should report checked=true")
		}
	case <-time.After(time.Second):
		t.Fatal("pre-refresh RWhois probe did not finish")
	}
	if client.rwhoisNegative.has(negKey) {
		t.Fatal("stale pre-RefreshBootstrap probe repopulated rwhoisNegative cache")
	}

	// clear() advances generation and blocks stale addIfGeneration calls.
	staleGen, cached := client.rwhoisNegative.check("whois.clear.test|handle:NET-CLEAR")
	if cached {
		t.Fatal("unexpected hit before clear")
	}
	client.rwhoisNegative.clear()
	client.rwhoisNegative.addIfGeneration(staleGen, "whois.clear.test|handle:NET-CLEAR")
	if client.rwhoisNegative.has("whois.clear.test|handle:NET-CLEAR") {
		t.Fatal("pre-clear generation repopulated rwhoisNegative cache")
	}

	// When a probe finds an RWhois referral, any negative entry for that key is deleted.
	foundDone := make(chan RouteDecision, 1)
	go func() {
		_, _, effectiveRoute, _ := client.enrichRDAPWithRWHOISOptions(t.Context(), target, rdapObj, sources, route, false)
		foundDone <- effectiveRoute
	}()

	select {
	case <-foundStarted:
	case <-time.After(time.Second):
		t.Fatal("referral-found RWhois probe did not start")
	}
	currentGen, _ := client.rwhoisNegative.check(negKey)
	client.rwhoisNegative.addIfGeneration(currentGen, negKey)
	if !client.rwhoisNegative.has(negKey) {
		close(foundRelease)
		t.Fatal("expected negKey to be populated before referral completes")
	}

	close(foundRelease)
	select {
	case effectiveRoute := <-foundDone:
		if effectiveRoute.Protocol != ProtocolRWHOIS {
			t.Fatalf("referral-found probe route = %+v, want ProtocolRWHOIS", effectiveRoute)
		}
	case <-time.After(time.Second):
		t.Fatal("referral-found RWhois probe did not finish")
	}
	if client.rwhoisNegative.has(negKey) {
		t.Fatal("finding an RWhois referral did not delete the negative cache key")
	}
}

func TestIPRDAPCacheCoalescedWaitersReceiveDistinctLookupErrorCopies(t *testing.T) {
	var hits atomic.Int32
	var startedOnce sync.Once
	started := make(chan struct{})
	release := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		startedOnce.Do(func() { close(started) })
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	client := NewClient(ClientOptions{
		Timeout:        2 * time.Second,
		CacheDirectory: t.TempDir(),
		NetworkPolicy:  NetworkPolicy{AllowPrivate: true, AllowInsecureHTTP: true},
	})
	defer client.Close()

	bootstrapJSON := fmt.Sprintf(`{"version":"1.0","publication":"2026-01-01T00:00:00Z","services":[[["198.51.100.0/24"],[%q]]]}`, server.URL+"/")
	client.cache.write(bootstrapIPv4, bootstrapCacheEntry{Payload: []byte(bootstrapJSON), Expires: time.Now().Add(time.Hour)})

	opts := LookupOptions{Protocol: ProtocolAuto, Fallback: FallbackNone}
	coalesceKey := string(opts.Protocol) + "|" + string(opts.Fallback) + "|198.51.100.1"

	errCh1 := make(chan error, 1)
	go func() {
		_, err := client.Lookup(t.Context(), "198.51.100.1", opts)
		errCh1 <- err
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first coalesced IP lookup did not reach RDAP server")
	}

	errCh2 := make(chan error, 1)
	go func() {
		_, err := client.Lookup(t.Context(), "198.51.100.1", opts)
		errCh2 <- err
	}()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		client.ipCache.mu.Lock()
		flight := client.ipCache.inflight[coalesceKey]
		waiters := 0
		if flight != nil {
			waiters = flight.waiters
		}
		client.ipCache.mu.Unlock()
		if waiters == 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}

	close(release)

	var err1, err2 error
	select {
	case err1 = <-errCh1:
	case <-time.After(time.Second):
		t.Fatal("first waiter did not finish")
	}
	select {
	case err2 = <-errCh2:
	case <-time.After(time.Second):
		t.Fatal("second waiter did not finish")
	}

	if got := hits.Load(); got != 1 {
		t.Fatalf("coalesced server hits = %d, want 1", got)
	}
	var typed1, typed2 *LookupError
	if !errors.As(err1, &typed1) || !errors.As(err2, &typed2) {
		t.Fatalf("waiter errors = (%v, %v), want *LookupError", err1, err2)
	}
	if typed1.Kind != ErrorNotFound || typed2.Kind != ErrorNotFound {
		t.Fatalf("waiter error kinds = (%s, %s), want not_found", typed1.Kind, typed2.Kind)
	}
	if typed1 == typed2 {
		t.Fatal("coalesced waiters aliased the same *LookupError pointer")
	}
	if typed1.Route == nil || typed2.Route == nil || typed1.Route == typed2.Route {
		t.Fatalf("coalesced waiters aliased RouteDecision pointer: (%p, %p)", typed1.Route, typed2.Route)
	}

	typed1.Message = "mutated by waiter 1"
	typed1.Route.Endpoint = "https://mutated.example/"
	if typed2.Message == "mutated by waiter 1" || typed2.Route.Endpoint != server.URL+"/" {
		t.Fatalf("mutating waiter 1 LookupError affected waiter 2: %+v, route=%+v", typed2, typed2.Route)
	}
}

func TestRDAPRegistrationDetails(t *testing.T) {
	const body = `{
 "objectClassName":"domain","ldhName":"example.test",
 "events":[{"eventAction":"registration","eventDate":"2020-06-01T02:30:00.123456789+02:00"}],
 "entities":[{"roles":["registrar"],"publicIds":[{"type":"IANA Registrar ID","identifier":"42"}],
 "vcardArray":["vcard",[["fn",{},"text","Example"],["adr",{},"text",["","","1 Main St","Town","","123","US"]]]],
 "entities":[{"roles":["abuse"],"vcardArray":["vcard",[["email",{},"text","abuse@example.test"],["tel",{},"uri","tel:+123"]]]}]}],
 "redacted":[{"name":{"type":"Registrant Name"},"reason":{"description":"privacy"},"prePath":"$.a","postPath":"$.b","method":"replacementValue"}],
 "secureDNS":{"delegationSigned":true,"zoneSigned":false,"maxSigLife":600,
 "dsData":[{"keyTag":123,"algorithm":8,"digestType":2,"digest":"FACE"}],
 "keyData":[{"flags":257,"protocol":3,"algorithm":8,"publicKey":"AAA="}]},
 "links":[{"rel":"rdap-up","href":"https://rir.test/a"},{"rel":"up","href":"http://rir.test/b"},{"rel":"rdap-top","href":"https://rir.test/top"},
 {"rel":"up","href":"file:///tmp"},{"rel":"up","href":"https://user@rir.test/"},{"rel":"up","href":"https:///missing-host"},{"rel":"self","href":"https://rir.test/"}]}`
	var record rdapRecord
	if err := json.Unmarshal([]byte(body), &record); err != nil {
		t.Fatal(err)
	}
	obj := normalizeRDAP(KindDomain, record)
	if obj.Registrar != "Example" || obj.RegistrarIANAID != "42" || len(obj.Entities) != 1 {
		t.Fatalf("registrar: %#v", obj)
	}
	reg := obj.Entities[0]
	if len(reg.PublicIDs) != 1 || reg.PublicIDs[0].Identifier != "42" || !slices.Equal(reg.Address, []string{"1 Main St", "Town", "123", "US"}) || len(reg.Entities) != 1 {
		t.Fatalf("registrar contacts: %#v", reg)
	}
	if abuse := reg.Entities[0]; !hasRole(abuse.Roles, "abuse") || abuse.Email != "abuse@example.test" || abuse.Phone != "tel:+123" {
		t.Fatalf("abuse: %#v", abuse)
	}
	if !slices.Equal(obj.Redactions, []Redaction{{Name: "Registrant Name", Reason: "privacy", PrePath: "$.a", PostPath: "$.b", Method: "replacementValue"}}) {
		t.Fatalf("redactions: %#v", obj.Redactions)
	}
	dns := obj.SecureDNS
	if obj.DNSSEC != "signed" || dns == nil || !slices.Equal(dns.DSData, []DSRecord{{KeyTag: 123, Algorithm: 8, DigestType: 2, Digest: "FACE"}}) || !slices.Equal(dns.KeyData, []DNSKeyData{{Flags: 257, Protocol: 3, Algorithm: 8, PublicKey: "AAA="}}) {
		t.Fatalf("DNSSEC: %#v", dns)
	}
	if !slices.Equal(obj.ParentLinks, []string{"https://rir.test/a", "http://rir.test/b", "https://rir.test/top"}) {
		t.Fatalf("links: %v", obj.ParentLinks)
	}
	if len(obj.Events) != 1 || obj.Events[0].Source != "rdap" || obj.Events[0].ParsedAt == nil || obj.Events[0].ParsedAt.Format(time.RFC3339Nano) != "2020-06-01T00:30:00.123456789Z" {
		t.Fatalf("events: %#v", obj.Events)
	}
	cloned := cloneObject(obj)
	cloned.Entities[0].Entities[0].Roles[0] = "changed"
	cloned.SecureDNS.DSData[0].Digest = "changed"
	*cloned.Events[0].ParsedAt = time.Time{}
	if reg.Entities[0].Roles[0] != "abuse" || dns.DSData[0].Digest != "FACE" || obj.Events[0].ParsedAt.IsZero() {
		t.Fatal("shared cache data")
	}
}

func TestRDAPEntityAndParentBounds(t *testing.T) {
	var record rdapRecord
	for i := 0; i < 32; i++ {
		record.Entities = []rdapEntity{{Entities: record.Entities}}
		record.Links = append(record.Links, rdapLink{Rel: "up", Href: fmt.Sprintf("https://rir.test/%d", i)})
	}
	obj := normalizeRDAP(KindIP, record)
	depth := 0
	for entities := obj.Entities; len(entities) > 0; entities = entities[0].Entities {
		depth++
	}
	if depth != 4 || len(obj.ParentLinks) != maxParentLinks {
		t.Fatalf("depth %d, links %d", depth, len(obj.ParentLinks))
	}
}

func TestEntityRDAPLookup(t *testing.T) {
	var calls atomic.Int32
	client := NewClient(ClientOptions{CacheDirectory: t.TempDir(), NetworkPolicy: NetworkPolicy{AllowPrivate: true}})
	defer client.Close()
	client.cache.httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return bootstrapResponse(200, `{"version":"1","services":[[[],["ARIN"],["https://192.0.2.1/"]]]}`, http.Header{}), nil
	})}
	client.autoTransport.RegisterProtocol("https", roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if r.URL.Path != "/entity/ABC-ARIN" {
			t.Errorf("resource %s", r.URL.Path)
		}
		return bootstrapResponse(200, `{"objectClassName":"entity","handle":"abc-arin","vcardArray":["vcard",[["fn",{},"text","Example Org"]]],"links":[{"rel":"up","href":"https://192.0.2.1/entity/OTHER-ARIN"}]}`, http.Header{}), nil
	}))
	result, err := client.Lookup(t.Context(), "abc-arin", LookupOptions{})
	if err != nil || calls.Load() != 1 || result.Object.Kind != KindEntity || result.Object.Name != "Example Org" || len(result.Object.Entities) != 1 {
		t.Fatalf("lookup: %#v %v", result, err)
	}
	for _, wrong := range []rdapRecord{{ObjectClassName: "domain", Handle: "ABC-ARIN"}, {ObjectClassName: "entity", Handle: "OTHER-ARIN"}} {
		if matchesRDAPTarget(result.Query, wrong) {
			t.Errorf("accepted unrelated object %#v", wrong)
		}
	}
}

func TestRDAPAddressLabelFallback(t *testing.T) {
	var entity rdapEntity
	const body = `{"vcardArray":["vcard",[
		["adr",{"label":"1 Main St\r\n Town \n\nUS"},"text",["","","","","","",""]],
		["adr",{"label":"duplicate"},"text",["","","2 Main St","","","",""]]
	]]}`
	if err := json.Unmarshal([]byte(body), &entity); err != nil {
		t.Fatal(err)
	}
	if got := normalizeEntity(entity).Address; !slices.Equal(got, []string{"1 Main St", "Town", "US", "2 Main St"}) {
		t.Fatalf("addresses: %q", got)
	}
}

func TestRDAPMergeRedactionsAndSecureDNS(t *testing.T) {
	base := Object{
		Redactions: []Redaction{{Name: "Contact", PrePath: "$.a"}},
		SecureDNS:  &RDAPSecureDNS{ZoneSigned: new(false), DSData: []DSRecord{{Digest: "a"}}, KeyData: []DNSKeyData{{PublicKey: "A"}}},
	}
	supplement := Object{
		Redactions: []Redaction{{Name: "Contact", PrePath: "$.a"}, {Name: "Contact", PrePath: "$.b"}},
		SecureDNS: &RDAPSecureDNS{ZoneSigned: new(true), DelegationSigned: new(true),
			DSData: []DSRecord{{Digest: "a"}, {KeyTag: 2, Digest: "b"}}, KeyData: []DNSKeyData{{PublicKey: "B"}, {PublicKey: "A"}}},
	}
	got := mergeObjects(base, supplement)
	if !slices.Equal(got.Redactions, supplement.Redactions) || !slices.Equal(got.SecureDNS.DSData, supplement.SecureDNS.DSData) ||
		!slices.Equal(got.SecureDNS.KeyData, []DNSKeyData{{PublicKey: "A"}, {PublicKey: "B"}}) ||
		*got.SecureDNS.ZoneSigned || got.SecureDNS.DelegationSigned == nil || !*got.SecureDNS.DelegationSigned {
		t.Fatalf("merge: %#v %#v", got.Redactions, got.SecureDNS)
	}
	data, err := json.Marshal(got.SecureDNS)
	if err != nil || !strings.Contains(string(data), `"key_tag":0`) {
		t.Fatalf("missing zero key tag: %s, %v", data, err)
	}
}

func TestEntityRejectsWHOISProtocols(t *testing.T) {
	client := NewClient(ClientOptions{CacheDirectory: t.TempDir()})
	defer client.Close()
	for _, protocol := range []Protocol{ProtocolWHOIS, ProtocolRWHOIS} {
		for _, server := range []string{"", "registry.example.test"} {
			_, err := client.Route(t.Context(), "ABC-ARIN", LookupOptions{Protocol: protocol, Server: server})
			var typed *LookupError
			if !errors.As(err, &typed) || typed.Kind != ErrorInvalidInput || !strings.Contains(typed.Message, "require RDAP") {
				t.Errorf("entity route with %s %q: %v", protocol, server, err)
			}
		}
	}
}
