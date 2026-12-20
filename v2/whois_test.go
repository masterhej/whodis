package whodis

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestWHOISAdapterRejectsOversizedResponse(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		buffer := make([]byte, 256)
		_, _ = connection.Read(buffer)
		_, _ = connection.Write(bytes.Repeat([]byte{'x'}, maximumWHOISData+1))
	}()

	adapter := whoisAdapter{client: &Client{timeout: 5 * time.Second}}
	_, err = adapter.query(context.Background(), listener.Addr().String(), "example.test", false)
	if err == nil {
		t.Fatal("oversized WHOIS response was accepted")
	}
	var lookupErr *LookupError
	if !errors.As(err, &lookupErr) || lookupErr.Kind != ErrorProtocol || !strings.Contains(err.Error(), "8 MiB") {
		t.Fatalf("oversized response error = %v", err)
	}
	<-serverDone
}

func TestWHOISReferralFollowsVerisignRegistrarWHOISServer(t *testing.T) {
	thinDoc := parseWHOIS("   Domain Name: EXAMPLE.COM\r\n   Registrar WHOIS Server: whois.registrar.example\r\n   Registrar: Example Registrar\r\n")
	if got := whoisReferral(thinDoc); got != "whois.registrar.example" {
		t.Fatalf("whoisReferral() = %q, want whois.registrar.example", got)
	}

	registrarListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer registrarListener.Close()
	registrarDone := make(chan struct{})
	go func() {
		defer close(registrarDone)
		conn, acceptErr := registrarListener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 256)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("Domain Name: EXAMPLE.COM\r\nRegistrar: Example Registrar, Inc.\r\nName Server: NS1.EXAMPLE.COM\r\n"))
	}()

	registryListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer registryListener.Close()
	registryDone := make(chan struct{})
	go func() {
		defer close(registryDone)
		conn, acceptErr := registryListener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 256)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("Domain Name: EXAMPLE.COM\r\nRegistrar WHOIS Server: " + registrarListener.Addr().String() + "\r\n"))
	}()

	adapter := whoisAdapter{client: &Client{timeout: 5 * time.Second, networkPolicy: NetworkPolicy{AllowPrivate: true}}}
	object, sources, err := adapter.Lookup(
		context.Background(),
		Target{Kind: KindDomain, Canonical: "example.com"},
		RouteDecision{Protocol: ProtocolWHOIS, Endpoint: registryListener.Addr().String(), DiscoverySource: "command line"},
	)
	if err != nil {
		t.Fatalf("Lookup() error = %v", err)
	}
	if len(sources) != 2 || sources[1].Endpoint != registrarListener.Addr().String() {
		t.Fatalf("sources = %#v, want referral hop to registrar", sources)
	}
	if object.Registrar != "Example Registrar, Inc." || len(object.Nameservers) != 1 || object.Nameservers[0] != "NS1.EXAMPLE.COM" {
		t.Fatalf("object = %#v", object)
	}
	<-registryDone
	<-registrarDone
}

func TestParseWHOISRejectsLineExceedingTokenLimit(t *testing.T) {
	oversized := "Domain Name: EXAMPLE.TEST\nRemarks: " + strings.Repeat("a", maximumWHOISLine) + "\n"
	doc := parseWHOIS(oversized)
	var lookupErr *LookupError
	if !errors.As(doc.Err, &lookupErr) || lookupErr.Kind != ErrorProtocol {
		t.Fatalf("parseWHOIS oversized line err = %v, want protocol error", doc.Err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 256)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte(oversized))
	}()

	adapter := whoisAdapter{client: &Client{timeout: 5 * time.Second}}
	_, _, err = adapter.Lookup(
		context.Background(),
		Target{Kind: KindDomain, Canonical: "example.test"},
		RouteDecision{Protocol: ProtocolWHOIS, Endpoint: listener.Addr().String(), DiscoverySource: "command line"},
	)
	if !errors.As(err, &lookupErr) || lookupErr.Kind != ErrorProtocol {
		t.Fatalf("Lookup() oversized line err = %v, want protocol error", err)
	}
	<-serverDone
}

func TestWHOISNotFoundDistinguishesGenuineMissesFromDisclaimers(t *testing.T) {
	notFoundCases := []string{
		"No match for \"NONEXISTENT.COM\".\r\n",
		"    No match for \"nonexistent.co.uk\".\n",
		"Domain not found.\n",
		"No entries found for the selected source(s).\n",
		"No data found\n",
		"Not found in database\n",
		"Status: AVAILABLE\n",
		"Domain: nonexistent.eu\nStatus: AVAILABLE\n",
		"% This is the RIPE Database query service.\n%ERROR:101: no entries found\n",
	}
	for _, raw := range notFoundCases {
		if !whoisNotFound(raw) {
			t.Errorf("whoisNotFound(%q) = false, want true", raw)
		}
	}

	foundOrDisclaimerCases := []string{
		"% Copyright registry\n% If no entries found, contact support.\n# Domain not found means available.\n; No match for disclaimer.\n",
		"NOTICE: If no data found in this mirror, please retry later.\nTERMS OF USE: \"domain not found\" may indicate rate limiting.\n",
		"Domain Name: EXAMPLE.COM\nNOTICE: No match for unregistered domains.\nNo data found\n",
		"NetRange: 192.0.2.0 - 192.0.2.255\nNo entries found in secondary mirror.\n",
		"aut-num: AS15169\nNo data found\n",
		"Registrar: Example Registrar\nDomain not found.\n",
		"Creation Date: 2020-01-01T00:00:00Z\nNot found in database\n",
	}
	for _, raw := range foundOrDisclaimerCases {
		if whoisNotFound(raw) {
			t.Errorf("whoisNotFound(%q) = true, want false", raw)
		}
	}
}

func TestDiscoverWHOISCachesReferralsAndHonorsRefreshAndTTL(t *testing.T) {
	var queries atomic.Int32
	var referral atomic.Value
	referral.Store("whois.example.test")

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
				line, readErr := bufio.NewReader(c).ReadString('\n')
				if readErr != nil {
					return
				}
				queries.Add(1)
				query := strings.TrimSpace(line)
				if strings.EqualFold(query, "other") {
					_, _ = c.Write([]byte("refer: whois.other.test\r\n"))
					return
				}
				_, _ = c.Write([]byte("refer: " + referral.Load().(string) + "\r\n"))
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
	client.ianaWHOISServer = listener.Addr().String()
	client.whoisReferrals.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	// Concurrent WHOIS discovery for multiple domains under the same TLD must
	// coalesce and reuse a single IANA query.
	domains := []string{"one.example", "two.example", "three.example", "four.example"}
	var group sync.WaitGroup
	errs := make([]error, len(domains))
	routes := make([]RouteDecision, len(domains))
	for i, domain := range domains {
		i, domain := i, domain
		group.Add(1)
		go func() {
			defer group.Done()
			routes[i], errs[i] = client.Route(context.Background(), domain, LookupOptions{Protocol: ProtocolWHOIS})
		}()
	}
	group.Wait()
	for i := range domains {
		if errs[i] != nil || routes[i].Endpoint != "whois.example.test" {
			t.Fatalf("route[%d] = (%#v, %v)", i, routes[i], errs[i])
		}
	}
	if got := queries.Load(); got != 1 {
		t.Fatalf("IANA WHOIS queries for shared TLD = %d, want 1", got)
	}

	// A different TLD performs a new discovery.
	otherRoute, err := client.Route(context.Background(), "host.other", LookupOptions{Protocol: ProtocolWHOIS})
	if err != nil || otherRoute.Endpoint != "whois.other.test" || queries.Load() != 2 {
		t.Fatalf("other TLD route = (%#v, %v), queries=%d", otherRoute, err, queries.Load())
	}

	// RefreshBootstrap bypasses and updates the cached referral.
	referral.Store("whois.updated.test")
	refreshed, err := client.Route(context.Background(), "five.example", LookupOptions{Protocol: ProtocolWHOIS, RefreshBootstrap: true})
	if err != nil || refreshed.Endpoint != "whois.updated.test" || queries.Load() != 3 {
		t.Fatalf("refreshed route = (%#v, %v), queries=%d", refreshed, err, queries.Load())
	}
	cachedUpdated, err := client.Route(context.Background(), "six.example", LookupOptions{Protocol: ProtocolWHOIS})
	if err != nil || cachedUpdated.Endpoint != "whois.updated.test" || queries.Load() != 3 {
		t.Fatalf("cached updated route = (%#v, %v), queries=%d", cachedUpdated, err, queries.Load())
	}

	// Advancing past TTL invalidates the cached referral.
	referral.Store("whois.expired.test")
	clockMu.Lock()
	now = now.Add(whoisReferralCacheTTL + time.Minute)
	clockMu.Unlock()
	afterTTL, err := client.Route(context.Background(), "seven.example", LookupOptions{Protocol: ProtocolWHOIS})
	if err != nil || afterTTL.Endpoint != "whois.expired.test" || queries.Load() != 4 {
		t.Fatalf("post-TTL route = (%#v, %v), queries=%d", afterTTL, err, queries.Load())
	}
}

func TestWHOISReferralCacheRefreshWinsAndRecoversPanic(t *testing.T) {
	cache := newWHOISReferralCache()

	// Pre-refresh flight blocks on a gate while RefreshBootstrap completes.
	preStarted := make(chan struct{})
	preRelease := make(chan struct{})
	type resolveOutcome struct {
		endpoint string
		err      error
	}
	preCh := make(chan resolveOutcome, 1)
	go func() {
		endpoint, err := cache.resolve(t.Context(), "example", false, time.Second, func(context.Context) (string, error) {
			close(preStarted)
			<-preRelease
			return "whois.stale.test", nil
		})
		preCh <- resolveOutcome{endpoint: endpoint, err: err}
	}()

	select {
	case <-preStarted:
	case <-time.After(time.Second):
		t.Fatal("pre-refresh WHOIS flight did not start")
	}

	refreshed, err := cache.resolve(t.Context(), "example", true, time.Second, func(context.Context) (string, error) {
		return "whois.fresh.test", nil
	})
	if err != nil || refreshed != "whois.fresh.test" {
		close(preRelease)
		t.Fatalf("refresh resolve = (%q, %v), want whois.fresh.test", refreshed, err)
	}

	close(preRelease)
	select {
	case outcome := <-preCh:
		if outcome.err != nil || outcome.endpoint != "whois.stale.test" {
			t.Fatalf("pre-refresh flight = (%q, %v)", outcome.endpoint, outcome.err)
		}
	case <-time.After(time.Second):
		t.Fatal("pre-refresh WHOIS flight did not complete")
	}

	// Stale pre-refresh flight must not overwrite the refreshed cache entry.
	var afterRefreshFetches atomic.Int32
	got, err := cache.resolve(t.Context(), "example", false, time.Second, func(context.Context) (string, error) {
		afterRefreshFetches.Add(1)
		return "whois.unexpected.test", nil
	})
	if err != nil || got != "whois.fresh.test" || afterRefreshFetches.Load() != 0 {
		t.Fatalf("post-refresh cached resolve = (%q, %v), fetches=%d", got, err, afterRefreshFetches.Load())
	}

	// clear() increments generation and evicts inflight entries so post-clear
	// callers do not join a stale pre-clear flight.
	batchPreStarted := make(chan struct{})
	batchPreRelease := make(chan struct{})
	batchPreCh := make(chan resolveOutcome, 1)
	go func() {
		endpoint, err := cache.resolve(t.Context(), "batch", false, time.Second, func(context.Context) (string, error) {
			close(batchPreStarted)
			<-batchPreRelease
			return "whois.stale-batch.test", nil
		})
		batchPreCh <- resolveOutcome{endpoint: endpoint, err: err}
	}()

	select {
	case <-batchPreStarted:
	case <-time.After(time.Second):
		t.Fatal("pre-clear WHOIS flight did not start")
	}

	cache.clear()
	postClear, err := cache.resolve(t.Context(), "batch", false, time.Second, func(context.Context) (string, error) {
		return "whois.post-clear.test", nil
	})
	if err != nil || postClear != "whois.post-clear.test" {
		close(batchPreRelease)
		t.Fatalf("post-clear resolve = (%q, %v), want whois.post-clear.test", postClear, err)
	}

	close(batchPreRelease)
	select {
	case <-batchPreCh:
	case <-time.After(time.Second):
		t.Fatal("pre-clear WHOIS flight did not complete")
	}

	stillFresh, err := cache.resolve(t.Context(), "batch", false, time.Second, func(context.Context) (string, error) {
		return "whois.unexpected-batch.test", nil
	})
	if err != nil || stillFresh != "whois.post-clear.test" {
		t.Fatalf("post-clear cached resolve = (%q, %v), want whois.post-clear.test", stillFresh, err)
	}

	// Panics inside a coalesced flight are recovered and reported as protocol errors.
	_, err = cache.resolve(t.Context(), "panic-tld", false, time.Second, func(context.Context) (string, error) {
		panic("simulated discovery panic")
	})
	var typed *LookupError
	if !errors.As(err, &typed) || typed.Kind != ErrorProtocol || !strings.Contains(typed.Message, "WHOIS discovery panic") {
		t.Fatalf("panic recovery err = %v, want protocol LookupError", err)
	}
	cache.mu.Lock()
	_, stillInflight := cache.inflight["panic-tld"]
	cache.mu.Unlock()
	if stillInflight {
		t.Fatal("panicked WHOIS flight was left in inflight map")
	}
}

func TestWHOISServerQueries(t *testing.T) {
	for _, tc := range []struct{ server, input, want string }{
		{"whois.verisign-grs.com", "example.com", "domain example.com"},
		{"WHOIS.VERISIGN-GRS.COM:43", "example.net", "domain example.net"},
		{"whois.denic.de", "example.de", "-T dn,ace example.de"},
		{"whois.jprs.jp", "example.jp", "example.jp/e"},
		{"whois.arin.net", "192.0.2.1", "n + 192.0.2.1"},
		{"whois.arin.net", "AS64500", "a + 64500"},
		{"whois.ripe.net", "AS64500", "AS64500"},
		{"whois.apnic.net", "2001:db8::1", "2001:db8::1"},
		{"whois.afrinic.net", "AS64500", "AS64500"},
		{"whois.lacnic.net", "192.0.2.1", "192.0.2.1"},
		{"whois.denic.de", "example.com", "example.com"},
		{"whois.verisign-grs.com.other.test", "example.com", "example.com"},
		{"127.0.0.1:1234", "AS64500", "AS64500"},
	} {
		target, err := ParseTarget(tc.input)
		if err != nil {
			t.Fatal(err)
		}
		if got := whoisQueryForServer(target, tc.server); got != tc.want {
			t.Errorf("%s %s: got %q, want %q", tc.server, tc.input, got, tc.want)
		}
	}
}

func TestWHOISLegacyEncoding(t *testing.T) {
	for raw, want := range map[string]string{"\ufeffRegistrar: Café": "Café", "Registrar: M\xfcller": "Müller", "Registrar: \x93Caf\xe9\x94 \x80": "“Café” €"} {
		doc := parseWHOIS(raw)
		if doc.Raw != "Registrar: "+want || firstField(doc, "registrar") != want {
			t.Fatalf("decoded: %#v", doc)
		}
	}
}

func TestWHOISRegistrationDates(t *testing.T) {
	for _, raw := range []string{
		"2024-01-02", "2024.01.02", "2024/01/02", "02-jAn-2024", "02.01.2024", "20240102",
		"2024-01-02 00:00:00", "2024-01-02T02:00:00+02:00", "2024-01-02T02:00:00+0200",
		"02-Jan-2024 00:00:00 UTC", "2-Jan-2024 00:00:00", "2-January-2024",
	} {
		events := whoisEvents(parseWHOIS("Created: " + raw))
		if len(events) != 1 || events[0].Date != raw || events[0].Action != "registration" || events[0].Source != "whois" || events[0].ParsedAt == nil || events[0].ParsedAt.Location() != time.UTC || !events[0].ParsedAt.Equal(time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("%q: %#v", raw, events)
		}
	}
	if event := whoisEvents(parseWHOIS("Expires: unknown"))[0]; event.ParsedAt != nil || event.Date != "unknown" {
		t.Fatalf("invalid date: %#v", event)
	}
}

func TestWHOISIndentedDomainFields(t *testing.T) {
	doc := parseWHOIS("   Domain Name: example.test\n   Organisation: Example Inc\n   Person: Jane\n\tRole: owner\n   Name Server: ns.example.test\n   Creation Date: 2024-01-02\n")
	obj := normalizeWHOIS(Target{Kind: KindDomain}, doc)
	if len(doc.Blocks) != 0 || firstField(doc, "organisation") != "Example Inc" ||
		strings.Join(obj.Nameservers, ",") != "ns.example.test" || len(obj.Events) != 1 || obj.Events[0].Date != "2024-01-02" {
		t.Fatalf("indented fields: %#v", obj)
	}
	if got := firstField(parseWHOIS("descr: first\n+\n second\n+\n"), "descr"); got != "first second" {
		t.Fatalf("empty continuation added whitespace: %q", got)
	}
}

func TestWHOISRPSLBlocks(t *testing.T) {
	doc := parseWHOIS("inetnum: 192.0.0.0 - 192.0.255.255\nnetname: PARENT\n\ninetnum: 192.0.2.0 - 192.0.2.255\nnetname: CHILD\ndescr: first\n second\n\tthird\n+ fourth: detail\n\nroute: 192.0.2.0/25\n\nrole: contact\nabuse-mailbox: abuse@example.test\n")
	obj := normalizeWHOIS(Target{Kind: KindIP, Canonical: "192.0.2.10"}, doc)
	if obj.Name != "CHILD" || obj.StartAddress != "192.0.2.0" || obj.EndAddress != "192.0.2.255" || strings.Join(obj.CIDR, ",") != "192.0.2.0/24,192.0.2.0/25" {
		t.Fatalf("range: %#v", obj)
	}
	if firstField(doc, "descr") != "first second third fourth: detail" || len(obj.Entities) != 1 || obj.Entities[0].Email != "abuse@example.test" || !hasRole(obj.Entities[0].Roles, "abuse") {
		t.Fatalf("RPSL fields: %#v", obj)
	}
	v6 := normalizeWHOIS(Target{Kind: KindIP, Canonical: "2001:db8::1"}, parseWHOIS("inet6num: 2001:db8::/126\n\nroute6: 2001:db8::/127\n"))
	if v6.StartAddress != "2001:db8::" || v6.EndAddress != "2001:db8::3" || strings.Join(v6.CIDR, ",") != "2001:db8::/126,2001:db8::/127" {
		t.Fatalf("v6: %#v", v6)
	}
	as := normalizeWHOIS(Target{Kind: KindASN}, parseWHOIS("aut-num: AS64500\nas-name: EXAMPLE\n"))
	if as.ASN != "AS64500" || as.ASNName != "EXAMPLE" {
		t.Fatalf("aut-num: %#v", as)
	}
}

func startSingleResponseWHOISServer(t *testing.T, response string) (string, <-chan struct{}) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer listener.Close()
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 256)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte(response))
	}()
	return listener.Addr().String(), done
}

func closedLoopbackAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()
	return addr
}

func findRegistrarEntityWithAbuse(entities []Entity) (Entity, Entity, bool) {
	for _, entity := range entities {
		if !hasRole(entity.Roles, "registrar") {
			continue
		}
		for _, nested := range entity.Entities {
			if hasRole(nested.Roles, "abuse") {
				return entity, nested, true
			}
		}
	}
	return Entity{}, Entity{}, false
}

func TestWHOISReferralFallbackPreservesRegistryData(t *testing.T) {
	registryPayload := func(referral string) string {
		return "Domain Name: EXAMPLE.COM\r\n" +
			"Registrar WHOIS Server: " + referral + "\r\n" +
			"Registrar: Example Registrar, Inc.\r\n" +
			"Registrar IANA ID: 1234\r\n" +
			"Registrar Abuse Contact Email: abuse@registrar.example\r\n" +
			"Registrar Abuse Contact Phone: +1.5550100\r\n" +
			"Creation Date: 2020-01-02T03:04:05Z\r\n" +
			"Name Server: NS1.EXAMPLE.COM\r\n"
	}

	assertFallbackObject := func(t *testing.T, object Object, expectedReferral string) {
		t.Helper()
		if object.Name != "EXAMPLE.COM" || object.Registrar != "Example Registrar, Inc." || object.RegistrarIANAID != "1234" {
			t.Fatalf("unexpected fallback object fields: %#v", object)
		}
		if len(object.Nameservers) != 1 || object.Nameservers[0] != "NS1.EXAMPLE.COM" {
			t.Fatalf("nameservers = %#v, want [NS1.EXAMPLE.COM]", object.Nameservers)
		}
		if len(object.Events) != 1 || object.Events[0].Action != "registration" {
			t.Fatalf("events = %#v, want registration event", object.Events)
		}
		registrar, abuse, ok := findRegistrarEntityWithAbuse(object.Entities)
		if !ok {
			t.Fatalf("missing registrar entity with nested abuse contact: %#v", object.Entities)
		}
		if registrar.Handle != "1234" || registrar.Name != "Example Registrar, Inc." {
			t.Fatalf("registrar entity = %#v", registrar)
		}
		if len(registrar.PublicIDs) != 1 || registrar.PublicIDs[0].Type != "IANA Registrar ID" || registrar.PublicIDs[0].Identifier != "1234" {
			t.Fatalf("registrar public IDs = %#v", registrar.PublicIDs)
		}
		if abuse.Email != "abuse@registrar.example" || abuse.Phone != "+1.5550100" {
			t.Fatalf("nested abuse entity = %#v", abuse)
		}
		foundNotice := false
		for _, notice := range object.Notices {
			if notice.Title == "WHOIS referral fallback" && len(notice.Description) > 0 && strings.Contains(notice.Description[0], expectedReferral) {
				foundNotice = true
				break
			}
		}
		if !foundNotice {
			t.Fatalf("notices = %#v, want WHOIS referral fallback referencing %s", object.Notices, expectedReferral)
		}
	}

	t.Run("unreachable referral", func(t *testing.T) {
		unreachable := closedLoopbackAddress(t)
		registryAddr, done := startSingleResponseWHOISServer(t, registryPayload(unreachable))
		adapter := whoisAdapter{client: &Client{timeout: 2 * time.Second, networkPolicy: NetworkPolicy{AllowPrivate: true}}}
		object, sources, err := adapter.Lookup(
			context.Background(),
			Target{Kind: KindDomain, Canonical: "example.com"},
			RouteDecision{Protocol: ProtocolWHOIS, Endpoint: registryAddr, DiscoverySource: "command line"},
		)
		if err != nil {
			t.Fatalf("Lookup() error = %v", err)
		}
		if len(sources) != 1 || sources[0].Endpoint != registryAddr {
			t.Fatalf("sources = %#v, want 1 registry source", sources)
		}
		assertFallbackObject(t, object, unreachable)
		<-done
	})

	t.Run("policy-blocked referral", func(t *testing.T) {
		blockedReferral := "127.0.0.1:43"
		registryAddr, done := startSingleResponseWHOISServer(t, registryPayload(blockedReferral))
		adapter := whoisAdapter{client: &Client{timeout: 2 * time.Second, networkPolicy: NetworkPolicy{AllowPrivate: false}}}
		object, sources, err := adapter.Lookup(
			context.Background(),
			Target{Kind: KindDomain, Canonical: "example.com"},
			RouteDecision{Protocol: ProtocolWHOIS, Endpoint: registryAddr, DiscoverySource: "command line"},
		)
		if err != nil {
			t.Fatalf("Lookup() error = %v", err)
		}
		if len(sources) != 1 {
			t.Fatalf("sources = %#v, want 1 registry source", sources)
		}
		assertFallbackObject(t, object, blockedReferral)
		<-done
	})

	t.Run("not-found referral", func(t *testing.T) {
		registrarAddr, registrarDone := startSingleResponseWHOISServer(t, "No match for \"EXAMPLE.COM\".\r\n")
		registryAddr, registryDone := startSingleResponseWHOISServer(t, registryPayload(registrarAddr))
		adapter := whoisAdapter{client: &Client{timeout: 2 * time.Second, networkPolicy: NetworkPolicy{AllowPrivate: true}}}
		object, sources, err := adapter.Lookup(
			context.Background(),
			Target{Kind: KindDomain, Canonical: "example.com"},
			RouteDecision{Protocol: ProtocolWHOIS, Endpoint: registryAddr, DiscoverySource: "command line"},
		)
		if err != nil {
			t.Fatalf("Lookup() error = %v", err)
		}
		if len(sources) != 2 {
			t.Fatalf("sources = %#v, want 2 sources", sources)
		}
		assertFallbackObject(t, object, registrarAddr)
		<-registryDone
		<-registrarDone
	})
}

func TestWHOISMultiHopMergesRegistryAndRegistrarFields(t *testing.T) {
	registrarAddr, registrarDone := startSingleResponseWHOISServer(t,
		"Domain Name: example.com\r\n"+
			"Registrar: Example Registrar, Inc.\r\n"+
			"Registrant Organization: Example Holdings LLC\r\n"+
			"Name Server: NS1.EXAMPLE.COM\r\n"+
			"Name Server: NS2.EXAMPLE.COM\r\n"+
			"Domain Status: clientTransferProhibited\r\n",
	)
	registryAddr, registryDone := startSingleResponseWHOISServer(t,
		"Domain Name: EXAMPLE.COM\r\n"+
			"Registrar WHOIS Server: "+registrarAddr+"\r\n"+
			"Registrar: Example Registrar\r\n"+
			"Registrar IANA ID: 1234\r\n"+
			"Registrar Abuse Contact Email: abuse@registrar.example\r\n"+
			"Registrar Abuse Contact Phone: +1.5550100\r\n"+
			"Creation Date: 2020-01-02T03:04:05Z\r\n"+
			"Name Server: NS1.EXAMPLE.COM\r\n",
	)

	adapter := whoisAdapter{client: &Client{timeout: 2 * time.Second, networkPolicy: NetworkPolicy{AllowPrivate: true}}}
	object, sources, err := adapter.Lookup(
		context.Background(),
		Target{Kind: KindDomain, Canonical: "example.com"},
		RouteDecision{Protocol: ProtocolWHOIS, Endpoint: registryAddr, DiscoverySource: "command line"},
	)
	if err != nil {
		t.Fatalf("Lookup() error = %v", err)
	}
	if len(sources) != 2 {
		t.Fatalf("sources = %#v, want 2 hops", sources)
	}
	if object.Registrar != "Example Registrar, Inc." || object.RegistrarIANAID != "1234" {
		t.Fatalf("merged registrar fields = (%q, %q)", object.Registrar, object.RegistrarIANAID)
	}
	if len(object.Nameservers) != 2 {
		t.Fatalf("nameservers = %#v, want 2 merged nameservers", object.Nameservers)
	}
	if len(object.Events) != 1 || object.Events[0].Action != "registration" {
		t.Fatalf("events = %#v, want registry creation date preserved", object.Events)
	}
	if len(object.Notices) != 0 {
		t.Fatalf("notices = %#v, want none on successful referral", object.Notices)
	}
	foundRegistrant := false
	for _, entity := range object.Entities {
		if hasRole(entity.Roles, "registrant") && entity.Organization == "Example Holdings LLC" {
			foundRegistrant = true
			break
		}
	}
	if !foundRegistrant {
		t.Fatalf("missing hop 1 registrant entity: %#v", object.Entities)
	}
	registrar, abuse, ok := findRegistrarEntityWithAbuse(object.Entities)
	if !ok || registrar.Handle != "1234" || abuse.Email != "abuse@registrar.example" || abuse.Phone != "+1.5550100" {
		t.Fatalf("missing merged registry abuse contact: registrar=%#v abuse=%#v all=%#v", registrar, abuse, object.Entities)
	}
	<-registryDone
	<-registrarDone
}

func TestWHOISThinReferralStubReturnsErrorWhenHopFails(t *testing.T) {
	for _, target := range []Target{
		{Kind: KindDomain, Canonical: "example.com"},
		{Kind: KindASN, Canonical: "64500"},
	} {
		t.Run(string(target.Kind), func(t *testing.T) {
			unreachable := closedLoopbackAddress(t)
			stubAddr, done := startSingleResponseWHOISServer(t, "% IANA WHOIS server\r\nrefer: "+unreachable+"\r\n")
			adapter := whoisAdapter{client: &Client{timeout: 2 * time.Second, networkPolicy: NetworkPolicy{AllowPrivate: true}}}
			_, _, err := adapter.Lookup(
				context.Background(),
				target,
				RouteDecision{Protocol: ProtocolWHOIS, Endpoint: stubAddr, DiscoverySource: "command line"},
			)
			if err == nil {
				t.Fatalf("thin referral stub for %s succeeded despite failing hop 1", target.Kind)
			}
			<-done
		})
	}
}

func TestWHOISOrgAbuseEmailExtractionAndDeduplication(t *testing.T) {
	arinDoc := parseWHOIS(
		"NetRange: 192.0.2.0 - 192.0.2.255\n" +
			"NetName: EXAMPLE-NET\n" +
			"OrgAbuseHandle: ABUSE1-ARIN\n" +
			"OrgAbuseName: Example Abuse Desk\n" +
			"OrgAbusePhone: +1-555-0199\n" +
			"OrgAbuseEmail: abuse@arin.example\n",
	)
	arinObj := normalizeWHOIS(Target{Kind: KindIP, Canonical: "192.0.2.10"}, arinDoc)
	if len(arinObj.Entities) != 1 {
		t.Fatalf("ARIN entities = %#v, want 1 abuse entity", arinObj.Entities)
	}
	abuse := arinObj.Entities[0]
	if !hasRole(abuse.Roles, "abuse") || abuse.Email != "abuse@arin.example" || abuse.Phone != "+1-555-0199" || abuse.Handle != "ABUSE1-ARIN" || abuse.Name != "Example Abuse Desk" {
		t.Fatalf("ARIN abuse entity = %#v", abuse)
	}

	spacedDoc := parseWHOIS("Org Abuse Email: noc-abuse@rir.example\nOrg Abuse Phone: +1-555-0144\n")
	spacedObj := normalizeWHOIS(Target{Kind: KindIP, Canonical: "192.0.2.10"}, spacedDoc)
	if len(spacedObj.Entities) != 1 || !hasRole(spacedObj.Entities[0].Roles, "abuse") || spacedObj.Entities[0].Email != "noc-abuse@rir.example" || spacedObj.Entities[0].Phone != "+1-555-0144" {
		t.Fatalf("spaced org abuse entity = %#v", spacedObj.Entities)
	}

	dedupDoc := parseWHOIS(
		"abuse-mailbox: abuse@example.test\n" +
			"OrgAbuseHandle: ABUSE1-ARIN\n" +
			"OrgAbuseName: Example Abuse Desk\n" +
			"OrgAbuseEmail: ABUSE@EXAMPLE.TEST\n" +
			"OrgAbuseEmail: secops@example.test\n" +
			"OrgAbusePhone: +1-555-0199\n",
	)
	dedupObj := normalizeWHOIS(Target{Kind: KindIP, Canonical: "192.0.2.10"}, dedupDoc)
	if len(dedupObj.Entities) != 2 {
		t.Fatalf("deduplicated abuse entities = %#v, want 2", dedupObj.Entities)
	}
	first := dedupObj.Entities[0]
	if first.Email != "abuse@example.test" || first.Phone != "+1-555-0199" || first.Handle != "ABUSE1-ARIN" || first.Name != "Example Abuse Desk" {
		t.Fatalf("first deduplicated abuse entity = %#v", first)
	}
	second := dedupObj.Entities[1]
	if second.Email != "secops@example.test" || second.Handle != "" || second.Phone != "" || second.Name != "" {
		t.Fatalf("second deduplicated abuse entity = %#v", second)
	}
}
