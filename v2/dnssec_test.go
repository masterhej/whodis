package whodis

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"net"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestEmbeddedRootTrustAnchorsMatchPublishedKeys(t *testing.T) {
	keys := []*mdns.DNSKEY{
		{Hdr: mdns.RR_Header{Name: ".", Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET}, Flags: 257, Protocol: 3, Algorithm: 8, PublicKey: "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU="},
		{Hdr: mdns.RR_Header{Name: ".", Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET}, Flags: 257, Protocol: 3, Algorithm: 8, PublicKey: "AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc="},
	}
	for _, key := range keys {
		if !matchesAnyDS(key, rootTrustAnchors) {
			t.Fatalf("root key tag %d does not match the embedded IANA DS set", key.KeyTag())
		}
	}
}

func TestParentDNSZone(t *testing.T) {
	for input, want := range map[string]string{"www.example.com.": "example.com.", "com.": ".", ".": "."} {
		if got := parentDNSZone(input); got != want {
			t.Fatalf("parentDNSZone(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestDNSSECSignatureCurrent(t *testing.T) {
	inception := time.Date(2026, time.December, 7, 12, 0, 0, 0, time.UTC)
	expiration := inception.Add(time.Hour)
	signature := &mdns.RRSIG{
		Inception:  uint32(inception.Unix()),
		Expiration: uint32(expiration.Unix()),
	}
	for _, tc := range []struct {
		name string
		now  time.Time
		want bool
	}{
		{"before inception", inception.Add(-time.Second), false},
		{"at inception", inception, true},
		{"inside interval", inception.Add(time.Minute), true},
		{"at expiration", expiration, true},
		{"after expiration", expiration.Add(time.Second), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := dnssecSignatureCurrent(signature, tc.now); got != tc.want {
				t.Fatalf("signature current at %s = %t, want %t", tc.now, got, tc.want)
			}
		})
	}
}

type signedTestChain struct {
	rootDS   *mdns.DS
	zoneKey  *mdns.DNSKEY
	zonePriv crypto.Signer
	records  map[string][]mdns.RR
}

func newSignedTestChain(t *testing.T) *signedTestChain {
	t.Helper()
	now := time.Now().UTC()
	makeZone := func(zone string) (*mdns.DNSKEY, crypto.Signer) {
		key := &mdns.DNSKEY{Hdr: testHeader(zone, mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256}
		priv, err := key.Generate(256)
		if err != nil {
			t.Fatal(err)
		}
		return key, priv.(crypto.Signer)
	}
	sign := func(signer *mdns.DNSKEY, priv crypto.Signer, rrs []mdns.RR) *mdns.RRSIG {
		sig := &mdns.RRSIG{
			Hdr:        testHeader(rrs[0].Header().Name, mdns.TypeRRSIG),
			Algorithm:  signer.Algorithm,
			KeyTag:     signer.KeyTag(),
			SignerName: signer.Hdr.Name,
			Inception:  uint32(now.Add(-time.Hour).Unix()),
			Expiration: uint32(now.Add(time.Hour).Unix()),
		}
		if err := sig.Sign(priv, rrs); err != nil {
			t.Fatal(err)
		}
		return sig
	}

	rootKey, rootPriv := makeZone(".")
	tldKey, tldPriv := makeZone("test.")
	zoneKey, zonePriv := makeZone("example.test.")

	tldDS := tldKey.ToDS(mdns.SHA256)
	zoneDS := zoneKey.ToDS(mdns.SHA256)

	records := map[string][]mdns.RR{
		rrsetKey(".", mdns.TypeDNSKEY):             {rootKey, sign(rootKey, rootPriv, []mdns.RR{rootKey})},
		rrsetKey("test.", mdns.TypeDS):             {tldDS, sign(rootKey, rootPriv, []mdns.RR{tldDS})},
		rrsetKey("test.", mdns.TypeDNSKEY):         {tldKey, sign(tldKey, tldPriv, []mdns.RR{tldKey})},
		rrsetKey("example.test.", mdns.TypeDS):     {zoneDS, sign(tldKey, tldPriv, []mdns.RR{zoneDS})},
		rrsetKey("example.test.", mdns.TypeDNSKEY): {zoneKey, sign(zoneKey, zonePriv, []mdns.RR{zoneKey})},
	}
	return &signedTestChain{
		rootDS:   rootKey.ToDS(mdns.SHA256),
		zoneKey:  zoneKey,
		zonePriv: zonePriv,
		records:  records,
	}
}

func (c *signedTestChain) signA(t *testing.T, owner, address string) []mdns.RR {
	t.Helper()
	now := time.Now().UTC()
	rr := testA(owner, address)
	sig := &mdns.RRSIG{
		Hdr:        testHeader(owner, mdns.TypeRRSIG),
		Algorithm:  c.zoneKey.Algorithm,
		KeyTag:     c.zoneKey.KeyTag(),
		SignerName: c.zoneKey.Hdr.Name,
		Inception:  uint32(now.Add(-time.Hour).Unix()),
		Expiration: uint32(now.Add(time.Hour).Unix()),
	}
	if err := sig.Sign(c.zonePriv, []mdns.RR{rr}); err != nil {
		t.Fatal(err)
	}
	return []mdns.RR{rr, sig}
}

func waitForSignal(t *testing.T, ch <-chan struct{}, desc string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", desc)
	}
}

func waitForDNSSECResult(t *testing.T, ch <-chan dnssecKeyResult, desc string) dnssecKeyResult {
	t.Helper()
	select {
	case got := <-ch:
		return got
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", desc)
		return dnssecKeyResult{}
	}
}

func waitForDNSSECInflightWaiters(t *testing.T, cache *dnssecKeyCache, key dnssecCacheKey, want int) *dnssecInflight {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		cache.mu.Lock()
		call := cache.inflight[key]
		waiters := 0
		if call != nil {
			waiters = call.waiters
		}
		cache.mu.Unlock()
		if waiters == want {
			return call
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d inflight waiters", want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestDNSSECChainCacheReusesValidatedKeysAndCoalescesConcurrentQueries(t *testing.T) {
	chain := newSignedTestChain(t)
	var auxCount atomic.Int64
	const concurrentCount = 12
	signedAnswers := make(map[string][]mdns.RR, 20)
	for i := 0; i < 20; i++ {
		name := fmt.Sprintf("host%d.example.test.", i)
		signedAnswers[name] = chain.signA(t, name, fmt.Sprintf("192.0.2.%d", i+1))
	}
	gate := make(chan struct{})
	var closeGateOnce sync.Once
	closeGate := func() { closeGateOnce.Do(func() { close(gate) }) }
	defer closeGate()
	var dnskeyStarted atomic.Bool
	provider := &nativeDNSProvider{
		trustAnchors:  []mdns.DS{*chain.rootDS},
		exchangeSlots: make(chan struct{}, 16),
		exchangeFunc: func(reqCtx context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
			reply := new(mdns.Msg).SetReply(req)
			q := req.Question[0]
			if q.Qtype == mdns.TypeDNSKEY || q.Qtype == mdns.TypeDS {
				auxCount.Add(1)
				if q.Name == "example.test." && q.Qtype == mdns.TypeDNSKEY && dnskeyStarted.CompareAndSwap(false, true) {
					select {
					case <-gate:
					case <-reqCtx.Done():
						return nil, nil, reqCtx.Err()
					}
				}
				reply.Answer = chain.records[rrsetKey(q.Name, q.Qtype)]
				return reply, nil, nil
			}
			reply.Answer = signedAnswers[q.Name]
			return reply, nil, nil
		},
	}
	defer provider.Close()

	var group sync.WaitGroup
	errs := make(chan error, concurrentCount)
	for i := 0; i < concurrentCount; i++ {
		group.Add(1)
		go func(i int) {
			defer group.Done()
			res, err := provider.Query(t.Context(), fmt.Sprintf("host%d.example.test", i), DNSOptions{
				Types:     []string{"A"},
				Resolvers: []string{"192.0.2.53"},
				EDNS:      EDNSOptions{DNSSEC: true},
			})
			if err != nil {
				errs <- err
				return
			}
			if len(res.Messages) != 1 || res.Messages[0].DNSSEC != "secure" {
				errs <- fmt.Errorf("host%d dnssec = %#v", i, res.Messages)
			}
		}(i)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !dnskeyStarted.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	closeGate()
	group.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	for i := concurrentCount; i < 20; i++ {
		res, err := provider.Query(t.Context(), fmt.Sprintf("host%d.example.test", i), DNSOptions{
			Types:     []string{"A"},
			Resolvers: []string{"192.0.2.53"},
			EDNS:      EDNSOptions{DNSSEC: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Messages) != 1 || res.Messages[0].DNSSEC != "secure" {
			t.Fatalf("host%d dnssec = %#v", i, res.Messages)
		}
	}

	if got := auxCount.Load(); got != 5 {
		t.Fatalf("auxiliary DNSKEY/DS exchanges = %d, want 5 (single chain walk reused across 20 signed queries)", got)
	}
}

func TestDNSSECSingleflightPreservesIndependentCallerCancellation(t *testing.T) {
	var cache dnssecKeyCache
	key := dnssecCacheKey{resolver: "udp|192.0.2.53:53|||", zone: "example.test."}
	now := time.Now().UTC()
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
	defer closeRelease()
	var loaderCanceled atomic.Bool
	loader := func(sharedCtx context.Context) dnssecKeyResult {
		close(started)
		select {
		case <-release:
			return dnssecKeyResult{state: "secure", expiresAt: now.Add(time.Minute)}
		case <-sharedCtx.Done():
			loaderCanceled.Store(true)
			return dnssecKeyResult{state: "indeterminate", err: sharedCtx.Err()}
		}
	}

	ctxA, cancelA := context.WithCancel(t.Context())
	defer cancelA()
	resA := make(chan dnssecKeyResult, 1)
	go func() {
		resA <- cache.getOrLoad(ctxA, key, now, loader)
	}()
	waitForSignal(t, started, "singleflight loader start")

	resB := make(chan dnssecKeyResult, 1)
	go func() {
		resB <- cache.getOrLoad(t.Context(), key, now, loader)
	}()
	waitForDNSSECInflightWaiters(t, &cache, key, 2)

	cancelA()
	gotA := waitForDNSSECResult(t, resA, "canceled caller result")
	if gotA.err != context.Canceled {
		t.Fatalf("canceled caller got %#v, want context.Canceled", gotA)
	}
	closeRelease()
	gotB := waitForDNSSECResult(t, resB, "sibling caller result")
	if gotB.state != "secure" || gotB.err != nil || loaderCanceled.Load() {
		t.Fatalf("sibling caller got %#v (loaderCanceled=%t), want secure", gotB, loaderCanceled.Load())
	}
}

func TestExchangeReleasesSlotBeforeDNSSECValidation(t *testing.T) {
	chain := newSignedTestChain(t)
	signedAnswer := chain.signA(t, "first.example.test.", "192.0.2.10")
	inDNSSEC := make(chan struct{})
	releaseDNSSEC := make(chan struct{})
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() { close(releaseDNSSEC) })
	}
	defer release()
	provider := &nativeDNSProvider{
		trustAnchors:     []mdns.DS{*chain.rootDS},
		exchangeSlots:    make(chan struct{}, 1),
		auxExchangeSlots: make(chan struct{}, 1),
		exchangeFunc: func(reqCtx context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
			reply := new(mdns.Msg).SetReply(req)
			q := req.Question[0]
			switch {
			case q.Name == "first.example.test." && q.Qtype == mdns.TypeA:
				reply.Answer = signedAnswer
			case q.Name == "second.example.test." && q.Qtype == mdns.TypeA:
				reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.20")}
			case q.Name == "example.test." && q.Qtype == mdns.TypeDNSKEY:
				close(inDNSSEC)
				select {
				case <-releaseDNSSEC:
				case <-reqCtx.Done():
					return nil, nil, reqCtx.Err()
				}
				reply.Answer = chain.records[rrsetKey(q.Name, q.Qtype)]
			default:
				reply.Answer = chain.records[rrsetKey(q.Name, q.Qtype)]
			}
			return reply, nil, nil
		},
	}
	defer provider.Close()

	firstDone := make(chan error, 1)
	go func() {
		res, err := provider.Query(t.Context(), "first.example.test", DNSOptions{
			Types:     []string{"A"},
			Resolvers: []string{"192.0.2.53"},
			EDNS:      EDNSOptions{DNSSEC: true},
		})
		if err != nil {
			firstDone <- err
			return
		}
		if len(res.Messages) != 1 || res.Messages[0].DNSSEC != "secure" {
			firstDone <- fmt.Errorf("unexpected DNSSEC state: %#v", res.Messages)
			return
		}
		firstDone <- nil
	}()

	select {
	case <-inDNSSEC:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DNSSEC validation to start")
	}
	if len(provider.auxExchangeSlots) != 1 || len(provider.exchangeSlots) != 0 {
		t.Fatal("DNSKEY exchange must hold only the auxiliary slot")
	}
	blockedCtx, cancelBlocked := context.WithCancel(t.Context())
	cancelBlocked()
	validator := dnssecValidator{provider: provider}
	if _, err := validator.query(blockedCtx, "other.test.", mdns.TypeDS); !errors.Is(err, context.Canceled) {
		t.Fatalf("DS lookup with occupied auxiliary slot returned %v, want context.Canceled", err)
	}
	secondCtx, cancelSecond := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancelSecond()
	secondRes, err := provider.Query(secondCtx, "second.example.test", DNSOptions{
		Types:     []string{"A"},
		Resolvers: []string{"192.0.2.53"},
	})
	if err != nil || len(secondRes.Messages) != 1 {
		t.Fatalf("second query blocked while first was in DNSSEC validation: %#v, %v", secondRes, err)
	}
	release()
	select {
	case err := <-firstDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first DNSSEC query to complete")
	}
}

func TestDNSSECSingleflightSkipsPublishingExpiredResult(t *testing.T) {
	base := time.Date(2026, time.December, 19, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := base
	cache := dnssecKeyCache{
		nowFunc: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return clock
		},
	}
	key := dnssecCacheKey{resolver: "udp|192.0.2.53:53|||", zone: "example.test."}
	staleKey := &mdns.DNSKEY{Hdr: testHeader("example.test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256, PublicKey: "stale"}
	freshKey := &mdns.DNSKEY{Hdr: testHeader("example.test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256, PublicKey: "fresh"}

	var calls atomic.Int64
	first := cache.getOrLoad(t.Context(), key, base, func(context.Context) dnssecKeyResult {
		calls.Add(1)
		mu.Lock()
		clock = base.Add(2 * time.Minute)
		mu.Unlock()
		return dnssecKeyResult{keys: []*mdns.DNSKEY{staleKey}, state: "secure", expiresAt: base.Add(time.Minute)}
	})
	if first.state != "secure" || len(first.keys) != 1 || first.keys[0].PublicKey != "stale" {
		t.Fatalf("first load = %#v", first)
	}

	cache.mu.Lock()
	_, cached := cache.entries[key]
	cache.mu.Unlock()
	if cached {
		t.Fatal("expired singleflight result was published to dnssecKeyCache")
	}

	second := cache.getOrLoad(t.Context(), key, base.Add(2*time.Minute), func(context.Context) dnssecKeyResult {
		calls.Add(1)
		return dnssecKeyResult{keys: []*mdns.DNSKEY{freshKey}, state: "secure", expiresAt: base.Add(5 * time.Minute)}
	})
	if second.state != "secure" || len(second.keys) != 1 || second.keys[0].PublicKey != "fresh" {
		t.Fatalf("second load = %#v, want fresh key", second)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("loader calls = %d, want 2", got)
	}
}

func TestDNSSECSingleflightWaiterReloadsExpiredAndFailedSharedResults(t *testing.T) {
	base := time.Date(2026, time.December, 19, 12, 0, 0, 0, time.UTC)
	staleKey := &mdns.DNSKEY{Hdr: testHeader("example.test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256, PublicKey: "stale"}
	freshKey := &mdns.DNSKEY{Hdr: testHeader("example.test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256, PublicKey: "fresh"}
	key := dnssecCacheKey{resolver: "udp|192.0.2.53:53|||", zone: "example.test."}

	t.Run("expired relative to waiter timestamp", func(t *testing.T) {
		cache := dnssecKeyCache{nowFunc: func() time.Time { return base }}
		started := make(chan struct{})
		release := make(chan struct{})
		var releaseOnce sync.Once
		closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
		defer closeRelease()
		var reloadCalls atomic.Int64

		resA := make(chan dnssecKeyResult, 1)
		go func() {
			resA <- cache.getOrLoad(t.Context(), key, base, func(loadCtx context.Context) dnssecKeyResult {
				close(started)
				select {
				case <-release:
				case <-loadCtx.Done():
					return dnssecKeyResult{state: "indeterminate", err: loadCtx.Err()}
				}
				return dnssecKeyResult{keys: []*mdns.DNSKEY{staleKey}, state: "secure", expiresAt: base.Add(30 * time.Second)}
			})
		}()
		waitForSignal(t, started, "initiator loader start")

		resB := make(chan dnssecKeyResult, 1)
		go func() {
			resB <- cache.getOrLoad(t.Context(), key, base.Add(time.Minute), func(context.Context) dnssecKeyResult {
				reloadCalls.Add(1)
				return dnssecKeyResult{keys: []*mdns.DNSKEY{freshKey}, state: "secure", expiresAt: base.Add(5 * time.Minute)}
			})
		}()
		waitForDNSSECInflightWaiters(t, &cache, key, 2)

		closeRelease()
		gotA := waitForDNSSECResult(t, resA, "initiator result")
		gotB := waitForDNSSECResult(t, resB, "waiter result")
		if gotA.state != "secure" || len(gotA.keys) != 1 || gotA.keys[0].PublicKey != "stale" {
			t.Fatalf("initiator result = %#v, want stale", gotA)
		}
		if gotB.state != "secure" || len(gotB.keys) != 1 || gotB.keys[0].PublicKey != "fresh" {
			t.Fatalf("waiter reused stale secure result: %#v", gotB)
		}
		if got := reloadCalls.Load(); got != 1 {
			t.Fatalf("waiter reload calls = %d, want 1", got)
		}
	})

	t.Run("failed shared result reloads cleanly", func(t *testing.T) {
		cache := dnssecKeyCache{nowFunc: func() time.Time { return base }}
		started := make(chan struct{})
		release := make(chan struct{})
		var releaseOnce sync.Once
		closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
		defer closeRelease()
		var reloadCalls atomic.Int64

		resA := make(chan dnssecKeyResult, 1)
		go func() {
			resA <- cache.getOrLoad(t.Context(), key, base, func(loadCtx context.Context) dnssecKeyResult {
				close(started)
				select {
				case <-release:
				case <-loadCtx.Done():
					return dnssecKeyResult{state: "indeterminate", err: loadCtx.Err()}
				}
				return dnssecKeyResult{state: "indeterminate", err: errors.New("transient lookup failure")}
			})
		}()
		waitForSignal(t, started, "initiator loader start")

		resB := make(chan dnssecKeyResult, 1)
		go func() {
			resB <- cache.getOrLoad(t.Context(), key, base, func(context.Context) dnssecKeyResult {
				reloadCalls.Add(1)
				return dnssecKeyResult{keys: []*mdns.DNSKEY{freshKey}, state: "secure", expiresAt: base.Add(5 * time.Minute)}
			})
		}()
		waitForDNSSECInflightWaiters(t, &cache, key, 2)

		closeRelease()
		gotA := waitForDNSSECResult(t, resA, "initiator result")
		gotB := waitForDNSSECResult(t, resB, "waiter result")
		if gotA.state != "indeterminate" || gotA.err == nil {
			t.Fatalf("initiator result = %#v, want indeterminate error", gotA)
		}
		if gotB.state != "secure" || gotB.err != nil || len(gotB.keys) != 1 || gotB.keys[0].PublicKey != "fresh" {
			t.Fatalf("waiter did not cleanly reload after failed shared call: %#v", gotB)
		}
		if got := reloadCalls.Load(); got != 1 {
			t.Fatalf("waiter reload calls = %d, want 1", got)
		}
	})
}

func TestDNSSECDelayedNestedValidationRejectsExpiredCacheEntry(t *testing.T) {
	t.Run("nested parent lookup after clock advance rejects expired entry", func(t *testing.T) {
		chain := newSignedTestChain(t)
		signedAnswer := chain.signA(t, "host.example.test.", "192.0.2.10")
		base := time.Now().UTC()

		var clockMu sync.Mutex
		clock := base
		var testDNSKEYCount atomic.Int64

		provider := &nativeDNSProvider{
			trustAnchors:  []mdns.DS{*chain.rootDS},
			exchangeSlots: make(chan struct{}, 16),
			dnssecCache: dnssecKeyCache{
				nowFunc: func() time.Time {
					clockMu.Lock()
					defer clockMu.Unlock()
					return clock
				},
			},
			exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
				reply := new(mdns.Msg).SetReply(req)
				q := req.Question[0]
				if q.Qtype == mdns.TypeDNSKEY || q.Qtype == mdns.TypeDS {
					if q.Name == "example.test." && q.Qtype == mdns.TypeDS {
						clockMu.Lock()
						clock = base.Add(time.Minute)
						clockMu.Unlock()
					}
					if q.Name == "test." && q.Qtype == mdns.TypeDNSKEY {
						testDNSKEYCount.Add(1)
					}
					reply.Answer = chain.records[rrsetKey(q.Name, q.Qtype)]
					return reply, nil, nil
				}
				reply.Answer = signedAnswer
				return reply, nil, nil
			},
		}
		defer provider.Close()

		spec := resolverSpec{original: "192.0.2.53", transport: "udp", address: "192.0.2.53:53"}
		tldKey := chain.records[rrsetKey("test.", mdns.TypeDNSKEY)][0].(*mdns.DNSKEY)
		provider.dnssecCache.entries = map[dnssecCacheKey]dnssecCacheEntry{
			{resolver: resolverCacheKey(spec), zone: "test."}: {
				keys:      []*mdns.DNSKEY{tldKey},
				expiresAt: base.Add(30 * time.Second),
			},
		}

		res, err := provider.Query(t.Context(), "host.example.test", DNSOptions{
			Types:     []string{"A"},
			Resolvers: []string{"192.0.2.53"},
			EDNS:      EDNSOptions{DNSSEC: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Messages) != 1 || res.Messages[0].DNSSEC != "secure" {
			t.Fatalf("delayed nested validation result = %#v, want secure", res.Messages)
		}
		if got := testDNSKEYCount.Load(); got != 1 {
			t.Fatalf("test. DNSKEY exchanges = %d, want 1 (expired cached entry must be reloaded)", got)
		}
	})

	t.Run("real wall clock rejects expired entry despite stale validator timestamp", func(t *testing.T) {
		var cache dnssecKeyCache
		key := dnssecCacheKey{resolver: "udp|192.0.2.53:53|||", zone: "test."}
		staleKey := &mdns.DNSKEY{Hdr: testHeader("test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256, PublicKey: "stale"}
		freshKey := &mdns.DNSKEY{Hdr: testHeader("test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256, PublicKey: "fresh"}
		wallNow := time.Now().UTC()
		cache.entries = map[dnssecCacheKey]dnssecCacheEntry{
			key: {keys: []*mdns.DNSKEY{staleKey}, expiresAt: wallNow.Add(-time.Second)},
		}

		var calls atomic.Int64
		staleValidatorNow := wallNow.Add(-time.Minute)
		got := cache.getOrLoad(t.Context(), key, staleValidatorNow, func(context.Context) dnssecKeyResult {
			calls.Add(1)
			return dnssecKeyResult{keys: []*mdns.DNSKEY{freshKey}, state: "secure", expiresAt: time.Now().UTC().Add(time.Minute)}
		})
		if got.state != "secure" || len(got.keys) != 1 || got.keys[0].PublicKey != "fresh" {
			t.Fatalf("getOrLoad with stale validator timestamp = %#v, want fresh", got)
		}
		if calls.Load() != 1 {
			t.Fatalf("loader calls = %d, want 1", calls.Load())
		}
	})

	t.Run("validator local zone cache rejects expired entry", func(t *testing.T) {
		chain := newSignedTestChain(t)
		base := time.Now().UTC()
		var clockMu sync.Mutex
		clock := base
		var exampleDNSKEYCount atomic.Int64

		provider := &nativeDNSProvider{
			trustAnchors:  []mdns.DS{*chain.rootDS},
			exchangeSlots: make(chan struct{}, 16),
			dnssecCache: dnssecKeyCache{
				nowFunc: func() time.Time {
					clockMu.Lock()
					defer clockMu.Unlock()
					return clock
				},
			},
			exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
				reply := new(mdns.Msg).SetReply(req)
				q := req.Question[0]
				if q.Name == "example.test." && q.Qtype == mdns.TypeDNSKEY {
					exampleDNSKEYCount.Add(1)
				}
				reply.Answer = chain.records[rrsetKey(q.Name, q.Qtype)]
				return reply, nil, nil
			},
		}
		defer provider.Close()

		spec := resolverSpec{original: "192.0.2.53", transport: "udp", address: "192.0.2.53:53"}
		staleKey := &mdns.DNSKEY{Hdr: testHeader("example.test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256, PublicKey: "stale"}
		validator := &dnssecValidator{
			provider: provider,
			resolver: spec,
			zones: map[string]dnssecKeyResult{
				"example.test.": {keys: []*mdns.DNSKEY{staleKey}, state: "secure", expiresAt: base.Add(30 * time.Second)},
			},
			now: base,
		}

		hit := validator.authenticatedKeysResult(t.Context(), "example.test.", 0)
		if hit.state != "secure" || len(hit.keys) != 1 || hit.keys[0].PublicKey != "stale" || exampleDNSKEYCount.Load() != 0 {
			t.Fatalf("unexpired local zone hit = %#v (exchanges=%d), want stale hit with 0 exchanges", hit, exampleDNSKEYCount.Load())
		}

		clockMu.Lock()
		clock = base.Add(time.Minute)
		clockMu.Unlock()

		reloaded := validator.authenticatedKeysResult(t.Context(), "example.test.", 0)
		if reloaded.state != "secure" || len(reloaded.keys) != 1 || reloaded.keys[0].PublicKey != chain.zoneKey.PublicKey {
			t.Fatalf("expired local zone cache returned %#v, want reloaded chain key", reloaded)
		}
		if got := exampleDNSKEYCount.Load(); got != 1 {
			t.Fatalf("example.test. DNSKEY exchanges = %d, want 1", got)
		}
	})
}

func TestDNSSECCacheCanceledLoaderDoesNotOverwriteFreshEntry(t *testing.T) {
	base := time.Date(2026, time.December, 19, 12, 0, 0, 0, time.UTC)
	key := dnssecCacheKey{resolver: "udp|192.0.2.53:53|||", zone: "example.test."}
	staleKey := &mdns.DNSKEY{Hdr: testHeader("example.test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256, PublicKey: "stale"}
	freshKey := &mdns.DNSKEY{Hdr: testHeader("example.test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256, PublicKey: "fresh"}

	cache := dnssecKeyCache{nowFunc: func() time.Time { return base }}
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
	defer closeRelease()

	ctxA, cancelA := context.WithCancel(t.Context())
	defer cancelA()
	resA := make(chan dnssecKeyResult, 1)
	go func() {
		resA <- cache.getOrLoad(ctxA, key, base, func(context.Context) dnssecKeyResult {
			close(started)
			select {
			case <-release:
			case <-time.After(5 * time.Second):
			}
			return dnssecKeyResult{keys: []*mdns.DNSKEY{staleKey}, state: "secure", expiresAt: base.Add(5 * time.Minute)}
		})
	}()

	waitForSignal(t, started, "canceled loader start")
	cache.mu.Lock()
	call1 := cache.inflight[key]
	cache.mu.Unlock()
	if call1 == nil {
		t.Fatal("expected in-flight call for key")
	}

	cancelA()
	gotA := waitForDNSSECResult(t, resA, "canceled caller")
	if !errors.Is(gotA.err, context.Canceled) {
		t.Fatalf("canceled caller got %#v, want context.Canceled", gotA)
	}

	gotB := cache.getOrLoad(t.Context(), key, base, func(context.Context) dnssecKeyResult {
		return dnssecKeyResult{keys: []*mdns.DNSKEY{freshKey}, state: "secure", expiresAt: base.Add(5 * time.Minute)}
	})
	if gotB.state != "secure" || len(gotB.keys) != 1 || gotB.keys[0].PublicKey != "fresh" {
		t.Fatalf("second caller got %#v, want fresh", gotB)
	}

	closeRelease()
	waitForSignal(t, call1.done, "canceled loader goroutine exit")

	var unexpectedCalls atomic.Int64
	gotC := cache.getOrLoad(t.Context(), key, base, func(context.Context) dnssecKeyResult {
		unexpectedCalls.Add(1)
		return dnssecKeyResult{state: "indeterminate", err: errors.New("should hit cache")}
	})
	if gotC.state != "secure" || len(gotC.keys) != 1 || gotC.keys[0].PublicKey != "fresh" || unexpectedCalls.Load() != 0 {
		t.Fatalf("cache after canceled loader exit = %#v (calls=%d), want cached fresh key", gotC, unexpectedCalls.Load())
	}
}

func TestDNSSECCacheInFlightLoaderDoesNotRepopulateAfterClear(t *testing.T) {
	base := time.Date(2026, time.December, 19, 12, 0, 0, 0, time.UTC)
	key := dnssecCacheKey{resolver: "udp|192.0.2.53:53|||", zone: "example.test."}
	staleKey := &mdns.DNSKEY{Hdr: testHeader("example.test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256, PublicKey: "stale"}
	freshKey := &mdns.DNSKEY{Hdr: testHeader("example.test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256, PublicKey: "fresh"}

	cache := dnssecKeyCache{nowFunc: func() time.Time { return base }}
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
	defer closeRelease()

	resA := make(chan dnssecKeyResult, 1)
	go func() {
		resA <- cache.getOrLoad(t.Context(), key, base, func(context.Context) dnssecKeyResult {
			close(started)
			select {
			case <-release:
			case <-time.After(5 * time.Second):
			}
			return dnssecKeyResult{keys: []*mdns.DNSKEY{staleKey}, state: "secure", expiresAt: base.Add(5 * time.Minute)}
		})
	}()

	waitForSignal(t, started, "pre-clear loader start")
	cache.mu.Lock()
	call1 := cache.inflight[key]
	cache.mu.Unlock()
	if call1 == nil {
		t.Fatal("expected in-flight call for key")
	}

	cache.clear()
	cache.mu.Lock()
	gen := cache.generation
	cache.mu.Unlock()
	if gen != 1 {
		t.Fatalf("cache generation after clear = %d, want 1", gen)
	}

	closeRelease()
	waitForSignal(t, call1.done, "pre-clear loader goroutine exit")
	_ = waitForDNSSECResult(t, resA, "pre-clear caller return")

	cache.mu.Lock()
	_, repopulated := cache.entries[key]
	cache.mu.Unlock()
	if repopulated {
		t.Fatal("pre-clear loader repopulated dnssecKeyCache after clear()")
	}

	var postClearCalls atomic.Int64
	got := cache.getOrLoad(t.Context(), key, base, func(context.Context) dnssecKeyResult {
		postClearCalls.Add(1)
		return dnssecKeyResult{keys: []*mdns.DNSKEY{freshKey}, state: "secure", expiresAt: base.Add(5 * time.Minute)}
	})
	if got.state != "secure" || len(got.keys) != 1 || got.keys[0].PublicKey != "fresh" || postClearCalls.Load() != 1 {
		t.Fatalf("post-clear lookup = %#v (calls=%d), want fresh key loaded once", got, postClearCalls.Load())
	}
}

func TestDNSSECCacheCanceledLoadCtxDoesNotPublish(t *testing.T) {
	base := time.Date(2026, time.December, 19, 12, 0, 0, 0, time.UTC)
	key := dnssecCacheKey{resolver: "udp|192.0.2.53:53|||", zone: "example.test."}
	staleKey := &mdns.DNSKEY{Hdr: testHeader("example.test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256, PublicKey: "stale"}

	cache := dnssecKeyCache{nowFunc: func() time.Time { return base }}
	got := cache.getOrLoad(t.Context(), key, base, func(context.Context) dnssecKeyResult {
		cache.mu.Lock()
		call := cache.inflight[key]
		cache.mu.Unlock()
		if call != nil {
			call.cancel()
		}
		return dnssecKeyResult{keys: []*mdns.DNSKEY{staleKey}, state: "secure", expiresAt: base.Add(5 * time.Minute)}
	})
	if got.state != "secure" {
		t.Fatalf("initiator result = %#v, want secure", got)
	}
	cache.mu.Lock()
	_, cached := cache.entries[key]
	cache.mu.Unlock()
	if cached {
		t.Fatal("result from canceled loadCtx was published to cache")
	}
}

func TestDNSSECCacheTwoWaitersDoNotRepopulateAfterClear(t *testing.T) {
	base := time.Date(2026, time.December, 19, 12, 0, 0, 0, time.UTC)
	key := dnssecCacheKey{resolver: "udp|192.0.2.53:53|||", zone: "example.test."}
	freshKey := &mdns.DNSKEY{Hdr: testHeader("example.test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256, PublicKey: "fresh"}

	cache := dnssecKeyCache{nowFunc: func() time.Time { return base }}
	started := make(chan struct{})
	var waiterReloads atomic.Int64

	resA := make(chan dnssecKeyResult, 1)
	go func() {
		resA <- cache.getOrLoad(t.Context(), key, base, func(loadCtx context.Context) dnssecKeyResult {
			close(started)
			<-loadCtx.Done()
			return dnssecKeyResult{state: "indeterminate", err: loadCtx.Err()}
		})
	}()
	waitForSignal(t, started, "initiator loader start")

	resB := make(chan dnssecKeyResult, 1)
	go func() {
		resB <- cache.getOrLoad(t.Context(), key, base, func(context.Context) dnssecKeyResult {
			waiterReloads.Add(1)
			return dnssecKeyResult{keys: []*mdns.DNSKEY{freshKey}, state: "secure", expiresAt: base.Add(5 * time.Minute)}
		})
	}()
	call1 := waitForDNSSECInflightWaiters(t, &cache, key, 2)

	cache.clear()
	waitForSignal(t, call1.done, "cleared inflight loader exit")
	gotA := waitForDNSSECResult(t, resA, "initiator after clear")
	if gotA.state != "indeterminate" || !errors.Is(gotA.err, context.Canceled) {
		t.Fatalf("initiator result after clear = %#v, want indeterminate context.Canceled", gotA)
	}
	gotB := waitForDNSSECResult(t, resB, "second waiter after clear")
	if gotB.state != "indeterminate" || !errors.Is(gotB.err, context.Canceled) {
		t.Fatalf("second waiter result after clear = %#v, want indeterminate context.Canceled", gotB)
	}
	if got := waiterReloads.Load(); got != 0 {
		t.Fatalf("second waiter reload calls after clear = %d, want 0", got)
	}
	cache.mu.Lock()
	_, repopulated := cache.entries[key]
	cache.mu.Unlock()
	if repopulated {
		t.Fatal("second waiter repopulated dnssecKeyCache after clear()")
	}
}

func TestDNSSECCacheClosePreventsPopulation(t *testing.T) {
	base := time.Date(2026, time.December, 19, 12, 0, 0, 0, time.UTC)
	key := dnssecCacheKey{resolver: "udp|192.0.2.53:53|||", zone: "example.test."}
	freshKey := &mdns.DNSKEY{Hdr: testHeader("example.test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256, PublicKey: "fresh"}

	cache := dnssecKeyCache{nowFunc: func() time.Time { return base }}
	started := make(chan struct{})
	var postCloseCalls atomic.Int64

	resA := make(chan dnssecKeyResult, 1)
	go func() {
		resA <- cache.getOrLoad(t.Context(), key, base, func(loadCtx context.Context) dnssecKeyResult {
			close(started)
			<-loadCtx.Done()
			return dnssecKeyResult{state: "indeterminate", err: loadCtx.Err()}
		})
	}()
	waitForSignal(t, started, "loader before close")

	resB := make(chan dnssecKeyResult, 1)
	go func() {
		resB <- cache.getOrLoad(t.Context(), key, base, func(context.Context) dnssecKeyResult {
			postCloseCalls.Add(1)
			return dnssecKeyResult{keys: []*mdns.DNSKEY{freshKey}, state: "secure", expiresAt: base.Add(5 * time.Minute)}
		})
	}()
	waitForDNSSECInflightWaiters(t, &cache, key, 2)

	cache.close()
	_ = waitForDNSSECResult(t, resA, "initiator after close")
	gotB := waitForDNSSECResult(t, resB, "waiter after close")
	if gotB.state != "indeterminate" || !errors.Is(gotB.err, net.ErrClosed) {
		t.Fatalf("waiter after close = %#v, want indeterminate net.ErrClosed", gotB)
	}

	gotAfter := cache.getOrLoad(t.Context(), key, base, func(context.Context) dnssecKeyResult {
		postCloseCalls.Add(1)
		return dnssecKeyResult{keys: []*mdns.DNSKEY{freshKey}, state: "secure", expiresAt: base.Add(5 * time.Minute)}
	})
	if gotAfter.state != "indeterminate" || !errors.Is(gotAfter.err, net.ErrClosed) || postCloseCalls.Load() != 0 {
		t.Fatalf("post-close lookup = %#v (calls=%d), want net.ErrClosed and 0 calls", gotAfter, postCloseCalls.Load())
	}
	cache.mu.Lock()
	_, populated := cache.entries[key]
	cache.mu.Unlock()
	if populated {
		t.Fatal("closed dnssecKeyCache was populated")
	}
}

func TestDNSSECExpiryRespectsRRSIGOrigTtl(t *testing.T) {
	base := time.Date(2026, time.December, 19, 12, 0, 0, 0, time.UTC)
	keyRR := &mdns.DNSKEY{Hdr: testHeader("example.test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256}
	keyRR.Hdr.Ttl = 300

	t.Run("caps expiry by RRSIG OrigTtl", func(t *testing.T) {
		sig := &mdns.RRSIG{
			Hdr:        testHeader("example.test.", mdns.TypeRRSIG),
			OrigTtl:    15,
			Expiration: uint32(base.Add(time.Hour).Unix()),
		}
		sig.Hdr.Ttl = 300
		if got, want := dnssecExpiry(base, time.Time{}, []mdns.RR{keyRR}, []*mdns.RRSIG{sig}), base.Add(15*time.Second); !got.Equal(want) {
			t.Fatalf("dnssecExpiry(OrigTtl=15) = %s, want %s", got, want)
		}
	})

	t.Run("zero OrigTtl disables caching", func(t *testing.T) {
		sig := &mdns.RRSIG{
			Hdr:        testHeader("example.test.", mdns.TypeRRSIG),
			OrigTtl:    0,
			Expiration: uint32(base.Add(time.Hour).Unix()),
		}
		sig.Hdr.Ttl = 300
		if got := dnssecExpiry(base, time.Time{}, []mdns.RR{keyRR}, []*mdns.RRSIG{sig}); !got.Equal(base) {
			t.Fatalf("dnssecExpiry(OrigTtl=0) = %s, want %s", got, base)
		}
	})

	t.Run("provider caches validated zone bounded by OrigTtl", func(t *testing.T) {
		chain := newSignedTestChain(t)
		// Re-sign example.test. DNSKEY with OrigTtl=15 while serving inflated
		// wire header TTL=300 on both the DNSKEY and RRSIG.
		shortKey := *chain.zoneKey
		shortKey.Hdr.Ttl = 15
		sig := &mdns.RRSIG{
			Hdr:        testHeader("example.test.", mdns.TypeRRSIG),
			Algorithm:  chain.zoneKey.Algorithm,
			KeyTag:     chain.zoneKey.KeyTag(),
			SignerName: "example.test.",
			Inception:  uint32(time.Now().UTC().Add(-time.Hour).Unix()),
			Expiration: uint32(time.Now().UTC().Add(time.Hour).Unix()),
		}
		if err := sig.Sign(chain.zonePriv, []mdns.RR{&shortKey}); err != nil {
			t.Fatal(err)
		}
		if sig.OrigTtl != 15 {
			t.Fatalf("signed RRSIG OrigTtl = %d, want 15", sig.OrigTtl)
		}
		shortKey.Hdr.Ttl = 300
		sig.Hdr.Ttl = 300
		chain.records[rrsetKey("example.test.", mdns.TypeDNSKEY)] = []mdns.RR{&shortKey, sig}
		signedAnswer := chain.signA(t, "host.example.test.", "192.0.2.10")

		nowBase := time.Now().UTC()
		var clockMu sync.Mutex
		clock := nowBase
		var zoneKeyQueries atomic.Int64

		provider := &nativeDNSProvider{
			trustAnchors:  []mdns.DS{*chain.rootDS},
			exchangeSlots: make(chan struct{}, 16),
			dnssecCache: dnssecKeyCache{
				nowFunc: func() time.Time {
					clockMu.Lock()
					defer clockMu.Unlock()
					return clock
				},
			},
			exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
				reply := new(mdns.Msg).SetReply(req)
				q := req.Question[0]
				if q.Qtype == mdns.TypeDNSKEY || q.Qtype == mdns.TypeDS {
					if q.Name == "example.test." && q.Qtype == mdns.TypeDNSKEY {
						zoneKeyQueries.Add(1)
					}
					reply.Answer = chain.records[rrsetKey(q.Name, q.Qtype)]
					return reply, nil, nil
				}
				reply.Answer = signedAnswer
				return reply, nil, nil
			},
		}
		defer provider.Close()

		opts := DNSOptions{
			Types:     []string{"A"},
			Resolvers: []string{"192.0.2.53"},
			EDNS:      EDNSOptions{DNSSEC: true},
		}
		res, err := provider.Query(t.Context(), "host.example.test", opts)
		if err != nil || len(res.Messages) != 1 || res.Messages[0].DNSSEC != "secure" {
			t.Fatalf("initial OrigTtl query = (%#v, %v), want secure", res, err)
		}

		spec := resolverSpec{original: "192.0.2.53", transport: "udp", address: "192.0.2.53:53"}
		cacheKey := dnssecCacheKey{resolver: resolverCacheKey(spec), zone: "example.test."}
		provider.dnssecCache.mu.Lock()
		entry, ok := provider.dnssecCache.entries[cacheKey]
		provider.dnssecCache.mu.Unlock()
		if !ok {
			t.Fatal("expected example.test. entry in dnssecCache")
		}
		if want := nowBase.Add(15 * time.Second); !entry.expiresAt.Equal(want) {
			t.Fatalf("cached example.test. expiresAt = %s, want %s (capped by OrigTtl)", entry.expiresAt, want)
		}

		// Advancing past OrigTtl (15s) must reload example.test. DNSKEY even though
		// wire header TTLs were 300s.
		clockMu.Lock()
		clock = nowBase.Add(20 * time.Second)
		clockMu.Unlock()
		res2, err := provider.Query(t.Context(), "host.example.test", opts)
		if err != nil || len(res2.Messages) != 1 || res2.Messages[0].DNSSEC != "secure" {
			t.Fatalf("post-OrigTtl query = (%#v, %v), want secure", res2, err)
		}
		if got := zoneKeyQueries.Load(); got != 2 {
			t.Fatalf("example.test. DNSKEY queries = %d, want 2 after OrigTtl expiry", got)
		}
	})
}

func TestDNSSECCacheSamplesClockInsideLock(t *testing.T) {
	base := time.Date(2026, time.December, 19, 12, 0, 0, 0, time.UTC)
	key := dnssecCacheKey{resolver: "udp|192.0.2.53:53|||", zone: "example.test."}
	staleKey := &mdns.DNSKEY{Hdr: testHeader("example.test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256, PublicKey: "stale"}
	freshKey := &mdns.DNSKEY{Hdr: testHeader("example.test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256, PublicKey: "fresh"}

	t.Run("lookup samples clock under lock and rejects expired entry", func(t *testing.T) {
		var clockMu sync.Mutex
		clock := base
		var nowCalls atomic.Int64
		var unlockedSample atomic.Bool
		var cache dnssecKeyCache
		cache.nowFunc = func() time.Time {
			if cache.mu.TryLock() {
				cache.mu.Unlock()
				unlockedSample.Store(true)
			}
			nowCalls.Add(1)
			clockMu.Lock()
			defer clockMu.Unlock()
			return clock
		}
		cache.entries = map[dnssecCacheKey]dnssecCacheEntry{
			key: {keys: []*mdns.DNSKEY{staleKey}, expiresAt: base.Add(30 * time.Second)},
		}

		cache.mu.Lock()
		var loaderCalls atomic.Int64
		resCh := make(chan dnssecKeyResult, 1)
		go func() {
			resCh <- cache.getOrLoad(t.Context(), key, base, func(context.Context) dnssecKeyResult {
				loaderCalls.Add(1)
				return dnssecKeyResult{keys: []*mdns.DNSKEY{freshKey}, state: "secure", expiresAt: base.Add(5 * time.Minute)}
			})
		}()
		time.Sleep(15 * time.Millisecond)
		if got := nowCalls.Load(); got != 0 {
			cache.mu.Unlock()
			t.Fatalf("nowFunc called %d times before acquiring cache.mu", got)
		}
		clockMu.Lock()
		clock = base.Add(time.Minute)
		clockMu.Unlock()
		cache.mu.Unlock()

		select {
		case got := <-resCh:
			if got.state != "secure" || len(got.keys) != 1 || got.keys[0].PublicKey != "fresh" {
				t.Fatalf("lookup after in-lock expiry = %#v, want fresh", got)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for lookup")
		}
		if unlockedSample.Load() {
			t.Fatal("cache.nowFunc was called without holding cache.mu")
		}
		if loaderCalls.Load() != 1 {
			t.Fatalf("loader calls = %d, want 1", loaderCalls.Load())
		}
	})

	t.Run("publication samples clock under lock and skips expired result", func(t *testing.T) {
		var clockMu sync.Mutex
		clock := base
		var unlockedSample atomic.Bool
		var cache dnssecKeyCache
		cache.nowFunc = func() time.Time {
			if cache.mu.TryLock() {
				cache.mu.Unlock()
				unlockedSample.Store(true)
			}
			clockMu.Lock()
			defer clockMu.Unlock()
			return clock
		}

		loaderStarted := make(chan struct{})
		releaseLoader := make(chan struct{})
		var releaseOnce sync.Once
		closeRelease := func() { releaseOnce.Do(func() { close(releaseLoader) }) }
		defer closeRelease()
		resCh := make(chan dnssecKeyResult, 1)
		go func() {
			resCh <- cache.getOrLoad(t.Context(), key, base, func(loadCtx context.Context) dnssecKeyResult {
				close(loaderStarted)
				select {
				case <-releaseLoader:
				case <-loadCtx.Done():
					return dnssecKeyResult{state: "indeterminate", err: loadCtx.Err()}
				}
				return dnssecKeyResult{keys: []*mdns.DNSKEY{staleKey}, state: "secure", expiresAt: base.Add(30 * time.Second)}
			})
		}()
		waitForSignal(t, loaderStarted, "loader start")

		cache.mu.Lock()
		closeRelease()
		time.Sleep(15 * time.Millisecond)
		clockMu.Lock()
		clock = base.Add(time.Minute)
		clockMu.Unlock()
		cache.mu.Unlock()

		_ = waitForDNSSECResult(t, resCh, "initiator")
		if unlockedSample.Load() {
			t.Fatal("cache.nowFunc was called without holding cache.mu")
		}
		cache.mu.Lock()
		_, cached := cache.entries[key]
		cache.mu.Unlock()
		if cached {
			t.Fatal("expired result was published after clock advanced before lock acquisition")
		}
	})

	t.Run("waiter consumption samples clock under lock and reloads expired result", func(t *testing.T) {
		var stage atomic.Int32
		var unlockedSample atomic.Bool
		var cache dnssecKeyCache
		cache.nowFunc = func() time.Time {
			if cache.mu.TryLock() {
				cache.mu.Unlock()
				unlockedSample.Store(true)
			}
			switch stage.Load() {
			case 0:
				return base
			case 1:
				if stage.CompareAndSwap(1, 2) {
					return base
				}
				return base.Add(time.Minute)
			default:
				return base.Add(time.Minute)
			}
		}

		started := make(chan struct{})
		release := make(chan struct{})
		var releaseOnce sync.Once
		closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
		defer closeRelease()
		var reloadCalls atomic.Int64

		resA := make(chan dnssecKeyResult, 1)
		go func() {
			resA <- cache.getOrLoad(t.Context(), key, base, func(loadCtx context.Context) dnssecKeyResult {
				close(started)
				select {
				case <-release:
				case <-loadCtx.Done():
					return dnssecKeyResult{state: "indeterminate", err: loadCtx.Err()}
				}
				return dnssecKeyResult{keys: []*mdns.DNSKEY{staleKey}, state: "secure", expiresAt: base.Add(30 * time.Second)}
			})
		}()
		waitForSignal(t, started, "initiator")

		resB := make(chan dnssecKeyResult, 1)
		go func() {
			resB <- cache.getOrLoad(t.Context(), key, base, func(context.Context) dnssecKeyResult {
				reloadCalls.Add(1)
				return dnssecKeyResult{keys: []*mdns.DNSKEY{freshKey}, state: "secure", expiresAt: base.Add(5 * time.Minute)}
			})
		}()
		waitForDNSSECInflightWaiters(t, &cache, key, 2)

		stage.Store(1)
		closeRelease()

		_ = waitForDNSSECResult(t, resA, "initiator")
		gotB := waitForDNSSECResult(t, resB, "waiter")
		if gotB.state != "secure" || len(gotB.keys) != 1 || gotB.keys[0].PublicKey != "fresh" {
			t.Fatalf("waiter result after in-lock expiry = %#v, want fresh", gotB)
		}
		if unlockedSample.Load() {
			t.Fatal("cache.nowFunc was called without holding cache.mu")
		}
		if got := reloadCalls.Load(); got != 1 {
			t.Fatalf("waiter reload calls = %d, want 1", got)
		}
	})
}

func TestDNSSECCacheThreeCallersIndependentFinalFallback(t *testing.T) {
	base := time.Date(2026, time.December, 19, 12, 0, 0, 0, time.UTC)
	key := dnssecCacheKey{resolver: "udp|192.0.2.53:53|||", zone: "example.test."}
	freshKey := &mdns.DNSKEY{Hdr: testHeader("example.test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256, PublicKey: "fresh"}

	cache := dnssecKeyCache{nowFunc: func() time.Time { return base }}
	flight1Started := make(chan struct{})
	releaseFlight1 := make(chan struct{})
	flight2Started := make(chan struct{})
	releaseFlight2 := make(chan struct{})
	var release1Once, release2Once sync.Once
	closeRelease1 := func() { release1Once.Do(func() { close(releaseFlight1) }) }
	closeRelease2 := func() { release2Once.Do(func() { close(releaseFlight2) }) }
	defer closeRelease1()
	defer closeRelease2()

	errFlight1 := errors.New("flight 1 failed")
	errFlight2 := errors.New("flight 2 failed")
	var loaderCalls atomic.Int64
	var retryLoaderCalls atomic.Int64

	resA := make(chan dnssecKeyResult, 1)
	go func() {
		resA <- cache.getOrLoad(t.Context(), key, base, func(loadCtx context.Context) dnssecKeyResult {
			loaderCalls.Add(1)
			close(flight1Started)
			select {
			case <-releaseFlight1:
			case <-loadCtx.Done():
				return dnssecKeyResult{state: "indeterminate", err: loadCtx.Err()}
			}
			return dnssecKeyResult{state: "indeterminate", err: errFlight1}
		})
	}()
	waitForSignal(t, flight1Started, "flight 1 start")

	retryLoader := func(loadCtx context.Context) dnssecKeyResult {
		loaderCalls.Add(1)
		if retryLoaderCalls.Add(1) == 1 {
			close(flight2Started)
			select {
			case <-releaseFlight2:
			case <-loadCtx.Done():
				return dnssecKeyResult{state: "indeterminate", err: loadCtx.Err()}
			}
			return dnssecKeyResult{state: "indeterminate", err: errFlight2}
		}
		return dnssecKeyResult{keys: []*mdns.DNSKEY{freshKey}, state: "secure", expiresAt: base.Add(5 * time.Minute)}
	}

	resB := make(chan dnssecKeyResult, 1)
	resC := make(chan dnssecKeyResult, 1)
	go func() { resB <- cache.getOrLoad(t.Context(), key, base, retryLoader) }()
	go func() { resC <- cache.getOrLoad(t.Context(), key, base, retryLoader) }()
	waitForDNSSECInflightWaiters(t, &cache, key, 3)

	closeRelease1()
	gotA := waitForDNSSECResult(t, resA, "caller A")
	if gotA.state != "indeterminate" || !errors.Is(gotA.err, errFlight1) {
		t.Fatalf("caller A result = %#v, want flight 1 error", gotA)
	}

	waitForSignal(t, flight2Started, "flight 2 start")
	waitForDNSSECInflightWaiters(t, &cache, key, 2)
	closeRelease2()

	gotB := waitForDNSSECResult(t, resB, "caller B")
	gotC := waitForDNSSECResult(t, resC, "caller C")

	flight2Failures := 0
	fallbackSuccesses := 0
	for _, got := range []dnssecKeyResult{gotB, gotC} {
		if got.state == "indeterminate" && errors.Is(got.err, errFlight2) {
			flight2Failures++
		}
		if got.state == "secure" && got.err == nil && len(got.keys) == 1 && got.keys[0].PublicKey == "fresh" {
			fallbackSuccesses++
		}
	}
	if flight2Failures != 1 || fallbackSuccesses != 1 {
		t.Fatalf("waiter outcomes = (%#v, %#v), want one flight 2 failure and one independent fallback success", gotB, gotC)
	}
	if got := loaderCalls.Load(); got != 3 {
		t.Fatalf("total loader calls = %d, want 3 (flight 1 + flight 2 + independent final fallback)", got)
	}
	cache.mu.Lock()
	remainingInflight := len(cache.inflight)
	cache.mu.Unlock()
	if remainingInflight != 0 {
		t.Fatalf("remaining inflight entries = %d, want 0", remainingInflight)
	}
}

type signedZoneView struct {
	zoneKey  *mdns.DNSKEY
	zonePriv crypto.Signer
	records  map[string][]mdns.RR
}

func (v *signedZoneView) signRR(t *testing.T, rr mdns.RR) []mdns.RR {
	t.Helper()
	now := time.Now().UTC()
	sig := &mdns.RRSIG{
		Hdr:        testHeader(rr.Header().Name, mdns.TypeRRSIG),
		Algorithm:  v.zoneKey.Algorithm,
		KeyTag:     v.zoneKey.KeyTag(),
		SignerName: v.zoneKey.Hdr.Name,
		Inception:  uint32(now.Add(-time.Hour).Unix()),
		Expiration: uint32(now.Add(time.Hour).Unix()),
	}
	if err := sig.Sign(v.zonePriv, []mdns.RR{rr}); err != nil {
		t.Fatal(err)
	}
	return []mdns.RR{rr, sig}
}

func newDualViewSignedZone(t *testing.T) (*mdns.DS, *signedZoneView, *signedZoneView) {
	t.Helper()
	now := time.Now().UTC()
	makeZone := func(zone string) (*mdns.DNSKEY, crypto.Signer) {
		key := &mdns.DNSKEY{Hdr: testHeader(zone, mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256}
		priv, err := key.Generate(256)
		if err != nil {
			t.Fatal(err)
		}
		return key, priv.(crypto.Signer)
	}
	sign := func(signer *mdns.DNSKEY, priv crypto.Signer, rrs []mdns.RR) *mdns.RRSIG {
		sig := &mdns.RRSIG{
			Hdr:        testHeader(rrs[0].Header().Name, mdns.TypeRRSIG),
			Algorithm:  signer.Algorithm,
			KeyTag:     signer.KeyTag(),
			SignerName: signer.Hdr.Name,
			Inception:  uint32(now.Add(-time.Hour).Unix()),
			Expiration: uint32(now.Add(time.Hour).Unix()),
		}
		if err := sig.Sign(priv, rrs); err != nil {
			t.Fatal(err)
		}
		return sig
	}

	rootKey, rootPriv := makeZone(".")
	tldKey, tldPriv := makeZone("test.")
	tldDS := tldKey.ToDS(mdns.SHA256)

	buildView := func() *signedZoneView {
		zoneKey, zonePriv := makeZone("example.test.")
		zoneDS := zoneKey.ToDS(mdns.SHA256)
		return &signedZoneView{
			zoneKey:  zoneKey,
			zonePriv: zonePriv,
			records: map[string][]mdns.RR{
				rrsetKey(".", mdns.TypeDNSKEY):             {rootKey, sign(rootKey, rootPriv, []mdns.RR{rootKey})},
				rrsetKey("test.", mdns.TypeDS):             {tldDS, sign(rootKey, rootPriv, []mdns.RR{tldDS})},
				rrsetKey("test.", mdns.TypeDNSKEY):         {tldKey, sign(tldKey, tldPriv, []mdns.RR{tldKey})},
				rrsetKey("example.test.", mdns.TypeDS):     {zoneDS, sign(tldKey, tldPriv, []mdns.RR{zoneDS})},
				rrsetKey("example.test.", mdns.TypeDNSKEY): {zoneKey, sign(zoneKey, zonePriv, []mdns.RR{zoneKey})},
			},
		}
	}

	return rootKey.ToDS(mdns.SHA256), buildView(), buildView()
}

func requestSelectsSecondDNSSECView(req *mdns.Msg) bool {
	opt := req.IsEdns0()
	if opt == nil {
		return false
	}
	for _, option := range opt.Option {
		switch value := option.(type) {
		case *mdns.EDNS0_SUBNET:
			if value.Address.Equal(net.ParseIP("203.0.113.0")) {
				return true
			}
		case *mdns.EDNS0_COOKIE:
			if value.Cookie == "0102030405060708" {
				return true
			}
		}
	}
	return false
}

func TestDNSSECSharedCacheBypassedForECSAndCookieViews(t *testing.T) {
	rootDS, view1, view2 := newDualViewSignedZone(t)
	view1Alias := append(
		view1.signRR(t, testCNAME("alias.example.test.", "host.example.test.")),
		view1.signRR(t, testA("host.example.test.", "192.0.2.11"))...,
	)
	view1Host := view1.signRR(t, testA("host.example.test.", "192.0.2.11"))
	view2Host := view2.signRR(t, testA("host.example.test.", "192.0.2.22"))

	var view1ZoneKeyQueries atomic.Int64
	var view2ZoneKeyQueries atomic.Int64
	provider := &nativeDNSProvider{
		trustAnchors:  []mdns.DS{*rootDS},
		exchangeSlots: make(chan struct{}, 16),
		exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
			reply := new(mdns.Msg).SetReply(req)
			q := req.Question[0]
			secondView := requestSelectsSecondDNSSECView(req)
			if q.Qtype == mdns.TypeDNSKEY || q.Qtype == mdns.TypeDS {
				if secondView {
					if q.Name == "example.test." && q.Qtype == mdns.TypeDNSKEY {
						view2ZoneKeyQueries.Add(1)
					}
					reply.Answer = view2.records[rrsetKey(q.Name, q.Qtype)]
					return reply, nil, nil
				}
				if q.Name == "example.test." && q.Qtype == mdns.TypeDNSKEY {
					view1ZoneKeyQueries.Add(1)
				}
				reply.Answer = view1.records[rrsetKey(q.Name, q.Qtype)]
				return reply, nil, nil
			}
			if secondView {
				reply.Answer = view2Host
				return reply, nil, nil
			}
			if q.Name == "alias.example.test." {
				reply.Answer = view1Alias
				return reply, nil, nil
			}
			reply.Answer = view1Host
			return reply, nil, nil
		},
	}
	defer provider.Close()

	// ECS view 1 with CNAME + A in the same answer: bypasses shared cache while
	// still reusing per-validation validator.zones (only one example.test. DNSKEY lookup).
	res1, err := provider.Query(t.Context(), "alias.example.test", DNSOptions{
		Types:     []string{"A"},
		Resolvers: []string{"192.0.2.53"},
		EDNS:      EDNSOptions{DNSSEC: true, ECS: "198.51.100.0/24"},
	})
	if err != nil || len(res1.Messages) != 1 || res1.Messages[0].DNSSEC != "secure" || !hasDNSRecord(res1.Messages[0].Answer, "host.example.test", "A", "192.0.2.11") {
		t.Fatalf("ECS view 1 query = (%#v, %v), want secure 192.0.2.11", res1, err)
	}
	if got := view1ZoneKeyQueries.Load(); got != 1 {
		t.Fatalf("ECS view 1 example.test. DNSKEY queries = %d, want 1 (validator.zones reused across CNAME+A)", got)
	}

	// Consecutive ECS view 2 for the same zone must validate against view 2's keys.
	res2, err := provider.Query(t.Context(), "host.example.test", DNSOptions{
		Types:     []string{"A"},
		Resolvers: []string{"192.0.2.53"},
		EDNS:      EDNSOptions{DNSSEC: true, ECS: "203.0.113.0/24"},
	})
	if err != nil || len(res2.Messages) != 1 || res2.Messages[0].DNSSEC != "secure" || !hasDNSRecord(res2.Messages[0].Answer, "host.example.test", "A", "192.0.2.22") {
		t.Fatalf("ECS view 2 query = (%#v, %v), want secure 192.0.2.22", res2, err)
	}
	if got := view2ZoneKeyQueries.Load(); got != 1 {
		t.Fatalf("ECS view 2 example.test. DNSKEY queries = %d, want 1", got)
	}
	provider.dnssecCache.mu.Lock()
	entriesAfterECS := len(provider.dnssecCache.entries)
	provider.dnssecCache.mu.Unlock()
	if entriesAfterECS != 0 {
		t.Fatalf("shared dnssecCache entries after ECS queries = %d, want 0", entriesAfterECS)
	}

	// Populate the shared cache with a default (non-ECS, non-Cookie) query for view 1.
	defaultOpts := DNSOptions{
		Types:     []string{"A"},
		Resolvers: []string{"192.0.2.53"},
		EDNS:      EDNSOptions{DNSSEC: true},
	}
	resDefault1, err := provider.Query(t.Context(), "host.example.test", defaultOpts)
	if err != nil || len(resDefault1.Messages) != 1 || resDefault1.Messages[0].DNSSEC != "secure" {
		t.Fatalf("default view 1 query = (%#v, %v), want secure", resDefault1, err)
	}

	// With view 1 cached, both ECS and Cookie queries selecting view 2 must bypass
	// the shared cache and validate cleanly against view 2.
	res2AfterCache, err := provider.Query(t.Context(), "host.example.test", DNSOptions{
		Types:     []string{"A"},
		Resolvers: []string{"192.0.2.53"},
		EDNS:      EDNSOptions{DNSSEC: true, ECS: "203.0.113.0/24"},
	})
	if err != nil || len(res2AfterCache.Messages) != 1 || res2AfterCache.Messages[0].DNSSEC != "secure" || !hasDNSRecord(res2AfterCache.Messages[0].Answer, "host.example.test", "A", "192.0.2.22") {
		t.Fatalf("ECS view 2 after shared cache populated = (%#v, %v), want secure 192.0.2.22", res2AfterCache, err)
	}
	resCookie, err := provider.Query(t.Context(), "host.example.test", DNSOptions{
		Types:     []string{"A"},
		Resolvers: []string{"192.0.2.53"},
		EDNS:      EDNSOptions{DNSSEC: true, Cookie: "0102030405060708"},
	})
	if err != nil || len(resCookie.Messages) != 1 || resCookie.Messages[0].DNSSEC != "secure" || !hasDNSRecord(resCookie.Messages[0].Answer, "host.example.test", "A", "192.0.2.22") {
		t.Fatalf("Cookie view 2 after shared cache populated = (%#v, %v), want secure 192.0.2.22", resCookie, err)
	}

	// Subsequent default query still hits the intact shared cache for view 1.
	beforeDefault2 := view1ZoneKeyQueries.Load()
	resDefault2, err := provider.Query(t.Context(), "host.example.test", defaultOpts)
	if err != nil || len(resDefault2.Messages) != 1 || resDefault2.Messages[0].DNSSEC != "secure" {
		t.Fatalf("second default view 1 query = (%#v, %v), want secure", resDefault2, err)
	}
	if got := view1ZoneKeyQueries.Load(); got != beforeDefault2 {
		t.Fatalf("second default view 1 DNSKEY queries = %d, want %d (shared cache hit)", got, beforeDefault2)
	}
}

func TestDNSSECKeyRolloverRefreshesCachedZoneKeys(t *testing.T) {
	rootDS, view1, view2 := newDualViewSignedZone(t)
	view1Host := view1.signRR(t, testA("host.example.test.", "192.0.2.11"))
	view2Host := view2.signRR(t, testA("host.example.test.", "192.0.2.22"))

	var activeView atomic.Int32
	activeView.Store(1)
	var zoneKeyQueries atomic.Int64

	provider := &nativeDNSProvider{
		trustAnchors:  []mdns.DS{*rootDS},
		exchangeSlots: make(chan struct{}, 16),
		exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
			reply := new(mdns.Msg).SetReply(req)
			q := req.Question[0]
			view := view1
			answer := view1Host
			if activeView.Load() == 2 {
				view = view2
				answer = view2Host
			}
			if q.Qtype == mdns.TypeDNSKEY || q.Qtype == mdns.TypeDS {
				if q.Name == "example.test." && q.Qtype == mdns.TypeDNSKEY {
					zoneKeyQueries.Add(1)
				}
				reply.Answer = view.records[rrsetKey(q.Name, q.Qtype)]
				return reply, nil, nil
			}
			reply.Answer = answer
			return reply, nil, nil
		},
	}
	defer provider.Close()

	opts := DNSOptions{
		Types:     []string{"A"},
		Resolvers: []string{"192.0.2.53"},
		EDNS:      EDNSOptions{DNSSEC: true},
	}
	res1, err := provider.Query(t.Context(), "host.example.test", opts)
	if err != nil || len(res1.Messages) != 1 || res1.Messages[0].DNSSEC != "secure" || !hasDNSRecord(res1.Messages[0].Answer, "host.example.test", "A", "192.0.2.11") {
		t.Fatalf("view 1 query = (%#v, %v), want secure 192.0.2.11", res1, err)
	}
	spec := resolverSpec{original: "192.0.2.53", transport: "udp", address: "192.0.2.53:53"}
	cacheKey := dnssecCacheKey{resolver: resolverCacheKey(spec), zone: "example.test."}
	provider.dnssecCache.mu.Lock()
	v1Entry, ok := provider.dnssecCache.entries[cacheKey]
	provider.dnssecCache.mu.Unlock()
	if !ok || v1Entry.version == 0 {
		t.Fatalf("cached view 1 entry = (%#v, %t), want positive version", v1Entry, ok)
	}

	// Switch resolver to view 2 without ECS/Cookie before cache expiry.
	activeView.Store(2)
	res2, err := provider.Query(t.Context(), "host.example.test", opts)
	if err != nil || len(res2.Messages) != 1 || res2.Messages[0].DNSSEC != "secure" || !hasDNSRecord(res2.Messages[0].Answer, "host.example.test", "A", "192.0.2.22") {
		t.Fatalf("post-rollover view 2 query = (%#v, %v), want secure 192.0.2.22", res2, err)
	}
	provider.dnssecCache.mu.Lock()
	v2Entry, ok := provider.dnssecCache.entries[cacheKey]
	provider.dnssecCache.mu.Unlock()
	if !ok || v2Entry.version <= v1Entry.version {
		t.Fatalf("refreshed view 2 entry version = %d (ok=%t), want > %d", v2Entry.version, ok, v1Entry.version)
	}
	if got := zoneKeyQueries.Load(); got != 2 {
		t.Fatalf("example.test. DNSKEY queries after rollover = %d, want 2", got)
	}

	// Subsequent query reuses the refreshed view 2 entry without reloading.
	res3, err := provider.Query(t.Context(), "host.example.test", opts)
	if err != nil || len(res3.Messages) != 1 || res3.Messages[0].DNSSEC != "secure" || !hasDNSRecord(res3.Messages[0].Answer, "host.example.test", "A", "192.0.2.22") {
		t.Fatalf("cached view 2 query = (%#v, %v), want secure 192.0.2.22", res3, err)
	}
	if got := zoneKeyQueries.Load(); got != 2 {
		t.Fatalf("example.test. DNSKEY queries after cached view 2 hit = %d, want 2", got)
	}
}

func TestDNSSECKeyRolloverCoalescesConcurrentRefreshes(t *testing.T) {
	rootDS, view1, view2 := newDualViewSignedZone(t)
	view1Host := view1.signRR(t, testA("host.example.test.", "192.0.2.11"))
	const concurrency = 8
	view2Answers := make(map[string][]mdns.RR, concurrency)
	for i := 0; i < concurrency; i++ {
		name := fmt.Sprintf("host%d.example.test.", i)
		view2Answers[name] = view2.signRR(t, testA(name, fmt.Sprintf("192.0.2.%d", 30+i)))
	}

	var activeView atomic.Int32
	activeView.Store(1)
	var view2ZoneKeyQueries atomic.Int64
	refreshStarted := make(chan struct{})
	var startedOnce sync.Once
	releaseRefresh := make(chan struct{})
	var releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(releaseRefresh) }) }
	defer closeRelease()

	provider := &nativeDNSProvider{
		trustAnchors:  []mdns.DS{*rootDS},
		exchangeSlots: make(chan struct{}, 16),
		exchangeFunc: func(reqCtx context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
			reply := new(mdns.Msg).SetReply(req)
			q := req.Question[0]
			if activeView.Load() == 1 {
				if q.Qtype == mdns.TypeDNSKEY || q.Qtype == mdns.TypeDS {
					reply.Answer = view1.records[rrsetKey(q.Name, q.Qtype)]
					return reply, nil, nil
				}
				reply.Answer = view1Host
				return reply, nil, nil
			}
			if q.Qtype == mdns.TypeDNSKEY || q.Qtype == mdns.TypeDS {
				if q.Name == "example.test." && q.Qtype == mdns.TypeDNSKEY {
					if view2ZoneKeyQueries.Add(1) == 1 {
						startedOnce.Do(func() { close(refreshStarted) })
						select {
						case <-releaseRefresh:
						case <-reqCtx.Done():
							return nil, nil, reqCtx.Err()
						}
					}
				}
				reply.Answer = view2.records[rrsetKey(q.Name, q.Qtype)]
				return reply, nil, nil
			}
			reply.Answer = view2Answers[q.Name]
			return reply, nil, nil
		},
	}
	defer provider.Close()

	opts := DNSOptions{
		Types:     []string{"A"},
		Resolvers: []string{"192.0.2.53"},
		EDNS:      EDNSOptions{DNSSEC: true},
	}
	if res, err := provider.Query(t.Context(), "host.example.test", opts); err != nil || len(res.Messages) != 1 || res.Messages[0].DNSSEC != "secure" {
		t.Fatalf("initial view 1 query = (%#v, %v), want secure", res, err)
	}

	activeView.Store(2)
	spec := resolverSpec{original: "192.0.2.53", transport: "udp", address: "192.0.2.53:53"}
	cacheKey := dnssecCacheKey{resolver: resolverCacheKey(spec), zone: "example.test."}

	var group sync.WaitGroup
	errs := make(chan error, concurrency)
	for i := 0; i < concurrency; i++ {
		group.Add(1)
		go func(i int) {
			defer group.Done()
			name := fmt.Sprintf("host%d.example.test", i)
			wantIP := fmt.Sprintf("192.0.2.%d", 30+i)
			res, err := provider.Query(t.Context(), name, opts)
			if err != nil {
				errs <- err
				return
			}
			if len(res.Messages) != 1 || res.Messages[0].DNSSEC != "secure" || !hasDNSRecord(res.Messages[0].Answer, name, "A", wantIP) {
				errs <- fmt.Errorf("%s result = %#v, want secure %s", name, res.Messages, wantIP)
			}
		}(i)
	}

	waitForSignal(t, refreshStarted, "rollover refresh start")
	waitForDNSSECInflightWaiters(t, &provider.dnssecCache, cacheKey, concurrency)
	closeRelease()

	group.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if got := view2ZoneKeyQueries.Load(); got != 1 {
		t.Fatalf("concurrent rollover example.test. DNSKEY queries = %d, want 1 (coalesced refresh)", got)
	}
}

func newPrimedParentRollover(t *testing.T, refreshRcode func(context.Context) int) (*nativeDNSProvider, DNSOptions, *atomic.Int64) {
	t.Helper()
	now := time.Now().UTC()
	makeZone := func(zone string) (*mdns.DNSKEY, crypto.Signer) {
		key := &mdns.DNSKEY{Hdr: testHeader(zone, mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256}
		priv, err := key.Generate(256)
		if err != nil {
			t.Fatal(err)
		}
		return key, priv.(crypto.Signer)
	}
	sign := func(signer *mdns.DNSKEY, priv crypto.Signer, rrs []mdns.RR) *mdns.RRSIG {
		sig := &mdns.RRSIG{
			Hdr:        testHeader(rrs[0].Header().Name, mdns.TypeRRSIG),
			Algorithm:  signer.Algorithm,
			KeyTag:     signer.KeyTag(),
			SignerName: signer.Hdr.Name,
			Inception:  uint32(now.Add(-time.Hour).Unix()),
			Expiration: uint32(now.Add(time.Hour).Unix()),
		}
		if err := sig.Sign(priv, rrs); err != nil {
			t.Fatal(err)
		}
		return sig
	}

	rootKey, rootPriv := makeZone(".")
	tldKey1, tldPriv1 := makeZone("test.")
	tldKey2, tldPriv2 := makeZone("test.")
	child1Key, child1Priv := makeZone("one.test.")
	child2Key, child2Priv := makeZone("two.test.")

	tldDS1, tldDS2 := tldKey1.ToDS(mdns.SHA256), tldKey2.ToDS(mdns.SHA256)
	child1DS, child2DS := child1Key.ToDS(mdns.SHA256), child2Key.ToDS(mdns.SHA256)
	child1A := testA("host.one.test.", "192.0.2.41")
	child2A := testA("host.two.test.", "192.0.2.42")

	records := map[string][]mdns.RR{
		rrsetKey(".", mdns.TypeDNSKEY):         {rootKey, sign(rootKey, rootPriv, []mdns.RR{rootKey})},
		rrsetKey("one.test.", mdns.TypeDS):     {child1DS, sign(tldKey1, tldPriv1, []mdns.RR{child1DS})},
		rrsetKey("one.test.", mdns.TypeDNSKEY): {child1Key, sign(child1Key, child1Priv, []mdns.RR{child1Key})},
		rrsetKey("two.test.", mdns.TypeDS):     {child2DS, sign(tldKey2, tldPriv2, []mdns.RR{child2DS})},
		rrsetKey("two.test.", mdns.TypeDNSKEY): {child2Key, sign(child2Key, child2Priv, []mdns.RR{child2Key})},
		rrsetKey("host.one.test.", mdns.TypeA): {child1A, sign(child1Key, child1Priv, []mdns.RR{child1A})},
		rrsetKey("host.two.test.", mdns.TypeA): {child2A, sign(child2Key, child2Priv, []mdns.RR{child2A})},
	}

	tldDNSKEY1 := []mdns.RR{tldKey1, sign(tldKey1, tldPriv1, []mdns.RR{tldKey1})}
	tldDNSKEY2 := []mdns.RR{tldKey2, sign(tldKey2, tldPriv2, []mdns.RR{tldKey2})}
	tldDSAnswer1 := []mdns.RR{tldDS1, sign(rootKey, rootPriv, []mdns.RR{tldDS1})}
	tldDSAnswer2 := []mdns.RR{tldDS2, sign(rootKey, rootPriv, []mdns.RR{tldDS2})}

	var tldView atomic.Int32
	tldView.Store(1)
	var tldDNSKEYQueries atomic.Int64

	provider := &nativeDNSProvider{
		trustAnchors:  []mdns.DS{*rootKey.ToDS(mdns.SHA256)},
		exchangeSlots: make(chan struct{}, 16),
		exchangeFunc: func(ctx context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
			reply := new(mdns.Msg).SetReply(req)
			q := req.Question[0]
			switch {
			case q.Name == "test." && q.Qtype == mdns.TypeDNSKEY:
				tldDNSKEYQueries.Add(1)
				if tldView.Load() == 2 {
					if refreshRcode != nil {
						reply.Rcode = refreshRcode(ctx)
						if reply.Rcode != mdns.RcodeSuccess {
							return reply, nil, nil
						}
					}
					reply.Answer = tldDNSKEY2
				} else {
					reply.Answer = tldDNSKEY1
				}
			case q.Name == "test." && q.Qtype == mdns.TypeDS:
				if tldView.Load() == 2 {
					reply.Answer = tldDSAnswer2
				} else {
					reply.Answer = tldDSAnswer1
				}
			default:
				reply.Answer = records[rrsetKey(q.Name, q.Qtype)]
			}
			return reply, nil, nil
		},
	}
	t.Cleanup(func() { _ = provider.Close() })

	opts := DNSOptions{Types: []string{"A"}, Resolvers: []string{"192.0.2.53"}, EDNS: EDNSOptions{DNSSEC: true}}
	if res, err := provider.Query(t.Context(), "host.one.test", opts); err != nil || len(res.Messages) != 1 || res.Messages[0].DNSSEC != "secure" {
		t.Fatalf("initial one.test query = (%#v, %v), want secure", res, err)
	}

	// Rotate test. parent key before cache expiry; two.test. DS is signed by tldKey2.
	tldView.Store(2)
	return provider, opts, &tldDNSKEYQueries
}

func TestDNSSECParentKeyRolloverRefreshesCachedParentForDS(t *testing.T) {
	provider, opts, tldDNSKEYQueries := newPrimedParentRollover(t, nil)
	res2, err := provider.Query(t.Context(), "host.two.test", opts)
	if err != nil || len(res2.Messages) != 1 || res2.Messages[0].DNSSEC != "secure" {
		t.Fatalf("post-parent-rollover two.test query = (%#v, %v), want secure", res2, err)
	}
	if got := tldDNSKEYQueries.Load(); got != 2 {
		t.Fatalf("test. DNSKEY queries = %d, want 2 (initial + coalesced DS parent refresh)", got)
	}
}

func TestDNSSECFailedParentRefreshSharedByChildWaiters(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	provider, opts, parentQueries := newPrimedParentRollover(t, func(ctx context.Context) int {
		once.Do(func() { close(started) })
		select {
		case <-release:
		case <-ctx.Done():
		}
		return mdns.RcodeServerFailure
	})
	specs, err := parseResolverSpecs(opts.Resolvers)
	if err != nil {
		t.Fatal(err)
	}
	key := dnssecCacheKey{resolver: resolverCacheKey(specs[0]), zone: "two.test."}
	const callers = 8
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	results := make(chan error, callers)
	for range callers {
		go func() {
			res, err := provider.Query(ctx, "host.two.test", opts)
			if err == nil && (len(res.Messages) != 1 || res.Messages[0].DNSSEC != "indeterminate") {
				err = fmt.Errorf("expected indeterminate DNSSEC after parent SERVFAIL, got %#v", res.Messages)
			}
			results <- err
		}()
	}
	waitForSignal(t, started, "parent DNSKEY refresh")
	waitForDNSSECInflightWaiters(t, &provider.dnssecCache, key, callers)
	unblock()
	for range callers {
		select {
		case err := <-results:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("timed out waiting for child validation")
		}
	}
	if got := parentQueries.Load(); got != 2 {
		t.Fatalf("test. DNSKEY queries = %d, want one initial query and one failed refresh", got)
	}
}

func TestDNSSECCacheLoaderAbnormalExitClosesDoneAndCleansInflight(t *testing.T) {
	base := time.Date(2026, time.December, 19, 12, 0, 0, 0, time.UTC)
	key := dnssecCacheKey{resolver: "udp|192.0.2.53:53|||", zone: "example.test."}
	cache := dnssecKeyCache{nowFunc: func() time.Time { return base }}

	resCh := make(chan dnssecKeyResult, 1)
	go func() {
		resCh <- cache.getOrLoad(t.Context(), key, base, func(context.Context) dnssecKeyResult {
			runtime.Goexit()
			return dnssecKeyResult{}
		})
	}()

	got := waitForDNSSECResult(t, resCh, "aborted loader result")
	if got.state != "indeterminate" || got.err == nil {
		t.Fatalf("aborted loader result = %#v, want indeterminate error", got)
	}
	cache.mu.Lock()
	remaining := len(cache.inflight)
	cache.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("remaining inflight entries after loader exit = %d, want 0", remaining)
	}
}

func TestDNSSECKeyRolloverFailedRefreshCoalescesWithoutRetry(t *testing.T) {
	rootDS, view1, view2 := newDualViewSignedZone(t)
	view1Host := view1.signRR(t, testA("host.example.test.", "192.0.2.11"))
	const concurrency = 8
	view2Answers := make(map[string][]mdns.RR, concurrency)
	for i := 0; i < concurrency; i++ {
		name := fmt.Sprintf("fail%d.example.test.", i)
		view2Answers[name] = view2.signRR(t, testA(name, fmt.Sprintf("192.0.2.%d", 40+i)))
	}

	var activeView atomic.Int32
	activeView.Store(1)
	var refreshDNSKEYQueries atomic.Int64
	refreshStarted := make(chan struct{})
	var startedOnce sync.Once
	releaseRefresh := make(chan struct{})
	var releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(releaseRefresh) }) }
	defer closeRelease()

	provider := &nativeDNSProvider{
		trustAnchors:  []mdns.DS{*rootDS},
		exchangeSlots: make(chan struct{}, 16),
		exchangeFunc: func(reqCtx context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
			reply := new(mdns.Msg).SetReply(req)
			q := req.Question[0]
			if activeView.Load() == 1 {
				if q.Qtype == mdns.TypeDNSKEY || q.Qtype == mdns.TypeDS {
					reply.Answer = view1.records[rrsetKey(q.Name, q.Qtype)]
					return reply, nil, nil
				}
				reply.Answer = view1Host
				return reply, nil, nil
			}
			if q.Qtype == mdns.TypeDNSKEY && q.Name == "example.test." {
				if refreshDNSKEYQueries.Add(1) == 1 {
					startedOnce.Do(func() { close(refreshStarted) })
					select {
					case <-releaseRefresh:
					case <-reqCtx.Done():
						return nil, nil, reqCtx.Err()
					}
				}
				reply.Rcode = mdns.RcodeServerFailure
				return reply, nil, nil
			}
			if q.Qtype == mdns.TypeDNSKEY || q.Qtype == mdns.TypeDS {
				reply.Answer = view2.records[rrsetKey(q.Name, q.Qtype)]
				return reply, nil, nil
			}
			reply.Answer = view2Answers[q.Name]
			return reply, nil, nil
		},
	}
	defer provider.Close()

	opts := DNSOptions{
		Types:     []string{"A"},
		Resolvers: []string{"192.0.2.53"},
		EDNS:      EDNSOptions{DNSSEC: true},
	}
	if res, err := provider.Query(t.Context(), "host.example.test", opts); err != nil || len(res.Messages) != 1 || res.Messages[0].DNSSEC != "secure" {
		t.Fatalf("initial view 1 query = (%#v, %v), want secure", res, err)
	}

	activeView.Store(2)
	spec := resolverSpec{original: "192.0.2.53", transport: "udp", address: "192.0.2.53:53"}
	cacheKey := dnssecCacheKey{resolver: resolverCacheKey(spec), zone: "example.test."}

	var group sync.WaitGroup
	errs := make(chan error, concurrency)
	for i := 0; i < concurrency; i++ {
		group.Add(1)
		go func(i int) {
			defer group.Done()
			name := fmt.Sprintf("fail%d.example.test", i)
			res, err := provider.Query(t.Context(), name, opts)
			if err != nil {
				errs <- err
				return
			}
			if len(res.Messages) != 1 || res.Messages[0].DNSSEC != "indeterminate" {
				errs <- fmt.Errorf("%s DNSSEC = %#v, want indeterminate after failed refresh", name, res.Messages)
			}
		}(i)
	}

	waitForSignal(t, refreshStarted, "failed rollover refresh start")
	waitForDNSSECInflightWaiters(t, &provider.dnssecCache, cacheKey, concurrency)
	closeRelease()

	group.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if got := refreshDNSKEYQueries.Load(); got != 1 {
		t.Fatalf("failed rollover example.test. DNSKEY queries = %d, want 1 (single coalesced refresh attempt)", got)
	}
}

func TestDNSSECRetryVerifyWithRefreshRejectsExpiredAlreadyRefreshedZone(t *testing.T) {
	rootDS, _, view2 := newDualViewSignedZone(t)
	signed := view2.signRR(t, testA("host.example.test.", "192.0.2.22"))
	records := []mdns.RR{signed[0]}
	sig := signed[1].(*mdns.RRSIG)

	base := time.Now().UTC()
	var clockMu sync.Mutex
	clock := base
	var exchanges atomic.Int64

	provider := &nativeDNSProvider{
		trustAnchors:  []mdns.DS{*rootDS},
		exchangeSlots: make(chan struct{}, 16),
		dnssecCache: dnssecKeyCache{
			nowFunc: func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return clock
			},
		},
		exchangeFunc: func(_ context.Context, _ *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
			exchanges.Add(1)
			return nil, nil, errors.New("unexpected network exchange")
		},
	}
	defer provider.Close()

	spec := resolverSpec{original: "192.0.2.53", transport: "udp", address: "192.0.2.53:53"}
	validator := &dnssecValidator{
		provider:  provider,
		resolver:  spec,
		options:   DNSOptions{EDNS: EDNSOptions{DNSSEC: true}},
		zones:     map[string]dnssecKeyResult{"example.test.": {keys: []*mdns.DNSKEY{view2.zoneKey}, state: "secure", expiresAt: base.Add(10 * time.Second)}},
		refreshed: map[string]bool{"example.test.": true},
		now:       base,
	}
	candidates := []dnssecRefreshCandidate{{sig: sig, seenVersion: 1}}

	verified, _, err := validator.retryVerifyWithRefresh(t.Context(), records, candidates, 0)
	if verified == nil || err != nil {
		t.Fatalf("before expiry retryVerifyWithRefresh = (%v, %v), want verified signature", verified, err)
	}

	clockMu.Lock()
	clock = base.Add(20 * time.Second)
	clockMu.Unlock()

	verified, _, err = validator.retryVerifyWithRefresh(t.Context(), records, candidates, 0)
	if verified != nil || err == nil {
		t.Fatalf("after expiry retryVerifyWithRefresh = (%v, %v), want nil signature with expiry error", verified, err)
	}
	if _, exists := validator.zones["example.test."]; exists {
		t.Fatal("expired already-refreshed entry was not evicted from validator.zones")
	}
	if got := exchanges.Load(); got != 0 {
		t.Fatalf("network exchanges on already-refreshed expired zone = %d, want 0", got)
	}
}

func TestDNSSECNormalLookupJoiningFailedRolloverRefreshDoesNotRetry(t *testing.T) {
	rootDS, view1, view2 := newDualViewSignedZone(t)
	view1Host := view1.signRR(t, testA("host.example.test.", "192.0.2.11"))
	rolloverHost := view2.signRR(t, testA("rollover.example.test.", "192.0.2.51"))
	normalHost := view2.signRR(t, testA("normal.example.test.", "192.0.2.52"))

	base := time.Now().UTC()
	var clockMu sync.Mutex
	clock := base

	var activeView atomic.Int32
	activeView.Store(1)
	var refreshDNSKEYQueries atomic.Int64
	refreshStarted := make(chan struct{})
	var startedOnce sync.Once
	releaseRefresh := make(chan struct{})
	var releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(releaseRefresh) }) }
	defer closeRelease()

	provider := &nativeDNSProvider{
		trustAnchors:  []mdns.DS{*rootDS},
		exchangeSlots: make(chan struct{}, 16),
		dnssecCache: dnssecKeyCache{
			nowFunc: func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return clock
			},
		},
		exchangeFunc: func(reqCtx context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
			reply := new(mdns.Msg).SetReply(req)
			q := req.Question[0]
			if activeView.Load() == 1 {
				if q.Qtype == mdns.TypeDNSKEY || q.Qtype == mdns.TypeDS {
					reply.Answer = view1.records[rrsetKey(q.Name, q.Qtype)]
					return reply, nil, nil
				}
				reply.Answer = view1Host
				return reply, nil, nil
			}
			if q.Qtype == mdns.TypeDNSKEY && q.Name == "example.test." {
				if refreshDNSKEYQueries.Add(1) == 1 {
					startedOnce.Do(func() { close(refreshStarted) })
					select {
					case <-releaseRefresh:
					case <-reqCtx.Done():
						return nil, nil, reqCtx.Err()
					}
				}
				reply.Rcode = mdns.RcodeServerFailure
				return reply, nil, nil
			}
			if q.Qtype == mdns.TypeDNSKEY || q.Qtype == mdns.TypeDS {
				reply.Answer = view2.records[rrsetKey(q.Name, q.Qtype)]
				return reply, nil, nil
			}
			if q.Name == "rollover.example.test." {
				reply.Answer = rolloverHost
			} else {
				reply.Answer = normalHost
			}
			return reply, nil, nil
		},
	}
	defer provider.Close()

	opts := DNSOptions{
		Types:     []string{"A"},
		Resolvers: []string{"192.0.2.53"},
		EDNS:      EDNSOptions{DNSSEC: true},
	}
	if res, err := provider.Query(t.Context(), "host.example.test", opts); err != nil || len(res.Messages) != 1 || res.Messages[0].DNSSEC != "secure" {
		t.Fatalf("initial view 1 query = (%#v, %v), want secure", res, err)
	}

	activeView.Store(2)
	spec := resolverSpec{original: "192.0.2.53", transport: "udp", address: "192.0.2.53:53"}
	cacheKey := dnssecCacheKey{resolver: resolverCacheKey(spec), zone: "example.test."}

	type queryOutcome struct {
		res *DNSOperationResult
		err error
	}
	rolloverCh := make(chan queryOutcome, 1)
	go func() {
		res, err := provider.Query(t.Context(), "rollover.example.test", opts)
		rolloverCh <- queryOutcome{res: res, err: err}
	}()

	waitForSignal(t, refreshStarted, "gated rollover refresh start")

	// Advance clock past the original cached entry's expiry so a normal lookup
	// evicts the expired entry and joins the in-flight rollover refresh.
	clockMu.Lock()
	clock = base.Add(10 * time.Minute)
	clockMu.Unlock()

	normalCh := make(chan queryOutcome, 1)
	go func() {
		res, err := provider.Query(t.Context(), "normal.example.test", opts)
		normalCh <- queryOutcome{res: res, err: err}
	}()

	waitForDNSSECInflightWaiters(t, &provider.dnssecCache, cacheKey, 2)
	closeRelease()

	for label, ch := range map[string]chan queryOutcome{"rollover": rolloverCh, "normal": normalCh} {
		select {
		case out := <-ch:
			if out.err != nil || out.res == nil || len(out.res.Messages) != 1 || out.res.Messages[0].DNSSEC != "indeterminate" {
				t.Fatalf("%s query = (%#v, %v), want indeterminate with nil error", label, out.res, out.err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %s query result", label)
		}
	}
	if got := refreshDNSKEYQueries.Load(); got != 1 {
		t.Fatalf("refresh example.test. DNSKEY queries = %d, want 1", got)
	}
}

func newDisjointWindowSignedChain(t *testing.T, base time.Time) (*mdns.DS, map[string][]mdns.RR) {
	t.Helper()
	makeZone := func(zone string) (*mdns.DNSKEY, crypto.Signer) {
		key := &mdns.DNSKEY{Hdr: testHeader(zone, mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256}
		priv, err := key.Generate(256)
		if err != nil {
			t.Fatal(err)
		}
		return key, priv.(crypto.Signer)
	}
	signWindow := func(signer *mdns.DNSKEY, priv crypto.Signer, rrs []mdns.RR, inception, expiration time.Time) *mdns.RRSIG {
		sig := &mdns.RRSIG{
			Hdr:        testHeader(rrs[0].Header().Name, mdns.TypeRRSIG),
			Algorithm:  signer.Algorithm,
			KeyTag:     signer.KeyTag(),
			SignerName: signer.Hdr.Name,
			Inception:  uint32(inception.Unix()),
			Expiration: uint32(expiration.Unix()),
		}
		if err := sig.Sign(priv, rrs); err != nil {
			t.Fatal(err)
		}
		return sig
	}

	rootKey, rootPriv := makeZone(".")
	tldKey, tldPriv := makeZone("test.")
	zoneKey, zonePriv := makeZone("example.test.")

	tldDS := tldKey.ToDS(mdns.SHA256)
	zoneDS := zoneKey.ToDS(mdns.SHA256)
	hostA := testA("host.example.test.", "192.0.2.77")
	validTLDHost := testA("valid.test.", "192.0.2.78")

	past := base.Add(-time.Hour)
	future := base.Add(time.Hour)
	childEnd := base.Add(time.Second)
	parentStart := base.Add(2 * time.Second)

	records := map[string][]mdns.RR{
		rrsetKey(".", mdns.TypeDNSKEY):             {rootKey, signWindow(rootKey, rootPriv, []mdns.RR{rootKey}, past, future)},
		rrsetKey("test.", mdns.TypeDS):             {tldDS, signWindow(rootKey, rootPriv, []mdns.RR{tldDS}, past, future)},
		rrsetKey("test.", mdns.TypeDNSKEY):         {tldKey, signWindow(tldKey, tldPriv, []mdns.RR{tldKey}, parentStart, future)},
		rrsetKey("valid.test.", mdns.TypeA):        {validTLDHost, signWindow(tldKey, tldPriv, []mdns.RR{validTLDHost}, parentStart, future)},
		rrsetKey("example.test.", mdns.TypeDS):     {zoneDS, signWindow(tldKey, tldPriv, []mdns.RR{zoneDS}, past, childEnd)},
		rrsetKey("example.test.", mdns.TypeDNSKEY): {zoneKey, signWindow(zoneKey, zonePriv, []mdns.RR{zoneKey}, past, childEnd)},
		rrsetKey("host.example.test.", mdns.TypeA): {hostA, signWindow(zoneKey, zonePriv, []mdns.RR{hostA}, past, childEnd)},
	}
	return rootKey.ToDS(mdns.SHA256), records
}

func TestDNSSECDelayedValidationRejectsDisjointChildAndParentValidityWindows(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Second)
	rootDS, records := newDisjointWindowSignedChain(t, base)
	opts := DNSOptions{
		Types:     []string{"A"},
		Resolvers: []string{"192.0.2.53"},
		EDNS:      EDNSOptions{DNSSEC: true},
	}

	t.Run("cold delegation lookup advancing clock past parent inception never produces secure", func(t *testing.T) {
		var clockMu sync.Mutex
		clock := base
		provider := &nativeDNSProvider{
			trustAnchors:  []mdns.DS{*rootDS},
			exchangeSlots: make(chan struct{}, 16),
			dnssecCache: dnssecKeyCache{
				nowFunc: func() time.Time {
					clockMu.Lock()
					defer clockMu.Unlock()
					return clock
				},
			},
			exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
				reply := new(mdns.Msg).SetReply(req)
				q := req.Question[0]
				if q.Name == "example.test." && q.Qtype == mdns.TypeDS {
					clockMu.Lock()
					clock = base.Add(3 * time.Second)
					clockMu.Unlock()
				}
				reply.Answer = records[rrsetKey(q.Name, q.Qtype)]
				return reply, nil, nil
			},
		}
		defer provider.Close()

		res, err := provider.Query(t.Context(), "host.example.test", opts)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Messages) != 1 || res.Messages[0].DNSSEC == "secure" {
			t.Fatalf("disjoint child/parent validity windows produced %#v, must never be secure", res.Messages)
		}
		if res.Messages[0].DNSSEC != "bogus" {
			t.Fatalf("disjoint child/parent validity windows DNSSEC = %q, want bogus", res.Messages[0].DNSSEC)
		}
	})

	t.Run("cached parent keys with later validFrom are rejected for earlier validation timestamp", func(t *testing.T) {
		var clockMu sync.Mutex
		clock := base.Add(3 * time.Second)
		var advanceOnDS atomic.Bool
		provider := &nativeDNSProvider{
			trustAnchors:  []mdns.DS{*rootDS},
			exchangeSlots: make(chan struct{}, 16),
			dnssecCache: dnssecKeyCache{
				nowFunc: func() time.Time {
					clockMu.Lock()
					defer clockMu.Unlock()
					return clock
				},
			},
			exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
				reply := new(mdns.Msg).SetReply(req)
				q := req.Question[0]
				if advanceOnDS.Load() && q.Name == "example.test." && q.Qtype == mdns.TypeDS {
					clockMu.Lock()
					clock = base.Add(3 * time.Second)
					clockMu.Unlock()
				}
				reply.Answer = records[rrsetKey(q.Name, q.Qtype)]
				return reply, nil, nil
			},
		}
		defer provider.Close()

		primeRes, err := provider.Query(t.Context(), "valid.test", opts)
		if err != nil || len(primeRes.Messages) != 1 || primeRes.Messages[0].DNSSEC != "secure" {
			t.Fatalf("prime valid.test query at T+3s = (%#v, %v), want secure", primeRes, err)
		}

		spec := resolverSpec{original: "192.0.2.53", transport: "udp", address: "192.0.2.53:53"}
		testKey := dnssecCacheKey{resolver: resolverCacheKey(spec), zone: "test."}
		provider.dnssecCache.mu.Lock()
		cachedParent, ok := provider.dnssecCache.entries[testKey]
		provider.dnssecCache.mu.Unlock()
		if !ok || !cachedParent.validFrom.Equal(base.Add(2*time.Second)) {
			t.Fatalf("cached test. entry = (%#v, %t), want validFrom=%s", cachedParent, ok, base.Add(2*time.Second))
		}

		clockMu.Lock()
		clock = base
		clockMu.Unlock()
		advanceOnDS.Store(true)

		res, err := provider.Query(t.Context(), "host.example.test", opts)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Messages) != 1 || res.Messages[0].DNSSEC != "bogus" {
			t.Fatalf("host.example.test with cached future-validFrom parent = %#v, want bogus", res.Messages)
		}
		provider.dnssecCache.mu.Lock()
		_, stillCached := provider.dnssecCache.entries[testKey]
		provider.dnssecCache.mu.Unlock()
		if !stillCached {
			t.Fatal("valid cached parent entry was unexpectedly evicted by earlier validation timestamp")
		}
	})
}

func TestDNSSECQueryCancellationDuringSingleflightReturnsContextCanceled(t *testing.T) {
	chain := newSignedTestChain(t)
	caller1Answer := chain.signA(t, "caller1.example.test.", "192.0.2.101")
	caller2Answer := chain.signA(t, "caller2.example.test.", "192.0.2.102")

	dnskeyStarted := make(chan struct{})
	var startedOnce sync.Once
	releaseDNSKEY := make(chan struct{})
	var releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(releaseDNSKEY) }) }
	defer closeRelease()
	var exampleDNSKEYQueries atomic.Int64

	provider := &nativeDNSProvider{
		trustAnchors:  []mdns.DS{*chain.rootDS},
		exchangeSlots: make(chan struct{}, 16),
		exchangeFunc: func(reqCtx context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
			reply := new(mdns.Msg).SetReply(req)
			q := req.Question[0]
			switch {
			case q.Name == "caller1.example.test." && q.Qtype == mdns.TypeA:
				reply.Answer = caller1Answer
			case q.Name == "caller2.example.test." && q.Qtype == mdns.TypeA:
				reply.Answer = caller2Answer
			case q.Name == "example.test." && q.Qtype == mdns.TypeDNSKEY:
				if exampleDNSKEYQueries.Add(1) == 1 {
					startedOnce.Do(func() { close(dnskeyStarted) })
					select {
					case <-releaseDNSKEY:
					case <-reqCtx.Done():
						return nil, nil, reqCtx.Err()
					}
				}
				reply.Answer = chain.records[rrsetKey(q.Name, q.Qtype)]
			default:
				reply.Answer = chain.records[rrsetKey(q.Name, q.Qtype)]
			}
			return reply, nil, nil
		},
	}
	defer provider.Close()

	opts := DNSOptions{
		Types:     []string{"A"},
		Resolvers: []string{"192.0.2.53"},
		EDNS:      EDNSOptions{DNSSEC: true},
	}
	spec := resolverSpec{original: "192.0.2.53", transport: "udp", address: "192.0.2.53:53"}
	cacheKey := dnssecCacheKey{resolver: resolverCacheKey(spec), zone: "example.test."}

	type queryOutcome struct {
		res *DNSOperationResult
		err error
	}
	ctx1, cancel1 := context.WithCancel(t.Context())
	defer cancel1()
	out1Ch := make(chan queryOutcome, 1)
	go func() {
		res, err := provider.Query(ctx1, "caller1.example.test", opts)
		out1Ch <- queryOutcome{res: res, err: err}
	}()

	waitForSignal(t, dnskeyStarted, "gated example.test. DNSKEY lookup")

	out2Ch := make(chan queryOutcome, 1)
	go func() {
		res, err := provider.Query(t.Context(), "caller2.example.test", opts)
		out2Ch <- queryOutcome{res: res, err: err}
	}()

	waitForDNSSECInflightWaiters(t, &provider.dnssecCache, cacheKey, 2)
	cancel1()

	select {
	case out1 := <-out1Ch:
		if !errors.Is(out1.err, context.Canceled) {
			t.Fatalf("canceled caller Query error = %v, want context.Canceled", out1.err)
		}
		if out1.res == nil || len(out1.res.Messages) != 1 || out1.res.Messages[0].Error != context.Canceled.Error() {
			t.Fatalf("canceled caller Query result = %#v, want error message with context.Canceled", out1.res)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for canceled caller Query to return")
	}

	closeRelease()
	select {
	case out2 := <-out2Ch:
		if out2.err != nil {
			t.Fatalf("sibling caller Query failed: %v", out2.err)
		}
		if out2.res == nil || len(out2.res.Messages) != 1 || out2.res.Messages[0].DNSSEC != "secure" ||
			!hasDNSRecord(out2.res.Messages[0].Answer, "caller2.example.test", "A", "192.0.2.102") {
			t.Fatalf("sibling caller Query result = %#v, want secure 192.0.2.102", out2.res)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for sibling caller Query to complete")
	}
	if got := exampleDNSKEYQueries.Load(); got != 1 {
		t.Fatalf("example.test. DNSKEY queries = %d, want 1", got)
	}
}

func TestAuthenticatedDenial(t *testing.T) {
	const zone = "example.test."
	const name = "foo.example.test."
	chain := newSignedTestChain(t)
	view := signedZoneView{zoneKey: chain.zoneKey, zonePriv: chain.zonePriv}
	p := &nativeDNSProvider{trustAnchors: []mdns.DS{*chain.rootDS}, exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		reply := new(mdns.Msg).SetReply(req)
		q := req.Question[0]
		reply.Answer = chain.records[rrsetKey(q.Name, q.Qtype)]
		return reply, nil, nil
	}}
	defer p.Close()
	plain := func(owner, next string, types ...uint16) []mdns.RR {
		return view.signRR(t, &mdns.NSEC{Hdr: testHeader(owner, mdns.TypeNSEC), NextDomain: next, TypeBitMap: types})
	}
	interval := func(owner, next string, flags uint8, types ...uint16) []mdns.RR {
		hash := mdns.HashName(owner, mdns.SHA1, 0, "")
		return view.signRR(t, &mdns.NSEC3{Hdr: testHeader(hash+"."+zone, mdns.TypeNSEC3), Hash: mdns.SHA1, HashLength: 20, Flags: flags, NextDomain: mdns.HashName(next, mdns.SHA1, 0, ""), TypeBitMap: types})
	}
	hashed := func(owner string, flags uint8, types ...uint16) []mdns.RR {
		return interval(owner, owner, flags, types...)
	}
	// Hash order is g, *, apex, h, foo. The wraparound interval covers foo.
	closest := interval(zone, "h."+zone, 0, mdns.TypeNS, mdns.TypeSOA)
	next := interval("h."+zone, "g."+zone, 0, mdns.TypeA)
	optOut := interval("h."+zone, "g."+zone, 1, mdns.TypeA)
	absent := interval("g."+zone, zone, 0, mdns.TypeA)
	wildOwner := interval("*."+zone, zone, 0, mdns.TypeA)
	wild := chain.signA(t, "*."+zone, "192.0.2.1")
	wildAlias := view.signRR(t, testCNAME("*."+zone, "bar."+name))
	for _, r := range slices.Concat(wild, wildAlias) {
		r.Header().Name = name
	}
	tampered := hashed(zone, 0, mdns.TypeSOA)
	tampered[0].(*mdns.NSEC3).Flags = 1
	tests := []struct {
		label         string
		typ           uint16
		nx            bool
		answer, proof []mdns.RR
		want          string
	}{
		{"nsec-nx", mdns.TypeA, true, nil, plain(zone, "z."+zone, mdns.TypeSOA), "secure"},
		{"alias-nx", mdns.TypeA, true, view.signRR(t, testCNAME(name, "missing."+zone)), append(plain(zone, name, mdns.TypeSOA), plain(name, zone, mdns.TypeCNAME)...), "secure"},
		{"nsec-no-wildcard-proof", mdns.TypeA, true, nil, plain("a."+zone, "z."+zone, mdns.TypeA), "bogus"},
		{"nsec-no-data", mdns.TypeAAAA, false, nil, plain(name, zone, mdns.TypeA), "secure"},
		{"nsec-present", mdns.TypeA, false, nil, plain(name, zone, mdns.TypeA), "bogus"},
		{"nsec-cname", mdns.TypeA, false, nil, plain(name, zone, mdns.TypeCNAME), "bogus"},
		{"nsec-dname", mdns.TypeA, false, nil, plain(name, zone, mdns.TypeDNAME), "bogus"},
		{"nsec-wildcard", mdns.TypeA, false, wild, plain("*."+zone, zone, mdns.TypeA), "secure"},
		{"nsec-wildcard-no-data", mdns.TypeAAAA, false, nil, plain("*."+zone, zone, mdns.TypeA), "secure"},
		{"missing-proof", mdns.TypeA, false, wild, nil, "indeterminate"},
		{"nsec-unsigned", mdns.TypeDS, false, nil, plain(name, zone, mdns.TypeNS), "insecure"},
		{"nsec-non-delegation", mdns.TypeDS, false, nil, plain(name, zone, mdns.TypeA), "secure"},
		{"nsec-wildcard-ds", mdns.TypeDS, false, nil, plain("*."+zone, zone, mdns.TypeA), "secure"},
		{"mixed-denial", mdns.TypeA, true, nil, slices.Concat(plain(zone, zone, mdns.TypeSOA), hashed(zone, 0, mdns.TypeSOA)), "bogus"},
		{"nsec3-three-records", mdns.TypeA, true, nil, slices.Concat(closest, next, absent), "secure"},
		{"nsec3-opt-out-nx", mdns.TypeA, true, nil, slices.Concat(closest, optOut, absent), "insecure"},
		{"nsec3-opt-out-missing-wildcard", mdns.TypeA, true, nil, slices.Concat(closest, optOut), "bogus"},
		{"nsec3-opt-out-wildcard", mdns.TypeA, false, wild, optOut, "insecure"},
		{"opt-out-cname", mdns.TypeCNAME, false, wildAlias, optOut, "insecure"},
		// Both names have foo as next closer. The alias needs no wildcard
		// cover, but NXDOMAIN for bar.foo requires one.
		{"opt-out-cname-bogus-terminal", mdns.TypeA, true, wildAlias, slices.Concat(closest, optOut), "bogus"},
		{"nsec3-wildcard-ds", mdns.TypeDS, false, nil, slices.Concat(closest, next, wildOwner), "secure"},
		{"nsec3-nx", mdns.TypeA, true, nil, hashed(zone, 0, mdns.TypeSOA), "secure"},
		{"nsec3-no-data", mdns.TypeA, false, nil, hashed(name, 0, mdns.TypeAAAA), "secure"},
		{"nsec3-wildcard", mdns.TypeA, false, wild, hashed(zone, 0, mdns.TypeSOA), "secure"},
		{"nsec3-opt-out", mdns.TypeDS, false, nil, hashed(zone, 1, mdns.TypeSOA), "insecure"},
		{"nsec3-exact", mdns.TypeDS, false, nil, hashed(name, 0, mdns.TypeNS), "insecure"},
		{"nsec3-tampered", mdns.TypeDS, false, nil, tampered, "bogus"},
	}
	for _, tc := range tests {
		t.Run(tc.label, func(t *testing.T) {
			q := mdns.Question{Name: name, Qtype: tc.typ, Qclass: mdns.ClassINET}
			reply := &mdns.Msg{Answer: tc.answer, Ns: tc.proof}
			if tc.nx {
				reply.Rcode = mdns.RcodeNameError
			}
			state, detail := p.validateDNSSEC(t.Context(), q, reply, resolverSpec{}, DNSOptions{})
			if state != tc.want {
				t.Fatalf("got %s (%s), want %s", state, detail, tc.want)
			}
		})
	}
	for _, tc := range []struct {
		proof []mdns.RR
		want  string
	}{
		{plain(name, zone, mdns.TypeNS), "insecure"},
		{hashed(name, 0, mdns.TypeNS), "insecure"},
		{plain(name, zone, mdns.TypeNS, mdns.TypeDS), "bogus"},
		{hashed(name, 0, mdns.TypeNS, mdns.TypeDS), "bogus"},
	} {
		q := mdns.Question{Name: "child." + name, Qtype: mdns.TypeDS, Qclass: mdns.ClassINET}
		state, detail := p.validateDNSSEC(t.Context(), q, &mdns.Msg{Ns: tc.proof}, resolverSpec{}, DNSOptions{})
		if state != tc.want {
			t.Errorf("ancestor %v got %s (%s), want %s", tc.proof[0], state, detail, tc.want)
		}
	}
	if dnsSecurityState(new(mdns.Msg)) != "unvalidated" || dnsSecurityState(new(mdns.Msg), true) != "indeterminate" {
		t.Fatal("unproven response labeled insecure")
	}
}

func TestDNSSECHygieneAndDelegationCrossCheck(t *testing.T) {
	now := time.Now().UTC()
	chain := newSignedTestChain(t)
	k := chain.zoneKey
	ds := k.ToDS(mdns.SHA1)
	ds.Algorithm = 5
	child := &mdns.CDS{DS: *ds}
	child.Hdr.Rrtype = mdns.TypeCDS
	child.Algorithm = 7
	records := []mdns.RR{k, ds, child, &mdns.NSEC3{Hdr: testHeader("hash.example.test.", mdns.TypeNSEC3), Hash: 1, Iterations: 10, NextDomain: mdns.HashName(k.Hdr.Name, 1, 10, ""), HashLength: 20}}
	for _, hours := range []int{22, 36, 72} {
		sig := chain.signA(t, "host.example.test.", "192.0.2.1")[1].(*mdns.RRSIG)
		sig.Expiration = uint32(now.Add(time.Duration(hours) * time.Hour).Unix())
		records = append(records, sig)
	}
	h := EvaluateDNSSECHygiene([]DNSMessage{{Answer: recordsFromRR(records)}}, now)
	if len(h.WeakAlgorithms) != 2 || len(h.WeakDSDigests) != 1 || !h.ExcessiveNSEC3Iterations || h.MaxNSEC3Iterations != 10 || len(h.NearExpirySignatures) != 2 || h.CDSConsistency != "mismatch" {
		t.Fatalf("%+v", h)
	}
	var warning, critical bool
	for _, f := range h.Findings {
		if f.ID == "dnssec.signature_expiry" {
			warning = warning || f.Severity == SeverityWarning
			critical = critical || f.Severity == SeverityError
		}
	}
	if !warning || !critical {
		t.Fatal(h.Findings)
	}
	keys := []DNSSECKeyInfo{{KeyTag: k.KeyTag(), Algorithm: k.Algorithm, PublicKey: k.PublicKey, Protocol: k.Protocol, Flags: k.Flags}}
	good := []DNSSECDSInfo{dsInfo(*k.ToDS(mdns.SHA256))}
	if findings := CrossCheckDNSSECDelegation(k.Hdr.Name, good, good, keys); len(findings) != 0 {
		t.Fatal(findings)
	}
	keys[0].Protocol = 0
	if findings := CrossCheckDNSSECDelegation(k.Hdr.Name, good, good, keys); len(findings) != 0 {
		t.Fatalf("omitted DNSKEY protocol should default to 3, got %v", findings)
	}
	bad := good[0]
	bad.Digest = "0011"
	if findings := CrossCheckDNSSECDelegation(k.Hdr.Name, good, []DNSSECDSInfo{bad}, keys); len(findings) != 2 {
		t.Fatal(findings)
	}
}

func TestDNSSECDenialAcrossDelegations(t *testing.T) {
	const parent = "example.test."
	const zone = "child." + parent
	const target = "missing." + zone
	const alias = "a." + parent
	chain := newSignedTestChain(t)
	top := signedZoneView{zoneKey: chain.zoneKey, zonePriv: chain.zonePriv}
	child := signedZoneView{zoneKey: &mdns.DNSKEY{Hdr: testHeader(zone, mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256}}
	priv, err := child.zoneKey.Generate(256)
	if err != nil {
		t.Fatal(err)
	}
	child.zonePriv = priv.(crypto.Signer)
	chain.records[rrsetKey(zone, mdns.TypeDNSKEY)] = child.signRR(t, child.zoneKey)
	parentDS := top.signRR(t, child.zoneKey.ToDS(mdns.SHA256))
	noDS := top.signRR(t, &mdns.NSEC{Hdr: testHeader(zone, mdns.TypeNSEC), NextDomain: parent, TypeBitMap: []uint16{mdns.TypeNS}})
	t.Run("unsigned-child-precedence", func(t *testing.T) {
		p := &nativeDNSProvider{trustAnchors: []mdns.DS{*chain.rootDS}, exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
			reply := new(mdns.Msg).SetReply(req)
			q := req.Question[0]
			if q.Name == zone && q.Qtype == mdns.TypeDS {
				reply.Ns = noDS
			} else {
				reply.Answer = chain.records[rrsetKey(q.Name, q.Qtype)]
			}
			return reply, nil, nil
		}}
		defer p.Close()
		check := func(owner string, answer []mdns.RR, want string) {
			t.Helper()
			q := mdns.Question{Name: owner, Qtype: mdns.TypeA, Qclass: mdns.ClassINET}
			state, detail := p.validateDNSSEC(t.Context(), q, &mdns.Msg{Answer: answer}, resolverSpec{}, DNSOptions{})
			if state != want {
				t.Fatalf("%s got %s (%s), want %s", owner, state, detail, want)
			}
		}
		address := child.signRR(t, testA(target, "192.0.2.5"))
		check(target, address, "insecure")
		// Sort the child before the forged alias to exercise both RRsets.
		const owner = "z." + parent
		forged := top.signRR(t, testCNAME(owner, "original."+parent))
		forged[0].(*mdns.CNAME).Target = target
		for range 20 {
			check(owner, slices.Concat(forged, address), "bogus")
		}
		check(target, child.signRR(t, testCNAME(target, "other.test.")), "indeterminate")

		// A cached key from before DS removal fails to verify the new key's
		// signature. The refresh discovers the signed parent denial.
		cacheKey := dnssecCacheKey{resolver: resolverCacheKey(resolverSpec{}), zone: zone}
		now := time.Now().UTC()
		p.dnssecCache.mu.Lock()
		p.dnssecCache.putLocked(cacheKey, dnssecCacheEntry{keys: []*mdns.DNSKEY{top.zoneKey}, expiresAt: now.Add(time.Minute)}, now)
		p.dnssecCache.mu.Unlock()
		check(target, address, "insecure")
	})
	nx := child.signRR(t, &mdns.NSEC{Hdr: testHeader(zone, mdns.TypeNSEC), NextDomain: zone, TypeBitMap: []uint16{mdns.TypeNS, mdns.TypeSOA}})
	noData := child.signRR(t, &mdns.NSEC{Hdr: testHeader(target, mdns.TypeNSEC), NextDomain: zone, TypeBitMap: []uint16{mdns.TypeA}})
	expand := func(records []mdns.RR, owner string) []mdns.RR {
		for _, rr := range records {
			rr.Header().Name = owner
		}
		return records
	}
	wild := expand(child.signRR(t, testA("*."+zone, "192.0.2.3")), target)
	wildProof := child.signRR(t, &mdns.NSEC{Hdr: testHeader("*."+zone, mdns.TypeNSEC), NextDomain: zone, TypeBitMap: []uint16{mdns.TypeA}})
	cname := expand(top.signRR(t, testCNAME("*."+parent, target)), alias)
	aliasProof := top.signRR(t, &mdns.NSEC{Hdr: testHeader("*."+parent, mdns.TypeNSEC), NextDomain: zone, TypeBitMap: []uint16{mdns.TypeCNAME}})
	hash := mdns.HashName(zone, mdns.SHA1, 0, "")
	nx3 := child.signRR(t, &mdns.NSEC3{Hdr: testHeader(hash+"."+zone, mdns.TypeNSEC3), Hash: mdns.SHA1, HashLength: 20, NextDomain: hash, TypeBitMap: []uint16{mdns.TypeNS, mdns.TypeSOA}})
	for _, tc := range []struct {
		label, owner, typ string
		rcode             int
		answer, proof     []mdns.RR
		want              string
	}{
		{"cross-zone-nsec", alias, "A", mdns.RcodeNameError, cname, slices.Concat(aliasProof, nx), "secure"},
		{"cross-zone-nsec3", alias, "A", mdns.RcodeNameError, cname, slices.Concat(nx3, aliasProof), "secure"},
		{"unsigned-nxdomain", target, "A", mdns.RcodeNameError, nil, nx, "insecure"},
		{"unsigned-nodata", target, "AAAA", mdns.RcodeSuccess, nil, noData, "insecure"},
		{"unsigned-wildcard", target, "A", mdns.RcodeSuccess, wild, wildProof, "insecure"},
		{"unsigned-ds-denial", target, "DS", mdns.RcodeSuccess, nil, noData, "insecure"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			p := &nativeDNSProvider{trustAnchors: []mdns.DS{*chain.rootDS}, exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
				reply := new(mdns.Msg).SetReply(req)
				q := req.Question[0]
				switch {
				case q.Name == tc.owner && dnsTypeName(q.Qtype) == tc.typ:
					reply.Rcode, reply.Answer, reply.Ns = tc.rcode, tc.answer, tc.proof
				case q.Name == zone && q.Qtype == mdns.TypeDS:
					if tc.want == "secure" {
						reply.Answer = parentDS
					} else {
						reply.Ns = noDS
					}
				default:
					reply.Answer = chain.records[rrsetKey(q.Name, q.Qtype)]
				}
				return reply, nil, nil
			}}
			defer p.Close()
			result, err := p.Query(t.Context(), tc.owner, DNSOptions{Types: []string{tc.typ}, Resolvers: []string{"resolver.test"}, EDNS: EDNSOptions{DNSSEC: true}})
			if err != nil || len(result.Messages) != 1 || result.Messages[0].DNSSEC != tc.want {
				t.Fatalf("want %s, got %+v, %v", tc.want, result, err)
			}
		})
	}
}

func TestDNSSECStandaloneChildSignals(t *testing.T) {
	key := newSignedTestChain(t).zoneKey
	cds := &mdns.CDS{DS: *key.ToDS(mdns.SHA256)}
	cds.Hdr.Rrtype = mdns.TypeCDS
	cdnskey := &mdns.CDNSKEY{DNSKEY: *key}
	cdnskey.Hdr.Rrtype = mdns.TypeCDNSKEY
	bad := *cds
	bad.KeyTag++
	for _, tc := range []struct {
		records []mdns.RR
		want    string
	}{
		{[]mdns.RR{cds}, "unverified"},
		{[]mdns.RR{cdnskey}, "unverified"},
		{[]mdns.RR{cds, cdnskey}, "consistent"},
		{[]mdns.RR{&bad, cdnskey}, "mismatch"},
	} {
		h := EvaluateDNSSECHygiene([]DNSMessage{{Answer: recordsFromRR(tc.records)}}, time.Now())
		mismatch := slices.ContainsFunc(h.Findings, func(f Finding) bool { return f.ID == "dnssec.cds_mismatch" })
		if h.CDSConsistency != tc.want || mismatch != (tc.want == "mismatch") {
			t.Errorf("want %s, got %+v", tc.want, h)
		}
	}
}
