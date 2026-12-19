package whodis

import (
	"context"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

const (
	dnssecCacheMaxTTL         = 5 * time.Minute
	dnssecCacheMaxEntries     = 512
	dnssecSingleflightTimeout = 10 * time.Second
)

// These SHA-256 DS records are the current IANA-published root trust anchor
// set. Keeping both KSK-2017 and pre-published KSK-2024 covers the scheduled
// October 2026 rollover without relying on the host resolver's AD bit.
var rootTrustAnchors = []mdns.DS{
	{Hdr: mdns.RR_Header{Name: ".", Rrtype: mdns.TypeDS, Class: mdns.ClassINET}, KeyTag: 20326, Algorithm: 8, DigestType: 2, Digest: "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"},
	{Hdr: mdns.RR_Header{Name: ".", Rrtype: mdns.TypeDS, Class: mdns.ClassINET}, KeyTag: 38696, Algorithm: 8, DigestType: 2, Digest: "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"},
}

type dnssecKeyResult struct {
	keys      []*mdns.DNSKEY
	state     string
	err       error
	validFrom time.Time
	expiresAt time.Time
	version   uint64
	fromCache bool
	// A parent rollover already failed. Retrying the child would start
	// another parent refresh for each waiter.
	refreshFailed bool
}

type dnssecCacheKey struct {
	resolver string
	zone     string
}

type dnssecCacheEntry struct {
	keys      []*mdns.DNSKEY
	validFrom time.Time
	expiresAt time.Time
	version   uint64
}

type dnssecInflight struct {
	done      chan struct{}
	waiters   int
	cancel    context.CancelFunc
	result    dnssecKeyResult
	validFrom time.Time
	expiresAt time.Time
	refresh   bool
}

type dnssecAcquireOutcome struct {
	call       *dnssecInflight
	joined     bool
	gen        uint64
	immediate  *dnssecKeyResult
	directLoad bool
}

type dnssecKeyCache struct {
	mu          sync.Mutex
	closed      bool
	generation  uint64
	nextVersion uint64
	entries     map[dnssecCacheKey]dnssecCacheEntry
	inflight    map[dnssecCacheKey]*dnssecInflight
	nowFunc     func() time.Time
}

func (cache *dnssecKeyCache) currentTime() time.Time {
	if cache.nowFunc != nil {
		return cache.nowFunc().UTC()
	}
	return time.Now().UTC()
}

func (cache *dnssecKeyCache) effectiveNow(callerNow time.Time) time.Time {
	current := cache.currentTime()
	if callerNow.After(current) {
		return callerNow
	}
	return current
}

func (cache *dnssecKeyCache) getOrLoad(ctx context.Context, key dnssecCacheKey, now time.Time, loader func(context.Context) dnssecKeyResult) dnssecKeyResult {
	return cache.lookupOrLoad(ctx, key, now, false, 0, loader)
}

func (cache *dnssecKeyCache) refreshIfVersion(ctx context.Context, key dnssecCacheKey, seenVersion uint64, now time.Time, loader func(context.Context) dnssecKeyResult) dnssecKeyResult {
	return cache.lookupOrLoad(ctx, key, now, true, seenVersion, loader)
}

func (cache *dnssecKeyCache) lookupOrLoad(ctx context.Context, key dnssecCacheKey, now time.Time, refresh bool, seenVersion uint64, loader func(context.Context) dnssecKeyResult) dnssecKeyResult {
	var initialGen uint64
	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return dnssecKeyResult{state: "indeterminate", err: err}
		}
		outcome := cache.acquireLoad(ctx, key, now, refresh, seenVersion, attempt, initialGen, loader)
		if outcome.immediate != nil {
			return *outcome.immediate
		}
		if outcome.directLoad {
			if err := ctx.Err(); err != nil {
				return dnssecKeyResult{state: "indeterminate", err: err}
			}
			return loader(ctx)
		}
		if attempt == 0 {
			initialGen = outcome.gen
		}
		select {
		case <-outcome.call.done:
			if !outcome.joined {
				return outcome.call.result
			}
			result, retry := cache.consumeJoinedResult(key, outcome.call, now, initialGen, refresh)
			if !retry {
				return result
			}
			if attempt == 0 {
				continue
			}
			if err := ctx.Err(); err != nil {
				return dnssecKeyResult{state: "indeterminate", err: err}
			}
			return loader(ctx)
		case <-ctx.Done():
			cache.leave(key, outcome.call)
			return dnssecKeyResult{state: "indeterminate", err: ctx.Err()}
		}
	}
	return dnssecKeyResult{state: "indeterminate", err: ctx.Err()}
}

func (cache *dnssecKeyCache) acquireLoad(ctx context.Context, key dnssecCacheKey, now time.Time, refresh bool, seenVersion uint64, attempt int, initialGen uint64, loader func(context.Context) dnssecKeyResult) dnssecAcquireOutcome {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	checkNow := cache.effectiveNow(now)
	if cache.closed {
		res := dnssecKeyResult{state: "indeterminate", err: net.ErrClosed}
		return dnssecAcquireOutcome{immediate: &res}
	}
	gen := cache.generation
	if attempt > 0 && gen != initialGen {
		res := dnssecKeyResult{state: "indeterminate", err: context.Canceled}
		return dnssecAcquireOutcome{gen: gen, immediate: &res}
	}
	if entry, ok := cache.entries[key]; ok {
		if !entry.expiresAt.After(checkNow) {
			delete(cache.entries, key)
		} else if !refresh || entry.version != seenVersion {
			if !dnssecResultValidAt(entry.validFrom, entry.expiresAt, now) {
				return dnssecAcquireOutcome{gen: gen, directLoad: true}
			}
			res := dnssecKeyResult{
				keys:      entry.keys,
				state:     "secure",
				validFrom: entry.validFrom,
				expiresAt: entry.expiresAt,
				version:   entry.version,
				fromCache: true,
			}
			return dnssecAcquireOutcome{gen: gen, immediate: &res}
		}
	}
	if call := cache.inflight[key]; call != nil {
		call.waiters++
		return dnssecAcquireOutcome{call: call, joined: true, gen: gen}
	}
	call := cache.startLoadLocked(ctx, key, gen, refresh, loader)
	return dnssecAcquireOutcome{call: call, gen: gen}
}

func (cache *dnssecKeyCache) consumeJoinedResult(key dnssecCacheKey, call *dnssecInflight, now time.Time, initialGen uint64, refresh bool) (dnssecKeyResult, bool) {
	cache.mu.Lock()
	consumeNow := cache.effectiveNow(now)
	closed := cache.closed
	genChanged := cache.generation != initialGen
	cache.mu.Unlock()
	if closed {
		return dnssecKeyResult{state: "indeterminate", err: net.ErrClosed}, false
	}
	if call.result.state == "secure" && call.result.err == nil && call.expiresAt.After(consumeNow) && dnssecResultValidAt(call.validFrom, call.expiresAt, now) {
		result := call.result
		if !refresh && result.version != 0 {
			result.fromCache = true
		}
		return result, false
	}
	if refresh || call.refresh || call.result.refreshFailed || genChanged {
		if call.result.state != "secure" || call.result.err != nil {
			return call.result, false
		}
		if genChanged {
			return dnssecKeyResult{state: "indeterminate", err: context.Canceled}, false
		}
		return dnssecKeyResult{state: "indeterminate", refreshFailed: true, err: fmt.Errorf("refreshed DNSSEC keys for %s expired", key.zone)}, false
	}
	return dnssecKeyResult{}, true
}

func (cache *dnssecKeyCache) startLoadLocked(ctx context.Context, key dnssecCacheKey, callGen uint64, refresh bool, loader func(context.Context) dnssecKeyResult) *dnssecInflight {
	if cache.inflight == nil {
		cache.inflight = make(map[dnssecCacheKey]*dnssecInflight)
	}
	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dnssecSingleflightTimeout)
	call := &dnssecInflight{
		done:    make(chan struct{}),
		waiters: 1,
		cancel:  cancel,
		refresh: refresh,
		result:  dnssecKeyResult{state: "indeterminate", refreshFailed: refresh, err: fmt.Errorf("DNSSEC key loader aborted")},
	}
	cache.inflight[key] = call
	go func() {
		defer close(call.done)
		defer cancel()
		cleaned := false
		defer func() {
			if cleaned {
				return
			}
			cache.mu.Lock()
			if cache.inflight[key] == call {
				delete(cache.inflight, key)
			}
			cache.mu.Unlock()
		}()
		result := loader(loadCtx)
		if refresh && (result.state != "secure" || result.err != nil) {
			result.refreshFailed = true
		}
		cache.mu.Lock()
		publishNow := cache.currentTime()
		if !cache.closed && cache.inflight[key] == call && cache.generation == callGen && loadCtx.Err() == nil &&
			result.state == "secure" && result.err == nil && dnssecCacheableAt(result.validFrom, result.expiresAt, publishNow) {
			result.version = cache.putLocked(key, dnssecCacheEntry{keys: result.keys, validFrom: result.validFrom, expiresAt: result.expiresAt}, publishNow)
		}
		call.result = result
		call.validFrom = result.validFrom
		call.expiresAt = result.expiresAt
		if cache.inflight[key] == call {
			delete(cache.inflight, key)
		}
		cleaned = true
		cache.mu.Unlock()
	}()
	return call
}

func (cache *dnssecKeyCache) leave(key dnssecCacheKey, call *dnssecInflight) {
	cache.mu.Lock()
	call.waiters--
	var cancel context.CancelFunc
	if call.waiters == 0 {
		cancel = call.cancel
		if cache.inflight[key] == call {
			delete(cache.inflight, key)
		}
	}
	cache.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (cache *dnssecKeyCache) putLocked(key dnssecCacheKey, entry dnssecCacheEntry, now time.Time) uint64 {
	if cache.entries == nil {
		cache.entries = make(map[dnssecCacheKey]dnssecCacheEntry)
	}
	if _, exists := cache.entries[key]; !exists && len(cache.entries) >= dnssecCacheMaxEntries {
		cache.evictExpiredOrOldestLocked(now)
	}
	cache.nextVersion++
	entry.version = cache.nextVersion
	cache.entries[key] = entry
	return entry.version
}

func (cache *dnssecKeyCache) evictExpiredOrOldestLocked(now time.Time) {
	for k, existing := range cache.entries {
		if !existing.expiresAt.After(now) {
			delete(cache.entries, k)
		}
	}
	if len(cache.entries) < dnssecCacheMaxEntries {
		return
	}
	var oldestKey dnssecCacheKey
	var oldestExpiry time.Time
	first := true
	for k, existing := range cache.entries {
		if first || existing.expiresAt.Before(oldestExpiry) {
			oldestKey, oldestExpiry, first = k, existing.expiresAt, false
		}
	}
	delete(cache.entries, oldestKey)
}

func (cache *dnssecKeyCache) clear() {
	cache.reset(false)
}

func (cache *dnssecKeyCache) close() {
	cache.reset(true)
}

func (cache *dnssecKeyCache) reset(markClosed bool) {
	cache.mu.Lock()
	if markClosed {
		cache.closed = true
	}
	cache.generation++
	cancels := make([]context.CancelFunc, 0, len(cache.inflight))
	for key, call := range cache.inflight {
		cancels = append(cancels, call.cancel)
		delete(cache.inflight, key)
	}
	clear(cache.entries)
	cache.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

type dnssecValidator struct {
	provider  *nativeDNSProvider
	resolver  resolverSpec
	options   DNSOptions
	zones     map[string]dnssecKeyResult
	refreshed map[string]bool
	now       time.Time
}

func (validator *dnssecValidator) anchors() []mdns.DS {
	if validator.provider != nil && len(validator.provider.trustAnchors) > 0 {
		return validator.provider.trustAnchors
	}
	return rootTrustAnchors
}

func (provider *nativeDNSProvider) validateDNSSEC(ctx context.Context, question mdns.Question, response *mdns.Msg, resolver resolverSpec, options DNSOptions) (string, string) {
	if response == nil {
		return "indeterminate", "no DNS response to validate"
	}
	if response.Rcode == mdns.RcodeServerFailure {
		for _, extended := range extendedDNSErrors(response) {
			if strings.HasPrefix(extended, "6 ") {
				return "bogus", "resolver reported DNSSEC Bogus"
			}
		}
	}
	now := time.Now().UTC()
	if provider != nil {
		now = provider.dnssecCache.currentTime()
	}
	validator := &dnssecValidator{provider: provider, resolver: resolver, options: options, zones: make(map[string]dnssecKeyResult), now: now}
	rrsets, signatures := signedAnswerSets(response)
	if len(rrsets) == 0 && (response.Rcode == mdns.RcodeNameError || response.Rcode == mdns.RcodeSuccess) {
		return validator.validateDenial(ctx, question, response, "", "", 0)
	}
	if len(signatures) == 0 {
		return "indeterminate", "response contains no locally verifiable signed answer set"
	}
	terminal, bound := bindAnswerChain(question, rrsets, signatures)
	if !bound || (response.Rcode != mdns.RcodeSuccess && (response.Rcode != mdns.RcodeNameError || terminal == "")) {
		return "indeterminate", "signed answer does not resolve the original DNS question"
	}
	// An insecure alias cannot vouch for the rest of the chain. Keep the
	// first diagnostic at the highest severity, including the terminal proof.
	state, detail := "secure", "validated locally to an IANA root trust anchor"
	precedence := map[string]int{"secure": 0, "insecure": 1, "indeterminate": 2, "bogus": 3}
	observe := func(next, reason string) {
		if precedence[next] > precedence[state] {
			state, detail = next, reason
		}
	}
	for _, key := range slices.Sorted(maps.Keys(rrsets)) {
		observe(validator.validateAnswerSet(ctx, rrsets[key], signatures[key], response, 0))
		if state == "bogus" {
			return state, detail
		}
	}
	if terminal != "" {
		question.Name = terminal
		observe(validator.validateDenial(ctx, question, response, "", "", 0))
	}
	return state, detail
}

func signerCovers(signature *mdns.RRSIG) bool {
	signer, owner := signature.SignerName, signature.Hdr.Name
	if signer == "" || !mdns.IsSubDomain(signer, owner) {
		return false
	}
	switch signature.TypeCovered {
	case mdns.TypeDS:
		return !strings.EqualFold(owner, signer)
	case mdns.TypeDNSKEY:
		return strings.EqualFold(owner, signer)
	default:
		return true
	}
}

// An expanded wildcard needs an authenticated denial of a closer match.
// Keep the ordinary RRset verification path restricted to literal owners.
func signedOwnerMatches(sig *mdns.RRSIG) bool {
	labels := mdns.CountLabel(sig.Hdr.Name)
	if strings.HasPrefix(sig.Hdr.Name, "*.") {
		labels--
	}
	return int(sig.Labels) == labels
}

type dnssecRefreshCandidate struct {
	sig         *mdns.RRSIG
	seenVersion uint64
}

func (validator *dnssecValidator) validateAnswerSet(ctx context.Context, records []mdns.RR, signatures []*mdns.RRSIG, response *mdns.Msg, depth int) (string, string) {
	uncertain := false
	var candidates []dnssecRefreshCandidate
	for _, sig := range signatures {
		if !signerCovers(sig) || !dnssecSignatureCurrent(sig, validator.now) {
			continue
		}
		if !signedOwnerMatches(sig) {
			if response != nil {
				state, detail := validator.validateWildcard(ctx, records, sig, response)
				if state == "secure" || state == "insecure" {
					return state, detail
				}
				uncertain = uncertain || state == "indeterminate"
			}
			continue
		}
		keyRes := validator.authenticatedKeysResult(ctx, sig.SignerName, depth)
		if keyRes.state == "insecure" {
			return "insecure", "authenticated parent proof of unsigned delegation"
		}
		if keyRes.state == "indeterminate" {
			uncertain = true
		}
		if keyRes.err != nil || keyRes.state != "secure" || !dnssecResultValidAt(keyRes.validFrom, keyRes.expiresAt, validator.now) {
			continue
		}
		if verifyRRSetWithKeys(records, []*mdns.RRSIG{sig}, keyRes.keys, validator.now) {
			return "secure", ""
		}
		if keyRes.fromCache {
			candidates = append(candidates, dnssecRefreshCandidate{sig: sig, seenVersion: keyRes.version})
		}
	}
	if verified, refreshed, refreshErr := validator.retryVerifyWithRefresh(ctx, records, candidates, depth); verified != nil {
		return "secure", ""
	} else if refreshed.state == "insecure" {
		return "insecure", "authenticated parent proof of unsigned delegation"
	} else if refreshErr != nil {
		uncertain = true
	}
	if uncertain {
		return "indeterminate", "signer does not have a verifiable chain to the root"
	}
	return "bogus", "no authenticated DNSKEY verified an authorized answer signature"
}

func (validator *dnssecValidator) retryVerifyWithRefresh(ctx context.Context, records []mdns.RR, candidates []dnssecRefreshCandidate, depth int) (*mdns.RRSIG, dnssecKeyResult, error) {
	var uncertain error
	for _, candidate := range candidates {
		zone := strings.ToLower(mdns.Fqdn(candidate.sig.SignerName))
		var keyRes dnssecKeyResult
		if validator.canRefreshZone(zone) {
			keyRes = validator.refreshAuthenticatedKeys(ctx, zone, depth, candidate.seenVersion)
		} else if existing, ok := validator.localZoneResult(zone); ok {
			keyRes = existing
		} else {
			if uncertain == nil {
				uncertain = fmt.Errorf("cached DNSSEC keys for %s expired", candidate.sig.SignerName)
			}
			continue
		}
		if keyRes.state == "insecure" {
			return nil, keyRes, nil
		}
		if keyRes.state == "indeterminate" {
			uncertain = keyRes.err
			if uncertain == nil {
				uncertain = fmt.Errorf("no authenticated keys for %s", candidate.sig.SignerName)
			}
			continue
		}
		if keyRes.err == nil && keyRes.state == "secure" && dnssecResultValidAt(keyRes.validFrom, keyRes.expiresAt, validator.now) && verifyRRSetWithKeys(records, []*mdns.RRSIG{candidate.sig}, keyRes.keys, validator.now) {
			return candidate.sig, keyRes, nil
		}
	}
	return nil, dnssecKeyResult{}, uncertain
}

// Bind every answer set to the original question. A DNAME can generate an
// unsigned CNAME whose owner and target are determined by the signed DNAME.
func bindAnswerSets(q mdns.Question, sets map[string][]mdns.RR, sigs map[string][]*mdns.RRSIG) bool {
	terminal, ok := bindAnswerChain(q, sets, sigs)
	return ok && terminal == ""
}

// A nonempty terminal name still requires a denial proof after all alias
// signatures have been checked.
func bindAnswerChain(q mdns.Question, sets map[string][]mdns.RR, sigs map[string][]*mdns.RRSIG) (string, bool) {
	for _, records := range sets {
		for _, rr := range records {
			if rr.Header().Class != q.Qclass {
				return "", false
			}
		}
	}
	used := make(map[string]bool)
	name := mdns.CanonicalName(q.Name)
	for hop := 0; hop < 32; hop++ {
		targetKey := rrsetKey(name, q.Qtype)
		aliasKey := rrsetKey(name, mdns.TypeCNAME)
		alias := sets[aliasKey]
		dnameKey, next := dnameRewrite(name, sets)
		if dnameKey != "" {
			used[dnameKey] = true
			if len(alias) > 0 {
				if len(alias) != 1 || !strings.EqualFold(alias[0].(*mdns.CNAME).Target, next) {
					return "", false
				}
				if len(sigs[aliasKey]) == 0 {
					delete(sets, aliasKey)
				} else {
					used[aliasKey] = true
				}
			}
			if q.Qtype == mdns.TypeCNAME && len(alias) > 0 {
				return "", len(used) == len(sets)
			}
			name = next
			continue
		}
		if len(sets[targetKey]) > 0 {
			used[targetKey] = true
			return "", len(used) == len(sets)
		}
		if q.Qtype == mdns.TypeANY {
			for key, records := range sets {
				if strings.EqualFold(records[0].Header().Name, name) {
					used[key] = true
				}
			}
			return "", len(used) > 0 && len(used) == len(sets)
		}
		if len(alias) == 0 && len(used) == len(sets) {
			return name, true
		}
		if len(alias) != 1 || used[aliasKey] {
			return "", false
		}
		used[aliasKey] = true
		name = mdns.CanonicalName(alias[0].(*mdns.CNAME).Target)
	}
	return "", false
}

func dnameRewrite(name string, sets map[string][]mdns.RR) (string, string) {
	for _, offset := range mdns.Split(name) {
		if offset == 0 {
			continue
		}
		key := rrsetKey(name[offset:], mdns.TypeDNAME)
		if records := sets[key]; len(records) == 1 {
			target := mdns.CanonicalName(records[0].(*mdns.DNAME).Target)
			next := mdns.Fqdn(name[:offset] + strings.TrimSuffix(target, "."))
			if _, valid := mdns.IsDomainName(next); valid {
				return key, next
			}
		}
	}
	return "", ""
}

func signedAnswerSets(message *mdns.Msg) (map[string][]mdns.RR, map[string][]*mdns.RRSIG) {
	rrsets := make(map[string][]mdns.RR)
	signatures := make(map[string][]*mdns.RRSIG)
	for _, record := range message.Answer {
		if signature, ok := record.(*mdns.RRSIG); ok {
			key := rrsetKey(signature.Hdr.Name, signature.TypeCovered)
			signatures[key] = append(signatures[key], signature)
			continue
		}
		if record.Header().Rrtype == mdns.TypeOPT {
			continue
		}
		key := rrsetKey(record.Header().Name, record.Header().Rrtype)
		rrsets[key] = append(rrsets[key], record)
	}
	return rrsets, signatures
}

func rrsetKey(name string, recordType uint16) string {
	return strings.ToLower(mdns.Fqdn(name)) + "\x00" + fmt.Sprint(recordType)
}

func (validator *dnssecValidator) currentNow() time.Time {
	if validator.provider != nil {
		return validator.provider.dnssecCache.effectiveNow(validator.now)
	}
	now := time.Now().UTC()
	if validator.now.After(now) {
		return validator.now
	}
	return now
}

func (validator *dnssecValidator) canUseSharedKeyCache() bool {
	return validator.provider != nil && validator.options.EDNS.ECS == "" && validator.options.EDNS.Cookie == ""
}

func (validator *dnssecValidator) canRefreshZone(zone string) bool {
	if !validator.canUseSharedKeyCache() {
		return false
	}
	zone = strings.ToLower(mdns.Fqdn(zone))
	return !validator.refreshed[zone]
}

func (validator *dnssecValidator) zoneKeyLoader(zone string, depth int) func(context.Context) dnssecKeyResult {
	return func(sharedCtx context.Context) dnssecKeyResult {
		child := &dnssecValidator{
			provider: validator.provider,
			resolver: validator.resolver,
			options:  validator.options,
			zones:    make(map[string]dnssecKeyResult),
			now:      validator.now,
		}
		return child.loadKeys(sharedCtx, zone, depth)
	}
}

func (validator *dnssecValidator) localZoneResult(zone string) (dnssecKeyResult, bool) {
	result, ok := validator.zones[zone]
	if !ok {
		return dnssecKeyResult{}, false
	}
	if result.state != "secure" {
		return result, true
	}
	if !dnssecResultValidAt(result.validFrom, result.expiresAt, validator.now) {
		delete(validator.zones, zone)
		return dnssecKeyResult{}, false
	}
	if (result.expiresAt.IsZero() && validator.provider == nil) || result.expiresAt.After(validator.currentNow()) {
		return result, true
	}
	delete(validator.zones, zone)
	return dnssecKeyResult{}, false
}

func (validator *dnssecValidator) validateKeyResult(zone string, result dnssecKeyResult) dnssecKeyResult {
	if result.state == "secure" && result.err == nil && !dnssecResultValidAt(result.validFrom, result.expiresAt, validator.now) {
		return dnssecKeyResult{state: "bogus", err: fmt.Errorf("DNSSEC keys for %s are outside their validity interval", zone)}
	}
	return result
}

func (validator *dnssecValidator) authenticatedKeysResult(ctx context.Context, zone string, depth int) dnssecKeyResult {
	zone = strings.ToLower(mdns.Fqdn(zone))
	if depth > 24 {
		return dnssecKeyResult{state: "indeterminate", err: fmt.Errorf("DNSSEC chain exceeded delegation limit")}
	}
	if result, ok := validator.localZoneResult(zone); ok {
		return result
	}
	var result dnssecKeyResult
	if !validator.canUseSharedKeyCache() {
		result = validator.loadKeys(ctx, zone, depth)
	} else {
		key := dnssecCacheKey{resolver: resolverCacheKey(validator.resolver), zone: zone}
		result = validator.provider.dnssecCache.getOrLoad(ctx, key, validator.now, validator.zoneKeyLoader(zone, depth))
	}
	result = validator.validateKeyResult(zone, result)
	if validator.zones != nil {
		validator.zones[zone] = result
	}
	return result
}

func (validator *dnssecValidator) refreshAuthenticatedKeys(ctx context.Context, zone string, depth int, seenVersion uint64) dnssecKeyResult {
	zone = strings.ToLower(mdns.Fqdn(zone))
	if depth > 24 {
		return dnssecKeyResult{state: "indeterminate", err: fmt.Errorf("DNSSEC chain exceeded delegation limit")}
	}
	if validator.refreshed == nil {
		validator.refreshed = make(map[string]bool)
	}
	validator.refreshed[zone] = true
	key := dnssecCacheKey{resolver: resolverCacheKey(validator.resolver), zone: zone}
	result := validator.provider.dnssecCache.refreshIfVersion(ctx, key, seenVersion, validator.now, validator.zoneKeyLoader(zone, depth))
	result = validator.validateKeyResult(zone, result)
	if validator.zones != nil {
		validator.zones[zone] = result
	}
	return result
}

func (validator *dnssecValidator) loadKeys(ctx context.Context, zone string, depth int) dnssecKeyResult {
	response, err := validator.query(ctx, zone, mdns.TypeDNSKEY)
	if err != nil {
		return dnssecKeyResult{state: "indeterminate", err: err}
	}
	keys, signatures := dnskeyRecords(response, zone)
	if zone == "." {
		anchors := validator.anchors()
		for _, key := range keys {
			if !matchesAnyDS(key, anchors) {
				continue
			}
			if keySig := verifyingSignature(dnskeyRRs(keys), signatures, []*mdns.DNSKEY{key}, validator.now); keySig != nil {
				validFrom := dnssecValidFrom(time.Time{}, []*mdns.RRSIG{keySig})
				expiresAt := dnssecExpiry(validator.now, time.Time{}, dnskeyRRs(keys), []*mdns.RRSIG{keySig})
				if dnssecResultValidAt(validFrom, expiresAt, validator.now) {
					return dnssecKeyResult{keys: keys, state: "secure", validFrom: validFrom, expiresAt: expiresAt}
				}
			}
		}
		return dnssecKeyResult{state: "bogus", err: fmt.Errorf("root DNSKEY set did not match and verify with an IANA trust anchor")}
	}

	dsResponse, err := validator.query(ctx, zone, mdns.TypeDS)
	if err != nil {
		return dnssecKeyResult{state: "indeterminate", err: err}
	}
	dsRecords, dsSignatures := dsRecords(dsResponse, zone)
	if len(dsRecords) == 0 {
		q := mdns.Question{Name: zone, Qtype: mdns.TypeDS, Qclass: mdns.ClassINET}
		state, detail := validator.validateDenial(ctx, q, dsResponse, "", "", depth+1)
		if state == "secure" {
			state = "bogus"
			detail = "parent proof does not establish a delegation"
		}
		if state == "insecure" {
			return dnssecKeyResult{state: state}
		}
		return dnssecKeyResult{state: state, err: fmt.Errorf("%s: %s", zone, detail)}
	}
	dsSig, parent := validator.authenticatedDSDetail(ctx, dsRecords, dsSignatures, depth)
	if parent.state != "secure" {
		return parent
	}
	for _, key := range keys {
		if !matchesAnyDS(key, dsRecords) {
			continue
		}
		if keySig := verifyingSignature(dnskeyRRs(keys), signatures, []*mdns.DNSKEY{key}, validator.now); keySig != nil {
			rrs := append(dnskeyRRs(keys), dsRRs(dsRecords)...)
			validFrom := dnssecValidFrom(parent.validFrom, []*mdns.RRSIG{keySig, dsSig})
			expiresAt := dnssecExpiry(validator.now, parent.expiresAt, rrs, []*mdns.RRSIG{keySig, dsSig})
			if dnssecResultValidAt(validFrom, expiresAt, validator.now) {
				return dnssecKeyResult{keys: keys, state: "secure", validFrom: validFrom, expiresAt: expiresAt}
			}
		}
	}
	return dnssecKeyResult{state: "bogus", err: fmt.Errorf("DNSKEY set for %s did not match its authenticated DS records", zone)}
}

func (validator *dnssecValidator) authenticatedDS(ctx context.Context, ds []mdns.DS, signatures []*mdns.RRSIG, depth int) (string, error) {
	_, parent := validator.authenticatedDSDetail(ctx, ds, signatures, depth)
	return parent.state, parent.err
}

func (validator *dnssecValidator) authenticatedDSDetail(ctx context.Context, ds []mdns.DS, signatures []*mdns.RRSIG, depth int) (*mdns.RRSIG, dnssecKeyResult) {
	if len(signatures) == 0 {
		return nil, dnssecKeyResult{state: "indeterminate", err: fmt.Errorf("no DS signature identifies a parent zone")}
	}
	records := dsRRs(ds)
	var uncertain error
	var refreshFailed bool
	var candidates []dnssecRefreshCandidate
	for _, sig := range signatures {
		if !signerCovers(sig) || !dnssecSignatureCurrent(sig, validator.now) {
			continue
		}
		parent := validator.authenticatedKeysResult(ctx, sig.SignerName, depth+1)
		if parent.state == "insecure" {
			return nil, parent
		}
		refreshFailed = refreshFailed || parent.refreshFailed
		if parent.state == "indeterminate" {
			uncertain = parent.err
			if uncertain == nil {
				uncertain = fmt.Errorf("no authenticated parent keys for %s", sig.SignerName)
			}
			continue
		}
		if parent.err != nil || parent.state != "secure" || !dnssecResultValidAt(parent.validFrom, parent.expiresAt, validator.now) {
			continue
		}
		if verifyRRSetWithKeys(records, []*mdns.RRSIG{sig}, parent.keys, validator.now) {
			return sig, parent
		}
		if parent.fromCache {
			candidates = append(candidates, dnssecRefreshCandidate{sig: sig, seenVersion: parent.version})
		}
	}
	if verified, refreshedParent, refreshErr := validator.retryVerifyWithRefresh(ctx, records, candidates, depth+1); verified != nil || refreshedParent.state == "insecure" {
		return verified, refreshedParent
	} else if refreshErr != nil && uncertain == nil {
		uncertain = refreshErr
	}
	// Every cached parent candidate failed to verify the DS after refresh.
	refreshFailed = refreshFailed || len(candidates) != 0
	if uncertain != nil {
		return nil, dnssecKeyResult{state: "indeterminate", err: uncertain, refreshFailed: refreshFailed}
	}
	return nil, dnssecKeyResult{state: "bogus", err: fmt.Errorf("no DS signature verified with authenticated parent keys"), refreshFailed: refreshFailed}
}

func (validator *dnssecValidator) query(ctx context.Context, name string, recordType uint16) (*mdns.Msg, error) {
	message := new(mdns.Msg)
	message.SetQuestion(mdns.Fqdn(name), recordType)
	message.RecursionDesired = true
	message.CheckingDisabled = true
	edns := validator.options.EDNS
	edns.DNSSEC = true
	applyEDNS(message, edns)
	response, _, _, err := validator.provider.runExchangeSlot(ctx, validator.provider.auxExchangeSlots, message, validator.resolver, false)
	if err == nil && response.Rcode != mdns.RcodeSuccess && response.Rcode != mdns.RcodeNameError {
		return nil, fmt.Errorf("%s lookup for %s returned %s", dnsTypeName(recordType), name, mdns.RcodeToString[response.Rcode])
	}
	return response, err
}

func dnskeyRecords(message *mdns.Msg, zone string) ([]*mdns.DNSKEY, []*mdns.RRSIG) {
	var keys []*mdns.DNSKEY
	var signatures []*mdns.RRSIG
	if message == nil || message.Rcode != mdns.RcodeSuccess {
		return keys, signatures
	}
	for _, record := range message.Answer {
		if record.Header().Class != mdns.ClassINET {
			continue
		}
		switch value := record.(type) {
		case *mdns.DNSKEY:
			if strings.EqualFold(value.Hdr.Name, zone) {
				keys = append(keys, value)
			}
		case *mdns.RRSIG:
			if value.TypeCovered == mdns.TypeDNSKEY && strings.EqualFold(value.Hdr.Name, zone) {
				signatures = append(signatures, value)
			}
		}
	}
	return keys, signatures
}

func dsRecords(message *mdns.Msg, zone string) ([]mdns.DS, []*mdns.RRSIG) {
	var records []mdns.DS
	var signatures []*mdns.RRSIG
	if message == nil || message.Rcode != mdns.RcodeSuccess {
		return records, signatures
	}
	for _, record := range message.Answer {
		if record.Header().Class != mdns.ClassINET {
			continue
		}
		switch value := record.(type) {
		case *mdns.DS:
			if strings.EqualFold(value.Hdr.Name, zone) {
				records = append(records, *value)
			}
		case *mdns.RRSIG:
			if value.TypeCovered == mdns.TypeDS && strings.EqualFold(value.Hdr.Name, zone) {
				signatures = append(signatures, value)
			}
		}
	}
	return records, signatures
}

func dsRRs(records []mdns.DS) []mdns.RR {
	result := make([]mdns.RR, len(records))
	for index := range records {
		copy := records[index]
		result[index] = &copy
	}
	return result
}

func dnskeyRRs(records []*mdns.DNSKEY) []mdns.RR {
	result := make([]mdns.RR, len(records))
	for index, record := range records {
		result[index] = record
	}
	return result
}

func matchesAnyDS(key *mdns.DNSKEY, records []mdns.DS) bool {
	for _, record := range records {
		if key.KeyTag() != record.KeyTag || key.Algorithm != record.Algorithm {
			continue
		}
		calculated := key.ToDS(record.DigestType)
		if calculated != nil && strings.EqualFold(calculated.Digest, record.Digest) {
			return true
		}
	}
	return false
}

// Verify checks the cryptographic signature only. DNSSEC also requires the
// validation time to be within the RRSIG inception and expiration interval.
func dnssecSignatureCurrent(signature *mdns.RRSIG, now time.Time) bool {
	return signature.ValidityPeriod(now)
}

func verifyRRSetWithKeys(records []mdns.RR, signatures []*mdns.RRSIG, keys []*mdns.DNSKEY, now time.Time) bool {
	return verifyingSignature(records, signatures, keys, now) != nil
}

func verifyingSignature(records []mdns.RR, signatures []*mdns.RRSIG, keys []*mdns.DNSKEY, now time.Time) *mdns.RRSIG {
	for _, signature := range signatures {
		if !signerCovers(signature) || !signedOwnerMatches(signature) || !dnssecSignatureCurrent(signature, now) {
			continue
		}
		for _, key := range keys {
			if signature.KeyTag == key.KeyTag() && signature.Algorithm == key.Algorithm && signature.Verify(key, records) == nil {
				return signature
			}
		}
	}
	return nil
}

func dnssecResultValidAt(validFrom, expiresAt, validationTime time.Time) bool {
	if !validFrom.IsZero() && validationTime.Before(validFrom) {
		return false
	}
	if !expiresAt.IsZero() && validationTime.After(expiresAt) {
		return false
	}
	return true
}

func dnssecCacheableAt(validFrom, expiresAt, now time.Time) bool {
	if !validFrom.IsZero() && now.Before(validFrom) {
		return false
	}
	return expiresAt.After(now)
}

func dnssecValidFrom(parentValidFrom time.Time, sigs []*mdns.RRSIG) time.Time {
	validFrom := parentValidFrom
	for _, sig := range sigs {
		if sig == nil || sig.Inception == 0 {
			continue
		}
		if sigInc := time.Unix(int64(sig.Inception), 0).UTC(); validFrom.IsZero() || sigInc.After(validFrom) {
			validFrom = sigInc
		}
	}
	return validFrom
}

func dnssecExpiry(now, parentExpiry time.Time, records []mdns.RR, sigs []*mdns.RRSIG) time.Time {
	expires := now.Add(dnssecCacheMaxTTL)
	if !parentExpiry.IsZero() && parentExpiry.Before(expires) {
		expires = parentExpiry
	}
	for _, rr := range records {
		if rr == nil || rr.Header() == nil {
			continue
		}
		if rr.Header().Ttl == 0 {
			return now
		}
		if candidate := now.Add(time.Duration(rr.Header().Ttl) * time.Second); candidate.Before(expires) {
			expires = candidate
		}
	}
	for _, sig := range sigs {
		if sig == nil {
			continue
		}
		if sig.Hdr.Ttl == 0 || sig.OrigTtl == 0 {
			return now
		}
		if candidate := now.Add(time.Duration(sig.Hdr.Ttl) * time.Second); candidate.Before(expires) {
			expires = candidate
		}
		if candidate := now.Add(time.Duration(sig.OrigTtl) * time.Second); candidate.Before(expires) {
			expires = candidate
		}
		if sigExp := time.Unix(int64(sig.Expiration), 0).UTC(); sigExp.Before(expires) {
			expires = sigExp
		}
	}
	return expires
}

func parentDNSZone(zone string) string {
	zone = mdns.CanonicalName(zone)
	off, end := mdns.NextLabel(zone, 0)
	if end {
		return "."
	}
	return zone[off:]
}
