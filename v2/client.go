package whodis

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
)

const (
	defaultTimeout             = 15 * time.Second
	rwhoisNegativeCacheTTL     = 15 * time.Minute
	rwhoisNegativeCacheMaxSize = 1024
	ipRDAPCacheTTL             = 5 * time.Minute
	ipRDAPCacheMaxSize         = 512
)

// Client is safe to reuse for multiple sequential or concurrent registration
// lookups.
//
// Deprecated: use Engine for new integrations. Client remains available for
// source compatibility with registration-focused v1 callers.
type Client struct {
	timeout         time.Duration
	cache           *bootstrapCache
	adapters        map[Protocol]ProtocolAdapter
	networkPolicy   NetworkPolicy
	transport       *http.Transport
	autoTransport   *http.Transport
	ianaWHOISServer string
	whoisReferrals  *whoisReferralCache
	rwhoisNegative  *rwhoisNegativeCache
	pacer           *authorityPacer
	ipCache         *ipRDAPCache
}

// NewClient creates a protocol-aware lookup client. It makes no network
// requests until Route or Lookup is called.
//
// Deprecated: use NewEngine for new integrations.
func NewClient(options ClientOptions) *Client {
	timeout := options.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxConnsPerHost = 4
	transport.MaxIdleConnsPerHost = 4
	autoTransport := transport.Clone()
	// Automatic registry discovery must connect directly so an environment
	// proxy cannot resolve a referral again after Whodis validates it.
	autoTransport.Proxy = nil
	autoTransport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return dialAutomaticContext(ctx, network, address, timeout, options.NetworkPolicy)
	}
	c := &Client{
		timeout:        timeout,
		cache:          newBootstrapCache(options.CacheDirectory),
		adapters:       make(map[Protocol]ProtocolAdapter),
		networkPolicy:  options.NetworkPolicy,
		transport:      transport,
		autoTransport:  autoTransport,
		whoisReferrals: newWHOISReferralCache(),
		rwhoisNegative: newRWHOISNegativeCache(),
		pacer:          newAuthorityPacer(),
		ipCache:        newIPRDAPCache(),
	}
	c.adapters[ProtocolRDAP] = rdapAdapter{client: c}
	c.adapters[ProtocolWHOIS] = whoisAdapter{client: c}
	c.adapters[ProtocolRWHOIS] = rwhoisAdapter{client: c}
	for _, adapter := range options.Adapters {
		if adapter != nil {
			c.adapters[adapter.Protocol()] = adapter
		}
	}
	return c
}

// Close releases pooled network transports. It is safe to call repeatedly.
func (c *Client) Close() error {
	if c != nil && c.transport != nil {
		c.transport.CloseIdleConnections()
	}
	if c != nil && c.autoTransport != nil {
		c.autoTransport.CloseIdleConnections()
	}
	return nil
}

func (c *Client) waitAuthority(ctx context.Context, host string) error {
	if c == nil || c.pacer == nil {
		return nil
	}
	return c.pacer.wait(ctx, host)
}

func (c *Client) recordAuthorityRateLimit(initialHost, responseHost string, retryAfter time.Duration) {
	if c == nil || c.pacer == nil {
		return
	}
	if responseHost != "" {
		c.pacer.recordCooldown(responseHost, retryAfter)
	}
	if initialHost != "" && !strings.EqualFold(initialHost, responseHost) {
		c.pacer.recordCooldown(initialHost, retryAfter)
	}
}

// ParseTarget classifies and canonicalizes one user supplied lookup target.
func ParseTarget(input string) (Target, error) {
	original := strings.TrimSpace(input)
	if original == "" {
		return Target{}, lookupError(ErrorInvalidInput, "a domain, IP address, CIDR, or ASN is required", nil)
	}

	if canonical, recognized, err := parsePrefixedASN(original); recognized {
		if err != nil {
			return Target{}, err
		}
		return Target{Original: original, Canonical: canonical, Kind: KindASN}, nil
	}
	if n, err := strconv.ParseUint(original, 10, 32); err == nil {
		return Target{Original: original, Canonical: fmt.Sprintf("%d", n), Kind: KindASN}, nil
	}

	if addr, err := netip.ParseAddr(original); err == nil {
		if addr.Zone() != "" {
			return Target{}, lookupError(ErrorInvalidInput, "scoped IPv6 addresses are invalid registration targets", nil)
		}
		return Target{Original: original, Canonical: addr.String(), Kind: KindIP}, nil
	}
	if prefix, err := netip.ParsePrefix(original); err == nil {
		return Target{Original: original, Canonical: prefix.Masked().String(), Kind: KindIP}, nil
	}

	if _, ok := entityTag(original); ok {
		return Target{Original: original, Canonical: strings.ToUpper(original), Kind: KindEntity}, nil
	}
	domain := strings.TrimSuffix(strings.ToLower(original), ".")
	if domain == "" || strings.ContainsAny(domain, " /@:") {
		return Target{}, lookupError(ErrorInvalidInput, "invalid domain name", nil)
	}
	canonical, err := idna.Lookup.ToASCII(domain)
	if err != nil || canonical == "" || len(canonical) > 253 {
		return Target{}, lookupError(ErrorInvalidInput, "invalid internationalized domain name", err)
	}
	return Target{Original: original, Canonical: strings.ToLower(canonical), Kind: KindDomain}, nil
}

// Route decides which known authority should receive a lookup without making a
// registration-data query. WHOIS route discovery may query IANA's referral
// service when the selected protocol is WHOIS.
func (c *Client) Route(ctx context.Context, input string, options LookupOptions) (RouteDecision, error) {
	target, err := ParseTarget(input)
	if err != nil {
		return RouteDecision{}, err
	}
	return c.route(ctx, target, normalizedOptions(options))
}

// Lookup resolves one target and returns a stable, renderer-independent model.
func (c *Client) Lookup(ctx context.Context, input string, options LookupOptions) (LookupResult, error) {
	target, err := ParseTarget(input)
	if err != nil {
		return LookupResult{}, err
	}
	opts := normalizedOptions(options)
	if err := validateDNSOptions(target, opts); err != nil {
		return LookupResult{}, err
	}
	if c.ipCache != nil && isIPCacheEligible(target, opts) {
		return c.lookupIPCached(ctx, target, opts)
	}
	storeInIPCache := c.ipCache != nil && target.Kind == KindIP && opts.Server == "" && (opts.Protocol == ProtocolAuto || opts.Protocol == ProtocolRDAP)
	var refreshGen uint64
	if storeInIPCache && opts.RefreshBootstrap {
		refreshGen = c.ipCache.clear()
	}
	result, meta, err := c.lookupDirect(ctx, target, opts)
	if err == nil && storeInIPCache {
		c.ipCache.storeIfGeneration(refreshGen, target, result, meta)
	}
	return result, err
}

type ipLookupMeta struct {
	rdapAuthority string
	rwhoisChecked bool
	rdapPrefixes  []netip.Prefix
}

func isIPCacheEligible(target Target, opts LookupOptions) bool {
	return target.Kind == KindIP && opts.Server == "" && !opts.RefreshBootstrap && (opts.Protocol == ProtocolAuto || opts.Protocol == ProtocolRDAP)
}

func (c *Client) cachedIPRDAPAuthority(target Target) string {
	if c == nil || c.cache == nil {
		return ""
	}
	compiled, ok := c.cache.currentCompiled(bootstrapKindForTarget(target))
	if !ok {
		return ""
	}
	endpoints := compiled.match(target)
	if len(endpoints) == 0 {
		return ""
	}
	return canonicalAuthorityKey(endpoints[0])
}

func canonicalAuthorityKey(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return ""
	}
	endpoint = ensureTrailingSlash(endpoint)
	if parsed, err := url.Parse(endpoint); err == nil && parsed.Host != "" {
		parsed.Scheme = strings.ToLower(parsed.Scheme)
		parsed.Host = strings.ToLower(parsed.Host)
		return parsed.String()
	}
	return strings.ToLower(endpoint)
}

func (c *Client) lookupDirect(ctx context.Context, target Target, opts LookupOptions) (LookupResult, ipLookupMeta, error) {
	var dnsResults chan *DNSResult
	var cancelDNS context.CancelFunc
	if shouldScanDNS(target, opts) {
		dnsContext := ctx
		if opts.DNSMode != DNSAXFR {
			dnsContext, cancelDNS = context.WithTimeout(ctx, dnsScanTimeout(opts.Timeout))
		} else {
			dnsContext, cancelDNS = context.WithCancel(ctx)
		}
		defer cancelDNS()
		dnsResults = make(chan *DNSResult, 1)
		go func() {
			dnsResults <- c.lookupDNS(dnsContext, target, opts)
		}()
	}

	primary, err := c.route(ctx, target, opts)
	if err != nil {
		return LookupResult{}, ipLookupMeta{}, err
	}

	object, sources, err := c.lookupWithRoute(ctx, target, primary)
	if err == nil {
		effectiveRoute := routedSources(primary, sources)
		var meta ipLookupMeta
		if primary.Protocol == ProtocolRDAP {
			meta.rdapAuthority = canonicalAuthorityKey(primary.Endpoint)
			if target.Kind == KindIP {
				meta.rdapPrefixes = ipCacheCoveringPrefixes(object, target)
			}
		}
		if opts.Protocol == ProtocolAuto && primary.Protocol == ProtocolRDAP && target.Kind == KindIP {
			object, sources, effectiveRoute, meta.rwhoisChecked = c.enrichRDAPWithRWHOISOptions(ctx, target, object, sources, effectiveRoute, opts.RefreshBootstrap)
		}
		result := newResult(target, effectiveRoute, nil, object, sources)
		if dnsResults != nil {
			result.DNS = <-dnsResults
		}
		return result, meta, nil
	}
	if target.Kind == KindEntity || !shouldFallback(err, opts.Fallback) || opts.Server != "" {
		return LookupResult{}, ipLookupMeta{}, err
	}

	fallback, fallbackErr := c.alternateRoute(ctx, target, opts, primary.Protocol)
	if fallbackErr != nil {
		return LookupResult{}, ipLookupMeta{}, err
	}
	object, sources, fallbackErr = c.lookupWithRoute(ctx, target, fallback)
	if fallbackErr != nil {
		return LookupResult{}, ipLookupMeta{}, fallbackErr
	}
	result := newResult(target, routedSources(fallback, sources), &primary, object, sources)
	if dnsResults != nil {
		result.DNS = <-dnsResults
	}
	return result, ipLookupMeta{}, nil
}

func (c *Client) lookupIPCached(ctx context.Context, target Target, opts LookupOptions) (LookupResult, error) {
	cache := c.ipCache
	authority := c.cachedIPRDAPAuthority(target)
	coalesceKey := string(opts.Protocol) + "|" + string(opts.Fallback) + "|" + target.Canonical

	cache.mu.Lock()
	if authority != "" {
		if cached, ok := cache.lookupLocked(target, opts.Protocol, authority); ok {
			cache.mu.Unlock()
			return LookupResult{
				SchemaVersion: 2,
				Query:         target,
				Route:         cached.route,
				RetrievedAt:   cached.retrievedAt,
				Object:        cached.object,
				Sources:       cached.sources,
			}, nil
		}
	}
	flight, exists := cache.inflight[coalesceKey]
	if exists {
		flight.waiters++
		cache.mu.Unlock()
	} else {
		flightTimeout := c.timeout
		if opts.Timeout > flightTimeout {
			flightTimeout = opts.Timeout
		}
		if flightTimeout <= 0 {
			flightTimeout = defaultTimeout
		}
		if deadline, ok := ctx.Deadline(); ok {
			if remaining := time.Until(deadline); remaining > flightTimeout {
				flightTimeout = remaining
			}
		}
		flightCtx, cancel := context.WithTimeout(context.Background(), flightTimeout)
		flight = &ipLookupFlight{
			done:       make(chan struct{}),
			waiters:    1,
			generation: cache.generation,
			cancel:     cancel,
		}
		cache.inflight[coalesceKey] = flight
		cache.mu.Unlock()
		go func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					flight.err = lookupError(ErrorProtocol, fmt.Sprintf("registration adapter panic: %v", recovered), nil)
				}
				cancel()
				cache.mu.Lock()
				flight.finished = true
				if cache.inflight[coalesceKey] == flight {
					delete(cache.inflight, coalesceKey)
				}
				cache.mu.Unlock()
				close(flight.done)
			}()
			result, meta, err := c.lookupDirect(flightCtx, target, opts)
			flight.result, flight.err = result, err
			if err == nil && flightCtx.Err() == nil {
				cache.storeIfGeneration(flight.generation, target, result, meta)
			}
		}()
	}

	select {
	case <-flight.done:
		if flight.err != nil {
			return LookupResult{}, cloneLookupError(flight.err)
		}
		cloned := cloneLookupResult(flight.result)
		cloned.Query = target
		return cloned, nil
	case <-ctx.Done():
		cache.mu.Lock()
		flight.waiters--
		shouldCancel := flight.waiters == 0 && !flight.finished
		if shouldCancel && cache.inflight[coalesceKey] == flight {
			delete(cache.inflight, coalesceKey)
		}
		cache.mu.Unlock()
		if shouldCancel {
			flight.cancel()
		}
		return LookupResult{}, contextLookupError("registration lookup", ctx.Err())
	}
}

func newResult(target Target, route RouteDecision, fallback *RouteDecision, object Object, sources []Source) LookupResult {
	object.Events = uniqueEvents(object.Events)
	return LookupResult{
		SchemaVersion: 2,
		Query:         target,
		Route:         route,
		FallbackFrom:  fallback,
		RetrievedAt:   time.Now().UTC(),
		Object:        object,
		Sources:       sources,
	}
}

// uniqueEvents removes duplicate lifecycle facts contributed by overlapping
// registry and registrar RDAP responses. RFC 3339 permits multiple spellings
// of the same instant (for example Z and +00:00), and authorities sometimes
// use a more specific alias such as "registrar expiration" for the same fact.
// Different instants are always retained.
func uniqueEvents(events []Event) []Event {
	result := make([]Event, 0, len(events))
	indexes := make(map[string]int, len(events))
	for _, event := range events {
		event.Action = strings.TrimSpace(event.Action)
		event.Date = strings.TrimSpace(event.Date)
		if event.Action == "" && event.Date == "" {
			continue
		}
		actionClass := eventActionClass(event.Action)
		key := actionClass + "\x00" + eventDateKey(event.Date)
		if index, exists := indexes[key]; exists {
			// Prefer Whodis's common lifecycle wording only when two source
			// events have already proved equivalent by action class and instant.
			if canonical := canonicalEventAction(actionClass); canonical != "" {
				result[index].Action = canonical
			}
			continue
		}
		indexes[key] = len(result)
		result = append(result, event)
	}
	return result
}

func eventActionClass(action string) string {
	key := strings.ToLower(strings.TrimSpace(action))
	key = strings.NewReplacer(" ", "", "-", "", "_", "", ".", "").Replace(key)
	switch key {
	case "registration", "registered", "creation", "created", "registrarregistration":
		return "registration"
	case "expiration", "expiry", "expires", "registryexpiration", "registryexpiry", "registrarexpiration":
		return "expiration"
	case "lastchanged", "lastupdate", "updated", "changed":
		return "lastchanged"
	default:
		return key
	}
}

func canonicalEventAction(actionClass string) string {
	switch actionClass {
	case "registration":
		return "registration"
	case "expiration":
		return "expiration"
	case "lastchanged":
		return "last changed"
	default:
		return ""
	}
}

func registrationEvent(action, date string, source Protocol) Event {
	return Event{Action: action, Date: date, ParsedAt: parseRegistrationDate(date), Source: string(source)}
}

func parseRegistrationDate(date string) *time.Time {
	date = strings.TrimSpace(date)
	for _, layout := range []string{
		time.RFC3339Nano, time.DateOnly, "2006.01.02", "2006/01/02", "2-Jan-2006", "02.01.2006",
		time.DateTime, "2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05 -0700", "2006-01-02 15:04:05 UTC",
		"2006-01-02T15:04:05", "2006-01-02T15:04:05-0700", "2006/01/02 15:04:05", "20060102",
		"2-Jan-2006 15:04:05 UTC", "2-Jan-2006 15:04:05", "2-January-2006",
	} {
		if parsed, err := time.Parse(layout, date); err == nil {
			utc := parsed.UTC()
			return &utc
		}
	}
	return nil
}

func eventDateKey(date string) string {
	if parsed := parseRegistrationDate(date); parsed != nil {
		return parsed.UTC().Format(time.RFC3339Nano)
	}
	return strings.ToLower(strings.TrimSpace(date))
}

func normalizedOptions(options LookupOptions) LookupOptions {
	if options.Protocol == "" {
		options.Protocol = ProtocolAuto
	}
	if options.Fallback == "" {
		options.Fallback = FallbackUnavailable
	}
	if options.Timeout <= 0 {
		options.Timeout = defaultTimeout
	}
	if options.DNSMode == "" {
		options.DNSMode = DNSOff
	}
	return options
}

func validateDNSOptions(target Target, options LookupOptions) error {
	switch options.DNSMode {
	case DNSAuto, DNSOff, DNSScan, DNSAXFR:
	default:
		return lookupError(ErrorInvalidInput, "dns mode must be auto, off, scan, or axfr", nil)
	}
	if options.DNSResolver != "" {
		if options.DNSMode == DNSOff {
			return lookupError(ErrorInvalidInput, "dns resolver cannot be used with dns mode off", nil)
		}
		if _, err := normalizeDNSResolver(options.DNSResolver); err != nil {
			return lookupError(ErrorInvalidInput, err.Error(), err)
		}
	}
	if target.Kind != KindDomain && options.DNSMode != DNSAuto && options.DNSMode != DNSOff {
		return lookupError(ErrorInvalidInput, "dns scans and AXFR require a domain target", nil)
	}
	if target.Kind != KindDomain && options.DNSResolver != "" {
		return lookupError(ErrorInvalidInput, "dns resolver requires a domain target", nil)
	}
	return nil
}

func shouldScanDNS(target Target, options LookupOptions) bool {
	return target.Kind == KindDomain && options.DNSMode != DNSOff
}

func (c *Client) route(ctx context.Context, target Target, options LookupOptions) (RouteDecision, error) {
	if target.Kind == KindEntity && options.Protocol != ProtocolRDAP && options.Protocol != ProtocolAuto {
		return RouteDecision{}, lookupError(ErrorInvalidInput, "entity handles require RDAP", nil)
	}
	if options.Server != "" {
		if options.Protocol != ProtocolRDAP && options.Protocol != ProtocolWHOIS && options.Protocol != ProtocolRWHOIS {
			return RouteDecision{}, lookupError(ErrorInvalidInput, "--server requires --protocol rdap, whois, or rwhois", nil)
		}
		endpoint, err := canonicalEndpoint(options.Protocol, options.Server)
		if err != nil {
			return RouteDecision{}, err
		}
		return RouteDecision{Protocol: options.Protocol, Endpoint: endpoint, DiscoverySource: "command line", Reason: "server explicitly selected"}, nil
	}

	switch options.Protocol {
	case ProtocolRDAP:
		return c.discoverRDAP(ctx, target, options.RefreshBootstrap)
	case ProtocolWHOIS:
		return c.discoverWHOIS(ctx, target, options.RefreshBootstrap)
	case ProtocolRWHOIS:
		return RouteDecision{}, lookupError(ErrorInvalidInput, "--protocol rwhois requires --server because RWhois has no global bootstrap", nil)
	case ProtocolAuto:
		rdapRoute, err := c.discoverRDAP(ctx, target, options.RefreshBootstrap)
		if err == nil || target.Kind == KindEntity {
			return rdapRoute, err
		}
		var typed *LookupError
		if !errors.As(err, &typed) || typed.Kind != ErrorDiscovery {
			return RouteDecision{}, err
		}
		return c.discoverWHOIS(ctx, target, options.RefreshBootstrap)
	default:
		return RouteDecision{}, lookupError(ErrorInvalidInput, "protocol must be auto, rdap, whois, or rwhois", nil)
	}
}

func (c *Client) alternateRoute(ctx context.Context, target Target, options LookupOptions, current Protocol) (RouteDecision, error) {
	if current == ProtocolRDAP {
		return c.discoverWHOIS(ctx, target, options.RefreshBootstrap)
	}
	return c.discoverRDAP(ctx, target, options.RefreshBootstrap)
}

func (c *Client) lookupWithRoute(ctx context.Context, target Target, route RouteDecision) (Object, []Source, error) {
	adapter, ok := c.adapters[route.Protocol]
	if !ok {
		return Object{}, nil, attachRouteError(lookupError(ErrorProtocol, "no adapter is registered for "+string(route.Protocol), nil), route)
	}
	object, sources, err := adapter.Lookup(ctx, target, route)
	if err != nil {
		return object, sources, attachRouteError(err, route)
	}
	return object, sources, nil
}

func routedSources(initial RouteDecision, sources []Source) RouteDecision {
	if len(sources) == 0 {
		return initial
	}
	last := sources[len(sources)-1]
	if last.Protocol != ProtocolRWHOIS {
		return initial
	}
	if initial.Protocol == ProtocolRWHOIS && strings.EqualFold(initial.Endpoint, last.Endpoint) {
		return initial
	}
	if initial.Protocol == ProtocolRWHOIS {
		return RouteDecision{
			Protocol:        ProtocolRWHOIS,
			Endpoint:        last.Endpoint,
			DiscoverySource: "RWhois referral",
			Reason:          "RWhois authority delegated the registration object",
		}
	}
	return RouteDecision{
		Protocol:        ProtocolRWHOIS,
		Endpoint:        last.Endpoint,
		DiscoverySource: "WHOIS RWhois referral",
		Reason:          "authoritative WHOIS service delegated the registration object",
	}
}

// enrichRDAPWithRWHOIS makes RWhois discovery invisible for the common
// network-delegation path: RDAP advertises port43, WHOIS advertises RWhois,
// and RWhois returns the more-specific assignment. Every probe failure keeps
// the successful RDAP result intact.
func (c *Client) enrichRDAPWithRWHOIS(ctx context.Context, target Target, rdapObject Object, rdapSources []Source, current RouteDecision) (Object, []Source, RouteDecision) {
	object, sources, route, _ := c.enrichRDAPWithRWHOISOptions(ctx, target, rdapObject, rdapSources, current, false)
	return object, sources, route
}

func (c *Client) enrichRDAPWithRWHOISOptions(ctx context.Context, target Target, rdapObject Object, rdapSources []Source, current RouteDecision, refresh bool) (Object, []Source, RouteDecision, bool) {
	if target.Kind != KindIP {
		return rdapObject, rdapSources, current, false
	}
	port43 := rdapPort43(rdapSources)
	if port43 == "" {
		return rdapObject, rdapSources, current, true
	}
	negKey := rwhoisNegativeKey(port43, rdapObject, target)
	var probeGen uint64
	if refresh {
		probeGen = c.rwhoisNegative.delete(negKey)
	} else {
		var cached bool
		probeGen, cached = c.rwhoisNegative.check(negKey)
		if cached {
			return rdapObject, rdapSources, current, true
		}
	}
	whoisObject, whoisSources, referral, outcome := (whoisAdapter{client: c}).probeRWHOISReferral(ctx, target, port43)
	switch outcome {
	case rwhoisProbeDefinitiveNone:
		if ctx.Err() == nil {
			c.rwhoisNegative.addIfGeneration(probeGen, negKey)
		}
		return rdapObject, rdapSources, current, true
	case rwhoisProbeFound:
		c.rwhoisNegative.delete(negKey)
		route := RouteDecision{Protocol: ProtocolRWHOIS, Endpoint: referral, DiscoverySource: "RDAP port43 WHOIS referral", Reason: "RDAP authority delegated a more-specific registration object"}
		rwhoisObject, rwhoisSources, err := c.lookupWithRoute(ctx, target, route)
		if err != nil {
			return rdapObject, rdapSources, current, false
		}
		return mergeObjects(rwhoisObject, mergeObjects(whoisObject, rdapObject)), append(append(rdapSources, whoisSources...), rwhoisSources...), routedSources(route, rwhoisSources), true
	default:
		return rdapObject, rdapSources, current, false
	}
}

func shouldFallback(err error, mode FallbackMode) bool {
	if mode == FallbackNone {
		return false
	}
	if mode == FallbackAnyError {
		return true
	}
	var typed *LookupError
	return errors.As(err, &typed) && (typed.Kind == ErrorUnavailable || typed.Kind == ErrorProtocol || typed.Kind == ErrorDiscovery)
}

func canonicalEndpoint(protocol Protocol, input string) (string, error) {
	endpoint := strings.TrimSpace(input)
	if endpoint == "" {
		return "", lookupError(ErrorInvalidInput, "server endpoint cannot be empty", nil)
	}
	if protocol == ProtocolWHOIS {
		endpoint = strings.TrimPrefix(endpoint, "whois://")
		endpoint = strings.TrimSuffix(endpoint, "/")
		if strings.Contains(endpoint, "/") {
			return "", lookupError(ErrorInvalidInput, "WHOIS server must be a host or host:port", nil)
		}
		return endpoint, nil
	}
	if protocol == ProtocolRWHOIS {
		return canonicalRWHOISEndpoint(endpoint)
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", lookupError(ErrorInvalidInput, "RDAP server must be an http or https URL", err)
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	return u.String(), nil
}

type rwhoisNegativeCache struct {
	mu         sync.Mutex
	generation uint64
	entries    map[string]time.Time
	ttl        time.Duration
	maxSize    int
	now        func() time.Time
}

func newRWHOISNegativeCache() *rwhoisNegativeCache {
	return &rwhoisNegativeCache{
		entries: make(map[string]time.Time),
		ttl:     rwhoisNegativeCacheTTL,
		maxSize: rwhoisNegativeCacheMaxSize,
	}
}

func (c *rwhoisNegativeCache) currentTime() time.Time {
	if c != nil && c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *rwhoisNegativeCache) has(key string) bool {
	_, ok := c.check(key)
	return ok
}

func (c *rwhoisNegativeCache) check(key string) (uint64, bool) {
	if c == nil || key == "" {
		return 0, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	expires, ok := c.entries[key]
	if !ok {
		return c.generation, false
	}
	if !c.currentTime().Before(expires) {
		delete(c.entries, key)
		return c.generation, false
	}
	return c.generation, true
}

func (c *rwhoisNegativeCache) addIfGeneration(generation uint64, key string) {
	if c == nil || key == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if generation != c.generation {
		return
	}
	now := c.currentTime()
	if len(c.entries) >= c.maxSize {
		c.pruneLocked(now)
	}
	c.entries[key] = now.Add(c.ttl)
}

func (c *rwhoisNegativeCache) delete(key string) uint64 {
	if c == nil || key == "" {
		return 0
	}
	c.mu.Lock()
	c.generation++
	gen := c.generation
	delete(c.entries, key)
	c.mu.Unlock()
	return gen
}

func (c *rwhoisNegativeCache) clear() uint64 {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	c.generation++
	gen := c.generation
	clear(c.entries)
	c.mu.Unlock()
	return gen
}

func (c *rwhoisNegativeCache) pruneLocked(now time.Time) {
	var oldestKey string
	var oldestTime time.Time
	for key, expires := range c.entries {
		if !now.Before(expires) {
			delete(c.entries, key)
			continue
		}
		if oldestKey == "" || expires.Before(oldestTime) {
			oldestKey = key
			oldestTime = expires
		}
	}
	if len(c.entries) >= c.maxSize && oldestKey != "" {
		delete(c.entries, oldestKey)
	}
}

func rwhoisNegativeKey(port43 string, object Object, target Target) string {
	host := strings.ToLower(strings.TrimSpace(port43))
	if handle := strings.ToLower(strings.TrimSpace(object.Handle)); handle != "" {
		return host + "|handle:" + handle
	}
	if len(object.CIDR) > 0 {
		cidrs := make([]string, 0, len(object.CIDR))
		for _, cidr := range object.CIDR {
			if trimmed := strings.ToLower(strings.TrimSpace(cidr)); trimmed != "" {
				cidrs = append(cidrs, trimmed)
			}
		}
		if len(cidrs) > 0 {
			sort.Strings(cidrs)
			return host + "|cidr:" + strings.Join(cidrs, ",")
		}
	}
	if start, end := strings.TrimSpace(object.StartAddress), strings.TrimSpace(object.EndAddress); start != "" && end != "" {
		return host + "|range:" + strings.ToLower(start) + "-" + strings.ToLower(end)
	}
	return host + "|target:" + strings.ToLower(target.Canonical)
}

type ipCachedResult struct {
	route         RouteDecision
	retrievedAt   time.Time
	object        Object
	sources       []Source
	rwhoisChecked bool
}

type ipPrefixCacheKey struct {
	authority string
	prefix    netip.Prefix
}

type ipCacheEntry struct {
	id        uint64
	authority string
	exactKey  string
	prefixes  []netip.Prefix
	exactOnly bool
	value     ipCachedResult
	expires   time.Time
	lastUsed  uint64
}

type ipLookupFlight struct {
	done       chan struct{}
	result     LookupResult
	err        error
	waiters    int
	finished   bool
	generation uint64
	cancel     context.CancelFunc
}

type ipRDAPCache struct {
	mu         sync.Mutex
	generation uint64
	nextID     uint64
	useSeq     uint64
	entries    map[uint64]*ipCacheEntry
	byExact    map[string]*ipCacheEntry
	byPrefix   map[ipPrefixCacheKey]*ipCacheEntry
	bits4      [3]uint64
	bits6      [3]uint64
	inflight   map[string]*ipLookupFlight
	ttl        time.Duration
	maxSize    int
	now        func() time.Time
}

func newIPRDAPCache() *ipRDAPCache {
	return &ipRDAPCache{
		entries:  make(map[uint64]*ipCacheEntry),
		byExact:  make(map[string]*ipCacheEntry),
		byPrefix: make(map[ipPrefixCacheKey]*ipCacheEntry),
		inflight: make(map[string]*ipLookupFlight),
		ttl:      ipRDAPCacheTTL,
		maxSize:  ipRDAPCacheMaxSize,
	}
}

func (c *ipRDAPCache) currentTime() time.Time {
	if c != nil && c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *ipRDAPCache) clear() uint64 {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	c.generation++
	gen := c.generation
	clear(c.entries)
	clear(c.byExact)
	clear(c.byPrefix)
	clear(c.inflight)
	c.bits4 = [3]uint64{}
	c.bits6 = [3]uint64{}
	c.mu.Unlock()
	return gen
}

func (c *ipRDAPCache) touchLocked(entry *ipCacheEntry) {
	c.useSeq++
	entry.lastUsed = c.useSeq
}

func (c *ipRDAPCache) lookupLocked(target Target, protocol Protocol, authority string) (ipCachedResult, bool) {
	if authority == "" {
		return ipCachedResult{}, false
	}
	now := c.currentTime()
	if entry, ok := c.byExact[target.Canonical]; ok {
		if !now.Before(entry.expires) {
			c.deleteEntryLocked(entry)
		} else if entry.authority == authority {
			if ipCacheEntryMatchesProtocol(entry.value, protocol) {
				c.touchLocked(entry)
				return cloneIPCachedResult(entry.value), true
			}
			return ipCachedResult{}, false
		}
	}
	targetPrefix, ok := parseIPTargetPrefix(target.Canonical)
	if !ok {
		return ipCachedResult{}, false
	}
	bitSet := c.bits6
	if targetPrefix.Addr().Is4() {
		bitSet = c.bits4
	}
	for length := targetPrefix.Bits(); length >= 0; length-- {
		if !hasPrefixBit(bitSet, length) {
			continue
		}
		candidate := ipPrefixCacheKey{
			authority: authority,
			prefix:    netip.PrefixFrom(targetPrefix.Addr(), length).Masked(),
		}
		entry, exists := c.byPrefix[candidate]
		if !exists {
			continue
		}
		if !now.Before(entry.expires) {
			c.deleteEntryLocked(entry)
			continue
		}
		if entry.exactOnly || !ipCacheEntryMatchesProtocol(entry.value, protocol) || !ipCacheEntryWithinReuseScope(entry, candidate.prefix, targetPrefix) {
			return ipCachedResult{}, false
		}
		c.touchLocked(entry)
		return cloneIPCachedResult(entry.value), true
	}
	return ipCachedResult{}, false
}

func ipCacheEntryWithinReuseScope(entry *ipCacheEntry, coveringPrefix, targetPrefix netip.Prefix) bool {
	localBits := 64
	if coveringPrefix.Addr().Is4() {
		localBits = 24
	}
	if coveringPrefix.Bits() >= localBits {
		return true
	}
	queried, ok := parseIPTargetPrefix(entry.exactKey)
	if !ok || queried.Addr().BitLen() != targetPrefix.Addr().BitLen() {
		return false
	}
	return netip.PrefixFrom(queried.Addr(), localBits).Masked().Contains(targetPrefix.Addr())
}

func (c *ipRDAPCache) storeIfGeneration(generation uint64, target Target, result LookupResult, meta ipLookupMeta) {
	if c == nil || result.FallbackFrom != nil {
		return
	}
	if result.Route.Protocol != ProtocolRDAP && result.Route.Protocol != ProtocolRWHOIS {
		return
	}
	authority := canonicalAuthorityKey(meta.rdapAuthority)
	if authority == "" && result.Route.Protocol == ProtocolRDAP {
		authority = canonicalAuthorityKey(result.Route.Endpoint)
	}
	if authority == "" {
		return
	}
	prefixes := slices.Clone(meta.rdapPrefixes)
	if len(prefixes) == 0 {
		prefixes = ipCacheCoveringPrefixes(result.Object, target)
	}
	exactOnly := result.Route.Protocol != ProtocolRDAP
	c.mu.Lock()
	defer c.mu.Unlock()
	if generation != c.generation {
		return
	}
	now := c.currentTime()
	if old, ok := c.byExact[target.Canonical]; ok {
		c.deleteEntryLocked(old)
	}
	if len(c.entries) >= c.maxSize {
		c.evictLocked(now)
	}
	c.nextID++
	c.useSeq++
	entry := &ipCacheEntry{
		id:        c.nextID,
		authority: authority,
		exactKey:  target.Canonical,
		prefixes:  prefixes,
		exactOnly: exactOnly,
		value: ipCachedResult{
			route:         cloneRouteDecision(result.Route),
			retrievedAt:   result.RetrievedAt,
			object:        cloneObject(result.Object),
			sources:       cloneSources(result.Sources),
			rwhoisChecked: meta.rwhoisChecked,
		},
		expires:  now.Add(c.ttl),
		lastUsed: c.useSeq,
	}
	c.entries[entry.id] = entry
	c.byExact[entry.exactKey] = entry
	for _, prefix := range prefixes {
		c.byPrefix[ipPrefixCacheKey{authority: authority, prefix: prefix}] = entry
		if prefix.Addr().Is4() {
			setPrefixBit(&c.bits4, prefix.Bits())
		} else {
			setPrefixBit(&c.bits6, prefix.Bits())
		}
	}
}

func (c *ipRDAPCache) evictLocked(now time.Time) {
	var expired []*ipCacheEntry
	var oldest *ipCacheEntry
	for _, entry := range c.entries {
		if !now.Before(entry.expires) {
			expired = append(expired, entry)
			continue
		}
		if oldest == nil || entry.lastUsed < oldest.lastUsed {
			oldest = entry
		}
	}
	for _, entry := range expired {
		c.deleteEntryLocked(entry)
	}
	if len(c.entries) >= c.maxSize && oldest != nil {
		c.deleteEntryLocked(oldest)
	}
}

func (c *ipRDAPCache) deleteEntryLocked(entry *ipCacheEntry) {
	delete(c.entries, entry.id)
	if cur, ok := c.byExact[entry.exactKey]; ok && cur == entry {
		delete(c.byExact, entry.exactKey)
	}
	removedPrefix := false
	for _, prefix := range entry.prefixes {
		key := ipPrefixCacheKey{authority: entry.authority, prefix: prefix}
		if cur, ok := c.byPrefix[key]; ok && cur == entry {
			delete(c.byPrefix, key)
			removedPrefix = true
		}
	}
	if removedPrefix {
		c.rebuildPrefixBitsLocked()
	}
}

func (c *ipRDAPCache) rebuildPrefixBitsLocked() {
	c.bits4 = [3]uint64{}
	c.bits6 = [3]uint64{}
	for key := range c.byPrefix {
		if key.prefix.Addr().Is4() {
			setPrefixBit(&c.bits4, key.prefix.Bits())
		} else {
			setPrefixBit(&c.bits6, key.prefix.Bits())
		}
	}
}

func ipCacheEntryMatchesProtocol(val ipCachedResult, protocol Protocol) bool {
	if protocol == ProtocolRDAP {
		return val.route.Protocol == ProtocolRDAP
	}
	if val.route.Protocol == ProtocolRWHOIS {
		return true
	}
	return val.rwhoisChecked || rdapPort43(val.sources) == ""
}

func setPrefixBit(mask *[3]uint64, length int) {
	if length >= 0 && length <= 128 {
		mask[length/64] |= 1 << uint(length%64)
	}
}

func hasPrefixBit(mask [3]uint64, length int) bool {
	if length < 0 || length > 128 {
		return false
	}
	return mask[length/64]&(1<<uint(length%64)) != 0
}

func parseIPTargetPrefix(canonical string) (netip.Prefix, bool) {
	if addr, err := netip.ParseAddr(canonical); err == nil {
		if addr.Zone() != "" {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	prefix, err := netip.ParsePrefix(canonical)
	if err != nil {
		return netip.Prefix{}, false
	}
	return prefix.Masked(), true
}

func ipCacheCoveringPrefixes(object Object, target Target) []netip.Prefix {
	tFirst, tLast, ok := targetAddressRange(target.Canonical)
	if !ok {
		return nil
	}
	var rangeStart, rangeEnd netip.Addr
	hasRange := false
	if s, err1 := netip.ParseAddr(strings.TrimSpace(object.StartAddress)); err1 == nil && s.Zone() == "" {
		if e, err2 := netip.ParseAddr(strings.TrimSpace(object.EndAddress)); err2 == nil && e.Zone() == "" && s.BitLen() == e.BitLen() && s.Compare(e) <= 0 {
			rangeStart, rangeEnd, hasRange = s, e, true
		}
	}
	var prefixes []netip.Prefix
	seen := make(map[netip.Prefix]struct{}, len(object.CIDR))
	for _, raw := range object.CIDR {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		prefix = prefix.Masked()
		pFirst, pLast := prefixAddressRange(prefix)
		if pFirst.BitLen() != tFirst.BitLen() {
			continue
		}
		if hasRange && (pFirst.Compare(rangeStart) < 0 || pLast.Compare(rangeEnd) > 0) {
			continue
		}
		if !hasRange && (pFirst.Compare(tFirst) > 0 || pLast.Compare(tLast) < 0) {
			continue
		}
		if _, dup := seen[prefix]; !dup {
			seen[prefix] = struct{}{}
			prefixes = append(prefixes, prefix)
		}
	}
	if len(prefixes) == 0 && hasRange {
		if prefix, exact := exactPrefixFromRange(rangeStart, rangeEnd); exact {
			pFirst, pLast := prefixAddressRange(prefix)
			if pFirst.Compare(tFirst) <= 0 && pLast.Compare(tLast) >= 0 {
				prefixes = append(prefixes, prefix)
			}
		}
	}
	return prefixes
}

func exactPrefixFromRange(start, end netip.Addr) (netip.Prefix, bool) {
	if start.BitLen() != end.BitLen() || start.Compare(end) > 0 {
		return netip.Prefix{}, false
	}
	if start.Is4() {
		sBytes, eBytes := start.As4(), end.As4()
		s := binary.BigEndian.Uint32(sBytes[:])
		e := binary.BigEndian.Uint32(eBytes[:])
		hostBits := bits.Len32(s ^ e)
		if hostBits == 32 {
			if s == 0 && e == ^uint32(0) {
				return netip.PrefixFrom(start, 0), true
			}
			return netip.Prefix{}, false
		}
		mask := (uint32(1) << hostBits) - 1
		if (s&mask) != 0 || (e&mask) != mask {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(start, 32-hostBits), true
	}
	sBytes, eBytes := start.As16(), end.As16()
	sHi, sLo := binary.BigEndian.Uint64(sBytes[:8]), binary.BigEndian.Uint64(sBytes[8:])
	eHi, eLo := binary.BigEndian.Uint64(eBytes[:8]), binary.BigEndian.Uint64(eBytes[8:])
	diffHi, diffLo := sHi^eHi, sLo^eLo
	hostBits := bits.Len64(diffLo)
	if diffHi != 0 {
		hostBits = 64 + bits.Len64(diffHi)
	}
	if hostBits == 128 {
		if sHi == 0 && sLo == 0 && eHi == ^uint64(0) && eLo == ^uint64(0) {
			return netip.PrefixFrom(start, 0), true
		}
		return netip.Prefix{}, false
	}
	var maskHi, maskLo uint64
	if hostBits >= 64 {
		maskLo = ^uint64(0)
		if hostBits > 64 {
			maskHi = (uint64(1) << (hostBits - 64)) - 1
		}
	} else if hostBits > 0 {
		maskLo = (uint64(1) << hostBits) - 1
	}
	if (sHi&maskHi) != 0 || (sLo&maskLo) != 0 || (eHi&maskHi) != maskHi || (eLo&maskLo) != maskLo {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(start, 128-hostBits), true
}

func cloneIPCachedResult(in ipCachedResult) ipCachedResult {
	return ipCachedResult{
		route:         cloneRouteDecision(in.route),
		retrievedAt:   in.retrievedAt,
		object:        cloneObject(in.object),
		sources:       cloneSources(in.sources),
		rwhoisChecked: in.rwhoisChecked,
	}
}

func cloneLookupError(err error) error {
	if err == nil {
		return nil
	}
	if direct, ok := err.(*LookupError); ok {
		if direct == nil {
			return nil
		}
		copied := *direct
		if direct.Route != nil {
			routeCopy := cloneRouteDecision(*direct.Route)
			copied.Route = &routeCopy
		}
		if direct.Cause != nil {
			copied.Cause = cloneLookupError(direct.Cause)
		}
		return &copied
	}
	var typed *LookupError
	if errors.As(err, &typed) && typed != nil {
		copied := *typed
		if typed.Route != nil {
			routeCopy := cloneRouteDecision(*typed.Route)
			copied.Route = &routeCopy
		}
		copied.Cause = err
		return &copied
	}
	return err
}

func cloneLookupResult(in LookupResult) LookupResult {
	out := in
	out.Route = cloneRouteDecision(in.Route)
	if in.FallbackFrom != nil {
		copied := cloneRouteDecision(*in.FallbackFrom)
		out.FallbackFrom = &copied
	}
	out.Object = cloneObject(in.Object)
	out.Sources = cloneSources(in.Sources)
	return out
}

func cloneRouteDecision(in RouteDecision) RouteDecision {
	out := in
	out.Alternates = slices.Clone(in.Alternates)
	return out
}

func cloneSources(in []Source) []Source {
	return slices.Clone(in)
}

func cloneObject(in Object) Object {
	out := in
	out.Status = slices.Clone(in.Status)
	out.Events = slices.Clone(in.Events)
	out.Nameservers = slices.Clone(in.Nameservers)
	out.CIDR = slices.Clone(in.CIDR)
	out.Entities = cloneEntities(in.Entities)
	out.ParentLinks = slices.Clone(in.ParentLinks)
	out.Redactions = slices.Clone(in.Redactions)
	for i, event := range in.Events {
		out.Events[i].ParsedAt = cloneValue(event.ParsedAt)
	}
	if dns := in.SecureDNS; dns != nil {
		out.SecureDNS = &RDAPSecureDNS{ZoneSigned: cloneValue(dns.ZoneSigned), DelegationSigned: cloneValue(dns.DelegationSigned), MaxSigLife: cloneValue(dns.MaxSigLife), DSData: slices.Clone(dns.DSData), KeyData: slices.Clone(dns.KeyData)}
	}
	if len(in.Notices) > 0 {
		out.Notices = make([]Notice, len(in.Notices))
		for i, notice := range in.Notices {
			notice.Description = slices.Clone(notice.Description)
			notice.Links = slices.Clone(notice.Links)
			out.Notices[i] = notice
		}
	}
	if len(in.Extras) > 0 {
		out.Extras = make(map[string][]string, len(in.Extras))
		for k, v := range in.Extras {
			out.Extras[k] = slices.Clone(v)
		}
	}
	return out
}

func cloneValue[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneEntities(entities []Entity) []Entity {
	out := slices.Clone(entities)
	for i, entity := range entities {
		out[i].Roles = slices.Clone(entity.Roles)
		out[i].Address = slices.Clone(entity.Address)
		out[i].PublicIDs = slices.Clone(entity.PublicIDs)
		out[i].Entities = cloneEntities(entity.Entities)
	}
	return out
}
