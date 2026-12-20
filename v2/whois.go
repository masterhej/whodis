package whodis

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	ianaWHOIS                 = "whois.iana.org"
	maximumWHOISLine          = 1 << 20
	maximumWHOISData          = 8 << 20
	whoisReferralCacheTTL     = 24 * time.Hour
	whoisReferralCacheMaxSize = 1024
)

type whoisReferralEntry struct {
	endpoint string
	expires  time.Time
}

type whoisReferralFlight struct {
	done       chan struct{}
	endpoint   string
	err        error
	waiters    int
	finished   bool
	generation uint64
	cancel     context.CancelFunc
}

type whoisReferralCache struct {
	mu         sync.Mutex
	generation uint64
	entries    map[string]whoisReferralEntry
	inflight   map[string]*whoisReferralFlight
	ttl        time.Duration
	maxSize    int
	now        func() time.Time
}

func newWHOISReferralCache() *whoisReferralCache {
	return &whoisReferralCache{
		entries:  make(map[string]whoisReferralEntry),
		inflight: make(map[string]*whoisReferralFlight),
		ttl:      whoisReferralCacheTTL,
		maxSize:  whoisReferralCacheMaxSize,
	}
}

func (c *whoisReferralCache) currentTime() time.Time {
	if c != nil && c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *whoisReferralCache) setIfGeneration(generation uint64, key, endpoint string) {
	if c == nil || key == "" || endpoint == "" {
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
	c.entries[key] = whoisReferralEntry{endpoint: endpoint, expires: now.Add(c.ttl)}
}

func (c *whoisReferralCache) clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.generation++
	clear(c.entries)
	clear(c.inflight)
	c.mu.Unlock()
}

func (c *whoisReferralCache) pruneLocked(now time.Time) {
	var oldestKey string
	var oldestTime time.Time
	for key, entry := range c.entries {
		if !now.Before(entry.expires) {
			delete(c.entries, key)
			continue
		}
		if oldestKey == "" || entry.expires.Before(oldestTime) {
			oldestKey = key
			oldestTime = entry.expires
		}
	}
	if len(c.entries) >= c.maxSize && oldestKey != "" {
		delete(c.entries, oldestKey)
	}
}

func (c *whoisReferralCache) resolve(ctx context.Context, key string, refresh bool, baseTimeout time.Duration, fetch func(context.Context) (string, error)) (string, error) {
	if c == nil {
		return fetch(ctx)
	}
	if refresh {
		c.mu.Lock()
		c.generation++
		gen := c.generation
		delete(c.entries, key)
		delete(c.inflight, key)
		c.mu.Unlock()
		endpoint, err := fetch(ctx)
		if err == nil {
			c.setIfGeneration(gen, key, endpoint)
		}
		return endpoint, err
	}
	c.mu.Lock()
	if entry, ok := c.entries[key]; ok {
		if c.currentTime().Before(entry.expires) {
			c.mu.Unlock()
			return entry.endpoint, nil
		}
		delete(c.entries, key)
	}
	flight, exists := c.inflight[key]
	if exists {
		flight.waiters++
		c.mu.Unlock()
	} else {
		flightTimeout := baseTimeout
		if flightTimeout <= 0 {
			flightTimeout = defaultTimeout
		}
		if deadline, ok := ctx.Deadline(); ok {
			if remaining := time.Until(deadline); remaining > flightTimeout {
				flightTimeout = remaining
			}
		}
		flightCtx, cancel := context.WithTimeout(context.Background(), flightTimeout)
		flight = &whoisReferralFlight{
			done:       make(chan struct{}),
			waiters:    1,
			generation: c.generation,
			cancel:     cancel,
		}
		c.inflight[key] = flight
		c.mu.Unlock()
		go func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					flight.err = lookupError(ErrorProtocol, fmt.Sprintf("WHOIS discovery panic: %v", recovered), nil)
				}
				cancel()
				c.mu.Lock()
				flight.finished = true
				if c.inflight[key] == flight {
					delete(c.inflight, key)
				}
				c.mu.Unlock()
				close(flight.done)
			}()
			endpoint, err := fetch(flightCtx)
			flight.endpoint, flight.err = endpoint, err
			if err == nil && flightCtx.Err() == nil {
				c.setIfGeneration(flight.generation, key, endpoint)
			}
		}()
	}

	select {
	case <-flight.done:
		return flight.endpoint, cloneLookupError(flight.err)
	case <-ctx.Done():
		c.mu.Lock()
		flight.waiters--
		shouldCancel := flight.waiters == 0 && !flight.finished
		if shouldCancel && c.inflight[key] == flight {
			delete(c.inflight, key)
		}
		c.mu.Unlock()
		if shouldCancel {
			flight.cancel()
		}
		return "", contextLookupError("WHOIS discovery", ctx.Err())
	}
}

type whoisAdapter struct{ client *Client }

func (whoisAdapter) Protocol() Protocol { return ProtocolWHOIS }

func (a whoisAdapter) Lookup(ctx context.Context, target Target, route RouteDecision) (Object, []Source, error) {
	endpoint := route.Endpoint
	seen := map[string]bool{}
	var sources []Source
	var accumulated Object
	hasSubstantive := false
	onFailure := func(err error) (Object, []Source, error) {
		if !hasSubstantive {
			return Object{}, sources, err
		}
		accumulated.Notices = append(accumulated.Notices, Notice{
			Title: "WHOIS referral fallback",
			Description: []string{
				fmt.Sprintf("Skipped WHOIS referral to %s (%v). Returning the parent registration data.", endpoint, err),
			},
		})
		return accumulated, sources, nil
	}
	for hop := 0; hop < 4; hop++ {
		automatic := route.DiscoverySource != "command line" || hop > 0
		if seen[strings.ToLower(endpoint)] {
			return onFailure(lookupError(ErrorProtocol, "WHOIS referral loop detected", nil))
		}
		seen[strings.ToLower(endpoint)] = true
		raw, err := a.query(ctx, endpoint, whoisQueryForServer(target, endpoint), automatic)
		if err != nil {
			return onFailure(err)
		}
		document := parseWHOIS(raw)
		sources = append(sources, Source{Protocol: ProtocolWHOIS, Endpoint: endpoint, Authority: endpoint, Raw: document.Raw})
		if document.Err != nil {
			return onFailure(document.Err)
		}
		if whoisDocumentNotFound(document) {
			return onFailure(lookupError(ErrorNotFound, "registration object was not found by WHOIS authority", nil))
		}
		current := normalizeWHOIS(target, document)
		if hop == 0 {
			accumulated = current
		} else {
			accumulated = mergeObjects(current, accumulated)
		}
		hasSubstantive = hasSubstantive || hasSubstantiveWHOISObject(accumulated) || hasPositiveWHOISFields(document)
		if rwhois := rwhoisReferral(document); rwhois != "" {
			route := RouteDecision{Protocol: ProtocolRWHOIS, Endpoint: rwhois, DiscoverySource: "WHOIS RWhois referral", Reason: "authoritative WHOIS service delegated the registration object"}
			object, rwhoisSources, err := a.client.lookupWithRoute(ctx, target, route)
			if err != nil {
				return Object{}, append(sources, rwhoisSources...), err
			}
			sources = append(sources, rwhoisSources...)
			return mergeObjects(object, accumulated), sources, nil
		}
		referral := whoisReferral(document)
		if referral == "" || strings.EqualFold(referral, endpoint) {
			return accumulated, sources, nil
		}
		endpoint = referral
	}
	return accumulated, sources, nil
}

func hasSubstantiveWHOISObject(object Object) bool {
	// For ASN queries normalizeWHOIS sets ASN from the query even on a bare referral.
	return object.Name != "" || object.Handle != "" || object.Registrar != "" ||
		object.RegistrarIANAID != "" || object.StartAddress != "" || object.EndAddress != "" ||
		(object.Kind != KindASN && object.ASN != "") || len(object.CIDR) > 0 ||
		len(object.Nameservers) > 0 || len(object.Entities) > 0 || len(object.Events) > 0
}

func (a whoisAdapter) query(ctx context.Context, endpoint, query string, automatic bool) (string, error) {
	if err := validateProtocolLine(query); err != nil {
		return "", err
	}
	address := endpointWithPort(endpoint)
	var connection net.Conn
	var err error
	if automatic {
		connection, err = dialAutomaticContext(ctx, "tcp", address, a.client.timeout, a.client.networkPolicy)
	} else {
		connection, err = (&net.Dialer{Timeout: a.client.timeout}).DialContext(ctx, "tcp", address)
	}
	if err != nil {
		var typed *LookupError
		if errors.As(err, &typed) {
			return "", typed
		}
		return "", lookupError(ErrorUnavailable, "WHOIS service is unavailable at "+endpoint, err)
	}
	defer connection.Close()
	deadline := time.Now().Add(a.client.timeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	_ = connection.SetDeadline(deadline)
	stopCancelWatch := context.AfterFunc(ctx, func() {
		_ = connection.SetDeadline(time.Now())
		_ = connection.Close()
	})
	defer stopCancelWatch()
	if _, err := io.WriteString(connection, query+"\r\n"); err != nil {
		return "", lookupError(ErrorUnavailable, "could not send WHOIS query", err)
	}
	payload, err := io.ReadAll(io.LimitReader(connection, maximumWHOISData+1))
	if err != nil {
		if ctx.Err() != nil {
			return "", contextLookupError("WHOIS query", ctx.Err())
		}
		return "", lookupError(ErrorUnavailable, "could not read WHOIS response", err)
	}
	if len(payload) > maximumWHOISData {
		return "", lookupError(ErrorProtocol, "WHOIS response exceeds the 8 MiB safety limit", nil)
	}
	if len(payload) == 0 {
		return "", lookupError(ErrorProtocol, "WHOIS service returned an empty response", nil)
	}
	return string(payload), nil
}

func validateProtocolLine(query string) error {
	if strings.IndexFunc(query, unicode.IsControl) >= 0 {
		return lookupError(ErrorInvalidInput, "control character in registration query", nil)
	}
	return nil
}

func contextLookupError(operation string, err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return lookupError(ErrorTimeout, operation+" timed out", err)
	}
	if errors.Is(err, context.Canceled) {
		return lookupError(ErrorCanceled, operation+" was canceled", err)
	}
	return lookupError(ErrorUnavailable, operation+" failed", err)
}

func (c *Client) ianaWHOISEndpoint() string {
	if c != nil && strings.TrimSpace(c.ianaWHOISServer) != "" {
		return strings.TrimSpace(c.ianaWHOISServer)
	}
	return ianaWHOIS
}

func (c *Client) discoverWHOIS(ctx context.Context, target Target, refresh bool) (RouteDecision, error) {
	query := ianaQuery(target)
	key := strings.ToLower(query)
	adapter := whoisAdapter{client: c}
	fetch := func(queryCtx context.Context) (string, error) {
		raw, err := adapter.query(queryCtx, c.ianaWHOISEndpoint(), query, true)
		if err != nil {
			return "", err
		}
		document := parseWHOIS(raw)
		if document.Err != nil {
			return "", document.Err
		}
		endpoint := whoisReferral(document)
		if endpoint == "" {
			return "", lookupError(ErrorDiscovery, "IANA did not publish a WHOIS referral for "+target.Canonical, nil)
		}
		return endpoint, nil
	}
	endpoint, err := c.whoisReferrals.resolve(ctx, key, refresh, c.timeout, fetch)
	if err != nil {
		return RouteDecision{}, err
	}
	return RouteDecision{
		Protocol: ProtocolWHOIS, Endpoint: endpoint, DiscoverySource: "IANA WHOIS referral", Reason: "no authoritative RDAP service was listed for target scope",
	}, nil
}

func endpointWithPort(endpoint string) string {
	endpoint = strings.TrimPrefix(strings.TrimSpace(endpoint), "whois://")
	endpoint = strings.TrimSuffix(endpoint, "/")
	if _, _, err := net.SplitHostPort(endpoint); err == nil {
		return endpoint
	}
	return net.JoinHostPort(strings.Trim(endpoint, "[]"), "43")
}

func whoisQuery(target Target) string {
	if target.Kind == KindASN {
		return "AS" + target.Canonical
	}
	return target.Canonical
}

func whoisQueryForServer(target Target, endpoint string) string {
	host, _, _ := net.SplitHostPort(endpointWithPort(endpoint))
	name := target.Canonical
	switch strings.TrimSuffix(strings.ToLower(host), ".") {
	case "whois.verisign-grs.com":
		if target.Kind == KindDomain && (strings.HasSuffix(name, ".com") || strings.HasSuffix(name, ".net")) {
			return "domain " + name
		}
	case "whois.denic.de":
		if target.Kind == KindDomain && strings.HasSuffix(name, ".de") {
			return "-T dn,ace " + name
		}
	case "whois.jprs.jp":
		if target.Kind == KindDomain && strings.HasSuffix(name, ".jp") {
			return name + "/e"
		}
	case "whois.arin.net":
		if target.Kind == KindIP {
			return "n + " + name
		}
		if target.Kind == KindASN {
			return "a + " + name
		}
	}
	// RIPE, APNIC, LACNIC and AFRINIC accept bare addresses and AS-prefixed
	// numbers. Avoid provider flags on these and on user-selected servers.
	return whoisQuery(target)
}

func ianaQuery(target Target) string {
	if target.Kind == KindDomain {
		parts := strings.Split(target.Canonical, ".")
		return parts[len(parts)-1]
	}
	return whoisQuery(target)
}

type whoisDocument struct {
	Raw    string
	Fields map[string][]string
	Blocks []map[string][]string
	Err    error
}

func decodeWHOIS(raw string) string {
	raw = strings.TrimPrefix(raw, "\ufeff")
	if utf8.ValidString(raw) {
		return raw
	}
	// Windows-1252 differs from Latin-1 only in the C1 range. Keep the
	// Latin-1 code points for bytes undefined in Windows-1252.
	const c1 = "€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008dŽ\u008f\u0090‘’“”•–—˜™š›œ\u009džŸ"
	table := []rune(c1)
	var decoded strings.Builder
	decoded.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b >= 0x80 && b <= 0x9f {
			decoded.WriteRune(table[b-0x80])
		} else {
			decoded.WriteRune(rune(b))
		}
	}
	return decoded.String()
}

func parseWHOIS(raw string) whoisDocument {
	raw = decodeWHOIS(raw)
	document := whoisDocument{Raw: raw, Fields: map[string][]string{}}
	scanner := bufio.NewScanner(strings.NewReader(raw))
	scanner.Buffer(make([]byte, 4<<10), maximumWHOISLine)
	var block map[string][]string
	var key string
	var value strings.Builder
	flush := func() {
		if key != "" && value.Len() > 0 {
			text := value.String()
			document.Fields[key] = append(document.Fields[key], text)
			if block != nil {
				block[key] = append(block[key], text)
			}
		}
		key = ""
		value.Reset()
	}
	for scanner.Scan() {
		rawLine := scanner.Text()
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.ContainsAny(line[:1], "%#;") {
			flush()
			block = nil
			continue
		}
		// Only RPSL blocks use indented values. Many domain registries
		// indent every field, including the field name.
		indented := strings.ContainsAny(rawLine[:1], " \t+")
		if block != nil && key != "" && indented {
			continuation := strings.TrimSpace(strings.TrimPrefix(line, "+"))
			if continuation != "" && value.Len() > 0 {
				value.WriteByte(' ')
			}
			value.WriteString(continuation)
			continue
		}
		flush()
		field, text, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		key = compactKey(field)
		if block == nil && !indented && isRPSLField(key) {
			block = make(map[string][]string)
			document.Blocks = append(document.Blocks, block)
		}
		value.WriteString(strings.TrimSpace(text))
	}
	flush()
	for key, values := range document.Fields {
		document.Fields[key] = distinctFields(values)
	}
	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			document.Err = lookupError(ErrorProtocol, "WHOIS response line exceeded 1 MiB", err)
		} else {
			document.Err = lookupError(ErrorProtocol, "could not parse WHOIS response", err)
		}
	}
	return document
}

func isRPSLField(key string) bool {
	switch key {
	case "inetnum", "inet6num", "autnum", "route", "route6", "role", "person", "organisation", "mntner", "descr", "abusemailbox":
		return true
	}
	return false
}

func compactKey(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.NewReplacer(" ", "", "-", "", "_", "", ".", "").Replace(value)
	return value
}

func firstField(document whoisDocument, keys ...string) string {
	for _, key := range keys {
		if values := document.Fields[compactKey(key)]; len(values) > 0 {
			return values[0]
		}
	}
	return ""
}

func allFields(document whoisDocument, keys ...string) []string {
	var output []string
	for _, key := range keys {
		output = append(output, document.Fields[compactKey(key)]...)
	}
	return distinctFields(output)
}

func whoisReferral(document whoisDocument) string {
	value := firstField(document, "whois", "whois server", "registrar whois server", "referralserver", "refer", "referto")
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "rwhois://") {
		return ""
	}
	if strings.HasPrefix(lower, "whois://") {
		value = value[len("whois://"):]
	}
	value = strings.TrimSuffix(value, "/")
	if strings.ContainsAny(value, " \t/") {
		return ""
	}
	return value
}

func rwhoisReferral(document whoisDocument) string {
	for _, key := range []string{"referralserver", "refer", "referto", "whois", "whois server"} {
		for _, value := range document.Fields[compactKey(key)] {
			value = strings.TrimSpace(value)
			if !strings.HasPrefix(strings.ToLower(value), "rwhois://") {
				continue
			}
			if endpoint, err := canonicalEndpoint(ProtocolRWHOIS, value); err == nil {
				return endpoint
			}
		}
	}
	return ""
}

type rwhoisProbeOutcome int

const (
	rwhoisProbeTransientFailure rwhoisProbeOutcome = iota
	rwhoisProbeDefinitiveNone
	rwhoisProbeFound
)

// probeRWHOISReferral follows ordinary WHOIS referrals only long enough to
// find an advertised RWhois authority. It is deliberately best-effort: it is
// used to enrich an already-successful RDAP response, distinguishing a
// definitive no-referral WHOIS response from a transient probe failure.
func (a whoisAdapter) probeRWHOISReferral(ctx context.Context, target Target, endpoint string) (Object, []Source, string, rwhoisProbeOutcome) {
	seen := map[string]bool{}
	var sources []Source
	for hop := 0; hop < 4; hop++ {
		if seen[strings.ToLower(endpoint)] {
			return Object{}, nil, "", rwhoisProbeTransientFailure
		}
		seen[strings.ToLower(endpoint)] = true
		raw, err := a.query(ctx, endpoint, whoisQueryForServer(target, endpoint), true)
		if err != nil {
			return Object{}, nil, "", rwhoisProbeTransientFailure
		}
		document := parseWHOIS(raw)
		if document.Err != nil {
			return Object{}, nil, "", rwhoisProbeTransientFailure
		}
		if whoisDocumentNotFound(document) {
			return Object{}, nil, "", rwhoisProbeDefinitiveNone
		}
		sources = append(sources, Source{Protocol: ProtocolWHOIS, Endpoint: endpoint, Authority: endpoint, Raw: document.Raw})
		if referral := rwhoisReferral(document); referral != "" {
			return normalizeWHOIS(target, document), sources, referral, rwhoisProbeFound
		}
		referral := whoisReferral(document)
		if referral == "" || strings.EqualFold(referral, endpoint) {
			if len(document.Fields) == 0 {
				return Object{}, nil, "", rwhoisProbeTransientFailure
			}
			return Object{}, nil, "", rwhoisProbeDefinitiveNone
		}
		endpoint = referral
	}
	return Object{}, nil, "", rwhoisProbeTransientFailure
}

func whoisNotFound(raw string) bool {
	return whoisDocumentNotFound(parseWHOIS(raw))
}

func whoisDocumentNotFound(document whoisDocument) bool {
	if hasPositiveWHOISFields(document) {
		return false
	}
	for _, status := range allFields(document, "status") {
		if strings.EqualFold(status, "available") || strings.EqualFold(status, "free") {
			return true
		}
	}
	scanner := bufio.NewScanner(strings.NewReader(document.Raw))
	scanner.Buffer(make([]byte, 4<<10), maximumWHOISLine)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "%error:101:") {
			return true
		}
		if strings.HasPrefix(line, "%") || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if isWHOISNotFoundLine(lower) {
			return true
		}
	}
	return false
}

func hasPositiveWHOISFields(document whoisDocument) bool {
	return firstField(document,
		"domain name",
		"registrar",
		"sponsoring registrar",
		"creation date",
		"created",
		"registered",
		"registration date",
		"registry domain id",
		"name server",
		"nserver",
		"netrange",
		"inetnum",
		"inet6num",
		"netname",
		"network name",
		"cidr",
		"route",
		"route6",
		"aut-num",
		"asnumber",
		"asname",
	) != ""
}

func isWHOISNotFoundLine(lower string) bool {
	if lower == "not found" || lower == "not found." || lower == "no match" || lower == "no match." || lower == "no match!!" {
		return true
	}
	prefixes := []string{
		"no match for",
		"no match found",
		"no entries found",
		"no data found",
		"domain not found",
		"not found in database",
		"not found:",
		"no matching record",
		"object does not exist",
		"the queried object does not exist",
	}
	for _, prefix := range prefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// Prefer the most specific allocation containing the requested network.
// Routes and contact blocks remain available through the full document.
func primaryWHOISBlock(target Target, document whoisDocument) whoisDocument {
	first, last, ip := targetAddressRange(target.Canonical)
	var bestStart, bestEnd netip.Addr
	selected := document
	for _, fields := range document.Blocks {
		block := whoisDocument{Fields: fields}
		if target.Kind == KindASN && strings.EqualFold(firstField(block, "aut-num"), "AS"+target.Canonical) {
			return block
		}
		if !ip {
			continue
		}
		start, end, ok := whoisRange(firstField(block, "inetnum", "inet6num"))
		if !ok || start.BitLen() != first.BitLen() || first.Less(start) || end.Less(last) {
			continue
		}
		if !bestStart.IsValid() || (!start.Less(bestStart) && !bestEnd.Less(end)) {
			selected, bestStart, bestEnd = block, start, end
		}
	}
	return selected
}

func whoisRange(value string) (netip.Addr, netip.Addr, bool) {
	left, right, ranged := strings.Cut(value, "-")
	if !ranged {
		return targetAddressRange(value)
	}
	start, e1 := netip.ParseAddr(strings.TrimSpace(left))
	end, e2 := netip.ParseAddr(strings.TrimSpace(right))
	return start, end, e1 == nil && e2 == nil && start.Zone() == "" && end.Zone() == "" && start.BitLen() == end.BitLen() && !end.Less(start)
}

// Cover even non-aligned inetnum ranges without including outside addresses.
func rangeCIDRs(first, last netip.Addr) []string {
	var result []string
	for first.IsValid() && !last.Less(first) {
		bits := first.BitLen()
		end := first
		for bits > 0 {
			start, next := prefixAddressRange(netip.PrefixFrom(first, bits-1))
			if start != first || last.Less(next) {
				break
			}
			bits--
			end = next
		}
		result = append(result, netip.PrefixFrom(first, bits).String())
		first = end.Next()
	}
	return result
}

func normalizeWHOIS(target Target, document whoisDocument) Object {
	object := Object{Kind: target.Kind, Extras: map[string][]string{}}
	for key, values := range document.Fields {
		object.Extras[key] = append([]string(nil), values...)
	}
	primary := primaryWHOISBlock(target, document)
	switch target.Kind {
	case KindDomain:
		object.Name = firstField(document, "domain name", "domain", "domainname")
		object.Registrar = firstField(document, "registrar", "sponsoring registrar")
		object.RegistrarIANAID = firstField(document, "registrar iana id", "iana id")
		object.Registry = firstField(document, "registry")
		object.DNSSEC = firstField(document, "dnssec")
		object.Status = allFields(document, "domain status", "status")
		object.Nameservers = allFields(document, "name server", "nameserver", "nserver")
	case KindIP:
		object.Name = firstField(primary, "netname", "network name", "name")
		object.Handle = firstField(primary, "netrange", "inetnum", "inet6num", "network")
		object.StartAddress = firstField(primary, "start address")
		object.EndAddress = firstField(primary, "end address")
		object.Country = firstField(primary, "country")
		object.NetworkType = firstField(primary, "nettype", "type", "status")
		if first, last, ok := whoisRange(object.Handle); ok {
			object.StartAddress, object.EndAddress = first.String(), last.String()
			object.CIDR = rangeCIDRs(first, last)
		}
	case KindASN:
		object.ASN = "AS" + target.Canonical
		object.ASNName = firstField(primary, "asname", "autnum", "name")
		object.Name = object.ASNName
		object.ASNType = firstField(primary, "type")
		object.Country = firstField(primary, "country")
	}
	if target.Kind == KindASN || target.Kind == KindIP {
		autnum := firstField(primary, "aut-num")
		if target.Kind == KindIP {
			autnum = firstField(document, "aut-num")
		}
		if n, ok, err := parsePrefixedASN(autnum); ok && err == nil {
			object.ASN = "AS" + n
		}
		object.CIDR = distinctFields(append(object.CIDR, allFields(document, "cidr", "route", "route6")...))
	}
	object.Events = append(object.Events, whoisEvents(primary)...)
	object.Entities = whoisEntities(document)
	if len(object.Extras) == 0 {
		object.Extras = nil
	}
	return object
}

func whoisEvents(document whoisDocument) []Event {
	groups := []struct {
		action string
		keys   []string
	}{
		{"registration", []string{"creation date", "created", "registered", "registration date"}},
		{"last changed", []string{"updated date", "last updated", "changed", "last-modified"}},
		{"expiration", []string{"registry expiry date", "expiration date", "expiry date", "expires"}},
	}
	var events []Event
	for _, group := range groups {
		for _, date := range allFields(document, group.keys...) {
			events = append(events, registrationEvent(group.action, date, ProtocolWHOIS))
		}
	}
	return events
}

func whoisEntities(document whoisDocument) []Entity {
	roles := []struct{ role, prefix string }{
		{"registrant", "registrant"}, {"administrative", "admin"}, {"technical", "tech"}, {"abuse", "abuse"},
	}
	var entities []Entity
	abuseByEmail := make(map[string]int)
	addAbuse := func(contact Entity) {
		if contact.Email != "" {
			key := strings.ToLower(contact.Email)
			if index, found := abuseByEmail[key]; found {
				existing := &entities[index]
				existing.Handle = firstNonEmpty(existing.Handle, contact.Handle)
				existing.Name = firstNonEmpty(existing.Name, contact.Name)
				existing.Phone = firstNonEmpty(existing.Phone, contact.Phone)
				return
			}
			abuseByEmail[key] = len(entities)
		}
		contact.Roles = []string{"abuse"}
		entities = append(entities, contact)
	}
	for _, item := range roles {
		name := firstField(document, item.prefix+" name", item.prefix+"name")
		organization := firstField(document, item.prefix+" organization", item.prefix+"org", item.prefix+"organization")
		email := firstField(document, item.prefix+" email", item.prefix+"email")
		phone := firstField(document, item.prefix+" phone", item.prefix+"phone")
		if name != "" || organization != "" || email != "" || phone != "" {
			entity := Entity{Name: name, Organization: organization, Email: email, Phone: phone}
			if item.role == "abuse" {
				addAbuse(entity)
			} else {
				entity.Roles = []string{item.role}
				entities = append(entities, entity)
			}
		}
	}
	for _, email := range allFields(document, "abuse-mailbox") {
		addAbuse(Entity{Email: email})
	}
	// compactKey also matches the unspaced ARIN field names.
	org := Entity{
		Handle: firstField(document, "org abuse handle"),
		Name:   firstField(document, "org abuse name"),
		Phone:  firstField(document, "org abuse phone"),
	}
	if emails := allFields(document, "org abuse email"); len(emails) > 0 {
		org.Email = emails[0]
		addAbuse(org)
		for _, email := range emails[1:] {
			addAbuse(Entity{Email: email})
		}
	} else if org.Phone != "" {
		addAbuse(org)
	}
	registrar := firstField(document, "registrar", "sponsoring registrar")
	registrarIANAID := firstField(document, "registrar iana id", "iana id")
	registrarAbuseEmail := firstField(document, "registrar abuse contact email")
	registrarAbusePhone := firstField(document, "registrar abuse contact phone")
	if registrar != "" || registrarIANAID != "" || registrarAbuseEmail != "" || registrarAbusePhone != "" {
		registrarEntity := Entity{
			Roles:  []string{"registrar"},
			Handle: registrarIANAID,
			Name:   registrar,
		}
		if registrarIANAID != "" {
			registrarEntity.PublicIDs = []PublicID{{Type: "IANA Registrar ID", Identifier: registrarIANAID}}
		}
		if registrarAbuseEmail != "" || registrarAbusePhone != "" {
			registrarEntity.Entities = []Entity{{
				Roles: []string{"abuse"},
				Email: registrarAbuseEmail,
				Phone: registrarAbusePhone,
			}}
		}
		entities = append(entities, registrarEntity)
	}
	return entities
}
