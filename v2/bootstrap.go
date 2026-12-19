package whodis

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type bootstrapKind string

const (
	bootstrapDNS        bootstrapKind = "dns"
	bootstrapIPv4       bootstrapKind = "ipv4"
	bootstrapIPv6       bootstrapKind = "ipv6"
	bootstrapASN        bootstrapKind = "asn"
	bootstrapObjectTags bootstrapKind = "object-tags"
)

var bootstrapURLs = map[bootstrapKind]string{
	bootstrapDNS:        "https://data.iana.org/rdap/dns.json",
	bootstrapIPv4:       "https://data.iana.org/rdap/ipv4.json",
	bootstrapIPv6:       "https://data.iana.org/rdap/ipv6.json",
	bootstrapASN:        "https://data.iana.org/rdap/asn.json",
	bootstrapObjectTags: "https://data.iana.org/rdap/object-tags.json",
}

type bootstrapRegistry struct {
	Version     string       `json:"version"`
	Publication string       `json:"publication"`
	Services    [][][]string `json:"services"`
}

type bootstrapCacheEntry struct {
	Payload json.RawMessage `json:"payload"`
	Expires time.Time       `json:"expires"`
	ETag    string          `json:"etag,omitempty"`
}

type compiledPrefix struct {
	first     netip.Addr
	last      netip.Addr
	bits      int
	parent    int
	endpoints []string
}

type compiledASNRange struct {
	start     uint32
	end       uint32
	parent    int
	endpoints []string
}

// compiledBootstrap is an immutable, pre-indexed view of one IANA RDAP
// bootstrap generation shared safely across concurrent readers.
type compiledBootstrap struct {
	version      string
	publication  string
	serviceCount int
	domains      map[string][]string
	objectTags   map[string][]string
	ipv4         []compiledPrefix
	ipv6         []compiledPrefix
	asns         []compiledASNRange
}

type bootstrapGeneration struct {
	entry    bootstrapCacheEntry
	compiled *compiledBootstrap
}

type bootstrapCache struct {
	dir        string
	mu         sync.RWMutex
	memory     map[bootstrapKind]bootstrapGeneration
	lockMu     sync.Mutex
	locks      map[bootstrapKind]*sync.Mutex
	httpClient *http.Client
}

func newBootstrapCache(dir string) *bootstrapCache {
	if dir == "" {
		if root, err := os.UserCacheDir(); err == nil {
			dir = filepath.Join(root, "whodis", "bootstrap")
		}
	}
	return &bootstrapCache{
		dir:        dir,
		memory:     make(map[bootstrapKind]bootstrapGeneration),
		locks:      make(map[bootstrapKind]*sync.Mutex),
		httpClient: &http.Client{},
	}
}

func (c *bootstrapCache) currentCompiled(kind bootstrapKind) (*compiledBootstrap, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.RLock()
	gen, ok := c.memory[kind]
	c.mu.RUnlock()
	if ok && gen.compiled != nil && time.Now().Before(gen.entry.Expires) {
		return gen.compiled, true
	}
	return nil, false
}

func (c *bootstrapCache) compiled(ctx context.Context, kind bootstrapKind, refresh bool, timeout time.Duration) (*compiledBootstrap, error) {
	if !refresh {
		c.mu.RLock()
		gen, ok := c.memory[kind]
		c.mu.RUnlock()
		if ok && gen.compiled != nil && time.Now().Before(gen.entry.Expires) {
			return gen.compiled, nil
		}
	}

	lock := c.kindLock(kind)
	lock.Lock()
	defer lock.Unlock()

	gen, haveGen := c.loadGeneration(kind)
	if haveGen && !refresh && time.Now().Before(gen.entry.Expires) {
		return gen.compiled, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, bootstrapURLs[kind], nil)
	if err != nil {
		return nil, lookupError(ErrorUnavailable, "could not prepare IANA bootstrap request", err)
	}
	req.Header.Set("User-Agent", productUserAgent())
	if haveGen && gen.entry.ETag != "" {
		req.Header.Set("If-None-Match", gen.entry.ETag)
	}
	if timeout > 0 {
		requestContext, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		req = req.WithContext(requestContext)
	}
	response, err := c.httpClient.Do(req)
	if err != nil {
		if haveGen && gen.compiled != nil {
			return gen.compiled, nil
		}
		return nil, lookupError(ErrorUnavailable, "could not retrieve IANA RDAP bootstrap data", err)
	}
	defer response.Body.Close()

	if response.StatusCode == http.StatusNotModified && haveGen && gen.compiled != nil {
		updated := gen.entry
		updated.Expires = expiryFromHeaders(response.Header)
		c.store(kind, updated, gen.compiled)
		return gen.compiled, nil
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		if haveGen && gen.compiled != nil {
			return gen.compiled, nil
		}
		return nil, lookupError(ErrorUnavailable, "IANA RDAP bootstrap request returned "+response.Status, nil)
	}
	payload, err := readLimitedBody(response.Body, 5<<20)
	if err != nil {
		return nil, lookupError(ErrorUnavailable, "could not read IANA bootstrap data", err)
	}
	registry, err := decodeBootstrap(payload)
	if err != nil {
		return nil, lookupError(ErrorProtocol, "IANA bootstrap data is malformed", err)
	}
	compiled := compileBootstrap(registry)
	entry := bootstrapCacheEntry{
		Payload: payload,
		Expires: expiryFromHeaders(response.Header),
		ETag:    response.Header.Get("ETag"),
	}
	c.store(kind, entry, compiled)
	return compiled, nil
}

func (c *bootstrapCache) registry(ctx context.Context, kind bootstrapKind, refresh bool, timeout time.Duration) (bootstrapRegistry, error) {
	if _, err := c.compiled(ctx, kind, refresh, timeout); err != nil {
		return bootstrapRegistry{}, err
	}
	c.mu.RLock()
	entry := c.memory[kind].entry
	c.mu.RUnlock()
	registry, err := decodeBootstrap(entry.Payload)
	if err != nil {
		return bootstrapRegistry{}, lookupError(ErrorProtocol, "cached IANA bootstrap data is malformed", err)
	}
	return registry, nil
}

func (c *bootstrapCache) kindLock(kind bootstrapKind) *sync.Mutex {
	c.lockMu.Lock()
	defer c.lockMu.Unlock()
	lock := c.locks[kind]
	if lock == nil {
		lock = &sync.Mutex{}
		c.locks[kind] = lock
	}
	return lock
}

func (c *bootstrapCache) loadGeneration(kind bootstrapKind) (bootstrapGeneration, bool) {
	c.mu.RLock()
	gen, ok := c.memory[kind]
	c.mu.RUnlock()
	if ok && gen.compiled != nil {
		return gen, true
	}
	var entry bootstrapCacheEntry
	if ok && len(gen.entry.Payload) > 0 {
		entry = gen.entry
	} else {
		var diskOK bool
		entry, diskOK = c.read(kind)
		if !diskOK {
			return bootstrapGeneration{}, false
		}
	}
	registry, err := decodeBootstrap(entry.Payload)
	if err != nil {
		return bootstrapGeneration{}, false
	}
	gen = bootstrapGeneration{entry: entry, compiled: compileBootstrap(registry)}
	c.mu.Lock()
	c.memory[kind] = gen
	c.mu.Unlock()
	return gen, true
}

func (c *bootstrapCache) path(kind bootstrapKind) string {
	if c.dir == "" {
		return ""
	}
	return filepath.Join(c.dir, string(kind)+".json")
}

func (c *bootstrapCache) read(kind bootstrapKind) (bootstrapCacheEntry, bool) {
	path := c.path(kind)
	if path == "" {
		return bootstrapCacheEntry{}, false
	}
	const limit = 6 << 20 // 5 MiB registry plus JSON envelope.
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return bootstrapCacheEntry{}, false
	}
	file, err := os.OpenFile(path, os.O_RDONLY|bootstrapReadFlags, 0) // #nosec G304 -- path is a fixed bootstrap filename below the configured cache directory, verified regular and non-symlinked.
	if err != nil {
		return bootstrapCacheEntry{}, false
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return bootstrapCacheEntry{}, false
	}
	payload, err := readLimitedBody(file, limit)
	if err != nil {
		return bootstrapCacheEntry{}, false
	}
	var entry bootstrapCacheEntry
	if json.Unmarshal(payload, &entry) != nil || len(entry.Payload) == 0 {
		return bootstrapCacheEntry{}, false
	}
	return entry, true
}

func (c *bootstrapCache) write(kind bootstrapKind, entry bootstrapCacheEntry) {
	var compiled *compiledBootstrap
	if registry, err := decodeBootstrap(entry.Payload); err == nil {
		compiled = compileBootstrap(registry)
	}
	c.store(kind, entry, compiled)
}

func (c *bootstrapCache) store(kind bootstrapKind, entry bootstrapCacheEntry, compiled *compiledBootstrap) {
	c.mu.Lock()
	c.memory[kind] = bootstrapGeneration{entry: entry, compiled: compiled}
	c.mu.Unlock()
	path := c.path(kind)
	if path == "" {
		return
	}
	if os.MkdirAll(filepath.Dir(path), 0o700) != nil {
		return
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".bootstrap-*.tmp")
	if err != nil {
		return
	}
	temporaryPath := temporary.Name()
	removeTemporary := true
	defer func() {
		if removeTemporary {
			_ = os.Remove(temporaryPath)
		}
	}()
	if temporary.Chmod(0o600) != nil || json.NewEncoder(temporary).Encode(entry) != nil || temporary.Sync() != nil || temporary.Close() != nil {
		_ = temporary.Close()
		return
	}
	if os.Rename(temporaryPath, path) == nil {
		removeTemporary = false
	}
}

func decodeBootstrap(payload []byte) (bootstrapRegistry, error) {
	var registry bootstrapRegistry
	if err := json.Unmarshal(payload, &registry); err != nil {
		return bootstrapRegistry{}, err
	}
	if registry.Version == "" || len(registry.Services) == 0 {
		return bootstrapRegistry{}, errors.New("missing version or services")
	}
	return registry, nil
}

func compileBootstrap(registry bootstrapRegistry) *compiledBootstrap {
	compiled := &compiledBootstrap{
		version:      registry.Version,
		publication:  registry.Publication,
		serviceCount: len(registry.Services),
	}
	for _, service := range registry.Services {
		// RFC 8521 services contain contacts, object tags, then base URLs.
		if len(service) == 3 {
			endpoints := preferredURLs(service[2])
			if len(endpoints) > 0 {
				if compiled.objectTags == nil {
					compiled.objectTags = make(map[string][]string)
				}
				for _, tag := range service[1] {
					tag = strings.ToUpper(strings.TrimSpace(tag))
					if tag != "" && compiled.objectTags[tag] == nil {
						compiled.objectTags[tag] = endpoints
					}
				}
			}
			continue
		}
		if len(service) != 2 || len(service[0]) == 0 || len(service[1]) == 0 {
			continue
		}
		endpoints := preferredURLs(service[1])
		if len(endpoints) == 0 {
			continue
		}
		compileBootstrapService(compiled, service[0], endpoints)
	}
	compiled.ipv4 = buildPrefixTable(compiled.ipv4)
	compiled.ipv6 = buildPrefixTable(compiled.ipv6)
	compiled.asns = buildASNTable(compiled.asns)
	return compiled
}

func compileBootstrapService(b *compiledBootstrap, entries, endpoints []string) {
	for _, raw := range entries {
		entry := strings.ToLower(strings.TrimSpace(raw))
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			masked := prefix.Masked()
			first, last := prefixAddressRange(masked)
			item := compiledPrefix{first: first, last: last, bits: masked.Bits(), parent: -1, endpoints: endpoints}
			if first.Is4() {
				b.ipv4 = append(b.ipv4, item)
			} else {
				b.ipv6 = append(b.ipv6, item)
			}
			continue
		}
		if start, end, ok := parseASNRange(entry); ok {
			b.asns = append(b.asns, compiledASNRange{start: start, end: end, parent: -1, endpoints: endpoints})
			continue
		}
		if b.domains == nil {
			b.domains = make(map[string][]string)
		}
		key := reverseDomainKey(entry)
		if _, exists := b.domains[key]; !exists {
			b.domains[key] = endpoints
		}
	}
}

func parseASNRange(entry string) (uint32, uint32, bool) {
	if entry == "" {
		return 0, 0, false
	}
	if startText, endText, hasDash := strings.Cut(entry, "-"); hasDash {
		start, err1 := strconv.ParseUint(startText, 10, 32)
		end, err2 := strconv.ParseUint(endText, 10, 32)
		if err1 != nil || err2 != nil || start > end {
			return 0, 0, false
		}
		return uint32(start), uint32(end), true
	}
	value, err := strconv.ParseUint(entry, 10, 32)
	if err != nil {
		return 0, 0, false
	}
	return uint32(value), uint32(value), true
}

func prefixAddressRange(prefix netip.Prefix) (netip.Addr, netip.Addr) {
	masked := prefix.Masked()
	first := masked.Addr()
	if first.Is4() {
		raw := first.As4()
		hostBits := uint(32 - masked.Bits())
		var mask uint32
		if hostBits == 32 {
			mask = ^uint32(0)
		} else if hostBits > 0 {
			mask = (uint32(1) << hostBits) - 1
		}
		value := binary.BigEndian.Uint32(raw[:])
		value |= mask
		var end [4]byte
		binary.BigEndian.PutUint32(end[:], value)
		return first, netip.AddrFrom4(end)
	}
	raw := first.As16()
	for i := masked.Bits(); i < 128; i++ {
		raw[i/8] |= 1 << (7 - i%8)
	}
	return first, netip.AddrFrom16(raw)
}

func buildPrefixTable(entries []compiledPrefix) []compiledPrefix {
	if len(entries) == 0 {
		return nil
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if cmp := entries[i].first.Compare(entries[j].first); cmp != 0 {
			return cmp < 0
		}
		return entries[i].bits < entries[j].bits
	})
	dedup := entries[:0]
	for _, entry := range entries {
		if n := len(dedup); n > 0 && dedup[n-1].first == entry.first && dedup[n-1].bits == entry.bits {
			continue
		}
		entry.parent = -1
		dedup = append(dedup, entry)
	}
	var stack []int
	for i := range dedup {
		for len(stack) > 0 && dedup[stack[len(stack)-1]].last.Compare(dedup[i].first) < 0 {
			stack = stack[:len(stack)-1]
		}
		if len(stack) > 0 {
			dedup[i].parent = stack[len(stack)-1]
		}
		stack = append(stack, i)
	}
	return dedup
}

func buildASNTable(entries []compiledASNRange) []compiledASNRange {
	if len(entries) == 0 {
		return nil
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].start != entries[j].start {
			return entries[i].start < entries[j].start
		}
		return entries[i].end > entries[j].end
	})
	dedup := entries[:0]
	for _, entry := range entries {
		if n := len(dedup); n > 0 && dedup[n-1].start == entry.start && dedup[n-1].end == entry.end {
			continue
		}
		entry.parent = -1
		dedup = append(dedup, entry)
	}
	var stack []int
	for i := range dedup {
		for len(stack) > 0 && dedup[stack[len(stack)-1]].end < dedup[i].end {
			stack = stack[:len(stack)-1]
		}
		if len(stack) > 0 {
			dedup[i].parent = stack[len(stack)-1]
		}
		stack = append(stack, i)
	}
	return dedup
}

func reverseDomainKey(domain string) string {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" || !strings.Contains(domain, ".") {
		return domain
	}
	labels := strings.Split(domain, ".")
	for left, right := 0, len(labels)-1; left < right; left, right = left+1, right-1 {
		labels[left], labels[right] = labels[right], labels[left]
	}
	return strings.Join(labels, ".")
}

func expiryFromHeaders(headers http.Header) time.Time {
	if cacheControl := headers.Get("Cache-Control"); cacheControl != "" {
		for _, directive := range strings.Split(cacheControl, ",") {
			parts := strings.SplitN(strings.TrimSpace(directive), "=", 2)
			if len(parts) == 2 && strings.EqualFold(parts[0], "max-age") {
				if seconds, err := strconv.ParseInt(parts[1], 10, 64); err == nil && seconds > 0 {
					return time.Now().Add(time.Duration(seconds) * time.Second)
				}
			}
		}
	}
	if expires := headers.Get("Expires"); expires != "" {
		if when, err := http.ParseTime(expires); err == nil && when.After(time.Now()) {
			return when
		}
	}
	return time.Now().Add(24 * time.Hour)
}

func rdapBootstrapKind(target Target) bootstrapKind {
	if target.Kind == KindEntity {
		return bootstrapObjectTags
	}
	return bootstrapKindForTarget(target)
}

func (c *Client) discoverRDAP(ctx context.Context, target Target, refresh bool) (RouteDecision, error) {
	kind := rdapBootstrapKind(target)
	index, err := c.cache.compiled(ctx, kind, refresh, c.timeout)
	if err != nil {
		return RouteDecision{}, err
	}
	endpoints := index.match(target)
	if len(endpoints) == 0 {
		return RouteDecision{}, lookupError(ErrorDiscovery, "no authoritative RDAP service is listed for "+target.Canonical, nil)
	}
	return RouteDecision{
		Protocol: ProtocolRDAP, Endpoint: endpoints[0], Alternates: endpoints[1:], DiscoverySource: "IANA RDAP bootstrap", Reason: "authoritative RDAP service matched target scope",
	}, nil
}

func (r bootstrapRegistry) match(target Target) []string {
	return compileBootstrap(r).match(target)
}

func (b *compiledBootstrap) match(target Target) []string {
	if b == nil {
		return nil
	}
	switch target.Kind {
	case KindEntity:
		tag, ok := entityTag(target.Canonical)
		if !ok {
			return nil
		}
		return slices.Clone(b.objectTags[tag])
	case KindDomain:
		return b.matchDomain(target.Canonical)
	case KindIP:
		return b.matchIP(target.Canonical)
	case KindASN:
		return b.matchASN(target.Canonical)
	default:
		return nil
	}
}

func (b *compiledBootstrap) matchDomain(canonical string) []string {
	if len(b.domains) == 0 {
		return nil
	}
	key := reverseDomainKey(canonical)
	for {
		if endpoints, ok := b.domains[key]; ok {
			return slices.Clone(endpoints)
		}
		dot := strings.LastIndexByte(key, '.')
		if dot < 0 {
			break
		}
		key = key[:dot]
	}
	if endpoints, ok := b.domains[""]; ok {
		return slices.Clone(endpoints)
	}
	return nil
}

func (b *compiledBootstrap) matchIP(canonical string) []string {
	first, last, ok := targetAddressRange(canonical)
	if !ok {
		return nil
	}
	if first.Is4() {
		return matchPrefixTable(b.ipv4, first, last)
	}
	return matchPrefixTable(b.ipv6, first, last)
}

func matchPrefixTable(table []compiledPrefix, first, last netip.Addr) []string {
	if len(table) == 0 {
		return nil
	}
	idx := sort.Search(len(table), func(i int) bool {
		return table[i].first.Compare(first) > 0
	}) - 1
	for cur := idx; cur >= 0; cur = table[cur].parent {
		if table[cur].last.Compare(last) >= 0 {
			return slices.Clone(table[cur].endpoints)
		}
	}
	return nil
}

func (b *compiledBootstrap) matchASN(canonical string) []string {
	if len(b.asns) == 0 {
		return nil
	}
	value64, err := strconv.ParseUint(canonical, 10, 32)
	if err != nil {
		return nil
	}
	value := uint32(value64)
	idx := sort.Search(len(b.asns), func(i int) bool {
		return b.asns[i].start > value
	}) - 1
	for cur := idx; cur >= 0; cur = b.asns[cur].parent {
		if b.asns[cur].end >= value {
			return slices.Clone(b.asns[cur].endpoints)
		}
	}
	return nil
}

func preferredURLs(urls []string) []string {
	var secure, insecure []string
	for _, endpoint := range urls {
		if strings.HasPrefix(strings.ToLower(endpoint), "https://") {
			secure = appendUnique(secure, ensureTrailingSlash(endpoint))
		} else if strings.HasPrefix(strings.ToLower(endpoint), "http://") {
			insecure = appendUnique(insecure, ensureTrailingSlash(endpoint))
		}
	}
	return append(secure, insecure...)
}

func ensureTrailingSlash(value string) string {
	if !strings.HasSuffix(value, "/") {
		return value + "/"
	}
	return value
}
