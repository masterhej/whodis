package whodis

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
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

	"github.com/ameshkov/dnscrypt/v2"
	mdns "github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// ResolverStrategy controls how multiple configured resolvers are used.
type ResolverStrategy string

const (
	ResolverFirst     ResolverStrategy = "first"
	ResolverAll       ResolverStrategy = "all"
	ResolverFastest   ResolverStrategy = "fastest"
	ResolverRandom    ResolverStrategy = "random"
	ResolverConsensus ResolverStrategy = "consensus"
)

const (
	InventoryProfileStandard = "standard"
	InventoryProfileMinimal  = "minimal"
)

const (
	dnsConnPoolMaxIdlePerKey = 4
	dnsConnPoolMaxIdleTotal  = 32
	dnsConnPoolIdleTimeout   = 30 * time.Second

	dnsLookupCacheMaxTTL     = 60 * time.Second
	dnsLookupCacheMaxEntries = 512
)

// EDNSOptions configures the OPT pseudo-record used for DNS queries.
type EDNSOptions struct {
	BufferSize uint16 `json:"buffer_size,omitempty" yaml:"buffer_size,omitempty"`
	DNSSEC     bool   `json:"dnssec,omitempty" yaml:"dnssec,omitempty"`
	NSID       bool   `json:"nsid,omitempty" yaml:"nsid,omitempty"`
	ECS        string `json:"ecs,omitempty" yaml:"ecs,omitempty"`
	Cookie     string `json:"cookie,omitempty" yaml:"cookie,omitempty"`
	Padding    uint16 `json:"padding,omitempty" yaml:"padding,omitempty"`
}

// TransferOptions configures an explicit AXFR or IXFR request.
type TransferOptions struct {
	Type       string `json:"type,omitempty" yaml:"type,omitempty"`
	Serial     uint32 `json:"serial,omitempty" yaml:"serial,omitempty"`
	TSIGName   string `json:"tsig_name,omitempty" yaml:"tsig_name,omitempty"`
	TSIGSecret string `json:"-" yaml:"-"`
	TSIGAlgo   string `json:"tsig_algorithm,omitempty" yaml:"tsig_algorithm,omitempty"`
	TLS        bool   `json:"tls,omitempty" yaml:"tls,omitempty"`
}

// DNSOptions controls query, inventory, comparison, trace, and transfer.
type DNSOptions struct {
	Types                []string         `json:"types,omitempty" yaml:"types,omitempty"`
	Class                string           `json:"class,omitempty" yaml:"class,omitempty"`
	Resolvers            []string         `json:"resolvers,omitempty" yaml:"resolvers,omitempty"`
	Strategy             ResolverStrategy `json:"strategy,omitempty" yaml:"strategy,omitempty"`
	Recursive            *bool            `json:"recursive,omitempty" yaml:"recursive,omitempty"`
	CheckingDisabled     bool             `json:"checking_disabled,omitempty" yaml:"checking_disabled,omitempty"`
	AuthoritativeOnly    bool             `json:"authoritative_only,omitempty" yaml:"authoritative_only,omitempty"`
	OmitRaw              bool             `json:"omit_raw,omitempty" yaml:"omit_raw,omitempty"`
	InventoryProfile     string           `json:"inventory_profile,omitempty" yaml:"inventory_profile,omitempty"`
	EDNS                 EDNSOptions      `json:"edns,omitempty" yaml:"edns,omitempty"`
	Transfer             TransferOptions  `json:"transfer,omitempty" yaml:"transfer,omitempty"`
	Globalping           bool             `json:"globalping,omitempty" yaml:"globalping,omitempty"`
	GlobalpingLocations  []string         `json:"globalping_locations,omitempty" yaml:"globalping_locations,omitempty"`
	GlobalpingLimit      int              `json:"globalping_limit,omitempty" yaml:"globalping_limit,omitempty"`
	GlobalpingToken      string           `json:"-" yaml:"-"`
	GlobalpingEndpoint   string           `json:"-" yaml:"-"`
	GlobalpingHTTPClient *http.Client     `json:"-" yaml:"-"`
}

// DNSFlags is the stable subset of a DNS message header useful to callers.
type DNSFlags struct {
	Response           bool `json:"response" yaml:"response"`
	Authoritative      bool `json:"authoritative" yaml:"authoritative"`
	Truncated          bool `json:"truncated" yaml:"truncated"`
	RecursionDesired   bool `json:"recursion_desired" yaml:"recursion_desired"`
	RecursionAvailable bool `json:"recursion_available" yaml:"recursion_available"`
	AuthenticatedData  bool `json:"authenticated_data" yaml:"authenticated_data"`
	CheckingDisabled   bool `json:"checking_disabled" yaml:"checking_disabled"`
}

// DNSMessage captures one complete DNS exchange, including every response
// section and transport metadata.
type DNSMessage struct {
	Name           string        `json:"name" yaml:"name"`
	Type           string        `json:"type" yaml:"type"`
	Class          string        `json:"class" yaml:"class"`
	Resolver       string        `json:"resolver" yaml:"resolver"`
	Transport      string        `json:"transport" yaml:"transport"`
	Server         string        `json:"server" yaml:"server"`
	Duration       time.Duration `json:"duration_ns" yaml:"duration_ns"`
	ID             uint16        `json:"id" yaml:"id"`
	Opcode         string        `json:"opcode" yaml:"opcode"`
	Rcode          string        `json:"rcode" yaml:"rcode"`
	Flags          DNSFlags      `json:"flags" yaml:"flags"`
	Answer         []DNSRecord   `json:"answer,omitempty" yaml:"answer,omitempty"`
	Authority      []DNSRecord   `json:"authority,omitempty" yaml:"authority,omitempty"`
	Additional     []DNSRecord   `json:"additional,omitempty" yaml:"additional,omitempty"`
	ExtendedErrors []string      `json:"extended_errors,omitempty" yaml:"extended_errors,omitempty"`
	DNSSEC         string        `json:"dnssec" yaml:"dnssec"`
	Raw            []byte        `json:"raw,omitempty" yaml:"raw,omitempty"`
	Error          string        `json:"error,omitempty" yaml:"error,omitempty"`
}

// DNSDifference is one normalized disagreement between resolvers.
type DNSDifference struct {
	Resolver string   `json:"resolver" yaml:"resolver"`
	Name     string   `json:"name,omitempty" yaml:"name,omitempty"`
	Type     string   `json:"type,omitempty" yaml:"type,omitempty"`
	Class    string   `json:"class,omitempty" yaml:"class,omitempty"`
	Missing  []string `json:"missing,omitempty" yaml:"missing,omitempty"`
	Extra    []string `json:"extra,omitempty" yaml:"extra,omitempty"`
}

// DNSTraceHop is one iterative delegation step.
type DNSTraceHop struct {
	Zone        string        `json:"zone" yaml:"zone"`
	Server      string        `json:"server" yaml:"server"`
	Duration    time.Duration `json:"duration_ns" yaml:"duration_ns"`
	Rcode       string        `json:"rcode" yaml:"rcode"`
	Nameservers []string      `json:"nameservers,omitempty" yaml:"nameservers,omitempty"`
	Addresses   []string      `json:"addresses,omitempty" yaml:"addresses,omitempty"`
	DNSSEC      string        `json:"dnssec" yaml:"dnssec"`
	Glue        string        `json:"glue,omitempty" yaml:"glue,omitempty"`
	Lame        bool          `json:"lame,omitempty" yaml:"lame,omitempty"`
	Error       string        `json:"error,omitempty" yaml:"error,omitempty"`
}

// DNSOperationResult is the common result for every DNS engine operation.
type DNSOperationResult struct {
	DNSSECHygiene    *DNSSECHygiene         `json:"dnssec_hygiene,omitempty" yaml:"dnssec_hygiene,omitempty"`
	DelegationHealth *DelegationHealth      `json:"delegation_health,omitempty" yaml:"delegation_health,omitempty"`
	ConsensusGroups  []DNSConsensusGroup    `json:"consensus_groups,omitempty" yaml:"consensus_groups,omitempty"`
	ConsensusSplit   bool                   `json:"consensus_split,omitempty" yaml:"consensus_split,omitempty"`
	ConsensusAnswers []string               `json:"consensus_answers,omitempty" yaml:"consensus_answers,omitempty"`
	Mode             string                 `json:"mode" yaml:"mode"`
	Messages         []DNSMessage           `json:"messages,omitempty" yaml:"messages,omitempty"`
	Inventory        *DNSResult             `json:"inventory,omitempty" yaml:"inventory,omitempty"`
	Differences      []DNSDifference        `json:"differences,omitempty" yaml:"differences,omitempty"`
	Trace            []DNSTraceHop          `json:"trace,omitempty" yaml:"trace,omitempty"`
	Transfer         *DNSResult             `json:"transfer,omitempty" yaml:"transfer,omitempty"`
	Warnings         []string               `json:"warnings,omitempty" yaml:"warnings,omitempty"`
	Remote           []RemoteDNSMeasurement `json:"remote,omitempty" yaml:"remote,omitempty"`
}

type nativeDNSProvider struct {
	networkPolicy    NetworkPolicy
	httpClient       *http.Client
	exchangeFunc     func(context.Context, *mdns.Msg, resolverSpec) (*mdns.Msg, []byte, error)
	tlsConfigFunc    func(serverName string) *tls.Config
	doqTLSConfigFunc func(serverName string) *tls.Config
	doqDialFunc      func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error)
	trustAnchors     []mdns.DS
	exchangeSlots    chan struct{}
	auxExchangeSlots chan struct{}
	transportMu      sync.Mutex
	closed           bool
	h3Transports     map[string]*http3.Transport
	doqConnections   map[string]*quic.Conn
	doqDials         map[string]*doqDialCall
	dnscryptInfo     map[string]*dnscrypt.ResolverInfo
	connPool         dnsConnPool
	dnssecCache      dnssecKeyCache
	lookupCache      dnsLookupCache
}

type doqDialCall struct {
	done    chan struct{}
	waiters int
	cancel  context.CancelFunc
	conn    *quic.Conn
	err     error
}

type pooledDNSConn struct {
	conn     *mdns.Conn
	lastUsed time.Time
}

type dnsConnPool struct {
	mu     sync.Mutex
	closed bool
	idle   map[string][]pooledDNSConn
	total  int
}

func (pool *dnsConnPool) get(key string, now time.Time) *mdns.Conn {
	var expired []*mdns.Conn
	pool.mu.Lock()
	if pool.closed {
		pool.mu.Unlock()
		return nil
	}
	var chosen *mdns.Conn
	for list := pool.idle[key]; len(list) > 0; list = pool.idle[key] {
		last := len(list) - 1
		item := list[last]
		if last == 0 {
			delete(pool.idle, key)
		} else {
			pool.idle[key] = list[:last]
		}
		pool.total--
		if now.Sub(item.lastUsed) > dnsConnPoolIdleTimeout {
			expired = append(expired, item.conn)
			continue
		}
		chosen = item.conn
		break
	}
	pool.mu.Unlock()
	for _, conn := range expired {
		_ = conn.Close()
	}
	return chosen
}

func (pool *dnsConnPool) put(key string, conn *mdns.Conn, now time.Time) {
	if conn == nil {
		return
	}
	var toClose []*mdns.Conn
	pool.mu.Lock()
	if pool.closed {
		pool.mu.Unlock()
		_ = conn.Close()
		return
	}
	if pool.idle == nil {
		pool.idle = make(map[string][]pooledDNSConn)
	}
	if pool.total >= dnsConnPoolMaxIdleTotal {
		toClose = append(toClose, pool.pruneExpiredLocked(now)...)
	}
	if len(pool.idle[key]) >= dnsConnPoolMaxIdlePerKey {
		pool.mu.Unlock()
		_ = conn.Close()
		for _, c := range toClose {
			_ = c.Close()
		}
		return
	}
	if pool.total >= dnsConnPoolMaxIdleTotal {
		if evicted := pool.evictOldestLocked(); evicted != nil {
			toClose = append(toClose, evicted)
		}
	}
	_ = conn.SetDeadline(time.Time{})
	pool.idle[key] = append(pool.idle[key], pooledDNSConn{conn: conn, lastUsed: now})
	pool.total++
	pool.mu.Unlock()
	for _, c := range toClose {
		_ = c.Close()
	}
}

func (pool *dnsConnPool) pruneExpiredLocked(now time.Time) []*mdns.Conn {
	var expired []*mdns.Conn
	for key, list := range pool.idle {
		kept := list[:0]
		for _, item := range list {
			if now.Sub(item.lastUsed) > dnsConnPoolIdleTimeout {
				expired = append(expired, item.conn)
				pool.total--
				continue
			}
			kept = append(kept, item)
		}
		if len(kept) == 0 {
			delete(pool.idle, key)
		} else {
			pool.idle[key] = kept
		}
	}
	return expired
}

func (pool *dnsConnPool) evictOldestLocked() *mdns.Conn {
	var oldestKey string
	var oldestTime time.Time
	found := false
	for key, list := range pool.idle {
		if len(list) == 0 {
			continue
		}
		if !found || list[0].lastUsed.Before(oldestTime) {
			oldestKey, oldestTime, found = key, list[0].lastUsed, true
		}
	}
	if !found {
		return nil
	}
	list := pool.idle[oldestKey]
	evicted := list[0].conn
	if len(list) == 1 {
		delete(pool.idle, oldestKey)
	} else {
		pool.idle[oldestKey] = list[1:]
	}
	pool.total--
	return evicted
}

func (pool *dnsConnPool) closeAll() {
	pool.mu.Lock()
	pool.closed = true
	toClose := make([]*mdns.Conn, 0, pool.total)
	for key, list := range pool.idle {
		for _, item := range list {
			toClose = append(toClose, item.conn)
		}
		delete(pool.idle, key)
	}
	pool.total = 0
	pool.mu.Unlock()
	for _, conn := range toClose {
		_ = conn.Close()
	}
}

type dnsLookupCacheKey struct {
	resolver string
	name     string
	typeID   uint16
	class    uint16
}

type dnsLookupCacheEntry struct {
	message    DNSMessage
	rawOmitted bool
	expiresAt  time.Time
}

type dnsLookupCache struct {
	mu         sync.Mutex
	closed     bool
	generation uint64
	entries    map[dnsLookupCacheKey]dnsLookupCacheEntry
	nowFunc    func() time.Time
}

func (cache *dnsLookupCache) currentTime() time.Time {
	if cache.nowFunc != nil {
		return cache.nowFunc().UTC()
	}
	return time.Now().UTC()
}

func (cache *dnsLookupCache) get(key dnsLookupCacheKey, omitRaw bool) (DNSMessage, bool) {
	message, _, ok := cache.getWithGeneration(key, omitRaw)
	return message, ok
}

func (cache *dnsLookupCache) getWithGeneration(key dnsLookupCacheKey, omitRaw bool) (DNSMessage, uint64, bool) {
	cache.mu.Lock()
	gen := cache.generation
	if cache.closed {
		cache.mu.Unlock()
		return DNSMessage{}, gen, false
	}
	now := cache.currentTime()
	entry, ok := cache.entries[key]
	if !ok {
		cache.mu.Unlock()
		return DNSMessage{}, gen, false
	}
	if !entry.expiresAt.After(now) {
		delete(cache.entries, key)
		cache.mu.Unlock()
		return DNSMessage{}, gen, false
	}
	if entry.rawOmitted && !omitRaw {
		cache.mu.Unlock()
		return DNSMessage{}, gen, false
	}
	cache.mu.Unlock()
	return cloneDNSMessage(entry.message, omitRaw), gen, true
}

func (cache *dnsLookupCache) put(key dnsLookupCacheKey, message DNSMessage, rawOmitted bool) {
	cache.putChecked(key, message, rawOmitted, 0, false)
}

func (cache *dnsLookupCache) putForGeneration(key dnsLookupCacheKey, message DNSMessage, rawOmitted bool, expectedGen uint64) {
	cache.putChecked(key, message, rawOmitted, expectedGen, true)
}

func (cache *dnsLookupCache) putChecked(key dnsLookupCacheKey, message DNSMessage, rawOmitted bool, expectedGen uint64, checkGen bool) {
	ttl := dnsCacheTTL(message)
	if ttl <= 0 {
		return
	}
	if ttl > dnsLookupCacheMaxTTL {
		ttl = dnsLookupCacheMaxTTL
	}
	stored := cloneDNSMessage(message, rawOmitted)
	cache.mu.Lock()
	if cache.closed || (checkGen && cache.generation != expectedGen) {
		cache.mu.Unlock()
		return
	}
	now := cache.currentTime()
	expiresAt := now.Add(ttl)
	if cache.entries == nil {
		cache.entries = make(map[dnsLookupCacheKey]dnsLookupCacheEntry)
	}
	if _, exists := cache.entries[key]; !exists && len(cache.entries) >= dnsLookupCacheMaxEntries {
		cache.evictExpiredOrOldestLocked(now)
	}
	cache.entries[key] = dnsLookupCacheEntry{message: stored, rawOmitted: rawOmitted, expiresAt: expiresAt}
	cache.mu.Unlock()
}

func (cache *dnsLookupCache) evictExpiredOrOldestLocked(now time.Time) {
	for k, existing := range cache.entries {
		if !existing.expiresAt.After(now) {
			delete(cache.entries, k)
		}
	}
	if len(cache.entries) < dnsLookupCacheMaxEntries {
		return
	}
	var oldestKey dnsLookupCacheKey
	var oldestExpiry time.Time
	first := true
	for k, existing := range cache.entries {
		if first || existing.expiresAt.Before(oldestExpiry) {
			oldestKey, oldestExpiry, first = k, existing.expiresAt, false
		}
	}
	delete(cache.entries, oldestKey)
}

func (cache *dnsLookupCache) clear() {
	cache.mu.Lock()
	cache.generation++
	clear(cache.entries)
	cache.mu.Unlock()
}

func (cache *dnsLookupCache) close() {
	cache.mu.Lock()
	cache.closed = true
	cache.generation++
	clear(cache.entries)
	cache.mu.Unlock()
}

func dnsMessageHasRequestedType(message DNSMessage) bool {
	if strings.EqualFold(message.Type, "ANY") {
		return len(message.Answer) > 0
	}
	for _, record := range message.Answer {
		if strings.EqualFold(record.Type, message.Type) {
			return true
		}
	}
	return false
}

func minDNSRecordTTL(sections ...[]DNSRecord) (uint32, bool) {
	var minTTL uint32
	found := false
	for _, section := range sections {
		for _, record := range section {
			if record.TTL == 0 {
				return 0, false
			}
			if !found || record.TTL < minTTL {
				minTTL = record.TTL
				found = true
			}
		}
	}
	return minTTL, found
}

func negativeSOATTL(authority []DNSRecord) (uint32, bool) {
	var negTTL uint32
	foundSOA := false
	for _, record := range authority {
		if !strings.EqualFold(record.Type, "SOA") {
			continue
		}
		fields := strings.Fields(record.Value)
		if len(fields) < 7 {
			continue
		}
		minttl, err := strconv.ParseUint(fields[6], 10, 32)
		if err != nil {
			continue
		}
		ttl := record.TTL
		if uint32(minttl) < ttl {
			ttl = uint32(minttl)
		}
		if ttl == 0 {
			return 0, false
		}
		if !foundSOA || ttl < negTTL {
			negTTL = ttl
			foundSOA = true
		}
	}
	return negTTL, foundSOA
}

func dnsCacheTTL(message DNSMessage) time.Duration {
	if !usableDNSMessage(message, false) || message.Flags.Truncated {
		return 0
	}
	if message.Rcode == "NOERROR" && dnsMessageHasRequestedType(message) {
		minTTL, ok := minDNSRecordTTL(message.Answer, message.Authority, message.Additional)
		if !ok {
			return 0
		}
		return time.Duration(minTTL) * time.Second
	}
	negTTL, ok := negativeSOATTL(message.Authority)
	if !ok {
		return 0
	}
	secTTL, ok := minDNSRecordTTL(message.Answer, message.Authority, message.Additional)
	if !ok {
		return 0
	}
	if secTTL < negTTL {
		negTTL = secTTL
	}
	return time.Duration(negTTL) * time.Second
}

func cloneDNSRecords(records []DNSRecord) []DNSRecord {
	if len(records) == 0 {
		return nil
	}
	return append([]DNSRecord(nil), records...)
}

func cloneStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	return append([]string(nil), values...)
}

func cloneDNSMessage(message DNSMessage, omitRaw bool) DNSMessage {
	cloned := message
	cloned.Answer = cloneDNSRecords(message.Answer)
	cloned.Authority = cloneDNSRecords(message.Authority)
	cloned.Additional = cloneDNSRecords(message.Additional)
	cloned.ExtendedErrors = cloneStrings(message.ExtendedErrors)
	if omitRaw || len(message.Raw) == 0 {
		cloned.Raw = nil
	} else {
		cloned.Raw = append([]byte(nil), message.Raw...)
	}
	return cloned
}

func newNativeDNSProvider(policy NetworkPolicy) DNSProvider {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxConnsPerHost = 16
	transport.MaxIdleConnsPerHost = 8
	return &nativeDNSProvider{
		networkPolicy:    policy,
		httpClient:       &http.Client{Timeout: dnsQueryTimeout, Transport: transport},
		exchangeSlots:    make(chan struct{}, 16),
		auxExchangeSlots: make(chan struct{}, 16),
		h3Transports:     make(map[string]*http3.Transport),
		doqConnections:   make(map[string]*quic.Conn),
		doqDials:         make(map[string]*doqDialCall),
		dnscryptInfo:     make(map[string]*dnscrypt.ResolverInfo),
	}
}

func (provider *nativeDNSProvider) Close() error {
	provider.transportMu.Lock()
	provider.closed = true
	dialCancels := make([]context.CancelFunc, 0, len(provider.doqDials))
	for key, call := range provider.doqDials {
		dialCancels = append(dialCancels, call.cancel)
		delete(provider.doqDials, key)
	}
	for key, transport := range provider.h3Transports {
		_ = transport.Close()
		delete(provider.h3Transports, key)
	}
	for key, connection := range provider.doqConnections {
		_ = connection.CloseWithError(0, "engine closed")
		delete(provider.doqConnections, key)
	}
	clear(provider.dnscryptInfo)
	provider.transportMu.Unlock()
	for _, cancel := range dialCancels {
		cancel()
	}
	provider.connPool.closeAll()
	provider.dnssecCache.close()
	provider.lookupCache.close()
	if provider.httpClient != nil {
		if transport, ok := provider.httpClient.Transport.(*http.Transport); ok {
			transport.CloseIdleConnections()
		}
	}
	return nil
}

type resolverSpec struct {
	original   string
	transport  string
	address    string
	url        string
	serverName string
}

func resolverCacheKey(resolver resolverSpec) string {
	return resolver.transport + "|" + resolver.address + "|" + resolver.url + "|" + resolver.serverName + "|" + resolver.original
}

func (provider *nativeDNSProvider) Query(ctx context.Context, name string, options DNSOptions) (*DNSOperationResult, error) {
	types, class, resolvers, strategy, err := normalizeDNSOperation(options)
	if err != nil {
		return nil, lookupError(ErrorInvalidInput, err.Error(), nil)
	}
	return provider.queryPrepared(ctx, name, types, class, resolvers, strategy, options)
}

func (provider *nativeDNSProvider) queryPrepared(ctx context.Context, name string, types []uint16, class uint16, resolvers []resolverSpec, strategy ResolverStrategy, options DNSOptions) (*DNSOperationResult, error) {
	result := &DNSOperationResult{Mode: "query"}
	result.Messages = provider.queryTypes(ctx, name, types, class, resolvers, strategy, options)
	defer provider.attachHygiene(result, options.EDNS.DNSSEC)
	if strategy == ResolverConsensus {
		result.compareMessages(options.AuthoritativeOnly)
	}
	if len(result.Messages) == 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, lookupError(ErrorUnavailable, "no DNS query completed", nil)
	}
	if options.AuthoritativeOnly {
		filtered := result.Messages[:0]
		for _, message := range result.Messages {
			if message.Flags.Authoritative || !usableDNSMessage(message, false) {
				filtered = append(filtered, message)
			}
		}
		result.Messages = filtered
	}
	succeeded := 0
	for _, message := range result.Messages {
		if usableDNSMessage(message, options.AuthoritativeOnly) {
			succeeded++
		}
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if options.Globalping {
		remote, remoteErr := queryGlobalping(ctx, name, types, options)
		result.Remote = append(result.Remote, remote...)
		// Globalping aggregates HTTP failures into an availability error.
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if remoteErr != nil {
			return result, remoteErr
		}
	}
	if succeeded == 0 && len(result.Remote) == 0 {
		return result, lookupError(ErrorUnavailable, "all DNS resolvers failed", nil)
	}
	return result, nil
}

func (provider *nativeDNSProvider) queryTypes(ctx context.Context, name string, types []uint16, class uint16, resolvers []resolverSpec, strategy ResolverStrategy, options DNSOptions) []DNSMessage {
	return provider.queryTypesCached(ctx, name, types, class, resolvers, strategy, options, false)
}

func (provider *nativeDNSProvider) queryTypesCached(ctx context.Context, name string, types []uint16, class uint16, resolvers []resolverSpec, strategy ResolverStrategy, options DNSOptions, forceCache bool) []DNSMessage {
	if len(types) == 0 {
		return nil
	}
	if len(types) == 1 {
		return provider.queryResolversCached(ctx, name, types[0], class, resolvers, strategy, options, forceCache)
	}
	perType := make([][]DNSMessage, len(types))
	var group sync.WaitGroup
	for index, typeID := range types {
		group.Add(1)
		go func(index int, typeID uint16) {
			defer group.Done()
			perType[index] = provider.queryResolversCached(ctx, name, typeID, class, resolvers, strategy, options, forceCache)
		}(index, typeID)
	}
	group.Wait()
	total := 0
	for _, list := range perType {
		total += len(list)
	}
	messages := make([]DNSMessage, 0, total)
	for _, list := range perType {
		messages = append(messages, list...)
	}
	return messages
}

func (provider *nativeDNSProvider) Inventory(ctx context.Context, zone string, options DNSOptions) (*DNSOperationResult, error) {
	normOptions := options
	normOptions.Types = []string{"A"}
	_, class, resolvers, strategy, err := normalizeDNSOperation(normOptions)
	if err != nil {
		return nil, lookupError(ErrorInvalidInput, err.Error(), nil)
	}
	result := &DNSOperationResult{Mode: "inventory", Inventory: &DNSResult{Method: "inventory"}}
	defer provider.attachHygiene(result, options.EDNS.DNSSEC)
	remoteOptions := options
	options.Globalping = false

	patternQueries := dnsInventoryQueries(zone, options.InventoryProfile)
	var wildcardJobs []inventoryQueryJob
	if hasGuessedDNSQueries(patternQueries) {
		wildcardJobs = inventoryWildcardJobs(zone, resolvers)
	}
	combined := make([]inventoryQueryJob, 0, len(wildcardJobs)+len(patternQueries))
	combined = append(combined, wildcardJobs...)
	for _, query := range patternQueries {
		combined = append(combined, inventoryQueryJob{query: query, resolvers: resolvers, strategy: strategy})
	}

	combinedResponses := provider.runInventoryQueries(ctx, combined, class, options)
	wildcardResponses := combinedResponses[:len(wildcardJobs)]
	patternResponses := combinedResponses[len(wildcardJobs):]

	wildcards := extractWildcardsByResolver(wildcardResponses)
	targets, targetResolvers, suppressed, failedQueries, completed := provider.collectInventoryResponses(result, zone, patternResponses, wildcards, nil)
	totalQueries := len(patternResponses)
	followJobs := inventoryFollowUpJobs(zone, targets, targetResolvers, completed, resolvers, strategy)
	if len(wildcardJobs) > 0 {
		for _, query := range mxTLSAQueries(zone, result.Inventory.Records) {
			followJobs = append(followJobs, inventoryQueryJob{query: query, resolvers: resolvers, strategy: strategy})
		}
		provider.collectParentCAA(ctx, result, zone, resolvers, class, options)
	}
	// Apex-only discovery needs a baseline only if it uncovered subdomain targets.
	if len(wildcardJobs) == 0 {
		if pending := guessedFollowUpResolvers(followJobs); len(pending) > 0 {
			probes := inventoryWildcardJobs(zone, pending)
			wildcards = extractWildcardsByResolver(provider.runInventoryQueries(ctx, probes, class, options))
		}
	}
	if len(wildcards) > 0 {
		result.Warnings = appendDNSWarning(result.Warnings, "wildcard DNS answers detected during discovery")
	}
	followResponses := provider.runInventoryQueries(ctx, followJobs, class, options)
	_, _, followSuppressed, followFailures, _ := provider.collectInventoryResponses(result, zone, followResponses, wildcards, completed)
	if suppressed || followSuppressed {
		result.Warnings = appendDNSWarning(result.Warnings, "wildcard DNS answers were detected; matching guessed records were omitted")
	}
	failedQueries += followFailures
	totalQueries += len(followResponses)

	result.Inventory.Records = uniqueDNSRecords(result.Inventory.Records)
	result.Inventory.Nameservers = uniqueDNSNames(result.Inventory.Nameservers)
	result.Inventory.Warnings = append(result.Inventory.Warnings, result.Warnings...)
	if remoteOptions.Globalping {
		remote, remoteErr := queryGlobalping(ctx, zone, []uint16{mdns.TypeA}, remoteOptions)
		result.Remote = append(result.Remote, remote...)
		if remoteErr != nil {
			return result, remoteErr
		}
	}
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if failedQueries > 0 {
		return result, lookupError(ErrorUnavailable, fmt.Sprintf("%d of %d DNS inventory queries failed", failedQueries, totalQueries), nil)
	}
	return result, nil
}

func (p *nativeDNSProvider) collectParentCAA(ctx context.Context, result *DNSOperationResult, zone string, resolvers []resolverSpec, class uint16, options DNSOptions) {
	for _, m := range result.Messages {
		if m.Type != "CAA" || !usableDNSMessage(m, options.AuthoritativeOnly) {
			continue
		}
		chain := cnameChainOwners(m.Answer, zone)
		if slices.ContainsFunc(m.Answer, func(r DNSRecord) bool { _, ok := chain[normalizeDNSName(r.Name)]; return ok && r.Type == "CAA" }) {
			continue
		}
		for _, resolver := range resolvers {
			if resolverSpecIdentity(resolver) != wildcardResolverKey(m) {
				continue
			}
			records := inheritedCAA(zone, func(name string) ([]DNSRecord, bool) {
				reply := p.exchange(ctx, name, mdns.TypeCAA, class, resolver, options)
				result.Messages = append(result.Messages, reply)
				if !usableDNSMessage(reply, options.AuthoritativeOnly) {
					result.Warnings = appendDNSWarning(result.Warnings, "CAA parent lookup failed for "+name)
					return nil, false
				}
				return reply.Answer, true
			})
			result.Inventory.Records = append(result.Inventory.Records, records...)
			break
		}
	}
}

func inventoryWildcardJobs(zone string, resolvers []resolverSpec) []inventoryQueryJob {
	queries := dnsWildcardQueries(zone)
	jobs := make([]inventoryQueryJob, len(queries))
	for i, query := range queries {
		jobs[i] = inventoryQueryJob{query: query, resolvers: resolvers, strategy: ResolverAll}
	}
	return jobs
}

func guessedFollowUpResolvers(jobs []inventoryQueryJob) []resolverSpec {
	var resolvers []resolverSpec
	seen := make(map[resolverSpec]bool)
	for _, job := range jobs {
		if !job.query.guessed {
			continue
		}
		for _, resolver := range job.resolvers {
			if !seen[resolver] {
				resolvers = append(resolvers, resolver)
				seen[resolver] = true
			}
		}
	}
	return resolvers
}

func wildcardResolverKey(message DNSMessage) string {
	return message.Resolver + "\x00" + message.Server
}

func resolverSpecIdentity(resolver resolverSpec) string {
	return resolver.original + "\x00" + resolver.address
}

func extractWildcardsByResolver(responses []inventoryResponse) map[string]map[string]struct{} {
	wildcards := make(map[string]map[string]struct{})
	for _, response := range responses {
		if response.answer == nil {
			continue
		}
		for _, message := range response.answer.Messages {
			if !usableDNSMessage(message, false) {
				continue
			}
			key := wildcardResolverKey(message)
			for _, record := range message.Answer {
				signatures := wildcards[key]
				if signatures == nil {
					signatures = make(map[string]struct{})
					wildcards[key] = signatures
				}
				signatures[dnsRecordSignature(record)] = struct{}{}
			}
		}
	}
	return wildcards
}

type inventoryQueryJob struct {
	query          dnsQuery
	resolvers      []resolverSpec
	strategy       ResolverStrategy
	priorSucceeded bool
}

type inventoryCompletionKey struct {
	resolver string
	name     string
	typeID   uint16
}

type inventoryResponse struct {
	query          dnsQuery
	answer         *DNSOperationResult
	err            error
	priorSucceeded bool
}

func (provider *nativeDNSProvider) runInventoryQueries(ctx context.Context, queries []inventoryQueryJob, class uint16, options DNSOptions) []inventoryResponse {
	responses := make([]inventoryResponse, len(queries))
	if len(queries) == 0 {
		return responses
	}
	jobs := make(chan int)
	workers := min(maximumDNSWorkers, len(queries))
	var group sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := range jobs {
				job := queries[index]
				queryOptions := options
				queryOptions.Types = []string{dnsTypeName(job.query.typeID)}
				answer, err := provider.queryPrepared(ctx, job.query.name, []uint16{job.query.typeID}, class, job.resolvers, job.strategy, queryOptions)
				responses[index] = inventoryResponse{query: job.query, answer: answer, err: err, priorSucceeded: job.priorSucceeded}
			}
		}()
	}
	for index := range queries {
		select {
		case jobs <- index:
		case <-ctx.Done():
			close(jobs)
			group.Wait()
			return responses
		}
	}
	close(jobs)
	group.Wait()
	return responses
}

func inventoryFollowUpJobs(zone string, targets []string, targetResolvers map[string]map[string]struct{}, completed map[inventoryCompletionKey]struct{}, resolvers []resolverSpec, strategy ResolverStrategy) []inventoryQueryJob {
	names := limitedDNSNames(targets, maximumDynamicDNSNames)
	normalizedZone := normalizeDNSName(zone)
	jobs := make([]inventoryQueryJob, 0, len(names)*2)
	for _, name := range names {
		normalized := normalizeDNSName(name)
		advertisers := targetResolvers[normalized]
		for _, typeID := range []uint16{mdns.TypeA, mdns.TypeAAAA} {
			var advertiserPending, otherPending []resolverSpec
			anyCompleted := false
			allAdvertisersCompleted := len(advertisers) > 0
			for _, resolver := range resolvers {
				key := inventoryCompletionKey{
					resolver: resolverSpecIdentity(resolver),
					name:     normalized,
					typeID:   typeID,
				}
				if _, done := completed[key]; done {
					anyCompleted = true
					continue
				}
				if _, advertised := advertisers[key.resolver]; advertised {
					allAdvertisersCompleted = false
					advertiserPending = append(advertiserPending, resolver)
					continue
				}
				otherPending = append(otherPending, resolver)
			}
			if len(advertiserPending) == 0 && len(otherPending) == 0 {
				continue
			}
			if (strategy == ResolverFirst || strategy == ResolverFastest || strategy == ResolverRandom) && anyCompleted && allAdvertisersCompleted {
				continue
			}
			jobStrategy := strategy
			var pending []resolverSpec
			switch {
			case len(advertiserPending) > 0 && strategy == ResolverFastest:
				pending = advertiserPending
			case len(advertiserPending) > 0 && strategy == ResolverRandom:
				pending = make([]resolverSpec, 0, len(advertiserPending)+len(otherPending))
				pending = append(pending, shuffleResolverSpecs(advertiserPending)...)
				pending = append(pending, shuffleResolverSpecs(otherPending)...)
				jobStrategy = ResolverFirst
			default:
				pending = make([]resolverSpec, 0, len(advertiserPending)+len(otherPending))
				pending = append(pending, advertiserPending...)
				pending = append(pending, otherPending...)
			}
			jobs = append(jobs, inventoryQueryJob{
				query:          dnsQuery{name: name, typeID: typeID, guessed: normalized != normalizedZone},
				resolvers:      pending,
				strategy:       jobStrategy,
				priorSucceeded: anyCompleted,
			})
		}
	}
	return jobs
}

type inventoryCollector struct {
	result          *DNSOperationResult
	zone            string
	normalizedZone  string
	wildcards       map[string]map[string]struct{}
	skipCompleted   map[inventoryCompletionKey]struct{}
	targets         []string
	targetResolvers map[string]map[string]struct{}
	completed       map[inventoryCompletionKey]struct{}
	suppressed      bool
	failed          int
}

func (provider *nativeDNSProvider) collectInventoryResponses(result *DNSOperationResult, zone string, responses []inventoryResponse, wildcards map[string]map[string]struct{}, skipCompleted map[inventoryCompletionKey]struct{}) ([]string, map[string]map[string]struct{}, bool, int, map[inventoryCompletionKey]struct{}) {
	collector := &inventoryCollector{
		result:          result,
		zone:            zone,
		normalizedZone:  normalizeDNSName(zone),
		wildcards:       wildcards,
		skipCompleted:   skipCompleted,
		targetResolvers: make(map[string]map[string]struct{}),
		completed:       make(map[inventoryCompletionKey]struct{}, len(responses)),
	}
	for _, response := range responses {
		collector.collectResponse(response)
	}
	targets := uniqueDNSNames(collector.targets)
	sort.Strings(targets)
	return targets, collector.targetResolvers, collector.suppressed, collector.failed, collector.completed
}

func (c *inventoryCollector) collectResponse(response inventoryResponse) {
	if response.answer != nil {
		c.result.Messages = append(c.result.Messages, response.answer.Messages...)
	}
	if response.err != nil {
		c.recordFailure(response.err, response.priorSucceeded)
		return
	}
	if response.answer == nil {
		if !response.priorSucceeded {
			c.failed++
		}
		return
	}
	queryName := normalizeDNSName(response.query.name)
	for _, message := range response.answer.Messages {
		c.collectMessage(response.query, queryName, message)
	}
}

func (c *inventoryCollector) recordFailure(err error, priorSucceeded bool) {
	if priorSucceeded {
		return
	}
	c.failed++
	if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		c.result.Warnings = appendDNSWarning(c.result.Warnings, err.Error())
	}
}

func (c *inventoryCollector) collectMessage(query dnsQuery, queryName string, message DNSMessage) {
	if !usableDNSMessage(message, false) {
		return
	}
	resolverKey := wildcardResolverKey(message)
	compKey := inventoryCompletionKey{
		resolver: resolverKey,
		name:     queryName,
		typeID:   query.typeID,
	}
	if _, alreadyDone := c.skipCompleted[compKey]; alreadyDone {
		return
	}
	c.completed[compKey] = struct{}{}
	resolverWildcards := c.wildcards[resolverKey]
	chainOwners := cnameChainOwners(message.Answer, query.name)
	queryInZone := inDNSZone(query.name, c.zone)
	for _, record := range message.Answer {
		if query.typeID == mdns.TypeTLSA && !queryInZone {
			if _, ok := chainOwners[normalizeDNSName(record.Name)]; !ok || record.Type != "TLSA" {
				continue
			}
		}
		c.collectRecord(record, query.guessed, queryInZone || query.typeID == mdns.TypeTLSA, resolverKey, resolverWildcards, chainOwners)
	}
}

func (c *inventoryCollector) collectRecord(record DNSRecord, guessed, queryInZone bool, resolverKey string, resolverWildcards, chainOwners map[string]struct{}) {
	if !inventoryRecordPermitted(record, c.zone, queryInZone, chainOwners) {
		return
	}
	if guessed && isWildcardRecord(record, resolverWildcards) {
		c.suppressed = true
		return
	}
	c.result.Inventory.Records = append(c.result.Inventory.Records, record)
	if record.Type == "NS" && normalizeDNSName(record.Name) == c.normalizedZone {
		c.result.Inventory.Nameservers = append(c.result.Inventory.Nameservers, normalizeDNSName(record.Value))
	}
	c.recordFollowUpTarget(record, resolverKey)
}

func inventoryRecordPermitted(record DNSRecord, zone string, queryInZone bool, chainOwners map[string]struct{}) bool {
	if inDNSZone(record.Name, zone) {
		return true
	}
	// Hosted policy providers commonly CNAME _dmarc, _mta-sts, _smtp._tls,
	// or DKIM policy names outside the zone. Keep only answer records bound to
	// this query's CNAME chain; unrelated out-of-zone data remains excluded.
	_, chained := chainOwners[normalizeDNSName(record.Name)]
	return queryInZone && chained
}

func isWildcardRecord(record DNSRecord, resolverWildcards map[string]struct{}) bool {
	if len(resolverWildcards) == 0 {
		return false
	}
	_, matched := resolverWildcards[dnsRecordSignature(record)]
	return matched
}

func (c *inventoryCollector) recordFollowUpTarget(record DNSRecord, resolverKey string) {
	target := dnsRecordValueTarget(record)
	if target == "" || !inDNSZone(target, c.zone) {
		return
	}
	c.targets = append(c.targets, target)
	if c.targetResolvers[target] == nil {
		c.targetResolvers[target] = make(map[string]struct{})
	}
	c.targetResolvers[target][resolverKey] = struct{}{}
}

func dnsRecordValueTarget(record DNSRecord) string {
	fields := strings.Fields(record.Value)
	if len(fields) == 0 {
		return ""
	}
	switch strings.ToUpper(record.Type) {
	case "CNAME", "NS", "PTR":
		return normalizeDNSName(fields[0])
	case "MX", "SRV":
		return normalizeDNSName(fields[len(fields)-1])
	case "SVCB", "HTTPS":
		if len(fields) > 1 {
			return normalizeDNSName(fields[1])
		}
	}
	return ""
}

func (provider *nativeDNSProvider) Compare(ctx context.Context, name string, options DNSOptions) (*DNSOperationResult, error) {
	var ordinary []string
	implicit := len(options.Resolvers) <= 1
	discover := implicit
	for _, value := range options.Resolvers {
		if strings.EqualFold(strings.TrimSpace(value), authoritativeResolverMarker) {
			discover = true
			implicit = false
			continue
		}
		ordinary = append(ordinary, value)
	}
	useRecursive := len(options.Resolvers) == 0 || len(ordinary) > 0
	options.Resolvers = ordinary
	types, class, resolvers, _, err := normalizeDNSOperation(options)
	if err != nil {
		return nil, lookupError(ErrorInvalidInput, err.Error(), nil)
	}
	result := &DNSOperationResult{Mode: "compare"}
	defer provider.attachHygiene(result, options.EDNS.DNSSEC)
	var recursiveMessages, authorityMessages []DNSMessage
	var discoverErr error
	var group sync.WaitGroup
	if useRecursive {
		group.Add(1)
		go func() {
			defer group.Done()
			recursiveMessages = provider.queryTypes(ctx, name, types, class, resolvers, ResolverAll, options)
		}()
	}
	if discover {
		group.Add(1)
		go func() {
			defer group.Done()
			peers, err := provider.discoverAuthoritiesWithResolvers(ctx, name, options, resolvers, true)
			if err != nil {
				discoverErr = err
				return
			}
			authorityMessages = provider.queryTypes(ctx, name, types, class, peers, ResolverAll, options)
		}()
	}
	group.Wait()
	result.Messages = append(result.Messages, recursiveMessages...)
	result.Messages = append(result.Messages, authorityMessages...)
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if discoverErr != nil {
		if !implicit {
			return result, discoverErr
		}
		result.Warnings = append(result.Warnings, "authoritative discovery failed: "+discoverErr.Error())
	}
	var remoteErr error
	if options.Globalping {
		var remote []RemoteDNSMeasurement
		remote, remoteErr = queryGlobalping(ctx, name, types, options)
		result.Remote = append(result.Remote, remote...)
		if remoteErr != nil {
			result.Warnings = appendDNSWarning(result.Warnings, remoteErr.Error())
		}
	}
	result.compareMessages(options.AuthoritativeOnly)
	succeeded := 0
	for _, message := range result.Messages {
		if usableDNSMessage(message, options.AuthoritativeOnly) {
			succeeded++
		}
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if remoteErr != nil {
		return result, remoteErr
	}
	if succeeded == 0 && len(result.Remote) == 0 {
		return result, lookupError(ErrorUnavailable, "all DNS resolvers failed", nil)
	}
	return result, nil
}

const authoritativeResolverMarker = "authoritative"

func (provider *nativeDNSProvider) Trace(ctx context.Context, name string, options DNSOptions) (*DNSOperationResult, error) {
	types, class, _, _, err := normalizeDNSOperation(options)
	if err != nil {
		return nil, err
	}
	typeID := types[0]
	servers := append([]string(nil), rootServerAddresses...)
	zone := "."
	var parent DNSMessage
	var delegated []string
	result := &DNSOperationResult{Mode: "trace"}
	defer provider.attachHygiene(result, true)
	seen := make(map[string]bool)
	for depth := 0; depth < 32 && len(servers) > 0; {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		server := servers[0]
		servers = servers[1:]
		key := zone + "|" + server
		if seen[key] {
			continue
		}
		seen[key] = true
		spec := resolverSpec{original: "udp://" + server, transport: "udp", address: server}
		traceOptions := options
		recursive := false
		traceOptions.Recursive = &recursive
		traceOptions.EDNS.DNSSEC = true
		message := provider.exchange(ctx, name, typeID, class, spec, traceOptions)
		hop := DNSTraceHop{Zone: zone, Server: server, Duration: message.Duration, Rcode: message.Rcode, DNSSEC: traceDNSSECState(message), Error: message.Error}
		result.Messages = append(result.Messages, message)
		if !usableDNSMessage(message, false) {
			hop.Lame = len(delegated) > 0 && lameResponse(message)
			result.Trace = append(result.Trace, hop)
			if len(servers) == 0 && hop.Lame && class == mdns.ClassINET {
				result.DelegationHealth = provider.delegationChecks(ctx, zone, parent, server, delegated, options)
			}
			continue
		}
		if message.Flags.Authoritative {
			result.Trace = append(result.Trace, hop)
			if len(delegated) > 0 && class == mdns.ClassINET {
				result.DelegationHealth = provider.delegationChecks(ctx, zone, parent, server, delegated, options)
			}
			return result, ctx.Err()
		}
		referralZone := traceReferral(name, zone, message, &hop, provider.networkPolicy)
		if strings.HasPrefix(hop.Glue, "missing") {
			result.Warnings = appendDNSWarning(result.Warnings, referralZone+": "+hop.Glue)
		}
		if referralZone == "" {
			hop.Lame = true
			result.Trace = append(result.Trace, hop)
			if len(servers) > 0 {
				continue
			}
			if len(delegated) > 0 && class == mdns.ClassINET {
				result.DelegationHealth = provider.delegationChecks(ctx, zone, parent, server, delegated, options)
			}
			return result, lookupError(ErrorProtocol, "iterative trace stopped without an answer or referral", nil)
		}
		result.Trace = append(result.Trace, hop)
		depth++
		zone = referralZone
		servers = nil
		for _, address := range hop.Addresses {
			servers = append(servers, net.JoinHostPort(address, "53"))
		}
		if len(servers) == 0 {
			resolved, resolveErr := provider.resolveNameserverAddresses(ctx, hop.Nameservers, options)
			if resolveErr != nil {
				return result, resolveErr
			}
			for _, spec := range resolved {
				servers = append(servers, spec.address)
			}
		}
		parent = message
		servers = traceServers(servers)
		delegated = servers
	}
	if len(servers) == 0 {
		return result, lookupError(ErrorUnavailable, "iterative trace exhausted available nameservers", nil)
	}
	return result, lookupError(ErrorUnavailable, "iterative trace exceeded its delegation limit", nil)
}

func traceReferral(name, zone string, message DNSMessage, hop *DNSTraceHop, policy NetworkPolicy) string {
	best := mdns.Fqdn(zone)
	for _, r := range message.Authority {
		owner := mdns.Fqdn(r.Name)
		if r.Type == "NS" && normalizeDNSName(r.Value) != "" && mdns.IsSubDomain(best, owner) && mdns.IsSubDomain(owner, mdns.Fqdn(name)) {
			best = owner
		}
	}
	if strings.EqualFold(best, mdns.Fqdn(zone)) {
		return ""
	}
	hosts := map[string]bool{}
	for _, r := range message.Authority {
		host := normalizeDNSName(r.Value)
		if r.Type == "NS" && host != "" && strings.EqualFold(mdns.Fqdn(r.Name), best) {
			hosts[host] = false
		}
	}
	for _, r := range message.Additional {
		host := normalizeDNSName(r.Name)
		_, ok := hosts[host]
		if ok && mdns.IsSubDomain(best, mdns.Fqdn(host)) && (r.Type == "A" || r.Type == "AAAA") && policy.permitsNameserver(r.Value) {
			hosts[host] = true
			hop.Addresses = append(hop.Addresses, r.Value)
		}
	}
	required, missing := 0, 0
	for host, found := range hosts {
		hop.Nameservers = append(hop.Nameservers, host)
		if mdns.IsSubDomain(best, mdns.Fqdn(host)) {
			required++
			if !found {
				missing++
			}
		}
	}
	hop.Addresses = uniqueStrings(hop.Addresses)
	sort.Strings(hop.Nameservers)
	switch {
	case required == 0:
		hop.Glue = "not required (out-of-bailiwick)"
	case missing > 0:
		hop.Glue = fmt.Sprintf("missing for %d of %d in-bailiwick nameservers", missing, required)
	default:
		hop.Glue = "present"
	}
	return normalizeDNSName(best)
}

func traceDNSSECState(message DNSMessage) string {
	for _, record := range message.Authority {
		if record.Type == "DS" {
			return "DS present (unvalidated)"
		}
	}
	return "indeterminate"
}

func (provider *nativeDNSProvider) Transfer(ctx context.Context, zone string, options DNSOptions) (*DNSOperationResult, error) {
	resolvers, err := provider.discoverAuthorities(ctx, zone, options, false)
	if err != nil {
		return nil, err
	}
	transferType := strings.ToUpper(strings.TrimSpace(options.Transfer.Type))
	if transferType == "" {
		transferType = "AXFR"
	}
	if transferType != "AXFR" && transferType != "IXFR" {
		return nil, lookupError(ErrorInvalidInput, "transfer type must be AXFR or IXFR", nil)
	}
	result := &DNSOperationResult{Mode: "transfer"}
	var failures []string
	for _, resolver := range resolvers {
		records, transferErr := transferDNSZone(ctx, zone, resolver, options.Transfer)
		if transferErr == nil {
			result.Transfer = &DNSResult{Method: strings.ToLower(transferType), Complete: true, Nameservers: []string{resolver.address}, Records: records}
			return result, nil
		}
		failures = append(failures, resolver.address+": "+transferErr.Error())
	}
	return result, lookupError(ErrorUnavailable, "zone transfer failed: "+strings.Join(failures, "; "), nil)
}

func normalizeDNSOperation(options DNSOptions) ([]uint16, uint16, []resolverSpec, ResolverStrategy, error) {
	if options.EDNS.BufferSize != 0 && options.EDNS.BufferSize < 512 {
		return nil, 0, nil, "", fmt.Errorf("EDNS buffer size must be at least 512 bytes")
	}
	if options.EDNS.ECS != "" {
		if _, err := netip.ParsePrefix(options.EDNS.ECS); err != nil {
			return nil, 0, nil, "", fmt.Errorf("invalid EDNS client subnet %q: %w", options.EDNS.ECS, err)
		}
	}
	if options.EDNS.Cookie != "" {
		cookie, err := hex.DecodeString(strings.TrimSpace(options.EDNS.Cookie))
		if err != nil || len(cookie) < 8 || len(cookie) > 40 {
			return nil, 0, nil, "", fmt.Errorf("EDNS cookie must be 8 to 40 bytes of hexadecimal data")
		}
	}
	if options.GlobalpingLimit < 0 || options.GlobalpingLimit > 10 {
		return nil, 0, nil, "", fmt.Errorf("globalping limit must be between 1 and 10")
	}
	if (options.Transfer.TSIGName == "") != (options.Transfer.TSIGSecret == "") {
		return nil, 0, nil, "", fmt.Errorf("TSIG name and secret must be supplied together")
	}
	typeNames := options.Types
	if len(typeNames) == 0 {
		typeNames = []string{"A", "AAAA"}
	}
	if len(typeNames) > 32 {
		return nil, 0, nil, "", fmt.Errorf("at most 32 DNS record types may be requested")
	}
	types := make([]uint16, 0, len(typeNames))
	for _, name := range typeNames {
		value, err := parseDNSMnemonic(name, mdns.StringToType, "type")
		if err != nil {
			return nil, 0, nil, "", err
		}
		types = append(types, value)
	}
	class := uint16(mdns.ClassINET)
	if strings.TrimSpace(options.Class) != "" {
		value, err := parseDNSMnemonic(options.Class, mdns.StringToClass, "class")
		if err != nil {
			return nil, 0, nil, "", err
		}
		class = value
	}
	resolvers, err := parseResolverSpecs(options.Resolvers)
	if err != nil {
		return nil, 0, nil, "", err
	}
	if len(resolvers) > 16 {
		return nil, 0, nil, "", fmt.Errorf("at most 16 DNS resolvers may be used")
	}
	strategy := options.Strategy
	if strategy == "" {
		strategy = ResolverFirst
	}
	switch strategy {
	case ResolverFirst, ResolverAll, ResolverFastest, ResolverRandom, ResolverConsensus:
	default:
		return nil, 0, nil, "", fmt.Errorf("resolver strategy must be first, all, fastest, random, or consensus")
	}
	switch strings.ToLower(strings.TrimSpace(options.InventoryProfile)) {
	case "", InventoryProfileStandard, InventoryProfileMinimal:
	default:
		return nil, 0, nil, "", fmt.Errorf("inventory profile must be standard or minimal")
	}
	return types, class, resolvers, strategy, nil
}

// ValidateDNSOptions validates public DNS settings without performing network
// activity. It is useful to configuration UIs and SDK callers.
func ValidateDNSOptions(options DNSOptions) error {
	_, _, _, _, err := normalizeDNSOperation(options)
	return err
}

func parseDNSMnemonic(value string, known map[string]uint16, kind string) (uint16, error) {
	value = strings.ToUpper(strings.TrimSpace(value))
	if numeric := strings.TrimPrefix(value, map[bool]string{true: "TYPE", false: "CLASS"}[kind == "type"]); numeric != value {
		value = numeric
	}
	if number, err := strconv.ParseUint(value, 10, 16); err == nil {
		return uint16(number), nil
	}
	if number, ok := known[value]; ok {
		return number, nil
	}
	return 0, fmt.Errorf("unknown DNS %s %q", kind, value)
}

func parseResolverSpecs(values []string) ([]resolverSpec, error) {
	if len(values) == 0 {
		values = []string{"system"}
	}
	var specs []resolverSpec
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || strings.EqualFold(value, "system") || strings.EqualFold(value, "system://") {
			for _, address := range uniqueStrings(systemDNSResolvers()) {
				specs = append(specs, resolverSpec{original: "system", transport: "udp", address: address})
			}
			continue
		}
		if !strings.Contains(value, "://") {
			address, err := normalizeDNSResolver(value)
			if err != nil {
				return nil, err
			}
			specs = append(specs, resolverSpec{original: value, transport: "udp", address: address})
			continue
		}
		if strings.HasPrefix(strings.ToLower(value), "sdns://") {
			specs = append(specs, resolverSpec{original: value, transport: "dnscrypt", url: value})
			continue
		}
		parsed, err := url.Parse(value)
		if err != nil {
			return nil, fmt.Errorf("invalid resolver URI %q: %w", value, err)
		}
		scheme := strings.ToLower(parsed.Scheme)
		switch scheme {
		case "udp", "tcp", "tls", "dot":
			defaultPort := "53"
			transport := scheme
			if scheme == "tls" || scheme == "dot" {
				defaultPort, transport = "853", "tls"
			}
			host := parsed.Hostname()
			if host == "" {
				return nil, fmt.Errorf("resolver URI %q is missing a host", value)
			}
			port := parsed.Port()
			if port == "" {
				port = defaultPort
			}
			specs = append(specs, resolverSpec{original: value, transport: transport, address: net.JoinHostPort(host, port), serverName: host})
		case "https", "http", "doh", "h3":
			if scheme == "doh" {
				parsed.Scheme = "https"
			}
			if scheme == "h3" {
				parsed.Scheme = "https"
			}
			if parsed.Hostname() == "" {
				return nil, fmt.Errorf("resolver URI %q is missing a host", value)
			}
			specs = append(specs, resolverSpec{original: value, transport: scheme, url: parsed.String(), address: parsed.Host, serverName: parsed.Hostname()})
		case "doq":
			host := parsed.Hostname()
			if host == "" {
				return nil, fmt.Errorf("resolver URI %q is missing a host", value)
			}
			port := parsed.Port()
			if port == "" {
				port = "853"
			}
			specs = append(specs, resolverSpec{original: value, transport: "doq", address: net.JoinHostPort(host, port), serverName: host})
		case "dnscrypt":
			stamp := strings.TrimPrefix(value, "dnscrypt://")
			stamp = "sdns://" + strings.TrimPrefix(stamp, "sdns://")
			specs = append(specs, resolverSpec{original: value, transport: "dnscrypt", url: stamp})
		default:
			return nil, fmt.Errorf("unsupported resolver scheme %q", scheme)
		}
	}
	if len(specs) == 0 {
		return nil, errors.New("no DNS resolver is available")
	}
	return specs, nil
}

func usableDNSMessage(message DNSMessage, authoritative bool) bool {
	return message.Error == "" && (!authoritative || message.Flags.Authoritative) && (message.Rcode == "NOERROR" || message.Rcode == "NXDOMAIN")
}

func shuffleResolverSpecs(resolvers []resolverSpec) []resolverSpec {
	shuffled := append([]resolverSpec(nil), resolvers...)
	for index := len(shuffled) - 1; index > 0; index-- {
		n, err := cryptorand.Int(cryptorand.Reader, big.NewInt(int64(index+1)))
		if err == nil {
			shuffled[index], shuffled[n.Int64()] = shuffled[n.Int64()], shuffled[index]
		}
	}
	return shuffled
}

func (provider *nativeDNSProvider) queryResolversCached(ctx context.Context, name string, typeID, class uint16, resolvers []resolverSpec, strategy ResolverStrategy, options DNSOptions, forceCache bool) []DNSMessage {
	if strategy == ResolverRandom {
		resolvers = shuffleResolverSpecs(resolvers)
		strategy = ResolverFirst
	}
	cacheable := (forceCache || typeID == mdns.TypePTR) && canCacheDNSLookup(class, options)
	if strategy == ResolverFirst {
		var messages []DNSMessage
		for _, resolver := range resolvers {
			message := provider.exchangeWithCache(ctx, name, typeID, class, resolver, options, cacheable)
			messages = append(messages, message)
			if usableDNSMessage(message, options.AuthoritativeOnly) || ctx.Err() != nil {
				break
			}
		}
		return messages
	}
	type indexed struct {
		index   int
		message DNSMessage
	}
	channel := make(chan indexed, len(resolvers))
	queryContext := ctx
	cancel := func() {}
	if strategy == ResolverFastest {
		queryContext, cancel = context.WithCancel(ctx)
	}
	defer cancel()
	for index, resolver := range resolvers {
		go func(index int, resolver resolverSpec) {
			channel <- indexed{index: index, message: provider.exchangeWithCache(queryContext, name, typeID, class, resolver, options, cacheable)}
		}(index, resolver)
	}
	if strategy == ResolverFastest {
		var failures []DNSMessage
		for range resolvers {
			value := <-channel
			if usableDNSMessage(value.message, options.AuthoritativeOnly) {
				cancel()
				return append(failures, value.message)
			}
			failures = append(failures, value.message)
		}
		return failures
	}
	messages := make([]DNSMessage, len(resolvers))
	for range resolvers {
		value := <-channel
		messages[value.index] = value.message
	}
	return messages
}

func canCacheDNSLookup(class uint16, options DNSOptions) bool {
	if class != mdns.ClassINET {
		return false
	}
	if options.Recursive != nil && !*options.Recursive {
		return false
	}
	if options.AuthoritativeOnly || options.CheckingDisabled || options.EDNS.DNSSEC {
		return false
	}
	if options.EDNS.NSID || options.EDNS.Cookie != "" || options.EDNS.ECS != "" || options.EDNS.BufferSize != 0 || options.EDNS.Padding != 0 {
		return false
	}
	return true
}

func (provider *nativeDNSProvider) exchange(ctx context.Context, name string, typeID, class uint16, resolver resolverSpec, options DNSOptions) DNSMessage {
	cacheable := typeID == mdns.TypePTR && canCacheDNSLookup(class, options)
	return provider.exchangeWithCache(ctx, name, typeID, class, resolver, options, cacheable)
}

func dnsErrorMessage(name string, typeID, class uint16, resolver resolverSpec, err error) DNSMessage {
	return DNSMessage{
		Name:      normalizeDNSName(name),
		Type:      dnsTypeName(typeID),
		Class:     dnsClassName(class),
		Resolver:  resolver.original,
		Transport: resolver.transport,
		Server:    resolver.address,
		Error:     err.Error(),
		DNSSEC:    "indeterminate",
	}
}

func (provider *nativeDNSProvider) exchangeWithCache(ctx context.Context, name string, typeID, class uint16, resolver resolverSpec, options DNSOptions, cacheable bool) DNSMessage {
	if err := ctx.Err(); err != nil {
		return dnsErrorMessage(name, typeID, class, resolver, err)
	}
	var cacheKey dnsLookupCacheKey
	var cacheGen uint64
	if cacheable {
		cacheKey = dnsLookupCacheKey{
			resolver: resolverCacheKey(resolver),
			name:     normalizeDNSName(name),
			typeID:   typeID,
			class:    class,
		}
		var cached DNSMessage
		var ok bool
		cached, cacheGen, ok = provider.lookupCache.getWithGeneration(cacheKey, options.OmitRaw)
		if err := ctx.Err(); err != nil {
			return dnsErrorMessage(name, typeID, class, resolver, err)
		}
		if ok {
			return cached
		}
	}
	query := new(mdns.Msg)
	query.SetQuestion(mdns.Fqdn(name), typeID)
	query.Question[0].Qclass = class
	query.RecursionDesired = options.Recursive == nil || *options.Recursive
	query.CheckingDisabled = options.CheckingDisabled
	applyEDNS(query, options.EDNS)
	started := time.Now()
	response, raw, actualTransport, err := provider.runExchangeSlot(ctx, provider.exchangeSlots, query, resolver, !options.OmitRaw)
	duration := time.Since(started)
	if actualTransport == "" {
		actualTransport = resolver.transport
	}
	message := DNSMessage{Name: normalizeDNSName(name), Type: dnsTypeName(typeID), Class: dnsClassName(class), Resolver: resolver.original, Transport: actualTransport, Server: resolver.address, Duration: duration}
	if err != nil {
		message.Error = err.Error()
		message.DNSSEC = "indeterminate"
		return message
	}
	message.ID = response.Id
	message.Opcode = mdns.OpcodeToString[response.Opcode]
	message.Rcode = mdns.RcodeToString[response.Rcode]
	message.Flags = DNSFlags{Response: response.Response, Authoritative: response.Authoritative, Truncated: response.Truncated, RecursionDesired: response.RecursionDesired, RecursionAvailable: response.RecursionAvailable, AuthenticatedData: response.AuthenticatedData, CheckingDisabled: response.CheckingDisabled}
	message.Answer = recordsFromRR(response.Answer)
	message.Authority = recordsFromRR(response.Ns)
	message.Additional = recordsFromRR(response.Extra)
	message.ExtendedErrors = extendedDNSErrors(response)
	message.DNSSEC = dnsSecurityState(response, options.EDNS.DNSSEC)
	if options.EDNS.DNSSEC && query.RecursionDesired && class == mdns.ClassINET {
		state, detail := provider.validateDNSSEC(ctx, query.Question[0], response, resolver, options)
		if err := ctx.Err(); err != nil {
			errMsg := dnsErrorMessage(name, typeID, class, resolver, err)
			errMsg.Transport = actualTransport
			errMsg.Duration = duration
			return errMsg
		}
		message.DNSSEC = state
		if state == "bogus" || state == "indeterminate" {
			message.ExtendedErrors = append(message.ExtendedErrors, detail)
		}
	}
	if !options.OmitRaw {
		message.Raw = raw
	}
	if cacheable {
		provider.lookupCache.putForGeneration(cacheKey, message, options.OmitRaw, cacheGen)
	}
	return message
}

// Limit only the wire exchange. Validation may need several more exchanges
// and must never wait for another slot while holding one.
func (provider *nativeDNSProvider) runExchangeSlot(ctx context.Context, slots chan struct{}, query *mdns.Msg, resolver resolverSpec, wantRaw bool) (*mdns.Msg, []byte, string, error) {
	if slots != nil {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		case <-ctx.Done():
			return nil, nil, resolver.transport, ctx.Err()
		}
	}
	return provider.exchangeMessageTransport(ctx, query, resolver, wantRaw)
}

func (provider *nativeDNSProvider) exchangeMessage(ctx context.Context, query *mdns.Msg, resolver resolverSpec) (*mdns.Msg, []byte, error) {
	response, raw, _, err := provider.exchangeMessageTransport(ctx, query, resolver, true)
	return response, raw, err
}

func (provider *nativeDNSProvider) exchangeMessageTransport(ctx context.Context, query *mdns.Msg, resolver resolverSpec, wantRaw bool) (*mdns.Msg, []byte, string, error) {
	if resolver.transport == "doq" {
		query = query.Copy()
		query.Id = 0
	}
	response, raw, actualTransport, err := provider.exchangeWire(ctx, query, resolver, wantRaw)
	if err == nil {
		err = validateDNSReply(query, response)
	}
	if err != nil {
		return nil, nil, actualTransport, err
	}
	return response, raw, actualTransport, nil
}

func validateDNSReply(query, response *mdns.Msg) error {
	if response == nil || !response.Response || response.Opcode != query.Opcode || response.Id != query.Id || len(response.Question) != 1 || len(query.Question) != 1 {
		return errors.New("DNS response header or question count does not match query")
	}
	a, b := query.Question[0], response.Question[0]
	if !strings.EqualFold(a.Name, b.Name) || a.Qtype != b.Qtype || a.Qclass != b.Qclass {
		return errors.New("DNS response question does not match query")
	}
	return nil
}

func (provider *nativeDNSProvider) exchangeWire(ctx context.Context, query *mdns.Msg, resolver resolverSpec, wantRaw bool) (*mdns.Msg, []byte, string, error) {
	if provider.exchangeFunc != nil {
		response, raw, err := provider.exchangeFunc(ctx, query, resolver)
		return response, raw, resolver.transport, err
	}
	switch resolver.transport {
	case "udp":
		return provider.exchangeUDP(ctx, query, resolver, wantRaw)
	case "tcp", "tls":
		response, raw, err := provider.exchangePooledStream(ctx, query, resolver.transport, resolver.address, resolver.serverName, wantRaw)
		return response, raw, resolver.transport, err
	case "https", "http", "doh":
		response, raw, err := exchangeDoH(ctx, query, resolver.url, provider.httpClient)
		return response, raw, resolver.transport, err
	case "h3":
		transport := provider.h3Transport(resolver)
		if transport == nil {
			return nil, nil, resolver.transport, net.ErrClosed
		}
		client := &http.Client{Transport: transport, Timeout: dnsExchangeTimeout(ctx)}
		response, raw, err := exchangeDoH(ctx, query, resolver.url, client)
		return response, raw, resolver.transport, err
	case "doq":
		response, raw, err := provider.exchangeDoQ(ctx, query, resolver)
		return response, raw, resolver.transport, err
	case "dnscrypt":
		response, raw, err := provider.exchangeDNSCrypt(ctx, query, resolver, wantRaw)
		return response, raw, resolver.transport, err
	default:
		return nil, nil, resolver.transport, fmt.Errorf("unsupported transport %s", resolver.transport)
	}
}

func (provider *nativeDNSProvider) exchangeUDP(ctx context.Context, query *mdns.Msg, resolver resolverSpec, wantRaw bool) (*mdns.Msg, []byte, string, error) {
	timeout := dnsExchangeTimeout(ctx)
	if timeout <= 0 {
		return nil, nil, "udp", context.DeadlineExceeded
	}
	client := &mdns.Client{Net: "udp", Timeout: timeout}
	response, _, err := client.ExchangeContext(ctx, query, resolver.address)
	if err != nil {
		return nil, nil, "udp", err
	}
	if response != nil && response.Truncated {
		if err := validateDNSReply(query, response); err != nil {
			return nil, nil, "udp", err
		}
		tcpResponse, tcpRaw, tcpErr := provider.exchangePooledStream(ctx, query, "tcp", resolver.address, resolver.serverName, wantRaw)
		return tcpResponse, tcpRaw, "tcp", tcpErr
	}
	return response, packDNSMessageIfWanted(response, wantRaw), "udp", nil
}

func isZoneTransferQuery(query *mdns.Msg) bool {
	if query == nil {
		return false
	}
	for _, question := range query.Question {
		if question.Qtype == mdns.TypeAXFR || question.Qtype == mdns.TypeIXFR {
			return true
		}
	}
	return false
}

func (provider *nativeDNSProvider) exchangePooledStream(ctx context.Context, query *mdns.Msg, network, address, serverName string, wantRaw bool) (*mdns.Msg, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	timeout := dnsExchangeTimeout(ctx)
	if timeout <= 0 {
		return nil, nil, context.DeadlineExceeded
	}
	client := &mdns.Client{Net: "tcp", Timeout: timeout}
	if network == "tls" {
		client.Net = "tcp-tls"
		if provider.tlsConfigFunc != nil {
			client.TLSConfig = provider.tlsConfigFunc(serverName)
		} else {
			client.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName}
		}
	}
	poolable := !isZoneTransferQuery(query)
	key := network + "|" + address + "|" + serverName
	if poolable {
		if conn := provider.connPool.get(key, time.Now()); conn != nil {
			response, _, err := client.ExchangeWithConnContext(ctx, query, conn)
			if err == nil {
				if valErr := validateDNSReply(query, response); valErr != nil {
					_ = conn.Close()
					return nil, nil, valErr
				}
				provider.connPool.put(key, conn, time.Now())
				return response, packDNSMessageIfWanted(response, wantRaw), nil
			}
			_ = conn.Close()
			if ctx.Err() != nil || !isStalePoolConnError(err) {
				return nil, nil, err
			}
		}
	}
	conn, err := client.DialContext(ctx, address)
	if err != nil {
		return nil, nil, err
	}
	response, _, err := client.ExchangeWithConnContext(ctx, query, conn)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if valErr := validateDNSReply(query, response); valErr != nil {
		_ = conn.Close()
		return nil, nil, valErr
	}
	if poolable {
		provider.connPool.put(key, conn, time.Now())
	} else {
		_ = conn.Close()
	}
	return response, packDNSMessageIfWanted(response, wantRaw), nil
}

func isStalePoolConnError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	var opErr *net.OpError
	return errors.As(err, &opErr)
}

func packDNSMessageIfWanted(message *mdns.Msg, wantRaw bool) []byte {
	if !wantRaw || message == nil {
		return nil
	}
	raw, _ := message.Pack()
	return raw
}

func (provider *nativeDNSProvider) h3Transport(resolver resolverSpec) *http3.Transport {
	key := resolver.serverName + "|" + resolver.url
	provider.transportMu.Lock()
	defer provider.transportMu.Unlock()
	if provider.closed {
		return nil
	}
	if transport := provider.h3Transports[key]; transport != nil {
		return transport
	}
	transport := &http3.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: resolver.serverName}}
	provider.h3Transports[key] = transport
	return transport
}

func exchangeDoH(ctx context.Context, query *mdns.Msg, endpoint string, client *http.Client) (*mdns.Msg, []byte, error) {
	packed, err := query.Pack()
	if err != nil {
		return nil, nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(packed))
	if err != nil {
		return nil, nil, err
	}
	request.Header.Set("Accept", "application/dns-message")
	request.Header.Set("Content-Type", "application/dns-message")
	response, err := client.Do(request)
	if err != nil {
		return nil, nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, nil, fmt.Errorf("DoH server returned HTTP %s", response.Status)
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/dns-message" {
		return nil, nil, errors.New("unexpected DoH response content type")
	}
	raw, err := readLimitedBody(response.Body, mdns.MaxMsgSize)
	if err != nil {
		return nil, nil, err
	}
	message := new(mdns.Msg)
	if err := message.Unpack(raw); err != nil {
		return nil, nil, err
	}
	return message, raw, nil
}

func (provider *nativeDNSProvider) exchangeDoQ(ctx context.Context, query *mdns.Msg, resolver resolverSpec) (*mdns.Msg, []byte, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		connection, err := provider.doqConnection(ctx, resolver)
		if err != nil {
			return nil, nil, err
		}
		response, raw, err := exchangeDoQStream(ctx, query, connection)
		if err == nil {
			return response, raw, nil
		}
		if connection.Context().Err() == nil || ctx.Err() != nil {
			return nil, nil, err
		}
		lastErr = err
		provider.discardDoQConnection(resolver, connection)
	}
	return nil, nil, lastErr
}

func (provider *nativeDNSProvider) doqConnection(ctx context.Context, resolver resolverSpec) (*quic.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := resolver.address + "|" + resolver.serverName
	provider.transportMu.Lock()
	if provider.closed {
		provider.transportMu.Unlock()
		return nil, net.ErrClosed
	}
	connection := provider.doqConnections[key]
	if connection != nil && connection.Context().Err() == nil {
		provider.transportMu.Unlock()
		return connection, nil
	}
	if connection != nil {
		delete(provider.doqConnections, key)
	}
	call := provider.doqDials[key]
	if call != nil {
		call.waiters++
		provider.transportMu.Unlock()
	} else {
		timeout := dnsQueryTimeout
		if provider.doqDials == nil {
			provider.doqDials = make(map[string]*doqDialCall)
		}
		dialCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		call = &doqDialCall{done: make(chan struct{}), waiters: 1, cancel: cancel}
		provider.doqDials[key] = call
		provider.transportMu.Unlock()
		go func() {
			defer cancel()
			tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: resolver.serverName, NextProtos: []string{"doq"}}
			if provider.doqTLSConfigFunc != nil {
				tlsConfig = provider.doqTLSConfigFunc(resolver.serverName)
			}
			created, err := provider.dialDoQ(dialCtx, resolver.address, tlsConfig, &quic.Config{HandshakeIdleTimeout: timeout, MaxIdleTimeout: 30 * time.Second, KeepAlivePeriod: 15 * time.Second})
			provider.finishDoQDial(key, call, created, err)
		}()
	}
	select {
	case <-call.done:
		return call.conn, call.err
	case <-ctx.Done():
		provider.leaveDoQDial(key, call)
		return nil, ctx.Err()
	}
}

func (provider *nativeDNSProvider) finishDoQDial(key string, call *doqDialCall, created *quic.Conn, err error) {
	var toClose *quic.Conn
	var closeReason string
	provider.transportMu.Lock()
	if err == nil {
		switch {
		case provider.closed:
			toClose, closeReason = created, "engine closed"
			created, err = nil, net.ErrClosed
		case provider.doqDials[key] != call || call.waiters <= 0:
			toClose, closeReason = created, "dial canceled"
			created, err = nil, context.Canceled
		default:
			if existing := provider.doqConnections[key]; existing != nil && existing.Context().Err() == nil {
				toClose, closeReason = created, "duplicate pooled connection"
				created = existing
			} else {
				if provider.doqConnections == nil {
					provider.doqConnections = make(map[string]*quic.Conn)
				}
				provider.doqConnections[key] = created
			}
		}
	}
	if provider.doqDials[key] == call {
		delete(provider.doqDials, key)
	}
	provider.transportMu.Unlock()
	if toClose != nil {
		_ = toClose.CloseWithError(0, closeReason)
	}
	call.conn = created
	call.err = err
	close(call.done)
}

func (provider *nativeDNSProvider) dialDoQ(ctx context.Context, address string, tlsConfig *tls.Config, quicConfig *quic.Config) (*quic.Conn, error) {
	if provider.doqDialFunc != nil {
		return provider.doqDialFunc(ctx, address, tlsConfig, quicConfig)
	}
	return quic.DialAddr(ctx, address, tlsConfig, quicConfig)
}

func (provider *nativeDNSProvider) leaveDoQDial(key string, call *doqDialCall) {
	provider.transportMu.Lock()
	call.waiters--
	var cancel context.CancelFunc
	if call.waiters == 0 {
		cancel = call.cancel
		if provider.doqDials[key] == call {
			delete(provider.doqDials, key)
		}
	}
	provider.transportMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (provider *nativeDNSProvider) discardDoQConnection(resolver resolverSpec, connection *quic.Conn) {
	key := resolver.address + "|" + resolver.serverName
	provider.transportMu.Lock()
	if provider.doqConnections[key] == connection {
		delete(provider.doqConnections, key)
	}
	provider.transportMu.Unlock()
	_ = connection.CloseWithError(0, "connection unusable")
}

func exchangeDoQStream(ctx context.Context, query *mdns.Msg, connection *quic.Conn) (*mdns.Msg, []byte, error) {
	stream, err := connection.OpenStreamSync(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer stream.CancelRead(0)
	_ = stream.SetDeadline(time.Now().Add(dnsExchangeTimeout(ctx)))
	stop := context.AfterFunc(ctx, func() {
		stream.CancelRead(3)
		_ = stream.SetWriteDeadline(time.Now())
	})
	defer stop()
	writeClosed := false
	defer func() {
		if !writeClosed {
			stream.CancelWrite(3)
		}
	}()
	packed, err := query.Pack()
	if err != nil {
		return nil, nil, err
	}
	if len(packed) > int(^uint16(0)) {
		return nil, nil, fmt.Errorf("DNS query is too large for DoQ framing")
	}
	frameLength := uint16(len(packed)) // #nosec G115 -- the immediately preceding bound proves the conversion fits.
	if err := binary.Write(stream, binary.BigEndian, frameLength); err != nil {
		return nil, nil, err
	}
	if _, err := stream.Write(packed); err != nil {
		return nil, nil, err
	}
	writeClosed = true
	if err := stream.Close(); err != nil {
		return nil, nil, err
	}
	var length uint16
	if err := binary.Read(stream, binary.BigEndian, &length); err != nil {
		return nil, nil, err
	}
	raw := make([]byte, int(length))
	if _, err := io.ReadFull(stream, raw); err != nil {
		return nil, nil, err
	}
	var extra [1]byte
	if _, err := io.ReadFull(stream, extra[:]); err != io.EOF {
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, errors.New("unexpected trailing DoQ frame")
	}
	response := new(mdns.Msg)
	if err := response.Unpack(raw); err != nil {
		return nil, nil, err
	}
	return response, raw, nil
}

func (provider *nativeDNSProvider) exchangeDNSCrypt(ctx context.Context, query *mdns.Msg, resolver resolverSpec, wantRaw bool) (*mdns.Msg, []byte, error) {
	timeout := dnsExchangeTimeout(ctx)
	if timeout <= 0 {
		return nil, nil, context.DeadlineExceeded
	}
	client := &dnscrypt.Client{Net: "udp", Timeout: timeout, UDPSize: int(query.IsEdns0().UDPSize())}
	type result struct {
		response *mdns.Msg
		err      error
	}
	completed := make(chan result, 1)
	go func() {
		info, err := provider.dnscryptResolverInfo(client, resolver.url)
		if err != nil {
			completed <- result{err: err}
			return
		}
		response, err := client.Exchange(query, info)
		completed <- result{response: response, err: err}
	}()
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case value := <-completed:
		if value.err != nil {
			return nil, nil, value.err
		}
		if !wantRaw {
			return value.response, nil, nil
		}
		raw, err := value.response.Pack()
		return value.response, raw, err
	}
}

func (provider *nativeDNSProvider) dnscryptResolverInfo(client *dnscrypt.Client, stamp string) (*dnscrypt.ResolverInfo, error) {
	provider.transportMu.Lock()
	if provider.closed {
		provider.transportMu.Unlock()
		return nil, net.ErrClosed
	}
	info := provider.dnscryptInfo[stamp]
	provider.transportMu.Unlock()
	if validDNSCryptInfo(info) {
		return info, nil
	}
	created, err := client.Dial(stamp)
	if err != nil {
		return nil, err
	}
	provider.transportMu.Lock()
	defer provider.transportMu.Unlock()
	if provider.closed {
		return nil, net.ErrClosed
	}
	if existing := provider.dnscryptInfo[stamp]; validDNSCryptInfo(existing) {
		return existing, nil
	}
	provider.dnscryptInfo[stamp] = created
	return created, nil
}

func validDNSCryptInfo(info *dnscrypt.ResolverInfo) bool {
	return info != nil && info.ResolverCert != nil && info.ResolverCert.VerifyDate()
}

func applyEDNS(message *mdns.Msg, options EDNSOptions) {
	bufferSize := options.BufferSize
	if bufferSize == 0 {
		bufferSize = 1232
	}
	message.SetEdns0(bufferSize, options.DNSSEC)
	opt := message.IsEdns0()
	if options.NSID {
		opt.Option = append(opt.Option, &mdns.EDNS0_NSID{Code: mdns.EDNS0NSID})
	}
	if options.ECS != "" {
		if prefix, err := netip.ParsePrefix(options.ECS); err == nil {
			family := uint16(1)
			if prefix.Addr().Is6() {
				family = 2
			}
			mask := uint8(prefix.Bits()) // #nosec G115 -- netip prefixes are limited to 32 or 128 bits.
			opt.Option = append(opt.Option, &mdns.EDNS0_SUBNET{Code: mdns.EDNS0SUBNET, Family: family, SourceNetmask: mask, Address: net.IP(prefix.Addr().AsSlice())})
		}
	}
	if options.Cookie != "" {
		opt.Option = append(opt.Option, &mdns.EDNS0_COOKIE{Code: mdns.EDNS0COOKIE, Cookie: strings.ToLower(strings.TrimSpace(options.Cookie))})
	}
	if options.Padding > 0 {
		opt.Option = append(opt.Option, &mdns.EDNS0_PADDING{Padding: make([]byte, options.Padding)})
	}
}

func recordsFromRR(records []mdns.RR) []DNSRecord {
	result := make([]DNSRecord, 0, len(records))
	for _, record := range records {
		if record == nil || record.Header() == nil || record.Header().Rrtype == mdns.TypeOPT {
			continue
		}
		result = append(result, DNSRecord{Name: normalizeDNSName(record.Header().Name), Type: dnsTypeName(record.Header().Rrtype), TTL: record.Header().Ttl, Value: dnsRData(record)})
	}
	return result
}

func dnsTypeName(value uint16) string {
	if name := mdns.TypeToString[value]; name != "" {
		return name
	}
	return fmt.Sprintf("TYPE%d", value)
}

func dnsClassName(value uint16) string {
	if name := mdns.ClassToString[value]; name != "" {
		return name
	}
	return fmt.Sprintf("CLASS%d", value)
}

func extendedDNSErrors(message *mdns.Msg) []string {
	var result []string
	for _, record := range message.Extra {
		opt, ok := record.(*mdns.OPT)
		if !ok {
			continue
		}
		for _, option := range opt.Option {
			if ede, ok := option.(*mdns.EDNS0_EDE); ok {
				result = append(result, fmt.Sprintf("%d %s", ede.InfoCode, strings.TrimSpace(ede.ExtraText)))
			}
		}
	}
	return result
}

func dnsSecurityState(message *mdns.Msg, requested ...bool) string {
	if len(requested) == 0 && message != nil {
		if opt := message.IsEdns0(); opt != nil && opt.Do() {
			return "indeterminate"
		}
	}
	if len(requested) > 0 && requested[0] {
		return "indeterminate"
	}
	return "unvalidated"
}

func compareDNSMessages(messages []DNSMessage) []DNSDifference {
	result := DNSOperationResult{Messages: messages}
	result.compareMessages(false)
	return result.Differences
}

func normalizedAnswerSet(message DNSMessage) []string {
	values := make([]string, 0, len(message.Answer)+1)
	values = append(values, "RCODE="+message.Rcode)
	for _, record := range message.Answer {
		values = append(values, canonicalAnswer(record))
	}
	return uniqueStrings(values)
}

func stringSetDifference(left, right []string) []string {
	seen := make(map[string]bool, len(right))
	for _, value := range right {
		seen[value] = true
	}
	var result []string
	for _, value := range left {
		if !seen[value] {
			result = append(result, value)
		}
	}
	return result
}

func discoveryDNSOptions(options DNSOptions) DNSOptions {
	var resolvers []string
	for _, v := range options.Resolvers {
		if !strings.EqualFold(strings.TrimSpace(v), authoritativeResolverMarker) {
			resolvers = append(resolvers, v)
		}
	}
	return DNSOptions{Resolvers: resolvers, Strategy: ResolverFirst}
}

func (provider *nativeDNSProvider) discoverAuthorities(ctx context.Context, name string, options DNSOptions, enclosing bool) ([]resolverSpec, error) {
	queryOptions := discoveryDNSOptions(options)
	queryOptions.Types = []string{"NS"}
	queryOptions.OmitRaw = true
	_, _, resolvers, _, err := normalizeDNSOperation(queryOptions)
	if err != nil {
		return nil, lookupError(ErrorInvalidInput, err.Error(), nil)
	}
	return provider.discoverAuthoritiesWithResolvers(ctx, name, options, resolvers, enclosing)
}

func (provider *nativeDNSProvider) discoverAuthoritiesWithResolvers(ctx context.Context, name string, options DNSOptions, resolvers []resolverSpec, enclosing bool) ([]resolverSpec, error) {
	queryOptions := discoveryDNSOptions(options)
	queryOptions.Types = []string{"NS"}
	queryOptions.OmitRaw = true
	for zone := mdns.Fqdn(name); ; zone = parentDNSZone(zone) {
		result, err := provider.queryPrepared(ctx, zone, []uint16{mdns.TypeNS}, mdns.ClassINET, resolvers, ResolverFirst, queryOptions)
		if err != nil {
			return nil, err
		}
		var nameservers []string
		for _, message := range result.Messages {
			if !usableDNSMessage(message, false) {
				continue
			}
			for _, record := range message.Answer {
				if record.Type == "NS" && strings.EqualFold(mdns.Fqdn(record.Name), zone) {
					nameservers = append(nameservers, normalizeDNSName(record.Value))
				}
			}
		}
		if len(nameservers) > 0 {
			return provider.resolveNameserverAddressesWithResolvers(ctx, nameservers, options, resolvers)
		}
		if !enclosing || zone == "." {
			return nil, lookupError(ErrorDiscovery, "no authoritative NS records for "+name, nil)
		}
	}
}

func (provider *nativeDNSProvider) resolveNameserverAddresses(ctx context.Context, nameservers []string, options DNSOptions) ([]resolverSpec, error) {
	queryOptions := discoveryDNSOptions(options)
	queryOptions.Types = []string{"A", "AAAA"}
	queryOptions.OmitRaw = true
	_, _, resolvers, _, err := normalizeDNSOperation(queryOptions)
	if err != nil {
		return nil, lookupError(ErrorDiscovery, "authoritative nameservers had no permitted addresses", err)
	}
	return provider.resolveNameserverAddressesWithResolvers(ctx, nameservers, options, resolvers)
}

func (provider *nativeDNSProvider) resolveNameserverAddressesWithResolvers(ctx context.Context, nameservers []string, options DNSOptions, resolvers []resolverSpec) ([]resolverSpec, error) {
	queryOptions := discoveryDNSOptions(options)
	queryOptions.Types = []string{"A", "AAAA"}
	queryOptions.OmitRaw = true
	uniqueNS := uniqueDNSNames(nameservers)
	perNS := make([][]DNSMessage, len(uniqueNS))
	var group sync.WaitGroup
	for index, ns := range uniqueNS {
		group.Add(1)
		go func(index int, ns string) {
			defer group.Done()
			perNS[index] = provider.queryTypesCached(ctx, ns, []uint16{mdns.TypeA, mdns.TypeAAAA}, mdns.ClassINET, resolvers, ResolverFirst, queryOptions, true)
		}(index, ns)
	}
	group.Wait()
	var specs []resolverSpec
	seen := make(map[string]bool)
	for index, ns := range uniqueNS {
		if options.Transfer.TLS {
			// Two names sharing one IP may authenticate with different certificates.
			clear(seen)
		}
		for _, message := range perNS[index] {
			if !usableDNSMessage(message, false) {
				continue
			}
			for _, r := range message.Answer {
				if seen[r.Value] || (r.Type != "A" && r.Type != "AAAA") || !strings.EqualFold(mdns.Fqdn(r.Name), mdns.Fqdn(ns)) || !provider.networkPolicy.permitsNameserver(r.Value) {
					continue
				}
				seen[r.Value] = true
				address := net.JoinHostPort(r.Value, "53")
				specs = append(specs, resolverSpec{original: "authoritative://" + address, address: address, serverName: ns, transport: "udp"})
			}
		}
	}
	if len(specs) == 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, lookupError(ErrorDiscovery, "authoritative nameservers had no permitted addresses", nil)
	}
	return specs, nil
}

func transferDNSZone(ctx context.Context, zone string, resolver resolverSpec, options TransferOptions) ([]DNSRecord, error) {
	return receiveZone(ctx, zone, resolver, options, false)
}

func receiveZone(ctx context.Context, zone string, resolver resolverSpec, options TransferOptions, legacy bool) ([]DNSRecord, error) {
	timeout := dnsExchangeTimeout(ctx)
	message := new(mdns.Msg)
	transferType := strings.ToUpper(strings.TrimSpace(options.Type))
	if transferType == "IXFR" {
		message.SetIxfr(mdns.Fqdn(zone), options.Serial, ".", ".")
	} else {
		message.SetAxfr(mdns.Fqdn(zone))
	}
	transfer := &mdns.Transfer{DialTimeout: timeout, ReadTimeout: timeout, WriteTimeout: timeout}
	if options.TSIGName != "" && options.TSIGSecret != "" {
		algorithm := options.TSIGAlgo
		if algorithm == "" {
			algorithm = mdns.HmacSHA256
		}
		message.SetTsig(mdns.Fqdn(options.TSIGName), algorithm, 300, time.Now().Unix())
		transfer.TsigSecret = map[string]string{mdns.Fqdn(options.TSIGName): options.TSIGSecret}
	}
	client, address, err := transferClient(resolver, options.TLS, timeout)
	if err != nil {
		return nil, err
	}
	conn, err := client.DialContext(ctx, address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	transfer.Conn = conn
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	envelopes, err := transfer.In(message, address)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = conn.Close()
		for range envelopes {
		}
	}()
	return consumeTransfer(ctx, envelopes, zone, legacy, transferType == "IXFR", maximumAXFRRecords, 64<<20)
}

func transferClient(resolver resolverSpec, secure bool, timeout time.Duration) (mdns.Client, string, error) {
	client := mdns.Client{Net: "tcp", Timeout: timeout}
	address := resolver.address
	if secure {
		host, _, err := net.SplitHostPort(address)
		if err != nil || host == "" {
			return client, "", fmt.Errorf("invalid TLS transfer address %q", address)
		}
		address = net.JoinHostPort(host, "853")
		client.Net = "tcp-tls"
		client.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: resolver.serverName}
	}
	return client, address, nil
}

func consumeTransfer(ctx context.Context, envelopes <-chan *mdns.Envelope, zone string, legacy, ixfr bool, recordLimit, byteLimit int) ([]DNSRecord, error) {
	var records []DNSRecord
	count, size := 0, 0
	for envelope := range envelopes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if envelope.Error != nil {
			return nil, envelope.Error
		}
		for _, rr := range envelope.RR {
			count++
			size += mdns.Len(rr)
			if count > recordLimit || size > byteLimit {
				return nil, errors.New("zone transfer exceeded safety limit")
			}
			if legacy {
				if candidate, ok := dnsCandidateFromRR(rr, zone); ok {
					records = append(records, candidate.record)
				}
			}
		}
		if !legacy {
			records = append(records, recordsFromRR(envelope.RR)...)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, errors.New("transfer returned no records")
	}
	if ixfr {
		return records, nil
	}
	return uniqueDNSRecords(records), nil
}

var rootServerAddresses = []string{
	"198.41.0.4:53", "170.247.170.2:53", "192.33.4.12:53", "199.7.91.13:53",
	"192.203.230.10:53", "192.5.5.241:53", "192.112.36.4:53", "198.97.190.53:53",
	"192.36.148.17:53", "192.58.128.30:53", "193.0.14.129:53", "199.7.83.42:53", "202.12.27.33:53",
	"[2001:503:ba3e::2:30]:53", "[2801:1b8:10::b]:53", "[2001:500:2::c]:53", "[2001:500:2d::d]:53",
	"[2001:500:a8::e]:53", "[2001:500:2f::f]:53", "[2001:500:12::d0d]:53", "[2001:500:1::53]:53",
	"[2001:7fe::53]:53", "[2001:503:c27::2:30]:53", "[2001:7fd::1]:53", "[2001:500:9f::42]:53", "[2001:dc3::35]:53",
}
