package whodis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultRDAPRetryDelay = 250 * time.Millisecond
	maxRDAPRetryDelay     = 5 * time.Second
	maxAuthorityCooldown  = 10 * time.Minute
	maxAuthorityCooldowns = 256
)

type authorityPacer struct {
	mu        sync.Mutex
	cooldowns map[string]time.Time
	now       func() time.Time
}

func newAuthorityPacer() *authorityPacer {
	return &authorityPacer{cooldowns: make(map[string]time.Time)}
}

func (p *authorityPacer) currentTime() time.Time {
	if p != nil && p.now != nil {
		return p.now()
	}
	return time.Now()
}

func (p *authorityPacer) recordCooldown(host string, delay time.Duration) {
	if p == nil {
		return
	}
	key := strings.ToLower(strings.TrimSpace(host))
	if key == "" {
		return
	}
	if delay <= 0 {
		delay = defaultRDAPRetryDelay
	}
	if delay > maxAuthorityCooldown {
		delay = maxAuthorityCooldown
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.currentTime()
	if len(p.cooldowns) >= maxAuthorityCooldowns {
		p.pruneLocked(now)
	}
	until := now.Add(delay)
	if existing, ok := p.cooldowns[key]; !ok || until.After(existing) {
		p.cooldowns[key] = until
	}
}

func (p *authorityPacer) pruneLocked(now time.Time) {
	var oldestKey string
	var oldestTime time.Time
	for key, until := range p.cooldowns {
		if !until.After(now) {
			delete(p.cooldowns, key)
			continue
		}
		if oldestKey == "" || until.Before(oldestTime) {
			oldestKey = key
			oldestTime = until
		}
	}
	if len(p.cooldowns) >= maxAuthorityCooldowns && oldestKey != "" {
		delete(p.cooldowns, oldestKey)
	}
}

func (p *authorityPacer) wait(ctx context.Context, host string) error {
	if p == nil {
		return nil
	}
	key := strings.ToLower(strings.TrimSpace(host))
	if key == "" {
		return nil
	}
	for {
		p.mu.Lock()
		until, ok := p.cooldowns[key]
		now := p.currentTime()
		if ok && !until.After(now) {
			delete(p.cooldowns, key)
			ok = false
		}
		p.mu.Unlock()
		if !ok {
			return nil
		}
		remaining := until.Sub(now)
		if remaining <= 0 {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return contextLookupError("RDAP query", err)
		}
		timer := time.NewTimer(remaining)
		select {
		case <-ctx.Done():
			timer.Stop()
			return contextLookupError("RDAP query", ctx.Err())
		case <-timer.C:
		}
	}
}

func attachRouteError(err error, route RouteDecision) error {
	if err == nil {
		return nil
	}
	if direct, ok := err.(*LookupError); ok {
		if direct == nil || direct.Route != nil {
			return err
		}
		copied := *direct
		routeCopy := cloneRouteDecision(route)
		copied.Route = &routeCopy
		return &copied
	}
	var typed *LookupError
	if !errors.As(err, &typed) || typed == nil || typed.Route != nil {
		return err
	}
	copied := *typed
	routeCopy := cloneRouteDecision(route)
	copied.Route = &routeCopy
	copied.Cause = err
	return &copied
}

func authorityFromEndpoint(endpoint string, response *http.Response) string {
	if response != nil && response.Request != nil && response.Request.URL != nil && response.Request.URL.Host != "" {
		return response.Request.URL.Host
	}
	if parsed, err := url.Parse(endpoint); err == nil && parsed.Host != "" {
		return parsed.Host
	}
	return ""
}

type rdapAdapter struct{ client *Client }

func (rdapAdapter) Protocol() Protocol { return ProtocolRDAP }

func (a rdapAdapter) Lookup(ctx context.Context, target Target, route RouteDecision) (Object, []Source, error) {
	resource := rdapResource(target)
	candidates := append([]string{route.Endpoint}, route.Alternates...)
	var record rdapRecord
	var source Source
	var err error
	for _, base := range candidates {
		endpoint := ensureTrailingSlash(base) + resource
		record, source, err = a.fetch(ctx, endpoint, route.DiscoverySource != "command line")
		if err == nil {
			break
		}
		var typed *LookupError
		if !errors.As(err, &typed) || typed.Kind != ErrorUnavailable {
			return Object{}, nil, attachRouteError(err, route)
		}
	}
	if err != nil {
		return Object{}, nil, attachRouteError(err, route)
	}
	if !matchesRDAPTarget(target, record) {
		protocolErr := lookupError(ErrorProtocol, "RDAP object does not match requested target", nil)
		protocolErr.Authority = source.Authority
		return Object{}, nil, attachRouteError(protocolErr, route)
	}
	object := normalizeRDAP(target.Kind, record)
	sources := []Source{source}

	// Registry responses occasionally point to a registrar's object through a
	// related link. Follow one same-object RDAP link so public registrar data is
	// not silently lost, while preventing unbounded remote traversal.
	for _, link := range record.Links {
		if !strings.EqualFold(link.Rel, "related") || !relatedRDAPResource(link.Href, target) {
			continue
		}
		if follow, followSource, followErr := a.fetch(ctx, link.Href, true); followErr == nil && sameRDAPObject(target, record, follow) {
			object = mergeObjects(object, normalizeRDAP(target.Kind, follow))
			sources = append(sources, followSource)
		}
		break
	}
	return object, sources, nil
}

func relatedRDAPResource(href string, target Target) bool {
	u, err := url.Parse(href)
	if err != nil || u.User != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return false
	}
	segments := strings.Split(strings.TrimSuffix(u.EscapedPath(), "/"), "/")
	kind, _, _ := strings.Cut(rdapResource(target), "/")
	n := len(segments)
	if n >= 3 && segments[n-2] == kind {
		id, err := url.PathUnescape(segments[n-1])
		return err == nil && strings.EqualFold(id, target.Canonical)
	}
	// CIDR queries also use /ip/address/prefix-length.
	return target.Kind == KindIP && n >= 4 && segments[n-3] == kind && segments[n-2]+"/"+segments[n-1] == target.Canonical
}

func sameRDAPObject(target Target, primary, related rdapRecord) bool {
	if !matchesRDAPTarget(target, related) {
		return false
	}
	switch target.Kind {
	case KindIP:
		start, _ := netip.ParseAddr(primary.StartAddress)
		end, _ := netip.ParseAddr(primary.EndAddress)
		otherStart, _ := netip.ParseAddr(related.StartAddress)
		otherEnd, _ := netip.ParseAddr(related.EndAddress)
		return start == otherStart && end == otherEnd
	case KindASN:
		start, end, ok := primary.autnumRange()
		relatedStart, relatedEnd, _ := related.autnumRange()
		return ok && start == relatedStart && end == relatedEnd
	default:
		return true
	}
}

func (r rdapRecord) autnumRange() (start, end uint64, ok bool) {
	if r.StartAutnum == nil {
		return 0, 0, false
	}
	if r.EndAutnum == nil {
		return *r.StartAutnum, *r.StartAutnum, true
	}
	return *r.StartAutnum, *r.EndAutnum, true
}

func matchesRDAPTarget(target Target, r rdapRecord) bool {
	switch target.Kind {
	case KindEntity:
		return r.ObjectClassName == "entity" && strings.EqualFold(r.Handle, target.Canonical)
	case KindDomain:
		if r.ObjectClassName != "domain" {
			return false
		}
		name, err := ParseDNSName(firstNonEmpty(r.LDHName, r.UnicodeName, r.Name))
		return err == nil && strings.EqualFold(name, target.Canonical)
	case KindASN:
		n, err := strconv.ParseUint(target.Canonical, 10, 32)
		start, end, ok := r.autnumRange()
		return err == nil && r.ObjectClassName == "autnum" && ok && start <= n && n <= end
	case KindIP:
		first, last, ok := targetAddressRange(target.Canonical)
		start, e1 := netip.ParseAddr(r.StartAddress)
		end, e2 := netip.ParseAddr(r.EndAddress)
		if !ok || r.ObjectClassName != "ip network" || e1 != nil || e2 != nil || start.Zone() != "" || end.Zone() != "" {
			return false
		}
		return start.BitLen() == first.BitLen() && end.BitLen() == last.BitLen() && first.Compare(start) >= 0 && last.Compare(end) <= 0
	}
	return false
}

// targetAddressRange returns both endpoints so a narrower assignment cannot
// supply registration data for an entire requested prefix.
func targetAddressRange(value string) (netip.Addr, netip.Addr, bool) {
	if addr, err := netip.ParseAddr(value); err == nil {
		return addr, addr, addr.Zone() == ""
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, false
	}
	first := prefix.Masked().Addr()
	bits := first.AsSlice()
	for i := prefix.Bits(); i < first.BitLen(); i++ {
		bits[i/8] |= 1 << (7 - i%8)
	}
	last, _ := netip.AddrFromSlice(bits)
	return first, last, true
}

func rdapResource(target Target) string {
	switch target.Kind {
	case KindEntity:
		return "entity/" + url.PathEscape(target.Canonical)
	case KindDomain:
		return "domain/" + url.PathEscape(target.Canonical)
	case KindIP:
		return "ip/" + url.PathEscape(target.Canonical)
	case KindASN:
		return "autnum/" + url.PathEscape(target.Canonical)
	default:
		return ""
	}
}

func (a rdapAdapter) fetch(ctx context.Context, endpoint string, automatic bool) (rdapRecord, Source, error) {
	var record rdapRecord
	var source Source
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		record, source, err = a.fetchOnce(ctx, endpoint, automatic)
		if err == nil || ctx.Err() != nil || !retryableRDAPFailure(err) || attempt == 1 {
			return record, source, err
		}
		if !shouldRetryRDAPError(ctx, err) {
			return record, source, err
		}
		timer := time.NewTimer(retryDelayForRDAPError(err))
		select {
		case <-ctx.Done():
			timer.Stop()
			return rdapRecord{}, Source{}, contextLookupError("RDAP query", ctx.Err())
		case <-timer.C:
		}
	}
	return record, source, err
}

func (a rdapAdapter) fetchOnce(ctx context.Context, endpoint string, automatic bool) (rdapRecord, Source, error) {
	if automatic {
		if err := validateAutomaticURL(ctx, endpoint, a.client.networkPolicy); err != nil {
			return rdapRecord{}, Source{}, err
		}
	}
	initialHost := authorityFromEndpoint(endpoint, nil)
	if err := a.client.waitAuthority(ctx, initialHost); err != nil {
		return rdapRecord{}, Source{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		reqErr := lookupError(ErrorUnavailable, "could not prepare RDAP request", err)
		reqErr.Authority = initialHost
		return rdapRecord{}, Source{}, reqErr
	}
	req.Header.Set("Accept", "application/rdap+json, application/json;q=0.9")
	req.Header.Set("User-Agent", productUserAgent())
	transport := a.client.transport
	if automatic {
		transport = a.client.autoTransport
	}
	client := &http.Client{
		Timeout: a.client.timeout, Transport: transport,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) >= 4 || (request.URL.Scheme != "https" && request.URL.Scheme != "http") {
				return http.ErrUseLastResponse
			}
			if len(via) > 0 && via[len(via)-1].URL.Scheme == "https" && request.URL.Scheme != "https" && !a.client.networkPolicy.AllowInsecureHTTP {
				return fmt.Errorf("RDAP redirect attempted an HTTPS downgrade")
			}
			if automatic {
				if err := validateAutomaticURL(request.Context(), request.URL.String(), a.client.networkPolicy); err != nil {
					return err
				}
			}
			return nil
		},
	}
	response, err := client.Do(req)
	if err != nil {
		unavailErr := lookupError(ErrorUnavailable, "RDAP service is unavailable", err)
		unavailErr.Authority = initialHost
		return rdapRecord{}, Source{}, unavailErr
	}
	defer response.Body.Close()
	authority := authorityFromEndpoint(endpoint, response)
	switch response.StatusCode {
	case http.StatusNotFound:
		notFoundErr := lookupError(ErrorNotFound, "registration object was not found by RDAP authority", nil)
		notFoundErr.Authority = authority
		return rdapRecord{}, Source{}, notFoundErr
	case http.StatusTooManyRequests:
		message := "RDAP authority rate limited the request"
		retryHeader := strings.TrimSpace(response.Header.Get("Retry-After"))
		var retryAfter time.Duration
		if retryHeader != "" {
			message += "; retry after " + retryHeader
			retryAfter = parseRetryAfterHeader(retryHeader)
		}
		a.client.recordAuthorityRateLimit(initialHost, authority, retryAfter)
		rateErr := lookupError(ErrorRateLimited, message, nil)
		rateErr.Authority = authority
		rateErr.RetryAfter = retryAfter
		return rdapRecord{}, Source{}, rateErr
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		if response.StatusCode >= 500 {
			serverErr := lookupError(ErrorUnavailable, "RDAP service returned "+response.Status, nil)
			serverErr.Authority = authority
			return rdapRecord{}, Source{}, serverErr
		}
		protoErr := lookupError(ErrorProtocol, "RDAP service returned "+response.Status, nil)
		protoErr.Authority = authority
		return rdapRecord{}, Source{}, protoErr
	}
	raw, err := readLimitedBody(response.Body, 8<<20)
	if err != nil {
		readErr := lookupError(ErrorUnavailable, "could not read RDAP response", err)
		readErr.Authority = authority
		return rdapRecord{}, Source{}, readErr
	}
	var record rdapRecord
	if err := json.Unmarshal(raw, &record); err != nil || record.ObjectClassName == "" {
		protoErr := lookupError(ErrorProtocol, "RDAP service returned an invalid response", err)
		protoErr.Authority = authority
		return rdapRecord{}, Source{}, protoErr
	}
	return record, Source{
		Protocol:  ProtocolRDAP,
		Endpoint:  endpoint,
		Authority: authority,
		Port43:    strings.TrimSpace(record.Port43),
		Raw:       string(raw),
	}, nil
}

func retryableRDAPFailure(err error) bool {
	var typed *LookupError
	if !errors.As(err, &typed) {
		return false
	}
	return typed.Kind == ErrorUnavailable || typed.Kind == ErrorRateLimited
}

func shouldRetryRDAPError(ctx context.Context, err error) bool {
	var typed *LookupError
	if errors.As(err, &typed) && typed.Kind == ErrorRateLimited && typed.RetryAfter > maxRDAPRetryDelay {
		return false
	}
	delay := retryDelayForRDAPError(err)
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= delay {
		return false
	}
	return true
}

func retryDelayForRDAPError(err error) time.Duration {
	var typed *LookupError
	if errors.As(err, &typed) && typed.RetryAfter > 0 {
		if typed.RetryAfter > maxRDAPRetryDelay {
			return maxRDAPRetryDelay
		}
		return typed.RetryAfter
	}
	return defaultRDAPRetryDelay
}

func parseRetryAfterHeader(value string) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(value); err == nil {
		if seconds <= 0 {
			return 0
		}
		return time.Duration(seconds) * time.Second
	}
	if when, err := http.ParseTime(value); err == nil {
		if delay := time.Until(when); delay > 0 {
			return delay
		}
	}
	return 0
}

type rdapRecord struct {
	ObjectClassName string            `json:"objectClassName"`
	Handle          string            `json:"handle"`
	LDHName         string            `json:"ldhName"`
	UnicodeName     string            `json:"unicodeName"`
	Name            string            `json:"name"`
	Type            string            `json:"type"`
	Country         string            `json:"country"`
	Port43          string            `json:"port43"`
	StartAddress    string            `json:"startAddress"`
	EndAddress      string            `json:"endAddress"`
	StartAutnum     *uint64           `json:"startAutnum"`
	EndAutnum       *uint64           `json:"endAutnum"`
	Status          []string          `json:"status"`
	Events          []rdapEvent       `json:"events"`
	Nameservers     []rdapNS          `json:"nameservers"`
	Entities        []rdapEntity      `json:"entities"`
	Notices         []rdapNotice      `json:"notices"`
	Remarks         []rdapNotice      `json:"remarks"`
	Links           []rdapLink        `json:"links"`
	SecureDNS       *rdapSecureDNS    `json:"secureDNS"`
	Redacted        []rdapRedaction   `json:"redacted"`
	Roles           []string          `json:"roles"`
	PublicIDs       []PublicID        `json:"publicIds"`
	VCard           []json.RawMessage `json:"vcardArray"`
	CIDR0CIDRs      []struct {
		V4Prefix       string `json:"v4prefix"`
		V6Prefix       string `json:"v6prefix"`
		Length         int    `json:"length"`
		V4PrefixLength int    `json:"v4prefixLength"`
		V6PrefixLength int    `json:"v6prefixLength"`
	} `json:"cidr0_cidrs"`
}

type rdapSecureDNS struct {
	ZoneSigned       *bool `json:"zoneSigned"`
	DelegationSigned *bool `json:"delegationSigned"`
	MaxSigLife       *int  `json:"maxSigLife"`
	DSData           []struct {
		KeyTag     int    `json:"keyTag"`
		Algorithm  int    `json:"algorithm"`
		DigestType int    `json:"digestType"`
		Digest     string `json:"digest"`
	} `json:"dsData"`
	KeyData []struct {
		Flags     int    `json:"flags"`
		Protocol  int    `json:"protocol"`
		Algorithm int    `json:"algorithm"`
		PublicKey string `json:"publicKey"`
	} `json:"keyData"`
}

func (dns *rdapSecureDNS) normalized() *RDAPSecureDNS {
	if dns == nil {
		return nil
	}
	result := &RDAPSecureDNS{ZoneSigned: dns.ZoneSigned, DelegationSigned: dns.DelegationSigned, MaxSigLife: dns.MaxSigLife}
	for _, ds := range dns.DSData {
		result.DSData = append(result.DSData, DSRecord(ds))
	}
	for _, key := range dns.KeyData {
		result.KeyData = append(result.KeyData, DNSKeyData(key))
	}
	return result
}

type rdapRedactionLabel struct {
	Type        string `json:"type"`
	Description string `json:"description"`
}

type rdapRedaction struct {
	Name     rdapRedactionLabel `json:"name"`
	Reason   rdapRedactionLabel `json:"reason"`
	PrePath  string             `json:"prePath"`
	PostPath string             `json:"postPath"`
	Method   string             `json:"method"`
}

type rdapEvent struct {
	Action string `json:"eventAction"`
	Date   string `json:"eventDate"`
}

type rdapNS struct {
	LDHName     string `json:"ldhName"`
	UnicodeName string `json:"unicodeName"`
}

type rdapEntity struct {
	PublicIDs []PublicID        `json:"publicIds"`
	Entities  []rdapEntity      `json:"entities"`
	Roles     []string          `json:"roles"`
	Handle    string            `json:"handle"`
	VCard     []json.RawMessage `json:"vcardArray"`
}

type rdapNotice struct {
	Title       string     `json:"title"`
	Description []string   `json:"description"`
	Links       []rdapLink `json:"links"`
}

type rdapLink struct {
	Rel  string `json:"rel"`
	Href string `json:"href"`
}

func rdapPort43(sources []Source) string {
	for _, source := range sources {
		if source.Protocol != ProtocolRDAP {
			continue
		}
		if port43 := strings.TrimSpace(source.Port43); port43 != "" {
			return port43
		}
	}
	return ""
}

const maxParentLinks = 16

// Parent links are metadata only. They never enter the related-object fetch path.
func rdapParentLinks(links []rdapLink) []string {
	var result []string
	for _, link := range links {
		switch strings.ToLower(link.Rel) {
		case "up", "rdap-up", "rdap-top":
		default:
			continue
		}
		if len(link.Href) > 4096 || strings.ContainsAny(link.Href, " \t\r\n") {
			continue
		}
		u, err := url.Parse(link.Href)
		if err != nil || u.User != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
			continue
		}
		result = appendUnique(result, link.Href)
		if len(result) == maxParentLinks {
			break
		}
	}
	return result
}

func normalizeRDAP(kind Kind, record rdapRecord) Object {
	object := Object{
		Kind: kind, Handle: record.Handle, Status: distinctFields(record.Status), Country: record.Country,
		NetworkType: record.Type, ParentLinks: rdapParentLinks(record.Links), SecureDNS: record.SecureDNS.normalized(),
	}
	if kind == KindDomain {
		object.Name, object.UnicodeName = record.LDHName, record.UnicodeName
		if object.Name == "" {
			object.Name = record.Name
		}
		if record.SecureDNS != nil && record.SecureDNS.DelegationSigned != nil {
			if *record.SecureDNS.DelegationSigned {
				object.DNSSEC = "signed"
			} else {
				object.DNSSEC = "unsigned"
			}
		}
	} else if kind == KindIP {
		object.Name = record.Name
		object.StartAddress, object.EndAddress = record.StartAddress, record.EndAddress
		for _, cidr := range record.CIDR0CIDRs {
			prefix, length := cidr.V4Prefix, cidr.V4PrefixLength
			if prefix == "" {
				prefix, length = cidr.V6Prefix, cidr.V6PrefixLength
			}
			if length == 0 {
				length = cidr.Length
			}
			if prefix != "" && length > 0 {
				object.CIDR = append(object.CIDR, fmt.Sprintf("%s/%d", prefix, length))
			}
		}
	} else if kind == KindASN {
		object.Name, object.ASNName, object.ASNType = record.Name, record.Name, record.Type
		if record.StartAutnum != nil {
			if record.EndAutnum != nil && *record.EndAutnum != *record.StartAutnum {
				object.ASN = fmt.Sprintf("AS%d-AS%d", *record.StartAutnum, *record.EndAutnum)
			} else {
				object.ASN = fmt.Sprintf("AS%d", *record.StartAutnum)
			}
		}
	}
	for _, event := range record.Events {
		object.Events = append(object.Events, registrationEvent(event.Action, event.Date, ProtocolRDAP))
	}
	for _, ns := range record.Nameservers {
		if ns.LDHName != "" {
			object.Nameservers = append(object.Nameservers, ns.LDHName)
		} else if ns.UnicodeName != "" {
			object.Nameservers = append(object.Nameservers, ns.UnicodeName)
		}
	}
	object.Nameservers = distinctFields(object.Nameservers)
	object.CIDR = distinctFields(object.CIDR)
	for _, r := range record.Redacted {
		object.Redactions = append(object.Redactions, Redaction{
			Name: firstNonEmpty(r.Name.Type, r.Name.Description), Reason: firstNonEmpty(r.Reason.Type, r.Reason.Description),
			PrePath: r.PrePath, PostPath: r.PostPath, Method: r.Method,
		})
	}
	entities := record.Entities
	if kind == KindEntity {
		entities = []rdapEntity{{Handle: record.Handle, Roles: record.Roles, VCard: record.VCard, PublicIDs: record.PublicIDs, Entities: record.Entities}}
	}
	for _, entity := range entities {
		normalized := normalizeEntity(entity)
		object.Entities = append(object.Entities, normalized)
		if kind == KindEntity {
			object.Name = firstNonEmpty(normalized.Name, record.Name)
		}
		collectEntityRoles(&object, normalized)
	}
	for _, notice := range append(record.Notices, record.Remarks...) {
		links := make([]string, 0, len(notice.Links))
		for _, link := range notice.Links {
			if link.Href != "" {
				links = append(links, link.Href)
			}
		}
		object.Notices = append(object.Notices, Notice{Title: notice.Title, Description: notice.Description, Links: links})
	}
	return object
}

func collectEntityRoles(object *Object, entity Entity) {
	if hasRole(entity.Roles, "registrar") {
		object.Registrar = firstNonEmpty(object.Registrar, entity.Name)
		for _, id := range entity.PublicIDs {
			if strings.EqualFold(id.Type, "IANA Registrar ID") {
				object.RegistrarIANAID = firstNonEmpty(object.RegistrarIANAID, id.Identifier)
			}
		}
	}
	if hasRole(entity.Roles, "registry") {
		object.Registry = firstNonEmpty(object.Registry, entity.Name)
	}
	for _, child := range entity.Entities {
		collectEntityRoles(object, child)
	}
}

func normalizeEntity(entity rdapEntity) Entity {
	return normalizeEntityDepth(entity, 1)
}

func normalizeEntityDepth(entity rdapEntity, depth int) Entity {
	result := Entity{Roles: append([]string(nil), entity.Roles...), Handle: entity.Handle, PublicIDs: entity.PublicIDs}
	if depth < 4 {
		for _, child := range entity.Entities {
			result.Entities = append(result.Entities, normalizeEntityDepth(child, depth+1))
		}
	}
	if len(entity.VCard) < 2 {
		return result
	}
	var card []json.RawMessage
	if json.Unmarshal(entity.VCard[1], &card) != nil {
		return result
	}
	for _, item := range card {
		var property []json.RawMessage
		if json.Unmarshal(item, &property) != nil || len(property) < 4 {
			continue
		}
		var name string
		_ = json.Unmarshal(property[0], &name)
		var value any
		if json.Unmarshal(property[3], &value) != nil {
			continue
		}
		text := vcardText(value)
		switch strings.ToLower(name) {
		case "fn":
			result.Name = text
		case "org":
			result.Organization = text
		case "email":
			result.Email = text
		case "tel":
			result.Phone = text
		case "adr":
			result.Address = append(result.Address, vcardAddress(property[1], value)...)
		}
	}
	if result.Name == "" {
		result.Name = result.Organization
	}
	return result
}

func vcardAddress(params json.RawMessage, value any) []string {
	fields, ok := value.([]any)
	if !ok {
		fields = []any{value}
	}
	var parts []string
	for _, field := range fields {
		if part := strings.TrimSpace(vcardText(field)); part != "" {
			parts = append(parts, part)
		}
	}
	// RFC 9083 permits a formatted label with empty structured components.
	if len(parts) == 0 {
		var parameters struct {
			Label string `json:"label"`
		}
		if json.Unmarshal(params, &parameters) == nil {
			for line := range strings.SplitSeq(parameters.Label, "\n") {
				if line = strings.TrimSpace(line); line != "" {
					parts = append(parts, line)
				}
			}
		}
	}
	return parts
}

func vcardText(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case []any:
		parts := make([]string, 0, len(typed))
		for _, item := range typed {
			parts = append(parts, vcardText(item))
		}
		return strings.Join(parts, ", ")
	default:
		return ""
	}
}

func hasRole(roles []string, wanted string) bool {
	for _, role := range roles {
		if strings.EqualFold(role, wanted) {
			return true
		}
	}
	return false
}

func mergeDistinct[T comparable](base, supplement []T) []T {
	seen := make(map[T]bool, len(base)+len(supplement))
	var merged []T
	for _, records := range [][]T{base, supplement} {
		for _, record := range records {
			if !seen[record] {
				seen[record] = true
				merged = append(merged, record)
			}
		}
	}
	return merged
}

func mergeSecureDNS(base, supplement *RDAPSecureDNS) *RDAPSecureDNS {
	if base == nil {
		return supplement
	}
	if supplement == nil {
		return base
	}
	merged := *base
	if merged.ZoneSigned == nil {
		merged.ZoneSigned = supplement.ZoneSigned
	}
	if merged.DelegationSigned == nil {
		merged.DelegationSigned = supplement.DelegationSigned
	}
	if merged.MaxSigLife == nil {
		merged.MaxSigLife = supplement.MaxSigLife
	}
	merged.DSData = mergeDistinct(base.DSData, supplement.DSData)
	merged.KeyData = mergeDistinct(base.KeyData, supplement.KeyData)
	return &merged
}

func mergeObjects(base, supplement Object) Object {
	if base.Handle == "" {
		base.Handle = supplement.Handle
	}
	if base.Name == "" {
		base.Name = supplement.Name
	}
	if base.UnicodeName == "" {
		base.UnicodeName = supplement.UnicodeName
	}
	if base.Registrar == "" {
		base.Registrar = supplement.Registrar
	}
	if base.RegistrarIANAID == "" {
		base.RegistrarIANAID = supplement.RegistrarIANAID
	}
	base.SecureDNS = mergeSecureDNS(base.SecureDNS, supplement.SecureDNS)
	base.Redactions = mergeDistinct(base.Redactions, supplement.Redactions)
	base.ParentLinks = distinctFields(append(base.ParentLinks, supplement.ParentLinks...))
	if len(base.ParentLinks) > maxParentLinks {
		base.ParentLinks = base.ParentLinks[:maxParentLinks]
	}
	if base.Registry == "" {
		base.Registry = supplement.Registry
	}
	if base.DNSSEC == "" {
		base.DNSSEC = supplement.DNSSEC
	}
	if base.StartAddress == "" {
		base.StartAddress = supplement.StartAddress
	}
	if base.EndAddress == "" {
		base.EndAddress = supplement.EndAddress
	}
	if base.Country == "" {
		base.Country = supplement.Country
	}
	if base.NetworkType == "" {
		base.NetworkType = supplement.NetworkType
	}
	if base.ASN == "" {
		base.ASN = supplement.ASN
	}
	if base.ASNName == "" {
		base.ASNName = supplement.ASNName
	}
	if base.ASNType == "" {
		base.ASNType = supplement.ASNType
	}
	base.Status = distinctFields(append(base.Status, supplement.Status...))
	base.Nameservers = distinctFields(append(base.Nameservers, supplement.Nameservers...))
	base.CIDR = distinctFields(append(base.CIDR, supplement.CIDR...))
	base.Events = append(base.Events, supplement.Events...)
	base.Entities = append(base.Entities, supplement.Entities...)
	base.Notices = append(base.Notices, supplement.Notices...)
	return base
}

// distinctFields preserves the first spelling and order of repeated fields.
func distinctFields(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	var out []string
	for _, value := range values {
		key := strings.ToLower(value)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, value)
	}
	return out
}

func appendUnique(items []string, value string) []string {
	for _, item := range items {
		if strings.EqualFold(item, value) {
			return items
		}
	}
	return append(items, value)
}
