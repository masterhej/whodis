package whodis

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	mdns "github.com/miekg/dns"
)

// DNSConsensusGroup represents one distinct answer set for one question.
type DNSConsensusGroup struct {
	Name      string   `json:"name" yaml:"name"`
	Type      string   `json:"type" yaml:"type"`
	Class     string   `json:"class" yaml:"class"`
	Answers   []string `json:"answers" yaml:"answers"`
	Resolvers []string `json:"resolvers" yaml:"resolvers"`
	Selected  bool     `json:"selected" yaml:"selected"`
}

func canonicalAnswer(r DNSRecord) string {
	t := strings.ToUpper(r.Type)
	value := r.Value
	fields := strings.Fields(value)
	switch t {
	case "NS", "CNAME", "DNAME", "PTR":
		value = mdns.CanonicalName(value)
	case "MX", "SRV", "SOA", "HTTPS", "SVCB":
		for _, i := range map[string][]int{"MX": {1}, "SRV": {3}, "SOA": {0, 1}, "HTTPS": {1}, "SVCB": {1}}[t] {
			if i < len(fields) {
				fields[i] = mdns.CanonicalName(fields[i])
			}
		}
		value = strings.Join(fields, " ")
	case "A", "AAAA":
		if ip, err := netip.ParseAddr(value); err == nil {
			value = ip.String()
		}
	case "DS", "CDS", "TLSA":
		value = strings.ToUpper(value)
	}
	return normalizeDNSName(r.Name) + " " + t + " " + value
}

func (r *DNSOperationResult) compareMessages(authoritative bool) {
	type question struct{ name, typ, class string }
	groups := map[question][]DNSMessage{}
	var order []question
	for _, m := range r.Messages {
		if authoritative && usableDNSMessage(m, false) && !m.Flags.Authoritative {
			continue
		}
		q := question{normalizeDNSName(m.Name), strings.ToUpper(m.Type), strings.ToUpper(m.Class)}
		if _, exists := groups[q]; !exists {
			order = append(order, q)
		}
		groups[q] = append(groups[q], m)
	}
	for _, q := range order {
		r.compareQuestion(groups[q])
	}
}

func (r *DNSOperationResult) compareQuestion(messages []DNSMessage) {
	groups := map[string]*DNSConsensusGroup{}
	votes := 0
	for _, m := range messages {
		if !usableDNSMessage(m, false) {
			continue
		}
		answers := normalizedAnswerSet(m)
		key := fmt.Sprintf("%q", answers)
		if groups[key] == nil {
			groups[key] = &DNSConsensusGroup{Name: m.Name, Type: m.Type, Class: m.Class, Answers: answers}
		}
		groups[key].Resolvers = append(groups[key].Resolvers, m.Resolver)
		votes++
	}
	// Break equal-size ties by canonical content, independent of resolver order.
	keys := slices.Sorted(maps.Keys(groups))
	var baseline []string
	if len(keys) > 0 {
		winner := groups[keys[0]]
		for _, key := range keys {
			if group := groups[key]; len(group.Resolvers) > len(winner.Resolvers) {
				winner = group
			}
		}
		winner.Selected = true
		baseline = winner.Answers
		r.ConsensusSplit = r.ConsensusSplit || 2*len(winner.Resolvers) <= votes
		r.ConsensusAnswers = append(r.ConsensusAnswers, baseline...)
		for _, key := range keys {
			slices.Sort(groups[key].Resolvers)
			r.ConsensusGroups = append(r.ConsensusGroups, *groups[key])
		}
	}
	for _, m := range messages {
		current := normalizedAnswerSet(m)
		if m.Error != "" {
			current = []string{"ERROR: " + m.Error}
		}
		missing, extra := stringSetDifference(baseline, current), stringSetDifference(current, baseline)
		if len(missing)+len(extra) > 0 {
			r.Differences = append(r.Differences, DNSDifference{Resolver: m.Resolver, Name: m.Name, Type: m.Type, Class: m.Class, Missing: missing, Extra: extra})
		}
	}
}

// DelegationHealth retains evidence per address, including secondaries
// sharing a hostname or a serial number of zero.
type DelegationHealth struct {
	Zone          string              `json:"zone" yaml:"zone"`
	ParentNS      []string            `json:"parent_ns" yaml:"parent_ns"`
	ChildNS       []string            `json:"child_ns" yaml:"child_ns"`
	Glue          map[string][]string `json:"glue" yaml:"glue"`
	Addresses     map[string][]string `json:"addresses" yaml:"addresses"`
	SOASerials    map[string]uint32   `json:"soa_serials" yaml:"soa_serials"`
	LameServers   []string            `json:"lame_servers,omitempty" yaml:"lame_servers,omitempty"`
	TCPFailures   []string            `json:"tcp_failures,omitempty" yaml:"tcp_failures,omitempty"`
	IPv6Available bool                `json:"ipv6_available" yaml:"ipv6_available"`
	Prefixes      []string            `json:"prefixes" yaml:"prefixes"`
	Findings      []Finding           `json:"findings,omitempty" yaml:"findings,omitempty"`
}

func nsHosts(zone string, records []DNSRecord) []string {
	var hosts []string
	for _, r := range records {
		if r.Type == "NS" && normalizeDNSName(r.Name) == zone {
			hosts = append(hosts, r.Value)
		}
	}
	return uniqueDNSNames(hosts)
}

func nsAddresses(host string, records []DNSRecord) []string {
	var ips []string
	for _, r := range records {
		if (r.Type == "A" || r.Type == "AAAA") && normalizeDNSName(r.Name) == host {
			if ip, err := netip.ParseAddr(r.Value); err == nil {
				ips = append(ips, ip.Unmap().String())
			}
		}
	}
	return uniqueStrings(ips)
}

func lameResponse(m DNSMessage) bool {
	return m.Rcode == "REFUSED" || m.Rcode == "SERVFAIL" || (usableDNSMessage(m, false) && !m.Flags.Authoritative)
}

func (h *DelegationHealth) observeServer(m DNSMessage) {
	if m.Type == "SOA" && m.Transport == "tcp" && m.Error != "" {
		h.TCPFailures = append(h.TCPFailures, m.Server)
	}
	if lameResponse(m) {
		h.LameServers = append(h.LameServers, m.Server)
		return
	}
	if !usableDNSMessage(m, true) {
		return
	}
	if m.Type == "NS" {
		hosts := nsHosts(h.Zone, m.Answer)
		if len(hosts) > 0 && !slices.Equal(h.ParentNS, hosts) {
			h.Findings = append(h.Findings, dnsFinding("delegation.ns_mismatch", SeverityWarning, "Parent and child NS sets differ", m.Server, fmt.Sprintf("parent %v, child %v", h.ParentNS, hosts)))
		}
		h.ChildNS = append(h.ChildNS, hosts...)
	}
	for _, r := range m.Answer {
		if r.Type != "SOA" || normalizeDNSName(r.Name) != h.Zone {
			continue
		}
		fields := strings.Fields(r.Value)
		if len(fields) >= 3 {
			if n, err := strconv.ParseUint(fields[2], 10, 32); err == nil {
				h.SOASerials[m.Server] = uint32(n)
			}
		}
	}
}

func (h *DelegationHealth) observeAddresses(host string, messages []DNSMessage) {
	glue := h.Glue[host]
	var ips []string
	observed := map[string]bool{}
	for _, m := range messages {
		if (m.Type != "A" && m.Type != "AAAA") || normalizeDNSName(m.Name) != host || !usableDNSMessage(m, inDNSZone(host, h.Zone)) {
			continue
		}
		observed[m.Type] = true
		ips = append(ips, nsAddresses(host, m.Answer)...)
	}
	ips = uniqueStrings(ips)
	h.Addresses[host] = ips
	var comparable []string
	for _, ip := range glue {
		family := "A"
		if strings.Contains(ip, ":") {
			family = "AAAA"
		}
		if observed[family] {
			comparable = append(comparable, ip)
		} else {
			ips = append(ips, ip)
		}
	}
	if len(glue) > 0 && !slices.Equal(comparable, h.Addresses[host]) {
		h.Findings = append(h.Findings, dnsFinding("delegation.glue_mismatch", SeverityWarning, "Parent glue differs from authoritative addresses", host, fmt.Sprintf("glue %v, authoritative %v", comparable, h.Addresses[host])))
	}
	for _, value := range ips {
		ip := netip.MustParseAddr(value)
		bits := 24
		if ip.Is6() {
			h.IPv6Available = true
			bits = 48
		}
		h.Prefixes = append(h.Prefixes, netip.PrefixFrom(ip, bits).Masked().String())
	}
}

// EvaluateDelegationHealth evaluates a parent referral and the corresponding
// NS, SOA (UDP and TCP), A and AAAA observations without network access.
func EvaluateDelegationHealth(zone string, parent DNSMessage, messages []DNSMessage) *DelegationHealth {
	zone = normalizeDNSName(zone)
	h := &DelegationHealth{Zone: zone, ParentNS: nsHosts(zone, parent.Authority), Glue: map[string][]string{}, Addresses: map[string][]string{}, SOASerials: map[string]uint32{}}
	for _, m := range messages {
		if (m.Type == "NS" || m.Type == "SOA") && normalizeDNSName(m.Name) == zone {
			h.observeServer(m)
		}
	}
	h.ChildNS = uniqueDNSNames(h.ChildNS)
	for _, host := range uniqueDNSNames(slices.Concat(h.ParentNS, h.ChildNS)) {
		if inDNSZone(host, zone) && slices.Contains(h.ParentNS, host) {
			h.Glue[host] = nsAddresses(host, parent.Additional)
		}
		h.observeAddresses(host, messages)
	}
	h.Prefixes = uniqueStrings(h.Prefixes)
	h.LameServers = uniqueStrings(h.LameServers)
	h.TCPFailures = uniqueStrings(h.TCPFailures)
	for _, server := range h.LameServers {
		h.Findings = append(h.Findings, dnsFinding("delegation.lame", SeverityError, "Delegated server failed to answer authoritatively", zone, server))
	}
	for _, server := range h.TCPFailures {
		h.Findings = append(h.Findings, dnsFinding("delegation.tcp_failure", SeverityWarning, "DNS over TCP failed", zone, server))
	}
	serials := slices.Sorted(maps.Values(h.SOASerials))
	if len(serials) > 1 && serials[0] != serials[len(serials)-1] {
		h.Findings = append(h.Findings, dnsFinding("delegation.serial_skew", SeverityWarning, "SOA serials differ", zone, fmt.Sprint(h.SOASerials)))
	}
	if !h.IPv6Available && len(h.Prefixes) > 0 {
		h.Findings = append(h.Findings, dnsFinding("delegation.no_ipv6", SeverityWarning, "No IPv6 nameserver address observed", zone, fmt.Sprint(h.Prefixes)))
	}
	families := map[string][]string{}
	for _, prefix := range h.Prefixes {
		family := "IPv4"
		if strings.Contains(prefix, ":") {
			family = "IPv6"
		}
		families[family] = append(families[family], prefix)
	}
	for family, prefixes := range families {
		if len(prefixes) == 1 {
			h.Findings = append(h.Findings, dnsFinding("delegation.single_prefix", SeverityWarning, "All "+family+" nameserver addresses share one prefix", zone, prefixes[0]))
		}
	}
	slices.SortFunc(h.Findings, func(a, b Finding) int { return strings.Compare(a.ID+a.Summary, b.ID+b.Summary) })
	return h
}

func directDNSOptions() DNSOptions {
	recursive := false
	return DNSOptions{Recursive: &recursive, OmitRaw: true}
}

// Bound failover separately per family so IPv4 failures cannot crowd out IPv6.
func traceServers(servers []string) []string {
	var v4, v6 []string
	for _, server := range servers {
		if strings.HasPrefix(server, "[") {
			if len(v6) < maximumDynamicDNSNames {
				v6 = append(v6, server)
			}
		} else if len(v4) < maximumDynamicDNSNames {
			v4 = append(v4, server)
		}
	}
	return append(v4, v6...)
}

// Keep the probe fan-out bounded and use the same policy as iterative trace.
func (p *nativeDNSProvider) delegationChecks(ctx context.Context, zone string, parent DNSMessage, primary string, servers []string, options DNSOptions) *DelegationHealth {
	direct := directDNSOptions()
	peer := resolverSpec{original: "udp://" + primary, address: primary, transport: "udp"}
	ns := p.exchange(ctx, zone, mdns.TypeNS, mdns.ClassINET, peer, direct)
	var messages []DNSMessage
	hosts := nsHosts(zone, parent.Authority)
	child := nsHosts(zone, ns.Answer)
	if usableDNSMessage(ns, true) {
		hosts = append(hosts, child...)
	}
	recursive := discoveryDNSOptions(options)
	recursive.OmitRaw = true
	_, _, resolvers, _, _ := normalizeDNSOperation(recursive)
	for _, host := range limitedDNSNames(hosts, maximumDynamicDNSNames) {
		local := inDNSZone(host, zone)
		var addresses []DNSMessage
		if local {
			addresses = p.queryTypes(ctx, host, []uint16{mdns.TypeA, mdns.TypeAAAA}, mdns.ClassINET, []resolverSpec{peer}, ResolverFirst, direct)
		} else if usableDNSMessage(ns, true) && len(child) > 0 && len(resolvers) > 0 {
			addresses = p.queryTypesCached(ctx, host, []uint16{mdns.TypeA, mdns.TypeAAAA}, mdns.ClassINET, resolvers, ResolverFirst, recursive, true)
		}
		messages = append(messages, addresses...)
		for _, m := range addresses {
			if !usableDNSMessage(m, local) {
				continue
			}
			for _, ip := range nsAddresses(host, m.Answer) {
				if p.networkPolicy.permitsNameserver(ip) {
					servers = append(servers, net.JoinHostPort(ip, "53"))
				}
			}
		}
	}
	servers = uniqueStrings(servers)
	if len(servers) > maximumDynamicDNSNames {
		servers = servers[:maximumDynamicDNSNames]
	}
	probes := make([][]DNSMessage, len(servers))
	var group sync.WaitGroup
	for i, server := range servers {
		group.Add(1)
		go func() {
			defer group.Done()
			spec := resolverSpec{original: "udp://" + server, address: server, transport: "udp"}
			reply := ns
			if server != primary {
				reply = p.exchange(ctx, zone, mdns.TypeNS, mdns.ClassINET, spec, direct)
			}
			soa := p.exchange(ctx, zone, mdns.TypeSOA, mdns.ClassINET, spec, direct)
			spec.transport = "tcp"
			spec.original = "tcp://" + server
			tcp := p.exchange(ctx, zone, mdns.TypeSOA, mdns.ClassINET, spec, direct)
			probes[i] = []DNSMessage{reply, soa, tcp}
		}()
	}
	group.Wait()
	for _, batch := range probes {
		messages = append(messages, batch...)
	}
	return EvaluateDelegationHealth(zone, parent, messages)
}
