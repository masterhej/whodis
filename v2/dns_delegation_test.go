package whodis

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestTraceDelegationHealth(t *testing.T) {
	const zone = "example.test."
	const ns = "ns.example.test."
	p := &nativeDNSProvider{exchangeFunc: func(_ context.Context, request *mdns.Msg, peer resolverSpec) (*mdns.Msg, []byte, error) {
		reply := new(mdns.Msg).SetReply(request)
		if peer.address == rootServerAddresses[0] {
			reply.Ns = []mdns.RR{testNS(zone, ns)}
			reply.Extra = []mdns.RR{testA(ns, "8.8.8.1"), testA(ns, "8.8.8.2"), testA(ns, "8.8.8.3")}
			return reply, nil, nil
		}
		reply.Authoritative = peer.address != "8.8.8.3:53"
		switch q := request.Question[0]; q.Qtype {
		case mdns.TypeNS:
			reply.Answer = []mdns.RR{testNS(zone, ns), testNS(zone, "ns2."+zone)}
		case mdns.TypeSOA:
			serial := uint32(10)
			if peer.address == "8.8.8.2:53" {
				if peer.transport == "tcp" {
					return nil, nil, errors.New("connection refused")
				}
				serial++
			}
			reply.Answer = []mdns.RR{&mdns.SOA{Hdr: testHeader(zone, mdns.TypeSOA), Serial: serial, Ns: ns, Mbox: "mail." + zone}}
		case mdns.TypeA:
			reply.Answer = []mdns.RR{testA(q.Name, "8.8.8.1"), testA(q.Name, "8.8.8.2")}
		}
		return reply, nil, nil
	}}
	result, err := p.Trace(t.Context(), zone, DNSOptions{Resolvers: []string{"resolver.test"}})
	if err != nil || result.DelegationHealth == nil {
		t.Fatalf("%+v %v", result, err)
	}
	h := result.DelegationHealth
	for _, id := range []string{"ns_mismatch", "glue_mismatch", "serial_skew", "lame", "tcp_failure", "no_ipv6", "single_prefix"} {
		if !slices.ContainsFunc(h.Findings, func(f Finding) bool { return f.ID == "delegation."+id && len(f.Evidence) > 0 }) {
			t.Errorf("missing %s in %+v", id, h)
		}
	}
	if !slices.Equal(h.LameServers, []string{"8.8.8.3:53"}) || !slices.Equal(h.TCPFailures, []string{"8.8.8.2:53"}) {
		t.Fatalf("%+v", h)
	}
	if len(rootServerAddresses) != 26 || !strings.HasPrefix(rootServerAddresses[13], "[") {
		t.Fatal(rootServerAddresses)
	}
}

func TestResolverMajorityAndSplit(t *testing.T) {
	p := &nativeDNSProvider{exchangeFunc: func(_ context.Context, request *mdns.Msg, peer resolverSpec) (*mdns.Msg, []byte, error) {
		reply := new(mdns.Msg).SetReply(request)
		value := "192.0.2.1"
		if peer.original == "one.test" || peer.original == "four.test" {
			value = "192.0.2.2"
		}
		reply.Answer = []mdns.RR{testA(request.Question[0].Name, value)}
		return reply, nil, nil
	}}
	opts := DNSOptions{Resolvers: []string{"one.test", "two.test", "three.test"}, Types: []string{"A"}}
	result, err := p.Compare(t.Context(), "example.test", opts)
	if err != nil || len(result.Differences) != 1 || result.Differences[0].Resolver != "one.test" || result.ConsensusSplit || len(result.ConsensusGroups) != 2 {
		t.Fatalf("%+v %v", result, err)
	}
	opts.Resolvers = append(opts.Resolvers, "four.test")
	tie, err := p.Compare(t.Context(), "example.test", opts)
	if err != nil || !tie.ConsensusSplit || len(tie.Differences) != 2 || !slices.Equal(tie.ConsensusAnswers, result.ConsensusAnswers) {
		t.Fatalf("%+v %v", tie, err)
	}
}

func TestExpandedDNSInventory(t *testing.T) {
	const zone = "a.b.example.test"
	p := &nativeDNSProvider{exchangeFunc: func(_ context.Context, request *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		reply := new(mdns.Msg).SetReply(request)
		q := request.Question[0]
		switch q.Qtype {
		case mdns.TypeMX:
			reply.Answer = []mdns.RR{testMX(q.Name, 10, "mx.provider.test.")}
		case mdns.TypeCAA:
			if q.Name == "example.test." {
				reply.Answer = []mdns.RR{&mdns.CAA{Hdr: testHeader(q.Name, q.Qtype), Tag: "issue", Value: "ca.test"}}
			}
		case mdns.TypeTLSA:
			// The external MX happens to match the local wildcard.
			certificate := "AAAA"
			if strings.HasPrefix(q.Name, "_443.") {
				certificate = "BBBB"
			}
			reply.Answer = []mdns.RR{&mdns.TLSA{Hdr: testHeader(q.Name, q.Qtype), Usage: 3, Certificate: certificate}}
		case mdns.TypeTXT:
			if strings.Contains(q.Name, "._domainkey.") {
				reply.Answer = []mdns.RR{testTXT(q.Name, "wildcard")}
			}
			if strings.HasPrefix(q.Name, "mxvault.") || strings.HasPrefix(q.Name, "default._bimi.") {
				reply.Answer = []mdns.RR{testTXT(q.Name, "unique")}
			}
		}
		return reply, nil, nil
	}}
	r, err := p.Inventory(t.Context(), zone, DNSOptions{Resolvers: []string{"resolver.test"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, owner := range []string{"example.test", "_25._tcp.mx.provider.test", "_443._tcp." + zone, "default._bimi." + zone, "mxvault._domainkey." + zone} {
		if !hasDNSRecordName(r.Inventory.Records, owner) {
			t.Errorf("missing %s in %+v", owner, r.Inventory.Records)
		}
	}
	if hasDNSRecordName(r.Inventory.Records, "s1._domainkey."+zone) {
		t.Fatal("DKIM wildcard retained")
	}
	for _, typ := range []string{"DS", "DNSKEY", "CDS", "CDNSKEY"} {
		if !slices.ContainsFunc(r.Messages, func(m DNSMessage) bool { return m.Name == zone && m.Type == typ }) {
			t.Errorf("missing %s", typ)
		}
	}
}

func TestMinimalInventoryOmitsExpandedQueries(t *testing.T) {
	const zone = "a.b.example.test"
	const mx = "mx.provider.test."
	p := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		q := req.Question[0]
		reply := new(mdns.Msg).SetReply(req)
		if q.Name == mx && (q.Qtype == mdns.TypeA || q.Qtype == mdns.TypeAAAA) {
			return reply, nil, nil
		}
		if q.Name != zone+"." {
			t.Errorf("unexpected minimal inventory lookup for %s %s", q.Name, dnsTypeName(q.Qtype))
		}
		switch q.Qtype {
		case mdns.TypeMX:
			reply.Answer = []mdns.RR{testMX(q.Name, 10, mx)}
		case mdns.TypeDS, mdns.TypeDNSKEY, mdns.TypeCDS, mdns.TypeCDNSKEY, mdns.TypeTLSA:
			t.Errorf("unexpected minimal inventory type %s", dnsTypeName(q.Qtype))
		}
		return reply, nil, nil
	}}
	defer p.Close()
	r, err := p.Inventory(t.Context(), zone, DNSOptions{Resolvers: []string{"resolver.test"}, InventoryProfile: InventoryProfileMinimal})
	if err != nil || !hasDNSRecordName(r.Inventory.Records, zone) || !slices.ContainsFunc(r.Messages, func(m DNSMessage) bool {
		return m.Type == "CAA" && m.Name == zone
	}) {
		t.Fatalf("expected apex MX and CAA lookup, got %+v, %v", r, err)
	}
}

func TestTraceIPv6AfterIPv4Failures(t *testing.T) {
	const zone = "example.test."
	const host = "ns." + zone
	const ipv6 = "2001:4860:4860::8888"
	p := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, peer resolverSpec) (*mdns.Msg, []byte, error) {
		reply := new(mdns.Msg).SetReply(req)
		switch peer.address {
		case rootServerAddresses[13]:
			reply.Ns = []mdns.RR{testNS(zone, host)}
			reply.Extra = []mdns.RR{&mdns.AAAA{Hdr: testHeader(host, mdns.TypeAAAA), AAAA: net.ParseIP(ipv6)}}
			for i := 1; i <= 20; i++ {
				reply.Extra = append(reply.Extra, testA(host, fmt.Sprintf("8.8.8.%d", i)))
			}
		case net.JoinHostPort(ipv6, "53"):
			reply.Authoritative = true
		default:
			return nil, nil, errors.New("no IPv4 route")
		}
		return reply, nil, nil
	}}
	defer p.Close()
	r, err := p.Trace(t.Context(), zone, DNSOptions{Resolvers: []string{"resolver.test"}})
	if err != nil || len(r.Trace) != 35 || r.Trace[34].Server != net.JoinHostPort(ipv6, "53") {
		t.Fatalf("trace %+v, error %v", r, err)
	}
}

func TestDelegationLameAndDualStackPrefixes(t *testing.T) {
	const zone = "example.test"
	const host = "ns." + zone
	parent := DNSMessage{Authority: []DNSRecord{{Name: zone, Type: "NS", Value: host}}}
	for _, value := range []string{"192.0.2.1", "192.0.2.2", "2001:db8:1::1", "2001:db8:1:2::2"} {
		typ := "A"
		if strings.Contains(value, ":") {
			typ = "AAAA"
		}
		parent.Additional = append(parent.Additional, DNSRecord{Name: host, Type: typ, Value: value})
	}
	h := EvaluateDelegationHealth(zone, parent, []DNSMessage{
		{Name: zone, Server: "one", Type: "NS", Rcode: "REFUSED"},
		{Name: zone, Server: "two", Type: "SOA", Rcode: "SERVFAIL"},
		{Name: zone, Server: "three", Type: "NS", Error: "timeout"},
	})
	var prefixes []string
	for _, f := range h.Findings {
		if f.ID == "delegation.single_prefix" {
			prefixes = append(prefixes, f.Evidence["detail"])
		}
	}
	if !slices.Equal(prefixes, []string{"192.0.2.0/24", "2001:db8:1::/48"}) || !slices.Equal(h.LameServers, []string{"one", "two"}) {
		t.Fatal(h)
	}
}

func TestInventoryTypeOrder(t *testing.T) {
	var records []DNSRecord
	for _, typ := range []string{"ZZ", "TLSA", "DNSKEY", "CDNSKEY", "CDS", "DS", "XX"} {
		records = append(records, DNSRecord{Name: "example.test", Type: typ, Value: "value"})
	}
	want := []string{"DS", "DNSKEY", "CDS", "CDNSKEY", "TLSA", "XX", "ZZ"}
	got := uniqueDNSRecords(records)
	if len(got) != len(want) {
		t.Fatal(got)
	}
	for i, r := range got {
		if r.Type != want[i] {
			t.Fatal(got)
		}
	}
}
