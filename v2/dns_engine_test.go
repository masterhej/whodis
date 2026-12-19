package whodis

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestNativeDNSQueryCapturesAllSectionsAndMetadata(t *testing.T) {
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, request *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Authoritative = true
		response.Answer = []mdns.RR{testA("example.test.", "192.0.2.10")}
		response.Ns = []mdns.RR{testNS("example.test.", "ns1.example.test.")}
		response.Extra = []mdns.RR{testA("ns1.example.test.", "192.0.2.53")}
		raw, err := response.Pack()
		return response, raw, err
	}}
	result, err := provider.Query(context.Background(), "example.test", DNSOptions{Types: []string{"A"}, Resolvers: []string{"tcp://192.0.2.53"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Messages) != 1 {
		t.Fatalf("messages = %#v", result.Messages)
	}
	message := result.Messages[0]
	if message.Transport != "tcp" || !message.Flags.Authoritative || message.Rcode != "NOERROR" {
		t.Fatalf("metadata = %#v", message)
	}
	if len(message.Answer) != 1 || len(message.Authority) != 1 || len(message.Additional) != 1 || len(message.Raw) == 0 {
		t.Fatalf("sections = %#v", message)
	}
}

func TestQueryGlobalpingCancellationPrecedence(t *testing.T) {
	for _, phase := range []string{"before HTTP", "during HTTP", "expired deadline"} {
		t.Run(phase, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			wantErr := context.Canceled
			if phase == "expired deadline" {
				expired, stop := context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer stop()
				ctx = expired
				wantErr = context.DeadlineExceeded
			}
			provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
				if phase == "before HTTP" {
					cancel()
				}
				return new(mdns.Msg).SetReply(req), nil, nil
			}}
			var calls int
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				cancel()
				return nil, req.Context().Err()
			})}
			_, err := provider.Query(ctx, "example.test", DNSOptions{
				Types: []string{"A"}, Resolvers: []string{"192.0.2.53"},
				Globalping: true, GlobalpingHTTPClient: client,
			})
			if !errors.Is(err, wantErr) {
				t.Fatalf("Query error = %v, want %v", err, wantErr)
			}
			wantCalls := 0
			if phase == "during HTTP" {
				wantCalls = 1
			}
			if calls != wantCalls {
				t.Fatalf("Globalping requests = %d, want %d", calls, wantCalls)
			}
		})
	}
}

func TestCompareCancellationWithSuccessfulAnswers(t *testing.T) {
	for _, phase := range []string{"during DNS", "during Globalping"} {
		t.Run(phase, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
				reply := new(mdns.Msg).SetReply(req)
				reply.Answer = []mdns.RR{testA(req.Question[0].Name, "192.0.2.1")}
				if phase == "during DNS" {
					cancel()
				}
				return reply, nil, nil
			}}
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if phase == "during DNS" {
					t.Error("started Globalping after cancellation")
				}
				cancel()
				return nil, req.Context().Err()
			})}
			result, err := provider.Compare(ctx, "example.test", DNSOptions{
				Types: []string{"A"}, Resolvers: []string{"r1.test", "r2.test"},
				Globalping: true, GlobalpingHTTPClient: client,
			})
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("Compare error = %v, want context.Canceled", err)
			}
			if result == nil || len(result.Messages) != 2 {
				t.Fatalf("Compare lost local messages on cancellation: %#v", result)
			}
		})
	}
}

func TestDNSCompareNormalizesTTLAndOrder(t *testing.T) {
	messages := []DNSMessage{
		{Resolver: "one", Rcode: "NOERROR", Answer: []DNSRecord{{Name: "example.test", Type: "A", TTL: 30, Value: "192.0.2.1"}}},
		{Resolver: "two", Rcode: "NOERROR", Answer: []DNSRecord{{Name: "example.test", Type: "A", TTL: 300, Value: "192.0.2.1"}}},
		{Resolver: "three", Rcode: "NOERROR", Answer: []DNSRecord{{Name: "example.test", Type: "A", TTL: 30, Value: "192.0.2.2"}}},
	}
	differences := compareDNSMessages(messages)
	if len(differences) != 1 || differences[0].Resolver != "three" {
		t.Fatalf("differences = %#v", differences)
	}
}

func TestResolverURIParsing(t *testing.T) {
	specs, err := parseResolverSpecs([]string{"udp://1.1.1.1", "tcp://[2606:4700:4700::1111]:5353", "tls://dns.example", "https://dns.example/dns-query", "h3://dns.example/dns-query", "doq://dns.example", "sdns://AQcAAAAAAAAAEzE5Mi4wLjIuMTo0NDM"})
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 7 || specs[0].address != "1.1.1.1:53" || specs[1].address != "[2606:4700:4700::1111]:5353" || specs[2].address != "dns.example:853" || specs[3].transport != "https" || specs[4].transport != "h3" || specs[5].address != "dns.example:853" || specs[6].transport != "dnscrypt" {
		t.Fatalf("resolver specs = %#v", specs)
	}
}

func TestAuthoritativeOnlyRejectsNonAuthoritativeSuccess(t *testing.T) {
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, request *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Answer = []mdns.RR{testA("example.test.", "192.0.2.10")}
		return response, nil, nil
	}}
	result, err := provider.Query(context.Background(), "example.test", DNSOptions{
		Types: []string{"A"}, Resolvers: []string{"192.0.2.53"}, AuthoritativeOnly: true,
	})
	if err == nil || result == nil || len(result.Messages) != 0 {
		t.Fatalf("result = %#v, error = %v; want unavailable after filtering", result, err)
	}
}

func TestConsensusQueryRecordsNormalizedDifferences(t *testing.T) {
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, request *mdns.Msg, resolver resolverSpec) (*mdns.Msg, []byte, error) {
		response := new(mdns.Msg)
		response.SetReply(request)
		address := "192.0.2.1"
		if strings.Contains(resolver.original, "second") {
			address = "192.0.2.2"
		}
		response.Answer = []mdns.RR{testA("example.test.", address)}
		return response, nil, nil
	}}
	result, err := provider.Query(context.Background(), "example.test", DNSOptions{
		Types: []string{"A"}, Resolvers: []string{"first.test", "second.test"}, Strategy: ResolverConsensus,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Messages) != 2 || len(result.Differences) != 1 {
		t.Fatalf("consensus result = %#v", result)
	}
	if result.Differences[0].Name != "example.test" || result.Differences[0].Type != "A" || result.Differences[0].Class != "IN" {
		t.Fatalf("difference query identity = %#v", result.Differences[0])
	}
}

func TestCompareDNSMessagesKeepsRecordTypesIndependent(t *testing.T) {
	messages := []DNSMessage{
		{Name: "example.test", Type: "A", Class: "IN", Resolver: "first", Rcode: "NOERROR", Answer: []DNSRecord{{Name: "example.test", Type: "A", Value: "192.0.2.1"}}},
		{Name: "example.test", Type: "A", Class: "IN", Resolver: "second", Rcode: "NOERROR", Answer: []DNSRecord{{Name: "example.test", Type: "A", Value: "192.0.2.1"}}},
		{Name: "example.test", Type: "AAAA", Class: "IN", Resolver: "first", Rcode: "NOERROR", Answer: []DNSRecord{{Name: "example.test", Type: "AAAA", Value: "2001:db8::1"}}},
		{Name: "example.test", Type: "AAAA", Class: "IN", Resolver: "second", Rcode: "NOERROR", Answer: []DNSRecord{{Name: "example.test", Type: "AAAA", Value: "2001:db8::1"}}},
	}
	if differences := compareDNSMessages(messages); len(differences) != 0 {
		t.Fatalf("equal per-type answers reported cross-type differences: %#v", differences)
	}
}

func TestValidateDNSOptionsRejectsMalformedEDNS(t *testing.T) {
	for _, options := range []DNSOptions{
		{EDNS: EDNSOptions{BufferSize: 511}},
		{EDNS: EDNSOptions{ECS: "not-a-prefix"}},
		{EDNS: EDNSOptions{Cookie: "abcd"}},
		{GlobalpingLimit: 11},
		{Transfer: TransferOptions{TSIGName: "key.example"}},
	} {
		if err := ValidateDNSOptions(options); err == nil {
			t.Fatalf("ValidateDNSOptions(%#v) succeeded", options)
		}
	}
}

func TestDNSInventoryReportsTotalResolverFailure(t *testing.T) {
	provider := &nativeDNSProvider{exchangeFunc: func(context.Context, *mdns.Msg, resolverSpec) (*mdns.Msg, []byte, error) {
		return nil, nil, errors.New("resolver offline")
	}}
	result, err := provider.Inventory(context.Background(), "example.test", DNSOptions{Resolvers: []string{"192.0.2.53"}})
	if err == nil || result == nil || !strings.Contains(err.Error(), "DNS inventory queries failed") {
		t.Fatalf("result = %#v, error = %v", result, err)
	}
}

func TestDNSInventoryPreservesPartialDataAndReportsIncomplete(t *testing.T) {
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, request *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		question := request.Question[0]
		if question.Name != "example.test." || question.Qtype != mdns.TypeNS {
			return nil, nil, errors.New("resolver timeout")
		}
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Answer = []mdns.RR{testNS("example.test.", "ns1.example.test.")}
		return response, nil, nil
	}}
	result, err := provider.Inventory(context.Background(), "example.test", DNSOptions{Resolvers: []string{"192.0.2.53"}})
	if err == nil || result == nil || result.Inventory == nil || len(result.Inventory.Records) == 0 {
		t.Fatalf("partial result = %#v, error = %v", result, err)
	}
}

func TestDNSInventoryRetainsCNAMEChainPolicyAnswersOutsideZone(t *testing.T) {
	dmarcTXT := testTXT("tenant-1.dmarc.provider.example.", "v=DMAR", "C1; p=reject")
	mtaSTS := testTXT("tenant-1.mta-sts.provider.example.", "v=STSv1; id=hosted")
	dkimTXT := testTXT("selector1.dkim.provider.example.", "v=DKIM1; k=rsa; p=abc")
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, request *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		response := new(mdns.Msg)
		response.SetReply(request)
		question := request.Question[0]
		switch question.Name {
		case "_dmarc.example.test.":
			response.Answer = []mdns.RR{
				testCNAME("_dmarc.example.test.", "example-test._dmarc.hosted.example."),
				testCNAME("example-test._dmarc.hosted.example.", "tenant-1.dmarc.provider.example."),
				dmarcTXT,
				testTXT("unrelated.provider.example.", "v=DMARC1; p=none"),
			}
		case "_mta-sts.example.test.":
			response.Answer = []mdns.RR{
				testCNAME("_mta-sts.example.test.", "tenant-1.mta-sts.provider.example."),
				mtaSTS,
			}
		case "selector1._domainkey.example.test.":
			response.Answer = []mdns.RR{
				testCNAME("selector1._domainkey.example.test.", "selector1.dkim.provider.example."),
				dkimTXT,
			}
		}
		return response, nil, nil
	}}
	result, err := provider.Inventory(context.Background(), "example.test", DNSOptions{Resolvers: []string{"192.0.2.53"}})
	if err != nil {
		t.Fatal(err)
	}
	if result == nil || result.Inventory == nil {
		t.Fatalf("inventory result = %#v", result)
	}
	for _, test := range []struct {
		name, recordType, value string
	}{
		{"_dmarc.example.test", "CNAME", "example-test._dmarc.hosted.example."},
		{"example-test._dmarc.hosted.example", "CNAME", "tenant-1.dmarc.provider.example."},
		{"tenant-1.dmarc.provider.example", "TXT", dnsRData(dmarcTXT)},
		{"tenant-1.mta-sts.provider.example", "TXT", dnsRData(mtaSTS)},
		{"selector1.dkim.provider.example", "TXT", dnsRData(dkimTXT)},
	} {
		if !hasDNSRecord(result.Inventory.Records, test.name, test.recordType, test.value) {
			t.Errorf("missing chained %s record %s: %#v", test.recordType, test.name, result.Inventory.Records)
		}
	}
	if hasDNSRecordName(result.Inventory.Records, "unrelated.provider.example") {
		t.Fatalf("unrelated out-of-zone answer was retained: %#v", result.Inventory.Records)
	}
}

func TestMultiTypeQueryAndComparePreserveDeterministicOrder(t *testing.T) {
	var txtOnce sync.Once
	txtStarted := make(chan struct{})
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		q := req.Question[0]
		if q.Qtype == mdns.TypeTXT {
			txtOnce.Do(func() { close(txtStarted) })
		}
		if q.Qtype == mdns.TypeA {
			select {
			case <-txtStarted:
			case <-time.After(2 * time.Second):
				return nil, nil, errors.New("types did not execute concurrently")
			}
		}
		reply := new(mdns.Msg).SetReply(req)
		switch q.Qtype {
		case mdns.TypeA:
			reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.1")}
		case mdns.TypeAAAA:
			reply.Answer = []mdns.RR{&mdns.AAAA{Hdr: testHeader(q.Name, mdns.TypeAAAA), AAAA: net.ParseIP("2001:db8::1")}}
		case mdns.TypeTXT:
			reply.Answer = []mdns.RR{testTXT(q.Name, "ok")}
		}
		return reply, nil, nil
	}}

	res, err := provider.Query(t.Context(), "example.test", DNSOptions{
		Types:     []string{"A", "AAAA", "TXT"},
		Resolvers: []string{"192.0.2.53"},
	})
	if err != nil {
		t.Fatal(err)
	}
	wantQueryTypes := []string{"A", "AAAA", "TXT"}
	wantQueryValues := []string{"192.0.2.1", "2001:db8::1", dnsRData(testTXT("example.test.", "ok"))}
	if len(res.Messages) != len(wantQueryTypes) {
		t.Fatalf("query messages = %#v", res.Messages)
	}
	for i := range wantQueryTypes {
		msg := res.Messages[i]
		if msg.Type != wantQueryTypes[i] || msg.Error != "" || msg.Rcode != "NOERROR" || len(msg.Answer) != 1 || msg.Answer[0].Type != wantQueryTypes[i] || msg.Answer[0].Value != wantQueryValues[i] {
			t.Fatalf("query message[%d] = %#v, want succeeded %s=%s", i, msg, wantQueryTypes[i], wantQueryValues[i])
		}
	}

	txtOnce = sync.Once{}
	txtStarted = make(chan struct{})
	cmpRes, err := provider.Compare(t.Context(), "example.test", DNSOptions{
		Types:     []string{"A", "AAAA", "TXT"},
		Resolvers: []string{"r1.test", "r2.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	wantTypes := []string{"A", "A", "AAAA", "AAAA", "TXT", "TXT"}
	wantResolvers := []string{"r1.test", "r2.test", "r1.test", "r2.test", "r1.test", "r2.test"}
	wantValues := []string{
		"192.0.2.1", "192.0.2.1",
		"2001:db8::1", "2001:db8::1",
		wantQueryValues[2], wantQueryValues[2],
	}
	if len(cmpRes.Messages) != len(wantTypes) {
		t.Fatalf("compare messages = %#v", cmpRes.Messages)
	}
	for i := range wantTypes {
		msg := cmpRes.Messages[i]
		if msg.Type != wantTypes[i] || msg.Resolver != wantResolvers[i] || msg.Error != "" || msg.Rcode != "NOERROR" || len(msg.Answer) != 1 || msg.Answer[0].Type != wantTypes[i] || msg.Answer[0].Value != wantValues[i] {
			t.Fatalf("compare message[%d] = %#v, want succeeded (%s, %s, %s)", i, msg, wantTypes[i], wantResolvers[i], wantValues[i])
		}
	}
}

func TestInventoryPerResolverWildcardSuppressionAndFollowUpDedup(t *testing.T) {
	var mu sync.Mutex
	mailACounts := make(map[string]int)
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, r resolverSpec) (*mdns.Msg, []byte, error) {
		reply := new(mdns.Msg).SetReply(req)
		q := req.Question[0]
		name := strings.ToLower(q.Name)
		switch {
		case strings.HasPrefix(name, "whodis-") && q.Qtype == mdns.TypeA:
			if r.original == "r1.test" {
				reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.77")}
			}
		case name == "api.example.test." && q.Qtype == mdns.TypeA:
			reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.77")}
		case name == "example.test." && q.Qtype == mdns.TypeMX:
			reply.Answer = []mdns.RR{testMX(q.Name, 10, "mail.example.test.")}
		case name == "mail.example.test." && q.Qtype == mdns.TypeA:
			mu.Lock()
			mailACounts[r.original]++
			mu.Unlock()
			reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.25")}
		case name == "www.example.test." && q.Qtype == mdns.TypeA:
			reply.Answer = []mdns.RR{testCNAME(q.Name, "origin.example.test.")}
		case name == "origin.example.test." && q.Qtype == mdns.TypeA:
			reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.31")}
		}
		return reply, nil, nil
	}}

	res, err := provider.Inventory(t.Context(), "example.test", DNSOptions{
		Resolvers: []string{"r1.test", "r2.test"},
		Strategy:  ResolverAll,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDNSRecord(res.Inventory.Records, "api.example.test", "A", "192.0.2.77") {
		t.Fatalf("resolver r2 answer was wrongly suppressed by r1 wildcard: %#v", res.Inventory.Records)
	}
	if !hasDNSRecord(res.Inventory.Records, "origin.example.test", "A", "192.0.2.31") {
		t.Fatalf("follow-up target origin.example.test missing: %#v", res.Inventory.Records)
	}
	for _, resolver := range []string{"r1.test", "r2.test"} {
		if mailACounts[resolver] != 1 {
			t.Fatalf("mail.example.test A queries on %s = %d, want 1 (follow-up deduplicated)", resolver, mailACounts[resolver])
		}
	}
}

func TestInventoryWildcardProbesCoverAllResolversUnderFastestAndRandom(t *testing.T) {
	for _, strategy := range []ResolverStrategy{ResolverFastest, ResolverRandom} {
		t.Run(string(strategy), func(t *testing.T) {
			var mu sync.Mutex
			wildcardProbes := make(map[string]int)
			provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, r resolverSpec) (*mdns.Msg, []byte, error) {
				reply := new(mdns.Msg).SetReply(req)
				q := req.Question[0]
				name := strings.ToLower(q.Name)
				switch {
				case strings.HasPrefix(name, "whodis-"):
					mu.Lock()
					wildcardProbes[r.original]++
					mu.Unlock()
					if r.original == "r2.test" && q.Qtype == mdns.TypeA {
						reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.77")}
					}
				case name == "api.example.test." && q.Qtype == mdns.TypeA:
					if r.original == "r1.test" {
						reply.Rcode = mdns.RcodeServerFailure
					} else {
						reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.77")}
					}
				case name == "example.test." && q.Qtype == mdns.TypeA:
					reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.10")}
				}
				return reply, nil, nil
			}}

			res, err := provider.Inventory(t.Context(), "example.test", DNSOptions{
				Resolvers: []string{"r1.test", "r2.test"},
				Strategy:  strategy,
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, resolver := range []string{"r1.test", "r2.test"} {
				if wildcardProbes[resolver] == 0 {
					t.Fatalf("resolver %s received 0 wildcard probes under strategy %s", resolver, strategy)
				}
			}
			if hasDNSRecordName(res.Inventory.Records, "api.example.test") {
				t.Fatalf("r2 wildcard answer for api.example.test was not suppressed under %s: %#v", strategy, res.Inventory.Records)
			}
			if !hasDNSRecord(res.Inventory.Records, "example.test", "A", "192.0.2.10") {
				t.Fatalf("apex A record missing under %s: %#v", strategy, res.Inventory.Records)
			}
			if !containsDNSWarning(res.Warnings, "wildcard DNS answers") {
				t.Fatalf("wildcard warning missing under %s: %#v", strategy, res.Warnings)
			}
		})
	}
}

func TestInventoryFollowUpSuppressesPerResolverWildcardsUnderResolverAll(t *testing.T) {
	var mu sync.Mutex
	mailACounts := make(map[string]int)
	customTargets := map[string]string{
		"custom-mx.example.test.":    "192.0.2.88",
		"custom-ns.example.test.":    "192.0.2.89",
		"custom-srv.example.test.":   "192.0.2.90",
		"custom-cname.example.test.": "192.0.2.91",
	}
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, r resolverSpec) (*mdns.Msg, []byte, error) {
		reply := new(mdns.Msg).SetReply(req)
		q := req.Question[0]
		name := strings.ToLower(q.Name)
		if ip, ok := customTargets[name]; ok && q.Qtype == mdns.TypeA {
			if r.original == "r1.test" {
				ip = "192.0.2.77"
			}
			reply.Answer = []mdns.RR{testA(q.Name, ip)}
			return reply, nil, nil
		}
		switch {
		case strings.HasPrefix(name, "whodis-") && q.Qtype == mdns.TypeA:
			if r.original == "r1.test" {
				reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.77")}
			}
		case name == "example.test." && q.Qtype == mdns.TypeMX && r.original == "r2.test":
			reply.Answer = []mdns.RR{
				testMX(q.Name, 10, "mail.example.test."),
				testMX(q.Name, 20, "custom-mx.example.test."),
			}
		case name == "example.test." && q.Qtype == mdns.TypeNS && r.original == "r2.test":
			reply.Answer = []mdns.RR{testNS(q.Name, "custom-ns.example.test.")}
		case name == "_sip._tcp.example.test." && q.Qtype == mdns.TypeSRV && r.original == "r2.test":
			reply.Answer = []mdns.RR{&mdns.SRV{
				Hdr:      testHeader(q.Name, mdns.TypeSRV),
				Priority: 10,
				Weight:   5,
				Port:     5060,
				Target:   "custom-srv.example.test.",
			}}
		case name == "www.example.test." && q.Qtype == mdns.TypeA:
			if r.original == "r2.test" {
				reply.Answer = []mdns.RR{testCNAME(q.Name, "custom-cname.example.test.")}
			} else {
				reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.77")}
			}
		case name == "mail.example.test." && q.Qtype == mdns.TypeA:
			mu.Lock()
			mailACounts[r.original]++
			mu.Unlock()
			if r.original == "r1.test" {
				reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.77")}
			} else {
				reply.Rcode = mdns.RcodeNameError
			}
		}
		return reply, nil, nil
	}}

	res, err := provider.Inventory(t.Context(), "example.test", DNSOptions{
		Resolvers: []string{"r1.test", "r2.test"},
		Strategy:  ResolverAll,
	})
	if err != nil {
		t.Fatal(err)
	}
	if hasDNSRecord(res.Inventory.Records, "mail.example.test", "A", "192.0.2.77") {
		t.Fatalf("r1 wildcard-suppressed mail.example.test A reappeared via r2 MX follow-up: %#v", res.Inventory.Records)
	}
	for _, resolver := range []string{"r1.test", "r2.test"} {
		if mailACounts[resolver] != 1 {
			t.Fatalf("mail.example.test A queries on %s = %d, want 1 (deduplicated even when wildcard-suppressed)", resolver, mailACounts[resolver])
		}
	}
	for fqdn, want := range customTargets {
		name := strings.TrimSuffix(fqdn, ".")
		if hasDNSRecord(res.Inventory.Records, name, "A", "192.0.2.77") {
			t.Fatalf("r1 wildcard address leaked into follow-up for %s: %#v", name, res.Inventory.Records)
		}
		if !hasDNSRecord(res.Inventory.Records, name, "A", want) {
			t.Fatalf("missing legitimate r2 follow-up %s A %s: %#v", name, want, res.Inventory.Records)
		}
	}
}

func TestInventoryFollowUpTargetsAdvertisingResolverUnderFastest(t *testing.T) {
	var r1MailCalls atomic.Int64
	var r2MailCalls atomic.Int64
	r2PatternFailed := make(chan struct{})
	var r2FailedOnce sync.Once
	provider := &nativeDNSProvider{exchangeFunc: func(reqCtx context.Context, req *mdns.Msg, r resolverSpec) (*mdns.Msg, []byte, error) {
		reply := new(mdns.Msg).SetReply(req)
		q := req.Question[0]
		name := strings.ToLower(q.Name)
		switch {
		case strings.HasPrefix(name, "whodis-") && q.Qtype == mdns.TypeA:
			if r.original == "r1.test" {
				reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.77")}
			}
		case name == "example.test." && q.Qtype == mdns.TypeMX:
			if r.original == "r1.test" {
				reply.Rcode = mdns.RcodeServerFailure
			} else {
				reply.Answer = []mdns.RR{testMX(q.Name, 10, "mail.example.test.")}
			}
		case name == "mail.example.test." && q.Qtype == mdns.TypeA:
			if r.original == "r2.test" {
				if r2MailCalls.Add(1) == 1 {
					r2FailedOnce.Do(func() { close(r2PatternFailed) })
					reply.Rcode = mdns.RcodeServerFailure
					return reply, nil, nil
				}
				reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.25")}
				return reply, nil, nil
			}
			select {
			case <-r2PatternFailed:
			case <-reqCtx.Done():
				return nil, nil, reqCtx.Err()
			}
			r1MailCalls.Add(1)
			reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.77")}
		}
		return reply, nil, nil
	}}

	res, err := provider.Inventory(t.Context(), "example.test", DNSOptions{
		Resolvers: []string{"r1.test", "r2.test"},
		Strategy:  ResolverFastest,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := r1MailCalls.Load(); got != 1 {
		t.Fatalf("r1 mail.example.test A queries = %d, want 1 (must not be re-queried on follow-up)", got)
	}
	if got := r2MailCalls.Load(); got != 2 {
		t.Fatalf("r2 mail.example.test A queries = %d, want 2 (1 failed pattern + 1 targeted follow-up)", got)
	}
	if hasDNSRecord(res.Inventory.Records, "mail.example.test", "A", "192.0.2.77") {
		t.Fatalf("r1 wildcard address reappeared for mail.example.test: %#v", res.Inventory.Records)
	}
	if !hasDNSRecord(res.Inventory.Records, "mail.example.test", "A", "192.0.2.25") {
		t.Fatalf("r2 real mail.example.test A record missing: %#v", res.Inventory.Records)
	}
}

func TestDNSOptionsOmitRawAndMinimalInventoryProfile(t *testing.T) {
	if err := ValidateDNSOptions(DNSOptions{InventoryProfile: "invalid"}); err == nil {
		t.Fatal("expected invalid inventory profile error")
	}
	if err := ValidateDNSOptions(DNSOptions{InventoryProfile: InventoryProfileMinimal}); err != nil {
		t.Fatalf("minimal inventory profile rejected: %v", err)
	}

	var mu sync.Mutex
	var queried []string
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		q := req.Question[0]
		mu.Lock()
		queried = append(queried, strings.ToLower(q.Name))
		mu.Unlock()
		reply := new(mdns.Msg).SetReply(req)
		if q.Qtype == mdns.TypeA {
			reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.10")}
		}
		raw, err := reply.Pack()
		return reply, raw, err
	}}

	withRaw, err := provider.Query(t.Context(), "example.test", DNSOptions{Types: []string{"A"}, Resolvers: []string{"192.0.2.53"}})
	if err != nil || len(withRaw.Messages) != 1 || len(withRaw.Messages[0].Raw) == 0 {
		t.Fatalf("default OmitRaw=false should preserve Raw: %#v, %v", withRaw, err)
	}
	withoutRaw, err := provider.Query(t.Context(), "example.test", DNSOptions{Types: []string{"A"}, Resolvers: []string{"192.0.2.53"}, OmitRaw: true})
	if err != nil || len(withoutRaw.Messages) != 1 || len(withoutRaw.Messages[0].Raw) != 0 {
		t.Fatalf("OmitRaw=true should omit Raw: %#v, %v", withoutRaw, err)
	}

	mu.Lock()
	queried = nil
	mu.Unlock()
	inv, err := provider.Inventory(t.Context(), "example.test", DNSOptions{
		Resolvers:        []string{"192.0.2.53"},
		InventoryProfile: InventoryProfileMinimal,
		OmitRaw:          true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, msg := range inv.Messages {
		if len(msg.Raw) != 0 {
			t.Fatalf("OmitRaw=true left Raw populated in inventory message: %#v", msg)
		}
	}
	for _, name := range queried {
		if name != "example.test." {
			t.Fatalf("minimal inventory queried unexpected subdomain %q", name)
		}
	}
}

func TestMinimalInventorySuppressesWildcardMXFollowUp(t *testing.T) {
	const target = "custom-mx.example.test."
	var probes, followUps atomic.Int32
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, resolver resolverSpec) (*mdns.Msg, []byte, error) {
		reply := new(mdns.Msg).SetReply(req)
		q := req.Question[0]
		switch {
		case q.Name == "example.test." && q.Qtype == mdns.TypeMX:
			reply.Answer = []mdns.RR{testMX(q.Name, 10, target)}
		case strings.HasPrefix(q.Name, "whodis-") && q.Qtype == mdns.TypeA:
			probes.Add(1)
			if resolver.original == "r1.test" {
				reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.77")}
			}
		case q.Name == target && q.Qtype == mdns.TypeA:
			followUps.Add(1)
			ip := "192.0.2.77"
			if resolver.original == "r2.test" {
				ip = "192.0.2.25"
			}
			reply.Answer = []mdns.RR{testA(q.Name, ip)}
		}
		return reply, nil, nil
	}}
	result, err := provider.Inventory(t.Context(), "example.test", DNSOptions{
		Resolvers: []string{"r1.test", "r2.test"}, Strategy: ResolverAll,
		InventoryProfile: InventoryProfileMinimal,
	})
	if err != nil {
		t.Fatal(err)
	}
	if probes.Load() != 2 || followUps.Load() != 2 {
		t.Fatalf("A probes = %d, follow-ups = %d, want one of each per resolver", probes.Load(), followUps.Load())
	}
	records := result.Inventory.Records
	if hasDNSRecord(records, "custom-mx.example.test", "A", "192.0.2.77") ||
		!hasDNSRecord(records, "custom-mx.example.test", "A", "192.0.2.25") ||
		!hasDNSRecord(records, "example.test", "MX", "10 "+target) {
		t.Fatalf("unexpected MX discovery records: %#v", records)
	}
	if !containsDNSWarning(result.Inventory.Warnings, "matching guessed records were omitted") {
		t.Fatalf("missing wildcard warning: %v", result.Inventory.Warnings)
	}
}

func TestUDPTruncationFallbackRecordsTCPTransport(t *testing.T) {
	var tcpListener net.Listener
	var udpConn net.PacketConn
	var err error
	for attempt := 0; attempt < 8; attempt++ {
		tcpListener, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		udpConn, err = net.ListenPacket("udp", tcpListener.Addr().String())
		if err == nil {
			break
		}
		_ = tcpListener.Close()
	}
	if err != nil {
		t.Fatalf("failed to bind matched UDP+TCP loopback port: %v", err)
	}
	defer tcpListener.Close()
	defer udpConn.Close()

	go func() {
		buf := make([]byte, 4096)
		n, addr, readErr := udpConn.ReadFrom(buf)
		if readErr != nil {
			return
		}
		req := new(mdns.Msg)
		if req.Unpack(buf[:n]) != nil {
			return
		}
		reply := new(mdns.Msg).SetReply(req)
		reply.Truncated = true
		if packed, packErr := reply.Pack(); packErr == nil {
			_, _ = udpConn.WriteTo(packed, addr)
		}
	}()

	go func() {
		conn, acceptErr := tcpListener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		dnsConn := &mdns.Conn{Conn: conn}
		req, readErr := dnsConn.ReadMsg()
		if readErr != nil {
			return
		}
		reply := new(mdns.Msg).SetReply(req)
		reply.Answer = []mdns.RR{testA(req.Question[0].Name, "192.0.2.44")}
		_ = dnsConn.WriteMsg(reply)
	}()

	provider := newNativeDNSProvider(NetworkPolicy{}).(*nativeDNSProvider)
	defer provider.Close()
	res, err := provider.Query(t.Context(), "example.test", DNSOptions{
		Types:     []string{"A"},
		Resolvers: []string{"udp://" + tcpListener.Addr().String()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Messages) != 1 || res.Messages[0].Transport != "tcp" || len(res.Messages[0].Answer) != 1 || res.Messages[0].Answer[0].Value != "192.0.2.44" {
		t.Fatalf("UDP truncation fallback message = %#v", res.Messages)
	}
}

func serveTestPooledStreamDNS(listener net.Listener, accepted *atomic.Int64, conn1Closed chan struct{}, conn2Closed chan error) {
	for {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		num := accepted.Add(1)
		go handleTestPooledStreamConn(conn, num, conn1Closed, conn2Closed)
	}
}

func handleTestPooledStreamConn(conn net.Conn, num int64, conn1Closed chan struct{}, conn2Closed chan error) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	dnsConn := &mdns.Conn{Conn: conn}
	served := 0
	for {
		req, readErr := dnsConn.ReadMsg()
		if readErr != nil {
			if num == 2 {
				conn2Closed <- readErr
			}
			return
		}
		reply := new(mdns.Msg).SetReply(req)
		reply.Answer = []mdns.RR{testA(req.Question[0].Name, "192.0.2.55")}
		if writeErr := dnsConn.WriteMsg(reply); writeErr != nil {
			return
		}
		served++
		if num == 1 && served == 2 {
			_ = conn.Close()
			close(conn1Closed)
			return
		}
	}
}

func TestTCPAndDoTConnectionPoolingReuseRetryAndClose(t *testing.T) {
	certServer := httptest.NewTLSServer(nil)
	cert := certServer.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	certServer.Close()

	for _, scheme := range []string{"tcp", "tls"} {
		t.Run(scheme, func(t *testing.T) {
			var listener net.Listener
			var err error
			if scheme == "tls" {
				listener, err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
			} else {
				listener, err = net.Listen("tcp", "127.0.0.1:0")
			}
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()

			var accepted atomic.Int64
			conn1Closed := make(chan struct{})
			conn2Closed := make(chan error, 1)
			go serveTestPooledStreamDNS(listener, &accepted, conn1Closed, conn2Closed)

			provider := newNativeDNSProvider(NetworkPolicy{}).(*nativeDNSProvider)
			if scheme == "tls" {
				provider.tlsConfigFunc = func(string) *tls.Config {
					return &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
				}
			}

			opts := DNSOptions{Types: []string{"A"}, Resolvers: []string{scheme + "://" + listener.Addr().String()}}
			for i := 0; i < 2; i++ {
				res, qErr := provider.Query(t.Context(), "example.test", opts)
				if qErr != nil || len(res.Messages) != 1 || res.Messages[0].Transport != scheme {
					t.Fatalf("query %d = (%#v, %v)", i, res, qErr)
				}
			}
			if got := accepted.Load(); got != 1 {
				t.Fatalf("accepted connections after 2 queries = %d, want 1", got)
			}

			select {
			case <-conn1Closed:
			case <-time.After(2 * time.Second):
				t.Fatal("first connection did not close")
			}

			res, qErr := provider.Query(t.Context(), "example.test", opts)
			if qErr != nil || len(res.Messages) != 1 || len(res.Messages[0].Answer) != 1 {
				t.Fatalf("retry after stale EOF failed: (%#v, %v)", res, qErr)
			}
			if got := accepted.Load(); got != 2 {
				t.Fatalf("accepted connections after stale retry = %d, want 2", got)
			}

			if err := provider.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case readErr := <-conn2Closed:
				if readErr != io.EOF && !errors.Is(readErr, net.ErrClosed) {
					t.Fatalf("pooled connection close saw %v, want EOF", readErr)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Close() did not close pooled idle connection")
			}
		})
	}
}

func TestPTRAndNameserverAddressCache(t *testing.T) {
	var ptrCount atomic.Int64
	var nsCount atomic.Int64
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		reply := new(mdns.Msg).SetReply(req)
		q := req.Question[0]
		switch {
		case q.Qtype == mdns.TypePTR:
			ptrCount.Add(1)
			reply.Answer = []mdns.RR{&mdns.PTR{Hdr: testHeader(q.Name, mdns.TypePTR), Ptr: "host.example.test."}}
		case q.Name == "ns1.example.test." && q.Qtype == mdns.TypeA:
			nsCount.Add(1)
			reply.Answer = []mdns.RR{testA(q.Name, "8.8.8.8")}
		case q.Name == "ns1.example.test." && q.Qtype == mdns.TypeAAAA:
			nsCount.Add(1)
			reply.Answer = []mdns.RR{&mdns.AAAA{Hdr: testHeader(q.Name, mdns.TypeAAAA), AAAA: net.ParseIP("2606:4700:4700::1111")}}
		}
		raw, err := reply.Pack()
		return reply, raw, err
	}}
	defer provider.Close()

	for i := 0; i < 2; i++ {
		res, err := provider.Query(t.Context(), "10.2.0.192.in-addr.arpa", DNSOptions{
			Types:     []string{"PTR"},
			Resolvers: []string{"192.0.2.53"},
		})
		if err != nil || len(res.Messages) != 1 || len(res.Messages[0].Answer) != 1 {
			t.Fatalf("PTR query %d = (%#v, %v)", i, res, err)
		}
	}
	if got := ptrCount.Load(); got != 1 {
		t.Fatalf("PTR exchanges = %d, want 1 (cached)", got)
	}

	opts := DNSOptions{Resolvers: []string{"192.0.2.53"}}
	for i := 0; i < 2; i++ {
		specs, err := provider.resolveNameserverAddresses(t.Context(), []string{"ns1.example.test"}, opts)
		if err != nil || len(specs) != 2 {
			t.Fatalf("resolveNameserverAddresses %d = (%#v, %v)", i, specs, err)
		}
	}
	if got := nsCount.Load(); got != 2 {
		t.Fatalf("nameserver A/AAAA exchanges = %d, want 2 (cached on repeat)", got)
	}
}

func TestPTRCacheBypassesDNSSECAndRespectsUsableTTL(t *testing.T) {
	var dnssecCount atomic.Int64
	var nxCount atomic.Int64
	var zeroTTLCount atomic.Int64
	var failCount atomic.Int64

	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		reply := new(mdns.Msg).SetReply(req)
		q := req.Question[0]
		switch q.Name {
		case "10.2.0.192.in-addr.arpa.":
			dnssecCount.Add(1)
			reply.Answer = []mdns.RR{&mdns.PTR{Hdr: testHeader(q.Name, mdns.TypePTR), Ptr: "host.example.test."}}
		case "11.2.0.192.in-addr.arpa.":
			nxCount.Add(1)
			reply.Rcode = mdns.RcodeNameError
			reply.Ns = []mdns.RR{&mdns.SOA{
				Hdr:    mdns.RR_Header{Name: "2.0.192.in-addr.arpa.", Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: 120},
				Ns:     "ns1.example.test.",
				Mbox:   "hostmaster.example.test.",
				Minttl: 60,
			}}
		case "12.2.0.192.in-addr.arpa.":
			zeroTTLCount.Add(1)
			hdr := testHeader(q.Name, mdns.TypePTR)
			hdr.Ttl = 0
			reply.Answer = []mdns.RR{&mdns.PTR{Hdr: hdr, Ptr: "zero.example.test."}}
		case "13.2.0.192.in-addr.arpa.":
			failCount.Add(1)
			reply.Rcode = mdns.RcodeServerFailure
		}
		raw, err := reply.Pack()
		return reply, raw, err
	}}
	defer provider.Close()

	// DNSSEC-enabled PTR requests must bypass dnsLookupCache even if an insecure
	// entry for the same name was previously cached.
	if _, err := provider.Query(t.Context(), "10.2.0.192.in-addr.arpa", DNSOptions{
		Types:     []string{"PTR"},
		Resolvers: []string{"192.0.2.53"},
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := provider.Query(t.Context(), "10.2.0.192.in-addr.arpa", DNSOptions{
			Types:     []string{"PTR"},
			Resolvers: []string{"192.0.2.53"},
			EDNS:      EDNSOptions{DNSSEC: true},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if got := dnssecCount.Load(); got != 3 {
		t.Fatalf("DNSSEC PTR exchanges = %d, want 3 (1 cached insecure + 2 uncached DNSSEC)", got)
	}

	// Usable NXDOMAIN with SOA TTL > 0 is cached.
	for i := 0; i < 2; i++ {
		res, err := provider.Query(t.Context(), "11.2.0.192.in-addr.arpa", DNSOptions{
			Types:     []string{"PTR"},
			Resolvers: []string{"192.0.2.53"},
		})
		if err != nil || len(res.Messages) != 1 || res.Messages[0].Rcode != "NXDOMAIN" {
			t.Fatalf("NXDOMAIN PTR query %d = (%#v, %v)", i, res, err)
		}
	}
	if got := nxCount.Load(); got != 1 {
		t.Fatalf("NXDOMAIN PTR exchanges = %d, want 1 (cached via SOA TTL)", got)
	}

	// Zero-TTL NOERROR answers must not be cached.
	for i := 0; i < 2; i++ {
		if _, err := provider.Query(t.Context(), "12.2.0.192.in-addr.arpa", DNSOptions{
			Types:     []string{"PTR"},
			Resolvers: []string{"192.0.2.53"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if got := zeroTTLCount.Load(); got != 2 {
		t.Fatalf("TTL=0 PTR exchanges = %d, want 2 (not cached)", got)
	}

	// Unusable SERVFAIL answers must not be cached.
	for i := 0; i < 2; i++ {
		_, _ = provider.Query(t.Context(), "13.2.0.192.in-addr.arpa", DNSOptions{
			Types:     []string{"PTR"},
			Resolvers: []string{"192.0.2.53"},
		})
	}
	if got := failCount.Load(); got != 2 {
		t.Fatalf("SERVFAIL PTR exchanges = %d, want 2 (not cached)", got)
	}
}

func TestPTRCacheCNAMEOnlyNODATASOATTL(t *testing.T) {
	cnameOnlyZeroSOA := DNSMessage{
		Name:   "20.2.0.192.in-addr.arpa",
		Type:   "PTR",
		Class:  "IN",
		Rcode:  "NOERROR",
		Answer: []DNSRecord{{Name: "20.2.0.192.in-addr.arpa", Type: "CNAME", TTL: 300, Value: "20.0-24.2.0.192.in-addr.arpa."}},
		Authority: []DNSRecord{{
			Name:  "0-24.2.0.192.in-addr.arpa",
			Type:  "SOA",
			TTL:   120,
			Value: "ns1.example.test. hostmaster.example.test. 1 3600 600 86400 0",
		}},
	}
	if got := dnsCacheTTL(cnameOnlyZeroSOA); got != 0 {
		t.Fatalf("dnsCacheTTL(CNAME-only NODATA with SOA Minttl 0) = %v, want 0", got)
	}

	cnameOnlyNoSOA := DNSMessage{
		Name:   "20.2.0.192.in-addr.arpa",
		Type:   "PTR",
		Class:  "IN",
		Rcode:  "NOERROR",
		Answer: []DNSRecord{{Name: "20.2.0.192.in-addr.arpa", Type: "CNAME", TTL: 300, Value: "20.0-24.2.0.192.in-addr.arpa."}},
	}
	if got := dnsCacheTTL(cnameOnlyNoSOA); got != 0 {
		t.Fatalf("dnsCacheTTL(CNAME-only NODATA without SOA) = %v, want 0", got)
	}

	cnameOnlyPositiveSOA := DNSMessage{
		Name:   "21.2.0.192.in-addr.arpa",
		Type:   "PTR",
		Class:  "IN",
		Rcode:  "NOERROR",
		Answer: []DNSRecord{{Name: "21.2.0.192.in-addr.arpa", Type: "CNAME", TTL: 300, Value: "21.0-24.2.0.192.in-addr.arpa."}},
		Authority: []DNSRecord{{
			Name:  "0-24.2.0.192.in-addr.arpa",
			Type:  "SOA",
			TTL:   120,
			Value: "ns1.example.test. hostmaster.example.test. 1 3600 600 86400 45",
		}},
	}
	if got := dnsCacheTTL(cnameOnlyPositiveSOA); got != 45*time.Second {
		t.Fatalf("dnsCacheTTL(CNAME TTL 300 + SOA Minttl 45) = %v, want 45s", got)
	}

	cnameShorterThanSOA := cnameOnlyPositiveSOA
	cnameShorterThanSOA.Answer = []DNSRecord{{Name: "21.2.0.192.in-addr.arpa", Type: "CNAME", TTL: 20, Value: "21.0-24.2.0.192.in-addr.arpa."}}
	if got := dnsCacheTTL(cnameShorterThanSOA); got != 20*time.Second {
		t.Fatalf("dnsCacheTTL(CNAME TTL 20 + SOA Minttl 45) = %v, want 20s", got)
	}

	cnameWithPTR := cnameOnlyZeroSOA
	cnameWithPTR.Answer = append(append([]DNSRecord(nil), cnameOnlyZeroSOA.Answer...), DNSRecord{
		Name: "20.0-24.2.0.192.in-addr.arpa", Type: "PTR", TTL: 90, Value: "host.example.test.",
	})
	if got := dnsCacheTTL(cnameWithPTR); got != 90*time.Second {
		t.Fatalf("dnsCacheTTL(CNAME TTL 300 + PTR TTL 90) = %v, want 90s", got)
	}

	var zeroSOACount atomic.Int64
	var posSOACount atomic.Int64
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		reply := new(mdns.Msg).SetReply(req)
		q := req.Question[0]
		switch q.Name {
		case "20.2.0.192.in-addr.arpa.":
			zeroSOACount.Add(1)
			reply.Answer = []mdns.RR{testCNAME(q.Name, "20.0-24.2.0.192.in-addr.arpa.")}
			reply.Ns = []mdns.RR{&mdns.SOA{
				Hdr:    mdns.RR_Header{Name: "0-24.2.0.192.in-addr.arpa.", Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: 120},
				Ns:     "ns1.example.test.",
				Mbox:   "hostmaster.example.test.",
				Minttl: 0,
			}}
		case "21.2.0.192.in-addr.arpa.":
			posSOACount.Add(1)
			reply.Answer = []mdns.RR{testCNAME(q.Name, "21.0-24.2.0.192.in-addr.arpa.")}
			reply.Ns = []mdns.RR{&mdns.SOA{
				Hdr:    mdns.RR_Header{Name: "0-24.2.0.192.in-addr.arpa.", Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: 120},
				Ns:     "ns1.example.test.",
				Mbox:   "hostmaster.example.test.",
				Minttl: 45,
			}}
		}
		raw, err := reply.Pack()
		return reply, raw, err
	}}
	defer provider.Close()

	for i := 0; i < 2; i++ {
		res, err := provider.Query(t.Context(), "20.2.0.192.in-addr.arpa", DNSOptions{
			Types:     []string{"PTR"},
			Resolvers: []string{"192.0.2.53"},
		})
		if err != nil || len(res.Messages) != 1 || res.Messages[0].Rcode != "NOERROR" {
			t.Fatalf("CNAME-only zero-SOA PTR query %d = (%#v, %v)", i, res, err)
		}
	}
	if got := zeroSOACount.Load(); got != 2 {
		t.Fatalf("CNAME-only zero-SOA PTR exchanges = %d, want 2 (must not be cached)", got)
	}

	for i := 0; i < 2; i++ {
		res, err := provider.Query(t.Context(), "21.2.0.192.in-addr.arpa", DNSOptions{
			Types:     []string{"PTR"},
			Resolvers: []string{"192.0.2.53"},
		})
		if err != nil || len(res.Messages) != 1 || res.Messages[0].Rcode != "NOERROR" {
			t.Fatalf("CNAME-only positive-SOA PTR query %d = (%#v, %v)", i, res, err)
		}
	}
	if got := posSOACount.Load(); got != 1 {
		t.Fatalf("CNAME-only positive-SOA PTR exchanges = %d, want 1 (cached via RFC 2308 SOA TTL)", got)
	}
}

func TestTCPAXFRAndIXFRDoNotReuseOrReturnPooledConnections(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	var accepted atomic.Int64
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			accepted.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				dnsConn := &mdns.Conn{Conn: conn}
				for {
					req, readErr := dnsConn.ReadMsg()
					if readErr != nil {
						return
					}
					q := req.Question[0]
					if q.Qtype == mdns.TypeAXFR || q.Qtype == mdns.TypeIXFR {
						soa := &mdns.SOA{
							Hdr:    testHeader(q.Name, mdns.TypeSOA),
							Ns:     "ns1.example.test.",
							Mbox:   "hostmaster.example.test.",
							Serial: 1,
						}
						first := new(mdns.Msg).SetReply(req)
						first.Answer = []mdns.RR{soa, testA(q.Name, "192.0.2.10")}
						if writeErr := dnsConn.WriteMsg(first); writeErr != nil {
							return
						}
						// Emit a second framed transfer envelope on the same stream;
						// if the client pooled this connection, the next query would
						// read this trailing frame and fail.
						trailing := new(mdns.Msg).SetReply(req)
						trailing.Id = req.Id + 1
						trailing.Answer = []mdns.RR{soa}
						_ = dnsConn.WriteMsg(trailing)
						continue
					}
					reply := new(mdns.Msg).SetReply(req)
					reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.55")}
					if writeErr := dnsConn.WriteMsg(reply); writeErr != nil {
						return
					}
				}
			}(conn)
		}
	}()

	provider := newNativeDNSProvider(NetworkPolicy{}).(*nativeDNSProvider)
	defer provider.Close()

	resolver := "tcp://" + listener.Addr().String()

	axfrRes, err := provider.Query(t.Context(), "example.test", DNSOptions{
		Types:     []string{"AXFR"},
		Resolvers: []string{resolver},
	})
	if err != nil || len(axfrRes.Messages) != 1 || axfrRes.Messages[0].Rcode != "NOERROR" {
		t.Fatalf("AXFR query = (%#v, %v), want NOERROR", axfrRes, err)
	}
	provider.connPool.mu.Lock()
	idleAfterAXFR := provider.connPool.total
	provider.connPool.mu.Unlock()
	if idleAfterAXFR != 0 {
		t.Fatalf("connPool idle count after AXFR = %d, want 0", idleAfterAXFR)
	}

	aRes1, err := provider.Query(t.Context(), "example.test", DNSOptions{
		Types:     []string{"A"},
		Resolvers: []string{resolver},
	})
	if err != nil || len(aRes1.Messages) != 1 || len(aRes1.Messages[0].Answer) != 1 || aRes1.Messages[0].Answer[0].Value != "192.0.2.55" {
		t.Fatalf("A query after AXFR = (%#v, %v), want 192.0.2.55", aRes1, err)
	}
	if got := accepted.Load(); got != 2 {
		t.Fatalf("accepted connections after AXFR + A = %d, want 2", got)
	}

	ixfrRes, err := provider.Query(t.Context(), "example.test", DNSOptions{
		Types:     []string{"IXFR"},
		Resolvers: []string{resolver},
	})
	if err != nil || len(ixfrRes.Messages) != 1 || ixfrRes.Messages[0].Rcode != "NOERROR" {
		t.Fatalf("IXFR query = (%#v, %v), want NOERROR", ixfrRes, err)
	}
	if got := accepted.Load(); got != 3 {
		t.Fatalf("accepted connections after IXFR = %d, want 3 (must not reuse pooled A conn)", got)
	}
	provider.connPool.mu.Lock()
	idleAfterIXFR := provider.connPool.total
	provider.connPool.mu.Unlock()
	if idleAfterIXFR != 1 {
		t.Fatalf("connPool idle count after IXFR = %d, want 1 (only original A conn)", idleAfterIXFR)
	}

	aRes2, err := provider.Query(t.Context(), "example.test", DNSOptions{
		Types:     []string{"A"},
		Resolvers: []string{resolver},
	})
	if err != nil || len(aRes2.Messages) != 1 || len(aRes2.Messages[0].Answer) != 1 || aRes2.Messages[0].Answer[0].Value != "192.0.2.55" {
		t.Fatalf("second A query after IXFR = (%#v, %v), want 192.0.2.55", aRes2, err)
	}
	if got := accepted.Load(); got != 3 {
		t.Fatalf("accepted connections after second A = %d, want 3 (reused untouched pooled A conn)", got)
	}
}

func TestInventoryPreservesPartialResolverSuccessOnFollowUpFailure(t *testing.T) {
	for _, strategy := range []ResolverStrategy{ResolverAll, ResolverFastest} {
		t.Run(string(strategy), func(t *testing.T) {
			var r2MailACalls atomic.Int64
			r2PatternFailed := make(chan struct{})
			var r2FailedOnce sync.Once

			provider := &nativeDNSProvider{exchangeFunc: func(reqCtx context.Context, req *mdns.Msg, r resolverSpec) (*mdns.Msg, []byte, error) {
				reply := new(mdns.Msg).SetReply(req)
				q := req.Question[0]
				name := strings.ToLower(q.Name)
				switch {
				case name == "example.test." && q.Qtype == mdns.TypeMX:
					if strategy == ResolverFastest && r.original == "r1.test" {
						reply.Rcode = mdns.RcodeServerFailure
						return reply, nil, nil
					}
					reply.Answer = []mdns.RR{testMX(q.Name, 10, "mail.example.test.")}
				case name == "mail.example.test." && q.Qtype == mdns.TypeA:
					if r.original == "r2.test" {
						r2MailACalls.Add(1)
						r2FailedOnce.Do(func() { close(r2PatternFailed) })
						reply.Rcode = mdns.RcodeServerFailure
						return reply, nil, nil
					}
					if strategy == ResolverFastest {
						select {
						case <-r2PatternFailed:
						case <-reqCtx.Done():
							return nil, nil, reqCtx.Err()
						}
					}
					reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.25")}
				case name == "mail.example.test." && q.Qtype == mdns.TypeAAAA:
					if r.original == "r2.test" {
						reply.Rcode = mdns.RcodeServerFailure
						return reply, nil, nil
					}
				}
				return reply, nil, nil
			}}

			res, err := provider.Inventory(t.Context(), "example.test", DNSOptions{
				Resolvers: []string{"r1.test", "r2.test"},
				Strategy:  strategy,
			})
			if err != nil {
				t.Fatalf("Inventory(%s) failed despite pattern success on r1.test: %v", strategy, err)
			}
			if got := r2MailACalls.Load(); got != 2 {
				t.Fatalf("r2.test mail.example.test A queries = %d, want 2 (pattern + deduplicated follow-up)", got)
			}
			if !hasDNSRecord(res.Inventory.Records, "mail.example.test", "A", "192.0.2.25") {
				t.Fatalf("missing mail.example.test A record from r1.test: %#v", res.Inventory.Records)
			}
		})
	}

	t.Run("truly failing unseen follow-up still fails inventory", func(t *testing.T) {
		provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
			reply := new(mdns.Msg).SetReply(req)
			q := req.Question[0]
			name := strings.ToLower(q.Name)
			switch {
			case name == "example.test." && q.Qtype == mdns.TypeMX:
				reply.Answer = []mdns.RR{testMX(q.Name, 10, "unseen-mx.example.test.")}
			case name == "unseen-mx.example.test." && q.Qtype == mdns.TypeA:
				reply.Rcode = mdns.RcodeServerFailure
			}
			return reply, nil, nil
		}}

		_, err := provider.Inventory(t.Context(), "example.test", DNSOptions{
			Resolvers: []string{"r1.test", "r2.test"},
			Strategy:  ResolverAll,
		})
		if err == nil {
			t.Fatal("expected Inventory to fail when an unseen follow-up fails on all resolvers")
		}
	})
}

func TestLookupCacheRejectsTruncatedResponses(t *testing.T) {
	truncatedPTR := DNSMessage{
		Name:   "10.2.0.192.in-addr.arpa",
		Type:   "PTR",
		Class:  "IN",
		Rcode:  "NOERROR",
		Flags:  DNSFlags{Response: true, Truncated: true},
		Answer: []DNSRecord{{Name: "10.2.0.192.in-addr.arpa", Type: "PTR", TTL: 300, Value: "host.example.test."}},
	}
	if got := dnsCacheTTL(truncatedPTR); got != 0 {
		t.Fatalf("dnsCacheTTL(truncated PTR) = %v, want 0", got)
	}
	truncatedA := DNSMessage{
		Name:   "ns1.example.test",
		Type:   "A",
		Class:  "IN",
		Rcode:  "NOERROR",
		Flags:  DNSFlags{Response: true, Truncated: true},
		Answer: []DNSRecord{{Name: "ns1.example.test", Type: "A", TTL: 300, Value: "8.8.8.8"}},
	}
	if got := dnsCacheTTL(truncatedA); got != 0 {
		t.Fatalf("dnsCacheTTL(truncated A) = %v, want 0", got)
	}
	truncatedNX := DNSMessage{
		Name:  "11.2.0.192.in-addr.arpa",
		Type:  "PTR",
		Class: "IN",
		Rcode: "NXDOMAIN",
		Flags: DNSFlags{Response: true, Truncated: true},
		Authority: []DNSRecord{{
			Name:  "2.0.192.in-addr.arpa",
			Type:  "SOA",
			TTL:   120,
			Value: "ns1.example.test. hostmaster.example.test. 1 3600 600 86400 60",
		}},
	}
	if got := dnsCacheTTL(truncatedNX); got != 0 {
		t.Fatalf("dnsCacheTTL(truncated NXDOMAIN) = %v, want 0", got)
	}

	var ptrCount atomic.Int64
	var nsCount atomic.Int64
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		reply := new(mdns.Msg).SetReply(req)
		reply.Truncated = true
		q := req.Question[0]
		switch {
		case q.Qtype == mdns.TypePTR:
			ptrCount.Add(1)
			reply.Answer = []mdns.RR{&mdns.PTR{Hdr: testHeader(q.Name, mdns.TypePTR), Ptr: "host.example.test."}}
		case q.Name == "ns1.example.test." && q.Qtype == mdns.TypeA:
			nsCount.Add(1)
			reply.Answer = []mdns.RR{testA(q.Name, "8.8.8.8")}
		case q.Name == "ns1.example.test." && q.Qtype == mdns.TypeAAAA:
			nsCount.Add(1)
			reply.Answer = []mdns.RR{&mdns.AAAA{Hdr: testHeader(q.Name, mdns.TypeAAAA), AAAA: net.ParseIP("2606:4700:4700::1111")}}
		}
		raw, err := reply.Pack()
		return reply, raw, err
	}}
	defer provider.Close()

	for i := 0; i < 2; i++ {
		res, err := provider.Query(t.Context(), "10.2.0.192.in-addr.arpa", DNSOptions{
			Types:     []string{"PTR"},
			Resolvers: []string{"192.0.2.53"},
		})
		if err != nil || len(res.Messages) != 1 || !res.Messages[0].Flags.Truncated {
			t.Fatalf("truncated PTR query %d = (%#v, %v)", i, res, err)
		}
	}
	if got := ptrCount.Load(); got != 2 {
		t.Fatalf("truncated PTR exchanges = %d, want 2 (must not be cached)", got)
	}

	opts := DNSOptions{Resolvers: []string{"192.0.2.53"}}
	for i := 0; i < 2; i++ {
		specs, err := provider.resolveNameserverAddresses(t.Context(), []string{"ns1.example.test"}, opts)
		if err != nil || len(specs) != 2 {
			t.Fatalf("truncated resolveNameserverAddresses %d = (%#v, %v)", i, specs, err)
		}
	}
	if got := nsCount.Load(); got != 4 {
		t.Fatalf("truncated nameserver A/AAAA exchanges = %d, want 4 (must not be cached)", got)
	}

	provider.lookupCache.mu.Lock()
	cachedEntries := len(provider.lookupCache.entries)
	provider.lookupCache.mu.Unlock()
	if cachedEntries != 0 {
		t.Fatalf("lookupCache entry count after truncated responses = %d, want 0", cachedEntries)
	}
}

func TestLookupCacheSamplesClockInsideLock(t *testing.T) {
	base := time.Date(2026, time.December, 19, 12, 0, 0, 0, time.UTC)
	key := dnsLookupCacheKey{resolver: "udp|192.0.2.53:53|||", name: "10.2.0.192.in-addr.arpa", typeID: mdns.TypePTR, class: mdns.ClassINET}
	msg := DNSMessage{
		Name:   "10.2.0.192.in-addr.arpa",
		Type:   "PTR",
		Class:  "IN",
		Rcode:  "NOERROR",
		Answer: []DNSRecord{{Name: "10.2.0.192.in-addr.arpa", Type: "PTR", TTL: 30, Value: "host.example.test."}},
	}

	t.Run("get samples clock under lock and rejects expired entry", func(t *testing.T) {
		var clockMu sync.Mutex
		clock := base
		var nowCalls atomic.Int64
		var unlockedSample atomic.Bool
		var cache dnsLookupCache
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
		cache.entries = map[dnsLookupCacheKey]dnsLookupCacheEntry{
			key: {message: msg, expiresAt: base.Add(30 * time.Second)},
		}

		cache.mu.Lock()
		gotCh := make(chan bool, 1)
		go func() {
			_, ok := cache.get(key, false)
			gotCh <- ok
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
		case ok := <-gotCh:
			if ok {
				t.Fatal("lookup cache returned expired entry after clock advanced before lock acquisition")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for lookup cache get")
		}
		if unlockedSample.Load() {
			t.Fatal("lookupCache.nowFunc was called without holding cache.mu")
		}
	})

	t.Run("put samples clock under lock for expiry", func(t *testing.T) {
		var clockMu sync.Mutex
		clock := base
		var nowCalls atomic.Int64
		var unlockedSample atomic.Bool
		var cache dnsLookupCache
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

		cache.mu.Lock()
		done := make(chan struct{})
		go func() {
			cache.put(key, msg, false)
			close(done)
		}()
		time.Sleep(15 * time.Millisecond)
		if got := nowCalls.Load(); got != 0 {
			cache.mu.Unlock()
			t.Fatalf("nowFunc called %d times before acquiring cache.mu", got)
		}
		clockMu.Lock()
		clock = base.Add(10 * time.Second)
		clockMu.Unlock()
		cache.mu.Unlock()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for lookup cache put")
		}
		if unlockedSample.Load() {
			t.Fatal("lookupCache.nowFunc was called without holding cache.mu")
		}
		cache.mu.Lock()
		entry, ok := cache.entries[key]
		cache.mu.Unlock()
		if !ok || !entry.expiresAt.Equal(base.Add(40*time.Second)) {
			t.Fatalf("stored entry = (%v, %+v), want expiresAt %s", ok, entry, base.Add(40*time.Second))
		}
	})
}

func TestInventoryFollowUpPrioritizesAdvertisingResolverOverWildcard(t *testing.T) {
	for _, strategy := range []ResolverStrategy{ResolverFirst, ResolverFastest, ResolverRandom} {
		t.Run(string(strategy), func(t *testing.T) {
			var r1UnseenCalls atomic.Int64
			var r2UnseenCalls atomic.Int64

			provider := &nativeDNSProvider{exchangeFunc: func(reqCtx context.Context, req *mdns.Msg, r resolverSpec) (*mdns.Msg, []byte, error) {
				reply := new(mdns.Msg).SetReply(req)
				q := req.Question[0]
				name := strings.ToLower(q.Name)
				switch {
				case strings.HasPrefix(name, "whodis-") && q.Qtype == mdns.TypeA:
					if r.original == "r1.test" {
						reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.77")}
					}
				case name == "example.test." && q.Qtype == mdns.TypeMX:
					if r.original == "r1.test" {
						reply.Rcode = mdns.RcodeServerFailure
						return reply, nil, nil
					}
					reply.Answer = []mdns.RR{testMX(q.Name, 10, "unseen-mx.example.test.")}
				case name == "unseen-mx.example.test." && q.Qtype == mdns.TypeA:
					if r.original == "r1.test" {
						r1UnseenCalls.Add(1)
						reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.77")}
						return reply, nil, nil
					}
					r2UnseenCalls.Add(1)
					if strategy == ResolverFastest {
						select {
						case <-time.After(15 * time.Millisecond):
						case <-reqCtx.Done():
							return nil, nil, reqCtx.Err()
						}
					}
					reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.88")}
				}
				return reply, nil, nil
			}}

			res, err := provider.Inventory(t.Context(), "example.test", DNSOptions{
				Resolvers: []string{"r1.test", "r2.test"},
				Strategy:  strategy,
			})
			if err != nil {
				t.Fatalf("Inventory(%s) failed: %v", strategy, err)
			}
			if got := r1UnseenCalls.Load(); got != 0 {
				t.Fatalf("non-advertising wildcard resolver r1.test queried %d times for unseen-mx.example.test A, want 0", got)
			}
			if got := r2UnseenCalls.Load(); got != 1 {
				t.Fatalf("advertising resolver r2.test queried %d times for unseen-mx.example.test A, want 1", got)
			}
			if hasDNSRecord(res.Inventory.Records, "unseen-mx.example.test", "A", "192.0.2.77") {
				t.Fatalf("wildcard address from r1.test leaked into unseen-mx.example.test: %#v", res.Inventory.Records)
			}
			if !hasDNSRecord(res.Inventory.Records, "unseen-mx.example.test", "A", "192.0.2.88") {
				t.Fatalf("legitimate r2.test address for unseen-mx.example.test eclipsed by r1.test wildcard: %#v", res.Inventory.Records)
			}
		})
	}
}

func TestLookupCacheBoundsTTLAcrossAllRetainedSections(t *testing.T) {
	basePTR := DNSMessage{
		Name:   "30.2.0.192.in-addr.arpa",
		Type:   "PTR",
		Class:  "IN",
		Rcode:  "NOERROR",
		Answer: []DNSRecord{{Name: "30.2.0.192.in-addr.arpa", Type: "PTR", TTL: 300, Value: "host.example.test."}},
	}

	withShortAuthority := basePTR
	withShortAuthority.Authority = []DNSRecord{{Name: "2.0.192.in-addr.arpa", Type: "NS", TTL: 15, Value: "ns1.example.test."}}
	if got := dnsCacheTTL(withShortAuthority); got != 15*time.Second {
		t.Fatalf("dnsCacheTTL(Answer 300, Authority 15) = %v, want 15s", got)
	}

	withShortAdditional := basePTR
	withShortAdditional.Additional = []DNSRecord{{Name: "ns1.example.test", Type: "A", TTL: 10, Value: "192.0.2.53"}}
	if got := dnsCacheTTL(withShortAdditional); got != 10*time.Second {
		t.Fatalf("dnsCacheTTL(Answer 300, Additional 10) = %v, want 10s", got)
	}

	withZeroAuthority := basePTR
	withZeroAuthority.Authority = []DNSRecord{{Name: "2.0.192.in-addr.arpa", Type: "NS", TTL: 0, Value: "ns1.example.test."}}
	if got := dnsCacheTTL(withZeroAuthority); got != 0 {
		t.Fatalf("dnsCacheTTL(Answer 300, Authority 0) = %v, want 0", got)
	}

	withZeroAdditional := basePTR
	withZeroAdditional.Additional = []DNSRecord{{Name: "ns1.example.test", Type: "A", TTL: 0, Value: "192.0.2.53"}}
	if got := dnsCacheTTL(withZeroAdditional); got != 0 {
		t.Fatalf("dnsCacheTTL(Answer 300, Additional 0) = %v, want 0", got)
	}

	negShortAdditional := DNSMessage{
		Name:  "31.2.0.192.in-addr.arpa",
		Type:  "PTR",
		Class: "IN",
		Rcode: "NXDOMAIN",
		Authority: []DNSRecord{{
			Name:  "2.0.192.in-addr.arpa",
			Type:  "SOA",
			TTL:   120,
			Value: "ns1.example.test. hostmaster.example.test. 1 3600 600 86400 60",
		}},
		Additional: []DNSRecord{{Name: "ns1.example.test", Type: "A", TTL: 12, Value: "192.0.2.53"}},
	}
	if got := dnsCacheTTL(negShortAdditional); got != 12*time.Second {
		t.Fatalf("dnsCacheTTL(NXDOMAIN SOA 60, Additional 12) = %v, want 12s", got)
	}
	negShortAdditional.Additional[0].TTL = 0
	if got := dnsCacheTTL(negShortAdditional); got != 0 {
		t.Fatalf("dnsCacheTTL(NXDOMAIN SOA 60, Additional 0) = %v, want 0", got)
	}

	nowBase := time.Date(2026, time.December, 19, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock := nowBase
	var shortExtraCalls atomic.Int64
	var zeroExtraCalls atomic.Int64

	provider := &nativeDNSProvider{
		lookupCache: dnsLookupCache{
			nowFunc: func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return clock
			},
		},
		exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
			reply := new(mdns.Msg).SetReply(req)
			q := req.Question[0]
			reply.Answer = []mdns.RR{&mdns.PTR{Hdr: testHeader(q.Name, mdns.TypePTR), Ptr: "host.example.test."}}
			extraHdr := testHeader("ns1.example.test.", mdns.TypeA)
			switch q.Name {
			case "30.2.0.192.in-addr.arpa.":
				shortExtraCalls.Add(1)
				extraHdr.Ttl = 10
				reply.Extra = []mdns.RR{&mdns.A{Hdr: extraHdr, A: net.ParseIP("192.0.2.53")}}
			case "31.2.0.192.in-addr.arpa.":
				zeroExtraCalls.Add(1)
				extraHdr.Ttl = 0
				reply.Extra = []mdns.RR{&mdns.A{Hdr: extraHdr, A: net.ParseIP("192.0.2.53")}}
			}
			raw, err := reply.Pack()
			return reply, raw, err
		},
	}
	defer provider.Close()

	opts := DNSOptions{Types: []string{"PTR"}, Resolvers: []string{"192.0.2.53"}}
	if _, err := provider.Query(t.Context(), "30.2.0.192.in-addr.arpa", opts); err != nil {
		t.Fatal(err)
	}
	clockMu.Lock()
	clock = nowBase.Add(5 * time.Second)
	clockMu.Unlock()
	if _, err := provider.Query(t.Context(), "30.2.0.192.in-addr.arpa", opts); err != nil {
		t.Fatal(err)
	}
	if got := shortExtraCalls.Load(); got != 1 {
		t.Fatalf("PTR calls before Additional TTL expiry = %d, want 1", got)
	}
	clockMu.Lock()
	clock = nowBase.Add(11 * time.Second)
	clockMu.Unlock()
	if _, err := provider.Query(t.Context(), "30.2.0.192.in-addr.arpa", opts); err != nil {
		t.Fatal(err)
	}
	if got := shortExtraCalls.Load(); got != 2 {
		t.Fatalf("PTR calls after Additional TTL expiry = %d, want 2 (must not replay expired Additional record)", got)
	}

	for i := 0; i < 2; i++ {
		if _, err := provider.Query(t.Context(), "31.2.0.192.in-addr.arpa", opts); err != nil {
			t.Fatal(err)
		}
	}
	if got := zeroExtraCalls.Load(); got != 2 {
		t.Fatalf("PTR calls with zero-TTL Additional record = %d, want 2 (must not be cached)", got)
	}
}

func TestInventoryFollowUpResolverRandomFallsBackWhenAdvertisingResolverFails(t *testing.T) {
	for iter := 0; iter < 8; iter++ {
		var mu sync.Mutex
		var followUpOrder []string
		provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, r resolverSpec) (*mdns.Msg, []byte, error) {
			reply := new(mdns.Msg).SetReply(req)
			q := req.Question[0]
			name := strings.ToLower(q.Name)
			switch {
			case name == "example.test." && q.Qtype == mdns.TypeMX:
				if r.original == "r1.test" {
					reply.Rcode = mdns.RcodeServerFailure
					return reply, nil, nil
				}
				reply.Answer = []mdns.RR{testMX(q.Name, 10, "unseen-mx.example.test.")}
			case name == "unseen-mx.example.test." && q.Qtype == mdns.TypeA:
				mu.Lock()
				followUpOrder = append(followUpOrder, r.original)
				mu.Unlock()
				if r.original == "r2.test" {
					reply.Rcode = mdns.RcodeServerFailure
					return reply, nil, nil
				}
				reply.Answer = []mdns.RR{testA(q.Name, "192.0.2.99")}
			}
			return reply, nil, nil
		}}

		res, err := provider.Inventory(t.Context(), "example.test", DNSOptions{
			Resolvers: []string{"r1.test", "r2.test"},
			Strategy:  ResolverRandom,
		})
		if err != nil {
			t.Fatalf("iter %d: Inventory(ResolverRandom) failed when advertising resolver failed follow-up: %v", iter, err)
		}
		if !hasDNSRecord(res.Inventory.Records, "unseen-mx.example.test", "A", "192.0.2.99") {
			t.Fatalf("iter %d: missing fallback A record for unseen-mx.example.test: %#v", iter, res.Inventory.Records)
		}
		if len(followUpOrder) != 2 || followUpOrder[0] != "r2.test" || followUpOrder[1] != "r1.test" {
			t.Fatalf("iter %d: unseen-mx.example.test A resolver order = %v, want [r2.test r1.test]", iter, followUpOrder)
		}
	}
}

func TestLookupCacheBypassesCustomEDNSWireSettings(t *testing.T) {
	var exchanges atomic.Int64
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		exchanges.Add(1)
		reply := new(mdns.Msg).SetReply(req)
		q := req.Question[0]
		target := "default.example.test."
		if opt := req.IsEdns0(); opt != nil {
			for _, option := range opt.Option {
				if _, ok := option.(*mdns.EDNS0_PADDING); ok {
					target = "padded.example.test."
				}
			}
			if opt.UDPSize() == 512 {
				target = "buf512.example.test."
			}
		}
		reply.Answer = []mdns.RR{&mdns.PTR{Hdr: testHeader(q.Name, mdns.TypePTR), Ptr: target}}
		raw, err := reply.Pack()
		return reply, raw, err
	}}
	defer provider.Close()

	defaultOpts := DNSOptions{
		Types:     []string{"PTR"},
		Resolvers: []string{"192.0.2.53"},
	}
	for i := 0; i < 2; i++ {
		res, err := provider.Query(t.Context(), "40.2.0.192.in-addr.arpa", defaultOpts)
		if err != nil || len(res.Messages) != 1 || !hasDNSRecord(res.Messages[0].Answer, "40.2.0.192.in-addr.arpa", "PTR", "default.example.test.") {
			t.Fatalf("default EDNS PTR query %d = (%#v, %v), want default.example.test.", i, res, err)
		}
	}
	if got := exchanges.Load(); got != 1 {
		t.Fatalf("exchanges after 2 default-EDNS PTR queries = %d, want 1", got)
	}

	buf512Opts := DNSOptions{
		Types:     []string{"PTR"},
		Resolvers: []string{"192.0.2.53"},
		EDNS:      EDNSOptions{BufferSize: 512},
	}
	for i := 0; i < 2; i++ {
		res, err := provider.Query(t.Context(), "40.2.0.192.in-addr.arpa", buf512Opts)
		if err != nil || len(res.Messages) != 1 || !hasDNSRecord(res.Messages[0].Answer, "40.2.0.192.in-addr.arpa", "PTR", "buf512.example.test.") {
			t.Fatalf("EDNS BufferSize=512 PTR query %d = (%#v, %v), want buf512.example.test.", i, res, err)
		}
	}
	if got := exchanges.Load(); got != 3 {
		t.Fatalf("exchanges after 2 BufferSize=512 PTR queries = %d, want 3 (must bypass lookup cache)", got)
	}

	paddedOpts := DNSOptions{
		Types:     []string{"PTR"},
		Resolvers: []string{"192.0.2.53"},
		EDNS:      EDNSOptions{Padding: 64},
	}
	resPadded, err := provider.Query(t.Context(), "40.2.0.192.in-addr.arpa", paddedOpts)
	if err != nil || len(resPadded.Messages) != 1 || !hasDNSRecord(resPadded.Messages[0].Answer, "40.2.0.192.in-addr.arpa", "PTR", "padded.example.test.") {
		t.Fatalf("EDNS Padding=64 PTR query = (%#v, %v), want padded.example.test.", resPadded, err)
	}
	if got := exchanges.Load(); got != 4 {
		t.Fatalf("exchanges after Padding=64 PTR query = %d, want 4 (must bypass lookup cache)", got)
	}

	resAfter, err := provider.Query(t.Context(), "40.2.0.192.in-addr.arpa", defaultOpts)
	if err != nil || len(resAfter.Messages) != 1 || !hasDNSRecord(resAfter.Messages[0].Answer, "40.2.0.192.in-addr.arpa", "PTR", "default.example.test.") {
		t.Fatalf("post-custom-EDNS default PTR query = (%#v, %v), want cached default.example.test.", resAfter, err)
	}
	if got := exchanges.Load(); got != 4 {
		t.Fatalf("exchanges after post-custom-EDNS default PTR query = %d, want 4 (default cache entry intact)", got)
	}
}

func TestLookupCacheRespectsCanceledAndExpiredContext(t *testing.T) {
	var ptrCalls atomic.Int64
	var nsCalls atomic.Int64
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		reply := new(mdns.Msg).SetReply(req)
		q := req.Question[0]
		switch {
		case q.Qtype == mdns.TypePTR:
			ptrCalls.Add(1)
			reply.Answer = []mdns.RR{&mdns.PTR{Hdr: testHeader(q.Name, mdns.TypePTR), Ptr: "cached.example.test."}}
		case q.Name == "ns1.example.test." && q.Qtype == mdns.TypeA:
			nsCalls.Add(1)
			reply.Answer = []mdns.RR{testA(q.Name, "8.8.8.8")}
		case q.Name == "ns1.example.test." && q.Qtype == mdns.TypeAAAA:
			nsCalls.Add(1)
			reply.Answer = []mdns.RR{&mdns.AAAA{Hdr: testHeader(q.Name, mdns.TypeAAAA), AAAA: net.ParseIP("2606:4700:4700::1111")}}
		}
		raw, err := reply.Pack()
		return reply, raw, err
	}}
	defer provider.Close()

	ptrOpts := DNSOptions{Types: []string{"PTR"}, Resolvers: []string{"192.0.2.53"}}
	if res, err := provider.Query(t.Context(), "50.2.0.192.in-addr.arpa", ptrOpts); err != nil || len(res.Messages) != 1 || len(res.Messages[0].Answer) != 1 {
		t.Fatalf("initial PTR query = (%#v, %v), want cached answer", res, err)
	}
	nsOpts := DNSOptions{Resolvers: []string{"192.0.2.53"}}
	if specs, err := provider.resolveNameserverAddresses(t.Context(), []string{"ns1.example.test"}, nsOpts); err != nil || len(specs) != 2 {
		t.Fatalf("initial resolveNameserverAddresses = (%#v, %v), want 2 addresses", specs, err)
	}

	canceledCtx, cancelNow := context.WithCancel(t.Context())
	cancelNow()
	expiredCtx, cancelExpired := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancelExpired()

	for _, tc := range []struct {
		name    string
		ctx     context.Context
		wantErr error
	}{
		{name: "canceled", ctx: canceledCtx, wantErr: context.Canceled},
		{name: "expired", ctx: expiredCtx, wantErr: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := provider.Query(tc.ctx, "50.2.0.192.in-addr.arpa", ptrOpts)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("cached PTR query error = %v, want %v", err, tc.wantErr)
			}
			if res == nil || len(res.Messages) != 1 || len(res.Messages[0].Answer) != 0 || res.Messages[0].Error != tc.wantErr.Error() {
				t.Fatalf("cached PTR query result = %#v, want empty answer with %q error", res, tc.wantErr.Error())
			}
			specs, nsErr := provider.resolveNameserverAddresses(tc.ctx, []string{"ns1.example.test"}, nsOpts)
			if !errors.Is(nsErr, tc.wantErr) || len(specs) != 0 {
				t.Fatalf("cached resolveNameserverAddresses = (%#v, %v), want (nil, %v)", specs, nsErr, tc.wantErr)
			}
		})
	}

	resLive, err := provider.Query(t.Context(), "50.2.0.192.in-addr.arpa", ptrOpts)
	if err != nil || len(resLive.Messages) != 1 || !hasDNSRecord(resLive.Messages[0].Answer, "50.2.0.192.in-addr.arpa", "PTR", "cached.example.test.") {
		t.Fatalf("live PTR query after canceled calls = (%#v, %v), want cached answer", resLive, err)
	}
	if got := ptrCalls.Load(); got != 1 {
		t.Fatalf("PTR exchanges = %d, want 1", got)
	}
	if got := nsCalls.Load(); got != 2 {
		t.Fatalf("nameserver A/AAAA exchanges = %d, want 2", got)
	}
}

func TestLookupCacheDoesNotRepopulateAfterClose(t *testing.T) {
	started := make(chan struct{})
	var startedOnce sync.Once
	release := make(chan struct{})
	var releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
	defer closeRelease()

	var exchanges atomic.Int64
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		attempt := exchanges.Add(1)
		if attempt == 1 {
			startedOnce.Do(func() { close(started) })
			<-release
		}
		reply := new(mdns.Msg).SetReply(req)
		q := req.Question[0]
		reply.Answer = []mdns.RR{&mdns.PTR{Hdr: testHeader(q.Name, mdns.TypePTR), Ptr: "inflight.example.test."}}
		raw, err := reply.Pack()
		return reply, raw, err
	}}

	opts := DNSOptions{Types: []string{"PTR"}, Resolvers: []string{"192.0.2.53"}}
	done := make(chan error, 1)
	go func() {
		res, err := provider.Query(t.Context(), "51.2.0.192.in-addr.arpa", opts)
		if err != nil {
			done <- err
			return
		}
		if len(res.Messages) != 1 || !hasDNSRecord(res.Messages[0].Answer, "51.2.0.192.in-addr.arpa", "PTR", "inflight.example.test.") {
			done <- errors.New("unexpected in-flight PTR answer")
			return
		}
		done <- nil
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for in-flight PTR exchange to start")
	}

	if err := provider.Close(); err != nil {
		t.Fatal(err)
	}
	closeRelease()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("in-flight PTR query failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for in-flight PTR query to finish")
	}

	if _, err := provider.Query(t.Context(), "52.2.0.192.in-addr.arpa", opts); err != nil {
		t.Fatalf("post-close PTR query failed: %v", err)
	}

	provider.lookupCache.mu.Lock()
	closed := provider.lookupCache.closed
	entries := len(provider.lookupCache.entries)
	provider.lookupCache.mu.Unlock()
	if !closed || entries != 0 {
		t.Fatalf("lookupCache after Close = (closed=%t, entries=%d), want (true, 0)", closed, entries)
	}
}

func TestLookupCacheGenerationGuardPreventsStaleRepopulationAfterClear(t *testing.T) {
	started := make(chan struct{})
	var startedOnce sync.Once
	release := make(chan struct{})
	var releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
	defer closeRelease()

	var exchanges atomic.Int64
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		attempt := exchanges.Add(1)
		target := "fresh.example.test."
		if attempt == 1 {
			target = "stale.example.test."
			startedOnce.Do(func() { close(started) })
			<-release
		}
		reply := new(mdns.Msg).SetReply(req)
		q := req.Question[0]
		reply.Answer = []mdns.RR{&mdns.PTR{Hdr: testHeader(q.Name, mdns.TypePTR), Ptr: target}}
		raw, err := reply.Pack()
		return reply, raw, err
	}}
	defer provider.Close()

	opts := DNSOptions{Types: []string{"PTR"}, Resolvers: []string{"192.0.2.53"}}
	done := make(chan error, 1)
	go func() {
		_, err := provider.Query(t.Context(), "53.2.0.192.in-addr.arpa", opts)
		done <- err
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for pre-clear PTR exchange to start")
	}

	provider.lookupCache.clear()
	closeRelease()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("pre-clear PTR query failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for pre-clear PTR query to finish")
	}

	provider.lookupCache.mu.Lock()
	entriesAfterClear := len(provider.lookupCache.entries)
	provider.lookupCache.mu.Unlock()
	if entriesAfterClear != 0 {
		t.Fatalf("lookupCache entries after pre-clear exchange completed = %d, want 0", entriesAfterClear)
	}

	resFresh, err := provider.Query(t.Context(), "53.2.0.192.in-addr.arpa", opts)
	if err != nil || len(resFresh.Messages) != 1 || !hasDNSRecord(resFresh.Messages[0].Answer, "53.2.0.192.in-addr.arpa", "PTR", "fresh.example.test.") {
		t.Fatalf("post-clear PTR query = (%#v, %v), want fresh.example.test.", resFresh, err)
	}
	resCached, err := provider.Query(t.Context(), "53.2.0.192.in-addr.arpa", opts)
	if err != nil || len(resCached.Messages) != 1 || !hasDNSRecord(resCached.Messages[0].Answer, "53.2.0.192.in-addr.arpa", "PTR", "fresh.example.test.") {
		t.Fatalf("cached post-clear PTR query = (%#v, %v), want fresh.example.test.", resCached, err)
	}
	if got := exchanges.Load(); got != 2 {
		t.Fatalf("PTR exchanges = %d, want 2 (1 stale uncached + 1 fresh cached)", got)
	}
}

type hookErrContext struct {
	context.Context
	onErr func()
}

func (c *hookErrContext) Err() error {
	err := c.Context.Err()
	if c.onErr != nil {
		c.onErr()
	}
	return err
}

func TestLookupCacheRechecksContextAfterMutexContention(t *testing.T) {
	var exchanges atomic.Int64
	var nowCalls atomic.Int64
	provider := &nativeDNSProvider{
		lookupCache: dnsLookupCache{
			nowFunc: func() time.Time {
				nowCalls.Add(1)
				return time.Now().UTC()
			},
		},
		exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
			exchanges.Add(1)
			reply := new(mdns.Msg).SetReply(req)
			q := req.Question[0]
			reply.Answer = []mdns.RR{&mdns.PTR{Hdr: testHeader(q.Name, mdns.TypePTR), Ptr: "contended.example.test."}}
			raw, err := reply.Pack()
			return reply, raw, err
		},
	}
	defer provider.Close()

	opts := DNSOptions{Types: []string{"PTR"}, Resolvers: []string{"192.0.2.53"}}
	if res, err := provider.Query(t.Context(), "54.2.0.192.in-addr.arpa", opts); err != nil || len(res.Messages) != 1 || !hasDNSRecord(res.Messages[0].Answer, "54.2.0.192.in-addr.arpa", "PTR", "contended.example.test.") {
		t.Fatalf("initial PTR query = (%#v, %v), want contended.example.test.", res, err)
	}
	beforeNowCalls := nowCalls.Load()

	liveCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	preLockChecked := make(chan struct{})
	var preLockOnce sync.Once
	wrappedCtx := &hookErrContext{
		Context: liveCtx,
		onErr: func() {
			preLockOnce.Do(func() { close(preLockChecked) })
		},
	}

	type queryOutcome struct {
		res *DNSOperationResult
		err error
	}
	done := make(chan queryOutcome, 1)

	provider.lookupCache.mu.Lock()
	go func() {
		res, err := provider.Query(wrappedCtx, "54.2.0.192.in-addr.arpa", opts)
		done <- queryOutcome{res: res, err: err}
	}()

	select {
	case <-preLockChecked:
	case <-time.After(2 * time.Second):
		provider.lookupCache.mu.Unlock()
		t.Fatal("timed out waiting for pre-lock context check")
	}

	// Cancel the live context while holding lookupCache.mu so getWithGeneration
	// sees the cache hit after unlock and exchangeWithCache must recheck ctx.Err().
	cancel()
	provider.lookupCache.mu.Unlock()

	var outcome queryOutcome
	select {
	case outcome = <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for contended PTR query to complete")
	}
	if !errors.Is(outcome.err, context.Canceled) {
		t.Fatalf("contended cached PTR query error = %v, want context.Canceled", outcome.err)
	}
	if outcome.res == nil || len(outcome.res.Messages) != 1 || len(outcome.res.Messages[0].Answer) != 0 || outcome.res.Messages[0].Error != context.Canceled.Error() {
		t.Fatalf("contended cached PTR query result = %#v, want empty answer with context.Canceled error", outcome.res)
	}
	if got := nowCalls.Load(); got != beforeNowCalls+1 {
		t.Fatalf("lookupCache nowCalls = %d, want %d (must have entered getWithGeneration and checked post-lock)", got, beforeNowCalls+1)
	}
	if got := exchanges.Load(); got != 1 {
		t.Fatalf("PTR exchanges = %d, want 1", got)
	}
}

func TestLookupCacheCloneDoesNotAliasEmptySlices(t *testing.T) {
	var exchanges atomic.Int64
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		exchanges.Add(1)
		reply := new(mdns.Msg).SetReply(req)
		q := req.Question[0]
		reply.Answer = []mdns.RR{&mdns.PTR{Hdr: testHeader(q.Name, mdns.TypePTR), Ptr: "opt-only.example.test."}}
		reply.SetEdns0(1232, false)
		raw, err := reply.Pack()
		return reply, raw, err
	}}
	defer provider.Close()

	opts := DNSOptions{Types: []string{"PTR"}, Resolvers: []string{"192.0.2.53"}}
	if res, err := provider.Query(t.Context(), "55.2.0.192.in-addr.arpa", opts); err != nil || len(res.Messages) != 1 {
		t.Fatalf("initial OPT-only PTR query = (%#v, %v), want 1 message", res, err)
	}

	hit1, err := provider.Query(t.Context(), "55.2.0.192.in-addr.arpa", opts)
	if err != nil || len(hit1.Messages) != 1 {
		t.Fatalf("first cached PTR query = (%#v, %v), want 1 message", hit1, err)
	}
	hit2, err := provider.Query(t.Context(), "55.2.0.192.in-addr.arpa", opts)
	if err != nil || len(hit2.Messages) != 1 {
		t.Fatalf("second cached PTR query = (%#v, %v), want 1 message", hit2, err)
	}
	if got := exchanges.Load(); got != 1 {
		t.Fatalf("PTR exchanges = %d, want 1", got)
	}
	if hit1.Messages[0].Additional != nil || cap(hit1.Messages[0].Additional) != 0 {
		t.Fatalf("hit1 Additional = %#v (cap=%d), want nil (cap=0)", hit1.Messages[0].Additional, cap(hit1.Messages[0].Additional))
	}
	if hit2.Messages[0].Additional != nil || cap(hit2.Messages[0].Additional) != 0 {
		t.Fatalf("hit2 Additional = %#v (cap=%d), want nil (cap=0)", hit2.Messages[0].Additional, cap(hit2.Messages[0].Additional))
	}

	rec1 := DNSRecord{Name: "a.example.test", Type: "A", TTL: 60, Value: "192.0.2.1"}
	rec2 := DNSRecord{Name: "b.example.test", Type: "A", TTL: 60, Value: "192.0.2.2"}
	hit1.Messages[0].Additional = append(hit1.Messages[0].Additional, rec1)
	hit2.Messages[0].Additional = append(hit2.Messages[0].Additional, rec2)
	if hit1.Messages[0].Additional[0] != rec1 || hit2.Messages[0].Additional[0] != rec2 {
		t.Fatalf("cached Additional slices aliased: hit1=%#v hit2=%#v", hit1.Messages[0].Additional, hit2.Messages[0].Additional)
	}

	hit3, err := provider.Query(t.Context(), "55.2.0.192.in-addr.arpa", opts)
	if err != nil || len(hit3.Messages) != 1 || hit3.Messages[0].Additional != nil {
		t.Fatalf("third cached PTR query Additional = %#v, want nil", hit3)
	}

	src := DNSMessage{
		Answer:         make([]DNSRecord, 0, 2),
		Authority:      make([]DNSRecord, 0, 2),
		Additional:     make([]DNSRecord, 0, 2),
		ExtendedErrors: make([]string, 0, 2),
		Raw:            make([]byte, 0, 2),
	}
	cloned := cloneDNSMessage(src, false)
	if cloned.Answer != nil || cloned.Authority != nil || cloned.Additional != nil || cloned.ExtendedErrors != nil || cloned.Raw != nil {
		t.Fatalf("cloneDNSMessage retained non-nil empty slices: %#v", cloned)
	}
}
