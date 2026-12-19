package whodis

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func TestRepresentativeAddressesBoundsWork(t *testing.T) {
	records := []DNSRecord{
		{Name: "example.test", Type: "A", Value: "192.0.2.1"},
		{Name: "example.test", Type: "A", Value: "192.0.2.2"},
		{Name: "www.example.test", Type: "AAAA", Value: "2001:db8::1"},
		{Name: "other.example.test", Type: "A", Value: "192.0.2.99"},
	}
	addresses := representativeAddresses(records, "example.test", 2)
	if len(addresses) != 2 || addresses[0] != "192.0.2.1" || addresses[1] != "192.0.2.2" {
		t.Fatalf("addresses = %#v", addresses)
	}
}

func TestAdvertisedServicesOnlyUsesBoundedDNSAdvertisedPorts(t *testing.T) {
	records := []DNSRecord{
		{Name: "_xmpp._tcp.example.test", Type: "SRV", Value: "0 5 5222 xmpp.example.test."},
		{Name: "example.test", Type: "HTTPS", Value: "1 . alpn=\"h2\" port=8443"},
		{Name: "bad.example.test", Type: "SRV", Value: "invalid"},
	}
	services := advertisedServices(records)
	if len(services) != 2 || services[0].Port != 5222 || services[1].Port != 8443 {
		t.Fatalf("services = %#v", services)
	}
}

func TestBuildFindingsIsDeterministicAndHasNoScore(t *testing.T) {
	report := &DiagnosisReport{
		DNS:          &DNSOperationResult{Inventory: &DNSResult{Records: []DNSRecord{{Name: "example.test", Type: "A", Value: "192.0.2.1"}}}},
		Delegation:   &DNSOperationResult{Trace: []DNSTraceHop{{Zone: ".", Rcode: "NOERROR"}}},
		Reachability: []AddressProbe{{Address: "192.0.2.1", Reachable: true}},
		HTTP:         []HTTPProbe{{URL: "https://example.test", Status: 200}},
		TLS:          []TLSProbe{{ServerName: "example.test", Verified: true}},
		Policies:     map[string][]string{"spf": {"v=spf1 -all"}},
	}
	first := buildFindings(report, nil, nil)
	second := buildFindings(report, nil, nil)
	if len(first) == 0 || len(first) != len(second) {
		t.Fatalf("findings = %#v / %#v", first, second)
	}
	for index := range first {
		if first[index].ID != second[index].ID || first[index].Severity != second[index].Severity || first[index].Summary != second[index].Summary {
			t.Fatalf("finding order changed at %d: %#v / %#v", index, first[index], second[index])
		}
		if len(first[index].Evidence) == 0 {
			t.Fatalf("finding %s has no concrete evidence: %#v", first[index].ID, first[index])
		}
	}
}

func TestDiagnosticAddressesBlockNonPublicByDefault(t *testing.T) {
	allowed, warnings := diagnosticAddresses([]string{"8.8.8.8", "127.0.0.1", "192.0.2.1"}, NetworkPolicy{})
	if len(allowed) != 1 || allowed[0] != "8.8.8.8" || len(warnings) != 2 {
		t.Fatalf("allowed = %#v, warnings = %#v", allowed, warnings)
	}
	allowed, warnings = diagnosticAddresses([]string{"127.0.0.1"}, NetworkPolicy{AllowPrivate: true})
	if len(allowed) != 1 || allowed[0] != "127.0.0.1" || len(warnings) != 0 {
		t.Fatalf("private opt-in = %#v, %#v", allowed, warnings)
	}
}

func TestDiagnosticDialRequiresPrivateOptIn(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if connection, err := dialDiagnosticContext(context.Background(), "tcp", listener.Addr().String(), time.Second, NetworkPolicy{}); err == nil {
		connection.Close()
		t.Fatal("private diagnostic destination was allowed by default")
	} else if !diagnosticDestinationBlocked(err) {
		t.Fatalf("blocked error = %v", err)
	}
	accepted := make(chan struct{})
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			connection.Close()
		}
		close(accepted)
	}()
	connection, err := dialDiagnosticContext(context.Background(), "tcp", listener.Addr().String(), time.Second, NetworkPolicy{AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	connection.Close()
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("private opt-in connection was not accepted")
	}
}

func TestDiagnosticHTTPRedirectRejectsPrivateDestination(t *testing.T) {
	client := newDiagnosticHTTPClient(NetworkPolicy{}, time.Second, 5, nil)
	request := &http.Request{URL: &url.URL{Scheme: "https", Host: "127.0.0.1", Path: "/redirected"}}
	via := []*http.Request{{URL: &url.URL{Scheme: "https", Host: "example.test"}}}
	err := client.CheckRedirect(request, via)
	if err == nil || !diagnosticDestinationBlocked(err) {
		t.Fatalf("private redirect error = %v", err)
	}
}

func TestPolicyBlockedProbesAreIndeterminateFindings(t *testing.T) {
	httpProbe := HTTPProbe{URL: "https://private.test", Error: "blocked", policyBlocked: true}
	tlsProbe := TLSProbe{ServerName: "private.test", Error: "blocked", policyBlocked: true}
	if finding := httpFinding([]HTTPProbe{httpProbe}); finding.Severity != SeverityWarning {
		t.Fatalf("HTTP finding = %#v", finding)
	}
	if finding := tlsFinding([]TLSProbe{tlsProbe}); finding.Severity != SeverityWarning {
		t.Fatalf("TLS finding = %#v", finding)
	}
}

func TestProbeConcurrencyIsCancellationAware(t *testing.T) {
	provider := &nativeDiagnoseProvider{probeSlots: make(chan struct{}, 1)}
	release, ok := provider.acquireProbe(context.Background())
	if !ok {
		t.Fatal("first probe slot was not acquired")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, acquired := provider.acquireProbe(ctx); acquired {
		t.Fatal("canceled probe acquired a full slot")
	}
	release()
}

func TestCollectPoliciesDecodesMultiStringTXTAndFollowsValidatedCNAMEChains(t *testing.T) {
	spfParts := []string{"v=sp", "f1 include:" + strings.Repeat("very-long-spf-include-", 12) + "example.test ", "~all"}
	dmarcParts := []string{"v=DMAR", "C1; p=reject; rua=mailto:dmarc-" + strings.Repeat("0123456789", 24) + "@example.test"}
	mtaSTSParts := []string{"v=STS", "v1; id=" + strings.Repeat("hosted-mta-sts-", 18)}
	tlsRPTParts := []string{"v=TLSRPT", "v1; rua=mailto:tls@example.test"}
	spfValue := strings.Join(spfParts, "")
	dmarcValue := strings.Join(dmarcParts, "")
	if len(spfValue) <= 255 || len(dmarcValue) <= 255 {
		t.Fatal("test data no longer exercises >255-byte multi-string policies")
	}
	records := []DNSRecord{
		{Name: "example.test", Type: "TXT", Value: dnsRData(testTXT("example.test.", spfParts...))},
		{Name: "example.test", Type: "TXT", Value: `"v=spf10 include:wrong.example.test"`},
		{Name: "_dmarc.example.test", Type: "CNAME", Value: "example-test._dmarc.hosted.example."},
		{Name: "example-test._dmarc.hosted.example", Type: "TXT", Value: dnsRData(testTXT("example-test._dmarc.hosted.example.", dmarcParts...))},
		{Name: "example-test._dmarc.hosted.example", Type: "TXT", Value: `"v=DMARC2; p=none"`},
		{Name: "unrelated.provider.example", Type: "TXT", Value: `"v=DMARC1; p=none"`},
		{Name: "_mta-sts.example.test", Type: "CNAME", Value: "mta-sts.provider.example."},
		{Name: "mta-sts.provider.example", Type: "TXT", Value: dnsRData(testTXT("mta-sts.provider.example.", mtaSTSParts...))},
		{Name: "_smtp._tls.example.test", Type: "TXT", Value: dnsRData(testTXT("_smtp._tls.example.test.", tlsRPTParts...))},
	}
	policies := map[string][]string{}
	collectPolicies(policies, records, "example.test")
	if len(policies["spf"]) != 1 || policies["spf"][0] != spfValue {
		t.Fatalf("spf policy = %#v, want reconstructed %q", policies["spf"], spfValue)
	}
	if len(policies["dmarc"]) != 1 || policies["dmarc"][0] != dmarcValue {
		t.Fatalf("dmarc policy = %#v, want reconstructed %q", policies["dmarc"], dmarcValue)
	}
	if len(policies["mta_sts"]) != 1 || policies["mta_sts"][0] != strings.Join(mtaSTSParts, "") {
		t.Fatalf("mta-sts policy = %#v", policies["mta_sts"])
	}
	if len(policies["tls_rpt"]) != 1 || policies["tls_rpt"][0] != strings.Join(tlsRPTParts, "") {
		t.Fatalf("tls-rpt policy = %#v", policies["tls_rpt"])
	}
}

func findingForTest(findings []Finding, id string) *Finding {
	for index := range findings {
		if findings[index].ID == id {
			return &findings[index]
		}
	}
	return nil
}

func TestPartialDNSInventoryIsWarningWithEvidence(t *testing.T) {
	report := &DiagnosisReport{DNS: &DNSOperationResult{Inventory: &DNSResult{Records: []DNSRecord{{Name: "example.test", Type: "A", Value: "192.0.2.1"}}}}}
	finding := findingForTest(buildFindings(report, errors.New("10 of 20 DNS inventory queries failed"), nil), "dns.inventory")
	if finding == nil || finding.Severity != SeverityWarning || !strings.Contains(finding.Summary, "1 public DNS records") || !strings.Contains(finding.Summary, "partially failed") {
		t.Fatalf("partial inventory finding = %#v", finding)
	}
	if finding.Evidence["status"] != "partial" || finding.Evidence["records"] != "1" || !strings.Contains(finding.Evidence["error"], "10 of 20") {
		t.Fatalf("partial inventory evidence = %#v", finding.Evidence)
	}

	empty := findingForTest(buildFindings(&DiagnosisReport{}, nil, nil), "dns.inventory")
	if empty == nil || empty.Severity != SeverityError || empty.Evidence["status"] != "unavailable" {
		t.Fatalf("empty inventory finding = %#v", empty)
	}
}

func startSMTPTestServer(t *testing.T, handler func(net.Conn)) (string, uint16, <-chan struct{}) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	host, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan struct{})
	go func() {
		connection, err := listener.Accept()
		close(accepted)
		if err != nil {
			return
		}
		defer connection.Close()
		handler(connection)
	}()
	return host, uint16(port), accepted
}

func TestSMTPProbeRequiresGreetingAndSuccessfulEHLO(t *testing.T) {
	host, port, accepted := startSMTPTestServer(t, func(connection net.Conn) {
		reader := bufio.NewReader(connection)
		_, _ = fmt.Fprint(connection, "220 mail.example.test ESMTP\r\n")
		line, err := reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "EHLO ") {
			return
		}
		_, _ = fmt.Fprint(connection, "250 mail.example.test\r\n")
		_, _ = reader.ReadString('\n')
	})
	probe := probeSMTPPort(context.Background(), host, port, 10, NetworkPolicy{AllowPrivate: true})
	<-accepted
	if !probe.TCPConnected || !probe.Reachable || probe.Error != "" || len(probe.Capabilities) == 0 {
		t.Fatalf("successful SMTP probe = %#v", probe)
	}

	host, port, _ = startSMTPTestServer(t, func(connection net.Conn) {
		reader := bufio.NewReader(connection)
		_, _ = fmt.Fprint(connection, "220 mail.example.test ESMTP\r\n")
		line, err := reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "EHLO ") {
			return
		}
		_, _ = fmt.Fprint(connection, "550 EHLO rejected\r\n")
	})
	probe = probeSMTPPort(context.Background(), host, port, 10, NetworkPolicy{AllowPrivate: true})
	if !probe.TCPConnected || probe.Reachable || !strings.Contains(probe.Error, "did not accept EHLO") {
		t.Fatalf("rejected-EHLO SMTP probe = %#v", probe)
	}

	host, port, _ = startSMTPTestServer(t, func(connection net.Conn) {
		_, _ = fmt.Fprint(connection, "554 unavailable\r\n")
	})
	probe = probeSMTPPort(context.Background(), host, port, 10, NetworkPolicy{AllowPrivate: true})
	if !probe.TCPConnected || probe.Reachable || !strings.Contains(probe.Error, "220 greeting") {
		t.Fatalf("bad-greeting SMTP probe = %#v", probe)
	}
}

func TestSMTPProbeCancellationUnblocksGreetingRead(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		_, _ = io.Copy(io.Discard, server)
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	completed := make(chan MailProbe, 1)
	go func() {
		probe := MailProbe{Host: "127.0.0.1", Preference: 10, TCPConnected: true}
		completed <- probeSMTPExchange(ctx, client, "127.0.0.1", probe)
	}()
	cancel()
	select {
	case probe := <-completed:
		if !probe.TCPConnected || probe.Reachable || probe.Error == "" {
			t.Fatalf("canceled SMTP probe = %#v", probe)
		}
	case <-time.After(750 * time.Millisecond):
		t.Fatal("SMTP probe did not unblock promptly after context cancellation")
	}
}

func TestPort25ConnectFailureIsWarningRatherThanDomainError(t *testing.T) {
	report := &DiagnosisReport{Mail: []MailProbe{
		{Host: "mx1.example.test", Error: "dial timeout"},
		{Host: "mx2.example.test", Error: "connection refused"},
	}}
	finding := findingForTest(buildFindings(report, nil, nil), "mail.smtp")
	if finding == nil || finding.Severity != SeverityWarning || !strings.Contains(finding.Summary, "outbound port 25 may be blocked or unreachable") {
		t.Fatalf("port-25 finding = %#v", finding)
	}
	if finding.Evidence["tcp_connected"] != "0" || finding.Evidence["eligible"] != "2" {
		t.Fatalf("port-25 evidence = %#v", finding.Evidence)
	}
}

func TestUDPSRServiceIsNotProbedOverTCP(t *testing.T) {
	services := advertisedServices([]DNSRecord{{Name: "_sip._udp.example.test", Type: "SRV", Value: "0 5 5060 sip.example.test."}})
	if len(services) != 1 || services[0].Transport != "udp" {
		t.Fatalf("UDP SRV service = %#v", services)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.ParseUint(portText, 10, 16)
	service := services[0]
	service.Target = "127.0.0.1"
	service.Port = uint16(port)
	probe := probeService(context.Background(), service, NetworkPolicy{AllowPrivate: true})
	if probe.Reachable || !strings.Contains(probe.Error, "unsupported transport: udp") || !strings.Contains(probe.Error, "not tested") {
		t.Fatalf("UDP service probe = %#v", probe)
	}
}

func TestSelectDiagnosticAddressesFiltersPolicyBeforeCappingAndKeepsIPv6(t *testing.T) {
	records := []DNSRecord{
		{Name: "example.test", Type: "A", Value: "10.0.0.8"},
		{Name: "example.test", Type: "A", Value: "8.8.8.8"},
		{Name: "example.test", Type: "A", Value: "8.8.4.4"},
		{Name: "example.test", Type: "A", Value: "1.1.1.1"},
		{Name: "example.test", Type: "A", Value: "1.0.0.1"},
		{Name: "example.test", Type: "AAAA", Value: "2001:4860:4860::8888"},
	}
	addresses, warnings := selectDiagnosticAddresses(records, "example.test", 4, NetworkPolicy{})
	if len(addresses) != 4 || len(warnings) != 1 {
		t.Fatalf("addresses = %#v, warnings = %#v", addresses, warnings)
	}
	if addresses[0] != "2001:4860:4860::8888" {
		t.Fatalf("IPv6 was not retained in the capped representative set: %#v", addresses)
	}
	for _, address := range addresses {
		if address == "10.0.0.8" {
			t.Fatalf("private address consumed capped probe capacity: %#v", addresses)
		}
	}

	wwwOnlyIPv6 := append([]DNSRecord(nil), records[:5]...)
	wwwOnlyIPv6 = append(wwwOnlyIPv6, DNSRecord{Name: "www.example.test", Type: "AAAA", Value: "2001:4860:4860::8888"})
	addresses, _ = selectDiagnosticAddresses(wwwOnlyIPv6, "example.test", 4, NetworkPolicy{})
	if len(addresses) != 4 || addresses[3] != "2001:4860:4860::8888" {
		t.Fatalf("IPv6 capacity was not reserved behind four IPv4 answers: %#v", addresses)
	}
}

func TestValidateSTSPolicyAcceptsCRLFAndBlankLines(t *testing.T) {
	policy := "\r\nversion: STSv1\r\nmode: enforce\r\nmx: mail.example.test\r\nmax_age: 86400\r\n\r\n"
	if err := validateSTSPolicy(policy); err != nil {
		t.Fatalf("CRLF MTA-STS policy was rejected: %v", err)
	}
}

type testICMPAddr string

func (address testICMPAddr) Network() string { return "icmp" }
func (address testICMPAddr) String() string  { return string(address) }

func marshalICMPEchoForTest(t *testing.T, echoType icmp.Type, id, sequence int) []byte {
	t.Helper()
	message := icmp.Message{Type: echoType, Body: &icmp.Echo{ID: id, Seq: sequence, Data: []byte("payload")}}
	wire, err := message.Marshal(nil)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestICMPEchoMatchRequiresTypeIDAndSequence(t *testing.T) {
	reply := &icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.Echo{ID: 1234, Seq: 77}}
	if !icmpEchoMatch(reply, ipv4.ICMPTypeEchoReply, 1234, 77) {
		t.Fatal("matching ICMP echo reply was rejected")
	}
	for _, test := range []struct {
		name  string
		reply *icmp.Message
		typ   icmp.Type
		id    int
		seq   int
	}{
		{"nil message", nil, ipv4.ICMPTypeEchoReply, 1234, 77},
		{"wrong type", reply, ipv4.ICMPTypeEcho, 1234, 77},
		{"wrong id", reply, ipv4.ICMPTypeEchoReply, 1235, 77},
		{"wrong sequence", reply, ipv4.ICMPTypeEchoReply, 1234, 78},
		{"wrong body", &icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.TimeExceeded{}}, ipv4.ICMPTypeEchoReply, 1234, 77},
	} {
		if icmpEchoMatch(test.reply, test.typ, test.id, test.seq) {
			t.Fatalf("%s was accepted", test.name)
		}
	}
}

func TestICMPSourceMatchingHandlesIPAndUDPAddresses(t *testing.T) {
	destination := net.ParseIP("192.0.2.10")
	if !icmpSourceMatches(&net.IPAddr{IP: destination}, destination) {
		t.Fatal("IPAddr source did not match")
	}
	if !icmpSourceMatches(&net.UDPAddr{IP: destination, Port: 7}, destination) {
		t.Fatal("UDPAddr source did not match")
	}
	if !icmpSourceMatches(testICMPAddr("192.0.2.10:7"), destination) {
		t.Fatal("host:port string source did not match")
	}
	if !icmpSourceMatches(testICMPAddr("192.0.2.10"), destination) {
		t.Fatal("bare IP string source did not match")
	}
	ipv6Destination := net.ParseIP("2001:db8::10")
	if !icmpSourceMatches(testICMPAddr("[2001:db8::10]:7"), ipv6Destination) {
		t.Fatal("bracketed IPv6 host:port source did not match")
	}
	for _, source := range []net.Addr{
		nil,
		&net.UDPAddr{IP: net.ParseIP("192.0.2.11")},
		testICMPAddr("not-an-ip"),
	} {
		if icmpSourceMatches(source, destination) {
			t.Fatalf("non-matching source %#v was accepted", source)
		}
	}
}

func TestEmbeddedEchoMatchValidatesIPv4Packets(t *testing.T) {
	echo := marshalICMPEchoForTest(t, ipv4.ICMPTypeEcho, 4321, 90)
	header := make([]byte, 20)
	header[0], header[9] = 0x45, 1
	packet := append(append([]byte(nil), header...), echo...)
	if !embeddedEchoMatch(packet, 1, ipv4.ICMPTypeEcho, 4321, 90) {
		t.Fatal("20-byte-IHL embedded IPv4 echo was rejected")
	}
	if embeddedEchoMatch(packet, 1, ipv4.ICMPTypeEcho, 4322, 90) || embeddedEchoMatch(packet, 1, ipv4.ICMPTypeEcho, 4321, 91) {
		t.Fatal("embedded echo with wrong ID or sequence was accepted")
	}

	wideHeader := make([]byte, 24)
	wideHeader[0], wideHeader[9] = 0x46, 1
	widePacket := append(append([]byte(nil), wideHeader...), echo...)
	if !embeddedEchoMatch(widePacket, 1, ipv4.ICMPTypeEcho, 4321, 90) {
		t.Fatal("24-byte-IHL embedded IPv4 echo was rejected")
	}

	corrupt := append([]byte(nil), packet...)
	corrupt[9] = 6
	if embeddedEchoMatch(corrupt, 1, ipv4.ICMPTypeEcho, 4321, 90) {
		t.Fatal("embedded non-ICMP IPv4 packet was accepted")
	}
	corrupt = append([]byte(nil), packet...)
	corrupt[0] = 0x65
	if embeddedEchoMatch(corrupt, 1, ipv4.ICMPTypeEcho, 4321, 90) {
		t.Fatal("embedded non-IPv4 packet was accepted")
	}
	for _, truncated := range [][]byte{packet[:19], packet[:21], widePacket[:23]} {
		if embeddedEchoMatch(truncated, 1, ipv4.ICMPTypeEcho, 4321, 90) {
			t.Fatalf("truncated embedded IPv4 packet of %d bytes was accepted", len(truncated))
		}
	}
}

func TestEmbeddedEchoMatchValidatesIPv6Packets(t *testing.T) {
	echo := marshalICMPEchoForTest(t, ipv6.ICMPTypeEchoRequest, 4321, 91)
	header := make([]byte, 40)
	header[0], header[6] = 0x60, 58
	packet := append(append([]byte(nil), header...), echo...)
	if !embeddedEchoMatch(packet, 58, ipv6.ICMPTypeEchoRequest, 4321, 91) {
		t.Fatal("embedded IPv6 echo was rejected")
	}
	if embeddedEchoMatch(packet, 58, ipv6.ICMPTypeEchoRequest, 4322, 91) || embeddedEchoMatch(packet, 58, ipv6.ICMPTypeEchoRequest, 4321, 92) {
		t.Fatal("embedded IPv6 echo with wrong ID or sequence was accepted")
	}
	corrupt := append([]byte(nil), packet...)
	corrupt[6] = 17
	if embeddedEchoMatch(corrupt, 58, ipv6.ICMPTypeEchoRequest, 4321, 91) {
		t.Fatal("embedded non-ICMPv6 packet was accepted")
	}
	corrupt = append([]byte(nil), packet...)
	corrupt[0] = 0x40
	if embeddedEchoMatch(corrupt, 58, ipv6.ICMPTypeEchoRequest, 4321, 91) {
		t.Fatal("embedded non-IPv6 packet was accepted")
	}
	if embeddedEchoMatch(packet[:47], 58, ipv6.ICMPTypeEchoRequest, 4321, 91) {
		t.Fatal("truncated embedded IPv6 packet was accepted")
	}
}

func TestExpectedICMPEchoIDUsesNonzeroUDPPortOnly(t *testing.T) {
	if got := expectedICMPEchoID(&net.UDPAddr{Port: 32123}, 4321); got != 32123 {
		t.Fatalf("UDP local port echo ID = %d", got)
	}
	for _, local := range []net.Addr{
		nil,
		&net.UDPAddr{Port: 0},
		&net.IPAddr{IP: net.ParseIP("192.0.2.1")},
		testICMPAddr("192.0.2.1:32123"),
	} {
		if got := expectedICMPEchoID(local, 4321); got != 4321 {
			t.Fatalf("expectedICMPEchoID(%T) = %d, want original echo ID", local, got)
		}
	}
}

func TestTruncateFindingEvidenceIsRuneSafe(t *testing.T) {
	value := strings.Repeat("a", 508) + "é" + strings.Repeat("b", 100)
	truncated := truncateFindingEvidence(value)
	if !utf8.ValidString(truncated) || len(truncated) > 512 {
		t.Fatalf("truncated evidence is invalid or oversized (%d bytes): %q", len(truncated), truncated)
	}
	if want := strings.Repeat("a", 508) + "..."; truncated != want {
		t.Fatalf("truncated evidence = %q, want %q", truncated, want)
	}
	ascii := strings.Repeat("x", 600)
	if truncated = truncateFindingEvidence(ascii); len(truncated) != 512 || !strings.HasSuffix(truncated, "...") {
		t.Fatalf("ASCII truncation length = %d", len(truncated))
	}
	exact := strings.Repeat("y", 512)
	if got := truncateFindingEvidence(exact); got != exact {
		t.Fatal("512-byte evidence was unnecessarily truncated")
	}
}

func TestDiagnosticHTTPProbeRecordsConnectedAddressAndReusesTransport(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Server", "whodis-test/1.0")
		writer.WriteHeader(http.StatusOK)
		if request.Method != http.MethodHead {
			_, _ = writer.Write([]byte("<html><title>Test</title></html>"))
		}
	}))
	defer server.Close()

	var dials atomic.Int32
	baseDialer := &net.Dialer{Timeout: time.Second}
	dialer := policyDialer{
		Policy:      NetworkPolicy{AllowPrivate: true},
		Timeout:     time.Second,
		Description: "diagnostic destination",
		DialFunc: func(ctx context.Context, network, address string) (net.Conn, error) {
			dials.Add(1)
			return baseDialer.DialContext(ctx, network, address)
		},
	}
	transport := newDiagnosticTransport(dialer, 2*time.Second)
	defer transport.CloseIdleConnections()

	firstProbe, _, err := probeHTTPWithTransport(context.Background(), server.URL, transport, dialer, false)
	if err != nil {
		t.Fatalf("first probeHTTPWithTransport failed: %v", err)
	}
	if !firstProbe.Healthy || firstProbe.Status != http.StatusOK || firstProbe.Address != server.Listener.Addr().String() {
		t.Fatalf("first HTTP probe = %#v, want address %q", firstProbe, server.Listener.Addr().String())
	}

	var reused atomic.Bool
	traceCtx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Reused {
				reused.Store(true)
			}
		},
	})
	secondProbe, _, err := probeHTTPWithTransport(traceCtx, server.URL, transport, dialer, true)
	if err != nil {
		t.Fatalf("second probeHTTPWithTransport failed: %v", err)
	}
	if !secondProbe.Healthy || secondProbe.Status != http.StatusOK || secondProbe.Address != server.Listener.Addr().String() {
		t.Fatalf("second HTTP probe = %#v, want address %q", secondProbe, server.Listener.Addr().String())
	}
	if dials.Load() != 1 || !reused.Load() {
		t.Fatalf("expected pooled transport reuse across two probes: dials=%d reused=%v", dials.Load(), reused.Load())
	}
}

func TestDiagnoseNormalizesMixedCaseDomainForSharedHomepageCapture(t *testing.T) {
	dns := investigationDNSFixture{
		query: func(name string, _ DNSOptions) (*DNSOperationResult, error) {
			return &DNSOperationResult{Messages: []DNSMessage{{
				Name:   name,
				Answer: []DNSRecord{{Name: name, Type: "A", Value: "127.0.0.1"}},
			}}}, nil
		},
	}
	provider := newNativeDiagnoseProvider(dns, NetworkPolicy{}, nil)
	shared := newSharedHomepageObservation("Example.TEST.")
	ctx := withSharedHomepage(context.Background(), shared)

	report, err := provider.Diagnose(ctx, "Example.TEST.", DiagnoseOptions{
		DNS:     DNSOptions{Resolvers: []string{"1.1.1.1"}},
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("Diagnose failed: %v", err)
	}
	if report.Domain != "example.test" {
		t.Fatalf("report.Domain = %q, want example.test", report.Domain)
	}
	_, _, attempted := shared.result()
	if !attempted {
		t.Fatal("mixed-case/trailing-dot domain did not match shared homepage capture endpoint")
	}
	wantURLs := []string{
		"http://example.test/",
		"http://www.example.test/",
		"https://example.test/",
		"https://www.example.test/",
	}
	if len(report.HTTP) != len(wantURLs) {
		t.Fatalf("HTTP probes = %#v, want %v", report.HTTP, wantURLs)
	}
	for index, want := range wantURLs {
		if report.HTTP[index].URL != want {
			t.Fatalf("report.HTTP[%d].URL = %q, want %q", index, report.HTTP[index].URL, want)
		}
	}
}

func TestDiagnosticHostResolverUsesConfiguredDNSProvider(t *testing.T) {
	var seenOptions DNSOptions
	dns := investigationDNSFixture{query: func(name string, options DNSOptions) (*DNSOperationResult, error) {
		seenOptions = options
		return &DNSOperationResult{Messages: []DNSMessage{{
			Name: name,
			Answer: []DNSRecord{
				{Name: name, Type: "A", Value: "93.184.216.34"},
				{Name: name, Type: "AAAA", Value: "2606:2800:220:1:248:1893:25c8:1946"},
			},
		}}}, nil
	}}
	if resolver := diagnosticHostResolver(dns, DNSOptions{}); resolver != nil {
		t.Fatal("expected nil resolver callback when no explicit resolvers are configured")
	}
	resolver := diagnosticHostResolver(dns, DNSOptions{Resolvers: []string{"1.1.1.1"}, Globalping: true})
	if resolver == nil {
		t.Fatal("expected custom resolver callback when explicit resolvers are configured")
	}
	addresses, err := resolver(context.Background(), "example.test")
	if err != nil {
		t.Fatalf("custom resolver returned error: %v", err)
	}
	want := []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946")}
	if len(addresses) != len(want) || addresses[0] != want[0] || addresses[1] != want[1] {
		t.Fatalf("resolved addresses = %v, want %v", addresses, want)
	}
	if seenOptions.Globalping || strings.Join(seenOptions.Types, ",") != "A,AAAA" {
		t.Fatalf("resolver query options = %#v", seenOptions)
	}
}

func TestRecursiveSPFBudgetsAndSyntax(t *testing.T) {
	dns := investigationDNSFixture{queries: map[string][]DNSRecord{
		"a.test":    {{Name: "a.test", Type: "TXT", Value: "v=spf1 redirect=b.test"}},
		"b.test":    {{Name: "b.test", Type: "TXT", Value: "v=spf1 include:example.test -all"}},
		"ok.test":   {{Name: "ok.test", Type: "TXT", Value: "v=spf1 ip6:2001:db8::/32 ?all"}},
		"live.test": {{Name: "live.test", Type: "A", Value: "192.0.2.2"}},
	}}
	d := policyDNS{dns, DNSOptions{}}
	for _, tc := range []struct {
		value         string
		lookups, void int
		failure       string
	}{
		{"include:a.test", 3, 0, "loop"},
		{"a mx exists:void.test", 3, 3, "void"},
		{strings.Repeat("a:live.test ", 10) + "-all", 10, 0, ""},
		{strings.Repeat("a:live.test ", 11) + "-all", 11, 0, "10 DNS"},
		{"ptr mx:example.test/24//64 ~all", 2, 1, ""},
		{"exists:%{l/}.example.test a:%{l/}.example.test/24//64 -all", 2, 0, ""},
		{"exists:%{l/}.example.test/24", 0, 0, "invalid"},
		{"ip4:999.0.0.2", 0, 0, "invalid"},
		{"mx/33", 0, 0, "invalid"},
		{"redirect=ok.test redirect=ok.test", 0, 0, "duplicate"},
		{"bogus", 0, 0, "invalid"},
		{"-all redirect=a.test", 0, 0, ""},
	} {
		result := d.analyzeSPF(t.Context(), "example.test", []string{"v=spf1 " + tc.value})
		if result.Lookups != tc.lookups || result.VoidLookups != tc.void || result.PermError != (tc.failure != "") || !strings.Contains(result.Error, tc.failure) {
			t.Errorf("%s: %#v", tc.value, result)
		}
	}
	duplicate := d.analyzeSPF(t.Context(), "example.test", []string{"v=spf1 -all", "v=spf1 ~all"})
	if !duplicate.PermError {
		t.Fatal(duplicate)
	}
	a := d.analyzeSPF(t.Context(), "example.test", []string{"v=spf1 include:ok.test +all"})
	if len(a.UnsafeAll) != 2 || a.Error != "" {
		t.Fatal(a)
	}
}

func TestDMARCReportAuthorization(t *testing.T) {
	calls := 0
	d := policyDNS{investigationDNSFixture{query: func(name string, opts DNSOptions) (*DNSOperationResult, error) {
		calls++
		if opts.Globalping || name != "example.test._report._dmarc.outside.test" {
			t.Fatal(name, opts)
		}
		return &DNSOperationResult{Messages: []DNSMessage{{Answer: []DNSRecord{{Name: name, Type: "TXT", Value: "v=DMARC1;"}}}}}, nil
	}}, DNSOptions{Globalping: true}}
	a := d.analyzeDMARC(t.Context(), "example.test", []string{"v=DMARC1; p=none; sp=reject; pct=80; adkim=s; aspf=r; rua=mailto:x@sub.example.test,mailto:y@outside.test!5m; ruf=mailto:x@outside.test; fo=1:d; ri=7200"})
	if calls != 1 || a.ReportAuth["outside.test"] != "authorized" || a.Pct != 80 || a.RI != 7200 || a.FO != "1:d" || a.SubdomainPolicy != "reject" || !hasFinding(a.findings(), "mail.dmarc.policy") || !hasFinding(a.findings(), "mail.dmarc.alignment") {
		t.Fatal(a)
	}
	for _, invalid := range []string{"v=DMARC1", "v=DMARC1;p=x", "v=DMARC1;p=reject;pct=101", "v=DMARC1;p=reject;adkim=q"} {
		if parsed := parseDMARC(invalid); len(parsed.Errors) == 0 || hasFinding(parsed.findings(), "mail.dmarc.alignment") {
			t.Error(invalid)
		}
	}
}

func TestNullMXAndSTSMismatch(t *testing.T) {
	records := []DNSRecord{{Name: "example.test", Type: "MX", Value: "0 ."}}
	if !hasNullMX(records, "example.test") || len(mailExchangers(records, "example.test", 3)) != 0 {
		t.Fatal(records)
	}
	if hasNullMX(append(records, DNSRecord{Name: "example.test", Type: "MX", Value: "1 mail.example.test."}), "example.test") {
		t.Fatal("mixed null MX")
	}
	findings := stsFindings("version: STSv1\nmode: testing\nmax_age: 0\nmx: *.Example.test\nmx: exact.test", []mailExchanger{{host: "mx.example.test"}, {host: "exact.test"}, {host: "a.b.example.test"}, {host: "example.test"}})
	if len(findings) != 3 || findings[0].Severity != SeverityWarning || findings[1].Evidence["host"] != "a.b.example.test" {
		t.Fatal(findings)
	}
}

func TestTLSMetadataSurvivesVerificationFailureAndMatchesTLSA(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	addr := server.Listener.Addr().(*net.TCPAddr)
	p := probeTLS(t.Context(), "127.0.0.1", uint16(addr.Port), NetworkPolicy{AllowPrivate: true})
	if p.Verified || p.Error == "" || p.Issuer == "" || p.Subject == "" || p.Version == "" || p.CipherSuite == "" || len(p.ChainSubjects) == 0 || len(p.DNSNames) == 0 || p.NotAfter.IsZero() || p.NotBefore.IsZero() {
		t.Fatalf("%+v", p)
	}
	expired := *server.Certificate()
	expired.NotAfter = time.Now().Add(-time.Hour)
	p = TLSProbe{ServerName: "example.test"}
	err := p.inspectionConfig().VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{&expired}, NegotiatedProtocol: "h2", OCSPResponse: []byte{1}, SignedCertificateTimestamps: [][]byte{{1}, {2}}})
	if err == nil || p.Error == "" || p.Error != err.Error() || p.Verified || p.ALPN != "h2" || !p.OCSPStapled || p.SCTCount != 2 || p.NotAfter != expired.NotAfter {
		t.Fatal(err, p)
	}
	if !hasFinding(caaFindings(p, []DNSRecord{{Name: "example.test", Type: "CAA", Value: `0 issue "letsencrypt.org"`}}), "tls.caa.mismatch") {
		t.Fatal("missing CAA finding")
	}
	dns := investigationDNSFixture{query: func(name string, opts DNSOptions) (*DNSOperationResult, error) {
		if opts.Globalping || !opts.EDNS.DNSSEC || opts.Types[0] != "TLSA" {
			t.Fatal(opts)
		}
		value := fmt.Sprintf("3 1 1 %x", sha256.Sum256(expired.RawSubjectPublicKeyInfo))
		if strings.HasPrefix(name, "_25.") {
			value = fmt.Sprintf("3 0 1 %x", sha256.Sum256([]byte("other")))
		}
		return &DNSOperationResult{Messages: []DNSMessage{{DNSSEC: "secure", Answer: []DNSRecord{{Name: name, Type: "TLSA", Value: value}}}}}, nil
	}}
	report := DiagnosisReport{TLS: []TLSProbe{p}, Mail: []MailProbe{{Host: "mx.test", TLS: &p}}, TLSA: policyDNS{dns, DNSOptions{Globalping: true}}.lookupTLSA(t.Context(), "example.test", []mailExchanger{{host: "mx.test"}})}
	matchTLSA(&report)
	if len(report.TLSA) != 2 || !report.TLSA[0].Authenticated || !*report.TLSA[0].Matched || *report.TLSA[1].Matched {
		t.Fatal(report.TLSA)
	}
}

func TestTLSARolloverAndTrustAnchors(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	root := server.Certificate()
	leaf := &x509.Certificate{Raw: []byte("leaf")}
	const web = "_443._tcp.example.test"
	const mail = "_25._tcp.mx.test"
	record := func(owner string, usage int, raw []byte) TLSAObservation {
		return parseTLSA(owner, fmt.Sprintf("%d 0 1 %x", usage, sha256.Sum256(raw)), true)
	}
	report := DiagnosisReport{
		TLS:  []TLSProbe{{ServerName: "example.test", chain: []*x509.Certificate{leaf}, verifiedChains: [][]*x509.Certificate{{leaf, root}}}},
		Mail: []MailProbe{{Host: "mx.test", TLS: &TLSProbe{chain: []*x509.Certificate{root}}}},
		TLSA: []TLSAObservation{
			record(web, 3, []byte("next key")), record(web, 3, leaf.Raw),
			record(web, 0, root.Raw), record(web, 2, root.Raw),
			record(mail, 3, []byte("different key")),
		},
	}
	matchTLSA(&report)
	findings := tlsaFindings(report.TLSA)
	for i, want := range []bool{false, true, true, true, false} {
		if got := report.TLSA[i].Matched; got == nil || *got != want {
			t.Errorf("TLSA %d: %+v", i, report.TLSA[i])
		}
		if (findings[i].Severity == SeverityWarning) != (i == 4) {
			t.Error(findings[i])
		}
	}
	report.TLSA = []TLSAObservation{record(mail, 2, root.Raw), record(mail, 0, root.Raw)}
	matchTLSA(&report)
	if got := report.TLSA[0].Matched; got == nil || !*got || report.TLSA[1].Matched != nil {
		t.Fatal(report.TLSA)
	}
}

func TestHTTPProtocolDirectives(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=3600; includeSubDomains; preload")
		w.Header().Set("Alt-Svc", `h2=":443", h3=":443"; ma=86400`)
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	policy := NetworkPolicy{AllowPrivate: true}
	p, _, err := probeHTTPWithTransport(t.Context(), server.URL, server.Client().Transport.(*http.Transport), policyDialer{Policy: policy}, false)
	if err != nil || p.HSTSMaxAge == nil || *p.HSTSMaxAge != 3600 || !p.HSTSIncludeSubDomains || !p.HSTSPreload || !p.HTTP3 {
		t.Fatal(err, p)
	}
	plain := httptest.NewServer(handler)
	defer plain.Close()
	p = probeHTTP(t.Context(), plain.URL, policy)
	if p.HSTSMaxAge != nil || p.HSTSIncludeSubDomains || p.HSTSPreload || !p.HTTP3 {
		t.Fatal(p)
	}
}
