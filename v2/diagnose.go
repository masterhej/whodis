package whodis

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/net/icmp"
	"golang.org/x/net/publicsuffix"
)

const (
	defaultDiagnoseTimeout = 20 * time.Second
	maximumProbeAddresses  = 4
	maximumMailExchangers  = 3
)

// DiagnoseOptions controls bounded, domain-derived connectivity checks. Ports
// are obtained from established protocols and advertised DNS service records;
// this API is intentionally not a general-purpose port scanner.
type DiagnoseOptions struct {
	DNS          DNSOptions    `json:"dns,omitempty" yaml:"dns,omitempty"`
	Timeout      time.Duration `json:"-" yaml:"-"`
	Trace        bool          `json:"trace,omitempty" yaml:"trace,omitempty"`
	Remote       bool          `json:"remote,omitempty" yaml:"remote,omitempty"`
	MaxAddresses int           `json:"max_addresses,omitempty" yaml:"max_addresses,omitempty"`
}

// AddressProbe captures one bounded reachability check.
type AddressProbe struct {
	Address   string        `json:"address" yaml:"address"`
	Network   string        `json:"network" yaml:"network"`
	Method    string        `json:"method" yaml:"method"`
	Port      uint16        `json:"port,omitempty" yaml:"port,omitempty"`
	Reachable bool          `json:"reachable" yaml:"reachable"`
	Duration  time.Duration `json:"duration_ns" yaml:"duration_ns"`
	Error     string        `json:"error,omitempty" yaml:"error,omitempty"`
}

// HTTPProbe captures one HTTP endpoint and its final response.
type HTTPProbe struct {
	HSTSMaxAge            *uint64       `json:"hsts_max_age,omitempty" yaml:"hsts_max_age,omitempty"`
	HSTSIncludeSubDomains bool          `json:"hsts_include_subdomains,omitempty" yaml:"hsts_include_subdomains,omitempty"`
	HSTSPreload           bool          `json:"hsts_preload,omitempty" yaml:"hsts_preload,omitempty"`
	HTTP3                 bool          `json:"http3,omitempty" yaml:"http3,omitempty"`
	URL                   string        `json:"url" yaml:"url"`
	Address               string        `json:"address,omitempty" yaml:"address,omitempty"`
	Status                int           `json:"status,omitempty" yaml:"status,omitempty"`
	FinalURL              string        `json:"final_url,omitempty" yaml:"final_url,omitempty"`
	Redirects             []string      `json:"redirects,omitempty" yaml:"redirects,omitempty"`
	Duration              time.Duration `json:"duration_ns" yaml:"duration_ns"`
	Server                string        `json:"server,omitempty" yaml:"server,omitempty"`
	Healthy               bool          `json:"healthy" yaml:"healthy"`
	Error                 string        `json:"error,omitempty" yaml:"error,omitempty"`
	policyBlocked         bool
}

// TLSProbe captures the negotiated TLS identity and protocol.
type TLSProbe struct {
	ChainSubjects  []string `json:"chain_subjects,omitempty" yaml:"chain_subjects,omitempty"`
	OCSPStapled    bool     `json:"ocsp_stapled" yaml:"ocsp_stapled"`
	SCTCount       int      `json:"sct_count" yaml:"sct_count"`
	chain          []*x509.Certificate
	verifiedChains [][]*x509.Certificate
	Address        string        `json:"address" yaml:"address"`
	ServerName     string        `json:"server_name" yaml:"server_name"`
	Version        string        `json:"version,omitempty" yaml:"version,omitempty"`
	CipherSuite    string        `json:"cipher_suite,omitempty" yaml:"cipher_suite,omitempty"`
	ALPN           string        `json:"alpn,omitempty" yaml:"alpn,omitempty"`
	Subject        string        `json:"subject,omitempty" yaml:"subject,omitempty"`
	Issuer         string        `json:"issuer,omitempty" yaml:"issuer,omitempty"`
	DNSNames       []string      `json:"dns_names,omitempty" yaml:"dns_names,omitempty"`
	NotBefore      time.Time     `json:"not_before,omitempty" yaml:"not_before,omitempty"`
	NotAfter       time.Time     `json:"not_after,omitempty" yaml:"not_after,omitempty"`
	Duration       time.Duration `json:"duration_ns" yaml:"duration_ns"`
	Verified       bool          `json:"verified" yaml:"verified"`
	Error          string        `json:"error,omitempty" yaml:"error,omitempty"`
	policyBlocked  bool
}

// MailProbe captures one MX SMTP greeting and advertised capabilities.
type MailProbe struct {
	TLS           *TLSProbe     `json:"tls,omitempty" yaml:"tls,omitempty"`
	Host          string        `json:"host" yaml:"host"`
	Preference    uint16        `json:"preference" yaml:"preference"`
	Address       string        `json:"address,omitempty" yaml:"address,omitempty"`
	TCPConnected  bool          `json:"tcp_connected" yaml:"tcp_connected"`
	Reachable     bool          `json:"reachable" yaml:"reachable"`
	Greeting      string        `json:"greeting,omitempty" yaml:"greeting,omitempty"`
	Capabilities  []string      `json:"capabilities,omitempty" yaml:"capabilities,omitempty"`
	STARTTLS      bool          `json:"starttls" yaml:"starttls"`
	TLSVerified   bool          `json:"tls_verified,omitempty" yaml:"tls_verified,omitempty"`
	TLSVersion    string        `json:"tls_version,omitempty" yaml:"tls_version,omitempty"`
	Duration      time.Duration `json:"duration_ns" yaml:"duration_ns"`
	Error         string        `json:"error,omitempty" yaml:"error,omitempty"`
	policyBlocked bool
}

// ServiceProbe captures a DNS-advertised SRV, SVCB, or HTTPS service.
type ServiceProbe struct {
	Source        string        `json:"source" yaml:"source"`
	Name          string        `json:"name" yaml:"name"`
	Target        string        `json:"target" yaml:"target"`
	Port          uint16        `json:"port" yaml:"port"`
	Transport     string        `json:"transport" yaml:"transport"`
	Reachable     bool          `json:"reachable" yaml:"reachable"`
	Duration      time.Duration `json:"duration_ns" yaml:"duration_ns"`
	Error         string        `json:"error,omitempty" yaml:"error,omitempty"`
	policyBlocked bool
}

// PathHop is one hop from an explicitly requested local network path trace.
type PathHop struct {
	Hop      int           `json:"hop" yaml:"hop"`
	Address  string        `json:"address,omitempty" yaml:"address,omitempty"`
	Duration time.Duration `json:"duration_ns,omitempty" yaml:"duration_ns,omitempty"`
	Reached  bool          `json:"reached" yaml:"reached"`
	Error    string        `json:"error,omitempty" yaml:"error,omitempty"`
}

// DiagnosisReport is the structured output of the bounded diagnosis engine.
type DiagnosisReport struct {
	RemoteProbes []RemoteProbeMeasurement `json:"remote_probes,omitempty" yaml:"remote_probes,omitempty"`
	SPF          *SPFAnalysis             `json:"spf,omitempty" yaml:"spf,omitempty"`
	DMARC        *DMARCAnalysis           `json:"dmarc,omitempty" yaml:"dmarc,omitempty"`
	NullMX       bool                     `json:"null_mx,omitempty" yaml:"null_mx,omitempty"`
	TLSA         []TLSAObservation        `json:"tlsa,omitempty" yaml:"tlsa,omitempty"`
	Domain       string                   `json:"domain" yaml:"domain"`
	DNS          *DNSOperationResult      `json:"dns,omitempty" yaml:"dns,omitempty"`
	Delegation   *DNSOperationResult      `json:"delegation,omitempty" yaml:"delegation,omitempty"`
	Reachability []AddressProbe           `json:"reachability,omitempty" yaml:"reachability,omitempty"`
	HTTP         []HTTPProbe              `json:"http,omitempty" yaml:"http,omitempty"`
	TLS          []TLSProbe               `json:"tls,omitempty" yaml:"tls,omitempty"`
	Mail         []MailProbe              `json:"mail,omitempty" yaml:"mail,omitempty"`
	Services     []ServiceProbe           `json:"services,omitempty" yaml:"services,omitempty"`
	Path         []PathHop                `json:"path,omitempty" yaml:"path,omitempty"`
	Policies     map[string][]string      `json:"policies,omitempty" yaml:"policies,omitempty"`
	Findings     []Finding                `json:"findings,omitempty" yaml:"findings,omitempty"`
	Warnings     []string                 `json:"warnings,omitempty" yaml:"warnings,omitempty"`
}

type nativeDiagnoseProvider struct {
	dns           DNSProvider
	networkPolicy NetworkPolicy
	probeSlots    chan struct{}
}

func newNativeDiagnoseProvider(dns DNSProvider, policy NetworkPolicy, probeSlots chan struct{}) DiagnoseProvider {
	if probeSlots == nil {
		probeSlots = make(chan struct{}, 32)
	}
	return &nativeDiagnoseProvider{dns: dns, networkPolicy: policy, probeSlots: probeSlots}
}

func (provider *nativeDiagnoseProvider) acquireProbe(ctx context.Context) (func(), bool) {
	select {
	case provider.probeSlots <- struct{}{}:
		return func() { <-provider.probeSlots }, true
	case <-ctx.Done():
		return func() {}, false
	}
}

func diagnosticAddresses(addresses []string, policy NetworkPolicy) ([]string, []string) {
	allowed := make([]string, 0, len(addresses))
	var warnings []string
	for _, value := range addresses {
		address, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("diagnostic address %q is invalid", value))
			continue
		}
		address = address.Unmap()
		if !policy.AllowPrivate && !publicNetworkAddress(address) {
			warnings = append(warnings, fmt.Sprintf("diagnostic destination %s is non-public and was blocked; use --allow-private for managed internal targets", address))
			continue
		}
		allowed = appendUniqueOrderedString(allowed, address.String())
	}
	return allowed, uniqueStrings(warnings)
}

func (provider *nativeDiagnoseProvider) Diagnose(ctx context.Context, domain string, options DiagnoseOptions) (*DiagnosisReport, error) {
	timeout := options.Timeout
	if timeout <= 0 {
		timeout = defaultDiagnoseTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	maximumAddresses := options.MaxAddresses
	if maximumAddresses == 0 {
		maximumAddresses = maximumProbeAddresses
	}
	if maximumAddresses < 1 || maximumAddresses > 16 {
		return nil, lookupError(ErrorInvalidInput, "max diagnostic addresses must be between 1 and 16", nil)
	}

	domain = normalizeDNSName(domain)
	report := &DiagnosisReport{Domain: domain, Policies: make(map[string][]string)}
	resolve := diagnosticHostResolver(provider.dns, options.DNS)
	dialer := policyDialer{
		Policy:      provider.networkPolicy,
		Timeout:     4 * time.Second,
		Description: "diagnostic destination",
		Resolve:     resolve,
	}
	httpTransport := newDiagnosticTransport(dialer, 6*time.Second)
	defer httpTransport.CloseIdleConnections()

	var mutex sync.Mutex
	var group sync.WaitGroup
	homepageCapture := sharedHomepageFromContext(ctx)
	for _, hostname := range uniqueStrings([]string{domain, "www." + domain}) {
		hostname := hostname
		for _, scheme := range []string{"https", "http"} {
			scheme := scheme
			endpoint := scheme + "://" + hostname + "/"
			capture := homepageCapture != nil && endpoint == homepageCapture.primaryEndpoint
			group.Add(1)
			go func() {
				defer group.Done()
				release, acquired := provider.acquireProbe(ctx)
				if !acquired {
					return
				}
				defer release()
				probe, observation, obsErr := probeHTTPWithTransport(ctx, endpoint, httpTransport, dialer, capture)
				if capture {
					homepageCapture.record(endpoint, observation, obsErr)
				}
				mutex.Lock()
				report.HTTP = append(report.HTTP, probe)
				if probe.policyBlocked {
					report.Warnings = append(report.Warnings, probe.Error)
				}
				mutex.Unlock()
			}()
		}
		group.Add(1)
		go func() {
			defer group.Done()
			release, acquired := provider.acquireProbe(ctx)
			if !acquired {
				return
			}
			defer release()
			tlsProbe := probeTLSWithDialer(ctx, hostname, 443, dialer)
			mutex.Lock()
			report.TLS = append(report.TLS, tlsProbe)
			if tlsProbe.policyBlocked {
				report.Warnings = append(report.Warnings, tlsProbe.Error)
			}
			mutex.Unlock()
		}()
	}

	inventoryOptions := options.DNS
	inventoryOptions.Types = nil
	inventoryOptions.EDNS.DNSSEC = true
	if options.Remote {
		inventoryOptions.Globalping = true
		group.Go(func() {
			probes, err := queryGlobalpingProbes(ctx, domain, options.DNS)
			report.RemoteProbes = probes
			if err != nil {
				mutex.Lock()
				report.Warnings = append(report.Warnings, err.Error())
				mutex.Unlock()
			}
		})
	}
	traceOptions := options.DNS
	traceOptions.Types = []string{"NS"}
	traceOptions.EDNS.DNSSEC = true
	inventory, inventoryErr, delegation, delegationErr := parallel2(
		func() (*DNSOperationResult, error) {
			return provider.dns.Inventory(ctx, domain, inventoryOptions)
		},
		func() (*DNSOperationResult, error) {
			return provider.dns.Trace(ctx, domain, traceOptions)
		},
	)
	report.DNS = inventory
	report.Delegation = delegation
	records := []DNSRecord(nil)
	if inventory != nil && inventory.Inventory != nil {
		records = inventory.Inventory.Records
	}

	addresses, addressWarnings := selectDiagnosticAddresses(records, domain, maximumAddresses, provider.networkPolicy)
	mutex.Lock()
	if inventoryErr != nil {
		report.Warnings = append(report.Warnings, inventoryErr.Error())
	}
	if delegationErr != nil {
		report.Warnings = append(report.Warnings, delegationErr.Error())
	}
	report.Warnings = append(report.Warnings, addressWarnings...)
	mutex.Unlock()

	mx := mailExchangers(records, domain, maximumMailExchangers)
	services := advertisedServices(records)
	collectPolicies(report.Policies, records, domain)
	report.NullMX = hasNullMX(records, domain)
	checks := policyDNS{provider.dns, options.DNS}
	spf, dmarc := report.Policies["spf"], report.Policies["dmarc"]
	group.Go(func() { report.SPF = checks.analyzeSPF(ctx, domain, spf) })
	group.Go(func() { report.DMARC = checks.analyzeDMARC(ctx, domain, dmarc) })
	group.Go(func() { report.TLSA = checks.lookupTLSA(ctx, domain, mx) })

	if len(report.Policies["mta_sts"]) > 0 {
		group.Add(1)
		go func() {
			defer group.Done()
			release, acquired := provider.acquireProbe(ctx)
			if !acquired {
				return
			}
			defer release()
			policy, policyErr := fetchMTAStsPolicyWithTransport(ctx, domain, httpTransport, dialer)
			mutex.Lock()
			if policyErr != nil {
				report.Warnings = append(report.Warnings, policyErr.Error())
			} else {
				report.Policies["mta_sts_policy"] = []string{policy}
			}
			mutex.Unlock()
		}()
	}
	for _, address := range addresses {
		address := address
		group.Add(1)
		go func() {
			defer group.Done()
			release, acquired := provider.acquireProbe(ctx)
			if !acquired {
				return
			}
			defer release()
			probe := probeReachability(ctx, address)
			mutex.Lock()
			report.Reachability = append(report.Reachability, probe)
			mutex.Unlock()
		}()
	}
	for _, exchanger := range mx {
		exchanger := exchanger
		group.Add(1)
		go func() {
			defer group.Done()
			release, acquired := provider.acquireProbe(ctx)
			if !acquired {
				return
			}
			defer release()
			probe := probeSMTPWithDialer(ctx, exchanger.host, exchanger.preference, dialer)
			mutex.Lock()
			report.Mail = append(report.Mail, probe)
			if probe.policyBlocked {
				report.Warnings = append(report.Warnings, probe.Error)
			}
			mutex.Unlock()
		}()
	}
	for _, advertised := range services {
		advertised := advertised
		group.Add(1)
		go func() {
			defer group.Done()
			release, acquired := provider.acquireProbe(ctx)
			if !acquired {
				return
			}
			defer release()
			probe := probeServiceWithDialer(ctx, advertised, dialer)
			mutex.Lock()
			report.Services = append(report.Services, probe)
			if probe.policyBlocked {
				report.Warnings = append(report.Warnings, probe.Error)
			}
			mutex.Unlock()
		}()
	}
	group.Wait()

	if options.Trace && len(addresses) > 0 {
		if release, acquired := provider.acquireProbe(ctx); acquired {
			path, pathErr := traceNetworkPath(ctx, addresses[0], 20)
			release()
			report.Path = path
			if pathErr != nil {
				report.Warnings = append(report.Warnings, pathErr.Error())
			}
		}
	}
	report.Warnings = uniqueStrings(report.Warnings)
	sortDiagnosis(report)
	matchTLSA(report)
	report.Findings = buildFindings(report, inventoryErr, delegationErr)
	if len(records) == 0 && ctx.Err() != nil {
		return report, ctx.Err()
	}
	return report, nil
}

func fetchMTAStsPolicyWithTransport(ctx context.Context, domain string, transport *http.Transport, dialer policyDialer) (string, error) {
	endpoint := "https://mta-sts." + normalizeDNSName(domain) + "/.well-known/mta-sts.txt"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("User-Agent", productUserAgent())
	response, err := newSTSClientWithTransport(transport, dialer).Do(request)
	if err != nil {
		return "", fmt.Errorf("MTA-STS policy fetch failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("MTA-STS policy returned HTTP %s", response.Status)
	}
	payload, err := readLimitedBody(response.Body, 64<<10)
	if err != nil {
		return "", err
	}
	policy := strings.TrimSpace(string(payload))
	if err := validateSTSPolicy(policy); err != nil {
		return "", err
	}
	return policy, nil
}

func newSTSClient(networkPolicy NetworkPolicy) *http.Client {
	dialer := policyDialer{Policy: networkPolicy, Timeout: 4 * time.Second, Description: "diagnostic destination"}
	return newSTSClientWithTransport(nil, dialer)
}

func newSTSClientWithTransport(transport *http.Transport, dialer policyDialer) *http.Client {
	client := newDiagnosticHTTPClientWithTransport(transport, dialer, 6*time.Second, 5, nil)
	previous := client.CheckRedirect
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if next.URL.Scheme != "https" {
			return fmt.Errorf("MTA-STS requires HTTPS")
		}
		return previous(next, via)
	}
	return client
}

func validateSTSPolicy(policy string) error {
	fields := map[string]string{}
	hasMX := false
	for _, line := range strings.Split(policy, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			return fmt.Errorf("invalid MTA-STS field")
		}
		value = strings.TrimSpace(value)
		switch key {
		case "mx":
			hasMX = hasMX || value != ""
		case "mode", "version", "max_age":
			if _, exists := fields[key]; exists {
				return fmt.Errorf("duplicate MTA-STS field %s", key)
			}
			fields[key] = value
		}
	}
	if fields["version"] != "STSv1" {
		return fmt.Errorf("invalid MTA-STS version")
	}
	switch fields["mode"] {
	case "none":
	case "testing", "enforce":
		if !hasMX {
			return fmt.Errorf("missing MTA-STS mx")
		}
	default:
		return fmt.Errorf("invalid MTA-STS mode")
	}
	if _, err := strconv.ParseUint(fields["max_age"], 10, 64); err != nil {
		return fmt.Errorf("invalid MTA-STS max_age")
	}
	return nil
}

func representativeAddresses(records []DNSRecord, domain string, maximum int) []string {
	return capRepresentativeAddresses(representativeAddressCandidates(records, domain), maximum)
}

func capRepresentativeAddresses(values []string, maximum int) []string {
	if len(values) <= maximum {
		return values
	}
	capped := append([]string(nil), values[:maximum]...)
	if maximum < 2 {
		return capped
	}
	ipv4Count, firstIPv6 := 0, -1
	for index, value := range values {
		if strings.Contains(value, ":") {
			if firstIPv6 < 0 {
				firstIPv6 = index
			}
		} else {
			ipv4Count++
		}
	}
	if firstIPv6 < 0 || firstIPv6 < maximum || ipv4Count < 4 {
		return capped
	}
	capped[maximum-1] = values[firstIPv6]
	return capped
}

func representativeAddressCandidates(records []DNSRecord, domain string) []string {
	domain = normalizeDNSName(domain)
	var values []string
	for _, name := range []string{domain, "www." + domain} {
		var ipv4, ipv6 []string
		for _, record := range records {
			if normalizeDNSName(record.Name) != name {
				continue
			}
			switch record.Type {
			case "A":
				ipv4 = appendUniqueOrderedString(ipv4, record.Value)
			case "AAAA":
				ipv6 = appendUniqueOrderedString(ipv6, record.Value)
			}
		}
		for index := 0; index < len(ipv4) || index < len(ipv6); index++ {
			if index < len(ipv4) {
				values = appendUniqueOrderedString(values, ipv4[index])
			}
			if index < len(ipv6) {
				values = appendUniqueOrderedString(values, ipv6[index])
			}
		}
	}
	return values
}

func appendUniqueOrderedString(values []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return values
	}
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func selectDiagnosticAddresses(records []DNSRecord, domain string, maximum int, policy NetworkPolicy) ([]string, []string) {
	addresses, warnings := diagnosticAddresses(representativeAddressCandidates(records, domain), policy)
	return capRepresentativeAddresses(addresses, maximum), warnings
}

type mailExchanger struct {
	host       string
	preference uint16
}

func mailExchangers(records []DNSRecord, domain string, maximum int) []mailExchanger {
	var result []mailExchanger
	for _, record := range records {
		if record.Type != "MX" || normalizeDNSName(record.Name) != normalizeDNSName(domain) {
			continue
		}
		fields := strings.Fields(record.Value)
		if len(fields) < 2 || fields[1] == "." {
			continue
		}
		preference, _ := strconv.ParseUint(fields[0], 10, 16)
		result = append(result, mailExchanger{host: normalizeDNSName(fields[1]), preference: uint16(preference)})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].preference == result[j].preference {
			return result[i].host < result[j].host
		}
		return result[i].preference < result[j].preference
	})
	if len(result) > maximum {
		result = result[:maximum]
	}
	return result
}

func collectPolicies(destination map[string][]string, records []DNSRecord, domain string) {
	domain = normalizeDNSName(domain)
	collectPolicyTXT(destination, "spf", records, domain, "v=spf1", false)
	collectPolicyTXT(destination, "dmarc", records, "_dmarc."+domain, "v=DMARC1", true)
	collectPolicyTXT(destination, "mta_sts", records, "_mta-sts."+domain, "v=STSv1", true)
	collectPolicyTXT(destination, "tls_rpt", records, "_smtp._tls."+domain, "v=TLSRPTv1", true)
}

func collectPolicyTXT(destination map[string][]string, key string, records []DNSRecord, start, versionTag string, followCNAME bool) {
	owners := map[string]struct{}{normalizeDNSName(start): {}}
	if followCNAME {
		owners = cnameChainOwners(records, start)
	}
	for _, record := range records {
		if strings.ToUpper(record.Type) != "TXT" {
			continue
		}
		if _, matched := owners[normalizeDNSName(record.Name)]; !matched {
			continue
		}
		value := decodeTXTRData(record.Value)
		if !hasPolicyVersionTag(value, versionTag) {
			continue
		}
		duplicate := false
		for _, existing := range destination[key] {
			if existing == value {
				duplicate = true
				break
			}
		}
		if !duplicate {
			destination[key] = append(destination[key], value)
		}
	}
}

func hasPolicyVersionTag(value, tag string) bool {
	value = strings.TrimSpace(value)
	if len(value) < len(tag) || !strings.EqualFold(value[:len(tag)], tag) {
		return false
	}
	if len(value) == len(tag) {
		return true
	}
	switch value[len(tag)] {
	case ';', ' ', '\t', '\r', '\n':
		return true
	default:
		return false
	}
}

func icmpEchoMatch(reply *icmp.Message, replyType icmp.Type, id, sequence int) bool {
	if reply == nil || reply.Type != replyType {
		return false
	}
	echo, ok := reply.Body.(*icmp.Echo)
	return ok && echo.ID == id && echo.Seq == sequence
}

func icmpSourceIP(source net.Addr) net.IP {
	switch value := source.(type) {
	case *net.IPAddr:
		return value.IP
	case *net.UDPAddr:
		return value.IP
	}
	if source == nil {
		return nil
	}
	host, _, err := net.SplitHostPort(source.String())
	if err != nil {
		host = source.String()
	}
	return net.ParseIP(host)
}

func icmpSourceMatches(source net.Addr, destination net.IP) bool {
	ip := icmpSourceIP(source)
	return ip != nil && ip.Equal(destination)
}

func embeddedEchoMatch(data []byte, protocol int, echoType icmp.Type, id, sequence int) bool {
	offset := 0
	if protocol == 1 {
		if len(data) < 20 || data[0]>>4 != 4 || data[9] != 1 {
			return false
		}
		offset = int(data[0]&0x0f) * 4
		if offset < 20 || offset >= len(data) {
			return false
		}
	} else {
		if len(data) < 48 || data[0]>>4 != 6 || data[6] != 58 {
			return false
		}
		offset = 40
	}
	embedded, err := icmp.ParseMessage(protocol, data[offset:])
	return err == nil && icmpEchoMatch(embedded, echoType, id, sequence)
}

func expectedICMPEchoID(local net.Addr, echoID int) int {
	if udp, ok := local.(*net.UDPAddr); ok && udp.Port != 0 {
		return udp.Port
	}
	return echoID
}

func probeTCP(ctx context.Context, address string, port uint16) AddressProbe {
	probe := AddressProbe{Address: address, Port: port, Method: "tcp"}
	if strings.Contains(address, ":") {
		probe.Network = "ipv6"
	} else {
		probe.Network = "ipv4"
	}
	started := time.Now()
	connection, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(address, strconv.Itoa(int(port))))
	probe.Duration = time.Since(started)
	if err != nil {
		probe.Error = err.Error()
		return probe
	}
	probe.Reachable = true
	_ = connection.Close()
	return probe
}

func probeHTTP(ctx context.Context, endpoint string, networkPolicy NetworkPolicy) HTTPProbe {
	dialer := policyDialer{Policy: networkPolicy, Timeout: 4 * time.Second, Description: "diagnostic destination"}
	transport := newDiagnosticTransport(dialer, 6*time.Second)
	defer transport.CloseIdleConnections()
	probe, _, _ := probeHTTPWithTransport(ctx, endpoint, transport, dialer, false)
	return probe
}

func probeHTTPWithTransport(ctx context.Context, endpoint string, transport *http.Transport, dialer policyDialer, captureBody bool) (HTTPProbe, webInvestigationObservation, error) {
	probe := HTTPProbe{URL: endpoint}
	client := newDiagnosticHTTPClientWithTransport(transport, dialer, 6*time.Second, 8, func(value string) {
		probe.Redirects = append(probe.Redirects, value)
	})
	var peerMu sync.Mutex
	var peerAddress string
	traceCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn != nil && info.Conn.RemoteAddr() != nil {
				peerMu.Lock()
				peerAddress = info.Conn.RemoteAddr().String()
				peerMu.Unlock()
			}
		},
	})
	started := time.Now()
	request := func(method string) (*http.Response, error) {
		value, err := http.NewRequestWithContext(traceCtx, method, endpoint, nil)
		if err != nil {
			return nil, err
		}
		value.Header.Set("User-Agent", productUserAgent())
		if captureBody {
			value.Header.Set("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1")
		}
		return client.Do(value)
	}
	method := http.MethodHead
	if captureBody {
		method = http.MethodGet
	}
	response, err := request(method)
	if !captureBody && err == nil && response.StatusCode == http.StatusMethodNotAllowed {
		_ = response.Body.Close()
		response, err = request(http.MethodGet)
	}
	probe.Duration = time.Since(started)
	peerMu.Lock()
	probe.Address = peerAddress
	peerMu.Unlock()
	if err != nil {
		probe.Error, probe.policyBlocked = diagnosticProbeError("HTTP probe", err)
		return probe, webInvestigationObservation{}, err
	}
	defer response.Body.Close()
	var observation webInvestigationObservation
	if captureBody {
		body, readErr := io.ReadAll(io.LimitReader(response.Body, maximumInvestigationBody+1))
		if readErr != nil {
			probe.Error, probe.policyBlocked = diagnosticProbeError("HTTP probe", readErr)
			return probe, webInvestigationObservation{}, readErr
		}
		observation = buildWebObservation(endpoint, response, body)
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	}
	probe.Status, probe.FinalURL, probe.Server = response.StatusCode, response.Request.URL.String(), response.Header.Get("Server")
	probe.readProtocolHeaders(response.Header)
	probe.Healthy = response.StatusCode >= 200 && response.StatusCode < 400
	return probe, observation, nil
}

func probeTLS(ctx context.Context, hostname string, port uint16, networkPolicy NetworkPolicy) TLSProbe {
	dialer := policyDialer{Policy: networkPolicy, Timeout: 4 * time.Second, Description: "diagnostic destination"}
	return probeTLSWithDialer(ctx, hostname, port, dialer)
}

func probeTLSWithDialer(ctx context.Context, hostname string, port uint16, dialer policyDialer) TLSProbe {
	probe := TLSProbe{Address: net.JoinHostPort(hostname, strconv.Itoa(int(port))), ServerName: hostname}
	started := time.Now()
	dialer.Timeout = 4 * time.Second
	if dialer.Description == "" {
		dialer.Description = "diagnostic destination"
	}
	rawConnection, err := dialer.DialContext(ctx, "tcp", probe.Address)
	if err != nil {
		probe.Duration = time.Since(started)
		probe.Error, probe.policyBlocked = diagnosticProbeError("TLS probe", err)
		return probe
	}
	connection := tls.Client(rawConnection, probe.inspectionConfig("h2", "http/1.1"))
	handshakeDeadline := time.Now().Add(4 * time.Second)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(handshakeDeadline) {
		handshakeDeadline = deadline
	}
	_ = connection.SetDeadline(handshakeDeadline)
	err = connection.HandshakeContext(ctx)
	probe.Duration = time.Since(started)
	if err != nil {
		_ = rawConnection.Close()
		probe.Error = err.Error()
		return probe
	}
	defer connection.Close()
	return probe
}

func probeSMTPWithDialer(ctx context.Context, hostname string, preference uint16, dialer policyDialer) MailProbe {
	return probeSMTPPortWithDialer(ctx, hostname, 25, preference, dialer)
}

func probeSMTPPort(ctx context.Context, hostname string, port uint16, preference uint16, networkPolicy NetworkPolicy) MailProbe {
	dialer := policyDialer{Policy: networkPolicy, Timeout: 4 * time.Second, Description: "diagnostic destination"}
	return probeSMTPPortWithDialer(ctx, hostname, port, preference, dialer)
}

func probeSMTPPortWithDialer(ctx context.Context, hostname string, port uint16, preference uint16, dialer policyDialer) MailProbe {
	probe := MailProbe{Host: hostname, Preference: preference}
	started := time.Now()
	dialer.Timeout = 4 * time.Second
	if dialer.Description == "" {
		dialer.Description = "diagnostic destination"
	}
	connection, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(hostname, strconv.Itoa(int(port))))
	probe.Duration = time.Since(started)
	if err != nil {
		probe.Error, probe.policyBlocked = diagnosticProbeError("SMTP probe", err)
		return probe
	}
	defer connection.Close()
	probe.TCPConnected = true
	probe.Address = connection.RemoteAddr().String()
	return probeSMTPExchange(ctx, connection, hostname, probe)
}

func probeSMTPExchange(ctx context.Context, connection net.Conn, hostname string, probe MailProbe) MailProbe {
	deadline := time.Now().Add(4 * time.Second)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	_ = connection.SetDeadline(deadline)
	stopCancellation := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stopCancellation()
	reader := bufio.NewReader(io.LimitReader(connection, 64<<10))
	greeting, err := readSMTPResponse(reader)
	if err != nil {
		probe.Error = err.Error()
		return probe
	}
	probe.Greeting = strings.Join(greeting, " ")
	if smtpResponseCode(greeting) != 220 {
		probe.Error = "SMTP server did not return a 220 greeting"
		return probe
	}
	_, _ = fmt.Fprintf(connection, "EHLO whodis.invalid\r\n")
	capabilities, err := readSMTPResponse(reader)
	if err == nil && smtpResponseCode(capabilities) == 250 {
		probe.Reachable = true
		probe.Capabilities = capabilities
		for _, capability := range capabilities {
			text := strings.TrimSpace(capability)
			if len(text) > 4 {
				text = text[4:]
			}
			if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(text)), "STARTTLS") {
				probe.STARTTLS = true
			}
		}
	} else if err != nil {
		probe.Error = "EHLO: " + err.Error()
		return probe
	} else {
		probe.Error = "SMTP server did not accept EHLO"
		return probe
	}
	if probe.STARTTLS {
		_, _ = fmt.Fprintf(connection, "STARTTLS\r\n")
		response, startTLSErr := readSMTPResponse(reader)
		if startTLSErr != nil || len(response) == 0 || smtpResponseCode(response) != 220 {
			if startTLSErr != nil {
				probe.Error = "STARTTLS: " + startTLSErr.Error()
			} else {
				probe.Error = "STARTTLS: SMTP server did not return 220"
			}
		} else {
			probe.TLS = &TLSProbe{ServerName: hostname, Address: probe.Address}
			tlsConnection := tls.Client(connection, probe.TLS.inspectionConfig())
			if handshakeErr := tlsConnection.HandshakeContext(ctx); handshakeErr != nil {
				probe.Error = "STARTTLS: " + handshakeErr.Error()
				probe.TLS.Error = handshakeErr.Error()
				probe.TLSVersion = probe.TLS.Version
				return probe
			} else {
				probe.TLSVerified = probe.TLS.Verified
				probe.TLSVersion = probe.TLS.Version
				connection = tlsConnection
			}
		}
	}
	_, _ = fmt.Fprintf(connection, "QUIT\r\n")
	return probe
}

func readSMTPResponse(reader *bufio.Reader) ([]string, error) {
	var lines []string
	for count := 0; count < 64; count++ {
		line, err := reader.ReadString('\n')
		if err != nil {
			return lines, err
		}
		line = strings.TrimSpace(line)
		if len(line) < 3 {
			return lines, fmt.Errorf("invalid SMTP response")
		}
		payload := line
		if len(line) > 4 {
			payload = line[4:]
		}
		lines = append(lines, line[:3]+" "+payload)
		if len(line) < 4 || line[3] != '-' {
			return lines, nil
		}
	}
	return lines, fmt.Errorf("SMTP response exceeded line limit")
}

func smtpResponseCode(lines []string) int {
	if len(lines) == 0 || len(lines[0]) < 3 {
		return 0
	}
	code, _ := strconv.Atoi(lines[0][:3])
	return code
}

func advertisedServices(records []DNSRecord) []ServiceProbe {
	var services []ServiceProbe
	for _, record := range records {
		fields := strings.Fields(record.Value)
		switch record.Type {
		case "SRV":
			if len(fields) < 4 {
				continue
			}
			port, err := strconv.ParseUint(fields[2], 10, 16)
			if err != nil || port == 0 || fields[3] == "." {
				continue
			}
			services = append(services, ServiceProbe{Source: "SRV", Name: record.Name, Target: normalizeDNSName(fields[3]), Port: uint16(port), Transport: serviceTransport(record.Name)})
		case "HTTPS", "SVCB":
			if len(fields) < 2 {
				continue
			}
			target := normalizeDNSName(fields[1])
			if target == "" {
				target = normalizeDNSName(record.Name)
			}
			port := uint64(0)
			if record.Type == "HTTPS" {
				port = 443
			}
			for _, field := range fields[2:] {
				if strings.HasPrefix(strings.ToLower(field), "port=") {
					parsed, err := strconv.ParseUint(strings.Trim(strings.TrimPrefix(field, "port="), "\""), 10, 16)
					if err == nil {
						port = parsed
					}
				}
			}
			if port > 0 && port <= uint64(^uint16(0)) {
				services = append(services, ServiceProbe{Source: record.Type, Name: record.Name, Target: target, Port: uint16(port), Transport: "tcp"})
			}
		}
		if len(services) >= 12 {
			break
		}
	}
	return services
}

func serviceTransport(name string) string {
	if strings.Contains(normalizeDNSName(name), "._udp.") {
		return "udp"
	}
	return "tcp"
}

func probeService(ctx context.Context, service ServiceProbe, networkPolicy NetworkPolicy) ServiceProbe {
	dialer := policyDialer{Policy: networkPolicy, Timeout: 3 * time.Second, Description: "diagnostic destination"}
	return probeServiceWithDialer(ctx, service, dialer)
}

func probeServiceWithDialer(ctx context.Context, service ServiceProbe, dialer policyDialer) ServiceProbe {
	service.Transport = strings.ToLower(strings.TrimSpace(service.Transport))
	if service.Transport == "" {
		service.Transport = serviceTransport(service.Name)
	}
	if service.Transport != "tcp" {
		service.Error = "unsupported transport: " + service.Transport + "; service was not tested"
		return service
	}
	started := time.Now()
	dialer.Timeout = 3 * time.Second
	if dialer.Description == "" {
		dialer.Description = "diagnostic destination"
	}
	connection, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(service.Target, strconv.Itoa(int(service.Port))))
	service.Duration = time.Since(started)
	if err != nil {
		service.Error, service.policyBlocked = diagnosticProbeError("service probe", err)
		return service
	}
	service.Reachable = true
	_ = connection.Close()
	return service
}

func sortDiagnosis(report *DiagnosisReport) {
	sort.Slice(report.Reachability, func(i, j int) bool { return report.Reachability[i].Address < report.Reachability[j].Address })
	sort.Slice(report.HTTP, func(i, j int) bool { return report.HTTP[i].URL < report.HTTP[j].URL })
	sort.Slice(report.TLS, func(i, j int) bool { return report.TLS[i].ServerName < report.TLS[j].ServerName })
	sort.Slice(report.Mail, func(i, j int) bool {
		if report.Mail[i].Preference == report.Mail[j].Preference {
			return report.Mail[i].Host < report.Mail[j].Host
		}
		return report.Mail[i].Preference < report.Mail[j].Preference
	})
	sort.Slice(report.Services, func(i, j int) bool { return report.Services[i].Name < report.Services[j].Name })
}

func findingEvidence(pairs ...string) map[string]string {
	evidence := make(map[string]string, len(pairs)/2)
	for index := 0; index+1 < len(pairs); index += 2 {
		key := strings.TrimSpace(pairs[index])
		if key != "" {
			evidence[key] = truncateFindingEvidence(pairs[index+1])
		}
	}
	if len(evidence) == 0 {
		return nil
	}
	return evidence
}

func truncateFindingEvidence(value string) string {
	value = strings.TrimSpace(value)
	if len(value) <= 512 {
		return value
	}
	end := 0
	for end < len(value) {
		_, size := utf8.DecodeRuneInString(value[end:])
		if end+size > 509 {
			break
		}
		end += size
	}
	return value[:end] + "..."
}

func buildFindings(report *DiagnosisReport, dnsErr, delegationErr error) []Finding {
	var findings []Finding
	recordCount := 0
	if report.DNS != nil && report.DNS.Inventory != nil {
		recordCount = len(report.DNS.Inventory.Records)
	}
	inventoryEvidence := findingEvidence("records", strconv.Itoa(recordCount), "status", "complete")
	if dnsErr != nil {
		inventoryEvidence["error"] = truncateFindingEvidence(dnsErr.Error())
	}
	inventorySeverity := SeverityPass
	inventorySummary := fmt.Sprintf("Collected %d public DNS records.", recordCount)
	switch {
	case recordCount == 0:
		inventorySeverity = SeverityError
		inventorySummary = "No public DNS records could be collected."
		inventoryEvidence["status"] = "unavailable"
	case dnsErr != nil:
		inventorySeverity = SeverityWarning
		inventorySummary = fmt.Sprintf("Collected %d public DNS records, but the inventory partially failed: %s", recordCount, dnsErr)
		inventoryEvidence["status"] = "partial"
	}
	findings = append(findings, Finding{ID: "dns.inventory", Severity: inventorySeverity, Title: "DNS inventory", Summary: inventorySummary, Evidence: inventoryEvidence})

	hopCount := 0
	degradedHops := 0
	if report.Delegation != nil {
		hopCount = len(report.Delegation.Trace)
		for _, hop := range report.Delegation.Trace {
			if hop.Lame || strings.HasPrefix(hop.Glue, "missing") {
				degradedHops++
			}
		}
	}
	delegationEvidence := findingEvidence("hops", strconv.Itoa(hopCount), "degraded_hops", strconv.Itoa(degradedHops))
	if delegationErr != nil {
		delegationEvidence["error"] = truncateFindingEvidence(delegationErr.Error())
	}
	if hopCount > 0 {
		last := report.Delegation.Trace[hopCount-1]
		delegationEvidence["terminal_zone"] = last.Zone
		delegationEvidence["terminal_rcode"] = last.Rcode
	}
	if delegationErr != nil || report.Delegation == nil || hopCount == 0 {
		findings = append(findings, Finding{ID: "dns.delegation", Severity: SeverityError, Title: "DNS delegation", Summary: "The root-to-authority delegation path did not complete.", Evidence: delegationEvidence})
	} else {
		severity := SeverityPass
		if degradedHops > 0 {
			severity = SeverityWarning
		}
		summary := fmt.Sprintf("Followed %d delegation hops to the authoritative DNS service.", hopCount)
		findings = append(findings, Finding{ID: "dns.delegation", Severity: severity, Title: "DNS delegation", Summary: summary, Evidence: delegationEvidence})
	}

	secure, bogus, validatedMessages := 0, 0, 0
	if report.DNS != nil {
		validatedMessages = len(report.DNS.Messages)
		for _, message := range report.DNS.Messages {
			if message.DNSSEC == "secure" {
				secure++
			}
			if message.DNSSEC == "bogus" {
				bogus++
			}
		}
	}
	dnssecSeverity, dnssecSummary := SeverityInfo, "No locally validated signed answers were observed."
	if bogus > 0 {
		dnssecSeverity, dnssecSummary = SeverityError, fmt.Sprintf("%d DNS responses failed local DNSSEC validation.", bogus)
	} else if secure > 0 {
		dnssecSeverity, dnssecSummary = SeverityPass, fmt.Sprintf("%d DNS responses validated locally to an IANA root trust anchor.", secure)
	}
	findings = append(findings, Finding{ID: "dns.dnssec", Severity: dnssecSeverity, Title: "DNSSEC", Summary: dnssecSummary,
		Evidence: findingEvidence("messages", strconv.Itoa(validatedMessages), "secure", strconv.Itoa(secure), "bogus", strconv.Itoa(bogus))})
	findings = append(findings, reachabilityFinding(report.Reachability))
	findings = append(findings, httpFinding(report.HTTP))
	findings = append(findings, tlsFinding(report.TLS))
	if len(report.Mail) > 0 {
		reachable, startTLS, verifiedTLS, eligible, tcpConnected := 0, 0, 0, 0, 0
		var hosts []string
		for _, mail := range report.Mail {
			if mail.policyBlocked {
				continue
			}
			eligible++
			hosts = append(hosts, mail.Host)
			if mail.TCPConnected {
				tcpConnected++
			}
			if mail.Reachable {
				reachable++
			}
			if mail.STARTTLS {
				startTLS++
			}
			if mail.TLSVerified {
				verifiedTLS++
			}
		}
		severity := SeverityPass
		summary := fmt.Sprintf("%d of %d eligible sampled MX hosts accepted SMTP; %d advertised STARTTLS and %d completed verified TLS.", reachable, eligible, startTLS, verifiedTLS)
		switch {
		case eligible == 0:
			severity = SeverityWarning
			summary = "No public MX hosts were eligible for an SMTP probe under the current network policy."
		case reachable == 0 && tcpConnected == 0:
			severity = SeverityWarning
			summary = fmt.Sprintf("0 of %d eligible sampled MX hosts completed SMTP; none established a TCP connection on port 25, so outbound port 25 may be blocked or unreachable.", eligible)
		case reachable == 0:
			severity = SeverityError
		case startTLS == 0 || verifiedTLS == 0:
			severity = SeverityWarning
		}
		findings = append(findings, Finding{ID: "mail.smtp", Severity: severity, Title: "Mail delivery", Summary: summary,
			Evidence: findingEvidence("eligible", strconv.Itoa(eligible), "smtp_accepting", strconv.Itoa(reachable), "tcp_connected", strconv.Itoa(tcpConnected), "starttls", strconv.Itoa(startTLS), "verified_tls", strconv.Itoa(verifiedTLS), "mx_hosts", strings.Join(hosts, ","))})
	}
	for _, policy := range []string{"spf", "dmarc", "mta_sts", "tls_rpt"} {
		severity, summary := SeverityPass, "Published."
		values := report.Policies[policy]
		if len(values) == 0 {
			severity, summary = SeverityInfo, "Not published in discovered records."
		}
		evidence := findingEvidence("published_count", strconv.Itoa(len(values)))
		if len(values) > 0 {
			evidence["value"] = truncateFindingEvidence(strings.Join(values, " | "))
		}
		findings = append(findings, Finding{ID: "mail." + policy, Severity: severity, Title: strings.ToUpper(strings.ReplaceAll(policy, "_", "-")), Summary: summary, Evidence: evidence})
	}
	return append(findings, policyFindings(report)...)
}

func reachabilityFinding(probes []AddressProbe) Finding {
	reachable := 0
	details := make([]string, 0, len(probes))
	for _, probe := range probes {
		state := "unreachable"
		if probe.Reachable {
			reachable++
			state = "reachable"
		}
		if probe.Error != "" {
			state += ": " + probe.Error
		}
		details = append(details, probe.Address+"="+state)
	}
	severity := SeverityPass
	summary := fmt.Sprintf("%d of %d representative addresses answered a bounded reachability probe.", reachable, len(probes))
	if len(probes) == 0 {
		severity = SeverityWarning
		summary = "No public representative addresses were eligible for a reachability probe under the current network policy."
	} else if reachable == 0 {
		severity = SeverityError
	}
	return Finding{ID: "network.reachability", Severity: severity, Title: "Address reachability", Summary: summary,
		Evidence: findingEvidence("probes", strconv.Itoa(len(probes)), "reachable", strconv.Itoa(reachable), "results", strings.Join(details, "; "))}
}

func httpFinding(probes []HTTPProbe) Finding {
	responded, healthy, serverFailures, eligible := 0, 0, 0, 0
	details := make([]string, 0, len(probes))
	for _, probe := range probes {
		if probe.policyBlocked {
			continue
		}
		eligible++
		if probe.Status > 0 {
			responded++
		}
		if probe.Healthy {
			healthy++
		}
		if probe.Status >= 500 {
			serverFailures++
		}
		state := "no response"
		if probe.Status > 0 {
			state = "status " + strconv.Itoa(probe.Status)
		}
		if probe.Error != "" {
			state += ": " + probe.Error
		}
		details = append(details, probe.URL+"="+state)
	}
	severity := SeverityPass
	if eligible == 0 {
		severity = SeverityWarning
	} else if responded == 0 || (healthy == 0 && serverFailures > 0) {
		severity = SeverityError
	} else if healthy < eligible {
		severity = SeverityWarning
	}
	summary := fmt.Sprintf("%d of %d eligible HTTP or HTTPS endpoints returned a healthy 2xx/3xx response; %d responded at all.", healthy, eligible, responded)
	if eligible == 0 {
		summary = "No public HTTP endpoints were eligible under the current network policy."
	}
	return Finding{ID: "web.http", Severity: severity, Title: "Web endpoints", Summary: summary,
		Evidence: findingEvidence("eligible", strconv.Itoa(eligible), "healthy", strconv.Itoa(healthy), "responded", strconv.Itoa(responded), "server_failures", strconv.Itoa(serverFailures), "results", strings.Join(details, "; "))}
}

func tlsFinding(probes []TLSProbe) Finding {
	verified, eligible := 0, 0
	details := make([]string, 0, len(probes))
	for _, probe := range probes {
		if probe.policyBlocked {
			continue
		}
		eligible++
		state := "unverified"
		if probe.Verified {
			verified++
			state = "verified"
		}
		if probe.Error != "" {
			state += ": " + probe.Error
		}
		details = append(details, probe.ServerName+"="+state)
	}
	severity := SeverityPass
	if eligible == 0 {
		severity = SeverityWarning
	} else if verified == 0 {
		severity = SeverityError
	} else if verified < eligible {
		severity = SeverityWarning
	}
	summary := fmt.Sprintf("%d of %d eligible HTTPS certificates verified for the requested name.", verified, eligible)
	if eligible == 0 {
		summary = "No public TLS endpoints were eligible under the current network policy."
	}
	return Finding{ID: "web.tls", Severity: severity, Title: "TLS identity", Summary: summary,
		Evidence: findingEvidence("eligible", strconv.Itoa(eligible), "verified", strconv.Itoa(verified), "results", strings.Join(details, "; "))}
}

func (probe *HTTPProbe) readProtocolHeaders(headers http.Header) {
	if strings.HasPrefix(probe.FinalURL, "https://") {
		probe.readHSTS(headers.Get("Strict-Transport-Security"))
	}
	for _, header := range headers.Values("Alt-Svc") {
		for _, entry := range strings.Split(header, ",") {
			protocol, _, ok := strings.Cut(strings.TrimSpace(entry), "=")
			if ok && (protocol == "h3" || strings.HasPrefix(protocol, "h3-")) {
				probe.HTTP3 = true
			}
		}
	}
}

func (probe *HTTPProbe) readHSTS(header string) {
	for _, directive := range strings.Split(strings.ToLower(header), ";") {
		key, value, _ := strings.Cut(strings.TrimSpace(directive), "=")
		switch strings.TrimSpace(key) {
		case "max-age":
			if n, err := strconv.ParseUint(strings.Trim(strings.TrimSpace(value), `"`), 10, 64); err == nil {
				probe.HSTSMaxAge = &n
			}
		case "includesubdomains":
			probe.HSTSIncludeSubDomains = true
		case "preload":
			probe.HSTSPreload = true
		}
	}
}

// Record the presented chain before returning any verification error to TLS.
// Application transports never use this diagnostic configuration.
func (probe *TLSProbe) inspectionConfig(protocols ...string) *tls.Config {
	return &tls.Config{ServerName: probe.ServerName, MinVersion: tls.VersionTLS12, NextProtos: protocols,
		InsecureSkipVerify: true, // #nosec G402 -- VerifyConnection performs full x509 chain and hostname verification while capturing peer cert metadata on failure.
		VerifyConnection: func(state tls.ConnectionState) error {
			probe.Version = tls.VersionName(state.Version)
			probe.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
			probe.ALPN = state.NegotiatedProtocol
			probe.OCSPStapled = len(state.OCSPResponse) > 0
			probe.SCTCount = len(state.SignedCertificateTimestamps)
			probe.chain = state.PeerCertificates
			if len(probe.chain) == 0 {
				return fmt.Errorf("no peer certificate")
			}
			leaf := probe.chain[0]
			probe.Subject, probe.Issuer = leaf.Subject.String(), leaf.Issuer.String()
			probe.DNSNames = append([]string(nil), leaf.DNSNames...)
			probe.NotBefore, probe.NotAfter = leaf.NotBefore, leaf.NotAfter
			pool := x509.NewCertPool()
			for i, cert := range probe.chain {
				probe.ChainSubjects = append(probe.ChainSubjects, cert.Subject.String())
				if i > 0 {
					pool.AddCert(cert)
				}
			}
			chains, err := leaf.Verify(x509.VerifyOptions{DNSName: probe.ServerName, Intermediates: pool, CurrentTime: time.Now()})
			probe.verifiedChains = chains
			probe.Verified = err == nil
			if err != nil {
				probe.Error = err.Error()
			}
			return err
		}}
}

func hasNullMX(records []DNSRecord, domain string) bool {
	found := false
	for _, rr := range records {
		if rr.Type == "MX" && normalizeDNSName(rr.Name) == domain {
			if strings.Join(strings.Fields(rr.Value), " ") != "0 ." {
				return false
			}
			found = true
		}
	}
	return found
}

type policyDNS struct {
	dns     DNSProvider
	options DNSOptions
}

// Only answer records on the queried CNAME chain can support a policy.
func (d policyDNS) lookup(ctx context.Context, name string, types ...string) ([]DNSRecord, error) {
	d.options.Types = types
	d.options.Globalping = false
	result, err := d.dns.Query(ctx, name, d.options)
	if err != nil || result == nil {
		return nil, err
	}
	var answers []DNSRecord
	if result.Inventory != nil {
		answers = result.Inventory.Records
	}
	for _, message := range result.Messages {
		answers = append(answers, message.Answer...)
	}
	owners := cnameChainOwners(answers, name)
	var records []DNSRecord
	for _, rr := range answers {
		if _, ok := owners[normalizeDNSName(rr.Name)]; ok && containsFold(types, rr.Type) {
			rr.Name = name
			records = append(records, rr)
		}
	}
	return uniqueDNSRecords(records), nil
}

// SPFAnalysis describes the reachable policy graph. Without an SMTP sender
// and source IP it cannot predict an individual message's SPF result.
type SPFAnalysis struct {
	Lookups     int      `json:"lookups" yaml:"lookups"`
	VoidLookups int      `json:"void_lookups" yaml:"void_lookups"`
	PermError   bool     `json:"perm_error" yaml:"perm_error"`
	Error       string   `json:"error,omitempty" yaml:"error,omitempty"`
	Terms       []string `json:"terms,omitempty" yaml:"terms,omitempty"`
	UnsafeAll   []string `json:"unsafe_all,omitempty" yaml:"unsafe_all,omitempty"`
	Unresolved  []string `json:"unresolved,omitempty" yaml:"unresolved,omitempty"`
}

type spfEvaluator struct {
	policyDNS
	SPFAnalysis
	active    map[string]bool
	temporary bool
}

func (d policyDNS) analyzeSPF(ctx context.Context, domain string, values []string) *SPFAnalysis {
	if len(values) == 0 {
		return nil
	}
	e := spfEvaluator{policyDNS: d, active: make(map[string]bool)}
	if err := e.walk(ctx, domain, values); err != nil {
		e.Error = err.Error()
		e.PermError = !e.temporary
	}
	return &e.SPFAnalysis
}

var spfModifier = regexp.MustCompile(`^[a-z][a-z0-9._-]*$`)
var spfDualCIDR = regexp.MustCompile(`^(?:/([0-9]{1,2}))?(?://([0-9]{1,3}))?$`)
var spfMacro = regexp.MustCompile(`%(?:[%_-]|\{[slodipvh][0-9]*r?[.+,/_=-]*\})`)

func spfDomain(value string) bool {
	substituted := spfMacro.ReplaceAllString(value, "macro")
	_, err := ParseDNSName(substituted)
	return err == nil && substituted != "." && !strings.ContainsAny(substituted, "*%") && (strings.Contains(substituted, ".") || strings.HasSuffix(value, "}"))
}

func spfTerm(term, domain string) (kind, target string, valid bool) {
	mechanism := term
	if strings.ContainsAny(term[:1], "+-~?") {
		mechanism = term[1:]
	}
	// A slash inside a macro is a delimiter. CIDR suffixes can only
	// start after the last macro expansion.
	offset := strings.LastIndexByte(mechanism, '}') + 1
	suffix, cidr, slash := strings.Cut(mechanism[offset:], "/")
	base := mechanism[:offset+len(suffix)]
	kind, target, colon := strings.Cut(base, ":")
	switch kind {
	case "ip4", "ip6":
		addr, err := netip.ParseAddr(target)
		if slash {
			_, err = netip.ParsePrefix(target + "/" + cidr)
		}
		return kind, target, err == nil && addr.Zone() == "" && addr.Is4() == (kind == "ip4")
	case "all":
		return kind, target, !colon && !slash
	case "include", "exists":
		return kind, target, !slash && spfDomain(target)
	case "ptr":
		return kind, target, !slash && (!colon || spfDomain(target))
	case "a", "mx":
		if !colon {
			target = domain
		}
		if slash {
			parts := spfDualCIDR.FindStringSubmatch("/" + cidr)
			if parts == nil {
				return kind, target, false
			}
			v4, _ := strconv.Atoi(parts[1])
			v6, _ := strconv.Atoi(parts[2])
			if v4 > 32 || v6 > 128 {
				return kind, target, false
			}
		}
		return kind, target, !colon || spfDomain(target)
	}
	return kind, target, false
}

func (e *spfEvaluator) walk(ctx context.Context, domain string, values []string) error {
	if e.active[domain] {
		return fmt.Errorf("SPF loop at %s", domain)
	}
	if len(values) == 0 {
		return fmt.Errorf("missing SPF record at %s", domain)
	}
	if len(values) > 1 {
		return fmt.Errorf("duplicate SPF records at %s", domain)
	}
	e.active[domain] = true
	defer delete(e.active, domain)
	fields := strings.Fields(strings.ToLower(values[0]))
	if len(fields) == 0 || fields[0] != "v=spf1" {
		return fmt.Errorf("invalid SPF version at %s", domain)
	}
	modifiers := map[string]string{}
	all := false
	for _, term := range fields[1:] {
		if key, value, ok := strings.Cut(term, "="); ok && spfModifier.MatchString(key) {
			if key == "redirect" || key == "exp" {
				if modifiers[key] != "" || !spfDomain(value) {
					return fmt.Errorf("invalid or duplicate SPF modifier %s", term)
				}
				modifiers[key] = value
			}
			continue
		}
		kind, target, valid := spfTerm(term, domain)
		if !valid {
			return fmt.Errorf("invalid SPF term %q at %s", term, domain)
		}
		if all || kind == "ip4" || kind == "ip6" {
			continue
		}
		if kind == "all" {
			all = true
			if term == "all" || term == "+all" || term == "?all" {
				e.UnsafeAll = append(e.UnsafeAll, domain+" "+term)
			}
			continue
		}
		if err := e.follow(ctx, domain, term, kind, target); err != nil {
			return err
		}
	}
	if redirect := modifiers["redirect"]; redirect != "" && !all {
		return e.follow(ctx, domain, "redirect="+redirect, "redirect", redirect)
	}
	return nil
}

func (e *spfEvaluator) follow(ctx context.Context, domain, term, kind, target string) error {
	e.Lookups++
	e.Terms = append(e.Terms, domain+" "+term)
	if e.Lookups > 10 {
		return fmt.Errorf("SPF exceeded 10 DNS lookups at %s", term)
	}
	if kind == "ptr" || strings.Contains(target, "%") {
		e.Unresolved = append(e.Unresolved, term)
		return nil
	}
	target = normalizeDNSName(target)
	if e.active[target] && (kind == "include" || kind == "redirect") {
		return fmt.Errorf("SPF loop at %s", target)
	}
	types := []string{"TXT"}
	switch kind {
	case "mx":
		types = []string{"MX"}
	case "exists":
		types = []string{"A"}
	case "a":
		types = []string{"A", "AAAA"}
	}
	records, err := e.lookup(ctx, target, types...)
	if err != nil {
		e.temporary = true
		return fmt.Errorf("SPF lookup %s: %w", target, err)
	}
	if len(records) == 0 {
		e.VoidLookups++
		if e.VoidLookups > 2 {
			return fmt.Errorf("SPF exceeded 2 void lookups at %s", term)
		}
	}
	if kind == "include" || kind == "redirect" {
		policies := map[string][]string{}
		collectPolicyTXT(policies, "spf", records, target, "v=spf1", false)
		return e.walk(ctx, target, policies["spf"])
	}
	if kind == "mx" && len(records) > 10 {
		return fmt.Errorf("SPF mx exceeds 10 addresses at %s", target)
	}
	return nil
}

type DMARCAnalysis struct {
	Version         string            `json:"v" yaml:"v"`
	Policy          string            `json:"p" yaml:"p"`
	SubdomainPolicy string            `json:"sp" yaml:"sp"`
	Pct             int               `json:"pct" yaml:"pct"`
	ADKIM           string            `json:"adkim" yaml:"adkim"`
	ASPF            string            `json:"aspf" yaml:"aspf"`
	RUA             []string          `json:"rua,omitempty" yaml:"rua,omitempty"`
	RUF             []string          `json:"ruf,omitempty" yaml:"ruf,omitempty"`
	FO              string            `json:"fo" yaml:"fo"`
	RI              uint32            `json:"ri" yaml:"ri"`
	Errors          []string          `json:"errors,omitempty" yaml:"errors,omitempty"`
	ReportAuth      map[string]string `json:"report_auth,omitempty" yaml:"report_auth,omitempty"`
}

func parseDMARC(value string) *DMARCAnalysis {
	a := &DMARCAnalysis{Pct: 100, ADKIM: "r", ASPF: "r", FO: "0", RI: 86400, ReportAuth: map[string]string{}}
	seen := map[string]bool{}
	for i, part := range strings.Split(value, ";") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		key, raw, ok := strings.Cut(part, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		raw = strings.TrimSpace(raw)
		if !ok || raw == "" || seen[key] || i == 0 && key != "v" {
			a.Errors = append(a.Errors, "invalid or duplicate tag "+key)
			continue
		}
		seen[key] = true
		if !a.setTag(key, raw) {
			a.Errors = append(a.Errors, "invalid "+key+"="+raw)
		}
	}
	if !seen["v"] || !seen["p"] {
		a.Errors = append(a.Errors, "missing DMARC version or p policy")
	}
	if a.SubdomainPolicy == "" {
		a.SubdomainPolicy = a.Policy
	}
	return a
}

func (a *DMARCAnalysis) setTag(key, raw string) bool {
	value := strings.ToLower(raw)
	switch key {
	case "v":
		a.Version = raw
		return raw == "DMARC1"
	case "p", "sp":
		if key == "p" {
			a.Policy = value
		} else {
			a.SubdomainPolicy = value
		}
		return value == "reject" || value == "quarantine" || value == "none"
	case "adkim", "aspf":
		if key == "adkim" {
			a.ADKIM = value
		} else {
			a.ASPF = value
		}
		return value == "r" || value == "s"
	case "pct", "ri":
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return false
		}
		if key == "pct" {
			a.Pct = int(n)
			return n <= 100
		}
		a.RI = uint32(n)
	case "fo":
		a.FO = value
		for _, v := range strings.Split(value, ":") {
			if len(v) != 1 || !strings.Contains("01ds", v) {
				return false
			}
		}
	case "rua", "ruf":
		for _, uri := range strings.Split(raw, ",") {
			uri = strings.TrimSpace(uri)
			if key == "rua" {
				a.RUA = append(a.RUA, uri)
			} else {
				a.RUF = append(a.RUF, uri)
			}
		}
	}
	return true
}

func reportDomain(uri string) string {
	address, size, hasSize := strings.Cut(uri, "!")
	if hasSize {
		if len(size) > 0 && strings.ContainsAny(size[len(size)-1:], "kKmMgGtT") {
			size = size[:len(size)-1]
		}
		if _, err := strconv.ParseUint(size, 10, 64); err != nil {
			return ""
		}
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme == "" {
		return ""
	}
	host := u.Hostname()
	if u.Scheme == "mailto" {
		local, target, ok := strings.Cut(u.Opaque, "@")
		if !ok || local == "" {
			return ""
		}
		host = target
	}
	name, err := ParseDNSName(host)
	if err != nil || !strings.Contains(name, ".") || strings.ContainsAny(name, "*_") {
		return ""
	}
	return name
}

func organizationalDomain(name string) string {
	org, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		return name
	}
	return org
}

func (d policyDNS) analyzeDMARC(ctx context.Context, domain string, values []string) *DMARCAnalysis {
	if len(values) == 0 {
		return nil
	}
	a := parseDMARC(values[0])
	if len(values) > 1 {
		a.Errors = append(a.Errors, "multiple DMARC records")
	}
	if len(a.Errors) > 0 {
		return a
	}
	for _, uri := range append(append([]string{}, a.RUA...), a.RUF...) {
		host := reportDomain(uri)
		if host == "" {
			a.Errors = append(a.Errors, "invalid report URI")
			continue
		}
		if organizationalDomain(host) == organizationalDomain(domain) || a.ReportAuth[host] != "" {
			continue
		}
		if len(a.ReportAuth) >= 8 {
			a.ReportAuth[host] = "limit"
			break
		}
		owner := domain + "._report._dmarc." + host
		records, err := d.lookup(ctx, owner, "TXT")
		a.ReportAuth[host] = "unauthorized"
		if err != nil {
			a.ReportAuth[host] = "unverified"
			continue
		}
		for _, rr := range records {
			tag, _, _ := strings.Cut(decodeTXTRData(rr.Value), ";")
			if strings.TrimSpace(tag) == "v=DMARC1" {
				a.ReportAuth[host] = "authorized"
				break
			}
		}
	}
	return a
}

type TLSAObservation struct {
	Present       bool   `json:"present" yaml:"present"`
	Name          string `json:"name" yaml:"name"`
	Usage         uint8  `json:"usage" yaml:"usage"`
	Selector      uint8  `json:"selector" yaml:"selector"`
	MatchingType  uint8  `json:"matching_type" yaml:"matching_type"`
	Association   string `json:"association" yaml:"association"`
	Authenticated bool   `json:"authenticated" yaml:"authenticated"`
	Matched       *bool  `json:"matched,omitempty" yaml:"matched,omitempty"`
	Error         string `json:"error,omitempty" yaml:"error,omitempty"`
}

func parseTLSA(owner, value string, secure bool) TLSAObservation {
	t := TLSAObservation{Name: owner, Present: true, Authenticated: secure, Error: "invalid or unsupported TLSA record"}
	fields := strings.Fields(value)
	if len(fields) < 4 {
		return t
	}
	for i, p := range []*uint8{&t.Usage, &t.Selector, &t.MatchingType} {
		n, err := strconv.ParseUint(fields[i], 10, 8)
		if err != nil {
			return t
		}
		*p = uint8(n)
	}
	t.Association = strings.ToLower(strings.Join(fields[3:], ""))
	data, err := hex.DecodeString(t.Association)
	if err == nil && t.Usage <= 3 && t.Selector <= 1 && (t.MatchingType == 0 || t.MatchingType == 1 && len(data) == 32 || t.MatchingType == 2 && len(data) == 64) {
		t.Error = ""
	}
	return t
}

func (d policyDNS) lookupTLSA(ctx context.Context, domain string, mx []mailExchanger) []TLSAObservation {
	owners := []string{"_443._tcp." + domain}
	for _, m := range mx {
		owners = appendUniqueOrderedString(owners, "_25._tcp."+m.host)
	}
	d.options.Globalping = false
	d.options.EDNS.DNSSEC = true
	d.options.Types = []string{"TLSA"}
	var observations []TLSAObservation
	for _, owner := range owners {
		result, err := d.dns.Query(ctx, owner, d.options)
		if err != nil {
			observations = append(observations, TLSAObservation{Name: owner, Error: err.Error()})
			continue
		}
		if result == nil {
			continue
		}
		records := map[string]bool{}
		if result.Inventory != nil {
			for _, rr := range result.Inventory.Records {
				if rr.Type == "TLSA" && normalizeDNSName(rr.Name) == owner {
					records[rr.Value] = false
				}
			}
		}
		for _, msg := range result.Messages {
			names := cnameChainOwners(msg.Answer, owner)
			for _, rr := range msg.Answer {
				if _, ok := names[normalizeDNSName(rr.Name)]; ok && rr.Type == "TLSA" {
					records[rr.Value] = records[rr.Value] || msg.DNSSEC == "secure" && msg.Error == ""
				}
			}
		}
		if len(records) == 0 {
			observations = append(observations, TLSAObservation{Name: owner})
		}
		var values []string
		for value := range records {
			values = append(values, value)
		}
		sort.Strings(values)
		for _, value := range values {
			observations = append(observations, parseTLSA(owner, value, records[value]))
		}
	}
	return observations
}

func (p *TLSProbe) tlsaCandidates(usage uint8) []*x509.Certificate {
	if p == nil || len(p.chain) == 0 {
		return nil
	}
	if usage == 1 || usage == 3 {
		return p.chain[:1]
	}
	// The peer commonly omits the root. Include locally built paths as
	// well as the certificates sent on the wire.
	candidates := append([]*x509.Certificate(nil), p.chain[1:]...)
	for _, path := range p.verifiedChains {
		if len(path) > 1 {
			candidates = append(candidates, path[1:]...)
		}
	}
	if usage == 2 && len(p.chain) == 1 {
		leaf := p.chain[0]
		if bytes.Equal(leaf.RawSubject, leaf.RawIssuer) && leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil {
			candidates = append(candidates, leaf)
		}
	}
	return candidates
}

func matchTLSA(report *DiagnosisReport) {
	probes := map[string]*TLSProbe{}
	for i := range report.TLS {
		p := &report.TLS[i]
		probes["_443._tcp."+p.ServerName] = p
	}
	for _, p := range report.Mail {
		if p.TLS != nil {
			probes["_25._tcp."+p.Host] = p.TLS
		}
	}
	for i := range report.TLSA {
		t := &report.TLSA[i]
		if !t.Present || t.Error != "" {
			continue
		}
		for _, cert := range probes[t.Name].tlsaCandidates(t.Usage) {
			data := cert.Raw
			if t.Selector == 1 {
				data = cert.RawSubjectPublicKeyInfo
			}
			switch t.MatchingType {
			case 1:
				hash := sha256.Sum256(data)
				data = hash[:]
			case 2:
				hash := sha512.Sum512(data)
				data = hash[:]
			}
			matched := hex.EncodeToString(data) == t.Association
			t.Matched = &matched
			if matched {
				break
			}
		}
	}
}

func policyFindings(report *DiagnosisReport) []Finding {
	var findings []Finding
	if report.NullMX {
		findings = append(findings, Finding{ID: "mail.null_mx", Title: "Null MX", Severity: SeverityInfo, Summary: "This domain explicitly declines inbound mail.", Evidence: findingEvidence("mx", "0 .")})
	}
	if a := report.SPF; a != nil {
		severity, summary := SeverityInfo, "SPF policy is within the static lookup limits."
		switch {
		case a.PermError:
			severity, summary = SeverityError, "SPF PermError: "+a.Error
		case a.Error != "":
			severity, summary = SeverityWarning, a.Error
		case len(a.UnsafeAll) > 0:
			severity, summary = SeverityWarning, "SPF allows or gives a neutral result for unmatched senders."
		case len(a.Unresolved) > 0:
			summary = "Some SPF terms require sender context."
		}
		findings = append(findings, Finding{ID: "mail.spf.analysis", Title: "SPF analysis", Severity: severity, Summary: summary,
			Evidence: findingEvidence("lookups", strconv.Itoa(a.Lookups), "void_lookups", strconv.Itoa(a.VoidLookups), "terms", strings.Join(a.Terms, ", "), "all", strings.Join(a.UnsafeAll, ", "), "unresolved", strings.Join(a.Unresolved, ", "))})
	}
	if a := report.DMARC; a != nil {
		findings = append(findings, a.findings()...)
	} else {
		findings = append(findings, Finding{ID: "mail.dmarc.missing", Title: "DMARC", Severity: SeverityWarning, Summary: "No DMARC record was discovered at this name.", Evidence: findingEvidence("owner", "_dmarc."+report.Domain)})
	}
	records := diagnosisRecords(report)
	for _, policy := range report.Policies["mta_sts_policy"] {
		findings = append(findings, stsFindings(policy, mailExchangers(records, report.Domain, len(records)))...)
	}
	findings = append(findings, tlsaFindings(report.TLSA)...)
	for _, probe := range report.TLS {
		findings = append(findings, caaFindings(probe, records)...)
	}
	return findings
}

func tlsaFindings(records []TLSAObservation) []Finding {
	matched := make(map[string]bool)
	for _, t := range records {
		if t.Matched != nil && *t.Matched {
			matched[t.Name] = true
		}
	}
	var findings []Finding
	for _, t := range records {
		severity, summary := SeverityInfo, "TLSA published. No applicable certificate was available."
		switch {
		case t.Error != "":
			severity, summary = SeverityWarning, t.Error
		case !t.Present:
			summary = "No TLSA record was discovered."
		case t.Matched != nil && *t.Matched:
			summary = "TLSA matches the certificate chain."
		case t.Matched != nil && matched[t.Name]:
			summary = "Another TLSA record in this RRset matches the certificate chain."
		case t.Matched != nil:
			severity, summary = SeverityWarning, "No TLSA record in this RRset matched the available certificate chain."
		}
		findings = append(findings, Finding{ID: "dns.tlsa", Title: "DANE TLSA", Severity: severity, Summary: summary,
			Evidence: findingEvidence("owner", t.Name, "present", strconv.FormatBool(t.Present), "usage", fmt.Sprint(t.Usage), "selector", fmt.Sprint(t.Selector), "matching_type", fmt.Sprint(t.MatchingType), "dnssec_authenticated", strconv.FormatBool(t.Authenticated))})
	}
	return findings
}

func (a *DMARCAnalysis) findings() []Finding {
	var findings []Finding
	evidence := findingEvidence("p", a.Policy, "sp", a.SubdomainPolicy, "pct", strconv.Itoa(a.Pct), "adkim", a.ADKIM, "aspf", a.ASPF, "errors", strings.Join(a.Errors, ", "))
	if len(a.Errors) > 0 {
		findings = append(findings, Finding{ID: "mail.dmarc.invalid", Title: "DMARC policy", Severity: SeverityError, Summary: strings.Join(a.Errors, ", "), Evidence: evidence})
	} else if a.Policy == "none" || a.SubdomainPolicy == "none" || a.Pct < 100 {
		findings = append(findings, Finding{ID: "mail.dmarc.policy", Title: "DMARC policy", Severity: SeverityWarning, Summary: "DMARC enforcement is disabled or partial.", Evidence: evidence})
	}
	if len(a.Errors) == 0 && (a.ADKIM == "r" || a.ASPF == "r") {
		findings = append(findings, Finding{ID: "mail.dmarc.alignment", Title: "DMARC alignment", Severity: SeverityInfo, Summary: "Relaxed alignment permits organizational-domain matches.", Evidence: evidence})
	}
	hosts := make([]string, 0, len(a.ReportAuth))
	for host := range a.ReportAuth {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	for _, host := range hosts {
		status := a.ReportAuth[host]
		severity := SeverityWarning
		if status == "authorized" {
			severity = SeverityPass
		}
		findings = append(findings, Finding{ID: "mail.dmarc.external", Title: "External DMARC reporting", Severity: severity, Summary: host + " is " + status + ".", Evidence: findingEvidence("target", host, "status", status)})
	}
	return findings
}

func stsMatches(host, pattern string) bool {
	pattern = normalizeDNSName(pattern)
	if suffix, ok := strings.CutPrefix(pattern, "*."); ok {
		first, rest, _ := strings.Cut(host, ".")
		return first != "" && rest == suffix
	}
	return host == pattern
}

func stsFindings(policy string, mx []mailExchanger) []Finding {
	var mode string
	var age uint64
	var patterns []string
	for _, line := range strings.Split(policy, "\n") {
		key, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		switch key {
		case "mode":
			mode = value
		case "max_age":
			age, _ = strconv.ParseUint(value, 10, 64)
		case "mx":
			patterns = append(patterns, value)
		}
	}
	severity := SeverityPass
	if mode != "enforce" || age < 86400 || age > 31557600 {
		severity = SeverityWarning
	}
	findings := []Finding{{ID: "mail.mta_sts.policy", Title: "MTA-STS policy", Severity: severity, Summary: fmt.Sprintf("Mode %s, max_age %d seconds.", mode, age), Evidence: findingEvidence("mode", mode, "max_age", fmt.Sprint(age))}}
	if mode == "none" {
		return findings
	}
	for _, m := range mx {
		covered := false
		for _, pattern := range patterns {
			if stsMatches(m.host, pattern) {
				covered = true
				break
			}
		}
		if !covered {
			findings = append(findings, Finding{ID: "mail.mta_sts.mx", Title: "MTA-STS MX mismatch", Severity: SeverityWarning, Summary: "Published MX is outside the MTA-STS policy.", Evidence: findingEvidence("host", m.host, "patterns", strings.Join(patterns, ", "))})
		}
	}
	return findings
}

// CAA governs new issuance. Chain names provide a heuristic comparison only.
func caaFindings(probe TLSProbe, records []DNSRecord) []Finding {
	if probe.Issuer == "" {
		return nil
	}
	issuer := probe.Issuer
	if len(probe.ChainSubjects) > 1 {
		issuer += " " + strings.Join(probe.ChainSubjects[1:], " ")
	}
	wild := usesWildcard(probe)
	allowed := caaIssuers(probe.ServerName, wild, records)
	if len(allowed) == 0 || issuerMatchesCAA(issuer, allowed) {
		return nil
	}
	return []Finding{{ID: "tls.caa.mismatch", Title: "Possible CAA issuer mismatch", Severity: SeverityWarning,
		Summary:  "The presented issuer chain appears inconsistent with current CAA policy. Check issuance history and CA aliases.",
		Evidence: findingEvidence("host", probe.ServerName, "issuer", issuer, "caa", strings.Join(allowed, ", "), "wildcard", strconv.FormatBool(wild))}}
}

func usesWildcard(probe TLSProbe) bool {
	for _, name := range probe.DNSNames {
		if strings.HasPrefix(name, "*.") && stsMatches(probe.ServerName, name) {
			return true
		}
	}
	return false
}

func caaIssuers(host string, wild bool, records []DNSRecord) []string {
	var issue, issueWild []string
	longest := 0
	for _, rr := range records {
		name := normalizeDNSName(rr.Name)
		if rr.Type != "CAA" || !inDNSZone(host, name) || len(name) < longest {
			continue
		}
		if len(name) > longest {
			issue, issueWild = nil, nil
			longest = len(name)
		}
		fields := strings.Fields(rr.Value)
		if len(fields) < 3 {
			continue
		}
		issuer, _, _ := strings.Cut(strings.Trim(fields[2], `"`), ";")
		if issuer == "" {
			issuer = "deny-all"
		}
		switch strings.ToLower(fields[1]) {
		case "issue":
			issue = append(issue, issuer)
		case "issuewild":
			issueWild = append(issueWild, issuer)
		}
	}
	if wild && len(issueWild) > 0 {
		return issueWild
	}
	return issue
}

func issuerMatchesCAA(chain string, allowed []string) bool {
	compact := strings.NewReplacer(" ", "", "'", "", "-", "").Replace(strings.ToLower(chain))
	aliases := map[string]string{"pki.goog": "google", "amazontrust.com": "amazon", "awstrust.com": "amazon", "amazonaws.com": "amazon", "usertrust.com": "sectigo", "comodoca.com": "sectigo", "digicert.com": "digicert"}
	for _, name := range allowed {
		name = normalizeDNSName(name)
		label, _, _ := strings.Cut(organizationalDomain(name), ".")
		if alias := aliases[name]; alias != "" && strings.Contains(compact, alias) {
			return true
		}
		if len(label) >= 3 && strings.Contains(compact, strings.ReplaceAll(label, "-", "")) {
			return true
		}
	}
	return false
}
