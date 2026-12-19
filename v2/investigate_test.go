package whodis

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	mdns "github.com/miekg/dns"
	wappalyzer "github.com/projectdiscovery/wappalyzergo"
)

type investigationDNSFixture struct {
	records []DNSRecord
	queries map[string][]DNSRecord
	query   func(string, DNSOptions) (*DNSOperationResult, error)
}

func (fixture investigationDNSFixture) Query(_ context.Context, name string, options DNSOptions) (*DNSOperationResult, error) {
	if fixture.query != nil {
		return fixture.query(name, options)
	}
	return &DNSOperationResult{Mode: "query", Messages: []DNSMessage{{Name: name, Answer: fixture.queries[normalizeDNSName(name)]}}}, nil
}
func (fixture investigationDNSFixture) Inventory(context.Context, string, DNSOptions) (*DNSOperationResult, error) {
	return &DNSOperationResult{Mode: "inventory", Inventory: &DNSResult{Records: fixture.records}}, nil
}
func (fixture investigationDNSFixture) Compare(context.Context, string, DNSOptions) (*DNSOperationResult, error) {
	return nil, nil
}
func (fixture investigationDNSFixture) Trace(context.Context, string, DNSOptions) (*DNSOperationResult, error) {
	return nil, nil
}
func (fixture investigationDNSFixture) Transfer(context.Context, string, DNSOptions) (*DNSOperationResult, error) {
	return nil, nil
}

type investigationRegistrationFixture struct{}

func (investigationRegistrationFixture) Lookup(_ context.Context, subject Subject, _ LookupOptions) (RegistrationResult, error) {
	return RegistrationResult{
		Route:  RouteDecision{Protocol: ProtocolRDAP, Endpoint: "https://rdap.example.test"},
		Object: Object{Kind: KindIP, Name: "EXAMPLE-NET", CIDR: []string{"93.184.216.0/24"}, Entities: []Entity{{Roles: []string{"registrant"}, Name: "Amazon Technologies Inc."}}},
	}, nil
}

func investigationHTTPFixture(headers http.Header, body string) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     headers.Clone(),
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    request,
		}, nil
	})}
}

func TestInvestigationSynthesizesLayeredStackWithoutOverclaimingMail(t *testing.T) {
	domain := "example.test"
	address := "93.184.216.34"
	records := []DNSRecord{
		{Name: domain, Type: "A", Value: address},
		{Name: domain, Type: "NS", Value: "ns001.inceptionwebsites.co."},
		{Name: domain, Type: "MX", Value: "0 example.test."},
		{Name: domain, Type: "TXT", Value: `"v=spf1 ip4:93.184.216.34 include:relay.mailchannels.net ~all"`},
		{Name: "cpanel." + domain, Type: "A", Value: address},
		{Name: "webmail." + domain, Type: "A", Value: address},
		{Name: "cpcontacts." + domain, Type: "A", Value: address},
		{Name: "cpcalendars." + domain, Type: "CNAME", Value: "server." + domain + "."},
		{Name: "server." + domain, Type: "A", Value: address},
	}
	reverse, _ := mdnsReverse(address)
	dns := investigationDNSFixture{records: records, queries: map[string][]DNSRecord{
		normalizeDNSName(reverse): {{Name: reverse, Type: "PTR", Value: "web006.inceptionseo.com."}},
	}}
	provider := newNativeInvestigationProvider(dns, investigationRegistrationFixture{}, NetworkPolicy{}, nil, nil, nil)
	diagnosis := &DiagnosisReport{Domain: domain, DNS: &DNSOperationResult{Inventory: &DNSResult{Records: records}}}
	headers := http.Header{"Server": {"LiteSpeed"}, "X-Redirect-By": {"WordPress"}, "X-Two-Version": {"2.33.0"}}
	report, err := provider.Investigate(context.Background(), Subject{Canonical: domain, RegistrationDomain: domain, Kind: SubjectRegistrableDomain}, diagnosis, InvestigationOptions{
		HTTPClient: investigationHTTPFixture(headers, `<html><link href="/wp-content/plugins/elementor/app.css"></html>`),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"WordPress", "Elementor", "TenWeb", "LiteSpeed", "Amazon Web Services", "Inception Websites", "Same-host mail", "MailChannels", "cPanel-style service layout"} {
		if !hasComponent(report.Components, expected) {
			t.Errorf("missing %q in %#v", expected, report.Components)
		}
	}
	elementor := homepageComponent(report.Components, "Elementor")
	if elementor == nil || elementor.Parent != "WordPress" || elementor.Role != "Page builder" || !containsFold(elementor.Traits, "Page builders") || !containsFold(elementor.Basis, "asset_path") {
		t.Fatalf("granular Elementor component = %#v", elementor)
	}
	if report.Homepage == nil || !report.Homepage.MarkupAnalyzed || !hasFinding(report.Findings, "web.homepage.response") || !hasFinding(report.Findings, "web.security.headers") {
		t.Fatalf("homepage investigation = (%#v, %#v)", report.Homepage, report.Findings)
	}
	if hasComponent(report.Components, "Microsoft 365") {
		t.Fatalf("autodiscover-free local mail was mislabeled Microsoft 365: %#v", report.Components)
	}
	if len(report.Networks) != 1 || report.Networks[0].Provider != "Amazon Web Services" || len(report.Networks[0].PTR) != 1 {
		t.Fatalf("network observations = %#v", report.Networks)
	}
	if !strings.Contains(report.Summary, "Web: ") || !strings.Contains(report.Summary, "Network: Amazon Web Services") {
		t.Fatalf("summary = %q", report.Summary)
	}
}

func TestAutodiscoverAloneDoesNotClaimMicrosoft365OrCPanel(t *testing.T) {
	records := []DNSRecord{{Name: "autodiscover.example.test", Type: "A", Value: "93.184.216.34"}}
	components := newComponentAccumulator()
	components.addDNS("example.test", records)
	for _, name := range []string{"Microsoft 365", "cPanel-style service layout"} {
		if hasComponent(components.values(), name) {
			t.Fatalf("single autodiscover record claimed %s", name)
		}
	}
}

func TestComponentAccumulatorCapsEvidenceWithoutInflatingTheTotal(t *testing.T) {
	components := newComponentAccumulator()
	evidence := make([]InvestigationEvidence, 0, maximumComponentEvidence+2)
	for index := 0; index < maximumComponentEvidence+2; index++ {
		evidence = append(evidence, InvestigationEvidence{Source: "http", Field: "signal", Value: fmt.Sprintf("value-%d", index)})
	}
	component := StackComponent{Category: StackWebApplication, Name: "Example CMS", Confidence: ConfidenceMedium, Evidence: evidence}
	components.add(component)
	components.add(component)
	values := components.values()
	if len(values) != 1 || len(values[0].Evidence) != maximumComponentEvidence || values[0].EvidenceTotal != maximumComponentEvidence+2 {
		t.Fatalf("capped component = %#v", values)
	}
}

func TestExplicitTechnologyHeadersCaptureVersionsAndBasis(t *testing.T) {
	components := newComponentAccumulator()
	components.addWeb(nil, nil, webInvestigationObservation{
		URL: "https://example.test/",
		Headers: http.Header{
			"Server":       {"nginx/1.26.3"},
			"X-Powered-By": {"PHP/8.4.1"},
			"X-Pingback":   {"https://example.test/xmlrpc.php"},
		},
	})
	values := components.values()
	for _, expected := range []struct {
		name, version string
	}{
		{"nginx", "1.26.3"},
		{"PHP", "8.4.1"},
		{"WordPress", ""},
	} {
		component := homepageComponent(values, expected.name)
		if component == nil || component.Version != expected.version || component.Confidence != ConfidenceHigh || !containsFold(component.Basis, "header") {
			t.Errorf("%s component = %#v", expected.name, component)
		}
	}
}

func TestWappalyzerImplicationsCanBeMarkedAsIndirect(t *testing.T) {
	implications := wappalyzerImplicationMap()
	parents := implications["mysql"]
	if !containsFold(parents, "WordPress") || !detectedParent(parents, map[string]wappalyzer.AppInfo{"WordPress:6.8": {}}) {
		t.Fatalf("WordPress implication map = %#v", parents)
	}
}

func TestFingerprintResourcesAreSharedAcrossEngines(t *testing.T) {
	first, firstImplications := fingerprintResources()
	second, secondImplications := fingerprintResources()
	if first == nil || first != second || len(firstImplications) == 0 || len(secondImplications) == 0 {
		t.Fatalf("fingerprint resources were rebuilt or unavailable: %p %p %d %d", first, second, len(firstImplications), len(secondImplications))
	}
}

func TestPublicHomepageEvidenceStripsURLSecretsAndControlCharacters(t *testing.T) {
	parsed, err := url.Parse("https://user:secret@example.test/path?token=private#fragment")
	if err != nil {
		t.Fatal(err)
	}
	if got := sanitizedObservationURL(parsed); got != "https://example.test/path" {
		t.Fatalf("sanitized URL = %q", got)
	}
	if got := cleanHeaderValue("nginx\x1b[31m\r\nspoofed\u202e"); strings.ContainsRune(got, '\x1b') || strings.ContainsRune(got, '\u202e') || strings.ContainsAny(got, "\r\n") {
		t.Fatalf("clean header retained terminal controls: %q", got)
	}
}

func TestDNSProviderSignaturesRequireAHostnameBoundary(t *testing.T) {
	if provider := providerByDNSHost("ns1.evilcloudflare.com", dnsProviderSignatures); provider.name != "" {
		t.Fatalf("lookalike hostname matched %q", provider.name)
	}
	if provider := providerByDNSHost("anna.ns.cloudflare.com", dnsProviderSignatures); provider.name != "Cloudflare DNS" {
		t.Fatalf("Cloudflare nameserver matched %q", provider.name)
	}
}

func TestCPanelPatternCanMatchTheWWWWebAddress(t *testing.T) {
	address := "93.184.216.34"
	components := newComponentAccumulator()
	components.addDNS("example.test", []DNSRecord{
		{Name: "www.example.test", Type: "A", Value: address},
		{Name: "cpanel.example.test", Type: "A", Value: address},
		{Name: "webmail.example.test", Type: "A", Value: address},
		{Name: "whm.example.test", Type: "A", Value: address},
	})
	if !hasComponent(components.values(), "cPanel-style service layout") {
		t.Fatal("co-hosted cPanel service pattern was not detected through www")
	}
}

func TestMailEvidenceCanSuggestGoDaddyManagedMicrosoft365(t *testing.T) {
	components := newComponentAccumulator()
	components.addDNS("example.test", []DNSRecord{
		{Name: "example.test", Type: "MX", Value: "0 example-test.mail.protection.outlook.com."},
		{Name: "example.test", Type: "TXT", Value: `"v=spf1 include:secureserver.net -all"`},
	})
	values := components.values()
	if !hasComponent(values, "Microsoft 365") || !hasComponent(values, "GoDaddy Email") || !hasComponent(values, "GoDaddy-managed Microsoft 365") {
		t.Fatalf("mail inference = %#v", values)
	}
	for _, component := range values {
		if component.Name == "GoDaddy-managed Microsoft 365" && component.Confidence != ConfidenceMedium {
			t.Fatalf("reseller inference confidence = %q", component.Confidence)
		}
	}
}

func TestOTXEnrichmentUsesOptionalKeyAndParsesPassiveDNS(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Header.Get("X-OTX-API-KEY") != "test-key" {
			t.Errorf("OTX API key = %q", request.Header.Get("X-OTX-API-KEY"))
		}
		if !strings.Contains(request.URL.Path, "/indicators/IPv4/93.184.216.34/passive_dns") {
			t.Errorf("OTX path = %q", request.URL.Path)
		}
		return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{
			"count":2,"passive_dns":[
				{"hostname":"current.example","address":"93.184.216.34","record_type":"A","first":"2025-01-01T00:00:00","last":"2026-01-01T00:00:00","asn":"AS64500 Example"},
				{"hostname":"ignored.example","address":"93.184.216.34","record_type":"MX"}
			]}`)), Request: request}, nil
	})}
	provider := &otxEnrichmentProvider{networkPolicy: NetworkPolicy{AllowPrivate: true, AllowInsecureHTTP: true}, slots: make(chan struct{}, 2)}
	result, err := provider.Enrich(context.Background(), InvestigationSeed{Addresses: []string{"93.184.216.34"}}, EnrichmentOptions{
		Endpoint: "http://127.0.0.1:8080/api/v1", Token: "test-key", Limit: 25, HTTPClient: client,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Total != 2 || len(result.Related) != 1 || result.Related[0].Hostname != "current.example" || result.Related[0].FirstSeen.IsZero() {
		t.Fatalf("OTX result = %#v", result)
	}
}

func TestOTXEnrichmentPreservesRateLimitClassification(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusTooManyRequests, Status: "429 Too Many Requests", Header: make(http.Header), Body: http.NoBody, Request: request}, nil
	})}
	provider := &otxEnrichmentProvider{networkPolicy: NetworkPolicy{AllowPrivate: true, AllowInsecureHTTP: true}, slots: make(chan struct{}, 2)}
	_, err := provider.Enrich(context.Background(), InvestigationSeed{Addresses: []string{"93.184.216.34"}}, EnrichmentOptions{
		Endpoint: "http://127.0.0.1:8080/api/v1", HTTPClient: client,
	})
	var lookup *LookupError
	if !errors.As(err, &lookup) || lookup.Kind != ErrorRateLimited {
		t.Fatalf("OTX error = %v, want rate_limited", err)
	}
}

func TestRelatedValidationUsesOnlyTheObservedAddressFamily(t *testing.T) {
	var requested DNSOptions
	dns := investigationDNSFixture{query: func(name string, options DNSOptions) (*DNSOperationResult, error) {
		requested = options
		return &DNSOperationResult{Messages: []DNSMessage{{Name: name, Answer: []DNSRecord{{Name: name, Type: "A", Value: "93.184.216.34"}}}}}, nil
	}}
	provider := &nativeInvestigationProvider{dns: dns}
	observations := []RelatedObservation{{Hostname: "current.example", Address: "93.184.216.34", Current: RelatedUnknown}}
	provider.validateRelated(context.Background(), observations, DNSOptions{Globalping: true})
	if observations[0].Current != RelatedCurrent || strings.Join(requested.Types, ",") != "A" || requested.Globalping {
		t.Fatalf("related validation = (%#v, %#v)", observations[0], requested)
	}
}

func TestRelatedValidationDoesNotCallAnIncompleteLookupStale(t *testing.T) {
	dns := investigationDNSFixture{query: func(name string, _ DNSOptions) (*DNSOperationResult, error) {
		return &DNSOperationResult{Messages: []DNSMessage{{Name: name}}}, errors.New("resolver interrupted")
	}}
	provider := &nativeInvestigationProvider{dns: dns}
	observations := []RelatedObservation{{Hostname: "uncertain.example", Address: "2001:4860:4860::8888", Current: RelatedUnknown}}
	provider.validateRelated(context.Background(), observations, DNSOptions{})
	if observations[0].Current != RelatedUnknown {
		t.Fatalf("incomplete lookup state = %q, want unknown", observations[0].Current)
	}
}

func TestServerHeaderClassifiesKnownEdgeServices(t *testing.T) {
	components := newComponentAccumulator()
	components.addWeb(nil, nil, webInvestigationObservation{URL: "https://example.test/", Headers: http.Header{"Server": {"cloudflare"}}})
	values := components.values()
	if !hasComponent(values, "Cloudflare") || values[0].Category != StackEdge {
		t.Fatalf("edge header components = %#v", values)
	}
}

func TestInvestigationLinkRequiresSafeTemplate(t *testing.T) {
	link, err := resolveInvestigationLink("https://intel.example/{type}/{value}", "ip", "2001:db8::1")
	if err != nil || !strings.Contains(link.URL, "2001:db8::1") && !strings.Contains(link.URL, "2001:db8:%3A1") {
		t.Fatalf("link = %#v, %v", link, err)
	}
	if _, err := resolveInvestigationLink("file:///tmp/{value}", "ip", "192.0.2.1"); err == nil {
		t.Fatal("unsafe link template was accepted")
	}
}

func TestInvestigationLinkCatalogIsTypedSafeAndDeterministic(t *testing.T) {
	providers := AvailableInvestigationLinkProviders()
	if len(providers) != 14 || providers[0].ID != "otx" || providers[len(providers)-1].ID != "ipinfo" {
		t.Fatalf("provider catalog = %#v", providers)
	}
	seen := make(map[string]bool)
	for _, provider := range providers {
		if seen[provider.ID] || provider.ID == "" || provider.Label == "" || provider.Purpose == "" || len(provider.Targets) == 0 {
			t.Fatalf("invalid provider descriptor = %#v", provider)
		}
		seen[provider.ID] = true
	}
	providers[0].Targets[0] = "mutated"
	if AvailableInvestigationLinkProviders()[0].Targets[0] != "domain" {
		t.Fatal("provider catalog returned mutable target storage")
	}

	core, err := selectedInvestigationLinkDefinitions(nil)
	if err != nil || len(core) != 8 {
		t.Fatalf("core definitions = %d, %v", len(core), err)
	}
	domainLinks := buildInvestigationLinks(core, "domain", "example.com")
	ipv4Links := buildInvestigationLinks(core, "ip", "8.8.8.8")
	ipv6Links := buildInvestigationLinks(core, "ip", "2606:4700:4700::1111")
	if len(domainLinks) != 6 || len(ipv4Links) != 4 || len(ipv6Links) != 3 {
		t.Fatalf("core links = domain:%d ipv4:%d ipv6:%d", len(domainLinks), len(ipv4Links), len(ipv6Links))
	}
	for _, link := range append(append(domainLinks, ipv4Links...), ipv6Links...) {
		parsed, parseErr := url.Parse(link.URL)
		if parseErr != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
			t.Fatalf("unsafe generated link = %#v, %v", link, parseErr)
		}
	}
	if domainLinks[4].URL != "https://crt.sh/?q=%25.example.com" || ipv4Links[3].URL != "https://platform.censys.io/search?q=8.8.8.8" {
		t.Fatalf("typed URL builders = (%q, %q)", domainLinks[4].URL, ipv4Links[3].URL)
	}
}

func TestInvestigationLinkSelectionValidation(t *testing.T) {
	for _, selection := range [][]string{{"all", "otx"}, {"core", "virustotal"}, {"off", "otx"}, {"unknown"}} {
		if err := ValidateInvestigationOptions(InvestigationOptions{LinkProviders: selection}); err == nil {
			t.Fatalf("invalid selection accepted: %#v", selection)
		}
	}
	if err := ValidateInvestigationOptions(InvestigationOptions{LinkProviders: []string{"off"}, ExternalLinkTemplate: "off"}); err == nil {
		t.Fatal("conflicting off controls were accepted")
	}
	selected, err := selectedInvestigationLinkDefinitions([]string{"ipinfo,otx", "ipinfo"})
	if err != nil || len(selected) != 2 || selected[0].provider.ID != "otx" || selected[1].provider.ID != "ipinfo" {
		t.Fatalf("explicit selection = %#v, %v", selected, err)
	}
}

func hasComponent(components []StackComponent, name string) bool {
	for _, component := range components {
		if component.Name == name {
			return true
		}
	}
	return false
}

func mdnsReverse(address string) (string, error) {
	return mdns.ReverseAddr(address)
}

func TestMultiStringTXTIsReconstructedBeforeProviderMatching(t *testing.T) {
	parts := []string{"v=spf1 include:spf.protect", "ion.outlook.com include:relay-" + strings.Repeat("x", 220) + ".example ", "~all"}
	if len(strings.Join(parts, "")) <= 255 {
		t.Fatal("test data no longer exercises a >255-byte TXT value")
	}
	components := newComponentAccumulator()
	components.addDNS("example.test", []DNSRecord{{Name: "example.test", Type: "TXT", Value: dnsRData(testTXT("example.test.", parts...))}})
	if !hasComponent(components.values(), "Microsoft 365") {
		t.Fatalf("split multi-string SPF provider was not reconstructed: %#v", components.values())
	}
}

func TestNativeInvestigationProviderLazyWappalyzerInit(t *testing.T) {
	dns := investigationDNSFixture{}
	provider := newNativeInvestigationProvider(dns, investigationRegistrationFixture{}, NetworkPolicy{}, nil, nil, nil).(*nativeInvestigationProvider)
	if provider.fingerprintsLoaded || provider.fingerprinter != nil {
		t.Fatal("Wappalyzer resources were eagerly initialized during provider construction")
	}
	var loads atomic.Int32
	provider.loadFingerprints = func() (*wappalyzer.Wappalyze, map[string][]string) {
		loads.Add(1)
		return fingerprintResources()
	}
	if loads.Load() != 0 {
		t.Fatalf("loader called %d times before Investigate", loads.Load())
	}
	subject := Subject{Canonical: "example.test", RegistrationDomain: "example.test", Kind: SubjectRegistrableDomain}
	options := InvestigationOptions{HTTPClient: investigationHTTPFixture(http.Header{"Server": {"nginx/1.26.3"}}, "<html><title>Lazy</title></html>")}
	if _, err := provider.Investigate(context.Background(), subject, &DiagnosisReport{Domain: "example.test"}, options); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Investigate(context.Background(), subject, &DiagnosisReport{Domain: "example.test"}, options); err != nil {
		t.Fatal(err)
	}
	if loads.Load() != 1 || !provider.fingerprintsLoaded || provider.fingerprinter == nil {
		t.Fatalf("lazy Wappalyzer load count = %d, loaded = %v, fingerprinter = %v", loads.Load(), provider.fingerprintsLoaded, provider.fingerprinter)
	}
}

func TestFetchWebFallsBackToWWWWhenApexFails(t *testing.T) {
	var requested []string
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requested = append(requested, request.URL.String())
		if request.URL.Hostname() == "example.test" {
			return nil, errors.New("apex unreachable")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Proto:      "HTTP/1.1",
			Header:     http.Header{"Server": {"nginx/1.26.3"}, "Content-Type": {"text/html; charset=utf-8"}},
			Body:       io.NopCloser(strings.NewReader("<html><title>WWW Fallback</title></html>")),
			Request:    request,
		}, nil
	})}
	provider := newNativeInvestigationProvider(investigationDNSFixture{}, investigationRegistrationFixture{}, NetworkPolicy{}, nil, nil, nil)
	report, err := provider.Investigate(
		context.Background(),
		Subject{Canonical: "example.test", RegistrationDomain: "example.test", Kind: SubjectRegistrableDomain},
		&DiagnosisReport{Domain: "example.test"},
		InvestigationOptions{HTTPClient: client},
	)
	if err != nil {
		t.Fatal(err)
	}
	if report.Homepage == nil || report.Homepage.URL != "https://www.example.test/" || report.Homepage.Status != http.StatusOK {
		t.Fatalf("www fallback homepage = %#v (requested=%v)", report.Homepage, requested)
	}
	if !hasComponent(report.Components, "Nginx") {
		t.Fatalf("www fallback did not fingerprint response headers: %#v", report.Components)
	}
	wantPrefix := []string{"https://example.test/", "http://example.test/", "https://www.example.test/", "https://example.test/.well-known/security.txt"}
	if len(requested) != len(wantPrefix) {
		t.Fatalf("requested URLs = %v, want %v", requested, wantPrefix)
	}
	for index := range wantPrefix {
		if requested[index] != wantPrefix[index] {
			t.Fatalf("requested[%d] = %q, want %q", index, requested[index], wantPrefix[index])
		}
	}
}

type countingCIDRRegistrationFixture struct {
	calls atomic.Int32
}

func (fixture *countingCIDRRegistrationFixture) Lookup(_ context.Context, subject Subject, _ LookupOptions) (RegistrationResult, error) {
	fixture.calls.Add(1)
	switch {
	case strings.HasPrefix(subject.Canonical, "93.184.216."):
		return RegistrationResult{
			Route:  RouteDecision{Protocol: ProtocolRDAP},
			Object: Object{Kind: KindIP, Name: "EXAMPLE-NET", CIDR: []string{"93.184.216.0/24"}, Entities: []Entity{{Roles: []string{"registrant"}, Name: "Example Corp"}}},
		}, nil
	case strings.HasPrefix(subject.Canonical, "1.1.1."):
		return RegistrationResult{
			Route:  RouteDecision{Protocol: ProtocolRDAP},
			Object: Object{Kind: KindIP, Name: "APNIC-LABS", CIDR: []string{"1.1.1.0/24"}, Entities: []Entity{{Roles: []string{"registrant"}, Name: "Cloudflare"}}},
		}, nil
	default:
		return RegistrationResult{
			Route:  RouteDecision{Protocol: ProtocolRDAP},
			Object: Object{Kind: KindIP, Name: "CF-V6", CIDR: []string{"2606:4700:4700::/48"}, Entities: []Entity{{Roles: []string{"registrant"}, Name: "Cloudflare"}}},
		}, nil
	}
}

func TestInspectNetworksDeduplicatesIPsWithinSameCIDR(t *testing.T) {
	reg := &countingCIDRRegistrationFixture{}
	provider := newNativeInvestigationProvider(investigationDNSFixture{}, reg, NetworkPolicy{}, nil, nil, nil).(*nativeInvestigationProvider)
	addresses := []string{
		"93.184.216.34",
		"93.184.216.35",
		"1.1.1.1",
		"2606:4700:4700::1111",
		"2606:4700:4700::1001",
	}
	observations, warnings := provider.inspectNetworks(context.Background(), addresses, DNSOptions{}, nil, "off")
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings = %v", warnings)
	}
	if reg.calls.Load() != 3 {
		t.Fatalf("IP registration lookups = %d, want 3 (deduplicated by CIDR)", reg.calls.Load())
	}
	if len(observations) != len(addresses) {
		t.Fatalf("observations = %d, want %d", len(observations), len(addresses))
	}
	for _, observation := range observations {
		if observation.NetworkName == "" || observation.Provider == "" || len(observation.CIDR) == 0 {
			t.Fatalf("deduplicated observation missing metadata: %#v", observation)
		}
	}
}

func TestSharedHomepageObservationReusesDiagnoseFetch(t *testing.T) {
	shared := newSharedHomepageObservation("example.test")
	shared.record("https://example.test/", webInvestigationObservation{
		URL:         "https://example.test/",
		Status:      http.StatusOK,
		HTTPVersion: "HTTP/1.1",
		ContentType: "text/html",
		Headers:     http.Header{"Server": {"nginx/1.26.3"}},
		Body:        []byte("<html><title>Shared</title></html>"),
	}, nil)
	provider := newNativeInvestigationProvider(investigationDNSFixture{}, investigationRegistrationFixture{}, NetworkPolicy{}, nil, nil, nil)
	ctx := withSharedHomepage(context.Background(), shared)
	report, err := provider.Investigate(
		ctx,
		Subject{Canonical: "example.test", RegistrationDomain: "example.test", Kind: SubjectRegistrableDomain},
		&DiagnosisReport{Domain: "example.test"},
		InvestigationOptions{DNS: DNSOptions{Resolvers: []string{"fixture"}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if report.Homepage == nil || report.Homepage.URL != "https://example.test/" || !hasComponent(report.Components, "Nginx") {
		t.Fatalf("shared homepage was not reused: homepage=%#v components=%#v", report.Homepage, report.Components)
	}
}

func TestMatchCachedCIDRPrefersMostSpecificPrefix(t *testing.T) {
	cache := []cachedCIDRRegistration{
		{
			prefixes:     parseRegistrationPrefixes([]string{"93.184.0.0/16"}),
			registration: RegistrationResult{Object: Object{Name: "BROAD-V4", CIDR: []string{"93.184.0.0/16"}}},
		},
		{
			prefixes:     parseRegistrationPrefixes([]string{"93.184.216.0/24"}),
			registration: RegistrationResult{Object: Object{Name: "SPECIFIC-V4", CIDR: []string{"93.184.216.0/24"}}},
		},
		{
			prefixes:     parseRegistrationPrefixes([]string{"2606:4700::/32"}),
			registration: RegistrationResult{Object: Object{Name: "BROAD-V6", CIDR: []string{"2606:4700::/32"}}},
		},
		{
			prefixes:     parseRegistrationPrefixes([]string{"2606:4700:4700::/48"}),
			registration: RegistrationResult{Object: Object{Name: "SPECIFIC-V6", CIDR: []string{"2606:4700:4700::/48"}}},
		},
	}

	if got, ok := matchCachedCIDR(cache, "93.184.216.34"); !ok || got.Object.Name != "SPECIFIC-V4" {
		t.Fatalf("IPv4 match = (%#v, %v), want SPECIFIC-V4", got, ok)
	}
	if got, ok := matchCachedCIDR(cache, "93.184.1.1"); !ok || got.Object.Name != "BROAD-V4" {
		t.Fatalf("broad IPv4 match = (%#v, %v), want BROAD-V4", got, ok)
	}
	if got, ok := matchCachedCIDR(cache, "2606:4700:4700::1111"); !ok || got.Object.Name != "SPECIFIC-V6" {
		t.Fatalf("IPv6 match = (%#v, %v), want SPECIFIC-V6", got, ok)
	}
	if got, ok := matchCachedCIDR(cache, "2606:4700:1::1"); !ok || got.Object.Name != "BROAD-V6" {
		t.Fatalf("broad IPv6 match = (%#v, %v), want BROAD-V6", got, ok)
	}
	if _, ok := matchCachedCIDR(cache, "1.1.1.1"); ok {
		t.Fatal("unrelated address unexpectedly matched cached CIDR")
	}
}

func TestWebObservationEndpointsSkipsWWWForIPLiterals(t *testing.T) {
	cases := []struct {
		input string
		want  []string
	}{
		{"93.184.216.34", []string{"https://93.184.216.34/", "http://93.184.216.34/"}},
		{"2001:db8::1", []string{"https://[2001:db8::1]/", "http://[2001:db8::1]/"}},
		{"[2001:db8::1]", []string{"https://[2001:db8::1]/", "http://[2001:db8::1]/"}},
		{"www.example.test", []string{"https://www.example.test/", "http://www.example.test/"}},
		{"Example.TEST.", []string{"https://example.test/", "http://example.test/", "https://www.example.test/", "http://www.example.test/"}},
	}
	for _, tc := range cases {
		got := webObservationEndpoints(tc.input)
		if len(got) != len(tc.want) {
			t.Fatalf("webObservationEndpoints(%q) = %v, want %v", tc.input, got, tc.want)
		}
		for index := range tc.want {
			if got[index] != tc.want[index] {
				t.Fatalf("webObservationEndpoints(%q)[%d] = %q, want %q", tc.input, index, got[index], tc.want[index])
			}
		}
	}

	var requested []string
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requested = append(requested, request.URL.String())
		return nil, errors.New("unreachable")
	})}
	provider := newNativeInvestigationProvider(investigationDNSFixture{}, investigationRegistrationFixture{}, NetworkPolicy{}, nil, nil, nil).(*nativeInvestigationProvider)
	_, _ = provider.fetchWeb(context.Background(), "93.184.216.34", client)
	if len(requested) != 2 || requested[0] != "https://93.184.216.34/" || requested[1] != "http://93.184.216.34/" {
		t.Fatalf("fetchWeb IP literal attempted unexpected URLs: %v", requested)
	}
}

func TestSecurityTxtAndFCrDNS(t *testing.T) {
	const ip = "93.184.216.34"
	reverse, _ := mdns.ReverseAddr(ip)
	dns := investigationDNSFixture{queries: map[string][]DNSRecord{
		normalizeDNSName(reverse): {{Name: reverse, Type: "PTR", Value: "host.test."}},
		"host.test":               {{Name: "host.test", Type: "A", Value: ip}},
	}}
	provider := newNativeInvestigationProvider(dns, investigationRegistrationFixture{}, NetworkPolicy{}, nil, nil, nil).(*nativeInvestigationProvider)
	var paths []string
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		paths = append(paths, r.URL.Path)
		status, body := 200, "<html></html>"
		switch r.URL.Path {
		case "/.well-known/security.txt":
			status = 404
		case "/security.txt":
			body = "Contact: mailto:security@example.test\r\nExpires: 2020-01-01T00:00:00Z\nPreferred-Languages: en, fr\nEncryption: key\nAcknowledgments: thanks\nCanonical: file\nPolicy: policy\nHiring: careers"
		}
		return &http.Response{Request: r, StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	report, err := provider.Investigate(t.Context(), Subject{Canonical: "example.test"}, rangeDiagnosis(ip), InvestigationOptions{HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	profile := report.SecurityTxt
	if strings.Join(paths, ",") != "/,/.well-known/security.txt,/security.txt" || profile == nil || len(profile.Contact) != 1 || len(profile.PreferredLanguages) != 2 || len(profile.Encryption)+len(profile.Acknowledgments)+len(profile.Canonical)+len(profile.Policy)+len(profile.Hiring) != 5 || !hasFinding(report.Findings, "web.security_txt.expired") {
		t.Fatal(paths, profile)
	}
	if report.Networks[0].FCrDNS != "confirmed" {
		t.Fatal(report.Networks)
	}
	if provider.forwardConfirm(t.Context(), "8.8.8.8", []string{"host.test"}, DNSOptions{}) != "mismatch" || provider.forwardConfirm(t.Context(), ip, nil, DNSOptions{}) != "unverified" {
		t.Fatal("FCrDNS")
	}
	opts := InvestigationOptions{HTTPClient: investigationHTTPFixture(nil, "Contact: "+strings.Repeat("x", 64<<10))}
	if provider.securityTxt(t.Context(), "example.test", opts) != nil {
		t.Fatal("oversized file accepted")
	}
}

func rangeDiagnosis(ip string) *DiagnosisReport {
	return &DiagnosisReport{Domain: "example.test", DNS: &DNSOperationResult{Inventory: &DNSResult{Records: []DNSRecord{{Name: "example.test", Type: "A", Value: ip}}}}}
}

func TestSecurityTxtRedirectAndMediaType(t *testing.T) {
	const body = "Contact: mailto:security@example.test\nExpires: 2030-04-01T00:00:00Z\nExpires: bad\nPreferred-Languages: , en, , fr,,"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/security.txt":
			http.Redirect(w, r, "/contact.txt", http.StatusFound)
		case "/contact.txt":
			w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
			fmt.Fprint(w, body)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	provider := newNativeInvestigationProvider(investigationDNSFixture{}, investigationRegistrationFixture{}, NetworkPolicy{AllowPrivate: true}, nil, nil, nil).(*nativeInvestigationProvider)
	profile := provider.securityTxt(t.Context(), server.Listener.Addr().String(), InvestigationOptions{HTTPClient: server.Client()})
	if profile == nil || profile.URL != server.URL+"/contact.txt" || profile.Expires.Year() != 2030 || strings.Join(profile.PreferredLanguages, ",") != "en,fr" {
		t.Fatal(profile)
	}
	html := investigationHTTPFixture(http.Header{"Content-Type": {"text/html; charset=utf-8"}}, body)
	if profile := provider.securityTxt(t.Context(), "example.test", InvestigationOptions{HTTPClient: html}); profile != nil {
		t.Fatalf("accepted HTML response: %+v", profile)
	}
}

func TestInvestigationCloudRangesExplicitOnly(t *testing.T) {
	var calls atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := ""
		if r.URL.Hostname() != "example.test" {
			calls.Add(1)
			body = `{"prefixes":[{"ip_prefix":"93.184.216.0/24","service":"Hosting","region":"west"}]}`
		}
		return &http.Response{Request: r, StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	provider := newNativeInvestigationProvider(investigationDNSFixture{}, investigationRegistrationFixture{}, NetworkPolicy{}, nil, nil, nil)
	opts := InvestigationOptions{HTTPClient: client, CloudRangeProviders: []string{"aws"}, CloudRangeEndpoints: map[string]string{"aws": "https://feed.test"}}
	run := func() *InvestigationReport {
		report, err := provider.Investigate(t.Context(), Subject{Canonical: "example.test"}, rangeDiagnosis("93.184.216.34"), opts)
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	if run().Networks[0].CloudProvider != "" || calls.Load() != 0 {
		t.Fatal("default fetch")
	}
	opts.CloudRangesAutoRefresh = true
	opts.CloudRangeStore = NewCloudRangeStore(t.TempDir())
	run()
	opts.CloudRanges = true
	opts.CloudRangesAutoRefresh = false
	run()
	if calls.Load() != 0 {
		t.Fatal("unrequested fetch")
	}
	opts.CloudRangesAutoRefresh = true
	report := run()
	run()
	n := report.Networks[0]
	component := homepageComponent(report.Components, "aws")
	if calls.Load() != 1 || n.CloudRegion != "west" || n.CloudService != "Hosting" || n.CloudSource != "https://feed.test" || n.Operator != "Amazon Technologies Inc." || component == nil || component.Evidence[0].Source != "official-ip-range" {
		t.Fatal(calls.Load(), n, component)
	}
	opts.CloudRanges = false
	if run().Networks[0].CloudProvider != "aws" || calls.Load() != 1 {
		t.Fatal("injected cache")
	}
}
