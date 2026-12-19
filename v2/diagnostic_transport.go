package whodis

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

func newDiagnosticTransport(dialer policyDialer, timeout time.Duration) *http.Transport {
	if dialer.Timeout <= 0 {
		dialer.Timeout = minimumDuration(timeout, 4*time.Second)
	}
	if dialer.Description == "" {
		dialer.Description = "diagnostic destination"
	}
	return &http.Transport{
		MaxIdleConns:           32,
		MaxIdleConnsPerHost:    8,
		MaxConnsPerHost:        8,
		IdleConnTimeout:        30 * time.Second,
		TLSHandshakeTimeout:    minimumDuration(timeout, 4*time.Second),
		ResponseHeaderTimeout:  minimumDuration(timeout, 5*time.Second),
		MaxResponseHeaderBytes: 1 << 20,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext:            dialer.DialContext,
	}
}

func newDiagnosticHTTPClientWithTransport(transport *http.Transport, dialer policyDialer, timeout time.Duration, redirectLimit int, onRedirect func(string)) *http.Client {
	if dialer.Timeout <= 0 {
		dialer.Timeout = minimumDuration(timeout, 4*time.Second)
	}
	if dialer.Description == "" {
		dialer.Description = "diagnostic destination"
	}
	if transport == nil {
		transport = newDiagnosticTransport(dialer, timeout)
		transport.DisableKeepAlives = true
	}
	client := &http.Client{Transport: transport, Timeout: timeout}
	client.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if onRedirect != nil {
			onRedirect(request.URL.String())
		}
		if len(via) >= redirectLimit {
			return fmt.Errorf("too many redirects")
		}
		if request.URL.Scheme != "https" && request.URL.Scheme != "http" {
			return fmt.Errorf("unsupported redirect scheme %q", request.URL.Scheme)
		}
		_, err := dialer.permittedAddresses(request.Context(), request.URL.Hostname())
		return err
	}
	return client
}

func newDiagnosticHTTPClient(policy NetworkPolicy, timeout time.Duration, redirectLimit int, onRedirect func(string)) *http.Client {
	dialer := policyDialer{Policy: policy, Timeout: minimumDuration(timeout, 4*time.Second), Description: "diagnostic destination"}
	return newDiagnosticHTTPClientWithTransport(nil, dialer, timeout, redirectLimit, onRedirect)
}

// diagnosticHostResolver returns a custom host resolver callback backed by dns
// whenever explicit DNS resolvers are configured, avoiding leaks to
// net.DefaultResolver.
func diagnosticHostResolver(dns DNSProvider, dnsOptions DNSOptions) func(context.Context, string) ([]netip.Addr, error) {
	if dns == nil || len(dnsOptions.Resolvers) == 0 {
		return nil
	}
	baseOptions := dnsOptions
	baseOptions.Types = []string{"A", "AAAA"}
	baseOptions.Globalping = false
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		name, err := ParseDNSName(host)
		if err != nil {
			return nil, err
		}
		result, queryErr := dns.Query(ctx, name, baseOptions)
		addresses := resolvedHostAddresses(result, name)
		if len(addresses) > 0 {
			return addresses, nil
		}
		if queryErr != nil {
			return nil, queryErr
		}
		return nil, fmt.Errorf("no addresses resolved for %s", name)
	}
}

func resolvedHostAddresses(result *DNSOperationResult, host string) []netip.Addr {
	if result == nil {
		return nil
	}
	var answers []DNSRecord
	for _, message := range result.Messages {
		answers = append(answers, message.Answer...)
	}
	if len(answers) == 0 && result.Inventory != nil {
		answers = result.Inventory.Records
	}
	owners := cnameChainOwners(answers, host)
	seen := make(map[netip.Addr]struct{})
	var addresses []netip.Addr
	for _, record := range answers {
		if record.Type != "A" && record.Type != "AAAA" {
			continue
		}
		if _, matched := owners[normalizeDNSName(record.Name)]; !matched {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(record.Value))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		addresses = append(addresses, addr)
	}
	return addresses
}

func minimumDuration(left, right time.Duration) time.Duration {
	if left < right {
		return left
	}
	return right
}

func diagnosticProbeError(scope string, err error) (string, bool) {
	if err == nil {
		return "", false
	}
	message := strings.TrimSpace(scope)
	if message != "" {
		message += ": "
	}
	message += err.Error()
	return message, diagnosticDestinationBlocked(err)
}
