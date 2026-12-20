package whodis

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const defaultHappyEyeballsDelay = 250 * time.Millisecond

// NetworkPolicy controls exceptional access to private network destinations.
// Automatically discovered referrals and diagnostic targets remain restricted
// to public addresses by default.
type NetworkPolicy struct {
	AllowPrivate      bool `json:"allow_private,omitempty" yaml:"allow_private,omitempty"`
	AllowInsecureHTTP bool `json:"allow_insecure_http,omitempty" yaml:"allow_insecure_http,omitempty"`
}

func validateAutomaticURL(ctx context.Context, endpoint string, policy NetworkPolicy) error {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Hostname() == "" {
		return lookupError(ErrorProtocol, "automatic referral returned an invalid URL", err)
	}
	if parsed.Scheme != "https" && !policy.AllowInsecureHTTP {
		return lookupError(ErrorProtocol, "automatic RDAP referrals must use HTTPS", nil)
	}
	return validateAutomaticHost(ctx, parsed.Hostname(), policy)
}

func validateAutomaticHost(ctx context.Context, host string, policy NetworkPolicy) error {
	_, err := permittedAutomaticAddresses(ctx, host, policy)
	return err
}

func permittedAutomaticAddresses(ctx context.Context, host string, policy NetworkPolicy) ([]netip.Addr, error) {
	return permittedNetworkAddresses(ctx, host, policy, "automatic referral")
}

var errPrivateNetworkDestination = errors.New("private network destination blocked")

func permittedNetworkAddresses(ctx context.Context, host string, policy NetworkPolicy, description string) ([]netip.Addr, error) {
	return permittedNetworkAddressesWithResolver(ctx, host, policy, description, nil)
}

func permittedNetworkAddressesWithResolver(ctx context.Context, host string, policy NetworkPolicy, description string, resolve func(context.Context, string) ([]netip.Addr, error)) ([]netip.Addr, error) {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return nil, lookupError(ErrorProtocol, description+" returned an empty host", nil)
	}
	var addresses []netip.Addr
	if address, err := netip.ParseAddr(host); err == nil {
		addresses = []netip.Addr{address}
	} else {
		var resolved []netip.Addr
		var resolveErr error
		if resolve != nil {
			resolved, resolveErr = resolve(ctx, host)
		} else {
			resolved, resolveErr = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
		if resolveErr != nil {
			return nil, lookupError(ErrorUnavailable, "could not resolve "+description, resolveErr)
		}
		addresses = resolved
	}
	if len(addresses) == 0 {
		return nil, lookupError(ErrorUnavailable, description+" has no addresses", nil)
	}
	permitted := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		// Ignore DNS64 synthesis only for public IPv4 destinations. Never
		// dial the synthesized address or infer a dial target from it.
		if nat64WellKnownPrefix.Contains(address.WithZone("")) {
			raw := address.As16()
			if address.Zone() == "" && publicNetworkAddress(netip.AddrFrom4([4]byte(raw[12:]))) {
				continue
			}
		} else if policy.AllowPrivate || publicNetworkAddress(address) {
			permitted = append(permitted, address)
			continue
		}
		return nil, lookupError(ErrorProtocol, fmt.Sprintf("%s resolved to non-public address %s and was blocked", description, address), errPrivateNetworkDestination)
	}
	if len(permitted) == 0 {
		return nil, lookupError(ErrorProtocol, description+" resolved only to NAT64 addresses and was blocked", errPrivateNetworkDestination)
	}
	return permitted, nil
}

func diagnosticDestinationBlocked(err error) bool {
	return errors.Is(err, errPrivateNetworkDestination)
}

// policyDialer resolves a target host once (using Resolve when supplied),
// enforces NetworkPolicy on every resolved IP to prevent DNS-rebinding bypasses,
// and connects using RFC 8305 Happy Eyeballs staggered dual-stack dialing.
type policyDialer struct {
	Policy        NetworkPolicy
	Timeout       time.Duration
	Description   string
	Resolve       func(context.Context, string) ([]netip.Addr, error)
	DialFunc      func(context.Context, string, string) (net.Conn, error)
	FallbackDelay time.Duration
}

func (d policyDialer) description() string {
	if strings.TrimSpace(d.Description) == "" {
		return "network destination"
	}
	return d.Description
}

func (d policyDialer) permittedAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	return permittedNetworkAddressesWithResolver(ctx, host, d.Policy, d.description(), d.Resolve)
}

func (d policyDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	description := d.description()
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, lookupError(ErrorProtocol, description+" returned an invalid network address", err)
	}
	addresses, err := d.permittedAddresses(ctx, host)
	if err != nil {
		return nil, err
	}
	return d.dialCandidates(ctx, network, port, interleaveAddresses(addresses))
}

func (d policyDialer) dialCandidates(ctx context.Context, network, port string, ordered []netip.Addr) (net.Conn, error) {
	description := d.description()
	if len(ordered) == 0 {
		return nil, lookupError(ErrorUnavailable, description+" has no addresses", nil)
	}
	if len(ordered) == 1 {
		connection, err := d.dialSingle(ctx, network, net.JoinHostPort(ordered[0].String(), port))
		if err != nil {
			return nil, lookupError(ErrorUnavailable, description+" is unavailable", err)
		}
		return connection, nil
	}

	delay := d.FallbackDelay
	if delay <= 0 {
		delay = defaultHappyEyeballsDelay
	}
	dialCtx, cancelAll := context.WithCancel(ctx)
	defer cancelAll()

	type dialAttempt struct {
		conn net.Conn
		err  error
	}
	results := make(chan dialAttempt, len(ordered))
	var winMu sync.Mutex
	won := false

	active := 0
	next := 0
	launchNext := func() {
		target := net.JoinHostPort(ordered[next].String(), port)
		next++
		active++
		go func() {
			conn, err := d.dialSingle(dialCtx, network, target)
			if err == nil {
				winMu.Lock()
				if won {
					winMu.Unlock()
					_ = conn.Close()
					results <- dialAttempt{err: context.Canceled}
					return
				}
				won = true
				winMu.Unlock()
				cancelAll()
				results <- dialAttempt{conn: conn}
				return
			}
			results <- dialAttempt{err: err}
		}()
	}

	launchNext()
	timer := time.NewTimer(delay)
	defer timer.Stop()

	var lastErr error
	for active > 0 {
		var timerCh <-chan time.Time
		if next < len(ordered) {
			timerCh = timer.C
		}
		select {
		case attempt := <-results:
			active--
			if attempt.conn != nil {
				return attempt.conn, nil
			}
			if attempt.err != nil {
				lastErr = attempt.err
			}
			if next < len(ordered) {
				launchNext()
				if next < len(ordered) {
					timer.Reset(delay)
				} else {
					timer.Stop()
				}
			}
		case <-timerCh:
			launchNext()
			if next < len(ordered) {
				timer.Reset(delay)
			}
		case <-ctx.Done():
			winMu.Lock()
			alreadyWon := won
			won = true
			winMu.Unlock()
			cancelAll()
			if alreadyWon {
				for {
					attempt := <-results
					if attempt.conn != nil {
						_ = attempt.conn.Close()
						break
					}
				}
			}
			return nil, lookupError(ErrorUnavailable, description+" is unavailable", ctx.Err())
		}
	}
	return nil, lookupError(ErrorUnavailable, description+" is unavailable", lastErr)
}

func (d policyDialer) dialSingle(ctx context.Context, network, target string) (net.Conn, error) {
	if d.DialFunc != nil {
		dialCtx := ctx
		var cancel context.CancelFunc
		if d.Timeout > 0 {
			dialCtx, cancel = context.WithTimeout(ctx, d.Timeout)
			defer cancel()
		}
		return d.DialFunc(dialCtx, network, target)
	}
	return (&net.Dialer{Timeout: d.Timeout}).DialContext(ctx, network, target)
}

// interleaveAddresses orders candidate addresses per RFC 8305 Section 4:
// preferring IPv6 first and alternating families so a stalled IPv6 address
// falls back quickly to IPv4.
func interleaveAddresses(addresses []netip.Addr) []netip.Addr {
	var v6, v4 []netip.Addr
	seen := make(map[netip.Addr]struct{}, len(addresses))
	for _, address := range addresses {
		address = address.Unmap()
		if !address.IsValid() {
			continue
		}
		if _, duplicate := seen[address]; duplicate {
			continue
		}
		seen[address] = struct{}{}
		if address.Is6() {
			v6 = append(v6, address)
		} else {
			v4 = append(v4, address)
		}
	}
	result := make([]netip.Addr, 0, len(v6)+len(v4))
	for index := 0; index < len(v6) || index < len(v4); index++ {
		if index < len(v6) {
			result = append(result, v6[index])
		}
		if index < len(v4) {
			result = append(result, v4[index])
		}
	}
	return result
}

// dialDiagnosticContext resolves and validates a target-derived host at dial
// time, then connects to the approved address directly. This prevents a DNS
// change between validation and connection from bypassing NetworkPolicy.
func dialDiagnosticContext(ctx context.Context, network, address string, timeout time.Duration, policy NetworkPolicy) (net.Conn, error) {
	return (policyDialer{Policy: policy, Timeout: timeout, Description: "diagnostic destination"}).DialContext(ctx, network, address)
}

// dialAutomaticContext resolves a referral once and dials the approved IP
// address directly. This closes the DNS-rebinding gap between validation and
// connection while preserving the original hostname for HTTP TLS validation.
func dialAutomaticContext(ctx context.Context, network, address string, timeout time.Duration, policy NetworkPolicy) (net.Conn, error) {
	return (policyDialer{Policy: policy, Timeout: timeout, Description: "automatic referral"}).DialContext(ctx, network, address)
}

func (policy NetworkPolicy) permitsNameserver(value string) bool {
	address, err := netip.ParseAddr(value)
	return err == nil && !nat64WellKnownPrefix.Contains(address.WithZone("")) && (policy.AllowPrivate || publicNetworkAddress(address))
}

var nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

func publicNetworkAddress(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsValid() || address.Zone() != "" || !address.IsGlobalUnicast() || address.IsPrivate() {
		return false
	}
	for _, prefix := range nonPublicNetworkPrefixes {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

var nonPublicNetworkPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("::ffff:0:0:0/96"),
	nat64WellKnownPrefix,
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}
