package whodis

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestPublicNetworkAddressRejectsPrivateAndSpecialUseRanges(t *testing.T) {
	nonPublic := []string{
		"127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.1.1",
		"192.0.2.1", "192.88.99.1", "198.18.0.1", "203.0.113.1",
		"::1", "fc00::1", "fe80::1", "2001:db8::1",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:192.168.1.1", "::ffff:169.254.169.254", "::ffff:192.88.99.1",
		"::ffff:0:127.0.0.1",
		"::127.0.0.1", "::10.0.0.1", "::192.168.1.1", "::8.8.8.8",
		"64:ff9b::127.0.0.1", "64:ff9b::10.0.0.1", "64:ff9b::192.168.1.1", "64:ff9b::1.1.1.1",
		"64:ff9b:1::1", "64:ff9b:1::10.0.0.1",
		"2002:7f00:1::1", "2002:0a00:0001::1", "2002:c0a8:0101::1",
		"2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:10::1", "2001:20::1", "2001:1ff::1",
		"100::1",
		"3fff::1", "3fff:fff::1",
		"2001:4860:4860::8888%eth0",
	}
	for _, value := range nonPublic {
		if publicNetworkAddress(netip.MustParseAddr(value)) {
			t.Errorf("%s was treated as a public referral destination", value)
		}
	}
	public := []string{"1.1.1.1", "8.8.8.8", "2001:200::1", "2606:4700:4700::1111", "2001:4860:4860::8888", "3fff:1000::1"}
	for _, value := range public {
		if !publicNetworkAddress(netip.MustParseAddr(value)) {
			t.Errorf("%s was rejected as non-public", value)
		}
	}
}

func TestAutomaticDialRejectsPrivateLiteralBeforeConnecting(t *testing.T) {
	connection, err := dialAutomaticContext(context.Background(), "tcp", "127.0.0.1:43", time.Second, NetworkPolicy{})
	if connection != nil {
		_ = connection.Close()
		t.Fatal("automatic dial unexpectedly connected to a private address")
	}
	if err == nil {
		t.Fatal("automatic dial accepted a private address")
	}
}

func TestInterleaveAddressesPrefersIPv6AndAlternatesFamilies(t *testing.T) {
	input := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("2606:4700:4700::1111"),
		netip.MustParseAddr("2001:4860:4860::8888"),
		netip.MustParseAddr("1.1.1.1"),
	}
	got := interleaveAddresses(input)
	want := []string{"2606:4700:4700::1111", "1.1.1.1", "2001:4860:4860::8888", "8.8.8.8"}
	if len(got) != len(want) {
		t.Fatalf("interleaved = %v, want %v", got, want)
	}
	for index := range want {
		if got[index].String() != want[index] {
			t.Fatalf("interleaved[%d] = %s, want %s (all=%v)", index, got[index], want[index], got)
		}
	}
}

func TestPolicyDialerHappyEyeballsFastFallbackOnStall(t *testing.T) {
	stalledCanceled := make(chan struct{}, 1)
	dialer := policyDialer{
		Policy:        NetworkPolicy{AllowPrivate: true},
		Timeout:       4 * time.Second,
		FallbackDelay: 40 * time.Millisecond,
		Description:   "diagnostic destination",
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("2001:db8::1"),
				netip.MustParseAddr("192.0.2.1"),
			}, nil
		},
		DialFunc: func(ctx context.Context, _, target string) (net.Conn, error) {
			if target == "[2001:db8::1]:443" {
				<-ctx.Done()
				stalledCanceled <- struct{}{}
				return nil, ctx.Err()
			}
			client, server := net.Pipe()
			_ = server.Close()
			return client, nil
		},
	}

	started := time.Now()
	conn, err := dialer.DialContext(context.Background(), "tcp", "dualstack.example.test:443")
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("Happy Eyeballs dial failed: %v", err)
	}
	_ = conn.Close()
	if elapsed > time.Second {
		t.Fatalf("Happy Eyeballs stalled for %s waiting on broken IPv6", elapsed)
	}
	select {
	case <-stalledCanceled:
	case <-time.After(time.Second):
		t.Fatal("losing IPv6 dial was not canceled after IPv4 won")
	}
}

func TestPolicyDialerHappyEyeballsImmediateFallbackOnFastFailure(t *testing.T) {
	dialer := policyDialer{
		Policy:        NetworkPolicy{AllowPrivate: true},
		Timeout:       4 * time.Second,
		FallbackDelay: 2 * time.Second,
		Description:   "diagnostic destination",
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("2001:db8::1"),
				netip.MustParseAddr("192.0.2.1"),
			}, nil
		},
		DialFunc: func(_ context.Context, _, target string) (net.Conn, error) {
			if target == "[2001:db8::1]:443" {
				return nil, errors.New("network is unreachable")
			}
			client, server := net.Pipe()
			_ = server.Close()
			return client, nil
		},
	}

	started := time.Now()
	conn, err := dialer.DialContext(context.Background(), "tcp", "fastfail.example.test:443")
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("Happy Eyeballs fast-fail dial failed: %v", err)
	}
	_ = conn.Close()
	if elapsed > 500*time.Millisecond {
		t.Fatalf("fast-failing IPv6 waited %s instead of falling back immediately", elapsed)
	}
}

func TestPolicyDialerUsesCustomResolverAndEnforcesPolicy(t *testing.T) {
	resolvedHost := ""
	dialer := policyDialer{
		Policy:      NetworkPolicy{},
		Timeout:     time.Second,
		Description: "diagnostic destination",
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			resolvedHost = host
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	}
	conn, err := dialer.DialContext(context.Background(), "tcp", "custom-dns.example.test:443")
	if conn != nil {
		_ = conn.Close()
		t.Fatal("private address resolved by custom resolver was allowed")
	}
	if resolvedHost != "custom-dns.example.test" || !diagnosticDestinationBlocked(err) {
		t.Fatalf("resolvedHost = %q, err = %v", resolvedHost, err)
	}
}

func TestPermittedNetworkAddressesFiltersPublicNAT64InDualStack(t *testing.T) {
	if publicNetworkAddress(netip.MustParseAddr("64:ff9b::1.1.1.1")) {
		t.Fatal("64:ff9b::1.1.1.1 must remain non-public in publicNetworkAddress")
	}

	resolve := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("1.1.1.1"),
			netip.MustParseAddr("64:ff9b::1.1.1.1"),
		}, nil
	}

	got, err := permittedNetworkAddressesWithResolver(context.Background(), "whois.dualstack.example", NetworkPolicy{}, "automatic referral", resolve)
	if err != nil {
		t.Fatalf("permittedNetworkAddressesWithResolver() error = %v", err)
	}
	if len(got) != 1 || got[0] != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("permitted addresses = %v, want [1.1.1.1]", got)
	}

	var dialed []string
	dialer := policyDialer{
		Policy:      NetworkPolicy{},
		Timeout:     time.Second,
		Description: "automatic referral",
		Resolve:     resolve,
		DialFunc: func(_ context.Context, _, target string) (net.Conn, error) {
			dialed = append(dialed, target)
			client, server := net.Pipe()
			_ = server.Close()
			return client, nil
		},
	}
	conn, err := dialer.DialContext(context.Background(), "tcp", "whois.dualstack.example:43")
	if err != nil {
		t.Fatalf("DialContext() error = %v", err)
	}
	_ = conn.Close()
	if len(dialed) != 1 || dialed[0] != "1.1.1.1:43" {
		t.Fatalf("dialed targets = %v, want [1.1.1.1:43]", dialed)
	}
}

func TestAllowPrivateStillExcludesNAT64(t *testing.T) {
	policy := NetworkPolicy{AllowPrivate: true}
	for _, address := range []string{"64:ff9b::1.1.1.1", "64:ff9b::127.0.0.1", "64:ff9b::1.1.1.1%eth0"} {
		if policy.permitsNameserver(address) {
			t.Errorf("permitted NAT64 nameserver %s", address)
		}
		if _, err := permittedAutomaticAddresses(context.Background(), address, policy); !errors.Is(err, errPrivateNetworkDestination) {
			t.Errorf("permittedAutomaticAddresses(%s) error = %v, want errPrivateNetworkDestination", address, err)
		}
	}
}

func TestPermittedNetworkAddressesStillBlocksPrivateAndNAT64Only(t *testing.T) {
	cases := []struct {
		name      string
		addresses []netip.Addr
	}{
		{
			name: "dual-stack with loopback NAT64",
			addresses: []netip.Addr{
				netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddr("64:ff9b::127.0.0.1"),
			},
		},
		{
			name: "dual-stack with RFC1918 NAT64",
			addresses: []netip.Addr{
				netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddr("64:ff9b::10.0.0.1"),
			},
		},
		{
			name: "dual-stack with local-use NAT64 prefix",
			addresses: []netip.Addr{
				netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddr("64:ff9b:1::1"),
			},
		},
		{
			name: "dual-stack with zoned NAT64",
			addresses: []netip.Addr{
				netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddr("64:ff9b::1.1.1.1%eth0"),
			},
		},
		{
			name: "NAT64-only host",
			addresses: []netip.Addr{
				netip.MustParseAddr("64:ff9b::1.1.1.1"),
			},
		},
		{
			name: "dual-stack with private IPv4 and public NAT64",
			addresses: []netip.Addr{
				netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddr("64:ff9b::1.1.1.1"),
				netip.MustParseAddr("127.0.0.1"),
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addrs, err := permittedNetworkAddressesWithResolver(
				context.Background(),
				"blocked.example",
				NetworkPolicy{},
				"automatic referral",
				func(context.Context, string) ([]netip.Addr, error) { return tc.addresses, nil },
			)
			if addrs != nil || !errors.Is(err, errPrivateNetworkDestination) {
				t.Fatalf("got (%v, %v), want errPrivateNetworkDestination", addrs, err)
			}
		})
	}
}
