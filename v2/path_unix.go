//go:build !windows

package whodis

import (
	"context"
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func readPathHopReply(connection *icmp.PacketConn, protocol int, echoType, replyType, expiredType icmp.Type, id, sequence int, destination net.IP) (string, bool, error) {
	buffer := make([]byte, 1500)
	for {
		n, source, readErr := connection.ReadFrom(buffer)
		if readErr != nil {
			return "", false, readErr
		}
		reply, parseErr := icmp.ParseMessage(protocol, buffer[:n])
		if parseErr != nil {
			continue
		}
		sourceText := ""
		if source != nil {
			sourceText = source.String()
		}
		if reply.Type == replyType {
			if icmpEchoMatch(reply, replyType, id, sequence) && icmpSourceMatches(source, destination) {
				return sourceText, true, nil
			}
			continue
		}
		if reply.Type != expiredType {
			continue
		}
		exceeded, ok := reply.Body.(*icmp.TimeExceeded)
		if ok && embeddedEchoMatch(exceeded.Data, protocol, echoType, id, sequence) {
			return sourceText, false, nil
		}
	}
}

func traceNetworkPath(ctx context.Context, address string, maximum int) ([]PathHop, error) {
	ip := net.ParseIP(address)
	if ip == nil {
		return nil, fmt.Errorf("invalid path-trace address %q", address)
	}
	network, listenAddress, protocol := "ip4:icmp", "0.0.0.0", 1
	echoType, replyType, expiredType := icmp.Type(ipv4.ICMPTypeEcho), icmp.Type(ipv4.ICMPTypeEchoReply), icmp.Type(ipv4.ICMPTypeTimeExceeded)
	destination := net.Addr(&net.IPAddr{IP: ip})
	if ip.To4() == nil {
		network, listenAddress, protocol = "ip6:ipv6-icmp", "::", 58
		echoType, replyType, expiredType = ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply, ipv6.ICMPTypeTimeExceeded
	}
	connection, err := icmp.ListenPacket(network, listenAddress)
	if err != nil {
		return nil, fmt.Errorf("network path trace requires raw ICMP permission: %w", err)
	}
	defer connection.Close()
	stopCancellation := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stopCancellation()
	var hops []PathHop
	echoID := os.Getpid() & 0xffff
	for ttl := 1; ttl <= maximum; ttl++ {
		select {
		case <-ctx.Done():
			return hops, ctx.Err()
		default:
		}
		if ip.To4() != nil {
			err = ipv4.NewPacketConn(connection).SetTTL(ttl)
		} else {
			err = ipv6.NewPacketConn(connection).SetHopLimit(ttl)
		}
		if err != nil {
			return hops, err
		}
		echoSequence := nextICMPSequence()
		message := icmp.Message{Type: echoType, Body: &icmp.Echo{ID: echoID, Seq: echoSequence, Data: []byte("whodis-path")}}
		wire, marshalErr := message.Marshal(nil)
		if marshalErr != nil {
			return hops, marshalErr
		}
		deadline := time.Now().Add(1500 * time.Millisecond)
		if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
			deadline = contextDeadline
		}
		_ = connection.SetDeadline(deadline)
		started := time.Now()
		if _, err = connection.WriteTo(wire, destination); err != nil {
			if ctx.Err() != nil {
				return hops, ctx.Err()
			}
			hops = append(hops, PathHop{Hop: ttl, Error: err.Error()})
			continue
		}
		source, reached, readErr := readPathHopReply(connection, protocol, echoType, replyType, expiredType, echoID, echoSequence, ip)
		if readErr != nil && ctx.Err() != nil {
			return hops, ctx.Err()
		}
		hop := PathHop{Hop: ttl, Address: source, Duration: time.Since(started), Reached: reached}
		if readErr != nil {
			hop.Error = readErr.Error()
		}
		hops = append(hops, hop)
		if reached {
			return hops, nil
		}
	}
	return hops, fmt.Errorf("network path did not reach %s within %d hops", address, maximum)
}
