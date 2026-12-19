//go:build !windows

package whodis

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

var icmpSequence atomic.Uint32

func nextICMPSequence() int {
	return int(icmpSequence.Add(1) % 65535)
}

func probeReachability(ctx context.Context, address string) AddressProbe {
	probe := AddressProbe{Address: address, Method: "icmp"}
	ip := net.ParseIP(address)
	if ip == nil {
		probe.Error = "invalid IP address"
		return probe
	}
	network, listenAddress, protocol := "udp4", "0.0.0.0", 1
	messageType := icmp.Type(ipv4.ICMPTypeEcho)
	replyType := icmp.Type(ipv4.ICMPTypeEchoReply)
	probe.Network = "ipv4"
	destination := net.Addr(&net.UDPAddr{IP: ip})
	if ip.To4() == nil {
		network, listenAddress, protocol = "udp6", "::", 58
		messageType = ipv6.ICMPTypeEchoRequest
		replyType = ipv6.ICMPTypeEchoReply
		probe.Network = "ipv6"
	}
	connection, err := icmp.ListenPacket(network, listenAddress)
	if err == nil {
		defer connection.Close()
		stopCancellation := context.AfterFunc(ctx, func() { _ = connection.Close() })
		defer stopCancellation()
		deadline := time.Now().Add(2 * time.Second)
		if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
			deadline = contextDeadline
		}
		_ = connection.SetDeadline(deadline)
		echoID := os.Getpid() & 0xffff
		echoSequence := nextICMPSequence()
		message := icmp.Message{Type: messageType, Code: 0, Body: &icmp.Echo{ID: echoID, Seq: echoSequence, Data: []byte("whodis")}}
		wire, marshalErr := message.Marshal(nil)
		if marshalErr == nil {
			started := time.Now()
			if _, writeErr := connection.WriteTo(wire, destination); writeErr == nil {
				expectedEchoID := expectedICMPEchoID(connection.LocalAddr(), echoID)
				buffer := make([]byte, 1500)
				for {
					n, source, readErr := connection.ReadFrom(buffer)
					if readErr != nil {
						err = readErr
						break
					}
					reply, parseErr := icmp.ParseMessage(protocol, buffer[:n])
					if parseErr != nil || !icmpEchoMatch(reply, replyType, expectedEchoID, echoSequence) || !icmpSourceMatches(source, ip) {
						continue
					}
					probe.Reachable, probe.Duration = true, time.Since(started)
					return probe
				}
			} else {
				err = writeErr
			}
		} else {
			err = marshalErr
		}
	}
	fallback := probeTCP(ctx, address, 443)
	fallback.Method = "tcp-fallback"
	if fallback.Error != "" && err != nil {
		fallback.Error = fmt.Sprintf("ICMP: %v; TCP: %s", err, fallback.Error)
	}
	return fallback
}
