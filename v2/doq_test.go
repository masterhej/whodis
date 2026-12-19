package whodis

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

func TestDoQStreamCancellationAndResponseID(t *testing.T) {
	certServer := httptest.NewTLSServer(nil)
	cert := certServer.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	certServer.Close()
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "done")
	peer, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.CloseWithError(0, "done")
	resolver := resolverSpec{transport: "doq", address: listener.Addr().String(), serverName: "ns.test"}
	p := nativeDNSProvider{doqConnections: map[string]*quic.Conn{resolver.address + "|" + resolver.serverName: conn}}
	for _, scenario := range []string{"cancel", "wrong ID", "success"} {
		queryCtx, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() {
			query := new(mdns.Msg).SetQuestion("test.", mdns.TypeA)
			query.Id = 42
			_, _, err := p.exchangeMessage(queryCtx, query, resolver)
			if query.Id != 42 {
				t.Error("mutated caller DNS ID")
			}
			done <- err
		}()
		stream, err := peer.AcceptStream(ctx)
		if err != nil {
			stop()
			t.Fatal(err)
		}
		if err = stream.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			stop()
			t.Fatal(err)
		}
		query, err := readDoQTestFrame(stream)
		if err != nil || query.Id != 0 {
			stop()
			t.Fatalf("wire query %v, %v", query, err)
		}
		if scenario == "cancel" {
			stop()
			select {
			case <-stream.Context().Done():
			case <-ctx.Done():
				t.Fatal("peer stream remained open after cancellation")
			}
		} else {
			reply := new(mdns.Msg).SetReply(query)
			if scenario == "wrong ID" {
				reply.Id = 42
			}
			raw, packErr := reply.Pack()
			if packErr != nil {
				stop()
				t.Fatal(packErr)
			}
			frame := binary.BigEndian.AppendUint16(nil, uint16(len(raw)))
			if _, err = stream.Write(append(frame, raw...)); err != nil {
				stop()
				t.Fatal(err)
			}
			if err = stream.Close(); err != nil {
				stop()
				t.Fatal(err)
			}
		}
		select {
		case err = <-done:
		case <-ctx.Done():
			stop()
			t.Fatal("client stream blocked")
		}
		stop()
		if (err == nil) != (scenario == "success") || conn.Context().Err() != nil {
			t.Fatalf("%s: %v", scenario, err)
		}
	}
}

func readDoQTestFrame(r io.Reader) (*mdns.Msg, error) {
	var length uint16
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	raw := make([]byte, int(length))
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, err
	}
	q := new(mdns.Msg)
	if err := q.Unpack(raw); err != nil {
		return nil, fmt.Errorf("test peer: %w", err)
	}
	return q, nil
}

func serveTestDoQListener(ctx context.Context, listener *quic.Listener, answerIP string, accepted *atomic.Int64) {
	for {
		peer, acceptErr := listener.Accept(ctx)
		if acceptErr != nil {
			return
		}
		accepted.Add(1)
		go serveTestDoQPeer(ctx, peer, answerIP)
	}
}

func serveTestDoQPeer(ctx context.Context, peer *quic.Conn, answerIP string) {
	defer peer.CloseWithError(0, "done")
	for {
		stream, streamErr := peer.AcceptStream(ctx)
		if streamErr != nil {
			return
		}
		go handleTestDoQStream(stream, answerIP)
	}
}

func handleTestDoQStream(stream *quic.Stream, answerIP string) {
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
	q, readErr := readDoQTestFrame(stream)
	if readErr != nil {
		return
	}
	reply := new(mdns.Msg).SetReply(q)
	reply.Answer = []mdns.RR{testA(q.Question[0].Name, answerIP)}
	raw, packErr := reply.Pack()
	if packErr != nil {
		return
	}
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(raw)))
	_, _ = stream.Write(append(frame, raw...))
	_ = stream.Close()
}

func waitForDoQDialWaiters(t *testing.T, provider *nativeDNSProvider, key string, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		provider.transportMu.Lock()
		call := provider.doqDials[key]
		waiters := 0
		if call != nil {
			waiters = call.waiters
		}
		provider.transportMu.Unlock()
		if waiters == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("DoQ dial waiters = %d, want %d", waiters, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestDoQCoalescesConcurrentColdDials(t *testing.T) {
	certServer := httptest.NewTLSServer(nil)
	cert := certServer.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	certServer.Close()

	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	var accepted atomic.Int64
	go serveTestDoQListener(ctx, listener, "192.0.2.88", &accepted)

	provider := newNativeDNSProvider(NetworkPolicy{}).(*nativeDNSProvider)
	provider.doqTLSConfigFunc = func(string) *tls.Config {
		return &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13}
	}
	defer provider.Close()

	resolver := resolverSpec{transport: "doq", address: listener.Addr().String(), serverName: "127.0.0.1"}
	const concurrency = 6
	start := make(chan struct{})
	var group sync.WaitGroup
	errs := make(chan error, concurrency)
	for i := 0; i < concurrency; i++ {
		group.Add(1)
		go func(i int) {
			defer group.Done()
			<-start
			query := new(mdns.Msg).SetQuestion(fmt.Sprintf("q%d.example.test.", i), mdns.TypeA)
			resp, _, qErr := provider.exchangeMessage(ctx, query, resolver)
			if qErr != nil {
				errs <- qErr
				return
			}
			if resp == nil || len(resp.Answer) != 1 {
				errs <- fmt.Errorf("unexpected DoQ response for q%d: %#v", i, resp)
			}
		}(i)
	}
	close(start)
	group.Wait()
	close(errs)
	for qErr := range errs {
		t.Fatal(qErr)
	}
	if got := accepted.Load(); got != 1 {
		t.Fatalf("DoQ accepted QUIC connections = %d, want 1 (coalesced cold dials)", got)
	}
}

func TestDoQCoalescedDialIndependentDeadline(t *testing.T) {
	certServer := httptest.NewTLSServer(nil)
	cert := certServer.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	certServer.Close()

	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	var accepted atomic.Int64
	go serveTestDoQListener(ctx, listener, "192.0.2.89", &accepted)

	provider := newNativeDNSProvider(NetworkPolicy{}).(*nativeDNSProvider)
	provider.doqTLSConfigFunc = func(string) *tls.Config {
		return &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13}
	}
	dialStarted := make(chan struct{})
	var dialStartedOnce sync.Once
	releaseDial := make(chan struct{})
	var dialAttempts atomic.Int64
	var sharedDialErr atomic.Value
	provider.doqDialFunc = func(dialCtx context.Context, addr string, tlsCfg *tls.Config, quicCfg *quic.Config) (*quic.Conn, error) {
		dialAttempts.Add(1)
		dialStartedOnce.Do(func() { close(dialStarted) })
		select {
		case <-releaseDial:
		case <-dialCtx.Done():
			sharedDialErr.Store(dialCtx.Err())
			return nil, dialCtx.Err()
		}
		return quic.DialAddr(dialCtx, addr, tlsCfg, quicCfg)
	}
	defer provider.Close()

	resolver := resolverSpec{transport: "doq", address: listener.Addr().String(), serverName: "127.0.0.1"}
	key := resolver.address + "|" + resolver.serverName

	shortCtx, shortCancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer shortCancel()
	shortErrCh := make(chan error, 1)
	go func() {
		query := new(mdns.Msg).SetQuestion("short.example.test.", mdns.TypeA)
		_, _, qErr := provider.exchangeMessage(shortCtx, query, resolver)
		shortErrCh <- qErr
	}()
	select {
	case <-dialStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial DoQ dial to start")
	}

	longCtx, longCancel := context.WithTimeout(ctx, 2*time.Second)
	defer longCancel()
	longErrCh := make(chan error, 1)
	go func() {
		query := new(mdns.Msg).SetQuestion("long.example.test.", mdns.TypeA)
		resp, _, qErr := provider.exchangeMessage(longCtx, query, resolver)
		if qErr != nil {
			longErrCh <- qErr
			return
		}
		if resp == nil || len(resp.Answer) != 1 {
			longErrCh <- fmt.Errorf("unexpected long caller DoQ response: %#v", resp)
			return
		}
		longErrCh <- nil
	}()

	waitForDoQDialWaiters(t, provider, key, 2)

	select {
	case err := <-shortErrCh:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("short-deadline caller error = %v, want context.DeadlineExceeded", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for short-deadline caller to fail")
	}
	waitForDoQDialWaiters(t, provider, key, 1)

	close(releaseDial)
	select {
	case err := <-longErrCh:
		if err != nil {
			t.Fatalf("long-deadline caller failed after short initiator timed out: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for long-deadline caller to complete")
	}
	if sharedErr := sharedDialErr.Load(); sharedErr != nil {
		t.Fatalf("shared dial context unexpectedly terminated: %v", sharedErr)
	}
	if got := dialAttempts.Load(); got != 1 {
		t.Fatalf("DoQ dial attempts = %d, want 1", got)
	}
	if got := accepted.Load(); got != 1 {
		t.Fatalf("DoQ accepted connections = %d, want 1", got)
	}
}

func TestDoQCoalescedDialCancelsWhenAllWaitersLeave(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	resolver := resolverSpec{transport: "doq", address: "127.0.0.1:853", serverName: "127.0.0.1"}
	cancelProvider := newNativeDNSProvider(NetworkPolicy{}).(*nativeDNSProvider)
	defer cancelProvider.Close()
	allLeftDialStarted := make(chan struct{})
	var allLeftDialStartedOnce sync.Once
	allLeftDialCanceled := make(chan error, 1)
	cancelProvider.doqDialFunc = func(dialCtx context.Context, _ string, _ *tls.Config, _ *quic.Config) (*quic.Conn, error) {
		allLeftDialStartedOnce.Do(func() { close(allLeftDialStarted) })
		<-dialCtx.Done()
		allLeftDialCanceled <- dialCtx.Err()
		return nil, dialCtx.Err()
	}
	soleCtx, soleCancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer soleCancel()
	soleErrCh := make(chan error, 1)
	go func() {
		_, dialErr := cancelProvider.doqConnection(soleCtx, resolver)
		soleErrCh <- dialErr
	}()
	select {
	case <-allLeftDialStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for sole DoQ dial to start")
	}
	select {
	case err := <-soleErrCh:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("sole caller error = %v, want context.DeadlineExceeded", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for sole caller to time out")
	}
	select {
	case dialErr := <-allLeftDialCanceled:
		if !errors.Is(dialErr, context.Canceled) {
			t.Fatalf("shared dial cancel error = %v, want context.Canceled", dialErr)
		}
	case <-time.After(time.Second):
		t.Fatal("shared DoQ dial was not canceled after all waiters left")
	}
}

func TestDoQCoalescedDialClosesOrphanedConnectionAfterCancel(t *testing.T) {
	certServer := httptest.NewTLSServer(nil)
	cert := certServer.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	certServer.Close()

	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	var accepted atomic.Int64
	go serveTestDoQListener(ctx, listener, "192.0.2.90", &accepted)

	provider := newNativeDNSProvider(NetworkPolicy{}).(*nativeDNSProvider)
	provider.doqTLSConfigFunc = func(string) *tls.Config {
		return &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13}
	}
	defer provider.Close()

	dialStarted := make(chan struct{})
	var dialStartedOnce sync.Once
	releaseDial := make(chan struct{})
	var releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(releaseDial) }) }
	defer closeRelease()

	type dialOutcome struct {
		conn *quic.Conn
		err  error
	}
	dialedCh := make(chan dialOutcome, 1)
	provider.doqDialFunc = func(_ context.Context, addr string, tlsCfg *tls.Config, quicCfg *quic.Config) (*quic.Conn, error) {
		dialStartedOnce.Do(func() { close(dialStarted) })
		select {
		case <-releaseDial:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		conn, dialErr := quic.DialAddr(ctx, addr, tlsCfg, quicCfg)
		dialedCh <- dialOutcome{conn: conn, err: dialErr}
		return conn, dialErr
	}

	resolver := resolverSpec{transport: "doq", address: listener.Addr().String(), serverName: "127.0.0.1"}
	key := resolver.address + "|" + resolver.serverName

	soleCtx, soleCancel := context.WithCancel(ctx)
	defer soleCancel()
	soleErrCh := make(chan error, 1)
	go func() {
		_, dialErr := provider.doqConnection(soleCtx, resolver)
		soleErrCh <- dialErr
	}()

	select {
	case <-dialStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for gated DoQ dial to start")
	}

	provider.transportMu.Lock()
	call := provider.doqDials[key]
	provider.transportMu.Unlock()
	if call == nil {
		t.Fatal("expected active doqDials entry for gated dial")
	}

	soleCancel()
	select {
	case soleErr := <-soleErrCh:
		if !errors.Is(soleErr, context.Canceled) {
			t.Fatalf("sole waiter error = %v, want context.Canceled", soleErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for canceled sole waiter to return")
	}

	closeRelease()
	var outcome dialOutcome
	select {
	case outcome = <-dialedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for released DoQ dial to complete")
	}
	if outcome.err != nil || outcome.conn == nil {
		t.Fatalf("released test DoQ dial failed: (%v, %v)", outcome.conn, outcome.err)
	}

	select {
	case <-call.done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DoQ dial completion cleanup")
	}

	select {
	case <-outcome.conn.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("orphaned DoQ connection was not closed after sole waiter canceled")
	}

	provider.transportMu.Lock()
	storedConn := provider.doqConnections[key]
	remainingConns := len(provider.doqConnections)
	remainingDials := len(provider.doqDials)
	provider.transportMu.Unlock()
	if storedConn != nil || remainingConns != 0 || remainingDials != 0 {
		t.Fatalf("provider DoQ state after canceled dial = (stored=%v, conns=%d, dials=%d), want empty", storedConn, remainingConns, remainingDials)
	}
	if call.conn != nil || !errors.Is(call.err, context.Canceled) {
		t.Fatalf("call outcome = (%v, %v), want (nil, context.Canceled)", call.conn, call.err)
	}
}
