package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A free TCP port may be taken by somebody else's UDP socket, so another one is tried.
func sameTCPAndUDPPort(t *testing.T) (net.Listener, *net.UDPConn, int) {
	t.Helper()
	var last error
	for range 20 {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := listener.Addr().(*net.TCPAddr).Port
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err == nil {
			return listener, udp, port
		}
		listener.Close()
		last = err
	}
	t.Fatal(last)
	return nil, nil, 0
}

func TestUDPTruncationRetriesTCPOnSameUpstream(t *testing.T) {
	listener, udp, port := sameTCPAndUDPPort(t)
	defer listener.Close()
	defer udp.Close()
	var tcpCalls atomic.Int32
	go func() {
		b := make([]byte, 4096)
		n, peer, e := udp.ReadFromUDP(b)
		if e != nil {
			return
		}
		reply := makeNoAnswerResponse(b[:n])
		reply[2] |= 2
		_, _ = udp.WriteToUDP(reply, peer)
	}()
	go func() {
		c, e := listener.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		tcpCalls.Add(1)
		var prefix [2]byte
		if _, e = io.ReadFull(c, prefix[:]); e != nil {
			return
		}
		q := make([]byte, int(binary.BigEndian.Uint16(prefix[:])))
		if _, e = io.ReadFull(c, q); e != nil {
			return
		}
		parsed, _ := parseQuestion(q)
		_, _ = c.Write(dotFrame(makeAResponse(q, parsed, []string{"192.0.2.77"}, 60)))
	}()
	response, err := queryUDP(context.Background(), dnsAQuery("large.example", 123), upstreamCfg{Host: "127.0.0.1", Port: port, TimeoutMS: 1000})
	if err != nil || firstA(t, response) != "192.0.2.77" || tcpCalls.Load() != 1 {
		t.Fatalf("TCP recovery response=%x calls=%d err=%v", response, tcpCalls.Load(), err)
	}
}

func TestUDPContextCancelsBlockedRead(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = queryUDP(ctx, dnsAQuery("cancel.example", 123), upstreamCfg{Host: "127.0.0.1", Port: server.LocalAddr().(*net.UDPAddr).Port, TimeoutMS: 3000})
	if err == nil || time.Since(start) > time.Second {
		t.Fatalf("context failed: elapsed=%v err=%v", time.Since(start), err)
	}
}

func TestUpstreamResponseValidationRejectsUnrelatedAndMalformedAnswers(t *testing.T) {
	query := dnsAQuery("wanted.example", 123)
	q, _ := parseQuestion(query)
	good := makeAResponse(query, q, []string{"192.0.2.1"}, 60)
	for _, kind := range []string{"id", "name", "type", "qr", "owner-pointer", "short-rr", "trailing", "servfail", "refused"} {
		t.Run(kind, func(t *testing.T) {
			answer := append([]byte(nil), good...)
			switch kind {
			case "id":
				answer[1]++
			case "name":
				answer[13] = 'x'
			case "type":
				answer[q.QuestionEnd-3] = 28
			case "qr":
				answer[2] &= 0x7f
			case "owner-pointer":
				answer[q.QuestionEnd] = 0xff
				answer[q.QuestionEnd+1] = 0xff
			case "short-rr":
				answer = answer[:len(answer)-1]
			case "trailing":
				answer = append(answer, 0)
			case "servfail":
				answer = makeErrorResponse(query, 2)
			case "refused":
				answer = makeErrorResponse(query, 5)
			}
			if validateDNSResponse(query, answer, false) == nil {
				t.Fatal("invalid upstream answer accepted")
			}
		})
	}
	for _, code := range []uint8{0, 3} {
		if err := validateDNSResponse(query, makeErrorResponse(query, code), false); err != nil {
			t.Fatalf("valid negative answer rejected: %v", err)
		}
	}
}

func TestDoHFallbackRetriesRefusedButKeepsNXDOMAIN(t *testing.T) {
	for _, code := range []uint8{3, 5} {
		t.Run(string(rune('0'+code)), func(t *testing.T) {
			primary, _ := auditHTTP(t, func(q []byte) []byte { return makeErrorResponse(q, code) })
			backup, calls := auditHTTP(t, func(q []byte) []byte { p, _ := parseQuestion(q); return makeAResponse(q, p, []string{"192.0.2.9"}, 60) })
			rt := newRuntime()
			rt.localDefaultRoute = "proxy"
			rt.clients["test"] = clientCfg{ID: "test", Enabled: true}
			rt.proxyResolver = primary
			rt.backupResolver = backup
			response, err := rt.resolve(dnsAQuery("test.example", 1), "test", "test", "127.0.0.1", "local")
			if err != nil {
				t.Fatal(err)
			}
			if code == 3 && (calls.Load() != 0 || response[3]&15 != 3) {
				t.Fatal("authoritative NXDOMAIN was replaced")
			}
			if code == 5 && (calls.Load() != 1 || response[3]&15 != 0) {
				t.Fatal("REFUSED did not reach backup")
			}
		})
	}
}

func TestCacheClearDoesNotJoinOrDeleteNewGenerationFlight(t *testing.T) {
	cache := newDNSCache(4)
	q := dnsAQuery("changed.example", 1)
	oldStarted, oldRelease, newStarted, newRelease := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	oldDone, newDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(oldDone)
		_, _ = cache.fetch("key", q, func(q []byte) ([]byte, error) {
			close(oldStarted)
			<-oldRelease
			p, _ := parseQuestion(q)
			return makeAResponse(q, p, []string{"192.0.2.1"}, 60), nil
		})
	}()
	<-oldStarted
	cache.clear()
	go func() {
		defer close(newDone)
		_, _ = cache.fetch("key", q, func(q []byte) ([]byte, error) {
			close(newStarted)
			<-newRelease
			p, _ := parseQuestion(q)
			return makeAResponse(q, p, []string{"192.0.2.2"}, 60), nil
		})
	}()
	select {
	case <-newStarted:
	case <-time.After(time.Second):
		close(oldRelease)
		close(newRelease)
		t.Fatal("new policy joined old lookup")
	}
	close(oldRelease)
	<-oldDone
	cache.mu.Lock()
	active := cache.flights["key"] != nil
	_, stale := cache.entries["key"]
	cache.mu.Unlock()
	if !active || stale {
		close(newRelease)
		<-newDone
		t.Fatal("old completion deleted fresh flight or cached stale answer")
	}
	close(newRelease)
	<-newDone
	answer, ok := cache.get("key", q, time.Now())
	if !ok || firstA(t, answer) != "192.0.2.2" {
		t.Fatal("new generation did not win")
	}
}

func TestCacheWaiterCanCancelWithoutCancellingOtherWaiters(t *testing.T) {
	cache := newDNSCache(4)
	q := dnsAQuery("wait.example", 1)
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		_, _ = cache.fetch("key", q, func(q []byte) ([]byte, error) {
			close(started)
			<-release
			p, _ := parseQuestion(q)
			return makeAResponse(q, p, []string{"192.0.2.9"}, 60), nil
		})
	}()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := cache.fetchContext(ctx, "key", q, func([]byte) ([]byte, error) { t.Error("duplicate lookup"); return nil, nil })
	if err == nil {
		t.Error("waiting caller ignored cancellation")
	}
	close(release)
	<-done
}

func TestDNSCacheSeparatesEDNSDOAndOptions(t *testing.T) {
	base := dnsAQuery("signed.example", 1)
	withOPT := append(append([]byte(nil), base...), []byte{0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0}...)
	binary.BigEndian.PutUint16(withOPT[10:12], 1)
	do := append([]byte(nil), withOPT...)
	do[len(do)-4] = 128
	ecs := append([]byte(nil), withOPT...)
	ecs[len(ecs)-1] = 8
	ecs = append(ecs, 0, 8, 0, 4, 0, 1, 0, 0)
	keys := map[string]bool{}
	for _, query := range [][]byte{base, withOPT, do, ecs} {
		p, err := parseQuestion(query)
		if err != nil {
			t.Fatal(err)
		}
		key := dnsCacheKey(p, "direct", "local")
		if keys[key] {
			t.Fatal("different EDNS context shares cache key")
		}
		keys[key] = true
	}
}

func TestPublicRouteExternalRulesTakePriorityOverLANFallback(t *testing.T) {
	rules := []routingRule{{ID: "lan", Text: "api.example", Match: "exact", Through: []string{"direct"}, Conditions: []string{"internalDns"}}, {ID: "public", Text: "example", Match: "suffix", Through: []string{"vpn2"}, Conditions: []string{"externalDns"}}}
	if route, ok := routeFromRules("api.example", "public", rules); !ok || route != "proxy" {
		t.Fatal("LAN-only exact rule shadowed explicit public suffix")
	}
	rules = []routingRule{{ID: "openai-us:test", Text: "ai.example", Match: "exact", Through: []string{"vusa"}, Conditions: []string{"internalDns"}}}
	if _, ok := routeFromRules("ai.example", "public", rules); ok {
		t.Fatal("internal OpenAI overlay changed public routing")
	}
}

func TestUpstreamCapacityDoesNotBlockSyntheticOrDirectRoutes(t *testing.T) {
	rt := newRuntime()
	rt.upstreamGate = newUpstreamGate(1)
	rt.upstreamGate.tryAcquire()
	defer rt.upstreamGate.release(nil)
	rt.clients["test"] = clientCfg{ID: "test", Enabled: true}
	rt.localDefaultRoute = "proxy"
	rt.edgeProfiles["local"] = &smartEdge{Enabled: true, IPv4: "203.0.113.1", TTL: 60}
	answer, err := rt.resolve(dnsAQuery("synth.example", 1), "test", "test", "", "local")
	if err != nil || firstA(t, answer) != "203.0.113.1" {
		t.Fatal("full upstream gate disabled synthesis")
	}
	rt.localDefaultRoute = "direct"
	rt.startupConfig = &config{DirectDNS: auditUDP(t, func(q []byte) []byte { p, _ := parseQuestion(q); return makeAResponse(q, p, []string{"192.0.2.4"}, 60) })}
	answer, err = rt.resolve(dnsAQuery("direct.example", 2), "test", "test", "", "local")
	if err != nil || firstA(t, answer) != "192.0.2.4" {
		t.Fatal("public upstream gate disabled direct DNS")
	}
}

func TestDoHRequestCancellationReachesUpstream(t *testing.T) {
	started := make(chan struct{})
	cancelled := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(started)
		select {
		case <-r.Context().Done():
			close(cancelled)
		case <-release:
		}
	}))
	defer server.Close()
	defer close(release)
	resolver := &proxyDoHResolver{client: server.Client(), endpoint: server.URL}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _, _ = resolver.query(ctx, dnsAQuery("cancel.example", 1)) }()
	<-started
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("DoH caller cancellation ignored")
	}
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("upstream request not cancelled")
	}
}

func TestTCPRecoveredAnswerHonorsDownstreamUDPSize(t *testing.T) {
	query := dnsAQuery("large.example", 1)
	parsed, _ := parseQuestion(query)
	ips := make([]string, 40)
	for i := range ips {
		ips[i] = "192.0.2.1"
	}
	full := makeAResponse(query, parsed, ips, 60)
	truncated := responseForUDP(query, full)
	if len(full) <= 512 || len(truncated) > 512 || truncated[2]&2 == 0 {
		t.Fatal("legacy UDP client received oversized answer")
	}
	edns := append(append([]byte(nil), query...), []byte{0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0}...)
	binary.BigEndian.PutUint16(edns[10:12], 1)
	if answer := responseForUDP(edns, full); len(answer) != len(full) || answer[2]&2 != 0 {
		t.Fatal("answer fitting EDNS size was truncated")
	}
	if full[2]&2 != 0 {
		t.Fatal("UDP adaptation modified cached TCP answer")
	}
}
