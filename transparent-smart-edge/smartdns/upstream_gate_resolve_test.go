package main

import (
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// The public DNS profile uses the upstream DoH resolver. When that upstream
// breaks, every incoming query used to open a new in-flight request that
// lived for the full client timeout. The retained request state then grew
// past the service memory budget, the kernel OOM-killed the process and the
// service restarted in a loop - taking the LAN standby DNS down with it even
// though the standby does not use this upstream.
//
// These tests pin the behaviour that keeps the standby alive: a broken
// upstream must not receive new requests and must not hold request state.

// dnsTypedQuery builds a DNS question with an explicit query type. The
// upstream path is only reached for types that the smart-edge synthesis does
// not answer itself, so the tests use TXT.
func dnsTypedQuery(name string, id uint16, qtype uint16) []byte {
	query := dnsAQuery(name, id)
	binary.BigEndian.PutUint16(query[len(query)-4:len(query)-2], qtype)
	return query
}

// brokenUpstreamRuntime returns a runtime whose upstream proxy always fails
// and a counter of the attempts it received.
func brokenUpstreamRuntime(t *testing.T, timeoutMS int) (*runtime, *int64) {
	t.Helper()
	var attempts int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&attempts, 1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(proxy.Close)

	rt := newRuntime()
	rt.defaultRoute = "proxy"
	proxyPort := proxy.Listener.Addr().(*net.TCPAddr).Port
	resolver, err := newProxyDoHResolver(
		proxyDoHCfg{URLHost: "dns.quad9.net", Path: "/dns-query", Port: 443, TimeoutMS: timeoutMS},
		upstreamCfg{Host: "127.0.0.1", Port: proxyPort, TimeoutMS: timeoutMS},
	)
	if err != nil {
		t.Fatal(err)
	}
	rt.proxyResolver = resolver
	rt.clients["public-open"] = clientCfg{ID: "public-open", Enabled: true}
	previous := currentConfig
	currentConfig = &config{DirectDNS: upstreamCfg{Host: "127.0.0.1", Port: 1, TimeoutMS: 20}, EdgeAuth: edgeAuth{TTLMs: 120000}}
	t.Cleanup(func() { currentConfig = previous })
	return rt, &attempts
}

func TestResolveFailsFastWhenUpstreamIsKnownBad(t *testing.T) {
	rt, attempts := brokenUpstreamRuntime(t, 500)
	rt.upstreamGate = newUpstreamGate(8)

	query := dnsTypedQuery("api.openai.com", 0x2211, 16)
	// Three consecutive upstream failures open the gate.
	for attempt := 0; attempt < upstreamGateFailures; attempt++ {
		if _, err := rt.resolve(query, "public-open", "public-udp", "203.0.113.10", "public"); err != nil {
			t.Fatal(err)
		}
	}
	before := atomic.LoadInt64(attempts)
	if before == 0 {
		t.Fatal("expected the upstream to be tried before the gate opens")
	}
	response, err := rt.resolve(query, "public-open", "public-udp", "203.0.113.10", "public")
	if err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt64(attempts); got != before {
		t.Fatalf("upstream attempts = %d, want %d: a known-bad upstream must not be tried again", got, before)
	}
	if len(response) < 4 || response[3]&0x0f != 2 {
		t.Fatalf("response rcode = %d, want SERVFAIL(2)", response[3]&0x0f)
	}
	if count := rt.upstreamGate.inflightCount(); count != 0 {
		t.Fatalf("inflight upstream requests = %d, want 0", count)
	}
}

func TestResolveBoundsConcurrentUpstreamRequests(t *testing.T) {
	release := make(chan struct{})
	var attempts int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&attempts, 1)
		<-release
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()

	rt := newRuntime()
	rt.defaultRoute = "proxy"
	proxyPort := proxy.Listener.Addr().(*net.TCPAddr).Port
	resolver, err := newProxyDoHResolver(
		proxyDoHCfg{URLHost: "dns.quad9.net", Path: "/dns-query", Port: 443, TimeoutMS: 5000},
		upstreamCfg{Host: "127.0.0.1", Port: proxyPort, TimeoutMS: 5000},
	)
	if err != nil {
		t.Fatal(err)
	}
	rt.proxyResolver = resolver
	rt.clients["public-open"] = clientCfg{ID: "public-open", Enabled: true}
	previous := currentConfig
	currentConfig = &config{DirectDNS: upstreamCfg{Host: "127.0.0.1", Port: 1, TimeoutMS: 20}, EdgeAuth: edgeAuth{TTLMs: 120000}}
	t.Cleanup(func() { currentConfig = previous })
	rt.upstreamGate = newUpstreamGate(1)

	query := dnsTypedQuery("api.openai.com", 0x3311, 16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.resolve(query, "public-open", "public-udp", "203.0.113.10", "public")
	}()
	time.Sleep(300 * time.Millisecond)
	if count := rt.upstreamGate.inflightCount(); count != 1 {
		close(release)
		<-done
		t.Fatalf("inflight upstream requests = %d, want 1", count)
	}
	query = dnsTypedQuery("different.example", 0x4411, 16)
	// The single upstream slot is taken, so a distinct query must fail fast
	// instead of opening a second in-flight request.
	response, err := rt.resolve(query, "public-open", "public-udp", "203.0.113.10", "public")
	if err != nil {
		t.Fatal(err)
	}
	if len(response) < 4 || response[3]&0x0f != 2 {
		t.Fatalf("response rcode = %d, want SERVFAIL(2)", response[3]&0x0f)
	}
	if count := rt.upstreamGate.inflightCount(); count != 1 {
		t.Fatalf("inflight upstream requests = %d, want 1", count)
	}
	close(release)
	<-done
}
