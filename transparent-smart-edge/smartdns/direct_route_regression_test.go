package main

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// The two upstreams intentionally return different regional answers. No public
// DNS or real HTTP service is used: this reproduces the soc-proof.su incident.
func routeDNSFixture(t *testing.T, rcode uint8) (upstreamCfg, *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	calls := new(atomic.Int32)
	done := make(chan struct{})
	t.Cleanup(func() { _ = conn.Close(); <-done })
	go func() {
		defer close(done)
		for {
			buf := make([]byte, 8192)
			n, peer, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			calls.Add(1)
			q, err := parseQuestion(buf[:n])
			if err != nil {
				continue
			}
			reply := makeAResponse(buf[:n], q, []string{"37.48.252.121"}, 60)
			if rcode != 0 {
				reply = makeErrorResponse(buf[:n], rcode)
			}
			_, _ = conn.WriteToUDP(reply, peer)
		}
	}()
	return upstreamCfg{Host: "127.0.0.1", Port: conn.LocalAddr().(*net.UDPAddr).Port, TimeoutMS: 200}, calls
}

func routeForeignDoHFixture(t *testing.T) (*proxyDoHResolver, *atomic.Int32) {
	t.Helper()
	calls := new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		query, err := io.ReadAll(io.LimitReader(r.Body, 8192))
		if err != nil {
			http.Error(w, "read", 400)
			return
		}
		q, err := parseQuestion(query)
		if err != nil {
			http.Error(w, "parse", 400)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(makeAResponse(query, q, []string{"152.228.155.65"}, 60))
	}))
	t.Cleanup(srv.Close)
	return &proxyDoHResolver{client: srv.Client(), endpoint: srv.URL}, calls
}

func directRouteRuntime(t *testing.T, rcode uint8) (*runtime, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	direct, udpCalls := routeDNSFixture(t, rcode)
	proxy, proxyCalls := routeForeignDoHFixture(t)
	previous := currentConfig
	currentConfig = &config{DirectDNS: direct}
	t.Cleanup(func() { currentConfig = previous })
	rt := newRuntime()
	rt.defaultRoute = "proxy"
	rt.localDefaultRoute = "proxy"
	rt.clients["client"] = clientCfg{ID: "client", Enabled: true, Mode: "non_ru_via_proxy"}
	rt.rules = []routingRule{{ID: "soc-proof-direct", Text: "soc-proof.su", Match: "exact", Through: []string{"direct"}, Conditions: []string{"internalDns", "externalDns", "vpn"}}}
	rt.proxyResolver = proxy
	return rt, udpCalls, proxyCalls
}

func TestDirectRouteUsesDirectDNSNotProxiedDoH(t *testing.T) {
	for _, profile := range []string{"local", "public"} {
		t.Run(profile, func(t *testing.T) {
			rt, udpCalls, proxyCalls := directRouteRuntime(t, 0)
			for _, id := range []uint16{0x1301, 0x1302} {
				response, err := rt.resolve(dnsAQuery("soc-proof.su", id), "client", "test", "192.0.2.10", profile)
				if err != nil {
					t.Fatal(err)
				}
				if got := firstA(t, response); got != "37.48.252.121" {
					t.Fatalf("direct route returned foreign GeoDNS address %s; want 37.48.252.121", got)
				}
				if binary.BigEndian.Uint16(response[:2]) != id {
					t.Fatal("cached transaction ID was not rebound")
				}
			}
			if got := proxyCalls.Load(); got != 0 {
				t.Fatalf("direct route called proxied DoH %d times", got)
			}
			if got := udpCalls.Load(); got != 1 {
				t.Fatalf("direct UDP calls=%d, want 1 followed by a cache hit", got)
			}
		})
	}
}

func TestDirectRouteDoesNotReplaceFailureWithForeignAnswer(t *testing.T) {
	for _, rcode := range []uint8{2, 3} {
		rt, _, proxyCalls := directRouteRuntime(t, rcode)
		response, err := rt.resolve(dnsAQuery("soc-proof.su", 0x1303), "client", "test", "192.0.2.10", "local")
		if err != nil {
			t.Fatal(err)
		}
		if got := response[3] & 15; got != rcode {
			t.Fatalf("direct DNS rcode=%d replaced with rcode=%d foreign response", rcode, got)
		}
		if proxyCalls.Load() != 0 {
			t.Fatal("direct DNS failure leaked to a foreign resolver")
		}
	}
}

func TestProxyRouteKeepsProxiedDoH(t *testing.T) {
	rt, udpCalls, proxyCalls := directRouteRuntime(t, 0)
	rt.rules = nil
	response, err := rt.resolve(dnsAQuery("soc-proof.su", 0x1304), "client", "test", "192.0.2.10", "local")
	if err != nil {
		t.Fatal(err)
	}
	if got := firstA(t, response); got != "152.228.155.65" {
		t.Fatalf("proxy response=%s", got)
	}
	if proxyCalls.Load() != 1 || udpCalls.Load() != 0 {
		t.Fatalf("proxy=%d direct=%d", proxyCalls.Load(), udpCalls.Load())
	}
}

func TestDirectResolverDefaultUsesECS(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DirectDNS.Host != "9.9.9.11" {
		t.Fatalf("direct DNS default=%s, want ECS-aware 9.9.9.11", cfg.DirectDNS.Host)
	}
}

func TestDirectResolverPreservesExplicitUpstream(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	input := map[string]any{"directDns": map[string]any{"host": "192.0.2.53", "port": 5353, "timeoutMs": 750}}
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DirectDNS != (upstreamCfg{Host: "192.0.2.53", Port: 5353, TimeoutMS: 750}) {
		t.Fatalf("explicit resolver changed: %+v", cfg.DirectDNS)
	}
}
