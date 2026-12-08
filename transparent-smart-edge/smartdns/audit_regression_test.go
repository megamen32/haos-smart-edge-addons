package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func auditRR(typ uint16, ttl uint32, data []byte) []byte {
	r := make([]byte, 12+len(data))
	copy(r, []byte{0xc0, 0x0c})
	binary.BigEndian.PutUint16(r[2:4], typ)
	binary.BigEndian.PutUint16(r[4:6], 1)
	binary.BigEndian.PutUint32(r[6:10], ttl)
	binary.BigEndian.PutUint16(r[10:12], uint16(len(data)))
	copy(r[12:], data)
	return r
}
func TestRegressionNegativeCnameTTL(t *testing.T) {
	q := dnsAQuery("alias.example", 1)
	r := makeErrorResponse(q, 3)
	binary.BigEndian.PutUint16(r[6:8], 1)
	binary.BigEndian.PutUint16(r[8:10], 1)
	target := dnsAQuery("missing.example", 2)
	r = append(r, auditRR(5, 3600, target[12:len(target)-4])...)
	soa := make([]byte, 22)
	binary.BigEndian.PutUint32(soa[len(soa)-4:], 30)
	r = append(r, auditRR(6, 300, soa)...)
	_, ttl, ok := responseTTLs(r)
	c := newDNSCache(4)
	now := time.Now()
	c.put("negative-cname", r, now)
	_, hit := c.get("negative-cname", q, now.Add(31*time.Second))
	if !ok || ttl != 30 || hit {
		t.Fatalf("unexpected result ttl=%d cacheable=%v hit31s=%v", ttl, ok, hit)
	}
}
func TestRegressionCacheCDMixing(t *testing.T) {
	q1 := dnsAQuery("signed.example", 1)
	q1[3] |= 0x10
	q2 := dnsAQuery("signed.example", 2)
	p1, _ := parseQuestion(q1)
	p2, _ := parseQuestion(q2)
	key := dnsCacheKey(p1, "direct", "local")
	if key == dnsCacheKey(p2, "direct", "local") {
		t.Fatal("cache must separate CD")
	}
	c := newDNSCache(4)
	c.put(key, makeAResponse(q1, p1, []string{"192.0.2.9"}, 120), time.Now())
	_, hit := c.get(dnsCacheKey(p2, "direct", "local"), q2, time.Now())
	if hit {
		t.Fatal("CD=0 must not hit CD=1 response")
	}
}
func TestRegressionSynthesisFlagsAndEDNS(t *testing.T) {
	q := dnsAQuery("proxy.example", 1)
	q[3] |= 0x20
	p, _ := parseQuestion(q)
	r := makeAResponse(q, p, []string{"203.0.113.1"}, 60)
	if r[3]&0x20 != 0 {
		t.Fatal("synthetic response must clear AD")
	}
	binary.BigEndian.PutUint16(q[10:12], 1)
	q = append(q, []byte{0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0}...)
	empty := makeNoAnswerResponse(q)
	parsed, parseErr := parseQuestion(empty)
	n := 0
	if parseErr == nil {
		n = parsed.QuestionEnd
	}
	ok := parseErr == nil
	need := false
	if !ok || n != len(empty) || binary.BigEndian.Uint16(empty[10:12]) != 0 {
		t.Fatalf("unexpected EDNS behavior n=%d len=%d ok=%v need=%v", n, len(empty), ok, need)
	}
}
func auditUDP(t *testing.T, response func([]byte) []byte) upstreamCfg {
	c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		for {
			buf := make([]byte, 4096)
			n, peer, e := c.ReadFromUDP(buf)
			if e != nil {
				return
			}
			r := response(buf[:n])
			c.WriteToUDP(r, peer)
		}
	}()
	return upstreamCfg{Host: "127.0.0.1", Port: c.LocalAddr().(*net.UDPAddr).Port, TimeoutMS: 300}
}
func TestRegressionTruncatedUpstreamPassedToTCPClient(t *testing.T) {
	cfg := auditUDP(t, func(q []byte) []byte { r := makeNoAnswerResponse(q); r[2] |= 2; return r })
	prev := currentConfig
	currentConfig = &config{DirectDNS: cfg}
	t.Cleanup(func() { currentConfig = prev })
	rt := newRuntime()
	rt.localDefaultRoute = "direct"
	rt.clients["client"] = clientCfg{ID: "client", Enabled: true}
	r, e := rt.resolve(dnsAQuery("large.example", 1), "client", "local-tcp", "127.0.0.1", "local")
	if e != nil || r[2]&2 != 0 || r[3]&15 != 2 {
		t.Fatalf("no TCP fixture: must return SERVFAIL, not truncated response: %x %v", r, e)
	}
}
func TestRegressionCancelledContextIgnored(t *testing.T) {
	cfg := auditUDP(t, func(q []byte) []byte {
		time.Sleep(50 * time.Millisecond)
		p, _ := parseQuestion(q)
		return makeAResponse(q, p, []string{"192.0.2.9"}, 60)
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, e := queryUDP(ctx, dnsAQuery("context.example", 1), cfg)
	if e == nil {
		t.Fatal("cancelled context was ignored")
	}
}
func auditHTTP(t *testing.T, answer func([]byte) []byte) (*proxyDoHResolver, *atomic.Int32) {
	count := new(atomic.Int32)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(answer(b))
	}))
	t.Cleanup(s.Close)
	return &proxyDoHResolver{client: s.Client(), endpoint: s.URL}, count
}
func TestRegressionDoHServfailHasNoFallback(t *testing.T) {
	primary, _ := auditHTTP(t, func(q []byte) []byte { return makeErrorResponse(q, 2) })
	backup, calls := auditHTTP(t, func(q []byte) []byte { p, _ := parseQuestion(q); return makeAResponse(q, p, []string{"192.0.2.9"}, 60) })
	rt := newRuntime()
	rt.localDefaultRoute = "proxy"
	rt.clients["client"] = clientCfg{ID: "client", Enabled: true}
	rt.proxyResolver = primary
	rt.backupResolver = backup
	r, e := rt.resolve(dnsAQuery("failover.example", 1), "client", "test", "127.0.0.1", "local")
	if e != nil || r[3]&15 != 0 || calls.Load() != 1 || primary.failures != 1 {
		t.Fatalf("unexpected response %x err%v backup%d failures%d", r, e, calls.Load(), primary.failures)
	}
}
func TestRegressionSVCBPassthrough(t *testing.T) {
	upstream, calls := auditHTTP(t, func(q []byte) []byte { return makeNoAnswerResponse(q) })
	rt := newRuntime()
	rt.localDefaultRoute = "proxy"
	rt.clients["client"] = clientCfg{ID: "client", Enabled: true}
	rt.proxyResolver = upstream
	rt.edgeProfiles["local"] = &smartEdge{Enabled: true, IPv4: "203.0.113.1", TTL: 60}
	for _, typ := range []uint16{65, 64} {
		q := dnsAQuery("proxy.example", typ)
		binary.BigEndian.PutUint16(q[len(q)-4:len(q)-2], typ)
		_, e := rt.resolve(q, "client", "test", "127.0.0.1", "local")
		if e != nil {
			t.Fatal(e)
		}
		t.Logf("qtype=%d upstream_calls=%d", typ, calls.Load())
	}
	if calls.Load() != 0 {
		t.Fatal("SVCB must be suppressed for synthetic address policy")
	}
}

func TestRegressionIgnoredFallbackConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if e := os.WriteFile(path, []byte("{\"fallbackEnabled\":true,\"fallbackDns\":{\"host\":\"1.1.1.1\",\"port\":853,\"timeoutMs\":700}}"), 0600); e != nil {
		t.Fatal(e)
	}
	cfg, _, e := loadConfig(path)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(cfg)
	if !strings.Contains(string(b), "fallbackEnabled") || !strings.Contains(string(b), "fallbackDns") {
		t.Fatal("fallback config ignored")
	}
}
func TestRegressionLocalOnlyPolicyPublicMismatch(t *testing.T) {
	rt := newRuntime()
	rt.defaultRoute = "proxy"
	rt.localDefaultRoute = "direct"
	rt.rules = []routingRule{{ID: "local", Text: "social.example", Match: "suffix", Through: []string{"vpn2"}, Conditions: []string{"internalDns", "vpn"}}}
	got := rt.routeFor("social.example", "public")
	if got != "direct" {
		t.Fatal("LAN-only rule must stay direct on public listener")
	}
}
func TestRegressionMalformedDoHBodyAccepted(t *testing.T) {
	r, _ := auditHTTP(t, func(q []byte) []byte { return []byte("x") })
	body, e := r.query(context.Background(), dnsAQuery("malformed.example", 1))
	if e == nil {
		t.Fatalf("malformed body accepted: len%d", len(body))
	}
}

func TestRegressionDoTRootQuestionRejected(t *testing.T) {
	q := dnsAQuery("x", 0x1234)
	q = append(q[:12], []byte{0, 0, 48, 0, 1}...)
	framed := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(framed, uint16(len(q)))
	copy(framed[2:], q)
	if p, e := parseQuestion(q); e != nil || p.QType != 48 {
		t.Fatal("invalid root DNSKEY fixture")
	}
	_, _, _, more, ok := nextDoTFrame(framed)
	if !ok || more {
		t.Fatalf("valid root query rejected ok%v more%v", ok, more)
	}
}
