package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

// dotFixture starts a local TLS server speaking DoT framing and returns
// its ip:port plus counters for probe and real queries.
func dotFixture(t *testing.T, rcode uint8) (string, func() int, func() int) {
	t.Helper()
	cert := mustTestCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	probes := make(chan string, 64)
	queries := make(chan string, 64)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tlsConn := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				lenBuf := make([]byte, 2)
				if _, err := readFull(tlsConn, lenBuf); err != nil {
					return
				}
				length := int(binary.BigEndian.Uint16(lenBuf))
				msg := make([]byte, length)
				if _, err := readFull(tlsConn, msg); err != nil {
					return
				}
				q, err := parseQuestion(msg)
				if err != nil {
					return
				}
				if q.Name == "example.com" {
					probes <- "probe"
				} else {
					queries <- q.Name
				}
				reply := makeAResponse(msg, q, []string{"93.184.216.34"}, 60)
				if rcode != 0 {
					reply = makeErrorResponse(msg, rcode)
				}
				frame := make([]byte, 2+len(reply))
				binary.BigEndian.PutUint16(frame[:2], uint16(len(reply)))
				copy(frame[2:], reply)
				_, _ = tlsConn.Write(frame)
			}(conn)
		}
	}()
	count := func(ch chan string) func() int {
		return func() int { return len(ch) }
	}
	return ln.Addr().String(), count(probes), count(queries)
}

func readFull(c net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := c.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func generateSelfSignedCertPEM(t *testing.T, cn string) ([]byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func mustTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	certPEM, keyPEM := generateSelfSignedCertPEM(t, "dns.quad9.net")
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func fallbackRuntime(t *testing.T, addr string, primary upstreamCfg) *runtime {
	t.Helper()
	rt := newRuntime()
	rt.clients["client"] = clientCfg{ID: "client", Enabled: true}
	previous := currentConfig
	currentConfig = &config{DirectDNS: primary}
	t.Cleanup(func() { currentConfig = previous })
	host, portText, _ := net.SplitHostPort(addr)
	var port int
	_, _ = fmt.Sscanf(portText, "%d", &port)
	resolver, err := newFallbackDoTResolver(upstreamCfg{Host: host, Port: port, TimeoutMS: 500}, newFallbackHealthState())
	if err != nil {
		t.Fatal(err)
	}
	resolver.tlsConfig = &tls.Config{ServerName: resolver.sniName, InsecureSkipVerify: true}
	rt.fallbackResolver = resolver
	rt.fallbackHealth = resolver.health
	return rt
}

func primaryUDPFixture(t *testing.T, rcode uint8) (upstreamCfg, func() int) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	var calls atomic.Int32
	go func() {
		buf := make([]byte, 4096)
		for {
			n, peer, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			calls.Add(1)
			q, err := parseQuestion(buf[:n])
			if err != nil {
				continue
			}
			reply := makeAResponse(buf[:n], q, []string{"192.168.2.53"}, 60)
			if rcode != 0 {
				reply = makeErrorResponse(buf[:n], rcode)
			}
			_, _ = conn.WriteToUDP(reply, peer)
		}
	}()
	return upstreamCfg{Host: "127.0.0.1", Port: conn.LocalAddr().(*net.UDPAddr).Port, TimeoutMS: 200}, func() int { return int(calls.Load()) }
}

func TestPrimaryUDPSuccessSkipsFallback(t *testing.T) {
	primary, _ := primaryUDPFixture(t, 0)
	dotAddr, probes, queries := dotFixture(t, 0)
	rt := fallbackRuntime(t, dotAddr, primary)
	resp, err := rt.resolveWithFallback(dnsAQuery("example.org", 0x2101), "direct")
	if err != nil {
		t.Fatal(err)
	}
	if got := firstA(t, resp); got != "192.168.2.53" {
		t.Fatalf("primary answer = %s, want 192.168.2.53", got)
	}
	if n := probes(); n != 0 {
		t.Fatalf("probe called %d times, want 0", n)
	}
	if n := queries(); n != 0 {
		t.Fatalf("fallback called %d times, want 0", n)
	}
}

func TestPrimaryTimeoutFallsBackWithoutExtraProbe(t *testing.T) {
	primary := upstreamCfg{Host: "127.0.0.1", Port: 1, TimeoutMS: 100}
	dotAddr, probes, queries := dotFixture(t, 0)
	rt := fallbackRuntime(t, dotAddr, primary)
	resp, err := rt.resolveWithFallback(dnsAQuery("example.org", 0x2102), "direct")
	if err != nil {
		t.Fatal(err)
	}
	if got := firstA(t, resp); got != "93.184.216.34" {
		t.Fatalf("fallback answer = %s, want 93.184.216.34", got)
	}
	if n := probes(); n != 0 {
		t.Fatalf("extra health probes = %d, want 0: real query proves health", n)
	}
	if n := queries(); n != 1 {
		t.Fatalf("fallback queries = %d, want 1", n)
	}
}

func TestPrimaryServfailFallsBack(t *testing.T) {
	primary, _ := primaryUDPFixture(t, 2)
	dotAddr, _, _ := dotFixture(t, 0)
	rt := fallbackRuntime(t, dotAddr, primary)
	resp, err := rt.resolveWithFallback(dnsAQuery("example.org", 0x2103), "direct")
	if err != nil {
		t.Fatal(err)
	}
	if got := firstA(t, resp); got != "93.184.216.34" {
		t.Fatalf("fallback answer = %s, want 93.184.216.34", got)
	}
}

func TestUnhealthyFallbackStaysClosed(t *testing.T) {
	primary := upstreamCfg{Host: "127.0.0.1", Port: 1, TimeoutMS: 100}
	resolver, err := newFallbackDoTResolver(upstreamCfg{Host: "127.0.0.1", Port: 1, TimeoutMS: 200}, newFallbackHealthState())
	if err != nil {
		t.Fatal(err)
	}
	rt := newRuntime()
	rt.fallbackResolver = resolver
	rt.fallbackHealth = resolver.health
	previous := currentConfig
	currentConfig = &config{DirectDNS: primary}
	t.Cleanup(func() { currentConfig = previous })
	resp, err := rt.resolveWithFallback(dnsAQuery("example.org", 0x2104), "direct")
	if err == nil {
		t.Fatal("expected primary error to propagate when fallback is unhealthy")
	}
	if resp != nil && resp[3]&0x0f == 0 {
		t.Fatal("expected no NOERROR answer when fallback is unhealthy")
	}
}

func TestPrivateNamesNeverUseFallback(t *testing.T) {
	for _, name := range []string{
		"nas.lan", "host.home", "mybox.ts.net", "1.2.3.4.in-addr.arpa",
		"panel.private.example", "router.local",
	} {
		primary := upstreamCfg{Host: "127.0.0.1", Port: 1, TimeoutMS: 100}
		dotAddr, probes, queries := dotFixture(t, 0)
		rt := fallbackRuntime(t, dotAddr, primary)
		rt.privateDNSSuffixes = []string{"private.example"}
		_, _ = rt.resolveWithFallback(dnsAQuery(name, 0x2105), "direct")
		if n := probes(); n != 0 {
			t.Fatalf("%s: fallback probe attempted, want 0", name)
		}
		if n := queries(); n != 0 {
			t.Fatalf("%s: fallback query attempted, want 0", name)
		}
	}
}

func TestProxyRouteNeverUsesFallback(t *testing.T) {
	primary := upstreamCfg{Host: "127.0.0.1", Port: 1, TimeoutMS: 100}
	dotAddr, probes, queries := dotFixture(t, 0)
	rt := fallbackRuntime(t, dotAddr, primary)
	_, err := rt.resolveWithFallback(dnsAQuery("api.openai.com", 0x2106), "proxy")
	if err == nil {
		t.Fatal("expected the proxy route to keep its own upstream error")
	}
	if n := probes(); n != 0 {
		t.Fatalf("proxy route used fallback probe: %d", n)
	}
	if n := queries(); n != 0 {
		t.Fatalf("proxy route used fallback query: %d", n)
	}
}

func TestPrivateNameChecker(t *testing.T) {
	cases := map[string]bool{
		"nas.lan": true, "a.b.ts.net": true, "x.in-addr.arpa": true,
		"example.com": false, "cloudflare-dns.com": false, "": true,
	}
	for name, want := range cases {
		if got := isPrivateDNSName(name, nil); got != want {
			t.Fatalf("isPrivateDNSName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestDirectFallbackPreservesNXDOMAINAndRetriesInvalidOrRefused(t *testing.T) {
	for _, kind := range []string{"nxdomain", "refused", "id-mismatch"} {
		t.Run(kind, func(t *testing.T) {
			primary := auditUDP(t, func(q []byte) []byte {
				if kind == "nxdomain" {
					return makeErrorResponse(q, 3)
				}
				if kind == "refused" {
					return makeErrorResponse(q, 5)
				}
				p, _ := parseQuestion(q)
				answer := makeAResponse(q, p, []string{"192.0.2.1"}, 60)
				answer[1]++
				return answer
			})
			addr, _, queries := dotFixture(t, 0)
			rt := fallbackRuntime(t, addr, primary)
			answer, err := rt.resolveWithFallback(dnsAQuery("fallback.example", 1), "direct")
			if err != nil {
				t.Fatal(err)
			}
			if kind == "nxdomain" {
				if answer[3]&15 != 3 || queries() != 0 {
					t.Fatal("NXDOMAIN replaced by fallback")
				}
			} else {
				if firstA(t, answer) != "93.184.216.34" || queries() != 1 {
					t.Fatal("transient/invalid DNS answer did not fall back")
				}
			}
		})
	}
}

func TestPrivateDNSConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name       string
		values     []string
		configured bool
	}{
		{name: "unset"},
		{name: "empty", values: []string{}},
		{name: "configured", values: []string{" .Private.Example. ", "private.example"}, configured: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := map[string]any{}
			if tc.values != nil {
				doc["privateDnsSuffixes"] = tc.values
			}
			data, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			cfg, rt, err := loadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			if tc.configured && !reflect.DeepEqual(cfg.PrivateSuffixes, []string{"private.example"}) {
				t.Fatalf("private suffix normalization = %#v", cfg.PrivateSuffixes)
			}
			for _, host := range []string{"private.example", "Host.Private.Example."} {
				if got := isPrivateDNSName(host, rt.privateDNSSuffixes); got != tc.configured {
					t.Fatalf("private protection for %q = %v, want %v", host, got, tc.configured)
				}
			}
			for _, host := range []string{"example.com", "notprivate.example", "private.example.com"} {
				if isPrivateDNSName(host, rt.privateDNSSuffixes) {
					t.Fatalf("unrelated public name %q incorrectly excluded from fallback", host)
				}
			}
			for _, host := range []string{"nas.lan", "host.ts.net", "1.0.0.127.in-addr.arpa"} {
				if !isPrivateDNSName(host, rt.privateDNSSuffixes) {
					t.Fatalf("standard private name %q lost protection", host)
				}
			}
		})
	}
}

func TestPrivateDNSConfigRejectsMalformedSuffixes(t *testing.T) {
	for _, value := range []string{"", ".", "*.example.com", "https://example.com", "127.0.0.1", "bad..example"} {
		t.Run(value, func(t *testing.T) {
			data, err := json.Marshal(map[string]any{"privateDnsSuffixes": []string{value}})
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := loadConfig(path); err == nil {
				t.Fatal("invalid private DNS suffix was accepted")
			}
		})
	}
}
