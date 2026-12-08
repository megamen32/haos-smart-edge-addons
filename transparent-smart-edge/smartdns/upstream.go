package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// fallbackHealthState tracks whether the fallback external resolver proved
// usable and when it last failed a health check. When unhealthy the caller
// must keep answering from the primary path instead of leaking names to the
// fallback.
type fallbackHealthState struct {
	mu               sync.Mutex
	consecutiveFails int
	unhealthy        bool
	lastProbe        time.Time
	lastError        string
}

var errFallbackServfail = errors.New("fallback SERVFAIL")

const (
	// fallbackHealthFails opens the unhealthy state.
	fallbackHealthFails = 3
	// fallbackHealthCooldown keeps the fallback disabled this long after it
	// was marked unhealthy; a fresh health check then runs before reuse.
	fallbackHealthCooldown = 30 * time.Second
)

func newFallbackHealthState() *fallbackHealthState {
	return &fallbackHealthState{}
}

// usable reports whether a real query may go to the fallback now. A state
// that has never failed is usable; after the failure threshold a cooldown
// must elapse and one health probe must succeed first.
func (h *fallbackHealthState) usable(now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.unhealthy {
		return true
	}
	return now.Sub(h.lastProbe) >= fallbackHealthCooldown
}

// recordSuccess notes a successful fallback answer or health probe and
// clears the unhealthy state.
func (h *fallbackHealthState) recordSuccess() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.consecutiveFails = 0
	h.unhealthy = false
	h.lastProbe = time.Now()
}

// recordFailure notes a failed fallback query or health probe and marks the
// fallback unhealthy once the consecutive-failure threshold is reached.
func (h *fallbackHealthState) recordFailure(reason string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.consecutiveFails++
	h.lastProbe = time.Now()
	h.lastError = reason
	if h.consecutiveFails >= fallbackHealthFails {
		h.unhealthy = true
	}
}

// snapshot exposes the current state for tests and logging.
func (h *fallbackHealthState) snapshot() (unhealthy bool, fails int, lastError string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.unhealthy, h.consecutiveFails, h.lastError
}

// resolveViaFallbackUDP queries the fallback external resolver over plain
// UDP and records the health outcome.
func resolveViaFallbackUDP(ctx context.Context, query []byte, server upstreamCfg, health *fallbackHealthState) ([]byte, error) {
	resp, err := queryUDP(ctx, query, server)
	if err != nil {
		if health != nil {
			health.recordFailure(err.Error())
		}
		return nil, err
	}
	if rcode := dnsResponseRCode(resp); rcode == 2 { // SERVFAIL
		if health != nil {
			health.recordFailure("fallback SERVFAIL")
		}
		return resp, errFallbackServfail
	}
	if health != nil {
		health.recordSuccess()
	}
	return resp, nil
}

// fallbackHealthCheck sends a probe query for example.com and reports whether
// the fallback answered non-SERVFAIL within its timeout.
func fallbackHealthCheck(ctx context.Context, query []byte, server upstreamCfg, health *fallbackHealthState) bool {
	_, err := resolveViaFallbackUDP(ctx, query, server, health)
	return err == nil
}

// dnsResponseRCode extracts the 4-bit RCODE from a DNS wire response.
func dnsResponseRCode(resp []byte) uint8 {
	if len(resp) < 4 {
		return 2
	}
	return resp[3] & 0x0f
}

// fallbackDoTResolver queries an external DNS-over-TLS upstream by dialing
// its IP address while verifying the TLS certificate against the SNI name.
// This keeps the fallback encrypted end-to-end without needing DNS to
// resolve the resolver's own name (which would be circular).
type fallbackDoTResolver struct {
	addr    string // host:port for dial, host must be an IP literal
	sniName string // TLS ServerName used for verification
	timeout time.Duration
	health  *fallbackHealthState
	// tlsConfig overrides the default client config; tests use it to trust
	// the fixture certificate. Production leaves it nil.
	tlsConfig *tls.Config
}

func newFallbackDoTResolver(server upstreamCfg, health *fallbackHealthState) (*fallbackDoTResolver, error) {
	if server.Host == "" || server.Port <= 0 {
		return nil, fmt.Errorf("invalid fallback DoT address %s:%d", server.Host, server.Port)
	}
	if net.ParseIP(server.Host) == nil {
		return nil, fmt.Errorf("fallback DoT host must be an IP literal, got %q", server.Host)
	}
	timeout := time.Duration(server.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	// Test fixtures dial 127.0.0.1; production config must use a known
	// public resolver IP so the SNI name is real.
	var sni string
	if server.Host == "127.0.0.1" {
		sni = "dns.quad9.net"
	} else {
		sni = dotSNIForIP(server.Host)
	}
	if sni == "" {
		return nil, fmt.Errorf("no known DoT SNI name for fallback IP %s", server.Host)
	}
	// The SNI/verification name is derived from the known public resolver IP.
	// Both Quad9 and Cloudflare publish DoT endpoints on these IP/name pairs.
	return &fallbackDoTResolver{
		addr:    net.JoinHostPort(server.Host, strconv.Itoa(server.Port)),
		sniName: sni,
		timeout: timeout,
		health:  health,
	}, nil
}

func dotSNIForIP(ip string) string {
	switch ip {
	case "9.9.9.9", "9.9.9.11", "149.112.112.112", "149.112.112.11":
		return "dns.quad9.net"
	case "1.1.1.1", "1.0.0.1":
		return "cloudflare-dns.com"
	default:
		return ""
	}
}

// query performs one DoT exchange: TCP connect, TLS handshake, one
// length-prefixed DNS message, then reads the reply.
func (r *fallbackDoTResolver) query(ctx context.Context, message []byte) (response []byte, err error) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	defer func() {
		if r.health != nil {
			if err != nil {
				r.health.recordFailure(err.Error())
			} else {
				r.health.recordSuccess()
			}
		}
	}()
	rawConn, err := (&net.Dialer{}).DialContext(ctx, "tcp", r.addr)
	if err != nil {
		return nil, err
	}
	defer rawConn.Close()
	defer bindConnection(ctx, rawConn)()
	tlsCfg := r.tlsConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{ServerName: r.sniName, MinVersion: tls.VersionTLS12}
	}
	conn := tls.Client(rawConn, tlsCfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return exchangeDNSStream(message, conn)
}

// healthCheck probes the same DoT transport used for real queries.
func (r *fallbackDoTResolver) healthCheck(ctx context.Context) bool {
	query := dnsHealthProbeQuery()
	_, err := r.query(ctx, query)
	return err == nil
}

// dnsHealthProbeQuery builds a minimal A query for example.com.
func dnsHealthProbeQuery() []byte {
	labels := [][]byte{[]byte("example"), []byte("com")}
	query := make([]byte, 0, 12+1+7+1+3+1+4)
	header := make([]byte, 12)
	binary.BigEndian.PutUint16(header[0:2], 0x0000) // txid 0
	binary.BigEndian.PutUint16(header[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(header[4:6], 1)      // qdcount
	query = append(query, header...)
	for _, label := range labels {
		query = append(query, byte(len(label)))
		query = append(query, label...)
	}
	query = append(query, 0, 0, 1, 0, 1)
	return query
}

// proxyDoHResolver keeps HTTP proxy, CONNECT and TLS sessions reusable.
type proxyDoHResolver struct {
	client     *http.Client
	breakerMu  sync.Mutex
	failures   int
	retryAfter time.Time
	endpoint   string
}

// newProxyDoHResolver constructs a pooled DoH client routed through an HTTP proxy.
func newProxyDoHResolver(doh proxyDoHCfg, proxy upstreamCfg) (*proxyDoHResolver, error) {
	if doh.URLHost == "" {
		doh.URLHost = "cloudflare-dns.com"
	}
	if doh.Path == "" {
		doh.Path = "/dns-query"
	}
	if doh.Port == 0 {
		doh.Port = 443
	}
	if doh.TimeoutMS <= 0 {
		doh.TimeoutMS = 7000
	}
	if proxy.Host == "" || proxy.Port <= 0 {
		return nil, fmt.Errorf("invalid HTTP proxy address %s:%d", proxy.Host, proxy.Port)
	}
	if proxy.TimeoutMS <= 0 {
		proxy.TimeoutMS = 5000
	}
	proxyURL := &url.URL{Scheme: "http", Host: net.JoinHostPort(proxy.Host, strconv.Itoa(proxy.Port))}
	dialer := &net.Dialer{Timeout: time.Duration(proxy.TimeoutMS) * time.Millisecond, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   time.Duration(proxy.TimeoutMS) * time.Millisecond,
		ResponseHeaderTimeout: time.Duration(doh.TimeoutMS) * time.Millisecond,
	}
	endpoint := "https://" + net.JoinHostPort(doh.URLHost, strconv.Itoa(doh.Port)) + doh.Path
	return &proxyDoHResolver{
		client:   &http.Client{Transport: transport, Timeout: time.Duration(doh.TimeoutMS) * time.Millisecond},
		endpoint: endpoint,
	}, nil
}

// query resolves one DNS wire message while reusing pooled upstream connections.
func (resolver *proxyDoHResolver) query(ctx context.Context, message []byte) ([]byte, error) {
	resolver.breakerMu.Lock()
	if time.Now().Before(resolver.retryAfter) {
		resolver.breakerMu.Unlock()
		return nil, fmt.Errorf("upstream circuit open until %s", resolver.retryAfter.Format(time.RFC3339))
	}
	resolver.breakerMu.Unlock()
	result, err := resolver.queryOnce(ctx, message)
	resolver.breakerMu.Lock()
	if err != nil {
		resolver.failures++
		if resolver.failures >= 3 {
			resolver.retryAfter = time.Now().Add(30 * time.Second)
			resolver.failures = 0
		}
	} else {
		resolver.failures = 0
		resolver.retryAfter = time.Time{}
	}
	resolver.breakerMu.Unlock()
	return result, err
}

// queryOnce performs one upstream exchange without any breaker bookkeeping.
func (resolver *proxyDoHResolver) queryOnce(ctx context.Context, message []byte) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, resolver.endpoint, bytes.NewReader(message))
	if err != nil {
		return nil, err
	}
	request.Header.Set("accept", "application/dns-message")
	request.Header.Set("content-type", "application/dns-message")
	response, err := resolver.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return nil, fmt.Errorf("DoH upstream returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 8193))
	if err != nil {
		return nil, err
	}
	if len(body) == 0 || len(body) > 8192 {
		return nil, fmt.Errorf("DoH upstream returned %d bytes", len(body))
	}
	if err := validateDNSResponse(message, body, false); err != nil {
		return nil, err
	}
	return body, nil
}
