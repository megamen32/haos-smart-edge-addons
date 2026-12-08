package main

import (
	"bytes"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCNAMEAnswerKeepsOriginalQNAMEPolicyAndWireChain(t *testing.T) {
	query := dnsAQuery("alias.example", 123)
	target := dnsAQuery("foreign.example", 1)
	targetName := target[12 : len(target)-4]
	answer := makeNoAnswerResponse(query)
	binary.BigEndian.PutUint16(answer[6:8], 2)
	answer = append(answer, auditRR(5, 60, targetName)...)
	address := auditRR(1, 60, []byte{192, 0, 2, 11})
	answer = append(answer, targetName...)
	answer = append(answer, address[2:]...)
	rt := newRuntime()
	rt.clients["test"] = clientCfg{ID: "test", Enabled: true}
	rt.rules = []routingRule{{Text: "alias.example", Match: "exact", Through: []string{"direct"}, Conditions: []string{"internalDns"}}, {Text: "foreign.example", Match: "exact", Through: []string{"vpn2"}, Conditions: []string{"internalDns"}}}
	rt.startupConfig = &config{DirectDNS: auditUDP(t, func(q []byte) []byte { return rebindDNSID(answer, q) })}
	proxy, calls := auditHTTP(t, func(q []byte) []byte { return makeErrorResponse(q, 5) })
	rt.proxyResolver = proxy
	got, err := rt.resolve(query, "test", "test", "", "local")
	if err != nil || !bytes.Equal(got, answer) || calls.Load() != 0 {
		t.Fatalf("CNAME silently changed original-name route: err=%v proxy=%d response=%x", err, calls.Load(), got)
	}
}

func TestUDPMapFailsClosedOnAmbiguousTargetsAndDisabledFeature(t *testing.T) {
	rt := newRuntime()
	ip := "192.0.2.10"
	previous := currentConfig
	currentConfig = &config{EdgeUDP: edgeUDP{Enabled: true}, EdgeAuth: edgeAuth{Token: "fixture-only"}}
	defer func() { currentConfig = previous }()
	rt.edgeAllowedIPs[ip] = ipEntry{Until: time.Now().Add(time.Minute).UnixMilli()}
	read := func() int {
		req := httptest.NewRequest("GET", "http://example/edge-map?ip="+ip, nil)
		req.Header.Set("x-edge-auth-token", "fixture-only")
		out := httptest.NewRecorder()
		(&dohServer{rt: rt}).ServeHTTP(out, req)
		return out.Code
	}
	rt.rememberUDPTargetLocked(ip, "first.example", 443, "test", 10000)
	if read() != http.StatusOK {
		t.Fatal("single target was not available")
	}
	rt.rememberUDPTargetLocked(ip, "second.example", 443, "test", 10000)
	if read() != http.StatusNotFound || !rt.edgeUDPMap[ip].Ambiguous {
		t.Fatal("second target silently overwrote first")
	}
	rt.rememberUDPTargetLocked(ip, "second.example", 443, "test", 10000)
	if read() != http.StatusNotFound {
		t.Fatal("repeated query cleared ambiguity early")
	}
	rt.edgeUDPMap[ip] = domainEntry{Until: time.Now().Add(-time.Second).UnixMilli(), Ambiguous: true}
	rt.rememberUDPTargetLocked(ip, "fresh.example", 443, "test", 10000)
	if read() != http.StatusOK {
		t.Fatal("expired ambiguity did not recover")
	}
	currentConfig.EdgeUDP.Enabled = false
	if read() != http.StatusNotFound {
		t.Fatal("disabled UDP mapping still exposed target")
	}
}
