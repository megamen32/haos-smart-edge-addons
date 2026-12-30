package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
)

// refusingUpstream answers every name, except that it refuses one domain.
func refusingUpstream(t *testing.T, broken string) upstreamCfg {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		packet := make([]byte, 1500)
		for {
			n, peer, err := conn.ReadFrom(packet)
			if err != nil {
				return
			}
			q, err := parseQuestion(packet[:n])
			if err != nil {
				continue
			}
			rcode := uint8(0)
			if strings.HasSuffix(normalizeName(q.Name), broken) {
				rcode = 2
			}
			conn.WriteTo(makeErrorResponse(packet[:n], rcode), peer)
		}
	}()
	return upstreamCfg{Host: "127.0.0.1", Port: conn.LocalAddr().(*net.UDPAddr).Port, TimeoutMS: 500}
}

func TestOneRefusedDomainDoesNotStopOtherNames(t *testing.T) {
	rt, _ := brokenUpstreamRuntime(t, 500)
	currentConfig.DirectDNS = refusingUpstream(t, "broken.test")
	ask := func(name string) byte {
		t.Helper()
		response, err := rt.resolve(dnsTypedQuery(name, 0x2211, 1), "home", "local-udp", "192.0.2.10", "local")
		if err != nil || len(response) < 4 {
			t.Fatalf("%s: response %x, error %v", name, response, err)
		}
		return response[3] & 0x0f
	}
	rt.clients["home"] = clientCfg{ID: "home", Enabled: true, DefaultRoute: "direct"}
	for i := 0; i < 3*upstreamGateFailures; i++ {
		if got := ask(string(rune('a'+i)) + ".broken.test"); got != 2 {
			t.Fatalf("refused name: rcode = %d, want 2", got)
		}
	}
	if got := ask("alive.test"); got != 0 {
		t.Fatalf("other name after refusals: rcode = %d, want 0", got)
	}
}

func TestUpstreamAnswered(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{nil, true},
		{upstreamRcodeError(2), true},
		{fmt.Errorf("lookup: %w", upstreamRcodeError(5)), true},
		{errUpstreamUnavailable, false},
		{context.DeadlineExceeded, false},
	} {
		if got := upstreamAnswered(c.err); got != c.want {
			t.Errorf("upstreamAnswered(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}
