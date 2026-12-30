package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDiscovery(t *testing.T) {
	rt := newRuntime()
	rt.clients["test"] = clientCfg{ID: "test", Enabled: true}
	nonce := strings.Repeat("a", 32)
	name := nonce + ".check.bezvpn.home.arpa"
	q := dnsAQuery(name, 123)
	binary.BigEndian.PutUint16(q[len(q)-4:], 16)
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	rt.discoveryKey = key
	for _, profile := range []string{"local", "public"} {
		ans, err := rt.resolve(q, "test", profile+"-udp", "10.77.1.49", profile)
		if err != nil || len(ans) < 12 {
			t.Fatal(err)
		}
		if profile == "public" {
			if ans[3]&15 != 3 || len(ans) != len(q) {
				t.Fatal("public marker leaked")
			}
			continue
		}
		if len(ans) < len(q)+13 || binary.BigEndian.Uint32(ans[len(q)+6:]) != 0 {
			t.Fatal("not a fresh answer")
		}
		parts := strings.Fields(string(ans[len(q)+13:]))
		if len(parts) != 3 || parts[0] != "bezvpn-v1" || parts[1] != nonce {
			t.Fatal(parts)
		}
		sig, err := hex.DecodeString(parts[2])
		if err != nil || !ed25519.Verify(key.Public().(ed25519.PublicKey), []byte("bezvpn-v1 "+name), sig) {
			t.Fatal("invalid signature")
		}
	}
	rt.staticA["check.bezvpn.home.arpa"] = []string{"192.168.10.2"}
	a := dnsAQuery("check.bezvpn.home.arpa", 17)
	ans, _ := rt.resolve(a, "test", "public-udp", "10.77.1.49", "public")
	if ans[3]&15 != 3 {
		t.Fatal("public static record leaked")
	}
	ans, _ = rt.resolve(a, "test", "local-udp", "10.77.1.49", "local")
	if !bytes.HasSuffix(ans, []byte{192, 168, 10, 2}) {
		t.Fatal("local A missing")
	}
}

func TestDiscoveryURL(t *testing.T) {
	old := currentConfig
	defer func() { currentConfig = old }()
	currentConfig = &config{DoHListen: listenCfg{Profile: "local"}}
	for _, public := range []bool{false, true} {
		req := httptest.NewRequest("GET", "http://check.bezvpn.home.arpa:18053/", nil)
		req.RemoteAddr = "10.77.1.49:1024"
		out := httptest.NewRecorder()
		(&dohServer{rt: newRuntime(), public: public}).ServeHTTP(out, req)
		if (out.Code == 200) != (!public) || (!public && !strings.Contains(out.Body.String(), "BezVPN")) {
			t.Fatal(out.Code)
		}
	}
}
