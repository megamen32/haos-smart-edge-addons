package main

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
)

const discoveryHost = "check.bezvpn.home.arpa"

// A separate optional seed never travels with the synchronized policy.
func discoverySeed(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path + ".discovery-seed")
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	seed, decodeErr := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || decodeErr != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid SmartDNS discovery seed")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func (rt *runtime) discoveryAnswer(query []byte, q *question, profile, proto string) []byte {
	if q.Name != discoveryHost && !strings.HasSuffix(q.Name, "."+discoveryHost) {
		return nil
	}
	if profile != "local" || (proto != "local-udp" && proto != "local-tcp") || q.QClass != 1 {
		return makeErrorResponse(query, 3)
	}
	if q.Name == discoveryHost && q.QType == 1 {
		for _, address := range rt.staticA[discoveryHost] {
			if ip := net.ParseIP(address); ip.To4() != nil && ip.IsPrivate() {
				return makeAResponse(query, q, []string{address}, 0)
			}
		}
	}
	if q.QType != 16 {
		return makeNoAnswerResponse(query)
	}
	text := "bezvpn-v1"
	if q.Name != discoveryHost {
		nonce := strings.TrimSuffix(q.Name, "."+discoveryHost)
		if _, err := hex.DecodeString(nonce); err != nil || len(nonce) != 32 {
			return makeErrorResponse(query, 3)
		}
		signature := "-"
		if rt.discoveryKey != nil {
			signature = hex.EncodeToString(ed25519.Sign(rt.discoveryKey, []byte(text+" "+q.Name)))
		}
		text += " " + nonce + " " + signature
	}
	out := makeNoAnswerResponse(query)
	binary.BigEndian.PutUint16(out[6:8], 1)
	// Pointer to the question, IN TXT, TTL zero, one length-prefixed string.
	out = append(out, 0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 0, 0, byte(len(text)+1), byte(len(text)))
	return append(out, text...)
}

func (d *dohServer) discoveryPage(w http.ResponseWriter, r *http.Request) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if d.public || currentConfig == nil || currentConfig.DoHListen.Profile != "local" ||
		!net.ParseIP(host).IsPrivate() || r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"service":"BezVPN Smart DNS","protocol":1}`))
}
