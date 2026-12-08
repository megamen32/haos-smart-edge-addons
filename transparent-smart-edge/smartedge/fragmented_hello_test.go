package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func fragmentedHelloFixture(t *testing.T, split int) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() { _ = tls.Client(client, &tls.Config{ServerName: "account.minimax.io"}).Handshake() }()
	_ = server.SetReadDeadline(time.Now().Add(time.Second))
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, binary.BigEndian.Uint16(header[3:]))
	if _, err := io.ReadFull(server, payload); err != nil {
		t.Fatal(err)
	}
	if split >= len(payload) {
		t.Fatal("split outside fixture")
	}
	var result []byte
	for _, part := range [][]byte{payload[:split], payload[split:]} {
		h := append([]byte(nil), header...)
		binary.BigEndian.PutUint16(h[3:], uint16(len(part)))
		result = append(result, h...)
		result = append(result, part...)
	}
	return result
}

func TestFragmentedClientHelloAcceptedByTLSAndEdge(t *testing.T) {
	for _, split := range []int{1, 2, 4, 64, 128} {
		wire := fragmentedHelloFixture(t, split)
		client, server := net.Pipe()
		observed := ""
		stop := errors.New("stop after ClientHello")
		tlsServer := tls.Server(server, &tls.Config{GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			observed = info.ServerName
			return nil, stop
		}})
		go func() { _, _ = client.Write(wire); _ = client.Close() }()
		_ = server.SetDeadline(time.Now().Add(time.Second))
		_ = tlsServer.Handshake()
		_ = server.Close()
		if observed != "account.minimax.io" {
			t.Fatalf("standard TLS rejected split %d", split)
		}
		if got := parseSNI(wire); got != observed {
			t.Fatalf("split %d: SNI=%q, want %q", split, got, observed)
		}

		client, server = net.Pipe()
		go func() {
			defer client.Close()
			for pos := 0; pos < len(wire); pos += 3 {
				end := pos + 3
				if end > len(wire) {
					end = len(wire)
				}
				if _, err := client.Write(wire[pos:end]); err != nil {
					return
				}
			}
		}()
		raw, name, err := readHello(server)
		_ = server.Close()
		_ = client.Close()
		if err != nil || name != observed || !bytes.Equal(raw, wire) {
			t.Fatalf("stream split %d: name=%q err=%v bytes=%d want=%d", split, name, err, len(raw), len(wire))
		}
	}
}

func TestClientHelloRejectsOversizeAndTruncatedFragments(t *testing.T) {
	for _, wire := range [][]byte{
		{22, 3, 1, 0, 4, 1, 255, 255, 255},
		{22, 3, 1, 0, 1, 1, 23, 3, 3, 0, 3, 0, 0, 0},
		{22, 3, 1, 0, 1, 1},
	} {
		c, s := net.Pipe()
		go func() { _, _ = c.Write(wire); _ = c.Close() }()
		_, name, err := readHello(s)
		_ = s.Close()
		if err == nil || name != "" {
			t.Fatalf("accepted malformed or incomplete hello %x: %q, %v", wire, name, err)
		}
	}
}
