package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestLoopbackDNSListenerIsOptional(t *testing.T) {
	for _, tc := range []struct {
		name     string
		listener map[string]any
		want     listenCfg
	}{
		{name: "omitted"},
		{name: "disabled", listener: map[string]any{"host": "127.0.0.1", "port": 0}, want: listenCfg{Host: "127.0.0.1"}},
		{name: "configured", listener: map[string]any{"host": "127.0.0.2", "port": 1053, "profile": "local"}, want: listenCfg{Host: "127.0.0.2", Port: 1053, Profile: "local"}},
		{name: "port only", listener: map[string]any{"port": 1053}, want: listenCfg{Host: "127.0.0.1", Port: 1053, Profile: "local"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SMARTDNS_STATE_DIR", t.TempDir())
			value := map[string]any{"udpListen": map[string]any{"host": "0.0.0.0", "port": 53, "profile": "local"}}
			if tc.listener != nil {
				value["loopbackDnsListen"] = tc.listener
			}
			raw, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "config.json")
			if err = os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			cfg, _, err := loadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.LoopbackDNSListen != tc.want {
				t.Fatalf("loopback = %+v, want %+v", cfg.LoopbackDNSListen, tc.want)
			}
			if cfg.UDPListen.Host != "0.0.0.0" || cfg.UDPListen.Port != 53 {
				t.Fatalf("wildcard LAN listener changed: %+v", cfg.UDPListen)
			}
		})
	}
}

// Run the real main in a child so listener lifetime and global runtime state are
// isolated from other tests. No production config, privileged ports or upstream
// network access are used.
func TestLoopbackDNSMainChild(t *testing.T) {
	if os.Getenv("SMARTDNS_LOOPBACK_TEST_CHILD") == "1" {
		main()
	}
}

func TestConfiguredLoopbackDNSBindsUDPAndTCP(t *testing.T) {
	directory := t.TempDir()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	port := tcp.Addr().(*net.TCPAddr).Port
	udp, err := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	doh, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer doh.Close()
	value := map[string]any{
		"defaultClientId":   "fixture",
		"clients":           map[string]any{"fixture": map[string]any{"enabled": true}},
		"dohListen":         listenCfg{Host: "127.0.0.1", Port: doh.Addr().(*net.TCPAddr).Port},
		"udpListen":         listenCfg{Host: "127.0.0.1", Port: 0},
		"loopbackDnsListen": listenCfg{Host: "127.0.0.1", Port: port, Profile: "local"},
		"directDns":         upstreamCfg{Host: "127.0.0.1", Port: 1, TimeoutMS: 100},
		"staticA":           map[string][]string{"fixture.example": {"192.0.2.41"}},
		"edgeAuth":          map[string]any{"token": "fixture-only"},
	}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(directory, "config.json")
	if err = os.WriteFile(configPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(directory, "child.log")
	log, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	command := exec.Command(os.Args[0], "-test.run=^TestLoopbackDNSMainChild$")
	command.Env = append(os.Environ(),
		"SMARTDNS_LOOPBACK_TEST_CHILD=1",
		"SMART_DNS_CONFIG="+configPath,
		"SMARTDNS_STATE_DIR="+directory,
		"SMARTDNS_CACHE_FILE="+filepath.Join(directory, "cache.json"),
	)
	command.Stdout, command.Stderr = log, log
	_ = tcp.Close()
	_ = udp.Close()
	_ = doh.Close()
	if err = command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = command.Process.Kill()
		_ = command.Wait()
		if t.Failed() {
			output, _ := os.ReadFile(logPath)
			t.Logf("child startup: %s", output)
		}
	})
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(5 * time.Second)
	var connection net.Conn
	for time.Now().Before(deadline) {
		connection, err = net.DialTimeout("tcp4", address, 100*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("real main did not bind configured loopback TCP: %v", err)
	}
	_ = connection.Close()
	for _, network := range []string{"udp4", "tcp4"} {
		t.Run(network, func(t *testing.T) {
			connection, err := net.DialTimeout(network, address, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Close()
			_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
			query := dnsAQuery("fixture.example", 0x4abc)
			var answer []byte
			if network == "tcp4" {
				framed := append([]byte{byte(len(query) >> 8), byte(len(query))}, query...)
				if _, err = connection.Write(framed); err != nil {
					t.Fatal(err)
				}
				header := make([]byte, 2)
				if _, err = io.ReadFull(connection, header); err != nil {
					t.Fatal(err)
				}
				answer = make([]byte, binary.BigEndian.Uint16(header))
				if _, err = io.ReadFull(connection, answer); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err = connection.Write(query); err != nil {
					t.Fatal(err)
				}
				answer = make([]byte, 4096)
				n, err := connection.Read(answer)
				if err != nil {
					t.Fatal(err)
				}
				answer = answer[:n]
			}
			if len(answer) < 12 || binary.BigEndian.Uint16(answer[:2]) != 0x4abc || answer[3]&0x0f != 0 {
				t.Fatal(fmt.Sprintf("invalid loopback DNS response: %x", answer))
			}
			if got := firstA(t, answer); got != "192.0.2.41" {
				t.Fatalf("loopback fixture answer = %s", got)
			}
		})
	}
}
