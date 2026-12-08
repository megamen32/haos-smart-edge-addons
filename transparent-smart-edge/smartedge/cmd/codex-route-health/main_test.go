package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestProbeClassifiesDirectionalStall(t *testing.T) {
	cases := []struct {
		code, sent, exit int
		want             string
	}{
		{401, probeBytes, 0, "pass"}, {401, 212835, 0, "inconclusive"}, {0, 212835, 28, "stall"},
		{100, 212835, 28, "stall"}, {0, probeBytes, 28, "inconclusive"}, {0, 0, 28, "inconclusive"},
		{429, 212835, 0, "inconclusive"}, {503, probeBytes, 0, "inconclusive"}, {403, probeBytes, 0, "inconclusive"}, {401, probeBytes, 28, "inconclusive"},
	}
	for _, v := range cases {
		if got := classify(v.code, v.sent, v.exit); got != v.want {
			t.Errorf("%+v: %s", v, got)
		}
	}
	b, err := payloadForProbe()
	if err != nil || len(b) != probeBytes || !json.Valid(b) {
		t.Fatal("invalid fixed-size synthetic JSON", len(b), err)
	}
}
func TestValidatePinnedMembers(t *testing.T) {
	g := group{parent, []string{parent, "us-one", "us-two"}}
	if _, err := portsFrom([]byte("us-one:19087 us-two:19088"), g); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"us-one:3127 us-two:19088", "us-one:19087 us-two:19087", "other:19087 us-two:19088", "us-one:19087", "us-one:19087 us-two:19088 us-two:19089"} {
		if _, err := portsFrom([]byte(s), g); err == nil {
			t.Errorf("allowed %q", s)
		}
	}
}

type testController struct {
	t                   *testing.T
	p                   paths
	c                   clash
	parentNow, codexNow string
	response            map[int]string
	mu                  sync.Mutex
	seen                map[int]int
	writes              []string
}

func newController(t *testing.T) *testController {
	dir := t.TempDir()
	h := &testController{t: t, p: paths{filepath.Join(dir, "ports"), filepath.Join(dir, "light"), filepath.Join(dir, "state"), filepath.Join(dir, "runtime")}, parentNow: "backup", codexNow: parent, response: map[int]string{19087: "pass", 19088: "pass"}, seen: map[int]int{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		defer h.mu.Unlock()
		switch r.URL.Path {
		case "/proxies/" + parent:
			if r.Method != "GET" {
				t.Error("mutation of shared parent selector")
				w.WriteHeader(400)
				return
			}
			json.NewEncoder(w).Encode(group{h.parentNow, []string{"openai-us-blocked", "cf", "backup"}})
		case "/proxies/" + selector:
			if r.Method == "PUT" {
				var req struct{ Name string }
				json.NewDecoder(r.Body).Decode(&req)
				h.codexNow = req.Name
				h.writes = append(h.writes, req.Name)
				w.WriteHeader(204)
				return
			}
			json.NewEncoder(w).Encode(group{h.codexNow, []string{parent, "cf", "backup"}})
		default:
			t.Errorf("unexpected %s", r.URL)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(server.Close)
	h.c = clash{server.URL, server.Client()}
	if err := os.WriteFile(h.p.runtime, []byte("unchanged test runtime"), 0600); err != nil {
		t.Fatal(err)
	}
	gen, err := generation(h.p.runtime)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(h.p.candidates, []byte(gen+"\ncf:19087 backup:19088\n"), 0600); err != nil {
		t.Fatal(err)
	}
	h.light(true)
	return h
}
func (h *testController) light(verified bool) {
	h.t.Helper()
	d, _ := json.Marshal(lightState{true, verified, h.parentNow, map[string]lightLane{"cf": {"US", 100, 20}, "backup": {"US", 200, 20}}, nil})
	if err := os.WriteFile(h.p.light, d, 0600); err != nil {
		h.t.Fatal(err)
	}
}
func (h *testController) obs(port int) observation {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seen[port]++
	return observation{Checked: time.Now().Unix(), Result: h.response[port]}
}
func (h *testController) round() {
	h.t.Helper()
	if err := run(h.p, h.c, true, h.obs); err != nil {
		h.t.Fatal(err)
	}
}
func (h *testController) read() history {
	h.t.Helper()
	var s history
	b, err := os.ReadFile(h.p.state)
	if err != nil {
		h.t.Fatal(err)
	}
	if err = json.Unmarshal(b, &s); err != nil {
		h.t.Fatal(err)
	}
	return s
}
func (h *testController) age() {
	h.t.Helper()
	s := h.read()
	for k, v := range s.Lanes {
		v.Checked -= 40
		if v.LastPass > 0 {
			v.LastPass -= 40
		}
		s.Lanes[k] = v
	}
	if err := save(h.p.state, s); err != nil {
		h.t.Fatal(err)
	}
}
func TestProductionFailoverKeepsQualifiedRouteAcrossParentRotation(t *testing.T) {
	h := newController(t)
	h.round()
	if h.codexNow != "backup" {
		t.Fatal("did not pin verified current", h.codexNow)
	}
	// The old control becomes active in the light selector while its large uploads stall.
	h.parentNow = "cf"
	h.light(true)
	h.age()
	h.response[19087] = "stall"
	h.round()
	if h.codexNow != "backup" || h.seen[19087] != 3 {
		t.Fatal("candidate admitted, or missing confirmation", h.codexNow, h.seen)
	}
	if s := h.read().Lanes["cf"]; !s.Quarantined || s.Failures != 2 {
		t.Fatal("no persistent quarantine", s)
	}
	for _, tag := range h.writes {
		if tag == "cf" {
			t.Fatal("production was temporarily exposed to unqualified promotion")
		}
	}
	h.response[19087] = "pass"
	h.age()
	h.round()
	if h.codexNow != "backup" {
		t.Fatal("one pass cleared quarantine")
	}
	h.age()
	h.round()
	if h.codexNow != "cf" {
		t.Fatal("two recovery passes did not restore verified parent")
	}
	h.light(false)
	h.round()
	if h.codexNow != parent {
		t.Fatal("bypassed upstream policy when unavailable")
	}
}
func TestSharedInconclusiveAndRefreshedBackoff(t *testing.T) {
	h := newController(t)
	h.response[19087] = "inconclusive"
	h.response[19088] = "inconclusive"
	h.round()
	if h.codexNow != parent || len(h.writes) != 0 {
		t.Fatal("global incident changed route")
	}
	n := fmt.Sprint(h.seen)
	h.round()
	if fmt.Sprint(h.seen) != n {
		t.Fatal("refresh ignored rate limit")
	}
	h.age()
	h.round()
	for _, v := range h.read().Lanes {
		if v.Quarantined {
			t.Fatal("ambiguous response quarantined a route")
		}
	}
}
func TestMissingControlAndInvalidatedTopology(t *testing.T) {
	h := newController(t)
	h.parentNow = "cf"
	h.light(true)
	h.response[19087] = "stall"
	h.response[19088] = "inconclusive"
	h.round()
	if len(h.writes) > 0 {
		t.Fatal("selected without a working control")
	}
	h.codexNow = "backup"
	if err := os.WriteFile(h.p.runtime, []byte("changed-generation"), 0600); err != nil {
		t.Fatal(err)
	}
	h.round()
	if h.codexNow != parent {
		t.Fatal("retained override after losing verified snapshot")
	}
}
func TestPreferFasterQualifiedStandbyAcrossRegions(t *testing.T) {
	now := time.Now()
	s := observation{Checked: now.Unix(), Result: "pass"}
	p := map[string]int{"current": 19081, "us": 19082, "de": 19083}
	l := lightState{true, true, "current", map[string]lightLane{"current": {"US", 30, 2}, "us": {"US", 200, 2}, "de": {"DE", 80, 2}}, nil}
	h := history{Lanes: map[string]laneState{"current": {observation: observation{Checked: now.Unix(), Result: "stall"}, Quarantined: true}, "us": {observation: s}, "de": {observation: s}}}
	if decision("current", parent, l, p, h, now) != "de" {
		t.Fatal("slower US standby selected before qualified DE")
	}
	delete(l.Lanes, "de")
	if decision("current", parent, l, p, h, now) != "us" {
		t.Fatal("remaining healthy standby was unavailable")
	}
}
func TestRefreshIsSingleFlight(t *testing.T) {
	h := newController(t)
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	var once sync.Once
	go func() {
		done <- run(h.p, h.c, true, func(n int) observation { once.Do(func() { close(started) }); <-release; return h.obs(n) })
	}()
	<-started
	if err := run(h.p, h.c, true, func(int) observation { t.Error("duplicate network probe"); return observation{} }); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
func TestCurlCommandHasPinnedSyntheticRequest(t *testing.T) {
	dir := t.TempDir()
	output := filepath.Join(dir, "capture")
	t.Setenv("CAPTURE", output)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	fake := "#!/bin/sh\nprintf '%s\\n' \"$@\" >\"$CAPTURE\"\nwc -c >\"$CAPTURE.count\"\nprintf '401 650000'\n"
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(fake), 0700); err != nil {
		t.Fatal(err)
	}
	if o := probe(19087); o.Result != "pass" {
		t.Fatal(o)
	}
	args, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	b := string(args)
	if !strings.HasPrefix(b, "-q\n") || !strings.Contains(b, "http://127.0.0.1:19087\n") || !strings.HasSuffix(b, targetURL+"\n") || strings.Contains(b, "Authorization") || strings.Contains(b, "--location") {
		t.Fatalf("unexpected curl args: %s", b)
	}
	n, err := os.ReadFile(output + ".count")
	if err != nil || strings.TrimSpace(string(n)) != "650000" {
		t.Fatal("payload byte count", string(n), err)
	}
}

func TestRefreshHoldsQualifiedLeafDuringProviderCapacity(t *testing.T) {
	h := newController(t)
	h.round()
	initial := len(h.writes)
	h.parentNow = "cf"
	data, err := json.Marshal(lightState{Chosen: "cf", PreserveLeaf: map[string]bool{"backup": true}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.p.light, data, 0600); err != nil {
		t.Fatal(err)
	}
	h.round()
	if h.codexNow != "backup" || len(h.writes) != initial {
		t.Fatal("qualified leaf lost during capacity")
	}
}
