package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestSyntheticProbePayload(t *testing.T) {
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

// These wire structs are test observations only; all decisions come from Rust.
type laneState struct {
	Checked       int64  `json:"checked"`
	Result        string `json:"result"`
	Bytes         int    `json:"bytes"`
	HTTP          int    `json:"http"`
	Port          int    `json:"port"`
	Failures      int    `json:"failures"`
	Successes     int    `json:"successes"`
	Quarantined   bool   `json:"quarantined"`
	LastPass      int64  `json:"last_pass"`
	CheckedAtMS   int64  `json:"checked_at_ms,omitempty"`
	LastPassMS    int64  `json:"last_pass_ms,omitempty"`
	LastAttemptMS int64  `json:"last_attempt_ms,omitempty"`
	LastSampleID  string `json:"last_sample_id,omitempty"`
}
type history struct {
	Lanes       map[string]laneState `json:"lanes"`
	Parent      string               `json:"parent"`
	Selected    string               `json:"selected"`
	Generation  string               `json:"generation"`
	ChangedAt   int64                `json:"changed_at"`
	LastRoundID string               `json:"last_round_id,omitempty"`
	Pending     json.RawMessage      `json:"pending"`
}

var realPlannerOnce sync.Once
var realPlannerPath string
var realPlannerError error

func useRealPlanner(t *testing.T) {
	t.Helper()
	realPlannerOnce.Do(func() {
		realPlannerPath = os.Getenv("BEZ_PLAN_TEST_BIN")
		if realPlannerPath != "" {
			return
		}
		root, err := os.Getwd()
		if err != nil {
			realPlannerError = err
			return
		}
		for {
			manifest := filepath.Join(root, "rust", "bez-autoheal", "Cargo.toml")
			if _, err := os.Stat(manifest); err == nil {
				command := exec.Command("cargo", "+1.82.0", "build", "--locked", "--manifest-path", manifest, "-p", "bez-plan", "--message-format=json", "--jobs=1")
				var stderr bytes.Buffer
				command.Stderr = &stderr
				data, err := command.Output()
				if err != nil {
					realPlannerError = fmt.Errorf("real Rust planner build: %w: %s", err, stderr.String())
					return
				}
				for _, line := range bytes.Split(data, []byte("\n")) {
					var message struct {
						Reason     string
						Executable string
						Target     struct{ Name string }
					}
					if json.Unmarshal(line, &message) == nil && message.Reason == "compiler-artifact" && message.Target.Name == "bez-plan" && message.Executable != "" {
						realPlannerPath = message.Executable
					}
				}
				if realPlannerPath == "" {
					realPlannerError = fmt.Errorf("cargo did not return planner executable")
				}
				return
			}
			next := filepath.Dir(root)
			if next == root {
				realPlannerError = fmt.Errorf("cannot locate shared Rust planner source")
				return
			}
			root = next
		}
	})
	if realPlannerError != nil {
		t.Fatal(realPlannerError)
	}
	t.Setenv("BEZ_PLAN_BIN", realPlannerPath)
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
	useRealPlanner(t)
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
	o := observation{CheckedAtMS: time.Now().UnixMilli()}
	switch h.response[port] {
	case "pass":
		o.HTTP, o.Bytes = 401, probeBytes
	case "stall":
		o.HTTP, o.Bytes, o.ExitCode = 0, 212835, 28
	default:
		o.HTTP, o.Bytes = 503, probeBytes
	}
	return o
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
		v.CheckedAtMS -= 40000
		v.LastAttemptMS -= 40000
		if v.LastPass > 0 {
			v.LastPass -= 40
			v.LastPassMS -= 40000
		}
		s.Lanes[k] = v
	}
	data, err := json.Marshal(s)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := save(h.p.state, data); err != nil {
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
	if o := probe(19087); o.HTTP != 401 || o.Bytes != probeBytes || o.ExitCode != 0 {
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

func TestPlannerFailureCannotChooseOrProbe(t *testing.T) {
	h := newController(t)
	h.codexNow = "backup"
	t.Setenv("BEZ_PLAN_BIN", filepath.Join(t.TempDir(), "missing-planner"))
	if err := run(h.p, h.c, true, h.obs); err == nil {
		t.Fatal("missing engine reported success")
	}
	if h.codexNow != "backup" || len(h.writes) != 0 || len(h.seen) != 0 {
		t.Fatal("engine failure caused an effect")
	}
}
func TestProbesRequireDurableRustReservation(t *testing.T) {
	h := newController(t)
	if err := run(h.p, h.c, true, func(port int) observation {
		state := h.read()
		if len(state.Pending) == 0 || string(state.Pending) == "null" {
			t.Error("probe started before durable reservation")
		}
		return h.obs(port)
	}); err != nil {
		t.Fatal(err)
	}
}
func TestSelectorChangeDuringProbeIsNotOverwritten(t *testing.T) {
	h := newController(t)
	var once sync.Once
	if err := run(h.p, h.c, true, func(port int) observation {
		once.Do(func() { h.mu.Lock(); h.codexNow = "cf"; h.mu.Unlock() })
		return h.obs(port)
	}); err != nil {
		t.Fatal(err)
	}
	if h.codexNow != "cf" || len(h.writes) != 0 {
		t.Fatal("concurrent selector change overwritten")
	}
}

func TestOpaqueStateAndSnapshotsRefuseSpecialFiles(t *testing.T) {
	dir := t.TempDir()
	external := filepath.Join(dir, "external")
	if err := os.WriteFile(external, []byte(`{"preserve":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "linked-state")
	if err := os.Symlink(external, link); err != nil {
		t.Fatal(err)
	}
	if _, err := loadState(link); err == nil {
		t.Fatal("followed state symlink")
	}
	if err := save(link, json.RawMessage(`{"new":true}`)); err == nil {
		t.Fatal("replaced foreign state link")
	}
	data, _ := os.ReadFile(external)
	if string(data) != `{"preserve":true}` {
		t.Fatal("foreign state target changed")
	}
	fifo := filepath.Join(dir, "snapshot-pipe")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readFresh(fifo, time.Now()); err == nil {
		t.Fatal("accepted nonregular snapshot")
	}
	if _, err := loadState(fifo); err == nil {
		t.Fatal("accepted nonregular state")
	}
	if err := save(fifo, json.RawMessage(`{}`)); err == nil {
		t.Fatal("replaced nonregular state")
	}
}
