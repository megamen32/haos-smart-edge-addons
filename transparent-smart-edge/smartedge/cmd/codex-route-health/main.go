package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	parent     = "openai-us-route"
	selector   = "openai-codex-route"
	targetURL  = "https://chatgpt.com/backend-api/codex/responses"
	probeBytes = 650000
	interval   = 5 * time.Minute
	maxAge     = 3 * interval
)

var validTag = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)

type lightLane struct {
	Country string `json:"country"`
	EWMA    int    `json:"ewma_ms"`
	OK      int    `json:"ok_streak"`
}
type lightState struct {
	Available    bool                 `json:"available"`
	Verified     bool                 `json:"selection_verified"`
	Chosen       string               `json:"chosen"`
	Lanes        map[string]lightLane `json:"lanes"`
	PreserveLeaf map[string]bool      `json:"preserve_leaf,omitempty"`
}
type observation struct {
	CheckedAtMS int64 `json:"checked_at_ms"`
	Bytes       int   `json:"bytes"`
	HTTP        int   `json:"http"`
	ExitCode    int   `json:"exit_code"`
}
type candidate struct {
	ID   string `json:"id"`
	Port int    `json:"port"`
}
type plannedProbe struct {
	ID       string `json:"id"`
	Port     int    `json:"port"`
	SampleID string `json:"sample_id"`
	Kind     string `json:"kind"`
}
type sample struct {
	ID       string `json:"id"`
	SampleID string `json:"sample_id"`
	observation
}
type planRequest struct {
	Family        string          `json:"family"`
	SchemaVersion int             `json:"schema_version"`
	Operation     string          `json:"operation"`
	NowMS         int64           `json:"now_ms"`
	RoundID       string          `json:"round_id"`
	Generation    string          `json:"generation"`
	SnapshotValid bool            `json:"snapshot_valid"`
	Current       string          `json:"current"`
	ParentCurrent *string         `json:"parent_current"`
	Candidates    []candidate     `json:"candidates"`
	Light         *lightState     `json:"light"`
	Refresh       bool            `json:"refresh"`
	State         json.RawMessage `json:"state"`
	Samples       []sample        `json:"samples"`
}
type planResponse struct {
	Family        string          `json:"family"`
	SchemaVersion int             `json:"schema_version"`
	Action        string          `json:"action"`
	Selected      string          `json:"selected"`
	Reason        string          `json:"reason"`
	Probes        []plannedProbe  `json:"probes"`
	State         json.RawMessage `json:"state"`
}
type paths struct{ candidates, light, state, runtime string }
type clash struct {
	base   string
	client *http.Client
}
type group struct {
	Now string
	All []string
}

func (c clash) group(name string) (group, error) {
	var out group
	rsp, err := c.client.Get(c.base + "/proxies/" + name)
	if err != nil {
		return out, err
	}
	defer rsp.Body.Close()
	if rsp.StatusCode != 200 {
		return out, fmt.Errorf("selector %s HTTP %d", name, rsp.StatusCode)
	}
	err = json.NewDecoder(io.LimitReader(rsp.Body, 65536)).Decode(&out)
	return out, err
}
func (c clash) selectLeaf(tag string) error {
	b, err := json.Marshal(map[string]string{"name": tag})
	if err != nil {
		return err
	}
	req, err := http.NewRequest("PUT", c.base+"/proxies/"+selector, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	rsp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	rsp.Body.Close()
	if rsp.StatusCode/100 != 2 {
		return fmt.Errorf("switch HTTP %d", rsp.StatusCode)
	}
	g, err := c.group(selector)
	if err != nil {
		return err
	}
	if g.Now != tag {
		return errors.New("selector readback mismatch")
	}
	return nil
}
func readFresh(path string, now time.Time) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > 65536 || now.Sub(fi.ModTime()) > maxAge || now.Before(fi.ModTime().Add(-time.Second)) {
		return nil, errors.New("stale or invalid health snapshot")
	}
	return io.ReadAll(io.LimitReader(f, 65537))
}
func generation(runtime string) (string, error) {
	fi, err := os.Lstat(runtime)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", errors.New("runtime generation is not a regular file")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("missing generation")
	}
	return fmt.Sprintf("%d:%d:%d", fi.ModTime().Unix(), st.Ino, fi.Size()), nil
}
func readCandidates(p paths, now time.Time) ([]byte, error) {
	data, err := readFresh(p.candidates, now)
	if err != nil {
		return nil, err
	}
	gen, _, ok := bytes.Cut(data, []byte("\n"))
	actual, err := generation(p.runtime)
	if !ok || err != nil || string(gen) != actual {
		return nil, errors.New("stale topology generation")
	}
	return data, nil
}
func portsFrom(data []byte, g group) (map[string]int, error) {
	ports := map[string]int{}
	used := map[int]bool{}
	for _, spec := range strings.Fields(string(data)) {
		name, raw, ok := strings.Cut(spec, ":")
		n, err := strconv.Atoi(raw)
		if !ok || !validTag.MatchString(name) || name == parent || name == selector || name == "openai-us-blocked" || err != nil || n <= 18100 || n > 65535 || ports[name] != 0 || used[n] {
			return nil, errors.New("invalid pinned probe")
		}
		ports[name] = n
		used[n] = true
	}
	if len(ports) == 0 || len(ports) > 32 || len(g.All) != len(ports)+1 {
		return nil, errors.New("unexpected Codex selector topology")
	}
	members := map[string]bool{}
	for _, tag := range g.All {
		if members[tag] || (tag != parent && ports[tag] == 0) {
			return nil, errors.New("unexpected selector member")
		}
		members[tag] = true
	}
	if !members[parent] || !members[g.Now] {
		return nil, errors.New("parent delegation missing")
	}
	return ports, nil
}
func payloadForProbe() ([]byte, error) {
	// High-entropy printable content also exercises transports that compress their tunnel.
	const prefix = `{"input":"`
	const suffix = `"}`
	n := probeBytes - len(prefix) - len(suffix)
	raw := make([]byte, (n+3)/4*3)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	body := make([]byte, 0, probeBytes+3)
	body = append(body, prefix...)
	body = base64.RawStdEncoding.AppendEncode(body, raw)
	body = append(body[:len(prefix)+n], suffix...)
	return body, nil
}
func probe(port int) observation {
	// Fixed synthetic JSON. No API key, cookies, user content, redirects, retries or curlrc.
	payload, err := payloadForProbe()
	if err != nil {
		return observation{CheckedAtMS: time.Now().UnixMilli(), ExitCode: -1}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "curl", "-q", "-s", "--noproxy", "", "--proxy", "http://127.0.0.1:"+strconv.Itoa(port), "--proto", "=https", "--connect-timeout", "6", "--max-time", "20", "--max-filesize", "16384", "-H", "Content-Type: application/json", "-H", "Expect:", "--data-binary", "@-", "--output", "/dev/null", "--write-out", "%{http_code} %{size_upload}", targetURL)
	cmd.Stdin = bytes.NewReader(payload)
	out, err := cmd.Output()
	exit := 0
	if err != nil {
		exit = -1
		var e *exec.ExitError
		if errors.As(err, &e) {
			exit = e.ExitCode()
		}
	}
	obs := observation{CheckedAtMS: time.Now().UnixMilli(), ExitCode: exit}
	if n, _ := fmt.Sscan(string(out), &obs.HTTP, &obs.Bytes); n != 2 || obs.HTTP < 0 || obs.HTTP > 599 || obs.Bytes < 0 || obs.Bytes > probeBytes {
		obs.HTTP, obs.Bytes, obs.ExitCode = 0, 0, -1
	}
	return obs
}

const plannerLimit = 256 * 1024

type boundedOutput struct {
	bytes.Buffer
	limit int
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.Len() {
		return 0, errors.New("planner output exceeds limit")
	}
	return b.Buffer.Write(p)
}

// The subprocess is the shared Rust decision engine. Go owns only observations,
// durable reservations, allowed local effects and readback.
func requestPlan(request planRequest) (planResponse, error) {
	var out planResponse
	payload, err := json.Marshal(request)
	if err != nil {
		return out, err
	}
	if len(payload) > plannerLimit {
		return out, errors.New("planner input exceeds limit")
	}
	binary := os.Getenv("BEZ_PLAN_BIN")
	if binary == "" {
		binary = "/usr/bin/bez-plan"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "infrastructure-plan", "--json")
	cmd.WaitDelay = time.Second
	cmd.Stdin = bytes.NewReader(payload)
	stdout, stderr := boundedOutput{limit: plannerLimit}, boundedOutput{limit: 4096}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err = cmd.Run(); err != nil {
		return out, fmt.Errorf("shared planner failed: %w", err)
	}
	decoder := json.NewDecoder(&stdout)
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&out); err != nil {
		return out, fmt.Errorf("invalid planner result: %w", err)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return out, errors.New("planner returned trailing data")
	}
	if out.Family != "codex_route" || out.SchemaVersion != 1 || !json.Valid(out.State) || len(out.State) == 0 || out.State[0] != '{' {
		return out, errors.New("unexpected planner result contract")
	}
	switch out.Action {
	case "hold", "probe", "select", "delegate":
	default:
		return out, errors.New("unsupported planner action")
	}
	if out.Action == "hold" || out.Action == "probe" {
		if out.Selected != request.Current {
			return out, errors.New("non-effect plan changed target")
		}
	}
	if out.Action == "delegate" && out.Selected != parent {
		return out, errors.New("invalid parent delegation")
	}
	allowed := map[string]int{}
	for _, c := range request.Candidates {
		allowed[c.ID] = c.Port
	}
	if out.Action == "select" && allowed[out.Selected] == 0 {
		return out, errors.New("planner target is not in verified topology")
	}
	if out.Action != "probe" && len(out.Probes) != 0 {
		return out, errors.New("unexpected probes on terminal plan")
	}
	if out.Action == "probe" {
		expectedKind, maximum := "initial", 2
		if request.Operation == "observe" {
			expectedKind, maximum = "confirm", 1
		}
		if len(out.Probes) == 0 || len(out.Probes) > maximum {
			return out, errors.New("invalid bounded probe plan")
		}
		seen := map[string]bool{}
		for _, p := range out.Probes {
			if allowed[p.ID] != p.Port || p.Port <= 18100 || p.Kind != expectedKind || p.SampleID == "" || len(p.SampleID) > 256 || seen[p.SampleID] {
				return out, errors.New("planner probe is outside verified topology")
			}
			seen[p.SampleID] = true
		}
	}
	return out, nil
}

func regularStateDestination(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("state destination is not a regular file")
	}
	return nil
}
func save(path string, state json.RawMessage) error {
	if err := regularStateDestination(path); err != nil {
		return err
	}
	if len(state) > plannerLimit || !json.Valid(state) {
		return errors.New("invalid shared planner state")
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".codex-upload-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(state); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = regularStateDestination(path); err != nil {
		return err
	}
	directory, err := os.OpenFile(filepath.Dir(path), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer directory.Close()
	if err = os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return directory.Sync()
}
func loadState(path string) (json.RawMessage, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > plannerLimit {
		return nil, errors.New("invalid saved planner state file")
	}
	data, err := io.ReadAll(io.LimitReader(file, plannerLimit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > plannerLimit || !json.Valid(data) {
		return nil, errors.New("invalid saved planner state JSON")
	}
	return data, nil
}

// Snapshot validation belongs to the I/O boundary. Invalid evidence is passed
// to the core; it never triggers a locally invented fallback decision.
func capture(p paths, c clash, g group, now time.Time) (planRequest, string) {
	r := planRequest{Family: "codex_route", SchemaVersion: 1, Current: g.Now, NowMS: now.UnixMilli(), Candidates: []candidate{}, Samples: []sample{}}
	raw, err := readCandidates(p, now)
	if err != nil {
		return r, "invalid"
	}
	gen, entries, _ := bytes.Cut(raw, []byte("\n"))
	r.Generation = string(gen)
	ports, err := portsFrom(entries, g)
	if err != nil {
		return r, "invalid"
	}
	for id, port := range ports {
		r.Candidates = append(r.Candidates, candidate{id, port})
	}
	r.SnapshotValid = true
	pg, err := c.group(parent)
	if err != nil {
		return r, string(raw) + "|parent-unavailable"
	}
	r.ParentCurrent = &pg.Now
	light, err := readFresh(p.light, now)
	fingerprint := string(raw) + "|" + pg.Now + "|" + string(light)
	if err != nil {
		return r, fingerprint
	}
	var parsed lightState
	if json.Unmarshal(light, &parsed) == nil {
		if parsed.Lanes == nil {
			parsed.Lanes = map[string]lightLane{}
		}
		r.Light = &parsed
	}
	return r, fingerprint
}
func validGroup(g group) bool {
	if !validTag.MatchString(g.Now) || len(g.All) == 0 || len(g.All) > 33 {
		return false
	}
	members := map[string]bool{}
	for _, id := range g.All {
		if !validTag.MatchString(id) || members[id] {
			return false
		}
		members[id] = true
	}
	return members[parent] && members[g.Now]
}
func recordReadback(state json.RawMessage, actual string, now time.Time) (json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(state, &fields); err != nil {
		return nil, err
	}
	fields["selected"], _ = json.Marshal(actual)
	fields["changed_at"], _ = json.Marshal(now.Unix())
	return json.Marshal(fields)
}
func run(p paths, c clash, refresh bool, measure func(int) observation) error {
	lock, err := os.OpenFile(p.state+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil
		}
		return err
	}
	state, err := loadState(p.state)
	if err != nil {
		return err
	}
	start, err := c.group(selector)
	if err != nil {
		return err
	}
	if !validGroup(start) {
		return errors.New("invalid observed Codex selector")
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	roundID := fmt.Sprintf("%d-%x", time.Now().UnixMilli(), nonce)
	operation := "schedule"
	samples := []sample{}
	initialProbes, confirmations := 0, 0
	for phase := 0; phase < 3; phase++ {
		actual, err := c.group(selector)
		if err != nil {
			return err
		}
		if !validGroup(actual) || actual.Now != start.Now {
			return nil
		}
		request, fingerprint := capture(p, c, actual, time.Now())
		request.Operation, request.RoundID, request.Refresh = operation, roundID, refresh
		request.State, request.Samples = state, samples
		decision, err := requestPlan(request)
		if err != nil {
			return err
		}
		// Persist reservations and observations before any network probe or effect.
		if err = save(p.state, decision.State); err != nil {
			return err
		}
		state = decision.State
		if decision.Action == "probe" {
			for _, p := range decision.Probes {
				if p.Kind == "initial" {
					initialProbes++
				} else {
					confirmations++
				}
			}
			if initialProbes > 2 || confirmations > 1 {
				return errors.New("planner exceeded per-round probe budget")
			}
			results := make(chan sample, len(decision.Probes))
			for _, p := range decision.Probes {
				go func(p plannedProbe) { results <- sample{p.ID, p.SampleID, measure(p.Port)} }(p)
			}
			samples = make([]sample, 0, len(decision.Probes))
			for range decision.Probes {
				samples = append(samples, <-results)
			}
			operation = "observe"
			continue
		}
		if decision.Action == "hold" || decision.Selected == actual.Now {
			return nil
		}
		verify, err := c.group(selector)
		if err != nil {
			return err
		}
		if !validGroup(verify) || verify.Now != actual.Now {
			return nil
		}
		_, latestFingerprint := capture(p, c, verify, time.Now())
		if latestFingerprint != fingerprint {
			return nil
		}
		if err := c.selectLeaf(decision.Selected); err != nil {
			return err
		}
		state, err = recordReadback(state, decision.Selected, time.Now())
		if err != nil {
			return err
		}
		if err = save(p.state, state); err != nil {
			return err
		}
		fmt.Printf("codex upload health: %s -> %s (%s)\n", actual.Now, decision.Selected, decision.Reason)
		return nil
	}
	return errors.New("planner did not finish within bounded round")
}
func main() {
	refresh := flag.Bool("refresh", false, "recheck the selected OpenAI route and a standby, rate limited")
	flag.Parse()
	p := paths{"/run/openai-codex-probes", "/data/openai-route-health-state.json", "/data/codex-upload-health.json", "/data/singbox-runtime.json"}
	base := os.Getenv("ROUTE_HEALTH_CLASH_API")
	if base == "" {
		base = "http://127.0.0.1:9095"
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		fmt.Fprintln(os.Stderr, "invalid local Clash endpoint")
		os.Exit(2)
	}
	c := clash{base, &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	if err := run(p, c, *refresh, probe); err != nil {
		fmt.Fprintln(os.Stderr, "codex upload health:", err)
		os.Exit(1)
	}
}
