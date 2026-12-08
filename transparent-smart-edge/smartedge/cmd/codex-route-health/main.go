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
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	parent      = "openai-us-route"
	selector    = "openai-codex-route"
	targetURL   = "https://chatgpt.com/backend-api/codex/responses"
	probeBytes  = 650000
	interval    = 5 * time.Minute
	minInterval = 30 * time.Second
	maxAge      = 3 * interval
)

var validTag = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)

type lightLane struct {
	Country string
	EWMA    int `json:"ewma_ms"`
	OK      int `json:"ok_streak"`
}
type lightState struct {
	Available    bool
	Verified     bool `json:"selection_verified"`
	Chosen       string
	Lanes        map[string]lightLane
	PreserveLeaf map[string]bool `json:"preserve_leaf,omitempty"`
}
type observation struct {
	Checked int64  `json:"checked"`
	Result  string `json:"result"`
	Bytes   int    `json:"bytes"`
	HTTP    int    `json:"http"`
}
type laneState struct {
	observation
	Port        int   `json:"port"`
	Failures    int   `json:"failures"`
	Successes   int   `json:"successes"`
	Quarantined bool  `json:"quarantined"`
	LastPass    int64 `json:"last_pass,omitempty"`
}
type history struct {
	Lanes      map[string]laneState `json:"lanes"`
	Parent     string               `json:"parent"`
	Selected   string               `json:"selected"`
	Generation string               `json:"generation"`
	ChangedAt  int64                `json:"changed_at"`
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
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() > 65536 || now.Sub(fi.ModTime()) > maxAge || now.Before(fi.ModTime().Add(-time.Second)) {
		return nil, errors.New("stale or invalid health snapshot")
	}
	return io.ReadAll(io.LimitReader(f, 65537))
}
func generation(runtime string) (string, error) {
	fi, err := os.Stat(runtime)
	if err != nil {
		return "", err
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
func readLight(data []byte, actual string) (lightState, bool) {
	var l lightState
	err := json.Unmarshal(data, &l)
	return l, err == nil && l.Available && l.Verified && l.Chosen == actual && l.Lanes[actual].OK > 0
}
func classify(code, sent, exit int) string {
	if code == 401 && sent == probeBytes && exit == 0 {
		return "pass"
	}
	if (code == 0 || code == 100) && (exit == 28 || exit == 55 || exit == 56) && sent > 0 && sent < probeBytes {
		return "stall"
	}
	return "inconclusive"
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
		return observation{Checked: time.Now().Unix(), Result: "inconclusive"}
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
	obs := observation{Checked: time.Now().Unix(), Result: "inconclusive"}
	if n, _ := fmt.Sscan(string(out), &obs.HTTP, &obs.Bytes); n == 2 {
		obs.Result = classify(obs.HTTP, obs.Bytes, exit)
	}
	return obs
}
func record(prev laneState, obs observation, port int) laneState {
	prev.observation = obs
	prev.Port = port
	switch obs.Result {
	case "pass":
		prev.LastPass = obs.Checked
		prev.Failures = 0
		prev.Successes = min(2, prev.Successes+1)
		if prev.Successes >= 2 {
			prev.Quarantined = false
		}
	case "stall":
		prev.Successes = 0
		prev.Failures = min(2, prev.Failures+1)
		if prev.Failures >= 2 {
			prev.Quarantined = true
		}
	default:
		prev.Successes = 0
		prev.Failures = 0
	}
	return prev
}
func fresh(l laneState, now time.Time) bool {
	age := now.Sub(time.Unix(l.Checked, 0))
	return age >= 0 && age <= maxAge
}
func passing(l laneState, now time.Time) bool {
	return l.Result == "pass" && !l.Quarantined && fresh(l, now)
}
func ranked(l lightState, ports map[string]int, h history, now time.Time) []string {
	var out []string
	for t := range ports {
		if l.Lanes[t].OK > 0 {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		// Prefer another proven exit over repeatedly retrying one that just stalled.
		bad := func(t string) bool {
			s := h.Lanes[t]
			return fresh(s, now) && (s.Result == "stall" || s.Result == "inconclusive" || s.Quarantined)
		}
		if bad(a) != bad(b) {
			return !bad(a)
		}
		x, y := l.Lanes[a], l.Lanes[b]
		if x.EWMA != y.EWMA {
			return x.EWMA < y.EWMA
		}
		return a < b
	})
	return out
}
func pair(primary, actual string, eligible []string, h history, now time.Time) []string {
	if actual != parent && actual != primary && hold(h.Lanes[actual], now) {
		for _, t := range eligible {
			if t == actual {
				return []string{primary, t}
			}
		}
	}
	for _, t := range eligible {
		if t != primary {
			return []string{primary, t}
		}
	}
	return []string{primary}
}
func hold(l laneState, now time.Time) bool {
	age := now.Sub(time.Unix(l.LastPass, 0))
	return !l.Quarantined && l.LastPass > 0 && age >= 0 && age < maxAge
}
func decision(primary, actual string, l lightState, ports map[string]int, h history, now time.Time) string {
	p := h.Lanes[primary]
	if passing(p, now) {
		return primary
	}
	if !p.Quarantined || !fresh(p, now) {
		// Once qualified, hold a working Codex exit while a newly selected parent is tested.
		if actual != parent && ports[actual] != 0 && l.Lanes[actual].OK > 0 && hold(h.Lanes[actual], now) {
			return actual
		}
		return parent
	}
	for _, tag := range ranked(l, ports, h, now) {
		if tag != primary && passing(h.Lanes[tag], now) {
			return tag
		}
	}
	// Provider-wide errors supply no comparative evidence to change a working override.
	if actual != parent && ports[actual] != 0 && l.Lanes[actual].OK > 0 {
		a := h.Lanes[actual]
		if hold(a, now) {
			return actual
		}
	}
	return parent
}
func save(path string, h history) error {
	b, err := json.Marshal(h)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".codex-upload-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
func run(p paths, c clash, refresh bool, measure func(int) observation) error {
	lock, err := os.OpenFile(p.state+".lock", os.O_CREATE|os.O_RDWR, 0600)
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
	now := time.Now()
	g, err := c.group(selector)
	if err != nil {
		return err
	}
	var h history
	if data, err := os.ReadFile(p.state); err == nil && len(data) <= 65536 {
		_ = json.Unmarshal(data, &h)
	}
	if h.Lanes == nil {
		h.Lanes = map[string]laneState{}
	}

	delegate := func() error {
		if g.Now != parent {
			if err := c.selectLeaf(parent); err != nil {
				return err
			}
		}
		if h.Selected != parent {
			h.Selected = parent
			h.ChangedAt = time.Now().Unix()
			return save(p.state, h)
		}
		return nil
	}
	candidateData, err := readCandidates(p, now)
	if err != nil {
		return delegate()
	}
	gen, entries, _ := bytes.Cut(candidateData, []byte("\n"))
	sameGeneration := h.Generation == string(gen)
	if !sameGeneration {
		h.Lanes = map[string]laneState{}
		h.Generation = string(gen)
	}
	ports, err := portsFrom(entries, g)
	if err != nil {
		return delegate()
	}
	pg, err := c.group(parent)
	if err != nil {
		return delegate()
	}
	lightData, err := readFresh(p.light, now)
	if err != nil {
		return delegate()
	}
	keepQualifiedLeaf := func(light lightState, parentTag string) bool {
		return sameGeneration && light.Chosen == parentTag && ports[parentTag] > 0 &&
			ports[g.Now] > 0 && light.PreserveLeaf[g.Now] && h.Lanes[g.Now].Port == ports[g.Now]
	}
	light, ok := readLight(lightData, pg.Now)
	if !ok && keepQualifiedLeaf(light, pg.Now) {
		return nil
	}
	if !ok || ports[pg.Now] == 0 {
		return delegate()
	}
	for tag, ls := range h.Lanes {
		if ports[tag] == 0 || ports[tag] != ls.Port {
			delete(h.Lanes, tag)
		}
	}
	eligible := ranked(light, ports, h, now)
	targets := pair(pg.Now, g.Now, eligible, h, now)
	type sample struct {
		tag string
		obs observation
	}
	results := make(chan sample, 2)
	n := 0
	for _, t := range targets {
		s := h.Lanes[t]
		age := now.Sub(time.Unix(s.Checked, 0))
		due := interval
		if refresh || h.Parent != pg.Now || (s.Failures == 1 && !s.Quarantined) || (s.Successes == 1 && s.Quarantined) {
			due = minInterval
		}
		if s.Checked != 0 && age >= 0 && age < due {
			continue
		}
		n++
		go func(tag string, port int) { results <- sample{tag, measure(port)} }(t, ports[t])
	}
	for i := 0; i < n; i++ {
		v := <-results
		h.Lanes[v.tag] = record(h.Lanes[v.tag], v.obs, ports[v.tag])
	}
	// A same-round known-good control permits an immediate, bounded second timeout check.
	first := h.Lanes[pg.Now]
	if first.Failures == 1 && !first.Quarantined && first.Checked >= now.Unix() && len(targets) == 2 && passing(h.Lanes[targets[1]], time.Now()) && time.Since(time.Unix(h.Lanes[targets[1]].Checked, 0)) < minInterval {
		h.Lanes[pg.Now] = record(first, measure(ports[pg.Now]), ports[pg.Now])
	}
	now = time.Now()
	// Someone may have changed the selector or its private test inbounds during the probes.
	g2, err := c.group(selector)
	if err != nil {
		return err
	}
	if g2.Now != g.Now {
		return nil
	}
	updated, err := readCandidates(p, now)
	if err != nil || !bytes.Equal(updated, candidateData) {
		return delegate()
	}
	if _, err = portsFrom(entries, g2); err != nil {
		return delegate()
	}
	pg2, err := c.group(parent)
	if err != nil {
		return delegate()
	}
	lightData, err = readFresh(p.light, now)
	if err != nil {
		return delegate()
	}
	light, ok = readLight(lightData, pg2.Now)
	if !ok && keepQualifiedLeaf(light, pg2.Now) {
		return nil
	}
	if !ok || ports[pg2.Now] == 0 {
		return delegate()
	}
	want := decision(pg2.Now, g.Now, light, ports, h, now)
	h.Parent = pg.Now
	// Persist transport observations even if a transient management request fails.
	if h.Selected != g.Now {
		h.ChangedAt = now.Unix()
	}
	h.Selected = g.Now
	if err = save(p.state, h); err != nil {
		return err
	}
	if want != g.Now {
		if err = c.selectLeaf(want); err != nil {
			return err
		}
		fmt.Printf("codex upload health: %s -> %s (parent %s)\n", g.Now, want, pg2.Now)
		h.Selected = want
		h.ChangedAt = now.Unix()
		return save(p.state, h)
	}
	return nil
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
