package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func policyFixture(t *testing.T, path, revision string, rules []routingRule, syncURL string) {
	t.Helper()
	data, err := json.Marshal(map[string]any{"policyRevision": revision, "rules": rules, "defaultRoute": "direct", "localDefaultRoute": "direct", "directDns": upstreamCfg{Host: "9.9.9.11", Port: 53, TimeoutMS: 3000}, "edgeAuth": map[string]any{"token": "test-only-status-token"}, "sync": syncCfg{URL: syncURL, Interval: 60000, TimeoutMS: 1000}, "clients": map[string]any{"local": map[string]any{"enabled": true}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}
func testPolicy(revision, name, through string) *policySync {
	return &policySync{Revision: revision, Rules: []routingRule{{ID: "test", Text: name, Match: "exact", Through: []string{through}, Conditions: []string{"externalDns", "internalDns"}}}, DefaultRoute: "direct", LocalDefaultRoute: "direct"}
}

func TestDurablePolicyRestoresAcceptedRevisionAndClientsWithPanelOffline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime-config.json")
	baseRev := strings.Repeat("a", 64)
	syncedRev := strings.Repeat("b", 64)
	policyFixture(t, path, baseRev, testPolicy(baseRev, "before.example", "direct").Rules, "")
	_, rt, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	payload := syncPayload{OK: true, Policy: testPolicy(syncedRev, "after.example", "vpn2"), Clients: []clientSyncEntry{{ID: "remote", Enabled: true, AccountID: "account-test"}}}
	if err = rt.applyRuntime(payload); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path + ".policy.json")
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("durability mode: %v %v", info, err)
	}
	_, restarted, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if restarted.routeFor("after.example", "local") != "proxy" || restarted.appliedPolicyRevision != syncedRev {
		t.Fatal("last accepted policy lost on restart")
	}
	if _, ok := restarted.lookupClient("remote"); !ok {
		t.Fatal("synced client lost offline")
	}
	if _, ok := restarted.lookupClient("local"); !ok {
		t.Fatal("local seed client lost")
	}
	// An intentional new startup policy overrides a snapshot from the old base.
	newRev := strings.Repeat("c", 64)
	policyFixture(t, path, newRev, testPolicy(newRev, "after.example", "direct").Rules, "")
	_, fresh, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.routeFor("after.example", "local") != "direct" || fresh.appliedPolicyRevision != newRev {
		t.Fatal("stale snapshot overrode new startup policy")
	}
}

func TestFailedDurableWriteKeepsOldAppliedPolicy(t *testing.T) {
	rt := newRuntime()
	rt.appliedPolicyRevision = strings.Repeat("a", 64)
	rt.policyPath = filepath.Join(t.TempDir(), "missing", "policy.json")
	if err := rt.applyRuntime(syncPayload{OK: true, Policy: testPolicy(strings.Repeat("b", 64), "test.example", "vpn2")}); err == nil {
		t.Fatal("persistence failure accepted")
	}
	if len(rt.rules) != 0 || rt.appliedPolicyRevision != strings.Repeat("a", 64) {
		t.Fatal("failed save changed applied state")
	}
}

func TestPolicyStatusRequiresAuthAndShowsAppliedStateWithoutSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	rev := strings.Repeat("a", 64)
	policyFixture(t, path, rev, testPolicy(rev, "private-policy.example", "direct").Rules, "")
	cfg, rt, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	previous := currentConfig
	currentConfig = cfg
	defer func() { currentConfig = previous }()
	handler := &dohServer{rt: rt}
	for _, token := range []string{"", "wrong", "test-only-status-token"} {
		req := httptest.NewRequest("GET", "http://example/status", nil)
		req.Header.Set("x-edge-auth-token", token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if token != "test-only-status-token" {
			if rec.Code != 403 {
				t.Fatalf("unauth status=%d", rec.Code)
			}
			continue
		}
		if rec.Code != 200 {
			t.Fatal(rec.Code)
		}
		body := rec.Body.String()
		if strings.Contains(body, token) || strings.Contains(body, "private-policy.example") {
			t.Fatal("status exposed secret or rule")
		}
		var value map[string]any
		if err = json.Unmarshal(rec.Body.Bytes(), &value); err != nil {
			t.Fatal(err)
		}
		if value["appliedPolicyRevision"] != rev || value["rulesCount"] != float64(1) || value["configurationFingerprint"] == "" {
			t.Fatal("missing applied readback")
		}
		if value["directDns"].(map[string]any)["host"] != "9.9.9.11" {
			t.Fatal("wrong effective upstream")
		}
	}
}

func waitRevision(t *testing.T, rt *runtime, revision string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rt.mu.RLock()
		got := rt.appliedPolicyRevision
		rt.mu.RUnlock()
		if got == revision {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("revision %s not applied", revision)
}

func stopTestSync(rt *runtime) {
	rt.syncMu.Lock()
	if rt.syncCancel != nil {
		rt.syncCancel()
	}
	rt.syncMu.Unlock()
}

func TestPolicyReloadReconfiguresSyncAndRejectsLateOldGeneration(t *testing.T) {
	oldStarted, oldRelease := make(chan struct{}), make(chan struct{})
	oldRev, newRev := strings.Repeat("b", 64), strings.Repeat("c", 64)
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(oldStarted)
		select {
		case <-oldRelease:
		case <-r.Context().Done():
			return
		}
		_ = json.NewEncoder(w).Encode(syncPayload{OK: true, Policy: testPolicy(oldRev, "old.example", "vpn2")})
	}))
	defer old.Close()
	newServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(syncPayload{OK: true, Policy: testPolicy(newRev, "new.example", "vpn2")})
	}))
	defer newServer.Close()
	path := filepath.Join(t.TempDir(), "config.json")
	baseRev := strings.Repeat("a", 64)
	policyFixture(t, path, baseRev, nil, old.URL)
	cfg, rt, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	defer stopTestSync(rt)
	rt.startSync(cfg)
	<-oldStarted
	rt.syncMu.Lock()
	oldGeneration := rt.syncGeneration
	rt.syncMu.Unlock()
	policyFixture(t, path, baseRev, nil, newServer.URL)
	if err = rt.reloadPolicy(path); err != nil {
		close(oldRelease)
		t.Fatal(err)
	}
	waitRevision(t, rt, newRev)
	close(oldRelease)
	if err = rt.applyRuntimeGeneration(syncPayload{OK: true, Policy: testPolicy(oldRev, "old.example", "vpn2")}, oldGeneration); err != context.Canceled {
		t.Fatalf("old generation accepted: %v", err)
	}
	if rt.routeFor("new.example", "local") != "proxy" {
		t.Fatal("new sync target not active")
	}
	// Reload must not claim to change DNS transports without restarting them.
	if rt.status()["directDns"].(upstreamCfg).Host != "9.9.9.11" {
		t.Fatal("runtime upstream readback drift")
	}
}

func TestPolicySyncRevocationSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	rev := strings.Repeat("a", 64)
	policyFixture(t, path, rev, nil, "")
	_, rt, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	policy := testPolicy(strings.Repeat("b", 64), "test.example", "direct")
	if err = rt.applyRuntime(syncPayload{OK: true, Policy: policy, Clients: []clientSyncEntry{{ID: "revoked", Enabled: true, AccountID: "remote"}}}); err != nil {
		t.Fatal(err)
	}
	if err = rt.applyRuntime(syncPayload{OK: true, Policy: policy}); err != nil {
		t.Fatal(err)
	}
	_, next, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := next.lookupClient("revoked"); ok {
		t.Fatal("revoked client resurrected offline")
	}
}

func TestLegacyClientOnlySyncPersistsRevocationAndKeepsRevision(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	rev := strings.Repeat("a", 64)
	policyFixture(t, path, rev, nil, "")
	_, rt, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = rt.applyRuntime(syncPayload{OK: true, Clients: []clientSyncEntry{{ID: "old", Enabled: true, AccountID: "remote"}}}); err != nil {
		t.Fatal(err)
	}
	if err = rt.applyRuntime(syncPayload{OK: true}); err != nil {
		t.Fatal(err)
	}
	_, next, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := next.lookupClient("old"); ok {
		t.Fatal("client-only revocation lost after restart")
	}
	if next.appliedPolicyRevision != rev {
		t.Fatal("unchanged policy revision lost")
	}
}
func TestLegacyUnchangedPolicyKeepsCanonicalRevision(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	rev := strings.Repeat("a", 64)
	policy := testPolicy(rev, "test.example", "direct")
	policyFixture(t, path, rev, policy.Rules, "")
	_, rt, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	policy.Revision = ""
	if err = rt.applyRuntime(syncPayload{OK: true, Policy: policy}); err != nil {
		t.Fatal(err)
	}
	if rt.appliedPolicyRevision != rev {
		t.Fatal("legacy unchanged payload replaced canonical revision")
	}
}

func TestSameConfigReloadFencesOldSyncInMemoryAndOnDisk(t *testing.T) {
	oldRelease, oldStarted := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	baseRev, newRev := strings.Repeat("a", 64), strings.Repeat("b", 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rev := newRev
		if calls.Add(1) == 1 {
			close(oldStarted)
			<-oldRelease
			rev = baseRev
		}
		_ = json.NewEncoder(w).Encode(syncPayload{OK: true, Policy: testPolicy(rev, "test.example", "vpn2")})
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "config.json")
	policyFixture(t, path, baseRev, nil, server.URL)
	cfg, rt, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	defer stopTestSync(rt)
	if err = rt.applyRuntime(syncPayload{OK: true, Policy: testPolicy(newRev, "test.example", "vpn2")}); err != nil {
		t.Fatal(err)
	}
	rt.startSync(cfg)
	<-oldStarted
	if err = rt.reloadPolicy(path); err != nil {
		close(oldRelease)
		t.Fatal(err)
	}
	close(oldRelease)
	waitRevision(t, rt, newRev)
	deadline := time.Now().Add(time.Second)
	for calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if calls.Load() < 2 {
		t.Fatal("same-config reload did not replace sync loop")
	}
	rt.mu.RLock()
	generation := rt.policyReloadGeneration
	rt.mu.RUnlock()
	if generation != 1 {
		t.Fatal("successful HUP was not acknowledged")
	}
	rt.policyMu.Lock()
	raw, err := os.ReadFile(path + ".policy.json")
	rt.policyMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	var saved durablePolicy
	if err = json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Payload.Policy.Revision != newRev {
		t.Fatal("late old sync replaced durable revision")
	}
}

func TestExplicitStateDirectoryKeepsConfigReadOnly(t *testing.T) {
	configDir, stateDir := t.TempDir(), t.TempDir()
	t.Setenv("SMARTDNS_STATE_DIR", stateDir)
	path := filepath.Join(configDir, "config.json")
	rev := strings.Repeat("a", 64)
	policyFixture(t, path, rev, nil, "")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, rt, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = rt.applyRuntime(syncPayload{OK: true, Policy: testPolicy(strings.Repeat("b", 64), "state.example", "vpn2")}); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(stateDir, "policy-v1.json")); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path + ".policy.json"); !os.IsNotExist(err) {
		t.Fatal("state written beside protected config")
	}
	after, err := os.ReadFile(path)
	if err != nil || string(before) != string(after) {
		t.Fatal("configuration was rewritten")
	}
	if got := defaultCachePath(path); got != filepath.Join(stateDir, "cache-v2.json") {
		t.Fatal(got)
	}
	_, restored, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if restored.routeFor("state.example", "local") != "proxy" {
		t.Fatal("state directory not restored")
	}
}
