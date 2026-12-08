package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"
)

type syncPayload struct {
	OK      bool              `json:"ok"`
	Clients []clientSyncEntry `json:"clients"`
	Policy  *policySync       `json:"policy"`
}

type durablePolicy struct {
	Version         int         `json:"version"`
	BaseFingerprint string      `json:"baseFingerprint"`
	ContentHash     string      `json:"contentHash"`
	AppliedAt       time.Time   `json:"appliedAt"`
	Payload         syncPayload `json:"payload"`
}

func contentHash(value any) string {
	data, _ := json.Marshal(value)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func validPolicyRevision(revision string) bool {
	if revision == "" {
		return true
	}
	if len(revision) != 64 || strings.ToLower(revision) != revision {
		return false
	}
	_, err := hex.DecodeString(revision)
	return err == nil
}

func resolvedPolicy(policy *policySync, fallbackDefault, fallbackLocal string) (*policySync, error) {
	if policy == nil {
		return nil, nil
	}
	if !validPolicyRevision(policy.Revision) {
		return nil, errors.New("invalid policy revision")
	}
	next := *policy
	next.Rules = append([]routingRule(nil), policy.Rules...)
	if next.DefaultRoute == "" {
		next.DefaultRoute = fallbackDefault
	}
	if next.LocalDefaultRoute == "" {
		next.LocalDefaultRoute = fallbackLocal
	}
	if next.Revision == "" {
		next.Revision = contentHash(struct {
			Rules          []routingRule
			Default, Local string
		}{next.Rules, next.DefaultRoute, next.LocalDefaultRoute})
	}
	return &next, nil
}

func atomicPolicyWrite(path string, value any) error {
	if path == "" {
		return nil
	}
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".smartdns-policy-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err = file.Chmod(0600); err != nil {
		return err
	}
	if _, err = file.Write(data); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = os.Rename(file.Name(), path); err != nil {
		return err
	}
	if dir, e := os.Open(filepath.Dir(path)); e == nil {
		defer dir.Close()
		return dir.Sync()
	}
	return nil
}

func policyStatePath(configPath string) string {
	if dir := os.Getenv("SMARTDNS_STATE_DIR"); dir != "" {
		return filepath.Join(dir, "policy-v1.json")
	}
	return configPath + ".policy.json"
}
func defaultCachePath(configPath string) string {
	if dir := os.Getenv("SMARTDNS_STATE_DIR"); dir != "" {
		return filepath.Join(dir, "cache-v2.json")
	}
	return configPath + ".cache.json"
}

func (rt *runtime) initializePolicyState(path string, raw []byte, cfg *config) error {
	if !validPolicyRevision(cfg.PolicyRevision) {
		return errors.New("invalid policyRevision")
	}
	rt.startupConfig = cfg
	rt.configFingerprint = fmt.Sprintf("%x", sha256.Sum256(raw))
	rt.policyConfigurationFingerprint = rt.configFingerprint
	rt.policyPath = policyStatePath(path)
	rt.basePolicyFingerprint = contentHash(struct {
		Rules                             []routingRule
		Default, Local, Revision, SyncURL string
		HardSuffixes, HardDomains         []string
	}{cfg.Rules, cfg.DefaultRoute, cfg.LocalDefaultRoute, cfg.PolicyRevision, cfg.Sync.URL, cfg.HardDirect, cfg.HardDirectDom})
	policy, _ := resolvedPolicy(&policySync{Rules: rt.rules, DefaultRoute: rt.defaultRoute, LocalDefaultRoute: rt.localDefaultRoute, Revision: cfg.PolicyRevision}, rt.defaultRoute, rt.localDefaultRoute)
	rt.appliedPolicyRevision = policy.Revision
	rt.appliedAt = time.Now().UTC()
	rt.policyContentHash = contentHash(policy)
	data, err := os.ReadFile(rt.policyPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read durable policy: %w", err)
	}
	var saved durablePolicy
	if err = json.Unmarshal(data, &saved); err != nil {
		return fmt.Errorf("decode durable policy: %w", err)
	}
	if saved.Version != 1 || saved.BaseFingerprint != rt.basePolicyFingerprint {
		return nil
	}
	if !saved.Payload.OK || saved.Payload.Policy == nil || saved.ContentHash != contentHash(saved.Payload) {
		return errors.New("durable policy integrity mismatch")
	}
	if _, err = resolvedPolicy(saved.Payload.Policy, rt.defaultRoute, rt.localDefaultRoute); err != nil {
		return err
	}
	rt.applyRuntimeMemory(saved.Payload, saved.AppliedAt)
	rt.persistedContentHash = saved.ContentHash
	return nil
}

func (rt *runtime) saveAcceptedPolicy(payload syncPayload, at time.Time) error {
	if payload.Policy == nil {
		return nil
	}
	hash := contentHash(payload)
	if hash == rt.persistedContentHash {
		return nil
	}
	saved := durablePolicy{Version: 1, BaseFingerprint: rt.basePolicyFingerprint, ContentHash: hash, AppliedAt: at, Payload: payload}
	if err := atomicPolicyWrite(rt.policyPath, saved); err != nil {
		return err
	}
	rt.persistedContentHash = hash
	return nil
}

// applyRuntime serializes durable write and in-memory apply. The snapshot is
// never replaced with an unvalidated or partially applied control-plane state.
func (rt *runtime) applyRuntime(payload syncPayload) error {
	return rt.applyRuntimeGeneration(payload, 0)
}
func (rt *runtime) applyRuntimeGeneration(payload syncPayload, generation uint64) error {
	rt.policyMu.Lock()
	defer rt.policyMu.Unlock()
	if generation != 0 {
		rt.syncMu.Lock()
		current := rt.syncGeneration
		rt.syncMu.Unlock()
		if generation != current {
			return context.Canceled
		}
	}
	if !payload.OK {
		return errors.New("bad sync payload")
	}
	rt.mu.RLock()
	def, local := rt.defaultRoute, rt.localDefaultRoute
	current := &policySync{Rules: append([]routingRule(nil), rt.rules...), DefaultRoute: def, LocalDefaultRoute: local, Revision: rt.appliedPolicyRevision}
	rt.mu.RUnlock()
	policy, err := resolvedPolicy(payload.Policy, def, local)
	if err != nil {
		return err
	}
	if payload.Policy != nil && payload.Policy.Revision == "" && current.Revision != "" && reflect.DeepEqual(current.Rules, policy.Rules) && current.DefaultRoute == policy.DefaultRoute && current.LocalDefaultRoute == policy.LocalDefaultRoute {
		policy.Revision = current.Revision
	}
	payload.Policy = policy
	savedPayload := payload
	if savedPayload.Policy == nil {
		savedPayload.Policy, err = resolvedPolicy(current, def, local)
		if err != nil {
			return err
		}
		savedPayload.Clients = append([]clientSyncEntry(nil), payload.Clients...)
		for i := range savedPayload.Clients {
			if savedPayload.Clients[i].DefaultRoute == "" {
				savedPayload.Clients[i].DefaultRoute = "proxy"
			}
		}
	}
	at := time.Now().UTC()
	if err = rt.saveAcceptedPolicy(savedPayload, at); err != nil {
		return fmt.Errorf("persist policy: %w", err)
	}
	rt.applyRuntimeMemory(payload, at)
	return nil
}

func (rt *runtime) applyRuntimeMemory(payload syncPayload, at time.Time) {
	remote := map[string]clientCfg{}
	for _, c := range payload.Clients {
		if !c.Enabled || c.ID == "" {
			continue
		}
		mode := c.Mode
		if mode == "" {
			mode = "non_ru_via_proxy"
		}
		def := c.DefaultRoute
		if def == "" && payload.Policy != nil {
			def = payload.Policy.DefaultRoute
		}
		if def == "" {
			def = "proxy"
		}
		remote[strings.ToLower(c.ID)] = clientCfg{ID: c.ID, Enabled: true, Mode: mode, DefaultRoute: def, AccountID: c.AccountID, Login: c.Login}
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if policy := payload.Policy; policy != nil {
		changed := !reflect.DeepEqual(rt.rules, policy.Rules) || rt.defaultRoute != policy.DefaultRoute || rt.localDefaultRoute != policy.LocalDefaultRoute
		rt.rules = append([]routingRule(nil), policy.Rules...)
		rt.defaultRoute = policy.DefaultRoute
		rt.policyDefault = policy.DefaultRoute
		rt.localDefaultRoute = policy.LocalDefaultRoute
		if changed && rt.cache != nil {
			rt.cache.clear()
		}
		if changed || rt.appliedPolicyRevision != policy.Revision {
			rt.appliedAt = at
		}
		rt.appliedPolicyRevision = policy.Revision
		rt.policyContentHash = contentHash(policy)
	}
	for id, c := range rt.clients {
		if c.AccountID != "" {
			if _, ok := remote[id]; !ok {
				delete(rt.clients, id)
			}
		}
	}
	for id, c := range remote {
		rt.clients[id] = c
	}
}

func (rt *runtime) status() map[string]any {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	cfg := rt.startupConfig
	if cfg == nil {
		cfg = currentConfig
	}
	result := map[string]any{"ok": true, "appliedPolicyRevision": rt.appliedPolicyRevision, "appliedAt": rt.appliedAt, "rulesCount": len(rt.rules), "lastSyncSuccessAt": rt.lastSyncSuccessAt, "lastSyncError": rt.lastSyncError, "configurationFingerprint": rt.configFingerprint, "policyConfigurationFingerprint": rt.policyConfigurationFingerprint, "policyReloadGeneration": rt.policyReloadGeneration, "policyContentHash": rt.policyContentHash, "capabilities": []string{"direct-fallback-dot", "udp-tcp-retry", "upstream-validation", "dnssec-edns-cache", "durable-policy-v1", "policy-revision", "sync-reconfigure", "bounded-concurrency", "qname-routing", "udp-target-ambiguity-guard"}}
	if cfg != nil {
		result["edgeUdpEnabled"] = cfg.EdgeUDP.Enabled
		result["synthesisScope"] = "tls-sni-tcp443"
		result["unsupportedSyntheticTransports"] = []string{"quic", "ech", "non-tls", "non-443"}
		result["directDns"] = cfg.DirectDNS
		result["fallbackEnabled"] = cfg.FallbackEnabled
		result["fallbackDns"] = cfg.FallbackDNS
	}
	return result
}

func (d *dohServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", 405)
		return
	}
	if currentConfig == nil || currentConfig.EdgeAuth.Token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("x-edge-auth-token")), []byte(currentConfig.EdgeAuth.Token)) != 1 {
		http.Error(w, "forbidden", 403)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(d.rt.status())
}

func (rt *runtime) cacheFingerprint() string {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return contentHash([]string{rt.configFingerprint, rt.policyContentHash})
}

// startSync replaces the old loop instead of retaining captured URL/token.
func (rt *runtime) startSync(cfg *config) {
	rt.syncMu.Lock()
	defer rt.syncMu.Unlock()
	if rt.syncCancel != nil {
		rt.syncCancel()
	}
	rt.syncGeneration++
	generation := rt.syncGeneration
	ctx, cancel := context.WithCancel(context.Background())
	rt.syncCancel = cancel
	if cfg.Sync.URL == "" {
		return
	}
	copyCfg := &config{Sync: cfg.Sync}
	interval := time.Duration(cfg.Sync.Interval) * time.Millisecond
	if interval <= 0 {
		interval = 30 * time.Second
	}
	timeout := time.Duration(cfg.Sync.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	go func() {
		rt.runSyncContext(ctx, copyCfg, timeout, generation)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				rt.runSyncContext(ctx, copyCfg, timeout, generation)
			}
		}
	}()
}

func (rt *runtime) runSyncOnce(cfg *config, timeout time.Duration) {
	rt.runSyncContext(context.Background(), cfg, timeout, 0)
}
func (rt *runtime) runSyncContext(ctx context.Context, cfg *config, timeout time.Duration, generation uint64) {
	err := func() error {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.Sync.URL, nil)
		if err != nil {
			return errors.New("invalid sync request")
		}
		request.Header.Set("accept", "application/json")
		if cfg.Sync.Token != "" {
			request.Header.Set("authorization", "Bearer "+cfg.Sync.Token)
		}
		response, err := (&http.Client{Timeout: timeout}).Do(request)
		if err != nil {
			return errors.New("sync transport failed")
		}
		defer response.Body.Close()
		if response.StatusCode != 200 {
			return fmt.Errorf("sync HTTP %d", response.StatusCode)
		}
		var payload syncPayload
		if err = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&payload); err != nil {
			return errors.New("invalid sync payload")
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return rt.applyRuntimeGeneration(payload, generation)
	}()
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return
	}
	rt.mu.Lock()
	if err == nil {
		rt.lastSyncSuccessAt = time.Now().UTC()
		rt.lastSyncError = ""
	} else {
		rt.lastSyncError = err.Error()
	}
	rt.mu.Unlock()
	if err != nil {
		log.Printf("sync error: %v", err)
	}
}
