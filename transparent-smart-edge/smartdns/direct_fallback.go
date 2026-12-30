package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

func (rt *runtime) resolveWithFallback(query []byte, route string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 11*time.Second)
	defer cancel()
	return rt.resolveWithFallbackContext(ctx, query, route)
}
func (rt *runtime) resolveWithFallbackContext(ctx context.Context, query []byte, route string) ([]byte, error) {
	response, primaryErr := queryUDP(ctx, query, rt.directCfg())
	if primaryErr == nil {
		return response, nil
	}
	if route != "direct" && route != "" && route != "local" {
		return response, primaryErr
	}
	q, err := parseQuestion(query)
	if err != nil || isPrivateDNSName(q.Name, rt.privateDNSSuffixes) || rt.fallbackResolver == nil || ctx.Err() != nil {
		return response, primaryErr
	}
	if rt.fallbackHealth != nil && !rt.fallbackHealth.usable(time.Now()) {
		return response, primaryErr
	}
	// The real exchange proves health without doubling latency with a probe.
	response, err = rt.fallbackResolver.query(ctx, query)
	if err != nil && upstreamAnswered(primaryErr) {
		// The direct server is alive, so the gate must not count an outage.
		return nil, primaryErr
	}
	return response, err
}

// isPrivateDNSName reports whether the name is a LAN, Tailscale, reverse, or
// explicitly configured private zone that must never use the public fallback.
func isPrivateDNSName(name string, configuredSuffixes []string) bool {
	n := normalizeName(name)
	if n == "" {
		return true
	}
	for _, suffix := range privateNameSuffixes {
		if n == suffix || strings.HasSuffix(n, "."+suffix) {
			return true
		}
	}
	if hasSuffix(n, configuredSuffixes) {
		return true
	}
	if strings.HasSuffix(n, ".in-addr.arpa") || strings.HasSuffix(n, ".ip6.arpa") {
		return true
	}
	if net.ParseIP(strings.TrimSuffix(n, ".")) != nil {
		return true
	}
	return false
}

var privateNameSuffixes = []string{
	"lan", "local", "home", "internal", "corp", "intranet",
	"ts.net", "ts.local", "tailnet.local",
}

// Private zones are deployment configuration, separate from routing suffixes:
// a public domain routed directly may still legitimately use fallback DNS.
func normalizePrivateDNSSuffixes(values []string) ([]string, error) {
	normalized := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for index, value := range values {
		suffix := normalizeName(strings.TrimPrefix(strings.TrimSpace(value), "."))
		valid := suffix != "" && len(suffix) <= 253 && net.ParseIP(suffix) == nil
		for _, label := range strings.Split(suffix, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				valid = false
				break
			}
			for _, c := range label {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					valid = false
					break
				}
			}
		}
		if !valid {
			return nil, fmt.Errorf("invalid privateDnsSuffixes entry %d", index)
		}
		if !seen[suffix] {
			seen[suffix] = true
			normalized = append(normalized, suffix)
		}
	}
	return normalized, nil
}
