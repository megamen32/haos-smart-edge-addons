package main

import (
	"context"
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
	if err != nil || isPrivateDNSName(q.Name) || rt.fallbackResolver == nil || ctx.Err() != nil {
		return response, primaryErr
	}
	if rt.fallbackHealth != nil && !rt.fallbackHealth.usable(time.Now()) {
		return response, primaryErr
	}
	// The real exchange proves health without doubling latency with a probe.
	return rt.fallbackResolver.query(ctx, query)
}

// isPrivateDNSName reports whether the name is a LAN, Tailscale, or reverse
// resolution that must never leave the local resolvers.
func isPrivateDNSName(name string) bool {
	n := normalizeName(name)
	if n == "" {
		return true
	}
	for _, suffix := range privateNameSuffixes {
		if n == suffix || strings.HasSuffix(n, "."+suffix) {
			return true
		}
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
	"bezrabotnyi.com",
}
