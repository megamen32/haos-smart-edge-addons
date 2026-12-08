package main

import "time"

// A shared synthetic address and source IP do not identify a UDP hostname.
// Keep a mapping only while one target is unambiguous. Once two targets are
// active, refuse mapping until all recorded leases have had time to expire.
// The caller holds rt.mu; TCP/SNI edge authorization is independent.
func (rt *runtime) rememberUDPTargetLocked(ip, domain string, port int, source string, ttl int64) {
	now := time.Now().UnixMilli()
	until := now + ttl
	old, exists := rt.edgeUDPMap[ip]
	if exists && old.Until > now && (old.Ambiguous || old.Domain != domain || old.Port != port) {
		if old.Until > until {
			until = old.Until
		}
		rt.edgeUDPMap[ip] = domainEntry{Until: until, Ambiguous: true}
		return
	}
	rt.edgeUDPMap[ip] = domainEntry{Until: until, Domain: domain, Port: port, Source: source}
}
