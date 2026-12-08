package main

import (
	"errors"
	"sync"
	"time"
)

// upstreamGate bounds the number of concurrent upstream DoH requests and
// fails fast while the upstream is known to be broken.
//
// A broken upstream keeps every in-flight request alive until the client
// timeout expires, and each of them retains its request state. Without a
// bound the retained state grows with the incoming query rate until the
// process exceeds its memory budget, the kernel OOM-kills it and the whole
// service restarts in a loop - taking every listener down with it, including
// the LAN standby DNS that does not use this upstream at all.
type upstreamGate struct {
	mu       sync.Mutex
	max      int
	inflight int
	failures int
	blocked  time.Time
	cooldown time.Duration
}

const (
	// upstreamGateMax bounds concurrent upstream requests. Each in-flight
	// request retains its request state, so the bound also bounds the
	// memory the upstream path can hold.
	upstreamGateMax = 64
	// upstreamGateFailures is the number of consecutive upstream failures
	// that opens the gate.
	upstreamGateFailures = 3
	// upstreamGateCooldown is how long the gate stays closed after the
	// upstream was seen failing.
	upstreamGateCooldown = 5 * time.Second
)

// newUpstreamGate creates a gate that allows max concurrent upstream requests.
func newUpstreamGate(max int) *upstreamGate {
	if max <= 0 {
		max = upstreamGateMax
	}
	return &upstreamGate{max: max, cooldown: upstreamGateCooldown}
}

// tryAcquire reserves one upstream slot. It reports false when the upstream
// is saturated or was seen failing, so the caller fails fast instead of
// holding more in-flight requests.
func (g *upstreamGate) tryAcquire() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.blocked.IsZero() && time.Now().Before(g.blocked) {
		return false
	}
	if g.inflight >= g.max {
		return false
	}
	g.inflight++
	return true
}

// release returns the reserved slot and records the upstream outcome.
func (g *upstreamGate) release(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.inflight > 0 {
		g.inflight--
	}
	if err == nil {
		g.failures = 0
		return
	}
	g.failures++
	if g.failures >= upstreamGateFailures {
		g.failures = 0
		g.blocked = time.Now().Add(g.cooldown)
	}
}

// unblock clears a cool-down, so a recovered upstream is used immediately.
func (g *upstreamGate) unblock() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.blocked = time.Time{}
	g.failures = 0
}

// inflightCount reports the current number of reserved upstream slots.
func (g *upstreamGate) inflightCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.inflight
}

var errUpstreamUnavailable = errors.New("upstream unavailable")
