package main

import (
	"errors"
	"testing"
	"time"
)

// A failing upstream keeps every in-flight request alive for the full client
// timeout and each of them retains its request state. Without a bound the
// retained state grows with the incoming query rate until the process exceeds
// its memory budget, the kernel OOM-kills it and the service restarts in a
// loop - taking every listener down with it, including the LAN standby that
// does not use this upstream at all.

func TestUpstreamGateBoundsConcurrentRequests(t *testing.T) {
	gate := newUpstreamGate(2)
	if !gate.tryAcquire() {
		t.Fatal("first acquire must be allowed")
	}
	if !gate.tryAcquire() {
		t.Fatal("second acquire must be allowed")
	}
	if gate.tryAcquire() {
		t.Fatal("third acquire must be refused while two requests are in flight")
	}
	gate.release(nil)
	if !gate.tryAcquire() {
		t.Fatal("acquire must be allowed again after a release")
	}
}

func TestUpstreamGateFailsFastAfterConsecutiveFailures(t *testing.T) {
	gate := newUpstreamGate(4)
	failure := errors.New("upstream timeout")
	for attempt := 0; attempt < upstreamGateFailures; attempt++ {
		if !gate.tryAcquire() {
			t.Fatalf("attempt %d must be allowed", attempt)
		}
		gate.release(failure)
	}
	if gate.tryAcquire() {
		t.Fatal("gate must refuse new requests while the upstream is known-bad")
	}
	gate.unblock()
	if !gate.tryAcquire() {
		t.Fatal("gate must allow requests again after an explicit unblock")
	}
}

func TestUpstreamGateRecoversAfterCoolDown(t *testing.T) {
	gate := newUpstreamGate(4)
	gate.cooldown = 20 * time.Millisecond
	failure := errors.New("upstream timeout")
	for attempt := 0; attempt < upstreamGateFailures; attempt++ {
		gate.tryAcquire()
		gate.release(failure)
	}
	if gate.tryAcquire() {
		t.Fatal("gate must refuse new requests right after consecutive failures")
	}
	time.Sleep(40 * time.Millisecond)
	if !gate.tryAcquire() {
		t.Fatal("gate must allow requests again after the cool-down elapsed")
	}
}

func TestUpstreamGateSuccessResetsFailureCounter(t *testing.T) {
	gate := newUpstreamGate(4)
	failure := errors.New("upstream timeout")
	gate.tryAcquire()
	gate.release(failure)
	gate.tryAcquire()
	gate.release(nil)
	gate.tryAcquire()
	gate.release(failure)
	gate.tryAcquire()
	gate.release(failure)
	// Two failures are not consecutive enough to open the gate.
	if !gate.tryAcquire() {
		t.Fatal("gate must stay open while failures are not consecutive")
	}
}
