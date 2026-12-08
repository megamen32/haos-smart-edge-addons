"""Route-health policy shared by the Bez client and headless AI gateways.

All decisions are pure. Callers own probes, durable state and the verified
application of a route change.
"""

from datetime import datetime
import math

HISTORY_FAST_HOURS = 2
HISTORY_SLOW_HOURS = 24
HISTORY_UNKNOWN = {"key": "unknown", "kind": "unknown", "label": "Сеть неизвестна", "evidence": "legacy"}
HISTORY_MIN_MASS = 1.5
HISTORY_SPEED_BYTES = 1048576
HISTORY_EVIDENCE_SECONDS = 60
HISTORY_REGIME_SUPPORT = 6
HISTORY_REGIME_CONFIRM = 3
HISTORY_REGIME_SPAN_SECONDS = 120
HISTORY_REGIME_MAX_GAP_SECONDS = 1800
HISTORY_REFERENCE_HOURS = 6
HISTORY_FRESH_SECONDS = 1800


def observation_time(value):
    if type(value) in (int, float) and math.isfinite(value):
        return float(value)
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except (AttributeError, ValueError, TypeError, OverflowError):
        return 0.0


def finite_positive(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def run_network(run):
    if run.get("networkChanged"):
        return HISTORY_UNKNOWN
    network = run.get("network")
    return network if isinstance(network, dict) and isinstance(network.get("key"), str) and network["key"] != "unknown" else HISTORY_UNKNOWN


def observation(sample, run):
    stamp = observation_time(sample.get("checkedAt") or run.get("finishedAt") or run.get("startedAt"))
    speed_stamp = observation_time(sample.get("speedCheckedAt")) or stamp
    reachable = sample.get("reachable", sample.get("ok"))
    reachable = reachable if type(reachable) is bool else None
    speed = sample.get("speedMbps")
    speed = speed if finite_positive(speed) else None
    latency = sample.get("latencyMs")
    latency = latency if finite_positive(latency) else None
    state = sample.get("speedStatus") or ("measured" if speed is not None else "unmeasured")
    if state not in ("measured", "short", "failed", "budget", "unmeasured"):
        state = "unmeasured"
    if state != "measured":
        speed = None
    # Exact numeric values and timestamps are retained after compaction.
    return [stamp, reachable, latency, speed_stamp, speed, state, sample.get("speedEstimateMbps"),
            sample.get("speedProbeBytes"), sample.get("routeRevision"), not bool(run.get("error"))]

def weighted_quantile(values, quantile):
    if not values:
        return None
    ordered = sorted(values)
    threshold = sum(weight for _, weight in ordered) * quantile
    cumulative = 0
    for value, weight in ordered:
        cumulative += weight
        if cumulative >= threshold:
            return value
    return ordered[-1][0]


def history_median(values):
    values = sorted(values)
    if not values:
        return None
    middle = len(values) // 2
    return values[middle] if len(values) % 2 else (values[middle - 1] + values[middle]) / 2


def history_evidence(observations, now):
    # One vote per minute and metric. Preserve the original observations for
    # inspection and archival; dense manual retries must not create confidence.
    buckets = {key: {} for key in ("reach", "ping", "speed", "transfers")}
    def add(kind, stamp, value):
        if type(stamp) not in (int, float) or not math.isfinite(stamp) or not 0 < stamp <= now + 60:
            return
        bucket = int(stamp // HISTORY_EVIDENCE_SECONDS)
        buckets[kind].setdefault(bucket, set()).add((float(stamp), value))
    for t, ok, latency, st, rate, state, estimate, size, revision, completed in observations:
        if not completed:
            continue
        if type(ok) is bool:
            add("reach", t, int(ok))
        if ok is True and finite_positive(latency):
            add("ping", t, latency)
        if state in ("measured", "failed", "short"):
            add("transfers", st, int(state in ("measured", "short")))
        # Auto compares complete 1 MiB probes. A manual 4 MiB transfer has
        # different startup amortization and cannot confirm an Auto regime.
        if state == "measured" and finite_positive(rate) and type(size) is int and size == HISTORY_SPEED_BYTES:
            add("speed", st, rate)
    result = {}
    for kind, rows in buckets.items():
        result[kind] = [
            (max(t for t, _ in values),
             min(v for _, v in values) if kind in ("reach", "transfers") else history_median([v for _, v in values]))
            for _, values in sorted(rows.items())
        ]
    return result


def history_regime(points, mode, failures=(), now=None):
    # Replaying the same chronological evidence recreates the same boundary.
    # A trailing-window-only detector would reintroduce old data once the new
    # values became the majority. Never persist a second, divergent history.
    events = {int(t // HISTORY_EVIDENCE_SECONDS): (t, value) for t, value in points}
    for t, success in failures:
        if not success:
            bucket = int(t // HISTORY_EVIDENCE_SECONDS)
            events[bucket] = (max(t, events.get(bucket, (t, None))[0]), None)
    accepted, pending = [], []
    pending_direction, cutoff, change, reason, previous_time = 0, None, None, None, None
    reference_seconds = HISTORY_REFERENCE_HOURS * 3600
    def direction_label(direction):
        return "improved" if (direction < 0 if mode == "ping" else direction > 0) else "degraded"
    for t, value in sorted(events.values()):
        if value is not None:
            if previous_time is not None and t - previous_time > reference_seconds:
                # Only numeric evidence can bridge a quality measurement gap.
                # Repeated failures do not keep an old throughput regime fresh.
                accepted, pending = [], []
                pending_direction, cutoff, change, reason = 0, t, None, "long-pause"
            previous_time = t
        if pending and t - pending[-1][0] > HISTORY_REGIME_MAX_GAP_SECONDS:
            accepted.extend(pending)
            pending, pending_direction = [], 0
        accepted = [(at, av) for at, av in accepted if t - at <= reference_seconds][-12:]
        if value is None:
            # A failed transfer/reachability check cannot confirm improvement.
            accepted.extend(pending)
            pending, pending_direction = [], 0
            continue
        if len(accepted) < HISTORY_REGIME_SUPPORT:
            accepted.extend(pending + [(t, value)])
            pending, pending_direction = [], 0
            continue
        center = history_median([v for _, v in accepted])
        mad = history_median([abs(v - center) for _, v in accepted])
        threshold = max(center * .30, 3 * 1.4826 * mad, 50 if mode == "ping" else .5)
        delta = value - center
        direction = 1 if delta >= threshold else -1 if delta <= -threshold else 0
        if not direction:
            accepted.extend(pending + [(t, value)])
            pending, pending_direction = [], 0
            continue
        if pending_direction != direction:
            accepted.extend(pending)
            pending, pending_direction = [], direction
        pending.append((t, value))
        if (len(pending) >= HISTORY_REGIME_CONFIRM and
                pending[-1][0] - pending[0][0] >= HISTORY_REGIME_SPAN_SECONDS):
            cutoff, change, reason = pending[0][0], direction_label(direction), "confirmed-change"
            accepted, pending, pending_direction = pending, [], 0
    if pending and now is not None and now - pending[-1][0] > HISTORY_REGIME_MAX_GAP_SECONDS:
        pending = []
    return {
        "regimeSince": cutoff, "regimeChange": change, "regimeReason": reason,
        "pendingChange": {"direction": direction_label(pending_direction), "since": pending[0][0], "count": len(pending)} if pending else None,
    }


def horizon_stats(observations, now, half_life, evidence=None, cutoffs=None):
    evidence = history_evidence(observations, now) if evidence is None else evidence
    cutoffs = cutoffs or {}
    def values(kind, cutoff):
        return [(value, 2 ** (-max(0, now - stamp) / (3600 * half_life)))
                for stamp, value in evidence[kind] if cutoff is None or stamp >= cutoff]
    ping_cutoff, speed_cutoff = cutoffs.get("ping"), cutoffs.get("speed")
    reach, speed_reach = values("reach", ping_cutoff), values("reach", speed_cutoff)
    ping, speed, transfers = values("ping", ping_cutoff), values("speed", speed_cutoff), values("transfers", speed_cutoff)
    def stats(vals, q):
        mass = sum(w for _, w in vals)
        n = mass * mass / sum(w*w for _, w in vals) if mass else 0
        return {"median": weighted_quantile(vals, .5), "tail": weighted_quantile(vals, q), "mass": mass, "effectiveN": n, "count": len(vals)}
    def avg(vals):
        return sum(v*w for v,w in vals) / sum(w for _,w in vals) if vals else None
    return {"ping": stats(ping, .9), "speed": stats(speed, .25), "reliability": avg(reach),
            "speedReliability": avg(speed_reach), "transferSuccess": avg(transfers)}

def route_observation_stats(rows, now):
    result = {}
    for (group, tag), obs in rows.items():
        evidence = history_evidence(obs, now)
        regimes = {mode: history_regime(evidence[mode], mode, evidence["reach" if mode == "ping" else "transfers"], now)
                   for mode in ("ping", "speed")}
        cutoffs = {mode: regime["regimeSince"] for mode, regime in regimes.items()}
        short = horizon_stats(obs, now, HISTORY_FAST_HOURS, evidence, cutoffs)
        long = horizon_stats(obs, now, HISTORY_SLOW_HOURS, evidence, cutoffs)
        row = {"group": group, "endpoint": tag, "observations": len(obs),
               "reliability": short["reliability"], "longReliability": long["reliability"],
               "lastSpeedAttempt": max((t for t, _ in evidence["transfers"]), default=0),
               "lastSpeedMeasured": max((t for t, _ in evidence["speed"]), default=0)}
        for mode, tail in (("ping", .25), ("speed", .35)):
            fast, slow = short[mode], long[mode]
            # Both horizons describe the confirmed current regime. The
            # previous regime remains lossless in history, never in this mix.
            mix = min(.85, fast["mass"] / HISTORY_MIN_MASS * .85)
            def blend(k):
                a, b = fast[k], slow[k]
                return b if a is None else a if b is None else mix*a+(1-mix)*b
            median, low = blend("median"), blend("tail")
            reliability_key = "reliability" if mode == "ping" else "speedReliability"
            reliability = short[reliability_key] if short[reliability_key] is not None else long[reliability_key]
            reliability = 1 if reliability is None else max(.15, reliability)
            score = None
            if median is not None and low is not None:
                base = (1-tail)*median + tail*low
                score = base/reliability if mode == "ping" else base*reliability
                if mode == "speed" and short["transferSuccess"] is not None:
                    score *= max(.15, short["transferSuccess"])
            points = [(t, value) for t, value in evidence[mode] if cutoffs[mode] is None or t >= cutoffs[mode]]
            last_measured = points[-1][0] if points else 0
            span = points[-1][0] - points[0][0] if points else 0
            fresh = bool(last_measured and now - last_measured <= HISTORY_FRESH_SECONDS)
            row[mode] = {"median": median, "tail": low, "score": score, "mass": fast["mass"],
                         "effectiveN": fast["effectiveN"], "count": slow["count"],
                         "ready": fresh and span >= HISTORY_EVIDENCE_SECONDS and fast["mass"] >= HISTORY_MIN_MASS and fast["effectiveN"] >= 1.8,
                         "fresh": fresh, "lastMeasuredAt": last_measured, "currentRegimeCount": len(points),
                         **regimes[mode]}
        row["speed"]["measurementBytes"] = HISTORY_SPEED_BYTES
        result.setdefault(group, {})[tag] = row
    return result

def route_quality_improved(mode, before, after):
    if mode == "speed":
        return after >= 1.25 * before
    return before - after >= max(75, .2 * before)


def route_vote_confirmed(target, urgent, previous):
    return bool(target) and (urgent or previous == target)

def auto_proposal(strategy, current, samples):
    working = [sample for sample in samples if sample["reachable"]]
    if not working:
        return None, False
    baseline = next((sample for sample in samples if sample["endpoint"] == current), None)
    if baseline is None or not baseline["reachable"]:
        return min(working, key=lambda sample: sample["latencyMs"])["endpoint"], True
    if strategy == "maxspeed":
        measured = [sample for sample in working if sample["speedMbps"] is not None]
        if baseline["speedMbps"] is None or not measured:
            return None, False
        best = max(measured, key=lambda sample: sample["speedMbps"])
        if route_quality_improved("speed", baseline["speedMbps"], best["speedMbps"]):
            return best["endpoint"], False
    else:
        best = min(working, key=lambda sample: sample["latencyMs"])
        if route_quality_improved("ping", baseline["latencyMs"], best["latencyMs"]):
            return best["endpoint"], False
    return None, False

def history_candidate(strategy, samples, stats, require_ready=False):
    working = [s for s in samples if s.get("reachable") and finite_positive(s.get("latencyMs"))]
    mode = "speed" if strategy == "maxspeed" else "ping"
    scored = []
    for s in working:
        metric = stats.get(s["endpoint"], {}).get(mode, {})
        if finite_positive(metric.get("score")) and (not require_ready or metric.get("ready")):
            scored.append((metric["score"] if mode == "ping" else -metric["score"], s["endpoint"]))
    if scored:
        return min(scored)[1]
    return min(working, key=lambda s: s["latencyMs"])["endpoint"] if working and not require_ready else None


def history_proposal(strategy, current, samples, stats):
    rust = globals().get("rust_history_proposal")
    if rust is not None:
        result = rust(strategy, current, samples, stats)
        if result is not None:
            return result
    baseline = next((s for s in samples if s["endpoint"] == current), None)
    if not baseline or not baseline["reachable"]:
        target = history_candidate(strategy, samples, stats)
        return target, bool(target), "Подтверждение отказа текущего маршрута"
    mode = "speed" if strategy == "maxspeed" else "ping"
    baseline_metric = stats.get(current, {}).get(mode, {})
    # Cold start retains the established two-consecutive-wins guard; once
    # history is mature a single current measurement cannot beat it.
    if not baseline_metric.get("ready"):
        target, urgent = auto_proposal(strategy, current, samples)
        return target, urgent, "Недостаточно истории текущей сети"
    target = history_candidate(strategy, samples, stats, require_ready=True)
    if not target or target == current:
        return None, False, "Текущий маршрут устойчиво лучший либо нет уверенного кандидата"
    candidate = stats[target][mode]["score"]
    base = baseline_metric["score"]
    improved = route_quality_improved(mode, base, candidate)
    reason = "Историческая оценка: {:.2f} → {:.2f} ({})".format(base, candidate, mode)
    return (target if improved else None), False, reason if improved else "Преимущество меньше порога · " + reason

def decide_route(active, candidates, state, now, policy="balanced"):
    """Decide one least-latency round for an independently probed service.

    Each tag has ok (True, False or None) and latency_ms. None represents
    unknown or provider-side failure. confirmed=True on a failed active
    path means the probe adapter independently rechecked it this round.
    Persist the returned state, regardless of whether promotion succeeded.
    """
    if not finite_positive(now):
        raise ValueError("now must be a positive Unix timestamp")
    if not isinstance(state, dict):
        state = {}
    def result(action, selected, reason):
        return {"selected": selected, "action": action, "reason": reason, "state": state}
    if now <= state.get("at", 0):
        return result("hold", active, "duplicate-or-older-round")

    # Retain one completed survey per minute. Both applications use the
    # same observation representation, evidence buckets and quality score.
    cutoff = now - HISTORY_SLOW_HOURS * 3600
    old_rows = state.get("rows", {})
    rows, samples = {}, []
    definite_outage = False
    for tag, row in candidates.items():
        ok = row.get("ok")
        latency = row.get("latency_ms")
        if ok is True and not finite_positive(latency):
            ok = None
        past = [s for s in old_rows.get(tag, ()) if cutoff <= s[0] <= now]
        if type(ok) is bool:
            sample = {"endpoint": tag, "reachable": ok, "latencyMs": latency if ok else None,
                      "speedMbps": None, "checkedAt": now}
            samples.append(sample)
            observed = observation(sample, {})
            if past and int(past[-1][0] // HISTORY_EVIDENCE_SECONDS) == int(now // HISTORY_EVIDENCE_SECONDS):
                if past[-1][1] is not False or not ok:
                    past[-1] = observed
            else:
                past.append(observed)
            if tag == active:
                definite_outage = not ok
        rows[tag] = past

    previous = state
    state = {"at": now, "rows": rows}
    working = [s for s in samples if s["reachable"]]
    current = next((s for s in samples if s["endpoint"] == active), None)
    if active in candidates and current is None:
        return result("hold", active, "active-route-unknown")
    if not working:
        if definite_outage:
            state["failed"] = active
        return result("unavailable", active, "no-working-candidate")

    scores = route_observation_stats({("ai", tag): series for tag, series in rows.items()}, now).get("ai", {})
    stability_target = None
    stability_reason = None
    if policy == "stability" and active in scores:
        current_stats = scores[active]
        current_ping = current_stats.get("ping", {})
        current_rel = current_stats.get("reliability")
        current_ready = bool(current_ping.get("ready")) and finite_positive(current_ping.get("median")) and isinstance(current_rel, (int,float))
        sufficient_ms = 1500
        min_reliability = .985
        reliability_gain = .05
        if current_ready and current_rel >= min_reliability and current_ping["median"] <= sufficient_ms:
            return result("hold", active, "stable-sufficient-route")
        if current_ready:
            eligible = []
            for sample in working:
                tag = sample["endpoint"]
                metric = scores.get(tag, {})
                ping = metric.get("ping", {})
                rel = metric.get("reliability")
                if (tag != active and ping.get("ready") and finite_positive(ping.get("median"))
                        and ping["median"] <= sufficient_ms and isinstance(rel, (int,float))
                        and rel >= min_reliability and rel - current_rel >= reliability_gain):
                    eligible.append((-rel, ping["median"], tag))
            if eligible:
                _, _, stability_target = min(eligible)
                stability_reason = "reliability {:.3f} -> {:.3f}".format(
                    current_rel, scores[stability_target]["reliability"])
    if stability_target:
        target, urgent, reason = stability_target, False, stability_reason
    else:
        target, urgent, reason = history_proposal("leastping", active, samples, scores)
    if not target or target == active:
        return result("hold", active, reason)
    previous_fresh = 0 < now - previous.get("at", 0) <= HISTORY_FRESH_SECONDS
    if definite_outage and not candidates[active].get("confirmed") and not (previous_fresh and previous.get("failed") == active):
        state["failed"] = active
        return result("hold", active, "confirm-active-failure")
    if not urgent:
        last_target = previous.get("target") if previous_fresh and previous.get("active") == active else None
        # Periodic health checks can be requested repeatedly within a single
        # minute. A repeat cannot supply both votes of a performance promotion.
        independent = now - previous.get("vote_at", 0) >= HISTORY_EVIDENCE_SECONDS
        if not route_vote_confirmed(target, False, last_target) or not independent:
            state.update(active=active, target=target, vote_at=previous["vote_at"] if last_target == target else now)
            return result("hold", active, "confirm-next-round")
        measured = next(s for s in working if s["endpoint"] == target)
        if stability_target:
            if not finite_positive(measured["latencyMs"]) or measured["latencyMs"] > 1500:
                return result("hold", active, "stability-candidate-too-slow")
        elif not route_quality_improved("ping", current["latencyMs"], measured["latencyMs"]):
            return result("hold", active, "paired-comparison-hold")
    return result("switch", target, reason)
