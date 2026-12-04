"""Outcome metrics: what a fraud team and its customers actually feel."""
from __future__ import annotations

import statistics
from collections import defaultdict


def pct(flags):
    f = [x for x in flags if x is not None]
    return round(100 * sum(f) / len(f), 1) if f else None


def score(engine) -> dict:
    ev = engine.events
    cash = defaultdict(float)
    for e in ev:
        t = e.get("_truth", {})
        if t.get("step") == "cashout":
            cash[t["attack_id"]] += e.get("amount", 0.0)
    per = {}
    for aid, a in engine.attacks.items():
        if aid not in {e["_truth"].get("attack_id") for e in ev if e["_truth"].get("stage") is not None}:
            continue  # attack started after the world's horizon
        s = engine.stop_info.get(aid)
        n = len(a["steps"])
        cash_idx = a["steps"].index("cashout")
        if not s:
            outcome = "takeover"
        elif s["stage"] < cash_idx:
            outcome = "prevented"
        else:
            outcome = "held_at_cashout"
        steps = a["steps"]
        first_access = next((i for i, x in enumerate(steps) if x == "login_new_device"), len(steps))
        first_lockout = next((i for i, x in enumerate(steps) if x.startswith(("password_reset", "support_change", "contact_change", "mfa_reset"))), len(steps))
        stage = s["stage"] if s else len(steps)
        per[aid] = {"before_access": stage <= first_access if first_access < len(steps) else None,
                    "before_lockout": stage <= first_lockout if first_lockout < len(steps) else None,
                    "ring": a["ring"] or "lone", "playbook": a["playbook"], "start": a["start"], "steps": a["steps"], "outcome": outcome,
                    "stopped_at": s["stage"] if s else None, "stopped_step": s["step"] if s else None, "by": s["agent"] if s else None,
                    "decision": s["decision"] if s else None, "stages_before_cashout": (cash_idx - s["stage"]) if s else None,
                    "cashout_amount": round(cash[aid], 2), "protected": round(cash[aid], 2) if outcome != "takeover" else 0.0}
    benign = [d for d in engine.decisions if not d["_truth"].get("attack_id") and not d["_truth"].get("spray_of")]
    nb = max(1, len(benign))
    fr = lambda k: sum(d["decision"] == k for d in benign)
    lat = [d["latency_ms"] for d in engine.decisions]
    early = [p["stages_before_cashout"] for p in per.values() if p["outcome"] == "prevented"]
    # learning curve: later attacks by the same ring should be stopped earlier
    by_ring = defaultdict(list)
    for aid, p in sorted(per.items(), key=lambda kv: kv[1]["start"]):
        if p["ring"] != "lone":
            by_ring[p["ring"]].append(p)
    def stage_frac(p):
        return 1.0 if p["stopped_at"] is None else p["stopped_at"] / max(1, len(p["steps"]) - 1)
    first = [stage_frac(v[0]) for v in by_ring.values() if v]
    later = [stage_frac(x) for v in by_ring.values() for x in v[1:]]
    out = {
        "attacks": len(per),
        "prevented": sum(p["outcome"] == "prevented" for p in per.values()),
        "held_at_cashout": sum(p["outcome"] == "held_at_cashout" for p in per.values()),
        "takeovers": sum(p["outcome"] == "takeover" for p in per.values()),
        "stopped_before_access_pct": pct([p["before_access"] for p in per.values()]),
        "stopped_before_lockout_pct": pct([p["before_lockout"] for p in per.values()]),
        "avg_stages_before_cashout": round(statistics.mean(early), 2) if early else 0.0,
        "money_at_risk": round(sum(cash.values()), 2),
        "money_protected": round(sum(p["protected"] for p in per.values()), 2),
        "benign_events": len(benign),
        "step_ups_per_1k": round(1000 * fr("step_up") / nb, 2),
        "holds_per_1k": round(1000 * fr("hold") / nb, 2),
        "freezes_per_1k": round(1000 * fr("freeze") / nb, 2),
        "customers_disrupted": len({d["account"] for d in benign if d["decision"] in ("hold", "freeze")}),
        "ring_first_attack_progress": round(statistics.mean(first), 3) if first else None,
        "ring_later_attack_progress": round(statistics.mean(later), 3) if later else None,
        "latency_ms_p50": round(statistics.median(lat), 1) if lat else 0,
        "latency_ms_p95": round(sorted(lat)[int(0.95 * (len(lat) - 1))], 1) if lat else 0,
        "per_attack": per,
    }
    return out
