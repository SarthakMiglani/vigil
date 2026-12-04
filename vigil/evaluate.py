"""Evaluation harness: every arm on every held-out world, aggregated.

python -m vigil.evaluate [--worlds test_1 ... stress_205] [--arms isolated shared collective]
"""
from __future__ import annotations

import argparse
import asyncio
import json
import statistics
from pathlib import Path

from .run import run_arm

ROOT = Path(__file__).resolve().parents[1]
KEYS = ["stopped_before_access_pct", "stopped_before_lockout_pct", "attacks", "prevented", "held_at_cashout", "takeovers", "avg_stages_before_cashout", "money_at_risk", "money_protected",
        "step_ups_per_1k", "holds_per_1k", "freezes_per_1k", "customers_disrupted", "ring_first_attack_progress",
        "ring_later_attack_progress", "latency_ms_p50", "latency_ms_p95", "meko_calls_total"]


async def main(worlds, arms, merge=False):
    rows = []
    out = ROOT / "out" / "evaluation.json"
    if merge and out.exists():  # keep other arms' runs, replace only what this call reruns
        rows = [r for r in json.loads(out.read_text())["runs"] if not (r["arm"] in arms and r["world"] in worlds)]
    for w in worlds:
        for arm in arms:
            m = await run_arm(w, arm, use_store=True, quiet=True)
            rows.append({k: m.get(k) for k in KEYS} | {"world": w, "arm": arm, "per_attack": m["per_attack"]})
            print(f"{w:<11} {arm:<11} prevented {m['prevented']}/{m['attacks']} takeovers {m['takeovers']} "
                  f"early {m['avg_stages_before_cashout']} protected {m['money_protected']:,.0f} "
                  f"stepups/1k {m['step_ups_per_1k']} holds/1k {m['holds_per_1k']} freezes/1k {m['freezes_per_1k']} "
                  f"disrupted {m['customers_disrupted']} meko {m['meko_calls_total']}", flush=True)
    summary = {}
    for group in ("test", "stress"):
        for arm in ["isolated", "shared", "collective", "full"]:
            rs = [r for r in rows if r["arm"] == arm and r["world"].startswith(group)]
            if not rs:
                continue
            agg = {"worlds": len(rs)}
            for k in KEYS:
                vals = [r[k] for r in rs if isinstance(r[k], (int, float))]
                if not vals:
                    continue
                agg[k] = round(sum(vals), 2) if k in ("attacks", "prevented", "held_at_cashout", "takeovers", "money_at_risk",
                                                      "money_protected", "customers_disrupted", "meko_calls_total") else round(statistics.mean(vals), 3)
            summary[f"{group}/{arm}"] = agg
    out.write_text(json.dumps({"summary": summary, "runs": rows}, indent=1, default=str))
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--worlds", nargs="*", default=[f"test_{i}" for i in range(1, 6)] + [f"stress_{i}" for i in range(201, 206)])
    ap.add_argument("--arms", nargs="*", default=["isolated", "shared", "collective"])
    ap.add_argument("--merge", action="store_true", help="keep runs of other arms already in out/evaluation.json")
    a = ap.parse_args()
    asyncio.run(main(a.worlds, a.arms, a.merge))
