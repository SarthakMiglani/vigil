"""Run Vigil on an evaluation world.

python -m vigil.run --world test_1 --arm collective [--no-store]
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path

from .meko import Meko
from .runtime.engine import Engine
from .runtime.memory import LocalMemory, MekoMemory
from .runtime.metrics import score

ROOT = Path(__file__).resolve().parents[1]


async def run_arm(world: str, arm: str, use_store=True, run_id=None, investigator=None, quiet=False):
    store = None
    if use_store:
        from .runtime.store import Store
        store = Store()
    if arm == "full" and investigator is None:
        from .runtime import investigator as api, investigator_cc as cc
        if os.getenv("VIGIL_INVESTIGATOR") == "cached":
            investigator = cc.CachedInvestigator(world, ROOT)  # verdicts written by Claude offline
        elif api.available():
            investigator = api.Investigator()          # Anthropic API key
        elif cc.available():
            investigator = cc.ClaudeCodeInvestigator()  # Claude Code CLI on the user's Claude plan
        else:
            raise SystemExit("arm 'full' needs ANTHROPIC_API_KEY in .env or the Claude Code CLI signed in to a Claude plan")
    if arm == "isolated":
        eng = Engine(arm, world, LocalMemory(), store, run_id)
        res = await eng.run()
        calls = {}
    else:
        async with Meko() as m:
            mem = MekoMemory(m, collective=arm in ("collective", "full"))
            eng = Engine(arm, world, mem, store, run_id, investigator=investigator)
            res = await eng.run()
            calls = dict(m.calls)
    met = score(eng)
    met.update(arm=arm, world=world, seconds=res["seconds"], meko_calls=calls, meko_calls_total=sum(calls.values()),
               incidents=len(eng.incidents), investigator=getattr(investigator, "usage", None), rings=eng.graph.rings() if arm in ("collective", "full") else {})
    out = ROOT / "out" / world / arm
    out.mkdir(parents=True, exist_ok=True)
    (out / "metrics.json").write_text(json.dumps(met, indent=1, default=str))
    (out / "decisions.json").write_text(json.dumps([d for d in eng.decisions if d["decision"] != "allow" or d["risk"] >= 0.05], indent=0, default=str))
    (out / "incidents.json").write_text(json.dumps(eng.incidents, indent=1, default=str))
    if store:
        store.finish(eng.run_id, {k: v for k, v in met.items() if k != "per_attack"})
    if not quiet:
        print(json.dumps({k: v for k, v in met.items() if k not in ("per_attack", "rings")}, indent=1))
        for aid, p in met["per_attack"].items():
            print(f"  {aid} {p['ring']:<12} {p['playbook']:<15} {p['outcome']:<16} stopped at {p['stopped_step']} by {p['by']} ({p['decision']})")
    return met


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--world", default="test_1")
    ap.add_argument("--arm", default="collective", choices=["isolated", "shared", "collective", "full"])
    ap.add_argument("--no-store", action="store_true")
    a = ap.parse_args()
    asyncio.run(run_arm(a.world, a.arm, not a.no_store))
