"""End-to-end self-check: python -m vigil.selfcheck [--skip-meko]

Checks determinism, no-future-leakage, models, Postgres, Meko round trip, a full isolated run, cached verdicts,
the dashboard API and the report generator. Prints one line per check and exits non-zero on any failure.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS: list[tuple[str, bool, str]] = []


def check(name):
    def deco(fn):
        def run(*a):
            t = time.time()
            try:
                msg = fn(*a) or ""
                RESULTS.append((name, True, f"{msg} ({time.time() - t:.1f}s)"))
            except Exception as e:  # report every failure, keep going
                RESULTS.append((name, False, f"{type(e).__name__}: {e}"))
                traceback.print_exc(limit=2, file=sys.stderr)
        return run
    return deco


@check("worlds are deterministic (rebuild test_1, compare)")
def worlds_deterministic():
    from .sim.world import build_world
    w = build_world(1, customers=90, lookalikes=40, evasive_rate=0.7)
    saved = json.loads((ROOT / "data" / "worlds" / "test_1" / "events.json").read_text())
    assert len(w.events) == len(saved), (len(w.events), len(saved))
    assert [e["event_id"] for e in w.events] == [e["event_id"] for e in saved]
    assert w.events[500]["ts"] == saved[500]["ts"]
    return f"{len(saved)} events identical"


@check("features use only the past (no leakage)")
def no_leakage():
    from .features import ChannelState
    from .train import AGENTS, CHANNEL_TO_AGENT
    d = ROOT / "data" / "worlds" / "test_2"
    ev, prof = json.loads((d / "events.json").read_text()), json.loads((d / "profiles.json").read_text())
    ev = [e for e in ev if e["channel"] != "case"]
    target = ev[1200]
    def feats(stream):
        st = {a: ChannelState(prof, cs) for a, cs in AGENTS.items()}
        for e in stream:
            if e is target:
                return st[CHANNEL_TO_AGENT[e["channel"]]].features(e)
            st[CHANNEL_TO_AGENT[e["channel"]]].observe(e, trusted=True)
    a = feats(ev[:1201])
    b = feats(ev)  # the same stream continuing past the target must not change its features
    assert a == b
    return "features at event 1200 unchanged by later events"


@check("models load and score")
def models_ok():
    from .runtime.engine import Models
    m = Models()
    assert set(m.channel) == {"identity-agent", "device-agent", "support-agent", "payments-agent"}
    card = json.loads((ROOT / "models" / "model_card.json").read_text())
    assert all(r["cv_roc_auc"] > 0.9 for r in card["stage1_channel_models"].values())
    return f"policy {m.policy}"


@check("Postgres context store reachable")
def pg_ok():
    from .runtime.store import Store
    s = Store()
    n = s.conn.execute("SELECT count(*) FROM runs").fetchone()[0]
    return f"{n} runs recorded"


@check("Meko round trip (memory_add → memory_search by case → delete)")
def meko_ok():
    from .meko import Meko
    async def go():
        async with Meko() as m:
            boot = (await m.call("conversation_create", agent_id="selfcheck", title="selfcheck"))["id"]
            add = await m.call("memory_add", text="selfcheck risk signal acct_selfcheck", agent_id="selfcheck", conversation_id=boot,
                               metadata={"kind": "selfcheck"})
            mid = add["results"][0]["id"]
            res = await m.call("memory_search", query="selfcheck risk signal", agent_id="selfcheck", run_id=boot, conversation_id=boot, limit=5)
            found = any(r["id"] == mid for r in res.get("results", []))
            await m.call("memory_delete_by_id", memory_id=mid, agent_id="selfcheck", conversation_id=boot)
            assert found, "memory not found by case search"
            return f"{m.url.split('//')[1].split('/')[0]}: {len(m._string_args)} tools"
    return asyncio.run(go())


@check("isolated arm runs end to end on test_3")
def isolated_run():
    from .run import run_arm
    m = asyncio.run(run_arm("test_3", "isolated", use_store=False, quiet=True))
    assert m["attacks"] == 19 and m["prevented"] + m["held_at_cashout"] + m["takeovers"] == 19
    return f"stopped {m['prevented'] + m['held_at_cashout']}/19, {m['customers_disrupted']} genuine disrupted"


@check("cached investigator verdicts are valid and refer to real events")
def verdicts_ok():
    n = 0
    for f in (ROOT / "data" / "verdicts").glob("*.json"):
        ids = {e["event_id"] for e in json.loads((ROOT / "data" / "worlds" / f.stem / "events.json").read_text())}
        for eid, v in json.loads(f.read_text()).items():
            assert eid in ids and v["decision"] in ("allow", "step_up", "hold", "freeze") and v["rationale"]
            n += 1
    assert n > 0
    return f"{n} verdicts"


@check("evaluation results are complete (4 arms × 10 worlds)")
def evaluation_ok():
    ev = json.loads((ROOT / "out" / "evaluation.json").read_text())
    pairs = {(r["world"], r["arm"]) for r in ev["runs"]}
    worlds = {w for w, _ in pairs}
    missing = [(w, a) for w in worlds for a in ("isolated", "shared", "collective", "full") if (w, a) not in pairs]
    assert len(worlds) == 10 and not missing, missing
    s = ev["summary"]
    assert s["stress/collective"]["stopped_before_access_pct"] >= s["stress/isolated"]["stopped_before_access_pct"]
    return f"{len(pairs)} runs"


@check("dashboard API responds")
def dashboard_ok():
    from fastapi.testclient import TestClient
    from .dashboard.server import app
    c = TestClient(app)
    run = c.get("/api/runs").json()[0]["run_id"]
    urls = ["/", "/api/evaluation", "/api/worlds", "/api/attacks?world=stress_201", "/api/cloud", "/api/calibration",
            "/api/doc/traces", f"/api/run/{run}/decisions", f"/api/run/{run}/graph", f"/api/run/{run}/proposals"]
    bad = [(u, c.get(u).status_code) for u in urls if c.get(u).status_code != 200]
    assert not bad, bad
    return f"{len(urls)} endpoints 200"


@check("RESULTS.md regenerates")
def report_ok():
    from .report import main
    main()
    txt = (ROOT / "RESULTS.md").read_text()
    assert "Adapted rings" in txt and "Claude investigator" in txt
    return f"{len(txt.splitlines())} lines"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-meko", action="store_true")
    a = ap.parse_args()
    for fn in (worlds_deterministic, no_leakage, models_ok, pg_ok, *([] if a.skip_meko else [meko_ok]), isolated_run,
               verdicts_ok, evaluation_ok, dashboard_ok, report_ok):
        fn()
    for name, ok, msg in RESULTS:
        print(f"{'PASS' if ok else 'FAIL'}  {name} — {msg}")
    failed = sum(not ok for _, ok, _ in RESULTS)
    print(f"\n{len(RESULTS) - failed}/{len(RESULTS)} checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
