"""Vigil dashboard: results, live replay, case explorer, ring graph and the analyst approval queue.

.venv/bin/uvicorn vigil.dashboard.server:app --port 8765
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

from ..meko import Meko
from ..runtime.engine import Engine
from ..runtime.memory import LocalMemory, MekoMemory
from ..runtime.metrics import score
from ..runtime.store import Store

ROOT = Path(__file__).resolve().parents[2]
app = FastAPI(title="Vigil")
store = Store()
LIVE: dict = {"task": None, "queue": None, "engine": None, "subscribers": set(), "history": []}


def rows(sql, *args):
    cur = store.conn.execute(sql, args)
    cols = [c.name for c in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


@app.get("/")
def index():
    return FileResponse(Path(__file__).parent / "index.html")


@app.get("/api/evaluation")
def evaluation():
    p = ROOT / "out" / "evaluation.json"
    if not p.exists():
        raise HTTPException(404, "run python -m vigil.evaluate first")
    data = json.loads(p.read_text())
    for r in data["runs"]:
        r.pop("per_attack", None)
    card = json.loads((ROOT / "models" / "model_card.json").read_text())
    return {**data, "model_card": card}


@app.get("/api/worlds")
def worlds():
    p = ROOT / "out" / "evaluation.json"
    runs = json.loads(p.read_text())["runs"] if p.exists() else []
    return sorted({r["world"] for r in runs})


@app.get("/api/attacks")
def attacks(world: str):
    """Every planted attack in a world, its playbook steps, and where each arm stopped it."""
    ev = json.loads((ROOT / "out" / "evaluation.json").read_text())
    atk = json.loads((ROOT / "data" / "worlds" / world / "attacks.json").read_text())
    events = json.loads((ROOT / "data" / "worlds" / world / "events.json").read_text())
    evasive = {e["_truth"]["attack_id"] for e in events if e["_truth"].get("evasive")}
    per_arm = {r["arm"]: r["per_attack"] for r in ev["runs"] if r["world"] == world}
    out = []
    for aid, a in sorted(atk.items(), key=lambda kv: kv[1]["start"]):
        if not any(aid in pa for pa in per_arm.values()):
            continue
        out.append({"attack_id": aid, "ring": a["ring"] or "lone", "playbook": a["playbook"], "start": a["start"], "steps": a["steps"],
                    "evasive": aid in evasive, "account": a["account"],
                    "arms": {arm: {k: pa[aid].get(k) for k in ("outcome", "stopped_at", "stopped_step", "by", "decision", "cashout_amount")}
                             for arm, pa in per_arm.items() if aid in pa}})
    return out


@app.get("/api/cloud")
def cloud():
    out = {}
    for k, f in (("metrics", "cloud_metrics.json"), ("selflearning", "cloud_selflearning.json")):
        p = ROOT / "out" / f
        if p.exists():
            d = json.loads(p.read_text())
            d.pop("per_attack", None)
            out[k] = d
    if out.get("metrics") and os.getenv("PG_DSN_CLOUD"):
        try:
            import psycopg
            with psycopg.connect(os.environ["PG_DSN_CLOUD"], connect_timeout=5) as c:
                r = c.execute("SELECT signals_dp, patterns_dp FROM runs WHERE run_id = %s", (f"cloud-{out['metrics']['world']}",)).fetchone()
            if r:
                out["metrics"]["datapacks"] = {"signals": r[0], "patterns": r[1]}
        except Exception:
            pass
    return out


@app.get("/api/calibration")
def calibration():
    """Investigator verdicts scored afterwards against ground truth: uncalibrated (v1) vs calibrated (v2)."""
    from collections import Counter
    res = {}
    for tag, d in (("v1", ROOT / "data" / "verdicts_v1"), ("v2", ROOT / "data" / "verdicts")):
        c = Counter()
        for f in sorted(d.glob("*.json")):
            truth = {e["event_id"]: e["_truth"] for e in json.loads((ROOT / "data" / "worlds" / f.stem / "events.json").read_text())}
            for eid, v in json.loads(f.read_text()).items():
                c[("attack" if truth[eid].get("attack_id") else "genuine") + "_" + ("held" if v["decision"] in ("hold", "freeze") else "stepped")] += 1
        res[tag] = dict(c)
    return res


@app.get("/api/doc/{name}")
def doc(name: str):
    allowed = {"traces": "TRACES.md", "results": "RESULTS.md", "design": "DESIGN.md", "readme": "README.md"}
    if name not in allowed or not (ROOT / allowed[name]).exists():
        raise HTTPException(404)
    return {"markdown": (ROOT / allowed[name]).read_text()}


@app.get("/api/runs")
def runs():
    return rows("SELECT run_id, world, arm, started_at, meko_target, signals_dp, patterns_dp, metrics - 'per_attack' AS metrics "
                "FROM runs ORDER BY started_at DESC")


@app.get("/api/run/{run_id}/decisions")
def decisions(run_id: str, min_risk: float = 0.05, limit: int = 400):
    return rows("SELECT event_id, ts, account, agent, type, decision, risk, local_p, fusion_p, investigated FROM decisions "
                "WHERE run_id = %s AND (decision <> 'allow' OR risk >= %s) ORDER BY ts LIMIT %s", run_id, min_risk, limit)


@app.get("/api/run/{run_id}/decision/{event_id}")
def decision(run_id: str, event_id: str):
    r = rows("SELECT d.*, e.payload FROM decisions d JOIN events e USING (run_id, event_id) WHERE run_id = %s AND event_id = %s",
             run_id, event_id)
    if not r:
        raise HTTPException(404)
    return r[0]


@app.get("/api/run/{run_id}/account/{account}")
def account(run_id: str, account: str):
    tl = rows("SELECT e.event_id, e.ts, e.channel, e.type, e.payload, d.decision, d.risk, d.agent, d.reasoning, d.evidence "
              "FROM events e LEFT JOIN decisions d USING (run_id, event_id) WHERE e.run_id = %s AND e.account = %s ORDER BY e.ts",
              run_id, account)
    links = [dict(account=a, entity=f"{t}:{v}", confirmed=c, ring=r) for a, t, v, c, r in store.linked_accounts(run_id, account, 40)]
    inc = rows("SELECT * FROM incidents WHERE run_id = %s AND account = %s", run_id, account)
    return {"timeline": tl, "links": links, "incidents": inc}


@app.get("/api/run/{run_id}/graph")
def graph(run_id: str):
    inc = rows("SELECT incident_id, account, confirmed_at, ring_cluster, entities, linked_incidents FROM incidents WHERE run_id = %s "
               "ORDER BY confirmed_at", run_id)
    nodes, edges, seen = [], [], set()
    for i in inc:
        nid = f"inc:{i['incident_id']}"
        nodes.append({"id": nid, "label": f"{i['incident_id']}\n{i['account']}", "group": i["ring_cluster"] or "single", "kind": "incident"})
        for ent in i["entities"] or []:
            if ent not in seen:
                seen.add(ent)
                nodes.append({"id": ent, "label": ent.split(":", 1)[1][:22], "group": ent.split(":")[0], "kind": ent.split(":")[0]})
            edges.append({"from": nid, "to": ent})
    return {"nodes": nodes, "edges": edges, "incidents": inc}


@app.get("/api/run/{run_id}/proposals")
def proposals(run_id: str):
    return rows("SELECT * FROM pattern_proposals WHERE run_id = %s ORDER BY proposal_id", run_id)


class Review(BaseModel):
    approve: bool
    reviewer: str = "analyst"


@app.post("/api/run/{run_id}/proposals/{proposal_id}")
async def review(run_id: str, proposal_id: str, body: Review):
    p = rows("SELECT * FROM pattern_proposals WHERE run_id = %s AND proposal_id = %s", run_id, proposal_id)
    run = rows("SELECT patterns_dp FROM runs WHERE run_id = %s", run_id)
    if not p or not run:
        raise HTTPException(404)
    p = p[0]
    async with Meko() as m:
        conv = (await m.call("conversation_create", agent_id="analyst-agent", title=f"review {proposal_id}", datapack_id=run[0]["patterns_dp"]))["id"]
        if body.approve:
            await m.call("memory_promote", memory_ids=[p["memory_id"]], agent_id="analyst-agent", datapack_id=run[0]["patterns_dp"], conversation_id=conv)
        else:
            await m.call("memory_delete_by_id", memory_id=p["memory_id"], agent_id="analyst-agent", datapack_id=run[0]["patterns_dp"], conversation_id=conv)
        await m.call("conversation_add_message", conversation_id=conv, agent_id="analyst-agent", datapack_id=run[0]["patterns_dp"],
                     input=f"Review of {p['kind']} pattern {proposal_id}: {p['text']}",
                     output="APPROVED and promoted to collective memory" if body.approve else "REJECTED and forgotten",
                     reasoning=f"Human reviewer {body.reviewer} decided.")
    store.conn.execute("UPDATE pattern_proposals SET status = %s, decided_by = %s, decided_at = now() WHERE run_id = %s AND proposal_id = %s",
                       ("approved" if body.approve else "rejected", body.reviewer, run_id, proposal_id))
    return {"ok": True}


# ---------------------------------------------------------------- live replay
class LiveReq(BaseModel):
    world: str = "test_1"
    arm: str = "collective"
    pace: float = 0.35  # seconds to pause on each interesting decision


def public(d: dict) -> dict:
    t = d.get("_truth", {})
    return {k: v for k, v in d.items() if k != "_truth"} | {"truth": {"attack_id": t.get("attack_id"), "step": t.get("step"), "ring": t.get("ring"), "spray_of": t.get("spray_of")}}


async def _broadcast(msg):
    LIVE["history"].append(msg)
    for q in list(LIVE["subscribers"]):
        q.put_nowait(msg)


async def _live(req: LiveReq):
    run_id = f"live-{req.world}-{req.arm}"
    try:
        async with Meko() as m:
            mem = LocalMemory() if req.arm == "isolated" else MekoMemory(m, collective=req.arm in ("collective", "full"))
            eng = Engine(req.arm, req.world, mem, store, run_id, auto_approve=False)
            LIVE["engine"] = eng

            async def listen(kind, payload):
                if kind == "decision":
                    if payload["decision"] == "allow" and payload["risk"] < 0.05:
                        return
                    await _broadcast({"type": "decision", "run_id": run_id, "d": public(payload)})
                    await asyncio.sleep(req.pace)
                else:
                    await _broadcast({"type": "incident", "run_id": run_id, "incident": payload})
            eng.listeners.append(listen)
            await _broadcast({"type": "start", "run_id": run_id, "world": req.world, "arm": req.arm})
            await eng.run()
            met = score(eng)
            store.finish(run_id, {k: v for k, v in met.items() if k != "per_attack"})
            await _broadcast({"type": "done", "run_id": run_id, "metrics": {k: v for k, v in met.items() if k != "per_attack"}})
    except Exception as err:  # surface failures in the UI instead of silently dying
        await _broadcast({"type": "error", "message": f"{type(err).__name__}: {err}"})


@app.post("/api/live/start")
async def live_start(req: LiveReq):
    if LIVE["task"] and not LIVE["task"].done():
        raise HTTPException(409, "a live run is already in progress")
    LIVE["history"] = []
    LIVE["task"] = asyncio.create_task(_live(req))
    return {"run_id": f"live-{req.world}-{req.arm}"}


@app.get("/api/live/stream")
async def live_stream():
    q: asyncio.Queue = asyncio.Queue()
    for msg in LIVE["history"]:
        q.put_nowait(msg)
    LIVE["subscribers"].add(q)

    async def gen():
        try:
            while True:
                msg = await q.get()
                yield f"data: {json.dumps(msg, default=str)}\n\n"
        finally:
            LIVE["subscribers"].discard(q)
    return StreamingResponse(gen(), media_type="text/event-stream")
