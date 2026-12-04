"""Meko Cloud run: AMP Postgres + one collective run + the self-learning loop.

  MEKO_TARGET=cloud python -m vigil.cloud --world test_1 [--amp] [--selflearn-only RUN_ID]

Uses the Meko Cloud free allowance (one-time on Free: ~1,000 memory searches, 1,000 context searches,
1,000 conversation turns, 10 datapacks ever). A collective run on one ~2,300-event world uses roughly
150-250 memory searches, 20-60 context searches and 60-120 conversation turns.

--amp creates a Postgres database (AMP) in the run's patterns datapack, reachable only from this machine's
public IP (/32), and points the Vigil store at it: events, decisions, entity graph and incidents then live
inside the Meko datapack next to its memory.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path

os.environ.setdefault("MEKO_TARGET", "cloud")
os.environ.setdefault("VIGIL_REUSE_DATAPACKS", "1")

from .meko import Meko  # noqa: E402  (loads .env)

ROOT = Path(__file__).resolve().parents[1]


async def create_amp(m: Meko, datapack_id: str, my_ip: str) -> str:
    conv = (await m.call("conversation_create", agent_id="orchestrator", title="AMP setup", datapack_id=datapack_id))["id"]
    budget = await m.call("amp_core_budget", datapack_id=datapack_id, conversation_id=conv)
    print("AMP budget:", budget)
    import secrets
    password = secrets.token_urlsafe(18)
    cl = await m.call("amp_cluster_create", name="vigil-context", datapack_id=datapack_id, with_writer=True,
                      password=password, connectivity_mode="ingress_external", allowed_cidrs=[f"{my_ip}/32"], conversation_id=conv)
    print("cluster:", cl.get("id"), cl.get("name"))
    cluster_id = cl.get("cluster_id") or cl.get("id") or (cl.get("cluster") or {}).get("id")
    branch_id = (cl.get("default_branch") or {}).get("branch_id")
    password = cl.get("cloud_admin_password") or password
    for _ in range(60):
        comps = await m.call("amp_compute_list", cluster_id=cluster_id, branch_id=branch_id, datapack_id=datapack_id, conversation_id=conv)
        items = comps if isinstance(comps, list) else comps.get("computes") or comps.get("items") or []
        ready = [c for c in items if c.get("address") or c.get("host")]
        if ready:
            c = ready[0]
            user = c.get("login_user") or "cloud_admin"
            dsn = f"postgresql://{user}:{password}@{c['address']}/postgres?sslmode=require"
            with open(ROOT / ".env", "a") as f:
                f.write(f"PG_DSN_CLOUD={dsn}\n")
            print("AMP ready at", host, "(DSN saved to .env as PG_DSN_CLOUD)")
            return dsn
        await asyncio.sleep(10)
    raise RuntimeError("AMP endpoint did not come up in 10 minutes")


async def selflearn(m: Meko, patterns_dp: str, run_id: str, last="7d", max_fixes=4):
    """Close context gaps the way an analyst would, then prove it with selflearning_verify.

    A weak pretext search is not automatically an attack pattern: most come from genuine customers. For each weak search the
    analyst checks, in the AMP Postgres event log, who used that wording. Wording used on accounts later confirmed as taken
    over becomes a TTP; wording that genuine customers use becomes known-good context (with its base rate), so agents can
    tell an ordinary request from a ring's pretext instead of searching into a void.
    """
    from .runtime.store import Store
    db = Store()
    conv = (await m.call("conversation_create", agent_id="analyst-agent", title="self-learning review", datapack_id=patterns_dp))["id"]
    status = await m.call("selflearning_status", datapack_id=patterns_dp, last=last, conversation_id=conv)
    todo = next((t for t in status.get("todos", []) if t["id"] == "add_context"), None)
    print("quality before:", status.get("quality"))
    fixed = []
    for ex in (todo or {}).get("examples", [])[:max_fixes]:
        wording = ex["label"]
        rows = db.conn.execute("""
            SELECT ev.account, (i.incident_id IS NOT NULL) AS attacked
            FROM events ev LEFT JOIN incidents i ON i.run_id = ev.run_id AND i.account = ev.account
            WHERE ev.run_id = %s AND ev.type = 'support_contact' AND ev.payload->>'transcript' LIKE %s""",
            (run_id, wording.rstrip(".").split(",")[0] + "%")).fetchall()
        attacked = sorted({a for a, x in rows if x})
        genuine = sorted({a for a, x in rows if not x})
        if attacked and not genuine:
            kind, text = "ttp", (f"TTP (self-learning review): support pretext \"{wording}\" was used on accounts later confirmed as "
                                 f"taken over ({', '.join(attacked)}). Treat reuse as known tradecraft (R7).")
        else:
            kind, text = "known_good", (f"COMMON support request wording: \"{wording}\". Used by {len(genuine)} genuine customers in this "
                                        f"period" + (f" and also seen on {len(attacked)} account(s) later taken over" if attacked else "")
                                        + ". Generic wording carries little evidence either way: judge the request by verification "
                                        "strength and the rest of the case file, not by its words.")
        await m.call("memory_add", text=text, agent_id="analyst-agent", datapack_id=patterns_dp, conversation_id=conv,
                     metadata={"kind": kind, "source": "self-learning", "log_id": ex["log_id"], "genuine_accounts": len(genuine),
                               "attacked_accounts": len(attacked)})
        await asyncio.sleep(3)  # let indexing catch up before the replay
        res = await m.call("selflearning_verify", datapack_id=patterns_dp, log_id=ex["log_id"], conversation_id=conv)
        if res.get("indexing"):
            await asyncio.sleep(10)
            res = await m.call("selflearning_verify", datapack_id=patterns_dp, log_id=ex["log_id"], conversation_id=conv)
        fixed.append({"wording": wording, "searches": ex.get("count"), "classified_as": kind, "genuine_accounts": len(genuine),
                      "attacked_accounts": len(attacked), "outcome": res.get("outcome"),
                      "before": res.get("before") or res.get("baseline"), "after": res.get("after") or res.get("latest_run")})
        print("verify:", {k: fixed[-1][k] for k in ("wording", "classified_as", "outcome")})
    after = await m.call("selflearning_status", datapack_id=patterns_dp, last=last, conversation_id=conv)
    print("quality after:", after.get("quality"))
    return {"before": status.get("quality"), "after": after.get("quality"), "fixed": fixed}


async def main(a):
    from .run import run_arm
    if a.selflearn_only:
        os.environ["PG_DSN"] = os.environ["PG_DSN_CLOUD"]
        from .runtime.store import Store
        run = Store().conn.execute("SELECT patterns_dp FROM runs WHERE run_id = %s", (f"cloud-{a.world}",)).fetchone()
        async with Meko() as m:
            sl = await selflearn(m, run[0], f"cloud-{a.world}")
        (ROOT / "out" / "cloud_selflearning.json").write_text(json.dumps(sl, indent=1, default=str))
        return
    if os.getenv("PG_DSN_CLOUD"):
        os.environ["PG_DSN"] = os.environ["PG_DSN_CLOUD"]  # AMP already provisioned
        print("using existing AMP Postgres")
    elif a.amp:
        import urllib.request
        my_ip = urllib.request.urlopen("https://api.ipify.org", timeout=10).read().decode().strip()
        async with Meko() as m:
            boot = (await m.call("conversation_create", agent_id="orchestrator", title="vigil cloud boot"))["id"]
            found = await m.call("datapack_list", query="vigil-context-db", conversation_id=boot)
            dp = found[0]["datapack_id"] if found else (await m.call("datapack_create", name="vigil-context-db", conversation_id=boot))["datapack_id"]
            os.environ["PG_DSN"] = await create_amp(m, dp, my_ip)
    met = await run_arm(a.world, "collective", use_store=True, run_id=f"cloud-{a.world}")
    (ROOT / "out" / "cloud_metrics.json").write_text(json.dumps(met, indent=1, default=str))
    from .runtime.store import Store
    run = Store().conn.execute("SELECT patterns_dp, signals_dp FROM runs WHERE run_id = %s", (f"cloud-{a.world}",)).fetchone()
    async with Meko() as m:
        sl = await selflearn(m, run[0], f"cloud-{a.world}")
    (ROOT / "out" / "cloud_selflearning.json").write_text(json.dumps(sl, indent=1, default=str))
    print("Open the Meko portal → datapacks", run, "→ Conversations (decision traces), Memories, Learnings, Self-learning, Observe.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--world", default="test_1")
    ap.add_argument("--amp", action="store_true")
    ap.add_argument("--selflearn-only", action="store_true")
    asyncio.run(main(ap.parse_args()))
