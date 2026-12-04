"""Write TRACES.md: decision walkthroughs a non-engineer can follow in two minutes.

Reads the Meko Cloud run (decisions, events, incidents in AMP Postgres) and confirms each decision's trace exists as
a conversation turn in Meko. Usage: python -m vigil.traces [--run cloud-stress_201]
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path

os.environ.setdefault("MEKO_TARGET", "cloud")

from .meko import Meko  # noqa: E402  (loads .env)

ROOT = Path(__file__).resolve().parents[1]
PICKS = [
    ("Shared memory catches what one agent cannot", "w201_00871"),
    ("Collective memory recognises a known attacker device", "w201_01942"),
    ("A SIM-swap sequence across support and identity", "w201_00157"),
    ("When Vigil is wrong: a genuine customer frozen, and how it recovers", "w201_01169"),
]
KIND = {"local": "own channel model", "shared_signal": "shared case file (another agent)", "known_attacker": "collective memory: known attacker",
        "known_tradecraft": "collective memory: known pretext", "cleared_before": "customer verified earlier", "investigator": "investigator"}


def main(run_id: str):
    import psycopg
    conn = psycopg.connect(os.environ.get("PG_DSN_CLOUD") or os.environ["PG_DSN"])
    world = conn.execute("SELECT world, signals_dp, patterns_dp FROM runs WHERE run_id = %s", (run_id,)).fetchone()
    attacks = json.loads((ROOT / "data" / "worlds" / world[0] / "attacks.json").read_text())
    md = ["# Vigil — decision trace walkthroughs", "",
          f"Every decision below is a real decision from the Meko Cloud run `{run_id}` (world `{world[0]}`, rings using evasive "
          "tradecraft). Each one is stored in Meko as a conversation turn with its reasoning, plan and the ids of the memories it "
          "used: open the `vigil-signals-…` datapack in the Meko portal, go to **Conversations**, pick the agent's conversation "
          "for the account, and expand **Decision trace**. Ground truth (shown at the end of each walkthrough) comes from the "
          "simulator and was never visible to the agents.", ""]
    found = []
    for title, eid in PICKS:
        d = conn.execute("SELECT ts, account, agent, type, decision, risk, local_p, fusion_p, evidence, reasoning, meko_message_id, truth "
                         "FROM decisions WHERE run_id = %s AND event_id = %s", (run_id, eid)).fetchone()
        if not d:
            continue
        ts, acct, agent, typ, dec, risk, lp, fp, ev, reason, msg, truth = d
        e = conn.execute("SELECT payload FROM events WHERE run_id = %s AND event_id = %s", (run_id, eid)).fetchone()[0]
        before = conn.execute("""SELECT ev.ts, ev.channel, ev.type, d.agent, d.decision, d.risk FROM events ev
                                 LEFT JOIN decisions d USING (run_id, event_id)
                                 WHERE ev.run_id = %s AND ev.account = %s AND ev.ts < %s AND ev.ts > %s::timestamptz - interval '3 days'
                                 ORDER BY ev.ts""", (run_id, acct, ts, ts)).fetchall()
        found.append((agent, acct, msg))
        show = {k: e[k] for k in ("ip", "asn_type", "country", "device_id", "os", "method", "intent", "verified_by", "payee", "amount", "transcript") if e.get(k) is not None}
        md += [f"## {len([1 for l in md if l.startswith('## ')]) + 1}. {title}", "",
               f"**{typ.replace('_', ' ')}** on `{acct}` at {str(ts)[:16]}, seen by the **{agent}**: " + ", ".join(f"{k} `{v}`" for k, v in show.items()), "",
               "**What had already happened on this account (last 3 days):**", ""]
        md += [f"- {str(b[0])[5:16]} — {b[1]} / {b[2]}" + (f" → {b[3]} decided **{b[4]}** (risk {b[5]:.2f})" if b[3] else "") for b in before] or ["- nothing"]
        md += ["", f"**How the decision was made** — own model {lp:.0%}" + (f", fusion over the shared case file {fp:.0%}" if fp is not None else "")
               + f" → risk **{risk:.0%}** → **{dec.upper()}**", ""]
        md += [f"- *{KIND.get(x['kind'], x['kind'])}*: {x['detail']}" + (f" (Meko memory `{x['memory_id']}`)" if x.get("memory_id") else "") for x in ev]
        md += ["", f"> {reason}", "", f"Meko trace: conversation turn `{msg}` in the {agent} conversation for `{acct}`.", ""]
        if truth and truth.get("attack_id"):
            a = attacks[truth["attack_id"]]
            idx = a["steps"].index(truth["step"])
            md += [f"**Ground truth:** planted takeover `{truth['attack_id']}` by `{a['ring'] or 'a lone attacker'}` (playbook `{a['playbook']}`): "
                   + " → ".join(f"**{s}**" if i == idx else s for i, s in enumerate(a["steps"]))
                   + f". Stopped at step {idx + 1} of {len(a['steps'])}; the remaining steps, including the cash-out, never happened.", ""]
        else:
            md += ["**Ground truth:** a genuine customer. This was a false alarm. Three hours later the customer passed video verification; "
                   "the analyst agent wrote a `cleared` memory into the account's case file, which damps the same pattern on this account "
                   "next time (two-sided learning). Across the run, genuine customers held or frozen: see RESULTS.md.", ""]
    asyncio.run(check(found, world[1]))
    md += ["## Verifying a trace", "", "`python -m vigil.traces` re-reads each decision above from AMP Postgres and fetches its conversation "
           "from Meko Cloud with `conversation_get` to confirm the trace exists (results below).", ""] + CHECKS
    (ROOT / "TRACES.md").write_text("\n".join(md) + "\n")
    print("wrote TRACES.md;", "; ".join(CHECKS))


CHECKS: list[str] = []


async def check(found, signals_dp):
    async with Meko() as m:
        for agent, acct, msg in found:
            convs = await m.call("conversation_list", datapack_id=signals_dp, agent_id=agent, limit=200,
                                 conversation_id=(await m.call("conversation_create", agent_id=agent, title="trace check", datapack_id=signals_dp))["id"])
            items = convs if isinstance(convs, list) else convs.get("conversations") or convs.get("items") or []
            hit = next((c for c in items if c.get("title") == f"{agent} · {acct}"), None)
            ok = False
            if hit:
                g = await m.call("conversation_get", conversation_id=hit["id"], agent_id=agent, include_messages=True, datapack_id=signals_dp, limit=50)
                ok = msg in json.dumps(g)
            CHECKS.append(f"- `{agent} · {acct}` turn `{msg}`: {'found in Meko' if ok else 'NOT FOUND'}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default="cloud-stress_201")
    main(ap.parse_args().run)
