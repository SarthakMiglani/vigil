"""Vigil runtime: channel agents, case coordinator, analyst, and a world that reacts to decisions.

Arms
  isolated    each agent alone (channel model, own history only)            — no Meko
  shared      + Meko case files: agents read each other's signals, fusion model
  collective  + collective memory: confirmed IOCs on the entity graph, TTPs and playbook in Meko, analyst loop
  full        + Claude investigator on grey-zone, high-stakes decisions (needs ANTHROPIC_API_KEY)
"""
from __future__ import annotations

import heapq
import json
import math
import time
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

import joblib
import pandas as pd

from ..features import ChannelState, case_features, ip24, signal_kinds
from ..graph import RingGraph, entities
from ..train import AGENTS, CHANNEL_TO_AGENT

ROOT = Path(__file__).resolve().parents[2]
OTP_COMPROMISE = {"weak_kyc_change", "contact_change", "mfa_reset"}
STAKES = {"transfer", "payee_added", "contact_change", "support_contact", "password_reset", "mfa_reset"}
RULES = {"stuffing": "R1", "new_device": "R2", "weak_kyc_change": "R3", "contact_change": "R3", "password_reset": "R4",
         "mfa_reset": "R4", "new_payee": "R5", "test_transfer": "R5", "large_transfer": "R6", "risky_network": "R2"}
TTP_LOGIT = 3.0
CLEARED_LOGIT = -2.0


def logit(p):
    p = min(max(p, 1e-6), 1 - 1e-6)
    return math.log(p / (1 - p))


def sigmoid(x):
    return 1 / (1 + math.exp(-x))


class Models:
    def __init__(self, path=ROOT / "models" / "vigil.joblib"):
        b = joblib.load(path)
        self.channel, self.fusion, self.policy = b["channel"], b["fusion"], b["policy"]
        self.file_t, self.candidate_t = b["file_t"], b["candidate_t"]

    def local(self, agent, f):
        m = self.channel[agent]
        return float(m.predict_proba(pd.DataFrame([f])[m.feature_names_])[0, 1])

    def fuse(self, row):
        return float(self.fusion.predict_proba(pd.DataFrame([row])[self.fusion.feature_names_])[0, 1])


def summarize(agent, e, p, kinds):
    bits = [f"{e['type']}"]
    for k in ("device_id", "ip", "caller_ip", "payee", "amount", "asn_type", "country", "attempts", "method", "verified_by", "intent"):
        if e.get(k) is not None:
            bits.append(f"{k}={e[k]}")
    if e.get("transcript"):
        bits.append(f'transcript="{e["transcript"]}"')
    return f"RISK SIGNAL {e['account']} by {agent} at {e['ts']} (p={p:.2f}; {', '.join(kinds) or 'anomaly'}): " + " ".join(bits)


class Engine:
    def __init__(self, arm: str, world: str, memory, store=None, run_id=None, investigator=None, auto_approve=True):
        self.arm, self.world, self.mem, self.store = arm, world, memory, store
        self.run_id = run_id or f"{world}-{arm}"
        self.models = Models()
        d = ROOT / "data" / "worlds" / world
        self.events = json.loads((d / "events.json").read_text())
        self.profiles = json.loads((d / "profiles.json").read_text())
        self.attacks = json.loads((d / "attacks.json").read_text())
        self.states = {a: ChannelState(self.profiles, cs) for a, cs in AGENTS.items()}
        self.graph = RingGraph(self.profiles)
        self.investigator = investigator
        self.auto_approve = auto_approve
        self.policy = self.models.policy["isolated" if arm == "isolated" else "shared"]
        self.decisions: list[dict] = []
        self.incidents: list[dict] = []
        self.stopped: set[str] = set()
        self.stop_info: dict[str, dict] = {}
        self.otp_controlled: set[str] = set()
        self.cleared: dict[str, list] = defaultdict(list)
        self.proposals: list[dict] = []
        self.listeners = []  # dashboard hooks
        self.by_id = {e["event_id"]: e for e in self.events}
        self.transcripts: dict[str, set] = defaultdict(set)  # support wording -> accounts that used it (base rates)

    # ------------------------------------------------------------------ main loop
    async def run(self, delay: float = 0.0):
        meta = await self.mem.setup(self.run_id)
        if self.store:
            self.store.start_run(self.run_id, self.world, self.arm, "meko" if self.mem.shared else "none",
                                 meta.get("signals"), meta.get("patterns"))
        queue = [(e["ts"], i, e) for i, e in enumerate(self.events)]
        heapq.heapify(queue)
        seq = len(queue)
        t0 = time.time()
        while queue:
            _, _, e = heapq.heappop(queue)
            truth = e.get("_truth", {})
            if truth.get("attack_id") in self.stopped and e["channel"] != "case":
                continue
            if self.store and e["channel"] not in ("case", "feedback"):
                self.store.event(self.run_id, e, ip24(e.get("ip") or e.get("caller_ip")))
            if e["channel"] == "case":
                await self.on_incident(e)
                continue
            if e["channel"] == "feedback":
                await self.on_customer_verified(e)
                continue
            d = await self.decide(e)
            for fb in self.world_reacts(e, d):
                seq += 1
                heapq.heappush(queue, (fb["ts"], seq, fb))
            for fn in self.listeners:
                await fn("decision", d)
            if delay:
                import asyncio
                await asyncio.sleep(delay)
        if self.store:
            self.store.flush()
        return {"seconds": round(time.time() - t0, 1)}

    # ------------------------------------------------------------------ one event
    async def decide(self, e: dict) -> dict:
        t0 = time.perf_counter()
        agent = CHANNEL_TO_AGENT[e["channel"]]
        st = self.states[agent]
        f = st.features(e)
        p = self.models.local(agent, f)
        kinds = signal_kinds(e, f)
        evidence = [{"kind": "local", "detail": f"{agent} model p={p:.2f}" + (f" ({', '.join(kinds)})" if kinds else ""), "weight": round(p, 3)}]
        risk, fusion_p, case, patterns, ring = p, None, [], {"ttp": [], "playbook": []}, {"ring_hard": 0.0, "ring_soft": 0.0, "ring_hits": []}
        consult = p >= self.models.candidate_t or e["account"] in getattr(self.mem, "open_cases", set()) or e["account"] in self.cleared
        if self.arm != "isolated" and consult:
            case = await self.mem.read_case(agent, e)
            signals = [c for c in case if not c.get("cleared")]
            cleared = [c for c in case if c.get("cleared")]
            if self.mem.collective:
                ring = self.graph.score(e)
            # Context-only signals (account changes filed below the model threshold) inform R8 but not the fusion model,
            # which was trained on signals at or above the filing threshold.
            cf = case_features(e, agent, p, kinds, [c for c in signals if c["p"] >= self.models.file_t])
            row = {**cf, "ring_hard": ring["ring_hard"], "ring_soft": ring["ring_soft"], "agent_id": list(AGENTS).index(agent)}
            fusion_p = self.models.fuse(row)
            z = logit(fusion_p)
            for c in signals:
                if c["agent"] != agent:
                    evidence.append({"kind": "shared_signal", "detail": f"{c['agent']} @ {c['ts'][5:16]}: {', '.join(c['kinds']) or 'anomaly'} (p={c['p']:.2f})",
                                     "memory_id": c["id"], "weight": round(c["p"], 3)})
            for h in ring["ring_hits"]:
                evidence.append({"kind": "known_attacker", "detail": f"{h['entity']} used in confirmed {', '.join(h['incidents'])} ({h['ring']}) — R7",
                                 "weight": 1.0})
            if self.mem.collective and e["type"] == "support_contact" and f.get("intent_change"):
                patterns = await self.mem.lookup_patterns(agent, e, e.get("transcript", ""))
                if patterns["ttp"]:
                    top = patterns["ttp"][0]
                    strength = min(1.0, max(0.0, (top["raw"] - 0.5) / 0.25))
                    z = min(z + TTP_LOGIT * strength, max(z, logit(self.policy["freeze"]) - 0.01))  # alone: at most a hold
                    evidence.append({"kind": "known_tradecraft", "detail": f"pretext matches confirmed {top['incident']} (similarity {top['raw']:.2f}) — R7",
                                     "memory_id": top["id"], "weight": round(strength, 3)})
            if cleared and set(kinds) <= set(k for c in cleared for k in c["kinds"]) | {"risky_network", "new_device"}:
                z += CLEARED_LOGIT
                evidence.append({"kind": "cleared_before", "detail": f"customer verified a similar alert on {cleared[-1]['ts'][:10]}",
                                 "memory_id": cleared[-1]["id"], "weight": -1.0})
            risk = sigmoid(z)
            # R7 as a floor: a hard indicator (device or payee from a confirmed incident) means at least a step-up.
            # Measured across all 10 worlds, also forcing a freeze when another signal is present added no detection and cost
            # genuine customers, so anything beyond step-up is left to the fusion model.
            if ring["ring_hard"] >= 1.0 and risk < self.policy["step_up"]:
                risk = self.policy["step_up"]
                evidence.append({"kind": "playbook_floor", "weight": 1.0, "detail": "R7: known attacker infrastructure → at least step-up"})
        decision = self.ladder(e, risk, kinds, case)
        d = {"event_id": e["event_id"], "ts": e["ts"], "account": e["account"], "agent": agent, "type": e["type"], "decision": decision,
             "risk": round(risk, 4), "local_p": round(p, 4), "fusion_p": None if fusion_p is None else round(fusion_p, 4),
             "kinds": kinds, "evidence": evidence, "playbook": patterns.get("playbook", [])[:1], "_truth": e.get("_truth", {})}
        if self.investigator and decision in ("step_up", "hold") and e["type"] in STAKES:
            d = await self.investigator.review(self, e, d)
        d["reasoning"] = self.explain(d, e)
        if p >= self.models.file_t or (self.arm != "isolated" and set(kinds) & OTP_COMPROMISE):
            d["signal_memory_id"] = await self.mem.file_signal(agent, e, p, kinds, summarize(agent, e, p, kinds))
        if risk >= self.models.file_t or decision != "allow":
            d["meko_message_id"] = await self.mem.log_decision(agent, e, d)
        d["latency_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        self.decisions.append(d)
        if self.store and (consult or decision != "allow"):
            self.store.decision(self.run_id, d)
        return d

    def ladder(self, e, risk, kinds, case) -> str:
        if risk >= self.policy["freeze"]:
            return "freeze"
        if risk >= self.policy["step_up"]:
            # R8 applies only when an EARLIER signal suggests the code channel is already compromised. At the change itself,
            # a step-up pushed to the customer's known app is exactly what a SIM-swapper cannot pass.
            # Only for actions a one-time code would authorise, within 72h of the risky change.
            now = datetime.fromisoformat(e["ts"])
            prior = {k for c in case if not c.get("cleared") and now - datetime.fromisoformat(c["ts"]) <= timedelta(hours=72)
                     for k in c.get("kinds", [])}
            if self.arm != "isolated" and e["type"] != "support_contact" and (prior & OTP_COMPROMISE):
                return "hold"  # R8: the attacker may control the OTP channel
            if e["type"] in ("transfer", "payee_added") and risk >= (self.policy["step_up"] + self.policy["freeze"]) / 2:
                return "hold"
            return "step_up"
        return "allow"

    def explain(self, d, e) -> str:
        who = {"identity-agent": "The identity agent", "device-agent": "The device agent", "support-agent": "The support agent",
               "payments-agent": "The payments agent"}[d["agent"]]
        s = [f"{who} saw a {e['type'].replace('_', ' ')} on {e['account']} and its own model rated it {d['local_p']:.0%} risky"
             + (f" ({', '.join(f'{k} {RULES.get(k, '')}'.strip() for k in d['kinds'])})" if d["kinds"] else "") + "."]
        shared = [x for x in d["evidence"] if x["kind"] == "shared_signal"]
        if shared:
            s.append(f"In the shared case file, {len({x['detail'].split(' @')[0] for x in shared})} other agent(s) had already reported "
                     f"{len(shared)} signal(s): " + "; ".join(x["detail"] for x in shared[-3:]) + ".")
        for x in d["evidence"]:
            if x["kind"] in ("known_attacker", "known_tradecraft"):
                s.append("Collective memory: " + x["detail"] + ".")
            if x["kind"] == "playbook_floor":
                s.append("Playbook " + x["detail"] + ".")
            if x["kind"] == "cleared_before":
                s.append("But " + x["detail"] + ", so this pattern is damped.")
            if x["kind"] == "investigator":
                s.append("Investigator: " + x["detail"])
        s.append(f"Combined risk {d['risk']:.0%} → {d['decision'].upper()}"
                 + (" (R8: the one-time-code channel may be compromised, so a code is not enough)" if d["decision"] == "hold" else "") + ".")
        return " ".join(s)

    # ------------------------------------------------------------------ the world reacts
    def world_reacts(self, e, d):
        truth = e.get("_truth", {})
        agent = CHANNEL_TO_AGENT[e["channel"]]
        aid = truth.get("attack_id") if truth.get("stage") is not None else None
        dec = d["decision"]
        self.graph.observe(e)
        if e.get("transcript"):
            self.transcripts[e["transcript"].strip().lower()].add(e["account"])
        if self.store:
            for t, v in entities(e):
                self.store.edge(self.run_id, e["account"], t, v, e["ts"])
        if aid:
            # Step-up only stops an attacker who does not control the customer's one-time-code channel (R8).
            relayed = truth.get("otp_relay") or aid in self.otp_controlled  # phishing proxies relay codes; SIM swaps own them
            if dec in ("hold", "freeze") or (dec == "step_up" and not relayed):
                self.stopped.add(aid)
                self.stop_info[aid] = {"stage": truth["stage"], "step": truth["step"], "decision": dec, "agent": d["agent"],
                                       "event_id": e["event_id"], "ts": e["ts"], "n_stages": truth["n_stages"]}
                return []
            if truth.get("step") in ("support_change_phone", "support_change_email", "contact_change_email", "mfa_reset"):
                self.otp_controlled.add(aid)
            self.states[agent].observe(e, trusted=True)  # the attacker got through; the system now trusts this device
            return []
        self.states[agent].observe(e, trusted=True)
        if dec in ("hold", "freeze"):  # a real customer was inconvenienced; they prove it was them a few hours later
            return [{"ts": (datetime.fromisoformat(e["ts"]) + timedelta(hours=3)).isoformat(timespec="seconds"), "account": e["account"],
                     "channel": "feedback", "type": "customer_verified", "event_id": f"fb_{e['event_id']}", "ref": e["event_id"],
                     "kinds": d["kinds"], "_truth": {"attack_id": None}}]
        return []

    async def on_customer_verified(self, fb):
        self.cleared[fb["account"]].append(fb)
        if fb.get("ref") in self.by_id:
            self.graph.mark_good(fb["account"], self.by_id[fb["ref"]])
        await self.mem.record_cleared(fb["account"], fb["ts"], fb["kinds"],
                                      f"customer passed video KYC after a {'/'.join(fb['kinds']) or 'risk'} alert; it was them")

    # ------------------------------------------------------------------ analyst
    async def on_incident(self, e):
        inc = {"incident_id": e["attack_id"], "account": e["account"], "ts": e["ts"]}
        if not self.mem.collective:
            self.incidents.append(inc)
            return
        case = await self.mem.read_case("analyst-agent", e)
        flagged = [c["event"] for c in case if not c.get("cleared")]
        g = self.graph.confirm(e["attack_id"], e["account"], [{**x, "account": e["account"]} for x in flagged])
        inc.update(g)
        seq = " → ".join(dict.fromkeys(k for c in case if not c.get("cleared") for k in c["kinds"])) or "unknown"
        iocs = [x for x in g["entities"]]
        ioc_text = (f"IOC {e['attack_id']}: confirmed account takeover on {e['account']} ({g['ring']}). Attacker infrastructure: "
                    + (", ".join(iocs) or "none recorded") + ". Linked incidents: " + (", ".join(g["linked_incidents"]) or "none") + ".")
        transcripts = [c["text"].split('transcript="', 1)[1].rstrip('"') for c in case if 'transcript="' in c.get("text", "")]
        props = [{"kind": "ioc", "text": ioc_text}]
        confirmed = {i["account"] for i in self.incidents} | {e["account"]}
        transcripts = [t for t in transcripts if not (self.transcripts.get(t.strip().lower(), set()) - confirmed)]
        inc["ttp_skipped_common_wording"] = len(transcripts) == 0 and any('transcript="' in c.get("text", "") for c in case)
        if transcripts:
            props.append({"kind": "ttp", "text": f"TTP {e['attack_id']}: social-engineering pretext used on support: \"{transcripts[0]}\". "
                                                 f"Sequence: {seq}."})
        ids = []
        for i, pr in enumerate(props):
            mid = await self.mem.write_pattern(pr["kind"], e["attack_id"], pr["text"], {"ring_cluster": g["ring"], "entities": iocs})
            pr.update(proposal_id=f"{e['attack_id']}-{pr['kind']}", incident_id=e["attack_id"], memory_id=mid,
                      status="approved" if self.auto_approve else "pending", decided_by="auto-policy" if self.auto_approve else None,
                      decided_at=e["ts"] if self.auto_approve else None)
            self.proposals.append(pr)
            ids.append(mid)
            if self.store:
                self.store.proposal(self.run_id, pr)
        inc["pattern_memory_id"], inc["ttp_memory_id"] = ids[0], (ids[1] if len(ids) > 1 else None)
        if self.auto_approve:
            # TTPs stay as searchable memories (semantic match on pretexts); IOCs are promoted to collective memory.
            try:
                await self.mem.promote([ids[0]], e["attack_id"])
            except RuntimeError as err:
                inc["promote_error"] = str(err)[:200]
        inc["report_artifact"] = await self.mem.save_report(e["attack_id"], self.case_report(e, case, g))
        self.incidents.append(inc)
        if self.store:
            self.store.incident(self.run_id, {**inc, "ring": g["ring"]})
        for fn in self.listeners:
            await fn("incident", inc)

    def case_report(self, e, case, g) -> str:
        ds = [d for d in self.decisions if d["account"] == e["account"]][-12:]
        lines = [f"# Incident {e['attack_id']} — {e['account']}", "", f"Confirmed {e['ts']}. Ring attribution: {g['ring']}.",
                 f"Linked incidents: {', '.join(g['linked_incidents']) or 'none'}.", "", "## Attacker infrastructure",
                 *[f"- {x}" for x in g["entities"]], "", "## Signals in the case file",
                 *[f"- {c['ts']} {c['agent']}: {', '.join(c['kinds'])} (p={c['p']:.2f})" for c in case if not c.get("cleared")], "",
                 "## Decisions", *[f"- {d['ts']} {d['agent']} {d['type']} → **{d['decision']}** (risk {d['risk']:.2f})" for d in ds]]
        return "\n".join(lines)
