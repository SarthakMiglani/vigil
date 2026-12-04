"""Claude investigator: the slow path for grey-zone, high-stakes decisions.

The coordinator calls it only when risk lands between step-up and freeze on an event that changes money or
credentials. Claude gets read-only tools over the same context the agents share (Meko case file and collective
memory, Postgres entity graph and timeline) and must return a verdict through `submit_verdict`. Its reasoning
becomes part of the decision trace, and its token use is recorded against the case in Meko.

Needs an Anthropic credential (ANTHROPIC_API_KEY or `ant auth login`). Without one the coordinator never calls it.
"""
from __future__ import annotations

import json
import os

import anthropic

MODEL = os.getenv("VIGIL_INVESTIGATOR_MODEL", "claude-opus-5-5")
LADDER = ["allow", "step_up", "hold", "freeze"]

SYSTEM = """You are the fraud investigator on Vigil, a team of detection agents protecting bank customers from account takeover.
The fast-path agents escalate a decision to you only when the risk is ambiguous and the action involves money or credentials.

Use the tools to gather evidence: the account's shared case file (signals other agents filed), collective memory (confirmed
attacker patterns and the ATO playbook), the entity graph (other accounts sharing devices, payees or IP ranges) and the
account's recent timeline. Then call submit_verdict exactly once.

Weigh both sides. A takeover victim should be stopped from losing money, but a real customer who travels, buys a new phone or
pays a new landlord should not be locked out. Prefer the lowest rung of the ladder that stops a plausible attacker:
allow < step_up (one-time code) < hold (pause and verify through a channel the attacker cannot control) < freeze.
If the case shows a weakly verified phone or email change, an MFA reset, or a phishing pattern, a one-time code proves nothing (rule R8).
Calibrated guidance (measured on calibration worlds held out from evaluation; small sample):
- At a contact-change request itself, a step-up pushed to the customer's known app is what defeats a SIM-swapper. Default to
  step_up there; most escalated requests are genuine customers.
- Hold only when the step-up channel itself is suspect: an unrecognised device logged in or was enrolled on the account in the
  last 48 hours (it could approve the push), the code channel is already compromised (earlier weak contact change or MFA reset
  in 72 hours), the caller's words contradict the request, or the caller is repeating within hours.
- Similarity to a known pretext is weak evidence on its own (1 in 9 such matches were attacks): genuine customers use the same
  ordinary wording. A known ring device having tried the password is moderate evidence: spraying touches many genuine accounts.
- For money movement or credential recovery after a weak contact change, hold or freeze.
Cite evidence by memory id or entity. Keep the rationale to three sentences a non-technical reviewer can follow."""

TOOLS = [
    {"name": "read_case_file", "description": "Risk signals other agents filed on this account in the shared Meko case file, oldest first.",
     "input_schema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "search_collective_memory", "description": "Search confirmed attacker patterns (IOCs, social-engineering pretexts) and the ATO playbook in Meko.",
     "input_schema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"], "additionalProperties": False}},
    {"name": "linked_accounts", "description": "Other accounts sharing a device, payee or /24 IP range with this account, and whether they are confirmed incidents.",
     "input_schema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "account_timeline", "description": "The account's last 30 events across all channels with the decisions taken.",
     "input_schema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "submit_verdict", "description": "Return the final decision. Call once, after gathering evidence.", "strict": True,
     "input_schema": {"type": "object", "additionalProperties": False, "required": ["decision", "confidence", "rationale", "evidence"],
                      "properties": {"decision": {"type": "string", "enum": LADDER},
                                     "confidence": {"type": "number"},
                                     "rationale": {"type": "string"},
                                     "evidence": {"type": "array", "items": {"type": "string"}}}}},
]


def available() -> bool:
    return bool(os.getenv("ANTHROPIC_API_KEY") or os.getenv("ANTHROPIC_AUTH_TOKEN"))


class Investigator:
    def __init__(self, max_turns: int = 6):
        self.client = anthropic.AsyncAnthropic()
        self.max_turns = max_turns
        self.usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0, "reviews": 0, "changed": 0}

    async def _tool(self, engine, e, d, name, args):
        if name == "read_case_file":
            case = await engine.mem.read_case("investigator", e)
            return [{"memory_id": c["id"], "agent": c["agent"], "ts": c["ts"], "kinds": c["kinds"], "p": round(c["p"], 2),
                     "cleared": bool(c.get("cleared")), "text": c["text"][:300]} for c in case]
        if name == "search_collective_memory":
            return await engine.mem.lookup_patterns("investigator", e, args["query"])
        if name == "linked_accounts" and engine.store:
            rows = engine.store.linked_accounts(engine.run_id, e["account"])
            return [{"account": r[0], "entity": f"{r[1]}:{r[2]}", "confirmed_incident": r[3], "ring": r[4]} for r in rows]
        if name == "account_timeline" and engine.store:
            rows = engine.store.account_timeline(engine.run_id, e["account"], e["ts"])
            return [{"ts": str(r[0]), "channel": r[1], "type": r[2], "ip": r[3], "device": r[4], "payee": r[5],
                     "amount": float(r[6]) if r[6] is not None else None, "decision": r[7]} for r in rows]
        return {"error": f"{name} unavailable"}

    async def review(self, engine, e, d) -> dict:
        public = {k: v for k, v in e.items() if k != "_truth"}
        brief = {"event": public, "fast_path": {k: d[k] for k in ("decision", "risk", "local_p", "fusion_p", "kinds")},
                 "evidence": d["evidence"]}
        messages = [{"role": "user", "content": "Review this escalated decision and call submit_verdict.\n" + json.dumps(brief, default=str)}]
        verdict = None
        self.usage["reviews"] += 1
        for _ in range(self.max_turns):
            try:
                resp = await self.client.beta.messages.create(
                    model=MODEL, max_tokens=4000, system=SYSTEM, tools=TOOLS, messages=messages,
                    output_config={"effort": "medium"}, betas=["server-side-fallback-2026-07-01"], fallbacks="default")
            except anthropic.APIError as err:  # never let the slow path break the fast path
                d["evidence"].append({"kind": "investigator", "detail": f"unavailable ({type(err).__name__}); fast-path decision kept"})
                return d
            self.usage["calls"] += 1
            self.usage["input_tokens"] += resp.usage.input_tokens
            self.usage["output_tokens"] += resp.usage.output_tokens
            await engine.mem.track_tokens(e["account"], "investigator", MODEL,
                                          {"input_tokens": resp.usage.input_tokens, "output_tokens": resp.usage.output_tokens})
            if resp.stop_reason == "refusal":
                break
            uses = [b for b in resp.content if b.type == "tool_use"]
            if not uses:
                messages.append({"role": "assistant", "content": resp.content})
                messages.append({"role": "user", "content": "Call submit_verdict now."})
                continue
            messages.append({"role": "assistant", "content": resp.content})
            results = []
            for b in uses:
                if b.name == "submit_verdict":
                    verdict = b.input
                    results.append({"type": "tool_result", "tool_use_id": b.id, "content": "recorded"})
                else:
                    out = await self._tool(engine, e, d, b.name, b.input)
                    results.append({"type": "tool_result", "tool_use_id": b.id, "content": json.dumps(out, default=str)[:6000]})
            if verdict:
                break
            messages.append({"role": "user", "content": results})
        if not verdict or verdict.get("decision") not in LADDER:
            return d
        if verdict["decision"] != d["decision"]:
            self.usage["changed"] += 1
        d["evidence"].append({"kind": "investigator", "weight": verdict.get("confidence", 0),
                              "detail": f"{d['decision']} → {verdict['decision']} ({verdict.get('confidence', 0):.0%} confident): {verdict['rationale']}"})
        d["investigated"] = True
        d["decision"] = verdict["decision"]
        return d
