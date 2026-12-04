"""Claude investigator through Claude Code (`claude -p`), billed to the user's Claude plan instead of API credits.

Same role as investigator.Investigator, without a tool loop: Vigil gathers the evidence itself (shared case file and
collective memory from Meko, linked accounts and timeline from Postgres), hands Claude one brief, and reads back a JSON
verdict. Claude Code runs headless in an empty folder with every tool disabled, so it can only read the brief and answer.

Needs the Claude Code CLI signed in to a Claude subscription (`claude`, then sign in once).
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import tempfile

from .investigator import LADDER, SYSTEM

# Settings this process may have inherited from another Claude client; the CLI must use its own sign-in.
SCRUB = ("ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
         "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_SSE_PORT")
VERDICT = """Return ONLY a JSON object, no prose around it:
{"decision": "allow" | "step_up" | "hold" | "freeze", "confidence": 0.0-1.0, "rationale": "<= 3 plain sentences", "evidence": ["memory id or entity", ...]}"""


def available() -> bool:
    return shutil.which("claude") is not None


class ClaudeCodeInvestigator:
    def __init__(self, timeout: float = 120.0):
        self.bin = shutil.which("claude")
        self.timeout = timeout
        self.workdir = tempfile.mkdtemp(prefix="vigil-investigator-")
        self.env = {k: v for k, v in os.environ.items() if k not in SCRUB and not k.startswith("CLAUDE_CODE_")}
        self.usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0, "reviews": 0, "changed": 0, "failed": 0, "backend": "claude-code"}

    async def _gather(self, engine, e, d) -> dict:
        case = await engine.mem.read_case("investigator", e)
        brief = {"event": {k: v for k, v in e.items() if k != "_truth"},
                 "fast_path": {k: d[k] for k in ("decision", "risk", "local_p", "fusion_p", "kinds")},
                 "evidence_so_far": d["evidence"],
                 "case_file": [{"memory_id": c["id"], "agent": c["agent"], "ts": c["ts"], "kinds": c["kinds"], "p": round(c["p"], 2),
                                "cleared": bool(c.get("cleared")), "text": c["text"][:280]} for c in case][-15:]}
        if e.get("transcript"):
            brief["collective_memory_matches"] = await engine.mem.lookup_patterns("investigator", e, e["transcript"])
        if engine.store:
            brief["linked_accounts"] = [{"account": a, "entity": f"{t}:{v}", "confirmed_incident": c, "ring": r}
                                        for a, t, v, c, r in engine.store.linked_accounts(engine.run_id, e["account"], 15)]
            brief["timeline"] = [{"ts": str(r[0]), "channel": r[1], "type": r[2], "device": r[4], "payee": r[5],
                                  "amount": float(r[6]) if r[6] is not None else None, "decision": r[7]}
                                 for r in engine.store.account_timeline(engine.run_id, e["account"], e["ts"], 20)]
        return brief

    async def _ask(self, prompt: str) -> dict | None:
        proc = await asyncio.create_subprocess_exec(
            self.bin, "-p", prompt, "--output-format", "json", "--append-system-prompt", SYSTEM, "--max-turns", "1",
            "--disallowedTools", "Bash,Edit,Write,Read,Glob,Grep,WebFetch,WebSearch,NotebookEdit,Task,Agent",
            cwd=self.workdir, env=self.env, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), self.timeout)
        except asyncio.TimeoutError:
            proc.kill()
            return None
        try:
            res = json.loads(out.decode())
        except json.JSONDecodeError:
            return None
        u = res.get("usage") or {}
        self.last = {"input_tokens": u.get("input_tokens", 0) + u.get("cache_read_input_tokens", 0) + u.get("cache_creation_input_tokens", 0),
                     "output_tokens": u.get("output_tokens", 0)}
        self.usage["calls"] += 1
        self.usage["input_tokens"] += u.get("input_tokens", 0) + u.get("cache_read_input_tokens", 0) + u.get("cache_creation_input_tokens", 0)
        self.usage["output_tokens"] += u.get("output_tokens", 0)
        if res.get("is_error") or res.get("subtype") != "success":
            return {"_error": res.get("result") or res.get("terminal_reason")}
        m = re.search(r"\{.*\}", res.get("result", ""), re.S)
        try:
            return json.loads(m.group(0)) if m else None
        except json.JSONDecodeError:
            return None

    async def review(self, engine, e, d) -> dict:
        self.usage["reviews"] += 1
        brief = await self._gather(engine, e, d)
        verdict = await self._ask("Review this escalated decision. " + VERDICT + "\n\nCASE:\n" + json.dumps(brief, default=str))
        if not verdict or verdict.get("_error") or verdict.get("decision") not in LADDER:
            self.usage["failed"] += 1
            why = (verdict or {}).get("_error") or "no valid verdict"
            d["evidence"].append({"kind": "investigator", "detail": f"unavailable ({str(why)[:80]}); fast-path decision kept"})
            return d
        await engine.mem.track_tokens(e["account"], "investigator", "claude-code (subscription)",
                                      self.last)
        if verdict["decision"] != d["decision"]:
            self.usage["changed"] += 1
        conf = float(verdict.get("confidence", 0) or 0)
        d["evidence"].append({"kind": "investigator", "weight": conf,
                              "detail": f"{d['decision']} → {verdict['decision']} ({conf:.0%} confident): {verdict.get('rationale', '')}"})
        d["investigated"] = True
        d["decision"] = verdict["decision"]
        return d


class CachedInvestigator(ClaudeCodeInvestigator):
    """Investigator verdicts written by Claude offline, replayed deterministically.

    review() applies a verdict from data/verdicts/<world>.json when one exists for the event; otherwise it keeps the
    fast-path decision and saves the full brief to out/<world>/full/pending_reviews.json for Claude to review. Rerun until
    nothing is pending (a verdict can change what happens next, which can raise new escalations).
    """

    def __init__(self, world: str, root):
        super().__init__()
        self.usage["backend"] = "cached verdicts (Claude, reviewed offline)"
        self.path = root / "data" / "verdicts" / f"{world}.json"
        self.verdicts = json.loads(self.path.read_text()) if self.path.exists() else {}
        self.pending: list[dict] = []
        self.pending_path = root / "out" / world / "full" / "pending_reviews.json"

    async def review(self, engine, e, d) -> dict:
        self.usage["reviews"] += 1
        v = self.verdicts.get(e["event_id"])
        if not v:
            self.pending.append({"event_id": e["event_id"], "brief": await self._gather(engine, e, d)})
            self.pending_path.parent.mkdir(parents=True, exist_ok=True)
            self.pending_path.write_text(json.dumps(self.pending, indent=1, default=str))
            return d
        if v["decision"] != d["decision"]:
            self.usage["changed"] += 1
        d["evidence"].append({"kind": "investigator", "weight": v.get("confidence", 0),
                              "detail": f"{d['decision']} → {v['decision']} ({v.get('confidence', 0):.0%} confident): {v['rationale']}"})
        d["investigated"] = True
        d["decision"] = v["decision"]
        return d
