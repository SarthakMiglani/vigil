"""Shared context for the agents.

MekoMemory     — the real thing. Two datapacks:
                   signals  : one case file (a conversation) per account; every agent files risk signals into it
                              with memory_add(run_id = case id) and reads it back with memory_search(run_id = case id).
                              Decisions are logged as conversation turns with reasoning, plan and evidence ids.
                   patterns : the ATO playbook (knowledge base), confirmed attacker IOCs and TTPs written by the analyst,
                              promoted to collective memory after review, incident reports as artifacts.
LocalMemory    — the isolated baseline: each agent remembers only what it filed itself. No Meko.
"""
from __future__ import annotations

import base64
import os
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from ..meko import Meko

ROOT = Path(__file__).resolve().parents[2]
TTP_RAW_MIN = 0.55  # calibrated: paraphrased ring scripts 0.57-0.78, closest legitimate transcript 0.50


class LocalMemory:
    shared = False
    collective = False

    def __init__(self):
        self.case: dict[str, list] = defaultdict(list)
        self.calls = {}

    async def setup(self, run_id):
        return {}

    async def file_signal(self, agent, e, p, kinds, summary):
        self.case[e["account"]].append({"agent": agent, "ts": e["ts"], "p": p, "kinds": kinds, "event_id": e["event_id"],
                                        "id": f"local:{e['event_id']}", "text": summary, "event": e})
        return f"local:{e['event_id']}"

    async def read_case(self, agent, e):
        return [c for c in self.case[e["account"]] if c["agent"] == agent]

    async def lookup_patterns(self, agent, e, query):
        return {"ttp": [], "playbook": []}

    async def log_decision(self, agent, e, d):
        return None

    async def record_cleared(self, account, ts, kinds, note):
        return None

    async def track_tokens(self, *a, **k):
        return None


class MekoMemory:
    shared = True

    def __init__(self, meko: Meko, collective: bool, signals_dp=None, patterns_dp=None):
        self.m = meko
        self.collective = collective
        self.sig_dp, self.pat_dp = signals_dp, patterns_dp
        self._case: dict[str, str] = {}
        self._conv: dict[tuple, str] = {}
        self.open_cases: set[str] = set()
        self._version: dict[str, int] = {}   # bumps whenever something is filed into a case
        self._cache: dict[str, tuple] = {}   # account -> (version read, results)

    @property
    def calls(self):
        return dict(self.m.calls)

    async def setup(self, run_id: str, fresh=True):
        boot = (await self.m.call("conversation_create", agent_id="orchestrator", title=f"vigil run {run_id}"))["id"]
        if fresh or not self.sig_dp:
            for attr, name, desc in (("sig_dp", "signals", "Vigil risk signals: one case file per account, decision traces"),
                                     ("pat_dp", "patterns", "Vigil collective memory: ATO playbook, confirmed attacker IOCs and TTPs, incident reports")):
                stamp = time.strftime("%m%d%H%M%S")
                if os.getenv("VIGIL_REUSE_DATAPACKS"):  # Meko Cloud: datapack creations are limited for the life of the account
                    found = await self.m.call("datapack_list", query=f"vigil-{name}-{run_id}", conversation_id=boot)
                    if found:
                        setattr(self, attr, found[0]["datapack_id"])
                        continue
                c = await self.m.call("datapack_create", name=f"vigil-{name}-{run_id}-{stamp}"[:60], conversation_id=boot)
                setattr(self, attr, c["datapack_id"])
                await self.m.call("datapack_update", datapack_id=c["datapack_id"], description=desc, conversation_id=boot)
        setup = await self.conv("orchestrator", "setup", self.pat_dp)
        await self.upload_kb(ROOT / "kb" / "ato_playbook.md", setup)
        return {"signals": self.sig_dp, "patterns": self.pat_dp}

    async def upload_kb(self, path: Path, conv: str):
        """Local Meko reads the file from disk; Meko Cloud takes it through a presigned upload."""
        tools = {t.name for t in (await self.m.session.list_tools()).tools}
        if "knowledgebase_upload_file" in tools:
            return await self.m.call("knowledgebase_upload_file", path=str(path), datapack_id=self.pat_dp, agent_id="orchestrator",
                                     conversation_id=conv)
        import asyncio
        import hashlib
        import httpx2
        data = path.read_bytes()
        res = await self.m.call("knowledgebase_upload_document", filename=path.name, size=len(data),
                                content_hash=hashlib.sha256(data).hexdigest(), content_head_base64=base64.b64encode(data[:3072]).decode(),
                                datapack_id=self.pat_dp, agent_id="orchestrator", conversation_id=conv)
        if res.get("already_uploaded"):
            return res
        url, fields = res.get("url"), res.get("fields") or {}
        async with httpx2.AsyncClient(timeout=60) as http:
            r = await http.post(url, data=fields, files={"file": (path.name, data, "text/markdown")})
            r.raise_for_status()
        key = res.get("key") or res.get("document_key") or fields.get("key")
        for _ in range(30):
            st = await self.m.call("knowledgebase_document_status", document_key=key, datapack_id=self.pat_dp, conversation_id=conv)
            if st.get("state") in ("completed", "failed", "abandoned", "oversized"):
                return st
            await asyncio.sleep(4)
        return st

    async def conv(self, agent, key, dp=None):
        dp = dp or self.sig_dp
        k = (agent, key, dp)
        if k not in self._conv:
            self._conv[k] = (await self.m.call("conversation_create", agent_id=agent, title=f"{agent} · {key}", datapack_id=dp,
                                               metadata={"key": key}))["id"]
        return self._conv[k]

    async def case_id(self, account):
        if account not in self._case:
            self._case[account] = (await self.m.call("conversation_create", agent_id="case-file", title=f"case file {account}",
                                                     datapack_id=self.sig_dp, metadata={"account": account}))["id"]
        return self._case[account]

    # ---- case files
    async def file_signal(self, agent, e, p, kinds, summary):
        res = await self.m.call("memory_add", text=summary, agent_id=agent, datapack_id=self.sig_dp,
                                conversation_id=await self.case_id(e["account"]),
                                metadata={"kind": "risk_signal", "account": e["account"], "ts": e["ts"], "p": round(p, 4),
                                          "kinds": kinds, "event_id": e["event_id"], "event_type": e["type"],
                                          "device_id": e.get("device_id"), "ip": e.get("ip") or e.get("caller_ip"), "payee": e.get("payee")})
        self.open_cases.add(e["account"])
        self._version[e["account"]] = self._version.get(e["account"], 0) + 1
        r = res.get("results") or [{}]
        return r[0].get("id")

    async def read_case(self, agent, e, limit=40):
        """Read the account's case file from Meko. Re-read only when something new was filed since the last read."""
        acct = e["account"]
        if acct not in self.open_cases:
            return []
        ver = self._version.get(acct, 0)
        if self._cache.get(acct, (None,))[0] != ver:
            res = await self.m.call("memory_search", query=f"risk signals {acct}", agent_id=agent, limit=limit,
                                    run_id=await self.case_id(acct), datapack_id=self.sig_dp, conversation_id=await self.case_id(acct))
            items = []
            for r in res.get("results", []):
                md = r.get("metadata") or {}
                if md.get("kind") == "cleared":
                    items.append({"cleared": True, "ts": md["ts"], "kinds": md.get("kinds", []), "id": r["id"], "text": r["memory"],
                                  "agent": "analyst-agent", "p": 0.0})
                elif md.get("kind") == "risk_signal":
                    items.append({"agent": r.get("agent_id") or md.get("meko_agent_id"), "ts": md["ts"], "p": md.get("p", 0.0),
                                  "kinds": md.get("kinds", []), "event_id": md.get("event_id"), "id": r["id"], "text": r["memory"],
                                  "event": {"device_id": md.get("device_id"), "ip": md.get("ip"), "payee": md.get("payee"), "account": md.get("account"), "ts": md.get("ts")}})
            self._cache[acct] = (ver, items)
        return sorted((c for c in self._cache[acct][1] if c["ts"] < e["ts"]), key=lambda x: x["ts"])

    # ---- collective memory
    async def lookup_patterns(self, agent, e, query):
        if not self.collective:
            return {"ttp": [], "playbook": []}
        res = await self.m.call("context_search", query=query, agent_id=agent, limit=6, datapack_id=self.pat_dp,
                                conversation_id=await self.conv(agent, "pattern-lookups", self.pat_dp))
        b = res.get("results", {}) if isinstance(res, dict) else {}
        ttp, playbook = [], []
        for r in b.get("memory", []):
            md = r.get("metadata") or {}
            if md.get("kind") == "ttp" and r.get("raw_similarity_score", 0) >= TTP_RAW_MIN:
                ttp.append({"id": r["id"], "incident": md.get("incident"), "ring": md.get("ring_cluster"), "raw": r["raw_similarity_score"],
                            "score": r.get("score"), "text": r["memory"]})
        for k in b.get("knowledge_base", []):
            txt = k.get("chunk_text", "")
            mf = k.get("metadata_filters") or {}
            if txt.startswith("TTP ") and mf.get("source") == "memory":
                # promoted TTPs come back from the shared knowledge layer; distance is cosine distance
                raw = 1 - k.get("distance", 1)
                if raw >= TTP_RAW_MIN:
                    ttp.append({"id": mf.get("memory_id"), "incident": txt.split()[1].rstrip(":"), "ring": None, "raw": raw,
                                "score": k.get("rerank_score"), "text": txt, "collective": True})
            elif txt and mf.get("source") != "memory":
                playbook.append(txt[:400])
        ttp.sort(key=lambda x: -x["raw"])
        return {"ttp": ttp[:3], "playbook": playbook[:2], "match_quality": res.get("match_quality")}

    async def write_pattern(self, kind, incident, text, metadata):
        cid = await self.conv("analyst-agent", incident, self.pat_dp)
        res = await self.m.call("memory_add", text=text, agent_id="analyst-agent", datapack_id=self.pat_dp, conversation_id=cid,
                                metadata={"kind": kind, "incident": incident, **metadata})
        return (res.get("results") or [{}])[0].get("id")

    async def promote(self, memory_ids, incident):
        cid = await self.conv("analyst-agent", incident, self.pat_dp)
        return await self.m.call("memory_promote", memory_ids=[m for m in memory_ids if m], agent_id="analyst-agent",
                                 datapack_id=self.pat_dp, conversation_id=cid)

    async def record_cleared(self, account, ts, kinds, note):
        """Two-sided learning: a freeze the customer proved was them becomes a memory that damps the same pattern next time."""
        self.open_cases.add(account)
        self._version[account] = self._version.get(account, 0) + 1
        return (await self.m.call("memory_add", text=f"CLEARED {account} at {ts}: {note}", agent_id="analyst-agent", datapack_id=self.sig_dp,
                                  conversation_id=await self.case_id(account),
                                  metadata={"kind": "cleared", "account": account, "ts": ts, "kinds": kinds}))

    async def save_report(self, incident, markdown: str):
        cid = await self.conv("analyst-agent", incident, self.pat_dp)
        res = await self.m.call("artifact_put", filename=f"{incident}_case_report.md", content_type="text/markdown",
                                content_base64=base64.b64encode(markdown.encode()).decode(), agent_id="analyst-agent",
                                datapack_id=self.pat_dp, conversation_id=cid)
        h = res.get("content_hash") or res.get("hash") or (res.get("data") or {}).get("content_hash")
        if h:
            await self.m.call("memory_add", text=f"Case report for incident {incident} is stored as artifact {h}", agent_id="analyst-agent",
                              datapack_id=self.pat_dp, conversation_id=cid, metadata={"kind": "report_pointer", "incident": incident, "artifact": h})
        return h

    async def log_decision(self, agent, e, d):
        public = {k: v for k, v in e.items() if k != "_truth"}
        res = await self.m.call(
            "conversation_add_message", conversation_id=await self.conv(agent, e["account"]), agent_id=agent, datapack_id=self.sig_dp,
            input=f"{e['type']} on {e['account']} at {e['ts']}: {public}",
            output=f"{d['decision'].upper()} — risk {d['risk']:.2f}",
            reasoning=d["reasoning"],
            plan=[f"[{x['kind']}] {x['detail']}" for x in d["evidence"]][:12],
            metadata={"event_id": e["event_id"], "decision": d["decision"], "risk": d["risk"], "local_p": d["local_p"],
                      "fusion_p": d.get("fusion_p"), "case_file": self._case.get(e["account"]),
                      "evidence_memory_ids": [x["memory_id"] for x in d["evidence"] if x.get("memory_id")]})
        return res.get("message_id")

    async def track_tokens(self, account, agent, model, usage: dict):
        return await self.m.call("track_token_usage", conversation_id=await self.conv(agent, account), name=f"{agent} llm call",
                                 input_tokens=usage.get("input_tokens", 0), output_tokens=usage.get("output_tokens", 0),
                                 total_tokens=usage.get("input_tokens", 0) + usage.get("output_tokens", 0), model=model,
                                 datapack_id=self.sig_dp)
