"""Entity graph and ring intelligence.

Accounts connect to entities they use: device fingerprints and payees (hard links: one device or one mule
serving several accounts is rarely innocent) and /24 IP ranges (soft links: offices, mobile carriers and VPNs
legitimately put many customers on one range). Following arXiv 2512.19061, hard and soft links are typed and
weighted differently, and soft links are discounted by how many legitimate accounts sit behind them.

Confirmed incidents mark their attacker entities as known-bad. Incidents that share entities are clustered
into rings with union-find, which is how Vigil attributes a new incident to a ring it has seen before.
"""
from __future__ import annotations

from collections import defaultdict

from .features import ip24

HARD = {"device": 1.0, "payee": 1.0}
SOFT = {"ip24": 0.6}


def entities(e: dict) -> list[tuple[str, str]]:
    out = []
    if e.get("device_id"):
        out.append(("device", e["device_id"]))
    if e.get("payee"):
        out.append(("payee", e["payee"]))
    ip = e.get("ip") or e.get("caller_ip")
    if ip:
        out.append(("ip24", ip24(ip)))
    return out


class RingGraph:
    def __init__(self, profiles: dict):
        self.legit = {a: set(v["devices"]) | set(v["payees"]) | {ip24(v["home_ip"])} | ({ip24(v["office_ip"])} if v.get("office_ip") else set())
                      for a, v in profiles.items()}
        self.ent_accounts: dict[tuple, set] = defaultdict(set)
        self.bad: dict[tuple, set] = defaultdict(set)  # entity -> incident ids
        self.parent: dict[str, str] = {}
        self.incident_entities: dict[str, set] = {}
        self.first_seen: dict[tuple, str] = {}  # (account, entity) -> first time the account used it

    def observe(self, e: dict):
        for ent in entities(e):
            self.ent_accounts[ent].add(e["account"])
            self.first_seen.setdefault((e["account"], ent), e.get("ts", ""))

    def mark_good(self, account: str, e: dict):
        """A customer proved an event was theirs: its device, payee and IP range are not attacker infrastructure."""
        for ent in entities(e):
            self.legit.setdefault(account, set()).add(ent[1])
            if ent[0] in HARD:
                self.bad.pop(ent, None)

    # union-find over incidents
    def _find(self, x):
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def confirm(self, incident_id: str, account: str, suspicious_events: list[dict]) -> dict:
        """Record a confirmed incident. Its attacker entities are those on flagged events that are not the customer's own."""
        # Attacker infrastructure = entities on flagged events that are not the customer's own: not in the onboarding
        # profile, and not in use on this account before the attack began (a customer's own new phone is not an IOC).
        from datetime import datetime, timedelta
        stamps = [e["ts"] for e in suspicious_events if e.get("ts")]
        t0 = (datetime.fromisoformat(min(stamps)) - timedelta(hours=24)).isoformat(timespec="seconds") if stamps else "0"
        ents = set()
        for e in suspicious_events:
            for ent in entities(e):
                seen = self.first_seen.get((account, ent))
                if ent[1] not in self.legit.get(account, set()) and not (seen and seen < t0):
                    ents.add(ent)
        self.incident_entities[incident_id] = ents
        self._find(incident_id)
        linked = set()
        for ent in ents:
            for other in self.bad[ent]:
                linked.add(other)
                self.parent[self._find(incident_id)] = self._find(other)
            self.bad[ent].add(incident_id)
        return {"entities": sorted(f"{t}:{v}" for t, v in ents), "linked_incidents": sorted(linked), "ring": self.ring_of(incident_id)}

    def ring_of(self, incident_id: str) -> str:
        root = self._find(incident_id)
        members = sorted(i for i in self.parent if self._find(i) == root)
        return f"cluster:{members[0]}" if len(members) > 1 else f"single:{incident_id}"

    def rings(self) -> dict[str, list[str]]:
        out = defaultdict(list)
        for i in self.parent:
            out[self._find(i)].append(i)
        return {f"cluster:{sorted(v)[0]}": sorted(v) for v in out.values()}

    def score(self, e: dict) -> dict:
        """How strongly this event's entities point at known attacker infrastructure."""
        hard, soft, hits = 0.0, 0.0, []
        for ent in entities(e):
            inc = self.bad.get(ent)
            if not inc:
                continue
            if ent[0] in HARD:
                hard = max(hard, HARD[ent[0]])
            else:
                legit_users = sum(1 for a in self.ent_accounts.get(ent, ()) if ent[1] in self.legit.get(a, ()))
                soft = max(soft, SOFT[ent[0]] / (1 + legit_users))
            hits.append({"entity": f"{ent[0]}:{ent[1]}", "incidents": sorted(inc), "ring": self.ring_of(sorted(inc)[0])})
        return {"ring_hard": hard, "ring_soft": round(soft, 3), "ring_hits": hits}
