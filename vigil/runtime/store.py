"""Postgres context store (local Postgres in development, Meko AMP Postgres in the cloud).

Holds what is naturally relational: the event log, every decision with its evidence, the entity graph,
confirmed incidents and ring clusters, the analyst's pattern proposals (human-in-the-loop queue), and run
metrics. Memory, knowledge and traces stay in Meko; this is the "Postgres inside the context" half.
"""
from __future__ import annotations

import json
import os

import psycopg
from dotenv import load_dotenv
from pathlib import Path
from psycopg.types.json import Jsonb

load_dotenv(Path(__file__).resolve().parents[2] / ".env")

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
  run_id text PRIMARY KEY, world text, arm text, started_at timestamptz DEFAULT now(), meko_target text,
  signals_dp text, patterns_dp text, metrics jsonb);
CREATE TABLE IF NOT EXISTS events (
  run_id text, event_id text, ts timestamptz, account text, channel text, type text, ip24 text, device_id text,
  payee text, amount numeric, payload jsonb, PRIMARY KEY (run_id, event_id));
CREATE TABLE IF NOT EXISTS decisions (
  run_id text, event_id text, ts timestamptz, account text, agent text, type text, decision text, risk real,
  local_p real, fusion_p real, evidence jsonb, reasoning text, meko_message_id text, signal_memory_id text,
  investigated boolean DEFAULT false, latency_ms real, PRIMARY KEY (run_id, event_id));
CREATE TABLE IF NOT EXISTS entity_edges (
  run_id text, account text, entity_type text, entity text, first_seen timestamptz, last_seen timestamptz, n int,
  PRIMARY KEY (run_id, account, entity_type, entity));
CREATE TABLE IF NOT EXISTS incidents (
  run_id text, incident_id text, account text, confirmed_at timestamptz, ring_cluster text, entities jsonb,
  linked_incidents jsonb, pattern_memory_id text, ttp_memory_id text, report_artifact text, PRIMARY KEY (run_id, incident_id));
CREATE TABLE IF NOT EXISTS pattern_proposals (
  run_id text, proposal_id text, incident_id text, kind text, text text, memory_id text, status text,
  decided_by text, decided_at timestamptz, PRIMARY KEY (run_id, proposal_id));
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS truth jsonb;
CREATE INDEX IF NOT EXISTS edges_entity ON entity_edges (run_id, entity_type, entity);
CREATE INDEX IF NOT EXISTS decisions_account ON decisions (run_id, account, ts);
"""


class Store:
    def __init__(self, dsn: str | None = None):
        self.conn = psycopg.connect(dsn or os.environ["PG_DSN"], autocommit=True)
        self.conn.execute(SCHEMA)
        self._events: list[tuple] = []
        self._edges: list[tuple] = []

    def start_run(self, run_id, world, arm, target, signals_dp=None, patterns_dp=None):
        for t in ("events", "decisions", "entity_edges", "incidents", "pattern_proposals"):
            self.conn.execute(f"DELETE FROM {t} WHERE run_id = %s", (run_id,))
        self.conn.execute("INSERT INTO runs (run_id, world, arm, meko_target, signals_dp, patterns_dp) VALUES (%s,%s,%s,%s,%s,%s) "
                          "ON CONFLICT (run_id) DO UPDATE SET world=EXCLUDED.world, arm=EXCLUDED.arm, started_at=now(), "
                          "meko_target=EXCLUDED.meko_target, signals_dp=EXCLUDED.signals_dp, patterns_dp=EXCLUDED.patterns_dp, metrics=NULL",
                          (run_id, world, arm, target, signals_dp, patterns_dp))

    def event(self, run_id, e, ip24, flush=False):
        pub = {k: v for k, v in e.items() if k != "_truth"}
        self._events.append((run_id, e["event_id"], e["ts"], e["account"], e["channel"], e["type"], ip24, e.get("device_id"),
                             e.get("payee"), e.get("amount"), Jsonb(pub)))
        if flush or len(self._events) >= 500:
            self.flush()

    def flush(self):
        with self.conn.cursor() as cur:
            if self._events:
                cur.executemany("INSERT INTO events VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING", self._events)
                self._events.clear()
            if self._edges:
                cur.executemany("INSERT INTO entity_edges VALUES (%s,%s,%s,%s,%s,%s,1) ON CONFLICT (run_id, account, entity_type, entity) "
                                "DO UPDATE SET last_seen = EXCLUDED.last_seen, n = entity_edges.n + 1", self._edges)
                self._edges.clear()

    def edge(self, run_id, account, etype, entity, ts):
        self._edges.append((run_id, account, etype, entity, ts, ts))
        if len(self._edges) >= 500:
            self.flush()

    def decision(self, run_id, d: dict):
        self.conn.execute(
            "INSERT INTO decisions VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
            (run_id, d["event_id"], d["ts"], d["account"], d["agent"], d["type"], d["decision"], d["risk"], d["local_p"],
             d.get("fusion_p"), Jsonb(d["evidence"]), d.get("reasoning"), d.get("meko_message_id"), d.get("signal_memory_id"),
             d.get("investigated", False), d.get("latency_ms"), Jsonb(d.get("_truth") or {})))

    def incident(self, run_id, inc: dict):
        self.conn.execute("INSERT INTO incidents VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                          (run_id, inc["incident_id"], inc["account"], inc["ts"], inc.get("ring"), Jsonb(inc.get("entities", [])),
                           Jsonb(inc.get("linked_incidents", [])), inc.get("pattern_memory_id"), inc.get("ttp_memory_id"),
                           inc.get("report_artifact")))

    def proposal(self, run_id, p: dict):
        self.conn.execute("INSERT INTO pattern_proposals VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (run_id, proposal_id) DO UPDATE "
                          "SET status=EXCLUDED.status, decided_by=EXCLUDED.decided_by, decided_at=EXCLUDED.decided_at",
                          (run_id, p["proposal_id"], p["incident_id"], p["kind"], p["text"], p.get("memory_id"), p["status"],
                           p.get("decided_by"), p.get("decided_at")))

    def finish(self, run_id, metrics: dict):
        self.flush()
        self.conn.execute("UPDATE runs SET metrics = %s WHERE run_id = %s", (Jsonb(json.loads(json.dumps(metrics, default=str))), run_id))

    # ---- queries the investigator agent can run (read-only, parameterised)
    def linked_accounts(self, run_id, account, limit=20):
        self.flush()
        """Other accounts that share a device, payee or /24 with this account, and whether they are confirmed incidents."""
        return self.conn.execute("""
            SELECT e2.account, e1.entity_type, e1.entity, (i.incident_id IS NOT NULL) AS confirmed_victim, i.ring_cluster
            FROM entity_edges e1 JOIN entity_edges e2 ON e1.run_id = e2.run_id AND e1.entity_type = e2.entity_type
                 AND e1.entity = e2.entity AND e2.account <> e1.account
            LEFT JOIN incidents i ON i.run_id = e2.run_id AND i.account = e2.account
            WHERE e1.run_id = %s AND e1.account = %s ORDER BY confirmed_victim DESC LIMIT %s""", (run_id, account, limit)).fetchall()

    def account_timeline(self, run_id, account, before, limit=30):
        self.flush()
        return self.conn.execute("""
            SELECT ev.ts, ev.channel, ev.type, ev.payload->>'ip' AS ip, ev.device_id, ev.payee, ev.amount, d.decision, d.risk
            FROM events ev LEFT JOIN decisions d USING (run_id, event_id)
            WHERE ev.run_id = %s AND ev.account = %s AND ev.ts < %s ORDER BY ev.ts DESC LIMIT %s""", (run_id, account, before, limit)).fetchall()
