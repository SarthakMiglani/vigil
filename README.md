# Vigil — a fraud team that remembers the attacker

**ContextCon · Challenge 03 "Remember the Attacker"** · built on [Meko](https://mekodata.ai) + Postgres

▶ **Demo video (4:13):** https://youtu.be/aY2fnVedJaw

Account takeover is a sequence: probe, get in, lock the owner out, test, cash out. Each step reaches a different
system and looks harmless on its own. Vigil is a team of detection agents that share one memory through Meko, so the
login agent knows what support heard an hour ago, and every agent knows the rings the team has already caught.

- **Four channel agents** (identity, device, support, payments), each with its own trained model, file risk signals
  into a **shared case file per account** in Meko and read what the others filed before deciding.
- A **case fusion model** scores the cross-channel sequence; a graded **response ladder** (allow → step-up → hold →
  freeze) protects the victim without punishing genuine customers, and knows when a one-time code proves nothing (R8).
- An **analyst agent** turns every confirmed incident into **collective memory**: attacker infrastructure on a Postgres
  entity graph (rings discovered by clustering), social-engineering pretexts as searchable TTPs (base-rate checked),
  promoted after review, and a case report stored as a Meko artifact.
- A **Claude investigator** reviews grey-zone, high-stakes decisions (risk between step-up and freeze on a money or
  credential action) with the same context the agents share: the Meko case file and collective memory, plus linked
  accounts and the account timeline from Postgres. It runs three ways:
  1. `ANTHROPIC_API_KEY` set: Messages API tool-use loop (`vigil/runtime/investigator.py`).
  2. Claude Code CLI signed in to a Claude plan: one headless `claude -p` call per case, all tools disabled
     (`vigil/runtime/investigator_cc.py`), billed to the plan instead of API credits.
  3. `VIGIL_INVESTIGATOR=cached`: verdicts written by Claude offline from the same briefs, stored in
     `data/verdicts/<world>.json` and replayed deterministically. **The published `full` arm uses this mode**: Claude
     reviewed the 52 escalated briefs blind (no ground truth) under guidance calibrated on held-out calibration worlds; each verdict, rationale and confidence is in the repo (first, uncalibrated round kept in `data/verdicts_v1/`).
- Every decision is a Meko conversation turn with reasoning, plan and evidence memory ids — a **decision trace** a
  non-engineer can follow in two minutes.

| Document | What it holds |
|---|---|
| [RESULTS.md](RESULTS.md) | Every arm on 10 held-out worlds, the Meko Cloud run, self-learning, investigator calibration (generated) |
| [TRACES.md](TRACES.md) | Four decisions walked through end to end from the Meko Cloud run, each trace verified in Meko |
| [DESIGN.md](DESIGN.md) | Research and architecture |
| [DEMO.md](DEMO.md) | The demo-video storyboard |
| [video/](video/) | Source of the demo video: animated scenes (HTML), original synthesized score, voiceover script, render and mix scripts |

## Headline (adapted-ring worlds, held out, models trained only on yesterday's tactics)

See RESULTS.md for the full tables; regenerate with `python -m vigil.report`.

## How Vigil uses Meko

| Meko capability | Vigil |
|---|---|
| Datapacks (governance) | `signals` (case files, decision traces) and `patterns` (playbook, IOCs, TTPs, reports) kept apart |
| `memory_add` / `memory_search` with `run_id` | One case file per account: every agent files into it, any agent reads it |
| `context_search` (hybrid) | Pretext similarity against confirmed TTPs + playbook passages in one call (calibrated: paraphrase ≥0.57, genuine ≤0.50) |
| Knowledge base | `kb/ato_playbook.md` rules R1–R8, cited in every decision |
| `memory_promote` → collective memory | Confirmed IOCs become team knowledge after review (dashboard approval queue) |
| `conversation_add_message` (reasoning, plan, metadata) | Decision trace per decision, visible in the portal's Conversations / Observe |
| `artifact_put` | Incident case reports, hash remembered as a memory |
| `track_token_usage` | Investigator LLM spend attributed to the case |
| Two-sided learning | Customer-verified false alarms become `cleared` memories that damp the same pattern next time |
| AMP Postgres (Cloud) | Event log, decisions, entity graph, incidents and review queue inside the datapack (`vigil.cloud --amp`) |
| Self-learning tools (Cloud) | Analyst reads weak searches, adds the missing pattern, verifies with `selflearning_verify` |

## Run it

Quick start: `scripts/setup.sh` (Python env, local Postgres on 5433, worlds, models), install Meko, then
`.venv/bin/python -m vigil.selfcheck` (10 end-to-end checks: determinism, no feature leakage, models, Postgres, Meko round
trip, a full run, verdicts, evaluation completeness, dashboard API, report) and open the dashboard.

Step by step:

```bash
python3 -m venv .venv && .venv/bin/pip install mcp python-dotenv anthropic numpy scikit-learn lightgbm networkx "psycopg[binary]" fastapi "uvicorn[standard]" pandas joblib
curl -fsSL https://mekodata.ai/install.sh | sh          # local Meko (or use Meko Cloud with MEKO_TARGET=cloud)
initdb -D .pgdata -U vigil --auth=trust && pg_ctl -D .pgdata -o "-p 5433" start && createdb -p 5433 -U vigil vigil
```

`.env`: `MEKO_TARGET=local|cloud`, `MEKO_LOCAL_TOKEN` (from `meko token`) or `MEKO_API_KEY`, `PG_DSN`, optional `ANTHROPIC_API_KEY`.

```bash
.venv/bin/python -m vigil.sim        # worlds: test_1..5, stress_201..205 (held out), train_101..112
.venv/bin/python -m vigil.train      # channel models + case fusion model + response policy → models/
.venv/bin/python -m vigil.evaluate   # every arm on every held-out world → out/evaluation.json
.venv/bin/python -m vigil.report     # RESULTS.md
.venv/bin/python -m vigil.traces     # TRACES.md (reads the Meko Cloud run, verifies each trace in Meko)
.venv/bin/python -m vigil.selfcheck  # end-to-end checks
.venv/bin/uvicorn vigil.dashboard.server:app --port 8765   # dashboard: results, live replay, cases, rings, review queue
.venv/bin/python -m vigil.run --world stress_201 --arm full   # with the Claude investigator (API key or claude CLI)
VIGIL_INVESTIGATOR=cached .venv/bin/python -m vigil.run --world stress_201 --arm full   # replay reviewed verdicts
MEKO_TARGET=cloud .venv/bin/python -m vigil.cloud --world test_1 --amp   # Meko Cloud + AMP + self-learning
```

## Layout

```
vigil/sim/world.py          world simulator: customers, 5 playbooks, 4 adaptive rings, look-alikes, evasive tradecraft
vigil/features.py           point-in-time features per agent; case-file features
vigil/graph.py              entity graph, hard/soft links, ring clustering (union-find)
vigil/train.py              LightGBM channel models, case fusion model, friction-budget policy
vigil/runtime/memory.py     Meko memory: case files, collective memory, traces, artifacts, cleared memories
vigil/runtime/engine.py     agents, coordinator, response ladder, analyst, reactive world
vigil/runtime/investigator.py  Claude investigator (tool use over Meko + Postgres)
vigil/runtime/store.py      Postgres context store (local or AMP)
vigil/evaluate.py, report.py  ablation harness and RESULTS.md
vigil/dashboard/            FastAPI + single-page dashboard
kb/ato_playbook.md          rules R1–R8
```

Synthetic data only. Not a production fraud system.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright 2026 Sarthak Miglani.
