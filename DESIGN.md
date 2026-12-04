# Vigil — a fraud team that remembers the attacker

ContextCon Challenge 03 ("Remember the Attacker"). Design document, written before the rebuild.

## 1. The problem, restated

Account takeover (ATO) is a multi-step, multi-channel attack: probe (credential stuffing), get in (new device),
lock the owner out (password reset, phone/email change, often via a weakly verified support call), test
(tiny transfer to a mule), cash out. Each step reaches a different system and looks harmless alone. Three
failures let it through:

1. **Silos** — the login system never hears what support saw. (Memgraph: rings thrive in the gaps between specialised systems.)
2. **Amnesia** — the same ring reuses devices, IP ranges, mules and *playbooks* across victims, but last week's
   incident never informs this week's decision.
3. **Opacity** — when an account is frozen, nobody can say exactly why, so analysts can't trust or tune it.

Vigil attacks all three with Meko as the shared context layer, plus real models where models beat rules.

## 2. Research that shaped the design

| Finding | Source | What Vigil does with it |
|---|---|---|
| ATO is best modelled over the time-ordered sequence of sessions, not single events | ATLAS (arXiv 2509.20339) | A **case-level fusion model** scores the cross-channel sequence on each account, which only exists if agents share memory |
| Rings are found by clustering an entity graph; hard links (same device/payee) + soft links (same /24, same behaviour) double coverage over hard links alone | arXiv 2512.19061 | **Ring detector** on a Postgres entity graph with typed hard/soft edges and label propagation from confirmed incidents |
| Account-change events (email/phone change) are leading ATO indicators; a blanket response punishes the victim | Sift (2026) | Support/account-change agent is first-class; **graded response ladder** (allow → step-up → hold funds → freeze) |
| Real RBA uses IP, ASN, country, user agent, RTT per login | Wiefling et al. RBA dataset | Login features modelled on the RBA schema |
| Attackers adapt: burned infrastructure is rotated | practitioner consensus | Simulator includes **infrastructure rotation**; memory stores **TTP narratives** (searched semantically), not just IOCs (matched exactly) |

## 3. Architecture

```
 event stream ──► channel agents (login · device · support · payments)      fast path, ms, no LLM
                    │  ML risk model per channel + features from Postgres
                    │  suspicious? ──► memory_add risk signal → account case file  (Meko: signals datapack)
                    ▼
               case coordinator  ── memory_search(case) ──► fusion model over cross-channel sequence
                    │            ── context_search ───────► confirmed patterns + TTPs + playbook (patterns datapack)
                    │            ── SQL ───────────────────► entity graph / ring score (Postgres: AMP in Cloud)
                    ▼
            decision: allow · step_up · hold · freeze   ──► conversation_add_message(reasoning, plan, evidence ids)
                    │ grey zone
                    ▼
          investigator agent (Claude + Meko tools + SQL tool)   slow path, only for ambiguous cases
                    │
 incident confirmed ▼
          analyst agent (Claude): TTP narrative + IOCs ─► memory_add → human approval queue → memory_promote
          case report ─► artifact_put (hash remembered)       self-learning: selflearning_status → add context → verify
```

### Meko, used for what it is good at

| Meko capability | Vigil use |
|---|---|
| Separate datapacks (governance) | `signals` (raw, high-volume, short-lived), `patterns` (confirmed, curated, reviewed), `playbook` lives in `patterns` KB |
| Run-scoped memory (`run_id` = case conversation) | One shared **case file per account**; every agent files into it, any agent reads it |
| Hybrid memory search | Exact IOC hits (keyword/entity) *and* behavioural similarity of attack narratives (semantic) |
| Knowledge base | ATO playbook (rules R1–R8) — cited in every decision |
| Learnings → promotion | Analyst-proposed patterns become **collective memory** only after human approval (HITL) |
| Conversations + reasoning | Every non-trivial decision is a turn with reasoning, plan and evidence memory ids → portal decision traces |
| Artifacts | Incident case reports and model cards stored whole, hash remembered as memory |
| AMP Postgres (Cloud) | Event store, feature views, entity graph, case ledger — "Postgres inside the context" |
| AMP branching | Each evaluation arm (isolated vs shared) runs on its own zero-copy branch of the same event data |
| Self-learning tools | After each run the analyst reads weak searches, adds the missing context, verifies the fix |
| `track_token_usage` | LLM spend of investigator/analyst attributed per case |

## 4. Models

1. **Channel risk models** (LightGBM, one per channel) — trained on a separate *training world* (different seeds,
   ~40k events). Features come from Postgres (velocity, novelty, distance from profile). Calibrated.
2. **Case fusion model** (LightGBM) — input is the account's recent cross-channel signal sequence from the shared case
   file (counts by type, time gaps, channel diversity, max channel risk, pattern/ring hits). Output P(takeover in progress).
3. **Ring detector** — entity graph (accounts ↔ devices, /24s, payees, ASNs). Hard edges from shared device/payee,
   soft edges from shared /24 and TTP similarity. Label propagation from confirmed incidents → ring risk per entity.

Evaluated on held-out worlds with ROC-AUC / PR-AUC; decisions evaluated on outcomes below.

## 5. Evaluation (the numbers judges see)

Held-out worlds (≥5 seeds, ~2,000 events each, 15+ planted ATOs, adaptive rings). Arms:

| Arm | What it has |
|---|---|
| A. Isolated rules | each agent alone, hand rules |
| B. Isolated ML | each agent alone, trained channel model |
| C. Shared signals | + Meko case files + fusion model |
| D. + Collective memory | + confirmed patterns, TTPs, ring detector |
| E. Full Vigil | + investigator on grey-zone cases |

Metrics: takeovers prevented before cash-out, stages early, $ protected, false freezes / holds / step-ups per 1k
benign events (customer friction), decision latency, Meko calls, LLM tokens.

## 6. Phases

1. Research + design (this doc)
2. World simulator v2: realistic customers, RBA-style logins, adaptive rings, hard negatives, train/test worlds
3. Postgres context store + features + entity graph; train and evaluate models
4. Agents on Meko: case files, coordinator, patterns, decision traces, HITL promotion, artifacts, self-learning
5. Claude investigator + analyst (tool use over Meko + SQL), token tracking
6. Evaluation harness with ablations across seeds
7. Live dashboard: replay, case timelines, ring graph, "why was this frozen?" explainer, approval queue
8. Meko Cloud run (AMP), docs, demo script

Synthetic data only. Not a production fraud system and not financial advice.
