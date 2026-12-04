"""Train Vigil's models on training worlds; never touches the evaluation worlds.

Stage 1  channel risk models  — one LightGBM per agent, worlds 101-106.
Stage 2  case fusion model     — worlds 107-112, inputs are stage-1 predictions plus the shared case file and
                                 ring-graph evidence, exactly as the runtime coordinator will see them.
Policy   thresholds            — chosen on out-of-fold predictions to cap friction for real customers.

python -m vigil.train
"""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

from .features import ChannelState, case_features, signal_kinds
from .graph import RingGraph

ROOT = Path(__file__).resolve().parents[1]
WORLDS = ROOT / "data" / "worlds"
MODELS = ROOT / "models"
AGENTS = {"identity-agent": {"login", "account"}, "device-agent": {"device"}, "support-agent": {"support"},
          "payments-agent": {"payments"}}
CHANNEL_TO_AGENT = {c: a for a, cs in AGENTS.items() for c in cs}
FILE_T = 0.05      # local probability at which an agent files a risk signal into the shared case file
CANDIDATE_T = 0.02  # below this, and with nothing in the case file, the coordinator is not consulted
PARAMS = dict(objective="binary", learning_rate=0.05, num_leaves=15, min_child_samples=10, n_estimators=300,
              subsample=0.8, subsample_freq=1, colsample_bytree=0.8, reg_lambda=1.0, verbose=-1)


def load(name):
    d = WORLDS / name
    return json.loads((d / "events.json").read_text()), json.loads((d / "profiles.json").read_text())


def is_attack(e):
    return int(bool(e["_truth"].get("attack_id")) and e["_truth"].get("stage") is not None)


def channel_rows(world: str):
    events, profiles = load(world)
    states = {a: ChannelState(profiles, cs) for a, cs in AGENTS.items()}
    rows = []
    for e in events:
        if e["channel"] == "case":
            continue
        agent = CHANNEL_TO_AGENT[e["channel"]]
        f = states[agent].features(e)
        rows.append({"world": world, "agent": agent, "event_id": e["event_id"], "y": is_attack(e), **f})
        states[agent].observe(e, trusted=not is_attack(e))
    return rows


def fit(X, y):
    pos = max(1, int(y.sum()))
    m = lgb.LGBMClassifier(**PARAMS, scale_pos_weight=min(50.0, (len(y) - pos) / pos))
    m.fit(X, y)
    return m


def train_channel_models(worlds):
    df = pd.DataFrame([r for w in worlds for r in channel_rows(w)])
    models, report = {}, {}
    for agent in AGENTS:
        d = df[df.agent == agent]
        X, y = d.drop(columns=["world", "agent", "event_id", "y"]), d.y.values
        # grouped CV by world for an honest score
        oof = np.zeros(len(d))
        for w in worlds:
            tr, te = (d.world != w).values, (d.world == w).values
            if y[tr].sum() and y[te].sum():
                oof[te] = fit(X[tr], y[tr]).predict_proba(X[te])[:, 1]
        models[agent] = fit(X, y)
        report[agent] = {"rows": int(len(d)), "positives": int(y.sum()),
                         "cv_roc_auc": round(roc_auc_score(y, oof), 4) if 0 < y.sum() < len(y) else None,
                         "cv_pr_auc": round(average_precision_score(y, oof), 4) if y.sum() else None,
                         "top_features": sorted(zip(X.columns, models[agent].feature_importances_.tolist()),
                                                key=lambda t: -t[1])[:8]}
        models[agent].feature_names_ = list(X.columns)
    return models, report


def local_p(models, agent, f):
    m = models[agent]
    x = pd.DataFrame([f])[m.feature_names_]
    return float(m.predict_proba(x)[0, 1])


def fusion_rows(world: str, models):
    """Replay with an in-memory shared case file and ring graph: the same evidence the runtime gets from Meko + Postgres."""
    events, profiles = load(world)
    states = {a: ChannelState(profiles, cs) for a, cs in AGENTS.items()}
    graph = RingGraph(profiles)
    case: dict[str, list] = defaultdict(list)
    rows = []
    for e in events:
        if e["channel"] == "case":
            flagged = [c["event"] for c in case[e["account"]]]
            graph.confirm(e["attack_id"], e["account"], flagged)
            continue
        agent = CHANNEL_TO_AGENT[e["channel"]]
        f = states[agent].features(e)
        p = local_p(models, agent, f)
        kinds = signal_kinds(e, f)
        cf = case_features(e, agent, p, kinds, case[e["account"]])
        rs = graph.score(e)
        y = is_attack(e)
        rows.append({"world": world, "agent": agent, "event_id": e["event_id"], "y": y, "candidate": int(p >= CANDIDATE_T or cf["n_other"] > 0),
                     **cf, "ring_hard": rs["ring_hard"], "ring_soft": rs["ring_soft"], "agent_id": list(AGENTS).index(agent)})
        if p >= FILE_T:
            case[e["account"]].append({"agent": agent, "ts": e["ts"], "p": p, "kinds": kinds, "event": e})
        states[agent].observe(e, trusted=not y)
        graph.observe(e)
    return rows


def threshold_at_fpr(scores, y, fpr):
    neg = np.sort(scores[y == 0])[::-1]
    k = max(0, int(len(neg) * fpr) - 1)
    return float(max(neg[k] + 1e-6, 0.05)) if len(neg) else 0.5


def main():
    MODELS.mkdir(exist_ok=True)
    w1 = [f"train_{s}" for s in range(101, 107)]
    w2 = [f"train_{s}" for s in range(107, 113)]
    print("stage 1: channel models on", w1)
    models, rep1 = train_channel_models(w1)
    for a, r in rep1.items():
        print(f"  {a:<15} rows={r['rows']:>6} pos={r['positives']:>4} cv_roc_auc={r['cv_roc_auc']} cv_pr_auc={r['cv_pr_auc']}")
    print("stage 2: fusion model on", w2)
    df = pd.DataFrame([r for w in w2 for r in fusion_rows(w, models)])
    feats = [c for c in df.columns if c not in ("world", "agent", "event_id", "y", "candidate")]
    cand = df[df.candidate == 1]
    oof = np.zeros(len(cand))
    for w in w2:
        tr, te = (cand.world != w).values, (cand.world == w).values
        oof[te] = fit(cand[feats][tr], cand.y.values[tr]).predict_proba(cand[feats][te])[:, 1]
    fusion = fit(cand[feats], cand.y.values)
    fusion.feature_names_ = feats
    # Scores for every event (non-candidates score 0) so thresholds respect friction on all real customers.
    full_y = df.y.values
    s_iso = df.local_p.values
    s_fus = np.zeros(len(df))
    s_fus[df.candidate.values == 1] = oof
    s_fus_noring = s_fus  # documented: ring evidence enters only through features
    policy = {}
    for name, s in (("isolated", s_iso), ("shared", s_fus)):
        policy[name] = {"step_up": threshold_at_fpr(s, full_y, 0.005), "freeze": threshold_at_fpr(s, full_y, 0.0005)}
    rep2 = {"rows": int(len(df)), "candidates": int(len(cand)), "positives": int(full_y.sum()),
            "isolated_roc_auc": round(roc_auc_score(full_y, s_iso), 4), "isolated_pr_auc": round(average_precision_score(full_y, s_iso), 4),
            "fusion_roc_auc": round(roc_auc_score(full_y, s_fus), 4), "fusion_pr_auc": round(average_precision_score(full_y, s_fus), 4),
            "top_features": sorted(zip(feats, fusion.feature_importances_.tolist()), key=lambda t: -t[1])[:12]}
    print(f"  isolated (channel only): ROC-AUC {rep2['isolated_roc_auc']}  PR-AUC {rep2['isolated_pr_auc']}")
    print(f"  fusion (shared memory) : ROC-AUC {rep2['fusion_roc_auc']}  PR-AUC {rep2['fusion_pr_auc']}")
    print("  policy:", policy)
    joblib.dump({"channel": models, "fusion": fusion, "policy": policy, "file_t": FILE_T, "candidate_t": CANDIDATE_T}, MODELS / "vigil.joblib")
    (MODELS / "model_card.json").write_text(json.dumps({"stage1_channel_models": rep1, "stage2_fusion": rep2, "policy": policy,
                                                         "train_worlds": {"stage1": w1, "stage2": w2},
                                                         "note": "Evaluation worlds test_1..test_5 are never used in training."}, indent=1))


if __name__ == "__main__":
    main()
