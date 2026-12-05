"""Write video/scenes/data.js from the real results, so every number in the video matches RESULTS.md."""
import json
from pathlib import Path
R = Path(__file__).resolve().parents[1]
ev = json.loads((R / "out" / "evaluation.json").read_text())["summary"]
cm = json.loads((R / "out" / "cloud_metrics.json").read_text())
sl = json.loads((R / "out" / "cloud_selflearning.json").read_text())
pick = lambda g, a, k: ev[f"{g}/{a}"][k]
data = {
  "stress": {a: {k: pick("stress", a, k) for k in ("stopped_before_access_pct", "stopped_before_lockout_pct", "ring_later_attack_progress",
                                                    "customers_disrupted", "takeovers", "attacks", "prevented", "held_at_cashout", "avg_stages_before_cashout")}
             for a in ("isolated", "shared", "collective", "full")},
  "test_takeovers_isolated": pick("test", "isolated", "takeovers"),
  "cloud": {k: cm[k] for k in ("prevented", "attacks", "stopped_before_access_pct", "stopped_before_lockout_pct", "customers_disrupted", "meko_calls_total")},
  "selflearn": [{"wording": f["wording"], "before": f["before"]["best_score"], "after": f["after"]["best_score"]} for f in sl["fixed"]],
}
(R / "video" / "scenes" / "data.js").write_text("window.DATA = " + json.dumps(data, indent=1) + ";\n")
print(json.dumps(data["stress"]["isolated"]), json.dumps(data["stress"]["collective"]), data["cloud"])
