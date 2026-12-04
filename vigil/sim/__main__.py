"""Build evaluation worlds (seeds 1-5, ~2,000 events each) and training worlds (seeds 101-112).

python -m vigil.sim [--test 1 2 3 4 5] [--train 101 ... 112]
"""
import argparse
from pathlib import Path

from .world import build_world

ROOT = Path(__file__).resolve().parents[2] / "data" / "worlds"

ap = argparse.ArgumentParser()
ap.add_argument("--test", type=int, nargs="*", default=[1, 2, 3, 4, 5])
ap.add_argument("--train", type=int, nargs="*", default=list(range(101, 113)))
ap.add_argument("--stress", type=int, nargs="*", default=[201, 202, 203, 204, 205])
ap.add_argument("--calib", type=int, nargs="*", default=[301, 302, 303])  # investigator calibration only, never evaluated
a = ap.parse_args()
for s in a.test:
    w = build_world(s, customers=90, lookalikes=40, evasive_rate=0.7)
    w.save(ROOT / f"test_{s}")
    print("test ", w.summary())
for s in a.stress:  # rings fully adapted: every attack uses evasive tradecraft
    w = build_world(s, customers=90, lookalikes=40, evasive_rate=1.0)
    w.save(ROOT / f"stress_{s}")
    print("stress", w.summary())
for s in a.calib:
    w = build_world(s, customers=90, lookalikes=40, evasive_rate=0.7)
    w.save(ROOT / f"calib_{s}")
    print("calib", w.summary())
for s in a.train:
    w = build_world(s, customers=300, attacks_per_ring=6, lone_attacks=6, lookalikes=120, evasive_rate=0.0)
    w.save(ROOT / f"train_{s}")
    print("train", w.summary())
