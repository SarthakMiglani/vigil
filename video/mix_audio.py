"""Pick the best voice take per line, place lines on the timeline, duck the music under them, write the final mix.

python video/mix_audio.py   -> video/build/mix.wav  (+ a timing report)
"""
import json
import sys
import re
from pathlib import Path

import numpy as np
from scipy.io import wavfile
from scipy.signal import butter, resample_poly, sosfilt

ROOT = Path(__file__).resolve().parent
B = ROOT / "build"
SR = 48000
XF = 0.6

names = sorted(p.stem for p in (ROOT / "scenes").glob("[0-9]*.html"))
durs = {n: float(re.search(r"DURATION=([\d.]+)", (ROOT / "scenes" / f"{n}.html").read_text()).group(1)) for n in names}
start, t = {}, 0.0
for n in names:
    start[n] = t
    t += durs[n] - XF


def load(p):
    sr, x = wavfile.read(p)
    x = x.astype(np.float64)
    if x.dtype.kind != "f" or np.abs(x).max() > 1.5:
        x /= 32768.0
    if x.ndim > 1:
        x = x.mean(1)
    return sr, x


def trim(x, sr, thr_db=-42):
    w = int(0.02 * sr)
    e = np.array([np.sqrt((x[i:i + w] ** 2).mean() + 1e-12) for i in range(0, len(x) - w, w)])
    on = np.where(20 * np.log10(e) > thr_db)[0]
    if not len(on):
        return x, 0.0
    a, b = max(0, on[0] * w - int(0.03 * sr)), min(len(x), (on[-1] + 1) * w + int(0.12 * sr))
    gaps = np.diff(on) * 0.02  # silence gaps between active frames (s)
    return x[a:b], float(gaps.max() if len(gaps) else 0)


lines = json.loads((ROOT / "voiceover.json").read_text())
music_sr, music = wavfile.read(B / "music.wav")
music = music.astype(np.float64) / 32768.0
N = len(music)
voice = np.zeros(N)
report = []
for i, ln in enumerate(lines):
    words = len(ln["text"].split())
    expect = words / 2.6
    best = None
    for p in sorted((B / (sys.argv[1] if len(sys.argv) > 1 else "vo")).glob(f"{ln['id']}_t*.wav")):
        sr, x = load(p)
        y, gap = trim(x, sr)
        d = len(y) / sr
        clip = np.mean(np.abs(y) > 0.98)
        score = abs(np.log(d / expect)) + max(0, gap - 0.9) * 1.5 + clip * 50
        if best is None or score < best[0]:
            best = (score, p.name, y, sr, d, gap)
    score, name, y, sr, d, gap = best
    if sr != SR:
        y = resample_poly(y, SR, sr)
    # gentle voice chain: high-pass, presence, level
    y = sosfilt(butter(2, 85, btype="highpass", fs=SR, output="sos"), y)
    y = y / (np.sqrt((y ** 2).mean()) + 1e-9) * 0.12
    y = np.tanh(y * 1.6) / 1.6  # soft limiting on peaks
    t0 = start[ln["scene"]] + ln["at"]
    end_scene = start[ln["scene"]] + durs[ln["scene"]]
    nxt = start[lines[i + 1]["scene"]] + lines[i + 1]["at"] if i + 1 < len(lines) else N / SR
    a = int(t0 * SR)
    voice[a:a + len(y)] += y[: N - a]
    report.append((ln["id"], name, round(t0, 1), round(d, 2), round(t0 + d, 1), round(min(end_scene, nxt) - (t0 + d), 1), round(gap, 2)))

# ducking: smooth envelope from voice activity, music drops ~10 dB under speech
w = int(0.01 * SR)
act = np.abs(voice) > 0.004
h = int(0.125 * SR)
cs = np.concatenate([[0], np.cumsum(act)])
idx = np.arange(N)
act = (cs[np.minimum(N, idx + h)] - cs[np.maximum(0, idx - h)]) > 0  # bridge short pauses
env = act.astype(float)
# attack 150 ms, release 600 ms
blocks = np.array([env[k:k + w].max() for k in range(0, N, w)])
sm = np.empty_like(blocks)
lvl = 0.0
a_c, r_c = 1 - np.exp(-0.01 / 0.15), 1 - np.exp(-0.01 / 0.6)
for k, target in enumerate(blocks):
    lvl += (target - lvl) * (a_c if target > lvl else r_c)
    sm[k] = lvl
out = np.interp(np.arange(N), np.arange(len(sm)) * w + w / 2, sm)
gain = 10 ** (-10 * out / 20)
mix = music * gain[:, None] * 0.9 + voice[:, None] * np.array([1.0, 1.0])
mix /= max(1.0, np.abs(mix).max() / 0.95)
wavfile.write(B / "mix.wav", SR, (mix * 32767).astype(np.int16))
print(f"{'id':4} {'take':10} {'at':>6} {'dur':>5} {'ends':>6} {'slack':>5} {'gap':>5}")
for r in report:
    print(f"{r[0]:4} {r[1]:10} {r[2]:6} {r[3]:5} {r[4]:6} {r[5]:5} {r[6]:5}" + ("   <-- OVERRUN" if r[5] < 0.3 else ""))
