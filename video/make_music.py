"""Original background score for the demo video, synthesised from scratch (no samples, no third-party audio).

python video/make_music.py      -> video/build/music.wav (48 kHz stereo, length = the joined video)

A minor, 96 BPM. The arrangement follows the scenes: a sparse pad for the hook, a tense pulse under the problem,
a steady groove through architecture and demo, a lift for the results, a stripped section for the honest notes
and a resolving swell at the close. A soft filtered whoosh marks every scene change.
"""
import re
from pathlib import Path

import numpy as np
from scipy.io import wavfile
from scipy.signal import fftconvolve, butter, sosfilt

ROOT = Path(__file__).resolve().parent
SR = 48000
BPM = 96
BEAT = 60 / BPM
XF = 0.6  # crossfade used by the join

names = sorted(p.stem for p in (ROOT / "scenes").glob("[0-9]*.html"))
durs = [float(re.search(r"DURATION=([\d.]+)", (ROOT / "scenes" / f"{n}.html").read_text()).group(1)) for n in names]
starts, t = [], 0.0
for d in durs:
    starts.append(t)
    t += d - XF
TOTAL = t + XF
S = dict(zip(names, starts))
N = int(TOTAL * SR)
rng = np.random.default_rng(7)


def hz(midi):
    return 440.0 * 2 ** ((midi - 69) / 12)


def curve(points):
    """Piecewise-linear automation over the whole timeline: [(t, value), ...]."""
    ts = np.arange(N) / SR
    xs, ys = zip(*points)
    return np.interp(ts, xs, ys)


def add(buf, start, sig):
    i = int(round(start * SR))
    if i < 0:
        sig, i = sig[-i:], 0
    if i >= N:
        return
    j = min(N, i + len(sig))
    buf[i:j] += sig[: j - i]


def lowpass(x, fc):
    return sosfilt(butter(2, fc, fs=SR, output="sos"), x)


# chord roots (midi) and qualities; each chord lasts 2 bars (8 beats)
TENSE = [(57, "m"), (53, ""), (52, ""), (57, "m")]          # Am F E Am  (problem)
MAIN = [(53, ""), (48, ""), (55, ""), (57, "m")]            # F C G Am
LIFT = [(53, ""), (55, ""), (57, "m"), (52, "")]            # F G Am E -> results
CLOSE = [(53, ""), (55, ""), (48, ""), (48, "")]            # F G C C


def chord_notes(root, q):
    third = 3 if q == "m" else 4
    return [root, root + third, root + 7]


def section_plan():
    """Chord timeline: list of (start, dur, root, quality)."""
    plan = []
    bar2 = BEAT * 8
    t = 0.0
    def run(prog, until):
        nonlocal t
        k = 0
        while t < until - 0.01:
            r, q = prog[k % len(prog)]
            d = min(bar2, until - t)
            plan.append((t, d, r, q))
            t += d
            k += 1
    run([(57, "m")], S["02_problem"])
    run(TENSE, S["03_idea"])
    run(MAIN, S["13_results"])
    run(LIFT, S["14_honest"])
    run(MAIN, S["15_close"])
    run(CLOSE, TOTAL)
    return plan


PLAN = section_plan()
L = np.zeros(N)
R = np.zeros(N)

pad_gain = curve([(0, 0.8), (S['02_problem'], 1.0), (S['03_idea'], 0.75), (S['13_results'], 0.85), (S['14_honest'], 1.0), (TOTAL, 1.1)])
# ---- pad: detuned soft saws through a low-pass, slow swells
for (t0, d, root, q) in PLAN:
    n = int((d + 1.2) * SR)
    tt = np.arange(n) / SR
    env = np.minimum(1, tt / 1.1) * np.clip((d + 1.2 - tt) / 1.2, 0, 1)
    for side, det in ((L, -0.12), (R, 0.12)):
        sig = np.zeros(n)
        for m in chord_notes(root, q) + [root + 12]:
            f = hz(m) * 2 ** (det / 12)
            for h, a in ((1, 1.0), (2, 0.35), (3, 0.15), (4, 0.06)):
                sig += a / h * np.sin(2 * np.pi * f * h * tt + rng.uniform(0, 6.28))
        add(side, t0 - 0.3, lowpass(sig, 2600) * env * 0.028 * pad_gain[min(N - 1, int(max(0, t0) * SR))])

bass_gain = curve([(0, 0), (S["02_problem"], 0), (S["02_problem"] + 2, 1), (S["14_honest"], 1), (S["14_honest"] + 1, 0.4),
                   (S["15_close"], 0.4), (S["15_close"] + 1, 1), (TOTAL, 1)])

# ---- bass: root an octave down, soft sine with gentle pulse on each bar
for (t0, d, root, q) in PLAN:
    n = int(d * SR)
    tt = np.arange(n) / SR
    ph = (tt % (BEAT * 4)) / (BEAT * 4)
    env = (0.55 + 0.45 * np.exp(-ph * 6)) * np.minimum(1, tt / 0.05) * np.clip((d - tt) / 0.1, 0, 1)
    f = hz(root - 12)
    sig = (np.sin(2 * np.pi * f * tt) + 0.3 * np.sin(4 * np.pi * f * tt)) * env * 0.07 * bass_gain[min(N - 1, int(t0 * SR))]
    add(L, t0, sig)
    add(R, t0, sig)

# ---- arpeggio: plucked 8ths over the chord, panned gently left/right
arp_gain = curve([(0, 0), (4.5, 0), (6.5, 0.6), (S["02_problem"], 0.25), (S["03_idea"], 0.25), (S["03_idea"] + 3, 0.8),
                  (S["13_results"], 0.8), (S["13_results"] + 2, 1.0), (S["14_honest"], 1.0), (S["14_honest"] + 1, 0.6),
                  (S["15_close"], 0.7), (TOTAL, 0.7)])
pattern = [0, 1, 2, 3, 2, 1, 2, 3]
step = BEAT / 2
pl = int(1.4 * SR)
ptt = np.arange(pl) / SR
for (t0, d, root, q) in PLAN:
    notes = chord_notes(root + 12, q) + [root + 24]
    k = 0
    while k * step < d - 1e-6:
        ts = t0 + k * step
        m = notes[pattern[k % 8]]
        if ts >= S["13_results"] and ts < S["14_honest"] and k % 2 == 1:
            m += 12  # brighter lift for the results
        f = hz(m)
        pluck = (np.sin(2 * np.pi * f * ptt) + 0.3 * np.sin(4 * np.pi * f * ptt) + 0.08 * np.sin(6 * np.pi * f * ptt))
        pluck *= np.exp(-ptt * 5.5) * np.minimum(1, ptt / 0.004) * 0.06
        pan = 0.5 + 0.3 * np.sin(k * 0.9)
        g = arp_gain[min(N - 1, int(ts * SR))]
        add(L, ts, pluck * g * (1 - pan) * 2.6)
        add(R, ts, pluck * g * pan * 2.6)
        k += 1

# ---- drums: soft kick, closed hat; heartbeat pulse in the problem section
kl = int(0.4 * SR)
ktt = np.arange(kl) / SR
kick = np.sin(2 * np.pi * (48 * ktt + 90 / 30 * (1 - np.exp(-ktt * 30)))) * np.exp(-ktt * 9) * 0.32
hl = int(0.06 * SR)
hat = lowpass(rng.standard_normal(hl), 12000) - lowpass(rng.standard_normal(hl), 6000)
hat *= np.exp(-np.arange(hl) / SR * 70) * 0.06

groove_on = curve([(0, 0), (S["03_idea"] + 4, 0), (S["03_idea"] + 6, 1), (S["14_honest"], 1), (S["14_honest"] + 0.5, 0),
                   (S["15_close"], 0), (TOTAL, 0)])
beat_t = np.arange(0, TOTAL, BEAT)
for i, bt in enumerate(beat_t):
    idx = min(N - 1, int(bt * SR))
    if S["02_problem"] + 1 <= bt < S["03_idea"]:
        # heartbeat: two soft thumps per bar
        if i % 4 in (0, 1):
            add(L, bt + (0 if i % 4 == 0 else -BEAT * 0.55), kick * 0.55)
            add(R, bt + (0 if i % 4 == 0 else -BEAT * 0.55), kick * 0.55)
        continue
    g = groove_on[idx]
    if g <= 0:
        continue
    if i % 2 == 0:
        add(L, bt, kick * g)
        add(R, bt, kick * g)
    for off, a in ((0, 0.6), (0.5, 1.0)):
        add(L, bt + off * BEAT, hat * g * a * 0.8)
        add(R, bt + off * BEAT, hat * g * a * 1.1)

# ---- transitions: filtered noise swell into every scene change, and an impact at the logo / results
for n, st in S.items():
    if st <= 0:
        continue
    wl = int(1.2 * SR)
    wt = np.arange(wl) / SR
    noise = rng.standard_normal(wl)
    sweep = lowpass(noise, 2500) - lowpass(noise, 300)
    env = (wt / 1.2) ** 2.2 * np.clip((1.2 - wt) / 0.15, 0, 1) * 0.05
    add(L, st + XF / 2 - 1.05, sweep * env)
    add(R, st + XF / 2 - 1.05, sweep[::-1].copy() * env)
il = int(2.5 * SR)
itt = np.arange(il) / SR
impact = (np.sin(2 * np.pi * 41 * itt) * np.exp(-itt * 2.2) + lowpass(rng.standard_normal(il), 900) * np.exp(-itt * 6) * 0.4) * 0.25
for at in (4.2, S["13_results"] + 0.3, S["15_close"] + 0.2):
    add(L, at, impact)
    add(R, at, impact)

# ---- master: reverb, overall dynamics, fades, normalise
ir_len = int(2.6 * SR)
irt = np.arange(ir_len) / SR
irL = rng.standard_normal(ir_len) * np.exp(-irt * 2.6)
irR = rng.standard_normal(ir_len) * np.exp(-irt * 2.6)
irL, irR = lowpass(irL, 5000), lowpass(irR, 5000)
irL /= np.sqrt((irL ** 2).sum())
irR /= np.sqrt((irR ** 2).sum())
wetL = fftconvolve(L, irL)[:N]
wetR = fftconvolve(R, irR)[:N]
L = L * 0.78 + wetL * 0.32
R = R * 0.78 + wetR * 0.32

master = curve([(0, 0), (1.5, 1), (TOTAL - 4.0, 1), (TOTAL, 0)])
L, R = L * master, R * master
mix = np.stack([L, R], 1)
mix = lowpass(mix.T, 16000).T
mix = sosfilt(butter(2, 38, btype='highpass', fs=SR, output='sos'), mix.T).T
peak = np.abs(mix).max()
mix = mix / peak * 10 ** (-3 / 20)
out = ROOT / "build" / "music.wav"
wavfile.write(out, SR, (mix * 32767).astype(np.int16))
print(f"wrote {out}  {TOTAL:.2f}s  scenes start at", {k: round(v, 1) for k, v in S.items()})
