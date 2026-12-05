"""Report pace, endings and long gaps for each generated voice take. python video/check_vo.py vo_me"""
import json, sys, warnings
import numpy as np
from pathlib import Path
from scipy.io import wavfile
warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parent
d = ROOT / "build" / (sys.argv[1] if len(sys.argv) > 1 else "vo")
for ln in json.loads((ROOT / "voiceover.json").read_text()):
    for p in sorted(d.glob(ln["id"] + "_t*.wav")):
        sr, x = wavfile.read(p); x = x.astype(float)
        if x.dtype.kind != "f" and np.abs(x).max() > 1.5: x /= 32768
        w = int(.02 * sr); e = np.array([np.sqrt((x[i:i+w]**2).mean()) for i in range(0, len(x)-w, w)])
        db = 20*np.log10(e+1e-9); act = np.where(db > db.max()-35)[0]
        sp = (act[-1]-act[0]+1)*.02; wps = len(ln["text"].split())/sp; gaps = np.diff(act)*.02
        fl = (["FAST"] if wps > 3.4 else []) + (["SLOW/odd"] if wps < 2.0 else []) + (["abrupt end"] if db[-5:].max()-db.max() > -20 else []) + ([f"gap {gaps.max():.1f}s"] if gaps.max() > 1.0 else [])
        print(f"{p.name:11} {sp:5.2f}s {wps:4.2f} w/s  {' '.join(fl)}")
