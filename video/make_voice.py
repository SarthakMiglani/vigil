"""Generate the voiceover lines locally with Chatterbox (Resemble AI, MIT licence). Run with the separate TTS env:

.tts/bin/python video/make_voice.py [--takes 3] [--only v01,v02]   -> video/build/vo/<id>_t<k>.wav
"""
import argparse
import gc
import json
from pathlib import Path

import torch
import torchaudio

ROOT = Path(__file__).resolve().parent

ap = argparse.ArgumentParser()
ap.add_argument("--takes", type=int, default=3)
ap.add_argument("--only", default="")
ap.add_argument("--exaggeration", type=float, default=0.45)
ap.add_argument("--cfg", type=float, default=0.4)
ap.add_argument("--temperature", type=float, default=0.75)
ap.add_argument("--ref", default="", help="reference clip to clone the voice from")
ap.add_argument("--out", default="vo")
a = ap.parse_args()
OUT = ROOT / "build" / a.out
OUT.mkdir(parents=True, exist_ok=True)

from chatterbox.tts import ChatterboxTTS

device = "mps" if torch.backends.mps.is_available() else "cpu"
_load = torch.load
torch.load = lambda *x, **k: _load(*x, **{**k, "map_location": torch.device(device)})
model = ChatterboxTTS.from_pretrained(device=device)
if a.ref:
    model.prepare_conditionals(a.ref, exaggeration=a.exaggeration)
lines = json.loads((ROOT / "voiceover.json").read_text())
only = set(a.only.split(",")) if a.only else None
for ln in lines:
    if only and ln["id"] not in only:
        continue
    for k in range(a.takes):
        if (OUT / f"{ln['id']}_t{k}.wav").exists():
            continue  # resumable: keep takes already generated
        torch.manual_seed(1000 + k)
        wav = model.generate(ln["text"], audio_prompt_path=None, exaggeration=a.exaggeration, cfg_weight=a.cfg, temperature=a.temperature)
        p = OUT / f"{ln['id']}_t{k}.wav"
        torchaudio.save(str(p), wav.cpu(), model.sr)
        print(p.name, f"{wav.shape[-1] / model.sr:.2f}s", flush=True)
        del wav
        gc.collect()
        if device == "mps":
            torch.mps.empty_cache()
