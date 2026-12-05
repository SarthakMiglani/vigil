"""Frame-accurate scene renderer.

python video/render.py --stills 02_problem 1,5,12,22      # contact sheet of stills for checking layout
python video/render.py --scenes all --jobs 3              # render every scene's frames (JPEG) at 30 fps
"""
import argparse
import re
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SCENES = ROOT / "scenes"
FRAMES = ROOT / "build" / "frames"
FPS = 30


def duration(name):
    m = re.search(r"DURATION=([\d.]+)", (SCENES / f"{name}.html").read_text())
    return float(m.group(1))


def render_scene(name, fps=FPS):
    from playwright.sync_api import sync_playwright
    out = FRAMES / name
    out.mkdir(parents=True, exist_ok=True)
    for f in out.glob("*.jpg"):
        f.unlink()
    n = int(round(duration(name) * fps))
    t0 = time.time()
    with sync_playwright() as p:
        b = p.chromium.launch(channel="chrome", headless=True)
        pg = b.new_page(viewport={"width": 1920, "height": 1080}, device_scale_factor=1)
        pg.goto((SCENES / f"{name}.html").as_uri())
        pg.wait_for_load_state("load")
        pg.evaluate("document.fonts.ready")
        for i in range(n):
            pg.evaluate(f"seek({i / fps})")
            pg.screenshot(path=str(out / f"f_{i:05d}.jpg"), type="jpeg", quality=92)
        b.close()
    return f"{name}: {n} frames in {time.time() - t0:.0f}s"


def stills(name, times):
    from playwright.sync_api import sync_playwright
    from PIL import Image
    imgs = []
    with sync_playwright() as p:
        b = p.chromium.launch(channel="chrome", headless=True)
        pg = b.new_page(viewport={"width": 1920, "height": 1080})
        pg.goto((SCENES / f"{name}.html").as_uri())
        pg.wait_for_load_state("load")
        for t in times:
            pg.evaluate(f"seek({t})")
            path = ROOT / "build" / f"still_{name}_{t}.png"
            pg.screenshot(path=str(path))
            imgs.append(Image.open(path).convert("RGB").resize((960, 540)))
        b.close()
    cols = 2
    sheet = Image.new("RGB", (960 * cols, 540 * ((len(imgs) + 1) // cols)), "black")
    for i, im in enumerate(imgs):
        sheet.paste(im, ((i % cols) * 960, (i // cols) * 540))
    p = ROOT / "build" / f"sheet_{name}.jpg"
    sheet.save(p, quality=85)
    print(p)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--stills", nargs=2, metavar=("SCENE", "TIMES"))
    ap.add_argument("--scenes", nargs="*")
    ap.add_argument("--jobs", type=int, default=3)
    a = ap.parse_args()
    if a.stills:
        stills(a.stills[0], [float(x) for x in a.stills[1].split(",")])
    if a.scenes:
        names = sorted(p.stem for p in SCENES.glob("[0-9]*.html")) if a.scenes == ["all"] else a.scenes
        with ProcessPoolExecutor(a.jobs) as ex:
            for r in ex.map(render_scene, names):
                print(r, flush=True)
