"""Capture real dashboard footage for the demo video (1920x1080, headless Chrome).

python video/capture_dashboard.py      (dashboard must be running on :8765)
"""
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

OUT = Path(__file__).parent / "assets" / "dash"
OUT.mkdir(parents=True, exist_ok=True)
URL = "http://localhost:8765/"


def shot(page, name, full=False, wait=1.2):
    time.sleep(wait)
    page.screenshot(path=str(OUT / f"{name}.png"), full_page=full)
    print("captured", name)


with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome", headless=True)
    page = b.new_page(viewport={"width": 1920, "height": 1080}, device_scale_factor=1)
    page.goto(URL + "#overview")
    page.wait_for_load_state("networkidle")
    shot(page, "overview_full", full=True, wait=2)
    page.evaluate("show('results')")
    shot(page, "results_full", full=True, wait=1.5)
    page.evaluate("show('replay')")
    time.sleep(1)
    page.select_option("#rpWorld", "stress_201")
    page.evaluate("drawReplay()")
    shot(page, "replay_full", full=True, wait=2)
    # featured decision: identity agent alone said 1%, shared case file -> freeze
    page.evaluate("""async () => { show('cases'); await loadRuns(); document.querySelector('#csRun').value = 'stress_201-collective';
                     await openCase('stress_201-collective', 'acct_0081'); }""")
    shot(page, "case_acct_0081", wait=2)
    page.evaluate("""async () => { const d = await get('/api/run/stress_201-collective/decision/w201_00871');
                     drawer(true, explainHTML({...d, run_id: 'stress_201-collective'})); }""")
    shot(page, "drawer_w201_00871", wait=1.5)
    page.evaluate("drawer(false)")
    page.evaluate("show('cloud')")
    shot(page, "cloud", wait=4)
    page.evaluate("show('rings'); document.querySelector('#rgRun').value='stress_201-collective'; document.querySelector('#rgGo').click();")
    shot(page, "rings", wait=6)
    # live run, captured as a time-lapse
    page.evaluate("show('live')")
    time.sleep(1)
    page.select_option("#lvWorld", "stress_202")
    page.select_option("#lvArm", "collective")
    page.fill("#lvPace", "0.25")
    page.click("#lvStart")
    for i in range(36):
        time.sleep(2.5)
        page.screenshot(path=str(OUT / f"live_{i:02d}.png"))
        status = page.inner_text("#lvStatus")
        if status.startswith("done"):
            print("live done at frame", i)
            break
    page.screenshot(path=str(OUT / "live_done.png"))
    # open the newest freeze in the live feed
    page.evaluate("""() => { const it = [...document.querySelectorAll('#feed .item')].find(x => x.innerText.includes('freeze')); it && it.click(); }""")
    shot(page, "live_drawer", wait=1.2)
    b.close()
