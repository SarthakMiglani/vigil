// Deterministic animation engine: every visual is a pure function of time t (seconds).
// Attributes:
//   data-in / data-out          appear / disappear times; data-fx: up|down|left|right|fade|zoom|pop|blur; data-dur
//   data-type                   typewriter over data-dur seconds (from data-in)
//   data-count="a,b"            count-up from a to b; data-dec, data-suffix, data-prefix
//   data-w="62"                 width grows to 62% over data-dur from data-in
//   data-h="40"                 height grows to 40% over data-dur
//   data-draw                   SVG stroke draws over data-dur from data-in
//   data-follow="#pathId"       moves along an SVG path: data-period, data-in, data-out (loops)
//   data-cam='[[t,x,y,s],...]'  camera keyframes (translate px, scale), eased
//   data-hl                     highlight box pulse after appearing
const ease = x => x <= 0 ? 0 : x >= 1 ? 1 : 1 - Math.pow(1 - x, 3);
const easeIO = x => x <= 0 ? 0 : x >= 1 ? 1 : x < .5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2;
const num = (el, k, d) => el.dataset[k] !== undefined ? parseFloat(el.dataset[k]) : d;

function fxStyle(fx, p, out) {
  const q = out ? 1 - p : p, k = 1 - ease(q);
  switch (fx) {
    case "up": return `translateY(${k * 40}px)`;
    case "down": return `translateY(${-k * 40}px)`;
    case "left": return `translateX(${k * 60}px)`;
    case "right": return `translateX(${-k * 60}px)`;
    case "zoom": return `scale(${0.85 + 0.15 * ease(q)})`;
    case "pop": { const s = q >= 1 ? 1 : 0.6 + 0.4 * ease(q) + Math.sin(Math.min(q, 1) * Math.PI) * 0.08; return `scale(${s})`; }
    default: return "";
  }
}

function seek(t) {
  document.querySelectorAll("[data-in]").forEach(el => {
    const tin = num(el, "in", 0), tout = num(el, "out", 1e9), dur = num(el, "dur", 0.6), fx = el.dataset.fx || "up";
    let op = 1, tr = "";
    if (t < tin) { op = 0; tr = fxStyle(fx, 0, false); }
    else if (t < tin + dur) { const p = (t - tin) / dur; op = ease(p); tr = fxStyle(fx, p, false); }
    else if (t >= tout) { const p = Math.min(1, (t - tout) / 0.45); op = 1 - ease(p); tr = fxStyle(fx === "pop" ? "zoom" : fx, p, true); }
    if (el.dataset.hl !== undefined && t >= tin + dur && t < tout) {
      const ph = ((t - tin - dur) % 1.6) / 1.6; el.style.boxShadow = `0 0 0 ${3 + 6 * Math.sin(ph * Math.PI)}px rgba(255,196,0,${0.35 - 0.25 * ph})`;
    }
    el.style.opacity = op;
    if (fx === "blur") el.style.filter = `blur(${(1 - op) * 12}px)`;
    if (!el.dataset.cam) el.style.transform = ((el.dataset.base || "") + " " + tr).trim() || "none";
    // typewriter
    if (el.dataset.type !== undefined) {
      if (!el.dataset.full) el.dataset.full = el.textContent;
      const full = el.dataset.full, d = num(el, "type", 1.5);
      const n = Math.round(full.length * Math.max(0, Math.min(1, (t - tin) / d)));
      el.innerHTML = full.slice(0, n).replace(/&/g, "&amp;").replace(/</g, "&lt;") + (n < full.length && t >= tin ? '<span class="caret"></span>' : "");
    }
    if (el.dataset.count !== undefined) {
      const [a, b] = el.dataset.count.split(",").map(Number), d = num(el, "cdur", 1.4), dec = num(el, "dec", 0);
      const v = a + (b - a) * ease(Math.max(0, Math.min(1, (t - tin) / d)));
      el.textContent = (el.dataset.prefix || "") + v.toLocaleString("en-US", {minimumFractionDigits: dec, maximumFractionDigits: dec}) + (el.dataset.suffix || "");
    }
    if (el.dataset.w !== undefined) el.style.width = (num(el, "w", 0) * ease(Math.max(0, Math.min(1, (t - tin) / num(el, "gdur", 1.2))))) + "%";
    if (el.dataset.h !== undefined) el.style.height = (num(el, "h", 0) * ease(Math.max(0, Math.min(1, (t - tin) / num(el, "gdur", 1.2))))) + "%";
    if (el.dataset.draw !== undefined && el.getTotalLength) {
      const L = el.getTotalLength(); el.style.strokeDasharray = L; el.style.strokeDashoffset = L * (1 - ease(Math.max(0, Math.min(1, (t - tin) / num(el, "ddur", 1.0)))));
    }
  });
  document.querySelectorAll("[data-follow]").forEach(el => {
    const path = document.querySelector(el.dataset.follow); if (!path) return;
    const tin = num(el, "in", 0), tout = num(el, "out", 1e9), period = num(el, "period", 1.6), off = num(el, "offset", 0);
    if (t < tin || t > tout) { el.setAttribute("opacity", 0); return; }
    const ph = (((t - tin) / period + off) % 1 + 1) % 1, L = path.getTotalLength(), pt = path.getPointAtLength(L * ph);
    el.setAttribute("cx", pt.x); el.setAttribute("cy", pt.y); el.setAttribute("opacity", Math.sin(ph * Math.PI));
  });
  document.querySelectorAll("[data-cam]").forEach(el => {
    const ks = JSON.parse(el.dataset.cam); let k0 = ks[0], k1 = ks[ks.length - 1];
    for (let i = 0; i < ks.length - 1; i++) if (t >= ks[i][0] && t <= ks[i + 1][0]) { k0 = ks[i]; k1 = ks[i + 1]; break; }
    if (t < ks[0][0]) k1 = k0; if (t > ks[ks.length - 1][0]) k0 = k1;
    const p = k1[0] === k0[0] ? 1 : easeIO((t - k0[0]) / (k1[0] - k0[0]));
    const x = k0[1] + (k1[1] - k0[1]) * p, y = k0[2] + (k1[2] - k0[2]) * p, s = k0[3] + (k1[3] - k0[3]) * p;
    el.style.transformOrigin = "0 0"; el.style.transform = `translate(${x}px, ${y}px) scale(${s})`;
  });
  // global fade in/out of the whole scene
  // scenes are joined with crossfades; only the first and last scene fade from/to black
  const D = window.DURATION || 10;
  const f = Math.min(1, window.FADE_IN ? t / 0.8 : 1, window.FADE_OUT ? (D - t) / 1.0 : 1);
  document.getElementById("stage").style.opacity = Math.max(0, f);
  if (window.onTick) window.onTick(t);
}
window.seek = seek;
document.addEventListener("DOMContentLoaded", () => { if (location.hash === "#preview") { let s = performance.now(); const loop = () => { seek(((performance.now() - s) / 1000) % (window.DURATION || 10)); requestAnimationFrame(loop); }; loop(); } else seek(0); });
