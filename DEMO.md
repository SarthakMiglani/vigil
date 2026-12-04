# Demo video script (target 4:30, hard limit 5:00)

Record the dashboard (`uvicorn vigil.dashboard.server:app --port 8765`, browser at 1440×900) and the Meko portal.
Speak over it; the numbers quoted come from RESULTS.md, so re-read them before recording.

| Time | Screen | Say |
|---|---|---|
| 0:00–0:25 | Dashboard, **Overview** chapters 1–2 (scroll slowly) | "Account takeover is a sequence: probe, get in, lock the owner out, cash out. Each step reaches a different system and looks harmless. Vigil is four detection agents that share one memory through Meko, so the login agent knows what support heard an hour ago." |
| 0:25–0:55 | **Overview** chapters 3–4 (How we tested, What we found) | "We tested on held-out worlds where fraud rings use tactics our models never saw in training. Agents alone stop attackers before they get into the account 55% of the time. With Meko case files, 100%. With collective memory, half of all takeovers are stopped before the customer is even locked out, against 12% for agents alone, and genuine customers are not inconvenienced more." |
| 0:55–1:40 | **Attack replay**, world stress_201, scroll two attacks | "Each row is one planted takeover. Striped cells are steps the attacker completed. Agents alone (blue) usually stop the attacker mid-way, after the password or phone number has changed. With shared memory (orange, green) the attack dies at the first step, because the device agent's signal is already in the account's case file when the login agent looks." |
| 1:40–2:30 | **Live**, "+ Meko collective memory", pace 0.2; click a freeze | "Live: every risky decision appears with a plain-English reason. This login looked 1% risky to the identity agent on its own; the device agent had filed a signal minutes earlier, the fusion model reads the shared case file, and the account is frozen. Every piece of evidence links to a Meko memory id." Click an incident card: "When fraud is confirmed, the analyst agent writes the attacker's infrastructure and pretext to collective memory and saves a case report as a Meko artifact." |
| 2:30–3:05 | **Meko portal** → `vigil-signals-cloud-…` → Conversations → expand Decision trace; then `vigil-patterns-cloud-…` → Memories, Artifacts | "The same decision in Meko Cloud: reasoning, plan, and the memory ids it used. Collective memory holds confirmed IOCs and pretexts, promoted after review; the playbook is the knowledge base; case reports are artifacts." |
| 3:05–3:35 | **Cloud & learning** tab | "On Meko Cloud, the context store is AMP Postgres inside a datapack: events, decisions and the entity graph next to the memory. Meko's self-learning flagged searches that came back weak; our analyst checks each wording's base rate before adding context, so ordinary customer wording never becomes an attack pattern, and Meko verified each fix: low to mid." |
| 3:35–4:05 | **Rings**, a collective-memory run; **Traces** tab | "Confirmed incidents linked by shared devices, mules and IP ranges become rings Vigil discovers without labels. And for auditors: four decisions walked through end to end, including one where Vigil was wrong and how the customer's verification teaches it." |
| 4:05–4:30 | **Overview** chapter 5 (Honest notes), then **Results in detail** → Investigator calibration | "We also tried a Claude investigator for grey-zone calls. Uncalibrated, it held 16 genuine customers; calibrated on held-out worlds, 3. It still doesn't beat collective memory here, so we report it honestly as a second opinion. Vigil: a fraud team that remembers the attacker." |

Each tab opens with a three-part banner (what you're looking at · how to read it · takeaway): pause on it for a second so
viewers can read along. Setups are named in plain language: Agents alone, + Meko case files, + Meko collective memory, + Claude investigator.

Checklist before recording: dashboard running against fresh results (`python -m vigil.evaluate`, `python -m vigil.report`); a
collective run selected in Rings and Cases; Meko portal signed in with the `vigil-*-cloud-*` datapacks open in tabs.
