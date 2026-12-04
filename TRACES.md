# Vigil — decision trace walkthroughs

Every decision below is a real decision from the Meko Cloud run `cloud-stress_201` (world `stress_201`, rings using evasive tradecraft). Each one is stored in Meko as a conversation turn with its reasoning, plan and the ids of the memories it used: open the `vigil-signals-…` datapack in the Meko portal, go to **Conversations**, pick the agent's conversation for the account, and expand **Decision trace**. Ground truth (shown at the end of each walkthrough) comes from the simulator and was never visible to the agents.

## 1. Shared memory catches what one agent cannot

**login success** on `acct_0081` at 2026-11-10 19:49, seen by the **identity-agent**: ip `183.82.178.76`, asn_type `residential`, country `IN`, device_id `dev_acct_0081_b349`, os `iOS 18`

**What had already happened on this account (last 3 days):**

- 11-08 19:48 — login / login_success
- 11-10 10:16 — login / login_failed
- 11-10 19:46 — login / login_success
- 11-10 19:48 — device / device_enrolled → device-agent decided **step_up** (risk 0.23)

**How the decision was made** — own model 1%, fusion over the shared case file 96% → risk **96%** → **FREEZE**

- *own channel model*: identity-agent model p=0.01 (new_device)
- *shared case file (another agent)*: device-agent @ 11-10T19:48: new_device (p=0.67) (Meko memory `a5d43986-365b-4fcf-9fb2-7d5ab4618823`)

> The identity agent saw a login success on acct_0081 and its own model rated it 1% risky (new_device R2). In the shared case file, 1 other agent(s) had already reported 1 signal(s): device-agent @ 11-10T19:48: new_device (p=0.67). Combined risk 96% → FREEZE.

Meko trace: conversation turn `5513a98e1c9b0f6fddf2956e98e24acc` in the identity-agent conversation for `acct_0081`.

**Ground truth:** planted takeover `ato_12` by `ring_mantis` (playbook `phish_aitm`): **login_new_device** → contact_change_email → payee_added → cashout. Stopped at step 1 of 4; the remaining steps, including the cash-out, never happened.

## 2. Collective memory recognises a known attacker device

**device enrolled** on `acct_0016` at 2026-11-23 20:46, seen by the **device-agent**: ip `116.86.147.159`, asn_type `residential`, country `SG`, device_id `fp_falcon_11`, os `Windows 11`

**What had already happened on this account (last 3 days):**

- 11-23 19:39 — login / login_failed

**How the decision was made** — own model 67%, fusion over the shared case file 33% → risk **33%** → **STEP_UP**

- *own channel model*: device-agent model p=0.67 (new_device)
- *collective memory: known attacker*: device:fp_falcon_11 used in confirmed ato_15 (single:ato_15) — R7

> The device agent saw a device enrolled on acct_0016 and its own model rated it 67% risky (new_device R2). Collective memory: device:fp_falcon_11 used in confirmed ato_15 (single:ato_15) — R7. Combined risk 33% → STEP_UP.

Meko trace: conversation turn `20692472f7ad43c934f136285b0807db` in the device-agent conversation for `acct_0016`.

**Ground truth:** planted takeover `ato_18` by `ring_falcon` (playbook `stuffing`): stuffing_burst → **login_new_device** → password_reset_sms → payee_added → test_transfer → cashout. Stopped at step 2 of 6; the remaining steps, including the cash-out, never happened.

## 3. A SIM-swap sequence across support and identity

**password reset** on `acct_0052` at 2026-11-03 11:46, seen by the **identity-agent**: ip `182.68.112.159`, asn_type `residential`, country `IN`, device_id `fp_ad_7610803`, method `sms_otp`

**What had already happened on this account (last 3 days):**

- 11-01 13:58 — login / login_success
- 11-01 14:11 — payments / transfer
- 11-02 10:35 — login / login_success
- 11-03 10:47 — support / support_contact → support-agent decided **allow** (risk 0.01)

**How the decision was made** — own model 98%, fusion over the shared case file 99% → risk **99%** → **FREEZE**

- *own channel model*: identity-agent model p=0.98 (new_device, password_reset)
- *shared case file (another agent)*: support-agent @ 11-03T10:47: weak_kyc_change (p=0.06) (Meko memory `59d2c912-eda9-4592-ab5d-689eba9d9a78`)

> The identity agent saw a password reset on acct_0052 and its own model rated it 98% risky (new_device R2, password_reset R4). In the shared case file, 1 other agent(s) had already reported 1 signal(s): support-agent @ 11-03T10:47: weak_kyc_change (p=0.06). Combined risk 99% → FREEZE.

Meko trace: conversation turn `0408f132701ee4532474e120eb573e03` in the identity-agent conversation for `acct_0052`.

**Ground truth:** planted takeover `ato_04` by `ring_heron` (playbook `sim_swap`): support_change_phone → **password_reset_sms** → login_new_device → mfa_reset → payee_added → cashout. Stopped at step 2 of 6; the remaining steps, including the cash-out, never happened.

## 4. When Vigil is wrong: a genuine customer frozen, and how it recovers

**login success** on `acct_0035` at 2026-11-14 12:12, seen by the **identity-agent**: ip `94.200.145.40`, asn_type `mobile`, country `AE`, device_id `dev_acct_0035_b1375`, os `iOS 18`

**What had already happened on this account (last 3 days):**

- 11-11 13:33 — login / login_success
- 11-12 15:33 — login / login_success
- 11-13 12:23 — login / login_success → identity-agent decided **step_up** (risk 0.46)
- 11-13 22:40 — login / login_success → identity-agent decided **allow** (risk 0.00)

**How the decision was made** — own model 99%, fusion over the shared case file 75% → risk **75%** → **FREEZE**

- *own channel model*: identity-agent model p=0.99 (new_device)

> The identity agent saw a login success on acct_0035 and its own model rated it 99% risky (new_device R2). Combined risk 75% → FREEZE.

Meko trace: conversation turn `9d596c01e9bfc6f855df7e242e9fe8bc` in the identity-agent conversation for `acct_0035`.

**Ground truth:** a genuine customer. This was a false alarm. Three hours later the customer passed video verification; the analyst agent wrote a `cleared` memory into the account's case file, which damps the same pattern on this account next time (two-sided learning). Across the run, genuine customers held or frozen: see RESULTS.md.

## Verifying a trace

`python -m vigil.traces` re-reads each decision above from AMP Postgres and fetches its conversation from Meko Cloud with `conversation_get` to confirm the trace exists (results below).

- `identity-agent · acct_0081` turn `5513a98e1c9b0f6fddf2956e98e24acc`: found in Meko
- `device-agent · acct_0016` turn `20692472f7ad43c934f136285b0807db`: found in Meko
- `identity-agent · acct_0052` turn `0408f132701ee4532474e120eb573e03`: found in Meko
- `identity-agent · acct_0035` turn `9d596c01e9bfc6f855df7e242e9fe8bc`: found in Meko
