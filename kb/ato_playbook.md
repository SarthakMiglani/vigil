# Account Takeover (ATO) Response Playbook

Synthetic playbook used by the Vigil agents. Rule IDs are cited in decision traces.

## R1 Credential stuffing
Four or more failed logins in one burst from an unrecognised device, especially from hosting or VPN networks, is automated credential testing. Alone it warrants a step-up on the next login. Followed within ten days by any other risk signal on the same account, treat the account as under takeover.

## R2 Unrecognised device or session
New devices are common (new phones, cleared browsers). A new device becomes high risk when it follows a stuffing burst, a weakly verified contact change, or a password reset on the same account, or when the device has already been seen on another customer's account.

## R3 Contact-detail change with weak verification
A phone or email change verified only by date of birth, last four card digits or a security question is the classic SIM-swap and email-hijack step. Urgency, travel stories and third-party identity claims in the request raise the risk. Strong verification (branch KYC, video KYC, in-app with OTP) is low risk.

## R4 Credential recovery
A password reset or MFA reset by SMS from an unrecognised device after other signals means the attacker may control the recovery channel.

## R5 Mule payee and test transfer
A small transfer to a never-used payee checks that the account works before cash-out. A payee that already received money from another customer's compromised account is a mule.

## R6 Cash-out
A transfer several times the customer's usual spend to a new payee is the final step. If the account has any open risk signal, hold the funds before they move.

## R7 Known attacker infrastructure and tradecraft
Device fingerprints and payees seen in confirmed incidents are hard indicators: a match is always at least a step-up; whether to hold or freeze depends on the rest of the case file (measured: forcing a freeze on any hard match plus one other signal added no detection and froze genuine customers whose own devices appeared in an incident). Shared IP ranges are soft indicators and must be discounted by how many legitimate customers use them. A support request that reuses a confirmed ring's pretext, even reworded, is the same tradecraft.

## R8 Do not trust a compromised second factor
After a weakly verified phone change, an MFA reset or a session-only email change, SMS or email OTP no longer proves identity. Step-up must use a channel the attacker cannot control (in-app biometric on a known device, video KYC) or the action must be held.

## Response ladder
- allow — no action
- step_up — one-time challenge on a channel the customer controls
- hold — action paused (funds held, change not applied) until strong verification
- freeze — session revoked, account locked, analyst alerted

Graduated responses protect the real customer: a takeover victim should be inconvenienced as little as the attacker is stopped.
