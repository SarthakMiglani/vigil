"""Point-in-time features.

`ChannelState` is what one channel agent knows: the onboarding profile plus the history of events on its own
channels. It never sees other channels, so the same code serves the isolated and shared arms; cross-channel
knowledge only arrives through the shared case file (see `case_features`).

Every feature uses only events strictly before the current one.
"""
from __future__ import annotations

import math
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta

ASN_TYPES = ["residential", "mobile", "business", "hosting", "vpn"]
VERIFY_STRENGTH = {"branch_kyc": 1.0, "video_kyc": 0.9, "app_session": 0.8, "security_question": 0.3, "dob_and_last4": 0.15, "none": 0.0}
URGENCY = re.compile(r"\b(urgent|urgently|immediately|today|asap|stuck|airport|travell?ing|abroad|lost|payment due|quickly)\b", re.I)
IDENTITY_CLAIM = re.compile(r"\b(i am the account holder|confirm my date of birth|my husband|my wife|on behalf)\b", re.I)
SIGNAL_KINDS = ["stuffing", "new_device", "risky_network", "password_reset", "mfa_reset", "contact_change",
                "weak_kyc_change", "new_payee", "test_transfer", "large_transfer"]


def ip24(ip: str | None) -> str | None:
    return ".".join(ip.split(".")[:3]) + ".0/24" if ip else None


def ts(e) -> datetime:
    return datetime.fromisoformat(e["ts"])


class ChannelState:
    def __init__(self, profiles: dict, channels: set[str]):
        self.channels = channels
        self.p = profiles
        self.hist: dict[str, deque] = defaultdict(lambda: deque(maxlen=400))
        self.known_dev = {a: set(v["devices"]) for a, v in profiles.items()}
        self.known_ip = {a: {v["home_ip"]} | ({v["office_ip"]} if v.get("office_ip") else set()) for a, v in profiles.items()}
        self.known_ip24 = {a: {ip24(x) for x in s} for a, s in self.known_ip.items()}
        self.known_payee = {a: set(v["payees"]) for a, v in profiles.items()}
        self.payee_added_at: dict[tuple, datetime] = {}
        self.dev_accounts: dict[str, set] = defaultdict(set)
        self.ip24_accounts: dict[str, set] = defaultdict(set)
        self.payee_accounts: dict[str, set] = defaultdict(set)
        self.rtt: dict[str, list] = defaultdict(list)

    # ---- features for one event, before it is observed
    def features(self, e: dict) -> dict:
        a, t = e["account"], ts(e)
        prof = self.p[a]
        h = [x for x in self.hist[a] if t - ts(x) <= timedelta(days=7)]
        h24 = [x for x in h if t - ts(x) <= timedelta(hours=24)]
        f = {
            "hour_dev": min(abs(t.hour - prof["active_hour"]), 24 - abs(t.hour - prof["active_hour"])),
            "night": int(t.hour < 6),
            "country_mismatch": int(bool(e.get("country")) and e.get("country") != prof["country"]),
            "ip_known": int(e.get("ip") in self.known_ip[a]) if e.get("ip") else -1,
            "ip24_known": int(ip24(e.get("ip")) in self.known_ip24[a]) if e.get("ip") else -1,
            "device_known": int(e.get("device_id") in self.known_dev[a]) if e.get("device_id") else -1,
            "dev_accounts": len(self.dev_accounts.get(e.get("device_id"), ())),
            "ip24_accounts": len(self.ip24_accounts.get(ip24(e.get("ip")), ())),
            "events_24h": len(h24),
            "failed_24h": sum(x.get("attempts", 0) for x in h24 if x["type"] == "login_failed"),
            "new_devices_7d": sum(1 for x in h if x.get("device_id") and x.get("_new_dev")),
        }
        for k in ASN_TYPES:
            f[f"asn_{k}"] = int(e.get("asn_type") == k)
        r = self.rtt[a]
        f["rtt_z"] = ((e["rtt_ms"] - sum(r) / len(r)) / (1 + (max(r) - min(r)) / 2)) if e.get("rtt_ms") and len(r) >= 3 else 0.0
        typ = e["type"]
        f["attempts"] = e.get("attempts", 0)
        f["success"] = int(typ == "login_success")
        f["reset_sms"] = int(typ == "password_reset" and e.get("method") == "sms_otp")
        f["reset_email"] = int(typ == "password_reset" and e.get("method") == "email_link")
        f["mfa_reset"] = int(typ == "mfa_reset")
        f["contact_change_no_otp"] = int(typ == "contact_change" and e.get("method") == "session_no_otp")
        f["contact_change"] = int(typ == "contact_change")
        f["emulator"] = int("emulator" in (e.get("os") or ""))
        if typ == "support_contact":
            txt = e.get("transcript", "")
            f["verify_strength"] = VERIFY_STRENGTH.get(e.get("verified_by"), 0.5)
            f["intent_change"] = int(e.get("intent") in ("change_phone", "change_email"))
            f["urgency"] = len(URGENCY.findall(txt))
            f["identity_claim"] = len(IDENTITY_CLAIM.findall(txt))
            f["caller_ip_known"] = int(e.get("caller_ip") in self.known_ip[a])
        else:
            f.update(verify_strength=-1, intent_change=0, urgency=0, identity_claim=0, caller_ip_known=-1)
        if typ in ("transfer", "payee_added"):
            amt = e.get("amount", 0.0)
            payee = e.get("payee")
            added = self.payee_added_at.get((a, payee))
            f["amount_ratio"] = amt / prof["spend"] if amt else 0.0
            f["log_amount"] = math.log1p(amt)
            f["tiny"] = int(0 < amt < 10)
            f["payee_known"] = int(payee in self.known_payee[a])
            f["payee_accounts"] = len(self.payee_accounts.get(payee, ()))
            f["payee_age_h"] = (t - added).total_seconds() / 3600 if added else (-1 if payee not in self.known_payee[a] else 9999)
            f["is_add"] = int(typ == "payee_added")
        else:
            f.update(amount_ratio=0.0, log_amount=0.0, tiny=0, payee_known=-1, payee_accounts=0, payee_age_h=-1, is_add=0)
        return f

    # ---- learn from an event once it has been allowed to happen
    def observe(self, e: dict, trusted: bool):
        a = e["account"]
        x = dict(e)
        x["_new_dev"] = bool(e.get("device_id")) and e["device_id"] not in self.known_dev[a]
        self.hist[a].append(x)
        if e.get("device_id"):
            self.dev_accounts[e["device_id"]].add(a)
        if e.get("ip"):
            self.ip24_accounts[ip24(e["ip"])].add(a)
        if e.get("payee"):
            self.payee_accounts[e["payee"]].add(a)
            if e["type"] == "payee_added":
                self.payee_added_at[(a, e["payee"])] = ts(e)
        if e.get("rtt_ms") and e.get("asn_type") not in ("hosting", "vpn"):
            self.rtt[a].append(e["rtt_ms"])
        if trusted and e["type"] in ("login_success", "device_enrolled", "transfer"):
            if e.get("device_id"):
                self.known_dev[a].add(e["device_id"])
            if e.get("ip"):
                self.known_ip[a].add(e["ip"])
                self.known_ip24[a].add(ip24(e["ip"]))
        if trusted and e["type"] == "transfer" and e.get("payee"):
            self.known_payee[a].add(e["payee"])


def signal_kinds(e: dict, f: dict) -> list[str]:
    """Human-readable labels for what made an event suspicious (used in memory text and fusion features)."""
    k = []
    if e["type"] == "login_failed" and e.get("attempts", 0) >= 6:
        k.append("stuffing")
    if f.get("device_known") == 0 and e["type"] in ("login_success", "device_enrolled", "password_reset", "mfa_reset"):
        k.append("new_device")
    if f.get("asn_hosting") or f.get("asn_vpn") or f.get("country_mismatch"):
        k.append("risky_network")
    if e["type"] == "password_reset":
        k.append("password_reset")
    if e["type"] == "mfa_reset":
        k.append("mfa_reset")
    if e["type"] == "contact_change":
        k.append("contact_change")
    if e["type"] == "support_contact" and f.get("intent_change") and f.get("verify_strength", 1) < 0.5:
        k.append("weak_kyc_change")
    if e["type"] == "payee_added" or (e["type"] == "transfer" and f.get("payee_known") == 0):
        k.append("new_payee")
    if f.get("tiny") and f.get("payee_known") == 0:
        k.append("test_transfer")
    if f.get("amount_ratio", 0) > 2.5:
        k.append("large_transfer")
    return k


def case_features(e: dict, agent: str, local_p: float, kinds: list[str], case: list[dict]) -> dict:
    """Features from the shared case file: what other agents have reported on this account recently."""
    t = ts(e)
    recent = [c for c in case if timedelta(0) <= t - datetime.fromisoformat(c["ts"]) <= timedelta(days=10)]
    others = [c for c in recent if c["agent"] != agent]
    f = {"local_p": local_p, "n_signals": len(recent), "n_other": len(others),
         "n_agents": len({c["agent"] for c in recent} | {agent}),
         "max_other_p": max((c["p"] for c in others), default=0.0),
         "sum_other_p": sum(c["p"] for c in others),
         "hours_since_other": min(((t - datetime.fromisoformat(c["ts"])).total_seconds() / 3600 for c in others), default=999.0),
         "span_hours": ((t - min(datetime.fromisoformat(c["ts"]) for c in recent)).total_seconds() / 3600) if recent else 0.0}
    seen = set(kinds)
    for c in recent:
        seen.update(c["kinds"])
    for k in SIGNAL_KINDS:
        f[f"k_{k}"] = int(k in seen)
    f["k_count"] = len(seen)
    return f
