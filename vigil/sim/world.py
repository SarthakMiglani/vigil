"""World simulator v2: customers, channels, fraud rings and look-alike benign behaviour.

A world is a 30-day stream of events across five channels:
  login    — login_success / login_failed (RBA-style: ip, asn, asn_type, country, city, user_agent, rtt_ms)
  device   — device_enrolled
  account  — password_reset, contact_change (email/phone), mfa_reset
  support  — support_contact with a free-text transcript, verification method and intent
  payments — payee_added, transfer

Attacks follow five playbooks run by four fraud rings plus lone attackers. Rings reuse infrastructure
(IP ranges, device fingerprints, mule payees) and social-engineering scripts, and rotate infrastructure
after it has been used a few times, so exact-indicator matching alone decays while behavioural memory holds.

Benign look-alikes are generated on purpose: travellers, new phones, VPN users, forgotten passwords reset
from a new phone, house deposits, shared household devices and office networks.

Ground truth is kept in each event's `_truth` and is never shown to agents.
"""
from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

START = datetime(2026, 11, 1)

ISPS = {  # name: (asn, asn_type, country, ip_prefixes)
    "Jio": (55836, "mobile", "IN", ["49.36", "49.37", "157.48"]),
    "Airtel": (24560, "residential", "IN", ["122.161", "182.68"]),
    "ACT": (24309, "residential", "IN", ["106.51", "183.82"]),
    "Comcast": (7922, "residential", "US", ["73.15", "98.207"]),
    "BT": (2856, "residential", "GB", ["86.4", "81.152"]),
    "Singtel": (9506, "residential", "SG", ["116.86"]),
    "Etisalat": (5384, "mobile", "AE", ["94.200"]),
}
HOSTING = [("DigitalOcean", 14061), ("OVH", 16276), ("Hetzner", 24940), ("M247", 9009)]
VPNS = [("NordVPN-M247", 9009), ("ProtonVPN", 62371)]
CITIES = {"IN": ["Mumbai", "Delhi", "Bengaluru", "Pune"], "US": ["Austin", "Seattle"], "GB": ["London", "Leeds"],
          "SG": ["Singapore"], "AE": ["Dubai"], "NL": ["Amsterdam"], "RU": ["Moscow"], "NG": ["Lagos"],
          "TH": ["Bangkok"], "DE": ["Frankfurt"], "BR": ["São Paulo"]}
UAS = ["Chrome/131 macOS", "Safari/18 iOS", "Chrome/131 Android", "Edge/131 Windows", "Firefox/133 Windows", "BankApp/7.2 iOS",
       "BankApp/7.2 Android"]

LEGIT_SUPPORT = [
    ("change_phone", "Hi, I switched carriers and got a new number, please update it on my account.", "branch_kyc"),
    ("change_phone", "Got a new phone number after moving cities, can you update my contact details?", "app_session"),
    ("change_phone", "I'm travelling for work and bought a local SIM, can you add this number for OTPs until I'm back?", "security_question"),
    ("change_email", "I'm closing my old work email, please move my login email to my personal one.", "app_session"),
    ("change_email", "Please update my email, the old one got hacked and I don't use it anymore.", "dob_and_last4"),
    ("card_issue", "My card was declined at a store even though I have balance, can you check?", "app_session"),
    ("card_issue", "Urgent, my card got blocked while I'm abroad and I need to pay the hotel today.", "dob_and_last4"),
    ("general", "How do I download my statement for last quarter?", "app_session"),
    ("general", "What is the limit for international transfers?", "app_session"),
    ("unlock", "I got locked out after typing the wrong password a few times, can you help me get back in?", "video_kyc"),
    ("unlock", "I lost my phone yesterday and can't get the OTP, I need to access my account immediately.", "security_question"),
]

# Each ring has a favourite playbook, infrastructure and a social-engineering script it reuses.
RINGS = {
    "ring_falcon": dict(calm=['Hi, could you update my phone number please? I got a new SIM from the kiosk at the mall.', 'Hello, I picked up a new SIM at a mall kiosk, please update my number on the account.'], playbooks=["stuffing", "slow_burn"], infra="hosting", country="NL",
                        os_pool=["Android 14", "Android 13"], ua="Chrome/131 Android",
                        script=['Hello, urgent, I am travelling abroad and my bank app stopped working, I need to reset access today.', "Hi, I'm abroad on a trip and the app is not working, urgent, please reset my access today.", 'Urgent please, travelling overseas and locked out of the bank app, need access reset today.']),
    "ring_viper": dict(calm=["Hi, I'd like to change my registered mobile, the old SIM stopped working so I got a replacement from the kiosk.", 'My old SIM stopped working and the kiosk gave me a replacement, please update my registered mobile.'], playbooks=["sim_swap"], infra="hosting", country="RU", os_pool=["Android 14 (emulator)"],
                       ua="BankApp/7.2 Android",
                       script=['I lost my SIM card while travelling, please move my number to this new SIM immediately, I have a payment due.', 'My SIM was lost on my trip, move my number to the new SIM right now please, a payment is due.', 'Lost SIM while travelling. Please port my number to this new SIM immediately, payment due today.']),
    "ring_mantis": dict(calm=['Hello, I want to update the email on my account to my new address, thanks.', 'Hi, please change my account email to the new one, thank you.'], playbooks=["phish_aitm"], infra="residential_proxy", country="IN", os_pool=["iOS 18"],
                        ua="Safari/18 iOS",
                        script=['My husband changed our email, please update it, I can confirm my date of birth.', 'Please update the email on our account, my husband set up a new one, I can give my date of birth.', 'We changed our family email, my husband asked me to call, I can confirm date of birth and card digits.']),
    "ring_heron": dict(calm=['Hi, I changed my email provider recently, can you update my login email? I can answer my security questions.', 'Can you update my login email, I moved to a new email provider. Happy to answer security questions.'], playbooks=["support_social", "sim_swap"], infra="vpn", country="BR", os_pool=["Windows 11"],
                       ua="Edge/131 Windows",
                       script=['This is very urgent, I am the account holder and I am stuck at the airport, please change my email so I can reset my password.', 'I am the account holder, stuck at the airport, very urgent, change the email so I can do a password reset.', 'Urgent - stuck at airport, I am the owner of this account, please switch the email so I can reset password.']),
}

PLAYBOOKS = {  # (step, optional?)
    "stuffing": [("stuffing_burst", 0), ("login_new_device", 0), ("password_reset_sms", 1), ("payee_added", 0), ("test_transfer", 1), ("cashout", 0)],
    "slow_burn": [("stuffing_burst", 0), ("login_new_device", 0), ("payee_added", 0), ("test_transfer", 0), ("cashout", 0)],
    "sim_swap": [("support_change_phone", 0), ("password_reset_sms", 0), ("login_new_device", 0), ("mfa_reset", 1), ("payee_added", 0), ("cashout", 0)],
    "phish_aitm": [("login_new_device", 0), ("contact_change_email", 0), ("payee_added", 0), ("cashout", 0)],
    "support_social": [("support_change_email", 0), ("password_reset_email", 0), ("login_new_device", 0), ("payee_added", 0), ("cashout", 0)],
}
GAPS = {"slow_burn": (36 * 60, 72 * 60)}  # minutes between steps; default is minutes to a few hours


@dataclass
class Customer:
    id: str
    persona: str
    country: str
    city: str
    isp: str
    home_ip: str
    devices: list[dict]
    payees: list[str]
    spend: float
    active_hour: int
    rtt: int
    vpn: bool = False
    office_ip: str | None = None


@dataclass
class WorldConfig:
    seed: int = 7
    customers: int = 150
    days: int = 30
    attacks_per_ring: int = 4
    lone_attacks: int = 3
    rotate_after: int = 2  # a ring rotates IP range and devices after this many uses
    lookalikes: int = 60
    evasive_rate: float = 0.3  # share of attacks using tradecraft indistinguishable event-by-event


@dataclass
class World:
    cfg: WorldConfig
    events: list[dict] = field(default_factory=list)
    customers: dict[str, Customer] = field(default_factory=dict)
    attacks: dict[str, dict] = field(default_factory=dict)

    def __post_init__(self):
        self.r = random.Random(self.cfg.seed)
        self.days = self.cfg.days

    # ---------- helpers
    def ip(self, prefix: str) -> str:
        parts = prefix.split(".")
        while len(parts) < 4:
            parts.append(str(self.r.randint(1, 254)))
        return ".".join(parts)

    def emit(self, ts, cust, channel, type_, truth=None, **f):
        self.events.append({"ts": ts.isoformat(timespec="seconds"), "account": cust, "channel": channel, "type": type_,
                            **f, "_truth": truth or {"attack_id": None}})

    def t(self, day: float, hour: int | None = None) -> datetime:
        base = START + timedelta(days=int(day))
        h = hour if hour is not None else self.r.randint(7, 22)
        return base + timedelta(hours=h, minutes=self.r.randint(0, 59), seconds=self.r.randint(0, 59))

    # ---------- customers
    def make_customers(self):
        personas = ["commuter"] * 5 + ["homebody"] * 3 + ["traveller", "power_user", "small_business", "retiree"]
        offices = [self.ip("103.27.14") .rsplit(".", 1)[0] + ".", "52.66.8."]
        for i in range(self.cfg.customers):
            cid = f"acct_{i:04d}"
            isp = self.r.choice(list(ISPS))
            asn, asn_type, country, prefixes = ISPS[isp]
            persona = self.r.choice(personas)
            ndev = {"power_user": 3, "small_business": 2}.get(persona, self.r.choice([1, 1, 2]))
            devices = [{"id": f"dev_{cid}_{k}", "ua": self.r.choice(UAS), "os": self.r.choice(["iOS 18", "Android 14", "macOS 15", "Windows 11"])}
                       for k in range(ndev)]
            spend = {"small_business": 25000, "retiree": 900, "power_user": 9000}.get(persona, self.r.choice([1500, 3000, 6000]))
            c = Customer(cid, persona, country, self.r.choice(CITIES[country]), isp, self.ip(self.r.choice(prefixes)), devices,
                         [f"payee_{cid}_{k}" for k in range(self.r.randint(2, 6 if persona == "small_business" else 3))],
                         spend, self.r.randint(7, 21), self.r.randint(20, 90),
                         vpn=self.r.random() < 0.06,
                         office_ip=(self.r.choice(offices) + str(self.r.randint(2, 250))) if persona == "commuter" and self.r.random() < 0.5 else None)
            self.customers[cid] = c

    def home_net(self, c: Customer) -> dict:
        asn, asn_type, _, prefixes = ISPS[c.isp]
        if asn_type == "mobile":  # carrier-grade NAT: a different address almost every session
            ip = self.ip(self.r.choice(prefixes))
        elif self.r.random() < 0.12:  # residential DHCP churn
            ip = self.ip(c.home_ip.rsplit(".", 1)[0]) if self.r.random() < 0.6 else self.ip(self.r.choice(prefixes))
        else:
            ip = c.home_ip
        return dict(ip=ip, asn=asn, asn_name=c.isp, asn_type=asn_type, country=c.country, city=c.city)

    def roaming_net(self, c: Customer) -> dict:
        ctry = self.r.choice([x for x in ["US", "GB", "SG", "AE", "TH", "DE"] if x != c.country])
        kind = self.r.choice(["business", "mobile", "hosting"])  # hotel wifi, roaming SIM, airport/cloud relay
        return dict(ip=self.ip(f"{self.r.randint(60, 220)}.{self.r.randint(1, 250)}"), asn=self.r.randint(1000, 60000),
                    asn_name={"business": "HotelWiFi", "mobile": "RoamingSIM", "hosting": "iCloudPrivateRelay"}[kind],
                    asn_type=kind, country=ctry, city=self.r.choice(CITIES[ctry]))

    def login(self, ts, c: Customer, truth=None, ip=None, device=None, success=True, attempts=1, net=None, rtt=None):
        d = device or self.r.choice(c.devices)
        if net is None:
            if c.vpn and self.r.random() < 0.7:
                name, asn = self.r.choice(VPNS)
                net = dict(ip=self.ip(f"185.{self.r.randint(150, 160)}"), asn=asn, asn_name=name, asn_type="vpn", country="NL", city="Amsterdam")
            elif ip == "office":
                net = dict(ip=c.office_ip, asn=133661, asn_name="OfficeNet", asn_type="business", country=c.country, city=c.city)
            else:
                net = self.home_net(c)
        typ = "login_success" if success else "login_failed"
        extra = {"attempts": attempts} if not success else {}
        far = net.get("asn_type") in ("hosting", "vpn") or net.get("country") != c.country
        self.emit(ts, c.id, "login", typ, truth, **net, device_id=d["id"], user_agent=d["ua"], os=d["os"],
                  rtt_ms=rtt or (self.r.randint(120, 380) if far else int(c.rtt * self.r.uniform(0.75, 1.4))), **extra)
        return net

    def new_browser(self, c: Customer, tag: str) -> dict:
        return {"id": f"dev_{c.id}_{tag}", "ua": self.r.choice(UAS), "os": self.r.choice(["iOS 18", "Android 14", "macOS 15", "Windows 11"])}

    def background(self):
        for c in self.customers.values():
            rate = {"power_user": 1.2, "small_business": 1.0, "retiree": 0.15, "homebody": 0.35}.get(c.persona, 0.5)
            trip = None
            if c.persona == "traveller" or self.r.random() < 0.08:
                start = self.r.randint(0, self.days - 4)
                trip = (start, start + self.r.randint(2, 6), self.roaming_net(c))
            for day in range(self.days):
                if self.r.random() > rate:
                    continue
                hour = min(23, max(0, int(self.r.gauss(c.active_hour, 3 if c.persona != "power_user" else 5))))
                ts = self.t(day, hour)
                where = "office" if c.office_ip and ts.weekday() < 5 and 9 <= ts.hour <= 18 else None
                net = trip[2] if trip and trip[0] <= day <= trip[1] else None
                dev = None
                roll = self.r.random()
                if roll < 0.025:  # cleared cookies / new browser: a never-seen device id, no enrolment
                    dev = self.new_browser(c, f"b{day}{self.r.randint(0, 99)}")
                elif roll < 0.03:  # bought a new phone and enrolled it
                    dev = self.new_browser(c, f"p{day}")
                    n = net or self.home_net(c)
                    self.emit(ts - timedelta(seconds=40), c.id, "device", "device_enrolled", device_id=dev["id"], os=dev["os"],
                              user_agent=dev["ua"], **n)
                    c.devices.append(dev)
                    if self.r.random() < 0.3:
                        self.emit(ts + timedelta(minutes=5), c.id, "account", "mfa_reset", method="sms_fallback", device_id=dev["id"], **n)
                f = self.r.random()
                if f < 0.06:
                    self.login(ts - timedelta(minutes=1), c, success=False, attempts=self.r.randint(1, 3), ip=where, device=dev, net=net)
                elif f < 0.068:  # forgot password, many tries, then reset
                    self.login(ts - timedelta(minutes=6), c, success=False, attempts=self.r.randint(5, 12), ip=where, device=dev, net=net)
                    n = net or self.home_net(c)
                    self.emit(ts - timedelta(minutes=3), c.id, "account", "password_reset", method=self.r.choice(["email_link", "sms_otp"]),
                              device_id=(dev or c.devices[0])["id"], **n)
                net = self.login(ts, c, ip=where, device=dev, net=net)
                paydev = (dev or self.r.choice(c.devices))["id"]
                if self.r.random() < (0.55 if c.persona == "small_business" else 0.3):
                    t2 = ts + timedelta(minutes=self.r.randint(1, 15))
                    if self.r.random() < 0.1:  # paying someone new: add payee, sometimes a small verification amount first
                        p = f"payee_{c.id}_x{day}{self.r.randint(0, 9)}"
                        self.emit(t2, c.id, "payments", "payee_added", payee=p, ip=net["ip"], device_id=paydev)
                        if self.r.random() < 0.2:
                            self.emit(t2 + timedelta(minutes=2), c.id, "payments", "transfer", amount=round(self.r.uniform(1, 9), 2), payee=p,
                                      new_payee=True, ip=net["ip"], device_id=paydev)
                        c.payees.append(p)
                        amt = round(max(0.02, self.r.lognormvariate(-1.0, 0.9)) * c.spend, 2)
                        self.emit(t2 + timedelta(minutes=5), c.id, "payments", "transfer", amount=amt, payee=p, new_payee=True,
                                  ip=net["ip"], device_id=paydev)
                    else:
                        big = self.r.random() < 0.02  # rent, tuition, a car repair
                        amt = round((self.r.uniform(2.5, 5) if big else max(0.02, self.r.lognormvariate(-1.4, 0.8))) * c.spend, 2)
                        self.emit(t2, c.id, "payments", "transfer", amount=amt, payee=self.r.choice(c.payees), new_payee=False,
                                  ip=net["ip"], device_id=paydev)
            if self.r.random() < 0.05:  # profile maintenance
                self.emit(self.t(self.r.uniform(0, self.days)), c.id, "account", "contact_change", field=self.r.choice(["email", "phone"]),
                          method=self.r.choice(["in_app_with_otp"] * 4 + ["session_no_otp"]), device_id=c.devices[0]["id"], ip=c.home_ip,
                          new_value_domain=self.r.choice(["gmail.com", "outlook.com", "proton.me"]))
            for _ in range(self.r.choice([0, 0, 1, 1, 2])):
                intent, text, ver = self.r.choice(LEGIT_SUPPORT + LEGIT_SUPPORT[:5])  # contact changes are a common call reason
                if ver in ("app_session", "branch_kyc") and self.r.random() < 0.45:
                    ver = self.r.choice(["dob_and_last4", "security_question"])  # phone callers who cannot do stronger checks
                ch = self.r.choice(["chat", "phone", "phone"])
                self.emit(self.t(self.r.uniform(0, self.days)), c.id, "support", "support_contact", intent=intent,
                          channel_used=ch, verified_by=ver, transcript=text, caller_ip=self.home_net(c)["ip"] if ch == "chat" else None)

    # ---------- benign look-alikes
    def lookalikes(self):
        cases = ["travel", "new_phone", "forgot_pw_new_phone", "house_deposit", "shared_device", "vpn_new_device",
                 "legit_email_change", "locked_out_support"]
        accts = self.r.sample(sorted(self.customers), min(self.cfg.lookalikes, len(self.customers)))
        for i, cid in enumerate(accts):
            c = self.customers[cid]
            kind = cases[i % len(cases)]
            day = self.r.uniform(1, self.days - 2)
            ts = self.t(day)
            T = {"attack_id": None, "benign_case": kind}
            if kind == "travel":
                ctry = self.r.choice([x for x in ["US", "GB", "SG", "AE", "TH", "DE"] if x != c.country])
                net = dict(ip=self.ip(f"{self.r.randint(150, 220)}.{self.r.randint(1, 250)}"), asn=self.r.randint(1000, 60000),
                           asn_name="HotelWiFi", asn_type="business", country=ctry, city=self.r.choice(CITIES[ctry]))
                self.login(ts, c, T, net=net)
                p = f"payee_hotel_{cid}"
                self.emit(ts + timedelta(minutes=20), cid, "payments", "payee_added", T, payee=p, ip=net["ip"], device_id=c.devices[0]["id"])
                self.emit(ts + timedelta(hours=2), cid, "payments", "transfer", T, amount=round(0.8 * c.spend, 2), payee=p, new_payee=True,
                          ip=net["ip"], device_id=c.devices[0]["id"])
            elif kind in ("new_phone", "forgot_pw_new_phone", "vpn_new_device"):
                nd = {"id": f"dev_{cid}_n{i}", "ua": "BankApp/7.2 iOS", "os": "iOS 18"}
                asn, asn_type, _, _ = ISPS[c.isp]
                net = dict(ip=c.home_ip, asn=asn, asn_name=c.isp, asn_type=asn_type, country=c.country, city=c.city)
                if kind == "vpn_new_device":
                    net = dict(ip=self.ip("185.159"), asn=9009, asn_name="NordVPN-M247", asn_type="vpn", country="NL", city="Amsterdam")
                if kind == "forgot_pw_new_phone":
                    self.login(ts - timedelta(minutes=6), c, T, device=nd, success=False, attempts=4, net=net)
                    self.emit(ts - timedelta(minutes=3), cid, "account", "password_reset", T, method="sms_otp", device_id=nd["id"], **net)
                self.emit(ts, cid, "device", "device_enrolled", T, device_id=nd["id"], os=nd["os"], user_agent=nd["ua"], **net)
                self.login(ts + timedelta(seconds=30), c, T, device=nd, net=net)
                if kind == "new_phone":
                    self.emit(ts + timedelta(hours=2), cid, "support", "support_contact", T, intent="change_phone", channel_used="branch",
                              verified_by="branch_kyc", transcript=LEGIT_SUPPORT[0][1], caller_ip=None)
                c.devices.append(nd)
            elif kind == "house_deposit":
                p = f"payee_builder_{cid}"
                self.login(ts, c, T)
                self.emit(ts + timedelta(minutes=5), cid, "payments", "payee_added", T, payee=p, ip=c.home_ip, device_id=c.devices[0]["id"])
                self.emit(ts + timedelta(days=1, minutes=3), cid, "payments", "transfer", T, amount=round(self.r.uniform(6, 10) * c.spend, 2),
                          payee=p, new_payee=True, ip=c.home_ip, device_id=c.devices[0]["id"])
            elif kind == "shared_device":
                other = self.customers[self.r.choice([x for x in self.customers if x != cid])]
                self.login(ts, other, T, device=c.devices[0], net=dict(ip=c.home_ip, asn=ISPS[c.isp][0], asn_name=c.isp,
                                                                       asn_type=ISPS[c.isp][1], country=c.country, city=c.city))
            elif kind == "legit_email_change":
                self.login(ts, c, T)
                self.emit(ts + timedelta(minutes=3), cid, "account", "contact_change", T, field="email", method="in_app_with_otp",
                          device_id=c.devices[0]["id"], ip=c.home_ip)
            elif kind == "locked_out_support":
                self.login(ts, c, T, success=False, attempts=5)
                intent, text, ver = LEGIT_SUPPORT[6]
                self.emit(ts + timedelta(minutes=30), cid, "support", "support_contact", T, intent=intent, channel_used="phone",
                          verified_by=ver, transcript=text, caller_ip=None)
                self.emit(ts + timedelta(minutes=40), cid, "account", "password_reset", T, method="email_link",
                          device_id=c.devices[0]["id"], ip=c.home_ip, asn_type=ISPS[c.isp][1], country=c.country)

    # ---------- attacks
    def ring_infra(self, ring: str, gen: int) -> dict:
        R = RINGS[ring]
        rr = random.Random(f"{self.cfg.seed}-{ring}-{gen}")
        if R["infra"] == "hosting":
            name, asn = rr.choice(HOSTING)
            pref = [f"{rr.randint(45, 200)}.{rr.randint(1, 250)}.{rr.randint(1, 250)}" for _ in range(2)]
            net = dict(asn=asn, asn_name=name, asn_type="hosting", country=R["country"])
        elif R["infra"] == "vpn":
            name, asn = rr.choice(VPNS)
            pref = [f"185.{rr.randint(150, 160)}.{rr.randint(1, 250)}"]
            net = dict(asn=asn, asn_name=name, asn_type="vpn", country=R["country"])
        else:  # residential proxies inside the victim's own country: the hardest to spot by IP
            isp = rr.choice(["Jio", "Airtel"])
            pref = [f"{rr.choice(ISPS[isp][3])}.{rr.randint(1, 250)}" for _ in range(3)]
            net = dict(asn=ISPS[isp][0], asn_name=isp, asn_type=ISPS[isp][1], country=R["country"])
        return dict(prefixes=pref, net=net, devices=[f"fp_{ring[5:]}_{gen}{k}" for k in range(2)],
                    mules=[f"mule_{ring[5:]}_{rr.randint(100, 999)}" for _ in range(2)])

    def attacks_all(self):
        victims = iter(self.r.sample(sorted(self.customers), len(RINGS) * self.cfg.attacks_per_ring + self.cfg.lone_attacks))
        plan = []
        for ring in RINGS:
            for k, d in enumerate(sorted(self.r.uniform(1, self.days - 4) for _ in range(self.cfg.attacks_per_ring))):
                plan.append((d, ring, k))
        for k in range(self.cfg.lone_attacks):
            plan.append((self.r.uniform(1, self.days - 4), None, k))
        plan.sort()
        uses: dict[str, int] = {}
        for n, (day, ring, k) in enumerate(plan, 1):
            c = self.customers[next(victims)]
            aid = f"ato_{n:02d}"
            if ring:
                gen = uses.get(ring, 0) // self.cfg.rotate_after
                uses[ring] = uses.get(ring, 0) + 1
                infra, R = self.ring_infra(ring, gen), RINGS[ring]
                pb = self.r.choice(R["playbooks"])
                os_, ua, script = self.r.choice(R["os_pool"]), R["ua"], self.r.choice(R["script"])
            else:
                gen, R = 0, None
                infra = self.ring_infra(self.r.choice(list(RINGS)), 100 + n)
                infra["devices"] = [f"fp_lone_{n}"]
                infra["mules"] = [f"mule_lone_{n}"]
                pb = self.r.choice(list(PLAYBOOKS))
                os_, ua = "Android 14", "Chrome/131 Android"
                script = self.r.choice(["Please help, I cannot access my account and need to change my contact number.",
                                        "I need to update my email address quickly, I no longer use the old one."])
            evasive = self.r.random() < self.cfg.evasive_rate
            if evasive:
                script = self.r.choice(RINGS[ring]["calm"]) if ring else self.r.choice([t for i, t, _ in LEGIT_SUPPORT if i.startswith("change")])
            self.run_attack(aid, ring, gen, pb, c, day, infra, os_, ua, script, evasive)

    def run_attack(self, aid, ring, gen, pb, c: Customer, day, infra, os_, ua, script, evasive=False):
        steps = [s for s, opt in PLAYBOOKS[pb] if not opt or self.r.random() < 0.6]
        ip = self.ip(self.r.choice(infra["prefixes"]))
        net = dict(ip=ip, **infra["net"], city=self.r.choice(CITIES.get(infra["net"]["country"], ["?"])))
        dev = {"id": self.r.choice(infra["devices"]), "ua": ua, "os": os_}
        if evasive:  # residential proxy on the victim's own ISP, an ordinary browser, the victim's usual hours
            net = self.home_net(c)
            net["ip"] = self.ip(self.r.choice(ISPS[c.isp][3]))
            ip = net["ip"]
            dev = {"id": dev["id"] if ring in ("ring_falcon", "ring_viper") else f"dev_{c.id}_b{self.r.randint(100, 999)}",
                   "ua": self.r.choice(UAS), "os": self.r.choice(["iOS 18", "Android 14", "macOS 15", "Windows 11"])}
        if ring == "ring_heron":  # anti-detect browser: a fresh fingerprint every attack
            dev["id"] = f"fp_ad_{self.r.randint(10**6, 10**7)}"
        mule = self.r.choice(infra["mules"])
        ts = self.t(day, self.r.choice([1, 2, 3, 23, 10, 13, 15, 18, 20]) if ring != "ring_mantis" and not evasive
                    else min(23, max(0, c.active_hour + self.r.randint(-2, 2))))
        if pb == "phish_aitm":  # victim logs in through the phishing proxy first
            self.login(ts - timedelta(minutes=2), c)
        self.attacks[aid] = dict(ring=ring, gen=gen, playbook=pb, account=c.id, steps=steps, start=ts.isoformat(),
                                 indicators=dict(ip=ip, device=dev["id"], mule=mule), script=script)
        lo, hi = GAPS.get(pb, (4, 180))
        for si, st in enumerate(steps):
            T = {"attack_id": aid, "ring": ring, "playbook": pb, "stage": si, "n_stages": len(steps), "step": st,
                 "final": si == len(steps) - 1, "otp_relay": pb == "phish_aitm", "evasive": evasive}
            if st == "stuffing_burst":
                # Stuffing tries each leaked password once per account; the burst is across accounts from one range.
                self.login(ts, c, T, device=dev, success=False, attempts=self.r.randint(1, 3), net=net)
                others = self.r.sample([x for x in self.customers if x != c.id], min(len(self.customers) - 1, self.r.randint(12, 35)))
                for k, oid in enumerate(others):
                    spray_net = dict(net, ip=self.ip(self.r.choice(ISPS[c.isp][3] if evasive else infra["prefixes"])))
                    self.login(ts + timedelta(seconds=20 * (k + 1)), self.customers[oid], {"attack_id": None, "spray_of": aid},
                               device={"id": dev["id"], "ua": dev["ua"], "os": dev["os"]}, success=False, attempts=1, net=spray_net)
            elif st == "login_new_device":
                self.emit(ts, c.id, "device", "device_enrolled", T, device_id=dev["id"], os=dev["os"], user_agent=dev["ua"], **net)
                self.login(ts + timedelta(seconds=25), c, T, device=dev, net=net)
            elif st.startswith("password_reset"):
                self.emit(ts, c.id, "account", "password_reset", T, method="sms_otp" if st.endswith("sms") else "email_link",
                          device_id=dev["id"], **net)
            elif st == "mfa_reset":
                self.emit(ts, c.id, "account", "mfa_reset", T, method="sms_fallback", device_id=dev["id"], **net)
            elif st == "contact_change_email":
                self.emit(ts, c.id, "account", "contact_change", T, field="email", method="in_app_with_otp" if evasive else "session_no_otp", device_id=dev["id"], ip=ip,
                          new_value_domain=self.r.choice(["proton.me", "tutanota.com", "gmail.com"]))
            elif st.startswith("support_change"):
                ch = self.r.choice(["phone", "phone", "chat"])
                self.emit(ts, c.id, "support", "support_contact", T, intent="change_phone" if st.endswith("phone") else "change_email",
                          channel_used=ch, verified_by="security_question" if evasive else self.r.choice(["security_question", "security_question", "dob_and_last4", "app_session"]),
                          transcript=script, caller_ip=ip if ch == "chat" else None)
            elif st == "payee_added":
                self.emit(ts, c.id, "payments", "payee_added", T, payee=mule, ip=ip, device_id=dev["id"])
            elif st == "test_transfer":
                self.emit(ts, c.id, "payments", "transfer", T, amount=round(self.r.uniform(1, 9), 2), payee=mule, new_payee=True,
                          ip=ip, device_id=dev["id"])
            elif st == "cashout":
                parts = 3 if pb == "slow_burn" or evasive else 1  # drain in pieces that look like normal spending
                for k in range(parts):
                    amt = (self.r.uniform(0.5, 1.4) if evasive else self.r.uniform(1.2, 2.2)) if parts > 1 else self.r.uniform(2, 8)
                    self.emit(ts + timedelta(minutes=7 * k), c.id, "payments", "transfer", T, amount=round(amt * c.spend, 2), payee=mule,
                              new_payee=True, ip=ip, device_id=dev["id"])
            ts += timedelta(minutes=self.r.randint(lo, hi))
        # The fraud team confirms the incident later (customer report, chargeback, or review of a freeze).
        self.emit(ts + timedelta(hours=self.r.randint(10, 30)), c.id, "case", "incident_confirmed",
                  {"attack_id": aid, "ring": ring, "playbook": pb, "stage": None}, attack_id=aid)

    def build(self) -> "World":
        self.make_customers()
        self.profiles = {c.id: {"persona": c.persona, "country": c.country, "city": c.city, "isp": c.isp,
                                "devices": [d["id"] for d in c.devices], "payees": list(c.payees), "spend": c.spend,
                                "home_ip": c.home_ip, "office_ip": c.office_ip, "active_hour": c.active_hour}
                         for c in self.customers.values()}
        self.background()
        self.lookalikes()
        self.attacks_all()
        horizon = (START + timedelta(days=self.days)).isoformat()
        self.events = sorted((e for e in self.events if e["ts"] < horizon), key=lambda e: e["ts"])
        for i, e in enumerate(self.events):
            e["event_id"] = f"w{self.cfg.seed}_{i:05d}"
        return self

    def save(self, out_dir: Path):
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "events.json").write_text(json.dumps(self.events, indent=0))
        (out_dir / "profiles.json").write_text(json.dumps(self.profiles, indent=0))
        (out_dir / "attacks.json").write_text(json.dumps(self.attacks, indent=1))

    def summary(self) -> str:
        from collections import Counter
        ch = Counter(e["channel"] for e in self.events)
        rings = Counter(a["ring"] or "lone" for a in self.attacks.values())
        return f"seed {self.cfg.seed}: {len(self.events)} events, {len(self.attacks)} attacks {dict(rings)}, channels {dict(ch)}"


def build_world(seed: int, **kw) -> World:
    return World(WorldConfig(seed=seed, **kw)).build()
