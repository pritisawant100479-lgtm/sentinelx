"""Safe synthetic event generator.

Everything produced here is fictional: invented usernames, IPs from the
non-routable 198.18.0.0/15 benchmarking range, and fake resource names.
Each event carries a ``synthetic.scenario`` label inside ``raw_event`` which is
used ONLY for testing / evaluation - the detection engine never reads it.
"""
from __future__ import annotations
import random
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .normalize import SYNTHETIC_GEO
from .schema import Event

SCENARIOS = [
    "brute_force", "unusual_location", "off_hours_login", "privilege_escalation",
    "security_tampering", "storage_exfiltration", "multi_stage",
]

_NAMES = ["alice.morgan", "bob.keller", "carol.nguyen", "dave.osei", "erin.walsh", "frank.ito",
          "grace.lopez", "hank.petrov", "ivy.chen", "jack.adeyemi", "kara.singh", "liam.fischer",
          "maya.rossi", "noah.kim", "olga.novak", "pete.dubois", "quinn.baker", "rita.sharma",
          "sam.ortega", "tina.berg"]
_AGENTS = ["Mozilla/5.0 (X11; Linux x86_64) Firefox/126.0", "Mozilla/5.0 (Windows NT 10.0) Chrome/125.0",
           "Mozilla/5.0 (Macintosh) Safari/17.4", "aws-cli/2.15 Python/3.11"]
_BUCKETS = ["sx-finance-reports", "sx-app-assets", "sx-hr-records", "sx-build-artifacts", "sx-analytics-lake"]
_REGIONS = ["us-east-1", "eu-west-2", "ap-south-1"]

# (event_name, service, resource template, weight, is_storage)
_NORMAL = [
    ("GetObject", "s3", "arn:aws:s3:::{bucket}/reports/file-{n}.csv", 20),
    ("ListObjectsV2", "s3", "arn:aws:s3:::{bucket}", 8),
    ("PutObject", "s3", "arn:aws:s3:::{bucket}/uploads/doc-{n}.pdf", 6),
    ("DescribeInstances", "ec2", None, 14),
    ("GetCallerIdentity", "sts", None, 8),
    ("Invoke", "lambda", "arn:aws:lambda:us-east-1:000000000000:function:fn-{n}", 10),
    ("GetMetricData", "monitoring", None, 10),
    ("ConsoleLogin", "signin", None, 20),
]


@dataclass
class GeneratorConfig:
    num_events: int = 2000
    num_users: int = 15
    days: int = 7
    suspicious_ratio: float = 0.08           # fraction of events belonging to injected scenarios
    seed: int | None = None
    end_time: datetime | None = None
    scenarios: list[str] | None = None       # None = all


@dataclass
class GeneratedData:
    events: list[Event]
    seed: int
    config: GeneratorConfig
    scenario_counts: dict[str, int] = field(default_factory=dict)


class _Gen:
    def __init__(self, cfg: GeneratorConfig):
        self.cfg = cfg
        self.seed = cfg.seed if cfg.seed is not None else secrets.randbelow(2**31)
        self.rng = random.Random(self.seed)
        self.end = (cfg.end_time or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
        self.start = self.end - timedelta(days=cfg.days)
        self.events: list[Event] = []
        self.counter = 0
        self.users = self._make_users()

    # ---- helpers -------------------------------------------------------
    def _ip(self, country_idx: int) -> str:
        return f"198.18.{country_idx}.{self.rng.randint(2, 250)}"

    def _make_users(self):
        n = self.cfg.num_users
        n_admin = max(1, n // 10)
        users = []
        for i in range(n):
            is_admin = i < n_admin
            base = _NAMES[i % len(_NAMES)] + ("" if i < len(_NAMES) else str(i // len(_NAMES)))
            name = f"admin-{base.split('.')[0]}" if is_admin else base
            home = self.rng.choice([0, 1, 2, 3, 4])
            users.append({
                "name": name, "admin": is_admin, "home": home,
                "ips": [self._ip(home) for _ in range(2)],
                "agent": self.rng.choice(_AGENTS), "region": self.rng.choice(_REGIONS),
                "buckets": self.rng.sample(_BUCKETS, 2),
                "shift": self.rng.choice([0, 0, 0, 1]),  # a few users start an hour later
            })
        return users

    def _emit(self, ts, user, name, service, result="success", ip=None, country_idx=None,
              resource=None, scenario="normal", extra=None, agent=None, region=None):
        self.counter += 1
        if country_idx is None:
            country_idx = user["home"]
        ip = ip or self.rng.choice(user["ips"])
        raw = {
            "eventVersion": "1.08", "eventTime": ts.isoformat().replace("+00:00", "Z"),
            "eventSource": f"{service}.amazonaws.com", "eventName": name,
            "awsRegion": region or user["region"], "sourceIPAddress": ip,
            "userIdentity": {"type": "Root" if user["name"] == "root" else "IAMUser", "userName": user["name"]},
            "synthetic": {"scenario": scenario},
        }
        if extra:
            raw["requestParameters"] = extra
        self.events.append(Event(
            event_id=f"syn-{self.seed:08x}-{self.counter:06d}", timestamp=ts, username=user["name"],
            event_name=name, source_ip=ip, service=service, region=raw["awsRegion"], result=result,
            user_agent=agent or user["agent"], resource=resource, country=SYNTHETIC_GEO[country_idx],
            raw_event=raw))

    def _business_ts(self, user):
        span_days = max(1, (self.end - self.start).days)
        for _ in range(20):
            day = self.start + timedelta(days=self.rng.randrange(span_days), hours=0)
            if day.weekday() < 5 or self.rng.random() < 0.1:
                break
        hour = min(17, max(8 + user["shift"], int(self.rng.gauss(13, 2.5))))
        ts = day.replace(hour=hour, minute=self.rng.randrange(60), second=self.rng.randrange(60))
        return min(ts, self.end)

    def _anchor(self, hour=None, lead=timedelta(hours=1)):
        """Random start time for a scenario, leaving room for `lead`."""
        span = max(1, int((self.end - self.start - lead).total_seconds()))
        ts = self.start + timedelta(seconds=self.rng.randrange(span))
        if hour is not None:
            ts = ts.replace(hour=hour, minute=self.rng.randrange(60), second=self.rng.randrange(60))
            if ts > self.end - lead:
                ts -= timedelta(days=1)
            if ts < self.start:
                ts = self.start
        return ts

    def _pick(self, admin=None):
        pool = [u for u in self.users if admin is None or u["admin"] == admin] or self.users
        return self.rng.choice(pool)

    def _foreign(self, user):
        return self.rng.choice([i for i in range(len(SYNTHETIC_GEO)) if i != user["home"] and i > 4] or [5])

    # ---- normal activity -------------------------------------------------
    def normal(self, n):
        weights = [w for *_, w in _NORMAL]
        for _ in range(n):
            u = self.rng.choice(self.users)
            ts = self._business_ts(u)
            if u["admin"] and self.rng.random() < 0.12:
                name = self.rng.choice(["ListUsers", "GetPolicy", "AttachUserPolicy", "CreateUser"])
                res = "arn:aws:iam::aws:policy/ReadOnlyAccess" if name == "AttachUserPolicy" else None
                self._emit(ts, u, name, "iam", resource=res,
                           extra={"policyArn": res} if res else None)
                continue
            name, svc, tmpl, _w = self.rng.choices(_NORMAL, weights=weights)[0]
            res = tmpl.format(bucket=self.rng.choice(u["buckets"]), n=self.rng.randint(1, 400)) if tmpl else None
            fail_p = 0.03 if name == "ConsoleLogin" else 0.01
            self._emit(ts, u, name, svc, result="failure" if self.rng.random() < fail_p else "success", resource=res)

    # ---- suspicious scenarios -------------------------------------------
    def s_brute_force(self, success=True):
        u = self._pick(admin=False)
        t = self._anchor(); ip = self._ip(self._foreign(u)); c = self._foreign(u)
        for i in range(self.rng.randint(8, 14)):
            self._emit(t + timedelta(seconds=20 * i), u, "ConsoleLogin", "signin", "failure", ip, c,
                       scenario="brute_force")
        if success:
            self._emit(t + timedelta(minutes=5), u, "ConsoleLogin", "signin", "success", ip, c,
                       scenario="brute_force")
        return u

    def s_unusual_location(self):
        u = self._pick(admin=False); c = self._foreign(u); ip = self._ip(c)
        t = self._anchor(hour=11)
        for i in range(2):
            self._emit(t + timedelta(minutes=10 * i), u, "ConsoleLogin", "signin", "success", ip, c,
                       scenario="unusual_location")
        self._emit(t + timedelta(minutes=25), u, "ListBuckets", "s3", ip=ip, country_idx=c,
                   scenario="unusual_location")

    def s_off_hours(self):
        u = self._pick(admin=False); t = self._anchor(hour=self.rng.choice([1, 2, 3, 4]))
        self._emit(t, u, "ConsoleLogin", "signin", "success", scenario="off_hours_login")
        for i in range(1, 4):
            self._emit(t + timedelta(minutes=4 * i), u, "ListObjectsV2", "s3",
                       resource=f"arn:aws:s3:::{u['buckets'][0]}", scenario="off_hours_login")

    def s_priv_esc(self, user=None, base=None):
        u = user or self._pick(admin=False); t = base or self._anchor()
        steps = [("CreateAccessKey", u["name"]),
                 ("AttachUserPolicy", "arn:aws:iam::aws:policy/AdministratorAccess"),
                 ("AddUserToGroup", "group/admins")]
        for i, (n, r) in enumerate(steps):
            self._emit(t + timedelta(minutes=3 * i), u, n, "iam", resource=r,
                       extra={"policyArn": r}, scenario="privilege_escalation")

    def s_tamper(self, user=None, base=None):
        u = user or self._pick(admin=True); t = base or self._anchor(hour=self.rng.choice([2, 3, 23]))
        c = u["home"]
        for i, n in enumerate(self.rng.sample(["StopLogging", "DeleteFlowLogs", "DeleteDetector", "UpdateTrail"], 2)):
            self._emit(t + timedelta(minutes=2 * i), u, n, "cloudtrail" if "Trail" in n or n == "StopLogging" else "ec2",
                       resource="trail/sx-main" if "Trail" in n or n == "StopLogging" else None,
                       scenario="security_tampering")

    def s_exfil(self, user=None, base=None):
        u = user or self._pick(admin=False); t = base or self._anchor(lead=timedelta(minutes=30))
        bucket = u["buckets"][0]
        for i in range(self.rng.randint(55, 90)):
            self._emit(t + timedelta(seconds=8 * i), u, "GetObject", "s3",
                       resource=f"arn:aws:s3:::{bucket}/archive/obj-{i:04d}.dat", scenario="storage_exfiltration")

    def s_multi(self):
        u = self._pick(admin=False); t = self._anchor(lead=timedelta(hours=3)); c = self._foreign(u); ip = self._ip(c)
        for i in range(7):
            self._emit(t + timedelta(seconds=15 * i), u, "ConsoleLogin", "signin", "failure", ip, c, scenario="multi_stage")
        self._emit(t + timedelta(minutes=3), u, "ConsoleLogin", "signin", "success", ip, c, scenario="multi_stage")
        self.s_priv_esc(u, t + timedelta(minutes=20))
        self.s_exfil(u, t + timedelta(minutes=45))
        # relabel the reused helpers' events so ground truth reflects the chain
        for e in self.events[-120:]:
            if e.username == u["name"] and e.raw_event["synthetic"]["scenario"] in ("privilege_escalation", "storage_exfiltration"):
                e.raw_event["synthetic"]["scenario"] = "multi_stage"

    def run(self):
        cfg = self.cfg
        chosen = [s for s in (cfg.scenarios or SCENARIOS) if s in SCENARIOS]
        budget = int(cfg.num_events * cfg.suspicious_ratio) if chosen else 0
        dispatch = {
            "brute_force": self.s_brute_force, "unusual_location": self.s_unusual_location,
            "off_hours_login": self.s_off_hours, "privilege_escalation": self.s_priv_esc,
            "security_tampering": self.s_tamper, "storage_exfiltration": self.s_exfil,
            "multi_stage": self.s_multi,
        }
        i = 0
        while len(self.events) < budget and i < 500:
            dispatch[chosen[i % len(chosen)]]()
            i += 1
        self.normal(max(0, cfg.num_events - len(self.events)))
        self.events.sort(key=lambda e: e.timestamp)
        counts: dict[str, int] = {}
        for e in self.events:
            s = e.raw_event["synthetic"]["scenario"]
            counts[s] = counts.get(s, 0) + 1
        return GeneratedData(self.events, self.seed, cfg, counts)


def generate(cfg: GeneratorConfig | None = None) -> GeneratedData:
    return _Gen(cfg or GeneratorConfig()).run()
