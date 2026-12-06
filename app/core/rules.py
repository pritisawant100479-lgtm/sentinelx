"""Modular rule-based detections.

Each rule is a small class with metadata (ID, name, description, default
severity, conditions, recommended steps) and an ``evaluate`` method that turns
events into ``Finding`` objects with evidence, a plain-language explanation and
an itemised score.

IMPORTANT: these are simple, threshold-based heuristics. They will miss attacks
that stay under the thresholds and will raise false positives on unusual but
legitimate behaviour. They are a starting point for investigation, not proof.
"""
from __future__ import annotations
import hashlib
import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from fnmatch import fnmatch
from typing import Callable

from .catalog import (AUTH_EVENTS, LOGIN_EVENTS, PERMISSION_EVENTS, PRIVILEGED_SENSITIVE_EVENTS,
                      SECURITY_CONFIG_EVENTS, STORAGE_READ_EVENTS)
from .schema import Event
from .scoring import ScoreBuilder, severity_for

DEFAULT_CONFIG: dict = {
    "privileged_users": ["root", "admin*"],        # fnmatch patterns, case-insensitive
    "business_hours": {"start": 7, "end": 19},     # UTC, [start, end)
    "disabled_rules": [],
    "SX-001": {"threshold": 5, "window_minutes": 10},
    "SX-002": {"min_baseline_logins": 5, "min_country_share": 0.15},
    "SX-003": {"min_logins": 5, "min_in_hours_share": 0.7},
    "SX-004": {},
    "SX-005": {"burst_threshold": 3, "window_minutes": 30},
    "SX-006": {"cluster_gap_minutes": 60},
    "SX-007": {"read_threshold": 40, "window_minutes": 15, "distinct_objects_threshold": 25,
               "denied_threshold": 10},
    "SX-008": {"min_distinct_rules": 3, "window_hours": 24},
}


def merge_config(overrides: dict | None) -> dict:
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    for k, v in (overrides or {}).items():
        if k not in cfg:
            raise ValueError(f"unknown config key: {k}")
        if isinstance(cfg[k], dict):
            if not isinstance(v, dict):
                raise ValueError(f"config key {k} must be an object")
            unknown = set(v) - set(cfg[k]) if cfg[k] else set()
            if unknown:
                raise ValueError(f"unknown option(s) for {k}: {sorted(unknown)}")
            cfg[k].update(v)
        else:
            cfg[k] = v
    return cfg


@dataclass
class Finding:
    rule_id: str
    rule_name: str
    title: str
    username: str
    events: list[Event]
    evidence: dict
    explanation: str
    recommended_steps: list[str]
    score: int
    score_breakdown: list[dict]
    severity: str
    first_seen: datetime
    last_seen: datetime
    fingerprint: str = ""

    @property
    def event_ids(self) -> list[str]:
        return [e.event_id for e in self.events]


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    name: str
    description: str
    default_severity: str
    conditions: list[str]
    recommended_steps: list[str]


class Context:
    def __init__(self, events: list[Event], config: dict):
        self.events = sorted(events, key=lambda e: (e.timestamp, e.event_id))
        self.cfg = config
        self.by_user: dict[str, list[Event]] = defaultdict(list)
        for e in self.events:
            self.by_user[e.username].append(e)
        self.prior_findings: list[Finding] = []

    def rule_cfg(self, rule_id: str) -> dict:
        return self.cfg.get(rule_id, {})

    def is_privileged(self, user: str) -> bool:
        return any(fnmatch(user.lower(), p.lower()) for p in self.cfg["privileged_users"])

    def off_hours(self, dt: datetime) -> bool:
        bh = self.cfg["business_hours"]
        return not (bh["start"] <= dt.hour < bh["end"])

    def followed_by_sensitive(self, user: str, after: datetime, minutes: int = 60) -> list[Event]:
        end = after + timedelta(minutes=minutes)
        return [e for e in self.by_user[user]
                if after < e.timestamp <= end and e.event_name in PRIVILEGED_SENSITIVE_EVENTS]


# ---------- helpers ----------------------------------------------------------
def burst_clusters(items: list, threshold: int, window: timedelta) -> list[list]:
    """Clusters of >= threshold time-sorted items; a cluster starts when `threshold`
    items fall inside `window` and keeps growing while the gap between consecutive
    items stays within `window`."""
    out, i, n = [], 0, len(items)
    ts = lambda x: x.timestamp  # noqa: E731
    while i < n:
        j = i
        while j + 1 < n and ts(items[j + 1]) - ts(items[i]) <= window:
            j += 1
        if j - i + 1 >= threshold:
            while j + 1 < n and ts(items[j + 1]) - ts(items[j]) <= window:
                j += 1
            out.append(items[i:j + 1])
            i = j + 1
        else:
            i += 1
    return out


def gap_clusters(items: list[Event], gap: timedelta) -> list[list[Event]]:
    out: list[list[Event]] = []
    for e in items:
        if out and e.timestamp - out[-1][-1].timestamp <= gap:
            out[-1].append(e)
        else:
            out.append([e])
    return out


def by_day(items: list[Event]) -> dict[date, list[Event]]:
    d: dict[date, list[Event]] = defaultdict(list)
    for e in items:
        d[e.timestamp.date()].append(e)
    return d


def _iso(dt: datetime) -> str:
    return dt.isoformat()


def _fp(rule_id: str, user: str, ids: list[str]) -> str:
    return hashlib.sha1(f"{rule_id}|{user}|{','.join(sorted(ids))}".encode()).hexdigest()


def _bucket(resource: str | None) -> str | None:
    if not resource:
        return None
    return resource.replace("arn:aws:s3:::", "").split("/")[0] or None


def _admin_grant(e: Event) -> bool:
    return "administratoraccess" in json.dumps(e.raw_event, default=str).lower() or \
        "administratoraccess" in (e.resource or "").lower()


class Rule:
    meta: RuleMeta

    def evaluate(self, ctx: Context) -> list[Finding]:
        raise NotImplementedError

    def make(self, user: str, events: list[Event], title: str, explanation: str, evidence: dict,
             sb: ScoreBuilder) -> Finding:
        events = sorted({e.event_id: e for e in events}.values(), key=lambda e: (e.timestamp, e.event_id))
        score = sb.total
        return Finding(
            rule_id=self.meta.rule_id, rule_name=self.meta.name, title=title, username=user,
            events=events, evidence=evidence, explanation=explanation,
            recommended_steps=list(self.meta.recommended_steps), score=score,
            score_breakdown=sb.breakdown(), severity=severity_for(score),
            first_seen=events[0].timestamp, last_seen=events[-1].timestamp,
            fingerprint=_fp(self.meta.rule_id, user, [e.event_id for e in events]),
        )


# ---------- SX-001 -------------------------------------------------------------
class RepeatedFailedAuth(Rule):
    meta = RuleMeta(
        "SX-001", "Repeated failed authentication",
        "Several failed authentication events for one user in a short period, which can indicate password guessing.",
        "medium",
        ["Failed authentication events for the same user >= threshold (default 5)",
         "Events within the window (default 10 minutes); the cluster grows while failures continue",
         "Score rises if a successful authentication follows the failures"],
        ["Confirm with the user whether they were locking themselves out",
         "Review the source IPs and user agents for the failures",
         "Check for a successful login from the same IP shortly afterwards",
         "Consider forcing a credential reset and verifying MFA is enabled",
         "Review activity by this user after the last failure"])

    def evaluate(self, ctx):
        c = ctx.rule_cfg("SX-001"); thr = c["threshold"]; win = timedelta(minutes=c["window_minutes"])
        out = []
        for user, evs in ctx.by_user.items():
            fails = [e for e in evs if e.event_name in AUTH_EVENTS and e.result == "failure"]
            for cl in burst_clusters(fails, thr, win):
                last = cl[-1].timestamp
                succ = [e for e in evs if e.event_name in AUTH_EVENTS and e.result == "success"
                        and last < e.timestamp <= last + win]
                sb = ScoreBuilder(30, "Repeated failed authentication (rule base)")
                sb.add(min(20, 2 * (len(cl) - thr)), "Volume", f"{len(cl)} failures vs threshold {thr} (+2 per extra, max 20)")
                if succ:
                    sb.add(20, "Success after failures", "A successful authentication followed within the window")
                if ctx.is_privileged(user):
                    sb.add(10, "Privileged account", "Account matches a privileged pattern")
                ips = Counter(e.source_ip for e in cl)
                evidence = {"failure_count": len(cl), "threshold": thr, "window_minutes": c["window_minutes"],
                            "first_failure": _iso(cl[0].timestamp), "last_failure": _iso(last),
                            "source_ips": dict(ips.most_common(5)), "success_after_failures": bool(succ)}
                expl = (f"{user} had {len(cl)} failed authentication events between {cl[0].timestamp:%H:%M} and "
                        f"{last:%H:%M} UTC (threshold {thr} within {c['window_minutes']} min)."
                        + (" A successful authentication followed, so the attempts may have worked." if succ else ""))
                out.append(self.make(user, cl + succ, f"Repeated failed logins for {user}", expl, evidence, sb))
        return out


# ---------- SX-002 -------------------------------------------------------------
class UnusualLocation(Rule):
    meta = RuleMeta(
        "SX-002", "Unusual login location",
        "Successful login from a country that is rare in the user's own history (synthetic / enriched geo data only).",
        "medium",
        ["User has >= min_baseline_logins successful logins with a known country",
         "Login country share below min_country_share (default 15%) of that user's logins",
         "Skipped for events without country data (e.g. raw CloudTrail has no geo)"],
        ["Contact the user and confirm travel or VPN use",
         "Compare IP, user agent and device to the user's normal pattern",
         "Review all actions taken in the session after the login",
         "Check whether MFA was used for this login",
         "Revoke active sessions if the login is not confirmed"])

    def evaluate(self, ctx):
        c = ctx.rule_cfg("SX-002"); out = []
        for user, evs in ctx.by_user.items():
            logins = [e for e in evs if e.event_name in LOGIN_EVENTS and e.result == "success" and e.country]
            if len(logins) < c["min_baseline_logins"]:
                continue
            counts = Counter(e.country for e in logins)
            rare = {k for k, v in counts.items() if v / len(logins) < c["min_country_share"]}
            for country in sorted(rare):
                hits = [e for e in logins if e.country == country]
                sb = ScoreBuilder(35, "Login from a rare country (rule base)")
                sb.add(min(15, 5 * (len(hits) - 1)), "Repeat", "Multiple logins from the unusual country")
                if ctx.is_privileged(user):
                    sb.add(10, "Privileged account", "Account matches a privileged pattern")
                follow = ctx.followed_by_sensitive(user, hits[0].timestamp)
                if follow:
                    sb.add(10, "Sensitive follow-up", "Sensitive IAM/security actions within 60 minutes")
                share = counts[country] / len(logins)
                evidence = {"country": country, "logins_from_country": len(hits), "total_logins": len(logins),
                            "country_share": round(share, 3), "usual_countries": dict(counts.most_common(3)),
                            "source_ips": sorted({e.source_ip for e in hits if e.source_ip})}
                expl = (f"{user} logged in successfully from {country} ({len(hits)} time(s)), which is only "
                        f"{share:.0%} of their {len(logins)} logins. Usual: {', '.join(k for k, _ in counts.most_common(2))}.")
                out.append(self.make(user, hits + follow, f"Unusual login location ({country}) for {user}", expl, evidence, sb))
        return out


# ---------- SX-003 -------------------------------------------------------------
class UnusualHours(Rule):
    meta = RuleMeta(
        "SX-003", "Login at unusual hours",
        "Successful logins outside business hours for a user who normally logs in during business hours.",
        "low",
        ["User has >= min_logins successful logins and >= min_in_hours_share of them in business hours (default 07:00-19:00 UTC)",
         "Successful login outside business hours; grouped per user per UTC day"],
        ["Confirm whether the user was working out of hours (on-call, different time zone)",
         "Check the source IP and country against the user's normal pattern",
         "Review actions taken during the session",
         "Check whether other users logged in at similar unusual times"])

    def evaluate(self, ctx):
        c = ctx.rule_cfg("SX-003"); out = []
        for user, evs in ctx.by_user.items():
            logins = [e for e in evs if e.event_name in LOGIN_EVENTS and e.result == "success"]
            if len(logins) < c["min_logins"]:
                continue
            share = sum(not ctx.off_hours(e.timestamp) for e in logins) / len(logins)
            if share < c["min_in_hours_share"]:
                continue
            for day, hits in by_day([e for e in logins if ctx.off_hours(e.timestamp)]).items():
                sb = ScoreBuilder(20, "Out-of-hours login (rule base)")
                sb.add(min(15, 5 * (len(hits) - 1)), "Repeat", "Additional out-of-hours logins the same day")
                if any(e.timestamp.hour < 6 for e in hits):
                    sb.add(10, "Deep night", "Login between 00:00 and 05:59 UTC")
                if ctx.is_privileged(user):
                    sb.add(10, "Privileged account", "Account matches a privileged pattern")
                follow = [f for h in hits for f in ctx.followed_by_sensitive(user, h.timestamp)]
                if follow:
                    sb.add(10, "Sensitive follow-up", "Sensitive IAM/security actions within 60 minutes")
                evidence = {"date": day.isoformat(), "login_hours_utc": sorted({e.timestamp.hour for e in hits}),
                            "usual_in_hours_share": round(share, 3), "business_hours": ctx.cfg["business_hours"]}
                expl = (f"{user} normally logs in during business hours ({share:.0%} of logins) but logged in at "
                        f"{', '.join(f'{e.timestamp:%H:%M}' for e in hits)} UTC on {day}.")
                out.append(self.make(user, hits + follow, f"Out-of-hours login for {user}", expl, evidence, sb))
        return out


# ---------- SX-004 -------------------------------------------------------------
class PrivilegedActivity(Rule):
    meta = RuleMeta(
        "SX-004", "Privileged account activity",
        "Any use of the root account, or sensitive IAM/security actions by privileged accounts outside business hours.",
        "high",
        ["Any event by 'root' (grouped per UTC day)",
         "OR a sensitive IAM/security action by an account matching a privileged pattern outside business hours"],
        ["Confirm the activity was planned and approved (change ticket)",
         "Verify MFA on the account and check for recent credential changes",
         "Prefer least-privilege roles over root or standing admin access",
         "Review all actions in the same session",
         "Alert the account owner and security lead if unexplained"])

    def evaluate(self, ctx):
        out = []
        for user, evs in ctx.by_user.items():
            root = user.lower() == "root"
            if not (root or ctx.is_privileged(user)):
                continue
            pool = evs if root else [e for e in evs if e.event_name in PRIVILEGED_SENSITIVE_EVENTS and ctx.off_hours(e.timestamp)]
            for day, hits in by_day(pool).items():
                sens = [e for e in hits if e.event_name in PRIVILEGED_SENSITIVE_EVENTS]
                sb = ScoreBuilder(40 if root else 30, "Root account used (rule base)" if root else "Privileged out-of-hours action (rule base)")
                sb.add(min(15, 3 * len(sens)), "Sensitive actions", f"{len(sens)} sensitive IAM/security action(s) (+3 each, max 15)")
                if any(ctx.off_hours(e.timestamp) for e in hits):
                    sb.add(10, "Out of hours", "Activity outside business hours")
                evidence = {"date": day.isoformat(), "root_account": root, "event_count": len(hits),
                            "event_names": dict(Counter(e.event_name for e in hits).most_common(8)),
                            "source_ips": sorted({e.source_ip for e in hits if e.source_ip})}
                expl = (f"{'Root account' if root else 'Privileged account ' + user} performed {len(hits)} event(s) on {day}"
                        + (f", including {len(sens)} sensitive action(s)." if sens else "."))
                out.append(self.make(user, hits, f"Privileged activity by {user}", expl, evidence, sb))
        return out


# ---------- SX-005 -------------------------------------------------------------
class PermissionChanges(Rule):
    meta = RuleMeta(
        "SX-005", "Unusual permission changes",
        "IAM permission changes made by a non-privileged account, granting administrator-level access, or occurring in a burst.",
        "high",
        ["IAM permission-changing event by a non-privileged account",
         "OR event grants AdministratorAccess",
         "OR >= burst_threshold permission events within the window (default 3 in 30 min)"],
        ["Identify who made the change and whether it was authorised",
         "Review the policy or access key that was created or attached",
         "Check for new access keys, roles or group memberships for the target principal",
         "Revert unauthorised changes and rotate affected credentials",
         "Review what the target principal did after the change"])

    def evaluate(self, ctx):
        c = ctx.rule_cfg("SX-005"); win = timedelta(minutes=c["window_minutes"]); out = []
        for user, evs in ctx.by_user.items():
            perm = [e for e in evs if e.event_name in PERMISSION_EVENTS and e.result != "failure"]
            if not perm:
                continue
            priv = ctx.is_privileged(user)
            flagged = {e.event_id: e for e in perm if (not priv) or _admin_grant(e)}
            for cl in burst_clusters(perm, c["burst_threshold"], win):
                flagged.update({e.event_id: e for e in cl})
            for cl in gap_clusters(sorted(flagged.values(), key=lambda e: e.timestamp), win):
                grants = [e for e in cl if _admin_grant(e)]
                sb = ScoreBuilder(35, "Permission change (rule base)")
                if not priv:
                    sb.add(15, "Non-privileged actor", "Account does not match any privileged pattern")
                if grants:
                    sb.add(20, "Admin-level grant", "AdministratorAccess granted")
                sb.add(min(15, 5 * (len(cl) - 1)), "Volume", f"{len(cl)} permission events (+5 per extra, max 15)")
                if any(ctx.off_hours(e.timestamp) for e in cl):
                    sb.add(10, "Out of hours", "Change made outside business hours")
                evidence = {"event_names": dict(Counter(e.event_name for e in cl)),
                            "targets": sorted({e.resource for e in cl if e.resource})[:10],
                            "actor_privileged": priv, "admin_level_grants": len(grants)}
                expl = (f"{user} ({'privileged' if priv else 'non-privileged'}) made {len(cl)} permission change(s): "
                        f"{', '.join(sorted({e.event_name for e in cl}))}" + (", including an administrator-level grant." if grants else "."))
                out.append(self.make(user, cl, f"Permission changes by {user}", expl, evidence, sb))
        return out


# ---------- SX-006 -------------------------------------------------------------
class SecurityConfigChanges(Rule):
    meta = RuleMeta(
        "SX-006", "Security configuration change",
        "Actions that weaken logging, detection, encryption, MFA or network/storage protections.",
        "high",
        ["Any event in the security-configuration catalogue (e.g. StopLogging, DeleteTrail, DeleteDetector, DeleteFlowLogs)",
         "Grouped per user with events <= cluster_gap_minutes apart; base points depend on the action"],
        ["Check whether the change was planned (ticket / pipeline run)",
         "Re-enable the disabled control and confirm logs are still flowing",
         "Review events made by the actor just before and after the change",
         "Look for a gap in logging coverage and assess what could be missing",
         "Review the actor's credentials and recent logins"])

    def evaluate(self, ctx):
        c = ctx.rule_cfg("SX-006"); gap = timedelta(minutes=c["cluster_gap_minutes"]); out = []
        for user, evs in ctx.by_user.items():
            sec = [e for e in evs if e.event_name in SECURITY_CONFIG_EVENTS and e.result != "failure"]
            for cl in gap_clusters(sec, gap):
                names = sorted({e.event_name for e in cl})
                top = max(names, key=lambda n: SECURITY_CONFIG_EVENTS[n])
                sb = ScoreBuilder(SECURITY_CONFIG_EVENTS[top], f"Highest-impact action in cluster: {top}")
                sb.add(min(15, 5 * (len(names) - 1)), "Multiple controls", f"{len(names)} different controls changed")
                if not ctx.is_privileged(user):
                    sb.add(15, "Non-privileged actor", "Account does not match any privileged pattern")
                if any(ctx.off_hours(e.timestamp) for e in cl):
                    sb.add(10, "Out of hours", "Change made outside business hours")
                if any("0.0.0.0/0" in json.dumps(e.raw_event, default=str) for e in cl):
                    sb.add(15, "Open to the world", "Change references 0.0.0.0/0")
                evidence = {"actions": dict(Counter(e.event_name for e in cl)),
                            "resources": sorted({e.resource for e in cl if e.resource})[:10]}
                expl = f"{user} changed security configuration: {', '.join(names)} ({len(cl)} event(s))."
                out.append(self.make(user, cl, f"Security configuration changed by {user}", expl, evidence, sb))
        return out


# ---------- SX-007 -------------------------------------------------------------
class StorageAccess(Rule):
    meta = RuleMeta(
        "SX-007", "Unusual cloud storage access",
        "High-volume reads or many distinct objects from storage in a short window, or bursts of denied storage requests.",
        "medium",
        ["Storage read events >= read_threshold within the window (default 40 in 15 min)",
         "OR >= denied_threshold failed (access-denied) storage requests in the window",
         "Score rises with volume, distinct objects and out-of-hours access"],
        ["Identify the bucket(s) and confirm the data classification",
         "Confirm with the user or application owner whether this is a known job or export",
         "Review the source IP, user agent and preceding login",
         "Check for follow-on data transfers or public-sharing changes",
         "Restrict or rotate credentials if access is not explained"])

    def evaluate(self, ctx):
        c = ctx.rule_cfg("SX-007"); win = timedelta(minutes=c["window_minutes"]); out = []
        for user, evs in ctx.by_user.items():
            reads = [e for e in evs if e.service == "s3" and e.event_name in STORAGE_READ_EVENTS and e.result != "failure"]
            for cl in burst_clusters(reads, c["read_threshold"], win):
                objs = {e.resource for e in cl if e.resource}
                buckets = {_bucket(e.resource) for e in cl if e.resource} - {None}
                sb = ScoreBuilder(30, "High-volume storage reads (rule base)")
                sb.add(min(25, (len(cl) - c["read_threshold"]) // 5), "Volume", f"{len(cl)} reads vs threshold {c['read_threshold']} (+1 per 5 extra, max 25)")
                if len(objs) >= c["distinct_objects_threshold"]:
                    sb.add(10, "Many distinct objects", f"{len(objs)} distinct objects")
                if any(ctx.off_hours(e.timestamp) for e in cl):
                    sb.add(10, "Out of hours", "Reads outside business hours")
                evidence = {"read_count": len(cl), "distinct_objects": len(objs), "buckets": sorted(buckets),
                            "duration_seconds": int((cl[-1].timestamp - cl[0].timestamp).total_seconds()),
                            "source_ips": sorted({e.source_ip for e in cl if e.source_ip})}
                expl = (f"{user} performed {len(cl)} storage reads on {len(objs)} distinct objects in "
                        f"{evidence['duration_seconds']}s (threshold {c['read_threshold']} per {c['window_minutes']} min).")
                out.append(self.make(user, cl, f"Bulk storage access by {user}", expl, evidence, sb))
            denied = [e for e in evs if e.service == "s3" and e.result == "failure"]
            for cl in burst_clusters(denied, c["denied_threshold"], win):
                sb = ScoreBuilder(25, "Burst of denied storage requests (rule base)")
                sb.add(min(15, len(cl) - c["denied_threshold"]), "Volume", "Requests above threshold (+1 each, max 15)")
                evidence = {"denied_count": len(cl), "buckets": sorted({_bucket(e.resource) for e in cl if e.resource} - {None})}
                expl = f"{user} had {len(cl)} denied storage requests, which can indicate probing for accessible data."
                out.append(self.make(user, cl, f"Storage access probing by {user}", expl, evidence, sb))
        return out


# ---------- SX-008 -------------------------------------------------------------
class MultipleSuspicious(Rule):
    meta = RuleMeta(
        "SX-008", "Multiple suspicious behaviours by one user",
        "Several different detection rules fired for the same user within a time window, suggesting a possible chain of activity.",
        "high",
        [">= min_distinct_rules different rules (default 3) with alerts for the same user",
         "Alerts start within window_hours of each other (default 24h)",
         "Runs after all other rules, using their findings"],
        ["Treat the related alerts as one incident and build a single timeline",
         "Check whether one initial event (e.g. a login) explains several alerts",
         "Look for the earliest event in the chain and the likely entry point",
         "Consider disabling or isolating the account while investigating",
         "Review activity by other users from the same source IPs"])

    def evaluate(self, ctx):
        c = ctx.rule_cfg("SX-008"); win = timedelta(hours=c["window_hours"]); out = []
        per_user: dict[str, list[Finding]] = defaultdict(list)
        for f in ctx.prior_findings:
            per_user[f.username].append(f)
        for user, fs in per_user.items():
            fs = sorted(fs, key=lambda f: f.first_seen); i = 0
            while i < len(fs):
                grp = [f for f in fs[i:] if f.first_seen - fs[i].first_seen <= win]
                rules = {f.rule_id for f in grp}
                if len(rules) >= c["min_distinct_rules"]:
                    top = max(f.score for f in grp)
                    sb = ScoreBuilder(20, "Correlation of several rules (rule base)")
                    sb.add(min(40, 10 * (len(rules) - 1)), "Distinct rules", f"{len(rules)} distinct rules (+10 per rule beyond the first, max 40)")
                    sb.add(round(0.2 * top), "Highest contributing score", f"20% of the highest component score ({top})")
                    events = [e for f in grp for e in f.events]
                    evidence = {"rules": sorted(rules), "alerts": [{"rule_id": f.rule_id, "title": f.title, "score": f.score} for f in grp]}
                    expl = (f"{len(rules)} different detections fired for {user} within {c['window_hours']}h "
                            f"({', '.join(sorted(rules))}). Individually modest signals can together describe a chain of activity.")
                    out.append(self.make(user, events, f"Multiple suspicious behaviours for {user}", expl, evidence, sb))
                    i += len(grp)
                else:
                    i += 1
        return out


ALL_RULES: list[Rule] = [RepeatedFailedAuth(), UnusualLocation(), UnusualHours(), PrivilegedActivity(),
                         PermissionChanges(), SecurityConfigChanges(), StorageAccess(), MultipleSuspicious()]
