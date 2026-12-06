"""Persistence + orchestration layer between the pure core and the API."""
from __future__ import annotations
from collections import defaultdict
from datetime import datetime, timezone

import pandas as pd
from sqlalchemy import delete, distinct, func, insert, select
from sqlalchemy.orm import Session

from ..core.catalog import AUTH_EVENTS, SEVERITIES, STATUSES
from ..core.engine import run_detection
from ..core.normalize import MalformedRecord, dedupe
from ..core.schema import Event
from ..core.scoring import severity_for
from .models import AlertEvent, AlertRow, EventRow, ImportRecord, IncidentRow, NoteRow, now_utc

_CHUNK = 400


class NotFound(Exception):
    pass


class BadRequest(Exception):
    pass


def _iso(dt: datetime | None):
    return dt.astimezone(timezone.utc).isoformat() if dt else None


# ---------------------------------------------------------------- ingestion
def ingest_events(s: Session, events: list[Event], source: str, filename: str | None = None,
                  malformed: list[MalformedRecord] | None = None, warnings: list[str] | None = None,
                  detected_format: str | None = None) -> ImportRecord:
    malformed = malformed or []
    ids = [e.event_id for e in events]
    existing: set[str] = set()
    for i in range(0, len(ids), _CHUNK):
        existing.update(s.scalars(select(EventRow.event_id).where(EventRow.event_id.in_(ids[i:i + _CHUNK]))))
    fresh, dups = dedupe(events, existing)
    rec = ImportRecord(
        source=source, filename=filename, detected_format=detected_format,
        total_records=len(events) + len(malformed), ingested=len(fresh), duplicates=dups,
        malformed=len(malformed),
        errors=[{"index": m.index, "reason": m.reason} for m in malformed[:50]]
               + [{"warning": w} for w in (warnings or [])[:10]])
    s.add(rec)
    s.flush()
    rows = [dict(event_id=e.event_id, timestamp=e.timestamp, username=e.username, source_ip=e.source_ip,
                 event_name=e.event_name, service=e.service, region=e.region, result=e.result,
                 user_agent=e.user_agent, resource=e.resource, country=e.country, raw_event=e.raw_event,
                 import_id=rec.id) for e in fresh]
    for i in range(0, len(rows), _CHUNK):
        s.execute(insert(EventRow), rows[i:i + _CHUNK])
    s.commit()
    return rec


def import_dict(r: ImportRecord) -> dict:
    return {"id": r.id, "source": r.source, "filename": r.filename, "detected_format": r.detected_format,
            "total_records": r.total_records, "ingested": r.ingested, "duplicates": r.duplicates,
            "malformed": r.malformed, "errors": r.errors, "created_at": _iso(r.created_at)}


def list_imports(s: Session, limit: int = 50) -> list[dict]:
    return [import_dict(r) for r in s.scalars(select(ImportRecord).order_by(ImportRecord.id.desc()).limit(limit))]


# ---------------------------------------------------------------- events
def event_dict(r: EventRow, include_raw: bool = True) -> dict:
    d = {"id": r.id, "event_id": r.event_id, "timestamp": _iso(r.timestamp), "username": r.username,
         "source_ip": r.source_ip, "event_name": r.event_name, "service": r.service, "region": r.region,
         "result": r.result, "user_agent": r.user_agent, "resource": r.resource, "country": r.country}
    if include_raw:
        d["raw_event"] = r.raw_event
    return d


def _to_core(r: EventRow) -> Event:
    return Event(event_id=r.event_id, timestamp=r.timestamp, username=r.username, event_name=r.event_name,
                 source_ip=r.source_ip, service=r.service, region=r.region, result=r.result,
                 user_agent=r.user_agent, resource=r.resource, country=r.country,
                 raw_event=r.raw_event or {}, db_id=r.id)


def list_events(s: Session, username: str | None = None, event_name: str | None = None,
                limit: int = 200, offset: int = 0) -> list[dict]:
    q = select(EventRow).order_by(EventRow.timestamp.desc()).limit(min(limit, 1000)).offset(offset)
    if username:
        q = q.where(EventRow.username == username)
    if event_name:
        q = q.where(EventRow.event_name == event_name)
    return [event_dict(r, include_raw=False) for r in s.scalars(q)]


def get_event(s: Session, pk: int) -> dict:
    r = s.get(EventRow, pk)
    if not r:
        raise NotFound("event not found")
    alerts = s.scalars(select(AlertRow).join(AlertEvent, AlertEvent.alert_id == AlertRow.id)
                       .where(AlertEvent.event_pk == pk).order_by(AlertRow.risk_score.desc())).all()
    d = event_dict(r)
    d["related_alerts"] = [alert_dict(a) for a in alerts]
    return d


# ---------------------------------------------------------------- analysis
def run_analysis(s: Session, overrides: dict | None = None) -> dict:
    try:
        rows = s.scalars(select(EventRow)).all()
        result = run_detection([_to_core(r) for r in rows], overrides)
    except ValueError as e:
        raise BadRequest(str(e))
    pk_by_event = {r.event_id: r.id for r in rows}
    known = set(s.scalars(select(AlertRow.fingerprint)))
    new_alerts: list[AlertRow] = []
    for f in result.findings:
        if f.fingerprint in known:
            continue
        a = AlertRow(fingerprint=f.fingerprint, rule_id=f.rule_id, rule_name=f.rule_name, title=f.title,
                     severity=f.severity, risk_score=f.score, username=f.username, explanation=f.explanation,
                     evidence=f.evidence, recommended_steps=f.recommended_steps,
                     score_breakdown=f.score_breakdown, first_seen=f.first_seen, last_seen=f.last_seen)
        s.add(a)
        s.flush()
        s.execute(insert(AlertEvent), [{"alert_id": a.id, "event_pk": pk_by_event[eid]} for eid in f.event_ids])
        new_alerts.append(a)
    by_user: dict[str, list[AlertRow]] = defaultdict(list)
    for a in new_alerts:
        by_user[a.username].append(a)
    for user, alerts in by_user.items():
        inc = s.scalars(select(IncidentRow).where(IncidentRow.username == user,
                        IncidentRow.status.in_(["new", "investigating"])).order_by(IncidentRow.id.desc())).first()
        if not inc:
            inc = IncidentRow(title=f"Incident for {user}", username=user)
            s.add(inc)
            s.flush()
        for a in alerts:
            a.incident_id = inc.id
        s.flush()
        _recompute_incident(s, inc)
    s.commit()
    return {"events_analysed": len(rows), "findings_total": len(result.findings), "new_alerts": len(new_alerts),
            "already_known": len(result.findings) - len(new_alerts), "rules_run": result.rules_run,
            "notes": result.notes}


def _recompute_incident(s: Session, inc: IncidentRow):
    alerts = s.scalars(select(AlertRow).where(AlertRow.incident_id == inc.id,
                       AlertRow.status != "false_positive").order_by(AlertRow.risk_score.desc())).all()
    inc.risk_score = alerts[0].risk_score if alerts else 0
    inc.severity = severity_for(inc.risk_score)
    if alerts:
        inc.title = alerts[0].title + (f" (+{len(alerts) - 1} more alert{'s' if len(alerts) > 2 else ''})" if len(alerts) > 1 else "")
    inc.updated_at = now_utc()


# ---------------------------------------------------------------- alerts
def alert_dict(a: AlertRow, event_count: int | None = None) -> dict:
    d = {"id": a.id, "rule_id": a.rule_id, "rule_name": a.rule_name, "title": a.title, "severity": a.severity,
         "risk_score": a.risk_score, "username": a.username, "explanation": a.explanation, "evidence": a.evidence,
         "recommended_steps": a.recommended_steps, "score_breakdown": a.score_breakdown, "status": a.status,
         "first_seen": _iso(a.first_seen), "last_seen": _iso(a.last_seen), "created_at": _iso(a.created_at),
         "incident_id": a.incident_id}
    if event_count is not None:
        d["event_count"] = event_count
    return d


def list_alerts(s: Session, status: str | None = None, severity: str | None = None,
                username: str | None = None, limit: int = 500) -> list[dict]:
    q = select(AlertRow).order_by(AlertRow.risk_score.desc(), AlertRow.last_seen.desc()).limit(min(limit, 2000))
    if status:
        q = q.where(AlertRow.status == status)
    if severity:
        q = q.where(AlertRow.severity == severity)
    if username:
        q = q.where(AlertRow.username == username)
    alerts = s.scalars(q).all()
    counts = dict(s.execute(select(AlertEvent.alert_id, func.count()).group_by(AlertEvent.alert_id)).all())
    return [alert_dict(a, counts.get(a.id, 0)) for a in alerts]


def get_alert(s: Session, alert_id: int) -> dict:
    a = s.get(AlertRow, alert_id)
    if not a:
        raise NotFound("alert not found")
    evs = s.scalars(select(EventRow).join(AlertEvent, AlertEvent.event_pk == EventRow.id)
                    .where(AlertEvent.alert_id == alert_id).order_by(EventRow.timestamp)).all()
    d = alert_dict(a, len(evs))
    d["events"] = [event_dict(e, include_raw=False) for e in evs]
    return d


def set_alert_status(s: Session, alert_id: int, status: str) -> dict:
    if status not in STATUSES:
        raise BadRequest(f"status must be one of {STATUSES}")
    a = s.get(AlertRow, alert_id)
    if not a:
        raise NotFound("alert not found")
    a.status = status
    a.updated_at = now_utc()
    if a.incident_id:
        inc = s.get(IncidentRow, a.incident_id)
        s.flush()
        _recompute_incident(s, inc)
    s.commit()
    return get_alert(s, alert_id)


# ---------------------------------------------------------------- incidents
def incident_dict(i: IncidentRow, alert_count: int = 0, event_count: int = 0) -> dict:
    return {"id": i.id, "title": i.title, "username": i.username, "status": i.status, "severity": i.severity,
            "risk_score": i.risk_score, "alert_count": alert_count, "event_count": event_count,
            "created_at": _iso(i.created_at), "updated_at": _iso(i.updated_at)}


def _incident_counts(s: Session, ids: list[int]) -> tuple[dict, dict]:
    ac = dict(s.execute(select(AlertRow.incident_id, func.count()).where(AlertRow.incident_id.in_(ids))
                        .group_by(AlertRow.incident_id)).all()) if ids else {}
    ec = dict(s.execute(select(AlertRow.incident_id, func.count(distinct(AlertEvent.event_pk)))
                        .join(AlertEvent, AlertEvent.alert_id == AlertRow.id)
                        .where(AlertRow.incident_id.in_(ids)).group_by(AlertRow.incident_id)).all()) if ids else {}
    return ac, ec


def list_incidents(s: Session, status: str | None = None, limit: int = 200, order: str = "score") -> list[dict]:
    q = select(IncidentRow).limit(min(limit, 1000))
    q = q.order_by(IncidentRow.updated_at.desc()) if order == "recent" else q.order_by(IncidentRow.risk_score.desc(), IncidentRow.updated_at.desc())
    if status:
        q = q.where(IncidentRow.status == status)
    rows = s.scalars(q).all()
    ac, ec = _incident_counts(s, [r.id for r in rows])
    return [incident_dict(r, ac.get(r.id, 0), ec.get(r.id, 0)) for r in rows]


def get_incident_detail(s: Session, incident_id: int) -> dict:
    inc = s.get(IncidentRow, incident_id)
    if not inc:
        raise NotFound("incident not found")
    alerts = s.scalars(select(AlertRow).where(AlertRow.incident_id == incident_id)
                       .order_by(AlertRow.risk_score.desc())).all()
    links = s.execute(select(AlertEvent.event_pk, AlertEvent.alert_id)
                      .where(AlertEvent.alert_id.in_([a.id for a in alerts]))).all() if alerts else []
    alerts_by_event: dict[int, list[int]] = defaultdict(list)
    for pk, aid in links:
        alerts_by_event[pk].append(aid)
    evs = s.scalars(select(EventRow).where(EventRow.id.in_(list(alerts_by_event))).order_by(EventRow.timestamp)).all() \
        if alerts_by_event else []
    timeline = []
    for e in evs:
        d = event_dict(e, include_raw=False)
        d["alert_ids"] = sorted(alerts_by_event[e.id])
        timeline.append(d)
    notes = s.scalars(select(NoteRow).where(NoteRow.incident_id == incident_id).order_by(NoteRow.id)).all()
    return {"incident": incident_dict(inc, len(alerts), len(timeline)),
            "alerts": [alert_dict(a) for a in alerts], "timeline": timeline,
            "notes": [{"id": n.id, "author": n.author, "text": n.text, "created_at": _iso(n.created_at)} for n in notes]}


def set_incident_status(s: Session, incident_id: int, status: str) -> dict:
    if status not in STATUSES:
        raise BadRequest(f"status must be one of {STATUSES}")
    inc = s.get(IncidentRow, incident_id)
    if not inc:
        raise NotFound("incident not found")
    inc.status = status
    inc.updated_at = now_utc()
    s.commit()
    return get_incident_detail(s, incident_id)


def add_note(s: Session, incident_id: int, text: str, author: str = "analyst") -> dict:
    inc = s.get(IncidentRow, incident_id)
    if not inc:
        raise NotFound("incident not found")
    s.add(NoteRow(incident_id=incident_id, author=author[:100], text=text))
    inc.updated_at = now_utc()
    s.commit()
    return get_incident_detail(s, incident_id)


# ---------------------------------------------------------------- dashboard
def dashboard(s: Session) -> dict:
    total_events = s.scalar(select(func.count(EventRow.id))) or 0
    active = AlertRow.status != "false_positive"
    suspicious = s.scalar(select(func.count(distinct(AlertEvent.event_pk)))
                          .join(AlertRow, AlertRow.id == AlertEvent.alert_id).where(active)) or 0
    sev = dict(s.execute(select(AlertRow.severity, func.count()).where(active).group_by(AlertRow.severity)).all())
    by_status = dict(s.execute(select(AlertRow.status, func.count()).group_by(AlertRow.status)).all())

    lo, hi = s.execute(select(func.min(EventRow.timestamp), func.max(EventRow.timestamp))).one()
    fails = s.execute(select(EventRow.timestamp).where(EventRow.event_name.in_(AUTH_EVENTS),
                                                       EventRow.result == "failure")).all()
    hourly = bool(lo and hi and (hi - lo).total_seconds() <= 3 * 86400)
    freq = "h" if hourly else "D"
    failed_trend = []
    if fails:
        ser = pd.to_datetime(pd.Series([f[0] for f in fails]), utc=True).dt.floor(freq).value_counts().sort_index()
        failed_trend = [{"period": k.isoformat(), "count": int(v)} for k, v in ser.items()]

    arows = s.execute(select(AlertRow.last_seen, AlertRow.severity).where(active)).all()
    susp_trend = []
    if arows:
        df = pd.DataFrame(arows, columns=["t", "severity"])
        df["period"] = pd.to_datetime(df["t"], utc=True).dt.floor("D")
        g = df.groupby(["period", "severity"]).size().reset_index(name="count")
        susp_trend = [{"period": r.period.isoformat(), "severity": r.severity, "count": int(r["count"])}
                      for _, r in g.iterrows()]

    top_users = [{"username": u, "alerts": int(c), "max_score": int(m)} for u, c, m in s.execute(
        select(AlertRow.username, func.count(), func.max(AlertRow.risk_score)).where(active)
        .group_by(AlertRow.username).order_by(func.max(AlertRow.risk_score).desc(), func.count().desc()).limit(10))]
    top_events = [{"event_name": n, "count": int(c)} for n, c in s.execute(
        select(EventRow.event_name, func.count()).group_by(EventRow.event_name)
        .order_by(func.count().desc()).limit(10))]
    return {"total_events": total_events, "suspicious_events": suspicious,
            "alerts_by_severity": {k: int(sev.get(k, 0)) for k in SEVERITIES},
            "alerts_by_status": {k: int(by_status.get(k, 0)) for k in STATUSES},
            "failed_login_trend": failed_trend, "failed_login_granularity": "hour" if hourly else "day",
            "suspicious_trend": susp_trend, "top_users": top_users, "top_event_types": top_events,
            "recent_incidents": list_incidents(s, limit=10, order="recent"),
            "event_time_range": [_iso(lo), _iso(hi)]}


def reset_data(s: Session):
    for model in (AlertEvent, NoteRow, AlertRow, IncidentRow, EventRow, ImportRecord):
        s.execute(delete(model))
    s.commit()
