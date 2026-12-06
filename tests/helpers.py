from datetime import datetime, timedelta, timezone

BASE = datetime(2026, 3, 3, 10, 0, tzinfo=timezone.utc)   # a Tuesday, in business hours
_n = 0


def ev(minutes=0, user="alice", name="GetObject", result="success", ip="198.18.0.5", country="GB",
       service=None, resource=None, raw=None, base=BASE):
    from app.core.schema import Event
    global _n
    _n += 1
    service = service or {"ConsoleLogin": "signin", "GetObject": "s3"}.get(name, "iam")
    return Event(event_id=f"t-{_n}", timestamp=base + timedelta(minutes=minutes), username=user, event_name=name,
                 source_ip=ip, service=service, result=result, country=country, resource=resource,
                 raw_event=raw or {"eventName": name})


def baseline_logins(user="alice", n=8, country="GB", start_day=-8):
    """n normal business-hours successful logins on previous days."""
    return [ev(minutes=(start_day + i) * 1440, user=user, name="ConsoleLogin", country=country) for i in range(n)]
