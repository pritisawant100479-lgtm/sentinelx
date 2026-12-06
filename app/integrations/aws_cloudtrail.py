"""OPTIONAL, read-only CloudTrail pull (disabled unless SENTINELX_ENABLE_AWS=true).

Only uses cloudtrail:LookupEvents. Use credentials for an account you are
authorised to investigate, with a least-privilege read-only policy (docs/AWS.md).
Nothing here writes to or changes your AWS account.
"""
from __future__ import annotations
import json
from datetime import datetime, timedelta, timezone


def fetch_lookup_events(region: str, hours: int = 24, max_events: int = 1000, profile: str | None = None) -> list[dict]:
    try:
        import boto3  # optional dependency
    except ImportError as e:
        raise RuntimeError("boto3 is not installed (pip install boto3)") from e
    session = boto3.Session(profile_name=profile, region_name=region) if profile else boto3.Session(region_name=region)
    client = session.client("cloudtrail")
    end = datetime.now(timezone.utc)
    kwargs = {"StartTime": end - timedelta(hours=hours), "EndTime": end, "MaxResults": 50}
    out: list[dict] = []
    while len(out) < max_events:
        resp = client.lookup_events(**kwargs)
        for ev in resp.get("Events", []):
            try:
                out.append(json.loads(ev["CloudTrailEvent"]))
            except (KeyError, json.JSONDecodeError):
                continue
        token = resp.get("NextToken")
        if not token:
            break
        kwargs["NextToken"] = token
    return out[:max_events]
