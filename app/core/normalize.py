"""Parsing, validation and normalisation of uploaded logs.

Uploaded content is only ever parsed as JSON text - it is never executed,
imported, or passed to a shell.
"""
from __future__ import annotations
import hashlib
import ipaddress
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .schema import Event

MAX_STR = 512
MAX_RAW_BYTES = 64_000

# Fictional, non-routable benchmarking range (RFC 2544) used for synthetic geo labels.
# 198.18.<k>.x  ->  SYNTHETIC_GEO[k].  Real GeoIP is intentionally out of scope.
SYNTHETIC_GEO = ["GB", "US", "DE", "IN", "SG", "BR", "ZA", "AU"]


class RecordError(ValueError):
    """Raised when a single record cannot be normalised."""


@dataclass
class MalformedRecord:
    index: int
    reason: str


@dataclass
class ParseResult:
    events: list[Event] = field(default_factory=list)
    malformed: list[MalformedRecord] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    detected_format: str = "unknown"


def _clip(v: Any) -> str | None:
    if v is None:
        return None
    s = str(v).strip()
    return s[:MAX_STR] if s else None


def parse_timestamp(value: Any) -> datetime:
    if value is None or isinstance(value, bool):
        raise RecordError("missing timestamp")
    if isinstance(value, (int, float)):
        v = float(value)
        if v > 1e11:  # milliseconds
            v /= 1000.0
        try:
            return datetime.fromtimestamp(v, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            raise RecordError(f"invalid epoch timestamp {value!r}")
    try:
        dt = datetime.fromisoformat(str(value).strip())
    except ValueError:
        raise RecordError(f"invalid timestamp {str(value)[:40]!r}")
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _clean_ip(value: Any, warnings: list[str]) -> str | None:
    s = _clip(value)
    if s is None:
        return None
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        # CloudTrail uses hostnames such as "signin.amazonaws.com" for service callers.
        if len(warnings) < 200:
            warnings.append(f"non-IP source address kept as text: {s[:40]}")
        return s


def geo_for_ip(ip: str | None) -> str | None:
    """Offline lookup for the fictional synthetic range only."""
    if not ip or not ip.startswith("198.18."):
        return None
    try:
        k = int(ip.split(".")[2])
    except (IndexError, ValueError):
        return None
    return SYNTHETIC_GEO[k] if k < len(SYNTHETIC_GEO) else None


def _norm_result(v: Any) -> str:
    s = str(v).strip().lower() if v is not None else ""
    if s in {"success", "succeeded", "ok", "true", "allowed", "pass"}:
        return "success"
    if s in {"failure", "failed", "fail", "denied", "error", "false", "blocked"}:
        return "failure"
    return "unknown"


def _hash_id(record: dict) -> str:
    blob = json.dumps(record, sort_keys=True, default=str).encode()
    return "h-" + hashlib.sha256(blob).hexdigest()[:32]


def _raw(record: dict) -> dict:
    if len(json.dumps(record, default=str)) > MAX_RAW_BYTES:
        return {"_truncated": True, "note": "raw event exceeded size limit"}
    return record


def _first(rec: dict, keys: list[str]) -> Any:
    for k in keys:
        if k in rec and rec[k] not in (None, ""):
            return rec[k]
    return None


def normalize_generic(rec: dict, warnings: list[str]) -> Event:
    ts = parse_timestamp(_first(rec, ["timestamp", "time", "eventTime", "@timestamp"]))
    name = _clip(_first(rec, ["event_name", "eventName", "action", "event"]))
    if not name:
        raise RecordError("missing event_name")
    ip = _clean_ip(_first(rec, ["source_ip", "sourceIPAddress", "ip", "src_ip"]), warnings)
    return Event(
        event_id=_clip(_first(rec, ["event_id", "eventID", "id"])) or _hash_id(rec),
        timestamp=ts,
        username=_clip(_first(rec, ["username", "user", "user_name", "userName"])) or "unknown",
        event_name=name,
        source_ip=ip,
        service=_clip(_first(rec, ["service", "eventSource"])),
        region=_clip(_first(rec, ["region", "awsRegion"])),
        result=_norm_result(_first(rec, ["result", "status", "outcome"])),
        user_agent=_clip(_first(rec, ["user_agent", "userAgent"])),
        resource=_clip(_first(rec, ["resource"])),
        country=_clip(_first(rec, ["country"])) or geo_for_ip(ip),
        raw_event=_raw(rec),
    )


def _ct_username(ident: dict) -> str:
    if ident.get("type") == "Root":
        return "root"
    if ident.get("userName"):
        return str(ident["userName"])
    issuer = (ident.get("sessionContext") or {}).get("sessionIssuer") or {}
    if issuer.get("userName"):
        return str(issuer["userName"])
    arn = ident.get("arn")
    if arn:
        return str(arn).rsplit("/", 1)[-1]
    return str(ident.get("invokedBy") or ident.get("principalId") or "unknown")


def _ct_resource(rec: dict) -> str | None:
    res = rec.get("resources")
    if isinstance(res, list) and res and isinstance(res[0], dict) and res[0].get("ARN"):
        return _clip(res[0]["ARN"])
    rp = rec.get("requestParameters") or {}
    if isinstance(rp, dict):
        if rp.get("bucketName"):
            key = rp.get("key")
            return _clip(f"arn:aws:s3:::{rp['bucketName']}" + (f"/{key}" if key else ""))
        for k in ("policyArn", "userName", "roleName", "name", "trailName"):
            if rp.get(k):
                return _clip(rp[k])
    return None


def normalize_cloudtrail(rec: dict, warnings: list[str]) -> Event:
    ts = parse_timestamp(rec.get("eventTime"))
    name = _clip(rec.get("eventName"))
    if not name:
        raise RecordError("missing eventName")
    ident = rec.get("userIdentity") if isinstance(rec.get("userIdentity"), dict) else {}
    failed = bool(rec.get("errorCode"))
    resp = rec.get("responseElements")
    if name == "ConsoleLogin" and isinstance(resp, dict) and resp.get("ConsoleLogin") == "Failure":
        failed = True
    src = _clip(rec.get("eventSource"))
    ip = _clean_ip(rec.get("sourceIPAddress"), warnings)
    return Event(
        event_id=_clip(rec.get("eventID")) or _hash_id(rec),
        timestamp=ts,
        username=_ct_username(ident),
        event_name=name,
        source_ip=ip,
        service=src.split(".")[0] if src else None,
        region=_clip(rec.get("awsRegion")),
        result="failure" if failed else "success",
        user_agent=_clip(rec.get("userAgent")),
        resource=_ct_resource(rec),
        country=geo_for_ip(ip),
        raw_event=_raw(rec),
    )


def _load_records(text: str, result: ParseResult) -> list[tuple[int, Any]]:
    text = text.strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        out = []
        for i, line in enumerate(text.splitlines()):
            if not line.strip():
                continue
            try:
                out.append((i, json.loads(line)))
            except json.JSONDecodeError as e:
                result.malformed.append(MalformedRecord(i, f"line is not valid JSON: {e.msg}"))
        return out
    if isinstance(data, dict) and isinstance(data.get("Records"), list):
        data = data["Records"]
    elif isinstance(data, dict) and isinstance(data.get("events"), list):
        data = data["events"]
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise RecordError("top-level JSON must be an object or array")
    return list(enumerate(data))


def parse_payload(content: bytes, fmt: str = "auto", max_records: int = 100_000) -> ParseResult:
    """Parse JSON / JSON Lines / CloudTrail bytes into normalised events."""
    res = ParseResult()
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise RecordError("file is not valid UTF-8 text")
    records = _load_records(text, res)
    if len(records) > max_records:
        raise RecordError(f"too many records ({len(records)} > {max_records})")
    formats_seen: set[str] = set()
    for idx, rec in records:
        try:
            if not isinstance(rec, dict):
                raise RecordError("record is not a JSON object")
            kind = fmt
            if fmt == "auto":
                kind = "cloudtrail" if ("eventName" in rec and "eventTime" in rec) else "generic"
            formats_seen.add(kind)
            fn = normalize_cloudtrail if kind == "cloudtrail" else normalize_generic
            res.events.append(fn(rec, res.warnings))
        except RecordError as e:
            res.malformed.append(MalformedRecord(idx, str(e)))
        except Exception as e:  # defensive: one bad record must not abort the import
            res.malformed.append(MalformedRecord(idx, f"unexpected error: {type(e).__name__}"))
    res.detected_format = "+".join(sorted(formats_seen)) or "empty"
    return res


def dedupe(events: list[Event], existing_ids: set[str]) -> tuple[list[Event], int]:
    seen, out, dups = set(existing_ids), [], 0
    for e in events:
        if e.event_id in seen:
            dups += 1
            continue
        seen.add(e.event_id)
        out.append(e)
    return out, dups
