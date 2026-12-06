"""Normalised internal event schema (framework independent)."""
from __future__ import annotations
from dataclasses import dataclass, field, asdict
from datetime import timezone
from datetime import datetime
from typing import Any


@dataclass
class Event:
    event_id: str
    timestamp: datetime            # always timezone-aware UTC
    username: str
    event_name: str
    source_ip: str | None = None
    service: str | None = None
    region: str | None = None
    result: str = "unknown"        # success | failure | unknown
    user_agent: str | None = None
    resource: str | None = None
    country: str | None = None     # only present if supplied / enriched
    raw_event: dict[str, Any] = field(default_factory=dict)
    db_id: int | None = None       # filled by the persistence layer

    def to_dict(self, include_raw: bool = True) -> dict:
        d = asdict(self)
        d["timestamp"] = self.timestamp.astimezone(timezone.utc).isoformat()
        if not include_raw:
            d.pop("raw_event", None)
        return d
