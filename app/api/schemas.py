from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from ..core.generator import SCENARIOS

Status = Literal["new", "investigating", "resolved", "false_positive"]


class SyntheticRequest(BaseModel):
    num_events: int = Field(2000, ge=20, le=50_000)
    num_users: int = Field(15, ge=2, le=200)
    days: int = Field(7, ge=1, le=90)
    suspicious_ratio: float = Field(0.08, ge=0.0, le=0.5, description="Fraction of events from injected scenarios")
    seed: int | None = Field(None, ge=0, le=2**31 - 1)
    end_time: datetime | None = None
    scenarios: list[str] | None = None

    @field_validator("scenarios")
    @classmethod
    def _valid(cls, v):
        bad = [s for s in (v or []) if s not in SCENARIOS]
        if bad:
            raise ValueError(f"unknown scenarios {bad}; valid: {SCENARIOS}")
        return v


class AnalysisRequest(BaseModel):
    config: dict | None = Field(None, description="Overrides for thresholds, e.g. {'SX-001': {'threshold': 3}}")


class StatusUpdate(BaseModel):
    status: Status


class NoteCreate(BaseModel):
    text: str = Field(min_length=1, max_length=5000)
    author: str = Field("analyst", max_length=100)


class AwsRequest(BaseModel):
    region: str = Field(pattern=r"^[a-z]{2}-[a-z]+-\d$")
    hours: int = Field(24, ge=1, le=168)
    max_events: int = Field(1000, ge=1, le=10_000)
    profile: str | None = None


class ImportOut(BaseModel):
    id: int
    source: str
    filename: str | None
    detected_format: str | None
    total_records: int
    ingested: int
    duplicates: int
    malformed: int
    errors: list
    created_at: str | None
