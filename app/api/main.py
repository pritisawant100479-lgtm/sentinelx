"""SentinelX REST API (FastAPI)."""
from __future__ import annotations
import hmac
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, Response, UploadFile
from sqlalchemy.orm import Session

from .. import config
from ..core.engine import rule_catalogue
from ..core.generator import SCENARIOS, GeneratorConfig, generate
from ..core.normalize import RecordError, parse_payload
from ..core.reports import report_json, report_pdf
from ..core.scoring import SCORING_EXPLANATION, SEVERITY_BANDS
from ..core.rules import DEFAULT_CONFIG
from ..db import services as svc
from ..db.session import SessionLocal, init_db
from .schemas import AnalysisRequest, AwsRequest, ImportOut, NoteCreate, StatusUpdate, SyntheticRequest


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="SentinelX API", version="1.0.0", lifespan=lifespan,
              description="Defensive cloud security investigation platform (educational).")


def get_session():
    with SessionLocal() as s:
        yield s


def require_key(x_api_key: str | None = Header(default=None)):
    if config.API_KEY and not (x_api_key and hmac.compare_digest(x_api_key, config.API_KEY)):
        raise HTTPException(401, "invalid or missing X-API-Key")


Auth = [Depends(require_key)]


def _guard(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except svc.NotFound as e:
        raise HTTPException(404, str(e))
    except svc.BadRequest as e:
        raise HTTPException(400, str(e))


@app.get("/health")
def health():
    return {"status": "ok", "aws_enabled": config.ENABLE_AWS, "auth_required": bool(config.API_KEY)}


# ---------------- ingestion
@app.post("/ingest/upload", response_model=ImportOut, dependencies=Auth)
async def ingest_upload(file: UploadFile = File(...), fmt: str = Form("auto"), s: Session = Depends(get_session)):
    if fmt not in ("auto", "generic", "cloudtrail"):
        raise HTTPException(400, "fmt must be auto, generic or cloudtrail")
    content = await file.read(config.MAX_UPLOAD_BYTES + 1)
    if len(content) > config.MAX_UPLOAD_BYTES:
        raise HTTPException(413, f"file exceeds {config.MAX_UPLOAD_BYTES // 1024 // 1024} MB limit")
    try:
        parsed = parse_payload(content, fmt)      # parsed as data only - never executed
    except RecordError as e:
        raise HTTPException(400, str(e))
    rec = svc.ingest_events(s, parsed.events, "upload", (file.filename or "upload")[:255],
                            parsed.malformed, parsed.warnings, parsed.detected_format)
    return svc.import_dict(rec)


@app.post("/ingest/synthetic", response_model=ImportOut, dependencies=Auth)
def ingest_synthetic(req: SyntheticRequest, s: Session = Depends(get_session)):
    data = generate(GeneratorConfig(num_events=req.num_events, num_users=req.num_users, days=req.days,
                                    suspicious_ratio=req.suspicious_ratio, seed=req.seed,
                                    end_time=req.end_time, scenarios=req.scenarios))
    rec = svc.ingest_events(s, data.events, "synthetic", f"synthetic seed={data.seed}", detected_format="synthetic")
    return svc.import_dict(rec)


@app.post("/ingest/aws", response_model=ImportOut, dependencies=Auth)
def ingest_aws(req: AwsRequest, s: Session = Depends(get_session)):
    if not config.ENABLE_AWS:
        raise HTTPException(403, "AWS integration is disabled (set SENTINELX_ENABLE_AWS=true)")
    from ..integrations.aws_cloudtrail import fetch_lookup_events
    import json
    try:
        records = fetch_lookup_events(req.region, req.hours, req.max_events, req.profile)
    except Exception as e:  # surface credential / permission problems without leaking details
        raise HTTPException(502, f"AWS request failed: {type(e).__name__}")
    parsed = parse_payload(json.dumps(records).encode(), "cloudtrail")
    rec = svc.ingest_events(s, parsed.events, "aws", f"cloudtrail:{req.region}", parsed.malformed,
                            parsed.warnings, parsed.detected_format)
    return svc.import_dict(rec)


@app.get("/imports", dependencies=Auth)
def imports(s: Session = Depends(get_session)):
    return svc.list_imports(s)


@app.get("/synthetic/scenarios", dependencies=Auth)
def scenarios():
    return SCENARIOS


# ---------------- analysis
@app.post("/analysis/run", dependencies=Auth)
def analysis_run(req: AnalysisRequest | None = None, s: Session = Depends(get_session)):
    return _guard(svc.run_analysis, s, req.config if req else None)


@app.get("/analysis/rules", dependencies=Auth)
def analysis_rules():
    return {"rules": rule_catalogue(), "default_config": DEFAULT_CONFIG}


@app.get("/analysis/scoring", dependencies=Auth)
def analysis_scoring():
    return {"explanation": SCORING_EXPLANATION, "bands": [{"min_score": m, "severity": n} for m, n in SEVERITY_BANDS]}


# ---------------- dashboard / events / alerts
@app.get("/dashboard", dependencies=Auth)
def dashboard(s: Session = Depends(get_session)):
    return svc.dashboard(s)


@app.get("/events", dependencies=Auth)
def events(username: str | None = None, event_name: str | None = None, limit: int = Query(200, le=1000),
           offset: int = Query(0, ge=0), s: Session = Depends(get_session)):
    return svc.list_events(s, username, event_name, limit, offset)


@app.get("/events/{event_pk}", dependencies=Auth)
def event_detail(event_pk: int, s: Session = Depends(get_session)):
    return _guard(svc.get_event, s, event_pk)


@app.get("/alerts", dependencies=Auth)
def alerts(status: str | None = None, severity: str | None = None, username: str | None = None,
           s: Session = Depends(get_session)):
    return svc.list_alerts(s, status, severity, username)


@app.get("/alerts/{alert_id}", dependencies=Auth)
def alert_detail(alert_id: int, s: Session = Depends(get_session)):
    return _guard(svc.get_alert, s, alert_id)


@app.patch("/alerts/{alert_id}/status", dependencies=Auth)
def alert_status(alert_id: int, body: StatusUpdate, s: Session = Depends(get_session)):
    return _guard(svc.set_alert_status, s, alert_id, body.status)


# ---------------- incidents
@app.get("/incidents", dependencies=Auth)
def incidents(status: str | None = None, s: Session = Depends(get_session)):
    return svc.list_incidents(s, status)


@app.get("/incidents/{incident_id}", dependencies=Auth)
def incident_detail(incident_id: int, s: Session = Depends(get_session)):
    return _guard(svc.get_incident_detail, s, incident_id)


@app.patch("/incidents/{incident_id}/status", dependencies=Auth)
def incident_status(incident_id: int, body: StatusUpdate, s: Session = Depends(get_session)):
    return _guard(svc.set_incident_status, s, incident_id, body.status)


@app.post("/incidents/{incident_id}/notes", dependencies=Auth)
def incident_note(incident_id: int, body: NoteCreate, s: Session = Depends(get_session)):
    return _guard(svc.add_note, s, incident_id, body.text, body.author)


@app.get("/incidents/{incident_id}/report", dependencies=Auth)
def incident_report(incident_id: int, format: str = Query("json", pattern="^(json|pdf)$"),
                    s: Session = Depends(get_session)):
    detail = _guard(svc.get_incident_detail, s, incident_id)
    if format == "pdf":
        return Response(report_pdf(detail), media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="sentinelx-incident-{incident_id}.pdf"'})
    return Response(report_json(detail), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="sentinelx-incident-{incident_id}.json"'})


@app.delete("/data", dependencies=Auth)
def delete_data(confirm: bool = Query(False), s: Session = Depends(get_session)):
    if not confirm:
        raise HTTPException(400, "pass ?confirm=true to delete all data")
    svc.reset_data(s)
    return {"status": "deleted"}
