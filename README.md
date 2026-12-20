# 🛡️ SentinelX
**AI-ready, explainable cloud security investigation platform** for SOC analysts and cloud-security learners.
SentinelX ingests cloud activity logs (synthetic or authorised AWS CloudTrail), runs a modular rule-based detection
engine, scores alerts with a fully itemised formula, and supports an analyst workflow: alert triage → incident
timeline → notes → PDF/JSON report.

> **Defensive, educational tool.** Detections are simple, threshold-based heuristics. They will miss attacks and
> produce false positives. Risk scores are triage aids, **not** probabilities of compromise.

## Screenshots

![Dashboard](docs/dashboard.png)

![Incident investigation](docs/incident.png)

## Architecture
```
Streamlit UI (frontend/)  ──HTTP──►  FastAPI (app/api)  ──►  Services (app/db/services.py)  ──►  SQLAlchemy (SQLite / PostgreSQL)
                                                    └────►  Pure-Python core (app/core): normalize · generator · rules · scoring · engine · reports
```
The `app/core` package has **no web or DB dependencies**, so detections are unit-testable in isolation.

| Module | File |
|---|---|
| Ingestion (JSON, JSONL, CloudTrail, validation, dedupe) | `app/core/normalize.py`, `app/db/services.py::ingest_events` |
| Synthetic generator | `app/core/generator.py` |
| Detection rules SX-001…008 | `app/core/rules.py` |
| Transparent scoring | `app/core/scoring.py` |
| Alerts, incidents, notes, dashboard | `app/db/services.py` |
| PDF/JSON reports | `app/core/reports.py` |
| REST API | `app/api/main.py` |
| Analyst console | `frontend/streamlit_app.py` |

## Quick start
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
uvicorn app.api.main:app --reload                       # terminal 1  → http://localhost:8000/docs
streamlit run frontend/streamlit_app.py                 # terminal 2  → http://localhost:8501
```
Then open **Ingestion → Synthetic generator → Generate and import** (detection runs automatically).

Docker: `docker compose up --build` (UI on :8501, API on :8000). PostgreSQL: `docker compose --profile postgres up`
and set `SENTINELX_DATABASE_URL=postgresql+psycopg2://sentinelx:change-me@postgres:5432/sentinelx`.

Try the files in `sample_data/` via **Upload logs** (`sample_cloudtrail.json`, `sample_generic.jsonl`).

## Normalised event schema
`event_id, timestamp (UTC), username, source_ip, event_name, service, region, result (success|failure|unknown), user_agent, resource, country, raw_event`.
`country` is only populated for generic data that supplies it and for the fictional synthetic IP range
(`198.18.0.0/15`, non-routable). Raw CloudTrail has no geo data, so **SX-002 is skipped** for it (the run reports this).

## Detection rules
| ID | Name | Fires when (defaults, all configurable) | Typical severity |
|---|---|---|---|
| SX-001 | Repeated failed authentication | ≥5 failed auth events per user within 10 min | medium |
| SX-002 | Unusual login location | success login from a country <15% of that user's logins (≥5 logins baseline) | medium |
| SX-003 | Login at unusual hours | login outside 07–19 UTC for a user who is ≥70% in-hours | low |
| SX-004 | Privileged account activity | any `root` use; or sensitive IAM/security action by `admin*` out of hours | high |
| SX-005 | Unusual permission changes | IAM change by non-privileged user, AdministratorAccess grant, or ≥3 in 30 min | high |
| SX-006 | Security configuration change | StopLogging, DeleteTrail, DeleteDetector, DeleteFlowLogs, … | high |
| SX-007 | Unusual storage access | ≥40 S3 reads in 15 min, or ≥10 denied requests | medium |
| SX-008 | Multiple suspicious behaviours | ≥3 distinct rules for one user within 24 h | high |

Each finding carries: rule ID/name, explanation, evidence, itemised score, related events and recommended
investigation steps. Override thresholds per run (Rules & Scoring page, or `POST /analysis/run {"config": {...}}`).

## Risk scoring
`score = clamp(rule base + Σ modifiers, 0, 100)`; every modifier is stored with its reason and shown in the UI/report.
Bands: **0–24 Low · 25–49 Medium · 50–74 High · 75–100 Critical**. Example (SX-005): base 35 + non-privileged actor 15 +
admin-level grant 20 + volume 10 + out-of-hours 10 = **90 (Critical)**. Incident score = highest score among its
non-false-positive alerts. See `/analysis/scoring`.

## Workflow & statuses
Alerts and incidents: `new → investigating → resolved | false_positive`. Marking an alert false-positive recalculates the
incident score. Re-running detection never duplicates alerts (stable fingerprints) and never overwrites analyst status.

## Security notes
- Uploads are parsed as JSON **data only**; never executed or imported. Size limit (default 20 MB), UTF-8 only, per-record validation, string/raw-event size caps.
- Malformed records are skipped and reported in import history; duplicates are skipped by `event_id`.
- Optional `SENTINELX_API_KEY` protects the API. For anything beyond local use, put it behind TLS and real authentication.
- AWS pull is **off by default**, read-only (`cloudtrail:LookupEvents`), see `docs/AWS.md`. Use only accounts you are authorised to investigate.
- Raw CloudTrail data can contain sensitive information (IPs, usernames, resource names): handle and retain it accordingly.

## Testing
```bash
pytest                       # tests/test_core.py (rules, scoring, parsing, generator, reports) + tests/test_api.py (full flow)
```
The synthetic benchmark test checks that every injected scenario is caught by its expected rule and that data with no
injected scenarios yields zero alerts. Note that this measures the rules against their own generator, **not** real-world accuracy.

## Known limitations / next steps
- Baselines (location, hours) are computed from the data being analysed; an attacker present for most of the dataset can poison them.
- No real GeoIP, no MFA/session context, no password-spray (per-IP) detection yet.
- Single-user, no RBAC; incident grouping is per user. No auth on the Streamlit UI itself.
- Ideas: sliding baselines per user, Sigma-rule import, MITRE ATT&CK tagging, alert deduplication across windows, Alembic migrations.
