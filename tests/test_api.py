"""API integration tests. Requires: fastapi, sqlalchemy, httpx, python-multipart."""
import json


def seed(client, **over):
    body = {"num_events": 1500, "num_users": 15, "days": 7, "suspicious_ratio": 0.1, "seed": 21, **over}
    r = client.post("/ingest/synthetic", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def test_health(client):
    assert client.get("/health").json()["status"] == "ok"


def test_synthetic_import_is_deduplicated(client):
    first = seed(client)
    assert first["ingested"] == 1500 and first["duplicates"] == 0
    again = seed(client)
    assert again["ingested"] == 0 and again["duplicates"] == 1500
    assert len(client.get("/imports").json()) == 2


def test_validation_errors(client):
    assert client.post("/ingest/synthetic", json={"num_events": 5}).status_code == 422
    assert client.post("/ingest/synthetic", json={"scenarios": ["nope"]}).status_code == 422
    r = client.post("/analysis/run", json={"config": {"bogus": 1}})
    assert r.status_code == 400


def test_upload_cloudtrail_with_malformed_records(client):
    recs = {"Records": [
        {"eventID": "e1", "eventTime": "2026-03-03T10:00:00Z", "eventName": "ConsoleLogin",
         "eventSource": "signin.amazonaws.com", "sourceIPAddress": "203.0.113.4",
         "userIdentity": {"type": "IAMUser", "userName": "zed"}},
        {"eventName": "NoTime"}]}
    r = client.post("/ingest/upload", files={"file": ("ct.json", json.dumps(recs).encode())}, data={"fmt": "auto"})
    assert r.status_code == 200
    j = r.json()
    assert (j["ingested"], j["malformed"]) == (1, 1)
    again = client.post("/ingest/upload", files={"file": ("ct.json", json.dumps(recs).encode())}).json()
    assert again["duplicates"] == 1 and again["ingested"] == 0
    assert client.post("/ingest/upload", files={"file": ("x.json", b"\xff\xfe")}).status_code == 400


def test_full_investigation_flow(client):
    seed(client)
    run = client.post("/analysis/run", json={}).json()
    assert run["new_alerts"] > 0
    assert client.post("/analysis/run", json={}).json()["new_alerts"] == 0          # idempotent

    dash = client.get("/dashboard").json()
    assert dash["total_events"] == 1500 and dash["suspicious_events"] > 0
    assert sum(dash["alerts_by_severity"].values()) == run["new_alerts"]

    alerts = client.get("/alerts").json()
    a = client.get(f"/alerts/{alerts[0]['id']}").json()
    assert a["events"] and a["score_breakdown"] and a["explanation"]
    upd = client.patch(f"/alerts/{a['id']}/status", json={"status": "investigating"}).json()
    assert upd["status"] == "investigating"
    assert client.patch(f"/alerts/{a['id']}/status", json={"status": "bogus"}).status_code == 422

    inc = client.get("/incidents").json()[0]
    detail = client.get(f"/incidents/{inc['id']}").json()
    assert detail["timeline"] == sorted(detail["timeline"], key=lambda e: e["timestamp"])
    ev = client.get(f"/events/{detail['timeline'][0]['id']}").json()
    assert ev["related_alerts"] and "raw_event" in ev

    n = client.post(f"/incidents/{inc['id']}/notes", json={"text": "Confirmed with user", "author": "tester"}).json()
    assert n["notes"][0]["text"] == "Confirmed with user"
    st = client.patch(f"/incidents/{inc['id']}/status", json={"status": "resolved"}).json()
    assert st["incident"]["status"] == "resolved"

    pdf = client.get(f"/incidents/{inc['id']}/report", params={"format": "pdf"})
    assert pdf.status_code == 200 and pdf.content[:5] == b"%PDF-"
    rep = client.get(f"/incidents/{inc['id']}/report").json()
    assert rep["analyst_notes"] and rep["recommended_defensive_actions"]


def test_false_positive_lowers_incident_score(client):
    seed(client)
    client.post("/analysis/run", json={})
    inc = max(client.get("/incidents").json(), key=lambda i: i["alert_count"])
    d = client.get(f"/incidents/{inc['id']}").json()
    for a in d["alerts"]:
        client.patch(f"/alerts/{a['id']}/status", json={"status": "false_positive"})
    assert client.get(f"/incidents/{inc['id']}").json()["incident"]["risk_score"] == 0


def test_not_found_and_delete_guard(client):
    assert client.get("/alerts/9999").status_code == 404
    assert client.get("/incidents/9999/report").status_code == 404
    assert client.delete("/data").status_code == 400


def test_api_key_enforced(client, monkeypatch):
    from app import config
    monkeypatch.setattr(config, "API_KEY", "s3cret")
    assert client.get("/alerts").status_code == 401
    assert client.get("/alerts", headers={"X-API-Key": "s3cret"}).status_code == 200
    assert client.get("/health").status_code == 200
