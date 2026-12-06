import json
from collections import defaultdict

from app.core.engine import run_detection
from app.core.generator import GeneratorConfig, generate
from app.core.normalize import dedupe, parse_payload
from app.core.reports import report_json, report_pdf
from app.core.rules import merge_config
from app.core.scoring import ScoreBuilder, severity_for
from tests.helpers import baseline_logins, ev


def rules_hit(events, cfg=None):
    return {f.rule_id for f in run_detection(events, cfg).findings}


# ---------------- normalisation ----------------
def test_cloudtrail_parsing_and_malformed_handling():
    rec = {"eventID": "abc", "eventTime": "2026-03-03T10:00:00Z", "eventName": "ConsoleLogin",
           "eventSource": "signin.amazonaws.com", "awsRegion": "us-east-1", "sourceIPAddress": "203.0.113.9",
           "userIdentity": {"type": "IAMUser", "userName": "bob"},
           "responseElements": {"ConsoleLogin": "Failure"}}
    data = json.dumps({"Records": [rec, {"eventName": "X"}, "junk", {"eventTime": "nope", "eventName": "Y"}]})
    r = parse_payload(data.encode())
    assert len(r.events) == 1 and len(r.malformed) == 3
    e = r.events[0]
    assert (e.username, e.result, e.service) == ("bob", "failure", "signin")
    assert e.timestamp.tzinfo is not None and e.timestamp.utcoffset().total_seconds() == 0


def test_jsonl_and_bad_lines():
    text = '{"timestamp": "2026-03-03T10:00:00+02:00", "event_name": "A", "user": "u"}\nnot json\n{"timestamp": 1772532000, "event_name": "B"}\n'
    r = parse_payload(text.encode())
    assert len(r.events) == 2 and len(r.malformed) == 1
    assert r.events[0].timestamp.hour == 8            # converted to UTC


def test_rejects_non_utf8_and_dedupes():
    try:
        parse_payload(b"\xff\xfe\x00bad")
        assert False, "expected error"
    except ValueError:
        pass
    a, b = ev(), ev()
    b.event_id = a.event_id
    fresh, dups = dedupe([a, b], set())
    assert len(fresh) == 1 and dups == 1
    fresh, dups = dedupe([a], {a.event_id})
    assert fresh == [] and dups == 1


# ---------------- scoring ----------------
def test_severity_bands_and_cap():
    assert [severity_for(s) for s in (0, 24, 25, 49, 50, 74, 75, 100)] == \
        ["low", "low", "medium", "medium", "high", "high", "critical", "critical"]
    sb = ScoreBuilder(90, "x").add(30, "y", "z")
    assert sb.total == 100 and sum(i["points"] for i in sb.breakdown()) == 100


def test_breakdown_sums_to_score_for_every_finding():
    d = generate(GeneratorConfig(num_events=1500, seed=3))
    for f in run_detection(d.events).findings:
        assert sum(i["points"] for i in f.score_breakdown) == f.score
        assert 0 <= f.score <= 100 and f.severity == severity_for(f.score)
        assert f.explanation and f.evidence and f.recommended_steps


# ---------------- individual rules ----------------
def test_sx001_threshold():
    fails = [ev(i, name="ConsoleLogin", result="failure") for i in range(5)]
    assert "SX-001" in rules_hit(fails)
    assert "SX-001" not in rules_hit(fails[:4])
    assert "SX-001" in rules_hit(fails[:4], {"SX-001": {"threshold": 4}})     # configurable
    spread = [ev(i * 30, name="ConsoleLogin", result="failure") for i in range(5)]
    assert "SX-001" not in rules_hit(spread)


def test_sx001_success_after_failures_raises_score():
    fails = [ev(i, name="ConsoleLogin", result="failure") for i in range(5)]
    base = run_detection(fails).findings[0].score
    withsucc = run_detection(fails + [ev(8, name="ConsoleLogin")]).findings[0].score
    assert withsucc == base + 20


def test_sx002_unusual_location():
    evs = baseline_logins() + [ev(60, name="ConsoleLogin", country="BR", ip="198.18.5.9")]
    fs = [f for f in run_detection(evs).findings if f.rule_id == "SX-002"]
    assert len(fs) == 1 and fs[0].evidence["country"] == "BR"
    assert "SX-002" not in rules_hit(baseline_logins())
    assert "SX-002" not in rules_hit([ev(0, name="ConsoleLogin", country="BR")])   # no baseline -> no claim


def test_sx003_off_hours():
    night = ev(minutes=-8 * 60 + 5 * 0, name="ConsoleLogin")                      # 02:00 UTC
    assert night.timestamp.hour == 2
    assert "SX-003" in rules_hit(baseline_logins() + [night])
    assert "SX-003" not in rules_hit(baseline_logins())


def test_sx004_root_and_privileged_off_hours():
    assert "SX-004" in rules_hit([ev(0, user="root", name="ConsoleLogin")])
    assert "SX-004" in rules_hit([ev(-8 * 60, user="admin-sam", name="CreateUser")])        # 02:00
    assert "SX-004" not in rules_hit([ev(0, user="admin-sam", name="CreateUser")])          # business hours


def test_sx005_permission_changes():
    nonpriv = ev(0, user="alice", name="AttachUserPolicy", resource="arn:aws:iam::aws:policy/ReadOnlyAccess")
    assert "SX-005" in rules_hit([nonpriv])
    benign_admin = ev(0, user="admin-sam", name="AttachUserPolicy", resource="arn:aws:iam::aws:policy/ReadOnlyAccess")
    assert "SX-005" not in rules_hit([benign_admin])
    grant = ev(0, user="admin-sam", name="AttachUserPolicy", resource="arn:aws:iam::aws:policy/AdministratorAccess")
    assert "SX-005" in rules_hit([grant])
    burst = [ev(i, user="admin-sam", name="CreateAccessKey") for i in range(3)]
    assert "SX-005" in rules_hit(burst)


def test_sx006_security_config():
    f = run_detection([ev(0, user="admin-sam", name="StopLogging", service="cloudtrail")]).findings
    assert [x.rule_id for x in f if x.rule_id == "SX-006"]
    assert "SX-006" not in rules_hit([ev(0, name="GetObject")])


def test_sx007_storage():
    objs = [ev(i * 0.2, resource=f"arn:aws:s3:::b/k{i}") for i in range(45)]
    assert "SX-007" in rules_hit(objs)
    assert "SX-007" not in rules_hit(objs[:20])
    denied = [ev(i, name="GetObject", result="failure", resource="arn:aws:s3:::b/x") for i in range(10)]
    assert "SX-007" in rules_hit(denied)


def test_sx008_correlation_and_disable():
    evs = ([ev(i, name="ConsoleLogin", result="failure", country="BR") for i in range(6)]
           + [ev(10, name="AttachUserPolicy", resource="arn:aws:iam::aws:policy/AdministratorAccess")]
           + [ev(20 + i * 0.1, resource=f"arn:aws:s3:::b/k{i}") for i in range(50)])
    assert "SX-008" in rules_hit(evs)
    assert "SX-008" not in rules_hit(evs, {"disabled_rules": ["SX-008"]})


def test_invalid_config_rejected():
    for bad in ({"nope": 1}, {"SX-001": {"bogus": 1}}):
        try:
            merge_config(bad)
            assert False
        except ValueError:
            pass


# ---------------- generator + end-to-end ----------------
def test_generator_is_deterministic_and_fictional():
    a = generate(GeneratorConfig(num_events=300, seed=11))
    b = generate(GeneratorConfig(num_events=300, seed=11))
    assert [e.event_id for e in a.events] == [e.event_id for e in b.events]
    assert all(e.source_ip.startswith("198.18.") for e in a.events)
    assert len({e.event_id for e in a.events}) == len(a.events)


def test_no_scenarios_means_no_alerts_and_scenarios_are_detected():
    clean = generate(GeneratorConfig(num_events=3000, num_users=20, suspicious_ratio=0.0, seed=5))
    assert run_detection(clean.events).findings == []
    d = generate(GeneratorConfig(num_events=3000, num_users=20, suspicious_ratio=0.1, seed=5))
    covered = defaultdict(set)
    for f in run_detection(d.events).findings:
        for e in f.events:
            covered[e.raw_event["synthetic"]["scenario"]].add(f.rule_id)
    expected = {"brute_force": "SX-001", "unusual_location": "SX-002", "off_hours_login": "SX-003",
                "privilege_escalation": "SX-005", "security_tampering": "SX-006",
                "storage_exfiltration": "SX-007", "multi_stage": "SX-008"}
    for scen, rule in expected.items():
        assert rule in covered[scen], (scen, covered[scen])


def test_reports():
    d = generate(GeneratorConfig(num_events=800, seed=9))
    f = run_detection(d.events).findings[0]
    alert = {"id": 1, "rule_id": f.rule_id, "rule_name": f.rule_name, "title": f.title, "severity": f.severity,
             "risk_score": f.score, "status": "new", "explanation": f.explanation, "evidence": f.evidence,
             "score_breakdown": f.score_breakdown, "recommended_steps": f.recommended_steps}
    detail = {"incident": {"id": 1, "title": f.title, "username": f.username, "status": "new",
                           "severity": f.severity, "risk_score": f.score},
              "alerts": [alert], "timeline": [e.to_dict(False) for e in f.events],
              "notes": [{"author": "me <b>", "text": "check & verify", "created_at": "2026-01-01"}]}
    assert json.loads(report_json(detail))["summary"]["risk_score"] == f.score
    assert report_pdf(detail)[:5] == b"%PDF-"
