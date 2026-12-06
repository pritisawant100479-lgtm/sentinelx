"""Investigation report generation (JSON + PDF)."""
from __future__ import annotations
import io
import json
from datetime import datetime, timezone
from xml.sax.saxutils import escape

DISCLAIMER = ("Scores and detections are heuristic aids for triage, produced by simple configurable rules. "
              "They are not proof of compromise and are not probabilities. Findings must be validated by an analyst.")


def build_report(detail: dict) -> dict:
    """detail = service-layer incident detail (incident, alerts, timeline, notes)."""
    inc = detail["incident"]
    steps: list[str] = []
    for a in detail["alerts"]:
        for s in a["recommended_steps"]:
            if s not in steps:
                steps.append(s)
    return {
        "report_type": "SentinelX Incident Investigation Report",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "incident_id": inc["id"], "title": inc["title"], "user": inc["username"], "status": inc["status"],
            "severity": inc["severity"], "risk_score": inc["risk_score"], "alert_count": len(detail["alerts"]),
            "event_count": len(detail["timeline"]),
            "first_event": detail["timeline"][0]["timestamp"] if detail["timeline"] else None,
            "last_event": detail["timeline"][-1]["timestamp"] if detail["timeline"] else None,
        },
        "detections": [{k: a[k] for k in ("id", "rule_id", "rule_name", "title", "severity", "risk_score", "status",
                                          "explanation", "evidence", "score_breakdown", "recommended_steps")}
                       for a in detail["alerts"]],
        "timeline": [{k: e.get(k) for k in ("timestamp", "event_name", "username", "source_ip", "country",
                                            "service", "result", "resource", "event_id")} for e in detail["timeline"]],
        "analyst_notes": detail["notes"],
        "recommended_defensive_actions": steps,
        "disclaimer": DISCLAIMER,
    }


def report_json(detail: dict) -> bytes:
    return json.dumps(build_report(detail), indent=2, default=str).encode()


def report_pdf(detail: dict, max_timeline: int = 150) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    r = build_report(detail)
    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Title"], textColor=colors.HexColor("#0b1020"), fontSize=20)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=colors.HexColor("#1d4ed8"), spaceBefore=10)
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("s", parent=body, fontSize=7.5, leading=9)
    P = lambda t, st=body: Paragraph(escape(str(t if t is not None else "")), st)  # noqa: E731
    sev_col = {"critical": "#b91c1c", "high": "#ea580c", "medium": "#ca8a04", "low": "#16a34a"}

    def table(rows, widths, header=True):
        t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
        st = [("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
              ("FONTSIZE", (0, 0), (-1, -1), 8)]
        if header:
            st += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0"))]
        t.setStyle(TableStyle(st))
        return t

    s = r["summary"]
    story = [Paragraph("SentinelX Investigation Report", h1), P(f"Generated {r['generated_at']}", small), Spacer(1, 6)]
    story += [Paragraph("1. Incident summary", h2), table([
        [P("Incident"), P(f"#{s['incident_id']} - {s['title']}")], [P("User"), P(s["user"])],
        [P("Status"), P(s["status"])],
        [P("Severity / score"), Paragraph(f"<font color='{sev_col.get(s['severity'], '#000')}'><b>{escape(s['severity'].upper())}</b></font> - {s['risk_score']}/100", body)],
        [P("Alerts / events"), P(f"{s['alert_count']} / {s['event_count']}")],
        [P("Activity window"), P(f"{s['first_event']} to {s['last_event']}")]], [40 * mm, 130 * mm], header=False)]
    story.append(Paragraph("2. Detection details and risk score", h2))
    for d in r["detections"]:
        story.append(Paragraph(escape(f"{d['rule_id']} - {d['title']} [{d['severity']}, {d['risk_score']}/100, {d['status']}]"), ParagraphStyle("h3", parent=body, fontName="Helvetica-Bold", spaceBefore=6)))
        story.append(P("Why it was detected: " + d["explanation"]))
        story.append(table([[P("Score factor", small), P("Points", small), P("Reason", small)]] +
                           [[P(b["factor"], small), P(f"{b['points']:+d}", small), P(b["reason"], small)] for b in d["score_breakdown"]],
                           [40 * mm, 18 * mm, 112 * mm]))
        story.append(P("Evidence: " + json.dumps(d["evidence"], default=str)[:900], small))
    story.append(Paragraph("3. Timeline", h2))
    rows = [[P(h, small) for h in ("Time (UTC)", "Event", "Source IP", "Result", "Resource")]]
    for e in r["timeline"][:max_timeline]:
        rows.append([P(str(e["timestamp"])[:19].replace("T", " "), small), P(e["event_name"], small), P(e["source_ip"], small),
                     P(e["result"], small), P((e["resource"] or "")[:60], small)])
    story.append(table(rows, [34 * mm, 38 * mm, 30 * mm, 18 * mm, 50 * mm]))
    if len(r["timeline"]) > max_timeline:
        story.append(P(f"... {len(r['timeline']) - max_timeline} more events omitted; see the JSON report.", small))
    story.append(Paragraph("4. Analyst notes", h2))
    if r["analyst_notes"]:
        for n in r["analyst_notes"]:
            story.append(P(f"[{n['created_at']}] {n['author']}: {n['text']}"))
    else:
        story.append(P("No analyst notes recorded."))
    story.append(Paragraph("5. Recommended defensive actions", h2))
    for i, a in enumerate(r["recommended_defensive_actions"], 1):
        story.append(P(f"{i}. {a}"))
    story += [Spacer(1, 10), P("Disclaimer: " + r["disclaimer"], small)]
    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm,
                      bottomMargin=15 * mm, title="SentinelX Report").build(story)
    return buf.getvalue()
