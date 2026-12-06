"""SentinelX - Streamlit analyst console (talks to the FastAPI backend)."""
import html
import json
import os
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import requests
import streamlit as st

API = os.getenv("SENTINELX_API_URL", "http://localhost:8000").rstrip("/")
HEADERS = {"X-API-Key": os.environ["SENTINELX_API_KEY"]} if os.getenv("SENTINELX_API_KEY") else {}
SEV_COLORS = {"critical": "#ef4444", "high": "#f97316", "medium": "#eab308", "low": "#22c55e"}
STATUSES = ["new", "investigating", "resolved", "false_positive"]
PAGES = ["Dashboard", "Alerts", "Incidents", "Ingestion", "Rules & Scoring"]

st.set_page_config(page_title="SentinelX", page_icon="🛡️", layout="wide")
st.markdown(f"<style>{(Path(__file__).parent / 'style.css').read_text()}</style>", unsafe_allow_html=True)


# ------------------------------------------------------------------ helpers
def api(method, path, raw=False, **kw):
    try:
        r = requests.request(method, f"{API}{path}", headers=HEADERS, timeout=120, **kw)
    except requests.RequestException:
        st.error(f"Cannot reach the SentinelX API at {API}. Is the backend running?")
        return None
    if r.status_code >= 400:
        try:
            detail = r.json().get("detail", r.text)
        except ValueError:
            detail = r.text
        st.error(f"API error {r.status_code}: {detail}")
        return None
    return r.content if raw else r.json()


def chip(text, kind):
    return f"<span class='sx-chip sx-{kind}'>{text}</span>"


def sev_chip(sev):
    return chip(sev.upper(), sev)


def kpi(col, label, value, color="#e5e9f5"):
    col.markdown(f"<div class='sx-card'><div class='sx-kpi-label'>{label}</div>"
                 f"<div class='sx-kpi-value' style='color:{color}'>{value:,}</div></div>", unsafe_allow_html=True)


def style_fig(fig, h=320):
    fig.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      height=h, margin=dict(l=10, r=10, t=40, b=10), legend_title_text="")
    return fig


def goto(page, **state):
    st.session_state.update(state)
    st.session_state["nav"] = page


def fmt_ts(s):
    return str(s)[:19].replace("T", " ") if s else ""


# ------------------------------------------------------------------ sidebar
st.sidebar.markdown("<div class='sx-brand'>🛡️ SentinelX</div><div class='sx-sub'>Cloud security investigation</div>",
                    unsafe_allow_html=True)
page = st.sidebar.radio("Navigate", PAGES, key="nav", label_visibility="collapsed")
health = api("GET", "/health")
st.sidebar.caption("API: " + ("🟢 connected" if health else "🔴 unreachable"))
with st.sidebar.expander("Danger zone"):
    if st.checkbox("I understand this deletes all data"):
        if st.button("Delete all data"):
            if api("DELETE", "/data", params={"confirm": "true"}):
                st.success("All data deleted")
st.sidebar.caption("Educational tool. Scores are heuristic aids, not proof of compromise.")


# ------------------------------------------------------------------ dashboard
def page_dashboard():
    st.title("Security Dashboard")
    d = api("GET", "/dashboard")
    if not d:
        return
    if d["total_events"] == 0:
        st.info("No data yet. Open **Ingestion** to generate synthetic events or upload logs, then run detection.")
        return
    sv = d["alerts_by_severity"]
    c = st.columns(6)
    kpi(c[0], "Events analysed", d["total_events"])
    kpi(c[1], "Suspicious events", d["suspicious_events"], "#a78bfa")
    kpi(c[2], "Critical alerts", sv["critical"], SEV_COLORS["critical"])
    kpi(c[3], "High alerts", sv["high"], SEV_COLORS["high"])
    kpi(c[4], "Medium alerts", sv["medium"], SEV_COLORS["medium"])
    kpi(c[5], "Low alerts", sv["low"], SEV_COLORS["low"])
    st.write("")
    a, b = st.columns(2)
    ft = pd.DataFrame(d["failed_login_trend"])
    if not ft.empty:
        ft["period"] = pd.to_datetime(ft["period"])
        fig = px.area(ft, x="period", y="count", title=f"Failed logins per {d['failed_login_granularity']}",
                      color_discrete_sequence=["#f87171"])
        a.plotly_chart(style_fig(fig), use_container_width=True)
    else:
        a.info("No failed authentication events.")
    stt = pd.DataFrame(d["suspicious_trend"])
    if not stt.empty:
        stt["period"] = pd.to_datetime(stt["period"])
        fig = px.bar(stt, x="period", y="count", color="severity", color_discrete_map=SEV_COLORS,
                     title="Suspicious activity (alerts per day by severity)",
                     category_orders={"severity": ["critical", "high", "medium", "low"]})
        b.plotly_chart(style_fig(fig), use_container_width=True)
    else:
        b.info("No alerts yet - run detection from the Ingestion page.")
    a, b, c3 = st.columns(3)
    tu = pd.DataFrame(d["top_users"])
    if not tu.empty:
        fig = px.bar(tu.sort_values("max_score"), x="max_score", y="username", orientation="h", text="alerts",
                     title="Most affected users (max risk score; label = alerts)", color="max_score",
                     color_continuous_scale=["#22c55e", "#eab308", "#ef4444"], range_color=[0, 100])
        fig.update_coloraxes(showscale=False)
        a.plotly_chart(style_fig(fig), use_container_width=True)
    te = pd.DataFrame(d["top_event_types"])
    if not te.empty:
        fig = px.bar(te.sort_values("count"), x="count", y="event_name", orientation="h",
                     title="Most common event types", color_discrete_sequence=["#60a5fa"])
        b.plotly_chart(style_fig(fig), use_container_width=True)
    sd = pd.DataFrame({"severity": list(sv), "count": list(sv.values())})
    if sd["count"].sum():
        fig = px.pie(sd, names="severity", values="count", hole=0.55, color="severity",
                     color_discrete_map=SEV_COLORS, title="Alert severity mix")
        c3.plotly_chart(style_fig(fig), use_container_width=True)
    st.subheader("Recent security incidents")
    inc = d["recent_incidents"]
    if inc:
        df = pd.DataFrame(inc)[["id", "title", "username", "severity", "risk_score", "status", "alert_count", "updated_at"]]
        df["updated_at"] = df["updated_at"].map(fmt_ts)
        st.dataframe(df, hide_index=True, use_container_width=True)
        pick = st.selectbox("Open incident", [i["id"] for i in inc], format_func=lambda i: f"#{i} - " + next(x["title"] for x in inc if x["id"] == i))
        st.button("Investigate", on_click=goto, args=("Incidents",), kwargs={"incident_id": pick})


# ------------------------------------------------------------------ alerts
def page_alerts():
    st.title("Alerts")
    f1, f2, f3 = st.columns(3)
    status = f1.selectbox("Status", ["all"] + STATUSES)
    sev = f2.selectbox("Severity", ["all", "critical", "high", "medium", "low"])
    user = f3.text_input("User contains").strip().lower()
    params = {k: v for k, v in {"status": status, "severity": sev}.items() if v != "all"}
    alerts = api("GET", "/alerts", params=params) or []
    if user:
        alerts = [a for a in alerts if user in a["username"].lower()]
    if not alerts:
        st.info("No alerts match. Run detection from the Ingestion page.")
        return
    df = pd.DataFrame(alerts)[["id", "severity", "risk_score", "title", "username", "rule_id", "status", "event_count", "last_seen"]]
    df["last_seen"] = df["last_seen"].map(fmt_ts)
    st.dataframe(df, hide_index=True, use_container_width=True)
    aid = st.selectbox("Inspect alert", [a["id"] for a in alerts],
                       format_func=lambda i: f"#{i} - " + next(a["title"] for a in alerts if a["id"] == i))
    a = api("GET", f"/alerts/{aid}")
    if not a:
        return
    st.markdown(f"### {a['title']}")
    st.markdown(sev_chip(a["severity"]) + chip(f"SCORE {a['risk_score']}/100", "status") + chip(a["status"].upper(), "status")
                + chip(a["rule_id"] + " " + a["rule_name"], "status"), unsafe_allow_html=True)
    l, r = st.columns([3, 2])
    with l:
        st.markdown("**Why it was detected**")
        st.write(a["explanation"])
        st.markdown("**Evidence**")
        st.json(a["evidence"])
        st.markdown("**Recommended investigation steps**")
        for step in a["recommended_steps"]:
            st.markdown(f"- {step}")
    with r:
        st.markdown(f"**Related user:** `{a['username']}`  \n**Created:** {fmt_ts(a['created_at'])} UTC")
        st.markdown("**How the score was calculated**")
        bd = pd.DataFrame(a["score_breakdown"])[["factor", "points", "reason"]]
        st.dataframe(bd, hide_index=True, use_container_width=True)
        st.caption("Heuristic triage score, not a probability of compromise.")
        new = st.selectbox("Investigation status", STATUSES, index=STATUSES.index(a["status"]), key=f"st{aid}")
        if st.button("Update status", key=f"upd{aid}") and new != a["status"]:
            if api("PATCH", f"/alerts/{aid}/status", json={"status": new}):
                st.success("Status updated")
                st.rerun()
        if a.get("incident_id"):
            st.button("Open incident", key=f"oi{aid}", on_click=goto, args=("Incidents",), kwargs={"incident_id": a["incident_id"]})
    st.markdown("**Related events**")
    ev = pd.DataFrame(a["events"])
    if not ev.empty:
        ev["timestamp"] = ev["timestamp"].map(fmt_ts)
        st.dataframe(ev[["timestamp", "event_name", "username", "source_ip", "country", "result", "resource"]],
                     hide_index=True, use_container_width=True)


# ------------------------------------------------------------------ incidents
def page_incidents():
    st.title("Incident Investigation")
    incs = api("GET", "/incidents") or []
    if not incs:
        st.info("No incidents yet. Ingest data and run detection first.")
        return
    ids = [i["id"] for i in incs]
    cur = st.session_state.get("incident_id", ids[0])
    sel = st.selectbox("Incident", ids, index=ids.index(cur) if cur in ids else 0,
                       format_func=lambda i: next(f"#{x['id']} [{x['severity'].upper()} {x['risk_score']}] {x['title']} - {x['status']}" for x in incs if x["id"] == i))
    st.session_state["incident_id"] = sel
    d = api("GET", f"/incidents/{sel}")
    if not d:
        return
    inc = d["incident"]
    st.markdown(f"### {inc['title']}")
    st.markdown(sev_chip(inc["severity"]) + chip(f"SCORE {inc['risk_score']}/100", "status") + chip(inc["status"].upper(), "status")
                + chip(f"USER {inc['username']}", "status"), unsafe_allow_html=True)
    c1, c2, c3 = st.columns([2, 1, 1])
    c1.selectbox("Incident status", STATUSES, index=STATUSES.index(inc["status"]), key=f"is{sel}")
    c1.button("Update incident status", key=f"ius{sel}", on_click=lambda: api("PATCH", f"/incidents/{sel}/status", json={"status": st.session_state[f'is{sel}']}))
    c2.metric("Alerts", inc["alert_count"])
    c3.metric("Related events", inc["event_count"])

    st.subheader("Timeline")
    tl = pd.DataFrame(d["timeline"])
    if not tl.empty:
        tl["time"] = pd.to_datetime(tl["timestamp"])
        tl["alerts"] = tl["alert_ids"].map(lambda x: ", ".join(f"#{i}" for i in x))
        fig = px.scatter(tl, x="time", y="event_name", color="result", hover_data=["source_ip", "resource", "alerts"],
                         color_discrete_map={"failure": "#ef4444", "success": "#22c55e", "unknown": "#94a3b8"})
        fig.update_traces(marker=dict(size=10, line=dict(width=1, color="#0b1020")))
        st.plotly_chart(style_fig(fig, 340), use_container_width=True)
        show = tl.copy()
        show["timestamp"] = show["timestamp"].map(fmt_ts)
        st.dataframe(show[["id", "timestamp", "event_name", "source_ip", "country", "result", "resource", "alerts"]],
                     hide_index=True, use_container_width=True, height=300)
        eid = st.selectbox("Open event", tl["id"].tolist(),
                           format_func=lambda i: f"{fmt_ts(tl.loc[tl['id'] == i, 'timestamp'].iloc[0])}  {tl.loc[tl['id'] == i, 'event_name'].iloc[0]}")
        e = api("GET", f"/events/{eid}")
        if e:
            with st.expander("Event evidence", expanded=True):
                st.markdown("Related alerts: " + (", ".join(f"#{a['id']} {a['title']} ({a['severity']})" for a in e["related_alerts"]) or "none"))
                st.json(e["raw_event"])

    st.subheader("Detections")
    for a in d["alerts"]:
        with st.expander(f"#{a['id']}  {a['title']}  -  {a['severity'].upper()} {a['risk_score']}  ({a['status']})"):
            st.write(a["explanation"])
            st.dataframe(pd.DataFrame(a["score_breakdown"])[["factor", "points", "reason"]], hide_index=True, use_container_width=True)
            st.json(a["evidence"])

    st.subheader("Analyst notes")
    for n in d["notes"]:
        st.markdown(f"<div class='sx-card' style='margin-bottom:8px'><span class='sx-note'>{fmt_ts(n['created_at'])} UTC - "
                    f"{html.escape(n['author'])}</span><br>{html.escape(n['text']).replace(chr(10), '<br>')}</div>",
                    unsafe_allow_html=True)
    with st.form(f"note{sel}", clear_on_submit=True):
        text = st.text_area("Add investigation note")
        author = st.text_input("Author", value="analyst")
        if st.form_submit_button("Add note") and text.strip():
            if api("POST", f"/incidents/{sel}/notes", json={"text": text, "author": author}):
                st.rerun()

    st.subheader("Investigation report")
    r1, r2 = st.columns(2)
    if r1.button("Generate PDF report"):
        st.session_state["rep_pdf"] = (sel, api("GET", f"/incidents/{sel}/report", params={"format": "pdf"}, raw=True))
    if r2.button("Generate JSON report"):
        st.session_state["rep_json"] = (sel, api("GET", f"/incidents/{sel}/report", params={"format": "json"}, raw=True))
    for key, label, mime, ext, col in (("rep_pdf", "Download PDF", "application/pdf", "pdf", r1), ("rep_json", "Download JSON", "application/json", "json", r2)):
        val = st.session_state.get(key)
        if val and val[0] == sel and val[1]:
            col.download_button(label, val[1], f"sentinelx-incident-{sel}.{ext}", mime)


# ------------------------------------------------------------------ ingestion
def page_ingestion():
    st.title("Data Ingestion")
    run_after = st.checkbox("Run detection after import", value=True)
    tabs = st.tabs(["Synthetic generator", "Upload logs", "AWS CloudTrail (optional)", "Import history"])

    def finish(res):
        if not res:
            return
        st.success(f"Imported {res['ingested']} events - {res['duplicates']} duplicates skipped, {res['malformed']} malformed.")
        if res["errors"]:
            with st.expander("Import issues"):
                st.json(res["errors"])
        if run_after:
            out = api("POST", "/analysis/run", json={})
            if out:
                st.info(f"Detection: {out['events_analysed']} events analysed, {out['new_alerts']} new alerts. " + " ".join(out["notes"]))

    with tabs[0]:
        st.caption("Generates fictional users, IPs (non-routable 198.18.0.0/15) and resources. Nothing real is involved.")
        scen = api("GET", "/synthetic/scenarios") or []
        c1, c2, c3 = st.columns(3)
        n = c1.number_input("Number of events", 20, 50000, 2000, step=100)
        u = c2.number_input("Number of fictional users", 2, 200, 15)
        days = c3.number_input("Time range (days)", 1, 90, 7)
        ratio = st.slider("Suspicious activity share", 0.0, 0.5, 0.08, 0.01,
                          help="0 = only normal activity; higher = more injected attack scenarios")
        chosen = st.multiselect("Scenarios to inject", scen, default=scen)
        seed = st.text_input("Seed (optional, integer - same seed gives the same data, so re-import is de-duplicated)")
        if st.button("Generate and import", type="primary"):
            body = {"num_events": n, "num_users": u, "days": days, "suspicious_ratio": ratio, "scenarios": chosen}
            if seed.strip().isdigit():
                body["seed"] = int(seed)
            with st.spinner("Generating..."):
                finish(api("POST", "/ingest/synthetic", json=body))
    with tabs[1]:
        st.caption("JSON array, JSON Lines, or AWS CloudTrail export ({\"Records\": [...]}). Files are parsed as data only, never executed.")
        fmt = st.selectbox("Format", ["auto", "generic", "cloudtrail"])
        up = st.file_uploader("Log file", type=["json", "jsonl", "ndjson", "txt"])
        if up and st.button("Import file", type="primary"):
            with st.spinner("Importing..."):
                finish(api("POST", "/ingest/upload", files={"file": (up.name, up.getvalue())}, data={"fmt": fmt}))
    with tabs[2]:
        st.markdown("Pull recent management events with `cloudtrail:LookupEvents` (read-only). Only use accounts you are authorised to investigate. See `docs/AWS.md`.")
        if not (health or {}).get("aws_enabled"):
            st.warning("Disabled. Set `SENTINELX_ENABLE_AWS=true` on the backend to enable.")
        else:
            reg = st.text_input("Region", "us-east-1")
            hrs = st.number_input("Hours back", 1, 168, 24)
            if st.button("Fetch from CloudTrail"):
                finish(api("POST", "/ingest/aws", json={"region": reg, "hours": hrs}))
    with tabs[3]:
        h = api("GET", "/imports") or []
        if h:
            df = pd.DataFrame(h).drop(columns=["errors"])
            df["created_at"] = df["created_at"].map(fmt_ts)
            st.dataframe(df, hide_index=True, use_container_width=True)
        else:
            st.info("No imports yet.")


# ------------------------------------------------------------------ rules
def page_rules():
    st.title("Detection Rules & Scoring")
    sc = api("GET", "/analysis/scoring")
    if sc:
        st.code(sc["explanation"], language=None)
    data = api("GET", "/analysis/rules")
    if not data:
        return
    st.caption("Simple rule-based heuristics: they cannot detect every attack and will produce false positives. Use them to prioritise investigation.")
    for r in data["rules"]:
        with st.expander(f"{r['rule_id']}  {r['name']}  (typical severity: {r['default_severity']})"):
            st.write(r["description"])
            st.markdown("**Detection conditions**")
            for c in r["conditions"]:
                st.markdown(f"- {c}")
            st.markdown("**Default thresholds**")
            st.json(r["default_thresholds"])
            st.markdown("**Recommended investigation steps**")
            for s_ in r["recommended_steps"]:
                st.markdown(f"- {s_}")
    st.subheader("Re-run detection with custom thresholds")
    st.caption("Overrides are merged with defaults. Existing alerts are kept; only new findings are added.")
    txt = st.text_area("Config overrides (JSON)", '{\n  "SX-001": {"threshold": 3, "window_minutes": 10}\n}', height=120)
    if st.button("Run detection"):
        try:
            cfg = json.loads(txt)
        except json.JSONDecodeError as e:
            st.error(f"Invalid JSON: {e}")
            return
        out = api("POST", "/analysis/run", json={"config": cfg})
        if out:
            st.success(f"{out['new_alerts']} new alerts ({out['already_known']} already known).")


{"Dashboard": page_dashboard, "Alerts": page_alerts, "Incidents": page_incidents,
 "Ingestion": page_ingestion, "Rules & Scoring": page_rules}[page]()
