import re
from datetime import datetime

import pandas as pd
import streamlit as st

WINDOW_MIN = 2
THRESHOLD = 5

SIMPLE = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+LOGIN\s+(?P<status>SUCCESS|FAILED)"
    r"\s+user=(?P<user>\S+)\s+ip=(?P<ip>[\d.]+)")
AUTH = re.compile(
    r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) \S+ sshd\[\d+\]: "
    r"(?P<status>Failed|Accepted) \w+ for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")


def parse_lines(text, fmt, year):
    rx = SIMPLE if fmt == "simple" else AUTH
    rows, bad = [], 0
    for line in text.splitlines():
        if not line.strip():
            continue
        m = rx.search(line)
        if not m:
            bad += 1
            continue
        raw = m["ts"]
        if fmt == "simple":
            ts = datetime.strptime(raw, "%Y-%m-%d %H:%M:%S")
        else:
            clean = re.sub(r"\s+", " ", raw)
            ts = datetime.strptime(str(year) + " " + clean, "%Y %b %d %H:%M:%S")
        ok = m["status"] in ("SUCCESS", "Accepted")
        rows.append({"time": ts, "user": m["user"], "ip": m["ip"], "success": ok})
    return pd.DataFrame(rows), bad


def find_alerts(df, window_min, threshold):
    alerts = []
    fails = df[~df.success].sort_values("time")
    for ip, g in fails.groupby("ip"):
        times = list(g.time)
        start = 0
        first = last = None
        for end in range(len(times)):
            while (times[end] - times[start]).total_seconds() > window_min * 60:
                start += 1
            if end - start + 1 >= threshold:
                first = times[start] if first is None else first
                last = times[end]
        if first is not None:
            hit = df[(df.ip == ip) & df.success & (df.time >= first)]
            alerts.append({
                "ip": ip, "failures": len(g), "first_alert": first, "last_alert": last,
                "users_tried": g.user.nunique(),
                "success_after": "YES - possible compromise" if not hit.empty else "no"})
    if alerts:
        return pd.DataFrame(alerts).sort_values("failures", ascending=False)
    return pd.DataFrame()


st.set_page_config(page_title="Failed Login Detector", page_icon="🛡️", layout="wide")
st.title("🛡️ Failed Login Detector")
st.caption("Upload an authentication log to spot brute-force patterns. Use only on logs you own or are authorised to analyse.")

with st.sidebar:
    fmt = st.radio("Log format", ["simple", "auth"])
    window = st.slider("Window (minutes)", 1, 10, WINDOW_MIN)
    thresh = st.slider("Failures to alert", 3, 20, THRESHOLD)
    year = st.number_input("Year (auth.log has none)", 2000, 2100, datetime.now().year)

up = st.file_uploader("Upload a log file", type=["log", "txt"])
if not up:
    st.info("Upload a log file to begin.")
    st.stop()

df, bad = parse_lines(up.getvalue().decode("utf-8", errors="replace"), fmt, int(year))
if df.empty:
    st.error("No valid lines found. Check the selected log format.")
    st.stop()
if bad:
    st.warning(f"Skipped {bad} unreadable line(s).")

alerts = find_alerts(df, window, thresh)
c1, c2, c3, c4 = st.columns(4)
c1.metric("Total logins", len(df))
c2.metric("Failures", int((~df.success).sum()))
c3.metric("Failure rate", f"{(~df.success).mean():.0%}")
c4.metric("Alerts (IPs)", len(alerts))

st.subheader("Failed logins over time")
f = df[~df.success].set_index("time").resample("1min").size().rename("failed logins")
st.line_chart(f)

st.subheader("Flagged IPs")
if alerts.empty:
    st.success("No IPs crossed the threshold.")
else:
    st.dataframe(alerts, width="stretch", hide_index=True)
    st.download_button("Download alerts.csv", alerts.to_csv(index=False), "alerts.csv", "text/csv")