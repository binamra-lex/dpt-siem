"""
dashboard/app.py — the DPT SOC analyst console.

    python app.py                 simulate a live environment (fake traffic + attacks
                                  keep streaming in) and show it on the dashboard
    python app.py --no-sim        no simulation, just watch ../sample-logs
    python app.py --logs <folder> watch your own folder of log files

The app re-runs the whole pipeline (parse -> detect -> correlate)
automatically whenever a log file changes, and the browser refreshes itself
every 1.5 seconds, so the dashboard follows the logs in real time.
"""

import argparse
import csv
import datetime as dt
import io
import json
import math
import os
import threading
import time
from collections import Counter, deque
from urllib.parse import urlencode

from flask import Flask, Response, jsonify, redirect, render_template, request, url_for

import db
import run_pipeline

app = Flask(__name__)

SEVERITIES = ["Critical", "High", "Medium", "Low"]
SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
STATUS_FAMILIES = ["New", "Acknowledged", "Escalated", "Closed"]
STATUS_STYLE = {  # stored status -> (css class, label shown in the table)
    "New": ("new", "new"),
    "Acknowledged": ("ack", "acknowledged"),
    "Escalated": ("esc", "escalated"),
    "Closed - True Positive": ("tp", "true positive"),
    "Closed - False Positive": ("fp", "false positive"),
}
DONUT_COLORS = ["#5B8CFF", "#F0A06C", "#FFD45F", "#FF7A7A", "#52E58F"]
LOG_FILES = [name for name, _ in run_pipeline.LOG_SOURCES]
HERE = os.path.dirname(os.path.abspath(__file__))

STATE = {
    "log_dir": os.path.abspath(run_pipeline.SAMPLE_LOGS),
    "mode": "watch",          # "watch" | "live"
    "last_ingest": None,
    "ingest_count": 0,
    "history": deque(maxlen=900),   # (monotonic time, metrics) after every ingest: powers the "vs last minute" pills
}
_ingest_lock = threading.Lock()


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------
def _parse(ts):
    try:
        return dt.datetime.fromisoformat(ts)
    except (TypeError, ValueError):
        return None


def _is_open(incident):
    return not incident["status"].startswith("Closed")


def _decorate_incident(row):
    r = dict(row)
    r["stage_count"] = len(json.loads(r["stages"]))
    r["status_class"], r["status_label"] = STATUS_STYLE.get(r["status"], ("new", r["status"].lower()))
    t = _parse(r["start_time"])
    r["d_date"] = t.strftime("%d.%m.%Y") if t else ""
    r["d_time"] = t.strftime("%H:%M:%S") if t else ""
    r["sort_t"] = t.timestamp() if t else 0
    return r


def _decorate_alert(row):
    r = dict(row)
    t = _parse(r["timestamp"])
    r["d_date"] = t.strftime("%d.%m.%Y") if t else ""
    r["d_time"] = t.strftime("%H:%M:%S") if t else ""
    r["sort_t"] = t.timestamp() if t else 0
    return r


def compute_metrics(alerts, incidents):
    m = {
        "alerts": len(alerts),
        "ips": len({a["src_ip"] for a in alerts if a.get("src_ip")}),
        "events": len(run_pipeline.LAST_EVENTS),
        "open": sum(1 for i in incidents if _is_open(i)),
    }
    for key, prefix in (("new", "New"), ("ack", "Acknowledged"), ("esc", "Escalated"), ("closed", "Closed")):
        m[key] = sum(1 for i in incidents if i["status"].startswith(prefix))
    for sev in SEVERITIES:
        m["a_" + sev] = sum(1 for a in alerts if a["severity"] == sev)
    return m


def metric_deltas():
    """Change of every metric over roughly the last minute (0 until there is history)."""
    hist = STATE["history"]
    if len(hist) < 2:
        return Counter()
    now_t, now_m = hist[-1]
    ref = None
    for t, m in reversed(hist):
        if now_t - t >= 60:
            ref = m
            break
    if ref is None:
        t0, m0 = hist[0]
        ref = m0 if now_t - t0 >= 8 else None
    if ref is None:
        return Counter()
    return Counter({k: now_m.get(k, 0) - ref.get(k, 0) for k in now_m})


# --------------------------------------------------------------------------
# Live ingestion: re-run the pipeline whenever a log file changes
# --------------------------------------------------------------------------
def _signature(log_dir):
    sig = []
    for name in LOG_FILES:
        try:
            st = os.stat(os.path.join(log_dir, name))
            sig.append((st.st_mtime_ns, st.st_size))
        except OSError:
            sig.append(None)
    return tuple(sig)


def ingest():
    with _ingest_lock:
        try:
            events, alerts, incidents = run_pipeline.run(STATE["log_dir"], verbose=False)
            STATE["last_ingest"] = dt.datetime.now()
            STATE["ingest_count"] += 1
            STATE["history"].append((time.monotonic(),
                                     compute_metrics([dict(a) for a in db.get_alerts()],
                                                     [dict(i) for i in db.get_incidents()])))
            counts = (alerts, incidents)
            if STATE.get("counts") != counts:   # only print when something meaningful changed
                print(f"[{STATE['last_ingest']:%H:%M:%S}] {events} events | {alerts} alerts | {incidents} incident(s)", flush=True)
                STATE["counts"] = counts
        except Exception as exc:
            print(f"[!] Ingest failed, will retry on next change: {exc}")


def watch_logs(stop, last_sig, interval=1.5):
    while not stop.wait(interval):
        sig = _signature(STATE["log_dir"])
        if sig != last_sig:
            last_sig = sig
            ingest()


# --------------------------------------------------------------------------
# Template context: status pill, bell badge, and filter-link helpers
# --------------------------------------------------------------------------
def _args():
    return {k: request.args.getlist(k) for k in request.args}


@app.context_processor
def inject_globals():
    live = STATE["mode"] == "live"
    try:
        crit_open = sum(1 for i in db.get_incidents() if i["severity"] == "Critical" and _is_open(i))
    except Exception:
        crit_open = 0

    def toggle_url(key, value):
        a = _args()
        vals = a.get(key, [])
        a[key] = [v for v in vals if v != value] if value in vals else vals + [value]
        if not a[key]:
            del a[key]
        a.pop("page", None)
        return request.path + ("?" + urlencode(a, doseq=True) if a else "")

    def page_url(n):
        a = _args()
        a["page"] = [str(n)]
        return request.path + "?" + urlencode(a, doseq=True)

    def clear_url():
        a = _args()
        for k in ("sev", "status", "page"):
            a.pop(k, None)
        return request.path + ("?" + urlencode(a, doseq=True) if a else "")

    return {
        "pill_label": "Live" if live else "Watching",
        "source_label": os.path.basename(STATE["log_dir"].rstrip("\\/")) or STATE["log_dir"],
        "crit_open": crit_open,
        "toggle_url": toggle_url, "page_url": page_url, "clear_url": clear_url,
    }


# --------------------------------------------------------------------------
# Dashboard data
# --------------------------------------------------------------------------
SUSPICIOUS = {"failed_login", "connection_denied", "scanner_useragent",
              "attack_pattern_in_request", "suspicious_long_label"}
SOURCE_TAG = {"ssh_auth": "SSH", "web_access": "WEB", "firewall": "FW", "dns": "DNS"}


def _event_hint(e):
    d = e.detail or {}
    if e.source == "ssh_auth":
        return f"user={e.user}"
    if e.source == "web_access":
        return f"{d.get('method', 'GET')} {d.get('path', '')}"[:46]
    if e.source == "firewall":
        return f"port {e.dest_port}"
    if e.source == "dns":
        return (d.get("query") or "")[:42]
    return ""


def build_stream(events, limit=12):
    items = []
    for e in events:
        t = _parse(e.timestamp)
        if t:
            items.append((t, e))
    items.sort(key=lambda p: p[0], reverse=True)
    out = []
    for t, e in items[:limit]:
        hint = _event_hint(e)
        out.append({"time": t.strftime("%H:%M:%S"), "tag": SOURCE_TAG.get(e.source, e.source),
                    "ip": e.src_ip, "action": e.action, "hint": hint, "bad": e.action in SUSPICIOUS,
                    "key": f"{t.isoformat()}|{e.src_ip}|{e.action}|{hint}"})
    return out


def build_chart(alerts, n=12):
    """Alert counts per time slice. While alerts are arriving it is a rolling
    'last 15 minutes'; for old logs it replays the span they cover."""
    now = dt.datetime.now()
    times = [t for t in (_parse(a["timestamp"]) for a in alerts) if t]
    live = bool(times) and (now - max(times)) < dt.timedelta(minutes=20)
    if live:
        first = min(times)
        start = max(now - dt.timedelta(minutes=15), min(first, now - dt.timedelta(seconds=90)))
        end = now
        subtitle = "Last 15 minutes" if first <= now - dt.timedelta(minutes=15) else "Since the first alert"
    elif times:
        start, end, subtitle = min(times), max(times), f"{min(times):%d %b %H:%M} to {max(times):%H:%M}"
    else:
        start, end, subtitle = now - dt.timedelta(minutes=15), now, "Last 15 minutes"
    span = (end - start).total_seconds() or 1
    counts = [0] * n
    for t in times:
        if start <= t <= end:
            counts[min(int((t - start).total_seconds() / span * n), n - 1)] += 1
    top = max(counts)
    axis = max(4, math.ceil(top / 4) * 4)
    peak_i = counts.index(top) if top else -1
    bars = []
    for i, c in enumerate(counts):
        bs = start + dt.timedelta(seconds=span / n * i)
        bars.append({"count": c, "h": round(c / axis * 100, 1), "label": f"{bs:%H:%M}", "peak": i == peak_i})
    return {"bars": bars, "ticks": [axis * (4 - i) // 4 for i in range(5)], "subtitle": subtitle}


def build_donut(alerts):
    """Share of alerts per detection rule (top 5) as ring segments."""
    top = Counter(a["rule_name"] for a in alerts).most_common(5)
    total = sum(c for _, c in top)
    segs, cum = [], 0.0
    for i, (name, count) in enumerate(top):
        pct = count / total * 100
        mid = (cum + pct / 2) / 100 * 2 * math.pi - math.pi / 2
        segs.append({"name": name, "count": count, "pct": round(pct), "color": DONUT_COLORS[i],
                     "len": round(max(pct - 0.8, 0.2), 2), "offset": round(-cum, 2),
                     "mx": round(100 + 68 * math.cos(mid), 1), "my": round(100 + 68 * math.sin(mid), 1)})
        cum += pct
    return {"segs": segs, "total": total}


# --------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------
@app.route("/")
def queue():
    alerts = [dict(a) for a in db.get_alerts()]
    incidents = [_decorate_incident(r) for r in db.get_incidents()]
    now = dt.datetime.now()
    last_by_ip = {}
    for a in alerts:
        t = _parse(a["timestamp"])
        if t and a.get("src_ip"):
            last_by_ip[a["src_ip"]] = max(last_by_ip.get(a["src_ip"], t), t)
    return render_template(
        "queue.html",
        m=compute_metrics(alerts, incidents), d=metric_deltas(),
        chart=build_chart(alerts), donut=build_donut(alerts), stream=build_stream(run_pipeline.LAST_EVENTS),
        incident_total=len(incidents), awaiting=sum(1 for i in incidents if i["status"] == "New"),
        active_sources=sum(1 for t in last_by_ip.values() if (now - t).total_seconds() < 120),
        source_total=len(last_by_ip), today=now.strftime("%a %d %b"),
    )


def _paginate(items, per_page):
    raw = request.args.get("page", "1")
    page = int(raw) if raw.isdigit() and int(raw) > 0 else 1
    pages = max((len(items) + per_page - 1) // per_page, 1)
    page = min(page, pages)
    return items[(page - 1) * per_page: page * per_page], page, pages


def _filter_incidents():
    sev, st = request.args.getlist("sev"), request.args.getlist("status")
    q = request.args.get("q", "").strip().lower()
    rows = [_decorate_incident(r) for r in db.get_incidents()]
    everything = rows
    out = []
    for r in rows:
        if sev and r["severity"] not in sev:
            continue
        if st and not any(r["status"].startswith(s) for s in st):
            continue
        hay = " ".join(str(r.get(k, "")) for k in ("incident_id", "title", "src_ip", "severity", "status", "summary")).lower()
        if q and q not in hay:
            continue
        out.append(r)
    sort = request.args.get("sort", "default")
    if sort == "newest":
        out.sort(key=lambda r: -r["sort_t"])
    elif sort == "severity":
        out.sort(key=lambda r: (SEVERITY_ORDER.get(r["severity"], 9), -r["sort_t"]))
    elif sort == "stages":
        out.sort(key=lambda r: (-r["stage_count"], -r["sort_t"]))
    else:
        out.sort(key=lambda r: (SEVERITY_ORDER.get(r["severity"], 9), r["status"] != "New", -r["sort_t"]))
    return out, everything


def _filter_alerts():
    sev = request.args.getlist("sev")
    q = request.args.get("q", "").strip().lower()
    rows = [_decorate_alert(a) for a in db.get_alerts()]
    out = []
    for r in rows:
        if sev and r["severity"] not in sev:
            continue
        hay = " ".join(str(r.get(k, "")) for k in ("rule_name", "src_ip", "mitre", "description", "severity")).lower()
        if q and q not in hay:
            continue
        out.append(r)
    out.sort(key=lambda r: -r["sort_t"])
    return out, rows


@app.route("/incidents")
def incidents():
    rows, everything = _filter_incidents()
    page_rows, page, pages = _paginate(rows, 10)
    counts = {k: sum(1 for i in everything if i["status"].startswith(p))
              for k, p in (("new", "New"), ("ack", "Acknowledged"), ("esc", "Escalated"), ("closed", "Closed"))}
    sel_sev, sel_status = request.args.getlist("sev"), request.args.getlist("status")
    return render_template(
        "incidents.html", rows=page_rows, total=len(rows), page=page, pages=pages, counts=counts, d=metric_deltas(),
        q=request.args.get("q", ""), sort=request.args.get("sort", "default"),
        sel_sev=sel_sev, sel_status=sel_status, n_filters=len(sel_sev) + len(sel_status),
        sev_options=SEVERITIES, status_options=STATUS_FAMILIES,
        export_url=url_for("incidents_csv") + ("?" + request.query_string.decode() if request.query_string else ""),
    )


@app.route("/incidents.csv")
def incidents_csv():
    rows, _ = _filter_incidents()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["incident_id", "title", "src_ip", "severity", "stages", "status", "start_time", "end_time"])
    for r in rows:
        w.writerow([r["incident_id"], r["title"], r["src_ip"], r["severity"], r["stage_count"], r["status"],
                    r["start_time"], r["end_time"]])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=incidents.csv"})


@app.route("/alerts")
def all_alerts():
    rows, everything = _filter_alerts()
    page_rows, page, pages = _paginate(rows, 12)
    counts = {s: sum(1 for a in everything if a["severity"] == s) for s in SEVERITIES}
    sel_sev = request.args.getlist("sev")
    return render_template(
        "alerts.html", rows=page_rows, total=len(rows), page=page, pages=pages, counts=counts, d=metric_deltas(),
        q=request.args.get("q", ""), sel_sev=sel_sev, n_filters=len(sel_sev), sev_options=SEVERITIES,
        export_url=url_for("alerts_csv") + ("?" + request.query_string.decode() if request.query_string else ""),
    )


@app.route("/alerts.csv")
def alerts_csv():
    rows, _ = _filter_alerts()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["timestamp", "rule", "severity", "src_ip", "mitre", "description"])
    for r in rows:
        w.writerow([r["timestamp"], r["rule_name"], r["severity"], r["src_ip"], r["mitre"], r["description"]])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=alerts.csv"})


@app.route("/incident/<incident_id>")
def incident_detail(incident_id):
    inc = db.get_incident(incident_id)
    if not inc:
        return "Incident not found", 404
    timeline = json.loads(inc["timeline"])
    stages = json.loads(inc["stages"])
    status_class, status_label = STATUS_STYLE.get(inc["status"], ("new", inc["status"].lower()))
    return render_template("incident_detail.html", inc=inc, timeline=timeline, stages=stages,
                           status_class=status_class, status_label=status_label)


@app.route("/incident/<incident_id>/triage", methods=["POST"])
def triage(incident_id):
    db.update_triage(incident_id, request.form["status"], request.form["notes"])
    return redirect(url_for("incident_detail", incident_id=incident_id))


@app.route("/api/status")
def api_status():
    last = STATE["last_ingest"]
    return jsonify(mode=STATE["mode"], log_dir=STATE["log_dir"],
                   last_ingest=last.isoformat() if last else None,
                   ingest_count=STATE["ingest_count"])


# --------------------------------------------------------------------------
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="DPT SOC dashboard")
    parser.add_argument("--no-sim", action="store_true", help="don't simulate traffic; just watch ../sample-logs")
    parser.add_argument("--logs", help="watch your own folder (auth.log, access.log, firewall.csv, dns.csv)")
    parser.add_argument("--speed", type=float, default=1.0, help="simulation speed multiplier")
    parser.add_argument("--live", action="store_true", help=argparse.SUPPRESS)  # old flag; simulation is now the default
    parser.add_argument("--port", type=int, default=5001)
    args = parser.parse_args()

    stop = threading.Event()
    simulate = not args.no_sim and not args.logs
    if simulate:
        import live_feed
        STATE["mode"] = "live"
        STATE["log_dir"] = os.path.abspath(os.path.join(HERE, "..", "live-logs"))
        db.DB_PATH = os.path.join(HERE, "dpt-live.db")   # keep demo data out of the real DB
        if os.path.exists(db.DB_PATH):
            os.remove(db.DB_PATH)
        live_feed.Feed(STATE["log_dir"]).reset()          # files exist before the first ingest
        threading.Thread(target=live_feed.run_forever, daemon=True,
                         kwargs={"log_dir": STATE["log_dir"], "stop": stop, "speed": args.speed, "reset": False}).start()
    elif args.logs:
        STATE["log_dir"] = os.path.abspath(args.logs)

    import logging
    logging.getLogger("werkzeug").setLevel(logging.ERROR)   # keep the console for pipeline messages, not page requests
    print(f"[*] Watching {STATE['log_dir']} ({STATE['mode']} mode)")
    first_sig = _signature(STATE["log_dir"])
    ingest()
    threading.Thread(target=watch_logs, args=(stop, first_sig), daemon=True).start()

    app.run(host="127.0.0.1", port=args.port, debug=True, use_reloader=False)
