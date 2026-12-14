"""
dashboard/app.py — the DPT SOC analyst console.

Run `python3 run_pipeline.py` first to seed the database, then
`python3 app.py` to serve the dashboard at http://127.0.0.1:5001.
"""

import json
from flask import Flask, render_template, request, redirect, url_for
import db

app = Flask(__name__)

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


@app.route("/")
def queue():
    incidents = db.get_incidents()
    incidents = sorted(incidents, key=lambda r: (SEVERITY_ORDER.get(r["severity"], 9), r["status"] != "New"))
    # stages is stored as a JSON string in SQLite — parse it here so the
    # template gets a real list and can count actual stages, not characters.
    incidents = [dict(row, stage_count=len(json.loads(row["stages"]))) for row in incidents]
    alerts = db.get_alerts()
    return render_template("queue.html", incidents=incidents, alert_count=len(alerts))


@app.route("/incident/<incident_id>")
def incident_detail(incident_id):
    inc = db.get_incident(incident_id)
    if not inc:
        return "Incident not found", 404
    timeline = json.loads(inc["timeline"])
    stages = json.loads(inc["stages"])
    return render_template("incident_detail.html", inc=inc, timeline=timeline, stages=stages)


@app.route("/incident/<incident_id>/triage", methods=["POST"])
def triage(incident_id):
    status = request.form["status"]
    notes = request.form["notes"]
    db.update_triage(incident_id, status, notes)
    return redirect(url_for("incident_detail", incident_id=incident_id))


@app.route("/alerts")
def all_alerts():
    alerts = db.get_alerts()
    return render_template("alerts.html", alerts=alerts)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001, debug=True)
