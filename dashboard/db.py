"""
dashboard/db.py — SQLite persistence for DPT.

Incidents and alerts are regenerated fresh from the log files every time
(they're a product of the logs, not something to hand-edit), but an
analyst's triage work — status changes and notes — has to survive a
restart, so that part lives in the DB and is preserved across reseeds.
"""

import sqlite3
import json
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "dpt.db")


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_schema():
    conn = get_db()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS incidents (
        incident_id TEXT PRIMARY KEY,
        title TEXT,
        severity TEXT,
        src_ip TEXT,
        start_time TEXT,
        end_time TEXT,
        stages TEXT,
        timeline TEXT,
        summary TEXT,
        status TEXT DEFAULT 'New',
        analyst_notes TEXT DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        rule_id TEXT,
        rule_name TEXT,
        severity TEXT,
        mitre TEXT,
        description TEXT,
        timestamp TEXT,
        src_ip TEXT,
        supporting_events TEXT
    );
    """)
    conn.commit()
    conn.close()


def reseed(incidents: list, alerts: list):
    """Reload incidents/alerts from a fresh pipeline run, preserving any
    existing triage status/notes for incidents that still exist."""
    conn = get_db()

    existing_triage = {
        row["incident_id"]: (row["status"], row["analyst_notes"])
        for row in conn.execute("SELECT incident_id, status, analyst_notes FROM incidents")
    }

    conn.execute("DELETE FROM incidents")
    conn.execute("DELETE FROM alerts")

    for inc in incidents:
        status, notes = existing_triage.get(inc["incident_id"], ("New", ""))
        conn.execute(
            """INSERT INTO incidents
               (incident_id, title, severity, src_ip, start_time, end_time, stages, timeline, summary, status, analyst_notes)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (inc["incident_id"], inc["title"], inc["severity"], inc["src_ip"],
             inc["start_time"], inc["end_time"], json.dumps(inc["stages"]),
             json.dumps(inc["timeline"]), inc["summary"], status, notes),
        )

    for a in alerts:
        conn.execute(
            """INSERT INTO alerts (rule_id, rule_name, severity, mitre, description, timestamp, src_ip, supporting_events)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (a["rule_id"], a["rule_name"], a["severity"], a["mitre"], a["description"],
             a["timestamp"], a["src_ip"], json.dumps(a["supporting_events"])),
        )

    conn.commit()
    conn.close()


def get_incidents():
    conn = get_db()
    rows = conn.execute("SELECT * FROM incidents ORDER BY start_time DESC").fetchall()
    conn.close()
    return rows


def get_incident(incident_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
    conn.close()
    return row


def get_alerts():
    conn = get_db()
    rows = conn.execute("SELECT * FROM alerts ORDER BY timestamp DESC").fetchall()
    conn.close()
    return rows


def update_triage(incident_id, status, notes):
    conn = get_db()
    conn.execute("UPDATE incidents SET status=?, analyst_notes=? WHERE incident_id=?",
                 (status, notes, incident_id))
    conn.commit()
    conn.close()
