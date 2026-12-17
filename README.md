# DPT SIEM — a mini-SIEM with real correlation

A small but genuinely functional SOC detection platform: it ingests logs
from four unrelated sources (SSH auth, web server access, firewall
connections, DNS queries), normalizes them into one event format, runs
Sigma-style detection rules against them, and — the hard part — correlates
disconnected alerts from the same attacker into a single incident with a
full kill-chain timeline, viewable and triageable in a real analyst
dashboard.

## Why this exists

Any detection script can flag "5 failed SSH logins" as suspicious. The
actual hard problem in a SOC is **alert fatigue**: an analyst facing 17
separate medium/high alerts has to manually notice they're all the same
attacker working through a port scan, a web scanner sweep, a brute force,
a successful login, and DNS exfiltration — all within 13 minutes. DPT's
correlation engine does that noticing automatically and raises ONE Critical
incident instead, with every underlying alert laid out as a timeline.

## Architecture

```
sample-logs/*.{log,csv}  -->  parsers/*.py  -->  normalized Events
                                                        |
                                                        v
                                          detection/engine.py + rules/detection_rules.json
                                                        |
                                                        v (17 individual alerts)
                                          correlation/engine.py
                                                        |
                                                        v (1 correlated incident)
                                          dashboard/ (Flask + SQLite) — analyst console
```

## Running it

```bash
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install flask

cd dashboard
python3 run_pipeline.py        # parses logs, runs detection + correlation, seeds the DB
python3 app.py                 # starts the dashboard
```

Then visit `http://127.0.0.1:5001`.

## Live mode

One command runs everything: it keeps generating fake logs (normal traffic
constantly, a new multi-stage attacker every 15-30 seconds), re-runs
parse -> detect -> correlate whenever a log changes, and the dashboard
refreshes itself every 1.5 seconds with animated counters, a scrolling log
stream and a live alert feed.

```bash
cd dashboard
python app.py                    # simulate a live environment (default)
python app.py --speed 3          # same, 3x faster
python app.py --no-sim           # no simulation: just watch ../sample-logs
python app.py --logs C:\path\to\logs   # watch your own folder
```

The console prints each attack as it starts and a status line whenever the
alert/incident counts change. Simulated data goes to `live-logs/` and a
separate `dpt-live.db` (reset on every start), so your sample data is never
touched. A watched folder needs any of `auth.log`, `access.log`,
`firewall.csv`, `dns.csv` (same formats as `sample-logs/`).
`dashboard/live_feed.py` is the traffic simulator and can also run alone.

## Pages

| Page | What it shows |
|---|---|
| Dashboard (`/`) | Totals with "vs last minute" changes, alert activity chart, alerts-by-rule donut, incident and source summaries, live event stream |
| Incidents (`/incidents`) | Filter by severity or status, search, sort, paginate, export CSV. Open one to read the timeline and triage it |
| Alerts (`/alerts`) | Every detection-rule hit with the same filters, search and CSV export |

## What's actually in the sample data

`sample-logs/generate_samples.py` generates realistic logs containing one
genuine multi-stage attack (from `203.0.113.50`) mixed in with ordinary
background traffic from unrelated IPs, so the detection/correlation engines
have something real to prove themselves against instead of synthetic
"obviously an attack" data:

1. A port scan across 20 common ports (`firewall.csv`)
2. A web scanner sweep with `sqlmap`'s user-agent, ending in an actual SQL
   injection payload (`access.log`)
3. An SSH brute force against common usernames, ending in a **successful**
   login as `root` (`auth.log`)
4. Repeated long-label DNS queries to a suspicious domain, consistent with
   DNS tunneling (`dns.csv`)

Run `python3 generate_samples.py` inside `sample-logs/` to regenerate it
(a fixed random seed means it's reproducible).

## What was actually tested, not just written

Every layer was run and checked against real output before being called
done, and two real bugs were caught and fixed in the process:

- All four parsers were run against the generated logs and their output
  manually verified (correct event counts, correct flagged events).
- The detection engine was run against all 138 parsed events and its 17
  alerts individually checked against what the sample data actually
  contains.
- The correlation engine was confirmed to produce exactly one incident
  covering all 5 kill-chain stages, spanning the correct 13-minute window.
- The dashboard was actually started, every route hit with curl, and a
  triage update (status + notes) was confirmed to persist across a
  request — not just assumed from the code.
- Two real bugs were found by actually rendering the pages as images
  instead of trusting that "no errors" meant "looks right": the DNS
  per-event alert (R003) wasn't mapped to a kill-chain stage, causing
  confusing "Unmapped" entries in the incident timeline; and the incident
  queue showed "116 stages" instead of "5 stages" because the template was
  counting characters in a raw JSON string instead of a parsed list. Both
  are fixed in the current code.

A second QA pass went beyond the one happy-path attack scenario and
specifically tried to break things:

- **Idempotency:** running the pipeline twice in a row doesn't duplicate
  incidents or alerts.
- **Malformed input:** garbage/unparseable log lines are safely skipped by
  every parser rather than crashing the pipeline.
- **Clean traffic:** a log set with no attack in it correctly produces 0
  alerts and 0 incidents — no false positives on benign data.
- **Correlation threshold:** an IP with only 1-2 stages correctly does
  NOT become an incident; two separate attackers active at the same time
  correctly produce two separate incidents, not one merged/confused one.
- **Triage durability:** an analyst's triage status and notes survive a
  pipeline reseed (new logs coming in doesn't wipe existing case work).
- **Self-XSS check:** analyst notes containing `<script>` tags are
  correctly HTML-escaped by Flask/Jinja when rendered back — a SOC tool
  with an XSS hole in its own case notes field would be a bad look.
- **A real design gap, found and fixed:** every correlated incident was
  hardcoded to `"Critical"` severity regardless of what actually happened,
  which meant the dashboard's severity-based sorting was dead code — it
  could never actually differentiate anything. Fixed so severity now
  reflects the incident's real composition: Critical only when a
  compromise is confirmed, High for exfiltration or 4+ stages without
  confirmed compromise, Medium otherwise — verified to produce different
  outputs for different attack profiles, not just assumed to work.

## Extending it

- Add more parsers (e.g. Windows Security/Sysmon events, cloud audit logs)
  — they only need to produce `parsers.schema.Event` objects; nothing else
  in the pipeline needs to change.
- Add more rules to `rules/detection_rules.json` — no code changes needed
  for a `simple` or `threshold` rule.
- Add more stages to `correlation/engine.py`'s `RULE_TO_STAGE` mapping as
  new rules are added, so they participate in correlation too.
