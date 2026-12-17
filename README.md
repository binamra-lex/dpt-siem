


<img width="1273" height="664" alt="image" src="https://github.com/user-attachments/assets/35e0cde1-9e7a-4819-afe4-f21c25655f65" />


<img width="1265" height="676" alt="image" src="https://github.com/user-attachments/assets/c1e921d7-6245-467e-89d5-44081d03dcdd" />

<img width="1245" height="666" alt="image" src="https://github.com/user-attachments/assets/5dc58be9-3d1e-4808-b741-8258e9809819" />




# DPT SIEM

A mini SIEM that turns raw logs into attack incidents. It reads SSH, web, firewall and DNS logs, runs detection rules on them, and links alerts from the same attacker IP into one incident with a kill-chain timeline. A live web dashboard shows it all as it happens.

https://github.com/user-attachments/assets/2471e614-d96f-478f-9ea8-e6813c1aab74

## How it works

```
logs  ->  parsers  ->  detection rules  ->  correlation  ->  dashboard
```

- **Parsers** (`parsers/`): convert each log format into one common event.
- **Detection** (`detection/`, `rules/detection_rules.json`): rules like port scan, brute force, web attack tools, DNS tunneling.
- **Correlation** (`correlation/`): 3 or more attack stages from one IP become one incident, rated Critical, High or Medium.
- **Dashboard** (`dashboard/`): Flask and SQLite, updates itself every 1.5 seconds.

## Run it

You need Python 3 and Flask.

```bash
pip install flask
cd dashboard
python app.py
```

Open http://127.0.0.1:5001

By default it simulates a live environment: normal traffic flows in constantly and a new attacker starts every 15 to 30 seconds. Watch alerts turn into incidents on the dashboard.

## Options

```bash
python app.py --speed 3              # simulation 3x faster
python app.py --no-sim               # no simulation, just read sample-logs/
python app.py --logs C:\my\logs      # watch your own log folder
```

A log folder can contain `auth.log`, `access.log`, `firewall.csv` and `dns.csv` (same formats as `sample-logs/`). The dashboard picks up changes as the files grow.

## Pages

- **Dashboard** (`/`): totals, alert chart, alerts by rule, live event stream.
- **Incidents** (`/incidents`): filter, search, sort, export CSV. Open one to read its timeline and set a status and notes.
- **Alerts** (`/alerts`): every rule hit, with filters and CSV export.

## Extend it

- New log source: write a parser that returns `parsers.schema.Event` objects.
- New detection: add a rule to `rules/detection_rules.json`. No code changes are needed for simple or threshold rules.
- New attack stage: add it to `RULE_TO_STAGE` in `correlation/engine.py`.
- 
