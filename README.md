# incident-response-dashboard — run incidents with phases, playbooks and SLA timers

![tests](https://github.com/Ronyslino/incident-response-dashboard/actions/workflows/tests.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.11%2B-blue) ![license](https://img.shields.io/badge/license-MIT-green)

An **Incident Response dashboard** for a small security team. Each incident follows the **NIST SP 800-61** life cycle
(Detection & Analysis → Containment → Eradication → Recovery → Post-incident review), gets the **playbook** for its
category, and is measured against **severity-based SLAs**. The team sees **MTTA**, **MTTC** and SLA breaches at a glance,
keeps a timeline of every action and exports a **Markdown incident report**.

![Incidents](docs/screenshots/incidents.png)

## Features

- **Incidents** with severity, category, owner, summary; stored in SQLite.
- **NIST phases** with one-click progression; acknowledgement and containment are timestamped automatically.
- **Playbooks** (`ir/playbooks.yaml`) for ransomware, phishing, account compromise and data leak, attached on creation, with a checklist.
- **SLA timers** per severity (acknowledge / contain): critical 15 min / 4 h, high 1 h / 8 h, medium 4 h / 24 h, low 24 h / 72 h.
- **Metrics**: open incidents, MTTA, MTTC, SLA breaches.
- **Timeline** of notes, actions and evidence, and an **exportable report** (Markdown).

## Architecture

```mermaid
flowchart LR
  A[Alert / report] --> N[New incident]
  N --> P[Playbook attached]
  N --> S[SLA timers]
  P --> W[NIST phases<br/>Detect → Contain → Eradicate → Recover → Review]
  W --> T[(SQLite: incidents, timeline, tasks)]
  T --> M[MTTA · MTTC · breaches]
  T --> R[Incident report .md]
```

## Quick start

```bash
git clone https://github.com/Ronyslino/incident-response-dashboard.git
cd incident-response-dashboard
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python app.py              # http://127.0.0.1:5000 — four sample incidents are created on first start
pytest -q
```

Delete `ir.db` to start with an empty database.

## Try it

1. The list shows four sample incidents, their phase and SLA status.
2. Open **IR-0001 (ransomware)**: acknowledged in 6 min, contained in 60 min, playbook 4/7 done.
3. Tick the remaining playbook steps, add a note to the timeline and press **Next phase**.
4. Open **IR-0003**: it is not acknowledged yet, so its timer counts down. Press **Acknowledge**.
5. Create a new incident with **+ New incident** (pick *phishing* and see its playbook appear).
6. **Export report** downloads the incident report in Markdown.

## Expected results (sample data)

| Metric | Value |
|---|---|
| Incidents | 4 (3 open, 1 critical) |
| MTTA | 40 min — (6 + 20 + 95) / 3 |
| MTTC | 3.5 h — ransomware 1 h, phishing 6 h |
| SLA breaches | 1 — the data leak (high) was acknowledged after 95 min, SLA 60 min |

## Screenshots

| Ransomware incident | Closed phishing incident |
|---|---|
| ![Ransomware](docs/screenshots/incident-ransomware.png) | ![Phishing](docs/screenshots/incident-phishing.png) |
| **New incident** | |
| ![New](docs/screenshots/new-incident.png) | |

## Project structure

```
ir/core.py          storage, phases, SLA logic, metrics, report export, sample data
ir/playbooks.yaml   response checklists per incident category
app.py              Flask web app
tests/              pytest suite
```

## Limitations

- Single-user demo (no login or roles); add authentication before sharing it on a network.
- No integrations yet: a natural next step is opening incidents from SIEM/EDR alerts through a webhook.

## Author

**Ronys Lino Madeira** — AI & cybersecurity engineer, founder of [TOVSEC](https://tovsec.com). MIT licence.
