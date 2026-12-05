# Cyber Intelligence Hub
![Tests](https://github.com/safiur-404/cyber-intelligence-hub/actions/workflows/tests.yml/badge.svg)

A self-hosted threat intelligence platform that collects cybersecurity news and
vulnerability data from public sources, classifies what matters, sends instant
Telegram alerts, and shows everything on a responsive web dashboard.

Built for daily security monitoring, research and CTF preparation, with a focus
on Bangladesh (BGD e-GOV CIRT) alongside global sources.

![Dashboard](docs/dashboard.png)

**[Live demo (sample data)](https://safiur-404.github.io/Cyber-Intelligence-Hub/)**

## Features

- **Multi-source collection:** security blogs and research teams (RSS), CISA KEV,
  NVD (Critical/High CVEs), GitHub Security Advisories, and BGD e-GOV CIRT
  advisories and alerts (HTML scraping).
- **Threat classification:** keyword rules tag items as `CRITICAL` or `HIGH`
  (for example zero-day, active exploitation, ransomware, RCE).
- **Instant Telegram alerts** for new KEV entries, Critical CVEs, priority news,
  CIRT advisories and GitHub advisories.
- **Daily digest** at 9 PM (Asia/Dhaka) and a **weekly list** of trending GitHub
  security projects, plus release alerts for selected tools.
- **Weekly Threat Summary** every Sunday 9 AM: last 7 days compared with the
  week before (KEV, Critical CVEs, GitHub advisories, priority news, CIRT).
- **Duplicate-safe:** every alert is recorded, so nothing is sent twice. A
  baseline step prevents an alert flood when a new source is added.
- **Dashboard:** live feed, 30-day trend chart, per-source tabs and system
  health. Responsive layout for desktop and phone.
- **Dashboard login:** hashed password, session cookie and lockout after
  repeated failed attempts.
- **Operations:** rotating log files, daily database backup (last 7 kept) and
  30-day retention cleanup.

## Architecture

```mermaid
flowchart LR
    A[RSS / CISA KEV / NVD / GitHub / CIRT] --> B[Collectors]
    B --> C[(SQLite hub.db)]
    C --> D[Threat filter]
    D -->|Critical / High| E[Telegram alerts]
    C --> F[Daily digest]
    F --> E
    C --> G[FastAPI]
    G --> H[Web dashboard]
    S[APScheduler] -.-> B
    S -.-> F
```

`backend/scheduler.py` runs every 30 minutes: it first collects from all sources,
then sends alerts. Jobs for the digest, backup, cleanup and GitHub projects run
on their own schedules.

## Project structure

```
backend/
  scheduler.py        job scheduling (entry point for automation)
  main.py             FastAPI app and JSON API
  auth.py             dashboard login
  collector.py        RSS news collection
  cve_monitor.py      CISA KEV
  nvd_monitor.py      NVD Critical/High CVEs
  github_monitor.py   GitHub Security Advisories
  github_projects.py  trending projects and tool releases
  cirt_monitor.py     BGD e-GOV CIRT scraper
  threat_filter.py    severity classification rules
  telegram_bot.py     alert formatting and delivery
  backup.py, cleanup.py, log_setup.py
reports/
  daily_digest.py, weekly_summary.py
dashboard/index.html  single-page dashboard (no build step)
tests/                unit tests (pytest)
.github/workflows/    CI
```

## Setup

Requires Python 3.11+.

```bash
git clone https://github.com/safiur-404/cyber-intelligence-hub.git
cd cyber-intelligence-hub
python -m venv venv
venv\Scripts\activate          # Windows PowerShell
# source venv/bin/activate     # Linux / macOS
pip install -r requirements.txt
```

Create a bot with [@BotFather](https://t.me/BotFather), then copy
`.env.example` to `.env` and fill in your own values:

```
TELEGRAM_BOT_TOKEN=...
TELEGRAM_CHAT_ID=...
NVD_API_KEY=            # optional
```

## Usage

```bash
python backend/telegram_bot.py test    # sends a test message
python backend/scheduler.py            # collection and alerts
uvicorn backend.main:app --reload      # dashboard at http://127.0.0.1:8000
```

The first run stores a baseline so existing items do not trigger alerts; only
items published afterwards are sent. Interactive API docs are at `/docs`.

## Security notes

- `.env` is git-ignored. Never commit tokens or API keys.
- The dashboard requires a login (hashed password, session cookie, lockout
  after repeated failures). Keep it on `127.0.0.1` unless you put HTTPS in
  front of it.
- Keyword classification is a heuristic and can produce false positives and
  misses. Alerts are marked "Verification required"; always check the source.

## Limitations

- CIRT data is scraped from HTML, so a site redesign can break the scraper.
- NVD scores new CVEs with a delay, so a CVE may be alerted later than it was
  published.
- Runs only while the scheduler process is running.

## Roadmap

- [x] Weekly threat summary
- [x] Dashboard authentication
- [x] Unit tests for the filter and parsers
- [ ] Email digest
- [ ] Deployment on a VPS (systemd service, HTTPS)

## Disclaimer

For learning and research. Data comes from public third-party sources and may be
incomplete or delayed. Do not rely on this tool as your only security control.

## License

MIT. See [LICENSE](LICENSE).