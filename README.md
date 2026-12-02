# Cyber Intelligence Hub

A personal threat intelligence hub that collects cyber security news and
vulnerability data, sends Telegram alerts and shows everything on a web dashboard.


Tabs: live threat feed, news, CISA KEV, NVD CVEs, Bangladesh CIRT,
GitHub Security Advisories and trending GitHub projects.

## Features
- RSS news collection from security blogs and research teams
- CISA Known Exploited Vulnerabilities (KEV) monitoring
- Critical/High CVE monitoring through the NVD API
- Bangladesh CIRT advisory and alert monitoring
- GitHub Security Advisories (Critical/High) monitoring
- Keyword-based threat classification
- Instant Telegram alerts and a daily digest (9 PM, Asia/Dhaka)
- FastAPI backend with a dark-theme dashboard
- Weekly trending GitHub security projects and tool release alerts
- Dashboard tabs for GitHub advisories and trending projects

## Tech Stack
Python, FastAPI, SQLite, APScheduler, BeautifulSoup, Telegram Bot API

## Setup (Windows PowerShell)
```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

Create a `.env` file in the project root:
```
TELEGRAM_BOT_TOKEN=your_bot_token
TELEGRAM_CHAT_ID=your_chat_id
NVD_API_KEY=optional
```

## Run
```powershell
python backend/scheduler.py          # collection and alerts
uvicorn backend.main:app --reload    # dashboard: http://127.0.0.1:8000
```

## Security Notes
- Never commit `.env`.
- The dashboard has no authentication. Keep it on 127.0.0.1.

## Disclaimer
For learning and research. Verify alerts against the original source.