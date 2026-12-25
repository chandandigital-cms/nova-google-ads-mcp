# Nova Google Ads MCP Server

**Self-hosted Google Ads MCP server for Claude, ChatGPT, Cursor and other AI agents.** Manage, report on, audit and optimise Google Ads accounts through the Model Context Protocol (MCP), with a safe propose → validate → approve → execute workflow, so AI can never change live campaigns without an administrator's approval.

> Developed & maintained by **[Chandan Digital](https://chandandigital.com/)**.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB)
![Google Ads API v26](https://img.shields.io/badge/Google%20Ads%20API-v26-4285F4)
![MCP](https://img.shields.io/badge/MCP-Streamable%20HTTP%20%7C%20STDIO-6E56CF)

---

## Why Nova Google Ads MCP?

- **Built-in Google Ads & YouTube Ads expert skills**: playbooks for audits, optimisation (with a rollback plan for every change) and campaign and ad creation, plus checklists for bidding, budgets, conversion tracking, ad copy and creative specs. AI clients load them with the `skill_get` tool or the ready prompts `google_ads_audit`, `google_ads_optimize`, `google_ads_create_campaign` and `youtube_ads_audit`.
- **100 Google Ads and GA4 MCP tools** in 32 namespaces: accounts, campaigns, ad groups, ads (RSA), keywords, negative keyword lists, labels, search terms, budgets, bidding, assets, audiences, conversions, Performance Max, Shopping, Keyword Planner, GA4, Google Tag Manager and Merchant Center. Full list: [docs/TOOLS.md](docs/TOOLS.md).
- **Safe AI changes**: every change is a plan. Google checks it with `validate_only`, an administrator approves the exact plan hash (with MFA), and it runs once, gets verified and is reported. There is an emergency stop, budget caps, stale-plan and concurrent-change detection, reconcile and recovery plans.
- **Works with Claude connectors**: a built-in OAuth 2.1 authorization server for claude.ai custom connectors, plus bearer tokens for Claude Code, Claude Desktop, Cursor and other MCP clients.
- **Account-level control**: new Google Ads accounts start with AI access **off**. Each AI connection gets read, write (draft) and apply permissions separately, and can be limited to specific ad accounts.
- **Reporting and audits**: 40+ reports (CSV, JSON, XLSX; YoY, MoM, WoW), an 18-rule account audit with a transparent score, an optimisation engine, search-term analysis, budget pacing, landing-page and tracking inspection, and monitoring with email alerts.
- **Compatible with the official Google Ads MCP**: includes `search`, `get_resource_metadata` and `list_accessible_customers`.
- **Self-hosted and private**: your Google tokens stay on your server, encrypted with AES-256-GCM. The admin dashboard is server-rendered, with no third-party JavaScript and a strict Content-Security-Policy.

## Permissions at a glance

| Permission | What the AI can do | Goes live? |
|---|---|---|
| **Read** | See accounts, campaigns, reports and audits | Never changes anything |
| **Write (draft)** | Create change plans (campaigns, keywords, ads, budgets) | No: an administrator must approve it |
| **Apply** | Run approved plans, including pausing or removing items | Yes, but only plans that were approved |

## Use cases

- Ask Claude or ChatGPT *"Why did my CPA rise last week?"* and get an answer from live Google Ads data.
- Run a full Google Ads audit and get prioritised recommendations.
- Find wasted spend in search terms and draft negative keywords.
- Build keyword lists with the Keyword Planner and turn them into a paused campaign plan.
- Watch budget pacing and get alerts for anomalies across many client accounts. This suits agencies.

## Tech stack

Python 3.12+, FastAPI, official `mcp` Python SDK 2.x (STDIO and Streamable HTTP), official `google-ads` client (API v26), SQLAlchemy 2 and Alembic on MySQL 8, Celery and Redis (or cron on shared hosting), Gunicorn/Uvicorn, Nginx, Docker Compose.

## Quick start

```bash
git clone https://github.com/chandandigital-cms/nova-google-ads-mcp.git
cd nova-google-ads-mcp
python -m venv venv && venv/bin/pip install -e ".[dev]"
venv/bin/pytest
nova-ads gen-secrets; cp .env.example .env   # fill in
nova-ads migrate && nova-ads web             # http://127.0.0.1:8000/setup
nova-ads mcp-http                            # http://127.0.0.1:8001/mcp
```

Production deployment (Docker, Ubuntu with systemd and Nginx, or CloudLinux shared hosting): [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Connect an AI client

- **claude.ai custom connector**: add `https://YOUR-DOMAIN/mcp` as the connector URL. You approve the connection on the dashboard consent page.
- **Claude Code**: `claude mcp add --transport http nova-ads https://YOUR-DOMAIN/mcp --header "Authorization: Bearer <token>"`
- **Cursor, Claude Desktop and others**: see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Documentation

- [Tool catalogue](docs/TOOLS.md)
- [Security model](docs/SECURITY.md)
- [Deployment guide](docs/DEPLOYMENT.md)
- [Project status](docs/STATUS.md) and [live checks](docs/LIVE_CHECKS.md)
- [Migration report](docs/MIGRATION_REPORT.md)

## Status

Release candidate (`1.0.0rc1`). Test changes on a Google Ads test account before you trust them with production accounts. See [docs/STATUS.md](docs/STATUS.md).

## License

[MIT](LICENSE) © Chandan Digital. Third-party notices: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

**Nova Google Ads MCP** is developed & maintained by [Chandan Digital](https://chandandigital.com/), a digital marketing and Google Ads agency. Need help with Google Ads management or an AI-powered PPC setup? [Contact Chandan Digital](https://chandandigital.com/).

*Keywords: Google Ads MCP server, MCP server for Google Ads, Google Ads AI agent, Claude Google Ads connector, ChatGPT Google Ads, Google Ads API automation, PPC automation, Model Context Protocol, self-hosted Google Ads tool.*
