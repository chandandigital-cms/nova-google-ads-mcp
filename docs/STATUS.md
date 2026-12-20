# Status (2026-12-19, version 1.0.0rc1)

**Nothing here has been run against a live Google Ads account, a live MySQL/Redis server, or a real AI client app.**
What *has* run: 79 automated tests on Python 3.13 / Windows against SQLite and an in-memory fake of Google, plus:
- every payload the campaign/asset/update builders produce was parsed into the **official `google-ads` 35.2 library's v26 protobuf messages** (unknown field or wrong enum = failure). This proves schema *shape*, not that Google accepts the business rules; that needs `validate_only` on a real account (`tests/test_live.py`);
- a real **Streamable HTTP round trip**: uvicorn served `/mcp`, the official `mcp` 2.4 SDK client authenticated with a bearer token, listed 91 tools and called one; a request without a token got 401;
- the Alembic migration applied to SQLite and compiled to MySQL DDL offline (31 `CREATE TABLE`), not executed on MySQL;
- `pip-audit`: no known vulnerabilities in the installed dependency set.

## By phase

| Phase | State | Notes |
|---|---|---|
| 1 ZIP analysis, architecture | done | `MIGRATION_REPORT.md` |
| 2 Python backend, DB, migrations | done | 30 tables, FKs, indexes, retention purge |
| 3 Google OAuth + Ads API | done (untested live) | PKCE web flow, incremental scopes per product, sealed tokens, revoke; official client library, v26 |
| 4 MCP server + account tools | done | STDIO + Streamable HTTP, 91 tools, 29 namespaces, per-tool/namespace switches |
| 5 Campaigns, ad groups, ads, keywords, assets | done with limits | see "Not implemented" |
| 6 Keyword Planner, reports, analytics | done | ideas / historical / forecast, 40+ reports, comparisons, CSV/JSON/XLSX |
| 7 Conversions, GA4, GTM, Merchant | partial | conversion actions read/create/update; GA4 reads; GTM and Merchant **read-only** |
| 8 Optimisation, audit, recommendations | done | 18-rule audit with published weights; 13 optimisation rule families |
| 9 Monitoring, alerts, automation | done | Celery beat, 10 rule kinds, email, ack, auto-resolve; auto-pause only drafts plans |
| 10 Dashboard | done | all 30 requested areas reachable (account-scoped sections under Accounts) |
| 11 Security / performance testing | partial | security tests automated; **no load test, no third-party pen test** |
| 12 Production deployment | prepared, not performed | Docker Compose, Nginx, systemd, guides |

## Not implemented (honest list)

- **OAuth 2.1 authorization server for MCP** (needed by claude.ai / ChatGPT *web* custom connectors). Bearer tokens work for Claude Code, Claude Desktop, Cursor and other header-capable clients. The TypeScript edition had this; porting it is the top follow-up.
- Experiment creation/promotion (list only); recommendation subscriptions.
- GTM workspace edits, versions and publishing; Merchant writes.
- Offline / enhanced conversion uploads (Google directs new integrations to the Data Manager API).
- Lead form assets; creating Video (non-Demand Gen), Hotel, Smart or Local Services campaigns.
- Editing non-RSA ad formats in place; product-group (listing group) editing for Shopping/PMax.
- Auction insights (not generally available through the API).
- Server-generated PDF (use the print view → Save as PDF).
- Legacy JSON importer from the TypeScript/local editions.
- Asynchronous plan execution via Celery (execution runs in the request; very large plans may need longer proxy timeouts).

## Known limits

- Audit/optimisation thresholds (e.g. 15 conversions for Smart Bidding signal, 20% lost IS) are heuristics, labelled as such.
- Landing-page checks read HTML only: no JavaScript rendering, no tag-firing proof, no Core Web Vitals.
- Several GAQL report definitions (especially segment combinations) have only been checked locally; Google may reject a field combination for some account types. The error comes back with field paths.
