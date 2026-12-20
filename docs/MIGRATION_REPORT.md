# Migration report: Nova Ads Console (TypeScript / Cloudflare) → Nova Ads Platform (Python, self-hosted)

Date: 2026-12-19. Source: `nova-ads-console-main.zip` (108 files, ~6,700 lines of TypeScript/JS/SQL), read in full before any Python was written.
Reference: `googleads/google-ads-mcp` v0.0.7 (FastMCP, `google-ads>=35.1.0`, API **v26**), used as a reference only. No code was copied.

## 1. What the ZIP contains

| Area | Files | Role |
|---|---|---|
| Router / runtime | `src/index.ts`, `src/env.ts`, `wrangler.jsonc` | One Cloudflare Worker: router, quota gate, daily cron |
| Admin auth | `src/auth/admin.ts` | One admin credential (256-bit random, SHA-256 hash), sessions, CSRF, rate limits, recovery through `ADMIN_SETUP_SECRET` |
| MCP OAuth server | `src/auth/oauth-server.ts`, `src/auth/tokens.ts` | OAuth 2.1 for AI clients: DCR, PKCE S256, single-use codes, rotating refresh tokens with replay detection; pasted API tokens; scopes `read`, `draft`, `apply` |
| Google OAuth | `src/google/oauth.ts` | Web OAuth with PKCE, sealed refresh/access tokens, revoke on disconnect |
| Google Ads client | `src/google/ads.ts` | REST v25, error mapping into stable codes, `outcome_unknown` for lost mutate responses, no developer token |
| GAQL | `src/google/gaql.ts` | Resource allowlist, personal-data denial, LIMIT bounding, money as integer micros |
| Accounts | `src/ads/accounts.ts` | Discovery (direct accounts plus manager children), per-account allow switch, per-token account restriction |
| Reports | `src/ads/reports.ts` | Performance, search terms (saved as evidence), keywords, ads, segments, impression share, conversion diagnostics, compare periods, pacing, Keyword Planner, geo suggest, field metadata |
| Plans | `src/ads/plans.ts`, `planner.ts`, `asset-campaigns.ts`, `duplicate.ts`, `recommendations.ts` | Hash-bound change plans, shape validation, Search builder, Display/Shopping/PMax/Demand Gen/App builders, Search duplication, recommendation apply/dismiss |
| Execution | `src/ads/execute.ts` | validateOnly, freshness check (account identity plus `before` values), compare-and-set `ready→running`, verify, reconcile, recovery plans |
| Audit / monitor / web | `audit.ts`, `monitor.ts`, `landing.ts`, `tracking/website.ts` | 10-rule evidence audit without a score, daily alerts, landing-page fetch, tracking-tag scan |
| DB | `src/lib/schema.ts`, `migrations/*.sql` | D1 (SQLite), 21 tables, additive-only migrations |
| Dashboard | `public/*.js` | Vanilla-JS SPA, strict CSP |
| Tests | `test/*.ts` | 281 Worker tests against a fake Google, 13 DOM tests. Nothing has been live-verified (per `docs/live-checks.md`) |

**35 MCP tools**: connection_status, open_google_ads_connection, list_accounts, select_account, get_capabilities, get_hosting_usage, get_performance, get_search_terms, get_keyword_performance, get_ad_performance, get_segment_performance, get_impression_share, get_conversion_diagnostics, compare_periods, calculate_budget_pacing, query_account, list_recommendations, tracking_audit_website, inspect_landing_page, get_alerts, research_keywords, search_geo_targets, audit_account, export_report, search, get_resource_metadata, list_accessible_customers, create_campaign_plan, create_optimisation_plan, create_budget_change_plan, create_status_change_plan, create_recommendation_plan, create_duplicate_campaign_plan, preview_change_plan, validate_change_plan, execute_authorised_plan, get_operation_status, reconcile_operation, get_change_history, create_recovery_plan.

## 2. Assessment

### Works well (by design and tests; never live-tested) and is preserved
- Hash-bound plans; every update carries the real `before` value; the payload must exactly match the field mask; no hidden changes.
- Paused by default; removal disabled; budget cap enforced at draft time; global stop.
- Two validateOnly calls (at validation and immediately before dispatch); `ready→running` compare-and-set means a plan runs at most once.
- Mutations are never retried; timeouts and 5xx become `outcome_unknown`; reconcile finds created resources by the `[Nova <tag>]` name tag.
- A negative keyword needs saved search-term evidence from the same account, less than 7 days old.
- Money handled as integer micros from decimal strings; RSA text rules count wide characters as 2.
- Honest capability matrix; the audit refuses to invent a health score.

### Limits caused by the Cloudflare free plan (removed by self-hosting)
- Row cap of 250 per query with no pagination; discovery limited to 30 roots; no long-running audits.
- No always-on monitoring, no custom thresholds, no scheduled reports, no file uploads, no PDF generation.

### Bugs and security weaknesses found
| # | Finding | Severity | Fix in Python |
|---|---|---|---|
| W1 | **SSRF via DNS**: `landing.ts` blocks private hosts by *hostname text* only. A public name that resolves to 127.0.0.1 or 10.x (e.g. wildcard DNS) passes, and DNS rebinding between check and fetch is possible. | High | Resolve every hop, reject any non-global IP, connect to the vetted IP (pinned), re-check every redirect |
| W2 | **No human approval** (removed by choice): an AI token with `apply` can run plans nobody reviewed. Your spec §21 requires administrator approval. | High (vs spec) | Approval step restored: `ready → approved` needs an admin session, CSRF, the exact plan hash and MFA if enabled. AI tokens cannot approve (no tool and no route accept bearer tokens) |
| W3 | Several tools use "the first active Google connection" (`listAccessible`, `getResourceMetadata`, `addAccount`), which is wrong with multiple Google sign-ins | Medium | Connection resolved from the account row; explicit `connection_id` otherwise |
| W4 | Nested managers: every descendant uses the top manager as `login-customer-id`; the hierarchy is not stored at all | Low | `manager_hierarchy` table records every (root manager, descendant, level) pair and the account-hierarchy tool reads it; the top manager stays the login-customer-id (Google accepts any manager above the account). Intermediate manager IDs are not resolved |
| W5 | Admin auth is a single bearer-like credential with no MFA and no named users or roles | Medium | Users, roles and permissions; argon2id passwords; TOTP MFA |
| W6 | Truncation silently caps reports at 250 rows | Medium | `search_stream` pagination with a configurable cap and an explicit `truncated` flag |
| W7 | GTM, GA4, Merchant Center, experiments, conversion actions, asset upload and keyword forecast are absent | Gap | See section 4 |

## 3. Feature mapping (TypeScript → Python)

| TypeScript | Python module | Status in this delivery |
|---|---|---|
| `lib/crypto.ts` AES-GCM + AAD + previous key | `nova_ads/security/crypto.py` (AESGCM, key IDs, rotation re-seal) | Ported |
| `lib/schema.ts` D1 tables | `nova_ads/db/models.py` + Alembic `0001` (MySQL, FKs, indexes) | Ported and expanded (users, roles, approvals, snapshots, monitoring rules, scheduled jobs, api_usage) |
| `google/gaql.ts` | `nova_ads/google/gaql.py` | Ported plus a configurable cap |
| `google/ads.ts` REST | `nova_ads/google/ads_client.py` on the official `google-ads` library | Rewritten; error codes preserved |
| `google/oauth.ts` | `nova_ads/google/oauth.py` (PKCE, incremental scopes per product) | Ported plus GA4/GTM/Merchant scopes |
| `ads/accounts.ts` | `nova_ads/services/accounts.py` | Ported, W3/W4 fixed |
| `ads/reports.ts` | `nova_ads/services/reports.py` | Ported plus extra reports, period comparisons and exports |
| `ads/plans.ts`, `planner.ts` | `nova_ads/plans/model.py`, `plans/builders.py`, `plans/planner.py` | Ported |
| `ads/asset-campaigns.ts` | `nova_ads/plans/builders.py` | Ported (Display, Shopping, PMax two-step, Demand Gen, App) |
| `ads/execute.ts` | `nova_ads/plans/engine.py` | Ported plus the approval step (W2) |
| `ads/recommendations.ts` | `nova_ads/plans/recommendations.py` | Ported |
| `ads/audit.ts` | `nova_ads/services/audit.py` | Ported, more rules, and a transparent score (each rule's weight is published; unchecked rules are excluded, never counted as passing) |
| `ads/monitor.ts` | `nova_ads/services/monitoring.py` + Celery beat | Ported plus custom rules and thresholds |
| `ads/landing.ts`, `tracking/website.ts` | `nova_ads/services/landing.py`, `services/tracking.py` | Ported, W1 fixed |
| `auth/admin.ts` | `nova_ads/web/auth.py` | Rewritten (W5) |
| `auth/tokens.ts` | `nova_ads/security/tokens.py` | Ported (hashed bearer tokens, scopes, account restriction) |
| `auth/oauth-server.ts` | Not in this delivery | Pending; see section 4 |
| `mcp/server.ts` | `nova_ads/mcp/server.py` (official `mcp` SDK FastMCP, stdio + streamable HTTP) | Ported with new namespaces; old tool names kept as aliases |
| `public/*` SPA | `nova_ads/web/templates/*` (server-rendered Jinja, strict CSP) | Rewritten |
| `legacy-import.ts` | Not ported | The JSON importer can be added if you still have a local export |

## 4. Decisions and honest scope

- **API version**: central `GOOGLE_ADS_API_VERSION` setting, default `v26` (current per the official repo); startup refuses an unknown version.
- **Developer token**: optional. Google sunset developer tokens on 9 Sep 2026; the header is ignored and access levels now belong to the Google Cloud project. Sent only when configured.
- **Offline / enhanced conversion uploads**: Google directs new integrations to the **Data Manager API**, so no Google Ads upload path is built here.
- **MCP OAuth for claude.ai and ChatGPT web connectors**: the TypeScript OAuth 2.1 authorization server is *not yet ported*. This delivery authenticates MCP HTTP with hashed bearer tokens, which works for Claude Code, Claude Desktop (through `mcp-remote` or a header config), Cursor and other header-capable clients. claude.ai and ChatGPT custom connectors need the OAuth flow, which is the next item.
- Every tool reports `live_verified: false` until the checks in `docs/LIVE_CHECKS.md` are run against a test account.

The full list of what is implemented, partial and pending is in `docs/STATUS.md`.
