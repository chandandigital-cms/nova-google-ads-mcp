# Security model

## Actors
| Actor | Credential | Can | Cannot |
|---|---|---|---|
| Administrator | email + argon2id password (+ optional TOTP) | everything in the dashboard; approve/reject/execute plans, tokens, users, security settings | - |
| Analyst / viewer user | password (+ optional TOTP) | read (and draft) only on accounts granted in Users | approve, settings, tokens, other accounts |
| AI client (MCP) | bearer token (SHA-256 stored, shown once), scopes `read` / `draft` / `apply`, optional account list (a limited token cannot read GA4, Tag Manager or Merchant Center) | read; draft and validate plans; execute **approved** plans with `apply` | approve, see non-allowed accounts, any dashboard route, tokens, settings |
| Server operator | shell + `.env` | everything | - (root of trust) |

## Change safety (propose -> validate -> approve -> execute)
1. Plans hold exact Google Ads mutate operations, the real previous value of every updated field, reason, spending effect and recovery.
2. Each plan is hashed (SHA-256, canonical JSON) and the hash is HMAC-signed with `PLAN_SIGNING_KEY`. Any edit (including a direct database edit) makes the plan refuse to validate, approve or run.
3. `change_plan_validate` re-reads the account and runs Google `validate_only`. Recommendations have no validate-only mode; they are re-checked as still open.
4. Approval: administrator, dashboard session (with MFA if the user turned it on), CSRF token, typed APPROVE, and the exact plan hash shown on screen. Approvals expire (24 h default). Approval can be switched off in Security (owner decision); then validated plans, including removals, run without it.
5. Execution re-checks: signature, approval for that hash, plan expiry, emergency stop (twice), budget caps, account identity and every touched field (concurrent-modification detection), a fresh `validate_only`; then a compare-and-set claims the plan so it is dispatched once.
6. Mutations are never retried (`retry=None`). Timeouts or 5xx after dispatch become `outcome_unknown`; *Reconcile* reads Google instead of re-sending.
7. Results are verified by reading the resources back; Google's response, snapshots before/after and an execution report are stored.
New campaigns and new ads/keywords are created PAUSED by default. Campaigns and budgets are never removed (pause instead).

## Application security
SQL via SQLAlchemy parameters only; GAQL from callers is validated (resource allowlist, no comments/semicolons/PARAMETERS, personal-data fields denied, bounded LIMIT) and values are escaped. Jinja auto-escaping, strict CSP (`default-src 'none'`, no scripts), `X-Frame-Options: DENY`, `nosniff`, HSTS in production. CSRF token + Origin check on every POST; SameSite=Lax HttpOnly session cookies (Lax so the Google OAuth return can see the session; POSTs need CSRF + Origin); idle (2 h) and absolute (12 h) expiry; login rate limits (per IP and global, plus Nginx `limit_req`). Server-side permission checks on every route and tool (BOLA: account access is resolved per request). Bearer tokens are refused by the dashboard. Uploads: base64 images checked by file signature, size (5 MB) and dimensions. CSV/XLSX exports neutralise formula injection. Errors return stable codes; internals are logged, not returned. Audit rows pass through secret redaction.

## SSRF (landing page / tracking audit)
http/https on default ports only, no credentials, no IP literals or internal names, every hop DNS-resolved and refused if any address is non-global (private, loopback, link-local incl. 169.254.169.254, CGNAT, ULA, IPv4-mapped), connection made to the vetted IP with Host/SNI set (defeats DNS rebinding), redirects re-vetted, body capped at 1.5 MB, 10 s timeout.

## Secrets
Refresh/access tokens and TOTP secrets: AES-256-GCM, per-row AAD, key IDs, rotation with `TOKEN_ENCRYPTION_KEY_PREVIOUS` + `nova-ads rotate-keys`. Google client secret, keys and DB password only in `.env` (chmod 600). Nothing secret is sent to the browser or stored in localStorage.

## Not done
No third-party penetration test. No WAF. No hardware-backed key storage. OAuth authorization server for MCP not implemented (bearer tokens only).
