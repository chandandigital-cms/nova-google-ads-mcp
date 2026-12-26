# Installation and operations guide

## 1. Requirements
Linux VPS (Ubuntu 24.04 / Debian 12 tested by design, 2 vCPU / 4 GB RAM is plenty), a domain name pointing at it, and either **Docker + Compose** or **Python 3.12+, MySQL 8, Redis 7, Nginx**. No Node.js and no cloud platform are required.

## 2. Google Cloud project (once)
1. console.cloud.google.com → new project → **APIs & Services → Library**: enable *Google Ads API*. Optionally enable *Google Analytics Admin API*, *Google Analytics Data API*, *Tag Manager API*, *Merchant API*.
2. **OAuth consent screen**: External (or Internal for Workspace), add your domain, scopes `.../auth/adwords` (+ `analytics.readonly`, `tagmanager.readonly`, `content` if used). While in *Testing*, add your Google user as a test user; refresh tokens of apps in Testing expire after 7 days, so publish the app (Google may require verification for sensitive scopes).
3. **Credentials → Create OAuth client ID → Web application**. Authorised redirect URI: `https://YOUR-DOMAIN/oauth/google/callback`. Put the client ID and secret in `.env`.
4. **Google Ads API access**: since the 2026-09-09 developer-token sunset, access levels (Test / Basic / Standard) belong to the **Cloud project**. A new project has Test access (test accounts only). Apply for Basic access for production accounts (new applications need brand verification of the Cloud project). `GOOGLE_ADS_DEVELOPER_TOKEN` can stay empty.

## 3a. Install with Docker Compose
```
git clone <your private repo> /opt/nova-ads && cd /opt/nova-ads
cp .env.example .env && chmod 600 .env
docker compose run --rm web nova-ads gen-secrets     # paste the output into .env, set MYSQL_* passwords and PUBLIC_ORIGIN
# edit deploy/nginx.conf: replace ads.example.com; obtain a certificate (certbot certonly --standalone -d YOUR-DOMAIN) first
docker compose up -d db redis
docker compose run --rm web nova-ads migrate
docker compose up -d
```

## 3b. Install without Docker (systemd)
```
sudo apt install python3.12-venv mysql-server redis-server nginx certbot python3-certbot-nginx
sudo useradd --system --create-home nova && sudo mkdir -p /opt/nova-ads && sudo chown nova /opt/nova-ads
sudo -u nova git clone <repo> /opt/nova-ads && cd /opt/nova-ads
sudo -u nova python3.12 -m venv venv && sudo -u nova venv/bin/pip install .
sudo mysql -e "CREATE DATABASE nova_ads CHARACTER SET utf8mb4; CREATE USER 'nova'@'localhost' IDENTIFIED BY '<strong password>'; GRANT ALL ON nova_ads.* TO 'nova'@'localhost';"
sudo -u nova cp .env.example .env && sudo chmod 600 .env    # fill in; DATABASE_URL uses 127.0.0.1
sudo -u nova venv/bin/nova-ads gen-secrets                  # paste into .env
sudo -u nova bash -c 'set -a; . ./.env; venv/bin/nova-ads migrate'
# systemd units: deploy/systemd.txt ; Nginx: deploy/nginx.conf (use 127.0.0.1:8000 / :8001), then: sudo certbot --nginx -d YOUR-DOMAIN
sudo ufw allow OpenSSH && sudo ufw allow 'Nginx Full' && sudo ufw enable   # MySQL and Redis stay on localhost
```
Redis: keep `bind 127.0.0.1` and `protected-mode yes` (Ubuntu default).

## 3c. Shared hosting (CloudLinux / DirectAdmin "Setup Python App")
No root, no Docker, no long-running daemons. The dashboard and `/mcp` run in **one** WSGI app (`passenger_wsgi.py` -> `nova_ads.asgi`, ASGI bridged with a2wsgi; the event loop and MCP lifespan are created per worker process because LiteSpeed forks after import). Celery/Redis are replaced by cron.
```
cloudlinux-selector create --json --interpreter python --version 3.13.18 --app-root domains/DOMAIN/nova-ads --domain DOMAIN --app-uri / --startup-file passenger_wsgi.py --entry-point application
# the selector overwrites passenger_wsgi.py with a template: restore the project's version afterwards
~/virtualenv/domains/DOMAIN/nova-ads/3.13/bin/pip install .
cd ~/domains/DOMAIN/nova-ads && .../bin/nova-ads migrate         # .env in this folder, chmod 600
touch tmp/restart.txt                                            # restart the app after code changes
# cron: 15 * * * * run-monitors | 5 * * * * scheduled-jobs | 30 3 * * * purge
# as: cd <app folder> && PYTHONPATH=. .../bin/nova-ads <command>   (without PYTHONPATH=. cron runs the older copy that `pip install .` made)
# run-monitors only runs rules that are due: hourly rules every time, daily rules once per calendar day
```

**Worker limit on shared hosting.** Each Python worker opens about 19 gRPC threads for the Google Ads API. CloudLinux limits threads per account (about 100), so with LiteSpeed's default of 6 workers parallel tool calls crash with `pthread_create failed` and requests reach Google without credentials (401). Cap the workers:
```
cloudlinux-selector set --json --interpreter python --app-root domains/DOMAIN/nova-ads --env-vars '{"LSAPI_CHILDREN":"4"}'
```
MySQL: create the database and user in DirectAdmin > MySQL Management, put `DATABASE_URL=mysql+pymysql://USER:PASS@localhost/DB?charset=utf8mb4` in `.env`, run `nova-ads migrate`, restart. (SQLite in `data/` works meanwhile for a single administrator.)

## 4. First run
1. Open `https://YOUR-DOMAIN/setup`, enter `ADMIN_SETUP_SECRET`, create the administrator (12+ character password).
2. Sign in → **Security → Turn MFA on or off** (optional, recommended: without it a stolen password is enough to approve plans, create tokens and change security settings).
3. **Google Connections → Connect** (tick Google Ads, plus GA4/GTM/Merchant if wanted) → accounts are discovered automatically.
4. **Google Ads Accounts**: switch *AI access allowed* on for the accounts AI may use; optionally set a per-account daily budget cap.
5. **Security**: review emergency stop, approval requirement (on by default), global budget cap, max budget increase per plan (50% default).
6. **AI Access → Create token** with the minimum permissions (start with `read`, add `draft`; give `apply` only if an AI may execute *approved* plans).

## 5. Connecting MCP clients
Endpoint: `https://YOUR-DOMAIN/mcp` (Streamable HTTP), header `Authorization: Bearer <token>`.

- **Claude Code**: `claude mcp add --transport http nova-ads https://YOUR-DOMAIN/mcp --header "Authorization: Bearer <token>"`
- **Cursor** (`~/.cursor/mcp.json`): `{"mcpServers": {"nova-ads": {"url": "https://YOUR-DOMAIN/mcp", "headers": {"Authorization": "Bearer <token>"}}}}`
- **Claude Desktop**: use a local bridge that adds the header, e.g. `{"mcpServers": {"nova-ads": {"command": "npx", "args": ["mcp-remote", "https://YOUR-DOMAIN/mcp", "--header", "Authorization: Bearer <token>"]}}}` (needs Node on that desktop only), or run STDIO locally: `{"command": "/path/venv/bin/nova-ads", "args": ["mcp-stdio"], "env": {"NOVA_MCP_TOKEN": "<token>", "DATABASE_URL": "...", ...}}` on a machine that can reach the database.
- **claude.ai / ChatGPT web connectors** require an OAuth authorization server, **not yet implemented** in this edition (see STATUS.md).

## 6. Using it day to day
- AI drafts a plan (`campaign_plan_create`, `budget_plan_change`, ...) → runs `change_plan_validate` → **Plans** shows every operation with before/after values, spending effect and recovery → approve by typing APPROVE → the AI (with `apply`) or you (*Execute now*) runs it → execution report and verification appear on the plan page.
- `outcome_unknown` means Google may or may not have applied it: press *Reconcile*; never re-run blindly.
- **Emergency stop** (Security) blocks every execution immediately.

## 7. Backup and recovery
- Daily `mysqldump --single-transaction` (see `deploy/systemd.txt`), keep 30 days, copy off-server.
- Store `.env` (especially `TOKEN_ENCRYPTION_KEY` and `PLAN_SIGNING_KEY`) offline. Without the encryption key, stored Google tokens are unrecoverable (reconnect Google); without the signing key, open plans are refused as tampered (create new plans).
- Restore: install, restore `.env`, `mysql nova_ads < dump.sql`, `nova-ads migrate`.
- **Key rotation**: move the current key to `TOKEN_ENCRYPTION_KEY_PREVIOUS`, set a new `TOKEN_ENCRYPTION_KEY`, restart, run `nova-ads rotate-keys`, then remove the previous key.

## 8. Upgrades
`git pull && pip install . && nova-ads migrate && systemctl restart nova-web nova-mcp nova-worker nova-beat` (Docker: `docker compose build && docker compose run --rm web nova-ads migrate && docker compose up -d`). Migrations are Alembic revisions; review them before applying in production and take a backup first.

## 9. Troubleshooting
| Symptom | Cause / fix |
|---|---|
| `production_access_restricted` | Cloud project has Test access only: apply for Basic access or use a test account |
| `credentials_expired` | Refresh token revoked/expired (Testing-mode consent expires after 7 days): reconnect Google |
| `account_inaccessible` | User lost access or needs a manager route: run discovery again |
| `stale_plan` | Something changed in Google Ads after drafting: draft again |
| `approval_required` / `mfa_required` | Approve in the dashboard; if MFA is on for your user, sign in with your code |
| MCP 401 | Token missing, expired or revoked; check AI Access |
| MCP 421/403 host errors | `PUBLIC_ORIGIN` must match the public host exactly |
| No alerts | Celery worker/beat not running, or no account has AI access allowed |
| `scope_not_granted` for GA4/GTM/Merchant | Reconnect with that product ticked |
