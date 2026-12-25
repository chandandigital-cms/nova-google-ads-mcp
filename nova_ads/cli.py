"""Command line: ``nova-ads <command>``.

  migrate              apply Alembic migrations (alembic upgrade head)
  web                  run the dashboard with uvicorn (development; production uses gunicorn, see deploy/)
  mcp-stdio            MCP over STDIO (needs NOVA_MCP_TOKEN)
  mcp-http             MCP Streamable HTTP on 127.0.0.1:8001 (put Nginx in front)
  rotate-keys          re-seal every secret with TOKEN_ENCRYPTION_KEY after moving the old key to TOKEN_ENCRYPTION_KEY_PREVIOUS
  run-monitors         run the monitoring rules that are due (hourly cron on shared hosting; Celery beat on a VPS)
  scheduled-jobs       run due scheduled reports/audits once (cron)
  purge                apply data retention once (cron)
  gen-secrets          print fresh random values for the .env secrets
  check-config         print configuration problems (never values)
"""
from __future__ import annotations

import argparse
import base64
import secrets
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="nova-ads")
    ap.add_argument("command", choices=["migrate", "web", "mcp-stdio", "mcp-http", "rotate-keys", "run-monitors", "scheduled-jobs", "purge", "gen-secrets", "check-config"])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=None)
    a = ap.parse_args(argv)

    if a.command == "gen-secrets":
        print(f"TOKEN_ENCRYPTION_KEY={base64.b64encode(secrets.token_bytes(32)).decode()}")
        print(f"PLAN_SIGNING_KEY={secrets.token_urlsafe(48)}")
        print(f"SESSION_SECRET={secrets.token_urlsafe(48)}")
        print(f"ADMIN_SETUP_SECRET={secrets.token_urlsafe(32)}")
        return 0
    if a.command == "check-config":
        from .config import get_settings
        problems = get_settings().problems()
        print("\n".join(problems) or "OK")
        return 1 if problems else 0
    if a.command == "migrate":
        from alembic import command
        from alembic.config import Config
        # Run from the project root (where alembic.ini and migrations/ live); fall back to a source checkout layout.
        ini = next((p for p in (Path.cwd() / "alembic.ini", Path(__file__).resolve().parent.parent / "alembic.ini") if p.exists()), None)
        if ini is None:
            print("alembic.ini not found: run this command from the project directory.")
            return 1
        cfg = Config(str(ini))
        command.upgrade(cfg, "head")
        from . import db as D
        with D.session_scope() as s:
            D.seed_roles(s)
        print("Database is at the latest migration.")
        return 0
    if a.command == "web":
        import uvicorn
        uvicorn.run("nova_ads.web:app", host=a.host, port=a.port or 8000, proxy_headers=True)
        return 0
    if a.command == "mcp-stdio":
        from .mcp_server import run_stdio
        run_stdio()
        return 0
    if a.command == "mcp-http":
        import uvicorn
        from .mcp_server import http_app
        uvicorn.run(http_app(), host=a.host, port=a.port or 8001, proxy_headers=True)
        return 0
    if a.command == "rotate-keys":
        from sqlalchemy import select
        from . import db as D
        from .security import needs_reseal, seal, unseal
        n = 0
        with D.session_scope() as s:
            for t in s.scalars(select(D.OAuthToken)):
                aad = f"{t.kind}:{t.connection_id}"
                if needs_reseal(t.sealed):
                    t.sealed, n = seal(unseal(t.sealed, aad), aad), n + 1
            for u in s.scalars(select(D.User).where(D.User.totp_sealed.is_not(None))):
                if needs_reseal(u.totp_sealed):
                    u.totp_sealed, n = seal(unseal(u.totp_sealed, f"totp:{u.id}"), f"totp:{u.id}"), n + 1
            for c in s.scalars(select(D.EncryptedCredential)):
                if needs_reseal(c.sealed):
                    c.sealed, n = seal(unseal(c.sealed, f"cred:{c.name}"), f"cred:{c.name}"), n + 1
            D.audit(s, "system", "cli", "key_rotation", detail={"resealed": n})
        print(f"Re-sealed {n} secrets. You can now remove TOKEN_ENCRYPTION_KEY_PREVIOUS.")
        return 0
    if a.command in ("scheduled-jobs", "purge"):
        from . import worker
        print((worker.scheduled_jobs if a.command == "scheduled-jobs" else worker.purge)())
        return 0
    if a.command == "run-monitors":
        from . import analysis as A, db as D
        with D.session_scope() as s:
            print(A.run_monitors(s, due_only=True))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
