"""Administrator dashboard (FastAPI, server-rendered Jinja, no third-party JavaScript, strict CSP).

Security: argon2id passwords, optional TOTP MFA (users who turn it on must pass it), login rate limits,
DB-backed sessions (HttpOnly, SameSite=Strict, Secure in production), CSRF token + Origin check on every POST,
role and account-level permissions checked on the server for every request, output auto-escaped.
Bearer tokens are never accepted here: AI clients cannot reach any dashboard route.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import time
from pathlib import Path
from typing import Any, Callable

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from . import analysis as A, core as C, db as D, engine as E, services as S, web_inspect as W
from .config import NovaError, get_settings
from .core import Principal
from .security import (hash_password, new_api_token, new_totp_secret, random_token, seal, sha256_hex, totp_uri, unseal, verify_password,
                       verify_totp)

HERE = Path(__file__).parent
templates = Jinja2Templates(directory=str(HERE / "templates"))
# Cache busting: static files are cached by browsers, so their URLs carry a hash of their content.
templates.env.globals["asset_v"] = sha256_hex("".join((HERE / "static" / f).read_text(encoding="utf-8") for f in ("style.css", "app.js")))[:10]
app = FastAPI(title="Nova Ads Platform", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")
COOKIE = "nova_session"
SESSION_HOURS, IDLE_SECONDS = 12, 7200

# Lucide-style stroke icons (24x24 viewBox); several sub-paths are separated by "|". Inline SVG needs no script, so the CSP stays strict.
ICONS = {
    "grid": "M3 3h7v7H3z|M14 3h7v7h-7z|M14 14h7v7h-7z|M3 14h7v7H3z", "link": "M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7|M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7",
    "briefcase": "M3 7h18v13H3z|M16 7V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v2", "tree": "M12 3v6|M5 21v-6h14v6|M12 9v6|M5 15h14", "search": "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14z|M21 21l-4.3-4.3",
    "globe": "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z|M3 12h18|M12 3a14 14 0 0 1 0 18|M12 3a14 14 0 0 0 0 18", "chart": "M3 3v18h18|M7 15l4-4 3 3 5-6",
    "tag": "M20.6 13.4 13.4 20.6a2 2 0 0 1-2.8 0L3 13V3h10l7.6 7.6a2 2 0 0 1 0 2.8z|M7.5 7.5h.01", "cart": "M3 3h2l2.4 12.4a2 2 0 0 0 2 1.6h8.2a2 2 0 0 0 2-1.6L21 7H6|M10 21h.01|M18 21h.01",
    "check": "M9 11l3 3 8-8|M20 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11", "history": "M3 12a9 9 0 1 0 3-6.7L3 8|M3 3v5h5|M12 7v5l3 3",
    "bell": "M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9|M13.7 21a2 2 0 0 1-3.4 0", "activity": "M22 12h-4l-3 9L9 3l-3 9H2",
    "calendar": "M4 5h16v16H4z|M16 3v4|M8 3v4|M4 11h16", "cpu": "M6 6h12v12H6z|M9 9h6v6H9z|M9 2v4|M15 2v4|M9 18v4|M15 18v4|M2 9h4|M2 15h4|M18 9h4|M18 15h4",
    "key": "M15.5 7.5a4.5 4.5 0 1 1-4.3 5.8L3 21|M7 17l2 2|M10 14l2 2", "gauge": "M12 14l4-4|M3.3 19a10 10 0 1 1 17.4 0", "file": "M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z|M14 3v6h6|M8 13h8|M8 17h5",
    "shield": "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z|M9 12l2 2 4-4", "users": "M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2|M9 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8z|M22 21v-2a4 4 0 0 0-3-3.9|M16 3.1a4 4 0 0 1 0 7.8",
    "settings": "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z|M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z",
    "stop": "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z|M9 9h6v6H9z", "logout": "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4|M16 17l5-5-5-5|M21 12H9",
}
NAV = [
    ("Overview", [("Dashboard", "/", "grid"), ("Plans", "/plans", "check"), ("Alerts", "/alerts", "bell")]),
    ("Google Ads", [("Connections", "/connections", "link"), ("Accounts", "/accounts", "briefcase"), ("Manager accounts", "/managers", "tree"),
                    ("Keyword Planner", "/keyword-planner", "search"), ("Landing page audit", "/landing-audit", "globe")]),
    ("Measurement", [("GA4", "/ga4", "chart"), ("Tag Manager", "/gtm", "tag"), ("Merchant Center", "/merchant", "cart")]),
    ("Automation", [("Execution history", "/executions", "history"), ("Monitoring", "/monitoring", "activity"), ("Scheduled reports", "/scheduled", "calendar")]),
    ("AI & MCP", [("MCP tools", "/tools", "cpu"), ("AI access", "/tokens", "key"), ("API usage", "/usage", "gauge"), ("Logs", "/logs", "file")]),
    ("Admin", [("Security", "/security", "shield"), ("Users", "/users", "users"), ("Settings", "/settings", "settings")]),
]


def line_chart(labels: list[str], series: dict[str, list[float]], w: int = 640, h: int = 220) -> dict:
    """Server-side SVG geometry for a line/area chart (no JavaScript: the dashboard CSP forbids scripts)."""
    pad_l, pad_b, pad_t = 40, 26, 10
    top = max([v for vals in series.values() for v in vals] + [4])  # floor of 4 keeps integer axis ticks distinct
    n = max(len(labels) - 1, 1)
    x = lambda i: pad_l + (w - pad_l - 10) * i / n  # noqa: E731
    y = lambda v: pad_t + (h - pad_t - pad_b) * (1 - v / top)  # noqa: E731
    lines = []
    for idx, (name, vals) in enumerate(series.items()):
        pts = " ".join(f"{x(i):.1f},{y(v):.1f}" for i, v in enumerate(vals))
        area = f"{x(0):.1f},{y(0):.1f} {pts} {x(len(vals) - 1):.1f},{y(0):.1f}" if vals else ""
        lines.append({"name": name, "points": pts, "area": area, "cls": f"s{idx}", "last": vals[-1] if vals else 0,
                      "dots": [(round(x(i), 1), round(y(v), 1), v) for i, v in enumerate(vals)]})
    ticks = [(round(y(top * f), 1), round(top * f)) for f in (0, .25, .5, .75, 1)]
    xl = [(round(x(i), 1), lab) for i, lab in enumerate(labels) if i % max(1, len(labels) // 7) == 0]
    return {"w": w, "h": h, "lines": lines, "ticks": ticks, "xlabels": xl, "x0": pad_l, "x1": w - 10}


def bar_chart(items: list[tuple[str, float]], w: int = 640, h: int = 220) -> dict:
    pad_l, pad_b, pad_t = 40, 26, 10
    top = max([v for _, v in items] + [4])
    slot = (w - pad_l - 10) / max(len(items), 1)
    bars = [{"x": round(pad_l + slot * i + slot * .25, 1), "w": round(slot * .5, 1), "y": round(pad_t + (h - pad_t - pad_b) * (1 - v / top), 1),
             "hgt": round((h - pad_t - pad_b) * v / top, 1), "label": lab, "v": v, "cx": round(pad_l + slot * i + slot / 2, 1)} for i, (lab, v) in enumerate(items)]
    ticks = [(round(pad_t + (h - pad_t - pad_b) * (1 - f), 1), round(top * f)) for f in (0, .5, 1)]
    return {"w": w, "h": h, "bars": bars, "ticks": ticks, "x0": pad_l, "x1": w - 10, "base": h - pad_b}
ACCOUNT_SECTIONS = [("campaigns", "Campaigns"), ("ad_groups", "Ad Groups"), ("ads", "Advertisements"), ("keywords", "Keywords"), ("search_terms", "Search Terms"),
                    ("assets", "Assets"), ("budgets", "Budgets"), ("bidding", "Bidding"), ("performance", "Performance Reports"), ("conversions", "Conversion Tracking"),
                    ("recommendations", "Recommendations"), ("optimisation", "Optimisation"), ("audit", "Account Audit"), ("experiments", "Experiments"),
                    ("pmax", "Performance Max"), ("shopping", "Shopping"), ("policy", "Policy"), ("targeting", "Targeting")]
SECTION_REPORT = {"campaigns": "campaign", "ad_groups": "ad_group", "ads": "ad", "keywords": "keyword", "search_terms": "search_term", "assets": "assets",
                  "budgets": "budget", "bidding": "bidding_strategies", "conversions": "conversion_actions", "recommendations": "recommendations",
                  "experiments": "experiments", "pmax": "performance_max", "shopping": "shopping_product", "policy": "policy", "targeting": "targeting"}


# ------------------------------------------------------------------ middleware
def csp(extra_form_action: str = "") -> str:
    return ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            f"form-action 'self' https://accounts.google.com {extra_form_action}".rstrip() + "; frame-ancestors 'none'; base-uri 'none'")


def safe_next(value: str | None) -> str:
    """Only same-site paths: blocks open redirects such as //evil.example or https://evil.example."""
    v = value or "/"
    return v if v.startswith("/") and not v.startswith("//") and "\\" not in v else "/"


@app.middleware("http")
async def security_headers(request: Request, call_next: Callable) -> Response:
    if request.headers.get("authorization"):
        return Response("Bearer tokens are not accepted by the dashboard.", status_code=403)
    if request.method == "POST":
        origin = request.headers.get("origin")
        if origin and origin.rstrip("/") != get_settings().public_origin.rstrip("/"):
            return Response("Cross-origin request refused.", status_code=403)
        if int(request.headers.get("content-length") or 0) > 8_000_000:
            return Response("Request too large.", status_code=413)
    resp = await call_next(request)
    resp.headers.setdefault("Content-Security-Policy", csp())
    resp.headers.update({
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin", "X-Frame-Options": "DENY",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()", "Cache-Control": "no-store",
        "Cross-Origin-Opener-Policy": "same-origin",
        "X-Robots-Tag": "noindex, nofollow, noarchive",  # do not also block crawlers in robots.txt: they must read this header
    })
    if get_settings().is_production:
        resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    return resp


@app.exception_handler(NovaError)
async def nova_error(request: Request, e: NovaError) -> Response:
    # No menu: whoever sees this page is not signed in (a failed login must not look like the dashboard).
    return templates.TemplateResponse(request, "page.html", {"title": "Error", "nav": [], "icons": ICONS, "path": "", "user": None, "csrf": "",
                                                             "blocks": _error_blocks(request, e)}, status_code=e.status)


def _error_blocks(request: Request, e: NovaError) -> list[dict]:
    from urllib.parse import urlsplit
    ref = urlsplit(request.headers.get("referer", ""))
    back = ref.path + (f"?{ref.query}" if ref.query else "") if ref.netloc == urlsplit(get_settings().public_origin).netloc and ref.path else "/"
    return [{"type": "alert", "level": "error", "text": f"{e.message} ({e.code})"}, *([{"type": "json", "data": e.details}] if e.details else []),
            {"type": "link", "href": back, "text": "← Go back"}]


# ------------------------------------------------------------------ helpers
# https://www.cloudflare.com/ips/
CLOUDFLARE = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 "
    "104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32").split()]


def _client_ip(request: Request) -> str:
    """Reads X-Forwarded-For from the right: visitors can invent the left part, only our own proxies append on the right.
    Skips local proxies and one Cloudflare hop."""
    hops = [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()] + [request.client.host if request.client else "?"]
    cloudflare = False
    for hop in reversed(hops):
        try:
            ip = ipaddress.ip_address(hop)
        except ValueError:
            return hop
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_private:
            continue
        if not cloudflare and any(ip in n for n in CLOUDFLARE):
            cloudflare = True
            continue
        return str(ip) if ip.version == 4 else str(ipaddress.ip_network((ip, 64), strict=False))  # one IPv6 user owns a whole /64
    return hops[-1]


def _ip_hash(request: Request) -> str:
    return sha256_hex("ip:" + _client_ip(request))[:32]


def rate_limit(db: Session, key: str, limit: int, window: int = 900) -> None:
    row = db.get(D.RateLimit, key)
    t = D.now()
    if row is None or row.window_start < t - window:
        row = row or D.RateLimit(key=key)
        row.window_start, row.count = t, 0
        db.add(row)
    row.count += 1
    db.flush()
    if row.count > limit:
        raise NovaError("rate_limited", "Too many attempts. Wait 15 minutes.", 429)


class Ctx:
    def __init__(self, db: Session, user: D.User, sess: D.WebSession, principal: Principal):
        self.db, self.user, self.session, self.p = db, user, sess, principal


def load_user(db: Session, request: Request) -> Ctx | None:
    tok = request.cookies.get(COOKIE)
    if not tok:
        return None
    s = db.get(D.WebSession, sha256_hex(tok))
    if s is None or s.expires_at < D.now() or s.last_seen_at < D.now() - IDLE_SECONDS:
        return None
    user = db.get(D.User, s.user_id)
    if user is None or user.status != "active":
        return None
    s.last_seen_at = D.now()
    role = db.get(D.Role, user.role_id)
    is_admin = role.name == "administrator"
    scopes = {"administrator": {"read", "draft", "apply", "approve"}, "analyst": {"read", "draft"}}.get(role.name, {"read"})
    levels = {} if is_admin else {a.customer_id: a.level for a in db.scalars(select(D.UserAccountAccess).where(D.UserAccountAccess.user_id == user.id))}
    return Ctx(db, user, s, Principal("user", user.id, user.email, frozenset(scopes), None, is_admin, levels))


def page(request: Request, ctx: Ctx | None, title: str, blocks: list[dict], status: int = 200) -> HTMLResponse:
    return templates.TemplateResponse(request, "page.html", {"title": title, "nav": NAV, "icons": ICONS, "path": request.url.path,
                                                             "user": ctx.user if ctx else None, "is_admin": ctx.p.is_admin if ctx else False,
                                                             "csrf": ctx.session.csrf if ctx else "", "blocks": blocks,
                                                             "stop": D.get_setting(ctx.db, "global_stop") if ctx else False}, status_code=status)


async def form(request: Request, ctx: Ctx) -> dict[str, Any]:
    f = await request.form()
    if f.get("csrf") != ctx.session.csrf:
        raise NovaError("csrf_failed", "The form expired. Reload the page and try again.", 403)
    return {k: (f.getlist(k) if len(f.getlist(k)) > 1 else f.get(k)) for k in f.keys()}


def require_admin(ctx: Ctx, mfa: bool = False) -> None:
    if not ctx.p.is_admin:
        raise NovaError("forbidden", "Administrator role required.", 403)
    if mfa and ctx.user.mfa_enabled and not ctx.session.mfa_passed:
        raise NovaError("mfa_required", "MFA is on for your user. Sign out, then sign in with your code to perform this action.", 403)


def guarded(admin: bool = False, mfa: bool = False):
    """Decorator: opens a DB session, loads the signed-in user (or redirects to login) and enforces role/MFA."""
    def deco(fn):
        async def wrapper(request: Request, **kw):
            with D.session_scope() as db:
                ctx = load_user(db, request)
                if ctx is None:
                    if db.scalar(select(func.count()).select_from(D.User)) == 0:
                        return RedirectResponse("/setup", 303)
                    from urllib.parse import quote
                    target = request.url.path + (f"?{request.url.query}" if request.url.query else "")
                    return RedirectResponse("/login" if target == "/" else f"/login?next={quote(target, safe='')}", 303)
                try:
                    if admin or mfa:
                        require_admin(ctx, mfa)
                    return await fn(request, ctx, **kw)
                except NovaError as e:
                    db.rollback()
                    return page(request, ctx, "Error", _error_blocks(request, e), e.status)
        import inspect
        sig = inspect.signature(fn)
        # FastAPI reads path/query parameters from the signature: expose the handler's own parameters minus ctx.
        wrapper.__signature__ = sig.replace(parameters=[p for name, p in sig.parameters.items() if name != "ctx"])  # type: ignore[attr-defined]
        wrapper.__name__ = fn.__name__
        return wrapper
    return deco


def table(rows: list[dict], limit: int = 500, title: str | None = None) -> dict:
    flat = [S._flatten(r) for r in rows[:limit]]
    cols = []
    for r in flat:
        for k in r:
            if k not in cols:
                cols.append(k)
    return {"type": "table", "title": title, "columns": cols[:30], "rows": [[r.get(c) for c in cols[:30]] for r in flat],
            "note": f"Showing {min(len(rows), limit)} of {len(rows)} rows." if len(rows) > limit else None}


def default_range() -> tuple[str, str]:
    end = dt.date.today() - dt.timedelta(days=1)
    return (end - dt.timedelta(days=29)).isoformat(), end.isoformat()


# ------------------------------------------------------------------ setup, login, logout, MFA
@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    # Served at the root because Claude connectors and browsers look for the domain's /favicon.ico.
    return Response((HERE / "static" / "favicon.ico").read_bytes(), media_type="image/x-icon")


@app.get("/healthz")
def healthz() -> dict:
    with D.session_scope() as db:
        db.execute(select(1))
    return {"ok": True}


@app.get("/setup", response_class=HTMLResponse)
async def setup_form(request: Request):
    with D.session_scope() as db:
        if db.scalar(select(func.count()).select_from(D.User)):
            return RedirectResponse("/login", 303)
    return templates.TemplateResponse(request, "page.html", {"title": "First-time setup", "nav": [], "icons": ICONS, "user": None, "csrf": "", "blocks": [
        {"type": "text", "text": "Create the first administrator. The setup secret is the ADMIN_SETUP_SECRET environment variable on the server."},
        {"type": "form", "action": "/setup", "submit": "Create administrator", "public": True, "fields": [
            {"name": "setup_secret", "label": "Setup secret", "type": "password"}, {"name": "email", "label": "Email", "type": "email"},
            {"name": "password", "label": "Password (12+ characters)", "type": "password"}]}]})


@app.post("/setup")
async def setup(request: Request):
    f = await request.form()
    with D.session_scope() as db:
        rate_limit(db, "setup:" + _ip_hash(request), 5)
        if db.scalar(select(func.count()).select_from(D.User)):
            return RedirectResponse("/login", 303)
        secret = get_settings().admin_setup_secret
        import hmac
        if len(secret) < 24 or not hmac.compare_digest(str(f.get("setup_secret", "")), secret):
            raise NovaError("forbidden", "Wrong setup secret (it must be at least 24 characters on the server).", 403)
        D.seed_roles(db)
        role = db.scalar(select(D.Role).where(D.Role.name == "administrator"))
        user = D.User(email=str(f.get("email", "")).strip().lower(), password_hash=hash_password(str(f.get("password", ""))), role_id=role.id)
        db.add(user)
        A.ensure_default_rules(db)
        D.audit(db, "user", user.email, "admin_created", ip_hash=_ip_hash(request))
    return RedirectResponse("/login", 303)


_NO_USER_HASH = hash_password(random_token(32))


@app.get("/login", response_class=HTMLResponse)
async def login_form(request: Request):
    with D.session_scope() as db:
        if load_user(db, request):  # already signed in: a form here would suggest otherwise
            return RedirectResponse(safe_next(request.query_params.get("next")), 303)
    return templates.TemplateResponse(request, "page.html", {"title": "Sign in", "nav": [], "icons": ICONS, "user": None, "csrf": "", "blocks": [
        {"type": "form", "action": "/login", "submit": "Sign in", "public": True, "fields": [
            {"name": "email", "label": "Email", "type": "email"}, {"name": "password", "label": "Password", "type": "password"},
            {"name": "totp", "label": "MFA code (if enabled)", "type": "text", "autocomplete": "one-time-code"},
            {"name": "next", "type": "hidden", "value": safe_next(request.query_params.get("next"))}]}]})


@app.post("/login")
async def login(request: Request):
    f = await request.form()
    with D.session_scope() as db:
        rate_limit(db, "login:" + _ip_hash(request), 10)
        # A place that signed in before skips the shared limit, so an attacker cannot use it up to lock the administrator out.
        if not db.scalar(select(D.AuditLog.id).where(D.AuditLog.action == "login", D.AuditLog.outcome == "ok", D.AuditLog.ip_hash == _ip_hash(request),
                                                     D.AuditLog.ts > D.now() - 30 * 86400).limit(1)):
            rate_limit(db, "login:global", 100)
        user = db.scalar(select(D.User).where(D.User.email == str(f.get("email", "")).strip().lower()))
        # Unknown emails do the same work, so response time does not reveal which emails exist.
        ok = verify_password(user.password_hash if user else _NO_USER_HASH, str(f.get("password", ""))) and user is not None and user.status == "active"
        if not ok:
            if user is not None:
                user.failed_logins += 1
            D.audit(db, "user", str(f.get("email", ""))[:160], "login", outcome="denied", ip_hash=_ip_hash(request))
            db.commit()
            raise NovaError("bad_credentials", "Wrong email or password.", 401)
        mfa_passed = False
        if user.mfa_enabled:
            if not verify_totp(unseal(user.totp_sealed, f"totp:{user.id}"), str(f.get("totp", ""))):
                D.audit(db, "user", user.email, "login_mfa", outcome="denied", ip_hash=_ip_hash(request))
                db.commit()
                raise NovaError("bad_mfa", "Wrong or missing MFA code.", 401)
            mfa_passed = True
        tok = random_token(32)
        db.add(D.WebSession(id_hash=sha256_hex(tok), user_id=user.id, csrf=random_token(24), mfa_passed=mfa_passed,
                            expires_at=D.now() + SESSION_HOURS * 3600, ip_hash=_ip_hash(request)))
        user.failed_logins, user.last_login_at = 0, D.now()
        db.execute(delete(D.RateLimit).where(D.RateLimit.key == "login:" + _ip_hash(request)))  # only failed attempts count
        D.audit(db, "user", user.email, "login", ip_hash=_ip_hash(request))
    resp = RedirectResponse(safe_next(f.get("next")), 303)
    resp.set_cookie(COOKIE, tok, httponly=True, secure=get_settings().is_production, samesite="lax", max_age=SESSION_HOURS * 3600, path="/")
    return resp


@app.post("/logout")
@guarded()
async def logout(request: Request, ctx: Ctx):
    await form(request, ctx)
    ctx.db.delete(ctx.session)
    resp = RedirectResponse("/login", 303)
    resp.delete_cookie(COOKIE, path="/")
    return resp


def _end_other_sessions(ctx: Ctx) -> None:
    ctx.db.execute(delete(D.WebSession).where(D.WebSession.user_id == ctx.user.id, D.WebSession.id_hash != ctx.session.id_hash))


@app.get("/password", response_class=HTMLResponse)
@guarded()
async def password_page(request: Request, ctx: Ctx):
    return page(request, ctx, "Change password", [
        {"type": "text", "text": "Use at least 12 characters. Every other browser signed in with your user is signed out."},
        {"type": "form", "action": "/password", "submit": "Change password", "fields": [
            {"name": "current", "label": "Current password", "type": "password", "autocomplete": "current-password"},
            {"name": "new", "label": "New password", "type": "password", "autocomplete": "new-password"},
            {"name": "repeat", "label": "New password again", "type": "password", "autocomplete": "new-password"}]}])


@app.post("/password")
@guarded()
async def password_change(request: Request, ctx: Ctx):
    f = await form(request, ctx)
    rate_limit(ctx.db, f"password:{ctx.user.id}", 10)
    ctx.db.commit()  # a wrong password rolls back; the attempt must still count
    if not verify_password(ctx.user.password_hash, str(f.get("current", ""))):
        raise NovaError("bad_credentials", "The current password is wrong. Nothing was changed.", 400)
    if f.get("new") != f.get("repeat"):
        raise NovaError("password_mismatch", "The two new passwords are different. Nothing was changed.", 400)
    ctx.user.password_hash = hash_password(str(f.get("new", "")))
    _end_other_sessions(ctx)
    D.audit(ctx.db, "user", ctx.user.email, "password_changed", ip_hash=_ip_hash(request))
    return page(request, ctx, "Change password", [{"type": "alert", "level": "ok", "text": "Password changed. Other browsers were signed out."}])


@app.get("/mfa", response_class=HTMLResponse)
@guarded()
async def mfa_page(request: Request, ctx: Ctx):
    if ctx.user.mfa_enabled:
        return page(request, ctx, "MFA", [
            {"type": "alert", "level": "ok", "text": "MFA is enabled for your user."},
            {"type": "form", "action": "/mfa/off", "submit": "Turn off MFA", "fields": [{"name": "code", "label": "Current MFA code", "type": "text", "autocomplete": "one-time-code"}]}])
    secret = new_totp_secret()
    ctx.user.totp_sealed = seal(secret, f"totp:{ctx.user.id}")
    return page(request, ctx, "Enable MFA", [
        {"type": "text", "text": "Add this secret to an authenticator app (Google Authenticator, 1Password, Aegis), then enter the 6-digit code."},
        {"type": "kv", "items": {"Secret": secret, "otpauth URI": totp_uri(secret, ctx.user.email)}},
        {"type": "form", "action": "/mfa", "submit": "Confirm", "fields": [{"name": "code", "label": "Code", "type": "text", "autocomplete": "one-time-code"}]}])


@app.post("/mfa")
@guarded()
async def mfa_confirm(request: Request, ctx: Ctx):
    f = await form(request, ctx)
    if not ctx.user.totp_sealed or not verify_totp(unseal(ctx.user.totp_sealed, f"totp:{ctx.user.id}"), str(f.get("code", ""))):
        raise NovaError("bad_mfa", "That code did not match. Open /mfa again for a new secret.", 400)
    ctx.user.mfa_enabled, ctx.session.mfa_passed = True, True
    _end_other_sessions(ctx)
    D.audit(ctx.db, "user", ctx.user.email, "mfa_enabled")
    return RedirectResponse("/", 303)


@app.post("/mfa/off")
@guarded()
async def mfa_off(request: Request, ctx: Ctx):
    f = await form(request, ctx)
    rate_limit(ctx.db, f"mfa_off:{ctx.user.id}", 10)
    ctx.db.commit()  # a wrong code rolls back; the attempt must still count
    if not ctx.user.mfa_enabled or not verify_totp(unseal(ctx.user.totp_sealed, f"totp:{ctx.user.id}"), str(f.get("code", ""))):
        raise NovaError("bad_mfa", "That code did not match. MFA is unchanged.", 400)
    ctx.user.mfa_enabled, ctx.user.totp_sealed, ctx.session.mfa_passed = False, None, False
    D.audit(ctx.db, "user", ctx.user.email, "mfa_disabled")
    return RedirectResponse("/mfa", 303)


# ------------------------------------------------------------------ overview
@app.get("/", response_class=HTMLResponse)
@guarded()
async def overview(request: Request, ctx: Ctx):
    db = ctx.db
    waiting = db.scalar(select(func.count()).select_from(D.ChangePlan).where(D.ChangePlan.status == "ready")) or 0
    open_alerts = A.list_alerts(db, ctx.p)
    problems = get_settings().problems()
    blocks: list[dict] = []
    if problems:
        blocks.append({"type": "alert", "level": "error", "text": "Configuration problems: " + "; ".join(problems)})
    if not ctx.user.mfa_enabled and ctx.p.is_admin:
        blocks.append({"type": "alert", "level": "warn", "text": "MFA is off for your user. It is optional but recommended: open /mfa."})
    count = lambda q: db.scalar(select(func.count()).select_from(D.ChangePlan if q is None else q[0]).where(*(q[1:] if q else ()))) or 0  # noqa: E731
    usage = D.usage_today(db)
    days = [(dt.date.today() - dt.timedelta(days=i)).isoformat() for i in range(13, -1, -1)]
    hist: dict[tuple[str, str], int] = {(u.day, u.metric): u.value for u in db.scalars(select(D.ApiUsage).where(D.ApiUsage.day >= days[0]))}
    by_status = dict(db.execute(select(D.ChangePlan.status, func.count()).group_by(D.ChangePlan.status)).all())
    recent = D.newest(db, D.ChangePlan, D.ChangePlan.created_at, 6)
    visible = {a.customer_id for a in C.visible_accounts(db, ctx.p)}
    blocks += [
        {"type": "stats", "items": [
            ("Google connections", count((D.GoogleConnection, D.GoogleConnection.status == "active")), "link"),
            ("Ads accounts", count((D.AdsAccount,)), "briefcase"), ("AI-allowed accounts", count((D.AdsAccount, D.AdsAccount.allowed.is_(True))), "shield"),
            ("Awaiting approval", waiting, "check"), ("Open alerts", len(open_alerts), "bell"),
            ("Executed plans", count((D.Execution, D.Execution.status == "succeeded")), "history"),
            ("Ads API calls today", usage.get("google_ads_calls", 0), "activity"), ("MCP calls today", usage.get("mcp_calls", 0), "cpu")]},
        {"type": "row", "items": [
            {"type": "linechart", "title": "API activity", "sub": "Last 14 days", "chart": line_chart([d[5:] for d in days], {
                "Google Ads calls": [hist.get((d, "google_ads_calls"), 0) for d in days], "MCP calls": [hist.get((d, "mcp_calls"), 0) for d in days]})},
            {"type": "barchart", "title": "Change plans", "sub": "By status", "chart": bar_chart([(s, by_status.get(s, 0)) for s in
                ("draft", "ready", "approved", "succeeded", "failed", "outcome_unknown", "rejected", "cancelled")])}]},
        {"type": "row", "items": [
            {"type": "list", "title": "Recent plans", "action": {"href": "/plans", "text": "All plans"}, "items": [
                {"href": f"/plans/{r.id}", "title": f"{', '.join(r.plan_json['required_permissions']) or 'change'} · {len(r.plan_json['operations'])} operations",
                 "meta": f"{r.account_id} · {r.created_by} · {dt.datetime.fromtimestamp(r.created_at).strftime('%d %b %H:%M')}", "badge": r.status}
                for r in recent if r.account_id in visible]},
            {"type": "list", "title": "Open alerts", "action": {"href": "/alerts", "text": "All alerts"}, "items": [
                {"href": "/alerts", "title": a["title"], "meta": f"{a['account_id']} · {a['kind']}", "badge": a["severity"]} for a in open_alerts[:6]]}]},
        {"type": "kv", "title": "Safety", "items": {"Emergency stop": "ON - all changes blocked" if D.get_setting(db, "global_stop") else "off",
                                                    "Human approval": "required" if D.get_setting(db, "require_human_approval") else "not required (removals still need it)",
                                                    "Global daily budget cap": S.decimal_str(D.get_setting(db, "max_daily_budget_micros")) if D.get_setting(db, "max_daily_budget_micros") else "none",
                                                    "Monitor last run": (dt.datetime.fromtimestamp(D.get_setting(db, "monitor_last_run")["at"]).strftime("%d %b %Y %H:%M")
                                                                         if D.get_setting(db, "monitor_last_run") else "never")}},
    ]
    return page(request, ctx, "Dashboard", blocks)


# ------------------------------------------------------------------ Google connections
@app.get("/connections", response_class=HTMLResponse)
@guarded()
async def connections(request: Request, ctx: Ctx):
    rows = [{"id": c.id, "email": c.email, "status": c.status, "products": ", ".join(p for p, sc in C.SCOPE_SETS.items() if all(x in (c.scopes or []) for x in sc)),
             "last_error": c.last_error, "accounts": ctx.db.scalar(select(func.count()).select_from(D.AdsAccount).where(D.AdsAccount.connection_id == c.id))}
            for c in ctx.db.scalars(select(D.GoogleConnection))]
    blocks = [table(rows, title="Google sign-ins"),
              {"type": "form", "action": "/connections/connect", "submit": "Connect a Google account", "fields": [
                  {"name": "products", "label": "Google Ads", "type": "checkbox", "value": "ads", "checked": True},
                  {"name": "products", "label": "Google Analytics 4 (read-only)", "type": "checkbox", "value": "ga4"},
                  {"name": "products", "label": "Tag Manager (read-only)", "type": "checkbox", "value": "gtm"},
                  {"name": "products", "label": "Merchant Center", "type": "checkbox", "value": "merchant"}]},
              {"type": "text", "text": f"Authorised redirect URI for your Google OAuth Web client: {get_settings().public_origin.rstrip('/')}/oauth/google/callback"}]
    for r in rows:
        if r["status"] != "revoked":
            blocks.append({"type": "buttons", "label": f"{r['email']} ({r['id'][:8]})", "items": [
                {"action": f"/connections/{r['id']}/discover", "text": "Discover accounts"},
                {"action": f"/connections/{r['id']}/disconnect", "text": "Disconnect (revokes the token)", "danger": True}]})
    return page(request, ctx, "Google Connections", blocks)


@app.post("/connections/connect")
@guarded(admin=True)
async def connect(request: Request, ctx: Ctx):
    f = await form(request, ctx)
    products = f.get("products") or ["ads"]
    products = products if isinstance(products, list) else [products]
    return RedirectResponse(C.google_consent_url(ctx.db, ctx.session.id_hash, products), 303)


@app.get("/oauth/google/callback")
@guarded(admin=True)
async def google_callback(request: Request, ctx: Ctx):
    if request.query_params.get("error"):
        raise NovaError("google_denied", f"Google sign-in was cancelled: {request.query_params['error'][:60]}", 400)
    conn = await run_in_threadpool(C.google_callback, ctx.db, ctx.session.id_hash, request.query_params.get("code", ""), request.query_params.get("state", ""), ctx.user.id)
    if "https://www.googleapis.com/auth/adwords" in (conn.scopes or []):
        try:
            await run_in_threadpool(C.discover_accounts, ctx.db, conn.id, ctx.user.email)
        except NovaError:
            pass
    return RedirectResponse("/accounts", 303)


@app.post("/connections/{cid}/discover")
@guarded(admin=True)
async def discover(request: Request, ctx: Ctx, cid: str):
    await form(request, ctx)
    out = await run_in_threadpool(C.discover_accounts, ctx.db, cid, ctx.user.email)
    return page(request, ctx, "Discovery", [{"type": "json", "data": out}, {"type": "link", "href": "/accounts", "text": "Go to accounts"}])


@app.post("/connections/{cid}/disconnect")
@guarded(admin=True, mfa=True)
async def disconnect(request: Request, ctx: Ctx, cid: str):
    await form(request, ctx)
    await run_in_threadpool(C.disconnect_google, ctx.db, cid, ctx.user.email)
    return RedirectResponse("/connections", 303)


# ------------------------------------------------------------------ accounts
@app.get("/accounts", response_class=HTMLResponse)
@guarded()
async def accounts(request: Request, ctx: Ctx):
    q = (request.query_params.get("q") or "").strip()
    ai = request.query_params.get("ai", "all")
    rows = []
    for a in C.visible_accounts(ctx.db, ctx.p):
        hay = " ".join(filter(None, [a.name, a.customer_id, a.login_customer_id])).lower()
        if (q and q.lower().replace("-", "") not in hay.replace("-", "")) or (ai == "on" and not a.allowed) or (ai == "off" and a.allowed):
            continue
        rows.append({**C.identity(a), "allowed": a.allowed, "cap": S.decimal_str(a.max_daily_budget_micros) if a.max_daily_budget_micros else "",
                     "search": hay, "open": f"/accounts/{a.customer_id}/campaigns"})
    blocks: list[dict] = [
        {"type": "text", "text": "New accounts start with AI access OFF. Only allowed accounts are visible to MCP tokens."},
        {"type": "accountlist", "rows": rows, "q": q, "ai": ai, "admin": ctx.p.is_admin, "total": len(C.visible_accounts(ctx.db, ctx.p))}]
    if ctx.p.is_admin:
        conns = [(c.id, c.email) for c in ctx.db.scalars(select(D.GoogleConnection).where(D.GoogleConnection.status == "active"))]
        blocks.append({"type": "form", "action": "/accounts/add", "submit": "Add account by ID", "fields": [
            {"name": "customer_id", "label": "Customer ID", "type": "text"}, {"name": "login_customer_id", "label": "Manager ID (optional)", "type": "text"},
            {"name": "connection_id", "label": "Google sign-in", "type": "select", "options": conns}]})
    return page(request, ctx, "Google Ads Accounts", blocks)


@app.post("/accounts/add")
@guarded(admin=True)
async def account_add(request: Request, ctx: Ctx):
    f = await form(request, ctx)
    C.add_account(ctx.db, f.get("customer_id", ""), f.get("login_customer_id") or None, f.get("connection_id", ""))
    return RedirectResponse("/accounts", 303)


@app.post("/accounts/bulk")
@guarded(admin=True)
async def accounts_bulk(request: Request, ctx: Ctx):
    f = await form(request, ctx)
    ids = f.get("ids") or []
    ids = ids if isinstance(ids, list) else [ids]
    action = f.get("action")
    if action not in ("allow", "deny", "cap") or not ids:
        raise NovaError("invalid_input", "No account was selected. Tick the checkbox at the left of each account (or Select all), then choose the action.", 400)
    cap = (S.money_micros(f["cap"]) if f.get("cap") else None) if action == "cap" else None
    visible = {a.customer_id: a for a in C.visible_accounts(ctx.db, ctx.p)}
    changed = []
    for raw in ids:
        a = visible.get(C.cid_of(raw))
        if a is None:
            continue  # never touch an account this user cannot see
        if action == "cap":
            a.max_daily_budget_micros = cap
        else:
            a.allowed = action == "allow"
        a.updated_at = D.now()
        changed.append(a.customer_id)
    D.audit(ctx.db, "user", ctx.user.email, "accounts_bulk", detail={"action": action, "accounts": changed, "cap": cap})
    from urllib.parse import urlencode
    back = "/accounts" + (f"?{urlencode({'q': f['q']})}" if f.get("q") else "")
    return RedirectResponse(back, 303)


@app.post("/accounts/{cid}/settings")
@guarded(admin=True)
async def account_settings(request: Request, ctx: Ctx, cid: str):
    f = await form(request, ctx)
    a = ctx.db.get(D.AdsAccount, C.cid_of(cid))
    if a is None:
        raise NovaError("not_found", "Unknown account.", 404)
    a.allowed = f.get("allowed") == "on"
    a.max_daily_budget_micros = S.money_micros(f["cap"]) if f.get("cap") else None
    D.audit(ctx.db, "user", ctx.user.email, "account_settings", target=a.customer_id, detail={"allowed": a.allowed, "cap": a.max_daily_budget_micros})
    return RedirectResponse("/accounts", 303)


@app.get("/managers", response_class=HTMLResponse)
@guarded()
async def managers(request: Request, ctx: Ctx):
    ids = {a.customer_id for a in C.visible_accounts(ctx.db, ctx.p)}
    rows = [{"manager": l.manager_id, "client": l.client_id, "level": l.level, "client_name": (ctx.db.get(D.AdsAccount, l.client_id) or D.AdsAccount()).name}
            for l in ctx.db.scalars(select(D.ManagerLink).order_by(D.ManagerLink.manager_id, D.ManagerLink.level)) if l.client_id in ids]
    return page(request, ctx, "Manager Accounts", [table(rows, title="Manager hierarchy (root manager, descendant, level)")])


@app.get("/accounts/{cid}/{section}", response_class=HTMLResponse)
@guarded()
async def account_section(request: Request, ctx: Ctx, cid: str, section: str):
    acct = C.resolve_account(ctx.db, ctx.p, cid, "read")
    start = request.query_params.get("start") or default_range()[0]
    end = request.query_params.get("end") or default_range()[1]
    nav = {"type": "links", "items": [{"href": f"/accounts/{acct.customer_id}/{s}", "text": t} for s, t in ACCOUNT_SECTIONS]}
    rng = {"type": "form", "method": "get", "action": request.url.path, "submit": "Apply", "inline": True, "fields": [
        {"name": "start", "label": "Start", "type": "date", "value": start}, {"name": "end", "label": "End", "type": "date", "value": end}]}
    title = f"{acct.name} ({acct.customer_id}) - {dict(ACCOUNT_SECTIONS).get(section, section)}"
    if section == "audit":
        rows = D.newest(ctx.db, D.Report, D.Report.created_at, 20, D.Report.account_id == acct.customer_id, D.Report.kind == "audit")
        return page(request, ctx, title, [nav, {"type": "buttons", "items": [{"action": f"/accounts/{acct.customer_id}/audit/run", "text": "Run audit now"}]},
                                          table([{"id": r.id, "score": r.score, "created": dt.datetime.fromtimestamp(r.created_at).isoformat()} for r in rows], title="History"),
                                          *[{"type": "link", "href": f"/reports/{r.id}", "text": f"Open report {r.id[:8]}"} for r in rows[:5]]])
    if section == "optimisation":
        out = await run_in_threadpool(A.optimise, ctx.db, ctx.p, acct.customer_id, start, end)
        return page(request, ctx, title, [nav, rng, {"type": "text", "text": out["disclaimer"]},
                                          *([{"type": "rec", "r": r} for r in out["recommendations"]] or [{"type": "text", "text": "No recommendations."}])])
    if section == "performance":
        rep = request.query_params.get("report", "campaign")
        data = await run_in_threadpool(S.report, ctx.db, ctx.p, acct.customer_id, rep, start, end)
        choose = {"type": "links", "items": [{"href": f"?report={r}&start={start}&end={end}", "text": r} for r in sorted(S.REPORTS)]}
        exports = {"type": "links", "items": [{"href": f"/accounts/{acct.customer_id}/export?report={rep}&start={start}&end={end}&fmt={f}", "text": f"Export {f.upper()}"} for f in ("csv", "xlsx", "json")]}
        return page(request, ctx, title, [nav, rng, choose, exports, {"type": "kv", "title": "Totals", "items": S.totals(data["rows"])}, table(data["rows"])])
    rep = SECTION_REPORT.get(section)
    if not rep:
        raise NovaError("not_found", "Unknown section.", 404)
    dated = rep in S.REPORTS
    data = await run_in_threadpool(S.report, ctx.db, ctx.p, acct.customer_id, rep, start if dated else None, end if dated else None)
    blocks = [nav, rng if dated else {"type": "text", "text": "Current configuration (live from Google)."}, table(data["rows"])]
    if data.get("truncated"):
        blocks.insert(1, {"type": "alert", "level": "warn", "text": f"Truncated at {data['limit']} rows; raise MAX_ROWS_PER_QUERY or narrow the range."})
    blocks.append({"type": "text", "text": "Changes are made by drafting a plan (MCP tools or the Plans page) and approving it; this page is read-only."})
    return page(request, ctx, title, blocks)


@app.post("/accounts/{cid}/audit/run")
@guarded()
async def audit_run(request: Request, ctx: Ctx, cid: str):
    await form(request, ctx)
    out = await run_in_threadpool(A.run_audit, ctx.db, ctx.p, cid)
    return RedirectResponse(f"/reports/{out['report_id']}", 303)


@app.get("/accounts/{cid}/export")
@guarded()
async def account_export(request: Request, ctx: Ctx, cid: str):
    q = request.query_params
    data = await run_in_threadpool(S.report, ctx.db, ctx.p, cid, q.get("report", "campaign"), q.get("start"), q.get("end"))
    body, mime, ext = S.export(data, q.get("fmt", "csv"))
    return Response(body, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{q.get("report", "report")}-{cid}.{ext}"'})


@app.get("/reports/{rid}", response_class=HTMLResponse)
@guarded()
async def report_view(request: Request, ctx: Ctx, rid: str):
    r = ctx.db.get(D.Report, rid)
    if r is None:
        raise NovaError("not_found", "No such report.", 404)
    C.resolve_account(ctx.db, ctx.p, r.account_id)
    d = r.data
    blocks: list[dict] = [{"type": "print"}]
    if r.kind == "audit":
        blocks += [{"type": "stats", "items": [("Score", d.get("score")), ("Coverage", f"{d.get('coverage_pct')}%"), ("Critical", len(d.get("critical", []))),
                                               ("Warnings", len(d.get("warnings", []))), ("Opportunities", len(d.get("opportunities", [])))]},
                   {"type": "text", "text": d.get("scoring_method", "")}]
        for f in d.get("findings", []):
            blocks.append({"type": "finding", "f": f})
        blocks.append({"type": "kv", "title": "Not verifiable through the API", "items": {str(i + 1): x for i, x in enumerate(d.get("not_verifiable_via_api", []))}})
        if d.get("comparison"):
            blocks.append({"type": "json", "title": "Compared with previous audit", "data": d["comparison"]})
    else:
        blocks.append({"type": "json", "data": d})
    blocks.append({"type": "links", "items": [{"href": f"/reports/{rid}/export?fmt={f}", "text": f"Export {f.upper()}"} for f in ("json", "csv", "xlsx")]})
    return page(request, ctx, f"Report {rid[:8]} ({r.kind})", blocks)


@app.get("/reports/{rid}/export")
@guarded()
async def report_export(request: Request, ctx: Ctx, rid: str):
    r = ctx.db.get(D.Report, rid)
    if r is None:
        raise NovaError("not_found", "No such report.", 404)
    C.resolve_account(ctx.db, ctx.p, r.account_id)
    body, mime, ext = S.export(r.data, request.query_params.get("fmt", "json"))
    return Response(body, media_type=mime, headers={"Content-Disposition": f'attachment; filename="report-{rid[:8]}.{ext}"'})


# ------------------------------------------------------------------ keyword planner, landing audit, GA4, GTM, Merchant
def _account_options(ctx: Ctx) -> list[tuple[str, str]]:
    return [(a.customer_id, f"{a.name} ({a.customer_id})") for a in C.visible_accounts(ctx.db, ctx.p) if not a.manager]


@app.api_route("/keyword-planner", methods=["GET", "POST"], response_class=HTMLResponse)
@guarded()
async def keyword_planner(request: Request, ctx: Ctx):
    blocks = [{"type": "form", "action": "/keyword-planner", "submit": "Get ideas", "fields": [
        {"name": "account_id", "label": "Account", "type": "select", "options": _account_options(ctx)},
        {"name": "keywords", "label": "Seed keywords (comma separated)", "type": "text"}, {"name": "url", "label": "Or a URL", "type": "text"},
        {"name": "geo", "label": "Locations (geoTargetConstants/ID, comma separated)", "type": "text", "value": "geoTargetConstants/2356"},
        {"name": "language_id", "label": "Language ID (1000 English, 1056 Bengali, 1023 Hindi)", "type": "text", "value": "1000"}]}]
    if request.method == "POST":
        f = await form(request, ctx)
        out = await run_in_threadpool(S.keyword_ideas, ctx.db, ctx.p, f["account_id"], [k.strip() for k in (f.get("keywords") or "").split(",") if k.strip()],
                                      [g.strip() for g in (f.get("geo") or "").split(",") if g.strip()], f.get("language_id", "1000"), f.get("url") or None)
        ideas = sorted([S.opportunity_score(i) for i in out["ideas"]], key=lambda i: -i["opportunity_score"])
        blocks += [{"type": "text", "text": out["source"]}, table([{k: v for k, v in i.items() if k not in ("monthly_volumes", "score_weights")} for i in ideas])]
    return page(request, ctx, "Keyword Planner", blocks)


@app.api_route("/landing-audit", methods=["GET", "POST"], response_class=HTMLResponse)
@guarded()
async def landing_audit(request: Request, ctx: Ctx):
    blocks = [{"type": "form", "action": "/landing-audit", "submit": "Inspect", "fields": [{"name": "url", "label": "URL", "type": "text"},
                                                                                          {"name": "keywords", "label": "Keywords to check (optional, comma separated)", "type": "text"}]}]
    if request.method == "POST":
        f = await form(request, ctx)
        out = await run_in_threadpool(W.inspect_landing_page, f.get("url", ""), [k.strip() for k in (f.get("keywords") or "").split(",") if k.strip()] or None)
        blocks += [table(out["checks"], title="Checks"), {"type": "json", "title": "Tracking found in page source", "data": out["tracking"]},
                   {"type": "kv", "title": "Not verified", "items": {str(i + 1): x for i, x in enumerate(out["not_verified"])}}]
    return page(request, ctx, "Landing Page Audit", blocks)


@app.api_route("/ga4", methods=["GET", "POST"], response_class=HTMLResponse)
@guarded(admin=True)
async def ga4(request: Request, ctx: Ctx):
    s, e = default_range()
    blocks: list[dict] = [{"type": "form", "action": "/ga4", "submit": "Run report", "fields": [
        {"name": "property_id", "label": "Property ID", "type": "text"}, {"name": "report", "label": "Report", "type": "select", "options": [(r, r) for r in S.GA4_REPORTS]},
        {"name": "start", "label": "Start", "type": "date", "value": s}, {"name": "end", "label": "End", "type": "date", "value": e}]}]
    try:
        props = await run_in_threadpool(S.ga4_properties, ctx.db, ctx.p)
        blocks.append(table([{"account": a.get("displayName"), "property": p.get("property"), "name": p.get("displayName")}
                             for a in props.get("accountSummaries", []) for p in a.get("propertySummaries", [])], title="Properties"))
    except NovaError as err:
        blocks.append({"type": "alert", "level": "warn", "text": err.message})
    if request.method == "POST":
        f = await form(request, ctx)
        out = await run_in_threadpool(S.ga4_report, ctx.db, ctx.p, f["property_id"], f["report"], f["start"], f["end"])
        blocks.append(table(out["rows"], title=f"{out['report']} ({out['row_count']} rows)"))
    return page(request, ctx, "GA4 Integration", blocks)


@app.get("/gtm", response_class=HTMLResponse)
@guarded(admin=True)
async def gtm(request: Request, ctx: Ctx):
    path = request.query_params.get("path", "")
    out = await run_in_threadpool(S.gtm, ctx.db, ctx.p, path)
    items = []
    for key in ("account", "container", "workspace", "tag", "trigger", "variable", "containerVersionHeader"):
        for x in out.get(key, []):
            sub = {"account": "/containers", "container": "/workspaces", "workspace": ""}.get(key)
            if sub is not None and x.get("path"):
                items.append({"href": f"/gtm?path={x['path']}{sub}", "text": f"{key}: {x.get('name')}"})
    if "/workspaces/" in path and path.count("/") == 5:
        items += [{"href": f"/gtm?path={path}/{k}", "text": k} for k in ("tags", "triggers", "variables", "status")]
    return page(request, ctx, "GTM Integration (read-only)", [{"type": "links", "items": items}, {"type": "json", "data": out}])


@app.api_route("/merchant", methods=["GET", "POST"], response_class=HTMLResponse)
@guarded(admin=True)
async def merchant(request: Request, ctx: Ctx):
    blocks: list[dict] = [{"type": "form", "action": "/merchant", "submit": "Read", "fields": [
        {"name": "merchant_id", "label": "Merchant Center ID", "type": "text"},
        {"name": "what", "label": "What", "type": "select", "options": [("products", "Products and item issues"), ("account_issues", "Account issues"), ("data_sources", "Data sources")]}]}]
    if request.method == "POST":
        f = await form(request, ctx)
        out = await run_in_threadpool(S.merchant, ctx.db, ctx.p, f["merchant_id"], f["what"])
        if out.get("issue_summary") is not None:
            blocks.append(table(out["issue_summary"], title="Item issues"))
        blocks.append({"type": "json", "data": {k: v for k, v in out.items() if k != "issue_summary"}})
    return page(request, ctx, "Merchant Center Integration", blocks)


# ------------------------------------------------------------------ plans, approvals, executions
@app.get("/plans", response_class=HTMLResponse)
@guarded()
async def plans(request: Request, ctx: Ctx):
    ids = {a.customer_id for a in C.visible_accounts(ctx.db, ctx.p)}
    status = request.query_params.get("status")
    found = D.newest(ctx.db, D.ChangePlan, D.ChangePlan.created_at, 300, *([D.ChangePlan.status == status] if status else []))
    rows = [{"plan": r.id, "account": r.account_id, "status": r.status, "operations": len(r.plan_json["operations"]), "permissions": ", ".join(r.plan_json["required_permissions"]),
             "created_by": r.created_by, "created": dt.datetime.fromtimestamp(r.created_at).isoformat(timespec="minutes")} for r in found if r.account_id in ids]
    return page(request, ctx, "Plans", [{"type": "links", "items": [{"href": f"/plans?status={s}", "text": s} for s in ("ready", "approved", "draft", "succeeded", "outcome_unknown", "failed", "rejected", "cancelled")]},
                                                     table(rows), *[{"type": "link", "href": f"/plans/{r['plan']}", "text": f"Review {r['plan'][:8]} ({r['status']})"} for r in rows[:50]]])


@app.get("/plans/{pid}", response_class=HTMLResponse)
@guarded()
async def plan_detail(request: Request, ctx: Ctx, pid: str):
    pv = E.preview_plan(ctx.db, ctx.p, pid)
    plan = pv["plan"]
    blocks: list[dict] = [{"type": "print"}, {"type": "kv", "items": {"Status": pv["status"], "Account": f"{plan['account']['name']} ({plan['account']['customer_id']}) {plan['account']['currency']}",
                                                                      "Plan hash": pv["plan_hash"], "Required permissions": ", ".join(plan["required_permissions"]),
                                                                      "Needs approval": pv["needs_human_approval"], "Expires": plan["expires_at"], "Created by": plan["owner"]}}]
    for w in pv["warnings"]:
        blocks.append({"type": "alert", "level": "warn", "text": w})
    for o in plan["operations"]:
        blocks.append({"type": "operation", "o": o})
    if pv["validation"]:
        blocks.append({"type": "json", "title": "Validation", "data": pv["validation"]})
    if ctx.p.is_admin and pv["status"] == "ready":
        blocks.append({"type": "form", "action": f"/plans/{pid}/decide", "submit": "Submit decision", "fields": [
            {"name": "plan_hash", "type": "hidden", "value": pv["plan_hash"]},
            {"name": "decision", "label": "Decision", "type": "select", "options": [("approved", "Approve"), ("rejected", "Reject")]},
            {"name": "confirm", "label": "Type APPROVE to approve (not needed to reject)", "type": "text"},
            {"name": "comment", "label": "Comment", "type": "text"}]})
    if ctx.p.is_admin and pv["status"] in ("draft", "validation_failed"):
        blocks.append({"type": "buttons", "items": [{"action": f"/plans/{pid}/validate", "text": "Validate with Google"}]})
    if ctx.p.is_admin and (pv["status"] == "approved" or (pv["status"] == "ready" and not pv["needs_human_approval"])):
        blocks.append({"type": "buttons", "items": [{"action": f"/plans/{pid}/execute", "text": "Execute now", "danger": True}]})
    if ctx.p.is_admin and pv["status"] in ("draft", "ready", "validation_failed", "approved"):
        blocks.append({"type": "buttons", "items": [{"action": f"/plans/{pid}/cancel", "text": "Cancel plan"}]})
    if pv["status"] in ("succeeded", "partially_succeeded", "failed", "outcome_unknown", "running"):
        blocks.append({"type": "json", "title": "Execution", "data": E.operation_status(ctx.db, ctx.p, pid)})
        if ctx.p.is_admin:
            blocks.append({"type": "buttons", "items": [{"action": f"/plans/{pid}/reconcile", "text": "Reconcile with Google"}]})
    return page(request, ctx, f"Plan {pid[:8]}", blocks)


@app.post("/plans/{pid}/decide")
@guarded(admin=True, mfa=True)
async def plan_decide(request: Request, ctx: Ctx, pid: str):
    f = await form(request, ctx)
    if f.get("decision") == "approved" and f.get("confirm") != "APPROVE":
        raise NovaError("confirm_required", "Type APPROVE exactly to approve.", 400)
    E.decide_plan(ctx.db, ctx.p, pid, f.get("decision", ""), f.get("plan_hash", ""), f.get("comment", ""))
    return RedirectResponse(f"/plans/{pid}", 303)


@app.post("/plans/{pid}/{action}")
@guarded(admin=True)
async def plan_action(request: Request, ctx: Ctx, pid: str, action: str):
    await form(request, ctx)
    if action == "validate":
        await run_in_threadpool(E.validate_plan, ctx.db, ctx.p, pid)
    elif action == "execute":
        require_admin(ctx, mfa=True)
        await run_in_threadpool(E.execute_plan, ctx.db, ctx.p, pid)
    elif action == "cancel":
        E.cancel_plan(ctx.db, ctx.p, pid)
    elif action == "reconcile":
        await run_in_threadpool(E.reconcile_plan, ctx.db, ctx.p, pid)
    else:
        raise NovaError("not_found", "Unknown action.", 404)
    return RedirectResponse(f"/plans/{pid}", 303)


@app.get("/executions", response_class=HTMLResponse)
@guarded()
async def executions(request: Request, ctx: Ctx):
    ids = {a.customer_id for a in C.visible_accounts(ctx.db, ctx.p)}
    rows = []
    account_of = dict(ctx.db.execute(select(D.ChangePlan.id, D.ChangePlan.account_id)).all())
    for ex in D.newest(ctx.db, D.Execution, D.Execution.started_at, 300):
        if account_of[ex.plan_id] in ids:
            rows.append({"plan": ex.plan_id, "account": account_of[ex.plan_id], "status": ex.status, "by": ex.executed_by, "started": dt.datetime.fromtimestamp(ex.started_at).isoformat(timespec="seconds"),
                         "request_id": ex.request_id, "succeeded": (ex.report_json or {}).get("succeeded"), "uncertain": (ex.report_json or {}).get("uncertain")})
    return page(request, ctx, "Execution History", [table(rows)])


# ------------------------------------------------------------------ alerts, monitoring, scheduled reports
@app.get("/alerts", response_class=HTMLResponse)
@guarded()
async def alerts(request: Request, ctx: Ctx):
    rows = A.list_alerts(ctx.db, ctx.p, include_resolved=request.query_params.get("all") == "1")
    blocks: list[dict] = [{"type": "links", "items": [{"href": "/alerts", "text": "Open"}, {"href": "/alerts?all=1", "text": "Include resolved"}]}, table(rows)]
    for r in rows[:50]:
        if not r["acknowledged_at"] and not r["resolved_at"]:
            blocks.append({"type": "buttons", "label": r["title"], "items": [{"action": f"/alerts/{r['id']}/ack", "text": "Acknowledge"}]})
    return page(request, ctx, "Alerts", blocks)


@app.post("/alerts/{aid}/ack")
@guarded()
async def alert_ack(request: Request, ctx: Ctx, aid: int):
    await form(request, ctx)
    A.acknowledge_alert(ctx.db, ctx.p, aid)
    return RedirectResponse("/alerts", 303)


MONITOR_KINDS = ["zero_conversions", "disapproved_ads", "no_impressions", "no_clicks", "spend_spike", "cpc_spike", "budget_exhausted", "low_impression_share", "conversion_drop", "account_access"]


@app.get("/monitoring", response_class=HTMLResponse)
@guarded()
async def monitoring(request: Request, ctx: Ctx):
    A.ensure_default_rules(ctx.db)
    rows = [{"id": r.id, "kind": r.kind, "account": r.account_id or "all", "params": json.dumps(r.params), "frequency": r.frequency, "severity": r.severity,
             "email": r.email, "enabled": r.enabled, "auto_pause_draft": r.auto_pause} for r in ctx.db.scalars(select(D.MonitoringRule))]
    blocks: list[dict] = [{"type": "kv", "items": {"Last run": json.dumps(D.get_setting(ctx.db, "monitor_last_run")),
                                                  "Auto-pause drafting (global)": "allowed" if D.get_setting(ctx.db, "allow_auto_pause") else "disabled (default)"}},
                          table(rows)]
    if ctx.p.is_admin:
        blocks.append({"type": "form", "action": "/monitoring/add", "submit": "Add rule", "fields": [
            {"name": "kind", "label": "Kind", "type": "select", "options": [(k, k) for k in MONITOR_KINDS]},
            {"name": "account_id", "label": "Account (blank = all allowed)", "type": "text"}, {"name": "params", "label": "Thresholds JSON", "type": "text", "value": "{}"},
            {"name": "frequency", "label": "Frequency", "type": "select", "options": [(f, f) for f in ("hourly", "daily", "weekly", "monthly")]},
            {"name": "severity", "label": "Severity", "type": "select", "options": [(s, s) for s in ("high", "medium", "low")]},
            {"name": "email", "label": "Email (optional)", "type": "email"}, {"name": "auto_pause", "label": "Draft a pause plan when it fires", "type": "checkbox", "value": "on"}]})
        for r in rows:
            blocks.append({"type": "buttons", "label": f"{r['kind']} ({r['account']})", "items": [{"action": f"/monitoring/{r['id']}/toggle", "text": "Disable" if r["enabled"] else "Enable"},
                                                                                              {"action": f"/monitoring/{r['id']}/delete", "text": "Delete", "danger": True}]})
        blocks.append({"type": "buttons", "items": [{"action": "/monitoring/run", "text": "Run monitors now"}]})
    return page(request, ctx, "Monitoring", blocks)


@app.post("/monitoring/run")
@guarded(admin=True)
async def monitoring_run(request: Request, ctx: Ctx):
    await form(request, ctx)
    out = await run_in_threadpool(A.run_monitors, ctx.db)
    return page(request, ctx, "Monitors run", [{"type": "json", "data": out}, {"type": "link", "href": "/alerts", "text": "View alerts"}])


@app.post("/monitoring/{rid}/{action}")
@guarded(admin=True)
async def monitoring_action(request: Request, ctx: Ctx, rid: str, action: str):
    await form(request, ctx)
    if action not in ("toggle", "delete"):
        raise NovaError("not_found", "Unknown action.", 404)
    r = ctx.db.get(D.MonitoringRule, rid)
    if r is None:
        raise NovaError("not_found", "No such rule.", 404)
    if action == "toggle":
        r.enabled = not r.enabled
    elif action == "delete":
        ctx.db.delete(r)
    D.audit(ctx.db, "user", ctx.user.email, f"monitor_rule_{action}", target=rid)
    return RedirectResponse("/monitoring", 303)


@app.post("/monitoring/add")
@guarded(admin=True)
async def monitoring_add(request: Request, ctx: Ctx):
    f = await form(request, ctx)
    if f.get("kind") not in MONITOR_KINDS:
        raise NovaError("invalid_input", "Unknown rule kind.", 400)
    try:
        params = json.loads(f.get("params") or "{}")
        assert isinstance(params, dict)
    except (ValueError, AssertionError) as e:
        raise NovaError("invalid_input", "Thresholds must be a JSON object.", 400) from e
    ctx.db.add(D.MonitoringRule(kind=f["kind"], account_id=C.cid_of(f["account_id"]) if f.get("account_id") else None, params=params,
                                frequency=f.get("frequency", "daily"), severity=f.get("severity", "medium"), email=f.get("email") or None, auto_pause=f.get("auto_pause") == "on"))
    D.audit(ctx.db, "user", ctx.user.email, "monitor_rule_added", detail={"kind": f["kind"]})
    return RedirectResponse("/monitoring", 303)


@app.get("/scheduled", response_class=HTMLResponse)
@guarded()
async def scheduled(request: Request, ctx: Ctx):
    rows = [{"id": j.id, "kind": j.kind, "account": j.account_id, "params": json.dumps(j.params), "frequency": j.frequency, "email": j.email, "enabled": j.enabled,
             "last_run": j.last_run_at, "last_status": j.last_status} for j in ctx.db.scalars(select(D.ScheduledJob))]
    blocks: list[dict] = [table(rows)]
    if ctx.p.is_admin:
        blocks.append({"type": "form", "action": "/scheduled/add", "submit": "Schedule", "fields": [
            {"name": "kind", "label": "Kind", "type": "select", "options": [("report", "Report (CSV by email)"), ("audit", "Audit"), ("optimisation", "Optimisation analysis")]},
            {"name": "account_id", "label": "Account", "type": "select", "options": _account_options(ctx)},
            {"name": "report", "label": "Report name (for kind=report)", "type": "text", "value": "campaign"},
            {"name": "frequency", "label": "Frequency", "type": "select", "options": [(f, f) for f in ("daily", "weekly", "monthly")]},
            {"name": "email", "label": "Email", "type": "email"}]})
        for r in rows:
            blocks.append({"type": "buttons", "label": f"{r['kind']} {r['account']}", "items": [{"action": f"/scheduled/{r['id']}/delete", "text": "Delete", "danger": True}]})
    return page(request, ctx, "Scheduled Reports", blocks)


@app.post("/scheduled/add")
@guarded(admin=True)
async def scheduled_add(request: Request, ctx: Ctx):
    f = await form(request, ctx)
    if f.get("kind") not in ("report", "audit", "optimisation"):
        raise NovaError("invalid_input", "Unknown job kind.", 400)
    C.resolve_account(ctx.db, ctx.p, f.get("account_id", ""))
    ctx.db.add(D.ScheduledJob(kind=f["kind"], account_id=C.cid_of(f["account_id"]), params={"report": f.get("report") or "campaign"},
                              frequency=f.get("frequency", "weekly"), email=f.get("email") or None))
    return RedirectResponse("/scheduled", 303)


@app.post("/scheduled/{jid}/delete")
@guarded(admin=True)
async def scheduled_delete(request: Request, ctx: Ctx, jid: str):
    await form(request, ctx)
    j = ctx.db.get(D.ScheduledJob, jid)
    if j:
        ctx.db.delete(j)
    return RedirectResponse("/scheduled", 303)


# ------------------------------------------------------------------ MCP tools, AI access, usage, logs
@app.get("/tools", response_class=HTMLResponse)
@guarded()
async def tools(request: Request, ctx: Ctx):
    from .mcp_server import CATALOGUE, tool_enabled
    by_ns: dict[str, list] = {}
    for name, meta in sorted(CATALOGUE.items()):
        by_ns.setdefault(meta["namespace"], []).append((name, meta))
    blocks: list[dict] = [{"type": "text", "text": f"{len(CATALOGUE)} tools. read = reads only; draft = creates plans (Google sees only validate_only); apply = executes approved plans. No tool can approve plans or change security settings."}]
    for ns, items in by_ns.items():
        cat = ctx.db.get(D.ToolSetting, f"category:{ns}")
        blocks.append({"type": "toolgroup", "ns": ns, "enabled": cat is None or cat.enabled, "admin": ctx.p.is_admin,
                       "tools": [{"name": n, "scope": m["scope"], "description": m["description"], "enabled": tool_enabled(ctx.db, n)} for n, m in items]})
    return page(request, ctx, "MCP Tools", blocks)


@app.post("/tools/toggle")
@guarded(admin=True)
async def tools_toggle(request: Request, ctx: Ctx):
    f = await form(request, ctx)
    from .mcp_server import CATALOGUE
    name = f.get("name", "")
    if name not in CATALOGUE and not (name.startswith("category:") and any(m["namespace"] == name[9:] for m in CATALOGUE.values())):
        raise NovaError("not_found", "Unknown tool.", 404)
    row = ctx.db.get(D.ToolSetting, name) or D.ToolSetting(name=name, enabled=True)
    row.enabled, row.updated_at = not row.enabled, D.now()
    ctx.db.add(row)
    D.audit(ctx.db, "user", ctx.user.email, "tool_toggled", target=name, detail={"enabled": row.enabled})
    return RedirectResponse("/tools", 303)


@app.get("/tokens", response_class=HTMLResponse)
@guarded(admin=True)
async def tokens(request: Request, ctx: Ctx):
    rows = [{"id": t.id, "label": t.label, "scopes": ", ".join(t.scopes), "accounts": ", ".join(t.accounts) if t.accounts else "all allowed",
             "expires": dt.datetime.fromtimestamp(t.expires_at).date().isoformat(), "revoked": bool(t.revoked_at), "last_used": t.last_used_at}
            for t in ctx.db.scalars(select(D.ApiToken).where(D.ApiToken.grant_id.is_(None)).order_by(D.ApiToken.created_at.desc()))]
    grants: dict[str, D.ApiToken] = {}
    for t in ctx.db.scalars(select(D.ApiToken).where(D.ApiToken.grant_id.is_not(None)).order_by(D.ApiToken.created_at.desc())):
        grants.setdefault(t.grant_id, t)  # newest access token of each OAuth connection
    apps = [{"id": t.id, "app": t.label.removeprefix("OAuth: "), "scopes": ", ".join(t.scopes), "accounts": ", ".join(t.accounts) if t.accounts else "all allowed",
             "connected": "revoked" if t.revoked_at else "active", "last_used": dt.datetime.fromtimestamp(t.last_used_at).strftime("%d %b %H:%M") if t.last_used_at else "",
             "revoked": bool(t.revoked_at)} for t in grants.values()]
    blocks = [{"type": "text", "text": f"MCP endpoint: {get_settings().public_origin.rstrip('/')}/mcp  (header: Authorization: Bearer <token>). Tokens are shown once and stored only as hashes."},
              table(apps, title="Connected apps (OAuth, e.g. Claude connectors)"),
              *[{"type": "buttons", "label": a["app"], "items": [{"action": f"/tokens/{a['id']}/revoke", "text": "Disconnect", "danger": True}]} for a in apps if not a["revoked"]],
              table(rows, title="Pasted API tokens"),
              {"type": "form", "action": "/tokens/create", "submit": "Create token", "fields": [
                  {"name": "label", "label": "Label (e.g. Claude Desktop)", "type": "text"},
                  {"name": "scopes", "label": "read", "type": "checkbox", "value": "read", "checked": True},
                  {"name": "scopes", "label": "draft (create plans)", "type": "checkbox", "value": "draft"},
                  {"name": "scopes", "label": "apply (execute approved plans)", "type": "checkbox", "value": "apply"},
                  {"name": "accounts", "label": "Restrict to account IDs (comma separated, blank = all allowed)", "type": "text"},
                  {"name": "days", "label": "Valid for days", "type": "text", "value": "90"}]}]
    for r in rows:
        if not r["revoked"]:
            blocks.append({"type": "buttons", "label": r["label"], "items": [{"action": f"/tokens/{r['id']}/revoke", "text": "Revoke", "danger": True}]})
    return page(request, ctx, "AI Access", blocks)


@app.post("/tokens/create")
@guarded(admin=True, mfa=True)
async def token_create(request: Request, ctx: Ctx):
    f = await form(request, ctx)
    scopes = f.get("scopes") or ["read"]
    scopes = sorted({s for s in (scopes if isinstance(scopes, list) else [scopes]) if s in ("read", "draft", "apply")} | {"read"})
    accounts = [C.cid_of(a) for a in (f.get("accounts") or "").split(",") if a.strip()] or None
    days = max(1, min(int(f.get("days") or 90), 365))
    token, h = new_api_token()
    ctx.db.add(D.ApiToken(token_hash=h, label=(f.get("label") or "MCP client")[:128], scopes=scopes, accounts=accounts, expires_at=D.now() + days * 86400))
    D.audit(ctx.db, "user", ctx.user.email, "token_created", detail={"scopes": scopes, "accounts": accounts})
    return page(request, ctx, "Token created", [{"type": "alert", "level": "ok", "text": "Copy this token now. It will not be shown again."},
                                                {"type": "kv", "items": {"Token": token, "Scopes": ", ".join(scopes)}}])


@app.post("/tokens/{tid}/revoke")
@guarded(admin=True)
async def token_revoke(request: Request, ctx: Ctx, tid: str):
    await form(request, ctx)
    t = ctx.db.get(D.ApiToken, tid)
    if t:
        if t.grant_id:
            from .oauth_server import revoke_grant
            revoke_grant(ctx.db, t.grant_id)  # the whole OAuth connection: access and refresh tokens
        t.revoked_at = D.now()
        D.audit(ctx.db, "user", ctx.user.email, "token_revoked", target=tid, detail={"grant": t.grant_id})
    return RedirectResponse("/tokens", 303)


@app.get("/oauth/consent", response_class=HTMLResponse)
@guarded(admin=True, mfa=True)
async def oauth_consent(request: Request, ctx: Ctx):
    from urllib.parse import urlsplit
    from .oauth_server import SCOPES, load_pending
    req = request.query_params.get("req", "")
    found = load_pending(ctx.db, req)
    if found is None:
        raise NovaError("expired", "This connection request expired or was already used. Start again from the AI app.", 400)
    row, client = found
    redirect = urlsplit(row.params["redirect_uri"])
    requested = row.params.get("scopes") or SCOPES
    # (title, what it allows, risk level used for the badge colour)
    info = {"read": ("Read", "See accounts, campaigns, reports and audits. Changes nothing.", "low"),
            "draft": ("Write (draft)", "Create change plans. Nothing goes live until an administrator approves the plan.", "medium"),
            "apply": ("Apply (live changes)", "Run approved plans in Google Ads, including pausing or removing campaigns, ads and keywords.", "high")}
    accounts = [{"id": a.customer_id, "name": a.name or a.customer_id, "search": f"{a.name or ''} {a.customer_id}".lower()}
                for a in C.visible_accounts(ctx.db, ctx.p) if a.allowed]
    resp = page(request, ctx, "Connect an AI app", [
        {"type": "alert", "level": "warn", "text": f"{client.client_name or 'An app'} wants access to your Google Ads platform. Only continue if you started this connection yourself."},
        {"type": "kv", "items": {"App": client.client_name or client.client_id, "Returns to": redirect.netloc, "Requested": ", ".join(requested)}},
        {"type": "consent", "req": req, "accounts": accounts,
         "scopes": [{"value": s, "title": info[s][0], "desc": info[s][1], "risk": info[s][2]} for s in SCOPES if s in requested]}])
    resp.headers["Content-Security-Policy"] = csp(f"{redirect.scheme}://{redirect.netloc}")  # the browser must be allowed to return to the app
    return resp


@app.post("/oauth/consent")
@guarded(admin=True, mfa=True)
async def oauth_consent_submit(request: Request, ctx: Ctx):
    from .oauth_server import decide
    f = await form(request, ctx)
    as_list = lambda v: v if isinstance(v, list) else ([v] if v else [])  # noqa: E731
    allowed = {a.customer_id for a in C.visible_accounts(ctx.db, ctx.p) if a.allowed}
    accounts = [a for a in as_list(f.get("accounts")) if a in allowed]  # never more than AI access ON allows
    try:
        url = decide(ctx.db, f.get("req", ""), f.get("decision") == "allow", as_list(f.get("scopes")), accounts or None, ctx.user.email)
    except ValueError as e:
        raise NovaError("expired", str(e), 400) from e
    return RedirectResponse(url, 303)


@app.get("/usage", response_class=HTMLResponse)
@guarded(admin=True)
async def usage(request: Request, ctx: Ctx):
    since = (dt.date.today() - dt.timedelta(days=30)).isoformat()
    rows = [{"day": u.day, "metric": u.metric, "value": u.value} for u in ctx.db.scalars(select(D.ApiUsage).where(D.ApiUsage.day >= since).order_by(D.ApiUsage.day.desc()))]
    s = get_settings()
    return page(request, ctx, "API Usage", [{"type": "kv", "items": {"Google Ads daily call budget": s.google_ads_calls_per_day, "MCP daily call budget": s.mcp_calls_per_day,
                                                                      "Row cap per query": s.max_rows_per_query, "API version": s.google_ads_api_version}}, table(rows)])


@app.get("/logs", response_class=HTMLResponse)
@guarded(admin=True)
async def logs(request: Request, ctx: Ctx):
    q = select(D.AuditLog).order_by(D.AuditLog.id.desc()).limit(500)
    if request.query_params.get("errors") == "1":
        q = q.where(D.AuditLog.outcome != "ok")
    rows = [{"time": dt.datetime.fromtimestamp(l.ts).isoformat(timespec="seconds"), "actor": f"{l.actor_type}:{l.actor_id}", "action": l.action, "target": l.target,
             "outcome": l.outcome, "detail": json.dumps(l.detail) if l.detail else ""} for l in ctx.db.scalars(q)]
    return page(request, ctx, "Logs", [{"type": "links", "items": [{"href": "/logs", "text": "All"}, {"href": "/logs?errors=1", "text": "Errors and denials"}]}, table(rows)])


# ------------------------------------------------------------------ security, users, settings
SECURITY_SETTINGS = [("global_stop", "Emergency stop (blocks every account change)", "bool"), ("require_human_approval", "Require administrator approval for every plan", "bool"),
                     ("max_daily_budget_micros", "Global maximum daily budget per budget (amount, blank = none)", "money"),
                     ("max_budget_increase_pct", "Maximum budget increase per plan (%)", "int"), ("allow_auto_pause", "Allow monitoring rules to DRAFT pause plans", "bool"),
                     ("approval_valid_hours", "Approval validity (hours)", "int"), ("plan_valid_hours", "Plan validity (hours)", "int")]


@app.get("/security", response_class=HTMLResponse)
@guarded(admin=True)
async def security(request: Request, ctx: Ctx):
    fields = []
    for name, label, kind in SECURITY_SETTINGS:
        v = D.get_setting(ctx.db, name)
        if kind == "bool":
            fields.append({"name": name, "label": label, "type": "checkbox", "value": "on", "checked": bool(v)})
        else:
            fields.append({"name": name, "label": label, "type": "text", "value": (S.decimal_str(v) if kind == "money" and v else (v if v is not None else ""))})
    return page(request, ctx, "Security Settings", [
        {"type": "text", "text": "Every change is written to the audit log."},
        {"type": "form", "action": "/security", "submit": "Save", "fields": fields},
        {"type": "kv", "title": "Your MFA", "items": {"Enabled": ctx.user.mfa_enabled, "This session verified": ctx.session.mfa_passed}},
        {"type": "links", "items": [{"href": "/mfa", "text": "Turn MFA on or off"}, {"href": "/password", "text": "Change password"}]},
        {"type": "kv", "title": "Secrets (values are never shown)", "items": {n: ("set" if getattr(get_settings(), n) else "MISSING") for n in
                                                                                ("token_encryption_key", "token_encryption_key_previous", "plan_signing_key", "session_secret", "google_client_id", "google_client_secret")}}])


@app.post("/security")
@guarded(admin=True, mfa=True)
async def security_save(request: Request, ctx: Ctx):
    f = await form(request, ctx)
    changes = {}
    for name, _, kind in SECURITY_SETTINGS:
        if kind == "bool":
            v: Any = f.get(name) == "on"
        elif kind == "money":
            v = S.money_micros(f[name]) if f.get(name) else None
        else:
            v = int(f[name]) if str(f.get(name) or "").isdigit() else D.DEFAULT_SETTINGS[name]
        if v != D.get_setting(ctx.db, name):
            changes[name] = v
            D.set_setting(ctx.db, name, v, ctx.user.email)
    D.audit(ctx.db, "user", ctx.user.email, "security_settings", detail=changes)
    return RedirectResponse("/security", 303)


@app.get("/users", response_class=HTMLResponse)
@guarded(admin=True)
async def users(request: Request, ctx: Ctx):
    roles = {r.id: r.name for r in ctx.db.scalars(select(D.Role))}
    rows = [{"id": u.id, "email": u.email, "role": roles.get(u.role_id), "mfa": u.mfa_enabled, "status": u.status, "last_login": u.last_login_at,
             "accounts": ", ".join(f"{a.customer_id}:{a.level}" for a in ctx.db.scalars(select(D.UserAccountAccess).where(D.UserAccountAccess.user_id == u.id)))}
            for u in ctx.db.scalars(select(D.User))]
    return page(request, ctx, "Users", [table(rows),
                                         {"type": "form", "action": "/users/create", "submit": "Create user", "fields": [
                                             {"name": "email", "label": "Email", "type": "email"}, {"name": "password", "label": "Initial password (12+)", "type": "password"},
                                             {"name": "role", "label": "Role", "type": "select", "options": [(n, n) for n in ("viewer", "analyst", "administrator")]},
                                             {"name": "accounts", "label": "Account access for non-admins (ID:read|draft, comma separated)", "type": "text"}]}])


@app.post("/users/create")
@guarded(admin=True, mfa=True)
async def users_create(request: Request, ctx: Ctx):
    f = await form(request, ctx)
    role = ctx.db.scalar(select(D.Role).where(D.Role.name == f.get("role")))
    if role is None:
        raise NovaError("invalid_input", "Unknown role.", 400)
    u = D.User(email=f.get("email", "").strip().lower(), password_hash=hash_password(f.get("password", "")), role_id=role.id)
    ctx.db.add(u)
    ctx.db.flush()
    for part in (f.get("accounts") or "").split(","):
        if ":" in part:
            cid, level = part.split(":", 1)
            if level.strip() not in ("read", "draft"):
                raise NovaError("invalid_input", "Account level is read or draft.", 400)
            ctx.db.add(D.UserAccountAccess(user_id=u.id, customer_id=C.cid_of(cid), level=level.strip()))
    D.audit(ctx.db, "user", ctx.user.email, "user_created", target=u.email, detail={"role": role.name})
    return RedirectResponse("/users", 303)


@app.api_route("/settings", methods=["GET", "POST"], response_class=HTMLResponse)
@guarded(admin=True)
async def settings_page(request: Request, ctx: Ctx):
    if request.method == "POST":
        f = await form(request, ctx)
        D.set_setting(ctx.db, "alert_email", (f.get("alert_email") or "").strip() or None, ctx.user.email)
        return RedirectResponse("/settings", 303)
    s = get_settings()
    return page(request, ctx, "General Settings", [
        {"type": "form", "action": "/settings", "submit": "Save", "fields": [{"name": "alert_email", "label": "Default alert email", "type": "email", "value": D.get_setting(ctx.db, "alert_email") or ""}]},
        {"type": "kv", "title": "Diagnostics", "items": {"Environment": s.environment, "Public origin": s.public_origin, "Google Ads API": s.google_ads_api_version,
                                                         "Database": s.database_url.split("://")[0], "SMTP": "configured" if s.smtp_host else "not configured",
                                                         "Problems": "; ".join(s.problems()) or "none"}}])
