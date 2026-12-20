"""Who is calling (Principal), which account they may touch, Google connections, discovery and Google OAuth.

Port of src/ads/accounts.ts and src/google/oauth.ts, with two fixes from the migration report:
W3 - the Google connection is always taken from the account row (never "the first active connection");
W4 - the full manager path is stored for nested managers.
"""
from __future__ import annotations

import base64
import hashlib
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import db as D
from .ads_client import AdsApi, GoogleAdsApi
from .config import NovaError, get_settings
from .gaql import customer_id as cid_of
from .security import random_token, seal, sha256_hex, unseal

SCOPE_SETS = {
    "ads": ["https://www.googleapis.com/auth/adwords"],
    "ga4": ["https://www.googleapis.com/auth/analytics.readonly"],
    "gtm": ["https://www.googleapis.com/auth/tagmanager.readonly"],
    "merchant": ["https://www.googleapis.com/auth/content"],
}
GOOGLE_AUTH = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN = "https://oauth2.googleapis.com/token"
GOOGLE_REVOKE = "https://oauth2.googleapis.com/revoke"
GOOGLE_USERINFO = "https://openidconnect.googleapis.com/v1/userinfo"


@dataclass(frozen=True)
class Principal:
    kind: str  # user | token | stdio | system
    id: str
    label: str
    scopes: frozenset[str] = frozenset()
    accounts: frozenset[str] | None = None  # None = every account the administrator allowed
    is_admin: bool = False
    account_levels: dict[str, str] = field(default_factory=dict, compare=False, hash=False)  # non-admin dashboard users

    @property
    def actor(self) -> str:
        return f"{self.kind}:{self.label}"

    @property
    def actor_type(self) -> str:
        return "user" if self.kind == "user" else ("system" if self.kind == "system" else "mcp")


SYSTEM = Principal("system", "system", "scheduler", frozenset({"read", "draft"}), None, True)
_LEVELS = {"read": 1, "draft": 2, "apply": 3, "approve": 3}


def require_scope(p: Principal, scope: str) -> None:
    if not p.is_admin and scope not in p.scopes:
        raise NovaError("forbidden", f"This credential lacks the {scope} permission.", 403)


# ------------------------------------------------------------------ accounts (BOLA boundary)
def resolve_account(db: Session, p: Principal, account_id: object, scope: str = "read") -> D.AdsAccount:
    cid = cid_of(account_id)
    require_scope(p, scope)
    row = db.get(D.AdsAccount, cid)
    if row is None:
        raise NovaError("account_not_found", "Unknown account. Run discovery or add the account in the dashboard.", 404)
    if p.kind in ("token", "stdio"):
        if not row.allowed:
            raise NovaError("account_not_allowed", "The administrator has not allowed AI access to this account.", 403)
        if p.accounts is not None and cid not in p.accounts:
            raise NovaError("account_not_allowed", "This credential is not allowed to use this account.", 403)
    elif p.kind == "user" and not p.is_admin:
        level = p.account_levels.get(cid)
        if not level or _LEVELS[level] < _LEVELS.get(scope, 1):
            raise NovaError("account_not_allowed", "Your user has no access to this account at this level.", 403)
    if not row.connection_id:
        raise NovaError("not_connected", "This account has no Google connection. Connect Google and run discovery.", 409)
    return row


def visible_accounts(db: Session, p: Principal) -> list[D.AdsAccount]:
    rows = list(db.scalars(select(D.AdsAccount).order_by(D.AdsAccount.manager.desc(), D.AdsAccount.name)))
    if p.is_admin and p.kind in ("user", "system"):
        return rows
    if p.kind == "user":
        return [r for r in rows if r.customer_id in p.account_levels]
    return [r for r in rows if r.allowed and (p.accounts is None or r.customer_id in p.accounts)]


def identity(a: D.AdsAccount) -> dict[str, Any]:
    return {"customer_id": a.customer_id, "name": a.name, "currency": a.currency, "timezone": a.timezone, "manager": bool(a.manager),
            "status": a.status, "login_customer_id": a.login_customer_id, "manager_path": a.manager_path or []}


# ------------------------------------------------------------------ Google Ads client factory
_factory: Callable[[Session, str, str | None], AdsApi] | None = None


def set_ads_factory(fn: Callable[[Session, str, str | None], AdsApi] | None) -> None:
    """Tests install a fake Google here. Production leaves it unset."""
    global _factory
    _factory = fn


def refresh_token_for(db: Session, connection_id: str) -> str:
    tok = db.get(D.OAuthToken, (connection_id, "refresh"))
    conn = db.get(D.GoogleConnection, connection_id)
    if tok is None or conn is None or conn.status == "revoked":
        raise NovaError("not_connected", "This Google connection is missing or revoked. Reconnect Google.", 409)
    return unseal(tok.sealed, f"refresh:{connection_id}")


def ads_client(db: Session, connection_id: str, login_customer_id: str | None = None) -> AdsApi:
    if _factory is not None:
        return _factory(db, connection_id, login_customer_id)
    limit = get_settings().google_ads_calls_per_day

    def meter(metric: str) -> None:
        if D.add_usage(db, metric) > limit:
            raise NovaError("quota_soft_limit", f"The platform's daily Google Ads call budget ({limit}) is used up. It resets at 00:00 UTC.", 429)

    def on_auth_failure(code: str) -> None:
        conn = db.get(D.GoogleConnection, connection_id)
        if conn is not None:
            conn.status, conn.last_error = "error", code

    return GoogleAdsApi(refresh_token_for(db, connection_id), login_customer_id, meter, on_auth_failure)


def ads_for(db: Session, account: D.AdsAccount) -> AdsApi:
    return ads_client(db, account.connection_id or "", account.login_customer_id)


# ------------------------------------------------------------------ discovery
IDENTITY_QUERY = ("SELECT customer.id, customer.descriptive_name, customer.currency_code, customer.time_zone, customer.manager, "
                  "customer.status, customer.test_account FROM customer LIMIT 1")
HIERARCHY_QUERY = ("SELECT customer_client.id, customer_client.descriptive_name, customer_client.currency_code, customer_client.time_zone, "
                   "customer_client.manager, customer_client.status, customer_client.level, customer_client.client_customer "
                   "FROM customer_client WHERE customer_client.status != 'CANCELED' LIMIT 20000")


def discover_accounts(db: Session, connection_id: str, actor: str = "user") -> dict[str, Any]:
    """Finds every account reachable directly and through managers. New accounts start with AI access OFF."""
    root_api = ads_client(db, connection_id, None)
    roots = root_api.list_accessible_customers()
    found: dict[str, dict[str, Any]] = {}
    errors: list[dict] = []
    links: list[tuple[str, str, int]] = []
    for root in roots:
        try:
            r = root_api.search(root, IDENTITY_QUERY, 1)
            c = (r.rows[0] if r.rows else {}).get("customer")
            if not c:
                continue
            is_mgr = bool(c.get("manager"))
            found.setdefault(root, dict(name=c.get("descriptive_name") or "Unnamed account", currency=c.get("currency_code"),
                                        timezone=c.get("time_zone"), manager=is_mgr, status=c.get("status", "UNKNOWN"),
                                        login=None, path=[]))
            if is_mgr:
                h = ads_client(db, connection_id, root).search(root, HIERARCHY_QUERY, 20000, login_customer_id=root)
                for row in h.rows:
                    cc = row.get("customer_client", {})
                    child = str(cc.get("id", ""))
                    if len(child) != 10 or child == root:
                        continue
                    level = int(cc.get("level", 1))
                    links.append((root, child, level))
                    prev = found.get(child)
                    # Prefer a manager route (carries login-customer-id) and the shallowest one.
                    if prev is None or prev["login"] is None or prev.get("level", 99) > level:
                        found[child] = dict(name=cc.get("descriptive_name") or "Unnamed account", currency=cc.get("currency_code"),
                                            timezone=cc.get("time_zone"), manager=bool(cc.get("manager")), status=cc.get("status", "UNKNOWN"),
                                            login=root, path=[root], level=level)
                if h.truncated:
                    errors.append({"account_id": root, "code": "discovery_truncated"})
        except NovaError as e:
            if e.code in ("credentials_expired", "quota_soft_limit"):
                raise
            errors.append({"account_id": root, "code": e.code, "request_id": e.request_id})
    t = D.now()
    for cid, a in found.items():
        row = db.get(D.AdsAccount, cid)
        if row is None:
            row = D.AdsAccount(customer_id=cid, allowed=False)
            db.add(row)
        row.connection_id, row.name, row.currency, row.timezone = connection_id, a["name"], a["currency"], a["timezone"]
        row.manager, row.status, row.login_customer_id, row.manager_path = a["manager"], a["status"], a["login"], a["path"]
        row.discovered_at, row.updated_at = t, t
    for mgr, child, level in links:
        link = db.get(D.ManagerLink, (mgr, child))
        if link is None:
            db.add(D.ManagerLink(manager_id=mgr, client_id=child, level=level, connection_id=connection_id, updated_at=t))
        else:
            link.level, link.updated_at = level, t
    D.audit(db, "user", actor, "discover_accounts", target=connection_id, detail={"discovered": len(found), "errors": len(errors)})
    return {"discovered": len(found), "errors": errors, "roots": len(roots)}


def refresh_identity(db: Session, account: D.AdsAccount) -> D.AdsAccount:
    r = ads_for(db, account).search(account.customer_id, IDENTITY_QUERY, 1)
    c = (r.rows[0] if r.rows else {}).get("customer")
    if not c:
        raise NovaError("account_inaccessible", "Google returned no account identity.", 403)
    account.name, account.currency, account.timezone = c.get("descriptive_name") or "Unnamed account", c.get("currency_code"), c.get("time_zone")
    account.manager, account.status, account.updated_at = bool(c.get("manager")), c.get("status", "UNKNOWN"), D.now()
    return account


def add_account(db: Session, account_id: str, login_customer_id: str | None, connection_id: str) -> D.AdsAccount:
    cid = cid_of(account_id)
    if db.get(D.GoogleConnection, connection_id) is None:
        raise NovaError("not_connected", "Unknown Google connection.", 404)
    row = db.get(D.AdsAccount, cid)
    if row is None:
        row = D.AdsAccount(customer_id=cid, name="Pending discovery", status="UNKNOWN", allowed=False)
        db.add(row)
    row.connection_id = connection_id
    row.login_customer_id = cid_of(login_customer_id) if login_customer_id else row.login_customer_id
    row.manager_path = [row.login_customer_id] if row.login_customer_id else []
    row.updated_at = D.now()
    return row


# ------------------------------------------------------------------ Google OAuth (browser flow, PKCE, incremental scopes)
def _redirect_uri() -> str:
    return get_settings().public_origin.rstrip("/") + "/oauth/google/callback"


def google_consent_url(db: Session, session_hash: str, products: list[str]) -> str:
    s = get_settings()
    if not s.google_client_id or not s.google_client_secret:
        raise NovaError("not_configured", "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET must be set.", 500)
    bad = [p for p in products if p not in SCOPE_SETS]
    if bad or not products:
        raise NovaError("invalid_input", f"Choose products from {sorted(SCOPE_SETS)}.", 400)
    state, verifier = random_token(32), random_token(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state_hash = sha256_hex(state)
    db.add(D.OAuthState(state_hash=state_hash, session_hash=session_hash, verifier_sealed=seal(verifier, f"pkce:{state_hash}"),
                        products=products, expires_at=D.now() + 600))
    scopes = ["openid", "email"] + [sc for p in products for sc in SCOPE_SETS[p]]
    q = {"client_id": s.google_client_id, "redirect_uri": _redirect_uri(), "response_type": "code", "scope": " ".join(scopes),
         "access_type": "offline", "prompt": "consent", "include_granted_scopes": "true", "state": state,
         "code_challenge": challenge, "code_challenge_method": "S256"}
    return GOOGLE_AUTH + "?" + urllib.parse.urlencode(q)


def google_callback(db: Session, session_hash: str, code: str, state: str, user_id: str | None, http: httpx.Client | None = None) -> D.GoogleConnection:
    s = get_settings()
    st = db.get(D.OAuthState, sha256_hex(state or ""))
    if st is None or st.expires_at < D.now() or st.session_hash != session_hash:
        raise NovaError("invalid_state", "The Google sign-in link expired or belongs to another browser session. Start again.", 400)
    verifier = unseal(st.verifier_sealed, f"pkce:{st.state_hash}")
    products = list(st.products)
    db.delete(st)  # single use
    client = http or httpx.Client(timeout=20)
    r = client.post(GOOGLE_TOKEN, data={"code": code, "client_id": s.google_client_id, "client_secret": s.google_client_secret,
                                        "redirect_uri": _redirect_uri(), "grant_type": "authorization_code", "code_verifier": verifier})
    if r.status_code != 200:
        raise NovaError("google_token_exchange_failed", "Google refused the sign-in code. Start again.", 400)
    body = r.json()
    granted = set((body.get("scope") or "").split())
    missing = [sc for p in products for sc in SCOPE_SETS[p] if sc not in granted]
    if missing:
        raise NovaError("missing_scope", "Not every requested permission was granted. Tick all boxes on Google's consent screen.", 400, missing)
    if not body.get("refresh_token"):
        raise NovaError("missing_refresh_token", "Google did not return a refresh token. Remove the app at myaccount.google.com/permissions and connect again.", 400)
    info = client.get(GOOGLE_USERINFO, headers={"authorization": f"Bearer {body['access_token']}"}).json()
    sub = str(info.get("sub") or "")
    conn = db.scalar(select(D.GoogleConnection).where(D.GoogleConnection.google_sub == sub)) if sub else None
    if conn is None:
        conn = D.GoogleConnection(google_sub=sub or None, created_by=user_id)
        db.add(conn)
        db.flush()
    conn.email, conn.status, conn.last_error = info.get("email"), "active", None
    conn.scopes = sorted(granted | set(conn.scopes or []))
    _store_token(db, conn.id, "refresh", body["refresh_token"], None)
    _store_token(db, conn.id, "access", body["access_token"], D.now() + int(body.get("expires_in", 3600)) - 60)
    D.audit(db, "user", user_id, "google_connected", target=conn.id, detail={"products": products})
    return conn


def _store_token(db: Session, connection_id: str, kind: str, value: str, expires_at: int | None) -> None:
    row = db.get(D.OAuthToken, (connection_id, kind))
    sealed = seal(value, f"{kind}:{connection_id}")
    if row is None:
        db.add(D.OAuthToken(connection_id=connection_id, kind=kind, sealed=sealed, expires_at=expires_at, updated_at=D.now()))
    else:
        row.sealed, row.expires_at, row.updated_at = sealed, expires_at, D.now()


def disconnect_google(db: Session, connection_id: str, user_id: str | None, http: httpx.Client | None = None) -> None:
    conn = db.get(D.GoogleConnection, connection_id)
    if conn is None:
        raise NovaError("not_found", "Unknown connection.", 404)
    try:
        token = refresh_token_for(db, connection_id)
        (http or httpx.Client(timeout=10)).post(GOOGLE_REVOKE, data={"token": token})
    except Exception:  # noqa: BLE001 - revoke is best effort; local wipe always happens
        pass
    for kind in ("refresh", "access"):
        row = db.get(D.OAuthToken, (connection_id, kind))
        if row is not None:
            db.delete(row)
    conn.status = "revoked"
    for acct in db.scalars(select(D.AdsAccount).where(D.AdsAccount.connection_id == connection_id)):
        acct.connection_id, acct.allowed = None, False
    D.audit(db, "user", user_id, "google_disconnected", target=connection_id)


def google_access_token(db: Session, connection_id: str, product: str, http: httpx.Client | None = None) -> str:
    """Access token for the non-Ads Google APIs (GA4, GTM, Merchant). Refuses if the product's scope was never granted."""
    conn = db.get(D.GoogleConnection, connection_id)
    if conn is None or conn.status == "revoked":
        raise NovaError("not_connected", "Unknown or revoked Google connection.", 409)
    if not all(sc in (conn.scopes or []) for sc in SCOPE_SETS[product]):
        raise NovaError("scope_not_granted", f"This Google sign-in has not granted {product.upper()} access. Use 'Connect {product.upper()}' in the dashboard.", 403)
    row = db.get(D.OAuthToken, (connection_id, "access"))
    if row is not None and (row.expires_at or 0) > D.now():
        return unseal(row.sealed, f"access:{connection_id}")
    s = get_settings()
    r = (http or httpx.Client(timeout=20)).post(GOOGLE_TOKEN, data={"grant_type": "refresh_token", "refresh_token": refresh_token_for(db, connection_id),
                                                                     "client_id": s.google_client_id, "client_secret": s.google_client_secret})
    if r.status_code != 200:
        conn.status, conn.last_error = "error", "refresh_failed"
        raise NovaError("credentials_expired", "Google refused the stored refresh token. Reconnect Google.", 401)
    body = r.json()
    _store_token(db, connection_id, "access", body["access_token"], D.now() + int(body.get("expires_in", 3600)) - 60)
    return body["access_token"]


# Only these hosts are ever called with a Google access token (no SSRF surface).
GOOGLE_API_HOSTS = ("analyticsadmin.googleapis.com", "analyticsdata.googleapis.com", "tagmanager.googleapis.com", "merchantapi.googleapis.com")


def google_rest(db: Session, connection_id: str, product: str, method: str, url: str, body: dict | None = None,
                http: httpx.Client | None = None) -> dict:
    host = urllib.parse.urlparse(url).hostname
    if host not in GOOGLE_API_HOSTS or not url.startswith("https://"):
        raise NovaError("invalid_url", "Not an allowed Google API host.", 400)
    token = google_access_token(db, connection_id, product, http)
    D.add_usage(db, f"google_{product}_calls")
    client = http or httpx.Client(timeout=60)
    for attempt in range(3):
        r = client.request(method, url, json=body, headers={"authorization": f"Bearer {token}"})
        if r.status_code == 429 and attempt < 2:
            time.sleep(2 ** attempt * 2)
            continue
        break
    if r.status_code >= 400:
        try:
            msg = r.json().get("error", {}).get("message", "")
        except Exception:  # noqa: BLE001
            msg = ""
        code = {401: "credentials_expired", 403: "permission_denied", 404: "not_found", 429: "google_rate_limited"}.get(r.status_code, "google_api_error")
        raise NovaError(code, f"Google {product.upper()} API error.", r.status_code if r.status_code < 500 else 502, [{"message": msg[:300]}])
    return r.json() if r.content else {}
