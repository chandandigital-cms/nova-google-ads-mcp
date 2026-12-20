"""OAuth 2.1 authorization server for MCP clients such as Claude custom connectors (port of src/auth/oauth-server.ts).

The MCP SDK serves the protocol endpoints (/.well-known/oauth-authorization-server, /register, /authorize, /token,
/revoke) and calls this provider. Consent happens in the dashboard (/oauth/consent): a signed-in administrator with
MFA chooses the permissions and accounts. Codes and tokens are random 256-bit values stored only as SHA-256 hashes.
Refresh tokens rotate; reusing a used refresh token or authorization code revokes the whole grant.
Pasted dashboard API tokens (nova_api_...) keep working: load_access_token checks both.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from mcp.server.auth.provider import (AccessToken, AuthorizationCode, AuthorizationParams, AuthorizeError, RefreshToken,
                                      RegistrationError, TokenError, construct_redirect_uri)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from sqlalchemy import func, select, update

from . import db as D
from .config import get_settings
from .security import new_api_token, random_token, sha256_hex

SCOPES = ["read", "draft", "apply"]
ACCESS_SECONDS, REFRESH_SECONDS, CODE_SECONDS, PENDING_SECONDS = 3600, 30 * 86400, 300, 600
MAX_CLIENTS = 200


def _resource() -> str:
    return get_settings().public_origin.rstrip("/") + "/mcp"


def redirect_allowed(uri: str) -> bool:
    """https anywhere, or http only to a loopback address (native/desktop clients)."""
    try:
        u = urlsplit(uri)
    except ValueError:
        return False
    if u.username or u.password or u.fragment:
        return False
    return (u.scheme == "https" and bool(u.hostname)) or (u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1"))


def revoke_grant(db, grant_id: str) -> None:
    t = D.now()
    db.execute(update(D.ApiToken).where(D.ApiToken.grant_id == grant_id, D.ApiToken.revoked_at.is_(None)).values(revoked_at=t))
    db.execute(update(D.OAuthRefresh).where(D.OAuthRefresh.grant_id == grant_id, D.OAuthRefresh.revoked_at.is_(None)).values(revoked_at=t))


def _issue(db, client: OAuthClientInformationFull, grant_id: str, scopes: list[str], accounts: list[str] | None,
           resource: str | None, subject: str | None) -> OAuthToken:
    access, access_hash = new_api_token("nova_at")
    refresh, refresh_hash = new_api_token("nova_rt")
    t = D.now()
    db.add(D.ApiToken(token_hash=access_hash, label=f"OAuth: {client.client_name or client.client_id}"[:128], scopes=scopes, accounts=accounts,
                      expires_at=t + ACCESS_SECONDS, grant_id=grant_id))
    db.add(D.OAuthRefresh(token_hash=refresh_hash, client_id=client.client_id, grant_id=grant_id, scopes=scopes, accounts=accounts,
                          resource=resource, subject=subject, expires_at=t + REFRESH_SECONDS))
    return OAuthToken(access_token=access, token_type="Bearer", expires_in=ACCESS_SECONDS, scope=" ".join(scopes), refresh_token=refresh)


def load_pending(db, req: str) -> tuple[D.OAuthPending, OAuthClientInformationFull] | None:
    row = db.get(D.OAuthPending, sha256_hex(req or ""))
    if row is None or row.expires_at < D.now():
        return None
    client = db.get(D.OAuthClient, row.client_id)
    return (row, OAuthClientInformationFull.model_validate(client.info)) if client else None


def decide(db, req: str, approve: bool, scopes: list[str], accounts: list[str] | None, subject: str) -> str:
    """Called by the dashboard consent form. Returns the URL to send the browser back to (the client's redirect_uri)."""
    found = load_pending(db, req)
    if found is None:
        raise ValueError("This authorization request expired. Start the connection again from the AI app.")
    row, client = found
    params = row.params
    db.delete(row)  # single use
    if not approve:
        D.audit(db, "user", subject, "oauth_consent", outcome="denied", target=client.client_id)
        return construct_redirect_uri(params["redirect_uri"], error="access_denied", error_description="The administrator denied access.", state=params.get("state"))
    requested = params.get("scopes") or SCOPES
    granted = [s for s in SCOPES if s in scopes and s in requested]
    if "read" not in granted:
        granted = ["read"] + granted
    code = random_token(32)
    db.add(D.OAuthCode(code_hash=sha256_hex(code), client_id=client.client_id, grant_id=D.new_id(), expires_at=D.now() + CODE_SECONDS, data={
        "scopes": granted, "accounts": accounts or None, "code_challenge": params["code_challenge"], "redirect_uri": params["redirect_uri"],
        "redirect_uri_provided_explicitly": params["redirect_uri_provided_explicitly"], "resource": params.get("resource"), "subject": subject}))
    D.audit(db, "user", subject, "oauth_consent", target=client.client_id, detail={"scopes": granted, "accounts": accounts, "client": client.client_name})
    return construct_redirect_uri(params["redirect_uri"], code=code, state=params.get("state"))


class NovaOAuthProvider:
    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        with D.session_scope() as db:
            row = db.get(D.OAuthClient, client_id)
            return OAuthClientInformationFull.model_validate(row.info) if row else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        uris = [str(u) for u in (client_info.redirect_uris or [])]
        if not uris or not all(redirect_allowed(u) for u in uris):
            raise RegistrationError("invalid_redirect_uri", "Redirect URIs must be https:// (or http://localhost for desktop apps).")
        with D.session_scope() as db:
            if (db.scalar(select(func.count()).select_from(D.OAuthClient)) or 0) >= MAX_CLIENTS:
                raise RegistrationError("invalid_client_metadata", "Too many registered clients.")
            client_info.scope = " ".join(SCOPES)  # what the client may request; the administrator still chooses at consent
            db.add(D.OAuthClient(client_id=client_info.client_id, info=client_info.model_dump(mode="json")))
            D.audit(db, "mcp", (client_info.client_name or "")[:160], "oauth_client_registered", target=client_info.client_id, detail={"redirect_uris": uris})

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if not redirect_allowed(str(params.redirect_uri)):
            raise AuthorizeError("invalid_request", "Redirect URI not allowed.")
        req = random_token(32)
        with D.session_scope() as db:
            db.add(D.OAuthPending(id_hash=sha256_hex(req), client_id=client.client_id, params=params.model_dump(mode="json"), expires_at=D.now() + PENDING_SECONDS))
        return f"{get_settings().public_origin.rstrip('/')}/oauth/consent?req={req}"

    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str) -> AuthorizationCode | None:
        with D.session_scope() as db:
            row = db.get(D.OAuthCode, sha256_hex(authorization_code))
            if row is None or row.client_id != client.client_id:
                return None
            if row.used_at is not None:  # replay of an exchanged code
                revoke_grant(db, row.grant_id)
                return None
            if row.expires_at < D.now():
                return None
            d = row.data
            return AuthorizationCode(code=authorization_code, scopes=d["scopes"], expires_at=float(row.expires_at), client_id=row.client_id,
                                     code_challenge=d["code_challenge"], redirect_uri=d["redirect_uri"],
                                     redirect_uri_provided_explicitly=d["redirect_uri_provided_explicitly"], resource=d.get("resource"), subject=d.get("subject"))

    async def exchange_authorization_code(self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode) -> OAuthToken:
        with D.session_scope() as db:
            h = sha256_hex(authorization_code.code)
            if db.execute(update(D.OAuthCode).where(D.OAuthCode.code_hash == h, D.OAuthCode.used_at.is_(None)).values(used_at=D.now())).rowcount != 1:
                raise TokenError("invalid_grant", "Authorization code already used.")
            row = db.get(D.OAuthCode, h)
            return _issue(db, client, row.grant_id, row.data["scopes"], row.data.get("accounts"), row.data.get("resource"), row.data.get("subject"))

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        with D.session_scope() as db:
            row = db.get(D.OAuthRefresh, sha256_hex(refresh_token))
            if row is None or row.client_id != client.client_id:
                return None
            if row.used_at is not None:  # a rotated token presented again: assume theft, revoke the grant
                revoke_grant(db, row.grant_id)
                D.audit(db, "mcp", client.client_id, "oauth_refresh_replay", outcome="denied", target=row.grant_id)
                return None
            if row.revoked_at or row.expires_at < D.now():
                return None
            return RefreshToken(token=refresh_token, client_id=row.client_id, scopes=row.scopes, expires_at=row.expires_at, resource=row.resource, subject=row.subject)

    async def exchange_refresh_token(self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        with D.session_scope() as db:
            h = sha256_hex(refresh_token.token)
            if db.execute(update(D.OAuthRefresh).where(D.OAuthRefresh.token_hash == h, D.OAuthRefresh.used_at.is_(None),
                                                       D.OAuthRefresh.revoked_at.is_(None)).values(used_at=D.now())).rowcount != 1:
                raise TokenError("invalid_grant", "Refresh token already used or revoked.")
            row = db.get(D.OAuthRefresh, h)
            keep = [s for s in row.scopes if not scopes or s in scopes] or row.scopes  # may narrow, never widen
            return _issue(db, client, row.grant_id, keep, row.accounts, row.resource, row.subject)

    async def load_access_token(self, token: str) -> AccessToken | None:
        with D.session_scope() as db:
            row = db.scalar(select(D.ApiToken).where(D.ApiToken.token_hash == sha256_hex(token)))
            if row is None or row.revoked_at or row.expires_at < D.now():
                return None
            row.last_used_at = D.now()
            return AccessToken(token=token, client_id=row.id, scopes=list(row.scopes), expires_at=row.expires_at, resource=_resource(),
                               claims={"label": row.label, "accounts": sorted(row.accounts) if row.accounts else None})

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        with D.session_scope() as db:
            h = sha256_hex(token.token)
            grant = db.scalar(select(D.ApiToken.grant_id).where(D.ApiToken.token_hash == h)) or db.scalar(select(D.OAuthRefresh.grant_id).where(D.OAuthRefresh.token_hash == h))
            if grant:
                revoke_grant(db, grant)
            else:
                db.execute(update(D.ApiToken).where(D.ApiToken.token_hash == h).values(revoked_at=D.now()))
