"""Shared fixtures: a throwaway SQLite database, test secrets and an in-memory fake of the Google Ads API.

The fake understands the query shapes the platform issues (identity, resource lookups by resource_name, budget sharing)
and applies mutations to its own state, so verification after execution reads back real effects. Everything else is
answered from per-test canned rows. Nothing here talks to Google.
"""
from __future__ import annotations

import base64
import os
import re
import secrets
from typing import Any

import pytest

os.environ.update({
    "NOVA_ENV": "test",
    "TOKEN_ENCRYPTION_KEY": base64.b64encode(secrets.token_bytes(32)).decode(),
    "PLAN_SIGNING_KEY": secrets.token_urlsafe(32),
    "SESSION_SECRET": secrets.token_urlsafe(32),
    "ADMIN_SETUP_SECRET": "setup-secret-for-tests-only-1234",
    "GOOGLE_CLIENT_ID": "test-client.apps.googleusercontent.com",
    "GOOGLE_CLIENT_SECRET": "test-secret",
    "PUBLIC_ORIGIN": "http://testserver",
})

from nova_ads import core, db as D  # noqa: E402
from nova_ads.ads_client import SearchResult  # noqa: E402
from nova_ads.config import NovaError, get_settings  # noqa: E402
from nova_ads.gaql import camel_to_snake  # noqa: E402

ACCOUNT = "1234567890"


def _snake(v: Any) -> Any:
    if isinstance(v, dict):
        return {camel_to_snake(k): _snake(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_snake(x) for x in v]
    return v


class FakeAds:
    def __init__(self) -> None:
        self.state: dict[str, dict] = {}
        self.kind_of: dict[str, str] = {}
        self.canned: list[tuple[re.Pattern, list[dict]]] = []
        self.mutations: list[dict] = []
        self.fail_next_mutate: NovaError | None = None
        self.identity = {"id": ACCOUNT, "currency_code": "INR", "time_zone": "Asia/Kolkata", "manager": False, "status": "ENABLED",
                         "descriptive_name": "Test Account"}
        self.next_id = 1000
        self.calls: list[str] = []

    # helpers for tests
    def put(self, kind: str, rn: str, **fields: Any) -> None:
        self.state[rn] = {"resource_name": rn, **fields}
        self.kind_of[rn] = kind

    def on(self, pattern: str, rows: list[dict]) -> None:
        self.canned.append((re.compile(pattern, re.I | re.S), rows))

    # AdsApi
    def list_accessible_customers(self) -> list[str]:
        return [ACCOUNT]

    def search(self, customer_id: str, query: str, limit: int, login_customer_id: str | None = None) -> SearchResult:
        self.calls.append(query)
        if re.search(r"FROM customer\b", query):
            return SearchResult([{"customer": dict(self.identity)}])
        m = re.search(r"FROM (\w+) WHERE \1\.resource_name IN \((.*?)\)", query)
        if m:
            kind, names = m.group(1), re.findall(r"'([^']*)'", m.group(2))
            return SearchResult([{kind: dict(self.state[n])} for n in names if n in self.state and self.kind_of[n] == kind])
        m = re.search(r"campaign\.campaign_budget = '([^']*)'", query)
        if m:
            return SearchResult([{"campaign": {"id": rn.split("/")[-1]}} for rn, r in self.state.items()
                                 if self.kind_of[rn] == "campaign" and r.get("campaign_budget") == m.group(1)])
        for pat, rows in self.canned:
            if pat.search(query):
                return SearchResult(rows[:limit], len(rows) > limit)
        return SearchResult([])

    def mutate(self, customer_id: str, operations: list[dict], validate_only: bool, partial_failure: bool = False) -> dict:
        self.mutations.append({"validate_only": validate_only, "operations": operations})
        if self.fail_next_mutate and not validate_only:
            e, self.fail_next_mutate = self.fail_next_mutate, None
            raise e
        if validate_only:
            return {}
        temp: dict[str, str] = {}
        responses = []
        for o in operations:
            (key, body), = o.items()
            kind = camel_to_snake(key.removesuffix("Operation"))
            if "create" in body:
                payload = dict(body["create"])
                rn = payload.pop("resourceName", None) or f"customers/{customer_id}/x/-0"
                real = re.sub(r"-\d+$", str(self.next_id), rn)
                self.next_id += 1
                temp[rn] = real
                fixed = {k: (temp.get(v, v) if isinstance(v, str) else v) for k, v in payload.items()}
                self.put(kind, real, **_snake(fixed))
                responses.append({f"{key.removesuffix('Operation')}Result": {"resourceName": real}})
            elif "remove" in body:
                self.state.pop(body["remove"], None)
                responses.append({f"{key.removesuffix('Operation')}Result": {"resourceName": body["remove"]}})
            else:
                upd = body["update"]
                target = self.state[upd["resourceName"]]
                for path in body["updateMask"].split(","):
                    cur_src, cur_dst = upd, target
                    parts = path.split(".")
                    for part in parts[:-1]:
                        cur_src = cur_src[part]
                        cur_dst = cur_dst.setdefault(camel_to_snake(part), {})
                    cur_dst[camel_to_snake(parts[-1])] = _snake(cur_src[parts[-1]])
                responses.append({f"{key.removesuffix('Operation')}Result": {"resourceName": upd["resourceName"]}})
        return {"mutateOperationResponses": responses}

    def recommendations(self, customer_id: str, action: str, resource_names: list[str]) -> dict:
        for n in resource_names:
            self.state.pop(n, None)
        return {"results": [{"resourceName": n} for n in resource_names]}

    def call(self, service: str, method: str, request: dict, max_results: int = 1000) -> dict:
        self.calls.append(f"{service}.{method}")
        return {"results": []}


@pytest.fixture
def fake(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    get_settings.cache_clear()
    D.reset_engine()
    D.Base.metadata.create_all(D.engine())
    f = FakeAds()
    core.set_ads_factory(lambda db, conn, login: f)
    with D.session_scope() as db:
        D.seed_roles(db)
        conn = D.GoogleConnection(id="conn-1", email="ads@example.test", scopes=list(core.SCOPE_SETS["ads"]))
        db.add(conn)
        db.add(D.AdsAccount(customer_id=ACCOUNT, connection_id="conn-1", name="Test Account", currency="INR", timezone="Asia/Kolkata", allowed=True))
    yield f
    core.set_ads_factory(None)
    D.reset_engine()


def token_principal(scopes=("read", "draft", "apply"), accounts=None) -> core.Principal:
    return core.Principal("token", "tok-1", "test-token", frozenset(scopes), frozenset(accounts) if accounts else None)


def admin_principal() -> core.Principal:
    return core.Principal("user", "admin-1", "admin@example.test", frozenset({"read", "draft", "apply", "approve"}), None, True)


@pytest.fixture
def admin_user(fake):
    from sqlalchemy import select
    with D.session_scope() as db:
        role = db.scalar(select(D.Role).where(D.Role.name == "administrator"))
        db.add(D.User(id="admin-1", email="admin@example.test", password_hash="x", role_id=role.id))
    return admin_principal()
