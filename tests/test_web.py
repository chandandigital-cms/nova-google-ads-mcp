"""Dashboard: setup, login, CSRF, origin checks, bearer refusal, optional MFA, security headers, BOLA for users."""
from __future__ import annotations

import re

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from nova_ads import db as D, engine as E, web
from nova_ads.security import unseal

from .conftest import ACCOUNT, token_principal
from .test_engine import search_spec

ORIGIN = {"origin": "http://testserver"}


@pytest.fixture
def client(fake):
    return TestClient(web.app, base_url="http://testserver")


def csrf_of(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def setup_and_login(c: TestClient, password="correct horse battery staple") -> str:
    assert c.post("/setup", data={"setup_secret": "setup-secret-for-tests-only-1234", "email": "admin@example.test", "password": password}, headers=ORIGIN).status_code in (200, 303)
    r = c.post("/login", data={"email": "admin@example.test", "password": password}, headers=ORIGIN, follow_redirects=False)
    assert r.status_code == 303
    assert "samesite=lax" in r.headers["set-cookie"].lower()  # Strict would drop the session on the Google OAuth return
    return csrf_of(c.get("/").text)


def test_redirects_and_headers(client):
    r = client.get("/", follow_redirects=False)
    assert r.headers["location"] == "/setup"
    r = client.get("/setup")
    assert "default-src 'none'" in r.headers["content-security-policy"] and r.headers["x-frame-options"] == "DENY"
    assert r.headers["referrer-policy"] == "same-origin"  # no-referrer makes browsers send Origin: null on form POSTs


def test_wrong_setup_secret(client):
    r = client.post("/setup", data={"setup_secret": "nope", "email": "a@b.c", "password": "x" * 14}, headers=ORIGIN)
    assert r.status_code == 403


def test_bearer_and_cross_origin_refused(client):
    assert client.get("/", headers={"authorization": "Bearer nova_api_x"}).status_code == 403
    assert client.post("/login", data={}, headers={"origin": "https://evil.example"}).status_code == 403


def test_login_wrong_password_and_rate_limit(client):
    setup_and_login(client)
    for _ in range(9):
        client.post("/login", data={"email": "admin@example.test", "password": "wrong-password!!"}, headers=ORIGIN)
    r = client.post("/login", data={"email": "admin@example.test", "password": "wrong-password!!"}, headers=ORIGIN)
    assert r.status_code == 429


def test_csrf_required(client):
    setup_and_login(client)
    r = client.post("/security", data={"global_stop": "on"}, headers=ORIGIN)
    assert r.status_code == 403


def test_approval_works_without_mfa(client, fake):
    csrf = setup_and_login(client)
    with D.session_scope() as db:
        pid = E.create_campaign_plan(db, token_principal(), ACCOUNT, search_spec())["plan_id"]
        h = E.validate_plan(db, token_principal(), pid)["plan_hash"]
    r = client.post(f"/plans/{pid}/decide", data={"csrf": csrf, "decision": "approved", "plan_hash": h, "confirm": "nope"}, headers=ORIGIN)
    assert r.status_code == 400  # must type APPROVE
    r = client.post(f"/plans/{pid}/decide", data={"csrf": csrf, "decision": "approved", "plan_hash": h, "confirm": "APPROVE"}, headers=ORIGIN, follow_redirects=False)
    assert r.status_code == 303
    with D.session_scope() as db:
        assert db.get(D.ChangePlan, pid).status == "approved"


def test_mfa_is_optional_but_enforced_once_enabled(client):
    csrf = setup_and_login(client)
    save = lambda: client.post("/security", data={"csrf": csrf}, headers=ORIGIN, follow_redirects=False).status_code  # noqa: E731
    assert save() == 303
    client.get("/mfa")
    with D.session_scope() as db:
        u = db.scalar(select(D.User))
        code = pyotp.TOTP(unseal(u.totp_sealed, f"totp:{u.id}")).now
    assert client.post("/mfa", data={"csrf": csrf, "code": code()}, headers=ORIGIN, follow_redirects=False).status_code == 303
    assert save() == 303
    with D.session_scope() as db:  # a session that never passed MFA, e.g. another browser signed in before it was turned on
        db.scalar(select(D.WebSession)).mfa_passed = False
    assert save() == 403
    assert client.post("/mfa/off", data={"csrf": csrf, "code": "nope"}, headers=ORIGIN).status_code == 400
    assert save() == 403
    assert client.post("/mfa/off", data={"csrf": csrf, "code": code()}, headers=ORIGIN, follow_redirects=False).status_code == 303
    assert save() == 303


def test_pages_render(client):
    setup_and_login(client)
    for path in ("/", "/connections", "/accounts", "/managers", "/plans", "/executions", "/alerts", "/monitoring", "/scheduled", "/tools", "/tokens",
                 "/usage", "/logs", "/security", "/users", "/settings", "/keyword-planner", "/landing-audit", f"/accounts/{ACCOUNT}/audit"):
        r = client.get(path)
        assert r.status_code == 200, (path, r.status_code, r.text[:300])


def test_hostile_text_is_escaped(client, fake):
    setup_and_login(client)
    fake.on(r"FROM campaign WHERE segments\.date", [{"campaign": {"id": "1", "name": "<script>alert(1)</script>"}, "metrics": {"clicks": "1"}}])
    r = client.get(f"/accounts/{ACCOUNT}/campaigns")
    assert "alert(1)" in r.text  # the row was rendered ...
    assert "<script>alert(1)</script>" not in r.text and "&lt;script&gt;" in r.text  # ... as text, not markup


def test_accounts_search_and_bulk(client, fake):
    from nova_ads import db as D
    csrf = setup_and_login(client)
    with D.session_scope() as db:
        db.add(D.AdsAccount(customer_id="2222222222", connection_id="conn-1", name="Other Client", currency="USD", timezone="UTC", allowed=False))
    page = client.get("/accounts?q=other").text
    assert "Other Client" in page and "Test Account" not in page and "data-select-all" in page
    r = client.post("/accounts/bulk", data={"csrf": csrf, "ids": [ACCOUNT, "2222222222"], "action": "deny"}, headers=ORIGIN, follow_redirects=False)
    assert r.status_code == 303
    with D.session_scope() as db:
        assert not db.get(D.AdsAccount, ACCOUNT).allowed and not db.get(D.AdsAccount, "2222222222").allowed
    client.post("/accounts/bulk", data={"csrf": csrf, "ids": ["2222222222"], "action": "cap", "cap": "500.00"}, headers=ORIGIN)
    with D.session_scope() as db:
        assert db.get(D.AdsAccount, "2222222222").max_daily_budget_micros == 500_000_000
    assert client.post("/accounts/bulk", data={"ids": [ACCOUNT], "action": "allow"}, headers=ORIGIN).status_code == 403  # CSRF still required
