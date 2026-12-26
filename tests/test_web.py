"""Dashboard: setup, login, CSRF, origin checks, bearer refusal, optional MFA, security headers, BOLA for users."""
from __future__ import annotations

import re

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, select
from sqlalchemy.engine import Engine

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
    assert r.headers["x-robots-tag"].startswith("noindex")
    assert r.headers["referrer-policy"] == "same-origin"  # no-referrer makes browsers send Origin: null on form POSTs


def test_wrong_setup_secret(client):
    r = client.post("/setup", data={"setup_secret": "nope", "email": "a@b.c", "password": "x" * 14}, headers=ORIGIN)
    assert r.status_code == 403


def test_bearer_and_cross_origin_refused(client):
    assert client.get("/", headers={"authorization": "Bearer nova_api_x"}).status_code == 403
    assert client.post("/login", data={}, headers={"origin": "https://evil.example"}).status_code == 403


def test_login_wrong_password_and_rate_limit(client):
    setup_and_login(client)
    for _ in range(10):
        assert client.post("/login", data={"email": "admin@example.test", "password": "wrong-password!!"}, headers=ORIGIN).status_code == 401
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


PASSWORD = {"email": "admin@example.test", "password": "correct horse battery staple"}


@pytest.mark.parametrize("peer,fwd,want", [
    ("173.245.48.1", "1.1.1.1, 8.8.4.4", "8.8.4.4"),  # Cloudflare appends the real visitor; the left part is invented
    ("8.8.4.4", "1.1.1.1", "8.8.4.4"),  # straight to the server
    ("127.0.0.1", "1.1.1.1, 8.8.4.4, 173.245.48.1", "8.8.4.4"),  # local proxy behind Cloudflare
    ("173.245.48.1", "1.1.1.1, 2a06:98c0:3600::103", "2a06:98c0:3600::/64"),  # a Cloudflare Worker cannot hide behind an invented address
    ("2001:4860:1:2:3::4", "", "2001:4860:1:2::/64"),
])
def test_client_ip_cannot_be_invented(peer, fwd, want):
    from starlette.requests import Request
    assert web._client_ip(Request({"type": "http", "client": (peer, 1), "headers": [(b"x-forwarded-for", fwd.encode())]})) == want


def test_shared_login_limit_cannot_lock_out_a_known_place(client):
    setup_and_login(client)
    client.cookies.clear()
    with D.session_scope() as db:
        web.rate_limit(db, "login:global", 100)
        db.get(D.RateLimit, "login:global").count = 100
    assert client.post("/login", data=PASSWORD, headers=ORIGIN, follow_redirects=False).status_code == 303
    with D.session_scope() as db:
        for row in db.scalars(select(D.AuditLog).where(D.AuditLog.action == "login")):
            row.ip_hash = "elsewhere"
    assert client.post("/login", data=PASSWORD, headers=ORIGIN, follow_redirects=False).status_code == 429


def test_successful_logins_are_never_limited(client):
    setup_and_login(client)
    for _ in range(12):
        client.cookies.clear()
        assert client.post("/login", data=PASSWORD, headers=ORIGIN, follow_redirects=False).status_code == 303


def test_change_password(client):
    csrf = setup_and_login(client)
    other = TestClient(web.app, base_url="http://testserver")
    assert other.post("/login", data=PASSWORD, headers=ORIGIN, follow_redirects=False).status_code == 303
    new = "a much newer passphrase"
    send = lambda cur, a, b: client.post("/password", data={"csrf": csrf, "current": cur, "new": a, "repeat": b}, headers=ORIGIN).status_code  # noqa: E731
    assert send("wrong", new, new) == 400 and send(PASSWORD["password"], new, new + "x") == 400 and send(PASSWORD["password"], "short", "short") == 400
    assert other.get("/plans", follow_redirects=False).status_code == 200  # failed attempts change nothing
    assert send(PASSWORD["password"], new, new) == 200
    assert client.get("/plans", follow_redirects=False).status_code == 200 and other.get("/plans", follow_redirects=False).status_code == 303
    assert other.post("/login", data=PASSWORD, headers=ORIGIN).status_code == 401
    assert other.post("/login", data=PASSWORD | {"password": new}, headers=ORIGIN, follow_redirects=False).status_code == 303


def test_failed_login_does_not_look_like_the_dashboard(client):
    csrf = setup_and_login(client)
    assert client.get("/login?next=/plans", follow_redirects=False).headers["location"] == "/plans"  # already signed in
    client.get("/mfa")
    with D.session_scope() as db:
        u = db.scalar(select(D.User))
        code = pyotp.TOTP(unseal(u.totp_sealed, f"totp:{u.id}")).now
    client.post("/mfa", data={"csrf": csrf, "code": code()}, headers=ORIGIN)
    client.post("/logout", data={"csrf": csrf}, headers=ORIGIN)
    login = {"email": "admin@example.test", "password": "correct horse battery staple"}
    for extra in ({}, {"totp": ""}, {"totp": "000"}):
        r = client.post("/login", data=login | extra, headers=ORIGIN, follow_redirects=False)
        assert r.status_code == 401 and "MFA code" in r.text and "set-cookie" not in r.headers
        assert 'aria-label="Main"' not in r.text and "/connections" not in r.text  # no admin menu
        assert client.get("/plans", follow_redirects=False).headers["location"].startswith("/login")
    assert client.post("/login", data=login | {"totp": code()}, headers=ORIGIN, follow_redirects=False).status_code == 303
    assert client.get("/plans", follow_redirects=False).status_code == 200


def test_lists_never_sort_big_json_columns(client, fake):
    """MySQL error 1038 broke / and /plans once a plan held an image bigger than the sort buffer."""
    setup_and_login(client)
    with D.session_scope() as db:
        pids = [E.create_campaign_plan(db, token_principal(), ACCOUNT, search_spec())["plan_id"] for _ in range(2)]
        for n, pid in enumerate(pids):
            db.get(D.ChangePlan, pid).created_at = D.now() + n
            db.add(D.Execution(plan_id=pid, status="succeeded", executed_by="t", started_at=D.now() + n))
    seen: list[str] = []
    note = lambda conn, cur, sql, *a: seen.append(sql)  # noqa: E731
    event.listen(Engine, "before_cursor_execute", note)
    try:
        for path in ("/", "/plans", "/plans?status=draft", "/executions", f"/accounts/{ACCOUNT}/audit"):
            html = client.get(path)
            assert html.status_code == 200, path
            if path in ("/plans", "/executions"):
                assert html.text.index(pids[1]) < html.text.index(pids[0]), path  # newest first
    finally:
        event.remove(Engine, "before_cursor_execute", note)
    assert not [s for s in seen if "ORDER BY" in s and ("plan_json" in s or "report_json" in s or "reports.data" in s)]


def test_pages_render(client):
    setup_and_login(client)
    for path in ("/", "/connections", "/accounts", "/managers", "/plans", "/executions", "/alerts", "/monitoring", "/scheduled", "/tools", "/tokens",
                 "/usage", "/logs", "/security", "/users", "/settings", "/password", "/keyword-planner", "/landing-audit", f"/accounts/{ACCOUNT}/audit"):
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
