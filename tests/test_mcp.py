"""MCP layer: catalogue rules, permission enforcement, disabled tools, and a real Streamable HTTP round trip with the SDK client."""
from __future__ import annotations

import asyncio
import json
import socket
import threading
import time

import pytest

from nova_ads import db as D, mcp_server as M
from nova_ads.security import new_api_token

from .conftest import ACCOUNT


def make_token(scopes, accounts=None) -> str:
    token, h = new_api_token()
    with D.session_scope() as db:
        db.add(D.ApiToken(token_hash=h, label="test", scopes=list(scopes), accounts=accounts, expires_at=D.now() + 3600))
    return token


def call(name, principal_token, **kw):
    """Calls a tool wrapper as the stdio transport would, with the principal from a token."""
    with D.session_scope() as db:
        p = M.principal_from_token(db, principal_token)
    M._stdio_principal = p
    try:
        return M.CATALOGUE[name]["fn"](**kw)
    finally:
        M._stdio_principal = None


def test_no_tool_can_approve_or_manage_security():
    forbidden = ("approve", "token", "credential", "password", "setting", "user", "secret", "stop")
    assert not [n for n in M.CATALOGUE if any(f in n for f in forbidden)]
    assert all(m["scope"] in ("read", "draft", "apply") for m in M.CATALOGUE.values())
    assert [n for n, m in M.CATALOGUE.items() if m["scope"] == "apply"] == ["change_plan_execute"]


def test_read_token_cannot_draft(fake):
    tok = make_token(["read"])
    assert call("account_list", tok)["data"]["accounts"][0]["customer_id"] == ACCOUNT
    with pytest.raises(M.ToolError) as e:
        call("budget_plan_change", tok, account_id=ACCOUNT, new_daily_budget="10.00", reason="test", campaign_id="1")
    assert json.loads(str(e.value))["errors"][0]["code"] == "forbidden"


def test_token_account_restriction(fake):
    tok = make_token(["read"], accounts=["9999999999"])
    assert call("account_list", tok)["data"]["accounts"] == []
    with pytest.raises(M.ToolError):
        call("campaign_list", tok, account_id=ACCOUNT)


def test_disabled_tool_refused(fake):
    tok = make_token(["read"])
    with D.session_scope() as db:
        db.add(D.ToolSetting(name="category:account", enabled=False))
    with pytest.raises(M.ToolError) as e:
        call("account_list", tok)
    assert json.loads(str(e.value))["errors"][0]["code"] == "tool_disabled"


def test_revoked_token_rejected(fake):
    tok = make_token(["read"])
    with D.session_scope() as db:
        for t in db.query(D.ApiToken):
            t.revoked_at = D.now()
    with D.session_scope() as db:
        assert M.principal_from_token(db, tok) is None


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_streamable_http_end_to_end(fake, monkeypatch):
    """Real HTTP: 401 without a token, then the official SDK client lists tools and calls one with a bearer token."""
    import httpx
    import httpx2
    import uvicorn
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client
    from nova_ads.config import get_settings

    port = _free_port()
    monkeypatch.setenv("PUBLIC_ORIGIN", f"http://127.0.0.1:{port}")
    get_settings.cache_clear()
    tok = make_token(["read"])
    server = uvicorn.Server(uvicorn.Config(M.http_app(), host="127.0.0.1", port=port, log_level="warning"))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    try:
        r = httpx.post(f"http://127.0.0.1:{port}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers={"accept": "application/json, text/event-stream"})
        assert r.status_code == 401

        async def go():
            async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {tok}"}, timeout=30) as hc:
                async with Client(streamable_http_client(f"http://127.0.0.1:{port}/mcp", http_client=hc)) as client:
                    tools = await client.list_tools()
                    res = await client.call_tool("account_list", {})
                    return [t.name for t in tools.tools], res
        names, res = asyncio.run(go())
        assert "change_plan_execute" in names and len(names) == len(M.CATALOGUE)
        body = res.structured_content or json.loads(res.content[0].text)
        assert body["data"]["accounts"][0]["customer_id"] == ACCOUNT
    finally:
        server.should_exit = True
        th.join(timeout=5)
        get_settings.cache_clear()


def test_skills_built_in(fake):
    tok = make_token(["read"])
    names = {s["name"] for s in call("skill_get", tok)["data"]["skills"]}
    assert {"google-ads", "google-ads-optimize", "google-ads-create", "youtube-ads", "google-audit", "youtube-audit", "gaql-notes"} <= names
    assert "Google Ads expert playbook" in call("skill_get", tok, skill="google-ads")["data"]["content"]
    with pytest.raises(M.ToolError):
        call("skill_get", tok, skill="../config")
    assert "1234567890" in M.google_ads_audit(account_id="1234567890") and "YouTube" in M.youtube_ads_audit()
    prompts = asyncio.run(M.build_server().list_prompts())
    assert {p.name for p in prompts} == {"google_ads_audit", "google_ads_optimize", "google_ads_create_campaign", "youtube_ads_audit"}
    assert "five gates" in M.google_ads_optimize() and "brief: shoes" in M.google_ads_create_campaign(brief="shoes")
