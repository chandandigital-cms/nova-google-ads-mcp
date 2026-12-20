"""The Passenger (WSGI) bridge serves the dashboard and the MCP endpoint from one process, with the MCP lifespan running."""
from __future__ import annotations

import httpx

from .conftest import ACCOUNT
from .test_mcp import make_token

HDR = {"accept": "application/json, text/event-stream", "content-type": "application/json", "host": "localhost"}


def test_wsgi_bridge_serves_dashboard_and_mcp(fake, monkeypatch):
    from nova_ads.asgi import wsgi_application
    from nova_ads.config import get_settings
    monkeypatch.setenv("PUBLIC_ORIGIN", "http://localhost")
    get_settings.cache_clear()
    app = wsgi_application()
    c = httpx.Client(transport=httpx.WSGITransport(app=app), base_url="http://localhost")
    assert c.get("/healthz").json() == {"ok": True}
    assert c.get("/", follow_redirects=False).status_code == 303
    assert c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=HDR).status_code == 401
    tok = make_token(["read"])
    auth = {**HDR, "authorization": f"Bearer {tok}"}
    init = c.post("/mcp", headers=auth, json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}})
    assert init.status_code == 200, init.text
    r = c.post("/mcp", headers={**auth, "mcp-protocol-version": "2025-06-18"},
               json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "account_list", "arguments": {}}})
    assert r.status_code == 200, r.text
    assert ACCOUNT in r.text


def test_mcp_routing_does_not_capture_dashboard_paths():
    from nova_ads.asgi import is_mcp_path
    assert all(is_mcp_path(p) for p in ("/mcp", "/token", "/register", "/.well-known/oauth-protected-resource/mcp"))
    assert not any(is_mcp_path(p) for p in ("/tokens", "/tokens/create", "/mcpx", "/registered", "/authorized"))
