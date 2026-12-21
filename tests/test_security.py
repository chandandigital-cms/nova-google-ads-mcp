"""Security boundaries: GAQL validation, encryption, SSRF, plan structure rules, uploads, export injection."""
from __future__ import annotations

import base64
import struct

import httpx
import pytest

from nova_ads import plans as P, security, services as S, web_inspect as W
from nova_ads.config import NovaError, redact
from nova_ads.gaql import bounded_gaql, money_micros

ACCT = "1234567890"


# ------------------------------------------------------------------ GAQL
@pytest.mark.parametrize("q", [
    "SELECT campaign.id FROM campaign; DROP", "SELECT campaign.id FROM campaign -- x", "SELECT customer_client.id FROM customer_client",
    "SELECT campaign.id FROM campaign PARAMETERS include_drafts=true", "SELECT campaign.id FROM nonexistent", "SELECT campaign.id FROM campaign LIMIT 999999999",
    "SELECT change_event.change_date_time FROM change_event",
])
def test_gaql_rejected(q):
    with pytest.raises(NovaError):
        bounded_gaql(q, 10_000)


def test_gaql_privacy_and_limit():
    with pytest.raises(NovaError) as e:
        bounded_gaql("SELECT change_event.old_resource FROM change_event WHERE change_event.change_date_time > '2026-01-01'", 100)
    assert e.value.code == "privacy_denied"
    q, lim = bounded_gaql("SELECT campaign.id FROM campaign", 500)
    assert q.endswith("LIMIT 500") and lim == 500


def test_money_never_float():
    assert money_micros("12.50") == 12_500_000
    with pytest.raises(NovaError):
        money_micros(12.5)
    with pytest.raises(NovaError):
        money_micros("1e9")


# ------------------------------------------------------------------ crypto
def test_seal_round_trip_aad_and_tamper(fake):
    s = security.seal("refresh-token-value", "refresh:conn-1")
    assert security.unseal(s, "refresh:conn-1") == "refresh-token-value"
    with pytest.raises(NovaError):
        security.unseal(s, "refresh:conn-2")  # copied to another row
    parts = s.split(".")
    tampered = ".".join(parts[:3] + [parts[3][:-2] + ("A" if parts[3][-2] != "A" else "B") + parts[3][-1]])
    with pytest.raises(NovaError):
        security.unseal(tampered, "refresh:conn-1")


def test_key_rotation(fake, monkeypatch):
    from nova_ads.config import get_settings
    old = security.seal("v", "a")
    new_key = base64.b64encode(b"k" * 32).decode()
    monkeypatch.setenv("TOKEN_ENCRYPTION_KEY_PREVIOUS", get_settings().token_encryption_key)
    monkeypatch.setenv("TOKEN_ENCRYPTION_KEY", new_key)
    get_settings.cache_clear()
    assert security.needs_reseal(old) and security.unseal(old, "a") == "v"
    assert not security.needs_reseal(security.seal("v", "a"))
    get_settings.cache_clear()


def test_redaction():
    out = redact({"refresh_token": "1//abc", "note": "Bearer ya29.secret", "nested": [{"api_key": "x"}]})
    assert out["refresh_token"] == "[REDACTED]" and "ya29" not in out["note"] and out["nested"][0]["api_key"] == "[REDACTED]"


# ------------------------------------------------------------------ SSRF
def public(host):
    return ["93.184.216.34"]


@pytest.mark.parametrize("url", ["http://127.0.0.1/", "https://localhost/", "https://intranet/", "https://db.internal/", "https://user:pw@example.com/",
                                 "https://example.com:8443/", "ftp://example.com/", "https://[::1]/", "file:///etc/passwd"])
def test_ssrf_url_rules(url):
    with pytest.raises(NovaError):
        W.check_url(url, public)


@pytest.mark.parametrize("ip", ["10.0.0.5", "127.0.0.1", "169.254.169.254", "192.168.1.1", "::1", "::ffff:10.0.0.1", "100.64.0.1", "fd00::1"])
def test_ssrf_dns_to_private_refused(ip):
    with pytest.raises(NovaError) as e:
        W.check_url("https://rebind.example.com/", lambda h: [ip])
    assert e.value.code == "invalid_url"


def test_ssrf_redirect_to_private_refused():
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://evil.example.net/"})
    resolver = lambda h: ["93.184.216.34"] if h == "shop.example.com" else ["10.1.2.3"]  # noqa: E731
    with pytest.raises(NovaError) as e:
        W.safe_get("https://shop.example.com/", resolver, client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert e.value.code == "invalid_url"


def test_connects_to_vetted_ip_with_host_header():
    seen = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen["url"], seen["host"] = str(req.url), req.headers["host"]
        return httpx.Response(200, html="<html><head><title>Running Shoes Online Store</title></head><body><h1>Shoes</h1><form></form></body></html>")
    out = W.inspect_landing_page("https://shop.example.com/x", ["running shoes"], check_links=False, resolver=public,
                                 client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert seen["url"].startswith("https://93.184.216.34/") and seen["host"] == "shop.example.com"
    assert out["title"] == "Running Shoes Online Store" and out["forms"] == 1
    assert "JavaScript-rendered content" in out["not_verified"]


def test_tracking_scan():
    html = "<script src='https://www.googletagmanager.com/gtm.js?id=GTM-ABC123'></script><script>gtag('config','AW-123456789');gtag('config','AW-123456789');</script> UA-12345-1"
    t = W.scan_tracking(html)
    assert t["gtm_containers"] == ["GTM-ABC123"] and t["google_ads_ids"] == ["AW-123456789"] and t["duplicate_gtag_config"] == ["AW-123456789"] and t["universal_analytics_ids"]


# ------------------------------------------------------------------ plan structure
def _plan(ops):
    return P.new_plan("t", {"customer_id": ACCT, "name": "x", "currency": "INR", "timezone": "Asia/Kolkata", "manager": False, "login_customer_id": None}, ops, {})


def test_mask_must_match_payload():
    with pytest.raises(NovaError):
        _plan([P.op(id="a", kind="campaign", action="update", resource_name=f"customers/{ACCT}/campaigns/1", field_mask=["name"],
                    payload={"name": "x", "status": "ENABLED"}, reason="xxx", spending_effect="xxx", recovery="xxx")])


def test_cross_account_reference_refused():
    with pytest.raises(NovaError):
        _plan([P.op(id="a", kind="ad_group_criterion", action="create", payload={"adGroup": "customers/9999999999/adGroups/1", "keyword": {"text": "x", "matchType": "EXACT"}},
                    reason="xxx", spending_effect="xxx", recovery="xxx")])


def test_status_removed_refused_and_campaign_removal_is_explicit():
    with pytest.raises(NovaError):
        _plan([P.op(id="a", kind="campaign", action="update", resource_name=f"customers/{ACCT}/campaigns/1", field_mask=["status"], payload={"status": "REMOVED"},
                    reason="xxx", spending_effect="xxx", recovery="xxx")])
    # An explicit removal is a valid plan shape; the engine enforces PAUSED-first and approval (tests/test_engine.py).
    _plan([P.op(id="a", kind="campaign", action="remove", resource_name=f"customers/{ACCT}/campaigns/1", reason="xxx", spending_effect="xxx", recovery="xxx")])
    with pytest.raises(NovaError):  # a removal still names one resource and nothing else
        _plan([P.op(id="a", kind="campaign", action="remove", resource_name=f"customers/{ACCT}/campaigns/1", field_mask=["name"], payload={"name": "x"},
                    reason="xxx", spending_effect="xxx", recovery="xxx")])


def test_rsa_rules():
    with pytest.raises(NovaError):
        P.rsa_validate(["A", "B"], ["d1", "d2"])
    with pytest.raises(NovaError):
        P.rsa_validate(["A" * 31, "B", "C"], ["d1", "d2"])
    P.rsa_validate(["জুতা কিনুন অনলাইনে", "B", "C"], ["d1", "d2"])  # Bengali counts one unit per character


def test_image_signature_and_size():
    png = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + struct.pack(">II", 1200, 628) + b"\x00" * 20
    payload = P.image_asset_payload("hero", base64.b64encode(png).decode(), "MARKETING_IMAGE")
    assert payload["_checked"]["width"] == 1200
    with pytest.raises(NovaError):
        P.image_asset_payload("x", base64.b64encode(b"<svg onload=alert(1)>").decode(), "AD_IMAGE")
    with pytest.raises(NovaError):
        P.image_asset_payload("x", base64.b64encode(png).decode(), "SQUARE_MARKETING_IMAGE")  # wrong aspect ratio


def test_csv_formula_injection_neutralised():
    body, _, _ = S.export({"rows": [{"search_term_view": {"search_term": "=HYPERLINK(\"http://x\")"}}]}, "csv")
    assert "'=HYPERLINK" in body.decode("utf-8-sig")
