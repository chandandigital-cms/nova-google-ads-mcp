"""Optional live tests against a dedicated Google Ads TEST account. Skipped unless NOVA_LIVE_TESTS=1.

They are read-only plus ONE validate_only call: nothing is created or changed in the account.
Needs: GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, NOVA_LIVE_REFRESH_TOKEN, NOVA_LIVE_CUSTOMER_ID (10 digits),
optional NOVA_LIVE_LOGIN_CUSTOMER_ID. Results of these tests are the only basis for calling a feature live-verified.
"""
from __future__ import annotations

import os

import pytest

pytestmark = [pytest.mark.live, pytest.mark.skipif(os.environ.get("NOVA_LIVE_TESTS") != "1", reason="live tests disabled (set NOVA_LIVE_TESTS=1)")]


@pytest.fixture(scope="module")
def api():
    from nova_ads.ads_client import GoogleAdsApi
    return GoogleAdsApi(os.environ["NOVA_LIVE_REFRESH_TOKEN"], os.environ.get("NOVA_LIVE_LOGIN_CUSTOMER_ID") or None)


CID = os.environ.get("NOVA_LIVE_CUSTOMER_ID", "")


def test_list_accessible(api):
    assert isinstance(api.list_accessible_customers(), list)


def test_identity_and_campaign_report(api):
    r = api.search(CID, "SELECT customer.id, customer.currency_code, customer.time_zone, customer.test_account FROM customer LIMIT 1", 1)
    assert r.rows and str(r.rows[0]["customer"]["id"]) == CID
    assert r.rows[0]["customer"].get("test_account") is True, "Run live tests only against a Google Ads TEST account."
    api.search(CID, "SELECT campaign.id, metrics.cost_micros FROM campaign WHERE segments.date DURING LAST_7_DAYS LIMIT 10", 10)


def test_validate_only_paused_search_campaign(api):
    from nova_ads import engine as E, plans as P
    r = api.search(CID, "SELECT customer.currency_code, customer.time_zone FROM customer LIMIT 1", 1)
    c = r.rows[0]["customer"]
    acct = {"customer_id": CID, "name": "live", "currency": c["currency_code"], "timezone": c["time_zone"], "manager": False, "login_customer_id": None}
    spec = P.SearchSpec(name="Nova live validate", daily_budget="1.00", locations=["geoTargetConstants/2356"], contains_eu_political_advertising=False,
                        business_context={"test": True}, groups=[{"name": "G", "cpc_bid": "0.10", "keywords": [{"text": "nova test", "match_type": "EXACT"}],
                                                                  "headlines": ["Nova Test One", "Nova Test Two", "Nova Test Three"],
                                                                  "descriptions": ["Validation only.", "Nothing is created."], "final_url": "https://example.com"}])
    ops = P.search_campaign_operations(spec, acct, "livetest")
    api.mutate(CID, E.compile_ops({"operations": ops}), validate_only=True)
