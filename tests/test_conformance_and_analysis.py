"""(1) Every payload the builders produce parses into the official google-ads library's v26 MutateGoogleAdsRequest protobuf
(unknown field or wrong enum = failure). This checks schema shape offline; it is NOT a Google validate_only call.
(2) Audit, optimisation and monitoring run against the fake Google and produce the promised structure."""
from __future__ import annotations

import base64
import struct

import pytest

from nova_ads import analysis as A, db as D, engine as E, plans as P
from nova_ads.ads_client import GoogleAdsApi

from .conftest import ACCOUNT, admin_principal, token_principal
from .test_engine import search_spec

ACCT = {"customer_id": ACCOUNT, "name": "x", "currency": "INR", "timezone": "Asia/Kolkata", "manager": False, "login_customer_id": None}
IMG = [f"customers/{ACCOUNT}/assets/{i}" for i in (11, 12, 13)]


@pytest.fixture(scope="module")
def proto():
    api = GoogleAdsApi("dummy-refresh-token")  # no network: only the request types are used

    def parse(ops: list[dict]) -> None:
        plan = {"operations": ops}
        api._request("MutateGoogleAdsRequest", {"customerId": ACCOUNT, "mutateOperations": E.compile_ops(plan), "validateOnly": True})
    return parse


def test_search_campaign_payload_matches_v26(proto):
    spec = P.SearchSpec(**search_spec(bidding="MAXIMIZE_CONVERSIONS", target_cpa="200.00", ai_max=True, languages=["languageConstants/1000"],
                                      schedules=[{"day_of_week": "MONDAY", "start_hour": 9, "end_hour": 18}], devices=[{"type": "MOBILE", "bid_modifier": 1.2}],
                                      proximities=[{"radius_km": 10, "latitude": 22.57, "longitude": 88.36}],
                                      sitelinks=[{"link_text": "Sale", "final_url": "https://shop.example.com/sale"}], callouts=["Free delivery"],
                                      negative_keywords=[{"text": "free", "match_type": "BROAD"}]))
    proto(P.search_campaign_operations(spec, ACCT, "abcd1234"))


def test_impression_share_bidding_matches_v26(proto):
    spec = P.SearchSpec(**search_spec(bidding="TARGET_IMPRESSION_SHARE", impression_share_location="TOP_OF_PAGE", impression_share_fraction="0.6", cpc_bid_ceiling="50.00"))
    proto(P.search_campaign_operations(spec, ACCT, "abcd1234"))


@pytest.mark.parametrize("ctype,extra", [
    ("DISPLAY", {"long_headline": "Shoes for every run", "business_name": "Shop", "final_url": "https://shop.example.com", "headlines": ["Run"], "descriptions": ["Fast shoes"]}),
    ("DEMAND_GEN", {"business_name": "Shop", "final_url": "https://shop.example.com", "headlines": ["Run"], "descriptions": ["Fast shoes"]}),
    ("SHOPPING", {"merchant_id": "123456", "feed_label": "IN", "cpc_bid": "5.00"}),
    ("APP", {"app_id": "com.example.app", "app_store": "GOOGLE_APP_STORE", "target_cpa": "40.00", "headlines": ["Get it"], "descriptions": ["Install now"]}),
    ("PERFORMANCE_MAX", {"long_headline": "Shoes for every run", "business_name": "Shop", "final_url": "https://shop.example.com",
                         "headlines": ["Run", "Fast", "Light"], "descriptions": ["Fast shoes", "Order online today"], "search_themes": ["running shoes"]}),
])
def test_asset_campaign_payloads_match_v26(proto, ctype, extra):
    spec = P.AssetCampaignSpec(campaign_type=ctype, name="T", daily_budget="100.00", contains_eu_political_advertising=False, business_context={},
                               locations=["geoTargetConstants/2356"], marketing_images=[IMG[0]], square_images=[IMG[1]], logos=[IMG[2]], **extra)
    existing = {t: f"customers/{ACCOUNT}/assets/{900 + i}" for i, t in enumerate(P.pmax_repeated_texts(spec))}
    proto(P.asset_campaign_operations(spec, ACCT, "abcd1234", existing))
    if ctype == "PERFORMANCE_MAX":
        proto(P.text_asset_operations(["Run"], ACCT))


def test_extension_assets_match_v26(proto):
    png = base64.b64encode(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + struct.pack(">II", 300, 300) + b"\x00" * 20).decode()
    kinds = [("structured_snippet", {"header": "Brands", "values": ["A", "B", "C"]}), ("call", {"country_code": "IN", "phone_number": "+91 98300 00000"}),
             ("price", {"offerings": [{"header": f"Plan {i}", "description": "Monthly", "final_url": "https://shop.example.com", "price": "99.00"} for i in range(3)]}),
             ("promotion", {"target": "Shoes", "percent_off": "10", "final_url": "https://shop.example.com"}), ("business_name", {"text": "Shop"}),
             ("youtube_video", {"video_id": "dQw4w9WgXcQ"}), ("image", {"data_base64": png, "name": "sq"})]
    ops = []
    for i, (kind, a) in enumerate(kinds):
        payload, field = P.extension_asset(kind, a, "INR")
        rn = f"customers/{ACCOUNT}/assets/{-1000 - i}"
        ops.append(P.op(id=f"a{i}", kind="asset", action="create", payload={"resourceName": rn, **payload}, reason="xxx", spending_effect="xxx", recovery="xxx"))
        ops.append(P.op(id=f"l{i}", kind="campaign_asset", action="create", payload={"campaign": f"customers/{ACCOUNT}/campaigns/1", "asset": rn, "fieldType": field},
                        depends_on=[f"a{i}"], reason="xxx", spending_effect="xxx", recovery="xxx"))
    proto(ops)


def test_update_and_remove_payloads_match_v26(proto):
    proto([P.op(id="u", kind="campaign_budget", action="update", resource_name=f"customers/{ACCOUNT}/campaignBudgets/1", field_mask=["amountMicros"],
                payload={"amountMicros": "5000000"}, reason="xxx", spending_effect="xxx", recovery="xxx"),
           P.op(id="r", kind="ad_group_criterion", action="remove", resource_name=f"customers/{ACCOUNT}/adGroupCriteria/1~2", reason="xxx", spending_effect="xxx", recovery="xxx"),
           P.op(id="e", kind="ad", action="update", resource_name=f"customers/{ACCOUNT}/ads/9", field_mask=["responsiveSearchAd.path1"],
                payload={"responsiveSearchAd": {"path1": "shoes"}}, reason="xxx", spending_effect="xxx", recovery="xxx")])


def test_unknown_field_is_rejected_locally(proto):
    from nova_ads.config import NovaError
    with pytest.raises(NovaError) as e:
        proto([P.op(id="x", kind="campaign_budget", action="create", payload={"resourceName": f"customers/{ACCOUNT}/campaignBudgets/-1", "amountMicrosTypo": "1"},
                    reason="xxx", spending_effect="xxx", recovery="xxx")])
    assert e.value.code == "invalid_payload"


# ------------------------------------------------------------------ analysis
def seed_reports(fake):
    camp = lambda i, name, cost, conv, imp="5000", status="ENABLED", ch="SEARCH", bid="MANUAL_CPC": {  # noqa: E731
        "campaign": {"id": str(i), "name": name, "status": status, "advertising_channel_type": ch, "bidding_strategy_type": bid},
        "campaign_budget": {"amount_micros": "1000000000"},
        "metrics": {"impressions": imp, "clicks": "300" if imp != "0" else "0", "cost_micros": str(cost), "conversions": conv, "conversions_value": conv * 1000}}
    fake.on(r"FROM campaign WHERE segments\.date[^']*'[^']*' AND '[^']*' ORDER BY metrics\.cost_micros",
            [camp(1, "Brand", 5_000_000_000, 40), camp(2, "Generic", 9_000_000_000, 0), camp(3, "Silent", 0, 0, imp="0")])
    fake.on(r"FROM conversion_action", [{"conversion_action": {"status": "ENABLED", "primary_for_goal": True, "type": "WEBPAGE"}}])
    fake.on(r"FROM search_term_view", [{"search_term_view": {"search_term": "free shoes", "status": "NONE"}, "campaign": {"id": "2", "name": "Generic"}, "ad_group": {"id": "7", "name": "G"},
                                        "metrics": {"clicks": "50", "cost_micros": "3000000000", "conversions": 0}}])


def test_audit_transparent_score(fake):
    seed_reports(fake)
    with D.session_scope() as db:
        out = A.run_audit(db, token_principal(), ACCOUNT, "2026-11-01", "2026-11-30")
    assert out["score"] is not None and 0 <= out["score"] <= 100 and 0 < out["coverage_pct"] <= 100
    ids = {f["id"]: f["status"] for f in out["findings"]}
    assert ids["campaigns.spend_without_conversions"] == "fail" and ids["campaigns.no_impressions"] == "fail" and ids["tracking.primary_conversion"] == "pass"
    scored = [f for f in out["findings"] if f["status"] in ("pass", "fail") and f["weight"]]
    expect = round(100 * sum(f["weight"] for f in scored if f["status"] == "pass") / sum(f["weight"] for f in scored))
    assert out["score"] == expect
    with D.session_scope() as db:
        again = A.run_audit(db, token_principal(), ACCOUNT, "2026-11-01", "2026-11-30")
    assert again["comparison"]["previous_score"] == out["score"]


def test_optimisation_recommendations_have_required_fields(fake):
    seed_reports(fake)
    with D.session_scope() as db:
        out = A.optimise(db, token_principal(), ACCOUNT, "2026-11-01", "2026-11-30")
    assert out["recommendations"], out
    need = {"problem", "supporting_data", "recommended_action", "expected_benefit", "risk_level", "confidence", "proposed_changes", "validation_status"}
    for r in out["recommendations"]:
        assert need <= r.keys() and "not a guarantee" in r["expected_benefit"]
    assert any(r["rule"] == "campaign_waste" for r in out["recommendations"])


def test_monitoring_alerts_dedupe_and_resolve(fake):
    fake.on(r"FROM campaign WHERE segments\.date", [{"campaign": {"id": "2", "name": "Generic", "status": "ENABLED"}, "metrics": {"impressions": "100", "clicks": "10", "cost_micros": "50000000", "conversions": 0}}])
    with D.session_scope() as db:
        A.run_monitors(db)
    with D.session_scope() as db:
        alerts = A.list_alerts(db, token_principal())
        assert any(a["kind"] == "zero_conversions" for a in alerts)
        n = len(alerts)
    with D.session_scope() as db:
        A.run_monitors(db)
        assert len(A.list_alerts(db, token_principal())) == n  # deduplicated
    fake.canned.clear()
    with D.session_scope() as db:
        A.run_monitors(db)
        assert not [a for a in A.list_alerts(db, token_principal()) if a["kind"] == "zero_conversions"]  # auto-resolved
    assert not [m for m in fake.mutations if not m["validate_only"]]  # monitoring never changes the account
