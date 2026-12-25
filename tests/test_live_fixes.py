"""Regressions found by running every tool against a live account (Dec 2026)."""
from __future__ import annotations

import json

from nova_ads import gaql, mcp_server as M, plans
from nova_ads.ads_client import map_google_failure


def test_during_last_90_days_is_rewritten():
    q, _ = gaql.bounded_gaql("SELECT campaign.id, metrics.clicks FROM campaign WHERE segments.date DURING LAST_90_DAYS", 100)
    assert "DURING" not in q and "BETWEEN '" in q and q.endswith("LIMIT 100")
    q, _ = gaql.bounded_gaql("SELECT campaign.id FROM campaign WHERE segments.date DURING LAST_30_DAYS", 100)
    assert "DURING LAST_30_DAYS" in q


def test_bare_geo_ids_accepted():
    assert plans.geo_resource("1007828") == plans.geo_resource("geoTargetConstants/1007828") == "geoTargetConstants/1007828"


def test_explorer_access_error_is_explained():
    e = map_google_failure({"errors": [{"errorCode": {"authorizationError": "DEVELOPER_TOKEN_NOT_APPROVED"}, "message": "explorer"}]}, status=403)
    assert e.code == "api_access_level_too_low" and "Basic" in e.message


def test_google_reason_is_in_the_message():
    e = map_google_failure({"errors": [{"errorCode": {"queryError": "UNRECOGNIZED_FIELD"}, "message": "Unrecognized field x"}]}, status=400)
    assert "Unrecognized field x" in e.message


def test_large_results_are_trimmed():
    out, warn = M._fit({"rows": [{"text": "x" * 500} for _ in range(1000)], "row_count": 1000})
    assert len(json.dumps(out)) <= M.MAX_RESULT_CHARS and out["truncated"] and warn
    small, warn = M._fit({"rows": [1, 2, 3]})
    assert small == {"rows": [1, 2, 3]} and not warn


def test_change_history_has_no_personal_fields():
    import inspect
    assert "user_email" not in inspect.getsource(M.account_change_history)


def test_forecast_request_matches_googles_schema(fake, monkeypatch):
    import datetime as dt

    from google.ads.googleads.v26.services.types.keyword_plan_idea_service import GenerateKeywordForecastMetricsRequest as Req
    from google.protobuf import json_format

    from nova_ads import db as D, services as S
    from .conftest import ACCOUNT, token_principal

    sent = {}
    monkeypatch.setattr(fake, "call", lambda svc, method, body, max_results=1000: sent.update(body) or {})
    day = lambda n: (dt.date.today() + dt.timedelta(days=n)).isoformat()  # noqa: E731
    with D.session_scope() as db:
        S.keyword_forecast(db, token_principal(), ACCOUNT, [{"text": "banquet hall", "match_type": "PHRASE"}], ["2356"], "1000", "20", day(3), day(30))
    req = json_format.ParseDict(sent, Req.pb(Req()))  # raises on a field Google does not have
    assert list(req.campaign.geo_target_constants) == ["geoTargetConstants/2356"]
    assert req.campaign.ad_groups[0].keywords[0].text == "banquet hall"


def test_cron_runs_only_due_rules_and_keeps_alerts_it_could_not_check(fake, monkeypatch):
    from sqlalchemy import select

    from nova_ads import analysis as A, db as D
    from nova_ads.config import NovaError

    fake.on(r"FROM campaign WHERE segments\.date", [{"campaign": {"id": "2", "name": "G", "status": "ENABLED"},
                                                     "metrics": {"impressions": "100", "clicks": "9", "cost_micros": "90000000", "conversions": 0}}])
    with D.session_scope() as db:
        assert A.run_monitors(db, due_only=True)["rules"] == 8
    with D.session_scope() as db:
        assert A.run_monitors(db, due_only=True) == {"rules": 0}  # daily rules already ran today
        for r in db.scalars(select(D.MonitoringRule)):
            r.last_run_at -= 86400

    def down(*a, **k):
        raise NovaError("google_rate_limited", "quota", 429)
    monkeypatch.setattr(fake, "search", down)
    with D.session_scope() as db:
        assert A.run_monitors(db, due_only=True)["rules"] == 8  # due again the next day
        kept = db.scalars(select(D.Alert).where(D.Alert.kind == "zero_conversions")).all()
        assert kept and all(a.resolved_at is None for a in kept)


def test_google_type_field_keeps_its_name():
    from google.ads.googleads.v26.services.types.google_ads_service import GoogleAdsRow

    from nova_ads.ads_client import GoogleAdsApi

    row = GoogleAdsRow()
    row.ad_group_ad.ad.type_ = "RESPONSIVE_SEARCH_AD"
    row.recommendation.type_ = "CAMPAIGN_BUDGET"
    out = GoogleAdsApi._to_dict(row, snake=True)
    assert out["ad_group_ad"]["ad"]["type"] == "RESPONSIVE_SEARCH_AD" and out["recommendation"]["type"] == "CAMPAIGN_BUDGET"


def test_search_builds_valid_gaql():
    from nova_ads.gaql import build_search_query
    q = build_search_query(["campaign.id"], "campaign", ["campaign.status = 'PAUSED'", "campaign.id > 1"], None, 5)
    assert q == "SELECT campaign.id FROM campaign WHERE campaign.status = 'PAUSED' AND campaign.id > 1 LIMIT 5"


def test_analytics_uses_the_sign_in_that_granted_it(fake):
    import pytest

    from nova_ads import core, db as D, services as S
    from nova_ads.config import NovaError

    from .conftest import token_principal
    with D.session_scope() as db:
        assert S._connection_for(db, token_principal(), None, "ga4") == "conn-1"  # none granted it: google_rest then explains which consent is missing
        db.add(D.GoogleConnection(id="conn-2", email="b@example.test", scopes=list(core.SCOPE_SETS["ga4"])))
        db.flush()
        assert S._connection_for(db, token_principal(), None, "ga4") == "conn-2"
        db.add(D.GoogleConnection(id="conn-3", email="c@example.test", scopes=list(core.SCOPE_SETS["ga4"])))
        db.flush()
        with pytest.raises(NovaError):
            S._connection_for(db, token_principal(), None, "ga4")


def test_asset_campaign_requests_match_what_google_accepts(fake):
    from google.ads.googleads.v26.services.types.google_ads_service import MutateGoogleAdsRequest as Req
    from google.protobuf import json_format

    from nova_ads import db as D, engine as E

    from .conftest import ACCOUNT, token_principal
    img = [f"customers/{ACCOUNT}/assets/7"]
    spec = dict(name="T", daily_budget="1000", contains_eu_political_advertising=False, business_context={}, locations=["1007828"], final_url="https://example.com/",
                business_name="B", headlines=["H"], descriptions=["D"], long_headline="L", marketing_images=img, square_images=img, logos=img)
    built = {}
    with D.session_scope() as db:
        for t in ("DISPLAY", "DEMAND_GEN"):
            plan = E.preview_plan(db, token_principal(), E.create_campaign_plan(db, token_principal(), ACCOUNT, {**spec, "campaign_type": t})["plan_id"])["plan"]
            json_format.ParseDict({"customerId": ACCOUNT, "mutateOperations": E.compile_ops(plan)}, Req.pb(Req()))  # raises on a field Google does not have
            built[t] = {o["id"]: o["payload"] for o in plan["operations"]}
        call = E.preview_plan(db, token_principal(), E.create_conversion_action_plan(db, token_principal(), ACCOUNT, "C", "PHONE_CALL_LEAD", "AD_CALL", "100")["plan_id"])["plan"]
        crit = E.preview_plan(db, token_principal(), E.create_optimisation_plan(db, token_principal(), ACCOUNT, [
            {"kind": "campaign_criterion", "action": "create", "reason": "bare ids", "payload": {"campaign": f"customers/{ACCOUNT}/campaigns/1", "location": {"geo_target_constant": "1007828"}}}])["plan_id"])["plan"]
    assert built["DISPLAY"]["location0"]["location"]["geoTargetConstant"] == "geoTargetConstants/1007828"
    assert "squareLogoImages" in built["DISPLAY"]["ad"]["ad"]["responsiveDisplayAd"] and "logoImages" in built["DEMAND_GEN"]["ad"]["ad"]["demandGenMultiAssetAd"]
    assert built["DEMAND_GEN"]["campaign"]["demandGenCampaignSettings"] == {"upgradedTargeting": False}
    assert call["operations"][0]["payload"]["valueSettings"]["alwaysUseDefaultValue"] is True
    assert crit["operations"][0]["payload"]["location"]["geoTargetConstant"] == "geoTargetConstants/1007828"
