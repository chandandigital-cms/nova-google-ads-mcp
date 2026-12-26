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


def test_images_by_url_and_existing_asset(fake, monkeypatch):
    import struct

    import pytest

    from nova_ads import db as D, engine as E, web_inspect as W
    from nova_ads.config import NovaError

    from .conftest import ACCOUNT, token_principal
    png = lambda w, h: b"\x89PNG\r\n\x1a\n" + b"\0\0\0\rIHDR" + struct.pack(">II", w, h) + b"\0" * 20  # noqa: E731
    pages = {"https://x.test/ok.png": (200, png(1200, 628)), "https://x.test/tall.png": (200, png(600, 900)), "https://x.test/gone.png": (404, b"")}
    monkeypatch.setattr(W, "safe_get", lambda url, **k: dict(zip(("status", "body"), pages[url])))
    camp = f"customers/{ACCOUNT}/campaigns/1"
    with D.session_scope() as db:
        new = E.create_asset_plan(db, token_principal(), ACCOUNT, [{"kind": "image", "name": "n", "url": "https://x.test/ok.png"}], "campaign", camp)
        ops = E.preview_plan(db, token_principal(), new["plan_id"])["plan"]["operations"]
        assert ops[1]["payload"]["fieldType"] == "AD_IMAGE" and ops[0]["payload"]["imageAsset"]["data"].startswith("(image,")  # no base64 in the AI's context
        assert D.ChangePlan and db.get(D.ChangePlan, new["plan_id"]).plan_json["operations"][0]["payload"]["imageAsset"]["data"].startswith("iVBOR")
        old = E.create_asset_plan(db, token_principal(), ACCOUNT, [{"kind": "image", "asset_id": "77"}], "campaign", camp)
        assert E.preview_plan(db, token_principal(), old["plan_id"])["plan"]["operations"][0]["payload"]["asset"].endswith("/assets/77") and old["operation_count"] == 1
        for bad in ("tall", "gone"):
            with pytest.raises(NovaError):
                E.create_asset_plan(db, token_principal(), ACCOUNT, [{"kind": "image", "url": f"https://x.test/{bad}.png"}], "campaign", camp)


def test_labels_and_negative_lists(fake):
    import pytest

    from nova_ads import db as D, engine as E
    from nova_ads.config import NovaError

    from .conftest import ACCOUNT, token_principal
    base, p = f"customers/{ACCOUNT}", token_principal()
    link = f"{base}/campaignSharedSets/5~9"
    fake.put("campaign_shared_set", link, status="ENABLED")
    with D.session_scope() as db:
        ops = lambda out: E.preview_plan(db, p, out["plan_id"])["plan"]["operations"]  # noqa: E731
        o = ops(E.create_negative_list_plan(db, p, ACCOUNT, "create", "why not", name="L", keywords=[{"text": "free"}], campaign_ids=["5"]))
        assert [x["kind"] for x in o] == ["shared_set", "shared_criterion", "campaign_shared_set"] and o[1]["payload"]["keyword"] == {"text": "free", "matchType": "PHRASE"}
        o = ops(E.create_label_plan(db, p, ACCOUNT, "attach", "why not", label_id="3", target="keyword", target_ids=["5~6"]))
        assert o[0]["payload"] == {"label": f"{base}/labels/3", "adGroupCriterion": f"{base}/adGroupCriteria/5~6"}
        for bad in (dict(action="attach", label_id="3", target="ad", target_ids=["5"]), dict(action="create"), dict(action="attach", label_id="3")):
            with pytest.raises(NovaError):
                E.create_label_plan(db, p, ACCOUNT, reason="why not", **bad)
        with pytest.raises(NovaError):
            E.create_negative_list_plan(db, p, ACCOUNT, "attach", "why not", list_id="9")
        plan = E.create_negative_list_plan(db, p, ACCOUNT, "detach", "why not", list_id="9", campaign_ids=["5"])
        row, body, account = E.load_plan(db, p, plan["plan_id"], "read")
        fake.state[link]["status"] = "REMOVED"  # Google still returns removed links
        assert E.verify(db, account, body, [None])[0]["status"] == "succeeded"


def test_ga4_tools_build_official_requests(fake, monkeypatch):
    from nova_ads import db as D, services as S

    from .conftest import token_principal
    seen = []

    def rest(db, conn, product, method, url, body=None, http=None):
        seen.append((method, url.split("googleapis.com/")[1], body))
        return {"googleAdsLinks": [{"customerId": "1", "creatorEmailAddress": "a@example.test"}], "dimensionHeaders": [{"name": "country"}], "metricHeaders": [{"name": "activeUsers"}],
                "rows": [{"dimensionValues": [{"value": "India"}], "metricValues": [{"value": "4"}]}]}
    monkeypatch.setattr(S, "google_rest", rest)
    with D.session_scope() as db:
        p = token_principal()
        assert "creatorEmailAddress" not in str(S.ga4_property(db, p, "12", "google_ads_links"))
        out = S.ga4_run(db, p, "12", "runRealtimeReport", {"dimensions": ["country"], "metrics": ["activeUsers"], "dimensionFilter": {"filter": {"field_name": "country", "string_filter": {"value": "India"}}}})
        assert out["rows"] == [{"country": "India", "activeUsers": "4"}]
        S.ga4_run(db, p, "12", "runReport", {"dimensions": ["country"], "metrics": ["sessions"], "conversionSpec": {"attribution_model": "LAST_CLICK"}})
    assert seen[0][1] == "v1beta/properties/12/googleAdsLinks?pageSize=200"
    assert seen[1][1] == "v1beta/properties/12:runRealtimeReport" and seen[1][2]["dimensionFilter"] == {"filter": {"fieldName": "country", "stringFilter": {"value": "India"}}}
    assert seen[2][1].startswith("v1alpha/") and seen[2][2]["conversionSpec"] == {"attributionModel": "LAST_CLICK"}


def test_account_limited_token_cannot_read_analytics(fake):
    import pytest

    from nova_ads import db as D, services as S
    from nova_ads.config import NovaError

    from .conftest import ACCOUNT, token_principal
    limited = token_principal(accounts=[ACCOUNT])
    with D.session_scope() as db:
        for call in (lambda: S.ga4_properties(db, limited), lambda: S.gtm(db, limited), lambda: S.merchant(db, limited, "1"),
                     lambda: S.ga4_run(db, limited, "1", "runReport", {})):
            with pytest.raises(NovaError) as e:
                call()
            assert e.value.code == "forbidden"


def test_change_event_limit_leaves_room_for_the_extra_row():
    _, limit = gaql.bounded_gaql("SELECT change_event.change_date_time FROM change_event WHERE change_event.change_date_time > '2026-01-01'", 1_000_000_000)
    assert limit + 1 == 10_000  # Google refuses more; search() adds one row to detect truncation
