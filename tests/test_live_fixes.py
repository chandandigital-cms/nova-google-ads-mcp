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
