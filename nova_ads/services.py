"""Read services: GAQL reports, comparisons, pacing, exports, Keyword Planner, and GA4 / GTM / Merchant Center reads.

Everything here is read-only towards Google. Row limits are configurable (MAX_ROWS_PER_QUERY, HARD_MAX_ROWS); a result
that hit its limit says ``truncated: true`` instead of silently dropping rows.
"""
from __future__ import annotations

import csv
import datetime as dt
import io
import json
import re
from collections import Counter, defaultdict
from decimal import Decimal
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy.orm import Session

from . import db as D
from .config import NovaError, get_settings
from .core import SCOPE_SETS, Principal, ads_client, ads_for, google_rest, identity, resolve_account
from .gaql import bounded_gaql, date_window, gaql_string, iso_date, money_micros, numeric_id


def max_rows(requested: int | None = None) -> int:
    s = get_settings()
    return max(1, min(requested or s.max_rows_per_query, s.hard_max_rows))


def run_query(db: Session, p: Principal, account_id: str, query: str, limit: int | None = None) -> tuple[D.AdsAccount, dict]:
    account = resolve_account(db, p, account_id, "read")
    q, lim = bounded_gaql(query, max_rows(limit), limit)
    r = ads_for(db, account).search(account.customer_id, q, lim)
    return account, {"rows": r.rows, "row_count": len(r.rows), "truncated": r.truncated, "limit": lim, "query": q, "request_id": r.request_id}


METRICS = "metrics.impressions, metrics.clicks, metrics.cost_micros, metrics.conversions, metrics.conversions_value"

# Named reports. {w} is the date filter. Every query is still passed through bounded_gaql.
REPORTS: dict[str, str] = {
    "account": f"SELECT customer.id, customer.descriptive_name, {METRICS}, metrics.all_conversions FROM customer WHERE {{w}}",
    "campaign": f"SELECT campaign.id, campaign.name, campaign.status, campaign.advertising_channel_type, campaign.bidding_strategy_type, campaign.campaign_budget, campaign_budget.amount_micros, {METRICS} FROM campaign WHERE {{w}} ORDER BY metrics.cost_micros DESC",
    "ad_group": f"SELECT campaign.id, campaign.name, ad_group.id, ad_group.name, ad_group.status, ad_group.type, ad_group.cpc_bid_micros, {METRICS} FROM ad_group WHERE {{w}} ORDER BY metrics.cost_micros DESC",
    "ad": f"SELECT campaign.id, campaign.name, ad_group.id, ad_group.name, ad_group_ad.resource_name, ad_group_ad.status, ad_group_ad.ad.id, ad_group_ad.ad.type, ad_group_ad.ad.final_urls, ad_group_ad.ad_strength, ad_group_ad.policy_summary.approval_status, ad_group_ad.policy_summary.review_status, {METRICS} FROM ad_group_ad WHERE {{w}} ORDER BY metrics.cost_micros DESC",
    "keyword": f"SELECT campaign.id, campaign.name, ad_group.id, ad_group.name, ad_group_criterion.resource_name, ad_group_criterion.keyword.text, ad_group_criterion.keyword.match_type, ad_group_criterion.status, ad_group_criterion.quality_info.quality_score, ad_group_criterion.quality_info.creative_quality_score, ad_group_criterion.quality_info.post_click_quality_score, ad_group_criterion.quality_info.search_predicted_ctr, ad_group_criterion.cpc_bid_micros, metrics.search_impression_share, {METRICS} FROM keyword_view WHERE {{w}} ORDER BY metrics.cost_micros DESC",
    "search_term": f"SELECT search_term_view.resource_name, search_term_view.search_term, search_term_view.status, campaign.id, campaign.name, ad_group.id, ad_group.name, segments.search_term_match_type, {METRICS} FROM search_term_view WHERE {{w}} ORDER BY metrics.cost_micros DESC",
    "device": f"SELECT campaign.id, campaign.name, segments.device, {METRICS} FROM campaign WHERE {{w}} ORDER BY metrics.cost_micros DESC",
    "geographic": f"SELECT campaign.id, campaign.name, geographic_view.country_criterion_id, geographic_view.location_type, segments.geo_target_city, segments.geo_target_region, {METRICS} FROM geographic_view WHERE {{w}} ORDER BY metrics.cost_micros DESC",
    "age": f"SELECT campaign.id, campaign.name, ad_group.id, ad_group_criterion.age_range.type, {METRICS} FROM age_range_view WHERE {{w}} ORDER BY metrics.cost_micros DESC",
    "gender": f"SELECT campaign.id, campaign.name, ad_group.id, ad_group_criterion.gender.type, {METRICS} FROM gender_view WHERE {{w}} ORDER BY metrics.cost_micros DESC",
    "hourly": f"SELECT campaign.id, campaign.name, segments.hour, {METRICS} FROM campaign WHERE {{w}}",
    "day_of_week": f"SELECT campaign.id, campaign.name, segments.day_of_week, {METRICS} FROM campaign WHERE {{w}}",
    "daily": f"SELECT segments.date, {METRICS} FROM customer WHERE {{w}} ORDER BY segments.date",
    "weekly": f"SELECT segments.week, {METRICS} FROM customer WHERE {{w}} ORDER BY segments.week",
    "monthly": f"SELECT segments.month, {METRICS} FROM customer WHERE {{w}} ORDER BY segments.month",
    "network": f"SELECT campaign.id, campaign.name, segments.ad_network_type, {METRICS} FROM campaign WHERE {{w}}",
    "conversion_action": "SELECT segments.conversion_action, segments.conversion_action_name, segments.conversion_action_category, metrics.conversions, metrics.conversions_value, metrics.all_conversions FROM customer WHERE {w}",
    "impression_share": "SELECT campaign.id, campaign.name, campaign.status, metrics.search_impression_share, metrics.search_budget_lost_impression_share, metrics.search_rank_lost_impression_share, metrics.search_top_impression_share, metrics.search_absolute_top_impression_share, metrics.cost_micros FROM campaign WHERE {w} AND campaign.advertising_channel_type = 'SEARCH' ORDER BY metrics.cost_micros DESC",
    "landing_page": f"SELECT landing_page_view.unexpanded_final_url, {METRICS}, metrics.speed_score, metrics.mobile_friendly_clicks_percentage FROM landing_page_view WHERE {{w}} ORDER BY metrics.cost_micros DESC",
    "asset": "SELECT asset.id, asset.name, asset.type, campaign.id, campaign_asset.field_type, campaign_asset.status, metrics.impressions, metrics.clicks, metrics.cost_micros, metrics.conversions FROM campaign_asset WHERE {w} ORDER BY metrics.impressions DESC",
    "asset_group": f"SELECT campaign.id, campaign.name, asset_group.id, asset_group.name, asset_group.status, asset_group.ad_strength, asset_group.primary_status, {METRICS} FROM asset_group WHERE {{w}} ORDER BY metrics.cost_micros DESC",
    "performance_max": f"SELECT campaign.id, campaign.name, campaign.status, campaign.bidding_strategy_type, {METRICS}, metrics.all_conversions FROM campaign WHERE {{w}} AND campaign.advertising_channel_type = 'PERFORMANCE_MAX' ORDER BY metrics.cost_micros DESC",
    "shopping_product": f"SELECT segments.product_item_id, segments.product_title, segments.product_brand, segments.product_type_l1, segments.product_category_level1, campaign.id, {METRICS} FROM shopping_performance_view WHERE {{w}} ORDER BY metrics.cost_micros DESC",
    "video": "SELECT campaign.id, campaign.name, ad_group_ad.ad.id, metrics.impressions, metrics.video_trueview_views, metrics.video_trueview_view_rate, metrics.video_quartile_p25_rate, metrics.video_quartile_p50_rate, metrics.video_quartile_p75_rate, metrics.video_quartile_p100_rate, metrics.cost_micros, metrics.conversions FROM ad_group_ad WHERE {w} AND campaign.advertising_channel_type = 'VIDEO' ORDER BY metrics.cost_micros DESC",
    "budget": "SELECT campaign_budget.resource_name, campaign_budget.name, campaign_budget.amount_micros, campaign_budget.explicitly_shared, campaign_budget.reference_count, campaign_budget.status, campaign_budget.has_recommended_budget, campaign_budget.recommended_budget_amount_micros, metrics.cost_micros FROM campaign_budget WHERE {w}",
}
# Reports without a date filter (configuration snapshots).
STATIC = {
    "conversion_actions": "SELECT conversion_action.resource_name, conversion_action.id, conversion_action.name, conversion_action.status, conversion_action.type, conversion_action.category, conversion_action.primary_for_goal, conversion_action.counting_type, conversion_action.click_through_lookback_window_days, conversion_action.view_through_lookback_window_days, conversion_action.value_settings.default_value, conversion_action.attribution_model_settings.attribution_model, conversion_action.include_in_conversions_metric FROM conversion_action",
    "conversion_goals": "SELECT customer_conversion_goal.resource_name, customer_conversion_goal.category, customer_conversion_goal.origin, customer_conversion_goal.biddable FROM customer_conversion_goal",
    "bidding_strategies": "SELECT bidding_strategy.resource_name, bidding_strategy.id, bidding_strategy.name, bidding_strategy.type, bidding_strategy.status, bidding_strategy.campaign_count, bidding_strategy.target_cpa.target_cpa_micros, bidding_strategy.target_roas.target_roas FROM bidding_strategy",
    "campaigns": "SELECT campaign.resource_name, campaign.id, campaign.name, campaign.status, campaign.primary_status, campaign.advertising_channel_type, campaign.bidding_strategy_type, campaign.start_date_time, campaign.end_date_time, campaign.campaign_budget, campaign_budget.amount_micros, campaign.tracking_url_template, campaign.final_url_suffix FROM campaign WHERE campaign.status != 'REMOVED'",
    "ad_groups": "SELECT ad_group.resource_name, ad_group.id, ad_group.name, ad_group.status, ad_group.type, ad_group.cpc_bid_micros, campaign.id, campaign.name FROM ad_group WHERE ad_group.status != 'REMOVED'",
    "labels": "SELECT label.resource_name, label.id, label.name, label.status FROM label",
    "shared_sets": "SELECT shared_set.resource_name, shared_set.id, shared_set.name, shared_set.type, shared_set.member_count, shared_set.reference_count FROM shared_set WHERE shared_set.status = 'ENABLED'",
    "negative_list_keywords": "SELECT shared_set.id, shared_set.name, shared_criterion.resource_name, shared_criterion.keyword.text, shared_criterion.keyword.match_type FROM shared_criterion WHERE shared_criterion.type = 'KEYWORD' AND shared_set.status = 'ENABLED'",
    "recommendations": "SELECT recommendation.resource_name, recommendation.type, recommendation.campaign, recommendation.ad_group, recommendation.dismissed, recommendation.impact FROM recommendation",
    "experiments": "SELECT experiment.resource_name, experiment.experiment_id, experiment.name, experiment.type, experiment.status, experiment.start_date, experiment.end_date FROM experiment",
    "assets": "SELECT asset.resource_name, asset.id, asset.name, asset.type, asset.final_urls, asset.policy_summary.approval_status, asset.policy_summary.review_status, asset.text_asset.text, asset.sitelink_asset.link_text, asset.callout_asset.callout_text FROM asset",
    "asset_groups": "SELECT asset_group.resource_name, asset_group.id, asset_group.name, asset_group.status, asset_group.ad_strength, asset_group.primary_status, asset_group.primary_status_reasons, campaign.id, campaign.name FROM asset_group",
    "asset_group_signals": "SELECT asset_group_signal.resource_name, asset_group_signal.asset_group, asset_group_signal.audience.audience, asset_group_signal.search_theme.text FROM asset_group_signal",
    "listing_groups": "SELECT asset_group_listing_group_filter.resource_name, asset_group_listing_group_filter.asset_group, asset_group_listing_group_filter.type, asset_group_listing_group_filter.case_value.product_brand.value, asset_group_listing_group_filter.case_value.product_type.value FROM asset_group_listing_group_filter",
    "policy": "SELECT campaign.name, ad_group.name, ad_group_ad.resource_name, ad_group_ad.ad.id, ad_group_ad.status, ad_group_ad.policy_summary.approval_status, ad_group_ad.policy_summary.review_status, ad_group_ad.policy_summary.policy_topic_entries FROM ad_group_ad WHERE ad_group_ad.policy_summary.approval_status IN ('DISAPPROVED', 'APPROVED_LIMITED', 'AREA_OF_INTEREST_ONLY')",
    "negative_keywords": "SELECT campaign.id, campaign.name, campaign_criterion.resource_name, campaign_criterion.keyword.text, campaign_criterion.keyword.match_type FROM campaign_criterion WHERE campaign_criterion.negative = TRUE AND campaign_criterion.type = 'KEYWORD'",
    "audiences": "SELECT campaign.id, campaign.name, campaign_criterion.resource_name, campaign_criterion.type, campaign_criterion.user_list.user_list, campaign_criterion.bid_modifier FROM campaign_criterion WHERE campaign_criterion.type IN ('USER_LIST', 'USER_INTEREST', 'CUSTOM_AUDIENCE', 'COMBINED_AUDIENCE')",
    "targeting": "SELECT campaign.id, campaign.name, campaign_criterion.resource_name, campaign_criterion.type, campaign_criterion.negative, campaign_criterion.location.geo_target_constant, campaign_criterion.language.language_constant, campaign_criterion.device.type, campaign_criterion.ad_schedule.day_of_week, campaign_criterion.ad_schedule.start_hour, campaign_criterion.ad_schedule.end_hour, campaign_criterion.proximity.radius, campaign_criterion.bid_modifier FROM campaign_criterion WHERE campaign_criterion.status != 'REMOVED'",
}
UNAVAILABLE_REPORTS = {
    "auction_insights": "Auction insights metrics are not generally available through the Google Ads API; use the Google Ads UI or a scheduled UI report.",
}


def _f(v: Any) -> float:
    try:
        return float(v or 0)
    except (TypeError, ValueError):
        return 0.0


def derived(m: dict) -> dict:
    """CTR, CPC, CPM, CPA, ROAS and conversion rate from raw metrics; None where the denominator is zero."""
    imp, clk, cost, conv, val = _f(m.get("impressions")), _f(m.get("clicks")), _f(m.get("cost_micros")) / 1e6, _f(m.get("conversions")), _f(m.get("conversions_value"))
    return {"cost": round(cost, 2), "ctr": round(clk / imp, 4) if imp else None, "cpc": round(cost / clk, 2) if clk else None,
            "cpm": round(cost / imp * 1000, 2) if imp else None, "cpa": round(cost / conv, 2) if conv else None,
            "roas": round(val / cost, 2) if cost else None, "conversion_rate": round(conv / clk, 4) if clk else None}


def with_derived(rows: list[dict]) -> list[dict]:
    for r in rows:
        if isinstance(r.get("metrics"), dict):
            r["derived"] = derived(r["metrics"])
    return rows


def report(db: Session, p: Principal, account_id: str, name: str, start: str | None = None, end: str | None = None, limit: int | None = None) -> dict:
    if name in UNAVAILABLE_REPORTS:
        raise NovaError("unavailable", UNAVAILABLE_REPORTS[name], 501)
    if name in STATIC:
        q = STATIC[name]
    elif name in REPORTS:
        if not start or not end:
            raise NovaError("invalid_dates", "This report needs start and end dates (YYYY-MM-DD).", 400)
        q = REPORTS[name].format(w=date_window(start, end))
    else:
        raise NovaError("invalid_report", f"Unknown report. Choose from {sorted(REPORTS) + sorted(STATIC)}.", 400)
    account, data = run_query(db, p, account_id, q, limit)
    with_derived(data["rows"])
    data.update(report=name, account=identity(account), date_range={"start": start, "end": end} if start else None, source="Google Ads API",
                refreshed_at=dt.datetime.now(dt.timezone.utc).isoformat())
    if name == "search_term":
        ev = D.Evidence(account_id=account.customer_id, kind="search_terms", rows_json=data["rows"][:20000], window_json={"start": start, "end": end})
        db.add(ev)
        db.flush()
        data["dataset_id"] = ev.id
        data["notes"] = ["Google omits low-volume search terms for privacy.", "Keep dataset_id: negative-keyword plans must cite it."]
    return data


def totals(rows: list[dict]) -> dict:
    agg = defaultdict(float)
    for r in rows:
        for k in ("impressions", "clicks", "cost_micros", "conversions", "conversions_value"):
            agg[k] += _f((r.get("metrics") or {}).get(k))
    return {**{k: round(v, 2) for k, v in agg.items()}, **derived(agg)}


def _shift(start: str, end: str, mode: str) -> tuple[str, str]:
    a, b = iso_date(start), iso_date(end)
    if mode == "previous_period":
        n = (b - a).days + 1
        return (a - dt.timedelta(days=n)).isoformat(), (a - dt.timedelta(days=1)).isoformat()
    if mode == "year_over_year":
        def yr(d: dt.date) -> dt.date:
            try:
                return d.replace(year=d.year - 1)
            except ValueError:
                return d.replace(year=d.year - 1, day=28)
        return yr(a).isoformat(), yr(b).isoformat()
    if mode == "week_over_week":
        return (a - dt.timedelta(days=7)).isoformat(), (b - dt.timedelta(days=7)).isoformat()
    if mode == "month_over_month":
        def mo(d: dt.date) -> dt.date:
            y, m = (d.year, d.month - 1) if d.month > 1 else (d.year - 1, 12)
            import calendar
            return d.replace(year=y, month=m, day=min(d.day, calendar.monthrange(y, m)[1]))
        return mo(a).isoformat(), mo(b).isoformat()
    raise NovaError("invalid_input", "mode is previous_period, year_over_year, month_over_month or week_over_week.", 400)


def compare_periods(db: Session, p: Principal, account_id: str, start: str, end: str, mode: str = "previous_period",
                    compare_start: str | None = None, compare_end: str | None = None, level: str = "campaign") -> dict:
    cs, ce = (compare_start, compare_end) if compare_start and compare_end else _shift(start, end, mode)
    cur, prev = report(db, p, account_id, level, start, end), report(db, p, account_id, level, cs, ce)
    t1, t0 = totals(cur["rows"]), totals(prev["rows"])
    change = {k: (round((t1[k] - t0[k]) / t0[k] * 100, 1) if isinstance(t1.get(k), (int, float)) and t0.get(k) else None)
              for k in ("impressions", "clicks", "cost", "conversions", "conversions_value", "ctr", "cpc", "cpa", "roas")}
    return {"current": {"range": [start, end], "totals": t1}, "previous": {"range": [cs, ce], "totals": t0}, "change_pct": change,
            "complete": not (cur["truncated"] or prev["truncated"]),
            "warnings": ["Recent conversions may still be reported (conversion lag).", "Different period lengths and seasonality affect comparisons."]}


def trend(db: Session, p: Principal, account_id: str, start: str, end: str) -> dict:
    rows = report(db, p, account_id, "daily", start, end)["rows"]
    series = [(r["segments"]["date"], _f(r["metrics"].get("cost_micros")) / 1e6, _f(r["metrics"].get("conversions"))) for r in rows]
    if len(series) < 7:
        return {"series": series, "note": "Fewer than 7 days; no trend computed."}
    n = len(series)
    xs = list(range(n))

    def slope(ys: list[float]) -> float:
        mx, my = sum(xs) / n, sum(ys) / n
        den = sum((x - mx) ** 2 for x in xs)
        return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den if den else 0.0

    return {"series": series, "cost_slope_per_day": round(slope([s[1] for s in series]), 2), "conversion_slope_per_day": round(slope([s[2] for s in series]), 3),
            "method": "ordinary least squares over daily totals; descriptive only, not a forecast"}


def pacing(db: Session, p: Principal, account_id: str, monthly_total: str, campaign_ids: list[str] | None = None) -> dict:
    """Account-local month pacing (port of pacingMath)."""
    account = resolve_account(db, p, account_id, "read")
    tz = ZoneInfo(account.timezone or "UTC")
    today = dt.datetime.now(tz).date()
    first = today.replace(day=1)
    import calendar
    days_in_month = calendar.monthrange(today.year, today.month)[1]
    remaining_days = days_in_month - today.day + 1
    rows = report(db, p, account_id, "campaign", first.isoformat(), today.isoformat())["rows"]
    if campaign_ids:
        ids = {numeric_id(c) for c in campaign_ids}
        rows = [r for r in rows if str(r["campaign"]["id"]) in ids]
    spent = sum(int(_f(r["metrics"].get("cost_micros"))) for r in rows)
    total = money_micros(monthly_total)
    remaining = max(0, total - spent)
    expected = total * (today.day - 1) // days_in_month
    return {"account_local_date": today.isoformat(), "currency": account.currency, "monthly_total_micros": total, "spent_micros": spent,
            "remaining_micros": remaining, "remaining_days_including_today": remaining_days, "daily_pacing_micros": remaining // remaining_days,
            "expected_spend_to_date_micros": expected, "pace_ratio": round(spent / expected, 3) if expected else None,
            "status": "overspending" if expected and spent > expected * 1.1 else "underspending" if expected and spent < expected * 0.9 else "on_track",
            "google_billing_limit": False, "note": "Monitoring target only. Google may spend up to 2x a daily budget on a single day."}


# ------------------------------------------------------------------ exports
def export(data: dict, fmt: str) -> tuple[bytes, str, str]:
    """Returns (bytes, mime, extension). PDF is produced by the dashboard's print view (browser 'Save as PDF')."""
    rows = data.get("rows") or data.get("findings") or []
    flat = [_flatten(r) for r in rows]
    cols = sorted({k for r in flat for k in r})
    if fmt == "json":
        return json.dumps(data, default=str, indent=2).encode(), "application/json", "json"
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in flat:
            w.writerow({k: _csv_safe(v) for k, v in r.items()})
        return buf.getvalue().encode("utf-8-sig"), "text/csv", "csv"
    if fmt == "xlsx":
        from openpyxl import Workbook
        wb = Workbook()
        ws = wb.active
        ws.append(cols)
        for r in flat:
            ws.append([_csv_safe(r.get(c)) for c in cols])
        out = io.BytesIO()
        wb.save(out)
        return out.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx"
    raise NovaError("invalid_input", "Format is json, csv or xlsx (PDF: use the dashboard print view).", 400)


def _flatten(v: Any, prefix: str = "") -> dict:
    out: dict[str, Any] = {}
    if isinstance(v, dict):
        for k, x in v.items():
            out.update(_flatten(x, f"{prefix}.{k}" if prefix else k))
    else:
        out[prefix or "value"] = json.dumps(v) if isinstance(v, list) else v
    return out


def _csv_safe(v: Any) -> Any:
    """Prevents spreadsheet formula injection from text that came from Google or the web."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


# ------------------------------------------------------------------ Keyword Planner
def _kp_common(geo: list[str], language_id: str, network: str = "GOOGLE_SEARCH") -> dict:
    from .plans import geo_resource
    geo = [geo_resource(g) for g in geo]
    language_id = str(language_id or "").removeprefix("languageConstants/")
    if len(geo) > 20 or any(not re.fullmatch(r"geoTargetConstants/\d+", g) for g in geo):
        raise NovaError("invalid_location", "Use geoTargetConstants/<id> values (keyword_planner_geo_search).", 400)
    if not re.fullmatch(r"\d+", language_id or ""):
        raise NovaError("invalid_language", "Use a numeric language constant ID (1000 = English).", 400)
    return {"language": f"languageConstants/{language_id}", "geoTargetConstants": geo, "keywordPlanNetwork": network}


def keyword_ideas(db: Session, p: Principal, account_id: str, keywords: list[str], geo: list[str], language_id: str, url: str | None = None,
                  site: str | None = None, page_size: int = 1000, include_adult: bool = False) -> dict:
    account = resolve_account(db, p, account_id, "read")
    body: dict[str, Any] = {**_kp_common(geo, language_id), "customerId": account.customer_id, "includeAdultKeywords": include_adult, "pageSize": min(page_size, 10000)}
    from .plans import https_url
    if site:
        body["siteSeed"] = {"site": site}
    elif url and keywords:
        body["keywordAndUrlSeed"] = {"keywords": keywords[:20], "url": https_url(url)}
    elif url:
        body["urlSeed"] = {"url": https_url(url)}
    elif keywords:
        body["keywordSeed"] = {"keywords": keywords[:20]}
    else:
        raise NovaError("invalid_input", "Send seed keywords, a URL or a site.", 400)
    res = ads_for(db, account).call("KeywordPlanIdeaService", "generate_keyword_ideas", body, max_results=page_size)
    ideas = [_idea(r) for r in res.get("results", [])]
    return {"source": "Google Keyword Planner (estimates, not account performance)", "ideas": ideas, "count": len(ideas), "truncated": res.get("truncated", False)}


def _idea(r: dict) -> dict:
    m = r.get("keywordIdeaMetrics") or {}
    return {"text": r.get("text"), "avg_monthly_searches": int(m.get("avgMonthlySearches", 0) or 0), "competition": m.get("competition"),
            "competition_index": int(m.get("competitionIndex", 0) or 0), "low_top_of_page_bid": int(m.get("lowTopOfPageBidMicros", 0) or 0) / 1e6,
            "high_top_of_page_bid": int(m.get("highTopOfPageBidMicros", 0) or 0) / 1e6, "average_cpc": int(m.get("averageCpcMicros", 0) or 0) / 1e6,
            "monthly_volumes": [{"year": v.get("year"), "month": v.get("month"), "searches": int(v.get("monthlySearches", 0) or 0)} for v in m.get("monthlySearchVolumes", [])],
            "intent": classify_intent(r.get("text") or "")}


def keyword_historical(db: Session, p: Principal, account_id: str, keywords: list[str], geo: list[str], language_id: str) -> dict:
    account = resolve_account(db, p, account_id, "read")
    if not 1 <= len(keywords) <= 10000:
        raise NovaError("invalid_input", "Send 1 to 10,000 keywords.", 400)
    body = {**_kp_common(geo, language_id), "customerId": account.customer_id, "keywords": keywords}
    res = ads_for(db, account).call("KeywordPlanIdeaService", "generate_keyword_historical_metrics", body)
    out = []
    for r in res.get("results", []):
        idea = _idea({"text": r.get("text"), "keywordIdeaMetrics": r.get("keywordMetrics")})
        idea["close_variants"] = r.get("closeVariants", [])
        idea["trend"] = _volume_trend(idea["monthly_volumes"])
        out.append(idea)
    return {"source": "Google Keyword Planner historical metrics (estimates)", "results": out}


def _volume_trend(vols: list[dict]) -> dict:
    s = [v["searches"] for v in vols]
    if len(s) < 6:
        return {"direction": "unknown"}
    first, last = sum(s[:3]) / 3, sum(s[-3:]) / 3
    peak = vols[s.index(max(s))] if s else None
    return {"direction": "rising" if last > first * 1.2 else "falling" if last < first * 0.8 else "stable",
            "change_pct": round((last - first) / first * 100, 1) if first else None, "peak_month": peak}


def keyword_forecast(db: Session, p: Principal, account_id: str, keywords: list[dict], geo: list[str], language_id: str, max_cpc: str,
                     start: str, end: str) -> dict:
    """KeywordPlanIdeaService.GenerateKeywordForecastMetrics: forecasted clicks/cost for a hypothetical manual-CPC campaign."""
    account = resolve_account(db, p, account_id, "read")
    a, b = iso_date(start), iso_date(end)
    if a <= dt.date.today() or b <= a:
        raise NovaError("invalid_dates", "Forecast periods must be in the future and ordered.", 400)
    common = _kp_common(geo, language_id)
    body = {"customerId": account.customer_id, "currencyCode": account.currency, "forecastPeriod": {"startDate": start, "endDate": end},
            "campaign": {"languageConstants": [common["language"]], "geoTargetConstants": common["geoTargetConstants"],
                         "biddingStrategy": {"manualCpcBiddingStrategy": {"maxCpcBidMicros": str(money_micros(max_cpc))}},
                         "adGroups": [{"keywords": [{"text": k["text"], "matchType": k.get("match_type", "BROAD")} for k in keywords[:500]]}]}}
    res = ads_for(db, account).call("KeywordPlanIdeaService", "generate_keyword_forecast_metrics", body)
    return {"source": "Google Keyword Planner forecast (a model estimate, not a guarantee)", "forecast": res.get("campaignForecastMetrics", res)}


def geo_search(db: Session, p: Principal, account_id: str, names: list[str], country_code: str | None = None, locale: str = "en") -> dict:
    account = resolve_account(db, p, account_id, "read")
    if not 1 <= len(names) <= 25 or any(not n.strip() or len(n) > 80 for n in names):
        raise NovaError("invalid_location", "Send 1 to 25 location names.", 400)
    body: dict[str, Any] = {"locale": locale, "locationNames": {"names": names}}
    if country_code:
        body["countryCode"] = country_code.upper()
    res = ads_for(db, account).call("GeoTargetConstantService", "suggest_geo_target_constants", body)
    return {"suggestions": res.get("geoTargetConstantSuggestions", [])}


_INTENT = [
    ("transactional", r"\b(buy|price|prices|cost|cheap|deal|discount|coupon|order|shop|purchase|hire|book|near me|for sale|quote)\b"),
    ("commercial", r"\b(best|top|review|reviews|vs|versus|compare|comparison|alternative|alternatives)\b"),
    ("navigational", r"\b(login|log in|sign in|website|official|app|download|contact|customer service)\b"),
    ("informational", r"\b(how|what|why|when|where|who|guide|tutorial|tips|ideas|meaning|definition|examples?)\b"),
]


def classify_intent(text: str) -> str:
    """Rule-based search-intent label. A heuristic: it reads words, not the searcher's mind."""
    t = text.lower()
    for label, pat in _INTENT:
        if re.search(pat, t):
            return label
    return "unclear"


_STOP = set("a an the for and or of to in on with at by from near me my your best top".split())


def cluster_keywords(keywords: list[str], min_shared: int = 1) -> dict:
    """Groups keywords by their most frequent meaningful token (deterministic, explainable)."""
    toks = {k: [w for w in re.findall(r"[\w']+", k.lower()) if w not in _STOP] for k in keywords}
    freq = Counter(w for ws in toks.values() for w in set(ws))
    clusters: dict[str, list[str]] = defaultdict(list)
    for k, ws in toks.items():
        head = max(ws, key=lambda w: (freq[w], len(w)), default="(other)") if ws else "(other)"
        clusters[head if freq.get(head, 0) > min_shared else "(other)"].append(k)
    return {"method": "most frequent shared non-stopword token", "clusters": [{"theme": t, "keywords": ks, "size": len(ks)} for t, ks in sorted(clusters.items(), key=lambda x: -len(x[1]))]}


def opportunity_score(idea: dict) -> dict:
    """Transparent score: volume (log), competition (inverse) and bid (inverse). Weights are published, not learned."""
    import math
    vol = math.log10(max(idea.get("avg_monthly_searches", 0), 1)) / 6
    comp = 1 - (idea.get("competition_index", 50) / 100)
    bid = 1 / (1 + (idea.get("high_top_of_page_bid") or 0))
    score = round(100 * (0.5 * min(vol, 1) + 0.3 * comp + 0.2 * bid))
    return {**idea, "opportunity_score": score, "score_weights": {"volume": 0.5, "low_competition": 0.3, "low_bid": 0.2}}


# ------------------------------------------------------------------ GA4 / GTM / Merchant Center (read-only, separate scopes)
def _connection_for(db: Session, p: Principal, connection_id: str | None, product: str) -> str:
    if not p.is_admin and p.kind == "user":
        raise NovaError("forbidden", "Only administrators can use analytics connections.", 403)
    if p.accounts is not None:  # properties, containers and merchants do not map to ad accounts, so the limit cannot be checked
        raise NovaError("forbidden", "This credential is limited to certain ad accounts, so it cannot read GA4, Tag Manager or Merchant Center.", 403)
    from sqlalchemy import select
    if connection_id:
        conn = db.get(D.GoogleConnection, connection_id)
    else:
        conns = list(db.scalars(select(D.GoogleConnection).where(D.GoogleConnection.status == "active")))
        conns = [c for c in conns if all(sc in (c.scopes or []) for sc in SCOPE_SETS[product])] or conns[:1]  # none granted: google_rest explains it
        if len(conns) > 1:
            raise NovaError("ambiguous_connection", "Several Google sign-ins exist; pass connection_id.", 400, [{"id": c.id, "email": c.email} for c in conns])
        conn = conns[0] if conns else None
    if conn is None:
        raise NovaError("not_connected", "No active Google connection.", 409)
    return conn.id


def ga4_properties(db: Session, p: Principal, connection_id: str | None = None) -> dict:
    cid = _connection_for(db, p, connection_id, "ga4")
    return google_rest(db, cid, "ga4", "GET", "https://analyticsadmin.googleapis.com/v1beta/accountSummaries?pageSize=200")


GA4_REPORTS = {
    "traffic": (["date"], ["sessions", "totalUsers", "newUsers", "engagementRate"]),
    "acquisition": (["sessionDefaultChannelGroup", "sessionSourceMedium"], ["sessions", "totalUsers", "keyEvents", "totalRevenue"]),
    "landing_pages": (["landingPagePlusQueryString"], ["sessions", "engagementRate", "keyEvents", "bounceRate"]),
    "events": (["eventName"], ["eventCount", "totalUsers"]),
    "key_events": (["eventName"], ["keyEvents", "totalRevenue"]),
    "google_ads_campaigns": (["sessionGoogleAdsCampaignName", "sessionGoogleAdsCampaignId"], ["sessions", "keyEvents", "totalRevenue", "advertiserAdCost", "advertiserAdClicks"]),
}


def ga4_report(db: Session, p: Principal, property_id: str, report_name: str, start: str, end: str, connection_id: str | None = None, limit: int = 10000) -> dict:
    if report_name not in GA4_REPORTS:
        raise NovaError("invalid_report", f"Choose from {sorted(GA4_REPORTS)}.", 400)
    pid = numeric_id(property_id, "property_id")
    iso_date(start), iso_date(end)
    dims, mets = GA4_REPORTS[report_name]
    body = {"dateRanges": [{"startDate": start, "endDate": end}], "dimensions": [{"name": d} for d in dims], "metrics": [{"name": m} for m in mets],
            "limit": min(limit, 250000)}
    res = google_rest(db, _connection_for(db, p, connection_id, "ga4"), "ga4", "POST", f"https://analyticsdata.googleapis.com/v1beta/properties/{pid}:runReport", body)
    rows = _ga4_rows(res)
    return {"source": "Google Analytics Data API", "property": pid, "report": report_name, "rows": rows, "row_count": res.get("rowCount", len(rows))}


def _ga4_rows(res: dict) -> list[dict]:
    headers = [h["name"] for h in res.get("dimensionHeaders", [])] + [h["name"] for h in res.get("metricHeaders", [])]
    return [dict(zip(headers, [v.get("value") for v in r.get("dimensionValues", [])] + [v.get("value") for v in r.get("metricValues", [])])) for r in res.get("rows", [])]


GA4_PROPERTY = {"details": ("v1beta", ""), "google_ads_links": ("v1beta", "/googleAdsLinks?pageSize=200"), "key_events": ("v1beta", "/keyEvents?pageSize=200"),
                "annotations": ("v1alpha", "/reportingDataAnnotations?pageSize=200"), "custom_definitions": None}


def ga4_property(db: Session, p: Principal, property_id: str, what: str, connection_id: str | None = None) -> dict:
    """Property settings the official google-analytics-mcp reads: details, Google Ads links, key events, annotations, custom dimensions and metrics."""
    if what not in GA4_PROPERTY:
        raise NovaError("invalid_input", f"Choose from {sorted(GA4_PROPERTY)}.", 400)
    pid, conn = numeric_id(property_id, "property_id"), _connection_for(db, p, connection_id, "ga4")
    if what == "custom_definitions":
        meta = google_rest(db, conn, "ga4", "GET", f"https://analyticsdata.googleapis.com/v1beta/properties/{pid}/metadata")
        return {"property": pid, **{k: [x for x in meta.get(k, []) if x.get("customDefinition")] for k in ("dimensions", "metrics")}}
    version, path = GA4_PROPERTY[what]
    res = google_rest(db, conn, "ga4", "GET", f"https://analyticsadmin.googleapis.com/{version}/properties/{pid}{path}")
    for link in res.get("googleAdsLinks", []):
        link.pop("creatorEmailAddress", None)  # personal data is never returned to AI callers
    return {"property": pid, "what": what, **res}


def ga4_run(db: Session, p: Principal, property_id: str, method: str, body: dict, connection_id: str | None = None) -> dict:
    """Free-form GA4 reports: runReport, runRealtimeReport, runFunnelReport. Accepts snake_case or camelCase filters, as AI clients send both."""
    from .plans import camel_keys
    pid = numeric_id(property_id, "property_id")
    for k in ("dimensions", "metrics"):
        if k in body:
            body[k] = [{"name": n} for n in body[k] or []]
    body = camel_keys({k: v for k, v in body.items() if v not in (None, [], {})})
    alpha = method == "runFunnelReport" or "conversionSpec" in body
    res = google_rest(db, _connection_for(db, p, connection_id, "ga4"), "ga4", "POST",
                      f"https://analyticsdata.googleapis.com/{'v1alpha' if alpha else 'v1beta'}/properties/{pid}:{method}", body)
    if method == "runFunnelReport":
        return {"source": "Google Analytics Data API", "property": pid, "rows": _ga4_rows(res.get("funnelTable") or {}), "visualization": _ga4_rows(res.get("funnelVisualization") or {})}
    rows = _ga4_rows(res)
    return {"source": "Google Analytics Data API", "property": pid, "rows": rows, "row_count": res.get("rowCount", len(rows)), "totals": _ga4_rows({**res, "rows": res.get("totals", [])})}


def ads_vs_ga4(db: Session, p: Principal, account_id: str, property_id: str, start: str, end: str, connection_id: str | None = None) -> dict:
    ads = report(db, p, account_id, "campaign", start, end)
    ga = ga4_report(db, p, property_id, "google_ads_campaigns", start, end, connection_id)
    by_id = {str(r.get("sessionGoogleAdsCampaignId")): r for r in ga["rows"]}
    rows = []
    for r in ads["rows"]:
        g = by_id.get(str(r["campaign"]["id"]), {})
        rows.append({"campaign_id": r["campaign"]["id"], "campaign": r["campaign"].get("name"), "ads_clicks": r["metrics"].get("clicks"),
                     "ads_conversions": r["metrics"].get("conversions"), "ga4_sessions": g.get("sessions"), "ga4_key_events": g.get("keyEvents")})
    return {"rows": rows, "notes": ["Google Ads and GA4 count differently (attribution model, click vs session, conversion date vs event date). Differences are expected; investigate only large gaps."]}


def gtm(db: Session, p: Principal, path: str = "", connection_id: str | None = None) -> dict:
    """Read the Tag Manager tree: '' (accounts), 'accounts/1/containers', '.../workspaces', '.../tags', '.../triggers', '.../variables', '.../versions'."""
    if path and not re.fullmatch(r"accounts(/\d+(/containers(/\d+(/(workspaces|versions|version_headers)(/\d+(/(tags|triggers|variables|status))?)?)?)?)?)?", path):
        raise NovaError("invalid_input", "Unsupported Tag Manager path.", 400)
    url = "https://tagmanager.googleapis.com/tagmanager/v2/" + (path or "accounts")
    return google_rest(db, _connection_for(db, p, connection_id, "gtm"), "gtm", "GET", url)


def merchant(db: Session, p: Principal, merchant_id: str, what: str = "products", connection_id: str | None = None, page_size: int = 250) -> dict:
    mid = numeric_id(merchant_id, "merchant_id")
    urls = {"products": f"https://merchantapi.googleapis.com/products/v1/accounts/{mid}/products?pageSize={min(page_size, 1000)}",
            "account_issues": f"https://merchantapi.googleapis.com/issueresolution/v1/accounts/{mid}:renderaccountissues",
            "data_sources": f"https://merchantapi.googleapis.com/datasources/v1/accounts/{mid}/dataSources"}
    if what not in urls:
        raise NovaError("invalid_input", f"Choose from {sorted(urls)}.", 400)
    method = "POST" if what == "account_issues" else "GET"
    res = google_rest(db, _connection_for(db, p, connection_id, "merchant"), "merchant", method, urls[what], {} if method == "POST" else None)
    if what == "products":
        issues = Counter()
        for prod in res.get("products", []):
            for st in (prod.get("productStatus") or {}).get("itemLevelIssues", []) or []:
                issues[(st.get("code"), st.get("severity"))] += 1
        res["issue_summary"] = [{"code": c, "severity": s, "products": n} for (c, s), n in issues.most_common(50)]
    return {"source": "Merchant API", **res}


def list_accessible(db: Session, p: Principal, connection_id: str | None = None) -> dict:
    """Official-compatible list_accessible_customers, per connection and filtered to accounts the caller may see."""
    from .core import visible_accounts
    from sqlalchemy import select
    conns = [connection_id] if connection_id else [c.id for c in db.scalars(select(D.GoogleConnection).where(D.GoogleConnection.status == "active"))]
    ids: set[str] = set()
    for c in conns:
        ids |= set(ads_client(db, c, None).list_accessible_customers())
    if p.is_admin and p.kind in ("user", "system"):
        return {"customer_ids": sorted(ids)}
    allowed = {a.customer_id for a in visible_accounts(db, p)}
    return {"customer_ids": sorted(ids & allowed)}


def resource_metadata(db: Session, p: Principal, account_id: str, resource: str) -> dict:
    if not re.fullmatch(r"[a-z_]+", resource or ""):
        raise NovaError("invalid_resource", "Use a resource name such as campaign.", 400)
    account = resolve_account(db, p, account_id, "read")
    def ask(q: str) -> list[dict]:  # this service has no OR
        return ads_for(db, account).call("GoogleAdsFieldService", "search_google_ads_fields", {"query": q, "pageSize": 10000}, max_results=10000).get("results", [])
    res = ask(f"SELECT name, category, selectable, filterable, sortable, data_type, is_repeated, enum_values WHERE name LIKE {gaql_string(resource + '.%')}")
    own = (ask(f"SELECT name, metrics, segments WHERE name = {gaql_string(resource)}") or [{}])[0]
    fields = [{"name": f.get("name"), "category": f.get("category"), "selectable": bool(f.get("selectable")), "filterable": bool(f.get("filterable")),
               "sortable": bool(f.get("sortable")), "data_type": f.get("dataType"), "enum_values": f.get("enumValues")} for f in res]
    return {"resource": resource, "field_count": len(fields), "fields": fields, "metrics": own.get("metrics", []), "segments": own.get("segments", [])}


def decimal_str(micros: int | str | None) -> str:
    return f"{Decimal(int(micros or 0)) / Decimal(1_000_000):.2f}"
