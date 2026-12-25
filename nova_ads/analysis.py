"""Audit engine, optimisation engine and monitoring. All conclusions are derived from rows read from Google; a rule
whose data could not be read is reported as ``unknown`` and excluded from the score, never counted as passing.

Audit score (transparent): score = 100 * sum(weight of passing rules) / sum(weight of passing + failing rules).
``coverage`` = weight of rules that could be evaluated / weight of all rules. Both are always shown together.
"""
from __future__ import annotations

import datetime as dt
import smtplib
import statistics
from email.message import EmailMessage
from typing import Any, Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import db as D
from .config import NovaError, get_settings
from .core import SYSTEM, Principal, identity, resolve_account
from .services import _f, derived, report


def _window(days: int = 30) -> tuple[str, str]:
    end = dt.date.today() - dt.timedelta(days=1)
    return (end - dt.timedelta(days=days - 1)).isoformat(), end.isoformat()


class _Data:
    """Lazy, cached report reads for one account; a failed read is remembered as None (rule -> unknown)."""

    def __init__(self, db: Session, p: Principal, account_id: str, start: str, end: str):
        self.db, self.p, self.account_id, self.start, self.end = db, p, account_id, start, end
        self.cache: dict[str, list[dict] | None] = {}
        self.errors: dict[str, str] = {}

    def get(self, name: str, dated: bool = True) -> list[dict] | None:
        if name not in self.cache:
            try:
                r = report(self.db, self.p, self.account_id, name, self.start if dated else None, self.end if dated else None)
                self.cache[name] = r["rows"]
            except NovaError as e:
                self.cache[name], self.errors[name] = None, e.code
        return self.cache[name]


def _m(r: dict, k: str) -> float:
    return _f((r.get("metrics") or {}).get(k))


def _money(micros: float, cur: str | None) -> str:
    return f"{micros / 1e6:.2f} {cur or ''}".strip()


# ------------------------------------------------------------------ audit rules
# (id, area, title, weight, severity, function(data, currency) -> (status, evidence) ; recommendation)
def _rule_conversion_actions(d: _Data, cur: str):
    rows = d.get("conversion_actions", dated=False)
    if rows is None:
        return "unknown", {}
    enabled = [r for r in rows if r["conversion_action"].get("status") == "ENABLED"]
    primary = [r for r in enabled if r["conversion_action"].get("primary_for_goal")]
    return ("pass" if primary else "fail"), {"enabled": len(enabled), "primary": len(primary), "total": len(rows)}


def _rule_spend_no_conv(d: _Data, cur: str):
    rows = d.get("campaign")
    if rows is None:
        return "unknown", {}
    bad = [r for r in rows if r["campaign"].get("status") == "ENABLED" and _m(r, "cost_micros") > 0 and _m(r, "conversions") == 0]
    total = sum(_m(r, "cost_micros") for r in rows)
    waste = sum(_m(r, "cost_micros") for r in bad)
    return ("fail" if bad else "pass"), {"campaigns": [{"id": r["campaign"]["id"], "name": r["campaign"].get("name"), "cost": _money(_m(r, "cost_micros"), cur)} for r in bad[:10]],
                                         "share_of_spend_pct": round(waste / total * 100, 1) if total else 0}


def _rule_no_impressions(d: _Data, cur: str):
    rows = d.get("campaign")
    if rows is None:
        return "unknown", {}
    bad = [r for r in rows if r["campaign"].get("status") == "ENABLED" and _m(r, "impressions") == 0]
    return ("fail" if bad else "pass"), {"campaigns": [{"id": r["campaign"]["id"], "name": r["campaign"].get("name")} for r in bad[:10]]}


def _rule_budget_limited(d: _Data, cur: str):
    rows = d.get("impression_share")
    if rows is None:
        return "unknown", {}
    bad = [r for r in rows if r["campaign"].get("status") == "ENABLED" and _m(r, "search_budget_lost_impression_share") > 0.2]
    if not rows:
        return "not_applicable", {"reason": "no Search campaigns"}
    return ("fail" if bad else "pass"), {"campaigns": [{"id": r["campaign"]["id"], "name": r["campaign"].get("name"), "lost_to_budget": r["metrics"].get("search_budget_lost_impression_share")} for r in bad[:10]]}


def _rule_rank_limited(d: _Data, cur: str):
    rows = d.get("impression_share")
    if rows is None:
        return "unknown", {}
    if not rows:
        return "not_applicable", {"reason": "no Search campaigns"}
    bad = [r for r in rows if r["campaign"].get("status") == "ENABLED" and _m(r, "search_rank_lost_impression_share") > 0.4]
    return ("fail" if bad else "pass"), {"campaigns": [{"id": r["campaign"]["id"], "name": r["campaign"].get("name"), "lost_to_rank": r["metrics"].get("search_rank_lost_impression_share")} for r in bad[:10]]}


def _rule_low_qs(d: _Data, cur: str):
    rows = d.get("keyword")
    if rows is None:
        return "unknown", {}
    if not rows:
        return "not_applicable", {"reason": "no keywords with traffic"}
    bad = [r for r in rows if 0 < _f(r["ad_group_criterion"].get("quality_info", {}).get("quality_score")) <= 4 and _m(r, "cost_micros") > 0]
    return ("fail" if bad else "pass"), {"keywords": [{"text": r["ad_group_criterion"]["keyword"]["text"], "quality_score": r["ad_group_criterion"]["quality_info"]["quality_score"], "cost": _money(_m(r, "cost_micros"), cur)} for r in bad[:15]]}


def _rule_duplicate_keywords(d: _Data, cur: str):
    rows = d.get("keyword")
    if rows is None:
        return "unknown", {}
    if not rows:
        return "not_applicable", {}
    seen: dict[tuple, list] = {}
    for r in rows:
        k = r["ad_group_criterion"]["keyword"]
        seen.setdefault((k["text"].lower(), k["match_type"]), []).append(r["ad_group"].get("name"))
    dups = {f"{t} [{m}]": groups for (t, m), groups in seen.items() if len(groups) > 1}
    return ("fail" if dups else "pass"), {"duplicates": dict(list(dups.items())[:20])}


def _rule_negatives(d: _Data, cur: str):
    camps = d.get("campaign")
    negs = d.get("negative_keywords", dated=False)
    if camps is None or negs is None:
        return "unknown", {}
    search = {str(r["campaign"]["id"]): r["campaign"].get("name") for r in camps if r["campaign"].get("advertising_channel_type") == "SEARCH" and r["campaign"].get("status") == "ENABLED"}
    if not search:
        return "not_applicable", {}
    with_negs = {str(r["campaign"]["id"]) for r in negs}
    missing = [n for i, n in search.items() if i not in with_negs]
    return ("fail" if missing else "pass"), {"search_campaigns_without_campaign_negatives": missing[:20],
                                             "note": "Shared negative lists are not counted by this rule."}


def _rule_ad_strength(d: _Data, cur: str):
    rows = d.get("ad")
    if rows is None:
        return "unknown", {}
    rsa = [r for r in rows if r["ad_group_ad"]["ad"].get("type") == "RESPONSIVE_SEARCH_AD" and r["ad_group_ad"].get("status") == "ENABLED"]
    if not rsa:
        return "not_applicable", {}
    poor = [r for r in rsa if r["ad_group_ad"].get("ad_strength") in ("POOR", "AVERAGE")]
    return ("fail" if poor else "pass"), {"weak_ads": [{"ad_id": r["ad_group_ad"]["ad"]["id"], "ad_group": r["ad_group"].get("name"), "strength": r["ad_group_ad"]["ad_strength"]} for r in poor[:15]], "enabled_rsas": len(rsa)}


def _rule_policy(d: _Data, cur: str):
    rows = d.get("policy", dated=False)
    if rows is None:
        return "unknown", {}
    bad = [r for r in rows if r["ad_group_ad"].get("status") == "ENABLED"]
    return ("fail" if bad else "pass"), {"ads": [{"campaign": r["campaign"].get("name"), "ad_id": r["ad_group_ad"]["ad"]["id"], "approval": r["ad_group_ad"]["policy_summary"]["approval_status"],
                                                  "topics": [t.get("topic") for t in r["ad_group_ad"]["policy_summary"].get("policy_topic_entries", [])][:5]} for r in bad[:15]]}


def _rule_assets(d: _Data, cur: str):
    camps = d.get("campaign")
    assets = d.get("asset")
    if camps is None or assets is None:
        return "unknown", {}
    search = {str(r["campaign"]["id"]): r["campaign"].get("name") for r in camps if r["campaign"].get("advertising_channel_type") == "SEARCH" and r["campaign"].get("status") == "ENABLED"}
    if not search:
        return "not_applicable", {}
    types: dict[str, set] = {}
    for r in assets:
        types.setdefault(str(r["campaign"]["id"]), set()).add(r["campaign_asset"].get("field_type"))
    missing = {n: sorted({"SITELINK", "CALLOUT"} - types.get(i, set())) for i, n in search.items() if {"SITELINK", "CALLOUT"} - types.get(i, set())}
    return ("fail" if missing else "pass"), {"missing_campaign_level_assets": missing, "note": "Account-level assets are not counted by this rule."}


def _rule_search_terms(d: _Data, cur: str):
    rows = d.get("search_term")
    if rows is None:
        return "unknown", {}
    if not rows:
        return "not_applicable", {}
    waste = [r for r in rows if _m(r, "cost_micros") > 0 and _m(r, "conversions") == 0]
    total = sum(_m(r, "cost_micros") for r in rows)
    wcost = sum(_m(r, "cost_micros") for r in waste)
    share = wcost / total if total else 0
    return ("fail" if share > 0.25 else "pass"), {"zero_conversion_share_pct": round(share * 100, 1), "top_terms": [{"term": r["search_term_view"]["search_term"], "cost": _money(_m(r, "cost_micros"), cur)} for r in waste[:15]]}


def _rule_device(d: _Data, cur: str):
    rows = d.get("device")
    if rows is None:
        return "unknown", {}
    agg: dict[str, dict] = {}
    for r in rows:
        a = agg.setdefault(r["segments"]["device"], {"cost_micros": 0.0, "conversions": 0.0})
        a["cost_micros"] += _m(r, "cost_micros")
        a["conversions"] += _m(r, "conversions")
    cpas = {k: v["cost_micros"] / v["conversions"] for k, v in agg.items() if v["conversions"] >= 5}
    if len(cpas) < 2:
        return "not_applicable", {"reason": "fewer than two devices with 5+ conversions"}
    mean = statistics.mean(cpas.values())
    outliers = {k: _money(v, cur) for k, v in cpas.items() if v > mean * 1.5}
    return ("fail" if outliers else "pass"), {"cpa_by_device": {k: _money(v, cur) for k, v in cpas.items()}, "outliers": outliers}


def _rule_geo_setting(d: _Data, cur: str):
    rows = d.get("campaigns", dated=False)
    if rows is None:
        return "unknown", {}
    return "not_applicable", {"note": "Location option (presence vs interest) needs campaign.geo_target_type_setting; see targeting report."}


def _rule_tracking_template(d: _Data, cur: str):
    rows = d.get("campaigns", dated=False)
    if rows is None:
        return "unknown", {}
    bad = [r for r in rows if r["campaign"].get("tracking_url_template") and "{lpurl" not in r["campaign"]["tracking_url_template"]]
    return ("fail" if bad else "pass"), {"campaigns": [{"id": r["campaign"]["id"], "name": r["campaign"].get("name")} for r in bad[:10]]}


def _rule_pmax(d: _Data, cur: str):
    rows = d.get("asset_groups", dated=False)
    if rows is None:
        return "unknown", {}
    if not rows:
        return "not_applicable", {}
    weak = [r for r in rows if r["asset_group"].get("status") == "ENABLED" and r["asset_group"].get("ad_strength") in ("POOR", "AVERAGE")]
    return ("fail" if weak else "pass"), {"asset_groups": [{"name": r["asset_group"]["name"], "ad_strength": r["asset_group"]["ad_strength"]} for r in weak[:10]]}


def _rule_landing(d: _Data, cur: str):
    rows = d.get("landing_page")
    if rows is None:
        return "unknown", {}
    rows = [r for r in rows if _m(r, "clicks") >= 50]
    if not rows:
        return "not_applicable", {}
    bad = [r for r in rows if _f(r["metrics"].get("mobile_friendly_clicks_percentage")) < 0.9]
    return ("fail" if bad else "pass"), {"pages": [{"url": r["landing_page_view"]["unexpanded_final_url"], "mobile_friendly_pct": r["metrics"].get("mobile_friendly_clicks_percentage")} for r in bad[:10]]}


def _rule_bidding(d: _Data, cur: str):
    rows = d.get("campaign")
    if rows is None:
        return "unknown", {}
    smart = ("MAXIMIZE_CONVERSIONS", "TARGET_CPA", "MAXIMIZE_CONVERSION_VALUE", "TARGET_ROAS")
    thin = [r for r in rows if r["campaign"].get("bidding_strategy_type") in smart and r["campaign"].get("status") == "ENABLED" and _m(r, "conversions") < 15]
    return ("fail" if thin else "pass"), {"campaigns": [{"name": r["campaign"].get("name"), "bidding": r["campaign"]["bidding_strategy_type"], "conversions_30d": _m(r, "conversions")} for r in thin[:10]],
                                          "note": "Conversion-based bidding with very few conversions has little signal to learn from (heuristic threshold: 15 in the window)."}


AUDIT_RULES: list[tuple[str, str, str, int, str, Callable, str]] = [
    ("tracking.primary_conversion", "conversion_tracking", "An enabled primary conversion action exists", 10, "critical", _rule_conversion_actions,
     "Create or mark a primary conversion action and verify it records conversions."),
    ("campaigns.spend_without_conversions", "budget", "Enabled campaigns spending with zero conversions", 9, "critical", _rule_spend_no_conv,
     "Check tracking first, then search terms and targeting; pause only after review."),
    ("policy.disapproved", "policy", "No enabled ads are disapproved or limited", 8, "critical", _rule_policy, "Read the policy topic and replace the ad through a reviewed plan."),
    ("campaigns.no_impressions", "campaign_structure", "Enabled campaigns all receive impressions", 6, "warning", _rule_no_impressions,
     "Look for disapprovals, low budgets or bids, ended dates or narrow targeting."),
    ("search.budget_limited", "budget", "Search campaigns lose <20% impression share to budget", 6, "warning", _rule_budget_limited,
     "If profitable, raise the budget within limits; otherwise leave it."),
    ("search.rank_limited", "bidding", "Search campaigns lose <40% impression share to rank", 5, "warning", _rule_rank_limited,
     "Improve ad relevance, landing page and quality score before raising bids."),
    ("search_terms.waste", "search_terms", "Zero-conversion search terms take <25% of term spend", 7, "warning", _rule_search_terms,
     "Review the terms; add negatives only for clearly irrelevant ones, citing the dataset_id."),
    ("keywords.low_quality_score", "keywords", "No spending keywords with quality score <=4", 5, "warning", _rule_low_qs, "Tighten ad groups and align ads and landing pages."),
    ("keywords.duplicates", "keywords", "No duplicate keywords across ad groups", 3, "opportunity", _rule_duplicate_keywords, "Keep one copy to avoid self-competition."),
    ("negatives.coverage", "negative_keywords", "Every enabled Search campaign has negatives", 4, "opportunity", _rule_negatives, "Add a reviewed negative list."),
    ("ads.strength", "ad_copy", "Enabled RSAs have Good or Excellent ad strength", 4, "opportunity", _rule_ad_strength, "Add distinct headlines and descriptions."),
    ("assets.sitelinks_callouts", "assets", "Enabled Search campaigns have sitelinks and callouts", 3, "opportunity", _rule_assets, "Add sitelinks and callouts."),
    ("bidding.signal", "bidding", "Smart bidding campaigns have enough conversions", 4, "warning", _rule_bidding, "Consolidate campaigns or use a broader conversion goal."),
    ("devices.cpa_outliers", "device_targeting", "No device has CPA >1.5x the device average", 3, "opportunity", _rule_device, "Consider a device bid adjustment after review."),
    ("tracking.template", "tracking_template", "Tracking templates include {lpurl}", 3, "warning", _rule_tracking_template, "Templates without {lpurl} can break landing pages."),
    ("pmax.asset_strength", "performance_max", "PMax asset groups have Good+ ad strength", 3, "opportunity", _rule_pmax, "Add images, videos and text variants."),
    ("landing.mobile_friendly", "landing_page", "Landing pages are >=90% mobile-friendly by clicks", 3, "warning", _rule_landing, "Fix the mobile layout of the listed pages."),
    ("geo.location_option", "geographic_targeting", "Location option reviewed", 0, "info", _rule_geo_setting, "Review presence vs interest per campaign."),
]
NOT_VERIFIABLE = ["whether conversion tags actually fire (needs Tag Assistant / GA4 DebugView)", "landing page JavaScript-rendered content",
                  "creative quality beyond Google's ad strength", "brand safety and placement quality", "offline business outcomes"]


def run_audit(db: Session, p: Principal, account_id: str, start: str | None = None, end: str | None = None) -> dict:
    account = resolve_account(db, p, account_id, "read")
    if not start or not end:
        start, end = _window(30)
    d = _Data(db, p, account_id, start, end)
    findings = []
    for rid, area, title, weight, severity, fn, rec in AUDIT_RULES:
        try:
            status, evidence = fn(d, account.currency)
        except (KeyError, TypeError, ZeroDivisionError) as e:
            status, evidence = "unknown", {"error": type(e).__name__}
        findings.append({"id": rid, "area": area, "title": title, "weight": weight, "severity": severity if status == "fail" else "info",
                         "status": status, "evidence": evidence, "recommendation": rec if status == "fail" else None})
    scored = [f for f in findings if f["status"] in ("pass", "fail") and f["weight"]]
    total_w = sum(r[3] for r in AUDIT_RULES)
    passed_w = sum(f["weight"] for f in scored if f["status"] == "pass")
    eval_w = sum(f["weight"] for f in scored)
    score = round(100 * passed_w / eval_w) if eval_w else None
    out = {"account": identity(account), "window": {"start": start, "end": end}, "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
           "score": score, "coverage_pct": round(100 * eval_w / total_w) if total_w else 0,
           "scoring_method": "score = 100 x passing weight / (passing + failing weight). Unknown and not-applicable rules are excluded; coverage shows how much was evaluated.",
           "critical": [f for f in findings if f["status"] == "fail" and f["severity"] == "critical"],
           "warnings": [f for f in findings if f["status"] == "fail" and f["severity"] == "warning"],
           "opportunities": [f for f in findings if f["status"] == "fail" and f["severity"] == "opportunity"],
           "findings": findings, "unreadable": d.errors, "not_verifiable_via_api": NOT_VERIFIABLE}
    prev = db.scalar(select(D.Report).where(D.Report.account_id == account.customer_id, D.Report.kind == "audit").order_by(D.Report.created_at.desc()))
    if prev is not None:
        before = {f["id"]: f["status"] for f in prev.data.get("findings", [])}
        out["comparison"] = {"previous_report_id": prev.id, "previous_score": prev.score,
                             "newly_failing": [f["id"] for f in findings if f["status"] == "fail" and before.get(f["id"]) == "pass"],
                             "fixed": [f["id"] for f in findings if f["status"] == "pass" and before.get(f["id"]) == "fail"]}
    rep = D.Report(account_id=account.customer_id, kind="audit", data=out, score=score)
    db.add(rep)
    db.flush()
    out["report_id"] = rep.id
    return out


# ------------------------------------------------------------------ optimisation engine
def _rec(rule: str, problem: str, data: dict, action: str, benefit: str, risk: str, confidence: str, changes: list[dict]) -> dict:
    return {"rule": rule, "problem": problem, "supporting_data": data, "recommended_action": action,
            "expected_benefit": benefit + " (estimate, not a guarantee)", "risk_level": risk, "confidence": confidence,
            "proposed_changes": changes, "validation_status": "not_validated: draft a plan from proposed_changes and run change_plan_validate"}


def optimise(db: Session, p: Principal, account_id: str, start: str | None = None, end: str | None = None) -> dict:
    account = resolve_account(db, p, account_id, "read")
    if not start or not end:
        start, end = _window(30)
    cur = account.currency
    d = _Data(db, p, account_id, start, end)
    recs: list[dict] = []
    camps = d.get("campaign") or []
    acct_cost = sum(_m(r, "cost_micros") for r in camps)
    acct_conv = sum(_m(r, "conversions") for r in camps)
    acct_cpa = acct_cost / acct_conv if acct_conv else None

    for r in camps:
        c, cost, conv = r["campaign"], _m(r, "cost_micros"), _m(r, "conversions")
        if c.get("status") == "ENABLED" and acct_cpa and conv == 0 and cost > 2 * acct_cpa:
            recs.append(_rec("campaign_waste", f"Campaign '{c.get('name')}' spent {_money(cost, cur)} with no conversions.",
                             {"cost": _money(cost, cur), "clicks": _m(r, "clicks"), "account_cpa": _money(acct_cpa, cur)},
                             "Check its conversion tracking and search terms; if confirmed, pause it or cut its budget.",
                             f"Up to {_money(cost, cur)} per {d.start}..{d.end}-length period redirected to converting campaigns", "medium", "medium",
                             [{"tool": "campaign_plan_status", "kind": "campaign", "resource_names": [f"customers/{account.customer_id}/campaigns/{c['id']}"], "status": "PAUSED"}]))
    for r in (d.get("keyword") or []):
        k, cost = r["ad_group_criterion"], _m(r, "cost_micros")
        if acct_cpa and _m(r, "conversions") == 0 and cost > acct_cpa * 1.5 and k.get("status") == "ENABLED":
            recs.append(_rec("keyword_waste", f"Keyword '{k['keyword']['text']}' ({k['keyword']['match_type']}) spent {_money(cost, cur)} with no conversions.",
                             {"cost": _money(cost, cur), "clicks": _m(r, "clicks"), "quality_score": (k.get("quality_info") or {}).get("quality_score")},
                             "Pause the keyword or lower its bid after checking the search terms it matched.",
                             f"About {_money(cost, cur)} saved per period if paused", "low", "medium",
                             [{"tool": "keyword_plan_status", "kind": "ad_group_criterion", "resource_names": [k["resource_name"]], "status": "PAUSED"}]))
    st_rows = d.get("search_term") or []
    waste_terms = sorted([r for r in st_rows if _m(r, "conversions") == 0 and _m(r, "clicks") >= 5], key=lambda r: -_m(r, "cost_micros"))[:25]
    if waste_terms:
        recs.append(_rec("negative_keywords", f"{len(waste_terms)} search terms with 5+ clicks and no conversions.",
                         {"terms": [{"term": r["search_term_view"]["search_term"], "cost": _money(_m(r, "cost_micros"), cur), "campaign": r["campaign"].get("name")} for r in waste_terms]},
                         "Review relevance; add irrelevant ones as negatives (keyword_plan_negative needs the search_term_report dataset_id).",
                         f"Up to {_money(sum(_m(r, 'cost_micros') for r in waste_terms), cur)} per period", "medium", "low",
                         [{"tool": "keyword_plan_negative", "search_term": r["search_term_view"]["search_term"], "campaign_id": r["campaign"]["id"]} for r in waste_terms[:10]]))
    converting_terms = [r for r in st_rows if _m(r, "conversions") >= 2 and r["search_term_view"].get("status") in ("NONE", None)]
    if converting_terms:
        recs.append(_rec("new_keywords", f"{len(converting_terms)} converting search terms are not keywords yet.",
                         {"terms": [{"term": r["search_term_view"]["search_term"], "conversions": _m(r, "conversions")} for r in converting_terms[:25]]},
                         "Add them as exact or phrase keywords in the matching ad group.", "More control over bids for proven queries", "low", "medium",
                         [{"tool": "keyword_plan_add", "text": r["search_term_view"]["search_term"], "match_type": "EXACT", "ad_group_id": r["ad_group"]["id"]} for r in converting_terms[:25]]))
    cpcs = [derived(r["metrics"])["cpc"] for r in camps if _m(r, "clicks") >= 50]
    if len(cpcs) >= 3:
        med = statistics.median([c for c in cpcs if c])
        for r in camps:
            cpc = derived(r["metrics"])["cpc"]
            if cpc and _m(r, "clicks") >= 50 and cpc > med * 2:
                recs.append(_rec("expensive_cpc", f"Campaign '{r['campaign'].get('name')}' CPC {cpc} is more than twice the account median {med:.2f}.",
                                 {"cpc": cpc, "median_cpc": med}, "Review bids, match types and competition; consider a CPC ceiling.",
                                 "Lower cost per click", "low", "low", []))
    for r in camps:
        dm = derived(r["metrics"])
        if _m(r, "impressions") >= 1000 and dm["ctr"] is not None and dm["ctr"] < 0.01 and r["campaign"].get("advertising_channel_type") == "SEARCH":
            recs.append(_rec("low_ctr", f"Search campaign '{r['campaign'].get('name')}' has CTR {dm['ctr']:.2%}.", {"impressions": _m(r, "impressions"), "ctr": dm["ctr"]},
                             "Rewrite ads to match the keywords and check match types.", "Higher CTR usually improves Quality Score", "low", "medium", []))
    is_rows = {str(r["campaign"]["id"]): r for r in (d.get("impression_share") or [])}
    for r in camps:
        c = r["campaign"]
        isr = is_rows.get(str(c["id"]))
        dm = derived(r["metrics"])
        if isr and _m(isr, "search_budget_lost_impression_share") > 0.2 and acct_cpa and dm["cpa"] and dm["cpa"] < acct_cpa:
            amount = _f(r.get("campaign_budget", {}).get("amount_micros"))
            new = int(amount * 1.2) if amount else None
            recs.append(_rec("budget_limited_profitable", f"'{c.get('name')}' converts below the account CPA but loses {_m(isr, 'search_budget_lost_impression_share'):.0%} of impressions to budget.",
                             {"cpa": dm["cpa"], "account_cpa": round(acct_cpa / 1e6, 2), "lost_to_budget": _m(isr, "search_budget_lost_impression_share")},
                             "Raise the daily budget by about 20% (within configured limits) and watch CPA.", "More conversions at a similar CPA", "medium", "medium",
                             [{"tool": "budget_plan_change", "campaign_id": c["id"], "new_daily_budget": f"{new / 1e6:.2f}" if new else None}]))
    for r in camps:
        c = r["campaign"]
        if c.get("bidding_strategy_type") == "MANUAL_CPC" and _m(r, "conversions") >= 30:
            recs.append(_rec("bidding_upgrade", f"'{c.get('name')}' uses manual CPC with {int(_m(r, 'conversions'))} conversions in the window.",
                             {"conversions": _m(r, "conversions")}, "Test Maximize conversions (optionally with a target CPA) as a campaign experiment.",
                             "Smart Bidding often lowers CPA with enough data", "medium", "low", []))
    actions = d.get("conversion_actions", dated=False)
    if actions is not None and not any(a["conversion_action"].get("status") == "ENABLED" and a["conversion_action"].get("primary_for_goal") for a in actions):
        recs.append(_rec("conversion_tracking", "No enabled primary conversion action.", {"actions": len(actions)}, "Set up conversion tracking before any bid optimisation.",
                         "Makes every other optimisation measurable", "low", "high", [{"tool": "conversion_plan_create"}]))
    end_d = dt.date.fromisoformat(d.end)
    try:
        last7 = report(db, p, account_id, "account", (end_d - dt.timedelta(days=6)).isoformat(), d.end)["rows"]
        prev7 = report(db, p, account_id, "account", (end_d - dt.timedelta(days=13)).isoformat(), (end_d - dt.timedelta(days=7)).isoformat())["rows"]
        a, b = (sum(_m(r, "conversions") for r in last7), sum(_m(r, "conversions") for r in prev7))
        if b >= 10 and a < b * 0.6:
            recs.append(_rec("performance_drop", f"Conversions fell from {b:.0f} to {a:.0f} week over week.", {"last_7_days": a, "previous_7_days": b},
                             "Check recent changes (change history), tracking and disapprovals.", "Early detection limits losses", "low", "medium", []))
    except NovaError:
        pass
    geo = d.get("geographic") or []
    if acct_cpa:
        for r in geo:
            if _m(r, "conversions") == 0 and _m(r, "cost_micros") > acct_cpa * 2:
                recs.append(_rec("location", f"Location {r['segments'].get('geo_target_city') or r['geographic_view'].get('country_criterion_id')} spent {_money(_m(r, 'cost_micros'), cur)} without conversions.",
                                 {"cost": _money(_m(r, "cost_micros"), cur)}, "Consider a negative bid adjustment or exclusion after review.", "Lower wasted spend", "medium", "low", []))
    hours: dict[int, list[float]] = {}
    for r in d.get("hourly") or []:
        hv = hours.setdefault(int(r["segments"]["hour"]), [0.0, 0.0])
        hv[0] += _m(r, "cost_micros")
        hv[1] += _m(r, "conversions")
    dead = [h for h, (c_, v) in hours.items() if v == 0 and acct_cpa and c_ > acct_cpa]
    if dead:
        recs.append(_rec("ad_schedule", f"Hours {sorted(dead)} spent more than one CPA without converting.", {"hours": sorted(dead)},
                         "Consider an ad schedule bid reduction for these hours (needs enough data per hour).", "Lower wasted spend", "medium", "low", []))
    out = {"account": identity(account), "window": {"start": d.start, "end": d.end}, "recommendations": recs, "unreadable": d.errors,
           "disclaimer": "Estimates are derived from past data and are not guaranteed. Nothing has been changed."}
    rep = D.Report(account_id=account.customer_id, kind="optimisation", data=out)
    db.add(rep)
    db.flush()
    for rec in recs:
        db.add(D.Recommendation(account_id=account.customer_id, report_id=rep.id, rule=rec["rule"], data=rec))
    out["report_id"] = rep.id
    return out


# ------------------------------------------------------------------ monitoring
DEFAULT_RULES = [
    ("zero_conversions", {"min_spend": "20"}, "high"), ("disapproved_ads", {}, "high"), ("no_impressions", {}, "medium"),
    ("spend_spike", {"ratio": 1.5}, "medium"), ("cpc_spike", {"ratio": 1.5}, "low"), ("budget_exhausted", {"lost_share": 0.2}, "medium"),
    ("conversion_drop", {"ratio": 0.5}, "high"), ("account_access", {}, "high"),
]


def ensure_default_rules(db: Session) -> None:
    if db.scalar(select(D.MonitoringRule.id).limit(1)) is None:
        for kind, params, sev in DEFAULT_RULES:
            db.add(D.MonitoringRule(kind=kind, params=params, severity=sev))


def _alert(db: Session, rule: D.MonitoringRule, account_id: str, key: str, title: str, detail: dict, firing: set[str]) -> None:
    dk = f"{rule.kind}:{account_id}:{key}"
    firing.add(dk)
    a = db.scalar(select(D.Alert).where(D.Alert.dedupe_key == dk))
    if a is None:
        db.add(D.Alert(dedupe_key=dk, rule_id=rule.id, account_id=account_id, kind=rule.kind, severity=rule.severity, title=title[:300], detail=detail))
    else:
        a.last_seen, a.detail, a.title = D.now(), detail, title[:300]
        if a.resolved_at:
            a.resolved_at, a.acknowledged_at = None, None


def _evaluate(db: Session, rule: D.MonitoringRule, acct: D.AdsAccount, firing: set[str]) -> None:
    p = SYSTEM
    yesterday = (dt.date.today() - dt.timedelta(days=1)).isoformat()
    week_ago = (dt.date.today() - dt.timedelta(days=7)).isoformat()
    cur = acct.currency
    k = rule.kind
    if k == "account_access":
        try:
            report(db, p, acct.customer_id, "campaigns")
        except NovaError as e:
            _alert(db, rule, acct.customer_id, "read", f"Cannot read account {acct.customer_id}: {e.code}", {"code": e.code}, firing)
        return
    if k == "disapproved_ads":
        for r in report(db, p, acct.customer_id, "policy")["rows"]:
            if r["ad_group_ad"].get("status") == "ENABLED" and r["ad_group_ad"]["policy_summary"]["approval_status"] == "DISAPPROVED":
                _alert(db, rule, acct.customer_id, str(r["ad_group_ad"]["ad"]["id"]), f"Disapproved ad in {r['campaign'].get('name')}", {"ad": r["ad_group_ad"]["resource_name"]}, firing)
        return
    rows = report(db, p, acct.customer_id, "campaign", yesterday, yesterday)["rows"]
    if k == "zero_conversions":
        floor = float(rule.params.get("min_spend", "20")) * 1e6
        for r in rows:
            if r["campaign"].get("status") == "ENABLED" and _m(r, "cost_micros") >= floor and _m(r, "conversions") == 0:
                _alert(db, rule, acct.customer_id, str(r["campaign"]["id"]), f"'{r['campaign'].get('name')}' spent {_money(_m(r, 'cost_micros'), cur)} yesterday with no conversions", {"date": yesterday}, firing)
    elif k in ("no_impressions", "no_clicks"):
        metric = "impressions" if k == "no_impressions" else "clicks"
        for r in rows:
            if r["campaign"].get("status") == "ENABLED" and _m(r, metric) == 0:
                _alert(db, rule, acct.customer_id, str(r["campaign"]["id"]), f"'{r['campaign'].get('name')}' had no {metric} yesterday", {"date": yesterday}, firing)
    elif k in ("spend_spike", "cpc_spike", "conversion_drop"):
        base = report(db, p, acct.customer_id, "campaign", week_ago, (dt.date.today() - dt.timedelta(days=2)).isoformat())["rows"]
        avg = {str(r["campaign"]["id"]): r for r in base}
        ratio = float(rule.params.get("ratio", 1.5))
        for r in rows:
            b = avg.get(str(r["campaign"]["id"]))
            if not b:
                continue
            if k == "spend_spike" and _m(b, "cost_micros") > 0 and _m(r, "cost_micros") > ratio * _m(b, "cost_micros") / 6:
                _alert(db, rule, acct.customer_id, str(r["campaign"]["id"]), f"Spend spike in '{r['campaign'].get('name')}'", {"yesterday": _money(_m(r, "cost_micros"), cur), "daily_avg_prior": _money(_m(b, "cost_micros") / 6, cur)}, firing)
            if k == "cpc_spike":
                c1, c0 = derived(r["metrics"])["cpc"], derived(b["metrics"])["cpc"]
                if c1 and c0 and _m(r, "clicks") >= 20 and c1 > ratio * c0:
                    _alert(db, rule, acct.customer_id, str(r["campaign"]["id"]), f"CPC spike in '{r['campaign'].get('name')}'", {"cpc": c1, "prior_cpc": c0}, firing)
            if k == "conversion_drop" and _m(b, "conversions") / 6 >= 3 and _m(r, "conversions") < ratio * _m(b, "conversions") / 6:
                _alert(db, rule, acct.customer_id, str(r["campaign"]["id"]), f"Conversions dropped in '{r['campaign'].get('name')}' (possible tracking failure)", {"yesterday": _m(r, "conversions"), "daily_avg_prior": round(_m(b, "conversions") / 6, 1)}, firing)
    elif k in ("budget_exhausted", "low_impression_share"):
        for r in report(db, p, acct.customer_id, "impression_share", yesterday, yesterday)["rows"]:
            if k == "budget_exhausted" and _m(r, "search_budget_lost_impression_share") > float(rule.params.get("lost_share", 0.2)):
                _alert(db, rule, acct.customer_id, str(r["campaign"]["id"]), f"'{r['campaign'].get('name')}' limited by budget", {"lost_to_budget": _m(r, "search_budget_lost_impression_share")}, firing)
            if k == "low_impression_share" and 0 < _m(r, "search_impression_share") < float(rule.params.get("min_share", 0.3)):
                _alert(db, rule, acct.customer_id, str(r["campaign"]["id"]), f"Low impression share in '{r['campaign'].get('name')}'", {"share": _m(r, "search_impression_share")}, firing)


def _due(rule: D.MonitoringRule) -> bool:
    """Calendar days, so a daily rule runs on the first cron tick after midnight, when yesterday's figures are complete."""
    days = {"daily": 1, "weekly": 7, "monthly": 30}.get(rule.frequency, 0)
    return rule.last_run_at is None or (dt.date.today() - dt.date.fromtimestamp(rule.last_run_at)).days >= days


def run_monitors(db: Session, frequency: str | None = None, due_only: bool = False) -> dict:
    """Evaluates enabled rules for every allowed account; raises/updates alerts; resolves alerts no longer firing; emails new ones.
    Never changes an account (automatic pausing is not executed here)."""
    ensure_default_rules(db)
    rules = [r for r in db.scalars(select(D.MonitoringRule).where(D.MonitoringRule.enabled.is_(True))) if frequency is None or r.frequency == frequency]
    if due_only:
        rules = [r for r in rules if _due(r)]
        if not rules:
            return {"rules": 0}
    accounts = list(db.scalars(select(D.AdsAccount).where(D.AdsAccount.allowed.is_(True), D.AdsAccount.connection_id.is_not(None))))
    firing: set[str] = set()
    failed: set[tuple[str, str]] = set()
    errors = 0
    for conn in db.scalars(select(D.GoogleConnection).where(D.GoogleConnection.status == "error")):
        rule = next((r for r in rules if r.kind == "account_access"), None)
        if rule:
            _alert(db, rule, "0000000000", f"conn:{conn.id}", f"Google connection {conn.email} failed: {conn.last_error}", {"connection": conn.id}, firing)
    for rule in rules:
        for acct in accounts:
            if rule.account_id and rule.account_id != acct.customer_id:
                continue
            try:
                _evaluate(db, rule, acct, firing)
            except NovaError:
                errors += 1
                failed.add((rule.id, acct.customer_id))
        rule.last_run_at = D.now()
    db.flush()
    drafted = _auto_pause_drafts(db, rules)
    evaluated_kinds = {r.kind for r in rules}
    resolved = 0
    for a in db.scalars(select(D.Alert).where(D.Alert.resolved_at.is_(None))):
        if a.kind in evaluated_kinds and a.dedupe_key not in firing and (a.rule_id, a.account_id) not in failed:  # not checked != fixed
            a.resolved_at = D.now()
            resolved += 1
    db.flush()
    new = list(db.scalars(select(D.Alert).where(D.Alert.first_seen >= D.now() - 120, D.Alert.resolved_at.is_(None))))
    notify(db, new)
    D.set_setting(db, "monitor_last_run", {"at": D.now(), "accounts": len(accounts), "rules": len(rules), "errors": errors, "resolved": resolved, "pause_plans_drafted": drafted})
    return {"accounts": len(accounts), "rules": len(rules), "firing": len(firing), "resolved": resolved, "errors": errors, "pause_plans_drafted": drafted}


AUTO_PAUSE_KINDS = ("zero_conversions", "spend_spike", "cpc_spike")


def _auto_pause_drafts(db: Session, rules: list[D.MonitoringRule]) -> int:
    """For rules an administrator flagged auto_pause, while the global allow_auto_pause setting is on, DRAFT a pause plan.
    The plan is never executed here: it needs validation and (unless approval is switched off) an administrator's approval."""
    if not D.get_setting(db, "allow_auto_pause"):
        return 0
    from . import engine as E
    n = 0
    for rule in rules:
        if not rule.auto_pause or rule.kind not in AUTO_PAUSE_KINDS:
            continue
        for a in db.scalars(select(D.Alert).where(D.Alert.rule_id == rule.id, D.Alert.resolved_at.is_(None))):
            if (a.detail or {}).get("auto_pause_plan"):
                continue
            campaign_id = a.dedupe_key.rsplit(":", 1)[-1]
            if not campaign_id.isdigit():
                continue
            try:
                out = E.create_status_change_plan(db, SYSTEM, a.account_id, "campaign", [f"customers/{a.account_id}/campaigns/{campaign_id}"], "PAUSED",
                                                  f"Monitoring rule {rule.kind} fired: {a.title}")
                E.validate_plan(db, SYSTEM, out["plan_id"])
                a.detail = {**(a.detail or {}), "auto_pause_plan": out["plan_id"]}
                n += 1
            except NovaError as e:
                a.detail = {**(a.detail or {}), "auto_pause_error": e.code}
    return n


def notify(db: Session, alerts: list[D.Alert]) -> int:
    s = get_settings()
    if not alerts or not s.smtp_host:
        return 0
    by_email: dict[str, list[D.Alert]] = {}
    for a in alerts:
        rule = db.get(D.MonitoringRule, a.rule_id) if a.rule_id else None
        to = (rule.email if rule and rule.email else None) or D.get_setting(db, "alert_email")
        if to:
            by_email.setdefault(to, []).append(a)
    sent = 0
    for to, items in by_email.items():
        msg = EmailMessage()
        msg["Subject"], msg["From"], msg["To"] = f"Nova Ads: {len(items)} new alert(s)", s.smtp_from, to
        msg.set_content("\n".join(f"[{a.severity.upper()}] {a.account_id}: {a.title}" for a in items) + f"\n\n{s.public_origin}/alerts")
        with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=20) as smtp:
            smtp.starttls()
            if s.smtp_user:
                smtp.login(s.smtp_user, s.smtp_password)
            smtp.send_message(msg)
        sent += 1
    return sent


def list_alerts(db: Session, p: Principal, account_id: str | None = None, include_resolved: bool = False) -> list[dict]:
    from .core import visible_accounts
    ids = {a.customer_id for a in visible_accounts(db, p)}
    q = select(D.Alert).order_by(D.Alert.last_seen.desc()).limit(500)
    if not include_resolved:
        q = q.where(D.Alert.resolved_at.is_(None))
    out = []
    for a in db.scalars(q):
        if (a.account_id in ids or (p.is_admin and a.account_id == "0000000000")) and (not account_id or a.account_id == account_id):
            out.append({"id": a.id, "account_id": a.account_id, "kind": a.kind, "severity": a.severity, "title": a.title, "detail": a.detail,
                        "first_seen": a.first_seen, "last_seen": a.last_seen, "acknowledged_at": a.acknowledged_at, "resolved_at": a.resolved_at})
    return out


def acknowledge_alert(db: Session, p: Principal, alert_id: int) -> dict:
    a = db.get(D.Alert, alert_id)
    if a is None:
        raise NovaError("not_found", "No such alert.", 404)
    if a.account_id != "0000000000":
        resolve_account(db, p, a.account_id, "draft")
    elif not p.is_admin:
        raise NovaError("forbidden", "Only administrators can acknowledge system alerts.", 403)
    a.acknowledged_at, a.acknowledged_by = D.now(), p.actor
    D.audit(db, p.actor_type, p.actor, "alert_acknowledged", target=str(alert_id))
    return {"id": alert_id, "acknowledged_at": a.acknowledged_at}
