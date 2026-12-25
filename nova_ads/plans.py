"""Change-plan model, structural validation and campaign/asset builders. Port of src/ads/plans.ts and asset-campaigns.ts.

A plan is a list of Google Ads MutateOperation bodies in the REST/JSON shape (camelCase), plus for every operation:
why, what it can cost, how to recover, and (for updates) the real previous values. The plan hash covers everything
that will be sent, so any edit invalidates validation and approval.
"""
from __future__ import annotations

import base64
import datetime as dt
import re
import struct
import uuid
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .config import NovaError
from .gaql import money_micros, snake_to_camel
from .security import fingerprint

# ------------------------------------------------------------------ resource kinds
KINDS: dict[str, dict[str, Any]] = {
    "campaign_budget": {"op": "campaignBudgetOperation", "coll": "campaignBudgets", "updatable": ["amountMicros", "name"]},
    "campaign": {"op": "campaignOperation", "coll": "campaigns", "removable": True, "updatable": [
        "name", "status", "networkSettings.targetSearchNetwork", "networkSettings.targetContentNetwork",
        "networkSettings.targetGoogleSearch", "geoTargetTypeSetting.positiveGeoTargetType", "geoTargetTypeSetting.negativeGeoTargetType",
        "targetCpa.targetCpaMicros", "targetRoas.targetRoas", "maximizeConversions.targetCpaMicros",
        "maximizeConversionValue.targetRoas", "targetSpend.cpcBidCeilingMicros", "targetImpressionShare.location",
        "targetImpressionShare.locationFractionMicros", "targetImpressionShare.cpcBidCeilingMicros", "biddingStrategy",
        "campaignBudget", "trackingUrlTemplate", "finalUrlSuffix", "urlCustomParameters", "startDateTime", "endDateTime"]},
    "ad_group": {"op": "adGroupOperation", "coll": "adGroups", "removable": True, "updatable": [
        "name", "status", "cpcBidMicros", "cpmBidMicros", "targetCpaMicros", "targetRoas", "trackingUrlTemplate", "finalUrlSuffix",
        "urlCustomParameters"]},
    "ad_group_criterion": {"op": "adGroupCriterionOperation", "coll": "adGroupCriteria", "removable": True, "updatable": [
        "status", "cpcBidMicros", "finalUrls", "trackingUrlTemplate", "finalUrlSuffix", "bidModifier"]},
    "ad_group_ad": {"op": "adGroupAdOperation", "coll": "adGroupAds", "removable": True, "updatable": ["status"]},
    # AdService: text and URL edits of an existing ad. Only responsive search / display text fields are allowed here.
    "ad": {"op": "adOperation", "coll": "ads", "no_create": True, "updatable": [
        "finalUrls", "responsiveSearchAd.headlines", "responsiveSearchAd.descriptions", "responsiveSearchAd.path1",
        "responsiveSearchAd.path2", "trackingUrlTemplate", "finalUrlSuffix"]},
    "campaign_criterion": {"op": "campaignCriterionOperation", "coll": "campaignCriteria", "removable": True, "updatable": ["bidModifier", "status"]},
    "ad_group_bid_modifier": {"op": "adGroupBidModifierOperation", "coll": "adGroupBidModifiers", "removable": True, "updatable": ["bidModifier"]},
    "asset": {"op": "assetOperation", "coll": "assets", "updatable": [
        "name", "finalUrls", "sitelinkAsset.linkText", "sitelinkAsset.description1", "sitelinkAsset.description2",
        "calloutAsset.calloutText", "structuredSnippetAsset.values", "callAsset.phoneNumber"]},
    "asset_group": {"op": "assetGroupOperation", "coll": "assetGroups", "updatable": ["name", "status", "finalUrls"]},
    "asset_group_asset": {"op": "assetGroupAssetOperation", "coll": "assetGroupAssets", "removable": True, "updatable": ["status"]},
    "asset_group_signal": {"op": "assetGroupSignalOperation", "coll": "assetGroupSignals", "removable": True, "updatable": []},
    "campaign_asset": {"op": "campaignAssetOperation", "coll": "campaignAssets", "removable": True, "updatable": ["status"]},
    "ad_group_asset": {"op": "adGroupAssetOperation", "coll": "adGroupAssets", "removable": True, "updatable": ["status"]},
    "customer_asset": {"op": "customerAssetOperation", "coll": "customerAssets", "removable": True, "updatable": ["status"]},
    "conversion_action": {"op": "conversionActionOperation", "coll": "conversionActions", "updatable": [
        "name", "status", "primaryForGoal", "countingType", "valueSettings.defaultValue", "valueSettings.alwaysUseDefaultValue",
        "valueSettings.defaultCurrencyCode", "clickThroughLookbackWindowDays", "viewThroughLookbackWindowDays", "category"]},
    "bidding_strategy": {"op": "biddingStrategyOperation", "coll": "biddingStrategies", "updatable": [
        "name", "targetCpa.targetCpaMicros", "targetRoas.targetRoas", "targetSpend.cpcBidCeilingMicros"]},
    "shared_set": {"op": "sharedSetOperation", "coll": "sharedSets", "removable": True, "updatable": ["name"]},
    "shared_criterion": {"op": "sharedCriterionOperation", "coll": "sharedCriteria", "removable": True, "updatable": []},
    "campaign_shared_set": {"op": "campaignSharedSetOperation", "coll": "campaignSharedSets", "removable": True, "updatable": []},
    "customer_negative_criterion": {"op": "customerNegativeCriterionOperation", "coll": "customerNegativeCriteria", "removable": True, "updatable": []},
    "label": {"op": "labelOperation", "coll": "labels", "removable": True, "updatable": ["name", "textLabel.description", "textLabel.backgroundColor"]},
    "campaign_label": {"op": "campaignLabelOperation", "coll": "campaignLabels", "removable": True, "updatable": []},
    "ad_group_label": {"op": "adGroupLabelOperation", "coll": "adGroupLabels", "removable": True, "updatable": []},
    "ad_group_ad_label": {"op": "adGroupAdLabelOperation", "coll": "adGroupAdLabels", "removable": True, "updatable": []},
    "ad_group_criterion_label": {"op": "adGroupCriterionLabelOperation", "coll": "adGroupCriterionLabels", "removable": True, "updatable": []},
    # Not a mutate operation: RecommendationService apply/dismiss (see engine.py).
    "recommendation": {"op": "recommendationOperation", "coll": "recommendations", "updatable": []},
}
# Resource-name tails that contain enum values or composite IDs rather than digits only.
_TAILS = {"recommendation": r"[0-9A-Za-z_~=.-]+", "campaign_asset": r"[0-9A-Z_~-]+", "ad_group_asset": r"[0-9A-Z_~-]+",
          "customer_asset": r"[0-9A-Z_~-]+", "asset_group_asset": r"[0-9A-Z_~-]+", "asset_group_signal": r"[0-9~-]+"}
_TEMP_ID = re.compile(r"/-\d+$")


def resource_valid(resource: str, account: str, kind: str) -> None:
    info = KINDS.get(kind)
    if not info:
        raise NovaError("invalid_resource", f"Unsupported resource kind {kind}.", 400)
    tail = _TAILS.get(kind, r"[0-9~-]+")
    if not re.fullmatch(rf"customers/{account}/{info['coll']}/{tail}", resource or ""):
        raise NovaError("invalid_resource", f"Resource {resource} does not belong to account {account} or kind {kind}.", 400)


class PlanOperation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-zA-Z][\w-]{0,63}$")
    kind: str
    action: Literal["create", "update", "remove", "apply", "dismiss"]
    payload: dict[str, Any] = Field(default_factory=dict)
    resource_name: str | None = None
    field_mask: list[str] = Field(default_factory=list)
    before: dict[str, Any] = Field(default_factory=dict)
    depends_on: list[str] = Field(default_factory=list)
    reason: str = Field(min_length=3, max_length=2000)
    spending_effect: str = Field(min_length=3, max_length=1000)
    recovery: str = Field(min_length=3, max_length=1000)
    evidence: dict[str, Any] = Field(default_factory=dict)


def op(**kw: Any) -> dict[str, Any]:
    """Builds a validated operation dict."""
    try:
        return PlanOperation(**kw).model_dump()
    except ValidationError as e:
        raise NovaError("invalid_plan", "An operation is malformed.", 400, [{"field": ".".join(map(str, x["loc"])), "problem": x["msg"]} for x in e.errors()[:10]]) from e


def _refs(v: Any) -> list[str]:
    if isinstance(v, list):
        return [r for x in v for r in _refs(x)]
    if isinstance(v, dict):
        return [r for x in v.values() for r in _refs(x)]
    return [v] if isinstance(v, str) and v.startswith("customers/") else []


def flatten_paths(value: dict[str, Any], prefix: str = "") -> list[str]:
    out: list[str] = []
    for k, v in value.items():
        p = f"{prefix}.{k}" if prefix else k
        out.extend(flatten_paths(v, p) if isinstance(v, dict) and v else [p])
    return out


def set_path(target: dict[str, Any], path: str, value: Any) -> None:
    parts = path.split(".")
    cur = target
    for part in parts[:-1]:
        cur = cur.setdefault(part, {})
    cur[parts[-1]] = value


def camel_keys(v: Any) -> Any:
    if isinstance(v, list):
        return [camel_keys(x) for x in v]
    if isinstance(v, dict):
        return {(k if k.startswith("customers/") else snake_to_camel(k)): camel_keys(x) for k, x in v.items()}
    return v


def camel_path(p: str) -> str:
    return ".".join(snake_to_camel(x) for x in p.split("."))


def validate_plan_shape(plan: dict[str, Any]) -> None:
    """Structural checks ported from the original Plan/Operation guards, plus removal rules."""
    acct = plan["account"]["customer_id"]
    ops = plan["operations"]
    ids = [o["id"] for o in ops]
    if len(set(ids)) != len(ids):
        raise NovaError("invalid_plan", "Duplicate operation IDs.", 400)
    if not 1 <= len(ops) <= 1000:
        raise NovaError("invalid_plan", "A plan holds 1 to 1000 operations.", 400)
    is_rec = [o["kind"] == "recommendation" for o in ops]
    if any(is_rec) and not all(is_rec):
        raise NovaError("invalid_plan", "Recommendation actions cannot be mixed with other changes in one plan.", 400)
    seen: set[str] = set()
    temporary: dict[str, str] = {}
    touched: set[str] = set()
    for o in ops:
        info = KINDS.get(o["kind"])
        if not info:
            raise NovaError("invalid_plan", f"Operation {o['id']}: unsupported kind {o['kind']}.", 400)
        if any(d not in seen for d in o["depends_on"]):
            raise NovaError("invalid_plan", f"Operation {o['id']}: dependencies must precede it.", 400)
        if o.get("resource_name"):
            resource_valid(o["resource_name"], acct, o["kind"])
        if (o["kind"] == "recommendation") != (o["action"] in ("apply", "dismiss")):
            raise NovaError("invalid_plan", f"Operation {o['id']}: apply and dismiss are only for recommendations.", 400)
        if o["kind"] == "recommendation":
            if not o.get("resource_name") or o["field_mask"] or o["before"] or o["payload"]:
                raise NovaError("invalid_plan", f"Operation {o['id']}: a recommendation action names one recommendation and nothing else.", 400)
            if len({x["action"] for x in ops}) > 1:
                raise NovaError("invalid_plan", "Apply and dismiss must be separate plans.", 400)
            if sum(1 for x in ops if x.get("resource_name") == o["resource_name"]) > 1:
                raise NovaError("invalid_plan", "A recommendation can appear once per plan.", 400)
            seen.add(o["id"])
            continue
        status = o["payload"].get("status")
        if status is not None and status not in ("ENABLED", "PAUSED"):
            raise NovaError("invalid_plan", "Only ENABLED or PAUSED statuses can be set. Removal uses an explicit remove action.", 400)
        if o["action"] == "remove":
            if not info.get("removable"):
                raise NovaError("invalid_plan", f"Operation {o['id']}: {o['kind']} cannot be removed through a plan (pause it instead).", 400)
            if not o.get("resource_name") or o["payload"] or o["field_mask"]:
                raise NovaError("invalid_plan", f"Operation {o['id']}: a removal names one resource and nothing else.", 400)
            if o["resource_name"] in touched:
                raise NovaError("invalid_plan", "A resource is changed and removed in the same plan.", 400)
            touched.add(o["resource_name"])
            seen.add(o["id"])
            continue
        own = o["payload"].get("resourceName") if o["action"] == "create" else None
        for ref in _refs(o["payload"]):
            if not ref.startswith(f"customers/{acct}/"):
                raise NovaError("invalid_plan", f"Operation {o['id']}: a nested resource belongs to another account.", 400)
            if ref != own and _TEMP_ID.search(ref) and (ref not in temporary or temporary[ref] not in o["depends_on"]):
                raise NovaError("invalid_plan", f"Operation {o['id']}: temporary reference {ref} needs an earlier declared dependency.", 400)
        if o["action"] == "create":
            if info.get("no_create"):
                raise NovaError("invalid_plan", f"Operation {o['id']}: {o['kind']} cannot be created on its own.", 400)
            if o["field_mask"] or o["before"]:
                raise NovaError("invalid_plan", "A create operation cannot carry an update mask or previous values.", 400)
            if own:
                resource_valid(own, acct, o["kind"])
                if not _TEMP_ID.search(own):
                    raise NovaError("invalid_plan", "Creation resource names must use temporary negative IDs.", 400)
                if own in temporary:
                    raise NovaError("invalid_plan", "Duplicate temporary resource.", 400)
                temporary[own] = o["id"]
        else:
            if not o.get("resource_name") or not o["field_mask"]:
                raise NovaError("invalid_plan", f"Operation {o['id']}: an update needs a resource and a field mask.", 400)
            bad = [f for f in o["field_mask"] if f not in info["updatable"]]
            if bad:
                raise NovaError("invalid_plan", f"Operation {o['id']}: {bad} not updatable for {o['kind']}. Allowed: {', '.join(info['updatable']) or 'none'}.", 400)
            if len(set(o["field_mask"])) != len(o["field_mask"]):
                raise NovaError("invalid_plan", "Duplicate field mask entries.", 400)
            actual = set(flatten_paths({k: v for k, v in o["payload"].items() if k != "resourceName"}))
            if actual != set(o["field_mask"]):
                raise NovaError("invalid_plan", f"Operation {o['id']}: payload fields must exactly match the field mask.", 400)
            for f in o["field_mask"]:
                key = f"{o['resource_name']}|{f}"
                if key in touched:
                    raise NovaError("invalid_plan", "Conflicting updates to one resource field.", 400)
                touched.add(key)
            touched.add(o["resource_name"])
        seen.add(o["id"])
    created, expires = dt.datetime.fromisoformat(plan["created_at"]), dt.datetime.fromisoformat(plan["expires_at"])
    if expires <= created:
        raise NovaError("invalid_plan", "Invalid plan expiry.", 400)


def required_permissions(ops: list[dict]) -> list[str]:
    """Kinds of change a plan makes (shown to the approver). Children of a brand-new campaign belong to it."""
    perms: set[str] = set()
    created = {o["id"] for o in ops if o["action"] == "create" and o["kind"] == "campaign"}
    under_new: set[str] = set()
    for o in ops:
        if any(d in created or d in under_new for d in o["depends_on"]):
            under_new.add(o["id"])
    for o in ops:
        if o["kind"] == "recommendation":
            perms.add("apply_recommendation" if o["action"] == "apply" else "dismiss_recommendation")
            continue
        if o["action"] == "remove":
            perms.add("remove")
            continue
        if o["action"] == "create" and o["kind"] in ("campaign", "campaign_budget"):
            perms.add("create_campaign")
        elif o["action"] == "update" or (o["id"] not in under_new and not (o["kind"] == "asset" and created)):
            perms.add("optimisation")
        if o["payload"].get("status") == "ENABLED" and (o["action"] == "update" or o["kind"] == "campaign" or o["id"] not in under_new):
            perms.add("launch")
        if o["kind"] == "campaign_budget" and o["action"] == "update" and "amountMicros" in o["field_mask"]:
            perms.add("budget_change")
    return sorted(perms)


def new_plan(owner: str, account: dict[str, Any], operations: list[dict], business: dict[str, Any], valid_hours: int = 24,
             plan_id: str | None = None) -> dict[str, Any]:
    created = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    plan = {
        "schema_version": "4.0.0", "id": plan_id or str(uuid.uuid4()), "version": 1, "owner": owner, "account": account,
        "created_at": created.isoformat(), "expires_at": (created + dt.timedelta(hours=valid_hours)).isoformat(),
        "operations": operations, "partial_failure": False, "business_context": business or {},
        "required_permissions": required_permissions(operations),
    }
    validate_plan_shape(plan)
    return plan


def plan_hash(plan: dict[str, Any]) -> str:
    return fingerprint(plan)


# ------------------------------------------------------------------ text and URL rules
_WIDE = re.compile(r"[\u1100-\u115F\u2E80-\uA4CF\uAC00-\uD7A3\uF900-\uFAFF\uFE30-\uFE4F\uFF00-\uFF60\uFFE0-\uFFE6]")


def text_units(s: str) -> int:
    """Google counts full-width (CJK) characters as two; everything else (including Bengali) as one."""
    return sum(2 if _WIDE.match(ch) else 1 for ch in s)


def rsa_validate(headlines: list[str], descriptions: list[str]) -> None:
    if not 3 <= len(headlines) <= 15 or not 2 <= len(descriptions) <= 4:
        raise NovaError("invalid_rsa", "Supply 3 to 15 headlines and 2 to 4 descriptions.", 400)
    for values, limit, label in ((headlines, 30, "headline"), (descriptions, 90, "description")):
        if len({v.strip().lower() for v in values}) != len(values):
            raise NovaError("invalid_rsa", f"Use distinct {label} text.", 400)
        if any(not v.strip() or text_units(v) > limit or "\n" in v for v in values):
            raise NovaError("invalid_rsa", f"Each {label} must have 1 to {limit} text units on one line.", 400)


def https_url(u: str) -> str:
    try:
        parts = urlsplit(u)
    except ValueError as e:
        raise NovaError("invalid_url", "Final URLs must be absolute https:// URLs.", 400) from e
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise NovaError("invalid_url", "Final URLs must be https:// without credentials.", 400)
    return u


def geo_resource(loc: str) -> str:
    """Accepts '1007828' or 'geoTargetConstants/1007828' (AI clients send both)."""
    loc = str(loc or "").strip()
    return f"geoTargetConstants/{loc}" if loc.isdigit() else loc


def _geo(loc: str) -> str:
    loc = geo_resource(loc)
    if not re.fullmatch(r"geoTargetConstants/\d+", loc or ""):
        raise NovaError("invalid_location", "Use verified geoTargetConstants/<id> resources (see keyword_planner_geo_search).", 400)
    return loc


# ------------------------------------------------------------------ campaign specs
class Keyword(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=80)
    match_type: Literal["EXACT", "PHRASE", "BROAD"]


class Schedule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    day_of_week: Literal["MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY"]
    start_hour: int = Field(ge=0, le=23)
    start_minute: Literal["ZERO", "FIFTEEN", "THIRTY", "FORTY_FIVE"] = "ZERO"
    end_hour: int = Field(ge=0, le=24)
    end_minute: Literal["ZERO", "FIFTEEN", "THIRTY", "FORTY_FIVE"] = "ZERO"
    bid_modifier: float | None = Field(None, ge=0.1, le=10)


class Device(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["MOBILE", "DESKTOP", "TABLET", "CONNECTED_TV"]
    bid_modifier: float = Field(1.0, ge=0, le=10)


class Proximity(BaseModel):
    model_config = ConfigDict(extra="forbid")
    radius_km: float = Field(ge=1, le=800)
    latitude: float | None = Field(None, ge=-90, le=90)
    longitude: float | None = Field(None, ge=-180, le=180)
    address: dict[str, str] | None = None


class Sitelink(BaseModel):
    model_config = ConfigDict(extra="forbid")
    link_text: str
    final_url: str
    description1: str | None = None
    description2: str | None = None


class AdGroupSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=255)
    cpc_bid: str | None = None
    keywords: list[Keyword] = Field(min_length=1, max_length=200)
    headlines: list[str]
    descriptions: list[str]
    final_url: str
    path1: str = Field("", max_length=15)
    path2: str = Field("", max_length=15)
    tracking_url_template: str | None = None
    final_url_suffix: str | None = None


class SearchSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=100)
    daily_budget: str
    bidding: Literal["MANUAL_CPC", "MAXIMIZE_CLICKS", "MAXIMIZE_CONVERSIONS", "MAXIMIZE_CONVERSION_VALUE", "TARGET_IMPRESSION_SHARE"] = "MANUAL_CPC"
    target_cpa: str | None = None
    target_roas: str | None = None
    cpc_bid_ceiling: str | None = None
    impression_share_location: Literal["ANYWHERE_ON_PAGE", "TOP_OF_PAGE", "ABSOLUTE_TOP_OF_PAGE"] | None = None
    impression_share_fraction: str | None = None  # "0.6" = 60%
    portfolio_bidding_strategy: str | None = None  # customers/<id>/biddingStrategies/<id>
    start_date: str | None = Field(None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    end_date: str | None = Field(None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    locations: list[str] = Field(default_factory=list, max_length=500)
    excluded_locations: list[str] = Field(default_factory=list, max_length=500)
    languages: list[str] = Field(default_factory=list, max_length=50)  # languageConstants/<id>
    proximities: list[Proximity] = Field(default_factory=list, max_length=100)
    presence_only: bool = False
    search_partners: bool = False
    display_expansion: bool = False
    negative_keywords: list[Keyword] = Field(default_factory=list, max_length=1000)
    schedules: list[Schedule] = Field(default_factory=list, max_length=50)
    devices: list[Device] = Field(default_factory=list, max_length=4)
    ai_max: bool = False
    ai_max_text_customization: bool = True
    ai_max_final_url_expansion: bool = False
    sitelinks: list[Sitelink] = Field(default_factory=list, max_length=20)
    callouts: list[str] = Field(default_factory=list, max_length=20)
    tracking_url_template: str | None = None
    final_url_suffix: str | None = None
    groups: list[AdGroupSpec] = Field(min_length=1, max_length=100)
    contains_eu_political_advertising: bool
    launch: bool = False
    business_context: dict[str, Any]


REASON_CREATE = "Create the campaign from the reviewed business settings."
RECOVERY_CREATE = "Pause serving resources. Created records remain; removal of campaigns is not offered."


def _bidding(cp: dict[str, Any], spec: Any, account_id: str) -> None:
    b = spec.bidding
    if spec.portfolio_bidding_strategy:
        resource_valid(spec.portfolio_bidding_strategy, account_id, "bidding_strategy")
        cp["biddingStrategy"] = spec.portfolio_bidding_strategy
        return
    if b == "MANUAL_CPC":
        cp["manualCpc"] = {}
    elif b == "MAXIMIZE_CONVERSIONS":
        cp["maximizeConversions"] = {"targetCpaMicros": str(money_micros(spec.target_cpa))} if spec.target_cpa else {}
    elif b == "MAXIMIZE_CONVERSION_VALUE":
        if spec.target_roas is not None and not float(spec.target_roas) > 0:
            raise NovaError("invalid_bid", "ROAS target must be positive.", 400)
        cp["maximizeConversionValue"] = {"targetRoas": float(spec.target_roas)} if spec.target_roas else {}
    elif b == "MAXIMIZE_CLICKS":
        cp["targetSpend"] = {"cpcBidCeilingMicros": str(money_micros(spec.cpc_bid_ceiling))} if spec.cpc_bid_ceiling else {}
    elif b == "TARGET_IMPRESSION_SHARE":
        if not spec.impression_share_location or not spec.impression_share_fraction or not spec.cpc_bid_ceiling:
            raise NovaError("invalid_bid", "Target impression share needs a location, a fraction (e.g. \"0.6\") and a CPC ceiling.", 400)
        frac = float(spec.impression_share_fraction)
        if not 0 < frac <= 1:
            raise NovaError("invalid_bid", "Impression share fraction must be between 0 and 1.", 400)
        cp["targetImpressionShare"] = {"location": spec.impression_share_location, "locationFractionMicros": str(int(frac * 1_000_000)),
                                       "cpcBidCeilingMicros": str(money_micros(spec.cpc_bid_ceiling))}


def search_campaign_operations(spec: SearchSpec, account: dict[str, Any], tag: str) -> list[dict]:
    if not spec.locations and not spec.proximities:
        raise NovaError("invalid_location", "Choose at least one location or one radius.", 400)
    cid = account["customer_id"]
    base = f"customers/{cid}"
    budget_rn, campaign_rn = f"{base}/campaignBudgets/-1", f"{base}/campaigns/-2"
    ops: list[dict] = []

    def add(oid: str, kind: str, payload: dict, deps: list[str] | None = None, effect: str = "No spend while the campaign stays paused.") -> None:
        ops.append(op(id=oid, kind=kind, action="create", payload=payload, depends_on=deps or [], reason=REASON_CREATE,
                      spending_effect=effect, recovery=RECOVERY_CREATE))

    amount = money_micros(spec.daily_budget)
    if amount <= 0:
        raise NovaError("invalid_budget", "Daily budget must be positive.", 400)
    name = f"{spec.name} [Nova {tag}]"
    add("budget", "campaign_budget", {"resourceName": budget_rn, "name": f"{name} budget", "amountMicros": str(amount),
                                       "deliveryMethod": "STANDARD", "explicitlyShared": False})
    cp: dict[str, Any] = {
        "resourceName": campaign_rn, "name": name, "advertisingChannelType": "SEARCH", "status": "ENABLED" if spec.launch else "PAUSED",
        "campaignBudget": budget_rn,
        "networkSettings": {"targetGoogleSearch": True, "targetSearchNetwork": spec.search_partners, "targetContentNetwork": spec.display_expansion},
        "containsEuPoliticalAdvertising": "CONTAINS_EU_POLITICAL_ADVERTISING" if spec.contains_eu_political_advertising else "DOES_NOT_CONTAIN_EU_POLITICAL_ADVERTISING",
    }
    if spec.presence_only:
        cp["geoTargetTypeSetting"] = {"positiveGeoTargetType": "PRESENCE"}
    if spec.ai_max:
        if spec.bidding not in ("MAXIMIZE_CONVERSIONS", "MAXIMIZE_CONVERSION_VALUE"):
            raise NovaError("unsupported_bid", "AI Max for Search needs MAXIMIZE_CONVERSIONS or MAXIMIZE_CONVERSION_VALUE bidding.", 400)
        cp["aiMaxSetting"] = {"enableAiMax": True}
        cp["assetAutomationSettings"] = [
            {"assetAutomationType": "TEXT_ASSET_AUTOMATION", "assetAutomationStatus": "OPTED_IN" if spec.ai_max_text_customization else "OPTED_OUT"},
            {"assetAutomationType": "FINAL_URL_EXPANSION_TEXT_ASSET_AUTOMATION", "assetAutomationStatus": "OPTED_IN" if spec.ai_max_final_url_expansion else "OPTED_OUT"},
        ]
    _bidding(cp, spec, cid)
    if spec.start_date:
        cp["startDateTime"] = f"{spec.start_date} 00:00:00"
    if spec.end_date:
        if spec.start_date and spec.end_date < spec.start_date:
            raise NovaError("invalid_dates", "End date precedes start date.", 400)
        cp["endDateTime"] = f"{spec.end_date} 23:59:59"
    if spec.tracking_url_template:
        cp["trackingUrlTemplate"] = spec.tracking_url_template
    if spec.final_url_suffix:
        cp["finalUrlSuffix"] = spec.final_url_suffix
    add("campaign", "campaign", cp, ["budget"], f"Average daily budget {spec.daily_budget} {account['currency']}. "
        + ("Launch is included." if spec.launch else "Stays paused until a separate launch."))
    for i, (loc, neg) in enumerate([(l, False) for l in spec.locations] + [(l, True) for l in spec.excluded_locations]):
        add(f"location{i}", "campaign_criterion", {"campaign": campaign_rn, "negative": neg, "location": {"geoTargetConstant": _geo(loc)}}, ["campaign"])
    for i, lang in enumerate(spec.languages):
        lang = f"languageConstants/{lang}" if str(lang).isdigit() else lang
        if not re.fullmatch(r"languageConstants/\d+", lang):
            raise NovaError("invalid_language", "Use languageConstants/<id>.", 400)
        add(f"language{i}", "campaign_criterion", {"campaign": campaign_rn, "language": {"languageConstant": lang}}, ["campaign"])
    for i, p in enumerate(spec.proximities):
        info: dict[str, Any] = {"radius": p.radius_km, "radiusUnits": "KILOMETERS"}
        if p.latitude is not None or p.longitude is not None:
            if p.latitude is None or p.longitude is None or p.address:
                raise NovaError("invalid_location", "Use either one coordinate (latitude and longitude) or one address.", 400)
            info["geoPoint"] = {"latitudeInMicroDegrees": round(p.latitude * 1e6), "longitudeInMicroDegrees": round(p.longitude * 1e6)}
        else:
            if not p.address or "country_code" not in p.address:
                raise NovaError("invalid_location", "An address needs country_code plus city, postal code, province or street.", 400)
            info["address"] = {snake_to_camel(k): v for k, v in p.address.items()}
        add(f"proximity{i}", "campaign_criterion", {"campaign": campaign_rn, "proximity": info}, ["campaign"])
    for i, k in enumerate(spec.negative_keywords):
        add(f"negative{i}", "campaign_criterion", {"campaign": campaign_rn, "negative": True, "keyword": {"text": k.text, "matchType": k.match_type}}, ["campaign"])
    for i, s in enumerate(spec.schedules):
        payload: dict[str, Any] = {"campaign": campaign_rn, "adSchedule": {"dayOfWeek": s.day_of_week, "startHour": s.start_hour, "startMinute": s.start_minute,
                                                                          "endHour": s.end_hour, "endMinute": s.end_minute}}
        if s.bid_modifier is not None:
            payload["bidModifier"] = s.bid_modifier
        add(f"schedule{i}", "campaign_criterion", payload, ["campaign"])
    for i, d in enumerate(spec.devices):
        add(f"device{i}", "campaign_criterion", {"campaign": campaign_rn, "device": {"type": d.type}, "bidModifier": d.bid_modifier}, ["campaign"])
    for i, g in enumerate(spec.groups):
        ops.extend(ad_group_operations(g, account, campaign_rn, i, spec.bidding == "MANUAL_CPC", deps=["campaign"]))
    seq = [-1000]

    def new_asset(oid: str, payload: dict, field_type: str) -> None:
        rn = f"{base}/assets/{seq[0]}"
        seq[0] -= 1
        add(oid, "asset", {"resourceName": rn, **payload})
        add(f"{oid}link", "campaign_asset", {"campaign": campaign_rn, "asset": rn, "fieldType": field_type}, ["campaign", oid])

    for i, s in enumerate(spec.sitelinks):
        new_asset(f"sitelink{i}", sitelink_payload(s.link_text, s.final_url, s.description1, s.description2), "SITELINK")
    for i, c in enumerate(spec.callouts):
        new_asset(f"callout{i}", callout_payload(c), "CALLOUT")
    return ops


def ad_group_operations(g: AdGroupSpec, account: dict[str, Any], campaign_rn: str, index: int, manual_cpc: bool,
                        deps: list[str] | None = None) -> list[dict]:
    """An ad group with keywords and one responsive search ad. Used for new campaigns and for existing ones."""
    base = f"customers/{account['customer_id']}"
    group_rn = f"{base}/adGroups/{-10 - index}"
    gid = f"group{index}"
    gp: dict[str, Any] = {"resourceName": group_rn, "campaign": campaign_rn, "name": g.name, "type": "SEARCH_STANDARD", "status": "ENABLED"}
    if manual_cpc:
        if not g.cpc_bid:
            raise NovaError("missing_bid", "Each manual-CPC ad group needs a cpc_bid.", 400)
        gp["cpcBidMicros"] = str(money_micros(g.cpc_bid))
    out = [op(id=gid, kind="ad_group", action="create", payload=gp, depends_on=list(deps or []), reason=REASON_CREATE,
              spending_effect="Serves only while its campaign is enabled.", recovery=RECOVERY_CREATE)]
    for j, k in enumerate(g.keywords):
        out.append(op(id=f"{gid}keyword{j}", kind="ad_group_criterion", action="create", depends_on=[gid], reason=REASON_CREATE,
                      payload={"adGroup": group_rn, "status": "ENABLED", "keyword": {"text": k.text, "matchType": k.match_type}},
                      spending_effect="Can trigger ads (and spend) once the campaign serves.", recovery=RECOVERY_CREATE))
    rsa_validate(g.headlines, g.descriptions)
    ad: dict[str, Any] = {"finalUrls": [https_url(g.final_url)], "responsiveSearchAd": {
        "headlines": [{"text": t} for t in g.headlines], "descriptions": [{"text": t} for t in g.descriptions], "path1": g.path1, "path2": g.path2}}
    if g.tracking_url_template:
        ad["trackingUrlTemplate"] = g.tracking_url_template
    if g.final_url_suffix:
        ad["finalUrlSuffix"] = g.final_url_suffix
    out.append(op(id=f"{gid}rsa", kind="ad_group_ad", action="create", depends_on=[gid], reason=REASON_CREATE,
                  payload={"adGroup": group_rn, "status": "ENABLED", "ad": ad},
                  spending_effect="Serves only while its campaign is enabled.", recovery=RECOVERY_CREATE))
    return out


# ------------------------------------------------------------------ asset-based campaigns (Display, Shopping, PMax, Demand Gen, App)
ASSET_CAMPAIGN_TYPES = ("DISPLAY", "SHOPPING", "PERFORMANCE_MAX", "DEMAND_GEN", "APP")


class AssetCampaignSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    campaign_type: Literal["DISPLAY", "SHOPPING", "PERFORMANCE_MAX", "DEMAND_GEN", "APP"]
    name: str = Field(min_length=1, max_length=100)
    daily_budget: str
    contains_eu_political_advertising: bool
    business_context: dict[str, Any]
    locations: list[str] = Field(min_length=1, max_length=500)
    final_url: str | None = None
    business_name: str | None = None
    headlines: list[str] = Field(default_factory=list, max_length=15)
    descriptions: list[str] = Field(default_factory=list, max_length=5)
    long_headline: str | None = None
    marketing_images: list[str] = Field(default_factory=list, max_length=20)
    square_images: list[str] = Field(default_factory=list, max_length=20)
    logos: list[str] = Field(default_factory=list, max_length=5)
    videos: list[str] = Field(default_factory=list, max_length=5)
    target_cpa: str | None = None
    target_roas: str | None = None
    cpc_bid: str | None = None
    merchant_id: str | None = None
    feed_label: str | None = None
    app_id: str | None = None
    app_store: Literal["GOOGLE_APP_STORE", "APPLE_APP_STORE"] | None = None
    search_themes: list[str] = Field(default_factory=list, max_length=50)  # PMax audience signal: search themes
    launch: bool = False


def pmax_repeated_texts(spec: AssetCampaignSpec) -> list[str]:
    return list(dict.fromkeys(spec.headlines + spec.descriptions))


def text_asset_operations(texts: list[str], account: dict[str, Any]) -> list[dict]:
    """Step 1 of a Performance Max launch: Google counts headlines/descriptions only if they already exist as assets."""
    return [op(id=f"text{i}", kind="asset", action="create", payload={"resourceName": f"customers/{account['customer_id']}/assets/{-100 - i}", "textAsset": {"text": t}},
               reason="Performance Max needs its headline and description assets to exist before the campaign request (Google rule).",
               spending_effect="None. A text asset does not serve until a campaign uses it.", recovery="Not needed. Unused text assets have no effect.")
            for i, t in enumerate(texts)]


def asset_campaign_operations(spec: AssetCampaignSpec, account: dict[str, Any], tag: str, existing_text: dict[str, str] | None = None) -> list[dict]:
    existing_text = existing_text or {}
    t = spec.campaign_type
    cid = account["customer_id"]
    base = f"customers/{cid}"
    budget_rn, campaign_rn = f"{base}/campaignBudgets/-1", f"{base}/campaigns/-2"
    ops: list[dict] = []
    nxt = [-100]

    def add(oid: str, kind: str, payload: dict, deps: list[str] | None = None) -> None:
        ops.append(op(id=oid, kind=kind, action="create", payload=payload, depends_on=deps or [], reason=f"Create the reviewed {t} campaign.",
                      spending_effect=f"Average daily budget {spec.daily_budget} {account['currency']}; spend starts only if serving is enabled.",
                      recovery="Pause the campaign or serving resource. Created records remain."))

    amount = money_micros(spec.daily_budget)
    if amount <= 0:
        raise NovaError("invalid_budget", "Choose a positive daily budget.", 400)
    final_url = https_url(spec.final_url) if spec.final_url else None
    for r in spec.marketing_images + spec.square_images + spec.logos + spec.videos:
        resource_valid(r, cid, "asset")
    for values, limit in ((spec.headlines, 30), (spec.descriptions, 90)):
        if any(not x.strip() or text_units(x) > limit for x in values):
            raise NovaError("invalid_creative", "Ad text exceeds its format limit or is empty.", 400)
    locations = [_geo(loc) for loc in spec.locations]
    name = f"{spec.name} [Nova {tag}]"
    add("budget", "campaign_budget", {"resourceName": budget_rn, "name": f"{name} budget", "amountMicros": str(amount), "deliveryMethod": "STANDARD", "explicitlyShared": False})
    cp: dict[str, Any] = {"resourceName": campaign_rn, "name": name, "advertisingChannelType": "MULTI_CHANNEL" if t == "APP" else t,
                          "campaignBudget": budget_rn, "status": "ENABLED" if spec.launch else "PAUSED",
                          "containsEuPoliticalAdvertising": "CONTAINS_EU_POLITICAL_ADVERTISING" if spec.contains_eu_political_advertising else "DOES_NOT_CONTAIN_EU_POLITICAL_ADVERTISING"}
    if t == "SHOPPING":
        if not spec.merchant_id or not spec.merchant_id.isdigit() or not spec.feed_label or not spec.cpc_bid:
            raise NovaError("missing_feed", "Standard Shopping needs a linked Merchant ID, a feed label and a CPC bid.", 400)
        cp["manualCpc"] = {}
        cp["shoppingSetting"] = {"merchantId": spec.merchant_id, "feedLabel": spec.feed_label, "campaignPriority": 0}
    elif t == "APP":
        if not spec.app_id or not spec.app_store or not spec.target_cpa:
            raise NovaError("missing_app", "App installs need an app ID, the store and a target install cost.", 400)
        cp["advertisingChannelSubType"] = "APP_CAMPAIGN"
        cp["targetCpa"] = {"targetCpaMicros": str(money_micros(spec.target_cpa))}
        cp["appCampaignSetting"] = {"appId": spec.app_id, "appStore": spec.app_store, "biddingStrategyGoalType": "OPTIMIZE_INSTALLS_TARGET_INSTALL_COST"}
    elif t == "PERFORMANCE_MAX":
        if spec.target_roas is not None and not float(spec.target_roas) > 0:
            raise NovaError("invalid_bid", "ROAS target must be positive.", 400)
        cp["maximizeConversionValue"] = {"targetRoas": float(spec.target_roas)} if spec.target_roas else {}
        cp["brandGuidelinesEnabled"] = True
        if spec.merchant_id:
            if not spec.merchant_id.isdigit():
                raise NovaError("invalid_input", "merchant_id must be numeric.", 400)
            cp["shoppingSetting"] = {"merchantId": spec.merchant_id, **({"feedLabel": spec.feed_label} if spec.feed_label else {})}
    else:
        cp["maximizeConversions"] = {"targetCpaMicros": str(money_micros(spec.target_cpa))} if spec.target_cpa else {}
        if t == "DEMAND_GEN":
            cp["demandGenCampaignSettings"] = {"upgradedTargeting": False}  # Google's default (true) refuses campaign-level locations
    add("campaign", "campaign", cp, ["budget"])
    for i, loc in enumerate(locations):
        add(f"location{i}", "campaign_criterion", {"campaign": campaign_rn, "location": {"geoTargetConstant": loc}}, ["campaign"])

    if t == "PERFORMANCE_MAX":
        if (len(spec.headlines) < 3 or len(spec.descriptions) < 2 or not spec.long_headline or not spec.business_name or not final_url
                or not spec.marketing_images or not spec.square_images or not spec.logos):
            raise NovaError("missing_assets", "Performance Max needs 3 headlines, 2 descriptions, a long headline, business name, final URL, a landscape image, a square image and a logo.", 400)
        if text_units(spec.long_headline) > 90 or text_units(spec.business_name) > 25:
            raise NovaError("invalid_creative", "Long headline (90) or business name (25) exceeds its limit.", 400)
        if not any(text_units(d) <= 60 for d in spec.descriptions):
            raise NovaError("invalid_creative", "Performance Max needs at least one description of 60 text units or fewer.", 400)
        group_rn = f"{base}/assetGroups/-3"
        add("assetgroup", "asset_group", {"resourceName": group_rn, "campaign": campaign_rn, "name": f"{name} assets", "finalUrls": [final_url], "status": "ENABLED"}, ["campaign"])

        def text_asset(oid: str, text: str, field: str, campaign_level: bool = False) -> None:
            rn = f"{base}/assets/{nxt[0]}"
            nxt[0] -= 1
            add(oid, "asset", {"resourceName": rn, "textAsset": {"text": text}})
            if campaign_level:
                add(f"{oid}link", "campaign_asset", {"campaign": campaign_rn, "asset": rn, "fieldType": field}, ["campaign", oid])
            else:
                add(f"{oid}link", "asset_group_asset", {"assetGroup": group_rn, "asset": rn, "fieldType": field}, ["assetgroup", oid])

        def link_existing(oid: str, text: str, field: str) -> None:
            rn = existing_text.get(text)
            if not rn:
                raise NovaError("text_assets_first", "Performance Max headlines and descriptions must exist as assets before the campaign request.", 409)
            resource_valid(rn, cid, "asset")
            add(oid, "asset_group_asset", {"assetGroup": group_rn, "asset": rn, "fieldType": field}, ["assetgroup"])

        for i, x in enumerate(spec.headlines):
            link_existing(f"headline{i}", x, "HEADLINE")
        for i, x in enumerate(spec.descriptions):
            link_existing(f"description{i}", x, "DESCRIPTION")
        text_asset("longheadline", spec.long_headline, "LONG_HEADLINE")
        text_asset("businessname", spec.business_name, "BUSINESS_NAME", campaign_level=True)
        for field, resources in (("MARKETING_IMAGE", spec.marketing_images), ("SQUARE_MARKETING_IMAGE", spec.square_images),
                                 ("LOGO", spec.logos), ("YOUTUBE_VIDEO", spec.videos)):
            for i, rn in enumerate(resources):
                oid = f"{field.lower()}{i}"
                if field == "LOGO":
                    add(oid, "campaign_asset", {"campaign": campaign_rn, "asset": rn, "fieldType": field}, ["campaign"])
                else:
                    add(oid, "asset_group_asset", {"assetGroup": group_rn, "asset": rn, "fieldType": field}, ["assetgroup"])
        for i, theme in enumerate(spec.search_themes):
            if not theme.strip() or len(theme) > 80:
                raise NovaError("invalid_input", "Search themes hold 1 to 80 characters.", 400)
            add(f"searchtheme{i}", "asset_group_signal", {"assetGroup": group_rn, "searchTheme": {"text": theme}}, ["assetgroup"])
        return ops

    group_rn = f"{base}/adGroups/-3"
    gp: dict[str, Any] = {"resourceName": group_rn, "campaign": campaign_rn, "name": f"{name} group", "status": "ENABLED"}
    if t == "DISPLAY":
        gp["type"] = "DISPLAY_STANDARD"
    if t == "SHOPPING":
        gp["type"] = "SHOPPING_PRODUCT_ADS"
        gp["cpcBidMicros"] = str(money_micros(spec.cpc_bid))
    add("group", "ad_group", gp, ["campaign"])
    if t == "SHOPPING":
        add("products", "ad_group_criterion", {"adGroup": group_rn, "listingGroup": {"type": "UNIT"}, "cpcBidMicros": str(money_micros(spec.cpc_bid))}, ["group"])
        add("ad", "ad_group_ad", {"adGroup": group_rn, "status": "ENABLED", "ad": {"shoppingProductAd": {}}}, ["group"])
        return ops
    if not spec.headlines or not spec.descriptions:
        raise NovaError("missing_copy", "Headlines and descriptions are required.", 400)
    content: dict[str, Any] = {"headlines": [{"text": x} for x in spec.headlines], "descriptions": [{"text": x} for x in spec.descriptions]}
    if t in ("DISPLAY", "DEMAND_GEN"):
        if not final_url or not spec.business_name or not spec.marketing_images or not spec.square_images or not spec.logos:
            raise NovaError("missing_assets", "This image campaign needs a final URL, business name, landscape and square images and a logo.", 400)
        if text_units(spec.business_name) > 25:
            raise NovaError("invalid_creative", "Business name exceeds 25 text units.", 400)
        content.update(businessName=spec.business_name, marketingImages=[{"asset": a} for a in spec.marketing_images],
                       squareMarketingImages=[{"asset": a} for a in spec.square_images],
                       **{"squareLogoImages" if t == "DISPLAY" else "logoImages": [{"asset": a} for a in spec.logos]})  # Display: logoImages means 4:1
        if t == "DISPLAY":
            if not spec.long_headline or text_units(spec.long_headline) > 90:
                raise NovaError("missing_copy", "Display needs a long headline of at most 90 text units.", 400)
            content["longHeadline"] = {"text": spec.long_headline}
        ad = {"finalUrls": [final_url], ("responsiveDisplayAd" if t == "DISPLAY" else "demandGenMultiAssetAd"): content}
    else:
        content.update(images=[{"asset": a} for a in spec.marketing_images], youtubeVideos=[{"asset": a} for a in spec.videos])
        ad = {"appAd": content}
    add("ad", "ad_group_ad", {"adGroup": group_rn, "status": "ENABLED", "ad": ad}, ["group"])
    return ops


# ------------------------------------------------------------------ extension / creative assets
def sitelink_payload(link_text: str, final_url: str, d1: str | None = None, d2: str | None = None) -> dict:
    if bool(d1) != bool(d2):
        raise NovaError("invalid_asset", "Send both sitelink descriptions or neither.", 400)
    if not link_text.strip() or text_units(link_text) > 25 or any(d and text_units(d) > 35 for d in (d1, d2)):
        raise NovaError("invalid_asset", "Sitelink text allows 25 units; each description 35.", 400)
    s: dict[str, Any] = {"linkText": link_text}
    if d1:
        s.update(description1=d1, description2=d2)
    return {"finalUrls": [https_url(final_url)], "sitelinkAsset": s}


def callout_payload(text: str) -> dict:
    if not text.strip() or text_units(text) > 25:
        raise NovaError("invalid_asset", "A callout holds 1 to 25 text units.", 400)
    return {"calloutAsset": {"calloutText": text}}


SNIPPET_HEADERS = ("Amenities", "Brands", "Courses", "Degree programs", "Destinations", "Featured hotels", "Insurance coverage",
                   "Models", "Neighborhoods", "Service catalog", "Shows", "Styles", "Types")
MAX_IMAGE_BYTES = 5 * 1024 * 1024


def image_info(data: bytes) -> tuple[str, int, int]:
    """Returns (mime, width, height) from the file signature. Refuses anything that is not PNG, JPEG or GIF."""
    if data[:8] == b"\x89PNG\r\n\x1a\n" and len(data) > 24:
        w, h = struct.unpack(">II", data[16:24])
        return "image/png", w, h
    if data[:6] in (b"GIF87a", b"GIF89a") and len(data) > 10:
        w, h = struct.unpack("<HH", data[6:10])
        return "image/gif", w, h
    if data[:3] == b"\xff\xd8\xff":
        i = 2
        while i + 9 < len(data):
            if data[i] != 0xFF:
                i += 1
                continue
            marker = data[i + 1]
            if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                h, w = struct.unpack(">HH", data[i + 5:i + 9])
                return "image/jpeg", w, h
            seg = struct.unpack(">H", data[i + 2:i + 4])[0]
            i += 2 + seg
        raise NovaError("invalid_image", "JPEG file without a readable size header.", 400)
    raise NovaError("invalid_image", "Only PNG, JPEG and GIF images are accepted (checked by file signature, not by name).", 400)


# Minimum sizes and aspect ratios Google documents for the common image field types.
IMAGE_RULES = {"MARKETING_IMAGE": (600, 314, 1.91), "SQUARE_MARKETING_IMAGE": (300, 300, 1.0), "LOGO": (128, 128, 1.0),
               "BUSINESS_LOGO": (128, 128, 1.0), "AD_IMAGE": (300, 300, None), "PORTRAIT_MARKETING_IMAGE": (480, 600, 0.8)}


def image_asset_payload(name: str, data_b64: str, field_type: str) -> dict:
    try:
        data = base64.b64decode(data_b64, validate=True)
    except Exception as e:  # noqa: BLE001
        raise NovaError("invalid_image", "Image data must be base64.", 400) from e
    if not data or len(data) > MAX_IMAGE_BYTES:
        raise NovaError("invalid_image", "Images must be between 1 byte and 5 MB.", 400)
    mime, w, h = image_info(data)
    rule = IMAGE_RULES.get(field_type)
    if rule:
        mw, mh, ratio = rule
        if w < mw or h < mh:
            raise NovaError("invalid_image", f"{field_type} needs at least {mw}x{mh} pixels; this image is {w}x{h}.", 400)
        if ratio and abs(w / h - ratio) > 0.02 * ratio:
            raise NovaError("invalid_image", f"{field_type} needs an aspect ratio of {ratio}:1; this image is {w}x{h}.", 400)
    if field_type == "AD_IMAGE" and not ((abs(w / h - 1) <= 0.02 and w >= 300) or (abs(w / h - 1.91) <= 0.04 and w >= 600)):
        raise NovaError("invalid_image", f"A Search image must be square (1:1, at least 300x300) or landscape (1.91:1, at least 600x314); this image is {w}x{h}.", 400)
    return {"name": name[:128], "type": "IMAGE", "imageAsset": {"data": data_b64}, "_checked": {"mime": mime, "width": w, "height": h, "bytes": len(data)}}


def asset_field_type(kind: str, a: dict[str, Any]) -> str:
    return a.get("field_type") or {"image": "AD_IMAGE", "logo": "BUSINESS_LOGO"}.get(kind, kind.upper())


def extension_asset(kind: str, a: dict[str, Any], currency: str) -> tuple[dict, str]:
    """Returns (asset payload, field type) for one extension/creative asset described by a plain dict."""
    if kind == "sitelink":
        return sitelink_payload(a["link_text"], a["final_url"], a.get("description1"), a.get("description2")), "SITELINK"
    if kind == "callout":
        return callout_payload(a["text"]), "CALLOUT"
    if kind == "structured_snippet":
        values = a.get("values") or []
        if a.get("header") not in SNIPPET_HEADERS or not 3 <= len(values) <= 10 or any(not v.strip() or text_units(v) > 25 for v in values):
            raise NovaError("invalid_asset", f"A structured snippet needs a header from {SNIPPET_HEADERS} and 3-10 values of up to 25 units.", 400)
        return {"structuredSnippetAsset": {"header": a["header"], "values": values}}, "STRUCTURED_SNIPPET"
    if kind == "call":
        if not re.fullmatch(r"[A-Z]{2}", a.get("country_code", "")) or not re.fullmatch(r"\+?[\d\s()-]{6,20}", a.get("phone_number", "")):
            raise NovaError("invalid_asset", "A call asset needs a 2-letter country code and a phone number.", 400)
        return {"callAsset": {"countryCode": a["country_code"], "phoneNumber": a["phone_number"]}}, "CALL"
    if kind == "price":
        offers = a.get("offerings") or []
        if not 3 <= len(offers) <= 8:
            raise NovaError("invalid_asset", "A price asset needs 3 to 8 offerings.", 400)
        return {"priceAsset": {"type": a.get("type", "SERVICES"), "languageCode": a.get("language_code", "en"), "priceOfferings": [
            {"header": o["header"][:25], "description": o["description"][:25], "finalUrl": https_url(o["final_url"]), "unit": o.get("unit", "UNSPECIFIED"),
             "price": {"currencyCode": currency, "amountMicros": str(money_micros(o["price"]))}} for o in offers]}}, "PRICE"
    if kind == "promotion":
        promo: dict[str, Any] = {"promotionTarget": a["target"][:20], "languageCode": a.get("language_code", "en")}
        if a.get("percent_off"):
            pct = float(a["percent_off"])
            if not 0 < pct <= 100:
                raise NovaError("invalid_asset", "percent_off must be between 0 and 100.", 400)
            promo["percentOff"] = str(int(pct * 10_000))  # micros of a percent: 10% = 100,000
        elif a.get("money_off"):
            promo["moneyAmountOff"] = {"currencyCode": currency, "amountMicros": str(money_micros(a["money_off"]))}
        else:
            raise NovaError("invalid_asset", "A promotion needs percent_off or money_off.", 400)
        for k, field in (("start_date", "startDate"), ("end_date", "endDate"), ("occasion", "occasion")):
            if a.get(k):
                promo[field] = a[k]
        return {"finalUrls": [https_url(a["final_url"])], "promotionAsset": promo}, "PROMOTION"
    if kind == "business_name":
        if not a.get("text") or text_units(a["text"]) > 25:
            raise NovaError("invalid_asset", "Business name holds 1 to 25 units.", 400)
        return {"textAsset": {"text": a["text"]}}, "BUSINESS_NAME"
    if kind == "youtube_video":
        if not re.fullmatch(r"[\w-]{11}", a.get("video_id", "")):
            raise NovaError("invalid_asset", "Use an 11-character YouTube video ID.", 400)
        return {"youtubeVideoAsset": {"youtubeVideoId": a["video_id"]}}, "YOUTUBE_VIDEO"
    if kind in ("image", "logo"):
        field = asset_field_type(kind, a)
        payload = image_asset_payload(a.get("name", kind), a["data_base64"], field)
        payload.pop("_checked")
        return payload, field
    raise NovaError("invalid_asset", f"Unsupported asset kind {kind}. Lead form assets need the Google Ads UI terms flow and are not offered.", 400)
