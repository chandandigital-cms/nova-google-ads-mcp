"""Change management: draft -> validate -> approve -> execute -> verify -> report. Port of planner.ts, execute.ts and
recommendations.ts with the human approval step restored (migration report W2).

State machine (``change_plans.status``):
    draft --validate--> ready | validation_failed
    ready --approve (administrator, exact hash)--> approved      ready --reject--> rejected
    approved|ready* --execute--> running --> succeeded | partially_succeeded | failed | outcome_unknown
    any non-final --cancel--> cancelled
    (* ready may run without approval only if require_human_approval is off AND the plan removes nothing)

Execution guarantees: the stored plan must still match its hash and HMAC signature; the approval must name that hash;
the account identity and every field an update touches must be unchanged since the draft; a fresh Google validateOnly
must pass; the emergency stop must be off; budget limits are re-checked; a compare-and-set claims the plan so it is
dispatched at most once; mutations are never retried; uncertain outcomes are recorded as outcome_unknown.
"""
from __future__ import annotations

import base64
import datetime as dt
import re
import uuid
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from . import db as D
from . import plans as P
from .config import NovaError
from .core import Principal, ads_for, require_scope, resolve_account
from .gaql import camel_to_snake, customer_id, gaql_contains, gaql_string, money_micros, numeric_id, path_get, snake_to_camel
from .security import sign, verify_signature

FINAL = ("succeeded", "partially_succeeded", "failed", "outcome_unknown", "cancelled", "rejected", "running")


def plan_account(a: D.AdsAccount) -> dict[str, Any]:
    return {"customer_id": a.customer_id, "name": a.name or "Unnamed account", "currency": a.currency or "USD",
            "timezone": a.timezone or "UTC", "manager": bool(a.manager), "login_customer_id": a.login_customer_id}


def compile_ops(plan: dict) -> list[dict]:
    out = []
    for o in plan["operations"]:
        if o["kind"] == "recommendation":
            raise NovaError("invalid_plan", "Recommendation plans are not sent through the mutate endpoint.", 500)
        key = P.KINDS[o["kind"]]["op"]
        if o["action"] == "create":
            out.append({key: {"create": o["payload"]}})
        elif o["action"] == "remove":
            out.append({key: {"remove": o["resource_name"]}})
        else:
            out.append({key: {"update": {**o["payload"], "resourceName": o["resource_name"]}, "updateMask": ",".join(o["field_mask"])}})
    return out


def normalize(v: Any) -> Any:
    """Google returns int64 as strings and floats as numbers; compare loosely but exactly."""
    if isinstance(v, list):
        return [normalize(x) for x in v]
    if isinstance(v, dict):
        return {k: normalize(v[k]) for k in sorted(v)}
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    if isinstance(v, (int, float)):
        return str(v)
    return v


def _snake_path(p: str) -> str:
    return ".".join(camel_to_snake(x) for x in p.split("."))


# Removing a campaign or ad group is permanent in Google Ads (it can never be enabled again), so it is allowed only for
# resources that are already PAUSED, and the plan always needs administrator approval.
PAUSE_FIRST = ("campaign", "ad_group")


# Google keeps these with status REMOVED after a removal, so "still found" does not mean "not removed".
KEEPS_REMOVED = (*PAUSE_FIRST, "ad_group_ad", "ad_group_criterion", "campaign_criterion", "campaign_asset", "ad_group_asset", "customer_asset", "asset_group_asset",
                 "shared_set", "campaign_shared_set", "label")


def _check_paused(o: dict, res: dict) -> None:
    if o["action"] == "remove" and o["kind"] in PAUSE_FIRST and res.get("status") != "PAUSED":
        raise NovaError("pause_first", f"{o['resource_name']} is {res.get('status') or 'not paused'}. Only PAUSED campaigns and ad groups "
                        "can be removed: pause it first (campaign_plan_status), then draft the removal.", 409)


def fetch_current(db: Session, account: D.AdsAccount, ops: list[dict]) -> dict[str, dict]:
    """Current value of every masked field (and existence for removals), batched per kind."""
    ads = ads_for(db, account)
    by_kind: dict[str, list[dict]] = {}
    for o in ops:
        if o["action"] in ("update", "remove") and o["kind"] != "recommendation":
            by_kind.setdefault(o["kind"], []).append(o)
    out: dict[str, dict] = {}
    for kind, items in by_kind.items():
        paths = sorted({f for o in items for f in o["field_mask"]} | ({"status"} if kind in KEEPS_REMOVED and any(o["action"] == "remove" for o in items) else set()))
        names = sorted({o["resource_name"] for o in items})
        for i in range(0, len(names), 100):
            chunk = names[i:i + 100]
            select_ = ", ".join([f"{kind}.resource_name"] + [f"{kind}.{_snake_path(p)}" for p in paths])
            q = f"SELECT {select_} FROM {kind} WHERE {kind}.resource_name IN ({', '.join(map(gaql_string, chunk))}) LIMIT {len(chunk)}"
            for row in ads.search(account.customer_id, q, len(chunk)).rows:
                res = row.get(kind) or {}
                if res.get("resource_name"):
                    out[res["resource_name"]] = res
    return out


def _observed(res: dict | None, mask: list[str]) -> dict[str, Any]:
    return {f: (path_get(res, _snake_path(f)) if res else None) for f in mask}


def attach_before(db: Session, account: D.AdsAccount, ops: list[dict]) -> None:
    current = fetch_current(db, account, ops)
    for o in ops:
        if o["action"] not in ("update", "remove") or o["kind"] == "recommendation":
            continue
        res = current.get(o["resource_name"])
        if res is None:
            raise NovaError("resource_missing", f"Resource {o['resource_name']} was not found in this account.", 404)
        _check_paused(o, res)
        if o["action"] == "update":
            o["before"] = _observed(res, o["field_mask"])


# ------------------------------------------------------------------ guardrails
def budget_guardrails(db: Session, ops: list[dict], account: D.AdsAccount) -> None:
    caps = [c for c in (D.get_setting(db, "max_daily_budget_micros"), account.max_daily_budget_micros) if c]
    max_pct = D.get_setting(db, "max_budget_increase_pct")
    for o in ops:
        if o["kind"] != "campaign_budget" or "amountMicros" not in o["payload"]:
            continue
        new = int(o["payload"]["amountMicros"])
        for cap in caps:
            if new > int(cap):
                raise NovaError("guardrail_budget_cap", f"The configured daily budget limit is {int(cap) / 1e6:.2f} {account.currency}; this plan asks for {new / 1e6:.2f}.", 422)
        old = o.get("before", {}).get("amountMicros")
        if o["action"] == "update" and old and max_pct is not None and new > int(old) * (1 + float(max_pct) / 100):
            raise NovaError("guardrail_budget_increase", f"A single plan may raise a budget by at most {max_pct}% (from {int(old) / 1e6:.2f} to {new / 1e6:.2f} {account.currency}).", 422)


def _snapshot(db: Session, account_id: str, plan_id: str | None, phase: str, data: dict) -> None:
    db.add(D.CampaignSnapshot(account_id=account_id, plan_id=plan_id, phase=phase, data=data))


def save_plan(db: Session, p: Principal, plan: dict, account: D.AdsAccount) -> dict[str, Any]:
    budget_guardrails(db, plan["operations"], account)
    h = P.plan_hash(plan)
    expires = int(dt.datetime.fromisoformat(plan["expires_at"]).timestamp())
    db.add(D.ChangePlan(id=plan["id"], account_id=account.customer_id, status="draft", plan_hash=h, signature=sign(h), plan_json=plan,
                        created_by=p.actor, created_at=D.now(), expires_at=expires, updated_at=D.now()))
    db.flush()
    befores = {o["id"]: o["before"] for o in plan["operations"] if o.get("before")}
    if befores:
        _snapshot(db, account.customer_id, plan["id"], "draft", {"before": befores})
    D.audit(db, p.actor_type, p.actor, "plan_created", target=plan["id"], detail={"account": account.customer_id, "operations": len(plan["operations"])})
    return {"plan_id": plan["id"], "plan_hash": h, "operation_count": len(plan["operations"]), "required_permissions": plan["required_permissions"],
            "status": "draft", "needs_human_approval": needs_approval(db, plan),
            "next_action": "Call change_plan_validate, show the user the exact changes and spending effect, then an administrator approves it in the dashboard."}


def needs_approval(db: Session, plan: dict) -> bool:
    if any(o["action"] == "remove" and o["kind"] in PAUSE_FIRST for o in plan["operations"]):
        return True  # owner decision: removing a campaign or ad group always needs a human, whatever the setting
    return bool(D.get_setting(db, "require_human_approval"))  # owner decision: other removals follow the same setting


def _new(db: Session, p: Principal, account: D.AdsAccount, ops: list[dict], business: dict, plan_id: str | None = None) -> dict:
    return P.new_plan(p.actor, plan_account(account), ops, business, int(D.get_setting(db, "plan_valid_hours") or 24), plan_id)


def _issues(e: ValidationError) -> list[dict]:
    return [{"field": ".".join(map(str, x["loc"])), "problem": x["msg"]} for x in e.errors()[:20]]


# ------------------------------------------------------------------ drafting
def create_campaign_plan(db: Session, p: Principal, account_id: str, spec: dict) -> dict:
    account = resolve_account(db, p, account_id, "draft")
    spec = dict(spec or {})
    ctype = spec.pop("campaign_type", "SEARCH")
    plan_id = str(uuid.uuid4())
    acct = plan_account(account)
    try:
        if ctype in (None, "SEARCH"):
            parsed = P.SearchSpec(**spec)
            ops = P.search_campaign_operations(parsed, acct, plan_id[:8])
            return save_plan(db, p, _new(db, p, account, ops, parsed.business_context, plan_id), account)
        if ctype not in P.ASSET_CAMPAIGN_TYPES:
            raise NovaError("unsupported_campaign_type", f"campaign_type must be SEARCH or one of {P.ASSET_CAMPAIGN_TYPES}. "
                            "Video (non-Demand Gen), Hotel and Smart campaigns cannot be created through this tool.", 400)
        aspec = P.AssetCampaignSpec(campaign_type=ctype, **spec)
    except ValidationError as e:
        raise NovaError("invalid_input", "Check the campaign fields.", 400, _issues(e)) from e
    existing: dict[str, str] = {}
    if ctype == "PERFORMANCE_MAX":
        texts = P.pmax_repeated_texts(aspec)
        # Dry run with placeholders so every other rule is checked before the two-step flow starts.
        P.asset_campaign_operations(aspec, acct, plan_id[:8], {t: f"customers/{acct['customer_id']}/assets/{i + 1}" for i, t in enumerate(texts)})
        existing = find_text_assets(db, account, texts)
        missing = [t for t in texts if t not in existing]
        if missing:
            pre = _new(db, p, account, P.text_asset_operations(missing, acct), {**aspec.business_context, "step": "pmax_text_assets_1_of_2"})
            out = save_plan(db, p, pre, account)
            out.update(step="1_of_2_text_assets", missing_text_assets=len(missing),
                       next_action="Validate, approve and execute this no-spend text-asset plan, then call campaign_plan_create again with the same spec.")
            return out
    ops = P.asset_campaign_operations(aspec, acct, plan_id[:8], existing)
    return save_plan(db, p, _new(db, p, account, ops, aspec.business_context, plan_id), account)


def find_text_assets(db: Session, account: D.AdsAccount, texts: list[str]) -> dict[str, str]:
    if not texts:
        return {}
    q = (f"SELECT asset.resource_name, asset.text_asset.text FROM asset WHERE asset.type = 'TEXT' AND asset.text_asset.text IN "
         f"({', '.join(map(gaql_string, texts))}) LIMIT 1000")
    out: dict[str, str] = {}
    for row in ads_for(db, account).search(account.customer_id, q, 1000).rows:
        a = row.get("asset", {})
        t, rn = (a.get("text_asset") or {}).get("text"), a.get("resource_name")
        if t and rn and t not in out:
            out[t] = rn
    return out


def _describe(o: dict, currency: str) -> str:
    if o["action"] == "remove":
        return "Removes this resource permanently; it cannot be restored by the platform."
    if o["kind"] == "campaign_budget" and "amountMicros" in o["field_mask"]:
        before = o["before"].get("amountMicros")
        after = int(o["payload"]["amountMicros"])
        pct = f" ({'+' if after >= int(before) else ''}{round((after - int(before)) / int(before) * 100)}%)" if before else ""
        return f"Daily budget changes from {int(before) / 1e6 if before else 'unknown'} to {after / 1e6:.2f} {currency}{pct}."
    if o["payload"].get("status") == "ENABLED":
        return "Enabling lets this resource serve and spend. Money spent stays spent."
    if o["payload"].get("status") == "PAUSED":
        return "Pausing stops serving; no new spend from this resource."
    if o["action"] == "create":
        return "Creates a new resource; it can only spend once enabled and served."
    return "Changes settings that can affect delivery and spend."


def create_optimisation_plan(db: Session, p: Principal, account_id: str, changes: list[dict], business: dict | None = None,
                             source: str = "change_plan_custom") -> dict:
    account = resolve_account(db, p, account_id, "draft")
    if not isinstance(changes, list) or not 1 <= len(changes) <= 500:
        raise NovaError("invalid_input", "Send 1 to 500 changes.", 400)
    ops: list[dict] = []
    for i, raw in enumerate(changes):
        raw = dict(raw or {})
        action = raw.get("action")
        o = {"id": raw.get("id") or f"change{i}", "kind": raw.get("kind"), "action": action, "payload": P.camel_keys(raw.get("payload") or {}),
             "resource_name": raw.get("resource_name"), "field_mask": [P.camel_path(f) for f in raw.get("field_mask") or []], "before": {},
             "depends_on": raw.get("depends_on") or [], "reason": raw.get("reason") or "", "spending_effect": raw.get("spending_effect") or "pending",
             "recovery": raw.get("recovery") or ("Cannot be undone by the platform." if action == "remove" else
                                                 "Restore the previous values through a new reviewed plan. Money already spent stays spent."),
             "evidence": raw.get("evidence") or {}}
        if o["kind"] not in P.KINDS:
            raise NovaError("invalid_input", f"Change {i + 1}: unknown kind {o['kind']!r}.", 400)
        for key, clock in (("startDateTime", "00:00:00"), ("endDateTime", "23:59:59")):
            v = o["payload"].get(key)
            if isinstance(v, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}( \d{2}:\d{2}:\d{2})?", v.strip()):
                o["payload"][key] = f"{v.strip()[:10]} {clock}"  # Google: start at 00:00:00, end at 23:59:59
        for field, key, prefix in (("location", "geoTargetConstant", "geoTargetConstants"), ("language", "languageConstant", "languageConstants")):
            c = o["payload"].get(field)
            if isinstance(c, dict) and str(c.get(key) or "").isdigit():
                c[key] = f"{prefix}/{c[key]}"  # AI clients send bare IDs
        if action == "create" and o["kind"] in ("campaign", "campaign_budget"):
            raise NovaError("use_campaign_workflow", "Create campaigns and budgets with campaign_plan_create so dependent resources stay consistent.", 400)
        if action == "create" and o["kind"] in ("ad_group_ad", "ad_group_criterion") and not o["payload"].get("negative") and "status" not in o["payload"]:
            o["payload"]["status"] = "PAUSED"  # new ads and keywords start paused unless the reviewer sees ENABLED
        if action == "create" and o["kind"] == "ad_group_ad":
            rsa = (o["payload"].get("ad") or {}).get("responsiveSearchAd")
            if rsa:
                P.rsa_validate([h["text"] for h in rsa.get("headlines", [])], [d["text"] for d in rsa.get("descriptions", [])])
        if action == "update" and o["kind"] == "ad" and "responsiveSearchAd.headlines" in o["field_mask"]:
            rsa = o["payload"].get("responsiveSearchAd", {})
            P.rsa_validate([h["text"] for h in rsa.get("headlines", [])], [d["text"] for d in rsa.get("descriptions", [{"text": "x1"}, {"text": "x2"}])])
        try:
            o = P.PlanOperation(**o).model_dump()
        except ValidationError as e:
            raise NovaError("invalid_input", f"Change {i + 1} is not valid.", 400, _issues(e)) from e
        negative_evidence(db, account, o)
        ops.append(o)
    attach_before(db, account, ops)
    ads = ads_for(db, account)
    for o in ops:
        if o["kind"] == "campaign_budget" and o["action"] == "update":
            r = ads.search(account.customer_id, f"SELECT campaign.id, campaign.name, campaign.campaign_budget FROM campaign WHERE campaign.campaign_budget = {gaql_string(o['resource_name'])} LIMIT 1000", 1000)
            if r.truncated:
                raise NovaError("incomplete_scope", "Cannot review every campaign sharing this budget.", 400)
            o["evidence"]["shared_budget_campaigns"] = [{"id": str(x["campaign"]["id"]), "name": x["campaign"].get("name")} for x in r.rows]
        if o["spending_effect"] == "pending":
            o["spending_effect"] = _describe(o, account.currency or "")
            n = len(o["evidence"].get("shared_budget_campaigns", []))
            if n > 1:
                o["spending_effect"] += f" This budget is shared by {n} campaigns."
    return save_plan(db, p, _new(db, p, account, ops, {**(business or {}), "source": source}), account)


def negative_evidence(db: Session, account: D.AdsAccount, o: dict) -> None:
    """A negative keyword needs real, recent, same-account search-term evidence (port of the original rule)."""
    if not (o["action"] == "create" and o["kind"] in ("campaign_criterion", "ad_group_criterion") and o["payload"].get("negative") and o["payload"].get("keyword")):
        return
    e = o["evidence"]
    ds = db.get(D.Evidence, str(e.get("dataset_id") or ""))
    if ds is None:
        raise NovaError("negative_needs_evidence", "Read real search terms first (search_term_report) and include its dataset_id in evidence.", 400)
    if ds.account_id != account.customer_id or ds.created_at < D.now() - 7 * 86400:
        raise NovaError("stale_evidence", "Search-term evidence is stale or belongs to another account.", 400)
    matches = [r for r in ds.rows_json if (r.get("search_term_view") or {}).get("search_term") == e.get("search_term")]
    if not matches:
        raise NovaError("negative_needs_evidence", "The evidence search term does not occur in that dataset.", 400)
    for f in ("business_relevance", "overblocking_review"):
        if not isinstance(e.get(f), str) or len(e[f].strip()) < 10:
            raise NovaError("negative_needs_evidence", f"Explain {f.replace('_', ' ')} in at least 10 characters.", 400)
    if o["payload"]["keyword"].get("matchType") != e.get("match_type"):
        raise NovaError("negative_needs_evidence", "Evidence and proposed match type differ.", 400)
    scope = o["payload"].get("campaign") or o["payload"].get("adGroup")
    if (e.get("scope") or {}).get("resource_name") != scope:
        raise NovaError("negative_needs_evidence", "Evidence scope must match the affected campaign or ad group.", 400)
    e["search_term_rows"] = matches[:5]


def create_budget_change_plan(db: Session, p: Principal, account_id: str, new_daily_budget: str, reason: str,
                              campaign_id: str | None = None, budget_resource: str | None = None) -> dict:
    account = resolve_account(db, p, account_id, "draft")
    budget = budget_resource
    if not budget:
        cid = numeric_id(campaign_id, "campaign_id")
        r = ads_for(db, account).search(account.customer_id, f"SELECT campaign.id, campaign.campaign_budget FROM campaign WHERE campaign.id = {cid} LIMIT 1", 1)
        budget = (r.rows[0]["campaign"].get("campaign_budget") if r.rows else None)
        if not budget:
            raise NovaError("resource_missing", "Campaign not found in this account.", 404)
    P.resource_valid(budget, account.customer_id, "campaign_budget")
    micros = money_micros(new_daily_budget)
    if micros <= 0:
        raise NovaError("invalid_budget", "Daily budget must be positive.", 400)
    return create_optimisation_plan(db, p, account_id, [{"kind": "campaign_budget", "action": "update", "resource_name": budget,
                                                         "field_mask": ["amountMicros"], "payload": {"amountMicros": str(micros)}, "reason": reason}],
                                    source="budget_plan_change")


STATUS_KINDS = ("campaign", "ad_group", "ad_group_ad", "ad_group_criterion", "asset_group", "campaign_asset", "ad_group_asset", "customer_asset")


def create_status_change_plan(db: Session, p: Principal, account_id: str, kind: str, resource_names: list[str], status: str, reason: str) -> dict:
    account = resolve_account(db, p, account_id, "draft")
    if kind not in STATUS_KINDS or status not in ("ENABLED", "PAUSED"):
        raise NovaError("invalid_input", f"Choose a kind from {STATUS_KINDS} and ENABLED or PAUSED.", 400)
    if not 1 <= len(resource_names) <= 200:
        raise NovaError("invalid_input", "Send 1 to 200 resource names.", 400)
    for rn in resource_names:
        P.resource_valid(rn, account.customer_id, kind)
    return create_optimisation_plan(db, p, account_id, [{"id": f"status{i}", "kind": kind, "action": "update", "resource_name": rn,
                                                         "field_mask": ["status"], "payload": {"status": status}, "reason": reason}
                                                        for i, rn in enumerate(resource_names)], source="status_change")


def create_removal_plan(db: Session, p: Principal, account_id: str, kind: str, resource_names: list[str], reason: str) -> dict:
    """Explicit removal. Campaigns and ad groups must be PAUSED and always need approval; other kinds follow require_human_approval."""
    if not P.KINDS.get(kind, {}).get("removable"):
        raise NovaError("invalid_input", f"{kind} cannot be removed. Removable kinds: {[k for k, v in P.KINDS.items() if v.get('removable')]}.", 400)
    return create_optimisation_plan(db, p, account_id, [{"id": f"remove{i}", "kind": kind, "action": "remove", "resource_name": rn, "reason": reason}
                                                        for i, rn in enumerate(resource_names)], source="removal")


LABEL_TARGETS = {"campaign": ("campaign_label", "campaigns"), "ad_group": ("ad_group_label", "adGroups"), "ad": ("ad_group_ad_label", "adGroupAds"),
                 "keyword": ("ad_group_criterion_label", "adGroupCriteria")}


def create_label_plan(db: Session, p: Principal, account_id: str, action: str, reason: str, label_id: str | None = None, name: str | None = None,
                      color: str | None = None, description: str | None = None, target: str = "campaign", target_ids: list[str] | None = None) -> dict:
    """Labels: create, update, remove, or attach to / detach from campaigns, ad groups, ads or keywords."""
    base = f"customers/{customer_id(account_id)}"
    text = {k: v for k, v in (("backgroundColor", color), ("description", description)) if v}
    if action == "create":
        if not name:
            raise NovaError("invalid_input", "A new label needs a name.", 400)
        changes = [{"kind": "label", "action": "create", "payload": {"name": name, **({"textLabel": text} if text else {})}}]
    else:
        label = f"{base}/labels/{numeric_id(label_id, 'label_id')}"
        if action == "update":
            changes = [{"kind": "label", "action": "update", "resource_name": label, "payload": {**({"name": name} if name else {}), **({"textLabel": text} if text else {})},
                        "field_mask": (["name"] if name else []) + [f"textLabel.{k}" for k in text]}]
        elif action == "remove":
            changes = [{"kind": "label", "action": "remove", "resource_name": label}]
        elif action in ("attach", "detach") and target in LABEL_TARGETS:
            kind, coll = LABEL_TARGETS[target]
            ids = [str(i).strip() for i in target_ids or []]
            if not 1 <= len(ids) <= 500 or any(not re.fullmatch(r"\d+~\d+" if target in ("ad", "keyword") else r"\d+", i) for i in ids):
                raise NovaError("invalid_input", "Send 1 to 500 target_ids: numeric IDs, or <ad group ID>~<ad or criterion ID> for ads and keywords.", 400)
            links = P.KINDS[kind]["coll"]
            field = snake_to_camel(kind.removesuffix("_label"))
            changes = [{"kind": kind, "action": "create", "payload": {"label": label, field: f"{base}/{coll}/{i}"}} if action == "attach" else
                       {"kind": kind, "action": "remove", "resource_name": f"{base}/{links}/{i}~{label_id}"} for i in ids]
        else:
            raise NovaError("invalid_input", f"action is create, update, remove, attach or detach; target is one of {sorted(LABEL_TARGETS)}.", 400)
    effect = "None. Labels only organise the account."
    return create_optimisation_plan(db, p, account_id, [{**c, "reason": reason, "spending_effect": effect} for c in changes], source="label_plan")


def create_negative_list_plan(db: Session, p: Principal, account_id: str, action: str, reason: str, list_id: str | None = None, name: str | None = None,
                              keywords: list[dict] | None = None, campaign_ids: list[str] | None = None, account_level: bool = False) -> dict:
    """Shared negative keyword lists: create, fill, rename, remove, and link to campaigns or to the whole account."""
    base = f"customers/{customer_id(account_id)}"
    new = action == "create"
    shared = f"{base}/sharedSets/{-1 if new else numeric_id(list_id, 'list_id')}"
    dep = {"depends_on": ["list"]} if new else {}
    less, more = "Blocks matching searches where the list is linked; it cannot add spend.", "Searches this list blocked can trigger ads and spend again."

    def words() -> list[dict]:
        return [{"kind": "shared_criterion", "action": "create", "spending_effect": less, **dep,
                 "payload": {"sharedSet": shared, "keyword": P.Keyword(text=k["text"], match_type=k.get("match_type", "PHRASE")).model_dump()}} for k in keywords or []]

    def links() -> list[dict]:
        return [{"kind": "campaign_shared_set", "action": "create", "spending_effect": less, **dep,
                 "payload": {"campaign": f"{base}/campaigns/{numeric_id(c, 'campaign_id')}", "sharedSet": shared}} for c in campaign_ids or []]

    try:
        if new:
            if not name or (account_level and campaign_ids):
                raise NovaError("invalid_input", "A new list needs a name; an account-level list is linked with attach_account, not to campaigns.", 400)
            changes = [{"id": "list", "kind": "shared_set", "action": "create", "spending_effect": "None until the list is linked.", "payload": {
                "resourceName": shared, "name": name, "type": "ACCOUNT_LEVEL_NEGATIVE_KEYWORDS" if account_level else "NEGATIVE_KEYWORDS"}}, *words(), *links()]
        elif action == "add_keywords":
            changes = words()
        elif action == "rename":
            changes = [{"kind": "shared_set", "action": "update", "resource_name": shared, "field_mask": ["name"], "payload": {"name": name or ""}, "spending_effect": "None."}]
        elif action == "remove":
            changes = [{"kind": "shared_set", "action": "remove", "resource_name": shared, "spending_effect": more}]
        elif action == "attach":
            changes = links()
        elif action == "detach":
            changes = [{"kind": "campaign_shared_set", "action": "remove", "spending_effect": more,
                        "resource_name": f"{base}/campaignSharedSets/{numeric_id(c, 'campaign_id')}~{list_id}"} for c in campaign_ids or []]
        elif action == "attach_account":
            changes = [{"kind": "customer_negative_criterion", "action": "create", "spending_effect": less, "payload": {"negativeKeywordList": {"sharedSet": shared}}}]
        elif action == "detach_account":
            account = resolve_account(db, p, account_id, "draft")
            rows = ads_for(db, account).search(account.customer_id, "SELECT customer_negative_criterion.resource_name FROM customer_negative_criterion WHERE "
                                               f"customer_negative_criterion.negative_keyword_list.shared_set = {gaql_string(shared)} LIMIT 5", 5).rows
            if not rows:
                raise NovaError("resource_missing", "This list is not linked to the account.", 404)
            changes = [{"kind": "customer_negative_criterion", "action": "remove", "spending_effect": more, "resource_name": r["customer_negative_criterion"]["resource_name"]} for r in rows]
        else:
            raise NovaError("invalid_input", "action is create, add_keywords, rename, remove, attach, detach, attach_account or detach_account.", 400)
    except (ValidationError, KeyError) as e:
        raise NovaError("invalid_input", "Each keyword needs text (1-80 characters) and match_type EXACT, PHRASE or BROAD.", 400) from e
    if not changes:
        raise NovaError("invalid_input", f"{action} needs {'keywords' if action == 'add_keywords' else 'campaign_ids'}.", 400)
    return create_optimisation_plan(db, p, account_id, [{**c, "reason": reason} for c in changes], source="negative_list_plan")


def create_ad_group_plan(db: Session, p: Principal, account_id: str, campaign_id: str, group: dict) -> dict:
    account = resolve_account(db, p, account_id, "draft")
    cid = numeric_id(campaign_id, "campaign_id")
    r = ads_for(db, account).search(account.customer_id, f"SELECT campaign.resource_name, campaign.advertising_channel_type, campaign.bidding_strategy_type FROM campaign WHERE campaign.id = {cid} LIMIT 1", 1)
    if not r.rows:
        raise NovaError("resource_missing", "Campaign not found.", 404)
    c = r.rows[0]["campaign"]
    if c.get("advertising_channel_type") != "SEARCH":
        raise NovaError("unsupported_campaign_type", "This builder adds Search ad groups. Other ad group types need campaign_plan_create or change_plan_custom.", 400)
    try:
        spec = P.AdGroupSpec(**group)
    except ValidationError as e:
        raise NovaError("invalid_input", "Check the ad group fields.", 400, _issues(e)) from e
    ops = P.ad_group_operations(spec, plan_account(account), c["resource_name"], 0, c.get("bidding_strategy_type") == "MANUAL_CPC")
    for o in ops:
        if o["kind"] != "ad_group":
            o["payload"]["status"] = "PAUSED"  # inside an existing (maybe enabled) campaign, children start paused
    ops[0]["payload"]["status"] = "PAUSED"
    return save_plan(db, p, _new(db, p, account, ops, {"source": "ad_group_plan_create", "campaign_id": cid}), account)


def _with_image_data(a: dict) -> dict:
    """An image given by URL is downloaded through the SSRF-safe fetcher and checked like an upload."""
    if a.get("kind") not in ("image", "logo") or a.get("data_base64") or not a.get("url"):
        return a
    from .web_inspect import safe_get
    r = safe_get(a["url"], max_bytes=P.MAX_IMAGE_BYTES + 1)
    if r["status"] != 200:
        raise NovaError("invalid_image", f"The image URL answered with status {r['status']}.", 400)
    return {**a, "data_base64": base64.b64encode(r["body"]).decode()}


def create_asset_plan(db: Session, p: Principal, account_id: str, assets: list[dict], link_level: str = "campaign",
                      link_resource: str | None = None) -> dict:
    """Creates extension/creative assets and links them at account, campaign or ad group level."""
    account = resolve_account(db, p, account_id, "draft")
    base = f"customers/{account.customer_id}"
    if link_level not in ("customer", "campaign", "ad_group", "none"):
        raise NovaError("invalid_input", "link_level must be customer, campaign, ad_group or none.", 400)
    if link_level in ("campaign", "ad_group"):
        P.resource_valid(link_resource or "", account.customer_id, link_level)
    if not 1 <= len(assets) <= 50:
        raise NovaError("invalid_input", "Send 1 to 50 assets.", 400)
    ops: list[dict] = []
    for i, a in enumerate(assets):
        existing = str(a.get("asset_id") or "")
        if existing:
            if link_level == "none":
                raise NovaError("invalid_input", "asset_id links an existing asset: choose a customer, campaign or ad_group link_level.", 400)
            rn, field = f"{base}/assets/{numeric_id(existing, 'asset_id')}", P.asset_field_type(a.get("kind", ""), a)
        else:
            payload, field = P.extension_asset(a.get("kind", ""), _with_image_data(a), account.currency or "USD")
            rn = f"{base}/assets/{-1000 - i}"
            ops.append(P.op(id=f"asset{i}", kind="asset", action="create", payload={"resourceName": rn, **payload}, reason=a.get("reason") or "Add a reviewed asset.",
                        spending_effect="None by itself; linked assets can change ad appearance and click-through.", recovery="Unlink the asset in a new plan."))
        if link_level != "none":
            kind = {"customer": "customer_asset", "campaign": "campaign_asset", "ad_group": "ad_group_asset"}[link_level]
            lp: dict[str, Any] = {"asset": rn, "fieldType": field}
            if link_level != "customer":
                lp[snake_to_camel(link_level)] = link_resource
            ops.append(P.op(id=f"asset{i}link", kind=kind, action="create", payload=lp, depends_on=[] if existing else [f"asset{i}"], reason="Link the asset.",
                            spending_effect="Can change ad appearance and click-through.", recovery="Remove the link in a new plan."))
    return save_plan(db, p, _new(db, p, account, ops, {"source": "asset_plan_create"}), account)


def create_conversion_action_plan(db: Session, p: Principal, account_id: str, name: str, category: str, type_: str = "WEBPAGE",
                                  default_value: str | None = None, counting_type: str = "ONE_PER_CLICK", primary: bool = True) -> dict:
    account = resolve_account(db, p, account_id, "draft")
    allowed_types = ("WEBPAGE", "UPLOAD_CLICKS", "UPLOAD_CALLS", "WEBSITE_CALL", "CLICK_TO_CALL", "AD_CALL")
    if type_ not in allowed_types:
        raise NovaError("invalid_input", f"type must be one of {allowed_types}. App conversions come from Firebase/third-party links, not created here.", 400)
    payload: dict[str, Any] = {"resourceName": f"customers/{account.customer_id}/conversionActions/-1", "name": name[:100], "category": category,
                               "type": type_, "status": "ENABLED", "countingType": counting_type, "primaryForGoal": primary}
    if default_value is not None:
        payload["valueSettings"] = {"defaultValue": float(money_micros(default_value)) / 1e6, "defaultCurrencyCode": account.currency,
                                    "alwaysUseDefaultValue": type_ in ("WEBSITE_CALL", "AD_CALL")}  # Google requires true for these call types
    o = P.op(id="conversion", kind="conversion_action", action="create", payload=payload, reason="Create a reviewed conversion action.",
             spending_effect="No direct spend. A primary action changes what Smart Bidding optimises for.", recovery="Set the action to HIDDEN or non-primary in a new plan.")
    return save_plan(db, p, _new(db, p, account, [o], {"source": "conversion_plan_create"}), account)


# ------------------------------------------------------------------ duplication (Search)
DUP_MAX = 1000


def create_duplicate_campaign_plan(db: Session, p: Principal, account_id: str, campaign_id: str, new_name: str,
                                   daily_budget: str | None = None, contains_eu_political_advertising: bool | None = None) -> dict:
    account = resolve_account(db, p, account_id, "draft")
    cid = numeric_id(campaign_id, "campaign_id")
    ads = ads_for(db, account)

    def q(query: str) -> list[dict]:
        r = ads.search(account.customer_id, query, DUP_MAX)
        if r.truncated:
            raise NovaError("campaign_too_large", f"A part of this campaign has more than {DUP_MAX} rows; duplicate it in pieces.", 422)
        return r.rows

    rows = q(f"SELECT campaign.id, campaign.name, campaign.advertising_channel_type, campaign.bidding_strategy_type, campaign.target_cpa.target_cpa_micros, "
             f"campaign.maximize_conversions.target_cpa_micros, campaign.maximize_conversion_value.target_roas, campaign.network_settings.target_search_network, "
             f"campaign.geo_target_type_setting.positive_geo_target_type, campaign.contains_eu_political_advertising, campaign_budget.amount_micros "
             f"FROM campaign WHERE campaign.id = {cid} LIMIT 1")
    if not rows:
        raise NovaError("campaign_not_found", "No such campaign in this account.", 404)
    c, budget = rows[0]["campaign"], rows[0].get("campaign_budget", {})
    if c.get("advertising_channel_type") != "SEARCH":
        raise NovaError("unsupported_campaign_type", f"Only Search campaigns can be duplicated here (this one is {c.get('advertising_channel_type')}).", 400)
    bst = c.get("bidding_strategy_type")
    spec: dict[str, Any] = {"name": new_name, "business_context": {"duplicated_from": cid}, "search_partners": bool((c.get("network_settings") or {}).get("target_search_network"))}
    if bst == "MANUAL_CPC":
        spec["bidding"] = "MANUAL_CPC"
    elif bst in ("MAXIMIZE_CONVERSIONS", "TARGET_CPA"):
        spec["bidding"] = "MAXIMIZE_CONVERSIONS"
        tcpa = (c.get("maximize_conversions") or {}).get("target_cpa_micros") or (c.get("target_cpa") or {}).get("target_cpa_micros")
        if tcpa:
            spec["target_cpa"] = f"{int(tcpa) / 1e6:.2f}"
    elif bst in ("MAXIMIZE_CONVERSION_VALUE", "TARGET_ROAS"):
        spec["bidding"] = "MAXIMIZE_CONVERSION_VALUE"
        roas = (c.get("maximize_conversion_value") or {}).get("target_roas")
        if roas:
            spec["target_roas"] = str(roas)
    elif bst in ("TARGET_SPEND", "MAXIMIZE_CLICKS"):
        spec["bidding"] = "MAXIMIZE_CLICKS"
    else:
        raise NovaError("unsupported_bidding", f"Bidding strategy {bst} cannot be copied by the Search builder.", 422)
    eu = contains_eu_political_advertising
    if eu is None:
        v = c.get("contains_eu_political_advertising")
        if v not in ("CONTAINS_EU_POLITICAL_ADVERTISING", "DOES_NOT_CONTAIN_EU_POLITICAL_ADVERTISING"):
            raise NovaError("declaration_needed", "Send contains_eu_political_advertising (true or false).", 422)
        eu = v == "CONTAINS_EU_POLITICAL_ADVERTISING"
    spec["contains_eu_political_advertising"] = eu
    spec["presence_only"] = (c.get("geo_target_type_setting") or {}).get("positive_geo_target_type") == "PRESENCE"
    spec["daily_budget"] = daily_budget or (f"{int(budget.get('amount_micros', 0)) / 1e6:.2f}" if budget.get("amount_micros") else "")
    crit = q(f"SELECT campaign_criterion.type, campaign_criterion.negative, campaign_criterion.location.geo_target_constant, campaign_criterion.keyword.text, "
             f"campaign_criterion.keyword.match_type, campaign_criterion.language.language_constant FROM campaign_criterion WHERE campaign.id = {cid} "
             f"AND campaign_criterion.status != 'REMOVED' LIMIT {DUP_MAX}")
    spec["locations"], spec["excluded_locations"], spec["negative_keywords"], spec["languages"] = [], [], [], []
    for r in crit:
        cc = r["campaign_criterion"]
        if cc.get("type") == "LOCATION":
            (spec["excluded_locations"] if cc.get("negative") else spec["locations"]).append(cc["location"]["geo_target_constant"])
        elif cc.get("type") == "KEYWORD" and cc.get("negative"):
            spec["negative_keywords"].append({"text": cc["keyword"]["text"], "match_type": cc["keyword"]["match_type"]})
        elif cc.get("type") == "LANGUAGE":
            spec["languages"].append(cc["language"]["language_constant"])
    groups = {r["ad_group"]["id"]: r["ad_group"] for r in q(f"SELECT ad_group.id, ad_group.name, ad_group.cpc_bid_micros FROM ad_group WHERE campaign.id = {cid} AND ad_group.status != 'REMOVED' LIMIT {DUP_MAX}")}
    kws: dict[str, list] = {}
    for r in q(f"SELECT ad_group.id, ad_group_criterion.keyword.text, ad_group_criterion.keyword.match_type FROM ad_group_criterion WHERE campaign.id = {cid} "
               f"AND ad_group_criterion.type = 'KEYWORD' AND ad_group_criterion.negative = FALSE AND ad_group_criterion.status != 'REMOVED' LIMIT {DUP_MAX}"):
        kws.setdefault(r["ad_group"]["id"], []).append({"text": r["ad_group_criterion"]["keyword"]["text"], "match_type": r["ad_group_criterion"]["keyword"]["match_type"]})
    rsas: dict[str, dict] = {}
    for r in q(f"SELECT ad_group.id, ad_group_ad.ad.final_urls, ad_group_ad.ad.responsive_search_ad.headlines, ad_group_ad.ad.responsive_search_ad.descriptions, "
               f"ad_group_ad.ad.responsive_search_ad.path1, ad_group_ad.ad.responsive_search_ad.path2 FROM ad_group_ad WHERE campaign.id = {cid} "
               f"AND ad_group_ad.ad.type = 'RESPONSIVE_SEARCH_AD' AND ad_group_ad.status = 'ENABLED' LIMIT {DUP_MAX}"):
        rsas.setdefault(r["ad_group"]["id"], r["ad_group_ad"]["ad"])
    spec["groups"] = []
    for gid, g in groups.items():
        ad = rsas.get(gid)
        if not ad or not kws.get(gid):
            continue
        rsa = ad.get("responsive_search_ad", {})
        grp = {"name": g["name"], "keywords": kws[gid], "headlines": [h["text"] for h in rsa.get("headlines", [])],
               "descriptions": [d["text"] for d in rsa.get("descriptions", [])], "final_url": (ad.get("final_urls") or [""])[0],
               "path1": rsa.get("path1", ""), "path2": rsa.get("path2", "")}
        if spec["bidding"] == "MANUAL_CPC":
            grp["cpc_bid"] = f"{int(g.get('cpc_bid_micros', 0)) / 1e6:.2f}"
        spec["groups"].append(grp)
    if not spec["groups"]:
        raise NovaError("nothing_to_copy", "No ad group with keywords and an enabled responsive search ad was found.", 422)
    out = create_campaign_plan(db, p, account_id, spec)
    out["not_copied"] = ["sitelinks and other assets", "ad schedules", "device modifiers", "radius targets", "audiences", "shared negative lists",
                         "AI Max settings", "ads other than the first enabled RSA per ad group", "labels", "experiments"]
    return out


# ------------------------------------------------------------------ recommendations (Google's)
BUDGET_REC_TYPES = {"CAMPAIGN_BUDGET", "FORECASTING_CAMPAIGN_BUDGET", "MARGINAL_ROI_CAMPAIGN_BUDGET", "MOVE_UNUSED_BUDGET"}


def _rec_info(db: Session, account: D.AdsAccount, names: list[str]) -> dict[str, dict]:
    q = f"SELECT recommendation.resource_name, recommendation.type, recommendation.dismissed, recommendation.campaign FROM recommendation WHERE recommendation.resource_name IN ({', '.join(map(gaql_string, names))}) LIMIT {len(names)}"
    return {r["recommendation"]["resource_name"]: r["recommendation"] for r in ads_for(db, account).search(account.customer_id, q, len(names)).rows}


def create_recommendation_plan(db: Session, p: Principal, account_id: str, action: str, recommendations: list[str], reason: str) -> dict:
    account = resolve_account(db, p, account_id, "draft")
    if action not in ("apply", "dismiss") or not 1 <= len(recommendations) <= 50:
        raise NovaError("invalid_input", "action is apply or dismiss; send 1 to 50 recommendations.", 400)
    names = [r if r.startswith("customers/") else f"customers/{account.customer_id}/recommendations/{r}" for r in recommendations]
    for n in names:
        P.resource_valid(n, account.customer_id, "recommendation")
    info = _rec_info(db, account, names)
    types = sorted({(info.get(n) or {}).get("type", "?") for n in names})
    if len(types) > 1:
        raise NovaError("mixed_recommendation_types", f"Google handles one recommendation type per request ({', '.join(types)}): draft one plan per type.", 400)
    ops = []
    for i, n in enumerate(names):
        r = info.get(n)
        if r is None:
            raise NovaError("recommendation_not_found", f"Recommendation {n} was not found (it may have been applied or expired).", 404)
        if r.get("dismissed"):
            raise NovaError("recommendation_dismissed", f"Recommendation {n} is already dismissed.", 409)
        if action == "apply" and r.get("type") in BUDGET_REC_TYPES:
            raise NovaError("use_budget_plan", f"{r['type']} changes the budget. Use budget_plan_change so the exact amount and limits are shown.", 422)
        ops.append(P.op(id=f"rec{i}", kind="recommendation", action=action, resource_name=n, reason=reason,
                        spending_effect="Applying lets Google change settings that can affect spend." if action == "apply" else "Dismissing changes nothing in serving.",
                        recovery="The platform cannot undo an applied recommendation; review change history and draft a new plan.",
                        evidence={"type": r.get("type"), "campaign": r.get("campaign")}))
    return save_plan(db, p, _new(db, p, account, ops, {"source": "recommendation_plan"}), account)


def _is_rec(plan: dict) -> bool:
    return all(o["kind"] == "recommendation" for o in plan["operations"])


def _validate_recs(db: Session, account: D.AdsAccount, plan: dict) -> dict:
    info = _rec_info(db, account, [o["resource_name"] for o in plan["operations"]])
    for o in plan["operations"]:
        r = info.get(o["resource_name"])
        if r is None or r.get("dismissed"):
            raise NovaError("stale_plan", f"Recommendation {o['resource_name']} is no longer open.", 409)
        if r.get("type") != o["evidence"].get("type"):
            raise NovaError("stale_plan", f"Recommendation {o['resource_name']} changed type after the draft.", 409)
    return {"validated_operations": len(plan["operations"]), "validate_only": False,
            "note": "RecommendationService has no validate-only mode; each recommendation was re-checked as still open."}


# ------------------------------------------------------------------ loading, preview, validation
def load_plan(db: Session, p: Principal, plan_id: str, scope: str) -> tuple[D.ChangePlan, dict, D.AdsAccount]:
    try:
        uuid.UUID(plan_id)
    except ValueError as e:
        raise NovaError("invalid_input", "Invalid plan ID.", 400) from e
    row = db.get(D.ChangePlan, plan_id)
    if row is None:
        raise NovaError("plan_not_found", "No such plan.", 404)
    account = resolve_account(db, p, row.account_id, scope)
    plan = row.plan_json
    if P.plan_hash(plan) != row.plan_hash or not verify_signature(row.plan_hash, row.signature):
        raise NovaError("plan_tampered", "The stored plan no longer matches its hash or signature. Create a new plan.", 409)
    return row, plan, account


def _approval(db: Session, row: D.ChangePlan) -> D.ChangeApproval | None:
    return db.scalar(select(D.ChangeApproval).where(D.ChangeApproval.plan_id == row.id, D.ChangeApproval.decision == "approved",
                                                    D.ChangeApproval.plan_hash == row.plan_hash).order_by(D.ChangeApproval.decided_at.desc()))


def _without_image_data(o: dict) -> dict:
    img = o["payload"].get("imageAsset")
    if not img:
        return o
    return {**o, "payload": {**o["payload"], "imageAsset": {**img, "data": f"(image, {len(img.get('data', '')) * 3 // 4096} KB)"}}}


def preview_plan(db: Session, p: Principal, plan_id: str) -> dict:
    row, plan, _ = load_plan(db, p, plan_id, "read")
    appr = _approval(db, row)
    plan = {**plan, "operations": [_without_image_data(o) for o in plan["operations"]]}
    return {"status": row.status, "plan": plan, "plan_hash": row.plan_hash, "validated_at": row.validated_at, "validation": row.validation_json,
            "needs_human_approval": needs_approval(db, plan), "approved": bool(appr), "approved_at": appr.decided_at if appr else None,
            "dashboard_url": f"/plans/{plan_id}", "warnings": ["Money already spent cannot be recovered.",
                                                              *(["This plan REMOVES resources; removal cannot be undone."] if "remove" in plan["required_permissions"] else [])]}


def _set_status(db: Session, row: D.ChangePlan, status: str, **extra: Any) -> None:
    row.status, row.updated_at = status, D.now()
    for k, v in extra.items():
        setattr(row, k, v)


def fresh_check(db: Session, account: D.AdsAccount, plan: dict) -> dict:
    """Re-reads the live account and every touched field. Raises stale_* if anything changed since the draft."""
    if dt.datetime.fromisoformat(plan["expires_at"]) <= dt.datetime.now(dt.timezone.utc):
        raise NovaError("plan_expired", "This plan expired. Create a fresh one.", 409)
    ads = ads_for(db, account)
    r = ads.search(account.customer_id, "SELECT customer.id, customer.currency_code, customer.time_zone, customer.manager, customer.status FROM customer LIMIT 1", 1)
    c = (r.rows[0] if r.rows else {}).get("customer")
    pa = plan["account"]
    if not c or c.get("currency_code") != pa["currency"] or c.get("time_zone") != pa["timezone"] or bool(c.get("manager")) != pa["manager"]:
        raise NovaError("stale_account", "Account identity (currency, timezone or type) changed after the draft.", 409)
    if c.get("status") and c["status"] != "ENABLED":
        raise NovaError("account_not_enabled", f"The Google Ads account status is {c['status']}.", 409)
    touched = [o for o in plan["operations"] if o["action"] in ("update", "remove") and o["kind"] != "recommendation"]
    current = fetch_current(db, account, touched) if touched else {}
    for o in touched:
        res = current.get(o["resource_name"])
        if res is None:
            raise NovaError("stale_plan", f"{o['resource_name']} no longer exists. Rebuild the plan.", 409)
        _check_paused(o, res)  # re-checked at validate and execute: someone may have re-enabled it since the draft
        if o["action"] == "update" and normalize(_observed(res, o["field_mask"])) != normalize(o["before"]):
            raise NovaError("stale_plan", f"A field of {o['resource_name']} changed after the draft (concurrent modification). Rebuild and review the plan.", 409)
    for o in plan["operations"]:
        if o["kind"] == "campaign_budget" and o["action"] == "update":
            rows = ads.search(account.customer_id, f"SELECT campaign.id FROM campaign WHERE campaign.campaign_budget = {gaql_string(o['resource_name'])} LIMIT 1000", 1000).rows
            if sorted(str(x["campaign"]["id"]) for x in rows) != sorted(str(x["id"]) for x in o["evidence"].get("shared_budget_campaigns", [])):
                raise NovaError("stale_plan", "Campaigns sharing this budget changed. Review the full scope again.", 409)
    return {k: v for k, v in current.items()}


def validate_plan(db: Session, p: Principal, plan_id: str) -> dict:
    row, plan, account = load_plan(db, p, plan_id, "draft")
    if row.status in FINAL or row.status == "approved":
        raise NovaError("already_final", f"This plan is {row.status}; validate a new plan instead.", 409)
    try:
        fresh_check(db, account, plan)
        if _is_rec(plan):
            validation = _validate_recs(db, account, plan)
        else:
            res = ads_for(db, account).mutate(account.customer_id, compile_ops(plan), validate_only=True)
            validation = {"validated_operations": len(plan["operations"]), "google_responses": len(res.get("mutateOperationResponses", [])), "validate_only": True}
        _set_status(db, row, "ready", validated_at=D.now(), validation_json=validation)
        D.audit(db, p.actor_type, p.actor, "plan_validated", target=plan_id)
        need = needs_approval(db, plan)
        return {"status": "ready", "plan_hash": row.plan_hash, "validation": validation, "needs_human_approval": need,
                "next_action": "An administrator must approve this exact plan in the dashboard (Plans)." if need else "Ready: change_plan_execute (needs the apply permission)."}
    except NovaError as e:
        _set_status(db, row, "validation_failed", validation_json={"code": e.code, "message": e.message, "details": e.details, "request_id": e.request_id})
        D.audit(db, p.actor_type, p.actor, "plan_validated", outcome="error", target=plan_id, detail={"code": e.code})
        raise


# ------------------------------------------------------------------ human decisions (dashboard only)
def decide_plan(db: Session, user: Principal, plan_id: str, decision: str, plan_hash: str, comment: str = "") -> dict:
    """Approve or reject. Only an administrator user (never an MCP token) can call this; the web layer also requires CSRF, and MFA for users who turned it on."""
    if user.kind != "user" or not user.is_admin:
        raise NovaError("forbidden", "Only an administrator signed in to the dashboard can approve or reject plans.", 403)
    row, plan, _ = load_plan(db, user, plan_id, "read")
    if decision not in ("approved", "rejected"):
        raise NovaError("invalid_input", "decision is approved or rejected.", 400)
    if plan_hash != row.plan_hash:
        raise NovaError("hash_mismatch", "The plan changed since you opened it. Reload and review again.", 409)
    if decision == "approved" and row.status != "ready":
        raise NovaError("validate_first", f"Only a validated plan (status ready) can be approved; this one is {row.status}.", 409)
    if row.status in FINAL:
        raise NovaError("already_final", f"This plan is {row.status}.", 409)
    hours = int(D.get_setting(db, "approval_valid_hours") or 24)
    db.add(D.ChangeApproval(plan_id=plan_id, plan_hash=row.plan_hash, decision=decision, user_id=user.id, comment=comment[:1000],
                            decided_at=D.now(), expires_at=D.now() + hours * 3600))
    _set_status(db, row, decision)
    D.audit(db, "user", user.actor, f"plan_{decision}", target=plan_id, detail={"hash": row.plan_hash})
    return {"status": decision, "plan_id": plan_id}


def cancel_plan(db: Session, user: Principal, plan_id: str) -> dict:
    if user.kind != "user" or not user.is_admin:
        raise NovaError("forbidden", "Only an administrator can cancel plans.", 403)
    row = db.get(D.ChangePlan, plan_id)
    if row is None:
        raise NovaError("plan_not_found", "No such plan.", 404)
    claimed = db.execute(update(D.ChangePlan).where(D.ChangePlan.id == plan_id, D.ChangePlan.status.in_(("draft", "ready", "validation_failed", "approved")))
                         .values(status="cancelled", updated_at=D.now())).rowcount
    if claimed != 1:
        raise NovaError("already_final", f"This plan is {row.status} and can no longer be cancelled (a dispatched change cannot be called back).", 409)
    D.audit(db, "user", user.actor, "plan_cancelled", target=plan_id)
    return {"status": "cancelled"}


# ------------------------------------------------------------------ execution
def _resource_of(response: dict | None) -> str | None:
    for v in (response or {}).values():
        if isinstance(v, dict) and isinstance(v.get("resourceName"), str):
            return v["resourceName"]
    return None


def verify(db: Session, account: D.AdsAccount, plan: dict, resources: list[str | None]) -> list[dict]:
    ads = ads_for(db, account)
    touched = [o for o in plan["operations"] if o["action"] in ("update", "remove")]
    current = fetch_current(db, account, touched) if touched else {}
    exists: set[str] = set()
    by_kind: dict[str, list[str]] = {}
    for o, rn in zip(plan["operations"], resources):
        if o["action"] == "create" and rn:
            by_kind.setdefault(o["kind"], []).append(rn)
    for kind, names in by_kind.items():
        for i in range(0, len(names), 100):
            chunk = names[i:i + 100]
            for row in ads.search(account.customer_id, f"SELECT {kind}.resource_name FROM {kind} WHERE {kind}.resource_name IN ({', '.join(map(gaql_string, chunk))}) LIMIT {len(chunk)}", len(chunk)).rows:
                rn = (row.get(kind) or {}).get("resource_name")
                if rn:
                    exists.add(rn)
    out = []
    for o, rn in zip(plan["operations"], resources):
        rn = rn or o.get("resource_name")
        if o["action"] == "update":
            res = current.get(o["resource_name"])
            observed = _observed(res, o["field_mask"])
            expected = {f: path_get(o["payload"], f) for f in o["field_mask"]}
            ok = res is not None and normalize(observed) == normalize(expected)
            out.append({"operation_id": o["id"], "status": "succeeded" if ok else "outcome_unknown", "resource_name": rn, "observed": observed})
        elif o["action"] == "remove":
            res = current.get(o["resource_name"])
            gone = res is None or (res.get("status") == "REMOVED")
            out.append({"operation_id": o["id"], "status": "succeeded" if gone else "outcome_unknown", "resource_name": rn})
        else:
            out.append({"operation_id": o["id"], "status": "succeeded" if rn and rn in exists else "outcome_unknown", "resource_name": rn})
    return out


def _overall(results: list[dict]) -> str:
    s = {r["status"] for r in results}
    if "outcome_unknown" in s:
        return "outcome_unknown"
    if s == {"succeeded"}:
        return "succeeded"
    return "partially_succeeded" if "succeeded" in s else "failed"


def _store_results(db: Session, plan_id: str, results: list[dict]) -> None:
    for r in results:
        row = db.get(D.ExecutionResult, (plan_id, r["operation_id"]))
        if row is None:
            db.add(D.ExecutionResult(plan_id=plan_id, operation_id=r["operation_id"], status=r["status"], resource_name=r.get("resource_name"), observed=r.get("observed")))
        else:
            row.status, row.resource_name, row.observed = r["status"], r.get("resource_name"), r.get("observed")


def execute_plan(db: Session, p: Principal, plan_id: str) -> dict:
    require_scope(p, "apply")
    row, plan, account = load_plan(db, p, plan_id, "apply")
    if row.status in ("running", "succeeded", "partially_succeeded", "failed", "outcome_unknown"):
        return operation_status(db, p, plan_id)  # duplicate execution request: report, never re-send
    if D.get_setting(db, "global_stop"):
        raise NovaError("stopped", "The administrator's emergency stop blocks all account changes.", 423)
    need = needs_approval(db, plan)
    if need:
        appr = _approval(db, row)
        if row.status != "approved" or appr is None:
            raise NovaError("approval_required", "An administrator must approve this exact plan in the dashboard first.", 409)
        if appr.expires_at < D.now():
            raise NovaError("approval_expired", "The approval expired. Validate and approve the plan again.", 409)
        allowed = ("approved",)
    else:
        if row.status != "ready":
            raise NovaError("validate_first", "Validate this exact plan first (change_plan_validate).", 409)
        allowed = ("ready",)
    budget_guardrails(db, plan["operations"], account)
    # Read-only preflight: nothing that changes the account has been sent yet.
    current = fresh_check(db, account, plan)
    if _is_rec(plan):
        _validate_recs(db, account, plan)
    else:
        ads_for(db, account).mutate(account.customer_id, compile_ops(plan), validate_only=True)
    db.refresh(row)
    if D.get_setting(db, "global_stop"):
        raise NovaError("stopped", "The emergency stop was switched on before dispatch.", 423)
    # Compare-and-set: exactly one caller wins, so a plan is never dispatched twice.
    claimed = db.execute(update(D.ChangePlan).where(D.ChangePlan.id == plan_id, D.ChangePlan.status.in_(allowed))
                         .values(status="running", updated_at=D.now())).rowcount
    if claimed != 1:
        return operation_status(db, p, plan_id)
    db.add(D.Execution(plan_id=plan_id, status="running", executed_by=p.actor, started_at=D.now()))
    _snapshot(db, account.customer_id, plan_id, "pre_execute", {"current": current})
    D.audit(db, p.actor_type, p.actor, "plan_execute_started", target=plan_id)
    db.commit()  # the "running" claim must be durable before anything is sent

    started = D.now()
    status, results, errors, request_id, response = "failed", [], [], None, None
    try:
        if _is_rec(plan):
            names = [o["resource_name"] for o in plan["operations"]]
            response = ads_for(db, account).recommendations(account.customer_id, plan["operations"][0]["action"], names)
            info = _rec_info(db, account, names)
            results = [{"operation_id": o["id"], "resource_name": o["resource_name"],
                        "status": "succeeded" if (o["resource_name"] not in info or (o["action"] == "dismiss" and info[o["resource_name"]].get("dismissed"))) else "outcome_unknown"}
                       for o in plan["operations"]]
        else:
            response = ads_for(db, account).mutate(account.customer_id, compile_ops(plan), validate_only=False)
            resources = [_resource_of(r) for r in response.get("mutateOperationResponses", [])]
            resources += [None] * (len(plan["operations"]) - len(resources))
            ex = db.get(D.Execution, plan_id)
            ex.google_response = response  # persisted before verification: a crash still leaves the resource IDs
            _store_results(db, plan_id, [{"operation_id": o["id"], "status": "api_accepted", "resource_name": r} for o, r in zip(plan["operations"], resources)])
            db.commit()
            results = verify(db, account, plan, resources)
        status = _overall(results)
    except NovaError as e:
        status = "outcome_unknown" if e.code == "outcome_unknown" else "failed"
        errors, request_id = [e.as_dict()], e.request_id
    except Exception:  # noqa: BLE001 - after dispatch an unexpected error cannot prove nothing happened
        status, errors = "outcome_unknown", [{"code": "unexpected_error"}]
    ex = db.get(D.Execution, plan_id)
    ex.status, ex.finished_at, ex.errors_json, ex.request_id = status, D.now(), errors, request_id
    if response is not None and ex.google_response is None:
        ex.google_response = response
    if results:
        _store_results(db, plan_id, results)
        _snapshot(db, account.customer_id, plan_id, "post_execute", {"results": results})
    ex.report_json = {"plan_id": plan_id, "account": plan["account"], "status": status, "operations": len(plan["operations"]),
                      "succeeded": sum(r["status"] == "succeeded" for r in results), "uncertain": sum(r["status"] == "outcome_unknown" for r in results),
                      "errors": errors, "duration_seconds": D.now() - started, "executed_by": p.actor,
                      "next_action": "Run change_plan_reconcile before any retry." if status == "outcome_unknown" else None}
    _set_status(db, row, status)
    D.audit(db, p.actor_type, p.actor, "plan_executed", outcome="ok" if status == "succeeded" else "error", target=plan_id, detail={"status": status})
    return operation_status(db, p, plan_id)


def operation_status(db: Session, p: Principal, plan_id: str) -> dict:
    row, _, _ = load_plan(db, p, plan_id, "read")
    ex = db.get(D.Execution, plan_id)
    status = ex.status if ex else row.status
    nxt = None
    if status == "running" and ex and D.now() - ex.started_at > 300:
        status, nxt = "outcome_unknown", "Reconcile remote state. The change may still have been applied."
    results = [{"operation_id": r.operation_id, "status": r.status, "resource_name": r.resource_name, "observed": r.observed}
               for r in db.scalars(select(D.ExecutionResult).where(D.ExecutionResult.plan_id == plan_id))]
    return {"plan_id": plan_id, "status": status, "started_at": ex.started_at if ex else None, "finished_at": ex.finished_at if ex else None,
            "results": results, "errors": (ex.errors_json if ex else []) or [], "request_id": ex.request_id if ex else None,
            "executed_by": ex.executed_by if ex else None, "report": ex.report_json if ex else None, "next_action": nxt}


def reconcile_plan(db: Session, p: Principal, plan_id: str) -> dict:
    row, plan, account = load_plan(db, p, plan_id, "draft")
    ex = db.get(D.Execution, plan_id)
    if ex is None:
        raise NovaError("nothing_to_reconcile", "This plan was never executed.", 409)
    if _is_rec(plan):
        info = _rec_info(db, account, [o["resource_name"] for o in plan["operations"]])
        results = [{"operation_id": o["id"], "resource_name": o["resource_name"], "status": "succeeded" if o["resource_name"] not in info else "outcome_unknown"} for o in plan["operations"]]
    else:
        prior = {r.operation_id: r.resource_name for r in db.scalars(select(D.ExecutionResult).where(D.ExecutionResult.plan_id == plan_id))}
        resources = [prior.get(o["id"]) for o in plan["operations"]]
        tag = plan["id"][:8]
        for kind in ("campaign", "campaign_budget"):
            idx = next((i for i, o in enumerate(plan["operations"]) if o["kind"] == kind and o["action"] == "create"), None)
            if idx is None or resources[idx]:
                continue
            rows = ads_for(db, account).search(account.customer_id, f"SELECT {kind}.resource_name, {kind}.name FROM {kind} WHERE {kind}.name LIKE {gaql_contains(f'[Nova {tag}]')} LIMIT 5", 5).rows
            if len(rows) == 1:
                resources[idx] = rows[0][kind]["resource_name"]
        results = verify(db, account, plan, resources)
    status = _overall(results)
    _store_results(db, plan_id, results)
    ex.status, ex.finished_at = status, ex.finished_at or D.now()
    _set_status(db, row, status)
    D.audit(db, p.actor_type, p.actor, "plan_reconciled", target=plan_id, detail={"status": status})
    return operation_status(db, p, plan_id)


def create_recovery_plan(db: Session, p: Principal, plan_id: str) -> dict:
    _, plan, account = load_plan(db, p, plan_id, "draft")
    ex = db.get(D.Execution, plan_id)
    if ex is None or ex.status not in ("succeeded", "partially_succeeded"):
        raise NovaError("inspect_first", "Resolve uncertain or failed outcomes (reconcile) before drafting recovery.", 409)
    if _is_rec(plan):
        raise NovaError("recovery_unavailable", "An applied or dismissed recommendation cannot be undone by the platform.", 409)
    results = {r.operation_id: r for r in db.scalars(select(D.ExecutionResult).where(D.ExecutionResult.plan_id == plan_id))}
    ops = []
    for o in plan["operations"]:
        r = results.get(o["id"])
        if r is None or r.status != "succeeded":
            continue
        if o["action"] == "update":
            if any(v is None for v in o["before"].values()):
                raise NovaError("recovery_unavailable", "A previous value was unavailable; recovery needs manual review.", 409)
            payload: dict[str, Any] = {}
            for k, v in o["before"].items():
                P.set_path(payload, k, v)
            ops.append(P.op(id=f"recover{o['id']}", kind=o["kind"], action="update", resource_name=o["resource_name"], field_mask=o["field_mask"], payload=payload,
                            reason="Restore the previous reviewed values.", spending_effect="Previously spent money remains spent.", recovery="Draft a new plan to change again."))
        elif o["action"] == "create" and o["kind"] in ("campaign", "ad_group", "ad_group_ad", "ad_group_criterion") and r.resource_name:
            ops.append(P.op(id=f"recover{o['id']}", kind=o["kind"], action="update", resource_name=r.resource_name, field_mask=["status"], payload={"status": "PAUSED"},
                            reason="Pause the created serving resource.", spending_effect="Stops future serving; existing charges remain.", recovery="A new plan can re-enable it."))
    if not ops:
        raise NovaError("recovery_unavailable", "Nothing in this plan has a supported reversal (removals cannot be reversed).", 409)
    attach_before(db, account, ops)
    return save_plan(db, p, _new(db, p, account, ops, {"recovery_of": plan_id}), account)


def change_history(db: Session, p: Principal, account_id: str, limit: int = 200) -> list[dict]:
    account = resolve_account(db, p, account_id, "read")
    rows = db.execute(select(D.ChangePlan.id, D.ChangePlan.status, D.ChangePlan.created_at, D.ChangePlan.created_by, D.Execution.status, D.Execution.finished_at)
                      .outerjoin(D.Execution, D.Execution.plan_id == D.ChangePlan.id).where(D.ChangePlan.account_id == account.customer_id)
                      .order_by(D.ChangePlan.created_at.desc()).limit(min(limit, 1000))).all()
    return [{"plan_id": r[0], "status": r[4] or r[1], "created_at": r[2], "created_by": r[3], "finished_at": r[5]} for r in rows]
