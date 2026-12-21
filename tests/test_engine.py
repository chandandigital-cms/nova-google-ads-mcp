"""Change-management workflow against the fake Google: propose, validate, approve, execute, verify, reconcile."""
from __future__ import annotations

import pytest
from sqlalchemy import update

from nova_ads import db as D, engine as E
from nova_ads.config import NovaError

from .conftest import ACCOUNT, token_principal

BUDGET = f"customers/{ACCOUNT}/campaignBudgets/11"
CAMPAIGN = f"customers/{ACCOUNT}/campaigns/22"


def search_spec(**over):
    spec = {
        "name": "Shoes", "daily_budget": "500.00", "bidding": "MANUAL_CPC", "locations": ["geoTargetConstants/2356"],
        "contains_eu_political_advertising": False, "business_context": {"goal": "sales"},
        "groups": [{"name": "Running", "cpc_bid": "12.50", "keywords": [{"text": "running shoes", "match_type": "PHRASE"}],
                    "headlines": ["Running Shoes", "Free Delivery", "Shop Today"], "descriptions": ["Lightweight shoes.", "Order online now."],
                    "final_url": "https://shop.example.com/running"}],
    }
    spec.update(over)
    return spec


def seed_budget(fake, amount="1000000000"):
    fake.put("campaign_budget", BUDGET, amount_micros=amount, name="Main budget")
    fake.put("campaign", CAMPAIGN, id="22", name="Main", status="ENABLED", campaign_budget=BUDGET)


def draft_validate(db, p, plan_id):
    return E.validate_plan(db, p, plan_id)


def test_new_campaign_is_paused_and_needs_approval(fake, admin_user):
    p = token_principal()
    with D.session_scope() as db:
        out = E.create_campaign_plan(db, p, ACCOUNT, search_spec())
        plan = db.get(D.ChangePlan, out["plan_id"]).plan_json
        camp = next(o for o in plan["operations"] if o["kind"] == "campaign")
        assert camp["payload"]["status"] == "PAUSED"
        assert out["needs_human_approval"] is True
        draft_validate(db, p, out["plan_id"])
        with pytest.raises(NovaError) as e:
            E.execute_plan(db, p, out["plan_id"])
        assert e.value.code == "approval_required"
        assert all(m["validate_only"] for m in fake.mutations)  # nothing real was sent


def test_full_flow_executes_once_and_verifies(fake, admin_user):
    p = token_principal()
    with D.session_scope() as db:
        pid = E.create_campaign_plan(db, p, ACCOUNT, search_spec())["plan_id"]
        h = E.validate_plan(db, p, pid)["plan_hash"]
        E.decide_plan(db, admin_user, pid, "approved", h)
        res = E.execute_plan(db, p, pid)
        assert res["status"] == "succeeded", res
        real = [m for m in fake.mutations if not m["validate_only"]]
        assert len(real) == 1
        again = E.execute_plan(db, p, pid)  # duplicate request returns the status, never re-sends
        assert again["status"] == "succeeded"
        assert len([m for m in fake.mutations if not m["validate_only"]]) == 1
        assert res["report"]["succeeded"] == len(db.get(D.ChangePlan, pid).plan_json["operations"])


def test_tool_principal_cannot_approve(fake, admin_user):
    p = token_principal()
    with D.session_scope() as db:
        pid = E.create_campaign_plan(db, p, ACCOUNT, search_spec())["plan_id"]
        h = E.validate_plan(db, p, pid)["plan_hash"]
        with pytest.raises(NovaError) as e:
            E.decide_plan(db, p, pid, "approved", h)
        assert e.value.code == "forbidden"


def test_approval_bound_to_exact_hash(fake, admin_user):
    p = token_principal()
    with D.session_scope() as db:
        pid = E.create_campaign_plan(db, p, ACCOUNT, search_spec())["plan_id"]
        E.validate_plan(db, p, pid)
        with pytest.raises(NovaError) as e:
            E.decide_plan(db, admin_user, pid, "approved", "0" * 64)
        assert e.value.code == "hash_mismatch"


def test_tampered_plan_refused(fake, admin_user):
    p = token_principal()
    with D.session_scope() as db:
        pid = E.create_campaign_plan(db, p, ACCOUNT, search_spec())["plan_id"]
        row = db.get(D.ChangePlan, pid)
        tampered = dict(row.plan_json)
        tampered["operations"] = [dict(o) for o in tampered["operations"]]
        tampered["operations"][0] = {**tampered["operations"][0], "payload": {**tampered["operations"][0]["payload"], "amountMicros": "999999999999"}}
        db.execute(update(D.ChangePlan).where(D.ChangePlan.id == pid).values(plan_json=tampered))
        db.expire_all()
        with pytest.raises(NovaError) as e:
            E.validate_plan(db, p, pid)
        assert e.value.code == "plan_tampered"


def test_budget_change_detects_concurrent_modification(fake, admin_user):
    seed_budget(fake)
    p = token_principal()
    with D.session_scope() as db:
        out = E.create_budget_change_plan(db, p, ACCOUNT, "1200.00", "Scale a profitable campaign", budget_resource=BUDGET)
        plan = db.get(D.ChangePlan, out["plan_id"]).plan_json
        assert plan["operations"][0]["before"] == {"amountMicros": "1000000000"}
        h = E.validate_plan(db, p, out["plan_id"])["plan_hash"]
        E.decide_plan(db, admin_user, out["plan_id"], "approved", h)
        fake.state[BUDGET]["amount_micros"] = "1100000000"  # someone changed it in the Google Ads UI
        with pytest.raises(NovaError) as e:
            E.execute_plan(db, p, out["plan_id"])
        assert e.value.code == "stale_plan"
        assert not [m for m in fake.mutations if not m["validate_only"]]


def test_budget_limits(fake, admin_user):
    seed_budget(fake)
    p = token_principal()
    with D.session_scope() as db:
        with pytest.raises(NovaError) as e:
            E.create_budget_change_plan(db, p, ACCOUNT, "2000.00", "Double it", budget_resource=BUDGET)  # +100% > 50% default
        assert e.value.code == "guardrail_budget_increase"
        D.set_setting(db, "max_daily_budget_micros", 300_000_000)
        with pytest.raises(NovaError) as e:
            E.create_campaign_plan(db, p, ACCOUNT, search_spec())
        assert e.value.code == "guardrail_budget_cap"


def test_emergency_stop_blocks_execution(fake, admin_user):
    p = token_principal()
    with D.session_scope() as db:
        pid = E.create_campaign_plan(db, p, ACCOUNT, search_spec())["plan_id"]
        h = E.validate_plan(db, p, pid)["plan_hash"]
        E.decide_plan(db, admin_user, pid, "approved", h)
        D.set_setting(db, "global_stop", True)
        with pytest.raises(NovaError) as e:
            E.execute_plan(db, p, pid)
        assert e.value.code == "stopped"


def test_lost_response_is_outcome_unknown_then_reconciled(fake, admin_user):
    p = token_principal()
    with D.session_scope() as db:
        pid = E.create_campaign_plan(db, p, ACCOUNT, search_spec())["plan_id"]
        h = E.validate_plan(db, p, pid)["plan_hash"]
        E.decide_plan(db, admin_user, pid, "approved", h)
        fake.fail_next_mutate = NovaError("outcome_unknown", "lost", 504)
        res = E.execute_plan(db, p, pid)
        assert res["status"] == "outcome_unknown"
        assert len([m for m in fake.mutations if not m["validate_only"]]) == 1  # never retried
        assert E.execute_plan(db, p, pid)["status"] == "outcome_unknown"
        assert len([m for m in fake.mutations if not m["validate_only"]]) == 1


def test_removal_follows_the_approval_setting(fake, admin_user):  # owner decision: removals follow require_human_approval
    kw = f"customers/{ACCOUNT}/adGroupCriteria/33~44"
    fake.put("ad_group_criterion", kw, status="ENABLED")
    p = token_principal()
    with D.session_scope() as db:
        D.set_setting(db, "require_human_approval", False)
        out = E.create_removal_plan(db, p, ACCOUNT, "ad_group_criterion", [kw], "Remove a duplicate keyword")
        assert out["needs_human_approval"] is False and "remove" in out["required_permissions"]
        with pytest.raises(NovaError):
            E.create_removal_plan(db, p, ACCOUNT, "campaign", [CAMPAIGN], "nope")


def test_status_change_without_approval_when_disabled(fake, admin_user):
    seed_budget(fake)
    p = token_principal()
    with D.session_scope() as db:
        D.set_setting(db, "require_human_approval", False)
        out = E.create_status_change_plan(db, p, ACCOUNT, "campaign", [CAMPAIGN], "PAUSED", "Stop spend overnight")
        E.validate_plan(db, p, out["plan_id"])
        res = E.execute_plan(db, p, out["plan_id"])
        assert res["status"] == "succeeded"
        assert fake.state[CAMPAIGN]["status"] == "PAUSED"
        rec = E.create_recovery_plan(db, p, out["plan_id"])
        recovery = db.get(D.ChangePlan, rec["plan_id"]).plan_json
        assert recovery["operations"][0]["payload"] == {"status": "ENABLED"}


def test_read_only_token_cannot_draft_or_apply(fake):
    p = token_principal(scopes=("read",))
    with D.session_scope() as db:
        with pytest.raises(NovaError) as e:
            E.create_campaign_plan(db, p, ACCOUNT, search_spec())
        assert e.value.code == "forbidden"


def test_disallowed_account_invisible_to_tokens(fake):
    with D.session_scope() as db:
        db.get(D.AdsAccount, ACCOUNT).allowed = False
    with D.session_scope() as db:
        with pytest.raises(NovaError) as e:
            E.create_campaign_plan(db, token_principal(), ACCOUNT, search_spec())
        assert e.value.code == "account_not_allowed"


def test_negative_keyword_needs_evidence(fake):
    seed_budget(fake)
    p = token_principal()
    with D.session_scope() as db:
        with pytest.raises(NovaError) as e:
            E.create_optimisation_plan(db, p, ACCOUNT, [{"kind": "campaign_criterion", "action": "create", "reason": "Block junk",
                                                         "payload": {"campaign": CAMPAIGN, "negative": True, "keyword": {"text": "free", "matchType": "BROAD"}}}])
        assert e.value.code == "negative_needs_evidence"


def test_campaign_removal_needs_pause_and_approval(fake, admin_user):
    ad_group = f"customers/{ACCOUNT}/adGroups/33"
    p = token_principal()
    with D.session_scope() as db:
        D.set_setting(db, "require_human_approval", False)
        fake.put("campaign", CAMPAIGN, id="22", name="Main", status="ENABLED")
        with pytest.raises(NovaError) as e:
            E.create_removal_plan(db, p, ACCOUNT, "campaign", [CAMPAIGN], "Old campaign")
        assert e.value.code == "pause_first"
        fake.put("campaign", CAMPAIGN, id="22", name="Main", status="PAUSED")
        out = E.create_removal_plan(db, p, ACCOUNT, "campaign", [CAMPAIGN], "Old campaign")
        assert out["needs_human_approval"] is True and "remove" in out["required_permissions"]
        fake.put("campaign", CAMPAIGN, id="22", name="Main", status="ENABLED")  # re-enabled after the draft
        with pytest.raises(NovaError) as e:
            E.validate_plan(db, p, out["plan_id"])
        assert e.value.code == "pause_first"
        fake.put("ad_group", ad_group, id="33", name="Group", status="PAUSED")
        assert E.create_removal_plan(db, p, ACCOUNT, "ad_group", [ad_group], "Old group")["needs_human_approval"] is True
