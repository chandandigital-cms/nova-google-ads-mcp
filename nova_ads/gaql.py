"""GAQL validation and the small value types (IDs, dates, money) every planner relies on. Ported from src/google/gaql.ts."""
from __future__ import annotations

import datetime as dt
import re
from decimal import Decimal, InvalidOperation

from .config import NovaError

# Resources AI callers may read. customer_client is reachable only through account discovery (it leaks the hierarchy).
READ_RESOURCES = frozenset("""
customer campaign campaign_budget ad_group ad_group_ad ad_group_criterion campaign_criterion asset campaign_asset ad_group_asset
asset_group asset_group_asset asset_group_signal asset_group_listing_group_filter asset_group_product_group_view
asset_group_top_combination_view asset_set asset_set_asset campaign_asset_set conversion_action customer_conversion_goal
campaign_conversion_goal conversion_goal_campaign_config conversion_value_rule conversion_custom_variable search_term_view
campaign_search_term_view keyword_view recommendation recommendation_subscription change_event change_status label
campaign_label ad_group_label ad_group_ad_label ad_group_criterion_label customer_label geographic_view user_location_view
location_view distance_view experiment experiment_arm managed_placement_view ad_group_ad_asset_view asset_field_type_view
customer_asset landing_page_view expanded_landing_page_view gender_view age_range_view ad_schedule_view shared_set
shared_criterion campaign_shared_set customer_negative_criterion bidding_strategy accessible_bidding_strategy ad_group_bid_modifier campaign_bid_modifier
audience campaign_audience_view ad_group_audience_view shopping_performance_view product_group_view campaign_simulation
ad_group_criterion_simulation detail_placement_view group_placement_view display_keyword_view topic_view video
geo_target_constant language_constant account_budget billing_setup hotel_performance_view performance_max_placement_view
campaign_group keyword_theme_constant shopping_product channel_aggregate_asset_view campaign_aggregate_asset_view
customer_search_term_insight campaign_search_term_insight paid_organic_search_term_view income_range_view
parental_status_view user_list ad_group_ad_asset_combination_view smart_campaign_search_term_view
""".split())

# Personal data and raw change payloads are never returned to AI callers.
PERSONAL = ("email", "phone", "user_identifier", "customer_match", "user_ip", "change_event.old_resource",
            "change_event.new_resource", "user_list.crm_based_user_list")

_FIELD = re.compile(r"^[a-z_]+\.[a-z_0-9]+(\.[a-z_0-9]+)*$")
_SELECT = re.compile(r"^\s*SELECT\s+([\w.,\s]+?)\s+FROM\s+(\w+)(.*)$", re.I | re.S)


def _during_window(m: re.Match) -> str:
    """Rewrites DURING LAST_N_DAYS (N other than 7, 14, 30) into the equivalent BETWEEN window ending yesterday."""
    n = int(m.group(1))
    if n in (7, 14, 30) or not 1 <= n <= 3650:
        return m.group(0)
    end = dt.date.today() - dt.timedelta(days=1)
    return f"BETWEEN '{end - dt.timedelta(days=n - 1)}' AND '{end}'"


def bounded_gaql(query: str, max_rows: int, requested: int | None = None) -> tuple[str, int]:
    """Validates caller GAQL and returns ``(query, limit)``. Rejects comments, semicolons, PARAMETERS,
    unknown resources, malformed fields and personal-data fields. Adds/bounds LIMIT."""
    cap = max(1, min(max_rows, requested or max_rows))
    if not isinstance(query, str) or len(query) > 20_000 or re.search(r";|--|/\*|\*/|\x00", query):
        raise NovaError("invalid_query", "Invalid GAQL syntax (comments and semicolons are not allowed).", 400)
    m = _SELECT.match(query)
    if not m or m.group(2).lower() not in READ_RESOURCES:
        raise NovaError("invalid_query", "This reporting resource is unavailable. customer_client is available only through account discovery.", 400)
    fields = [f.strip().lower() for f in m.group(1).split(",")]
    if len(fields) > 100 or any(not _FIELD.match(f) for f in fields):
        raise NovaError("invalid_query", "Invalid report fields.", 400)
    joined = " ".join(fields)
    if any(p in joined for p in PERSONAL):
        raise NovaError("privacy_denied", "Personal data and raw change payloads cannot be read through AI tools.", 403)
    tail = m.group(3)
    if re.search(r"\bPARAMETERS\b", tail, re.I):
        raise NovaError("invalid_query", "GAQL PARAMETERS are set by the server.", 400)
    fixed = re.sub(r"\bDURING\s+LAST_(\d+)_DAYS\b", _during_window, tail, flags=re.I)
    if fixed != tail:
        query, tail = query[: len(query) - len(tail)] + fixed, fixed
    resource = m.group(2).lower()
    if resource == "change_event":
        cap = min(cap, 9_999)  # Google allows 10,000 for change_event; search() asks for one extra row
        if "change_event.change_date_time" not in tail.lower():
            raise NovaError("invalid_query", "change_event needs a WHERE filter on change_event.change_date_time (Google requirement).", 400)
    lm = re.search(r"\bLIMIT\s+(\d+)\s*$", tail, re.I)
    if lm:
        bound = int(lm.group(1))
        if not 1 <= bound <= cap:
            raise NovaError("invalid_query", f"LIMIT must be between 1 and {cap}.", 400)
        return query.strip(), bound
    return f"{query.strip()} LIMIT {cap}", cap


def validate_gaql(query: str, max_rows: int) -> dict:
    """Non-throwing validation for the gaql_validate tool (local rules only; Google still has the last word)."""
    try:
        q, limit = bounded_gaql(query, max_rows)
        return {"valid": True, "query": q, "limit": limit, "checked": "local syntax, resource allowlist, privacy rules"}
    except NovaError as e:
        return {"valid": False, "error": e.as_dict()}


def build_search_query(fields: list[str], resource: str, conditions: list[str] | None = None,
                       orderings: list[str] | None = None, limit: int | None = None) -> str:
    """Builds GAQL for the official-compatible ``search`` tool. Each part is checked before concatenation."""
    def clean(s: str) -> str:
        if not isinstance(s, str) or re.search(r";|--|/\*|\*/|\x00", s):
            raise NovaError("invalid_query", "Invalid GAQL syntax.", 400)
        return s.strip()
    if not re.fullmatch(r"[a-z_]+", resource or ""):
        raise NovaError("invalid_query", "Invalid resource name.", 400)
    q = f"SELECT {', '.join(clean(f) for f in fields)} FROM {resource}"
    if conditions:
        q += " WHERE " + " AND ".join(clean(c) for c in conditions)  # GAQL has no parentheses around conditions
    if orderings:
        q += " ORDER BY " + ", ".join(clean(o) for o in orderings)
    if limit:
        q += f" LIMIT {int(limit)}"
    return q


def gaql_string(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def gaql_contains(literal: str) -> str:
    """LIKE "contains literal": GAQL treats [ ] % _ as wildcards, so they are bracketed."""
    return gaql_string("%" + re.sub(r"([\[\]%_])", r"[\1]", literal) + "%")


def iso_date(value: str) -> dt.date:
    try:
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value or ""):
            raise ValueError
        return dt.date.fromisoformat(value)
    except ValueError as e:
        raise NovaError("invalid_dates", "Use YYYY-MM-DD dates.", 400) from e


def date_window(start: str, end: str, max_days: int = 3660) -> str:
    a, b = iso_date(start), iso_date(end)
    if b < a or (b - a).days > max_days:
        raise NovaError("invalid_dates", f"Choose an ordered range of at most {max_days + 1} days.", 400)
    return f"segments.date BETWEEN '{a.isoformat()}' AND '{b.isoformat()}'"


def customer_id(value: object) -> str:
    s = str(value or "").replace("-", "").strip()
    if not re.fullmatch(r"\d{10}", s):
        raise NovaError("invalid_account", "Use a 10-digit Google Ads customer ID.", 400)
    return s


def numeric_id(value: object, label: str = "ID") -> str:
    s = str(value or "").strip()
    if not re.fullmatch(r"\d{1,20}", s):
        raise NovaError("invalid_input", f"{label} must be numeric.", 400)
    return s


def money_micros(value: object) -> int:
    """Decimal string -> integer micros. Floats are refused so money never passes through binary floating point."""
    if isinstance(value, (float, bool)):
        raise NovaError("invalid_money", 'Send money as a decimal string such as "250.00", not a number.', 400)
    s = str(value if value is not None else "").strip()
    if not re.fullmatch(r"\d{1,12}(\.\d{1,6})?", s):
        raise NovaError("invalid_money", "Money needs digits with at most six decimal places.", 400)
    try:
        return int(Decimal(s) * 1_000_000)
    except InvalidOperation as e:
        raise NovaError("invalid_money", "Invalid amount.", 400) from e


def micros_to_str(micros: object) -> str:
    return f"{Decimal(int(micros or 0)) / Decimal(1_000_000):.2f}"


def camel_to_snake(s: str) -> str:
    return re.sub(r"[A-Z]", lambda m: "_" + m.group(0).lower(), s)


def snake_to_camel(s: str) -> str:
    return re.sub(r"_([a-z0-9])", lambda m: m.group(1).upper(), s)


def path_get(obj: object, path: str) -> object:
    cur = obj
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur
