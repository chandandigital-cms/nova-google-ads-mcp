"""Honest capability matrix. ``live_verified`` stays False until docs/LIVE_CHECKS.md has been run against a test account."""
from __future__ import annotations

from .config import get_settings

_C = [
    ("account_discovery_and_hierarchy", "implemented", "CustomerService.ListAccessibleCustomers + customer/customer_client GAQL; multiple Google sign-ins"),
    ("gaql_reporting", "implemented", "GoogleAdsService.SearchStream, configurable row cap, truncation flag, 40+ named reports, period comparisons, exports (CSV/JSON/XLSX; PDF via print view)"),
    ("campaign_creation", "implemented", "Search, Display, Shopping (standard), Performance Max (two-step text assets, search themes), Demand Gen (multi-asset), App installs; PAUSED by default"),
    ("campaign_types_not_creatable", "unavailable", "Video (non-Demand Gen), Hotel, Smart and Local Services campaigns are not created by this platform"),
    ("updates_status_budget_bids", "implemented", "mutate with exact update masks, previous values, shared-budget scope"),
    ("ads", "partial", "RSA create and edit (AdService); other formats are created with their campaigns; image/video ads are not edited in place"),
    ("keywords_negatives", "implemented", "add, update, pause, remove (approval), negatives with search-term evidence"),
    ("assets", "implemented", "sitelink, callout, structured snippet, call, price, promotion, business name, logo, image upload or public image URL (signature/size/aspect checked), existing assets by ID, YouTube; link/unlink at customer/campaign/ad group"),
    ("lead_form_assets", "unavailable", "needs the lead-form terms acceptance in the Google Ads UI"),
    ("keyword_planner", "implemented", "GenerateKeywordIdeas (keywords/URL/site), GenerateKeywordHistoricalMetrics, GenerateKeywordForecastMetrics, geo suggest, clustering, intent labels, opportunity score"),
    ("change_management", "implemented", "plan -> validate_only -> admin approval bound to hash + HMAC -> execute once (CAS) -> verify -> report; stale-plan and concurrent-modification detection; emergency stop; budget caps; reconcile; recovery plans"),
    ("recommendations", "implemented", "list, apply/dismiss through plans (no validate-only mode at Google; re-checked as still open)"),
    ("recommendation_subscriptions", "unavailable", "not exposed"),
    ("experiments", "partial", "list only; creation and promotion not implemented"),
    ("conversion_actions", "implemented", "list, performance, create/update via plans"),
    ("offline_and_enhanced_conversion_uploads", "unavailable", "Google routes new integrations to the Data Manager API; not built"),
    ("labels", "implemented", "create, update, remove, attach and detach on campaigns, ad groups, ads and keywords"),
    ("negative_keyword_lists", "implemented", "shared and account-level lists: create, fill, rename, remove, link to campaigns or the account"),
    ("ga4", "implemented", "Admin API account summaries, property details, key events, annotations, Google Ads links, custom definitions; Data API preset, custom, realtime, funnel and conversion reports, Ads vs GA4 comparison (needs analytics.readonly consent)"),
    ("gtm", "partial", "read-only tree (accounts..tags/triggers/variables/versions); workspace edits and publishing not implemented"),
    ("merchant_center", "partial", "Merchant API products with item issues, account issues, data sources (read-only)"),
    ("audit", "implemented", "18 weighted rules, transparent score + coverage, history comparison"),
    ("optimisation_engine", "implemented", "13 rule families with problem/evidence/action/estimate/risk/confidence/proposed changes"),
    ("monitoring_alerts", "implemented", "scheduled rules (Celery beat), dedupe, auto-resolve, acknowledgement, email via SMTP"),
    ("auto_pause", "partial", "a rule flagged auto_pause plus the global allow_auto_pause setting only DRAFTS a pause plan; it still needs validation and (by default) approval"),
    ("landing_page_inspection", "implemented", "SSRF-safe fetch, TLS certificate, on-page checks, broken links (first 15), keyword relevance; no JavaScript rendering"),
    ("mcp_transports", "implemented", "STDIO and Streamable HTTP (stateless JSON) with hashed bearer tokens"),
    ("mcp_oauth_authorization_server", "implemented", "OAuth 2.1 sign-in and consent for claude.ai / ChatGPT web connectors; pasted bearer tokens also work"),
]


def capabilities() -> dict:
    s = get_settings()
    return {"product": "nova-ads-platform", "version": "1.0.0rc1",
            "google_ads_api": {"library": "google-ads (official Python client)", "version": s.google_ads_api_version,
                               "developer_token": "optional (Google sunset developer tokens on 2026-09-09; access follows the Cloud project)"},
            "capabilities": [{"id": i, "status": st, "implementation": impl, "live_verified": False} for i, st, impl in _C]}
