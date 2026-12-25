# MCP tool catalogue

Generated from the code (100 tools). Permission: **read** = reads only; **draft** = creates a change plan (Google only sees `validate_only`); **apply** = executes an approved plan.
No tool can approve plans, manage tokens, users, credentials or security settings. Administrators can disable any tool or namespace in Dashboard > MCP Tools.

## account

| Tool | Permission | What it does |
|---|---|---|
| `account_list` | read | List Google Ads accounts this connection may use, with currency, timezone and manager path. |
| `account_get` | read | Verify one account live from Google (name, currency, timezone, status) and return its stored settings. |
| `account_change_history` | read | Google Ads change events (what changed, when and through which client: UI, API, Editor...) for the last N days (max 30, Google's limit). User emails and raw old/new payloads are withheld. |
| `account_diagnostics` | read | Connection, access and configuration diagnostics for one account (auto-tagging, conversion tracking ID, status). |
| `account_overview` | read | Account-level performance for a date range with CTR, CPC, CPA and ROAS. |
| `account_labels` | read | Labels defined in the account. |

## ad_group

| Tool | Permission | What it does |
|---|---|---|
| `ad_group_list` | read | Ad groups with status, type and bids. |
| `ad_group_plan_create` | draft | Draft a new Search ad group (keywords + one responsive search ad) in an existing Search campaign. Everything starts PAUSED. |
| `ad_group_plan_update` | draft | Draft ad group updates (name, status, CPC/CPM bids, target CPA/ROAS, tracking). |
| `ad_group_plan_remove` | draft | Draft REMOVING ad groups (with their ads and keywords). Permanent: a removed ad group can never be enabled again. Only ad groups that are already PAUSED qualify, and the plan always needs administrator approval in the dashboard. Prefer pausing. |

## ads

| Tool | Permission | What it does |
|---|---|---|
| `ads_list` | read | Ads with type, status, ad strength, approval and performance for a date range. |
| `ads_policy_report` | read | Disapproved and limited ads with policy topics. |
| `ads_plan_create_rsa` | draft | Draft a new responsive search ad (PAUSED by default) in an existing ad group. 3-15 headlines (30), 2-4 descriptions (90). |
| `ads_plan_edit_rsa` | draft | Draft editing an existing responsive search ad's headlines, descriptions, paths or final URLs (AdService). Other ad formats cannot be edited this way. |
| `ads_compare` | read | Compare ads within each ad group (CTR, conversion rate, CPA) and flag ads far below their ad group's average. |

## alert

| Tool | Permission | What it does |
|---|---|---|
| `alert_list` | read | Open (or all) monitoring alerts for the accounts this caller may see. |
| `alert_acknowledge` | draft | Acknowledge an alert (does not change any account). |

## analytics

| Tool | Permission | What it does |
|---|---|---|
| `analytics_ga4_properties` | read | GA4 accounts and properties visible to a Google sign-in that granted Analytics access. |
| `analytics_ga4_report` | read | GA4 report: traffic, acquisition, landing_pages, events, key_events or google_ads_campaigns. |
| `analytics_ga4_property` | read | GA4 property settings: details, google_ads_links, key_events, annotations or custom_definitions (custom dimensions and metrics). |
| `analytics_ga4_custom_report` | read | Any GA4 report: choose dimensions and metrics by API name (e.g. sessionSource, sessions), with optional Data API dimension_filter, metric_filter and order_bys. For attribution send conversion_spec {conversion_actions: [...], attribution_model: DATA_DRIVEN\|LAST_CLICK}. |
| `analytics_ga4_realtime` | read | GA4 realtime: activity in the last 30 minutes. Realtime dimensions (country, city, deviceCategory, eventName, unifiedScreenName) and metrics (activeUsers, eventCount, keyEvents, screenPageViews). |
| `analytics_ga4_funnel` | read | GA4 funnel: users per step and drop-off. steps: [{name, event}] or [{name, filter_expression}]. Optional breakdown and next_action dimension names. (Google marks this API as alpha.) |
| `analytics_ads_vs_ga4` | read | Compare Google Ads clicks/conversions with GA4 sessions/key events per campaign. |

## asset

| Tool | Permission | What it does |
|---|---|---|
| `asset_list` | read | Assets with type, text, URLs and approval status. |
| `asset_performance` | read | Campaign-level asset performance for a date range. |
| `asset_plan_create` | draft | Draft creating assets and linking them at customer, campaign or ad_group level. kinds: sitelink, callout, structured_snippet, call, price, promotion, business_name, youtube_video, image, logo. Image for Search ads: {kind: image, name, url} (public https PNG/JPEG/GIF up to 5 MB) or data_base64; square 1:1 from 300x300 or landscape 1.91:1 from 600x314. To link an asset that already exists send {kind, asset_id}. Search images need an eligible account (60+ days old, active Search ads with recent spend). |
| `asset_plan_unlink` | draft | Draft removing asset links (campaign_asset, ad_group_asset, customer_asset, asset_group_asset). Irreversible; needs approval. |
| `asset_duplicates` | read | Find duplicate text assets (same text, several asset IDs). |

## audience

| Tool | Permission | What it does |
|---|---|---|
| `audience_list` | read | Audience criteria attached to campaigns. |

## audit

| Tool | Permission | What it does |
|---|---|---|
| `audit_run` | read | Full account audit with transparent weighted score, coverage, critical issues, warnings, opportunities, evidence and comparison with the previous audit. |
| `audit_history` | read | Previous audits and optimisation reports for an account (IDs, scores, dates). |
| `audit_get` | read | Return a saved audit or optimisation report. |

## bidding

| Tool | Permission | What it does |
|---|---|---|
| `bidding_strategy_list` | read | Portfolio bidding strategies with type, targets and campaign count. |
| `bidding_diagnostics` | read | Per-campaign bidding diagnostics: strategy, conversions, CPA/ROAS versus targets, and data sufficiency. |

## budget

| Tool | Permission | What it does |
|---|---|---|
| `budget_list` | read | Budgets with amount, sharing, recommended amount and spend for a date range. |
| `budget_pacing` | read | Month-to-date pacing against a monthly total in the account's timezone (over/under/on track). |
| `budget_plan_change` | draft | Draft a daily budget change (shows the percent change and every campaign sharing the budget). Limited by the administrator's budget caps. |

## campaign

| Tool | Permission | What it does |
|---|---|---|
| `campaign_list` | read | Campaigns with status, type, bidding strategy, budget and tracking settings. |
| `campaign_plan_create` | draft | Draft a new campaign (PAUSED unless launch: true). spec.campaign_type: SEARCH (default), DISPLAY, SHOPPING, PERFORMANCE_MAX, DEMAND_GEN or APP. Money as decimal strings. Images/videos must already exist as assets (use asset_plan_create to upload). Performance Max is two steps (text assets first). SEARCH spec (required *): name*, daily_budget*, contains_eu_political_advertising*, business_context* (object), groups* [{name, keywords [{text, match_type EXACT\|PHRASE\|BROAD}], headlines (3-15, max 30 chars), descriptions (2-4, max 90), final_url, cpc_bid}], bidding MANUAL_CPC\|MAXIMIZE_CLICKS\|MAXIMIZE_CONVERSIONS\|MAXIMIZE_CONVERSION_VALUE\|TARGET_IMPRESSION_SHARE, target_cpa, target_roas, cpc_bid_ceiling, start_date/end_date YYYY-MM-DD, locations/excluded_locations [geo IDs], languages [IDs, 1000 = English], proximities [{radius_km, latitude+longitude or address{country_code, city_name...}}], negative_keywords, schedules, devices, sitelinks [{link_text, final_url}], callouts, launch. Other types: campaign_type, name, daily_budget, locations*, final_url, business_name, headlines, descriptions, long_headline, marketing_images, square_images, logos, videos (asset resource names), target_cpa/target_roas. Load skill_get google-ads-create first. |
| `campaign_plan_duplicate` | draft | Draft a NEW paused copy of a Search campaign. Lists what is not copied. |
| `campaign_plan_status` | draft | Draft pausing or enabling campaigns, ad groups, ads, keywords, asset groups or asset links. |
| `campaign_plan_update` | draft | Draft campaign setting updates with an exact field mask (name, networks, dates, tracking template, final URL suffix, URL parameters, bidding targets, portfolio strategy, budget link). |
| `campaign_plan_remove` | draft | Draft REMOVING campaigns. Permanent: Google can never enable a removed campaign again (history stays in reports). Only campaigns that are already PAUSED qualify, and the plan always needs administrator approval in the dashboard. Prefer pausing. |

## change_plan

| Tool | Permission | What it does |
|---|---|---|
| `change_plan_custom` | draft | Draft arbitrary supported changes with exact field masks (any kind in the catalogue: create/update/remove). Previous values are read from Google automatically. |
| `change_plan_preview` | read | Show a plan's exact operations, previous values, spending effect, recovery limits, validation and approval state. |
| `change_plan_validate` | draft | Re-read live state and run Google validate_only for this exact plan. Sends nothing that changes the account. |
| `change_plan_execute` | apply | Execute an approved (or, if approval is not required, validated) plan exactly as drafted. Re-checks hash, signature, live state, limits and the emergency stop; never retries. |
| `change_plan_status` | read | Durable execution status, per-operation results and execution report. |
| `change_plan_reconcile` | draft | After an uncertain outcome, read Google to find what actually exists. Never re-sends a change. |
| `change_plan_recovery` | draft | Draft a recovery plan (restore previous values, pause created resources). Must be validated and approved again. |
| `change_plan_history` | read | Plan and execution history for an account. |

## compat

| Tool | Permission | What it does |
|---|---|---|
| `list_accessible_customers` | read | Official google-ads-mcp compatible: customer IDs directly accessible to the connected Google sign-ins (filtered to what this caller may see). |
| `search` | read | Official google-ads-mcp compatible search: builds GAQL from resource, fields, conditions, orderings and limit. |
| `get_resource_metadata` | read | Official google-ads-mcp compatible: selectable/filterable/sortable fields for a resource. Use before writing GAQL. |

## conversion

| Tool | Permission | What it does |
|---|---|---|
| `conversion_actions` | read | Conversion actions (type, category, primary, counting, windows, attribution, default value) and goals. |
| `conversion_performance` | read | Conversions and value by conversion action for a date range. |
| `conversion_plan_create` | draft | Draft a conversion action (website, call or upload types). Offline/enhanced conversion uploads go through Google's Data Manager API and are not offered here. |
| `conversion_plan_update` | draft | Draft conversion action updates (name, status, primary, counting, value settings, lookback windows). |

## experiment

| Tool | Permission | What it does |
|---|---|---|
| `experiment_list` | read | Campaign experiments with status and dates. (Creating experiments is not offered yet; use the Google Ads UI.) |

## keyword

| Tool | Permission | What it does |
|---|---|---|
| `keyword_list` | read | Keywords with match type, status, quality score components, bids and performance. |
| `keyword_plan_add` | draft | Draft adding keywords (EXACT/PHRASE/BROAD) to an ad group. New keywords start PAUSED unless status is set. |
| `keyword_plan_update` | draft | Draft keyword status, bid or final URL changes (ad_group_criterion resource names). |
| `keyword_plan_negative` | draft | Draft a campaign or ad-group negative keyword. Requires evidence from search_term_report: dataset_id, search_term, match_type, scope.resource_name, business_relevance and overblocking_review (10+ chars each). |
| `keyword_plan_remove` | draft | Draft REMOVING keywords or negatives (irreversible; needs administrator approval when approvals are required). |
| `keyword_quality_report` | read | Quality Score analysis: score, expected CTR, ad relevance, landing page experience and impression share for spending keywords. |
| `keyword_issues` | read | Duplicate keywords, high-spend zero-conversion keywords and cannibalisation (the same search term served by several ad groups). |

## keyword_planner

| Tool | Permission | What it does |
|---|---|---|
| `keyword_planner_ideas` | read | Keyword ideas from seed keywords, a URL or a whole site (Google Keyword Planner estimates: volume, competition, top-of-page bids, monthly trend, intent). |
| `keyword_planner_historical` | read | Historical metrics (monthly searches, competition, bids, trend) for a known keyword list. |
| `keyword_planner_forecast` | read | Forecast clicks, conversions and cost for keywords at a max CPC over a future period (Google model estimate). |
| `keyword_planner_cluster` | read | Group keywords into themes (deterministic token clustering) with intent labels; useful to plan ad groups. |
| `keyword_planner_geo_search` | read | Find geoTargetConstants IDs for place names (needed by campaign and planner tools). |
| `keyword_planner_to_campaign` | read | Turn keyword ideas into a suggested Search campaign structure (ad groups by theme). Returns a spec skeleton; nothing is drafted. |

## label

| Tool | Permission | What it does |
|---|---|---|
| `label_plan` | draft | Draft label changes. action: create (name, color '#RRGGBB', description), update or remove (label_id), attach or detach (label_id, target campaign\|ad_group\|ad\|keyword, target_ids; ads and keywords as <ad group ID>~<ID>). List labels with account_labels. |

## landing_page

| Tool | Permission | What it does |
|---|---|---|
| `landing_page_inspect` | read | Inspect a public landing page: status, redirects, TLS certificate, title, meta, headings, mobile viewport, canonical, noindex, forms, phone links, CTAs, tags, broken links, response time, keyword relevance. SSRF-protected; no JavaScript rendering. |

## manager_account

| Tool | Permission | What it does |
|---|---|---|
| `manager_account_hierarchy` | read | Manager (MCC) hierarchy discovered for the allowed accounts: root manager, client and level. |

## monitoring

| Tool | Permission | What it does |
|---|---|---|
| `monitoring_rules` | read | Configured monitoring rules (kind, thresholds, frequency, severity). Rules are edited in the dashboard. |

## negative

| Tool | Permission | What it does |
|---|---|---|
| `negative_list_plan` | draft | Draft shared negative keyword list changes. action: create (name, keywords [{text, match_type}], campaign_ids; or account_level: true), add_keywords, rename, remove, attach or detach (campaign_ids), attach_account or detach_account (account-level lists). See lists with reporting_report shared_sets and their words with negative_list_keywords; remove single words with keyword_plan_remove kind shared_criterion. Check first that no word blocks searches the business wants. |

## optimisation

| Tool | Permission | What it does |
|---|---|---|
| `optimisation_analyse` | read | Optimisation engine: each recommendation has problem, supporting data, action, estimated benefit, risk, confidence, proposed changes and validation status. Changes nothing. |

## performance_max

| Tool | Permission | What it does |
|---|---|---|
| `performance_max_report` | read | Performance Max campaigns and asset groups (performance, ad strength, primary status). |
| `performance_max_signals` | read | Asset group signals (audiences, search themes) and listing groups. |

## platform

| Tool | Permission | What it does |
|---|---|---|
| `platform_capabilities` | read | What this server implements, what is partial or unavailable, API version, and caller permissions. Nothing is marked live-verified. |

## recommendation

| Tool | Permission | What it does |
|---|---|---|
| `recommendation_list` | read | Google's open recommendations with estimated impact. |
| `recommendation_plan` | draft | Draft applying or dismissing Google recommendations (one type per plan; budget recommendations must use budget_plan_change). Never applied without approval. |

## reporting

| Tool | Permission | What it does |
|---|---|---|
| `reporting_campaign_performance` | read | Campaign performance (cost in micros plus derived CTR/CPC/CPA/ROAS) for account-local ISO dates. |
| `reporting_report` | read | Named report: account, campaign, ad_group, ad, keyword, search_term, device, geographic, age, gender, hourly, day_of_week, daily, weekly, monthly, network, conversion_action, impression_share, landing_page, asset, asset_group, performance_max, shopping_product, video, budget; or configuration snapshots: campaigns, ad_groups, conversion_actions, conversion_goals, bidding_strategies, labels, shared_sets, negative_list_keywords, assets, asset_groups, asset_group_signals, listing_groups, policy, negative_keywords, audiences, targeting, recommendations, experiments. |
| `reporting_compare_periods` | read | Compare a period with the previous period, year over year, month over month or week over week (or a custom range). |
| `reporting_trend` | read | Daily cost and conversion series with a descriptive linear trend. |
| `reporting_gaql_query` | read | Run a read-only GAQL query (validated: resource allowlist, no personal data, bounded LIMIT, configurable row cap). |
| `reporting_gaql_validate` | read | Check a GAQL query against local rules without calling Google. |
| `reporting_export` | read | Run a named report and return it as CSV or JSON text (Excel and PDF are available from the dashboard). |

## search_term

| Tool | Permission | What it does |
|---|---|---|
| `search_term_report` | read | Actual searches that triggered ads. Saves a dataset_id needed as evidence for negative keywords. |
| `search_term_analysis` | read | Search-term analysis: intent labels, zero-conversion waste, converting terms not yet keywords, n-gram cost summary, negative suggestions. |

## shopping

| Tool | Permission | What it does |
|---|---|---|
| `shopping_product_report` | read | Product-level Shopping/PMax performance (item, title, brand, category) and brand/category roll-ups. |
| `shopping_merchant_read` | read | Merchant Center (separate Content API scope): products with item issues, account issues or data sources. |

## skill

| Tool | Permission | What it does |
|---|---|---|
| `skill_get` | read | Built-in expert playbooks and checklists for Google Ads and YouTube Ads. Call without a name to list them. Before an audit, review or optimisation load 'google-ads' (Search, Shopping, PMax, Demand Gen) or 'youtube-ads' (video), 'google-ads-optimize' before optimising, 'google-ads-create' before building campaigns or ads, and follow it. |

## targeting

| Tool | Permission | What it does |
|---|---|---|
| `targeting_plan_criteria` | draft | Draft campaign targeting criteria: locations, radius, languages, devices (bid modifiers), ad schedules, audiences (user lists) and demographic exclusions, as campaign_criterion create operations. |
| `targeting_list` | read | All campaign targeting criteria (locations, languages, devices, schedules, radius, bid modifiers). |

## tracking

| Tool | Permission | What it does |
|---|---|---|
| `tracking_audit_website` | read | Audit a public page's Google tracking (GTM, GA4, Ads tags, duplicates, Consent Mode) against the account's conversion setup. Page source only: does not prove tags fire. |
| `tracking_gtm_read` | read | Read Google Tag Manager: accounts, containers, workspaces, tags, triggers, variables, versions, workspace status (path like accounts/1/containers/2/workspaces/3/tags). Read-only. |
