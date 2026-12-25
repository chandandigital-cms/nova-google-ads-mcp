# Google Ads campaign and ad creation playbook

Built into Nova Google Ads MCP. Developed & maintained by Chandan Digital (https://chandandigital.com/).
The checklists it links to are adapted from claude-ads (MIT, Copyright (c) 2026 Daniel Agrici).

New campaigns are drafted **paused**. An administrator approves the plan before anything reaches Google.

## 1. Brief (ask for what is missing)
Business and offer, objective, conversion action and its value, target CPA or ROAS, monthly budget, geography,
language, landing page, audience, proof the user approves (prices, guarantees, reviews), and anything that must
not be said. Never invent testimonials, prices, certifications, urgency or results.

## 2. Research
- Landing page: `landing_page_inspect` and `tracking_audit_website` (is the conversion tag there?).
- Measurement: `conversion_actions`. If none fits, draft one with `conversion_plan_create` first.
- Locations: `keyword_planner_geo_search`.
- Keywords: `keyword_planner_ideas` (seeds or URL), `keyword_planner_historical`, `keyword_planner_cluster`,
  `keyword_planner_forecast` for a budget check. These are Google estimates, not results.
- Structure: `keyword_planner_to_campaign` turns themes into ad groups (a skeleton only).
- Competitors and overlap: `campaign_list`, `keyword_list` (avoid bidding against the account's own campaigns).

## 3. Structure
- One theme and one landing page per ad group. Choose match types on purpose and say why.
- Pick the bid strategy from conversion volume and data quality (`skill_get` `bidding-strategies`).
- Size the budget from target CPA and the forecast (`budget-allocation`).

## 4. Write the ads
- Load `copy-frameworks` and `google-creative-specs`. Check current limits from the official sources they name.
- Responsive search ads: many distinct headlines and descriptions (benefit, proof, offer, call to action, keyword
  relevance), not cosmetic rewrites. Pin only when needed.
- Add assets: sitelinks, callouts, structured snippets, call, image and logo with `asset_plan_create`. Search images: send a public
  image `url` or an existing `asset_id` (square 1:1 or landscape 1.91:1, up to 20 per campaign).
- Separate verified facts, claims the user approved, and creative ideas to test.

## 5. Draft
| What | Tool |
|---|---|
| Campaign (Search, Display, Shopping, PMax, Demand Gen, App) | `campaign_plan_create` |
| Search ad group with keywords and an RSA | `ad_group_plan_create` |
| More RSAs | `ads_plan_create_rsa` |
| More keywords | `keyword_plan_add` |
| Shared negative keyword list | `negative_list_plan` |
| Assets | `asset_plan_create` |
| Copy of a working campaign | `campaign_plan_duplicate` |

Then `change_plan_validate`, show the full plan (structure, keywords, ads, budget, bid strategy, what it can
spend), and wait for the administrator's approval. After `change_plan_execute`, it stays paused until the user
chooses to enable it (`campaign_plan_status`).
