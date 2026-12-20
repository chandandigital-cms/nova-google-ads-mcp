# Live checks still to run (record results; do not delete failures)

Use a **Google Ads test account** first. `NOVA_LIVE_TESTS=1 pytest tests/test_live.py` covers 1-3 automatically (read-only + one validate_only).

| # | Check | Pass criteria |
|---|---|---|
| 1 | Google OAuth web flow with the production redirect URI | connection active, scopes recorded, refresh works after 1 h |
| 2 | Discovery: direct account, manager with children, nested manager | all accounts listed with correct login-customer-id |
| 3 | Reports: campaign, keyword, search_term, impression_share, asset_group, shopping_product | rows returned; field errors (if any) fixed in `services.REPORTS` |
| 4 | `validate_only` for each campaign type and each extension asset kind | Google accepts, or the error is fixed in `plans.py` |
| 5 | Execute a paused Search campaign, budget change, pause/enable, keyword add/remove on the test account | verification `succeeded`; recovery plan restores values |
| 6 | Lost response: kill the network during execute | status `outcome_unknown`; Reconcile finds the campaign by its `[Nova <tag>]` name |
| 7 | Recommendation apply/dismiss | recommendation disappears / dismissed |
| 8 | Keyword Planner ideas, historical, forecast | results returned (Basic access may be required) |
| 9 | GA4 properties + report, GTM tree, Merchant products | data returned with the product's own scope only |
| 10 | MySQL 8: `nova-ads migrate` on an empty DB, then full test of dashboard pages | no errors |
| 11 | Celery beat: hourly/daily monitors run; email alert received | alert rows + email |
| 12 | Claude Code, Cursor, Claude Desktop (mcp-remote) connect with a bearer token | tools listed, a read tool works, `change_plan_execute` refuses unapproved plans |
| 13 | Behind Nginx with TLS: HSTS, CSP, rate limits, `/mcp` streaming | headers present; 429 on login flood |
| 14 | Load: 20 concurrent report requests, 5 concurrent executions of the same plan | no 5xx; exactly one execution |
