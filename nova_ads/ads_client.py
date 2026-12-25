"""Google Ads API access through the official ``google-ads`` Python client library.

Plans keep the REST/JSON shape of the TypeScript edition (camelCase MutateOperation dicts). Here they are parsed
into the library's protobuf messages with ``json_format.ParseDict``, so an unknown field is rejected locally
before anything reaches Google, and the same plan JSON stays human-readable in the dashboard.

Safety rules carried over from src/google/ads.ts:
- a mutation is **never retried** (``retry=None``): a timeout or 5xx after dispatch is ``outcome_unknown``;
- reads retry with exponential backoff on quota / transient errors;
- Google errors become stable NovaError codes with field paths and request IDs, never raw user input.
"""
from __future__ import annotations

import hashlib
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

from .config import NovaError, get_settings


@dataclass
class SearchResult:
    rows: list[dict[str, Any]]
    truncated: bool = False
    request_id: str | None = None
    field_mask: list[str] = field(default_factory=list)


class AdsApi(Protocol):
    """What the rest of the platform needs from Google Ads. Tests supply a fake with the same methods."""

    def list_accessible_customers(self) -> list[str]: ...
    def search(self, customer_id: str, query: str, limit: int, login_customer_id: str | None = ...) -> SearchResult: ...
    def mutate(self, customer_id: str, operations: list[dict], validate_only: bool, partial_failure: bool = False) -> dict: ...
    def recommendations(self, customer_id: str, action: str, resource_names: list[str]) -> dict: ...
    def call(self, service: str, method: str, request: dict, max_results: int = 1000) -> dict: ...


# ------------------------------------------------------------------ error mapping (port of mapGoogleError)
def map_google_failure(failure: dict | None, *, status: int = 400, validate_only: bool = False, request_id: str | None = None,
                       fallback_message: str | None = None) -> NovaError:
    errors = (failure or {}).get("errors", []) or []
    codes = [",".join(f"{k}.{v}" for k, v in (e.get("errorCode") or {}).items()) for e in errors]
    details = []
    for e, code in list(zip(errors, codes))[:20]:
        path = ".".join(f"{p['fieldName']}[{p['index']}]" if "index" in p else p.get("fieldName", "")
                        for p in (e.get("location") or {}).get("fieldPathElements", []))
        details.append({"code": code, "message": str(e.get("message", ""))[:300], "field_path": path})

    def has(s: str) -> bool:
        return any(s in c for c in codes)

    code, message, http = "google_api_error", "Google rejected the request. Review the error codes and request ID.", 502
    if has("DEVELOPER_TOKEN_NOT_APPROVED"):
        code, http = "api_access_level_too_low", 403
        message = ("Google allows this only with Basic or Standard Google Ads API access; the Google Cloud project behind this "
                   "server has Explorer access, which blocks Keyword Planner, Reach and Audience planning, account creation and billing. "
                   "Fix: complete Google Ads brand verification, then in Google Cloud Console > Google Ads API > Overview choose "
                   "'Upgrade access level' > Basic. Until then use the account's own keyword and search-term reports.")
    elif has("CLOUD_PROJECT_NOT_APPROVED_FOR_PRODUCTION") or has("ACTION_NOT_PERMITTED"):
        code, http = "production_access_restricted", 403
        message = ("The Google Cloud project only has Test access to the Google Ads API, so it cannot read or change production "
                   "accounts. Apply for Basic access for the Cloud project, or use a Google Ads test account.")
    elif has("USER_PERMISSION_DENIED") or has("CUSTOMER_NOT_FOUND") or has("NOT_ADS_USER") or has("CUSTOMER_NOT_ENABLED"):
        code, http = "account_inaccessible", 403
        message = "The connected Google user cannot access this account (or a manager's login-customer-id is needed). Run discovery again."
    elif has("OAUTH_TOKEN") or has("AUTHENTICATION_ERROR") or status == 401:
        code, http, message = "credentials_expired", 401, "Google rejected the credentials. Reconnect Google in the dashboard."
    elif has("RESOURCE_EXHAUSTED") or has("quotaError") or has("RESOURCE_TEMPORARILY_EXHAUSTED") or status == 429:
        code, http, message = "google_rate_limited", 429, "Google Ads API rate or quota limit reached. Wait and try again."
    elif validate_only:
        code, http, message = "validation_failed", 422, "Google's validate-only check found problems with this plan."
    elif 400 <= status < 500:
        http = 404 if status == 404 else 400
    if code in ("google_api_error", "validation_failed") and details:
        d = details[0]
        message = f"{message} Google says: {d['message']}" + (f" (field: {d['field_path']})" if d.get("field_path") else "")
        if d.get("field_path", "").endswith(".location") and "UNKNOWN" in d.get("code", ""):
            message += " This location cannot be targeted as sent: pick a City, Region or Country ID from keyword_planner_geo_search."
        if "assetLinkError.UNSUPPORTED_FIELD_TYPE" in d.get("code", ""):
            message += (" If this is an image for Search ads, the account is probably not eligible yet: Google asks for an account at least 60 days old, a good "
                        "policy history, an active campaign with active text ads, and Search spend in the last 30 days.")
    if not details and fallback_message:
        details = [{"message": fallback_message[:300]}]
    return NovaError(code, message, http, details or None, request_id)


# ------------------------------------------------------------------ real implementation
# Clients, credentials and gRPC services are cached per (Google sign-in, login-customer-id) and reused by every request.
# A new client per tool call opened new gRPC channels with their own auth threads; on shared hosting parallel calls hit
# the thread limit ("pthread_create failed"), the auth thread never ran, and Google got requests with no credentials
# (401 CREDENTIALS_MISSING).
_CLIENTS: dict[tuple, dict[str, Any]] = {}
_LOCK = threading.Lock()


def _plain_names(v: Any) -> Any:
    """Google's Python library renames fields that clash with Python names (type -> type_); GAQL and this app say type."""
    if isinstance(v, dict):
        return {k.rstrip("_"): _plain_names(x) for k, x in v.items()}
    return [_plain_names(x) for x in v] if isinstance(v, list) else v


class GoogleAdsApi:
    """One instance per (Google connection, login-customer-id)."""

    def __init__(self, refresh_token: str, login_customer_id: str | None = None, meter: Callable[[str], None] | None = None,
                 on_auth_failure: Callable[[str], None] | None = None):
        from google.ads.googleads.client import GoogleAdsClient
        from google.oauth2.credentials import Credentials

        s = get_settings()
        key = (hashlib.sha256(refresh_token.encode()).hexdigest(), login_customer_id, s.google_ads_api_version)
        with _LOCK:
            entry = _CLIENTS.get(key)
            if entry is None:
                creds = Credentials(token=None, refresh_token=refresh_token, client_id=s.google_client_id, client_secret=s.google_client_secret,
                                    token_uri="https://oauth2.googleapis.com/token")
                client = GoogleAdsClient(credentials=creds, developer_token=s.google_ads_developer_token or None,
                                         login_customer_id=login_customer_id, version=s.google_ads_api_version, use_proto_plus=True)
                entry = _CLIENTS[key] = {"creds": creds, "client": client, "services": {}, "lock": threading.Lock()}
        self._entry, self._creds, self._client = entry, entry["creds"], entry["client"]
        self._meter = meter or (lambda _m: None)
        self._on_auth_failure = on_auth_failure or (lambda _m: None)
        self._refresh_token, self._login = refresh_token, login_customer_id

    def with_login(self, login_customer_id: str | None) -> "GoogleAdsApi":
        """Same Google sign-in, different login-customer-id header (manager route)."""
        if login_customer_id == self._login:
            return self
        return GoogleAdsApi(self._refresh_token, login_customer_id, self._meter, self._on_auth_failure)

    # -- helpers
    def _ensure_token(self, force: bool = False) -> None:
        from google.auth.transport.requests import Request
        with self._entry["lock"]:
            if force or not self._creds.valid:
                self._creds.refresh(Request())  # RefreshError is handled by _run

    def _service(self, name: str) -> Any:
        with _LOCK:
            svc = self._entry["services"].get(name)
            if svc is None:
                svc = self._entry["services"][name] = self._client.get_service(name)
            return svc

    @staticmethod
    def _to_dict(message: Any, snake: bool = False) -> dict:
        from google.protobuf import json_format
        pb = type(message).pb(message) if hasattr(type(message), "pb") else message
        out = json_format.MessageToDict(pb, preserving_proto_field_name=snake)
        return _plain_names(out) if snake else out

    def _request(self, type_name: str, body: dict) -> Any:
        from google.protobuf import json_format
        req = self._client.get_type(type_name)
        try:
            json_format.ParseDict(body, type(req).pb(req), ignore_unknown_fields=False)
        except json_format.ParseError as e:
            raise NovaError("invalid_payload", "The request contains a field or value the Google Ads API does not accept.", 400,
                            [{"message": str(e)[:300]}]) from e
        return req

    def _run(self, fn: Callable[[], Any], *, mutating: bool = False, validate_only: bool = False) -> Any:
        from google.ads.googleads.errors import GoogleAdsException
        from google.api_core import exceptions as gex
        from google.auth.exceptions import RefreshError

        self._meter("google_ads_calls")
        attempts = 2 if mutating else 4  # the 2nd try of a change is used only after an authentication rejection
        force_token = False
        for attempt in range(attempts):
            try:
                self._ensure_token(force=force_token)
                return fn()
            except GoogleAdsException as e:
                err = map_google_failure(self._to_dict(e.failure), status=_grpc_status(e.error), validate_only=validate_only,
                                         request_id=e.request_id)
                if err.code == "google_rate_limited" and not mutating and attempt < attempts - 1:
                    time.sleep(min(30, 2 ** attempt * 2))
                    continue
                if err.code == "credentials_expired":
                    self._on_auth_failure(err.code)
                raise err from e
            except RefreshError as e:
                self._on_auth_failure("invalid_grant")
                raise NovaError("credentials_expired", "Google refused the stored refresh token (revoked or expired). Reconnect Google in the dashboard.", 401) from e
            except (gex.DeadlineExceeded, gex.ServiceUnavailable, gex.InternalServerError, gex.ResourceExhausted, gex.Aborted) as e:
                if mutating and not validate_only:
                    raise NovaError("outcome_unknown", "Google did not return a conclusive response after the change was sent. "
                                    "Reconcile before any retry; nothing was retried automatically.", 504) from e
                if attempt < attempts - 1:
                    time.sleep(min(30, 2 ** attempt * 2))
                    continue
                code = "validation_unavailable" if validate_only else "google_unreachable"
                raise NovaError(code, "Could not reach the Google Ads API (timeout or transient error).", 504) from e
            except AttributeError as e:
                # google-ads' logging interceptor raises this ('_FailureOutcome' has no 'get_cache') when a streaming
                # call fails before its first response, hiding the real transient gRPC failure.
                if "get_cache" not in str(e) or mutating:
                    raise
                if attempt < attempts - 1:
                    time.sleep(min(30, 2 ** attempt * 2))
                    continue
                raise NovaError("google_unreachable", "Could not reach the Google Ads API (timeout or transient error).", 504) from e
            except gex.Unauthenticated as e:
                # Google rejected the request before running it, so one retry with a fresh token is safe even for changes.
                if not force_token:
                    force_token = True
                    continue
                self._on_auth_failure("credentials_expired")
                raise NovaError("credentials_expired", "Google rejected the credentials. Reconnect Google in the dashboard.", 401) from e
            except gex.GoogleAPICallError as e:
                raise NovaError("google_api_error", "Google returned an error.", 502, [{"message": str(e)[:300]}]) from e
        raise NovaError("google_unreachable", "Google Ads API retries exhausted.", 504)

    # -- API
    def list_accessible_customers(self) -> list[str]:
        svc = self._service("CustomerService")
        res = self._run(lambda: svc.list_accessible_customers())
        return [n.split("/")[-1] for n in res.resource_names]

    def search(self, customer_id: str, query: str, limit: int, login_customer_id: str | None = None) -> SearchResult:
        if login_customer_id and login_customer_id != self._login:
            return self.with_login(login_customer_id).search(customer_id, query, limit)
        svc = self._service("GoogleAdsService")
        # Ask for one extra row so truncation is detected instead of guessed.
        q = re.sub(r"\bLIMIT\s+(\d+)\s*$", lambda m: f"LIMIT {int(m.group(1)) + 1}" if int(m.group(1)) == limit else m.group(0), query.strip(), flags=re.I)
        if not re.search(r"\bPARAMETERS\b", q, re.I):
            q += " PARAMETERS omit_unselected_resource_names=true"

        def go() -> SearchResult:
            rows: list[dict] = []
            request_id = None
            for batch in svc.search_stream(customer_id=customer_id, query=q):
                request_id = request_id or getattr(batch, "request_id", None)
                for row in batch.results:
                    rows.append(self._to_dict(row, snake=True))
                    if len(rows) > limit:
                        return SearchResult(rows[:limit], True, request_id)
            return SearchResult(rows, False, request_id)

        return self._run(go)

    def mutate(self, customer_id: str, operations: list[dict], validate_only: bool, partial_failure: bool = False) -> dict:
        svc = self._service("GoogleAdsService")
        req = self._request("MutateGoogleAdsRequest", {"customerId": customer_id, "mutateOperations": operations,
                                                       "validateOnly": validate_only, "partialFailure": partial_failure})
        res = self._run(lambda: svc.mutate(request=req, retry=None, timeout=120), mutating=True, validate_only=validate_only)
        return self._to_dict(res)

    def recommendations(self, customer_id: str, action: str, resource_names: list[str]) -> dict:
        svc = self._service("RecommendationService")
        if action == "apply":
            req = self._request("ApplyRecommendationRequest", {"customerId": customer_id, "partialFailure": False,
                                                               "operations": [{"resourceName": r} for r in resource_names]})
            res = self._run(lambda: svc.apply_recommendation(request=req, retry=None, timeout=120), mutating=True)
        else:
            req = self._request("DismissRecommendationRequest", {"customerId": customer_id, "partialFailure": False,
                                                                 "operations": [{"resourceName": r} for r in resource_names]})
            res = self._run(lambda: svc.dismiss_recommendation(request=req, retry=None, timeout=120), mutating=True)
        return self._to_dict(res)

    _CALLS = {
        ("KeywordPlanIdeaService", "generate_keyword_ideas"): "GenerateKeywordIdeasRequest",
        ("KeywordPlanIdeaService", "generate_keyword_historical_metrics"): "GenerateKeywordHistoricalMetricsRequest",
        ("KeywordPlanIdeaService", "generate_keyword_forecast_metrics"): "GenerateKeywordForecastMetricsRequest",
        ("KeywordPlanIdeaService", "generate_ad_group_themes"): "GenerateAdGroupThemesRequest",
        ("GeoTargetConstantService", "suggest_geo_target_constants"): "SuggestGeoTargetConstantsRequest",
        ("GoogleAdsFieldService", "search_google_ads_fields"): "SearchGoogleAdsFieldsRequest",
        ("ReachPlanService", "list_plannable_locations"): "ListPlannableLocationsRequest",
    }

    def call(self, service: str, method: str, request: dict, max_results: int = 1000) -> dict:
        """Read-only non-GAQL methods. Only the allowlisted methods above can be called."""
        type_name = self._CALLS.get((service, method))
        if not type_name:
            raise NovaError("unsupported_method", f"{service}.{method} is not exposed.", 400)
        svc = self._service(service)
        req = self._request(type_name, request)

        def go() -> dict:
            res = getattr(svc, method)(request=req)
            if hasattr(res, "pages") or (hasattr(res, "__iter__") and not hasattr(res, "_pb") and type(res).__name__.endswith("Pager")):
                results = []
                for item in res:
                    results.append(self._to_dict(item))
                    if len(results) >= max_results:
                        break
                return {"results": results, "truncated": len(results) >= max_results}
            return self._to_dict(res)

        return self._run(go)


def _grpc_status(error: Any) -> int:
    try:
        code = error.code().name  # grpc.StatusCode
    except Exception:  # noqa: BLE001
        return 400
    return {"UNAUTHENTICATED": 401, "PERMISSION_DENIED": 403, "NOT_FOUND": 404, "RESOURCE_EXHAUSTED": 429,
            "INVALID_ARGUMENT": 400, "INTERNAL": 500, "UNAVAILABLE": 503}.get(code, 400)
