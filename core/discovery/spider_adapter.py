"""
Agent389 v16 — core/discovery/spider_adapter.py
==================================================
Replaces v15's ExternalEndpointLoader.load(), which normalized spider
entries (static-asset filtering, method correction, param extraction —
all of which were fine and are KEPT here) but then handed every single
normalized entry to the scanner with no LDAP-relevance gate. This module
adds exactly one new step: every normalized entry is run through
prescore.score_endpoint() before being accepted, and LOW-tier entries are
retained but budget-capped rather than either being dropped (false-negative
risk) or scanned at full budget (the "blindly check all spider findings"
anti-pattern the user explicitly flagged).

Now Stage 1's ONLY discovery path (core/discovery/crawler.py's internal
PriorityCrawler is gone -- see spider_client.py). load_spider_file() is
called both on the JSON file core/discovery/spider_client.run_spider()
produces from the now-mandatory `hellhound-spider` run, and, unchanged,
on an operator-supplied --endpoints-file. Same function, same format
detection, same prescore gate either way.

Field mapping below was checked against a real `hellhound-spider` v14.6
JSON report (`spider <target> -f json -o out.json` against
tests/vulnerable_app.py), not inferred from its README alone. Confirmed
from that run:
  - top-level shape is {"meta": {"tool", "target"}, "summary": {...},
    "endpoints": [...], plus 20+ sibling sections (secrets, cors_issues,
    waf_findings, tech_stack, graphql, oauth_findings, ...) that Agent389
    does not currently read -- only "endpoints" feeds this pipeline. That
    richer report is available for a future enhancement; pulling it in is
    out of scope for "replace the crawler with this discovery source".
  - each endpoints[] entry's "params" is a flat list of bare names (no
    values) merged across query/form/js/openapi/runtime -- handled by the
    existing list-of-strings branch in _normalize_entry() below.
  - hidden/required/file-upload form-field metadata is NOT in a
    "hidden_params" key (that key doesn't exist in hellhound-spider's
    schema) -- it's in a separate "form_fields_detail" list of
    {name, type, hidden, file, required, value} dicts. _normalize_entry()
    now reads that list explicitly (see below) so a hidden field is still
    tracked as hidden downstream, same as the removed internal crawler did
    from raw HTML <input type="hidden">.
  - the real target URL is under raw["meta"]["target"], not a top-level
    "target" key -- _parse_endpoints_key() below checks both.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, urlunparse

from core.models import Endpoint, ParamLocation, ParameterInfo, RejectedEndpoint
from core.discovery.prescore import score_endpoint, triage_endpoints

_STATIC_EXT_RE = re.compile(r"\.(?:css|js|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|map|pdf)$", re.I)
_MEDIA_PATH_RE = re.compile(r"/(?:static|assets|media|images?|fonts?)/", re.I)
_SKIP_PATH_RE  = re.compile(r"/(?:favicon\.ico|\.well-known)(?:/|$)", re.I)
_VALID_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


class SpiderLoadError(Exception):
    pass


# ---------------------------------------------------------------------------
# Format detection + per-format parsers (IMPLEMENTATION.md 6.1.1.B: "Each
# format must be implemented as a separate parser; do not assume all crawler
# outputs are interchangeable"). Each parser returns (raw_entries,
# format_label, target_url) — the shared normalization/rejection pass below
# is the same for all formats because the *fields* it reads are common, but
# which raw entries it's handed is format-specific and kept separate here.
# ---------------------------------------------------------------------------

def _parse_bare_array(raw: list, fallback_target: Optional[str]) -> Tuple[List[Any], str, Optional[str]]:
    return raw, "spider:array", fallback_target


def _parse_endpoints_key(raw: dict, fallback_target: Optional[str]) -> Optional[Tuple[List[Any], str, Optional[str]]]:
    meta = raw.get("meta") if isinstance(raw.get("meta"), dict) else {}
    target_url = (
        raw.get("target") or raw.get("base_url") or raw.get("url")
        or meta.get("target") or meta.get("base_url") or meta.get("url")  # hellhound-spider: target lives under "meta"
        or fallback_target
    )
    entries = raw.get("endpoints") or raw.get("urls") or raw.get("results") or raw.get("items")
    if entries and isinstance(entries, list):
        return entries, "spider:endpoints_key", target_url
    return None


def _parse_openapi_lite(raw: dict, fallback_target: Optional[str]) -> Optional[Tuple[List[Any], str, Optional[str]]]:
    if "paths" not in raw or not isinstance(raw["paths"], dict):
        return None
    target_url = raw.get("target") or raw.get("base_url") or raw.get("url") or fallback_target
    entries: List[Any] = []
    for path_str, methods in raw["paths"].items():
        if not isinstance(methods, dict):
            continue
        for method_key, details in methods.items():
            if method_key.upper() not in _VALID_METHODS:
                continue
            params = {}
            if isinstance(details, dict):
                for p in details.get("parameters", []):
                    if isinstance(p, dict) and "name" in p:
                        params[p["name"]] = str(p.get("example", "") or "")
            base = (target_url or "").rstrip("/")
            entries.append({
                "url": base + path_str, "method": method_key.upper(),
                "params": params, "source": "openapi",
            })
    return entries, "spider:openapi", target_url


def _parse_flat_dict(raw: dict, fallback_target: Optional[str]) -> Tuple[List[Any], str, Optional[str]]:
    target_url = raw.get("target") or raw.get("base_url") or raw.get("url") or fallback_target
    entries: List[Any] = []
    for k, v in raw.items():
        if k in ("target", "base_url", "url", "meta", "info", "version", "scan_id"):
            continue
        if isinstance(v, str) and (v.startswith("/") or v.startswith("http")):
            entries.append({"url": v, "_label": k})
        elif isinstance(v, dict) and "url" in v:
            entries.append(v)
    return entries, "spider:flat_dict", target_url


def _detect_and_parse(raw: Any, fallback_target: Optional[str]) -> Tuple[List[Any], str, Optional[str]]:
    if isinstance(raw, list):
        return _parse_bare_array(raw, fallback_target)
    if isinstance(raw, dict):
        result = _parse_endpoints_key(raw, fallback_target)
        if result is not None:
            return result
        result = _parse_openapi_lite(raw, fallback_target)
        if result is not None:
            return result
        return _parse_flat_dict(raw, fallback_target)
    return [], "spider:unknown", fallback_target


def load_spider_file(
    path: str, fallback_target: Optional[str] = None
) -> Tuple[List[Endpoint], List[RejectedEndpoint]]:
    """
    Loads and normalizes a spider JSON file, then runs every accepted entry
    through the LDAP-relevance prescore gate. Returns
    (triaged_endpoints, rejected_endpoints) — rejections are explicit and
    carry a reason rather than being silently dropped
    (IMPLEMENTATION.md 6.1.1.B steps 5/6: reject unsupported methods and
    malformed URLs; apply scope validation to every imported endpoint).

    Accepted formats, each via its own parser (see above):
      A) {"target": ..., "endpoints": [...]}  (or urls[]/results[]/items[])
      B) bare array [...]
      C) flat {label: path} dict
      D) OpenAPI-lite {"paths": {...}}
    """
    if not os.path.isfile(path):
        raise SpiderLoadError(f"spider file not found: {path}")

    with open(path, encoding="utf-8") as fh:
        raw_text = fh.read().strip()
    if not raw_text:
        raise SpiderLoadError(f"spider file is empty: {path}")

    try:
        raw = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise SpiderLoadError(f"JSON parse error at line {exc.lineno}: {exc.msg}") from exc

    raw_entries, format_label, target_url = _detect_and_parse(raw, fallback_target)

    if not raw_entries:
        raise SpiderLoadError(
            "no endpoints found in spider JSON (checked endpoints[]/urls[]/paths{}/flat-dict shapes)"
        )

    normalized: Dict[tuple, Endpoint] = {}
    rejected: List[RejectedEndpoint] = []

    for raw_ep in raw_entries:
        ep, reject_reason = _normalize_entry(raw_ep, target_url, format_label)
        if ep is None:
            if reject_reason:
                rejected.append(RejectedEndpoint(
                    url=str(raw_ep.get("url") or raw_ep.get("path") or raw_ep) if isinstance(raw_ep, dict) else str(raw_ep),
                    method=str(raw_ep.get("method", "GET")) if isinstance(raw_ep, dict) else "GET",
                    reason=reject_reason, source=format_label,
                ))
            continue
        key = (_norm_url(ep.url), ep.method)
        if key in normalized:
            existing = normalized[key]
            existing.default_params.update(ep.default_params)
            existing.parameter_info.extend(
                pi for pi in ep.parameter_info if pi.name not in {e.name for e in existing.parameter_info}
            )
            for p in ep.priority_params:
                if p not in existing.priority_params:
                    existing.priority_params.append(p)
        else:
            normalized[key] = ep

    if not normalized and not rejected:
        raise SpiderLoadError(
            f"all {len(raw_entries)} spider entries were filtered out "
            f"(static assets / skip-paths / no valid URL)"
        )

    _union_params_across_method_siblings(normalized)

    scored = [score_endpoint(ep) for ep in normalized.values()]
    return triage_endpoints(scored), rejected


def _union_params_across_method_siblings(normalized: Dict[tuple, Endpoint]) -> None:
    """Copies every param name discovered under ANY HTTP method at a given
    path onto every OTHER method sibling at that same path (same path,
    different normalized[key] entries since key includes method).

    hellhound-spider classifies an HTML <form> with no explicit method=
    attribute as POST by heuristic, rather than the HTML-spec default of
    GET -- confirmed live against tests/vulnerable_app.py, whose /search
    route is GET-only (a direct POST returns 405), yet hellhound-spider
    still emitted a POST "/search" entry carrying the real "q" param while
    the correct GET "/search" entry it also emitted carried none, so the
    actually-testable surface was discovered with zero params attached.

    There is no field in hellhound-spider's report that reliably tells
    apart "this method was guessed wrong" from "this method is the form's
    real, declared method": observed_status is empty for most form-derived
    entries either way, confirmed by comparing /search's wrong POST guess
    against /login's legitimate POST (which has the exact same empty
    observed_status, since hellhound-spider doesn't itself submit either
    form). So rather than guessing which method sibling is "the real one"
    and dropping the other, every param name found under any sibling is
    copied onto every other sibling at that path -- additive, never a
    delete.

    This is safe because core/http_client.py's HTTPClient.send() picks its
    transport (query string vs. form body) purely from ep.method, not from
    a param's recorded location: a method that genuinely ignores a copied
    param (e.g. GET /login ignoring a query-string username/password,
    since vulnerable_app.py's GET handler returns a static page regardless
    of query string) produces a stable, non-vulnerable baseline and no
    finding -- this does not fabricate false positives, it only adds a
    few extra, mostly-inert probes to the endpoints that are not the
    "real" method, in exchange for not silently missing the ones that are.
    """
    by_path: Dict[str, List[Endpoint]] = {}
    for ep in normalized.values():
        by_path.setdefault(_norm_url(ep.url), []).append(ep)

    for siblings in by_path.values():
        if len(siblings) < 2:
            continue
        union_names = set()
        for ep in siblings:
            union_names.update(ep.params)
        if all(set(ep.params) == union_names for ep in siblings):
            continue  # every sibling already has the full param set -- nothing to copy

        donor_info_by_name: Dict[str, ParameterInfo] = {}
        donor_default_by_name: Dict[str, str] = {}
        for ep in siblings:
            for pi in ep.parameter_info:
                donor_info_by_name.setdefault(pi.name, pi)
            for k, v in ep.default_params.items():
                donor_default_by_name.setdefault(k, v)

        for ep in siblings:
            missing = union_names - set(ep.params)
            if not missing:
                continue
            location = ParamLocation.QUERY if ep.method == "GET" else ParamLocation.FORM
            for name in missing:
                ep.params.append(name)
                if name in donor_default_by_name:
                    ep.default_params[name] = donor_default_by_name[name]
                donor_pi = donor_info_by_name.get(name)
                ep.parameter_info.append(ParameterInfo(
                    name=name, location=location,
                    sample_value=(donor_pi.sample_value if donor_pi else ""),
                    hidden=(donor_pi.hidden if donor_pi else False),
                ))


def _norm_url(url: str) -> str:
    uuid_re = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
    p = urlparse(url)
    segs = p.path.split("/")
    return "/".join("{id}" if (s.isdigit() or uuid_re.match(s)) else s for s in segs)


def _normalize_entry(
    raw_ep: Any, target_url: Optional[str], format_label: str
) -> Tuple[Optional[Endpoint], Optional[str]]:
    """Returns (endpoint_or_none, rejection_reason_or_none). A None
    endpoint with a None reason means "silently irrelevant" (static
    asset, 404 observed by the external tool) rather than a scope/format
    failure — those two cases are kept distinct so callers can report
    real rejections without drowning them in asset-filtering noise."""
    if not isinstance(raw_ep, dict):
        return None, f"spider entry is not an object: {raw_ep!r}"

    url = (raw_ep.get("url") or raw_ep.get("endpoint") or raw_ep.get("path") or "").strip()
    if not url:
        return None, "spider entry has no url/endpoint/path field"
    if not url.startswith("http"):
        base = (target_url or "").rstrip("/")
        if not base:
            return None, f"relative path {url!r} with no target/base_url to resolve against"
        if not url.startswith("/"):
            url = "/" + url
        url = base + url

    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return None, f"malformed URL after resolution: {url!r}"

    path = parsed.path
    if _STATIC_EXT_RE.search(path) or _MEDIA_PATH_RE.search(path) or _SKIP_PATH_RE.search(path):
        return None, None  # static asset — not a rejection, just irrelevant

    url_clean = urlunparse(parsed._replace(query="", fragment=""))

    raw_method = raw_ep.get("method") or raw_ep.get("methods") or "GET"
    if isinstance(raw_method, list):
        raw_method = raw_method[0] if raw_method else "GET"
    method = str(raw_method).upper().strip()
    if method not in _VALID_METHODS:
        return None, f"unsupported HTTP method from spider entry: {raw_method!r}"

    raw_status = raw_ep.get("observed_status") or raw_ep.get("response_status") or raw_ep.get("status_code") or []
    if isinstance(raw_status, list):
        raw_status = raw_status[0] if raw_status else 0
    status = int(raw_status) if raw_status else 0
    if status in (404, 410, 400):
        return None, None  # external tool already observed this as dead — irrelevant, not rejected

    body_location = ParamLocation.QUERY if method == "GET" else ParamLocation.FORM

    params: Dict[str, str] = {}
    param_info: List[ParameterInfo] = []
    raw_params = raw_ep.get("params") or raw_ep.get("parameters") or {}
    if isinstance(raw_params, dict):
        for k, v in raw_params.items():
            params[str(k)] = str(v)
            param_info.append(ParameterInfo(name=str(k), location=body_location, sample_value=str(v)))
    elif isinstance(raw_params, list):
        for item in raw_params:
            if isinstance(item, dict) and "name" in item:
                name, value = str(item["name"]), str(item.get("value", ""))
                params[name] = value
                param_info.append(ParameterInfo(name=name, location=body_location, sample_value=value))
            elif isinstance(item, str):
                params[item] = ""
                param_info.append(ParameterInfo(name=item, location=body_location))

    qs = parsed.query
    if qs:
        for pair in qs.split("&"):
            if "=" in pair:
                k, v = pair.split("=", 1)
                params.setdefault(k, v)
                if k not in {p.name for p in param_info if p.location == ParamLocation.QUERY}:
                    param_info.append(ParameterInfo(name=k, location=ParamLocation.QUERY, sample_value=v))

    hidden = {}
    raw_hidden = raw_ep.get("hidden_params") or {}
    if isinstance(raw_hidden, dict):
        for k, v in raw_hidden.items():
            hidden[str(k)] = str(v)
            param_info.append(ParameterInfo(name=str(k), location=body_location, sample_value=str(v), hidden=True))

    # hellhound-spider does not emit "hidden_params" (confirmed against a
    # live v14.6 report) -- its hidden/required/file-type metadata lives in
    # "form_fields_detail" instead: [{"name","type","hidden","file",
    # "required","value"}, ...]. Fold the hidden ones in here so a field
    # the removed internal crawler would have flagged via <input
    # type="hidden"> still ends up hidden=True downstream, not silently
    # merged into the plain visible param_info entries already built above.
    raw_field_detail = raw_ep.get("form_fields_detail")
    if isinstance(raw_field_detail, list):
        for fld in raw_field_detail:
            if not isinstance(fld, dict) or not fld.get("hidden"):
                continue
            name = str(fld.get("name") or "")
            if not name:
                continue
            value = str(fld.get("value") or "")
            hidden[name] = value
            params.pop(name, None)  # was recorded as a plain visible param above; it is not
            param_info = [pi for pi in param_info if not (pi.name == name and not pi.hidden)]
            param_info.append(ParameterInfo(name=name, location=body_location, sample_value=value, hidden=True))

    auth_required = bool(raw_ep.get("auth_required")) or _is_auth_redirect(raw_ep)
    content_type = "json" if isinstance(raw_ep.get("params"), dict) and raw_ep.get("content_type") == "json" else \
        str(raw_ep.get("content_type") or "")

    # default_params must hold ONLY params the spider actually captured a
    # real value for -- NOT a blind copy of `params` (whose values are ""
    # placeholders whenever the source format only reports bare param
    # NAMES, which is exactly hellhound-spider's "params": [...] shape;
    # see this module's docstring). core/http_client.py's reference_value()
    # already guards this correctly (`if ... and ep.default_params[name]`),
    # but core/detection_pipeline.py's companion-identity-field lookup
    # (`p not in ep.default_params`) checks key PRESENCE, not truthiness --
    # an empty-string placeholder key there silently disabled
    # --allow-username-guessing's entire companion-field pairing for every
    # hellhound-spider-discovered login form, since "username" looked like
    # it already had a known value when it didn't. Confirmed as a real
    # false-negative via tests/test_full_integration.py before this fix:
    # the /login CONFIRMED auth-bypass finding did not fire at all with
    # live hellhound-spider-discovered endpoints, only with the old
    # internal crawler's output (which never populated default_params for
    # a field it hadn't observed an actual value for).
    default_params = {k: v for k, v in params.items() if v}

    return Endpoint(
        url=url_clean, method=method, params=list(params.keys()),
        default_params=default_params, hidden_params=hidden, parameter_info=param_info,
        content_type=content_type, source=format_label, auth_required=auth_required,
    ), None


def _is_auth_redirect(raw_ep: Dict[str, Any]) -> bool:
    statuses = raw_ep.get("observed_status") or raw_ep.get("response_status") or []
    if isinstance(statuses, int):
        statuses = [statuses]
    return isinstance(statuses, list) and len(statuses) > 0 and all(s == 302 for s in statuses)
