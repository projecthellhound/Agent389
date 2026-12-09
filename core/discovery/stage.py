"""
Agent389 — core/discovery/stage.py
===================================
Stage 1 — Reconnaissance (IMPLEMENTATION.md section 6.1). Ties together
the (now mandatory, pip-installed) hellhound-spider discovery run, an
optional operator-supplied --endpoints-file, and the scope gate into one
call that produces the DiscoveryResult shape specified in 6.1.4, instead of
leaving each orchestrator caller to re-implement the merge/scope/report
sequence itself.

core/discovery/crawler.py (the internal PriorityCrawler/crawl_target that
used to run unconditionally, pre-scope-filtered, on every Stage 1) has been
removed. hellhound-spider -- a real pip dependency (requirements.txt /
setup.py install_requires), not a vendored file under core/ -- replaces it
as the sole active discovery engine; see core/discovery/spider_client.py
for the subprocess invocation and core/discovery/spider_adapter.py for why
its JSON report needs no new parsing path (it goes through the exact same
load_spider_file() an operator-supplied --endpoints-file already used).

Gate 1 (IMPLEMENTATION.md): proceed only when the target is authorized,
the inventory is normalized, every queued endpoint has passed scope
validation, and the scan budget is available. This module enforces the
scope-validation part directly; target authorization and budget
remain the caller's/ScanConfig's responsibility (see core/discovery/scope.py
docstring for why the full authorization-manifest model isn't built here).
"""

from __future__ import annotations

import os
from typing import List, Optional

import requests

from core.models import DiscoveryResult, Endpoint
from core.discovery.spider_client import run_spider, SpiderRunConfig, SpiderUnavailableError
from core.discovery.spider_adapter import load_spider_file, SpiderLoadError
from core.discovery.normalizer import merge_sources, build_discovery_result
from core.discovery.scope import ScopePolicy, apply_scope


# hellhound-spider runs both an async HTTP engine and (when the `spa` extra
# + Playwright/Chromium are installed) a headless-browser engine in
# parallel, so the SPA blind spot that justified this fallback under the
# old internal crawler (zero <form>/<a href> in a client-rendered shell's
# raw HTML -> crawl terminates having found nothing, indistinguishable from
# "genuinely nothing here") is substantially narrower now. It is not zero,
# though: a target can still legitimately produce zero in-scope endpoints
# when hellhound-spider itself is unavailable in this environment (see
# SpiderUnavailableError below), when the `spa` extra isn't installed and
# the target IS a client-rendered SPA shell, or when the target genuinely
# has no discoverable form/search surface. The v15 monolith's bounded
# fallback probe -- a short, curated set of near-universal LDAP-relevant
# parameter names, clearly labeled so nothing downstream mistakes these for
# confirmed real parameters -- is kept for exactly those residual cases,
# with messaging updated below to not overstate the old crawler-specific
# limitation.
_FALLBACK_AUTH_PARAMS = ["username", "password", "email", "login", "uid"]
_FALLBACK_SEARCH_PARAMS = ["search", "q", "query", "filter", "cn"]


def _fallback_probe_endpoints(target: str) -> List[Endpoint]:
    return [
        Endpoint(url=target, method="POST", params=list(_FALLBACK_AUTH_PARAMS), source="fallback_probe"),
        Endpoint(url=target, method="GET", params=list(_FALLBACK_SEARCH_PARAMS), source="fallback_probe"),
    ]


def run_reconnaissance_stage(
    target: str,
    scope_policy: Optional[ScopePolicy] = None,
    endpoints_file: Optional[str] = None,
    crawl_page_limit: int = 200,
    crawl_depth_limit: int = 6,
    timeout: float = 8.0,
    render_backend: Optional[str] = None,
    session: Optional[requests.Session] = None,
    spider_concurrency: int = 12,
    spider_max_runtime: float = 1800.0,
    spider_extra_args: Optional[List[str]] = None,
) -> DiscoveryResult:
    """Runs Stage 1 end-to-end and returns a DiscoveryResult.

    scope_policy defaults to "only the operator-supplied target host" when
    not given — callers that need additional in-scope hosts must pass an
    explicit ScopePolicy rather than relying on an implicit broader default.

    crawl_page_limit is accepted for CLI/ScanConfig backward compatibility
    but is a no-op here -- hellhound-spider has no page-count cap of its
    own (only --depth and --max-runtime), and this module does not invent
    a flag the installed tool doesn't document. crawl_depth_limit maps
    directly onto hellhound-spider's --depth.

    render_backend controls whether hellhound-spider's own headless-
    browser engine runs: None or "playwright" (the historical "on" value
    from when this selected the old internal crawler's optional Playwright
    adapter) leaves it enabled; any other value (e.g. "static" or "none")
    passes --no-playwright, which is also the only sane choice if the
    `hellhound-spider[spa]` extra / a Chromium binary are not installed in
    this environment -- hellhound-spider degrades to HTTP-only crawling on
    its own when asked to, so this module doesn't need to detect that
    itself.

    session, when given, has its cookies/extra_headers (set by
    HTTPClient from ScanConfig.extra_headers) translated into
    --cookie/--auth/--header flags for the spider subprocess -- this is
    how an operator-supplied session cookie or bearer token reaches
    hellhound-spider, since it runs out-of-process and cannot share a
    requests.Session object directly. Stage 3+4 still uses the same
    session for its own HTTP requests, so a target that only renders its
    real content for an authenticated session looks the same to both.
    """
    coverage_notes: List[str] = []
    crawl_statistics: dict = {}

    policy = scope_policy or ScopePolicy(primary_target=target)

    spider_cookie: Optional[str] = None
    spider_auth: Optional[str] = None
    spider_headers: List[str] = []
    if session is not None:
        cookie_str = "; ".join(f"{k}={v}" for k, v in session.cookies.get_dict().items())
        spider_cookie = cookie_str or None
        for name, value in session.headers.items():
            if name.lower() == "authorization":
                spider_auth = value
            elif name.lower() not in ("cookie", "user-agent", "accept", "accept-encoding", "connection"):
                spider_headers.append(f"{name}: {value}")

    spider_eps: List[Endpoint] = []
    spider_run_path: Optional[str] = None
    try:
        spider_run_path = run_spider(
            target,
            SpiderRunConfig(
                depth=crawl_depth_limit,
                concurrency=spider_concurrency,
                timeout=timeout,
                max_runtime=spider_max_runtime,
                use_playwright=(render_backend is None or render_backend == "playwright"),
                cookie=spider_cookie,
                auth_header=spider_auth,
                extra_headers=spider_headers,
                extra_args=list(spider_extra_args or []),
            ),
        )
        spider_eps, spider_run_rejected = load_spider_file(spider_run_path, fallback_target=target)
        crawl_statistics["spider_raw_count"] = len(spider_eps)
        crawl_statistics["spider_rejected_count"] = len(spider_run_rejected)
        if spider_run_rejected:
            coverage_notes.append(
                f"hellhound-spider run rejected {len(spider_run_rejected)} entr"
                f"{'y' if len(spider_run_rejected) == 1 else 'ies'} (malformed URL / unsupported method)"
            )
    except SpiderUnavailableError as exc:
        coverage_notes.append(f"hellhound-spider run failed: {exc}")
        spider_run_rejected = []
    except SpiderLoadError as exc:
        coverage_notes.append(f"hellhound-spider produced a report that failed to parse: {exc}")
        spider_run_rejected = []
    finally:
        if spider_run_path and os.path.isfile(spider_run_path):
            try:
                os.unlink(spider_run_path)
            except OSError:
                pass

    supplemental_eps: List[Endpoint] = []
    supplemental_rejected: List = []
    if endpoints_file:
        try:
            supplemental_eps, supplemental_rejected = load_spider_file(endpoints_file, fallback_target=target)
            crawl_statistics["supplemental_endpoints_file_count"] = len(supplemental_eps)
            crawl_statistics["supplemental_rejected_count"] = len(supplemental_rejected)
            if supplemental_rejected:
                coverage_notes.append(
                    f"--endpoints-file import rejected {len(supplemental_rejected)} entr"
                    f"{'y' if len(supplemental_rejected) == 1 else 'ies'} (malformed URL / unsupported method)"
                )
        except SpiderLoadError as exc:
            coverage_notes.append(f"--endpoints-file load failed: {exc}")

    merged = merge_sources(spider_eps, supplemental_eps)

    approved, scope_rejected = apply_scope(merged, policy)
    all_rejected = list(spider_run_rejected) + list(supplemental_rejected) + list(scope_rejected)

    if not approved:
        coverage_notes.append(
            "discovery produced zero in-scope endpoints from hellhound-spider / --endpoints-file — "
            "falling back to a bounded probe of the target root with common LDAP-relevant "
            "parameter names (source=fallback_probe). hellhound-spider runs its own headless-"
            "browser engine when the `spa` extra + a browser binary are installed, so a pure "
            "client-rendered SPA shell is better covered than it was under the old internal "
            "crawler -- but a genuinely formless target, a target unreachable from this "
            "environment, or hellhound-spider being unavailable here (see the coverage note "
            "above, if any) still land here with no distinguishing signal beyond that note"
        )
        fallback_eps = _fallback_probe_endpoints(target)
        fallback_approved, fallback_rejected = apply_scope(fallback_eps, policy)
        approved = fallback_approved
        all_rejected.extend(fallback_rejected)
        crawl_statistics["fallback_probe_count"] = len(fallback_approved)
        if not approved:
            coverage_notes.append(
                "fallback probe endpoints were also rejected by scope policy — "
                "this is a genuine zero-endpoint result, not a crawl limitation"
            )

    return build_discovery_result(approved, all_rejected, coverage_notes, crawl_statistics)
