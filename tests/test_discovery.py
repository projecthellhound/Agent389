"""
Live test of core/discovery/* against tests/vulnerable_app.py (real Flask
server, not mocked responses). Run: python3 tests/test_discovery.py

core/discovery/crawler.py (the internal PriorityCrawler/crawl_target this
file used to test directly) has been removed -- Stage 1 discovery now runs
on hellhound-spider (a pip dependency; see core/discovery/spider_client.py)
instead. The "own-crawler" section below is replaced with a live
spider_client.run_spider() + spider_adapter.load_spider_file() run against
the same vulnerable_app.py target, so this test still exercises a real
discovery pass end-to-end rather than only the adapter's static-fixture
path. If hellhound-spider is not installed in whatever environment runs
this file, that section is skipped with a clear message (SpiderUnavailableError
is exactly the failure mode core/discovery/stage.py itself handles by
falling back to the bounded probe) rather than failing the whole suite --
everything else in this file (spider_adapter's format parsing, prescore
triage, merge_sources dedup) needs no live target and no spider binary.
"""
import sys
import os
import json
import time
import threading
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.discovery.spider_client import run_spider, SpiderRunConfig, SpiderUnavailableError
from core.discovery.prescore import score_endpoint, PreScoreTier
from core.discovery.spider_adapter import load_spider_file, SpiderLoadError
from core.discovery.normalizer import merge_sources
from core.models import Endpoint

PASS, FAIL, SKIP = [], [], []


def check(name, cond, detail=""):
    if cond:
        PASS.append(name); print(f"  [PASS] {name}")
    else:
        FAIL.append(name); print(f"  [FAIL] {name}  {detail}")


def skip(name, reason):
    SKIP.append(name)
    print(f"  [SKIP] {name}  ({reason})")


def start_app(port):
    from tests.vulnerable_app import app
    t = threading.Thread(target=lambda: app.run(host="127.0.0.1", port=port, use_reloader=False), daemon=True)
    t.start()
    time.sleep(0.6)
    return f"http://127.0.0.1:{port}"


def run():
    print("=== test_discovery.py ===")
    target = start_app(5391)

    # ---- hellhound-spider live discovery (replaces the removed internal
    # crawler) -----------------------------------------------------------
    endpoints = []
    try:
        report_path = run_spider(target, SpiderRunConfig(depth=4, concurrency=5, timeout=10, max_runtime=60))
        try:
            endpoints, _rejected = load_spider_file(report_path, fallback_target=target)
        finally:
            os.unlink(report_path)
    except SpiderUnavailableError as exc:
        skip("hellhound-spider live discovery section", f"spider unavailable: {exc}")

    if endpoints:
        urls = [e.url for e in endpoints]
        print("  spider-discovered endpoint URLs:", urls)

        check("spider found /login endpoint", any("/login" in u for u in urls), urls)
        check("spider found /search endpoint", any("/search" in u for u in urls), urls)
        check(
            "spider found JS-discovered /api/directory/lookup endpoint",
            any("/api/directory/lookup" in u for u in urls), urls,
        )
        check(
            "spider did NOT treat /static/app.css as a scannable endpoint",
            not any("app.css" in u for u in urls), urls,
        )

        # Prescore tiering: login/search should outrank about
        login_ep = next((e for e in endpoints if "/login" in e.url), None)
        check("login endpoint was scored", login_ep is not None)
        if login_ep:
            check(
                f"login endpoint pre_score_tier is HIGH or MEDIUM (got {login_ep.pre_score_tier})",
                login_ep.pre_score_tier in (PreScoreTier.HIGH, PreScoreTier.MEDIUM),
                login_ep.pre_score_reasons,
            )

        # Hidden-field fidelity (spider_adapter's form_fields_detail mapping,
        # added when the internal crawler was removed -- confirm it still
        # distinguishes hidden from visible params on a *live* report, not
        # just the synthetic fixture below).
        login_post = next((e for e in endpoints if e.url.endswith("/login") and e.method == "POST"), None)
        check("live /login POST endpoint was discovered", login_post is not None, urls)
        if login_post:
            check(
                "live /login POST endpoint has username+password params",
                "username" in login_post.params and "password" in login_post.params,
                login_post.params,
            )

    # ---- Spider adapter: relevance filtering (the core P0 fix) -----------
    spider_json = {
        "target": target,
        "endpoints": [
            {"url": "/login", "method": "POST", "params": {"username": "", "password": ""}},
            {"url": "/search", "method": "GET", "params": {"q": ""}},
            {"url": "/about", "method": "GET", "params": {}},
            {"url": "/static/app.css", "method": "GET", "params": {}},
            {"url": "/admin/raw_search", "method": "GET", "params": {"filter": ""}},
            {"url": "/nonexistent-404-page", "method": "GET", "params": {}, "observed_status": [404]},
        ],
    }
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(spider_json, f)
        spider_path = f.name

    spider_endpoints, spider_rejected = load_spider_file(spider_path, fallback_target=target)
    spider_urls = [e.url for e in spider_endpoints]
    print("  spider-loaded endpoint URLs (post-filter):", spider_urls)

    check(
        "spider adapter DROPPED the static asset entirely (not just deprioritized)",
        not any("app.css" in u for u in spider_urls), spider_urls,
    )
    check(
        "spider adapter DROPPED the 404 entry",
        not any("nonexistent-404" in u for u in spider_urls), spider_urls,
    )
    check(
        "spider adapter KEPT /about but at LOW tier (not dropped, not full-budget)",
        any("/about" in e.url and e.pre_score_tier == PreScoreTier.LOW for e in spider_endpoints),
        [(e.url, e.pre_score_tier) for e in spider_endpoints],
    )
    login_spider_ep = next((e for e in spider_endpoints if "/login" in e.url), None)
    check(
        "spider adapter tiers /login as HIGH (param name + path match)",
        login_spider_ep is not None and login_spider_ep.pre_score_tier == PreScoreTier.HIGH,
        login_spider_ep.pre_score_reasons if login_spider_ep else None,
    )
    check(
        "spider results are triaged HIGH-first (not left in file order)",
        spider_endpoints[0].pre_score_tier == PreScoreTier.HIGH,
        [(e.url, e.pre_score_tier.value) for e in spider_endpoints],
    )

    # ---- Spider adapter: real hellhound-spider shape (meta.target, flat
    # params list, form_fields_detail hidden metadata) ---------------------
    hellhound_shaped = {
        "meta": {"tool": "Hellhound Spider v14.6", "target": target},
        "summary": {"total_endpoints": 2},
        "endpoints": [
            {
                "url": f"{target}/login", "method": "POST", "confidence": "MEDIUM",
                "params": ["username", "password", "csrf_token"],
                "form_fields_detail": [
                    {"name": "username", "type": "text", "hidden": False, "file": False, "required": False, "value": ""},
                    {"name": "password", "type": "password", "hidden": False, "file": False, "required": False, "value": ""},
                    {"name": "csrf_token", "type": "hidden", "hidden": True, "file": False, "required": False, "value": "abc123"},
                ],
                "source": ["Form"],
            },
            {
                "url": f"{target}/search", "method": "GET", "confidence": "HIGH",
                "params": ["q"], "source": ["Crawl"],
            },
        ],
    }
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(hellhound_shaped, f)
        hh_path = f.name
    hh_endpoints, hh_rejected = load_spider_file(hh_path, fallback_target=None)
    check(
        "meta.target is used as the base for relative URLs when no top-level target/fallback is given",
        all(e.url.startswith(target) for e in hh_endpoints),
        [e.url for e in hh_endpoints],
    )
    hh_login = next((e for e in hh_endpoints if e.url.endswith("/login")), None)
    check("hellhound-shaped /login endpoint parsed", hh_login is not None)
    if hh_login:
        check(
            "csrf_token correctly classified as hidden (from form_fields_detail, not hidden_params)",
            "csrf_token" in hh_login.hidden_params and "csrf_token" not in hh_login.params,
            (hh_login.params, hh_login.hidden_params),
        )
        check(
            "username/password remain visible (non-hidden) params",
            "username" in hh_login.params and "password" in hh_login.params,
            hh_login.params,
        )
    os.unlink(hh_path)

    # ---- Spider adapter: malformed file raises a clean, catchable error --
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        f.write("{not valid json")
        bad_path = f.name
    try:
        load_spider_file(bad_path, fallback_target=target)
        check("malformed spider JSON raises SpiderLoadError", False, "no exception raised")
    except SpiderLoadError:
        check("malformed spider JSON raises SpiderLoadError", True)

    # ---- Merge: live spider-run + fixture spider file, same endpoint found
    # by both --------------------------------------------------------------
    merged = merge_sources(endpoints, spider_endpoints)
    merged_login = next((e for e in merged if "/login" in e.url), None)
    check("merge_sources() produces a single /login entry (deduped, not doubled)",
          sum(1 for e in merged if "/login" in e.url and e.method == "POST") == 1,
          [(e.url, e.method) for e in merged if "/login" in e.url])
    if merged_login:
        check(
            "merged /login entry unions params from both sources",
            "username" in merged_login.params and "password" in merged_login.params,
            merged_login.params,
        )

    os.unlink(spider_path)
    os.unlink(bad_path)

    print(f"\n{len(PASS)} passed, {len(FAIL)} failed, {len(SKIP)} skipped")
    if FAIL:
        print("FAILED:", FAIL)
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    run()
