"""
Live test of core/baseline.py + core/detection_pipeline.py against
tests/vulnerable_app.py. Validates true positives on all three vulnerable
endpoints (auth bypass, boolean-blind search, error-based raw filter).
Run: python3 tests/test_detection_pipeline.py
"""
import sys
import os
import time
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.models import Endpoint, VerificationGrade
from core.http_client import HTTPClient
from core.baseline import BaselineCollector
from core.fp_filter import FalsePositiveFilter
from core.detection_pipeline import DetectionPipeline

PASS, FAIL = [], []


def check(name, cond, detail=""):
    if cond:
        PASS.append(name); print(f"  [PASS] {name}")
    else:
        FAIL.append(name); print(f"  [FAIL] {name}  {detail}")


def start_app(port):
    from tests.vulnerable_app import app
    t = threading.Thread(target=lambda: app.run(host="127.0.0.1", port=port, use_reloader=False), daemon=True)
    t.start()
    time.sleep(0.6)
    return f"http://127.0.0.1:{port}"


def run():
    print("=== test_detection_pipeline.py ===")
    target = start_app(5392)

    client = HTTPClient(timeout=5.0, jitter_range=(0.01, 0.03))  # fast jitter for test speed
    fp = FalsePositiveFilter(client)
    pipeline = DetectionPipeline(client, fp)
    baseliner = BaselineCollector(client, samples=4)

    # ---- Target 1: /login — auth bypass via wildcard password -------------
    login_ep = Endpoint(url=f"{target}/login", method="POST", params=["username", "password"],
                         default_params={"username": "admin"})
    baseline = baseliner.collect(login_ep)
    print(f"  /login baseline volatility: {baseline.volatility}")
    # collect a real baseline body sample too (BaselineCollector doesn't keep raw bodies)
    baseline_resp = client.send(login_ep, {"username": "admin", "password": client.safe_value("password")})
    candidates = pipeline.run(login_ep, baseline, baseline_resp.body)

    login_finding = next((c for c in candidates if c.parameter == "password"), None)
    check("detection pipeline found the /login auth-bypass finding", login_finding is not None, candidates)
    if login_finding:
        check(
            f"login finding graded CONFIRMED (got {login_finding.grade})",
            login_finding.grade == VerificationGrade.CONFIRMED, login_finding,
        )
        check(
            "login finding detection method is auth_class_transition",
            "auth_class_transition" in login_finding.detection_methods, login_finding.detection_methods,
        )

    # ---- Target 2: /search — boolean-blind result-count differential ------
    search_ep = Endpoint(url=f"{target}/search", method="GET", params=["q"])
    baseline2 = baseliner.collect(search_ep)
    baseline_resp2 = client.send(search_ep, {"q": client.safe_value("q")})
    candidates2 = pipeline.run(search_ep, baseline2, baseline_resp2.body)

    search_finding = next((c for c in candidates2 if c.parameter == "q"), None)
    check("detection pipeline found the /search boolean-blind finding", search_finding is not None, candidates2)
    if search_finding:
        check(
            f"search finding graded PROBABLE or CONFIRMED (got {search_finding.grade})",
            search_finding.grade in (VerificationGrade.PROBABLE, VerificationGrade.CONFIRMED),
            search_finding,
        )

    # ---- Target 3: /admin/raw_search — error-based detection ---------------
    raw_ep = Endpoint(url=f"{target}/admin/raw_search", method="GET", params=["filter"],
                       default_params={"filter": "(cn=agent389bench_safe_value)"})
    baseline3 = baseliner.collect(raw_ep)
    baseline_resp3 = client.send(raw_ep, {"filter": "(cn=agent389bench_safe_value)"})
    candidates3 = pipeline.run(raw_ep, baseline3, baseline_resp3.body)

    raw_finding = next((c for c in candidates3 if c.parameter == "filter"), None)
    check("detection pipeline found the /admin/raw_search error-based finding", raw_finding is not None, candidates3)
    if raw_finding:
        check(
            f"raw_search finding graded CONFIRMED (got {raw_finding.grade})",
            raw_finding.grade == VerificationGrade.CONFIRMED, raw_finding,
        )
        check(
            "raw_search finding detection method is error_based",
            "error_based" in raw_finding.detection_methods, raw_finding.detection_methods,
        )

    # ---- Negative control: /about has no params, should yield NO findings -
    about_ep = Endpoint(url=f"{target}/about", method="GET", params=[])
    baseline4 = baseliner.collect(about_ep)
    baseline_resp4 = client.send(about_ep, {})
    candidates4 = pipeline.run(about_ep, baseline4, baseline_resp4.body)
    check("no-parameter /about endpoint produces zero findings (nothing to inject into)", len(candidates4) == 0, candidates4)

    # ---- Negative control: genuinely noisy-but-not-vulnerable endpoint ----
    # (proves the FP filter suppresses false positives, not just that true
    # positives pass — this is the more important test given the explicit
    # "only true findings, never assume" requirement)
    quote_ep = Endpoint(url=f"{target}/random_quote", method="GET", params=["topic"])
    baseline5 = baseliner.collect(quote_ep)
    baseline_resp5 = client.send(quote_ep, {"topic": client.safe_value("topic")})
    print(f"  /random_quote baseline volatility: {baseline5.volatility}")
    candidates5 = pipeline.run(quote_ep, baseline5, baseline_resp5.body)
    check(
        "genuinely random (non-injectable) endpoint produces ZERO findings despite naturally varying responses",
        len(candidates5) == 0, candidates5,
    )

    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("FAILED:", FAIL)
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    run()
