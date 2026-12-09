"""
Full end-to-end integration test: runs Agent389Orchestrator.run() against
BOTH the vulnerable Flask app (web injection surface) and the mock LDAP
server (raw protocol + directory enumeration surface) simultaneously, over
real sockets, with no mocking of Agent389's own code. This is the proof
that every module wired together in core/agent.py actually works as one
system, not just in isolation.

Run: python3 tests/test_full_integration.py
"""
import sys, os, time, threading, json, tempfile, shutil

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.models import ScanConfig, VerificationGrade, Severity
from core.agent import Agent389Orchestrator
from tests.mock_ldap_server import MockLDAPServer

PASS, FAIL = [], []


def check(name, cond, detail=""):
    if cond:
        PASS.append(name); print(f"  [PASS] {name}")
    else:
        FAIL.append(name); print(f"  [FAIL] {name}  {detail}")


def start_web_app(port):
    from tests.vulnerable_app import app
    t = threading.Thread(target=lambda: app.run(host="127.0.0.1", port=port, use_reloader=False), daemon=True)
    t.start()
    time.sleep(0.6)
    return f"http://127.0.0.1:{port}"


def run():
    print("=== test_full_integration.py ===")

    web_target = start_web_app(5399)

    ldap_srv = MockLDAPServer(anon_allowed=True, signing_enforced=False, starttls_available=True)
    ldap_port = ldap_srv.start()
    time.sleep(0.1)

    out_dir = tempfile.mkdtemp(prefix="agent389_test_")
    spider_path = os.path.join(out_dir, "spider.json")
    with open(spider_path, "w") as f:
        json.dump({
            "target": web_target,
            "endpoints": [
                {"url": "/admin/raw_search", "method": "GET",
                 "params": {"filter": "(cn=agent389bench_safe_value)"}},
            ],
        }, f)

    try:
        config = ScanConfig(
            target=web_target,
            endpoints_file=spider_path,
            output_dir=out_dir,
            output_format="both",
            crawl_page_limit=50,
            crawl_depth_limit=4,
            enumerate_domain=True,
            ldap_ports=[ldap_port],   # point Phase 2 at the mock server's actual port
            timeout=5.0,
            # vulnerable_app.py's /login form has NO default/prefilled username
            # anywhere in its HTML (by design — see its module docstring), so
            # black-box discovery alone cannot pair the wildcard password with
            # a known-good identity. allow_username_guessing is the existing,
            # already-implemented opt-in for exactly this case (core/detection_
            # pipeline.py COMMON_USERNAME_GUESSES includes "admin"); this test
            # exercises that capability rather than leaving it permanently
            # unreachable by never turning it on anywhere.
            allow_username_guessing=True,
        )
        # speed up jitter for test run time
        orch = Agent389Orchestrator(config)
        orch.http_client.jitter_range = (0.01, 0.03)

        # ldap host resolution in agent.py uses urlparse(target).hostname,
        # which is 127.0.0.1 — matches where MockLDAPServer is bound.
        handoff = orch.run()

        # ---- Phase 1: discovery -------------------------------------------
        check("scan discovered endpoints", handoff.endpoints_discovered > 0, handoff.endpoints_discovered)

        # ---- Phase 2: raw LDAP findings -------------------------------------
        raw_types = [f.finding_type for f in handoff.raw_ldap_findings]
        print("  raw LDAP finding types:", raw_types)
        check("Phase 2 found ANONYMOUS_BIND_ALLOWED", "ANONYMOUS_BIND_ALLOWED" in raw_types, raw_types)
        check("Phase 2 found LDAP_SIGNING_NOT_ENFORCED", "LDAP_SIGNING_NOT_ENFORCED" in raw_types, raw_types)
        check(
            "Phase 2 did NOT flag StartTLS as missing (mock server advertises it)",
            "STARTTLS_NOT_AVAILABLE" not in raw_types, raw_types,
        )

        # ---- Phase 2b: domain enumeration + ACL findings ---------------------
        dir_types = [f.finding_type for f in handoff.directory_findings]
        print("  directory finding types:", dir_types)
        check("Phase 2b (gated by --enumerate-domain) ran and found ACL_GENERICALL_EXPOSURE", "ACL_GENERICALL_EXPOSURE" in dir_types, dir_types)
        check("Phase 2b found MACHINE_ACCOUNT_QUOTA_NONZERO", "MACHINE_ACCOUNT_QUOTA_NONZERO" in dir_types, dir_types)
        check("Phase 2b found KERBEROASTABLE_ACCOUNT", "KERBEROASTABLE_ACCOUNT" in dir_types, dir_types)
        check("Phase 2b found ASREP_ROASTABLE_ACCOUNT", "ASREP_ROASTABLE_ACCOUNT" in dir_types, dir_types)

        # ---- Phase 6: chaining actually populated evidence -------------------
        acl_finding = next((f for f in handoff.directory_findings if f.finding_type == "ACL_GENERICALL_EXPOSURE"), None)
        check(
            "chained directory finding carries upstream_finding_id (not left empty per v15's bug)",
            acl_finding is not None and "chain" in acl_finding.evidence and "upstream_finding_id" in acl_finding.evidence["chain"],
            acl_finding.evidence if acl_finding else None,
        )
        check(
            "an ATTACK CHAIN narrative was generated into coverage_notes",
            any("ATTACK CHAIN" in n for n in handoff.coverage_notes),
            handoff.coverage_notes,
        )

        # ---- Phase 3-5: web injection findings --------------------------------
        web_titles = [(f.parameter, f.detection_methods, f.verification_grade.value) for f in handoff.findings]
        print("  web findings:", web_titles)
        login_finding = next((f for f in handoff.findings if f.parameter == "password"), None)
        check("Phase 3-5 found the /login auth-bypass finding", login_finding is not None, web_titles)
        if login_finding:
            check(
                "login finding graded CONFIRMED with CVSS >= 9.0 (critical auth bypass)",
                login_finding.verification_grade == VerificationGrade.CONFIRMED and login_finding.cvss_score >= 9.0,
                (login_finding.verification_grade, login_finding.cvss_score),
            )
            check("login finding has a populated remediation string", len(login_finding.remediation) > 20, login_finding.remediation)

        search_finding = next((f for f in handoff.findings if f.parameter == "q"), None)
        check("Phase 3-5 found the /search boolean-blind finding", search_finding is not None, web_titles)

        raw_search_finding = next((f for f in handoff.findings if f.parameter == "filter"), None)
        check("Phase 3-5 found the /admin/raw_search error-based finding", raw_search_finding is not None, web_titles)

        # Negative control: the genuinely random /random_quote endpoint must
        # NOT produce a finding even though it was crawled and has params —
        # this is only reachable if it was linked from somewhere; it isn't,
        # so we test it wasn't invented as a false positive elsewhere either.
        false_positive_titles = [f for f in handoff.findings if "random_quote" in f.endpoint_url]
        check("no false-positive finding was raised on /random_quote", len(false_positive_titles) == 0, false_positive_titles)

        # ---- Phase 8: report files were actually written and are valid -------
        json_path = os.path.join(out_dir, f"{handoff.scan_id}.json")
        sarif_path = os.path.join(out_dir, f"{handoff.scan_id}.sarif")
        check("JSON report file was written", os.path.isfile(json_path), json_path)
        check("SARIF report file was written", os.path.isfile(sarif_path), sarif_path)

        if os.path.isfile(json_path):
            with open(json_path) as f:
                json_data = json.load(f)
            check("JSON report parses and contains findings array", "findings" in json_data and len(json_data["findings"]) > 0, list(json_data.keys()))

        if os.path.isfile(sarif_path):
            with open(sarif_path) as f:
                sarif_data = json.load(f)
            check("SARIF report is valid SARIF 2.1.0 structure", sarif_data.get("version") == "2.1.0" and "runs" in sarif_data, sarif_data.get("version"))
            results = sarif_data["runs"][0]["results"] if sarif_data.get("runs") else []
            check("SARIF results array is non-empty and matches finding count", len(results) == len(handoff.findings), (len(results), len(handoff.findings)))
            if results:
                check(
                    "SARIF result carries verification grade in properties (confidence-adjusted, not just severity bucket)",
                    "verificationGrade" in results[0]["properties"], results[0]["properties"],
                )

        # ---- Sanity: phase timings were recorded for every phase that ran ----
        check(
            "phase_timings recorded for phase1/phase2/phase3_5",
            all(k in handoff.phase_timings for k in ("phase1", "phase2", "phase3_5")),
            handoff.phase_timings,
        )

    finally:
        ldap_srv.stop()
        shutil.rmtree(out_dir, ignore_errors=True)

    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("FAILED:", FAIL)
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    run()
