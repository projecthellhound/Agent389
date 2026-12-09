"""
Live test of core/acl_analysis.py against real SearchResultEntry data
pulled from tests/mock_ldap_server.py over an actual socket — validates
that the security-descriptor parser correctly decodes the synthetic ACE
built in mock_ldap_server._build_synthetic_security_descriptor() and flags
it, and that Kerberoastable/AS-REP-roastable accounts are detected from
real directory entries.
Run: python3 tests/test_acl_analysis.py
"""
import sys, os, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.ldap_protocol import LDAPClient, LDAPPacketBuilder
from core.acl_analysis import (
    analyze_object_acl, analyze_machine_account_quota, analyze_kerberoastable_accounts,
)
from tests.mock_ldap_server import MockLDAPServer

PASS, FAIL = [], []


def check(name, cond, detail=""):
    if cond:
        PASS.append(name); print(f"  [PASS] {name}")
    else:
        FAIL.append(name); print(f"  [FAIL] {name}  {detail}")


def run():
    print("=== test_acl_analysis.py ===")
    srv = MockLDAPServer()
    port = srv.start()
    time.sleep(0.1)
    try:
        c = LDAPClient("127.0.0.1", port)
        c.connect()
        filt = LDAPPacketBuilder.build_present_filter("objectClass")
        res = c.search("dc=corp,dc=test", filt, [
            "objectClass", "nTSecurityDescriptor", "ms-DS-MachineAccountQuota",
            "servicePrincipalName", "userAccountControl", "sAMAccountName",
        ])
        entries = res["entries"]
        c.close()

        check("search returned real entries from mock server", len(entries) >= 3, len(entries))

        # ---- ACL analysis on the Domain Admins group's synthetic SD --------
        sd_entry = next((e for e in entries if "nTSecurityDescriptor" in e["attributes"]), None)
        check("found entry with nTSecurityDescriptor attribute", sd_entry is not None)
        if sd_entry:
            sd_bytes_str = sd_entry["attributes"]["nTSecurityDescriptor"][0]
            check("SD attribute value is non-trivially long (real ACE data present)", len(sd_bytes_str) > 20, len(sd_bytes_str))
            from core.acl_analysis import binary_attr_to_bytes
            recovered_bytes = binary_attr_to_bytes(sd_bytes_str)
            transport_findings = analyze_object_acl(sd_entry["dn"], recovered_bytes)
            check(
                "ACL analysis on the SAME SD recovered through the full search transport also flags GenericAll",
                any(f.finding_type == "ACL_GENERICALL_EXPOSURE" for f in transport_findings),
                [f.finding_type for f in transport_findings],
            )

        # ---- Kerberoastable / AS-REP roastable detection --------------------
        kerb_findings = analyze_kerberoastable_accounts(entries)
        types = [f.finding_type for f in kerb_findings]
        check("KERBEROASTABLE_ACCOUNT finding produced for jdoe (has SPN)", "KERBEROASTABLE_ACCOUNT" in types, types)
        check("ASREP_ROASTABLE_ACCOUNT finding produced for svc-backup (DONT_REQ_PREAUTH)", "ASREP_ROASTABLE_ACCOUNT" in types, types)

        # ---- Machine account quota -------------------------------------------
        domain_entry = next((e for e in entries if e["dn"] == "dc=corp,dc=test"), None)
        check("found domain root entry", domain_entry is not None)
        if domain_entry:
            quota_vals = domain_entry["attributes"].get("ms-DS-MachineAccountQuota", ["0"])
            quota_findings = analyze_machine_account_quota(quota_vals[0] if quota_vals else None)
            check("MACHINE_ACCOUNT_QUOTA_NONZERO finding produced (quota=10)", len(quota_findings) == 1, quota_findings)
    finally:
        srv.stop()

    # ---- Direct unit test of the SD parser against known-good raw bytes ----
    from tests.mock_ldap_server import _build_synthetic_security_descriptor
    raw_sd = _build_synthetic_security_descriptor()
    findings = analyze_object_acl("cn=Domain Admins,cn=Users,dc=corp,dc=test", raw_sd)
    types2 = [f.finding_type for f in findings]
    check(
        "direct SD parse (raw bytes, no lossy transport) flags ACL_GENERICALL_EXPOSURE",
        "ACL_GENERICALL_EXPOSURE" in types2, types2,
    )
    if findings:
        f = findings[0]
        check(
            "flagged trustee SID matches the synthetic low-priv SID (ends in -1105)",
            f.trustee is not None and f.trustee.endswith("-1105"), f.trustee,
        )
        check("finding severity is CRITICAL for GenericAll", f.severity.value == "critical", f.severity)

    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("FAILED:", FAIL)
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    run()
