"""
Live socket test of core/ldap_protocol.py against tests/mock_ldap_server.py.
Run: python3 tests/test_ldap_protocol.py
Exits non-zero on any failure (used by tests/run_all.sh as a real gate,
not a rubber stamp).
"""
import sys
import os
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.ldap_protocol import (
    LDAPClient, test_signing_requirement, test_starttls_support,
    LDAPPacketBuilder, RESULT_SUCCESS, RESULT_INVALID_CREDS,
)
from tests.mock_ldap_server import MockLDAPServer

PASS = []
FAIL = []


def check(name, condition, detail=""):
    if condition:
        PASS.append(name)
        print(f"  [PASS] {name}")
    else:
        FAIL.append(name)
        print(f"  [FAIL] {name}  {detail}")


def run():
    print("=== test_ldap_protocol.py ===")

    # ---- Test 1: anonymous bind allowed --------------------------------
    srv = MockLDAPServer(anon_allowed=True, signing_enforced=False)
    port = srv.start()
    time.sleep(0.1)
    try:
        c = LDAPClient("127.0.0.1", port)
        conn = c.connect()
        check("connect() succeeds against mock server", conn.connected, conn.error)
        resp = c.anonymous_bind()
        check("anonymous_bind() parses success (rc=0)", resp["result_code"] == RESULT_SUCCESS, resp)
        c.close()
    finally:
        srv.stop()

    # ---- Test 2: anonymous bind rejected --------------------------------
    srv = MockLDAPServer(anon_allowed=False)
    port = srv.start()
    time.sleep(0.1)
    try:
        c = LDAPClient("127.0.0.1", port)
        c.connect()
        resp = c.anonymous_bind()
        check("anonymous_bind() parses rejection (rc=53)", resp["result_code"] == 53, resp)
        c.close()
    finally:
        srv.stop()

    # ---- Test 3: valid credentials bind ---------------------------------
    creds = ("cn=admin,dc=corp,dc=test", "SuperSecret123!")
    srv = MockLDAPServer(valid_creds=creds)
    port = srv.start()
    time.sleep(0.1)
    try:
        c = LDAPClient("127.0.0.1", port)
        c.connect()
        resp = c.simple_bind(*creds)
        check("simple_bind() with valid creds succeeds", resp["success"] is True, resp)
        c.close()
    finally:
        srv.stop()

    # ---- Test 4: signing NOT enforced -> invalidCredentials -------------
    srv = MockLDAPServer(signing_enforced=False)
    port = srv.start()
    time.sleep(0.1)
    try:
        verdict = test_signing_requirement("127.0.0.1", port)
        check(
            "test_signing_requirement() detects signing_not_enforced",
            verdict["outcome"] == "signing_not_enforced",
            verdict,
        )
        check(
            "signing finding has correct type",
            verdict.get("finding", {}).get("type") == "LDAP_SIGNING_NOT_ENFORCED",
            verdict,
        )
    finally:
        srv.stop()

    # ---- Test 5: signing enforced -> strongerAuthRequired ---------------
    srv = MockLDAPServer(signing_enforced=True)
    port = srv.start()
    time.sleep(0.1)
    try:
        verdict = test_signing_requirement("127.0.0.1", port)
        check(
            "test_signing_requirement() detects signing_enforced",
            verdict["outcome"] == "signing_enforced",
            verdict,
        )
        check(
            "signing_enforced case produces NO finding (true negative, not flagged)",
            verdict.get("finding") is None,
            verdict,
        )
    finally:
        srv.stop()

    # ---- Test 6: StartTLS advertised -------------------------------------
    srv = MockLDAPServer(starttls_available=True)
    port = srv.start()
    time.sleep(0.1)
    try:
        result = test_starttls_support("127.0.0.1", port)
        check("test_starttls_support() detects advertised StartTLS", result["advertised"] is True, result)
        check("StartTLS-available case produces no finding", result.get("finding") is None, result)
    finally:
        srv.stop()

    # ---- Test 7: StartTLS NOT advertised -> finding ----------------------
    srv = MockLDAPServer(starttls_available=False)
    port = srv.start()
    time.sleep(0.1)
    try:
        result = test_starttls_support("127.0.0.1", port)
        check("test_starttls_support() detects missing StartTLS", result["advertised"] is False, result)
        check(
            "missing StartTLS produces STARTTLS_NOT_AVAILABLE finding",
            result.get("finding", {}).get("type") == "STARTTLS_NOT_AVAILABLE",
            result,
        )
    finally:
        srv.stop()

    # ---- Test 8: RootDSE search parses real entries ----------------------
    srv = MockLDAPServer()
    port = srv.start()
    time.sleep(0.1)
    try:
        c = LDAPClient("127.0.0.1", port)
        c.connect()
        rd = c.rootdse()
        entries = rd["entries"]
        check("rootdse() returns >=1 entry", len(entries) >= 1, rd)
        if entries:
            attrs = entries[0]["attributes"]
            check(
                "rootdse() entry contains defaultNamingContext",
                "defaultNamingContext" in attrs and attrs["defaultNamingContext"] == ["dc=corp,dc=test"],
                attrs,
            )
        check("rootdse() search-result-done reports success", rd["done"]["success"] is True, rd["done"])
        c.close()
    finally:
        srv.stop()

    # ---- Test 9: generic search on domain root returns directory entries -
    srv = MockLDAPServer()
    port = srv.start()
    time.sleep(0.1)
    try:
        c = LDAPClient("127.0.0.1", port)
        c.connect()
        filt = LDAPPacketBuilder.build_present_filter("objectClass")
        res = c.search("dc=corp,dc=test", filt, ["objectClass", "sAMAccountName", "nTSecurityDescriptor"])
        entries = res["entries"]
        check("search() on domain root returns multiple entries", len(entries) >= 3, len(entries))
        dns = [e["dn"] for e in entries]
        check("search() finds jdoe user entry", any("jdoe" in d for d in dns), dns)
        sd_entry = next((e for e in entries if "nTSecurityDescriptor" in e["attributes"]), None)
        check(
            "search() correctly decodes nTSecurityDescriptor bytes (non-empty SET value)",
            sd_entry is not None and len(sd_entry["attributes"]["nTSecurityDescriptor"][0]) > 20,
            sd_entry,
        )
        c.close()
    finally:
        srv.stop()

    # ---- Summary -----------------------------------------------------------
    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("FAILED:", FAIL)
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    run()
