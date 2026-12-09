"""
Agent389 v16 — core/domain_enum.py
=====================================
Post-bind directory enumeration (roadmap P1 item 10, idea borrowed from
`ldapdomaindump` per the audit Part 5). Only invoked when Phase 2 achieves
a working bind (anonymous or credentialed) AND the operator has opted in
via --enumerate-domain, since this is meaningfully more intrusive than the
read-only protocol checks Phase 2 does by default.
"""
from __future__ import annotations

from typing import Any, Dict, List

from core.ldap_protocol import LDAPClient, LDAPPacketBuilder


def enumerate_directory(client: LDAPClient, base_dn: str, size_limit: int = 500) -> Dict[str, Any]:
    """Pulls users/groups/computers plus the domain root object (for
    ms-DS-MachineAccountQuota) in one enumeration pass. Returns raw
    entries per category — callers (acl_analysis, chaining) do the
    scoring; this module only fetches."""
    result: Dict[str, List[Dict[str, Any]]] = {"users": [], "groups": [], "computers": [], "domain_root": []}

    attrs = [
        "objectClass", "distinguishedName", "sAMAccountName", "cn",
        "member", "memberOf", "servicePrincipalName", "userAccountControl",
        "nTSecurityDescriptor", "ms-DS-MachineAccountQuota",
        "msDS-AllowedToActOnBehalfOfOtherIdentity", "operatingSystem",
    ]

    for object_class, bucket in (("user", "users"), ("group", "groups"), ("computer", "computers")):
        filt = LDAPPacketBuilder.build_equality_filter("objectClass", object_class)
        res = client.search(base_dn, filt, attrs, scope=2, size_limit=size_limit)
        result[bucket] = res.get("entries", [])

    root_filt = LDAPPacketBuilder.build_present_filter("objectClass")
    root_res = client.search(base_dn, root_filt, attrs, scope=0, size_limit=1)  # scope=base: the DN itself
    result["domain_root"] = root_res.get("entries", [])

    return result
