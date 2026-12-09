"""
Agent389 — core/scan_stage.py
================================
Stage 2 — Scanning (IMPLEMENTATION.md section 6.2). Determines which web
and LDAP services are reachable and collects service-level evidence
without confusing exposure with injection proof (6.2.2: "A TCP connection
to port 389 is not proof of LDAP injection").

This module does NOT touch core/ldap_modules/ or core/krb5/. It extends
core/ldap_protocol.py's existing connect/bind/search primitives and
core/domain_enum.py's existing enumeration, both already read-only.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

import requests

from core.models import (
    Endpoint, HTTPServiceObservation, LDAPServiceObservation, ScanResult,
    RawLDAPFinding, Severity, LDAPServerType, finding_id,
)
from core.ldap_protocol import LDAPClient, test_signing_requirement, test_starttls_support
from core.domain_enum import enumerate_directory

_WAF_SIGNATURE_RE = re.compile(
    r"cloudflare|akamai|incapsula|imperva|sucuri|mod_security|"
    r"request blocked|access denied by|f5 big-?ip|barracuda",
    re.IGNORECASE,
)

# IMPLEMENTATION.md 6.2.4 — explicit, conservative attribute allowlist for
# default enumeration. Secret/credential-bearing attributes (userPassword,
# unicodePwd, etc.) are never requested; ACL/security-descriptor
# attributes require a separate opt-in (include_acl_attributes) because
# they serve a different, separately-authorized assessment (6.6.2).
DEFAULT_ENUM_ATTRIBUTES = ["objectClass", "distinguishedName", "sAMAccountName", "cn"]
ACL_ENUM_ATTRIBUTES = [
    "nTSecurityDescriptor", "ms-DS-MachineAccountQuota",
    "msDS-AllowedToActOnBehalfOfOtherIdentity", "servicePrincipalName",
    "userAccountControl", "member", "memberOf",
]


def scan_http_surface(endpoints: List[Endpoint], timeout: float = 8.0) -> List[HTTPServiceObservation]:
    """IMPLEMENTATION.md 6.2.1 — read-only observation pass (one request
    per endpoint, no payloads) distinct from the baseline collector's
    multi-sample noise profiling in Stage 3. Generic framework/server
    headers are recorded but never treated as LDAP evidence (6.2.1)."""
    session = requests.Session()
    observations: List[HTTPServiceObservation] = []

    for ep in endpoints:
        obs = HTTPServiceObservation(endpoint_id=ep.endpoint_id, url=ep.url, reachable=False)
        try:
            resp = session.request(
                ep.method, ep.url, timeout=timeout, allow_redirects=True,
                params=ep.default_params if ep.method.upper() == "GET" else None,
                data=ep.default_params if ep.method.upper() != "GET" else None,
            )
        except requests.RequestException as exc:
            obs.notes.append(f"unreachable: {exc.__class__.__name__}")
            observations.append(obs)
            continue

        obs.reachable = True
        obs.status = resp.status_code
        obs.redirect_chain = [r.url for r in resp.history]
        obs.content_type = resp.headers.get("content-type", "")
        obs.response_size = len(resp.content)
        obs.timing = resp.elapsed.total_seconds()
        obs.server_hint = resp.headers.get("server", "")
        obs.tls_observed = urlparse(resp.url).scheme == "https"
        obs.auth_required = resp.status_code in (401, 403) or "login" in resp.url.lower()

        combined_signal = " ".join([resp.headers.get("server", ""), resp.text[:2000]])
        if resp.status_code in (403, 429) or _WAF_SIGNATURE_RE.search(combined_signal):
            obs.waf_indicator = True
            obs.notes.append("possible WAF/filtering indicator observed — not confirmed")

        observations.append(obs)

    return observations


def assess_ldap_service(
    host: str, port: int, timeout: float = 6.0, credential_pairs: Optional[List[tuple]] = None,
) -> tuple:
    """IMPLEMENTATION.md 6.2.2 — returns (LDAPServiceObservation, findings,
    working_bind_or_None). Every branch records an explicit state rather
    than collapsing to a single reachable/unreachable boolean."""
    obs = LDAPServiceObservation(host=host, port=port)
    findings: List[RawLDAPFinding] = []
    working_bind = None

    client = LDAPClient(host, port, timeout=timeout)
    conn = client.connect()
    if not conn.connected:
        obs.notes.append(f"port not reachable: {conn.error}")
        return obs, findings, working_bind

    obs.port_reachable = True

    rd = client.rootdse()
    obs.rootdse_available = bool(rd.get("entries"))
    if obs.rootdse_available:
        obs.service_identified = True
        attrs = rd["entries"][0].get("attributes", {})
        if any("ActiveDirectory" in str(v) for v in attrs.values()):
            obs.server_type = LDAPServerType.ACTIVE_DIRECTORY
    else:
        # RootDSE absent/empty is itself evidence (possibly a non-LDAP
        # service on this port, or one that denies unauthenticated
        # RootDSE) — not proof the service doesn't exist.
        obs.notes.append("port open but RootDSE unavailable — service identity unconfirmed")

    anon = client.anonymous_bind()
    obs.anonymous_bind = bool(anon.get("success"))
    obs.service_identified = obs.service_identified or ("resultCode" in anon)
    if obs.anonymous_bind:
        findings.append(RawLDAPFinding(
            finding_id=finding_id(), finding_type="ANONYMOUS_BIND_ALLOWED",
            host=host, port=port, severity=Severity.CRITICAL,
            description=f"Anonymous LDAP bind succeeded on {host}:{port}.",
            evidence={"bind_result": anon},
        ))
        working_bind = (host, port, "", "")
    client.close()

    for dn, pw in (credential_pairs or []):
        # Only ever operator-supplied pairs (ScanConfig.credential_pairs) —
        # never a guessed/default dictionary (6.2.3).
        c2 = LDAPClient(host, port, timeout=timeout)
        if not c2.connect().connected:
            continue
        resp = c2.simple_bind(dn, pw)
        c2.close()
        obs.credentialed_bind = bool(resp.get("success"))
        if obs.credentialed_bind:
            findings.append(RawLDAPFinding(
                finding_id=finding_id(), finding_type="SUPPLIED_CREDENTIALS_ACCEPTED",
                host=host, port=port, severity=Severity.INFO,
                description=f"Operator-supplied credentials ({dn}) authenticated on {host}:{port}.",
                evidence={"dn": dn},
            ))
            working_bind = working_bind or (host, port, dn, pw)

    sign_verdict = test_signing_requirement(host, port, timeout=timeout)
    if sign_verdict.get("finding"):
        f = sign_verdict["finding"]
        obs.signing_required = f["type"] != "LDAP_SIGNING_NOT_ENFORCED"
        findings.append(RawLDAPFinding(
            finding_id=finding_id(), finding_type=f["type"], host=host, port=port,
            severity=Severity(f["severity"]), description=f["description"],
            evidence=sign_verdict.get("evidence", {}),
        ))

    tls_verdict = test_starttls_support(host, port, timeout=timeout)
    obs.tls_mode = "starttls" if tls_verdict.get("advertised") else obs.tls_mode
    if tls_verdict.get("finding"):
        f = tls_verdict["finding"]
        findings.append(RawLDAPFinding(
            finding_id=finding_id(), finding_type=f["type"], host=host, port=port,
            severity=Severity(f["severity"]), description=f["description"],
            evidence={"advertised": tls_verdict["advertised"]},
        ))

    return obs, findings, working_bind


def tightened_enumerate_directory(
    client: LDAPClient, base_dn: str, enumeration_authorized: bool,
    include_acl_attributes: bool = False, size_limit: int = 200,
) -> Dict[str, Any]:
    """IMPLEMENTATION.md 6.2.4. Wraps domain_enum.enumerate_directory with
    the required gating: explicit authorization flag, conservative default
    attribute allowlist, an entry/response-size cap, and a record of
    exactly which attributes were requested. ACL/security-descriptor
    attributes (nTSecurityDescriptor, RBCD, SPN, UAC, membership) are
    opt-in and separate from the baseline identity attributes, matching
    6.6.2's requirement that ACL assessment be a separately authorized
    capability rather than an implicit part of enumeration."""
    if not enumeration_authorized:
        return {
            "users": [], "groups": [], "computers": [], "domain_root": [],
            "skipped": True, "reason": "enumeration_authorized flag not set",
            "attributes_requested": [],
        }

    attrs = list(DEFAULT_ENUM_ATTRIBUTES)
    if include_acl_attributes:
        attrs += ACL_ENUM_ATTRIBUTES

    capped_limit = min(size_limit, 200)
    result = enumerate_directory(client, base_dn, size_limit=capped_limit)

    # enumerate_directory() currently requests a fixed, broader attribute
    # list internally; until it's refactored to take an allowlist param,
    # strip anything outside our allowlist from the returned entries so
    # the *data actually retained* matches what we report as requested —
    # not just what was asked for on the wire.
    def _filter_entry(entry: Dict[str, Any]) -> Dict[str, Any]:
        entry = dict(entry)
        entry["attributes"] = {k: v for k, v in entry.get("attributes", {}).items() if k in attrs}
        return entry

    for bucket in ("users", "groups", "computers", "domain_root"):
        result[bucket] = [_filter_entry(e) for e in result.get(bucket, [])][:capped_limit]

    result["skipped"] = False
    result["attributes_requested"] = attrs
    result["size_limit_applied"] = capped_limit
    return result


def run_scanning_stage(
    endpoints: List[Endpoint], ldap_host: str, ldap_ports: List[int],
    timeout: float = 8.0, credential_pairs: Optional[List[tuple]] = None,
    ldap_connect_timeout: Optional[float] = None,
    on_progress: Optional[Callable[[str], None]] = None,
) -> ScanResult:
    """Stage 2 output per IMPLEMENTATION.md 6.2.5.

    ldap_connect_timeout, when given, bounds each raw-socket LDAP port
    probe instead of the (usually larger) HTTP `timeout` -- a closed or
    silently-filtered LDAP port on a remote host is the expected common
    case, not an edge case, so probing it should fail fast rather than
    waiting the same duration as a real HTTP request would warrant.
    on_progress, when given, is called with one short message before each
    port probe so a caller (the CLI) can show the operator this stage is
    actually proceeding rather than appearing to hang.
    """
    result = ScanResult()
    port_timeout = ldap_connect_timeout if ldap_connect_timeout is not None else timeout

    result.http_service_observations = scan_http_surface(endpoints, timeout=timeout)

    working_bind = None
    for i, port in enumerate(ldap_ports, start=1):
        if on_progress:
            on_progress(f"probing LDAP port {port} ({i}/{len(ldap_ports)}, {port_timeout:.0f}s timeout)")
        obs, findings, bind = assess_ldap_service(ldap_host, port, timeout=port_timeout, credential_pairs=credential_pairs)
        result.ldap_service_observations.append(obs)
        result.protocol_findings.extend(findings)
        working_bind = working_bind or bind

    if not any(o.port_reachable for o in result.ldap_service_observations):
        result.scan_limitations.append(
            "no configured LDAP port was reachable from the scanner — this does not mean the "
            "web application doesn't use LDAP through an internal service; proceed to Stage 3 "
            "on that basis (Gate 2) rather than skipping web-side analysis"
        )

    result.directory_access_summary = {"working_bind_available": working_bind is not None}
    return result, working_bind
