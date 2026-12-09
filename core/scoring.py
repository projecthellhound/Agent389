"""
Agent389 — core/scoring.py
=============================
Severity/CVSS assignment. REFACTORED per IMPLEMENTATION.md 6.7.3: the
previous version multiplied a base CVSS score by a verification-grade
multiplier, which meant a real, high-impact vulnerability with
incomplete evidence (e.g. PROBABLE) was reported with an artificially
lowered technical severity. That conflated two different questions:

  - Severity/CVSS:          the vulnerability's technical impact and
                             exploitability assumptions — a property of
                             the vulnerability class, not of how well it
                             was proven this run.
  - Confidence:             evidence quality/repeatability (0-100).
  - Verification grade:     CONFIRMED / PROBABLE / CANDIDATE / UNVERIFIED
                             / REJECTED_FP — status of validation.
  - Coverage:                what could/couldn't be tested (tracked
                             elsewhere, in ScanHandoff.coverage_notes /
                             scan_limitations).

Severity is now assigned from the base CVSS vector ALONE and is never
scaled down for an incomplete-evidence grade. Confidence is reported
separately (already existed, e.g. Candidate.confidence) and verification
grade is reported separately (already existed). A CVSS score is withheld
(provisional) when essential impact assumptions are unknown, rather than
computed with guessed values.
"""
from __future__ import annotations

from typing import Optional, Tuple

from core.models import Severity, VerificationGrade

# Base CVSS 3.1 vectors per detection method — this IS the severity
# estimate. It no longer changes based on verification grade.
_BASE_CVSS = {
    "error_based":            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "auth_class_transition":  ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1),
    "boolean_differential":   ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    "dn_construction":        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", 6.3),
    "wildcard_presence":      ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "response_shape":         ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "search_base_scope":      ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "attribute_component":    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 4.3),
    "null_encoding":          ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 3.1),
    "ldap_url_referral":      ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7),
}

# Temporal E (Exploit Code Maturity) metric reflects verification grade —
# this is the ONLY place grade is allowed to influence the CVSS vector,
# because temporal metrics exist precisely to express "how proven is
# this," without touching the base score itself.
_TEMPORAL_E = {
    VerificationGrade.CONFIRMED: "E:H",
    VerificationGrade.PROBABLE:  "E:F",
    VerificationGrade.CANDIDATE: "E:P",
    VerificationGrade.UNVERIFIED: "E:U",
    VerificationGrade.REJECTED_FP: "E:X",
}


def assign_cvss(detection_method: str, grade: VerificationGrade) -> Tuple[Optional[str], Optional[float]]:
    """Returns (vector_string, base_score). The BASE SCORE IS THE SEVERITY
    — it is never multiplied down by verification grade. Only the
    temporal E metric in the vector string reflects grade, which is the
    CVSS-correct way to express evidence maturity without altering the
    technical severity. Returns (None, None) when the detection method is
    unrecognized and no base vector can be responsibly assigned — callers
    must treat that as "provisional severity pending triage," never as 0."""
    base = _BASE_CVSS.get(detection_method)
    if base is None:
        return None, None
    base_vector, base_score = base
    temporal_e = _TEMPORAL_E.get(grade, "E:X")
    vector = f"{base_vector}/{temporal_e}"
    return vector, base_score


def severity_from_score(score: Optional[float]) -> Severity:
    if score is None:
        return Severity.INFO  # provisional — see assign_cvss docstring
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score >= 0.1:
        return Severity.LOW
    return Severity.INFO


_REMEDIATION = {
    "error_based": (
        "Use a parameterized/escaped LDAP filter API (e.g. python-ldap's "
        "filter_format(), ldap3's escape_filter_chars()) instead of string "
        "concatenation, and return a generic error page for any backend "
        "LDAP fault instead of reflecting server error text to the client."
    ),
    "auth_class_transition": (
        "Never build an LDAP authentication filter by concatenating "
        "user-supplied username/password values. Bind directly with the "
        "credentials the user supplied (simple bind as that DN) rather "
        "than searching with them embedded in a filter string, and reject "
        "wildcard metacharacters in the credential fields outright."
    ),
    "dn_construction": (
        "Escape RDN/DN components per RFC 4514 before concatenating them "
        "into a distinguishedName, or construct the DN from a validated "
        "allow-list of known-good object identifiers instead of raw input."
    ),
    "boolean_differential": (
        "Apply LDAP filter escaping (RFC 4515) to every user-controlled "
        "filter component, and validate that boolean/comparison operators "
        "cannot be injected by rejecting `()&|!*` in parameters that are "
        "not expected to carry structured syntax."
    ),
    "wildcard_presence": (
        "Escape or reject the `*` wildcard character in parameters used to "
        "build equality/substring LDAP filters, since an unescaped wildcard "
        "lets an attacker broaden a search filter far beyond its intended scope."
    ),
    "response_shape": (
        "Normalize application responses so that filter-structural changes "
        "(added/removed result rows, record counts) are not distinguishable "
        "to an unauthenticated or under-privileged caller; apply RFC 4515 "
        "filter escaping to the affected parameter."
    ),
    "search_base_scope": (
        "Never accept an LDAP search base or scope value from user input. "
        "Hard-code the search base server-side and validate scope against "
        "a fixed allow-list (base/one/sub) rather than echoing a client-"
        "supplied value into the search request."
    ),
    "attribute_component": (
        "Validate user-controlled attribute names and matching-rule OIDs "
        "against a fixed allow-list before they reach the LDAP filter, "
        "rather than accepting arbitrary attribute/matching-rule strings."
    ),
    "null_encoding": (
        "Reject NUL bytes and non-canonical percent/Unicode encodings in "
        "filter input at the application boundary before any LDAP-specific "
        "escaping is applied, so a single canonicalization pass can't be bypassed."
    ),
    "ldap_url_referral": (
        "Disable automatic referral-following in the LDAP client library, "
        "or pin it to an explicit allow-list of trusted LDAP hosts, so a "
        "malicious/attacker-controlled referral URL cannot redirect the "
        "application's LDAP traffic off-host."
    ),
}

_DEFAULT_REMEDIATION = (
    "Apply RFC 4515 LDAP filter escaping to every user-controlled value "
    "used in an LDAP search filter or distinguished name, and avoid "
    "building filters by string concatenation."
)


def remediation_for_method(detection_method: str) -> str:
    """Finding-level remediation text keyed by detection method. Kept
    alongside assign_cvss() because remediation, like severity, is a
    property of the vulnerability class the detection method identified —
    not of how confidently this run proved it (6.7.3)."""
    return _REMEDIATION.get(detection_method, _DEFAULT_REMEDIATION)


def confidence_for_grade(grade: VerificationGrade, detector_confidence: float) -> float:
    """Confidence is an evidence-quality indicator, reported independently
    of severity (6.7.3/6.4.6). detector_confidence is whatever the
    producing detector already computed (0-100); this function exists so
    callers have one place documenting that confidence and severity are
    deliberately NOT combined into a single number anywhere in this
    codebase."""
    return detector_confidence


REMEDIATION = {
    "error_based": (
        "Use parameterized LDAP search filters (e.g. ldap3's Filter builder, "
        "or manual escaping per RFC 4515 of the characters * ( ) \\ and NUL) "
        "instead of string-concatenating user input into a filter template. "
        "See the OWASP LDAP Injection Prevention Cheat Sheet."
    ),
    "auth_class_transition": (
        "Never place user-supplied values directly into an authentication "
        "filter. Escape LDAP special characters in both the username and "
        "password fields before filter construction, and consider binding "
        "with the user's own credentials (simple bind as the user) rather "
        "than a search-then-compare pattern, which removes this class of "
        "bypass entirely."
    ),
    "boolean_differential": (
        "Escape or reject LDAP wildcard characters (* ( ) \\) in "
        "search-input parameters before they reach the filter, and apply "
        "an allow-list validation pattern for fields that should only ever "
        "contain alphanumeric identifiers."
    ),
    "dn_construction": (
        "Apply RFC 4514 DN/RDN escaping (distinct from filter-value escaping) "
        "to any user input used to construct a distinguished name, or use a "
        "directory library's DN-builder API instead of string concatenation."
    ),
    "wildcard_presence": (
        "Reject or escape LDAP wildcard/presence metacharacters in fields "
        "that should match a single known value."
    ),
    "response_shape": (
        "Apply the same input validation as for boolean-differential "
        "findings; consider pagination/result-count limits independent of "
        "user-controlled filter breadth."
    ),
    "search_base_scope": (
        "Never construct the search base DN or scope from unvalidated user "
        "input; use a fixed, server-side base DN per tenant/OU boundary."
    ),
    "attribute_component": (
        "Do not allow user input to select or construct attribute "
        "descriptions or matching rules; use a fixed, allow-listed set of "
        "searchable attributes server-side."
    ),
    "null_encoding": (
        "Normalize and validate input encoding before filter construction; "
        "reject embedded NUL bytes and ambiguous percent-encoding at the "
        "input boundary rather than relying on downstream library behavior."
    ),
    "ldap_url_referral": (
        "Validate any LDAP URL components (host, port, base DN, filter) "
        "against an explicit allowlist before use, and disable automatic "
        "referral chasing in the LDAP client configuration."
    ),
}
