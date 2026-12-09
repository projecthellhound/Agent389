"""
Agent389 v16 — core/discovery/prescore.py
============================================
Fixes the audit's core finding (Part 7): v15's ExternalEndpointLoader
ingested every spider entry as a full-budget scannable Endpoint with no
LDAP-relevance gate — "blindly checking all the Spider findings," in the
user's words. This module ports CrossForge's score_candidate()/
triage_queue() pattern (core/prescore.py in CrossForge), adapted for LDAP
signals instead of SSRF signals.

Key adaptation vs. the direct SSRF port (documented in the audit, Part 7
Stage 1B point 2): LOW-tier endpoints are NOT discarded, only budget-capped.
LDAP injection surface is broader and harder to pre-classify with certainty
than SSRF surface — an innocuous "comment" or "notes" field can legitimately
reach an LDAP filter server-side in real codebases, so dropping LOW-tier
endpoints entirely would trade false positives for false negatives. This is
a deliberate, stated departure from a literal copy of the CrossForge
pattern, not an oversight.
"""

from __future__ import annotations

import re
from typing import List
from urllib.parse import urlparse

from core.models import Endpoint, PreScoreTier

# ---------------------------------------------------------------------------
# Signal 1 — parameter name patterns (ported from v15's risk_score(), which
# the audit noted was only ever used as a *sort key*, never as a *filter* —
# this module is what turns it into an actual gate)
# ---------------------------------------------------------------------------

HIGH_VALUE_PARAM_PATTERNS = [
    r"user(?:name)?", r"login", r"uid", r"cn", r"dn", r"member(?:of)?",
    r"group", r"ou", r"base(?:dn)?", r"filter", r"query", r"search",
    r"q", r"name", r"email", r"mail", r"account", r"auth", r"bind",
    r"password", r"pass", r"pwd", r"ldap", r"directory", r"attribute",
    r"sam(?:accountname)?", r"principal",
]

MEDIUM_VALUE_PARAM_PATTERNS = [
    r"id", r"code", r"token", r"key", r"value", r"field", r"term",
    r"criteria", r"lookup", r"find", r"target",
]

# ---------------------------------------------------------------------------
# Signal 2 — endpoint path patterns, word-boundary anchored (audit explicitly
# flagged v15's AUTH_EP_RE as not being extended into a full anchored set
# the way CrossForge does for SSRF — this fixes that)
# ---------------------------------------------------------------------------

HIGH_VALUE_ENDPOINT_PATTERNS = [
    r"(?:^|/)login(?:/|$)", r"(?:^|/)signin(?:/|$)", r"(?:^|/)auth(?:/|$)",
    r"(?:^|/)sso(?:/|$)", r"(?:^|/)ldap(?:/|$)", r"(?:^|/)directory(?:/|$)",
    r"(?:^|/)search(?:/|$)", r"(?:^|/)bind(?:/|$)", r"(?:^|/)member(?:s)?(?:/|$)",
    r"(?:^|/)group(?:s)?(?:/|$)", r"(?:^|/)user(?:s)?(?:/|$)",
    r"(?:^|/)account(?:s)?(?:/|$)", r"(?:^|/)lookup(?:/|$)",
    r"(?:^|/)validate(?:/|$)", r"(?:^|/)authenticate(?:/|$)",
    r"(?:^|/)profile(?:/|$)", r"(?:^|/)admin(?:/|$)",
]

# Response-shape signal: does the response body look directory-shaped
_DIRECTORY_SHAPE_RE = re.compile(
    r"\b(?:cn=|dc=|ou=|objectClass|distinguishedName|sAMAccountName|"
    r"memberOf|uid=)\b", re.IGNORECASE,
)

# Content that suggests this endpoint is definitely NOT LDAP-relevant —
# static assets, well-known non-directory paths
_NON_LDAP_PATH_RE = re.compile(
    r"\.(?:css|js|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|map)$|"
    r"/(?:static|assets|favicon\.ico|\.well-known)(?:/|$)",
    re.IGNORECASE,
)

_HIGH_PARAM_RE  = re.compile("|".join(HIGH_VALUE_PARAM_PATTERNS), re.IGNORECASE)
_MED_PARAM_RE   = re.compile("|".join(MEDIUM_VALUE_PARAM_PATTERNS), re.IGNORECASE)
_HIGH_ENDPOINT_RE = re.compile("|".join(HIGH_VALUE_ENDPOINT_PATTERNS), re.IGNORECASE)


def score_endpoint(ep: Endpoint, response_body_sample: str = "") -> Endpoint:
    """
    Assigns ep.pre_score (0-10) and ep.pre_score_tier. Mutates and returns
    the same Endpoint so this can be used inline in a list comprehension.
    """
    if _NON_LDAP_PATH_RE.search(urlparse(ep.url).path):
        ep.pre_score = 0.0
        ep.pre_score_tier = PreScoreTier.LOW
        ep.pre_score_reasons = ["static asset / non-directory path — floor score"]
        return ep

    score = 0.0
    reasons: List[str] = []

    all_params = list(ep.params) + list(ep.default_params.keys()) + list(ep.hidden_params.keys())
    for p in set(all_params):
        if _HIGH_PARAM_RE.search(p):
            score += 4.0
            reasons.append(f"parameter '{p}' matches LDAP-relevant name pattern")
            break
    else:
        for p in set(all_params):
            if _MED_PARAM_RE.search(p):
                score += 1.5
                reasons.append(f"parameter '{p}' matches generic-identifier pattern")
                break

    path = urlparse(ep.url).path
    if _HIGH_ENDPOINT_RE.search(path):
        score += 3.0
        reasons.append("endpoint path matches known LDAP-relevant function (auth/search/directory)")

    if response_body_sample and _DIRECTORY_SHAPE_RE.search(response_body_sample):
        score += 2.5
        reasons.append("response body contains directory-shaped content (cn=/dc=/objectClass/etc.)")

    if ep.method.upper() in ("POST", "PUT"):
        score += 0.5
        reasons.append("POST/PUT commonly carries auth or search-form data")

    if ep.auth_required:
        score += 0.5
        reasons.append("endpoint requires authentication — often gates directory-backed features")

    score = min(score, 10.0)
    if score >= 5.0:
        tier = PreScoreTier.HIGH
    elif score >= 2.0:
        tier = PreScoreTier.MEDIUM
    else:
        tier = PreScoreTier.LOW

    ep.pre_score = round(score, 2)
    ep.pre_score_tier = tier
    ep.pre_score_reasons = reasons
    return ep


def triage_endpoints(endpoints: List[Endpoint]) -> List[Endpoint]:
    """Orders HIGH -> MEDIUM -> LOW, highest score first within tier. This
    is the queue order Phase 4 budget allocation consumes."""
    def sort_key(ep: Endpoint):
        rank = {"high": 0, "medium": 1, "low": 2}[ep.pre_score_tier.value]
        return (rank, -ep.pre_score)
    return sorted(endpoints, key=sort_key)


def budget_for_tier(tier: PreScoreTier) -> str:
    """Maps a pre-score tier to the probe-budget policy Phase 4 should use.
    LOW-tier gets Tier-0-probe-only, promoted to full only if that probe
    fires — this is the mechanism, not just the label, of 'don't blindly
    scan everything.'"""
    return {
        PreScoreTier.HIGH:   "full",
        PreScoreTier.MEDIUM: "tier0_tier1",
        PreScoreTier.LOW:    "tier0_only_promote_on_signal",
    }[tier]
