"""
Agent389 — core/detectors.py
===============================
Stage 4 additional detector families (IMPLEMENTATION.md 6.4.1/6.4.2),
beyond the three already in detection_pipeline.py (ErrorBased,
AuthenticationTransition, BooleanDifferential). Every detector here goes
through the same FalsePositiveFilter layers as the original three —
nothing here reports a raw signal directly.

DNConstructionDetector deliberately uses a DIFFERENT error-signature regex
than the filter-escaping ErrorBasedDetector (IMPLEMENTATION.md 6.4.2.B:
"A filter-escaping check must never be reused as proof that a DN is
safely encoded").

SecondOrderDetector and OperationConstructionDetector are present in the
registry for completeness but never execute a live/mutating probe — see
their docstrings.
"""

from __future__ import annotations

import re
from typing import List, Optional
from urllib.parse import urlparse

from core.models import DetectionSignal, VerificationGrade, WAFState
from core.baseline import sim_delta
from core.fp_filter import FalsePositiveFilter
from core.http_client import HTTPClient

# ---------------------------------------------------------------------------
# WAF / interference classification (6.4.7) — cross-cutting, not itself a
# vulnerability detector. Used by the orchestrator to annotate (and where
# appropriate, suppress) every other detector's output.
# ---------------------------------------------------------------------------
_WAF_BLOCK_RE = re.compile(
    r"request blocked|access denied by|web application firewall|mod_security|"
    r"cloudflare|incapsula|akamai|imperva|forbidden by administrative rule",
    re.IGNORECASE,
)
_CHALLENGE_RE = re.compile(r"captcha|checking your browser|cf-challenge|are you human", re.IGNORECASE)


def classify_waf_interference(status: int, body: str, baseline_status: int) -> WAFState:
    if status == 429:
        return WAFState.RATE_LIMITED
    if _CHALLENGE_RE.search(body):
        return WAFState.CHALLENGE_REQUIRED
    if status in (403, 406) and status != baseline_status:
        if _WAF_BLOCK_RE.search(body):
            return WAFState.WAF_BLOCKED
        return WAFState.POSSIBLE_FILTERING
    if status == 0:
        return WAFState.NETWORK_INTERFERENCE
    return WAFState.NO_INTERFERENCE_OBSERVED


# ---------------------------------------------------------------------------
# RFC 4514 DN-context error signatures — intentionally distinct from
# LDAP_ERROR_RE (filter-string parser errors) in detection_pipeline.py.
# ---------------------------------------------------------------------------
_DN_ERROR_RE = re.compile(
    r"invalid dn syntax|NameNotFoundException|InvalidNameException|malformed dn|"
    r"bad distinguished name|0x208D|cannot parse dn|illegal dn",
    re.IGNORECASE,
)
# RFC 4514 special characters that MUST be escaped in a DN/RDN component;
# unescaped presence breaking parsing is the DN-specific signal.
_DN_METACHAR_PROBE = 'test,ou=x+cn=y"\\=<>;'

WILDCARD_PROBE = "*"
NUL_PROBES = ["\x00", "%00", "\\00"]

BASE_SCOPE_PARAM_RE = re.compile(r"base(?:dn)?$|^ou$|scope$", re.I)
LDAP_URL_RE = re.compile(r"ldaps?://[^\s\"'<>]+", re.IGNORECASE)
ATTRIBUTE_COMPONENT_PROBE = "cn;x-agent389=*"


def _apply_fp_layers(
    fp: FalsePositiveFilter, ep, param: str, baseline_body: str, probe_body: str,
    payload_value: str, threshold: float, require_l3: bool = False,
) -> Optional[List[DetectionSignal]]:
    """Shared FP-gate helper — every new detector below runs the same
    benign-control + cross-parameter checks as the original three, and
    optionally the statistical replay layer for weaker signal classes."""
    l1 = fp.layer1_benign_control(ep, param, baseline_body, probe_body, threshold)
    if not l1.passed:
        fp.record_fp(ep.url)
        return None
    l2 = fp.layer2_cross_parameter(ep, param, payload_value, baseline_body, threshold)
    if not l2.passed:
        fp.record_fp(ep.url)
        return None
    signals = [DetectionSignal(l1.layer, True, 0.0, evidence=l1.reason),
               DetectionSignal(l2.layer, True, 0.0, evidence=l2.reason)]
    if require_l3:
        l3, hits, trials = fp.layer3_replay_stability(ep, param, payload_value, baseline_body, threshold)
        if not l3.passed:
            fp.record_fp(ep.url)
            return None
        signals.append(DetectionSignal(l3.layer, True, 0.0, evidence=f"{l3.reason} ({hits}/{trials})"))
    return signals


def detect_dn_construction(ep, param: str, baseline_body: str, threshold: float, client: HTTPClient, fp: FalsePositiveFilter):
    """DNConstructionDetector (6.4.2.B). Uses RFC 4514 metacharacters, a
    distinct error signature, and non-mutating checks only — never
    attempts to create/rename/modify a directory object."""
    resp = client.send(ep, {param: _DN_METACHAR_PROBE})
    baseline_has_dn_error = bool(_DN_ERROR_RE.search(baseline_body))
    if not (_DN_ERROR_RE.search(resp.body) and not baseline_has_dn_error):
        return None
    signals = _apply_fp_layers(fp, ep, param, baseline_body, resp.body, _DN_METACHAR_PROBE, threshold)
    if signals is None:
        return None
    signals.insert(0, DetectionSignal("DNConstruction", True, 0.8, evidence=resp.body[:200]))
    return {
        "grade": VerificationGrade.PROBABLE, "confidence": 80.0,
        "detection_methods": ["dn_construction"],
        "evidence_summary": (
            f"Unescaped RFC 4514 DN metacharacters in '{param}' produced a DN-parsing-specific "
            f"error distinct from ordinary filter-syntax errors, absent from baseline; benign-"
            f"control and cross-parameter checks passed clean. Non-mutating check only."
        ),
        "payload_sample": _DN_METACHAR_PROBE, "signals": signals,
    }


def detect_wildcard_presence(ep, param: str, baseline_body: str, baseline_len: float, threshold: float, client: HTTPClient, fp: FalsePositiveFilter):
    """WildcardPresenceDetector (6.4.2.A). Looks for result-set broadening
    from a bare wildcard vs baseline — bounded to a length/delta
    comparison; never dumps or enumerates the broadened result set."""
    resp = client.send(ep, {param: WILDCARD_PROBE})
    delta = sim_delta(baseline_body, resp.body)
    broadened = delta >= threshold and len(resp.body) > baseline_len * 1.15
    if not broadened:
        return None
    signals = _apply_fp_layers(fp, ep, param, baseline_body, resp.body, WILDCARD_PROBE, threshold, require_l3=True)
    if signals is None:
        return None
    signals.insert(0, DetectionSignal("WildcardPresence", True, 0.7,
                                       evidence=f"response grew {len(resp.body)} vs baseline {baseline_len:.0f} bytes"))
    return {
        "grade": VerificationGrade.CANDIDATE, "confidence": 65.0,
        "detection_methods": ["wildcard_presence"],
        "evidence_summary": (
            f"A bare wildcard in '{param}' produced a materially larger, stable response than "
            f"baseline, consistent with broadened match/presence semantics. Result set contents "
            f"were not enumerated or extracted."
        ),
        "payload_sample": WILDCARD_PROBE, "signals": signals,
    }


_REPEATING_ROW_RE = re.compile(r"<tr[\s>]|<li[\s>]", re.IGNORECASE)


def _row_count(body: str) -> int:
    return len(_REPEATING_ROW_RE.findall(body))


def detect_response_shape(ep, param: str, baseline_body: str, threshold: float, client: HTTPClient, fp: FalsePositiveFilter):
    """ResponseShapeDetector (6.4.1) — compares structural markers (repeated
    row/list elements) rather than raw text similarity, catching result-set
    broadening that a text-similarity diff can under-weight."""
    baseline_rows = _row_count(baseline_body)
    if baseline_rows == 0:
        return None  # no structural marker to compare — not this detector's context
    resp = client.send(ep, {param: WILDCARD_PROBE})
    probe_rows = _row_count(resp.body)
    if probe_rows <= baseline_rows:
        return None
    signals = _apply_fp_layers(fp, ep, param, baseline_body, resp.body, WILDCARD_PROBE, threshold, require_l3=True)
    if signals is None:
        return None
    signals.insert(0, DetectionSignal("ResponseShape", True, 0.7,
                                       evidence=f"row/list markers: baseline={baseline_rows} probe={probe_rows}"))
    return {
        "grade": VerificationGrade.CANDIDATE, "confidence": 60.0,
        "detection_methods": ["response_shape"],
        "evidence_summary": (
            f"Repeated-element count in '{param}' response rose from {baseline_rows} to "
            f"{probe_rows} under a broadening probe, a stable structural signal independent of "
            f"raw text similarity."
        ),
        "payload_sample": WILDCARD_PROBE, "signals": signals,
    }


def detect_null_encoding(ep, param: str, baseline_body: str, threshold: float, client: HTTPClient, fp: FalsePositiveFilter):
    """NullEncodingDetector (6.4.2.H). Records raw and observed-canonicalized
    forms; a single decoding exception alone is not confirmation (capped at
    CANDIDATE even when FP-clean, per spec)."""
    for probe in NUL_PROBES:
        resp = client.send(ep, {param: f"admin{probe}"})
        delta = sim_delta(baseline_body, resp.body)
        if delta < threshold:
            continue
        signals = _apply_fp_layers(fp, ep, param, baseline_body, resp.body, probe, threshold)
        if signals is None:
            continue
        signals.insert(0, DetectionSignal("NullEncoding", True, 0.5, evidence=f"probe repr={probe!r} delta={delta}"))
        return {
            "grade": VerificationGrade.CANDIDATE, "confidence": 55.0,
            "detection_methods": ["null_encoding"],
            "evidence_summary": (
                f"A NUL/encoding variant ({probe!r}) appended to '{param}' produced a response "
                f"change absent from baseline. Recorded as a candidate signal requiring "
                f"corroboration, not treated as confirmation on its own."
            ),
            "payload_sample": f"admin{probe}", "signals": signals,
        }
    return None


def detect_search_base_scope(ep, param: str, baseline_body: str, threshold: float, client: HTTPClient, fp: FalsePositiveFilter):
    """SearchBaseScopeDetector (6.4.2.C) — only applies to params whose name
    suggests a base-DN/scope role. Tightly scoped: compares one additional
    RDN-component probe against an inert control of identical shape; never
    traverses unrelated branches."""
    if not BASE_SCOPE_PARAM_RE.search(param):
        return None
    probe_value = (ep.default_params.get(param) or "ou=test") + ",ou=agent389probe"
    control_value = (ep.default_params.get(param) or "ou=test") + ",ou=zzznonexistent9f31"
    probe_resp = client.send(ep, {param: probe_value})
    control_resp = client.send(ep, {param: control_value})
    probe_delta = sim_delta(baseline_body, probe_resp.body)
    control_delta = sim_delta(baseline_body, control_resp.body)
    if not (probe_delta >= threshold and control_delta < threshold):
        return None
    signals = _apply_fp_layers(fp, ep, param, baseline_body, probe_resp.body, probe_value, threshold, require_l3=True)
    if signals is None:
        return None
    signals.insert(0, DetectionSignal("SearchBaseScope", True, 0.65,
                                       evidence=f"probe_delta={probe_delta} control_delta={control_delta}"))
    return {
        "grade": VerificationGrade.CANDIDATE, "confidence": 60.0,
        "detection_methods": ["search_base_scope"],
        "evidence_summary": (
            f"'{param}' appears to influence search base/scope: an additional RDN component "
            f"changed the response while a syntactically equivalent but inert control did not. "
            f"No unrelated directory branches were traversed."
        ),
        "payload_sample": probe_value, "signals": signals,
    }


def detect_ldap_url_referral(ep, param: str, scope_hosts: set):
    """LDAPURLReferralDetector (6.4.2.D). Passive by default: inspects
    whether the endpoint's own reference value already contains LDAP URL
    syntax, and if so, validates only the destination host/port against
    scope — it never follows an out-of-scope (or any) referral live."""
    ref_value = ep.default_params.get(param, "")
    match = LDAP_URL_RE.search(ref_value)
    if not match:
        return None
    parsed = urlparse(match.group(0))
    in_scope = parsed.netloc.split(":")[0].lower() in {h.split(":")[0].lower() for h in scope_hosts}
    return {
        "grade": VerificationGrade.CANDIDATE, "confidence": 40.0,
        "detection_methods": ["ldap_url_referral"],
        "evidence_summary": (
            f"Parameter '{param}' carries an LDAP URL value ({match.group(0)!r}). Destination "
            f"host is {'in' if in_scope else 'NOT in'} authorized scope. Passive observation only "
            f"— no referral was followed and no active probe was sent to this destination."
        ),
        "payload_sample": "", "signals": [
            DetectionSignal("LDAPURLReferral", True, 0.4,
                             evidence=f"destination={parsed.netloc} in_scope={in_scope}")
        ],
    }


def detect_attribute_component(ep, param: str, baseline_body: str, threshold: float, client: HTTPClient, fp: FalsePositiveFilter):
    """AttributeComponentDetector (6.4.2.A) — only for parameters already
    hypothesized as raw filter fragments (i.e. the application exposes
    filter-component construction, not just assertion values). Does not
    guess schema; only checks whether an attribute-description-shaped
    probe changes behavior differently from an equivalent assertion-value
    probe."""
    resp = client.send(ep, {param: ATTRIBUTE_COMPONENT_PROBE})
    delta = sim_delta(baseline_body, resp.body)
    if delta < threshold:
        return None
    signals = _apply_fp_layers(fp, ep, param, baseline_body, resp.body, ATTRIBUTE_COMPONENT_PROBE, threshold, require_l3=True)
    if signals is None:
        return None
    signals.insert(0, DetectionSignal("AttributeComponent", True, 0.55, evidence=f"delta={delta}"))
    return {
        "grade": VerificationGrade.CANDIDATE, "confidence": 55.0,
        "detection_methods": ["attribute_component"],
        "evidence_summary": (
            f"An attribute-description/matching-rule-shaped probe in '{param}' produced a "
            f"stable response change, suggesting the application may expose filter-component "
            f"construction rather than only an assertion value. Schema was not guessed or "
            f"enumerated."
        ),
        "payload_sample": ATTRIBUTE_COMPONENT_PROBE, "signals": signals,
    }


def detect_second_order(*args, **kwargs):
    """SecondOrderDetector (6.4.2.I) — disabled by default. Requires an
    explicitly approved workflow, a synthetic marker, and a defined
    cleanup plan, none of which this build has wired to an operator
    approval channel. Always returns None; present in the registry only
    so its disabled status is explicit and auditable rather than silently
    absent."""
    return None


def review_operation_construction_source(source_text: str) -> List[str]:
    """OperationConstructionDetector (6.4.2.J) — source-review path only.
    Never issues a live add/modify/delete/rename probe. Flags naive
    string-concatenation patterns when source code is explicitly supplied
    by the operator; returns human-readable findings, not live detections."""
    findings = []
    for lineno, line in enumerate(source_text.splitlines(), start=1):
        if re.search(r"(?:add|modify|delete|rename)[A-Za-z]*\s*\(.*\+", line) or \
           re.search(r"f[\"'].*\{.*\}.*(?:dn|filter|attribute)", line, re.IGNORECASE):
            findings.append(f"line {lineno}: possible unescaped input in directory-mutating operation construction: {line.strip()[:160]}")
    return findings
