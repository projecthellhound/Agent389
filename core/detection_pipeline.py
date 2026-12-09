"""
Agent389 v16 — core/detection_pipeline.py
=============================================
Three detectors, each independently gated through fp_filter.py before a
signal is allowed to become a finding candidate. No detector's raw signal
is ever reported directly — every path goes through the FP-filter layers,
per the user's explicit "should only provide true findings... not to flag
and mark by false positive and assuming it" requirement.

  ErrorBasedDetector          — malformed-filter payloads that surface an
                                 LDAP-parser-shaped error not present in
                                 baseline. Maps to VerificationGrade.CONFIRMED
                                 when FP-filter-clean (direct evidence).
  AuthClassTransitionDetector — for endpoints carrying credential-shaped
                                 params: does a wildcard/boolean-TRUE probe
                                 flip a failure-classified baseline into a
                                 success-classified response. CONFIRMED when
                                 FP-filter-clean (this is the auth-bypass
                                 case — strong, direct evidence).
  BooleanDifferentialDetector — generic result-shape differential between a
                                 TRUE-probe and a FALSE-probe against
                                 baseline. PROBABLE when FP-filter-clean
                                 (weaker than a class transition — requires
                                 the statistical replay layer, L3, to pass).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional
from urllib.parse import urlparse

from core.models import (
    Endpoint, Baseline, VolatilityClass, VerificationGrade, DetectionSignal, WAFState,
)
from core.http_client import HTTPClient, AccountLockoutGuard
from core.baseline import sim_delta
from core.payload_engine import BOOLEAN_TRUE_PAYLOADS, BOOLEAN_FALSE_PAYLOADS, ERROR_PAYLOADS
from core.fp_filter import FalsePositiveFilter
from core.analysis_stage import hypothesize_filter_context
from core.detectors import (
    classify_waf_interference, detect_dn_construction, detect_wildcard_presence,
    detect_response_shape, detect_null_encoding, detect_search_base_scope,
    detect_ldap_url_referral, detect_attribute_component, detect_second_order,
)

LDAP_ERROR_RE = re.compile(
    r"LDAPException|InvalidSearchFilter|invalid filter syntax|javax\.naming|"
    r"com\.sun\.jndi|System\.DirectoryServices|invalid dn syntax|"
    r"bad search filter|LdapErr|DSID-0C09|0x2030|00002030",
    re.IGNORECASE,
)

SUCCESS_RE = re.compile(r"welcome|logged in|dashboard|you are logged in", re.IGNORECASE)
FAILURE_RE = re.compile(r"invalid credentials|login failed|access denied|unauthorized", re.IGNORECASE)

CREDENTIAL_PARAM_RE = re.compile(r"pass(?:word)?|pwd|pass$", re.IGNORECASE)
IDENTITY_PARAM_RE = re.compile(r"user(?:name)?|login|uid|email|account", re.IGNORECASE)

# Common username guesses tried alongside a wildcard password when no known
# username is available (e.g. a crawler-discovered form, which only ever
# captures field NAMES, never values). This is the realistic real-world
# technique for blind auth-bypass testing: wildcarding BOTH the username and
# password fields together over-matches on any application that requires
# resolving to exactly one directory entry before authenticating (a common,
# reasonable app-layer safeguard) and self-defeats. Pairing the wildcard
# password with a plausible single username is what actually works, mirrors
# what a human pentester tries first, and is what real LDAP-injection
# auth-bypass advisories document as the technique.
COMMON_USERNAME_GUESSES = ["admin", "administrator", "root", "test", "guest", "user"]


def classify_response_class(body: str) -> str:
    if SUCCESS_RE.search(body):
        return "success"
    if FAILURE_RE.search(body):
        return "failure"
    return "neutral"


# ---------------------------------------------------------------------------
# Volatility-calibrated thresholds (v15's approach — kept, it was sound)
# ---------------------------------------------------------------------------

def threshold_for_volatility(vc: VolatilityClass) -> float:
    return {
        VolatilityClass.STATIC:   0.02,
        VolatilityClass.LOW:      0.06,
        VolatilityClass.MODERATE: 0.15,
        VolatilityClass.HIGH:     0.30,
        VolatilityClass.UNSTABLE: 0.50,
    }[vc]


@dataclass
class Candidate:
    endpoint: Endpoint
    parameter: str
    grade: VerificationGrade
    confidence: float
    detection_methods: List[str]
    evidence_summary: str
    payload_sample: str
    signals: List[DetectionSignal]


class DetectionPipeline:
    """Orchestrates the modular detector registry (IMPLEMENTATION.md 6.4.1)
    in ascending risk order, following the adaptive-selection sequence in
    6.4.4: suitability check (context hypothesis) -> lowest-risk family
    first -> escalate only when the preceding family produced no signal ->
    stop at first FP-filter-clean signal. Every detector's output passes
    through the same FalsePositiveFilter layers before becoming a
    Candidate; no detector's raw signal is ever reported directly.

    Disabled-by-default families (SecondOrderDetector,
    OperationConstructionDetector) are intentionally not called from the
    live active-probe loop — see core/detectors.py docstrings."""

    def __init__(
        self, client: HTTPClient, fp_filter: FalsePositiveFilter,
        allow_username_guessing: bool = False, scope_hosts: Optional[set] = None,
    ):
        self.client = client
        self.fp = fp_filter
        self.allow_username_guessing = allow_username_guessing
        self.scope_hosts = scope_hosts or set()
        self.waf_observations: List[dict] = []
        self.lockout_guard = AccountLockoutGuard()

    def run(self, ep: Endpoint, baseline: Baseline, baseline_body: str) -> List[Candidate]:
        threshold = threshold_for_volatility(baseline.volatility)
        candidates: List[Candidate] = []
        for param in ep.params:
            if self._waf_precheck_blocks(ep, param, baseline.dominant_status or 200):
                continue
            cand = self._test_param(ep, param, baseline_body, threshold)
            if cand:
                candidates.append(cand)
        return candidates

    def _waf_precheck_blocks(self, ep: Endpoint, param: str, baseline_status: int) -> bool:
        """6.4.7 — one cheap probe to detect interference before running
        the full detector chain for this parameter. On block/challenge/
        rate-limit, the parameter is recorded as untested, not as safe."""
        resp = self.client.send(ep, {param: ERROR_PAYLOADS[0]})
        state = classify_waf_interference(resp.status, resp.body, baseline_status)
        if state in (WAFState.NO_INTERFERENCE_OBSERVED, WAFState.POSSIBLE_FILTERING):
            return False
        self.waf_observations.append({
            "endpoint": ep.url, "parameter": param, "state": state.value,
            "note": "active detection skipped for this parameter — not marked as safe",
        })
        return True

    def _test_param(self, ep: Endpoint, param: str, baseline_body: str, threshold: float) -> Optional[Candidate]:
        context = hypothesize_filter_context(param)

        # ---- 1. Error-based (lowest risk class) -----------------------------
        for payload in ERROR_PAYLOADS:
            resp = self.client.send(ep, {param: payload})
            baseline_has_error = bool(LDAP_ERROR_RE.search(baseline_body))
            resp_has_error = bool(LDAP_ERROR_RE.search(resp.body))
            if resp_has_error and not baseline_has_error:
                cand = self._verify_error_based(ep, param, payload, baseline_body, threshold)
                if cand:
                    return cand

        # ---- 2. DN construction (only when context suggests a DN role) -----
        if context == "dn_like_input":
            result = detect_dn_construction(ep, param, baseline_body, threshold, self.client, self.fp)
            if result:
                return self._candidate_from_result(ep, param, result)

        # ---- 3. Credential-shaped param -> auth class-transition check -----
        if CREDENTIAL_PARAM_RE.search(param):
            cand = self._test_auth_class_transition(ep, param, baseline_body, threshold)
            if cand:
                return cand

        # ---- 4. Generic boolean differential --------------------------------
        cand = self._test_boolean_differential(ep, param, baseline_body, threshold)
        if cand:
            return cand

        # ---- 5. Wildcard/presence broadening ---------------------------------
        baseline_len = float(len(baseline_body))
        result = detect_wildcard_presence(ep, param, baseline_body, baseline_len, threshold, self.client, self.fp)
        if result:
            return self._candidate_from_result(ep, param, result)

        # ---- 6. Response-shape (structural) broadening -----------------------
        result = detect_response_shape(ep, param, baseline_body, threshold, self.client, self.fp)
        if result:
            return self._candidate_from_result(ep, param, result)

        # ---- 7. Search-base/scope (only matches base/ou/scope-named params) --
        result = detect_search_base_scope(ep, param, baseline_body, threshold, self.client, self.fp)
        if result:
            return self._candidate_from_result(ep, param, result)

        # ---- 8. Attribute/matching-rule component (only for filter-fragment context)
        if context == "search_filter_fragment":
            result = detect_attribute_component(ep, param, baseline_body, threshold, self.client, self.fp)
            if result:
                return self._candidate_from_result(ep, param, result)

        # ---- 9. NUL/encoding/canonicalization ---------------------------------
        result = detect_null_encoding(ep, param, baseline_body, threshold, self.client, self.fp)
        if result:
            return self._candidate_from_result(ep, param, result)

        # ---- 10. LDAP URL/referral (passive observation only) -----------------
        result = detect_ldap_url_referral(ep, param, self.scope_hosts or {urlparse(ep.url).netloc})
        if result:
            return self._candidate_from_result(ep, param, result)

        return None

    def _candidate_from_result(self, ep: Endpoint, param: str, result: dict) -> Candidate:
        return Candidate(
            endpoint=ep, parameter=param, grade=result["grade"], confidence=result["confidence"],
            detection_methods=result["detection_methods"], evidence_summary=result["evidence_summary"],
            payload_sample=result["payload_sample"], signals=result["signals"],
        )

    # ---- detector implementations -----------------------------------------

    def _verify_error_based(self, ep, param, payload, baseline_body, threshold) -> Optional[Candidate]:
        resp = self.client.send(ep, {param: payload})
        l1 = self.fp.layer1_benign_control(ep, param, baseline_body, resp.body, threshold)
        if not l1.passed:
            self.fp.record_fp(ep.url)
            return None
        l2 = self.fp.layer2_cross_parameter(ep, param, payload, baseline_body, threshold)
        if not l2.passed:
            self.fp.record_fp(ep.url)
            return None
        # error-based needs consistency, not necessarily statistical replay —
        # a parse error either happens or it doesn't (deterministic), so we
        # replay 3x expecting the SAME error each time rather than running
        # the full binomial test (which is designed for noisier signals).
        consistent = 0
        for _ in range(3):
            self.client.jitter_sleep()
            r = self.client.send(ep, {param: payload})
            if LDAP_ERROR_RE.search(r.body):
                consistent += 1
        if consistent < 3:
            self.fp.record_fp(ep.url)
            return None

        signals = [
            DetectionSignal("ErrorBased", True, 0.95, evidence=resp.body[:200]),
            DetectionSignal(l1.layer, True, 0.0, evidence=l1.reason),
            DetectionSignal(l2.layer, True, 0.0, evidence=l2.reason),
        ]
        return Candidate(
            endpoint=ep, parameter=param, grade=VerificationGrade.CONFIRMED,
            confidence=95.0, detection_methods=["error_based"],
            evidence_summary=f"Malformed-filter payload consistently (3/3 replays) produced an "
                              f"LDAP-parser-shaped error not present in baseline; benign-control "
                              f"and cross-parameter FP checks both passed clean.",
            payload_sample=payload, signals=signals,
        )

    def _test_auth_class_transition(self, ep, param, baseline_body, threshold) -> Optional[Candidate]:
        baseline_class = classify_response_class(baseline_body)

        # Companion identity-shaped params (e.g. "username") that have no
        # known-good value: pair the wildcard password with a short list of
        # common username guesses rather than wildcarding both fields (see
        # COMMON_USERNAME_GUESSES docstring for why — over-matching
        # self-defeats on apps that require a single resolved entry).
        companions = [
            p for p in ep.params
            if p != param and IDENTITY_PARAM_RE.search(p) and p not in ep.default_params
        ]
        # 6.2.3: common-username guessing is an explicit opt-in, off by
        # default — without it, a companion identity field with no known
        # value simply isn't paired (the wildcard-only probe below still
        # runs; it just won't self-defeat-avoid via a guessed username).
        if companions and self.allow_username_guessing:
            username_candidates = COMMON_USERNAME_GUESSES
        else:
            username_candidates = [None]

        for true_payload in BOOLEAN_TRUE_PAYLOADS:
            for username_guess in username_candidates:
                if self.lockout_guard.should_skip(ep.url):
                    # 5 non-bypassing auth probes already sent to this
                    # endpoint in this run — stop rather than risk tripping
                    # (or, worse, actually triggering) the target's own
                    # account-lockout policy on whatever identity these
                    # probes resolved to.
                    return None
                probe_params = {param: true_payload}
                if companions and username_guess is not None:
                    for c in companions:
                        probe_params[c] = username_guess
                resp = self.client.send(ep, probe_params)
                true_class = classify_response_class(resp.body)
                if true_class != "success":
                    self.lockout_guard.mark_attempt(ep.url)
                if not (baseline_class != "success" and true_class == "success"):
                    continue

                # candidate class transition — verify through FP layers
                l1 = self.fp.layer1_benign_control(ep, param, baseline_body, resp.body, threshold)
                if not l1.passed:
                    self.fp.record_fp(ep.url); continue
                l2 = self.fp.layer2_cross_parameter(ep, param, true_payload, baseline_body, threshold)
                if not l2.passed:
                    self.fp.record_fp(ep.url); continue
                # replay consistency: the class transition should reproduce
                # every time (deterministic auth bypass, not a fluke)
                consistent = 0
                for _ in range(3):
                    self.client.jitter_sleep()
                    r = self.client.send(ep, probe_params)
                    if classify_response_class(r.body) == "success":
                        consistent += 1
                if consistent < 3:
                    self.fp.record_fp(ep.url); continue

                companion_note = (
                    f" (companion field(s) {companions} were set to a guessed common value "
                    f"'{username_guess}', since no known-good value was available)"
                    if companions and username_guess is not None else ""
                )
                signals = [
                    DetectionSignal("AuthClassTransition", True, 0.95,
                                     evidence=f"baseline={baseline_class} -> injected={true_class}"),
                    DetectionSignal(l1.layer, True, 0.0, evidence=l1.reason),
                    DetectionSignal(l2.layer, True, 0.0, evidence=l2.reason),
                ]
                return Candidate(
                    endpoint=ep, parameter=param, grade=VerificationGrade.CONFIRMED,
                    confidence=95.0, detection_methods=["auth_class_transition"],
                    evidence_summary=f"Injecting an LDAP wildcard/boolean-TRUE value into '{param}'"
                                      f"{companion_note} flipped the response from a "
                                      f"{baseline_class}-classified state to success, reproducibly "
                                      f"(3/3 replays), with benign-control and cross-parameter checks "
                                      f"both passing clean — consistent with an LDAP-filter "
                                      f"authentication bypass.",
                    payload_sample=true_payload, signals=signals,
                )
        return None

    def _test_boolean_differential(self, ep, param, baseline_body, threshold) -> Optional[Candidate]:
        true_resp = self.client.send(ep, {param: BOOLEAN_TRUE_PAYLOADS[0]})
        false_resp = self.client.send(ep, {param: BOOLEAN_FALSE_PAYLOADS[0]})
        delta_true = sim_delta(baseline_body, true_resp.body)
        delta_false = sim_delta(baseline_body, false_resp.body)

        if not (delta_true >= threshold and delta_false < threshold):
            return None  # no differential — nothing to verify

        l1 = self.fp.layer1_benign_control(ep, param, baseline_body, true_resp.body, threshold)
        if not l1.passed:
            self.fp.record_fp(ep.url)
            return None
        l2 = self.fp.layer2_cross_parameter(ep, param, BOOLEAN_TRUE_PAYLOADS[0], baseline_body, threshold)
        if not l2.passed:
            self.fp.record_fp(ep.url)
            return None
        l3_result, hits, trials = self.fp.layer3_replay_stability(ep, param, BOOLEAN_TRUE_PAYLOADS[0], baseline_body, threshold)
        if not l3_result.passed:
            self.fp.record_fp(ep.url)
            return None

        signals = [
            DetectionSignal("BooleanDifferential", True, 0.75,
                             evidence=f"delta_true={delta_true} delta_false={delta_false} threshold={threshold}"),
            DetectionSignal(l1.layer, True, 0.0, evidence=l1.reason),
            DetectionSignal(l2.layer, True, 0.0, evidence=l2.reason),
            DetectionSignal(l3_result.layer, True, 0.0, evidence=f"{l3_result.reason} ({hits}/{trials})"),
        ]
        return Candidate(
            endpoint=ep, parameter=param, grade=VerificationGrade.PROBABLE,
            confidence=85.0, detection_methods=["boolean_differential"],
            evidence_summary=f"Boolean-TRUE probe produced a significant response delta "
                              f"({delta_true} >= {threshold}) while a boolean-FALSE probe with "
                              f"similar syntactic shape did not ({delta_false} < {threshold}); "
                              f"replay across {trials} trials confirmed statistical significance "
                              f"({hits}/{trials} hits), benign-control and cross-parameter checks "
                              f"passed clean.",
            payload_sample=BOOLEAN_TRUE_PAYLOADS[0], signals=signals,
        )
