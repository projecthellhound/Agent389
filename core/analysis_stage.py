"""
Agent389 — core/analysis_stage.py
====================================
Stage 3 — Analysis (IMPLEMENTATION.md section 6.3). Builds a
ParameterContext per candidate input, classifies baseline/error behavior,
and produces an AnalysisResult + approved_test_plan — but never asserts
the application's internal LDAP filter structure without direct evidence
(6.3.4), and never treats the "AI hypothesis" object as an executable
instruction (6.3.5: "This output is not a finding and is not an
executable request").
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional

from core.models import (
    AnalysisResult, Baseline, Endpoint, ParameterContext, ParamLocation,
)
from core.baseline import BaselineCollector
from core.http_client import HTTPClient

# ---------------------------------------------------------------------------
# filter_context_hypothesis patterns (6.3.4) — a hypothesis, not an assertion.
# Ordered most-specific-first; first match wins.
# ---------------------------------------------------------------------------
_CONTEXT_PATTERNS = [
    ("password_or_auth_filter", re.compile(r"pass(?:word)?$|pwd$|secret$", re.I)),
    ("username_lookup",         re.compile(r"user(?:name)?$|login$|uid$|sam(?:accountname)?$|principal$", re.I)),
    ("group_membership_lookup", re.compile(r"group$|member(?:of)?$|role$", re.I)),
    ("dn_like_input",           re.compile(r"^dn$|^cn$|^ou$|base(?:dn)?$|distinguishedname", re.I)),
    ("search_filter_fragment",  re.compile(r"filter$|query$|search$|^q$|criteria$|term$", re.I)),
    ("attribute_value",        re.compile(r"email|mail|name$|account$|id$|code$|token$|key$", re.I)),
]

_LIKELY_ROLE_BY_CONTEXT = {
    "password_or_auth_filter": "bind_credential",
    "username_lookup": "search_filter_value",
    "group_membership_lookup": "search_filter_value",
    "dn_like_input": "dn_component",
    "search_filter_fragment": "raw_filter_fragment",
    "attribute_value": "search_filter_value",
}


def hypothesize_filter_context(parameter_name: str) -> str:
    """Returns one of the 6.3.4 hypothesis labels, or 'unknown_context'.
    Pure name-pattern matching — explicitly a hypothesis for Stage 4 to
    test, never asserted as confirmed structure."""
    for label, pattern in _CONTEXT_PATTERNS:
        if pattern.search(parameter_name):
            return label
    return "unknown_context"


def build_parameter_context(
    ep: Endpoint, parameter_name: str, baseline: Optional[Baseline],
) -> ParameterContext:
    location = ParamLocation.UNKNOWN
    sample_value = ""
    for pi in ep.parameter_info:
        if pi.name == parameter_name:
            location = pi.location
            sample_value = pi.sample_value
            break
    if location is ParamLocation.UNKNOWN:
        location = ParamLocation.QUERY if ep.method.upper() == "GET" else ParamLocation.FORM

    hypothesis = hypothesize_filter_context(parameter_name)

    return ParameterContext(
        endpoint_id=ep.endpoint_id,
        parameter_name=parameter_name,
        parameter_location=location,
        data_type_hint="string",
        observed_reference_value=sample_value or ep.default_params.get(parameter_name, ""),
        authentication_context=ep.auth_context,
        content_type=ep.content_type,
        likely_ldap_role=_LIKELY_ROLE_BY_CONTEXT.get(hypothesis, "unknown"),
        filter_context_hypothesis=hypothesis,
        baseline_fingerprint=(
            f"{baseline.volatility.value}:{baseline.dominant_status}" if baseline else "no_baseline"
        ),
        volatility_class=baseline.volatility if baseline else None,
        prior_signals=list(ep.pre_score_reasons),
        context_confidence=0.6 if hypothesis != "unknown_context" else 0.2,
    )


def build_ai_hypothesis(ctx: ParameterContext) -> Dict[str, object]:
    """IMPLEMENTATION.md 6.3.5 structured object. This is advisory only —
    the policy engine (candidate_test_families_for in the detection stage)
    decides which test families actually run, independent of this
    function's ranking."""
    family_map = {
        "password_or_auth_filter": ["auth_class_transition", "error_based"],
        "username_lookup": ["boolean_differential", "error_based", "wildcard_presence"],
        "group_membership_lookup": ["boolean_differential", "wildcard_presence"],
        "dn_like_input": ["dn_construction"],
        "search_filter_fragment": ["error_based", "boolean_differential", "attribute_component"],
        "attribute_value": ["boolean_differential"],
        "unknown_context": ["boolean_differential"],
    }
    families = family_map.get(ctx.filter_context_hypothesis, ["boolean_differential"])
    return {
        "endpoint_id": ctx.endpoint_id,
        "parameter": ctx.parameter_name,
        "likely_context": ctx.filter_context_hypothesis,
        "candidate_test_families": families,
        "reasoning_summary": (
            f"Parameter name and location are consistent with a "
            f"{ctx.filter_context_hypothesis.replace('_', ' ')} pattern; this is a naming-based "
            f"hypothesis, not confirmed application behavior."
        ),
        "confidence": ctx.context_confidence,
        "requires_human_review": ctx.context_confidence < 0.5,
    }


def run_analysis_stage(
    endpoints: List[Endpoint], client: HTTPClient, baseline_samples: int = 4,
) -> AnalysisResult:
    """Stage 3 output. Only endpoints that actually have parameters are
    worth a baseline — Gate 3 (usable baseline + budget) is enforced by
    simply excluding endpoints whose baseline collection produced zero
    usable samples from the approved_test_plan."""
    result = AnalysisResult()
    collector = BaselineCollector(client, samples=baseline_samples)

    for ep in endpoints:
        if not ep.params:
            continue
        baseline = collector.collect(ep)
        result.baseline_profiles.append(baseline)
        result.endpoint_contexts.append(ep.endpoint_id)
        result.ldap_relevance_scores[ep.endpoint_id] = ep.pre_score

        baseline_ok = bool(baseline.samples) and baseline.volatility.value != "unstable"
        if not baseline_ok:
            result.error_classifications.append({
                "endpoint_id": ep.endpoint_id,
                "classification": "baseline_unusable",
                "detail": f"volatility={baseline.volatility.value}, samples={len(baseline.samples)}",
            })
            continue

        for param in ep.params:
            ctx = build_parameter_context(ep, param, baseline)
            result.parameter_contexts.append(ctx)
            hypothesis = build_ai_hypothesis(ctx)
            result.ai_hypotheses.append(hypothesis)
            result.approved_test_plan.append({
                "endpoint_id": ep.endpoint_id,
                "parameter": param,
                "candidate_test_families": hypothesis["candidate_test_families"],
            })

    return result
