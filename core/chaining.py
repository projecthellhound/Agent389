"""
Agent389 v16 — core/chaining.py
==================================
Phase 6 — attack-chain correlation. Deliberately conservative: a chain
link is only created from an ACTUAL data dependency (this finding literally
would not have been discoverable without that one), never from a guessed
or inferred relationship. This is the mechanism behind the audit's "map
chaining vuln" requirement (Part 6/8) — it populates HandoffFinding's
chain_depth/attack_chain fields with real logic instead of leaving them at
their v15 default of unused.
"""
from __future__ import annotations

from typing import List, Optional

from core.models import (
    RawLDAPFinding, DirectoryObjectFinding, HandoffFinding, ChainRelationship,
    ChainNode, ChainEdge, ChainNodeType, ChainEdgeType, ChainEdgeConfidence,
    ImpactAnalysisResult, ExploitValidationRecord, ExploitValidationState,
    WAFState,
)


def correlate_bind_to_enumeration(
    bind_finding: RawLDAPFinding, directory_findings: List[DirectoryObjectFinding],
) -> List[DirectoryObjectFinding]:
    """Every DirectoryObjectFinding discovered in Phase 2b is a direct
    consequence of the bind achieved in Phase 2 — without that bind
    (anonymous or weak-credential), none of Phase 2b's enumeration could
    have run at all. This records that dependency explicitly rather than
    reporting the ACL/RBCD/Kerberoasting findings as if they were
    independently discoverable."""
    for finding in directory_findings:
        finding.evidence.setdefault("chain", {})
        finding.evidence["chain"] = {
            "upstream_finding_id": bind_finding.finding_id,
            "relationship": ChainRelationship.ACCESS_ENABLES_ENUM.value,
            "narrative": (
                f"This finding was only reachable because {bind_finding.finding_type} "
                f"({bind_finding.finding_id}) granted directory read access in the first place."
            ),
        }
    return directory_findings


def build_chain_narrative(
    bind_finding: RawLDAPFinding, directory_findings: List[DirectoryObjectFinding],
) -> str:
    """Human-readable attack narrative for the report (audit Part 8, Phase
    8 requirement) — written the way a pentester would summarize a chain,
    not as a flat list of disconnected findings."""
    if not directory_findings:
        return ""
    critical = [f for f in directory_findings if f.severity.value == "critical"]
    lines = [
        f"{bind_finding.description} This access was used to enumerate the directory, "
        f"which revealed {len(directory_findings)} object-level finding(s)."
    ]
    if critical:
        names = ", ".join(f.finding_type for f in critical[:3])
        lines.append(
            f"Of particular concern: {len(critical)} of these are CRITICAL severity ({names}"
            f"{', ...' if len(critical) > 3 else ''}), meaning the initial "
            f"{bind_finding.finding_type} finding alone is sufficient to reach a "
            f"high-privilege compromise path, not merely read directory contents."
        )
    return " ".join(lines)


# ---------------------------------------------------------------------------
# Stage 6 graph-based correlator (IMPLEMENTATION.md 6.6.3/6.6.4). The
# narrative functions above are kept as-is for the human-readable summary;
# this extends the same underlying relationships into an explicit,
# confidence-labeled node/edge graph. A chain edge is only ever created
# from a real data dependency (e.g. "this finding literally depends on
# that bind") — never merely because two findings share a host (6.6.3).
# ---------------------------------------------------------------------------

def build_chain_graph(
    raw_findings: List[RawLDAPFinding],
    directory_findings: List[DirectoryObjectFinding],
    handoff_findings: List[HandoffFinding],
    exploit_records: List[ExploitValidationRecord],
) -> tuple:
    """Returns (nodes, edges)."""
    nodes: List[ChainNode] = []
    edges: List[ChainEdge] = []

    bind_finding = next(
        (f for f in raw_findings if f.finding_type in ("ANONYMOUS_BIND_ALLOWED", "SUPPLIED_CREDENTIALS_ACCEPTED", "WEAK_CREDENTIALS_ACCEPTED")),
        None,
    )
    if bind_finding:
        bind_node_type = (
            ChainNodeType.ANONYMOUS_BIND_FINDING if bind_finding.finding_type == "ANONYMOUS_BIND_ALLOWED"
            else ChainNodeType.AUTHENTICATION_WEAKNESS
        )
        nodes.append(ChainNode(
            node_id=bind_finding.finding_id, node_type=bind_node_type,
            finding_id=bind_finding.finding_id, description=bind_finding.description,
        ))

    for df in directory_findings:
        node_id = f"dir-{df.finding_type}-{df.object_dn}"
        nodes.append(ChainNode(
            node_id=node_id, node_type=ChainNodeType.ACL_WEAKNESS,
            finding_id=node_id, description=f"{df.finding_type} on {df.object_dn}",
        ))
        if bind_finding:
            # This IS a real data dependency: directory enumeration could
            # only run because the bind in Stage 2 succeeded (6.6.3
            # example relationship) — EVIDENCE_SUPPORTED, not INFERRED,
            # because the dependency is structural (Phase 2b only invokes
            # with a working_bind tuple), not a guess.
            edges.append(ChainEdge(
                source_id=bind_finding.finding_id, target_id=node_id,
                edge_type=ChainEdgeType.ENABLES, confidence=ChainEdgeConfidence.EVIDENCE_SUPPORTED,
                evidence_reference=bind_finding.finding_id,
                explanation=(
                    f"Directory enumeration that surfaced this finding only ran because "
                    f"{bind_finding.finding_type} ({bind_finding.finding_id}) provided directory "
                    f"read access first."
                ),
            ))

    for hf in handoff_findings:
        node_id = hf.finding_id
        nodes.append(ChainNode(
            node_id=node_id, node_type=ChainNodeType.LDAP_INJECTION_FINDING,
            finding_id=node_id, description=hf.title,
        ))

        # Link a CONFIRMED injection finding to its validated impact, if any
        # (6.6.3 example: confirmed injection -> demonstrated impact).
        matching_records = [
            r for r in exploit_records
            if r.finding_id == f"{hf.endpoint_url}:{hf.parameter}" or r.finding_id.endswith(f":{hf.parameter}")
        ]
        for rec in matching_records:
            impact_node_id = f"impact-{rec.finding_id}"
            if rec.state == ExploitValidationState.VALIDATED:
                nodes.append(ChainNode(
                    node_id=impact_node_id, node_type=ChainNodeType.CONFIRMED_IMPACT,
                    finding_id=impact_node_id, description=rec.minimum_impact_demonstrated or rec.proof_objective,
                ))
                edges.append(ChainEdge(
                    source_id=node_id, target_id=impact_node_id,
                    edge_type=ChainEdgeType.ENABLES, confidence=ChainEdgeConfidence.DIRECTLY_VALIDATED,
                    evidence_reference=rec.approved_test_case_id,
                    explanation=f"Stage 5 directly reproduced the proof objective: {rec.proof_objective}",
                ))
            elif rec.state in (ExploitValidationState.BLOCKED_BY_WAF,):
                edges.append(ChainEdge(
                    source_id=node_id, target_id=node_id,
                    edge_type=ChainEdgeType.REQUIRES_MANUAL_VALIDATION,
                    confidence=ChainEdgeConfidence.UNVERIFIED,
                    evidence_reference=rec.reason,
                    explanation="Impact validation was blocked by WAF/filtering interference; do not treat as safe.",
                ))

    return nodes, edges


def analyze_impact(hf: HandoffFinding) -> dict:
    """IMPLEMENTATION.md 6.6.1 — answers the impact-analysis questions for
    one finding using only what was actually demonstrated, never assumed."""
    auth_related = "auth" in " ".join(hf.detection_methods).lower()
    return {
        "finding_id": hf.finding_id,
        "application_function_affected": hf.endpoint_url,
        "controlling_parameter": hf.parameter,
        "affects_authentication": auth_related,
        "reachable_anonymously": "login" in hf.endpoint_url.lower() or auth_related,
        "demonstrated_impact": hf.evidence_summary,
        "minimum_demonstrated_impact": (
            "Authentication-outcome transition" if auth_related else "Response-behavior differential"
        ),
        "unverified_beyond_this": (
            "Data exposure scope, directory-wide reach, and any downstream application "
            "authorization impact were not tested beyond the minimum proof objective."
        ),
        "remediation_control": hf.remediation,
    }


def run_impact_analysis_stage(
    raw_findings: List[RawLDAPFinding],
    directory_findings: List[DirectoryObjectFinding],
    handoff_findings: List[HandoffFinding],
    exploit_records: List[ExploitValidationRecord],
    waf_observations: List[dict],
) -> ImpactAnalysisResult:
    """Stage 6 output (IMPLEMENTATION.md 6.6's Stage 6 output block)."""
    nodes, edges = build_chain_graph(raw_findings, directory_findings, handoff_findings, exploit_records)

    validated = [analyze_impact(hf) for hf in handoff_findings if hf.verification_grade.value == "confirmed"]
    unverified = [analyze_impact(hf) for hf in handoff_findings if hf.verification_grade.value != "confirmed"]

    residual_risks = []
    if waf_observations:
        residual_risks.append(
            f"{len(waf_observations)} parameter(s) were skipped due to WAF/filtering interference — "
            f"WAF effectiveness and backend vulnerability are separate questions; these are untested, "
            f"not confirmed-safe (6.4.7/6.6.5)."
        )
    if directory_findings:
        residual_risks.append(
            "Directory ACL/security findings are reported as a separate finding class from LDAP "
            "injection and are not implied to be a consequence of it unless a supported evidence "
            "edge connects them (6.6.2)."
        )

    bind_finding = next(
        (f for f in raw_findings if f.finding_type in ("ANONYMOUS_BIND_ALLOWED", "SUPPLIED_CREDENTIALS_ACCEPTED", "WEAK_CREDENTIALS_ACCEPTED")),
        None,
    )
    narrative = build_chain_narrative(bind_finding, directory_findings) if bind_finding else ""

    return ImpactAnalysisResult(
        validated_impacts=validated,
        directory_security_findings=directory_findings,
        chain_nodes=nodes,
        chain_edges=edges,
        impact_summary=narrative or (
            f"{len(validated)} confirmed finding(s) with validated impact; "
            f"{len(unverified)} finding(s) remain unverified or below CONFIRMED grade."
        ),
        unverified_impacts=unverified,
        residual_risks=residual_risks,
    )
