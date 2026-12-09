"""
Agent389 v16 — core/reporter.py
==================================
Serializes ScanHandoff to JSON and SARIF 2.1.0. SARIF was declared as a
supported output_format in v15's ScanConfig but never actually implemented
(audit Part 6) — this closes that gap so results can feed GitHub code
scanning / GitLab SAST / Azure DevOps dashboards.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict
from urllib.parse import urlparse

from core.models import ScanHandoff, HandoffFinding, Severity

AGENT389_VERSION = "17.0"
TEST_CATALOGUE_VERSION = "1.0"


def to_json(handoff: ScanHandoff) -> str:
    def _default(o):
        if hasattr(o, "value"):  # Enum
            return o.value
        if hasattr(o, "__dict__"):
            return o.__dict__
        return str(o)
    return json.dumps(handoff, default=_default, indent=2)


_SARIF_SEVERITY = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _sarif_rule(finding: HandoffFinding) -> Dict[str, Any]:
    method = finding.detection_methods[0] if finding.detection_methods else "generic"
    return {
        "id": f"agent389-{method}",
        "name": finding.title.replace(" ", ""),
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.evidence_summary or finding.title},
        "help": {"text": finding.remediation or "See LDAP injection prevention guidance."},
        "properties": {
            "security-severity": str(finding.cvss_score),
            "tags": ["security", "ldap-injection", method],
        },
    }


def _sarif_result(finding: HandoffFinding) -> Dict[str, Any]:
    parsed = urlparse(finding.endpoint_url)
    return {
        "ruleId": f"agent389-{finding.detection_methods[0] if finding.detection_methods else 'generic'}",
        "level": _SARIF_SEVERITY.get(finding.severity, "warning"),
        "message": {"text": finding.evidence_summary or finding.title},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": parsed.path or "/"},
                "region": {"startLine": 1},
            },
            "logicalLocations": [{"name": finding.parameter, "kind": "parameter"}],
        }],
        "partialFingerprints": {"findingId": finding.finding_id},
        "properties": {
            "verificationGrade": finding.verification_grade.value,
            "confidenceScore": finding.confidence_score,
            "cvssVector": finding.cvss_vector,
            "chainDepth": finding.chain_depth,
            "method": finding.method,
            "fullUrl": finding.endpoint_url,
        },
    }


def to_sarif(handoff: ScanHandoff) -> str:
    rules = {}
    results = []
    for f in handoff.findings:
        rule = _sarif_rule(f)
        rules[rule["id"]] = rule
        results.append(_sarif_result(f))

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Agent389",
                    "version": "16.0",
                    "informationUri": "https://github.com/agent389/agent389",
                    "rules": list(rules.values()),
                }
            },
            "results": results,
            "properties": {
                "scanId": handoff.scan_id,
                "target": handoff.target,
                "startedAt": handoff.started_at,
                "completedAt": handoff.completed_at,
                "endpointsScanned": handoff.endpoints_scanned,
                "requestsSent": handoff.requests_sent,
                "coverageNotes": handoff.coverage_notes,
            },
        }],
    }
    return json.dumps(sarif, indent=2)


def config_fingerprint(config_dict: Dict[str, Any]) -> str:
    """IMPLEMENTATION.md 6.7.5 — a stable hash of the effective
    configuration/policy, so a report can later be tied back to exactly
    which gating flags (allow_username_guessing, enumeration_authorized,
    impact_validation_authorized, ...) were in effect for this run."""
    normalized = json.dumps(config_dict, sort_keys=True, default=str)
    return hashlib.sha256(normalized.encode()).hexdigest()[:16]


_GRADE_SECTION = {
    "confirmed": "confirmed vulnerabilities",
    "probable": "probable findings",
    "candidate": "candidate and inconclusive observations",
}


def _findings_by_grade(handoff: ScanHandoff, grade: str):
    return [f for f in handoff.findings if f.verification_grade.value == grade]


def _executive_summary(handoff: ScanHandoff) -> str:
    confirmed = len(_findings_by_grade(handoff, "confirmed"))
    probable = len(_findings_by_grade(handoff, "probable"))
    candidate = len(_findings_by_grade(handoff, "candidate"))
    if confirmed:
        headline = f"{confirmed} confirmed LDAP injection finding(s) were identified"
    elif probable:
        headline = f"No confirmed findings; {probable} probable finding(s) require manual validation"
    else:
        headline = "No confirmed or probable LDAP injection findings were identified"
    return (
        f"{headline} across {handoff.endpoints_scanned} tested endpoint(s) "
        f"({handoff.endpoints_discovered} discovered). {candidate} candidate observation(s) "
        f"remain in the review queue. This assessment is black-box and bounded by discovery "
        f"coverage, authentication reachability, and the permissions explicitly granted — see "
        f"section 18 (Coverage gaps and limitations)."
    )


def to_markdown(handoff: ScanHandoff, config_dict: Dict[str, Any] = None) -> str:
    """IMPLEMENTATION.md 6.7.1 — all 20 required sections, each populated
    with what the handoff actually contains (an empty section states that
    explicitly rather than being omitted, so a reader can tell 'not
    applicable' from 'forgot to generate')."""
    config_dict = config_dict or {}
    lines = [f"# Agent389 Assessment Report — {handoff.target}", ""]

    lines += ["## 1. Executive Summary", "", _executive_summary(handoff), ""]

    lines += ["## 2. Assessment Metadata", "",
              f"- Scan ID: `{handoff.scan_id}`",
              f"- Started: {handoff.started_at}  Completed: {handoff.completed_at}",
              f"- Agent389 version: {AGENT389_VERSION}  Test catalogue version: {TEST_CATALOGUE_VERSION}",
              f"- Configuration/policy fingerprint: `{config_fingerprint(config_dict)}`", ""]

    lines += ["## 3. Authorization and Scope Summary", "",
              f"- Target: {handoff.target}",
              "- Scope validation: enforced at Stage 1 (see core/discovery/scope.py); "
              "full authorization-manifest sign-off is not implemented in this build (known limitation).", ""]

    lines += ["## 4. Target and Service Inventory", "",
              f"- Endpoints discovered: {handoff.endpoints_discovered}",
              f"- Endpoints scanned: {handoff.endpoints_scanned}", ""]

    lines += ["## 5. Discovery Statistics", "",
              f"- Phase 1 timing: {handoff.phase_timings.get('phase1', 'n/a')}s", ""]

    lines += ["## 6. Complete In-Scope Endpoint Inventory", "",
              "(See accompanying JSON report for the full per-endpoint inventory with "
              "parameter_info — omitted here as prose for readability.)", ""]

    lines += ["## 7. LDAP Service Observations", ""]
    if handoff.raw_ldap_findings:
        for f in handoff.raw_ldap_findings:
            lines.append(f"- `{f.finding_type}` on {f.host}:{f.port} — {f.description}")
    else:
        lines.append("No LDAP service observations were recorded.")
    lines.append("")

    lines += ["## 8. Assessment Methodology", "",
              "Seven-stage pipeline: Reconnaissance, Scanning, Analysis, Detection & "
              "Verification, Controlled Exploit Validation, Impact Analysis & Chaining, "
              "Reporting. Every active-probe signal passes through L1 (benign control), "
              "L2 (cross-parameter/decoy), and where applicable L3 (replay-stability, "
              "binomial significance test) false-positive filters before being reported.", ""]

    lines += ["## 9. Test Families Executed", "",
              "error_based, auth_class_transition, boolean_differential, dn_construction, "
              "wildcard_presence, response_shape, search_base_scope, attribute_component, "
              "null_encoding, ldap_url_referral (passive). second_order and "
              "operation_construction are registered but disabled by default (source-review-"
              "only / requires explicit workflow approval — not executed this run).", ""]

    for grade, title in [("confirmed", "10. Confirmed Vulnerabilities"),
                         ("probable", "11. Probable Findings"),
                         ("candidate", "12. Candidate and Inconclusive Observations")]:
        lines.append(f"## {title}")
        lines.append("")
        findings = _findings_by_grade(handoff, grade)
        if not findings:
            lines.append("None.")
        for f in findings:
            lines += [
                f"### {f.finding_id} — {f.title}",
                f"- Asset/Endpoint: `{f.method} {f.endpoint_url}`",
                f"- Parameter: `{f.parameter}`",
                f"- Verification grade: {f.verification_grade.value}  Confidence: {f.confidence_score}",
                f"- Severity: {f.severity.value}  CVSS: {f.cvss_vector} ({f.cvss_score})",
                f"- Evidence: {f.evidence_summary}",
                f"- Reproduction: resend `{f.payload_sample}` into `{f.parameter}`; FP-filter layers "
                f"(see section 8) must pass clean on replay.",
                f"- Remediation: {f.remediation}",
                "",
            ]
        lines.append("")

    lines += ["## 13. WAF and Filtering Observations", ""]
    if handoff.waf_observations:
        for w in handoff.waf_observations:
            lines.append(f"- {w.get('endpoint')} / {w.get('parameter')}: {w.get('state')} — {w.get('note')}")
    else:
        lines.append("No WAF/filtering interference was observed.")
    lines.append("")

    lines += ["## 14. Controlled Impact-Validation Results", ""]
    if handoff.exploit_validation_records:
        for r in handoff.exploit_validation_records:
            lines.append(f"- {r.finding_id}: {r.state.value} — {r.proof_objective} ({r.reason or 'ok'})")
    else:
        lines.append("Stage 5 produced no records (no CONFIRMED findings, or stage not run).")
    lines.append("")

    lines += ["## 15. Evidence-Backed Attack Chains", ""]
    if handoff.chain_edges:
        for e in handoff.chain_edges:
            lines.append(f"- {e.source_id} --[{e.edge_type.value}/{e.confidence.value}]--> {e.target_id}: {e.explanation}")
    else:
        lines.append("No chain edges were established (no qualifying data dependency found).")
    lines.append("")

    lines += ["## 16. Severity and Confidence Methodology", "",
              "Severity/CVSS reflects technical impact and is assigned from the base vector "
              "for the detection method, independent of verification grade. Confidence reflects "
              "evidence quality/repeatability. Verification grade reflects validation status. "
              "A real vulnerability's severity is never reduced merely because evidence is "
              "incomplete (IMPLEMENTATION.md 6.7.3).", ""]

    lines += ["## 17. Remediation Recommendations", ""]
    seen = set()
    for f in handoff.findings:
        if f.remediation and f.remediation not in seen:
            lines.append(f"- {f.remediation}")
            seen.add(f.remediation)
    if not seen:
        lines.append("No findings with associated remediation.")
    lines.append("")

    lines += ["## 18. Coverage Gaps and Limitations", ""]
    for note in handoff.coverage_notes:
        lines.append(f"- {note}")
    for stage, reason in handoff.skipped_stages.items():
        lines.append(f"- Stage skipped — {stage}: {reason}")
    if not handoff.coverage_notes and not handoff.skipped_stages:
        lines.append("None recorded.")
    lines.append("")

    lines += ["## 19. Request and Time Statistics", "",
              f"- Requests sent: {handoff.requests_sent}",
              f"- Phase timings: {handoff.phase_timings}", ""]

    lines += ["## 20. Appendix — Sanitized Evidence References", "",
              "Evidence summaries above are truncated/sanitized response excerpts. Full raw "
              "response bodies are not stored or included in this report.", ""]

    return "\n".join(lines)


def to_html(handoff: ScanHandoff, config_dict: Dict[str, Any] = None) -> str:
    """Browsable summary (6.7.4). Wraps the markdown content's structure
    in minimal HTML rather than re-deriving the section logic twice."""
    import html as _html
    md = to_markdown(handoff, config_dict)
    body_lines = []
    for line in md.splitlines():
        if line.startswith("## "):
            body_lines.append(f"<h2>{_html.escape(line[3:])}</h2>")
        elif line.startswith("### "):
            body_lines.append(f"<h3>{_html.escape(line[4:])}</h3>")
        elif line.startswith("# "):
            body_lines.append(f"<h1>{_html.escape(line[2:])}</h1>")
        elif line.startswith("- "):
            body_lines.append(f"<li>{_html.escape(line[2:])}</li>")
        elif line.strip():
            body_lines.append(f"<p>{_html.escape(line)}</p>")
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>Agent389 Report — {_html.escape(handoff.target)}</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;"
        "padding:0 1rem;color:#1a1a1a} h1,h2,h3{color:#0b3d5c} li{margin:0.2rem 0}</style>"
        "</head><body>" + "\n".join(body_lines) + "</body></html>"
    )


def write_report(
    handoff: ScanHandoff, output_dir: str, output_format: str = "json",
    config_dict: Dict[str, Any] = None,
) -> Dict[str, str]:
    import os
    os.makedirs(output_dir, exist_ok=True)
    paths = {}
    formats = {"both": ("json", "sarif"), "all": ("json", "sarif", "markdown", "html")}.get(
        output_format, (output_format,)
    )

    if "json" in formats:
        p = os.path.join(output_dir, f"{handoff.scan_id}.json")
        with open(p, "w") as fh:
            fh.write(to_json(handoff))
        paths["json"] = p
    if "sarif" in formats:
        p = os.path.join(output_dir, f"{handoff.scan_id}.sarif")
        with open(p, "w") as fh:
            fh.write(to_sarif(handoff))
        paths["sarif"] = p
    if "markdown" in formats:
        p = os.path.join(output_dir, f"{handoff.scan_id}.md")
        with open(p, "w") as fh:
            fh.write(to_markdown(handoff, config_dict))
        paths["markdown"] = p
    if "html" in formats:
        p = os.path.join(output_dir, f"{handoff.scan_id}.html")
        with open(p, "w") as fh:
            fh.write(to_html(handoff, config_dict))
        paths["html"] = p
    return paths
