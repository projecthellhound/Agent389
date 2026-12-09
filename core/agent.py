"""
Agent389 — core/agent.py
===========================
Stage 1-7 orchestrator. This is the one file the rest of core/ was already
written against but which did not exist anywhere in the repository before
now (tests/test_full_integration.py has imported `Agent389Orchestrator`
from here since before this file was written). Every stage module this
orchestrator calls already had its own passing standalone test before this
file existed:

    tests/test_ldap_protocol.py       18/18 -- Stage 2 raw-protocol checks
    tests/test_acl_analysis.py        11/11 -- Stage 2b ACL/Kerberoast/MAQ
    tests/test_detection_pipeline.py  10/10 -- Stage 3+4 baseline/detection
    tests/test_discovery.py                 -- Stage 1 crawler/spider/scope

This file's job is sequencing and data handoff between those modules, per
IMPLEMENTATION.md's seven-stage design -- it intentionally contains as
little new detection/scoring logic as possible. All console output is
delegated to core/console_ui.py's ConsoleUI (banner, stage headers, color,
the final summary) so this file stays free of presentation concerns.

Deliberate exclusions (do not wire these in without a conscious, separate
decision -- see Agent389_IMPLEMENTATION_FINAL.md section 21):

  - core/ldap_modules/ and core/krb5/ (state-changing AD operations --
    add/del user, DACL writes, RBCD, credential/secret extraction) are
    NEVER called from this file. Stage 2b here only ever *reads*
    (search), never writes.
  - Stage 5 (core/exploit_validation.py) only runs CONFIRMED findings
    through a bounded replay of an already-used payload, and only when
    BOTH cfg.impact_validation_authorized and cfg.operator_approval_granted
    are set -- enforced inside validate_finding() itself, not re-checked
    here, so there is exactly one place that gate lives.
"""

from __future__ import annotations

import hashlib
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from core.models import (
    ScanConfig, ScanHandoff, HandoffFinding, InconclusiveFinding,
    VerificationGrade, now_iso,
)
from core.console_ui import ConsoleUI
from core.discovery.stage import run_reconnaissance_stage
from core.discovery.scope import ScopePolicy
from core.http_client import HTTPClient
from core.fp_filter import FalsePositiveFilter
from core.detection_pipeline import DetectionPipeline, Candidate
from core.analysis_stage import run_analysis_stage
from core.scan_stage import run_scanning_stage, tightened_enumerate_directory
from core.ldap_protocol import LDAPClient
from core.acl_analysis import (
    analyze_object_acl, analyze_machine_account_quota,
    analyze_kerberoastable_accounts, binary_attr_to_bytes,
)
from core.chaining import correlate_bind_to_enumeration, run_impact_analysis_stage
from core.exploit_validation import run_exploit_validation_stage
from core.reporter import write_report
from core.scoring import assign_cvss, severity_from_score, confidence_for_grade, remediation_for_method


def _scan_id(target: str) -> str:
    return "scan-" + hashlib.sha256(f"{target}{time.time()}".encode()).hexdigest()[:12]


def _config_summary(cfg: ScanConfig) -> Dict[str, Any]:
    """A redacted, report-safe view of the config -- credential_pairs are
    deliberately excluded so a secret never lands in a report file."""
    return {
        "target": cfg.target, "budget_mode": cfg.budget_mode.value,
        "enumerate_domain": cfg.enumerate_domain,
        "impact_validation_authorized": cfg.impact_validation_authorized,
        "ldap_ports": cfg.ldap_ports,
    }


def _extract_default_naming_context(rootdse_result: Dict[str, Any]) -> Optional[str]:
    entries = rootdse_result.get("entries") or []
    if not entries:
        return None
    vals = entries[0].get("attributes", {}).get("defaultNamingContext")
    return vals[0] if vals else None


class Agent389Orchestrator:
    """Runs Stages 1-7 end-to-end against one ScanConfig and returns a
    populated ScanHandoff. See the module docstring for what is
    deliberately never called from here."""

    def __init__(self, config: ScanConfig, ui: Optional[ConsoleUI] = None):
        self.config = config
        self.ui = ui or ConsoleUI()  # default: not quiet; CLI passes its own ConsoleUI(quiet=True) for --quiet
        self.http_client = HTTPClient(timeout=config.timeout, extra_headers=config.extra_headers)
        self.fp_filter = FalsePositiveFilter(self.http_client)
        self.detection_pipeline = DetectionPipeline(
            self.http_client, self.fp_filter,
            allow_username_guessing=config.allow_username_guessing,
        )

    # ------------------------------------------------------------------
    def run(self) -> ScanHandoff:
        cfg = self.config
        handoff = ScanHandoff(scan_id=_scan_id(cfg.target), target=cfg.target, started_at=now_iso())
        t_all = time.time()
        self.ui.print_banner(target=cfg.target, scan_id=handoff.scan_id)

        # ---- Stage 1: Reconnaissance ----------------------------------
        t0 = time.time()
        self.ui.stage_start(1, detail="running hellhound-spider and merging with --endpoints-file (if any)")
        scope_policy = ScopePolicy(
            primary_target=cfg.target, additional_hosts=list(cfg.additional_scope_hosts),
        )
        discovery = run_reconnaissance_stage(
            cfg.target, scope_policy=scope_policy, endpoints_file=cfg.endpoints_file,
            crawl_page_limit=cfg.crawl_page_limit, crawl_depth_limit=cfg.crawl_depth_limit,
            timeout=cfg.timeout, render_backend=cfg.render_backend,
            session=self.http_client.session,  # shares cookies/extra_headers with Stage 3+4
            spider_concurrency=cfg.spider_concurrency, spider_max_runtime=cfg.spider_max_runtime,
            spider_extra_args=cfg.spider_extra_args,
        )
        handoff.phase_timings["phase1"] = round(time.time() - t0, 3)
        handoff.endpoints_discovered = len(discovery.endpoints)
        handoff.coverage_notes.extend(discovery.coverage_notes)
        for note in discovery.coverage_notes:
            self.ui.info(note)
        self.ui.stage_done(1, handoff.phase_timings["phase1"], f"{len(discovery.endpoints)} endpoint(s) in scope")
        if not discovery.endpoints:
            handoff.skipped_stages["phase3_5"] = "Stage 1 produced zero in-scope endpoints"

        # ---- Stage 2: Scanning (HTTP surface + raw LDAP protocol) -----
        t0 = time.time()
        ldap_host = urlparse(cfg.target).hostname or cfg.target
        self.ui.stage_start(
            2, detail=f"{len(discovery.endpoints)} HTTP endpoint(s), {len(cfg.ldap_ports)} LDAP port(s) on {ldap_host}",
        )
        scan_result, working_bind = run_scanning_stage(
            discovery.endpoints, ldap_host, cfg.ldap_ports,
            timeout=cfg.timeout, credential_pairs=cfg.credential_pairs,
            ldap_connect_timeout=cfg.ldap_connect_timeout, on_progress=self.ui.info,
        )
        handoff.phase_timings["phase2"] = round(time.time() - t0, 3)
        handoff.raw_ldap_findings.extend(scan_result.protocol_findings)
        handoff.coverage_notes.extend(scan_result.scan_limitations)
        for f in scan_result.protocol_findings:
            self.ui.finding(f"{f.finding_type} on {f.host}:{f.port}")
        self.ui.stage_done(2, handoff.phase_timings["phase2"], f"working LDAP bind: {'yes' if working_bind else 'no'}")

        # ---- Stage 2b: Domain enumeration + ACL/Kerberoast analysis ---
        # cfg.enumerate_domain is the single operator-facing opt-in used
        # here to authorize BOTH basic enumeration and the ACL attribute
        # set. ScanConfig.enumeration_authorized / include_acl_attributes
        # remain available for callers that want the finer-grained split
        # (set them explicitly to scope a run more narrowly than
        # --enumerate-domain alone would).
        if cfg.enumerate_domain and working_bind:
            t0 = time.time()
            self.ui.stage_start("2b", detail="domain enumeration + ACL/Kerberoast/MAQ analysis")
            self._run_phase2b(cfg, working_bind, scan_result, handoff)
            handoff.phase_timings["phase2b"] = round(time.time() - t0, 3)
            self.ui.stage_done("2b", handoff.phase_timings["phase2b"], f"{len(handoff.directory_findings)} directory finding(s)")
        elif cfg.enumerate_domain and not working_bind:
            handoff.skipped_stages["phase2b"] = (
                "no working LDAP bind (anonymous or credentialed) was achieved in Stage 2"
            )
            self.ui.stage_skip("2b", handoff.skipped_stages["phase2b"])

        # ---- Stage 3 + Stage 4: Analysis + Detection -------------------
        t0 = time.time()
        candidates: List[Candidate] = []
        if discovery.endpoints:
            self.ui.stage_start("3+4", detail=f"baselining and testing {len(discovery.endpoints)} endpoint(s)")
            analysis = run_analysis_stage(discovery.endpoints, self.http_client, baseline_samples=4)
            baseline_by_key = {f"{bp.endpoint_url}|{bp.method}": bp for bp in analysis.baseline_profiles}

            tested = 0
            total_testable = len([e for e in discovery.endpoints if e.params])
            for ep in discovery.endpoints:
                if not ep.params:
                    continue
                baseline = baseline_by_key.get(f"{ep.url}|{ep.method}")
                if baseline is None or not baseline.samples or baseline.volatility.value == "unstable":
                    handoff.inconclusive.append(InconclusiveFinding(
                        endpoint_url=ep.url, parameter=",".join(ep.params),
                        reason_not_confirmed="baseline unusable (no stable samples) -- see Stage 3 error_classifications",
                    ))
                    continue
                reqs_before = self.http_client.request_count
                ref_params = {p: self.http_client.reference_value(ep, p) for p in ep.params}
                baseline_resp = self.http_client.send(ep, ref_params)
                new_candidates = self.detection_pipeline.run(ep, baseline, baseline_resp.body)
                candidates.extend(new_candidates)
                tested += 1
                reqs_used = self.http_client.request_count - reqs_before
                self.ui.info(
                    f"tested {tested}/{total_testable}: {ep.method} {ep.url} "
                    f"({len(ep.params)} param(s), {reqs_used} request(s), {time.time() - t0:.1f}s elapsed so far)"
                )

            handoff.waf_observations.extend(self.detection_pipeline.waf_observations)
        else:
            self.ui.stage_skip("3+4", "no endpoints to test")
        handoff.phase_timings["phase3_5"] = round(time.time() - t0, 3)
        handoff.endpoints_scanned = len([e for e in discovery.endpoints if e.params])

        for cand in candidates:
            if cand.grade in (VerificationGrade.UNVERIFIED, VerificationGrade.REJECTED_FP):
                handoff.inconclusive.append(InconclusiveFinding(
                    endpoint_url=cand.endpoint.url, parameter=cand.parameter,
                    reason_not_confirmed=f"grade={cand.grade.value}", raw_signals=cand.detection_methods,
                ))
            else:
                finding = self._candidate_to_finding(cand)
                handoff.findings.append(finding)
                self.ui.finding(f"{finding.verification_grade.value.upper()} {finding.title} ({finding.severity.value if hasattr(finding.severity,'value') else finding.severity})")
        if discovery.endpoints:
            self.ui.stage_done(
                "3+4", handoff.phase_timings["phase3_5"],
                f"{len(handoff.findings)} finding(s), {len(handoff.inconclusive)} inconclusive, "
                f"{self.http_client.request_count} total HTTP request(s)",
            )

        # ---- Stage 5: Controlled Impact Validation ---------------------
        t0 = time.time()
        if cfg.impact_validation_authorized and candidates:
            self.ui.stage_start(5, detail="controlled impact validation (authorized)")
            exploit_records = run_exploit_validation_stage(
                candidates, self.http_client, cfg.impact_validation_authorized, cfg.operator_approval_granted,
            )
            handoff.exploit_validation_records.extend(exploit_records)
            self.ui.stage_done(5, 0.0, f"{len(exploit_records)} record(s)")
        else:
            exploit_records = []
            handoff.skipped_stages["phase5"] = (
                "impact_validation_authorized not set on ScanConfig"
                if not cfg.impact_validation_authorized else "no candidates produced by Stage 4"
            )
            self.ui.stage_skip(5, handoff.skipped_stages["phase5"])
        handoff.phase_timings["phase5"] = round(time.time() - t0, 3)

        # ---- Stage 6: Impact / attack-chain correlation ----------------
        t0 = time.time()
        self.ui.stage_start(6, detail="attack-chain correlation")
        impact = run_impact_analysis_stage(
            handoff.raw_ldap_findings, handoff.directory_findings, handoff.findings,
            exploit_records, handoff.waf_observations,
        )
        handoff.chain_nodes = impact.chain_nodes
        handoff.chain_edges = impact.chain_edges
        handoff.residual_risks = impact.residual_risks
        if impact.impact_summary:
            handoff.coverage_notes.append(f"ATTACK CHAIN: {impact.impact_summary}")
            self.ui.info(impact.impact_summary)
        handoff.phase_timings["phase6"] = round(time.time() - t0, 3)
        self.ui.stage_done(6, handoff.phase_timings["phase6"], f"{len(handoff.chain_edges)} chain edge(s)")

        # ---- Stage 7: Reporting -----------------------------------------
        handoff.completed_at = now_iso()
        t0 = time.time()
        self.ui.stage_start(7, detail=f"writing report(s) to {cfg.output_dir}")
        write_report(handoff, cfg.output_dir, cfg.output_format, config_dict=_config_summary(cfg))
        handoff.phase_timings["phase7"] = round(time.time() - t0, 3)
        handoff.phase_timings["total"] = round(time.time() - t_all, 3)
        self.ui.stage_done(7, handoff.phase_timings["phase7"])

        return handoff

    # ------------------------------------------------------------------
    def _run_phase2b(self, cfg: ScanConfig, working_bind: tuple, scan_result, handoff: ScanHandoff) -> None:
        host, port, dn, pw = working_bind
        client = LDAPClient(host, port, timeout=cfg.timeout)
        if not client.connect().connected:
            handoff.coverage_notes.append("Stage 2b: could not re-establish an LDAP connection for enumeration")
            return

        bind_resp = client.simple_bind(dn, pw) if dn else client.anonymous_bind()
        if not bind_resp.get("success"):
            client.close()
            handoff.coverage_notes.append("Stage 2b: re-bind failed immediately before enumeration -- skipped")
            return

        base_dn = cfg.base_dn
        if not base_dn:
            base_dn = _extract_default_naming_context(client.rootdse())
        if not base_dn:
            client.close()
            handoff.coverage_notes.append(
                "Stage 2b: no base_dn configured and none discoverable via RootDSE defaultNamingContext -- enumeration skipped"
            )
            return

        enum_result = tightened_enumerate_directory(
            client, base_dn,
            enumeration_authorized=True,   # cfg.enumerate_domain having gotten us here IS the opt-in
            include_acl_attributes=True,
            size_limit=200,
        )
        client.close()

        directory_findings = []
        for bucket in ("users", "groups", "computers", "domain_root"):
            for entry in enum_result.get(bucket, []):
                sd_vals = entry.get("attributes", {}).get("nTSecurityDescriptor")
                if not sd_vals:
                    continue
                try:
                    sd_bytes = binary_attr_to_bytes(sd_vals[0])
                except Exception as exc:  # noqa: BLE001 -- a malformed SD must not abort the whole stage
                    handoff.coverage_notes.append(f"Stage 2b: could not decode nTSecurityDescriptor on {entry.get('dn', '?')}: {exc}")
                    continue
                directory_findings.extend(analyze_object_acl(entry.get("dn", ""), sd_bytes))

        directory_findings.extend(analyze_kerberoastable_accounts(enum_result.get("users", [])))

        domain_root = enum_result.get("domain_root", [])
        if domain_root:
            quota_vals = domain_root[0].get("attributes", {}).get("ms-DS-MachineAccountQuota", ["0"])
            directory_findings.extend(analyze_machine_account_quota(quota_vals[0] if quota_vals else None))

        bind_finding = next(
            (f for f in scan_result.protocol_findings
             if f.finding_type in ("ANONYMOUS_BIND_ALLOWED", "SUPPLIED_CREDENTIALS_ACCEPTED", "WEAK_CREDENTIALS_ACCEPTED")),
            None,
        )
        if bind_finding and directory_findings:
            correlate_bind_to_enumeration(bind_finding, directory_findings)

        handoff.directory_findings.extend(directory_findings)

    # ------------------------------------------------------------------
    def _candidate_to_finding(self, cand: Candidate) -> HandoffFinding:
        """The one piece of assembly logic this file adds: turning a
        Stage-4 Candidate into a Stage-7-reportable HandoffFinding using
        the severity/CVSS/remediation building blocks core/scoring.py
        already provides. finding_id deliberately matches the id scheme
        core/exploit_validation.py already uses internally
        (f"{endpoint_id}:{parameter}") so a HandoffFinding and its
        ExploitValidationRecord correlate without either module needing
        to know about the other's id generation."""
        method = cand.detection_methods[0] if cand.detection_methods else "generic"
        vector, base_score = assign_cvss(method, cand.grade)
        severity = severity_from_score(base_score)
        return HandoffFinding(
            finding_id=f"{cand.endpoint.endpoint_id}:{cand.parameter}",
            title=f"LDAP injection ({method.replace('_', ' ')}) via '{cand.parameter}' parameter",
            endpoint_url=cand.endpoint.url, method=cand.endpoint.method, parameter=cand.parameter,
            severity=severity, verification_grade=cand.grade,
            confidence_score=confidence_for_grade(cand.grade, cand.confidence),
            cvss_vector=vector or "", cvss_score=base_score if base_score is not None else 0.0,
            detection_methods=list(cand.detection_methods),
            evidence_summary=cand.evidence_summary,
            payload_sample=cand.payload_sample,
            curl_poc=self._curl_poc(cand),
            remediation=remediation_for_method(method),
        )

    @staticmethod
    def _curl_poc(cand: Candidate) -> str:
        if cand.endpoint.method.upper() == "GET":
            sep = "&" if "?" in cand.endpoint.url else "?"
            return f"curl '{cand.endpoint.url}{sep}{cand.parameter}={cand.payload_sample}'"
        return f"curl -X POST '{cand.endpoint.url}' --data '{cand.parameter}={cand.payload_sample}'"
