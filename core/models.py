"""
Agent389 v16 — core/models.py
==============================
Centralized dataclasses/enums, extracted from the v15 monolith per audit
Part 6 (CrossForge blueprint item: core/models.py). Every other module
imports from here rather than redefining shapes inline.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def finding_id() -> str:
    return f"AGENT389-{uuid.uuid4().hex[:12]}"


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class Severity(Enum):
    CRITICAL = "critical"
    HIGH     = "high"
    MEDIUM   = "medium"
    LOW      = "low"
    INFO     = "info"


class VerificationGrade(Enum):
    CONFIRMED = "confirmed"    # 90-100% — direct error / auth-bypass class transition
    PROBABLE  = "probable"     # 70-89%  — multi-signal corroboration
    CANDIDATE = "candidate"    # 40-69%  — single weak signal, needs human review
    UNVERIFIED = "unverified"  # <40%    — discarded, never reported
    REJECTED_FP = "rejected_fp"  # explained by an FP control — internal negative evidence only (6.4.6)


class PreScoreTier(Enum):
    HIGH   = "high"
    MEDIUM = "medium"
    LOW    = "low"


class VolatilityClass(Enum):
    STATIC     = "static"      # byte-identical across baseline samples
    LOW        = "low"         # minor diffs (timestamps, csrf tokens)
    MODERATE   = "moderate"
    HIGH       = "high"        # highly dynamic, needs wide thresholds
    UNSTABLE   = "unstable"     # too noisy to baseline reliably


class BudgetMode(Enum):
    FULL      = "full"
    STANDARD  = "standard"
    LOW       = "low"          # Tier-0-probes-only, LOW-tier endpoints


class PayloadTier(Enum):
    T0_PROBE       = 0   # single safe presence probe
    T1_BOOLEAN     = 1
    T2_ERROR       = 2
    T3_ENCODED     = 3
    T4_BLIND_TIME  = 4
    T5_BLIND_BOOL  = 5
    T6_SECOND_ORDER = 6


class LDAPServerType(Enum):
    ACTIVE_DIRECTORY = "active_directory"
    OPENLDAP         = "openldap"
    APACHE_DS        = "apache_ds"
    NINE_DS          = "389ds"
    UNKNOWN          = "unknown"


class ACERight(Enum):
    """Subset of AD access-mask bits relevant to attack-path detection
    (MS-DTYP / MS-ADTS). Only the bits the ACL analysis module scores."""
    GENERIC_ALL          = 0x10000000
    GENERIC_WRITE        = 0x40000000
    WRITE_DACL           = 0x00040000
    WRITE_OWNER          = 0x00080000
    CONTROL_ACCESS       = 0x00000100   # extended right (see extended_right_guid)


class ChainRelationship(Enum):
    """How two findings connect in Phase 6 attack-chain correlation."""
    CREDENTIAL_REUSE      = "credential_reuse"
    ACCESS_ENABLES_ENUM   = "access_enables_enumeration"
    ENUM_REVEALS_ACL      = "enumeration_reveals_acl_path"
    ACL_ENABLES_TAKEOVER  = "acl_enables_takeover"
    INJECTION_YIELDS_BIND = "injection_yields_bind_bypass"


class ParamLocation(Enum):
    """Where an observed parameter lives. IMPLEMENTATION.md 6.1.2: 'Do not
    merge parameters from different locations into one ambiguous name' —
    this is the type that lets callers tell them apart."""
    QUERY        = "query"
    FORM         = "form"           # application/x-www-form-urlencoded or multipart
    JSON_BODY    = "json_body"
    PATH         = "path"
    HEADER       = "header"
    COOKIE       = "cookie"
    FILTER_FIELD = "filter_field"   # explicitly observed raw LDAP filter fragment
    UNKNOWN      = "unknown"


class ScopeStatus(Enum):
    """Per-endpoint scope decision (IMPLEMENTATION.md 6.1.2 scope_status
    field / Gate 1: 'All queued endpoints pass scope validation')."""
    APPROVED        = "approved"
    REJECTED        = "rejected"
    REVIEW_REQUIRED = "review_required"


class WAFState(Enum):
    """IMPLEMENTATION.md 6.4.7."""
    NO_INTERFERENCE_OBSERVED = "no_interference_observed"
    POSSIBLE_FILTERING       = "possible_filtering"
    WAF_BLOCKED              = "waf_blocked"
    CHALLENGE_REQUIRED       = "challenge_required"
    RATE_LIMITED             = "rate_limited"
    NETWORK_INTERFERENCE     = "network_interference"
    UNKNOWN                  = "unknown"


class ExploitValidationState(Enum):
    """IMPLEMENTATION.md 6.5.5."""
    NOT_REQUIRED      = "not_required"
    AWAITING_APPROVAL = "awaiting_approval"
    VALIDATED         = "validated"
    VALIDATION_FAILED = "validation_failed"
    BLOCKED_BY_POLICY = "blocked_by_policy"
    BLOCKED_BY_WAF    = "blocked_by_waf"
    INCONCLUSIVE       = "inconclusive"


class ChainEdgeConfidence(Enum):
    """IMPLEMENTATION.md 6.6.4."""
    DIRECTLY_VALIDATED = "directly_validated"
    EVIDENCE_SUPPORTED = "evidence_supported"
    INFERRED           = "inferred"
    UNVERIFIED         = "unverified"


class ChainNodeType(Enum):
    """IMPLEMENTATION.md 6.6.3."""
    LDAP_INJECTION_FINDING   = "ldap_injection_finding"
    AUTHENTICATION_WEAKNESS  = "authentication_weakness"
    ANONYMOUS_BIND_FINDING   = "anonymous_or_approved_bind_finding"
    DIRECTORY_READ_EXPOSURE = "directory_read_exposure"
    ACL_WEAKNESS             = "acl_weakness"
    APP_AUTHZ_WEAKNESS       = "application_authorization_weakness"
    CONFIRMED_IMPACT         = "confirmed_impact_validation_result"


class ChainEdgeType(Enum):
    ENABLES                  = "enables"
    EXPOSES                  = "exposes"
    DEPENDS_ON               = "depends_on"
    CORROBORATES             = "corroborates"
    SHARES_ATTACK_SURFACE    = "shares_attack_surface"
    REQUIRES_MANUAL_VALIDATION = "requires_manual_validation"


# ---------------------------------------------------------------------------
# Discovery / endpoint models
# ---------------------------------------------------------------------------

def make_endpoint_id(url: str, method: str) -> str:
    """Stable internal identifier (IMPLEMENTATION.md 6.1.2 endpoint_id) —
    deterministic hash of normalized url+method so the same endpoint gets
    the same id across re-runs and across crawler/spider re-discovery."""
    import hashlib
    return "EP-" + hashlib.sha256(f"{method.upper()}:{url}".encode()).hexdigest()[:16]


@dataclass
class ParameterInfo:
    """One observed parameter, with the location it was observed in kept
    explicit rather than folded into a flat name list (IMPLEMENTATION.md
    6.1.2: query / form / json body / path / header / cookie / raw filter
    field must not be merged into one ambiguous name)."""
    name: str
    location: ParamLocation = ParamLocation.UNKNOWN
    sample_value: str = ""
    hidden: bool = False               # hidden form field, distinct from an ordinary visible input


@dataclass
class Endpoint:
    url: str
    method: str = "GET"
    params: List[str] = field(default_factory=list)
    default_params: Dict[str, str] = field(default_factory=dict)
    hidden_params: Dict[str, str] = field(default_factory=dict)
    source: str = "unknown"           # "spider:array" | "spider:endpoints_key" | "spider:openapi" |
                                       # "spider:flat_dict" | "fallback_probe" | ... (see
                                       # core/discovery/spider_adapter.py's format_label values;
                                       # "own_crawler"/"own_crawler_js" no longer occur -- the internal
                                       # crawler that produced them was removed in favor of hellhound-spider)
    use_json: bool = False
    ldap_prob: float = 0.0            # 0-1 heuristic relevance score
    pre_score: float = 0.0            # 0-10, set by prescore.py
    pre_score_tier: PreScoreTier = PreScoreTier.LOW
    pre_score_reasons: List[str] = field(default_factory=list)
    priority_params: List[str] = field(default_factory=list)
    auth_required: bool = False

    # --- Stage-1 EndpointRecord fields (IMPLEMENTATION.md 6.1.2) ---
    endpoint_id: str = ""                                   # populated in __post_init__
    origin: str = ""                                        # scheme://host:port
    content_type: str = ""                                  # "form" | "json" | "xml" | "" (unknown)
    parameter_info: List[ParameterInfo] = field(default_factory=list)
    auth_context: Optional[str] = None                      # None == anonymous; else named session ref
    first_seen: str = field(default_factory=now_iso)
    last_seen: str = field(default_factory=now_iso)
    scope_status: ScopeStatus = ScopeStatus.REVIEW_REQUIRED
    coverage_notes: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.endpoint_id:
            self.endpoint_id = make_endpoint_id(self.url, self.method)
        if not self.origin:
            try:
                from urllib.parse import urlparse
                p = urlparse(self.url)
                if p.scheme and p.netloc:
                    self.origin = f"{p.scheme}://{p.netloc}"
            except Exception:
                pass


@dataclass
class RejectedEndpoint:
    """A candidate endpoint that was explicitly dropped, with why — kept
    so Stage 1 never silently loses coverage information (IMPLEMENTATION.md
    6.1.1.B step 5/6: reject unsupported methods/malformed URLs, apply
    scope validation; both must be auditable, not silent)."""
    url: str
    method: str
    reason: str
    source: str = "unknown"


@dataclass
class DiscoveryResult:
    """Stage 1 output (IMPLEMENTATION.md 6.1.4)."""
    endpoints: List[Endpoint] = field(default_factory=list)
    rejected_endpoints: List[RejectedEndpoint] = field(default_factory=list)
    source_statistics: Dict[str, int] = field(default_factory=dict)
    crawl_statistics: Dict[str, Any] = field(default_factory=dict)
    authentication_contexts: List[str] = field(default_factory=list)
    coverage_notes: List[str] = field(default_factory=list)
    discovery_complete: bool = True


@dataclass
class HTTPServiceObservation:
    """IMPLEMENTATION.md 6.2.1 — observation, not a finding."""
    endpoint_id: str
    url: str
    reachable: bool
    status: Optional[int] = None
    redirect_chain: List[str] = field(default_factory=list)
    content_type: str = ""
    response_size: int = 0
    timing: float = 0.0
    waf_indicator: bool = False
    server_hint: str = ""
    auth_required: bool = False
    tls_observed: bool = False
    notes: List[str] = field(default_factory=list)


@dataclass
class LDAPServiceObservation:
    """IMPLEMENTATION.md 6.2.2 — explicit states, never collapsed into a
    single 'LDAP found / not found' boolean."""
    host: str
    port: int
    port_reachable: bool = False
    service_identified: bool = False
    tls_mode: str = "none"                 # "none" | "starttls" | "ldaps"
    tls_cert_valid: Optional[bool] = None
    anonymous_bind: Optional[bool] = None   # None = not tested
    credentialed_bind: Optional[bool] = None
    rootdse_available: Optional[bool] = None
    search_tested: bool = False
    signing_required: Optional[bool] = None
    server_type: LDAPServerType = LDAPServerType.UNKNOWN
    notes: List[str] = field(default_factory=list)


@dataclass
class ScanResult:
    """Stage 2 output (IMPLEMENTATION.md 6.2.5)."""
    http_service_observations: List[HTTPServiceObservation] = field(default_factory=list)
    ldap_service_observations: List[LDAPServiceObservation] = field(default_factory=list)
    tls_observations: List[Dict[str, Any]] = field(default_factory=list)
    authentication_observations: List[Dict[str, Any]] = field(default_factory=list)
    protocol_findings: List["RawLDAPFinding"] = field(default_factory=list)
    directory_access_summary: Dict[str, Any] = field(default_factory=dict)
    scan_limitations: List[str] = field(default_factory=list)


@dataclass
class ParameterContext:
    """IMPLEMENTATION.md 6.3.4."""
    endpoint_id: str
    parameter_name: str
    parameter_location: ParamLocation
    data_type_hint: str = "unknown"
    observed_reference_value: str = ""
    authentication_context: Optional[str] = None
    content_type: str = ""
    likely_ldap_role: str = "unknown"
    filter_context_hypothesis: str = "unknown_context"
    baseline_fingerprint: str = ""
    volatility_class: "VolatilityClass" = None
    prior_signals: List[str] = field(default_factory=list)
    context_confidence: float = 0.0


@dataclass
class AnalysisResult:
    """Stage 3 output (IMPLEMENTATION.md 6.3's Stage 3 output block)."""
    endpoint_contexts: List[str] = field(default_factory=list)
    parameter_contexts: List[ParameterContext] = field(default_factory=list)
    baseline_profiles: List["Baseline"] = field(default_factory=list)
    ldap_relevance_scores: Dict[str, float] = field(default_factory=dict)
    error_classifications: List[Dict[str, Any]] = field(default_factory=list)
    ai_hypotheses: List[Dict[str, Any]] = field(default_factory=list)
    approved_test_plan: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class VerificationResult:
    """IMPLEMENTATION.md 6.4.8."""
    endpoint_id: str
    parameter_context: str
    verification_grade: "VerificationGrade"
    confidence: float
    detection_methods: List[str] = field(default_factory=list)
    positive_observations: List[str] = field(default_factory=list)
    negative_controls: List[str] = field(default_factory=list)
    replay_results: List[str] = field(default_factory=list)
    waf_interference: WAFState = WAFState.NO_INTERFERENCE_OBSERVED
    evidence_references: List[str] = field(default_factory=list)
    decision_explanation: str = ""
    recommended_next_action: str = ""


@dataclass
class ExploitValidationRecord:
    """IMPLEMENTATION.md 6.5.3/6.5.5."""
    finding_id: str
    proof_objective: str
    state: ExploitValidationState
    approved_test_case_id: str = ""
    timestamp: str = field(default_factory=now_iso)
    reproduced: Optional[bool] = None
    minimum_impact_demonstrated: str = ""
    reason: str = ""


@dataclass
class ChainNode:
    node_id: str
    node_type: ChainNodeType
    finding_id: str
    description: str = ""


@dataclass
class ChainEdge:
    source_id: str
    target_id: str
    edge_type: ChainEdgeType
    confidence: ChainEdgeConfidence
    evidence_reference: str
    explanation: str


@dataclass
class ImpactAnalysisResult:
    """Stage 6 output (IMPLEMENTATION.md 6.6's Stage 6 output block)."""
    validated_impacts: List[Dict[str, Any]] = field(default_factory=list)
    directory_security_findings: List["DirectoryObjectFinding"] = field(default_factory=list)
    chain_nodes: List[ChainNode] = field(default_factory=list)
    chain_edges: List[ChainEdge] = field(default_factory=list)
    impact_summary: str = ""
    unverified_impacts: List[Dict[str, Any]] = field(default_factory=list)
    residual_risks: List[str] = field(default_factory=list)


@dataclass
class Baseline:
    endpoint_url: str
    method: str
    samples: List[Dict[str, Any]] = field(default_factory=list)
    volatility: VolatilityClass = VolatilityClass.LOW
    dominant_status: Optional[int] = None
    timing_mean: float = 0.0
    timing_stddev: float = 0.0
    content_length_mean: float = 0.0
    content_length_stddev: float = 0.0
    collected_at: str = field(default_factory=now_iso)


@dataclass
class Payload:
    value: str
    tier: PayloadTier
    category: str = "generic"
    technique: str = "generic"
    encoding: str = "none"


@dataclass
class DetectionSignal:
    detector_name: str
    fired: bool
    confidence_delta: float
    evidence: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

@dataclass
class RawLDAPFinding:
    """Findings produced directly by Phase 2 raw-protocol probes (bind
    tests, signing check, StartTLS, SASL) — no HTTP layer involved."""
    finding_id: str
    finding_type: str
    host: str
    port: int
    severity: Severity
    description: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=now_iso)


@dataclass
class DirectoryObjectFinding:
    """Findings from Phase 2b domain enumeration / ACL analysis — one
    finding per risky object/ACE/attribute discovered post-bind."""
    finding_id: str
    finding_type: str          # e.g. "ACL_GENERICALL_EXPOSURE", "RBCD_EXPOSURE", "KERBEROASTABLE_ACCOUNT"
    object_dn: str
    trustee: Optional[str]     # SID or DN of the principal granted the risky right, if applicable
    severity: Severity
    description: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=now_iso)


@dataclass
class HandoffFinding:
    finding_id: str
    title: str
    endpoint_url: str
    method: str
    parameter: str
    severity: Severity
    verification_grade: VerificationGrade
    confidence_score: float           # 0-100
    cvss_vector: str
    cvss_score: float
    detection_methods: List[str] = field(default_factory=list)
    evidence_summary: str = ""
    payload_sample: str = ""
    curl_poc: str = ""
    remediation: str = ""
    chain_depth: int = 0
    attack_chain: List[str] = field(default_factory=list)   # finding_ids of upstream links
    correlation_ids: List[str] = field(default_factory=list)
    cve_refs: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=now_iso)


@dataclass
class InconclusiveFinding:
    """Signals that fired but didn't clear the verification bar — recorded
    for transparency/audit trail, never surfaced as a vulnerability."""
    endpoint_url: str
    parameter: str
    reason_not_confirmed: str
    raw_signals: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=now_iso)


@dataclass
class ScanHandoff:
    scan_id: str
    target: str
    started_at: str
    completed_at: str = ""
    findings: List[HandoffFinding] = field(default_factory=list)
    raw_ldap_findings: List[RawLDAPFinding] = field(default_factory=list)
    directory_findings: List[DirectoryObjectFinding] = field(default_factory=list)
    inconclusive: List[InconclusiveFinding] = field(default_factory=list)
    endpoints_discovered: int = 0
    endpoints_scanned: int = 0
    requests_sent: int = 0
    phase_timings: Dict[str, float] = field(default_factory=dict)
    coverage_notes: List[str] = field(default_factory=list)   # e.g. "timing detector disabled: jitter CV 0.41"
    waf_observations: List[Dict[str, Any]] = field(default_factory=list)
    exploit_validation_records: List["ExploitValidationRecord"] = field(default_factory=list)
    chain_nodes: List["ChainNode"] = field(default_factory=list)
    chain_edges: List["ChainEdge"] = field(default_factory=list)
    residual_risks: List[str] = field(default_factory=list)
    skipped_stages: Dict[str, str] = field(default_factory=dict)   # stage name -> reason skipped (6.7.5)


# ---------------------------------------------------------------------------
# Scan configuration
# ---------------------------------------------------------------------------

@dataclass
class ScanConfig:
    target: str
    endpoints_file: Optional[str] = None
    output_dir: str = "./agent389_output"
    output_format: str = "json"          # "json" | "sarif" | "markdown" | "html" | "both" | "all"
    budget_mode: BudgetMode = BudgetMode.STANDARD
    crawl_page_limit: int = 200          # accepted for CLI/back-compat; a no-op since Stage 1 moved to
                                          # hellhound-spider (core/discovery/stage.py), which has no
                                          # page-count cap of its own -- see that module's docstring
    crawl_depth_limit: int = 6           # maps directly onto hellhound-spider's --depth
    headless: bool = False
    enumerate_domain: bool = False       # gates Phase 2b (roadmap P1 item 10/11)
    additional_scope_hosts: List[str] = field(default_factory=list)   # extra authorized hosts for Stage 1 scope gate
    render_backend: Optional[str] = None  # None/"playwright" -> hellhound-spider's headless-browser
                                          # engine stays enabled (its default); any other value (e.g.
                                          # "static") passes --no-playwright -- see
                                          # core/discovery/stage.py's run_reconnaissance_stage docstring
    spider_concurrency: int = 12         # hellhound-spider --concurrency
    spider_max_runtime: float = 1800.0   # hellhound-spider --max-runtime (seconds); its own default is 3600
    spider_extra_args: List[str] = field(default_factory=list)  # raw passthrough flags, e.g. ["--no-crawl"]
    ldap_ports: List[int] = field(default_factory=lambda: [389, 636, 3268, 3269])
    base_dn: Optional[str] = None        # Stage 2b search base; auto-discovered from RootDSE defaultNamingContext when unset
    max_requests: int = 5000
    timeout: float = 10.0
    extra_headers: Dict[str, str] = field(default_factory=dict)  # applied to every HTTP request in
                                        # both Stage 1 (crawl) and Stage 3+4 (test) via one shared
                                        # requests.Session -- this is how an operator supplies a
                                        # pre-authenticated session cookie (or bearer token, or any
                                        # other header) so the crawler can see content that only
                                        # renders for a logged-in session. Never guessed/brute-forced;
                                        # operator-supplied only, same posture as credential_pairs.
    ldap_connect_timeout: float = 4.0  # separate, shorter timeout for raw-socket LDAP port probing in
                                        # Stage 2 (core/scan_stage.py) -- distinct from `timeout` (which
                                        # governs HTTP requests to the actual web app) because a
                                        # not-running/filtered LDAP port on a remote host is the common
                                        # case, not the exception, and `timeout` seconds x len(ldap_ports)
                                        # ports with no progress output in between was reading as a hang
    verbose: bool = False
    credential_pairs: List[tuple] = field(default_factory=list)

    # --- Stage 2-5 gating flags (IMPLEMENTATION.md) ---
    allow_username_guessing: bool = False          # 6.2.3: common-username list disabled by default
    enumeration_authorized: bool = False            # 6.2.4: Stage 2 directory enumeration requires explicit opt-in
    include_acl_attributes: bool = False            # 6.2.4/6.6.2: ACL attrs are a separate, narrower authorization
    impact_validation_authorized: bool = False      # 6.5.1: Stage 5 entry requirement
    operator_approval_granted: bool = False         # 6.5.1: Stage 5 entry requirement
