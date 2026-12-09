"""
Agent389 — core/discovery/scope.py
===================================
IMPLEMENTATION.md Gate 1: "Proceed only when ... all queued endpoints
pass scope validation." Nothing in the pre-existing codebase enforced
this explicitly — prescore.py ranks relevance, but relevance is not
authorization. This module is the deterministic, non-AI-touchable gate
that decides APPROVED / REJECTED / REVIEW_REQUIRED for every endpoint
before it can reach Stage 2.

This intentionally does not implement the full authorization-manifest
model described in IMPLEMENTATION.md section 5 (engagement-level sign-off,
approved test windows, etc.) — that is a separate, broader piece of work.
What's here is the narrower Stage-1 guarantee: an endpoint whose origin
is not the authorized target (or an explicitly-added in-scope host) does
not silently enter the scan queue.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Tuple
from urllib.parse import urlparse

from core.models import Endpoint, RejectedEndpoint, ScopeStatus

_UNSUPPORTED_METHODS = {"CONNECT", "TRACE", "TRACK"}


@dataclass
class ScopePolicy:
    """What's authorized for this assessment.

    primary_target: the operator-supplied target; its host is always in
        scope.
    additional_hosts: other hostnames explicitly approved for this
        engagement (e.g. a separate app host behind the same auth
        workflow). Must be supplied by the operator/config, never
        inferred from crawl results.
    excluded_path_prefixes: paths explicitly carved out of scope even
        though the host matches (e.g. a third-party-embedded checkout
        path the operator doesn't own).
    """
    primary_target: str
    additional_hosts: List[str] = field(default_factory=list)
    excluded_path_prefixes: List[str] = field(default_factory=list)

    def _in_scope_hosts(self) -> set:
        hosts = {urlparse(self.primary_target).netloc.lower()}
        hosts.update(h.lower() for h in self.additional_hosts if h)
        return hosts


def validate_endpoint(ep: Endpoint, policy: ScopePolicy) -> Tuple[ScopeStatus, str]:
    """Returns (status, reason). Pure function — no network, no mutation,
    so this stays independently testable and auditable."""
    parsed = urlparse(ep.url)

    if not parsed.scheme or not parsed.netloc:
        return ScopeStatus.REJECTED, f"malformed URL (missing scheme/host): {ep.url!r}"

    if ep.method.upper() in _UNSUPPORTED_METHODS:
        return ScopeStatus.REJECTED, f"unsupported HTTP method for assessment: {ep.method}"

    if parsed.netloc.lower() not in policy._in_scope_hosts():
        return ScopeStatus.REJECTED, f"host '{parsed.netloc}' is not in the authorized scope"

    for prefix in policy.excluded_path_prefixes:
        if prefix and parsed.path.startswith(prefix):
            return ScopeStatus.REJECTED, f"path matches an explicitly excluded prefix: {prefix}"

    return ScopeStatus.APPROVED, "host and method are within authorized scope"


def apply_scope(
    endpoints: List[Endpoint], policy: ScopePolicy
) -> Tuple[List[Endpoint], List[RejectedEndpoint]]:
    """Splits a candidate list into (approved, rejected). Every endpoint
    gets a scope_status written onto it either way — nothing passes
    through with scope_status left at its REVIEW_REQUIRED default."""
    approved: List[Endpoint] = []
    rejected: List[RejectedEndpoint] = []

    for ep in endpoints:
        status, reason = validate_endpoint(ep, policy)
        ep.scope_status = status
        if status is ScopeStatus.APPROVED:
            approved.append(ep)
        else:
            ep.coverage_notes.append(reason)
            rejected.append(RejectedEndpoint(
                url=ep.url, method=ep.method, reason=reason, source=ep.source,
            ))

    return approved, rejected
