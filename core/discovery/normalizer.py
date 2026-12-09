"""
Agent389 v16 — core/discovery/normalizer.py
==============================================
Stage 1C of the Phase-1 redesign (audit Part 7): merges own-crawler output
and prescore-filtered spider output into one deduped, triaged endpoint list.
Both sources are prescored before they reach this module — this file's job
is purely dedup + final ordering, not re-scoring.
"""

from __future__ import annotations

from collections import Counter
from typing import Dict, List, Tuple
from urllib.parse import urlparse

from core.models import DiscoveryResult, Endpoint, RejectedEndpoint
from core.discovery.prescore import triage_endpoints


def _norm_key(ep: Endpoint) -> Tuple[str, str, str, str]:
    """Dedup key. IMPLEMENTATION.md 6.1.3: 'Improve normalization so that
    it does not combine endpoints with materially different content
    types, authentication contexts, or request semantics.' URL+method
    alone is not enough — a JSON API route and an HTML form that happen
    to share a path are different request semantics and must not merge
    into one ambiguous Endpoint."""
    p = urlparse(ep.url)
    segs = p.path.rstrip("/").split("/")
    normed_path = "/".join("{id}" if s.isdigit() else s for s in segs)
    # Only the JSON-vs-not distinction is "materially different request
    # semantics" per 6.1.3 — a form-encoded POST discovered by the own
    # crawler (which infers content_type="form"/"multipart" from the HTML
    # <form> it parsed) and the SAME endpoint re-supplied by an external
    # spider tool that simply didn't report a content_type at all (="")
    # are the same endpoint, not two. Bucketing every distinct non-JSON
    # label separately turned "unspecified" into its own silent fork
    # (e.g. a real crawler-plus-spider run on /login producing two
    # permanently-unmerged Endpoint records) — fixed by collapsing every
    # non-JSON case to one bucket; JSON keeps its own, since a JSON body
    # and an HTML form at the same path genuinely are different surfaces.
    content_bucket = "json" if (ep.content_type == "json" or ep.use_json) else ""
    auth_bucket = ep.auth_context or ("auth" if ep.auth_required else "anon")
    return (f"{p.scheme}://{p.netloc}{normed_path}", ep.method, content_bucket, auth_bucket)


def merge_sources(*endpoint_lists: List[Endpoint]) -> List[Endpoint]:
    """
    Merges N endpoint lists (own-crawler, filtered-spider, api-spec-harvest,
    etc). On collision (same normalized URL+method+content_type+auth_context
    from two sources), keeps the HIGHER pre_score and unions the parameter
    sets — an endpoint the spider found with 2 params and the crawler
    independently found with a 3rd hidden param should end up with all 3,
    not whichever source merged last. Two entries at the same URL+method
    but different content type or auth context are kept as separate
    Endpoint records rather than collapsed into one ambiguous entry.
    """
    merged: Dict[Tuple[str, str, str, str], Endpoint] = {}
    for lst in endpoint_lists:
        for ep in lst:
            key = _norm_key(ep)
            if key not in merged:
                merged[key] = ep
                continue
            existing = merged[key]
            all_params = list(dict.fromkeys(list(existing.params) + list(ep.params)))
            existing.params = all_params
            existing.default_params.update(ep.default_params)
            existing.hidden_params.update(ep.hidden_params)
            existing.parameter_info.extend(
                pi for pi in ep.parameter_info if pi.name not in {e.name for e in existing.parameter_info}
            )
            if ep.pre_score > existing.pre_score:
                # keep the stronger evidence but note both sources found it
                existing.pre_score = ep.pre_score
                existing.pre_score_tier = ep.pre_score_tier
                existing.pre_score_reasons = ep.pre_score_reasons
            if existing.source != ep.source:
                existing.source = f"{existing.source}+{ep.source}"
            existing.last_seen = ep.last_seen

    return triage_endpoints(list(merged.values()))


def build_discovery_result(
    approved: List[Endpoint],
    rejected: List[RejectedEndpoint],
    coverage_notes: List[str],
    crawl_statistics: Dict[str, object],
) -> DiscoveryResult:
    """Assembles the Stage 1 output shape from IMPLEMENTATION.md 6.1.4."""
    source_statistics: Counter = Counter()
    auth_contexts: List[str] = []
    for ep in approved:
        for part in ep.source.split("+"):
            source_statistics[part] += 1
        if ep.auth_context and ep.auth_context not in auth_contexts:
            auth_contexts.append(ep.auth_context)

    # An empty inventory is a valid result (Gate 1) — it is never papered
    # over by inventing endpoints, and discovery_complete reflects whether
    # a hard budget cutoff truncated the crawl rather than always being True.
    truncated = any("page_limit" in n and "reached" in n for n in coverage_notes)

    return DiscoveryResult(
        endpoints=approved,
        rejected_endpoints=rejected,
        source_statistics=dict(source_statistics),
        crawl_statistics=crawl_statistics,
        authentication_contexts=auth_contexts,
        coverage_notes=list(coverage_notes),
        discovery_complete=not truncated,
    )
