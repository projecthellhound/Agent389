"""
Agent389 v16 — core/fp_filter.py
===================================
False-positive filter layers. Ported faithfully from v15's binomial
significance test (the statistics were sound and didn't need changing),
with the specific leak fixes identified in the audit (Part 2):

  [FIX leak 3] L2 cross-parameter check no longer gives single-parameter
  endpoints a free pass. When an endpoint has fewer than 2 *other* real
  parameters to cross-test, this now injects the payload into a synthetic
  decoy parameter that does not exist on the form/endpoint at all. If the
  detector still fires on a parameter that cannot possibly reach the LDAP
  query, that's conclusive proof the signal is page-wide noise, not
  parameter-specific behavior — closing exactly the gap the audit flagged
  on the highest-value endpoint shape (single search box, single SSO
  param).

  [FIX leak 6, partial] widened jitter now lives in http_client.py
  (0.15-0.4s vs v15's 0.05-0.15s) so replay-stability checks here are less
  likely to land entirely inside a short-TTL micro-cache window.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from core.models import Endpoint
from core.http_client import HTTPClient
from core.baseline import sim_delta


def binomial_cdf(k: int, n: int, p: float = 0.5) -> float:
    total = 0.0
    for i in range(0, k + 1):
        total += math.comb(n, i) * (p ** i) * ((1 - p) ** (n - i))
    return total


def is_statistically_significant(hits: int, trials: int, alpha: float = 0.05, p_null: float = 0.5) -> bool:
    """Right-tailed binomial test: H0 = the payload has no deterministic
    effect (p=0.5 chance of 'hit' per trial by chance alone). Rejects H0
    (i.e. returns True = significant) when observing `hits` or more out of
    `trials` would be unlikely (<alpha) under H0."""
    if trials == 0:
        return False
    p_at_least_k = 1.0 - binomial_cdf(hits - 1, trials, p_null) if hits > 0 else 1.0
    return p_at_least_k < alpha


@dataclass
class FPCheckResult:
    passed: bool
    layer: str
    reason: str


class FalsePositiveFilter:
    def __init__(self, client: HTTPClient):
        self.client = client
        self._ep_fp_counts: Dict[str, int] = {}

    def layer1_benign_control(
        self, ep: Endpoint, param: str, baseline_body: str, injected_body: str,
        threshold: float,
    ) -> FPCheckResult:
        """Replay the same parameter with a safe (non-LDAP-special) value.
        If the safe value ALSO produces a delta above threshold vs
        baseline, the endpoint is just dynamic/noisy — not injectable."""
        safe_val = self.client.reference_value(ep, param, suffix="l1")
        resp = self.client.send(ep, {param: safe_val})
        control_delta = sim_delta(baseline_body, resp.body)
        if control_delta >= threshold:
            return FPCheckResult(False, "L1", f"benign control also triggered delta={control_delta} >= threshold={threshold}")
        return FPCheckResult(True, "L1", f"benign control stable (delta={control_delta})")

    def layer2_cross_parameter(
        self, ep: Endpoint, target_param: str, payload_value: str,
        baseline_body: str, threshold: float,
    ) -> FPCheckResult:
        """[FIX applied here] Cross-tests the SAME payload against other
        parameters. With <2 other real params, falls back to a synthetic
        decoy parameter instead of skipping the check outright."""
        other_params = [p for p in ep.params if p != target_param]

        if len(other_params) >= 2:
            fired_count = 0
            for other in other_params[:3]:
                resp = self.client.send(ep, {other: payload_value})
                if sim_delta(baseline_body, resp.body) >= threshold:
                    fired_count += 1
            if fired_count >= 2:
                return FPCheckResult(False, "L2", f"{fired_count} unrelated parameters also fired — page-wide noise, not parameter-specific")
            return FPCheckResult(True, "L2", f"cross-param check clean ({fired_count}/{len(other_params[:3])} unrelated params fired)")

        # --- decoy-parameter substitute for single/zero-other-param endpoints ---
        decoy_name = f"agent389_decoy_{abs(hash(ep.url + target_param)) % 8887}"
        resp = self.client.send(ep, {target_param: self.client.reference_value(ep, target_param, "l2base"), decoy_name: payload_value})
        decoy_delta = sim_delta(baseline_body, resp.body)
        if decoy_delta >= threshold:
            return FPCheckResult(
                False, "L2-decoy",
                f"response changed (delta={decoy_delta}) from a payload sent in a parameter "
                f"'{decoy_name}' that does not exist on this endpoint and cannot reach the LDAP "
                f"query — conclusive proof of page-wide noise, not injection",
            )
        return FPCheckResult(True, "L2-decoy", f"decoy-parameter probe stable (delta={decoy_delta}) — single-param endpoint, real signal likely genuine")

    def layer3_replay_stability(
        self, ep: Endpoint, param: str, payload_value: str, baseline_body: str,
        threshold: float, trials: int = 5,
    ) -> Tuple[FPCheckResult, int, int]:
        hits = 0
        for _ in range(trials):
            self.client.jitter_sleep()
            resp = self.client.send(ep, {param: payload_value})
            if sim_delta(baseline_body, resp.body) >= threshold:
                hits += 1
        significant = is_statistically_significant(hits, trials)
        if not significant:
            return FPCheckResult(False, "L3", f"replay not statistically significant ({hits}/{trials} hits)"), hits, trials
        return FPCheckResult(True, "L3", f"replay statistically significant ({hits}/{trials} hits, binomial p<0.05)"), hits, trials

    def endpoint_reliability_penalty(self, ep_url: str) -> int:
        return self._ep_fp_counts.get(ep_url, 0)

    def record_fp(self, ep_url: str) -> None:
        self._ep_fp_counts[ep_url] = self._ep_fp_counts.get(ep_url, 0) + 1
