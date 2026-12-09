"""
Agent389 v16 — core/baseline.py
==================================
Collects N benign-request samples per endpoint/parameter and classifies
response volatility, so downstream detectors can calibrate their
similarity thresholds instead of using one fixed threshold for every
target (a static-content site and a highly dynamic dashboard need very
different diff-sensitivity).

Includes the fix for audit FP-leak 1 (JSON array-order non-determinism):
normalize_json_response() now sorts array contents when every element is
itself a scalar or a dict with a stable identifying key, not just object
keys — v15 only sorted dict keys, leaving array *order* unhandled.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Any, Dict, List

from core.models import Baseline, Endpoint, VolatilityClass
from core.http_client import HTTPClient

_NUMERIC_ID_RE = re.compile(r"\b\d{4,}\b")
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_TIMESTAMP_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_CSRF_RE = re.compile(r'(name=["\']?csrf[^"\'>]*["\']?\s+value=["\'])[^"\']+(["\'])', re.I)


def _stable_sort_key(item: Any) -> str:
    if isinstance(item, dict):
        # sort by whichever of these common identifying keys is present,
        # falling back to the whole serialized dict
        for k in ("id", "uid", "name", "cn", "uuid", "key"):
            if k in item:
                return f"{k}:{item[k]}"
        return json.dumps(item, sort_keys=True)
    return str(item)


def normalize_json_response(text: str) -> str:
    """Sorts dict keys AND array contents (fix for FP-leak 1 — v15 only
    sorted dict keys, leaving non-deterministic array ordering, e.g. from
    load-balanced search replicas, as a live false-positive path)."""
    try:
        obj = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return text

    def _norm(o: Any) -> Any:
        if isinstance(o, dict):
            return {k: _norm(v) for k, v in sorted(o.items())}
        if isinstance(o, list):
            normed = [_norm(v) for v in o]
            try:
                return sorted(normed, key=_stable_sort_key)
            except TypeError:
                return normed
        return o

    try:
        return json.dumps(_norm(obj), sort_keys=True)
    except (TypeError, ValueError):
        return text


def normalize_body(text: str) -> str:
    """Strips volatile-but-meaningless tokens (numeric IDs, UUIDs,
    timestamps, CSRF tokens) before diffing, and applies JSON array/key
    normalization when the body parses as JSON."""
    normalized = normalize_json_response(text)
    normalized = _CSRF_RE.sub(r"\1CSRF_TOKEN\2", normalized)
    normalized = _TIMESTAMP_RE.sub("TIMESTAMP", normalized)
    normalized = _UUID_RE.sub("UUID", normalized)
    normalized = _NUMERIC_ID_RE.sub("NUM", normalized)
    return normalized


def sim_delta(a: str, b: str) -> float:
    """0.0 = identical, 1.0 = completely different."""
    na, nb = normalize_body(a), normalize_body(b)
    if na == nb:
        return 0.0
    ratio = SequenceMatcher(None, na, nb).quick_ratio()
    return round(1.0 - ratio, 4)


@dataclass
class VolatilityProfile:
    volatility_class: VolatilityClass
    mean_pairwise_delta: float
    max_pairwise_delta: float


def classify_volatility(bodies: List[str]) -> VolatilityProfile:
    if len(bodies) < 2:
        return VolatilityProfile(VolatilityClass.LOW, 0.0, 0.0)
    deltas = []
    for i in range(len(bodies)):
        for j in range(i + 1, len(bodies)):
            deltas.append(sim_delta(bodies[i], bodies[j]))
    mean_d = sum(deltas) / len(deltas)
    max_d = max(deltas)
    if max_d == 0.0:
        vc = VolatilityClass.STATIC
    elif mean_d < 0.03:
        vc = VolatilityClass.LOW
    elif mean_d < 0.12:
        vc = VolatilityClass.MODERATE
    elif mean_d < 0.30:
        vc = VolatilityClass.HIGH
    else:
        vc = VolatilityClass.UNSTABLE
    return VolatilityProfile(vc, round(mean_d, 4), round(max_d, 4))


class BaselineCollector:
    """Collects `samples` benign requests per endpoint (using safe_value()
    for every parameter) and produces a Baseline + VolatilityProfile."""

    def __init__(self, client: HTTPClient, samples: int = 5):
        self.client = client
        self.samples = samples

    def collect(self, ep: Endpoint) -> Baseline:
        bodies: List[str] = []
        statuses: List[int] = []
        timings: List[float] = []
        raw_samples: List[Dict[str, Any]] = []

        for i in range(self.samples):
            params = {p: self.client.reference_value(ep, p, suffix=str(i)) for p in ep.params}
            self.client.jitter_sleep()
            resp = self.client.send(ep, params)
            if resp.error:
                continue
            bodies.append(resp.body)
            statuses.append(resp.status)
            timings.append(resp.elapsed)
            raw_samples.append({"status": resp.status, "len": len(resp.body), "elapsed": resp.elapsed})

        vol = classify_volatility(bodies) if bodies else VolatilityProfile(VolatilityClass.UNSTABLE, 1.0, 1.0)
        dominant_status = max(set(statuses), key=statuses.count) if statuses else None
        lens = [len(b) for b in bodies]
        mean_len = sum(lens) / len(lens) if lens else 0.0
        std_len = (sum((x - mean_len) ** 2 for x in lens) / len(lens)) ** 0.5 if lens else 0.0
        mean_t = sum(timings) / len(timings) if timings else 0.0
        std_t = (sum((x - mean_t) ** 2 for x in timings) / len(timings)) ** 0.5 if timings else 0.0

        return Baseline(
            endpoint_url=ep.url, method=ep.method, samples=raw_samples,
            volatility=vol.volatility_class, dominant_status=dominant_status,
            timing_mean=round(mean_t, 4), timing_stddev=round(std_t, 4),
            content_length_mean=round(mean_len, 1), content_length_stddev=round(std_len, 1),
        )
