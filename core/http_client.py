"""Agent389 v16 — core/http_client.py — thin requests wrapper used by
baseline collection and the injection engine. Kept deliberately small;
the interesting logic lives in baseline.py/detection_pipeline.py, not here."""
from __future__ import annotations

import random
import re
import threading
import time
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Dict, Optional

import requests

from core.models import Endpoint

_AUTH_ENDPOINT_RE = re.compile(r"/login|/signin|/auth|/sso|/bind|/token|/session|/oidc|/saml|/cas", re.I)


class AccountLockoutGuard:
    """Caps repeated authentication-bypass probes against the same
    auth-shaped endpoint so Stage 4's auth_class_transition check (which
    retries every BOOLEAN_TRUE_PAYLOADS x COMMON_USERNAME_GUESSES
    combination when username guessing is enabled) cannot drive a real
    application's account-lockout policy into locking out a real account,
    or read as a credential-stuffing attack to the target's own defenses.

    Ported from the pre-modularization monolith's AccountLockoutGuard
    (same max_attempts=5 default, same AUTH_ENDPOINT_RE pattern) — the
    rewrite had not carried this safety control forward until now; nothing
    in core/detection_pipeline.py's auth-bypass loop previously capped
    attempt count at all.
    """

    def __init__(self, max_attempts: int = 5):
        self.max_attempts = max_attempts
        self._failures: Dict[str, int] = defaultdict(int)
        self._lock = threading.Lock()

    def is_auth_endpoint(self, url: str) -> bool:
        return bool(_AUTH_ENDPOINT_RE.search(url))

    def should_skip(self, url: str) -> bool:
        if not self.is_auth_endpoint(url):
            return False
        with self._lock:
            return self._failures[url] >= self.max_attempts

    def mark_attempt(self, url: str) -> None:
        if not self.is_auth_endpoint(url):
            return
        with self._lock:
            self._failures[url] += 1


@dataclass
class ProbeResponse:
    status: int
    body: str
    headers: Dict[str, str]
    elapsed: float
    error: Optional[str] = None


class HTTPClient:
    def __init__(
        self, timeout: float = 10.0, jitter_range: tuple = (0.15, 0.4),
        extra_headers: Optional[Dict[str, str]] = None,
    ):
        self.session = requests.Session()
        if extra_headers:
            # Most commonly a Cookie header carrying an operator-supplied,
            # pre-authenticated session, or an Authorization bearer token --
            # applied once here, to the one requests.Session this client
            # and (when the same session is shared with the crawler) Stage 1
            # both use, so an authenticated target is visible consistently
            # across crawling and testing rather than only one or the other.
            self.session.headers.update(extra_headers)
        self.timeout = timeout
        self.request_count = 0  # cumulative, used to show live "N requests so far" progress on a
                                 # slow target instead of a silent multi-minute gap within one
                                 # "tested endpoint X/Y" line (a 2-endpoint scan can still mean
                                 # dozens of individual requests once every detection method and
                                 # baseline sample is counted, especially against a slow remote host)
        self.jitter_range = jitter_range  # widened from v15's 0.05-0.15s
        # (audit FP-leak 6: too-small jitter lets short-TTL caches produce
        # falsely "stable" replay results — widened window makes 5 replays
        # span enough wall-clock time to cross typical 1s+ micro-cache TTLs)

    def send(self, ep: Endpoint, params: Dict[str, str], extra_params: Optional[Dict[str, str]] = None) -> ProbeResponse:
        self.request_count += 1
        all_params = dict(ep.default_params)
        all_params.update(params)
        if extra_params:
            all_params.update(extra_params)
        try:
            t0 = time.time()
            if ep.method.upper() == "POST":
                resp = self.session.post(ep.url, data=all_params, timeout=self.timeout)
            else:
                resp = self.session.get(ep.url, params=all_params, timeout=self.timeout)
            elapsed = time.time() - t0
            return ProbeResponse(resp.status_code, resp.text, dict(resp.headers), elapsed)
        except requests.RequestException as exc:
            return ProbeResponse(0, "", {}, 0.0, error=str(exc))

    def jitter_sleep(self) -> None:
        time.sleep(random.uniform(*self.jitter_range))

    def safe_value(self, param_name: str, suffix: str = "") -> str:
        """A value with zero LDAP special characters, used for benign
        control probes (FP filter L1) and cross-param/decoy probes."""
        return f"agent389bench{suffix}{abs(hash(param_name)) % 9973}"

    def reference_value(self, ep: Endpoint, param_name: str, suffix: str = "") -> str:
        """Prefers a KNOWN-GOOD value for this parameter — from
        ep.default_params, if the crawler/spider captured one — over a
        purely synthetic safe_value(). This matters for parameters that
        expect structured input (e.g. a raw filter fragment on an internal
        debug/search endpoint) rather than an opaque scalar: a generic
        alphanumeric probe can legitimately break such an endpoint for
        reasons that have nothing to do with injection, which would
        otherwise cause the L1 benign-control check to misfire and
        suppress a genuine finding. When no default is known, falls back
        to safe_value() as before."""
        if param_name in ep.default_params and ep.default_params[param_name]:
            return ep.default_params[param_name]
        return self.safe_value(param_name, suffix)
