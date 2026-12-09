"""
Agent389 — core/discovery/spider_client.py
=============================================
Stage 1 reconnaissance no longer runs an internal/vendored crawler. It runs
`hellhound-spider` (PyPI package name "hellhound-spider", console script
`spider`) — a real pip dependency declared in requirements.txt and
setup.py's install_requires, exactly like requests or beautifulsoup4.
There is deliberately no vendored copy of it anywhere under core/: `pip
install agent389` (or `pip install -e .` from a clone) pulls it into the
same virtualenv's site-packages as every other dependency, and this module's
only job is to invoke the installed `spider` console script and hand its
JSON report to core/discovery/spider_adapter.py, unchanged.

This replaces core/discovery/crawler.py (PriorityCrawler / crawl_target),
which has been removed outright rather than kept as a fallback — the
previous design treated "own crawler" as the always-on primary path and an
operator-supplied spider file as an optional supplement (see stage.py's
prior docstring); that is now inverted. hellhound-spider IS the crawler.

Everything in this file was validated against a live run of hellhound-
spider v14.6 (`spider <target> -f json -o out.json`) against
tests/vulnerable_app.py, not just its README/--help text. Confirmed from
that run, not assumed:
  - the real CLI flags (--depth/-d, --concurrency/-c, --timeout/-t,
    --cookie/-C, --auth/-a, --header/-X, --no-playwright/-P,
    --max-runtime/-M, --format/-f, --out/-o)
  - the JSON report's actual shape: {"meta": {"tool", "target"},
    "summary": {...}, "endpoints": [...], <20+ other top-level sections
    Agent389 does not currently consume — secrets, cors_issues,
    waf_findings, tech_stack, graphql, etc. -- see spider_adapter.py's
    module docstring for which fields of each endpoint entry are mapped>
  - the process ALWAYS exits 0 and writes a (possibly endpoints=[]) JSON
    report even when the target is completely unreachable -- a nonzero
    exit code here is a genuine tool failure (crash/bad invocation), not
    "target didn't respond", and is treated as SpiderUnavailableError
    rather than as a normal empty-result scan
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from typing import List, Optional

PIP_PACKAGE = "hellhound-spider"
CONSOLE_SCRIPT = "spider"
# Floor version confirmed to accept every flag this module passes (see the
# live-run note above). Not a ceiling -- "upgrades it through the main tool
# itself" (--update-spider, wired in core/__main__.py) just bumps this same
# pip package in place; nothing here pins an upper bound.
MIN_VERSION = "14.0"


class SpiderUnavailableError(Exception):
    """hellhound-spider could not be run in this environment, or ran but
    produced no usable report. Raised instead of letting a missing
    dependency or a crashed subprocess propagate as a raw exception --
    core/discovery/stage.py catches this exactly like a malformed
    --endpoints-file and falls back to the bounded probe, so a Stage 1 gap
    here degrades the same way every other Stage 1 gap already does."""


def _spider_executable() -> Optional[List[str]]:
    """Resolve the installed console script as an argv prefix. shutil.which
    is the normal case (pip put `spider` on PATH inside the active venv).
    `python -m spider` is attempted only as a fallback for a venv whose
    bin/ isn't on PATH but whose site-packages still has the package
    importable -- hellhound-spider does not currently ship a runnable
    __main__.py, so this fallback will not actually work until/unless a
    future release adds one; it is here so this module does not need a
    code change if that happens, not because it is known to work today."""
    exe = shutil.which(CONSOLE_SCRIPT)
    if exe:
        return [exe]
    try:
        import importlib.util
        if importlib.util.find_spec("spider") is not None:
            return [sys.executable, "-m", "spider"]
    except Exception:
        pass
    return None


@dataclass
class SpiderRunConfig:
    """Maps onto a subset of ScanConfig (core/models.py) -- see
    core/discovery/stage.py for the ScanConfig -> SpiderRunConfig
    translation. Every field here corresponds to a flag confirmed present
    in `spider --help` for the pinned floor version."""
    depth: int = 4                      # --depth/-d
    concurrency: int = 12                # --concurrency/-c
    timeout: float = 15.0                # --timeout/-t (per-request, not the whole scan)
    max_runtime: float = 1800.0          # --max-runtime/-M; spider's own default is 3600s
    use_playwright: bool = True          # omit --no-playwright unless False
    no_liveness_check: bool = False      # --no-liveness-check/-L
    cookie: Optional[str] = None         # --cookie/-C
    auth_header: Optional[str] = None    # --auth/-a
    extra_headers: List[str] = field(default_factory=list)  # one "Name: Value" string per --header/-X
    verbose: bool = False                # --verbose/-v
    extra_args: List[str] = field(default_factory=list)      # raw passthrough, e.g. --no-crawl, --scope


def run_spider(target: str, config: Optional[SpiderRunConfig] = None) -> str:
    """Runs the installed `spider` console script against `target`, writes
    its JSON report to a temp file, and returns that file's path for
    core.discovery.spider_adapter.load_spider_file() to parse -- the exact
    same contract an operator-supplied --endpoints-file already satisfies,
    so there is only one JSON-report parsing path in this codebase, not a
    separate one for "spider's own output" vs "a JSON file an operator
    already has on disk" (which may itself be a prior spider run, e.g. via
    --resume/--checkpoint on the spider side).

    The caller (core/discovery/stage.py) is responsible for deleting the
    returned temp file once it has been parsed.

    Raises SpiderUnavailableError when:
      - the `spider` console script cannot be resolved at all
      - the invocation exits non-zero (a genuine tool failure -- confirmed
        live that an unreachable target still exits 0 with an
        endpoints=[] report, so non-zero here is never just "no results")
      - it exits 0 but the output file is missing or empty (defensive;
        not observed, but Stage 1 must not silently treat "the process
        returned" as "it produced a report" without checking)
    """
    argv_prefix = _spider_executable()
    if argv_prefix is None:
        raise SpiderUnavailableError(
            f"'{CONSOLE_SCRIPT}' console script not found on PATH and the '{PIP_PACKAGE}' "
            f"package is not importable in this environment. It is a normal entry in "
            f"requirements.txt and setup.py's install_requires -- 'pip install -r "
            f"requirements.txt' or 'pip install -e .' should restore it, or run "
            f"'agent389 --update-spider' once it is present."
        )

    cfg = config or SpiderRunConfig()
    out_fd, out_path = tempfile.mkstemp(prefix="agent389_spider_", suffix=".json")
    os.close(out_fd)

    argv: List[str] = argv_prefix + [
        target,
        "--depth", str(cfg.depth),
        "--concurrency", str(cfg.concurrency),
        # confirmed live: --timeout and --max-runtime are argparse `type=int`
        # in hellhound-spider v14.6 -- passing "8.0" (a float-as-string)
        # is rejected with "invalid int value", not silently truncated.
        # int()-cast here rather than changing SpiderRunConfig's field
        # types to int, since callers (ScanConfig.timeout) are floats
        # throughout the rest of this codebase for good reason (HTTP
        # request timeouts elsewhere are sub-second-precision-capable).
        "--timeout", str(max(1, int(round(cfg.timeout)))),
        "--max-runtime", str(max(1, int(round(cfg.max_runtime)))),
        "--format", "json",
        "--out", out_path,   # suffix is already .json, so --out alone triggers the write
    ]
    if not cfg.use_playwright:
        argv.append("--no-playwright")
    if cfg.no_liveness_check:
        argv.append("--no-liveness-check")
    if cfg.cookie:
        argv += ["--cookie", cfg.cookie]
    if cfg.auth_header:
        argv += ["--auth", cfg.auth_header]
    for hdr in cfg.extra_headers:
        argv += ["--header", hdr]
    if cfg.verbose:
        argv.append("--verbose")
    if cfg.extra_args:
        argv += list(cfg.extra_args)

    try:
        proc = subprocess.run(
            argv, capture_output=True, text=True,
            timeout=cfg.max_runtime + 60.0,  # give spider's own --max-runtime cutoff room to fire first
        )
    except FileNotFoundError as exc:
        raise SpiderUnavailableError(f"failed to execute '{CONSOLE_SCRIPT}': {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise SpiderUnavailableError(
            f"'{CONSOLE_SCRIPT}' did not exit within its own --max-runtime budget "
            f"plus a 60s grace period: {exc}"
        ) from exc

    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "").strip()[-800:]
        raise SpiderUnavailableError(f"'{CONSOLE_SCRIPT}' exited with status {proc.returncode}: {tail}")

    if not os.path.isfile(out_path) or os.path.getsize(out_path) == 0:
        raise SpiderUnavailableError(
            f"'{CONSOLE_SCRIPT}' exited 0 but produced no (or an empty) JSON report at {out_path}"
        )

    return out_path


def update_spider() -> int:
    """`agent389 --update-spider`: upgrades just this one dependency in
    place via pip, in the currently-running interpreter's environment --
    deliberately narrower than re-running the whole `pip install -e .`
    (which update.sh already does), for an operator who wants the latest
    hellhound-spider without waiting on/affecting anything else in
    requirements.txt. Returns the subprocess exit code."""
    print(f"[*] upgrading {PIP_PACKAGE} via pip ({sys.executable}) ...", file=sys.stderr)
    result = subprocess.run([sys.executable, "-m", "pip", "install", "--upgrade", PIP_PACKAGE])
    if result.returncode == 0:
        print(f"[+] {PIP_PACKAGE} upgraded.", file=sys.stderr)
    else:
        print(f"[-] pip exited {result.returncode} upgrading {PIP_PACKAGE}.", file=sys.stderr)
    return result.returncode
