"""
Agent389 — core/__main__.py
==============================
CLI entry point for the modular orchestrator: `python3 -m core <args>`.

This replaces the previous placeholder, which was an unmodified copy of
ldapdomaindump's own __main__.py (`import ldapdomaindump; ldapdomaindump.main()`)
left over from vendoring that tool into core/ — it ran ldapdomaindump's own
CLI, not Agent389's, and had nothing to do with this package's actual code.

Flags map directly onto ScanConfig fields (core/models.py); see that
dataclass's inline comments for what each gate actually authorizes.
Authorization-sensitive flags (--enumerate-domain, --authorize-impact-
validation, --operator-approved) default to OFF and must be explicitly
passed -- this file does not infer consent from any other flag.

Stage 1 reconnaissance runs on `hellhound-spider`, a pip dependency
(requirements.txt / setup.py), not an internal crawler -- the
--spider-concurrency/--spider-max-runtime/--spider-no-playwright/
--spider-arg flags below tune that subprocess (see
core/discovery/spider_client.py). --update-spider is a standalone
maintenance action (upgrades just that one dependency and exits -- no
target required) rather than a scan flag.
"""

from __future__ import annotations

import argparse
import sys

from core.models import ScanConfig, BudgetMode
from core.agent import Agent389Orchestrator
from core.console_ui import ConsoleUI
from core.discovery.spider_client import update_spider


def _resolve_version() -> str:
    """Prefers the installed distribution's own metadata (what `pip show
    agent389` reports) over the source constant, so `agent389 --version`
    reflects whatever was actually installed even if core/__init__.py in
    this checkout has since moved on -- e.g. an editable install where the
    installed console script is being run against a newer/older checkout
    than the one it was originally `pip install -e .`'d from. Falls back
    to core.__version__ when the package isn't installed at all (running
    `python3 main.py` straight out of a clone, no pip install done yet)."""
    try:
        from importlib.metadata import version, PackageNotFoundError
        try:
            return version("agent389")
        except PackageNotFoundError:
            pass
    except ImportError:
        pass  # Python <3.8, unsupported by setup.py's python_requires anyway
    from core import __version__
    return f"{__version__} (not installed -- running from source)"


def _parse_credential_pair(value: str) -> tuple:
    if ":" not in value:
        raise argparse.ArgumentTypeError(f"--credential must be DN:PASSWORD, got {value!r}")
    dn, pw = value.split(":", 1)
    return (dn, pw)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agent389",
        description="Agent389 -- modular LDAP injection assessment agent (Stages 1-7). "
                     "Runnable as the installed 'agent389' command, 'python3 main.py', or 'python3 -m core'.",
    )
    p.add_argument("--version", action="version", version=f"agent389 {_resolve_version()}")
    p.add_argument("target", nargs="?", default=None,
                   help="Base URL of the web application to assess, e.g. https://app.example.com "
                        "(or use --target)")
    p.add_argument("--target", dest="target_flag", default=None,
                   help="Same as the positional TARGET argument; takes precedence if both are given.")
    p.add_argument("--endpoints-file",
                    help="Supplemental JSON file of endpoints (e.g. a prior spider/crawl export) to merge "
                         "alongside this run's hellhound-spider discovery -- not a substitute for it; "
                         "Stage 1 always runs hellhound-spider against TARGET regardless of this flag.")
    p.add_argument("--output-dir", default="./agent389_output")
    p.add_argument("--output-format", default="json", choices=["json", "sarif", "markdown", "html", "both", "all"])
    p.add_argument("--budget", default="standard", choices=["full", "standard", "low"], help="Scan thoroughness/request-volume tier")
    p.add_argument("--crawl-page-limit", type=int, default=200,
                    help="Accepted for backward compatibility; currently a no-op (hellhound-spider has no "
                         "page-count cap of its own -- use --crawl-depth-limit / --spider-max-runtime instead).")
    p.add_argument("--crawl-depth-limit", type=int, default=6,
                    help="Max crawl depth, passed to hellhound-spider as --depth.")

    spider = p.add_argument_group("Stage 1 discovery (hellhound-spider)")
    spider.add_argument("--spider-concurrency", type=int, default=12,
                         help="Concurrent workers for the hellhound-spider subprocess (its --concurrency).")
    spider.add_argument("--spider-max-runtime", type=float, default=1800.0,
                         help="Wall-clock cap in seconds for the hellhound-spider subprocess (its "
                              "--max-runtime); it saves partial results and stops cleanly if exceeded.")
    spider.add_argument("--spider-no-playwright", action="store_true",
                         help="Pass --no-playwright to hellhound-spider, disabling its headless-browser "
                              "SPA engine -- use this if the `hellhound-spider[spa]` extra / a Chromium "
                              "binary are not installed in this environment, or to force HTTP-only "
                              "crawling for speed.")
    spider.add_argument("--spider-arg", action="append", dest="spider_extra_args", metavar="ARG",
                         help="Raw additional token to pass through to the hellhound-spider subprocess "
                              "as-is (repeatable). Use '=' to avoid argparse swallowing the value as this "
                              "tool's own flag, e.g. --spider-arg=--wayback; a flag that itself takes a "
                              "value needs two occurrences, e.g. --spider-arg=--scope "
                              "--spider-arg=example.com. Run 'spider --help' to see everything "
                              "hellhound-spider accepts; Agent389 does not validate these.")
    spider.add_argument("--update-spider", action="store_true",
                         help="Upgrade the hellhound-spider dependency in place (pip install --upgrade "
                              "hellhound-spider in this environment) and exit immediately -- no TARGET "
                              "required, and no scan is run.")
    p.add_argument("--ldap-port", type=int, action="append", dest="ldap_ports", help="LDAP port to probe (repeatable); default 389,636,3268,3269")
    p.add_argument("--base-dn", help="Stage 2b search base; auto-discovered via RootDSE if omitted")
    p.add_argument("--credential", action="append", dest="credential_pairs", type=_parse_credential_pair,
                    metavar="DN:PASSWORD", help="Operator-supplied LDAP credential to test (repeatable). Never a guessed/default list.")
    p.add_argument("--cookie", metavar="COOKIE_STRING",
                    help="Operator-supplied session cookie (exactly as a browser's Cookie header, "
                         "e.g. 'session=abc123; role=admin'), applied to every HTTP request in both "
                         "Stage 1 (hellhound-spider, via its --cookie) and Stage 3+4 (test) -- lets "
                         "discovery see content that only renders for an authenticated session. Never "
                         "guessed; paste one you already have from an authorized login.")
    p.add_argument("--header", action="append", dest="extra_headers", metavar="'Name: Value'",
                    help="Additional HTTP header to send with every request (repeatable), e.g. "
                         "--header 'Authorization: Bearer <token>'. --cookie is shorthand for "
                         "--header 'Cookie: ...'; use this for anything else (bearer tokens, "
                         "custom auth headers, etc).")
    p.add_argument("--timeout", type=float, default=10.0, help="HTTP request timeout, in seconds")
    p.add_argument("--ldap-timeout", type=float, default=4.0, dest="ldap_connect_timeout",
                    help="Separate, shorter timeout (seconds) for raw-socket LDAP port probing in Stage 2 -- "
                         "a closed/filtered LDAP port on a remote host is the common case, not the exception, "
                         "so this fails fast by default rather than waiting --timeout seconds per port.")
    p.add_argument("--verbose", action="store_true")
    p.add_argument("--quiet", action="store_true",
                    help="Suppress the stage-by-stage progress lines on stderr (still prints the final summary).")

    auth = p.add_argument_group("Authorization gates (all default OFF)")
    auth.add_argument("--enumerate-domain", action="store_true",
                       help="Authorize Stage 2b directory enumeration + ACL/Kerberoast/MAQ analysis. "
                            "Requires a working LDAP bind from Stage 2.")
    auth.add_argument("--allow-username-guessing", action="store_true",
                       help="Authorize pairing a wildcard-password probe with a short common-username list "
                            "(needed to detect an auth-bypass form that gives discovery no identity hint).")
    auth.add_argument("--authorize-impact-validation", action="store_true",
                       help="Set impact_validation_authorized -- required (with --operator-approved) for Stage 5.")
    auth.add_argument("--operator-approved", action="store_true",
                       help="Set operator_approval_granted -- required (with --authorize-impact-validation) for Stage 5.")

    return p


def main(argv=None) -> int:
    args = build_arg_parser().parse_args(argv)

    if args.update_spider:
        # Standalone maintenance action -- no target, no scan, no ConsoleUI.
        return update_spider()

    target = args.target_flag or args.target
    if not target:
        build_arg_parser().error("a target is required: pass it positionally or with --target <url>")

    extra_headers = {}
    for raw in (args.extra_headers or []):
        if ":" not in raw:
            build_arg_parser().error(f"--header must be 'Name: Value', got {raw!r}")
        name, _, value = raw.partition(":")
        extra_headers[name.strip()] = value.strip()
    if args.cookie:
        extra_headers["Cookie"] = args.cookie

    config = ScanConfig(
        target=target,
        endpoints_file=args.endpoints_file,
        output_dir=args.output_dir,
        output_format=args.output_format,
        budget_mode=BudgetMode(args.budget),
        crawl_page_limit=args.crawl_page_limit,
        crawl_depth_limit=args.crawl_depth_limit,
        render_backend=("static" if args.spider_no_playwright else None),
        spider_concurrency=args.spider_concurrency,
        spider_max_runtime=args.spider_max_runtime,
        spider_extra_args=args.spider_extra_args or [],
        ldap_ports=args.ldap_ports or [389, 636, 3268, 3269],
        base_dn=args.base_dn,
        credential_pairs=args.credential_pairs or [],
        extra_headers=extra_headers,
        timeout=args.timeout,
        ldap_connect_timeout=args.ldap_connect_timeout,
        verbose=args.verbose,
        enumerate_domain=args.enumerate_domain,
        allow_username_guessing=args.allow_username_guessing,
        impact_validation_authorized=args.authorize_impact_validation,
        operator_approval_granted=args.operator_approved,
    )

    ui = ConsoleUI(quiet=args.quiet)
    orchestrator = Agent389Orchestrator(config, ui=ui)
    try:
        handoff = orchestrator.run()
    except KeyboardInterrupt:
        # A bare KeyboardInterrupt here previously meant a full Python
        # traceback dumped mid-socket-call -- which, combined with there
        # being no progress output at all before this fix, is exactly what
        # it looks like when an operator presses Ctrl+C because the tool
        # seems to have hung. It may well have just been slow (several
        # unresponsive LDAP ports in sequence), not stuck; either way this
        # exits cleanly instead of printing a stack trace into the
        # operator's terminal.
        ui.interrupted()
        return 130  # conventional exit code for SIGINT

    ui.summary(handoff)
    return 0


if __name__ == "__main__":
    sys.exit(main())
