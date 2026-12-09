"""
Agent389 -- core/console_ui.py
================================
Stage-structured, colored console output for the CLI.

Restructured around the field layout of a provided CLI-presentation
template (hero box with engagement/target/mode metadata, a pipeline
overview line, per-stage OBJECTIVE / FOCUS / ACTIVITY / OUTPUT / CONTROL
blocks, a findings register, and a telemetry closeout grid) -- but every
field below is wired to this orchestrator's real data (core/agent.py's
ScanConfig/ScanHandoff), not placeholder/simulated text: OBJECTIVE and
FOCUS per stage are fixed descriptions of what that stage actually does
(STAGE_META below), ACTIVITY is the real caller-supplied detail string
plus any info()/finding() lines emitted while the stage runs, OUTPUT names
the real data structure that stage produces, and CONTROL states the real
authorization/safety gate that stage is subject to (sourced from
core/models.py's ScanConfig gating fields and core/agent.py's module
docstring, not invented). The one thing kept from the template verbatim
is its visual shape, not its "simulation only" content.

Built on `rich` (requirements.txt / setup.py) -- this does not add a new
dependency. Output width is deliberately constrained to roughly half the
detected terminal width rather than rich's usual full-width default: a
narrower, single-column layout reads more like a status log and less like
a wall of text.

Every caller-supplied string (URLs, titles, counts rendered as text, error
messages -- anything that is not a literal written in this file) is passed
through rich.markup.escape() before being interpolated into a
markup-enabled print call, and the console's automatic repr-highlighter is
disabled. Skipping either of those turns "(s)" after a plural word, or a
literal "3.61" elapsed-time value, into spuriously re-colored/split
fragments -- rich's ReprHighlighter pattern-matches numbers and
call-looking substrings in anything it prints, not just in text this
module intended as styled markup.

This module owns ALL console rendering for a run. Agent389Orchestrator
(core/agent.py) calls ConsoleUI's methods instead of printing directly, so
the orchestrator stays free of presentation concerns.
"""

from __future__ import annotations

import shutil
from datetime import datetime, timezone
from typing import Optional, Union

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

_BANNER = r"""
   _____                         __ ________    ______  ________
  /  _  \    ____   ____   _____/  |\_____  \  /  __  \/   __   \
 /  /_\  \  / ___\_/ __ \ /    \   __\_(__  <  >      <\____    /
/    |    \/ /_/  >  ___/|   |  \  | /       \/   --   \  /    /
\____|__  /\___  / \___  >___|  /__|/______  /\______  / /____/
        \//_____/      \/     \/           \/        \/
"""

STAGE_NAMES = {
    1: "Reconnaissance", 2: "Scanning", "2b": "Directory Enumeration",
    3: "Analysis", "3+4": "Analysis + Detection", 4: "Detection",
    5: "Impact Validation", 6: "Attack-Chain Correlation", 7: "Reporting",
}

# Ordered short codes for the pipeline-overview line in the hero box.
# "2b" and the split "3"/"4" keys are omitted here since "2" and "3+4"
# are what actually run in sequence (see core/agent.py) -- this is a
# display list of the real run order, not every key STAGE_NAMES knows.
_PIPELINE_ORDER = [1, 2, "3+4", 5, 6, 7]
_PIPELINE_SHORT = {1: "RECON", 2: "SCAN", "3+4": "ANALYZE+DETECT", 5: "VALIDATE", 6: "CHAIN", 7: "REPORT"}

# OBJECTIVE / FOCUS / CONTROL / OUTPUT per stage -- fixed descriptions of
# what core/agent.py's Agent389Orchestrator actually does at each stage,
# sourced from that module's docstring and core/models.py's ScanConfig
# gating fields (not simulated/placeholder copy).
STAGE_META = {
    1: dict(
        objective="Build the in-scope HTTP endpoint inventory everything downstream will test.",
        focus="hellhound-spider subprocess run + spider_adapter normalization + LDAP-relevance prescore triage.",
        control="Scope gate (ScopePolicy) -- only the operator-authorized target host(s) are retained.",
        output="DISCOVERY-RESULT",
    ),
    2: dict(
        objective="Confirm whether a reachable LDAP service sits behind the target, and how exposed it is.",
        focus="Raw-socket LDAP port probing (389/636/3268/3269 by default) alongside the Stage 1 HTTP surface.",
        control="Read-only protocol probing; --allow-username-guessing gates the one non-default exception.",
        output="SCAN-RESULT",
    ),
    "2b": dict(
        objective="Enumerate directory objects (users/groups/computers) and their ACLs once a bind works.",
        focus="Read-only LDAP search + nTSecurityDescriptor ACL analysis + Kerberoastable/MAQ checks.",
        control="Gated by --enumerate-domain (default OFF); never writes to the directory.",
        output="DIRECTORY-FINDINGS",
    ),
    "3+4": dict(
        objective="Baseline each endpoint, then test each parameter for LDAP-injection behavior.",
        focus="HTTPClient baselining -> DetectionPipeline payload testing -> FalsePositiveFilter verification.",
        control="Detection probes only -- no state-changing LDAP write is attempted at this stage.",
        output="CANDIDATE-FINDINGS",
    ),
    5: dict(
        objective="Replay an already-used payload against CONFIRMED findings to validate real-world impact.",
        focus="Bounded, single-payload replay against prior CONFIRMED-grade candidates only.",
        control="Requires BOTH --authorize-impact-validation AND --operator-approved.",
        output="EXPLOIT-VALIDATION-RECORD",
    ),
    6: dict(
        objective="Correlate raw LDAP/directory findings with Stage 3-5 findings into an attack-chain model.",
        focus="Bind-to-enumeration correlation + chain node/edge construction + residual-risk notes.",
        control="Model-only -- produces correlation data for the report; no further target interaction.",
        output="ATTACK-CHAIN-MODEL",
    ),
    7: dict(
        objective="Write the final, evidence-labeled report to disk.",
        focus="Report assembly across the requested output format(s) (json/sarif/markdown/html).",
        control="Read-only w.r.t. the target -- writes only to --output-dir.",
        output="ASSESSMENT-REPORT",
    ),
}


def _half_width(min_width: int = 54, max_width: int = 96) -> int:
    term_width = shutil.get_terminal_size(fallback=(100, 24)).columns
    return max(min_width, min(term_width // 2, max_width))


def _stage_label(stage: Union[int, str]) -> str:
    try:
        return f"Stage-{int(stage):02d}"
    except (TypeError, ValueError):
        return f"Stage-{stage}"


class ConsoleUI:
    """All console rendering for one scan. quiet=True suppresses everything
    except the final summary (still printed, since an automated/scripted
    caller may parse it)."""

    def __init__(self, quiet: bool = False, width: Optional[int] = None):
        self.quiet = quiet
        self.width = width or _half_width()
        # highlight=False: see module docstring -- the automatic
        # number/repr highlighter otherwise re-styles (and visibly
        # fragments) plain numbers and parenthesized text in any dynamic
        # string passed through, independent of our own markup tags.
        self.console = Console(stderr=True, width=self.width, highlight=False)
        self.summary_console = Console(width=self.width, highlight=False)

    # -- startup -----------------------------------------------------
    def print_banner(self, target: str = "", scan_id: str = "", version: str = "v16 (modular)") -> None:
        if self.quiet:
            return

        body = Text(_BANNER.strip("\n"), style="bold cyan")
        body.append("\n\n")
        body.append(Text.assemble(
            ("Tactical LDAP Injection Framework", "bold white"),
            ("  |  Agent: 389  |  ", "dim"),
            (version, "bold green"),
        ))
        if target or scan_id:
            body.append("\n")
            started_local = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d  %H:%M:%S %Z")
            if scan_id:
                body.append(f"\nSCAN ID       {escape(scan_id)}", style="bold cyan")
            if target:
                body.append(f"\nTARGET        {escape(target)}", style="white")
            body.append(f"\nINITIALIZED   {started_local}", style="dim")
            body.append("\nEXECUTION     ", style="dim")
            body.append("LIVE RUN", style="bold yellow")
            body.append("  \u00b7  real HTTP/LDAP traffic against TARGET  \u00b7  not a simulation", style="dim")

        self.console.print()
        self.console.print(Panel(body, border_style="cyan", width=self.width, title="Agent389", title_align="left"))

        # Pipeline overview -- matches the template's "ASSESSMENT PIPELINE"
        # line, using this run's real stage order (_PIPELINE_ORDER above).
        names = [f"{i:02d} {_PIPELINE_SHORT[s]}" for i, s in enumerate(_PIPELINE_ORDER, 1)]
        self.console.print(
            "  " + escape(" \u203a ".join(names)), style="bold cyan"
        )
        self.console.rule(style="cyan")

    # -- stage lifecycle ----------------------------------------------
    def stage_start(self, stage: Union[int, str], detail: str = "") -> None:
        if self.quiet:
            return
        name = STAGE_NAMES.get(stage, str(stage))
        meta = STAGE_META.get(stage, {})
        title = f"[bold black on cyan] {_stage_label(stage)} [/bold black on cyan] [bold cyan]{escape(name)}[/bold cyan]"
        self.console.print()
        self.console.rule(title, style="cyan", align="left")
        if meta.get("objective"):
            self.console.print(f"  [bold dim]OBJECTIVE[/bold dim]  {escape(meta['objective'])}")
        if meta.get("focus"):
            self.console.print(f"  [bold dim]FOCUS[/bold dim]      {escape(meta['focus'])}")
        if detail:
            self.console.print(f"  [dim]\u25c6 {escape(detail)}[/dim]")
        if meta.get("control"):
            self.console.print(f"  [bold dim]CONTROL[/bold dim]    [green]{escape(meta['control'])}[/green]")

    def stage_done(self, stage: Union[int, str], elapsed: float, detail: str = "") -> None:
        if self.quiet:
            return
        meta = STAGE_META.get(stage, {})
        line = f"  [bold green]\u2713 done[/bold green] in {elapsed:.2f}s"
        if detail:
            line += f"  \u2014  {escape(detail)}"
        self.console.print(line)
        if meta.get("output"):
            self.console.print(f"  [bold dim]OUTPUT[/bold dim]     [cyan]{escape(meta['output'])}[/cyan]")

    def stage_skip(self, stage: Union[int, str], reason: str) -> None:
        if self.quiet:
            return
        name = STAGE_NAMES.get(stage, str(stage))
        meta = STAGE_META.get(stage, {})
        self.console.print()
        self.console.print(
            f"[yellow]\u25cb[/yellow] {_stage_label(stage)} {escape(name)}: "
            f"[bold yellow]GATED[/bold yellow] \u2014 {escape(reason)}"
        )
        if meta.get("control"):
            self.console.print(f"  [bold dim]CONTROL[/bold dim]    {escape(meta['control'])}")

    def info(self, message: str) -> None:
        if self.quiet:
            return
        self.console.print(f"  [dim]\u2022 {escape(message)}[/dim]")

    def finding(self, message: str) -> None:
        if self.quiet:
            return
        self.console.print(f"  [bold red]\u2691 {escape(message)}[/bold red]")

    def warn(self, message: str) -> None:
        if self.quiet:
            return
        self.console.print(f"  [bold yellow]![/bold yellow] {escape(message)}")

    def interrupted(self) -> None:
        self.console.print()
        self.console.print(
            "[bold yellow]Scan interrupted by operator (Ctrl+C)[/bold yellow] "
            "\u2014 no report was written for this run."
        )

    # -- final summary (always printed, even in --quiet) ---------------
    def summary(self, handoff) -> None:
        grade_order = ["confirmed", "probable", "candidate", "unverified", "rejected_fp"]
        grade_color = {"confirmed": "bold red", "probable": "bold yellow", "candidate": "yellow"}
        by_grade: dict = {}
        for f in handoff.findings:
            by_grade[f.verification_grade.value] = by_grade.get(f.verification_grade.value, 0) + 1

        t = Table(title=f"Agent389 Scan Summary \u2014 {escape(handoff.scan_id)}", width=self.width, show_header=False, box=None)
        t.add_column(style="dim", width=22)
        t.add_column()
        t.add_row("Target", escape(handoff.target))
        t.add_row("Completed", escape(handoff.completed_at or "\u2014"))
        t.add_row("Duration", f"{handoff.phase_timings.get('total', 0):.2f}s")
        t.add_row("Endpoints", f"{handoff.endpoints_discovered} discovered, {handoff.endpoints_scanned} scanned")
        findings_line = ", ".join(
            f"[{grade_color.get(g, 'white')}]{by_grade[g]} {g}[/{grade_color.get(g, 'white')}]"
            for g in grade_order if g in by_grade
        ) or "none"
        t.add_row("Findings", findings_line)
        t.add_row("Raw LDAP findings", str(len(handoff.raw_ldap_findings)))
        t.add_row("Directory findings", str(len(handoff.directory_findings)))
        if handoff.skipped_stages:
            t.add_row("Skipped stages", escape("; ".join(f"{k} ({v})" for k, v in handoff.skipped_stages.items())))

        self.summary_console.print()
        self.summary_console.print(Panel(t, border_style="cyan", width=self.width))

        # -- Findings register -------------------------------------------
        # Per-finding fields mirror the template's ID/SEVERITY/STATUS/
        # CLASSIFICATION/CONFIDENCE/SUMMARY/EVIDENCE/GUIDANCE layout, using
        # this orchestrator's own HandoffFinding fields (core/models.py) --
        # detection_methods + cvss_vector stand in for "classification",
        # confidence_score for "confidence", evidence_summary/payload_sample
        # for "evidence", and remediation for "guidance".
        if handoff.findings:
            self.summary_console.print()
            self.summary_console.print(
                Panel(
                    Text("FINDINGS REGISTER", style="bold white"),
                    border_style="magenta", width=self.width,
                    subtitle="verification_grade reflects Agent389's own evidence tiering, not an external CVSS feed alone",
                    subtitle_align="left",
                )
            )
            ordered = sorted(
                handoff.findings,
                key=lambda x: grade_order.index(x.verification_grade.value) if x.verification_grade.value in grade_order else 99,
            )
            for f in ordered:
                color = grade_color.get(f.verification_grade.value, "white")
                sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
                self.summary_console.print(
                    f"  [bold cyan]{escape(f.finding_id)}[/bold cyan]  "
                    f"[{color}]{f.verification_grade.value.upper()}[/{color}]  "
                    f"[bold]{escape(sev.upper())}[/bold]  {escape(f.title)}"
                )
                self.summary_console.print(
                    f"     [dim]CLASSIFICATION[/dim]  {escape(', '.join(f.detection_methods) or 'n/a')}"
                    f"  [dim]CVSS[/dim]  {escape(f.cvss_vector or 'n/a')} ({f.cvss_score:.1f})"
                    f"  [dim]CONFIDENCE[/dim]  {f.confidence_score:.0f}/100"
                )
                if f.evidence_summary:
                    self.summary_console.print(f"     [dim]Evidence[/dim]: {escape(f.evidence_summary)}")
                if f.remediation:
                    self.summary_console.print(f"     [dim]Guidance[/dim]: {escape(f.remediation)}")
                self.summary_console.print()

        # -- Telemetry closeout grid ---------------------------------------
        # self.summary_console was constructed with a FIXED width (roughly
        # half the terminal -- chosen for readable prose elsewhere in this
        # file); passing a larger `width=` to Panel() does not override
        # that -- rich always clamps rendering to the Console's own
        # configured width. Six short labeled cells need more horizontal
        # room than the narrow prose width to avoid truncating, and
        # there's no prose here to keep narrow for readability, so this
        # one panel gets its own, separately-sized Console instance.
        total_stages = len(_PIPELINE_ORDER)
        stages_ran = total_stages - len(handoff.skipped_stages)
        cells = [
            ("STAGE", f"{stages_ran}/{total_stages}", "cyan"),
            ("FIND", f"{len(handoff.findings)}", "magenta"),
            ("CONFIRM", f"{by_grade.get('confirmed', 0)}", "bold red"),
            ("PROBABLE", f"{by_grade.get('probable', 0)}", "yellow"),
            ("CANDIDATE", f"{by_grade.get('candidate', 0)}", "white"),
            ("INCONCL", f"{len(handoff.inconclusive)}", "dim"),
        ]
        grid_width = min(shutil.get_terminal_size(fallback=(100, 24)).columns - 2, 110)
        grid_width = max(grid_width, self.width)
        grid_console = Console(width=grid_width, highlight=False)
        grid = Table(box=None, show_header=False, pad_edge=False, expand=True)
        for _ in cells:
            grid.add_column(justify="center")
        grid.add_row(*(f"[dim]{label}[/dim]" for label, _, _ in cells))
        grid.add_row(*(f"[{color}]{value}[/{color}]" for _, value, color in cells))
        grid_console.print(Panel(grid, border_style="cyan", title="TELEMETRY", title_align="left"))
