"""Agent389 v16 — core/console.py — minimal phase-reporting console helpers."""
from __future__ import annotations
import sys
import time
from typing import List, Tuple


class C:
    RESET = "\033[0m"; BOLD = "\033[1m"
    RED = "\033[31m"; GREEN = "\033[32m"; YELLOW = "\033[33m"
    BLUE = "\033[34m"; MAGENTA = "\033[35m"; CYAN = "\033[36m"
    BRED = "\033[91m"; BGREEN = "\033[92m"; BYELLOW = "\033[93m"
    BCYAN = "\033[96m"; BMAGENTA = "\033[95m"


def color(text: str, style: str) -> str:
    if not sys.stdout.isatty():
        return text
    return f"{style}{text}{C.RESET}"


def phase_header(number: int, name: str) -> None:
    print(f"\n{color('='*70, C.CYAN)}")
    print(color(f"  PHASE {number} — {name}", C.BOLD + C.CYAN))
    print(color('='*70, C.CYAN))


def phase_result(title: str, rows: List[Tuple[str, str]]) -> None:
    print(color(f"  [{title}]", C.BMAGENTA))
    for k, v in rows:
        print(f"    {k:<28} {v}")


class Timer:
    def __init__(self):
        self._start = time.time()

    def elapsed(self) -> float:
        return round(time.time() - self._start, 3)
