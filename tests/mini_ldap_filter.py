"""
A small, real recursive-descent parser/evaluator for a useful subset of
RFC 4515 LDAP filter syntax: (&...), (|...), (!...), (attr=value),
(attr=*), and (attr=*substr*) wildcard matching.

This exists so tests/vulnerable_app.py can do *genuine* unsafe string
concatenation into a filter template and have it evaluated the way a real
LDAP server would — meaning classic LDAP-injection payloads (paren
breakout, OR-injection, wildcard-based boolean blind) actually work against
it for the right reason, not because the test app scripts a canned
response for a specific payload string.
"""
from __future__ import annotations

from typing import Any, Dict, List


class FilterParseError(Exception):
    pass


def parse_filter(s: str):
    pos = [0]

    def peek():
        return s[pos[0]] if pos[0] < len(s) else ""

    def expect(ch):
        if peek() != ch:
            raise FilterParseError(f"expected '{ch}' at pos {pos[0]} in {s!r}")
        pos[0] += 1

    def parse_expr():
        expect("(")
        c = peek()
        if c == "&":
            pos[0] += 1
            children = []
            while peek() == "(":
                children.append(parse_expr())
            expect(")")
            return ("AND", children)
        if c == "|":
            pos[0] += 1
            children = []
            while peek() == "(":
                children.append(parse_expr())
            expect(")")
            return ("OR", children)
        if c == "!":
            pos[0] += 1
            child = parse_expr()
            expect(")")
            return ("NOT", [child])
        # simple: attr=value
        start = pos[0]
        while peek() not in ("=", ")", ""):
            pos[0] += 1
        attr = s[start:pos[0]]
        if not attr:
            raise FilterParseError(f"empty attribute at pos {pos[0]} in {s!r}")
        expect("=")
        vstart = pos[0]
        while peek() != ")":
            if peek() == "":
                raise FilterParseError(f"unterminated value at pos {pos[0]} in {s!r}")
            pos[0] += 1
        value = s[vstart:pos[0]]
        expect(")")
        return ("EQ", attr, value)

    if not s.startswith("("):
        raise FilterParseError(f"filter must start with '(': {s!r}")
    node = parse_expr()
    if pos[0] != len(s):
        raise FilterParseError(f"trailing garbage after filter at pos {pos[0]}: {s!r}")
    return node


def _match_value(pattern: str, actual: str) -> bool:
    if pattern == "*":
        return True
    if "*" in pattern:
        parts = pattern.split("*")
        cursor = 0
        actual_l = actual.lower()
        for i, part in enumerate(parts):
            if part == "":
                continue
            idx = actual_l.find(part.lower(), cursor)
            if idx == -1:
                return False
            cursor = idx + len(part)
        return True
    return pattern.lower() == actual.lower()


def eval_filter(node, record: Dict[str, Any]) -> bool:
    kind = node[0]
    if kind == "AND":
        return all(eval_filter(c, record) for c in node[1])
    if kind == "OR":
        return any(eval_filter(c, record) for c in node[1])
    if kind == "NOT":
        return not eval_filter(node[1][0], record)
    if kind == "EQ":
        _, attr, value = node
        rec_val = record.get(attr)
        if rec_val is None:
            return False
        if isinstance(rec_val, list):
            return any(_match_value(value, str(v)) for v in rec_val)
        return _match_value(value, str(rec_val))
    raise FilterParseError(f"unknown node kind {kind}")


def search(directory: List[Dict[str, Any]], filter_str: str) -> List[Dict[str, Any]]:
    """Raises FilterParseError on malformed filters — mirrors a real LDAP
    server rejecting a syntactically invalid filter, which is what a
    genuinely vulnerable app's error path would surface."""
    node = parse_filter(filter_str)
    return [r for r in directory if eval_filter(node, r)]
