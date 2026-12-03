"""Bounded, offline source-to-sink tracing for observed JavaScript assets.

This is a method upgrade for the existing XSS Hunter, not a second scanner.
It answers one question the reflection/proximity scanner cannot: does a
genuinely attacker-controllable source reach a dangerous sink through an actual
assignment chain in this asset, or do a source and a sink merely share a file?

The tracer is deliberately conservative:

* it works on masked JavaScript so strings/comments cannot fabricate a sink;
* it follows identifiers through same-function assignments (bounded depth),
  and records every hop with its offset;
* it refuses to call anything confirmed: a real dataflow is ``STATIC_TRACE``
  (a candidate) and needs browser evidence before it becomes ``CONFIRMED``;
* a sanitizer on the path is ``REFUTED`` with the sanitizer named;
* a truncated asset marks ``analysis_complete=false`` so a partial pass is
  never presented as a full one.

jsflow-v2 adds the smallest demonstrated cross-function steps, each pinned by a
fixture in ``tests/test_jsflow.py``: function parameters bound at real call
sites, function return values, promise-style receiver callbacks
(``x.then(fn)``), object property writes, destructuring, minified
comma-declarators, compiled Angular attribute bindings, and a summary that
counts cross-function flows and flags module boundaries.  This is still not a
complete JavaScript taint analysis: concise-arrow returns, nested ``return``
statements, two-level-plus property chains, arguments/callee indirection and
dynamic-import/webpack module boundaries are not followed, and every flow
remains a ``STATIC_TRACE`` candidate until a browser proves it.

Only assets already served by an in-scope application surface are analysed.
Fetching is optional and always goes through the live Task's Guard proxy; there
is no unmetered fallback.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import config

VERSION = "jsflow-v2"
MAX_BYTES = 2_000_000
MAX_ASSIGNMENTS = 30_000
MAX_SINKS = 400
MAX_TRACE_DEPTH = 3
MAX_RHS = 240

FUNCTION_KEYWORDS = {
    "if", "for", "while", "switch", "catch", "function", "return", "with",
    "do", "else", "try", "finally", "typeof", "new", "delete", "void",
}

# (canonical, pattern, strength, controllability)
SOURCES: tuple[tuple[str, re.Pattern[str], str, str], ...] = (
    ("location.hash", re.compile(r"\blocation\s*\.\s*hash\b"), "strong", "url_fragment"),
    ("location.search", re.compile(r"\blocation\s*\.\s*search\b"), "strong", "url_query"),
    ("URLSearchParams", re.compile(r"\bURLSearchParams\b"), "strong", "url_query"),
    ("document.referrer", re.compile(r"\bdocument\s*\.\s*referrer\b"), "strong", "referrer"),
    ("window.name", re.compile(r"\bwindow\s*\.\s*name\b"), "strong", "window_name"),
    ("location.href", re.compile(r"\blocation\s*\.\s*href\b"), "weak", "url"),
    ("document.URL", re.compile(r"\bdocument\s*\.\s*URL\b"), "weak", "url"),
    ("document.cookie", re.compile(r"\bdocument\s*\.\s*cookie\b"), "weak", "cookie"),
    ("localStorage", re.compile(r"\blocalStorage\b"), "weak", "storage"),
    ("sessionStorage", re.compile(r"\bsessionStorage\b"), "weak", "storage"),
)

# Assignment-style sinks: the pattern ends at the ``=`` (or ``:``) and the
# right-hand side is read as one balanced expression, so a minified ``}``
# boundary or the next statement can no longer be swallowed into the value.
# (canonical, pattern, kind)
ASSIGN_SINKS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("innerHTML", re.compile(r"\.innerHTML\s*=(?![=>])"), "html"),
    ("outerHTML", re.compile(r"\.outerHTML\s*=(?![=>])"), "html"),
    ("srcdoc", re.compile(r"\.srcdoc\s*=(?![=>])"), "html"),
    ("dangerouslySetInnerHTML", re.compile(
        r"dangerouslySetInnerHTML\s*:\s*\{[^}]{0,80}__html\s*:"), "html"),
    ("location", re.compile(
        r"(?:\blocation\s*=(?![=>])|\blocation\s*\.\s*href\s*=(?![=>]))"),
     "navigation"),
)

# Call-style sinks: (canonical, pattern, 0-based argument index, kind).  The
# argument is read with the bracket-aware ``_split_call_args`` instead of a
# greedy ``[^;]{1,400}`` capture that crosses nested calls and function ends.
CALL_SINKS: tuple[tuple[str, re.Pattern[str], int, str], ...] = (
    ("insertAdjacentHTML", re.compile(r"\.insertAdjacentHTML\s*\("), 1, "html"),
    ("document.write", re.compile(
        r"\bdocument\s*\.\s*write(?:ln)?\s*\("), 0, "html"),
    ("createContextualFragment", re.compile(
        r"\bcreateContextualFragment\s*\("), 0, "html"),
    ("eval", re.compile(r"\beval\s*\("), 0, "exec"),
    ("Function", re.compile(r"\bnew\s+Function\s*\("), 0, "exec"),
    ("setTimeout-string", re.compile(r"\bsetTimeout\s*\("), 0, "exec"),
    ("setInterval-string", re.compile(r"\bsetInterval\s*\("), 0, "exec"),
    ("jquery.html", re.compile(r"\.html\s*\("), 0, "html"),
    ("location", re.compile(r"\blocation\s*\.\s*(?:assign|replace)\s*\("),
     0, "navigation"),
    ("window.open", re.compile(r"\bwindow\s*\.\s*open\s*\("), 0, "navigation"),
    ("setAttribute", re.compile(r"\.setAttribute\s*\("), 1, "attribute"),
)

# Sink kinds that can plausibly execute attacker markup.  ``attribute`` is
# included because an unsanitized ``href``/``src`` binding is the javascript:
# -URL vector; such candidates still need a scheme review before any probe.
CANDIDATE_KINDS = {"html", "exec", "attribute"}

# Module-loading markers.  A nonzero count is a limit flag: flows that cross a
# dynamic-import or webpack module boundary are NOT followed by this tracer.
_MODULE_BOUNDARY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<![.\w$])import\s*\("),
    re.compile(r"\b__webpack_require__\b"),
    re.compile(r"\bwebpackChunk\b"),
    re.compile(r"\brequire\s*\.\s*ensure\b"),
)

SANITIZERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("DOMPurify.sanitize", re.compile(r"\bDOMPurify\s*\.\s*sanitize\b")),
    ("angular.ɵɵsanitizeHtml",
     re.compile(r"(?:ɵɵ|\\u0275\\u0275)sanitizeHtml\b")),
    ("angular.ɵɵsanitizeScript",
     re.compile(r"(?:ɵɵ|\\u0275\\u0275)sanitizeScript\b")),
    ("angular.ɵɵsanitizeUrl",
     re.compile(r"(?:ɵɵ|\\u0275\\u0275)sanitizeUrl\b")),
    ("sanitizeHtml", re.compile(r"\bsanitizeHtml\b")),
    ("sanitize", re.compile(r"\bsanitize\s*\(")),
    ("escapeHtml", re.compile(r"\bescape(?:Html|HTML|_)\b|\bescapeHtml\b")),
    ("_.escape", re.compile(r"_\s*\.\s*escape\b")),
    ("encodeURIComponent", re.compile(r"\bencodeURIComponent\s*\(")),
    ("encodeURI", re.compile(r"\bencodeURI\s*\(")),
    ("he.encode", re.compile(r"\bhe\s*\.\s*encode\b")),
)

BYPASS = re.compile(r"\bbypassSecurityTrust(?:Html|Script|Url|ResourceUrl)\b")
MESSAGE_LISTENER = re.compile(
    r"addEventListener\s*\(\s*['\"]message['\"]\s*,\s*"
    r"(?:async\s+)?(?:function\s*)?\(?\s*([A-Za-z_$][\w$]{0,24})")
ONMESSAGE = re.compile(
    r"\.onmessage\s*=\s*(?:async\s+)?(?:function\s*)?\(?\s*([A-Za-z_$][\w$]{0,24})")


@dataclass
class Span:
    name: str
    kind: str
    start: int
    end: int
    params: tuple[str, ...] = ()


def _line_col(text: str, offset: int) -> dict[str, int]:
    offset = max(0, min(offset, len(text)))
    line = text.count("\n", 0, offset) + 1
    last = text.rfind("\n", 0, offset)
    return {"char": offset, "line": line, "column": offset - last}


def mask_js(code: str, *, keep_strings: bool = False) -> str:
    """Blank string and comment contents while preserving every offset.

    A sink or assignment inside a string literal is not code.  Masking keeps
    the same length so every recorded offset still points at the real file.
    Template literals are left visible because application code commonly puts
    ``${location.hash}`` inside them; that is a real source, not a string.

    ``keep_strings=True`` keeps string *contents* and only removes comments.
    Sink discovery uses it so a quoted property name (``"innerHTML"``,
    ``'srcdoc'``) is still visible; each match is then verified against the
    fully masked copy, so a sink written inside a string body is rejected.
    """
    out = list(code)
    i, n = 0, len(code)
    while i < n:
        ch = code[i]
        if ch in ("'", '"'):
            quote = ch
            i += 1
            while i < n:
                if code[i] == "\\":
                    if not keep_strings:
                        out[i] = " "
                        if i + 1 < n:
                            out[i + 1] = " "
                    i += 2
                    continue
                if code[i] == quote:
                    i += 1
                    break
                if not keep_strings and code[i] != "\n":
                    out[i] = " "
                i += 1
            continue
        if ch == "/" and i + 1 < n and code[i + 1] == "/":
            while i < n and code[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if ch == "/" and i + 1 < n and code[i + 1] == "*":
            out[i] = out[i + 1] = " "
            i += 2
            while i < n and not (code[i] == "*" and i + 1 < n and code[i + 1] == "/"):
                if code[i] != "\n":
                    out[i] = " "
                i += 1
            if i + 1 < n:
                out[i] = out[i + 1] = " "
                i += 2
            continue
        i += 1
    return "".join(out)


def _match_brace(masked: str, open_index: int) -> int:
    depth = 0
    limit = min(len(masked), open_index + MAX_BYTES)
    for index in range(open_index, limit):
        if masked[index] == "{":
            depth += 1
        elif masked[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    return -1


def _match_open(text: str, open_index: int) -> int:
    """Index of the bracket matching ``{``/``[``/``(`` at ``open_index``."""
    open_ch = text[open_index]
    close_ch = {"{": "}", "[": "]", "(": ")"}[open_ch]
    depth = 0
    for index in range(open_index, min(len(text), open_index + MAX_BYTES)):
        if text[index] == open_ch:
            depth += 1
        elif text[index] == close_ch:
            depth -= 1
            if depth == 0:
                return index
    return -1


_PARAM_NAME = re.compile(r"(?:\.{3}\s*)?([A-Za-z_$][\w$]{0,40})(?:\s*=[^,]*)?")


def _param_names(masked: str, args: list[tuple[int, int]]) -> tuple[str, ...]:
    """Simple parameter names from parsed signature arguments.

    Destructured parameters (``function f({a, b})``) are skipped: the tracer
    does not follow them and must not pretend otherwise.
    """
    names: list[str] = []
    for start, end in args:
        match = _PARAM_NAME.fullmatch(masked[start:end].strip())
        if match:
            names.append(match.group(1))
    return tuple(names)


def _parse_params(masked: str, span: Span) -> tuple[str, ...]:
    """Simple parameter names of one function span."""
    brace = masked.find("{", span.start, span.end + 1)
    head = masked[span.start:brace if brace != -1 else span.end][:200]
    if span.kind == "arrow-anon":
        signature = head.split("=>", 1)[0].strip()
        if signature.startswith("("):
            args, close = _split_call_args(masked, span.start)
            return _param_names(masked, args) if close >= 0 else ()
        match = re.fullmatch(r"[A-Za-z_$][\w$]{0,40}", signature)
        return (signature,) if match else ()
    if span.kind == "arrow":
        parts = re.split(r"[=:]", head, 1)
        signature = (parts[1] if len(parts) == 2 else "").split("=>", 1)[0].strip()
        if signature.startswith("("):
            open_index = span.start + head.find("(")
            args, close = _split_call_args(masked, open_index)
            return _param_names(masked, args) if close >= 0 else ()
        match = re.fullmatch(r"[A-Za-z_$][\w$]{0,40}", signature)
        return (signature,) if match else ()
    open_index = head.find("(")
    if open_index == -1:
        return ()
    args, close = _split_call_args(masked, span.start + open_index)
    return _param_names(masked, args) if close >= 0 else ()


_FUNCTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bfunction\s+([A-Za-z_$][\w$]{0,60})\s*\("), "declaration"),
    (re.compile(r"(?<![.\w$])([A-Za-z_$][\w$]{0,60})\s*[:=]\s*(?:async\s+)?function\b"),
     "assigned"),
    (re.compile(r"(?<![.\w$])([A-Za-z_$][\w$]{0,60})\s*[:=]\s*(?:async\s+)?"
                r"(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>"), "arrow"),
    (re.compile(r"(?<![.\w$])([A-Za-z_$][\w$]{0,40})\s*\([^)]*\)\s*\{"), "method"),
)


def _function_spans(code: str, masked: str) -> list[Span]:
    spans: list[Span] = []
    seen: set[tuple[int, int]] = set()
    for pattern, kind in _FUNCTION_PATTERNS:
        for match in pattern.finditer(masked):
            name = match.group(1)
            if kind == "method" and name in FUNCTION_KEYWORDS:
                continue
            brace = masked.find("{", match.end())
            if brace == -1 or brace - match.end() > 160:
                continue
            end = _match_brace(masked, brace)
            if end == -1 or end <= brace:
                continue
            start = match.start()
            if (start, end) in seen:
                continue
            seen.add((start, end))
            spans.append(Span(name=name, kind=kind, start=start, end=end))
    # Anonymous minified functions: name them by their line for evidence.
    for match in re.finditer(r"\bfunction\s*\(", masked):
        brace = masked.find("{", match.end())
        if brace == -1 or brace - match.end() > 160:
            continue
        end = _match_brace(masked, brace)
        if end == -1 or (match.start(), end) in seen:
            continue
        # A named alias (``var e=function(t){...}``) already owns this exact
        # body; without the dedup the same function existed twice and the
        # parameter/call-site resolution picked the unnamed copy.
        if any(s.end == end and s.start <= match.start() for s in spans):
            continue
        seen.add((match.start(), end))
        spans.append(Span(name=f"anon@{_line_col(code, match.start())['line']}",
                          kind="anonymous", start=match.start(), end=end))
    # Anonymous arrow functions with a block body: ``x.then(v => { ... })``.
    # Concise-expression arrows (``v => v``) are not spans and are a recorded
    # limitation.
    for match in re.finditer(
            r"(?<![.\w$])([A-Za-z_$][\w$]{0,40}|\([^()]{0,120}\))\s*=>\s*\{", masked):
        brace = match.end() - 1  # the regex consumed the opening brace
        end = _match_brace(masked, brace)
        if end == -1 or (match.start(), end) in seen:
            continue
        if any(s.end == end and s.start <= match.start() for s in spans):
            continue
        seen.add((match.start(), end))
        spans.append(Span(name=f"anon@{_line_col(code, match.start())['line']}",
                          kind="arrow-anon", start=match.start(), end=end))
    for span in spans:
        span.params = _parse_params(masked, span)
    spans.sort(key=lambda span: (span.start, -(span.end - span.start)))
    return spans


def _enclosing(spans: list[Span], offset: int, text: str) -> dict[str, Any]:
    containing = [span for span in spans if span.start <= offset <= span.end]
    if not containing:
        return {"name": "<top-level>", "kind": "top-level", "start": 0, "end": len(text)}
    span = min(containing, key=lambda item: item.end - item.start)
    return {"name": span.name, "kind": span.kind, "start": span.start, "end": span.end}


def _source_in(expression: str) -> dict[str, Any] | None:
    for canonical, pattern, strength, controllability in SOURCES:
        match = pattern.search(expression)
        if match:
            return {"source": canonical, "strength": strength,
                    "controllability": controllability,
                    "expression": expression[match.start():match.end()]}
    return None


def _sanitizer_in(expression: str) -> dict[str, Any] | None:
    for canonical, pattern in SANITIZERS:
        if pattern.search(expression):
            return {"sanitizer": canonical, "refuted": True}
    match = BYPASS.search(expression)
    if match:
        return {"sanitizer": match.group(0), "refuted": False, "bypassed": True}
    return None


_DECL_KEYWORD = re.compile(r"(?<![.\w$])(?:var|let|const)\s+")
_ASSIGNMENT_BARE = re.compile(
    r"(?<![.\w$])([A-Za-z_$][\w$]{0,40})\s*=(?![=>])")
_PROP_WRITE = re.compile(
    r"(?<![.\w$])([A-Za-z_$][\w$]{0,40})\s*\.\s*([A-Za-z_$][\w$]{0,40})\s*=(?![=>])")
_PROP_KEY = re.compile(r"[A-Za-z_$][\w$]{0,40}(?:\.[A-Za-z_$][\w$]{0,40}){1,2}")
_DESTRUCTURE_BINDING = re.compile(
    r"(?<![.\w$])([A-Za-z_$][\w$]{0,40})\s*(?::\s*([A-Za-z_$][\w$]{0,40}))?")
_IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]{0,40}")
_NOT_VARIABLES = {
    "true", "false", "null", "undefined", "this", "window", "document",
    "function", "return", "if", "else", "new", "typeof", "void", "let",
    "const", "var", "await", "async", "yield",
}


def _read_expr(text: str, start: int, *, limit: int = MAX_RHS) -> tuple[str, int]:
    """Read one balanced expression from ``start``; returns (text, end index).

    Stops at ``;``, a newline, a top-level ``,``, or an unbalanced closer —
    the ``}`` that closes a minified function body.  The previous greedy
    ``[^;\\n]{1,400}`` capture ran straight through a ``}`` and turned
    ``function e(t){s.innerHTML=t}e(location.hash);`` into a fabricated
    source-to-sink candidate with an empty trace.
    """
    depth = 0
    i, n = start, min(len(text), start + limit)
    while i < n:
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and ch in ";\n,":
            break
        i += 1
    return text[start:i], i


def _stmt_advance(masked: str, i: int) -> tuple[int, str]:
    """Advance to the next top-level ``,``, ``;``, newline or statement end."""
    depth = 0
    n = len(masked)
    while i < n:
        ch = masked[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return i, ch
            depth -= 1
        elif depth == 0 and ch in ";\n,":
            return i, ch
        i += 1
    return n, ""


def _row(masked: str, spans: list[Span], ident: str, rhs: str,
         offset: int) -> dict[str, Any]:
    scope = _enclosing(spans, offset, masked)
    return {"ident": ident, "rhs": rhs[:MAX_RHS], "offset": offset,
            "scope": (scope["start"], scope["end"])}


def _declarator_rows(masked: str, spans: list[Span]) -> list[dict[str, Any]]:
    """Assignment rows for ``var``/``let``/``const`` declarations.

    Minified comma chains (``var e=location.search,t=e``) yield one row per
    declarator, and destructuring synthesises the real source expression:
    ``var {search: q} = location`` produces ``q -> location.search``.
    """
    rows: list[dict[str, Any]] = []
    for decl in _DECL_KEYWORD.finditer(masked):
        i = decl.end()
        for _ in range(64):  # declarators per statement, bounded
            while i < len(masked) and masked[i] in " \t\r\n":
                i += 1
            if i >= len(masked):
                break
            if masked[i] in "{[":
                open_index = i
                close = _match_open(masked, open_index)
                if close == -1:
                    break
                eq = close + 1
                while eq < len(masked) and masked[eq] in " \t\r\n":
                    eq += 1
                if eq >= len(masked) or masked[eq] != "=" \
                        or masked[eq + 1:eq + 2] in ("=", ">"):
                    break
                rhs, end = _read_expr(masked, eq + 1)
                base = rhs.strip()
                if base:
                    for binding in _DESTRUCTURE_BINDING.finditer(
                            masked[open_index + 1:close]):
                        local = binding.group(2) or binding.group(1)
                        if local in _NOT_VARIABLES \
                                or binding.group(1) in _NOT_VARIABLES:
                            continue
                        rows.append(_row(masked, spans, local,
                                         f"{base}.{binding.group(1)}", eq + 1))
                i = end
            else:
                match = _IDENTIFIER.match(masked, i)
                if not match:
                    break
                name = match.group(0)
                eq = match.end()
                while eq < len(masked) and masked[eq] in " \t\r\n":
                    eq += 1
                if eq < len(masked) and masked[eq] == "=" \
                        and masked[eq + 1:eq + 2] not in ("=", ">"):
                    rhs, end = _read_expr(masked, eq + 1)
                    if rhs.strip():
                        rows.append(_row(masked, spans, name, rhs.strip(), eq + 1))
                    i = end
                else:
                    i = match.end()
            i, char = _stmt_advance(masked, i)
            if char != ",":
                break
            i += 1
    return rows


def _assignment_index(masked: str, spans: list[Span]) -> dict[str, list[dict[str, Any]]]:
    index: dict[str, list[dict[str, Any]]] = {}
    seen: set[tuple[str, int]] = set()

    def add(ident: str, rhs: str, offset: int) -> None:
        if not rhs or len(seen) >= MAX_ASSIGNMENTS or (ident, offset) in seen:
            return
        seen.add((ident, offset))
        index.setdefault(ident, []).append(_row(masked, spans, ident, rhs, offset))

    for row in _declarator_rows(masked, spans):
        add(row["ident"], row["rhs"], row["offset"])
    for match in _ASSIGNMENT_BARE.finditer(masked):
        rhs, _end = _read_expr(masked, match.end())
        add(match.group(1), rhs.strip(), match.start())
    # Object property writes: ``o.html = location.search`` is indexed under
    # the dotted key so a later ``o.html`` read resolves to the source.
    for match in _PROP_WRITE.finditer(masked):
        rhs, _end = _read_expr(masked, match.end())
        add(f"{match.group(1)}.{match.group(2)}", rhs.strip(), match.start())
    for rows in index.values():
        rows.sort(key=lambda item: item["offset"])
    return index


_FUNC_EXPR = re.compile(
    r"(?:async\s+)?(?:function\b|\([^()]{0,120}\)\s*=>|[A-Za-z_$][\w$]{0,40}\s*=>)")


def _trace_identifier(index: dict[str, list[dict[str, Any]]], ident: str, *,
                      before: int, scope: tuple[int, int], depth: int = 0,
                      seen: set[str] | None = None,
                      bindings: dict[str, dict[str, Any]] | None = None
                      ) -> list[dict[str, Any]] | None:
    if depth > MAX_TRACE_DEPTH:
        return None
    seen = set(seen or ())
    if ident in seen:
        return None
    seen.add(ident)
    binding = (bindings or {}).get(ident)
    if binding:
        return [{"variable": ident,
                 "expression": binding.get("expression", "")[:MAX_RHS],
                 "offset": binding.get("offset", before), "mechanism": "param",
                 "source": binding["source"],
                 "strength": binding["strength"],
                 "controllability": binding["controllability"]}]
    rows = [row for row in index.get(ident, [])
            if scope[0] <= row["offset"] <= scope[1] and row["offset"] < before]
    if not rows:
        return None
    # A name whose every assignment is a function definition denotes a
    # function, not a value: a source inside the body does not taint the
    # value (its return value is what propagates, resolved at call sites).
    row = next((item for item in reversed(rows)
                if not _FUNC_EXPR.match(item["rhs"])), None)
    if row is None:
        return None
    source = _source_in(row["rhs"])
    hop = {"variable": ident, "expression": row["rhs"][:MAX_RHS],
           "offset": row["offset"]}
    if source:
        return [{**hop, "source": source["source"],
                 "strength": source["strength"],
                 "controllability": source["controllability"],
                 "source_expression": source["expression"]}]
    # A whole property read (``o.html``) may itself be an indexed write.
    stripped = row["rhs"].strip()
    if _PROP_KEY.fullmatch(stripped) and stripped != ident:
        sub = _trace_identifier(index, stripped, before=row["offset"],
                                scope=scope, depth=depth + 1, seen=seen,
                                bindings=bindings)
        if sub:
            return [hop] + sub
    for candidate in _IDENTIFIER.findall(row["rhs"])[:6]:
        if candidate in _NOT_VARIABLES:
            continue
        sub = _trace_identifier(index, candidate, before=row["offset"],
                                scope=scope, depth=depth + 1, seen=seen,
                                bindings=bindings)
        if sub:
            return [hop] + sub
    return None


# --- cross-function resolution ------------------------------------------------
#
# The smallest demonstrated step beyond same-function aliases: parameters
# bound at real call sites, function return values, and promise-style
# receiver callbacks.  Every resolution stays depth-bounded and every hop
# records its mechanism so the summary can count cross-function flows.

_RECEIVER_METHODS = re.compile(
    r"\.(?:then|catch|finally|map|forEach|filter|some|every|reduce|done|"
    r"success|error)\s*\(\s*$")
_RECEIVER_CHARS = set(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$.'\"`")
_MAX_CALL_SITES = 24
_FREE_CALL_CACHE: dict[str, re.Pattern[str]] = {}


def _free_call_pattern(name: str) -> re.Pattern[str]:
    pattern = _FREE_CALL_CACHE.get(name)
    if pattern is None:
        pattern = re.compile(rf"(?<![.\w$]){re.escape(name)}\s*\(")
        if len(_FREE_CALL_CACHE) < 512:
            _FREE_CALL_CACHE[name] = pattern
    return pattern


@dataclass
class _Ctx:
    masked: str
    spans: list[Span]
    index: dict[str, list[dict[str, Any]]]
    functions: dict[str, list[Span]]
    bindings_memo: dict[int, dict[str, dict[str, Any]]] = field(default_factory=dict)


def _functions_index(spans: list[Span]) -> dict[str, list[Span]]:
    out: dict[str, list[Span]] = {}
    for span in spans:
        if span.kind in {"declaration", "assigned", "arrow", "method"} and span.name:
            out.setdefault(span.name, []).append(span)
    return out


def _visible_functions(ctx: _Ctx, offset: int, name: str) -> list[Span]:
    """Function spans of ``name`` callable at ``offset``.

    Minified bundles reuse short names across closures; without this rule the
    tracer resolved a UI helper ``g()`` to an unrelated URL-parameter builder
    defined in a different IIFE.  A function is visible at ``offset`` when it
    is defined in an ancestor scope (its span contains ``offset``) or at file
    top level.  Nested-in-someone-else's-closure definitions are not callable
    here; no fallback, because the fallback is exactly the false positive.
    """
    visible = []
    for fn in ctx.functions.get(name, []):
        if fn.start <= offset <= fn.end:
            visible.append(fn)
            continue
        if not any(span is not fn and span.start <= fn.start and span.end >= fn.end
                   for span in ctx.spans):
            visible.append(fn)  # top-level definition
    return visible


def _scope_span(spans: list[Span], offset: int) -> Span | None:
    containing = [span for span in spans if span.start <= offset <= span.end]
    if not containing:
        return None
    return min(containing, key=lambda span: span.end - span.start)


def _call_site_opens(masked: str, name: str) -> list[int]:
    opens = [match.end() - 1
             for match in _free_call_pattern(name).finditer(masked)]
    dotted = re.compile(rf"\.\s*{re.escape(name)}\s*\(")
    opens.extend(match.end() - 1 for match in dotted.finditer(masked))
    return opens[:_MAX_CALL_SITES]


def _first_return(ctx: _Ctx, span: Span) -> tuple[str, int] | None:
    """The first ``return`` expression of one function span."""
    match = re.search(r"\breturn\b", ctx.masked[span.start:span.end])
    if not match:
        return None
    offset = span.start + match.end()
    expr, _end = _read_expr(ctx.masked, offset)
    if not expr.strip():
        return None
    return expr.strip()[:MAX_RHS], offset


def _receiver_expr(masked: str, dot_index: int, *, limit: int = 400
                   ) -> tuple[str, int]:
    """The receiver expression left of ``.method(`` at ``dot_index``."""
    start = dot_index
    depth = 0
    floor = max(0, dot_index - limit)
    while start > floor:
        ch = masked[start - 1]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and ch not in _RECEIVER_CHARS:
            break
        start -= 1
    return masked[start:dot_index], start


def _receiver_binding(ctx: _Ctx, span: Span, depth: int
                      ) -> dict[str, Any] | None:
    """Resolve what a ``x.then(fn)``-style receiver passes to ``fn``'s param."""
    prefix_start = max(0, span.start - 48)
    match = _RECEIVER_METHODS.search(ctx.masked, prefix_start, span.start)
    if not match or ctx.masked[match.end():span.start].strip():
        return None
    receiver, recv_start = _receiver_expr(ctx.masked, match.start())
    if not receiver.strip():
        return None
    resolved = _resolve_expr(ctx, receiver, recv_start, (recv_start, match.start()),
                             depth=depth + 1)
    if resolved:
        return resolved
    # Chained promises: the previous ``.then`` callback's return value feeds
    # this callback.  One bounded link, not a general promise analysis.
    return _chained_then_binding(ctx, receiver, recv_start, depth)


def _chained_then_binding(ctx: _Ctx, receiver: str, recv_start: int,
                          depth: int) -> dict[str, Any] | None:
    if depth + 1 > MAX_TRACE_DEPTH:
        return None
    matches = list(re.finditer(r"\.\s*then\s*\(", receiver))
    if not matches:
        return None
    match = matches[-1]
    args, close = _split_call_args(receiver, match.end() - 1)
    if close < 0 or not args:
        return None
    callback_offset = recv_start + args[0][0]
    callback = _scope_span(ctx.spans, callback_offset)
    if callback is None or callback.kind not in {"anonymous", "arrow-anon"}:
        return None
    ret = _first_return(ctx, callback)
    if not ret:
        return None
    ret_expr, ret_offset = ret
    bindings = _param_bindings(ctx, callback, depth + 1)
    resolved = _resolve_expr(ctx, ret_expr, ret_offset,
                             (callback.start, callback.end),
                             bindings=bindings, depth=depth + 2)
    if not resolved:
        return None
    return {**resolved,
            "expression": ret_expr[:MAX_RHS], "offset": ret_offset}


def _param_bindings(ctx: _Ctx, span: Span | None, depth: int = 0
                    ) -> dict[str, dict[str, Any]]:
    """Resolve each parameter of one function to an attacker-controlled value.

    Named functions take parameter ``i`` from argument ``i`` at their call
    sites (first resolving site wins; sites inside the function's own body are
    excluded).  Anonymous or arrow callbacks invoked as ``x.then(fn)``-style
    receivers take it from the resolved receiver expression.  Returns {} when
    no parameter resolution exists.
    """
    if span is None or depth > MAX_TRACE_DEPTH or not span.params:
        return {}
    memo = ctx.bindings_memo.get(span.start)
    if memo is not None:
        return memo
    ctx.bindings_memo[span.start] = {}
    bindings: dict[str, dict[str, Any]] = {}
    if span.kind in {"anonymous", "arrow-anon"}:
        resolved = _receiver_binding(ctx, span, depth)
        if resolved:
            for name in span.params:
                bindings[name] = resolved
    else:
        for open_index in _call_site_opens(ctx.masked, span.name):
            if span.start <= open_index <= span.end:
                continue  # the function's own signature or a self-call
            args, close = _split_call_args(ctx.masked, open_index)
            if close < 0:
                continue
            for position, name in enumerate(span.params):
                if name in bindings or position >= len(args):
                    continue
                start, end = args[position]
                if end <= start:
                    continue
                arg_scope = _enclosing(ctx.spans, start, ctx.masked)
                resolved = _resolve_expr(
                    ctx, ctx.masked[start:end], start,
                    (arg_scope["start"], arg_scope["end"]),
                    depth=depth + 1, active={span.name})
                if resolved:
                    bindings[name] = {**resolved,
                                      "expression":
                                      ctx.masked[start:end].strip()[:MAX_RHS],
                                      "offset": start}
            if bindings:
                break  # first resolving call site is enough evidence
        if not bindings:
            # A named function can also be a receiver callback (``map(handler)``).
            resolved = _receiver_binding(ctx, span, depth)
            if resolved:
                for name in span.params:
                    bindings[name] = resolved
    ctx.bindings_memo[span.start] = bindings
    return bindings


def _resolve_call(ctx: _Ctx, fn: Span, call_expr: str, rel_open: int,
                  abs_offset: int, depth: int, active: set[str]
                  ) -> dict[str, Any] | None:
    """Resolve the return value of one call expression to a source."""
    if depth > MAX_TRACE_DEPTH or fn.name in active:
        return None
    args, close = _split_call_args(call_expr, rel_open)
    if close < 0:
        return None
    ret = _first_return(ctx, fn)
    if not ret:
        return None
    ret_expr, ret_offset = ret
    bindings: dict[str, dict[str, Any]] = {}
    for position, name in enumerate(fn.params):
        if position >= len(args):
            break
        start, end = args[position]
        if end <= start:
            continue
        arg_scope = _enclosing(ctx.spans, abs_offset + start, ctx.masked)
        resolved = _resolve_expr(
            ctx, call_expr[start:end], abs_offset + start,
            (arg_scope["start"], arg_scope["end"]),
            depth=depth + 1, active=active | {fn.name})
        if resolved:
            bindings[name] = {**resolved,
                              "expression": call_expr[start:end].strip()[:MAX_RHS],
                              "offset": abs_offset + start}
    resolved = _resolve_expr(ctx, ret_expr, ret_offset, (fn.start, fn.end),
                             bindings=bindings, depth=depth + 1,
                             active=active | {fn.name})
    if not resolved:
        return None
    hop = {"variable": f"{fn.name}() return", "expression": ret_expr[:MAX_RHS],
           "offset": ret_offset, "mechanism": "call"}
    return {**resolved, "hops": [hop] + list(resolved.get("hops", ()))}


def _from_hops(hops: list[dict[str, Any]], expr: str, offset: int
               ) -> dict[str, Any] | None:
    src = next((hop for hop in hops if hop.get("source")), None)
    if not src:
        return None
    return {"source": src["source"], "strength": src["strength"],
            "controllability": src["controllability"],
            "origin_validation": src.get("origin_validation", ""),
            "expression": expr.strip()[:MAX_RHS], "offset": offset,
            "hops": hops}


def _resolve_expr(ctx: _Ctx, expr: str, offset: int, scope: tuple[int, int], *,
                  bindings: dict[str, dict[str, Any]] | None = None,
                  depth: int = 0,
                  active: set[str] | None = None) -> dict[str, Any] | None:
    """Resolve one expression to an attacker-controllable source, if it is one.

    Order: direct source, whole property key, parameter bindings, free calls
    (return value with parameter binding), then the same-function assignment
    trace.  Every step is depth-bounded; nothing here is claimed complete.
    """
    if depth > MAX_TRACE_DEPTH or not expr.strip():
        return None
    active = active or set()
    direct = _source_in(expr)
    if direct:
        return {**direct, "expression": expr.strip()[:MAX_RHS],
                "offset": offset, "origin_validation": "", "hops": []}
    bindings = bindings or {}
    stripped = expr.strip()
    if _PROP_KEY.fullmatch(stripped):
        hops = _trace_identifier(ctx.index, stripped, before=offset,
                                 scope=scope, bindings=bindings)
        if hops:
            return _from_hops(hops, expr, offset)
    for name in _IDENTIFIER.findall(expr)[:8]:
        if name in _NOT_VARIABLES:
            continue
        if name in bindings:
            binding = bindings[name]
            hop = {"variable": name,
                   "expression": binding.get("expression", "")[:MAX_RHS],
                   "offset": binding.get("offset", offset),
                   "mechanism": "param"}
            return {"source": binding["source"],
                    "strength": binding["strength"],
                    "controllability": binding["controllability"],
                    "origin_validation": binding.get("origin_validation", ""),
                    "expression": binding.get("expression", "")[:MAX_RHS],
                    "offset": offset,
                    "hops": [hop] + list(binding.get("hops", ()))}
        if name in ctx.functions and name not in active:
            match = _free_call_pattern(name).search(expr)
            if match:
                for fn in _visible_functions(ctx, offset + match.start(), name)[:3]:
                    resolved = _resolve_call(
                        ctx, fn, expr, match.end() - 1,
                        offset + match.start(), depth, set(active))
                    if resolved:
                        return resolved
        hops = _trace_identifier(ctx.index, name, before=offset, scope=scope,
                                 bindings=bindings)
        if hops:
            return _from_hops(hops, expr, offset)
    return None


def _origin_validation(window: str, param: str) -> str:
    """Classify how a message listener validates ``event.origin``.

    A suffix/contains check on ``.dell.com`` is the historical SupportAssist
    trust-boundary mistake: any Dell subdomain (or a takeover) satisfies it.
    A strict equality check to one origin narrows control; no check leaves the
    message source open to any window that can reach the page.
    """
    origin = rf"\b{re.escape(param)}\s*\.\s*origin\b"
    if not re.search(origin, window):
        return "none"
    if re.search(origin + r"\s*[!=]==?\s*['\"]https?://", window):
        return "strict"
    if re.search(origin + r"[^;\n]{0,160}\.(?:endsWith|indexOf|includes)\s*\(", window):
        return "suffix"
    return "unknown"


def _message_source(spans: list[Span], visible: str, masked: str,
                    offset: int) -> tuple[str, str] | None:
    scope = _enclosing(spans, offset, masked)
    start = max(0, scope["start"] - 240)
    window = visible[start:min(len(visible), offset)]
    if "addEventListener" not in masked[start:min(len(masked), offset)] \
            and "onmessage" not in masked[start:min(len(masked), offset)]:
        return None
    match = MESSAGE_LISTENER.search(window) or ONMESSAGE.search(window)
    if not match:
        return None
    param = match.group(1)
    return param, _origin_validation(window, param)


def _message_data_aliases(window: str, param: str) -> set[str]:
    """Variable names that alias ``<param>.data`` inside a message handler, so a
    postMessage flow is still traced when the handler assigns or destructures the
    event data before reaching the sink (``const d = e.data; el.innerHTML = d``;
    ``const {html} = e.data; el.innerHTML = html``). Without this only a sink arg
    that literally contains ``e.data`` is detected, missing most real handlers."""
    p = re.escape(param)
    out: set[str] = set()
    # var/let/const x = param.data  (optionally .data.<prop>, or bare assignment)
    for m in re.finditer(
            rf"(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*{p}\s*\.\s*data\b", window):
        out.add(m.group(1))
    for m in re.finditer(
            rf"(?<![.\w$])([A-Za-z_$][\w$]*)\s*=\s*{p}\s*\.\s*data\b", window):
        out.add(m.group(1))
    # destructure: const { html, foo: bar } = param.data
    for m in re.finditer(
            rf"(?:var|let|const)?\s*\{{([^{{}}]{{0,160}})\}}\s*=\s*{p}\s*\.\s*data\b", window):
        for name in re.findall(r"[A-Za-z_$][\w$]*", m.group(1)):
            out.add(name)
    out.discard(param)
    return out


_ANGULAR_PROPERTY = re.compile(r"(?:ɵɵ|\\u0275\\u0275)property\s*\(")


def _split_call_args(code: str, open_index: int) -> tuple[list[tuple[int, int]], int]:
    """Top-level argument spans for one call, respecting nested brackets/strings."""
    depth = 0
    args: list[tuple[int, int]] = []
    start = open_index + 1
    quote = ""
    i, n = open_index, len(code)
    while i < n:
        ch = code[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0 and ch == ")":
                args.append((start, i))
                return args, i
        elif ch == "," and depth == 1:
            args.append((start, i))
            start = i + 1
        i += 1
    return [], -1


def _angular_sinks(visible: str, masked: str) -> list[dict[str, Any]]:
    """Compiled Angular property bindings, including escaped Ivy identifiers.

    A production bundle writes ``e.\u0275\u0275property("innerHTML", value,
    \u0275\u0275sanitizeHtml)``; the value may itself contain nested calls and
    commas.  A plain regex on the literal ``ɵɵ`` prefix misses every real
    Angular bundle, and a comma-delimited regex cuts the value at the first
    nested call.  This parser reads the whole call and keeps the third-argument
    sanitizer.
    """
    out: list[dict[str, Any]] = []
    for match in _ANGULAR_PROPERTY.finditer(visible):
        if "property" not in masked[match.start():match.end()]:
            continue  # escaped text inside a string literal is not code
        open_index = match.end() - 1
        args, _close = _split_call_args(visible, open_index)
        if len(args) < 2:
            continue
        name = visible[args[0][0]:args[0][1]].strip().strip("'\"")
        if name not in {"innerHTML", "outerHTML", "srcdoc"}:
            continue
        value_start, value_end = args[1]
        out.append({
            "sink": "angular." + name, "kind": "html",
            "sink_start": match.start(), "arg_start": value_start,
            "arg_code": masked[value_start:value_end],
            "arg_visible": visible[value_start:value_end],
            "sanitizer": (_sanitizer_in(masked[args[2][0]:args[2][1]])
                          if len(args) > 2 else None),
        })
    return out


_ANGULAR_ATTRIBUTE = re.compile(r"(?:ɵɵ|\\u0275\\u0275)attribute\s*\(")


def _angular_attribute_sinks(visible: str, masked: str) -> list[dict[str, Any]]:
    """Compiled Angular attribute bindings: ``ɵɵattribute("href", value, ɵɵsanitizeUrl)``.

    An unsanitized ``href``/``src`` binding is the javascript:-URL vector; the
    third-argument sanitizer (``ɵɵsanitizeUrl``) refutes the flow when present.
    Uses the same escaped-Ivy handling and nested-argument parser as
    ``_angular_sinks``.
    """
    out: list[dict[str, Any]] = []
    for match in _ANGULAR_ATTRIBUTE.finditer(visible):
        if "attribute" not in masked[match.start():match.end()]:
            continue  # escaped text inside a string literal is not code
        open_index = match.end() - 1
        args, _close = _split_call_args(visible, open_index)
        if len(args) < 2:
            continue
        name = visible[args[0][0]:args[0][1]].strip().strip("'\"")
        if name not in {"href", "src", "srcdoc", "action", "formAction"}:
            continue
        value_start, value_end = args[1]
        out.append({
            "sink": "angular.attribute", "kind": "attribute",
            "sink_start": match.start(), "arg_start": value_start,
            "arg_code": masked[value_start:value_end],
            "arg_visible": visible[value_start:value_end],
            "sanitizer": (_sanitizer_in(masked[args[2][0]:args[2][1]])
                          if len(args) > 2 else None),
        })
    return out


def _extract_offsets(expression: str, sink_offset: int) -> tuple[int, int] | None:
    stripped = expression.strip()
    if not stripped:
        return None
    start = sink_offset + expression.find(stripped)
    return start, start + len(stripped)


def csp_flags(csp: str) -> dict[str, Any]:
    text = (csp or "").strip()
    script = ""
    for directive in re.split(r";", text):
        parts = directive.strip().split()
        if parts and parts[0].lower() == "script-src":
            script = " ".join(parts[1:])
            break
    return {
        "present": bool(text),
        "script_src": script,
        "unsafe_inline": "'unsafe-inline'" in script.lower(),
        "unsafe_eval": "'unsafe-eval'" in script.lower(),
        "nonce": bool(re.search(r"'nonce-", script, re.I)),
        "strict_dynamic": "'strict-dynamic'" in script.lower(),
        "require_trusted_types": bool(re.search(
            r"require-trusted-types-for\s+'script'", text, re.I)),
        "raw": text[:600],
    }


def is_javascript(text: str, content_type: str = "") -> tuple[bool, str]:
    ctype = (content_type or "").split(";")[0].strip().lower()
    head = (text or "")[:400].lstrip().lower()
    if not text.strip():
        return False, "empty body"
    # Shape wins over a declared type.  Dell returned Sign In HTML from asset
    # paths that a caller had labelled ``text/javascript``; analysing it would
    # fabricate sinks and hide that the asset was never JavaScript.
    if head.startswith(("<!doctype html", "<html", "<head", "<body")):
        return False, "HTML document (declared content-type ignored)"
    if "<title>sign in" in text[:3000].lower() and "di-dwa" in text[:3000].lower():
        return False, "Dell Identity sign-in HTML (not JavaScript)"
    if "html" in ctype:
        return False, "content-type is HTML"
    if "javascript" in ctype or "ecmascript" in ctype:
        return True, "content-type"
    if "access denied" in head and "<html" in text[:1200].lower():
        return False, "vendor access-denied HTML"
    if head.startswith(("'use strict'", '"use strict"', "(()=>", "(function",
                        "!function", "function ", "var ", "let ", "const ",
                        "/*", "//", "import ", "window.", "document.")):
        return True, "javascript shape"
    # A fragment (a handler, a module body) has no content-type of its own.
    # Accept it only when it carries JavaScript punctuation and no HTML tag.
    if not re.search(r"<(?:html|body|head|script|div|title)\b", text[:2000], re.I) \
            and re.search(r"(?:=>|[=();{}]|\bfunction\b)", text[:2000]):
        return True, "javascript fragment"
    return False, "not JavaScript"


def analyze(text: str, *, asset_url: str = "", content_type: str = "",
            csp: str = "", trusted_types: str = "",
            reachable_workflow: str = "", evidence_path: str = "",
            analysis_complete: bool = True) -> dict[str, Any]:
    """Return bounded source-to-sink traces for one observed asset."""
    js, reason = is_javascript(text, content_type)
    digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
    base: dict[str, Any] = {
        "version": VERSION, "asset_url": asset_url, "asset_sha256": digest,
        "asset_bytes": len(text.encode("utf-8", "replace")),
        "content_type": content_type, "is_javascript": js,
        "javascript_reason": reason, "analysis_complete": bool(analysis_complete),
        "csp": csp_flags(csp), "trusted_types": (trusted_types or "")[:300],
        "reachable_workflow": reachable_workflow or "unknown",
        "evidence_path": evidence_path, "flows": [], "sources_found": 0,
        "sinks_found": 0, "source_locations": [], "sink_locations": [],
        "summary": {"validation": "NOT_JAVASCRIPT" if not js else "NO_FLOW",
                    "candidates": 0, "refuted": 0, "flows": 0},
    }
    if not js:
        return base

    masked = mask_js(text)
    visible = mask_js(text, keep_strings=True)
    spans = _function_spans(text, masked)
    index = _assignment_index(masked, spans)
    ctx = _Ctx(masked=masked, spans=spans, index=index,
               functions=_functions_index(spans))
    module_boundaries = 0
    for pattern in _MODULE_BOUNDARY_PATTERNS:
        module_boundaries += min(len(pattern.findall(masked)), 50)

    sources_found = []
    for canonical, pattern, strength, controllability in SOURCES:
        keyword = canonical.split(".")[-1]
        for match in pattern.finditer(visible):
            if keyword not in masked[match.start():match.end()]:
                continue  # source text inside a string literal is not code
            sources_found.append({"source": canonical, "strength": strength,
                                  "controllability": controllability,
                                  **_line_col(text, match.start())})
    base["sources_found"] = len(sources_found)
    base["source_locations"] = sources_found[:50]

    sink_keyword = {
        "innerHTML": "innerHTML", "outerHTML": "outerHTML", "srcdoc": "srcdoc",
        "dangerouslySetInnerHTML": "dangerouslySetInnerHTML",
        "insertAdjacentHTML": "insertAdjacentHTML",
        "document.write": "write",
        "createContextualFragment": "createContextualFragment",
        "eval": "eval", "Function": "Function",
        "setTimeout-string": "setTimeout", "setInterval-string": "setInterval",
        "jquery.html": ".html", "location": "location",
        "window.open": "open", "setAttribute": "setAttribute",
    }
    flows: list[dict[str, Any]] = []
    sink_locations: list[dict[str, Any]] = []
    sanitized_bindings = 0
    sinks_seen = 0

    def emit(canonical: str, kind: str, match_start: int, raw_arg: str,
             arg_start: int, arg_end: int,
             sanitizer_override: dict[str, Any] | None = None) -> None:
        """Resolve one sink argument and record the flow when it is real."""
        code_arg = masked[arg_start:arg_end]
        if not code_arg.strip():
            return
        scope = _enclosing(spans, arg_start, masked)
        direct = _source_in(code_arg)
        trace: list[dict[str, Any]] = []
        via_source = direct
        if not direct:
            message = _message_source(spans, visible, masked, arg_start)
            message_param, origin_validation = message if message else ("", "")
            if message_param:
                direct_data = re.search(
                    rf"\b{re.escape(message_param)}\s*\.\s*data\b", code_arg)
                alias_hit = ""
                if not direct_data:
                    win = masked[scope["start"]:scope["end"]]
                    for alias in _message_data_aliases(win, message_param):
                        if re.search(rf"(?<![.\w$]){re.escape(alias)}\b", code_arg):
                            alias_hit = alias
                            break
                if direct_data or alias_hit:
                    via_source = {"source": "postMessage", "strength": "strong",
                                  "controllability": "postMessage",
                                  "origin_validation": origin_validation,
                                  "expression": (f"{message_param}.data"
                                                 if direct_data
                                                 else f"{alias_hit} = {message_param}.data")}
        if not via_source:
            resolved = _resolve_expr(
                ctx, code_arg, arg_start, (scope["start"], scope["end"]),
                bindings=_param_bindings(ctx, _scope_span(spans, arg_start)))
            if resolved:
                via_source = resolved
                trace = resolved.get("hops") or []
        if not via_source:
            return
        sanitizer = sanitizer_override or _sanitizer_in(code_arg)
        if not sanitizer:
            for hop in trace:
                sanitizer = _sanitizer_in(hop.get("expression") or "")
                if sanitizer:
                    break
        refuted = bool(sanitizer and sanitizer.get("refuted"))
        offsets = _extract_offsets(raw_arg, arg_start) or (arg_start, arg_start)
        source_offset = None
        if trace and trace[-1].get("offset") is not None:
            source_offset = _line_col(text, int(trace[-1]["offset"]))
        elif offsets:
            source_offset = _line_col(text, offsets[0])
        flows.append({
            "asset_url": asset_url, "asset_sha256": digest,
            "function": scope["name"], "function_kind": scope["kind"],
            "source": via_source["source"],
            "source_expression": (via_source.get("source_expression")
                                  or via_source.get("expression", "")),
            "source_strength": via_source.get("strength", ""),
            "controllability": via_source.get("controllability", ""),
            "origin_validation": via_source.get("origin_validation", ""),
            "source_offset": source_offset,
            "trace": [{"variable": hop["variable"],
                       "expression": hop["expression"],
                       "offset": _line_col(text, int(hop["offset"])),
                       **({"mechanism": hop["mechanism"]}
                          if hop.get("mechanism") else {})}
                      for hop in reversed(trace)],
            "sink": canonical, "sink_kind": kind,
            "sink_expression": text[match_start:arg_end].strip()[:300],
            "sink_offset": _line_col(text, match_start),
            "sanitizer": sanitizer, "trusted_types": (trusted_types or "")[:300],
            "csp": base["csp"],
            "reachable_workflow": reachable_workflow or "unknown",
            "validation": "REFUTED" if refuted else "STATIC_TRACE",
            "browser_evidence": None,
            "candidate": bool(
                not refuted and analysis_complete
                and via_source.get("strength") == "strong"
                and via_source.get("origin_validation") not in {"strict"}
                and kind in CANDIDATE_KINDS),
            "analysis_complete": bool(analysis_complete),
        })

    for canonical, pattern, kind in ASSIGN_SINKS:
        keyword = sink_keyword.get(canonical, canonical)
        for match in pattern.finditer(visible):
            if len(flows) >= MAX_SINKS:
                break
            if keyword not in masked[match.start():match.end()]:
                continue  # sink text inside a string literal is not code
            sinks_seen += 1
            if len(sink_locations) < 50:
                sink_locations.append({"sink": canonical, "kind": kind,
                                       **_line_col(text, match.start())})
            arg_start = match.end()
            _arg, arg_end = _read_expr(masked, arg_start)
            emit(canonical, kind, match.start(),
                 visible[arg_start:arg_end], arg_start, arg_end)
    for canonical, pattern, arg_index, kind in CALL_SINKS:
        keyword = sink_keyword.get(canonical, canonical)
        for match in pattern.finditer(visible):
            if len(flows) >= MAX_SINKS:
                break
            if keyword not in masked[match.start():match.end()]:
                continue  # sink text inside a string literal is not code
            sinks_seen += 1
            if len(sink_locations) < 50:
                sink_locations.append({"sink": canonical, "kind": kind,
                                       **_line_col(text, match.start())})
            args, close = _split_call_args(visible, match.end() - 1)
            if close < 0 or arg_index >= len(args):
                continue
            arg_start, arg_end = args[arg_index]
            emit(canonical, kind, match.start(),
                 visible[arg_start:arg_end], arg_start, arg_end)
    # Compiled Angular bindings need their own parser (escaped Ivy names and
    # nested call arguments).  A sanitized binding with no link-carriable
    # source is still a useful valid negative, so record it as a sink location.
    for item in _angular_sinks(visible, masked) + \
            _angular_attribute_sinks(visible, masked):
        sinks_seen += 1
        sanitizer = item.get("sanitizer")
        sink_locations.append({
            "sink": item["sink"], "kind": item["kind"],
            "sanitizer": sanitizer,
            "value_present": bool(item["arg_code"].strip()),
            **_line_col(text, item["sink_start"])})
        flows_before = len(flows)
        emit(item["sink"], item["kind"], item["sink_start"],
             item["arg_visible"], item["arg_start"],
             item["arg_start"] + len(item["arg_code"]),
             sanitizer_override=sanitizer)
        if len(flows) == flows_before and sanitizer and sanitizer.get("refuted"):
            # Sanitized binding with no link-carriable source: a useful
            # valid negative.
            sanitized_bindings += 1
    base["sinks_found"] = sinks_seen
    base["sink_locations"] = sink_locations
    base["sanitized_bindings"] = sanitized_bindings
    base["flows"] = flows
    candidates = sum(1 for flow in flows if flow["candidate"])
    refuted = sum(1 for flow in flows if flow["validation"] == "REFUTED")
    cross_function = sum(
        1 for flow in flows
        if any(hop.get("mechanism") in {"param", "call"} for hop in flow["trace"]))
    base["summary"] = {
        "validation": ("STATIC_TRACE" if candidates else
                       "REFUTED" if refuted else
                       "STATIC_TRACE_PARTIAL" if flows and not analysis_complete else
                       "NO_FLOW"),
        "flows": len(flows), "candidates": candidates, "refuted": refuted,
        "sanitized_bindings": sanitized_bindings,
        "analysis_complete": bool(analysis_complete),
        "cross_function": cross_function,
        "module_boundaries": min(module_boundaries, 200),
    }
    return base


def text_from_artifact(path: str) -> tuple[str, dict[str, Any]]:
    """Read a JS body from a retained intel artifact or broker transcript."""
    target = Path(path)
    text = target.read_text(encoding="utf-8", errors="replace")[:MAX_BYTES * 4]
    meta: dict[str, Any] = {"artifact": str(target), "content_type": "",
                            "analysis_complete": True, "url": ""}
    url = re.search(r"(?m)^(?:REQUEST:\s*)?(?:GET|POST)\s+(https?://\S+)", text)
    if url:
        meta["url"] = url.group(1)
    status = re.search(r"(?im)^(?:STATUS:\s*|status:\s*)([1-5]\d\d)", text)
    if status:
        meta["status"] = int(status.group(1))
    headers = re.search(r"(?m)^headers:[ \t]*(\{.*\})", text)
    if not headers:
        headers = re.search(r"(?m)^HEADERS:[ \t]*(\{.*\})", text)
    if headers:
        try:
            parsed = json.loads(headers.group(1))
            meta["content_type"] = (parsed.get("content-type") or
                                    parsed.get("Content-Type") or "")
        except (TypeError, ValueError):
            pass
    body_match = re.search(r"(?m)^RESPONSE_BODY_JSON:\s*(.+)$", text)
    if body_match:
        try:
            body = json.loads(body_match.group(1))
            if isinstance(body, str):
                complete = re.search(r"(?m)^BODY_COMPLETE:\s*(\w+)", text)
                meta["analysis_complete"] = (complete.group(1).lower() == "true"
                                             if complete else False)
                return body, meta
        except (TypeError, ValueError):
            pass
    # Broker transcript: the body follows the first blank line.
    if re.search(r"(?m)^transport:\s*broker-", text):
        parts = re.split(r"\n[ \t]*\n", text, maxsplit=1)
        if len(parts) == 2:
            body = parts[1].strip()
            declared = re.search(r"(?im)^content-length:\s*\"?(\d+)\"?", parts[0])
            meta["analysis_complete"] = bool(
                declared and int(declared.group(1)) == len(body.encode("utf-8")))
            return body, meta
    return "", meta


def fetch_asset(program: str, host: str, url: str, *, task_id: str,
                max_bytes: int = MAX_BYTES) -> dict[str, Any]:
    """One scope-checked, Task-bound GET for an observed JavaScript asset.

    The request is charged to the live Task through the root Guard proxy; there
    is no direct-egress fallback.  Redirects are not followed: an asset that
    redirects is not the asset the page loads.
    """
    from . import auth, coverage, guard

    host = (host or "").strip().lower()
    parsed = urlparse(url if "://" in url else f"https://{host}")
    if parsed.scheme not in {"http", "https"} or (parsed.hostname or "").lower() != host:
        return {"ok": False, "result": "OUT_OF_SCOPE", "reason": "URL host mismatch"}
    if not auth.host_in_program_scope(program, host):
        return {"ok": False, "result": "OUT_OF_SCOPE", "reason": "host outside program scope"}
    cooldown = coverage.host_blocked(program, host)
    if cooldown:
        return {"ok": False, "result": "NOT_SENT", "reason": "active_host_cooldown",
                "cooldown_until": cooldown.get("until")}
    proxies = guard.proxies_for(task_id) if task_id else None
    if guard.enabled() and not proxies:
        return {"ok": False, "result": "TOOL_ERROR",
                "reason": "task-bound Guard proxy required for asset fetch"}
    try:
        import requests
    except ImportError:
        return {"ok": False, "result": "TOOL_ERROR", "reason": "requests unavailable"}
    headers = {
        "User-Agent": config.get("BUGHUNT_BROWSER_USER_AGENT"),
        "Accept": "*/*", "Accept-Language": "en-US,en;q=0.9",
        "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "no-cors",
        "Sec-Fetch-Dest": "script", "Referer": f"{parsed.scheme}://{host}/",
    }
    try:
        response = requests.get(url, headers=headers, proxies=proxies,
                                timeout=20, stream=True, allow_redirects=False)
        raw = response.raw.read(max_bytes + 1, decode_content=True) or b""
    except Exception as exc:  # transport errors are not a security result
        return {"ok": False, "result": "TOOL_ERROR",
                "reason": f"{type(exc).__name__}: {str(exc)[:240]}"}
    text = raw[:max_bytes].decode("utf-8", "replace")
    declared = response.headers.get("content-length")
    complete = len(raw) <= max_bytes
    if declared and str(declared).isdigit() and len(raw) < int(declared):
        complete = False
    return {"ok": True, "result": "FETCHED" if response.status_code == 200 else "HTTP_ERROR",
            "status": response.status_code, "url": url, "bytes": len(raw),
            "truncated": len(raw) > max_bytes, "complete": complete,
            "content_type": (response.headers.get("content-type") or ""),
            "text": text, "location": response.headers.get("location") or ""}


def write_evidence(result: dict[str, Any], *, task_id: str = "",
                   asset_text: str | None = None, raw_bytes: bytes | None = None) -> str:
    """Persist the trace and, when fetched, the exact analysed asset."""
    directory = config.REPORTS / "evidence" / (task_id or "js-analysis")
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")
    digest = (result.get("asset_sha256") or "nohash")[:16]
    path = directory / f"jsflow-{stamp}-{digest}.json"
    payload = {**result, "written_at": datetime.now(timezone.utc).isoformat(),
               "task_id": task_id or None}
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=1) + "\n",
                    encoding="utf-8")
    path.chmod(0o640)
    if raw_bytes is not None:
        asset_path = directory / f"js-asset-{digest}.js"
        asset_path.write_bytes(raw_bytes[:MAX_BYTES])
        asset_path.chmod(0o640)
        payload["asset_evidence_path"] = str(asset_path)
    elif asset_text is not None:
        asset_path = directory / f"js-asset-{digest}.js"
        asset_path.write_text(asset_text[:MAX_BYTES], encoding="utf-8")
        asset_path.chmod(0o640)
        payload["asset_evidence_path"] = str(asset_path)
    return str(path)
