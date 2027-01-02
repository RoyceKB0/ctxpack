"""Intra-file symbol indexer, call-graph builder, and hybrid monolith slicer (`ctxpack symbols`)."""

from __future__ import annotations

import ast
import bisect
from collections import Counter, deque
import copy
from dataclasses import dataclass
import fnmatch
import json
import math
from pathlib import Path
import re
from typing import Any, Literal, Sequence
from xml.sax.saxutils import escape as xml_escape, quoteattr as xml_quoteattr

from ctxpack.packer import BundleFormat
from ctxpack.ranker import extract_subwords, normalize_term, tokenize_query
from ctxpack.redactor import redact_secrets
from ctxpack.scanner import detect_language
from ctxpack.skeleton import (
    BRACE_LANGUAGES,
    _advance_past_string,
    _compact_doc_comment,
    _compact_expr_node,
    _extract_compact_docstring,
    _format_docstring_line,
    _is_type_checking_guard,
    _render_class_header,
    _render_function_header,
)
from ctxpack.tokenizer import estimate_file_tokens, estimate_tokens

__all__ = [
    "BRACE_SYMBOL_LANGUAGES",
    "HybridFileResult",
    "HybridSymbolEntry",
    "SYMBOL_LANGUAGES",
    "SymbolDirection",
    "SymbolGraph",
    "SymbolKind",
    "SymbolNode",
    "SymbolSearchHit",
    "build_symbol_graph",
    "format_hybrid_file_result",
    "format_symbol_list",
    "rank_symbols_for_query",
    "slice_file_symbols",
    "slice_monolith_file",
    "supports_symbol_slicing",
]

SymbolKind = Literal["function", "async_function", "class", "method"]
SymbolDirection = Literal["both", "callees", "callers"]
HybridSymbolMode = Literal["full", "skeleton", "elided"]

BRACE_SYMBOL_LANGUAGES: frozenset[str] = BRACE_LANGUAGES
SYMBOL_LANGUAGES: frozenset[str] = frozenset({"Python"} | BRACE_SYMBOL_LANGUAGES)

_FENCE_TAG_BY_LANGUAGE: dict[str, str] = {
    "Python": "python",
    "TypeScript": "typescript",
    "JavaScript": "javascript",
    "C#": "csharp",
    "Go": "go",
    "Rust": "rust",
    "Java": "java",
    "Kotlin": "kotlin",
    "Swift": "swift",
    "C": "c",
    "C++": "cpp",
}

_ILLEGAL_XML_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_BACKTICK_RUN_RE = re.compile(r"`+")
_IDENT_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")

_COMMON_METHOD_NOISE: frozenset[str] = frozenset(
    {
        "add",
        "append",
        "clear",
        "close",
        "copy",
        "count",
        "decode",
        "discard",
        "encode",
        "end_headers",
        "endswith",
        "exists",
        "extend",
        "find",
        "findall",
        "finditer",
        "flush",
        "format",
        "get",
        "group",
        "groups",
        "index",
        "insert",
        "is_dir",
        "is_file",
        "items",
        "join",
        "keys",
        "lower",
        "lstrip",
        "map",
        "match",
        "open",
        "pop",
        "push",
        "read",
        "readline",
        "readlines",
        "remove",
        "replace",
        "resolve",
        "rfind",
        "rsplit",
        "rstrip",
        "search",
        "send_header",
        "send_response",
        "set",
        "slice",
        "sort",
        "split",
        "splitlines",
        "startswith",
        "strip",
        "sub",
        "to_string",
        "tostring",
        "trim",
        "unwrap",
        "update",
        "upper",
        "values",
        "write",
        "writelines",
    }
)

_BRACE_CONTROL_KEYWORDS: frozenset[str] = frozenset(
    {
        "if",
        "else",
        "for",
        "while",
        "switch",
        "case",
        "try",
        "catch",
        "finally",
        "do",
        "match",
        "loop",
        "return",
        "throw",
        "new",
        "sizeof",
        "typeof",
        "nameof",
        "lock",
        "using",
        "fixed",
        "checked",
        "unchecked",
        "synchronized",
        "select",
        "defer",
        "go",
    }
)

_ENTRYPOINT_SYMBOL_NAMES: frozenset[str] = frozenset(
    {"main", "run", "cli", "serve", "start", "handler", "handle", "app", "execute"}
)


def supports_symbol_slicing(language: str) -> bool:
    """Return True if `language` supports AST/brace intra-file symbol indexing and hybrid slicing."""
    return language in SYMBOL_LANGUAGES


@dataclass(slots=True, frozen=True)
class SymbolNode:
    """A single top-level function, class, or class method discovered inside a source file."""

    name: str
    qualified_name: str
    kind: SymbolKind
    start_line: int
    end_line: int
    signature: str
    docstring: str
    source: str
    tokens: int
    parent_class: str | None = None
    calls: tuple[str, ...] = ()
    called_by: tuple[str, ...] = ()

    @property
    def line_span(self) -> int:
        """Number of source lines spanned by this symbol."""
        return max(1, self.end_line - self.start_line + 1)

    def to_dict(self) -> dict[str, Any]:
        """Serialize symbol metadata to a JSON-compatible dictionary."""
        return {
            "name": self.name,
            "qualified_name": self.qualified_name,
            "kind": self.kind,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "tokens": self.tokens,
            "signature": self.signature,
            "docstring": self.docstring,
            "parent_class": self.parent_class,
            "calls": list(self.calls),
            "called_by": list(self.called_by),
        }


@dataclass(slots=True, frozen=True)
class SymbolSearchHit:
    """Intra-file Okapi BM25 symbol relevance score."""

    qualified_name: str
    name: str
    kind: SymbolKind
    score: float
    matched_terms: tuple[str, ...]


@dataclass(slots=True)
class SymbolGraph:
    """Complete intra-file symbol table and resolved intra-file call graph."""

    file_path: str
    language: str
    total_lines: int
    total_tokens: int
    symbols: tuple[SymbolNode, ...]
    by_qualified_name: dict[str, SymbolNode]

    def resolve_targets(self, targets: Sequence[str]) -> list[str]:
        """Resolve symbol names, `Class.method` selectors, or wildcards (`do_*`) to qualified names."""
        resolved: list[str] = []
        seen: set[str] = set()

        for raw in targets:
            spec = raw.strip()
            if not spec:
                continue

            # Support optional `path.py::symbol` suffix if caller passed combined target
            if "::" in spec:
                spec = spec.split("::", 1)[1].strip()
                if not spec:
                    continue

            matches: list[str] = []
            has_glob = any(ch in spec for ch in ("*", "?", "["))

            if not has_glob:
                # 1. Exact qualified_name match
                if spec in self.by_qualified_name:
                    matches.append(spec)
                else:
                    # 2. Exact short name match (e.g. `do_POST` -> `H.do_POST`)
                    for sym in self.symbols:
                        if sym.name == spec:
                            matches.append(sym.qualified_name)

                # 3. Case-insensitive fallback
                if not matches:
                    low = spec.lower()
                    for sym in self.symbols:
                        if sym.qualified_name.lower() == low or sym.name.lower() == low:
                            matches.append(sym.qualified_name)
            else:
                for sym in self.symbols:
                    if fnmatch.fnmatchcase(sym.qualified_name, spec) or fnmatch.fnmatchcase(
                        sym.name, spec
                    ):
                        matches.append(sym.qualified_name)
                if not matches:
                    low = spec.lower()
                    for sym in self.symbols:
                        if fnmatch.fnmatchcase(
                            sym.qualified_name.lower(), low
                        ) or fnmatch.fnmatchcase(sym.name.lower(), low):
                            matches.append(sym.qualified_name)

            for qn in matches:
                if qn not in seen:
                    seen.add(qn)
                    resolved.append(qn)

        return resolved

    def render_mermaid(
        self,
        *,
        focus: Sequence[str] = (),
        max_nodes: int = 35,
    ) -> str:
        """Render the intra-file symbol call graph as a Mermaid `flowchart LR` diagram."""
        if max_nodes <= 0:
            raise ValueError("max_nodes must be a positive integer")

        focal_set: set[str] = set()
        if focus:
            focal_set.update(self.resolve_targets(focus))

        if focal_set:
            keep: set[str] = set(focal_set)
            for qn in list(focal_set):
                node = self.by_qualified_name.get(qn)
                if node is not None:
                    keep.update(node.calls)
                    keep.update(node.called_by)
            ordered = [s for s in self.symbols if s.qualified_name in keep]
        else:
            # Prefer connected symbols with non-zero degree, then largest token weight
            connected = [s for s in self.symbols if s.calls or s.called_by]
            pool = connected if connected else list(self.symbols)
            ranked = sorted(
                pool,
                key=lambda s: (-(len(s.calls) + len(s.called_by)), -s.tokens, s.start_line),
            )[:max_nodes]
            keep_names = {s.qualified_name for s in ranked}
            ordered = [s for s in self.symbols if s.qualified_name in keep_names]

        ordered = ordered[:max_nodes]
        active_qnames = {s.qualified_name for s in ordered}
        id_map = {s.qualified_name: f"sym_{idx}" for idx, s in enumerate(ordered)}

        lines = ["flowchart LR"]
        if not ordered:
            lines.append('    empty["No symbols indexed"]')
            return "\n".join(lines) + "\n"

        for sym in ordered:
            nid = id_map[sym.qualified_name]
            safe_label = sym.qualified_name.replace('"', "'")
            label = f"{safe_label} ({sym.tokens} tok)"
            lines.append(f'    {nid}["{label}"]')

        edge_count = 0
        for sym in ordered:
            src_id = id_map[sym.qualified_name]
            for callee in sym.calls:
                if callee in active_qnames:
                    lines.append(f"    {src_id} --> {id_map[callee]}")
                    edge_count += 1

        if focal_set:
            for qn in sorted(focal_set):
                if qn in id_map:
                    lines.append(f"    style {id_map[qn]} stroke-width:3px")

        if edge_count == 0 and len(ordered) == 1:
            lines.append(f"    %% Single isolated symbol: {ordered[0].qualified_name}")

        return "\n".join(lines) + "\n"


@dataclass(slots=True, frozen=True)
class HybridSymbolEntry:
    """Disposition of an individual symbol inside a hybrid monolith slice."""

    qualified_name: str
    name: str
    kind: SymbolKind
    mode: HybridSymbolMode
    hop_distance: int | None
    bm25_score: float
    start_line: int
    end_line: int
    tokens: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize symbol disposition to a JSON-compatible dictionary."""
        return {
            "qualified_name": self.qualified_name,
            "name": self.name,
            "kind": self.kind,
            "mode": self.mode,
            "hop_distance": self.hop_distance,
            "bm25_score": round(self.bm25_score, 4),
            "start_line": self.start_line,
            "end_line": self.end_line,
            "tokens": self.tokens,
        }


@dataclass(slots=True)
class HybridFileResult:
    """Output of intra-file hybrid symbol slicing with token and call-graph telemetry."""

    file_path: str
    language: str
    content: str
    rendered: str
    output_format: BundleFormat
    original_tokens: int
    hybrid_tokens: int
    rendered_tokens: int
    budget: int | None
    focal_symbols: tuple[str, ...]
    neighbor_symbols: tuple[str, ...]
    full_symbol_count: int
    skeleton_symbol_count: int
    elided_symbol_count: int
    total_symbol_count: int
    redaction_count: int
    symbol_entries: tuple[HybridSymbolEntry, ...]

    @property
    def saved_tokens(self) -> int:
        """Tokens saved by intra-file hybrid slicing compared to full file source."""
        return max(0, self.original_tokens - self.hybrid_tokens)

    @property
    def compression_ratio(self) -> float:
        """Fraction of file tokens eliminated (`0.0` to `1.0`)."""
        if self.original_tokens <= 0:
            return 0.0
        return max(0.0, 1.0 - (self.hybrid_tokens / self.original_tokens))


# ---------------------------------------------------------------------------
# Line Offset Lookup & Helper Utilities
# ---------------------------------------------------------------------------


def _build_line_starts(source: str) -> list[int]:
    """Return 0-based character offsets for the start of each 1-indexed line."""
    starts = [0]
    pos = 0
    while True:
        nl = source.find("\n", pos)
        if nl == -1:
            break
        starts.append(nl + 1)
        pos = nl + 1
    return starts


def _offset_to_line(line_starts: list[int], offset: int) -> int:
    """Convert a 0-based character offset into a 1-indexed line number."""
    return bisect.bisect_right(line_starts, max(0, offset))


def _clean_xml_text(text: str) -> str:
    return _ILLEGAL_XML_CHARS_RE.sub("", text)


def _fence_for(content: str) -> str:
    longest = 0
    for match in _BACKTICK_RUN_RE.finditer(content):
        run_len = len(match.group(0))
        if run_len > longest:
            longest = run_len
    return "`" * max(3, longest + 1)


def _compact_multiline_text_to_tokens(text: str, max_tokens: int) -> str:
    """Deterministically head+tail trim a code block so its estimated tokens <= max_tokens."""
    if max_tokens <= 0:
        return ""
    if estimate_tokens(text, is_code=True) <= max_tokens:
        return text

    lines = text.splitlines()
    marker = "    # ... [body truncated to fit strict token budget] ..."
    marker_tok = estimate_tokens(marker, is_code=True)
    if max_tokens <= marker_tok + 4:
        # Keep just the first signature line trimmed to character cap
        first = lines[0] if lines else text
        char_cap = max(12, max_tokens * 2)
        return first[:char_cap].rstrip() + "\n"

    avail = max(4, max_tokens - marker_tok - 2)
    head_budget = max(2, int(avail * 0.65))
    tail_budget = max(1, avail - head_budget)

    head_lines: list[str] = []
    used_head = 0
    for ln in lines:
        t = estimate_tokens(ln + "\n", is_code=True)
        if used_head + t > head_budget and head_lines:
            break
        head_lines.append(ln)
        used_head += t

    tail_lines: list[str] = []
    used_tail = 0
    for ln in reversed(lines[len(head_lines) :]):
        t = estimate_tokens(ln + "\n", is_code=True)
        if used_tail + t > tail_budget:
            break
        tail_lines.append(ln)
        used_tail += t
    tail_lines.reverse()

    assembled = "\n".join(head_lines + [marker] + tail_lines) + "\n"
    while estimate_tokens(assembled, is_code=True) > max_tokens and len(head_lines) > 1:
        head_lines.pop()
        assembled = "\n".join(head_lines + [marker] + tail_lines) + "\n"
    while estimate_tokens(assembled, is_code=True) > max_tokens and tail_lines:
        tail_lines.pop(0)
        assembled = "\n".join(head_lines + [marker] + tail_lines) + "\n"
    if estimate_tokens(assembled, is_code=True) > max_tokens:
        first = lines[0] if lines else text
        char_cap = max(8, max_tokens * 2)
        return first[:char_cap].rstrip() + "\n"
    return assembled


# ---------------------------------------------------------------------------
# Python AST Intra-File Symbol & Layout Extractor
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _PyClassMemberItem:
    kind: Literal["method", "stmt"]
    qname: str | None
    compact_lines: list[str]


@dataclass(slots=True)
class _PyLayoutItem:
    kind: Literal["docstring", "import", "const", "function", "class"]
    qname: str | None
    compact_lines: list[str]
    full_lines: list[str]
    class_header_lines: list[str] | None = None
    class_doc_line: str | None = None
    class_members: list[_PyClassMemberItem] | None = None


def _collect_local_bound_names(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Collect parameter and locally assigned variable names inside a Python function."""
    bound: set[str] = set()
    all_args = (
        list(fn_node.args.posonlyargs)
        + list(fn_node.args.args)
        + list(fn_node.args.kwonlyargs)
    )
    for a in all_args:
        bound.add(a.arg)
    if fn_node.args.vararg is not None:
        bound.add(fn_node.args.vararg.arg)
    if fn_node.args.kwarg is not None:
        bound.add(fn_node.args.kwarg.arg)

    for child in ast.walk(fn_node):
        if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
            bound.add(child.id)
    return bound


def _extract_python_calls_from_ast(
    root_stmt: ast.AST,
    *,
    self_qname: str,
    parent_class: str | None,
    by_qname: dict[str, SymbolNode],
    top_level_names: set[str],
    methods_by_short: dict[str, list[str]],
    local_bound: set[str],
    skip_child_methods: bool = False,
) -> tuple[str, ...]:
    """Walk a Python AST subtree and resolve intra-file symbol calls and handler references."""
    calls: set[str] = set()

    stack: list[ast.AST] = [root_stmt]
    while stack:
        node = stack.pop()
        if (
            skip_child_methods
            and node is not root_stmt
            and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        ):
            continue

        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                ident = func.id
                if ident not in local_bound and ident in top_level_names:
                    calls.add(ident)
            elif isinstance(func, ast.Attribute):
                attr = func.attr
                val = func.value
                if (
                    isinstance(val, ast.Name)
                    and val.id in ("self", "cls")
                    and parent_class is not None
                ):
                    cand = f"{parent_class}.{attr}"
                    if cand in by_qname:
                        calls.add(cand)
                elif (
                    isinstance(val, ast.Call)
                    and isinstance(val.func, ast.Name)
                    and val.func.id == "super"
                    and parent_class is not None
                ):
                    # super().method() -> link matching base-class method if unique
                    for cand in methods_by_short.get(attr, ()):
                        if cand != f"{parent_class}.{attr}":
                            calls.add(cand)
                elif isinstance(val, ast.Name) and f"{val.id}.{attr}" in by_qname:
                    calls.add(f"{val.id}.{attr}")
                elif attr not in _COMMON_METHOD_NOISE:
                    cands = methods_by_short.get(attr, ())
                    if len(cands) == 1:
                        calls.add(cands[0])

        elif isinstance(node, ast.Attribute):
            # Catch handler tables like `{"/mcp": self._handle_post_mcp}` or `ClassName.helper`
            val = node.value
            if (
                isinstance(val, ast.Name)
                and val.id in ("self", "cls")
                and parent_class is not None
            ):
                cand = f"{parent_class}.{node.attr}"
                if cand in by_qname:
                    calls.add(cand)
            elif isinstance(val, ast.Name) and f"{val.id}.{node.attr}" in by_qname:
                calls.add(f"{val.id}.{node.attr}")

        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            # Catch callback references, decorators, base classes, and handler dispatch tables
            ident = node.id
            if ident not in local_bound and ident in top_level_names:
                calls.add(ident)

        stack.extend(ast.iter_child_nodes(node))

    calls.discard(self_qname)
    if parent_class is not None:
        calls.discard(parent_class)
    return tuple(sorted(calls))


def _compact_python_stmt_lines(
    stmt: ast.stmt,
    src_lines: list[str],
    indent: str = "",
) -> list[str]:
    """Render a non-function/class statement compactly, collapsing giant multi-line literals."""
    start = stmt.lineno
    end = stmt.end_lineno or stmt.lineno
    raw_slice = src_lines[start - 1 : end]
    raw_joined = "\n".join(raw_slice)

    type_alias_cls = getattr(ast, "TypeAlias", None)
    if type_alias_cls is not None and isinstance(stmt, type_alias_cls):
        return [f"{indent}{ln}" for ln in ast.unparse(stmt).splitlines()]

    if isinstance(stmt, ast.AnnAssign):
        if len(raw_slice) <= 4 and len(raw_joined) <= 180:
            return [ln for ln in raw_slice]
        cloned = copy.copy(stmt)
        if cloned.value is not None:
            cloned.value = _compact_expr_node(cloned.value, 64)
        ast.fix_missing_locations(cloned)
        span = end - start + 1
        suffix = f"  # [omitted {span} lines]" if span > 4 else ""
        return [f"{indent}{ast.unparse(cloned)}{suffix}"]

    if isinstance(stmt, ast.Assign):
        if len(raw_slice) <= 4 and len(raw_joined) <= 180:
            return [ln for ln in raw_slice]
        cloned = copy.copy(stmt)
        cloned.value = _compact_expr_node(cloned.value, 64)
        ast.fix_missing_locations(cloned)
        span = end - start + 1
        suffix = f"  # [omitted {span} lines]" if span > 4 else ""
        return [f"{indent}{ast.unparse(cloned)}{suffix}"]

    if isinstance(stmt, ast.If) and _is_type_checking_guard(stmt.test):
        out = [f"{indent}if {ast.unparse(stmt.test)}:"]
        for sub in stmt.body:
            if isinstance(sub, (ast.Import, ast.ImportFrom)):
                for ln in ast.unparse(sub).splitlines():
                    out.append(f"{indent}    {ln}")
        return out if len(out) > 1 else []

    if isinstance(stmt, ast.If):
        # e.g. `if __name__ == "__main__":` guard
        test_str = ast.unparse(stmt.test)
        if "__name__" in test_str:
            return [f"{indent}if {test_str}:", f"{indent}    ..."]

    return []


def _parse_python_symbols_and_layout(
    source: str,
    file_path: str,
) -> tuple[SymbolGraph, list[_PyLayoutItem], dict[str, list[str]], dict[str, list[str]]] | None:
    """Parse Python source via `ast` into a `SymbolGraph` plus top-to-bottom layout blocks."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None

    src_lines = source.splitlines()
    total_lines = len(src_lines)
    total_tokens = estimate_file_tokens(file_path, source, "Python")

    raw_nodes: list[SymbolNode] = []
    ast_by_qname: dict[str, ast.AST] = {}
    layout: list[_PyLayoutItem] = []
    skel_with_doc: dict[str, list[str]] = {}
    skel_no_doc: dict[str, list[str]] = {}

    mod_doc = _extract_compact_docstring(tree.body)
    start_idx = 1 if (mod_doc is not None and tree.body and isinstance(tree.body[0], ast.Expr)) else 0
    if mod_doc is not None:
        doc_ln = _format_docstring_line(mod_doc, "")
        layout.append(_PyLayoutItem("docstring", None, [doc_ln], [doc_ln]))

    for stmt in tree.body[start_idx:]:
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            imp_start = stmt.lineno
            imp_end = stmt.end_lineno or stmt.lineno
            imp_raw = src_lines[imp_start - 1 : imp_end]
            imp_compact = [ln for ln in ast.unparse(stmt).splitlines()]
            layout.append(_PyLayoutItem("import", None, imp_compact, imp_raw))

        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_start = min([stmt.lineno] + [d.lineno for d in stmt.decorator_list])
            fn_end = stmt.end_lineno or stmt.lineno
            fn_lines = src_lines[fn_start - 1 : fn_end]
            fn_src = "\n".join(fn_lines)
            fn_hdr = _render_function_header(stmt, "")
            fn_doc = _extract_compact_docstring(stmt.body) or ""
            kind: SymbolKind = (
                "async_function" if isinstance(stmt, ast.AsyncFunctionDef) else "function"
            )
            qname = stmt.name

            with_doc = list(fn_hdr)
            if fn_doc:
                with_doc.append(_format_docstring_line(fn_doc, "    "))
            with_doc.append("    ...")
            no_doc = list(fn_hdr) + ["    ..."]

            skel_with_doc[qname] = with_doc
            skel_no_doc[qname] = no_doc

            node = SymbolNode(
                name=stmt.name,
                qualified_name=qname,
                kind=kind,
                start_line=fn_start,
                end_line=fn_end,
                signature="\n".join(fn_hdr),
                docstring=fn_doc,
                source=fn_src,
                tokens=max(1, estimate_tokens(fn_src, is_code=True)),
                parent_class=None,
            )
            raw_nodes.append(node)
            ast_by_qname[qname] = stmt
            layout.append(_PyLayoutItem("function", qname, with_doc, fn_lines))

        elif isinstance(stmt, ast.ClassDef):
            cls_start = min([stmt.lineno] + [d.lineno for d in stmt.decorator_list])
            cls_end = stmt.end_lineno or stmt.lineno
            cls_lines = src_lines[cls_start - 1 : cls_end]
            cls_src = "\n".join(cls_lines)
            cls_hdr = _render_class_header(stmt, "")
            cls_doc = _extract_compact_docstring(stmt.body) or ""
            cls_qname = stmt.name

            cls_node = SymbolNode(
                name=stmt.name,
                qualified_name=cls_qname,
                kind="class",
                start_line=cls_start,
                end_line=cls_end,
                signature="\n".join(cls_hdr),
                docstring=cls_doc,
                source=cls_src,
                tokens=max(1, estimate_tokens(cls_src, is_code=True)),
                parent_class=None,
            )
            raw_nodes.append(cls_node)
            ast_by_qname[cls_qname] = stmt

            c_start_idx = (
                1
                if (cls_doc and stmt.body and isinstance(stmt.body[0], ast.Expr))
                else 0
            )
            cls_doc_fmt = _format_docstring_line(cls_doc, "    ") if cls_doc else None
            members: list[_PyClassMemberItem] = []

            for m_stmt in stmt.body[c_start_idx:]:
                if isinstance(m_stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    m_start = min([m_stmt.lineno] + [d.lineno for d in m_stmt.decorator_list])
                    m_end = m_stmt.end_lineno or m_stmt.lineno
                    m_lines = src_lines[m_start - 1 : m_end]
                    m_src = "\n".join(m_lines)
                    m_hdr = _render_function_header(m_stmt, "    ")
                    m_hdr_clean = _render_function_header(m_stmt, "")
                    m_doc = _extract_compact_docstring(m_stmt.body) or ""
                    m_qname = f"{cls_qname}.{m_stmt.name}"

                    m_with_doc = list(m_hdr)
                    if m_doc:
                        m_with_doc.append(_format_docstring_line(m_doc, "        "))
                    m_with_doc.append("        ...")
                    m_no_doc = list(m_hdr) + ["        ..."]

                    skel_with_doc[m_qname] = m_with_doc
                    skel_no_doc[m_qname] = m_no_doc

                    m_node = SymbolNode(
                        name=m_stmt.name,
                        qualified_name=m_qname,
                        kind="method",
                        start_line=m_start,
                        end_line=m_end,
                        signature="\n".join(m_hdr_clean),
                        docstring=m_doc,
                        source=m_src,
                        tokens=max(1, estimate_tokens(m_src, is_code=True)),
                        parent_class=cls_qname,
                    )
                    raw_nodes.append(m_node)
                    ast_by_qname[m_qname] = m_stmt
                    members.append(_PyClassMemberItem("method", m_qname, m_with_doc))
                else:
                    compact_m = _compact_python_stmt_lines(m_stmt, src_lines, indent="    ")
                    if compact_m:
                        members.append(_PyClassMemberItem("stmt", None, compact_m))

            cls_skel_with_doc = list(cls_hdr)
            if cls_doc_fmt:
                cls_skel_with_doc.append(cls_doc_fmt)
            if members:
                for mem in members:
                    cls_skel_with_doc.extend(mem.compact_lines)
            else:
                cls_skel_with_doc.append("    ...")

            cls_skel_no_doc = list(cls_hdr) + ["    ..."]
            skel_with_doc[cls_qname] = cls_skel_with_doc
            skel_no_doc[cls_qname] = cls_skel_no_doc

            layout.append(
                _PyLayoutItem(
                    kind="class",
                    qname=cls_qname,
                    compact_lines=cls_skel_with_doc,
                    full_lines=cls_lines,
                    class_header_lines=cls_hdr,
                    class_doc_line=cls_doc_fmt,
                    class_members=members,
                )
            )
        else:
            const_lines = _compact_python_stmt_lines(stmt, src_lines, indent="")
            if const_lines:
                raw_slice = src_lines[stmt.lineno - 1 : (stmt.end_lineno or stmt.lineno)]
                layout.append(_PyLayoutItem("const", None, const_lines, raw_slice))

    # Resolve intra-file call graph
    prelim_by_qname = {n.qualified_name: n for n in raw_nodes}
    top_level_names = {n.name for n in raw_nodes if n.parent_class is None}
    methods_by_short: dict[str, list[str]] = {}
    for n in raw_nodes:
        if n.kind == "method":
            methods_by_short.setdefault(n.name, []).append(n.qualified_name)

    calls_map: dict[str, tuple[str, ...]] = {}
    called_by_sets: dict[str, set[str]] = {n.qualified_name: set() for n in raw_nodes}

    for n in raw_nodes:
        ast_node = ast_by_qname[n.qualified_name]
        if isinstance(ast_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            local_bound = _collect_local_bound_names(ast_node)
            skip_methods = False
        else:
            local_bound = set()
            skip_methods = True

        resolved_calls = _extract_python_calls_from_ast(
            ast_node,
            self_qname=n.qualified_name,
            parent_class=n.parent_class,
            by_qname=prelim_by_qname,
            top_level_names=top_level_names,
            methods_by_short=methods_by_short,
            local_bound=local_bound,
            skip_child_methods=skip_methods,
        )
        calls_map[n.qualified_name] = resolved_calls
        for callee in resolved_calls:
            called_by_sets[callee].add(n.qualified_name)

    final_nodes = tuple(
        SymbolNode(
            name=n.name,
            qualified_name=n.qualified_name,
            kind=n.kind,
            start_line=n.start_line,
            end_line=n.end_line,
            signature=n.signature,
            docstring=n.docstring,
            source=n.source,
            tokens=n.tokens,
            parent_class=n.parent_class,
            calls=calls_map[n.qualified_name],
            called_by=tuple(sorted(called_by_sets[n.qualified_name])),
        )
        for n in raw_nodes
    )

    graph = SymbolGraph(
        file_path=file_path,
        language="Python",
        total_lines=total_lines,
        total_tokens=total_tokens,
        symbols=final_nodes,
        by_qualified_name={n.qualified_name: n for n in final_nodes},
    )
    return graph, layout, skel_with_doc, skel_no_doc


# ---------------------------------------------------------------------------
# Brace-Language Intra-File Symbol & Layout Extractor
# (TypeScript, JavaScript, C#, Go, Rust, Java, Kotlin, Swift, C, C++)
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _RawBraceDecl:
    kind: Literal["stmt", "block"]
    header: str
    doc: str | None
    start_offset: int
    body_open_offset: int
    body_close_offset: int
    end_offset: int
    start_line: int
    end_line: int


@dataclass(slots=True)
class _BraceLayoutItem:
    kind: Literal["preamble", "function", "class", "namespace"]
    qname: str | None
    compact_text: str
    full_text: str
    header_text: str = ""
    indent: str = ""
    members: list[_BraceLayoutItem] | None = None


_GO_FUNC_RE = re.compile(
    r"^func\s*(?:\(\s*(?:[A-Za-z_][A-Za-z0-9_]*\s+)?\*?(?P<recv>[A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\s*\)\s*)?"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*\("
)
_RUST_FN_RE = re.compile(r"\bfn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\b")
_RUST_IMPL_RE = re.compile(
    r"\bimpl(?:\s*<[^>]*>)?\s+(?:[A-Za-z_][A-Za-z0-9_:<>]*\s+for\s+)?(?P<type>[A-Za-z_][A-Za-z0-9_]*)"
)
_TS_FUNC_RE = re.compile(r"\bfunction\s*\*?\s*(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\b")
_TS_ARROW_RE = re.compile(
    r"\b(?:const|let|var)\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\b[^=;{}()]{0,120}=(?!=)"
)
_CONTAINER_TYPE_RE = re.compile(
    r"\b(?P<kw>class|struct|interface|trait|enum|record)\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)"
)
_NAMESPACE_RE = re.compile(
    r"\b(?P<kw>namespace|mod)\s+(?P<name>[A-Za-z_][A-Za-z0-9_.]*)"
)
_GO_TYPE_STRUCT_RE = re.compile(
    r"\btype\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s+(?:struct|interface)\b"
)
_GENERIC_METHOD_BEFORE_PAREN_RE = re.compile(
    r"(?P<name>[A-Za-z_$~][A-Za-z0-9_$]*)\s*(?:<[^>(){};]*>)?\s*\("
)


def _is_inline_brace_stmt(header_text: str, language: str) -> bool:
    stripped = header_text.lstrip()
    if language in ("TypeScript", "JavaScript"):
        if stripped.startswith(("import ", "import{", "export {", "export{", "export type {")):
            return True
    if language == "Rust":
        if stripped.startswith(("use ", "pub use ", "pub(crate) use ")):
            return True
    return False


def _can_break_brace_stmt_on_newline(buf: str, language: str) -> bool:
    text = buf.strip()
    if not text:
        return False
    if text.endswith((",", "(", "[", "=", ":", "->", "=>", ".", "+", "-", "*", "/", "|", "&", "<")):
        return False
    last_ln = text.rsplit("\n", 1)[-1].strip()
    if (
        (last_ln.startswith("@") and not last_ln.startswith("@interface"))
        or last_ln.startswith("#[")
        or (language == "C#" and last_ln.startswith("[") and last_ln.endswith("]"))
    ):
        return False
    if language == "Go":
        first_word = text.split(None, 1)[0]
        return first_word in ("package", "import", "type", "const", "var")
    if language in ("TypeScript", "JavaScript"):
        first_line = text.splitlines()[0].strip()
        if first_line.startswith(("import ", "export type ", "type ", "export import ")):
            if first_line.startswith("import ") and "{" in text and "from " not in text:
                return False
            return True
    return False


def _scan_brace_declarations(
    source: str,
    language: str,
    line_starts: list[int],
    base_offset: int = 0,
) -> list[_RawBraceDecl]:
    """Scan one brace level of `source` into statement and `{ ... }` block declarations."""
    decls: list[_RawBraceDecl] = []
    buf: list[str] = []
    decl_start_offset: int | None = None
    pending_doc: str | None = None
    pending_doc_offset: int | None = None

    paren_depth = 0
    bracket_depth = 0
    i = 0
    n = len(source)

    def _reset_state() -> None:
        nonlocal decl_start_offset, pending_doc, pending_doc_offset
        buf.clear()
        decl_start_offset = None
        pending_doc = None
        pending_doc_offset = None

    while i < n:
        ch = source[i]

        if decl_start_offset is None and ch in " \t\r\n":
            i += 1
            continue

        # Line comments
        if source.startswith("//", i):
            end_nl = source.find("\n", i)
            if end_nl == -1:
                end_nl = n
            comment_line = source[i:end_nl]
            if comment_line.lstrip().startswith("///") and not "".join(buf).strip():
                doc_start = i
                j = end_nl + 1
                doc_lines = [comment_line]
                while j < n:
                    k = j
                    while k < n and source[k] in " \t":
                        k += 1
                    if source.startswith("///", k):
                        nxt_nl = source.find("\n", k)
                        if nxt_nl == -1:
                            nxt_nl = n
                        doc_lines.append(source[k:nxt_nl])
                        end_nl = nxt_nl
                        j = nxt_nl + 1
                    else:
                        break
                pending_doc = _compact_doc_comment("\n".join(doc_lines))
                pending_doc_offset = doc_start
            i = end_nl + (1 if end_nl < n and source[end_nl] == "\n" else 0)
            continue

        # Block comments
        if source.startswith("/*", i):
            end_blk = source.find("*/", i + 2)
            end_pos = n if end_blk == -1 else end_blk + 2
            raw_blk = source[i:end_pos]
            if raw_blk.startswith("/**") and not "".join(buf).strip():
                doc = _compact_doc_comment(raw_blk)
                if doc:
                    pending_doc = doc
                    pending_doc_offset = i
            else:
                if decl_start_offset is not None:
                    buf.append(" ")
            i = end_pos
            continue

        if decl_start_offset is None:
            decl_start_offset = pending_doc_offset if pending_doc_offset is not None else i

        # C# verbatim string
        if language == "C#" and source.startswith('@"', i):
            nxt = _advance_past_string(source, i, language)
            buf.append(source[i:nxt])
            i = nxt
            continue

        # Rust raw string
        if (
            language == "Rust"
            and ch == "r"
            and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_"))
            and i + 1 < n
            and source[i + 1] in ('"', "#")
        ):
            nxt = _advance_past_string(source, i, language)
            if nxt > i + 1:
                buf.append(source[i:nxt])
                i = nxt
                continue

        # Standard strings/chars/templates
        if ch in ('"', "'", "`"):
            nxt = _advance_past_string(source, i, language)
            buf.append(source[i:nxt])
            i = nxt
            continue

        if ch == "(":
            paren_depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch == ")":
            paren_depth = max(0, paren_depth - 1)
            buf.append(ch)
            i += 1
            continue
        if ch == "[":
            bracket_depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
            buf.append(ch)
            i += 1
            continue

        if ch == "{" and paren_depth == 0 and bracket_depth == 0:
            header_raw = "".join(buf)
            if _is_inline_brace_stmt(header_raw, language):
                close_inline = source.find("}", i + 1)
                if close_inline != -1:
                    buf.append(source[i : close_inline + 1])
                    i = close_inline + 1
                    continue

            # Scan matching closing brace
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                c2 = source[j]
                if source.startswith("//", j):
                    nl2 = source.find("\n", j)
                    j = n if nl2 == -1 else nl2 + 1
                    continue
                if source.startswith("/*", j):
                    eb2 = source.find("*/", j + 2)
                    j = n if eb2 == -1 else eb2 + 2
                    continue
                if language == "C#" and source.startswith('@"', j):
                    j = _advance_past_string(source, j, language)
                    continue
                if (
                    language == "Rust"
                    and c2 == "r"
                    and not (source[j - 1].isalnum() or source[j - 1] == "_")
                    and j + 1 < n
                    and source[j + 1] in ('"', "#")
                ):
                    nxt2 = _advance_past_string(source, j, language)
                    if nxt2 > j + 1:
                        j = nxt2
                        continue
                if c2 in ('"', "'", "`"):
                    j = _advance_past_string(source, j, language)
                    continue
                if c2 == "{":
                    depth += 1
                elif c2 == "}":
                    depth -= 1
                j += 1

            close_brace_offset = j - 1
            end_off = j
            while end_off < n and source[end_off] in " \t":
                end_off += 1
            if end_off < n and source[end_off] == ";":
                end_off += 1

            s_off = decl_start_offset if decl_start_offset is not None else i
            abs_start = base_offset + s_off
            abs_end = base_offset + max(s_off, end_off - 1)
            clean_hdr = re.sub(r"[ \t]+", " ", header_raw.strip())
            decls.append(
                _RawBraceDecl(
                    kind="block",
                    header=clean_hdr,
                    doc=pending_doc,
                    start_offset=s_off,
                    body_open_offset=i,
                    body_close_offset=close_brace_offset,
                    end_offset=end_off,
                    start_line=_offset_to_line(line_starts, abs_start),
                    end_line=_offset_to_line(line_starts, abs_end),
                )
            )
            _reset_state()
            i = end_off
            continue

        if ch == ";" and paren_depth == 0 and bracket_depth == 0:
            stmt_txt = "".join(buf).strip()
            if stmt_txt:
                s_off = decl_start_offset if decl_start_offset is not None else i
                abs_start = base_offset + s_off
                abs_end = base_offset + i
                decls.append(
                    _RawBraceDecl(
                        kind="stmt",
                        header=stmt_txt,
                        doc=pending_doc,
                        start_offset=s_off,
                        body_open_offset=i,
                        body_close_offset=i,
                        end_offset=i + 1,
                        start_line=_offset_to_line(line_starts, abs_start),
                        end_line=_offset_to_line(line_starts, abs_end),
                    )
                )
            _reset_state()
            i += 1
            continue

        if ch == "\n" and paren_depth == 0 and bracket_depth == 0:
            cur = "".join(buf)
            if _can_break_brace_stmt_on_newline(cur, language):
                s_off = decl_start_offset if decl_start_offset is not None else i
                abs_start = base_offset + s_off
                abs_end = base_offset + max(s_off, i - 1)
                decls.append(
                    _RawBraceDecl(
                        kind="stmt",
                        header=cur.strip(),
                        doc=pending_doc,
                        start_offset=s_off,
                        body_open_offset=i,
                        body_close_offset=i,
                        end_offset=i,
                        start_line=_offset_to_line(line_starts, abs_start),
                        end_line=_offset_to_line(line_starts, abs_end),
                    )
                )
                _reset_state()
                i += 1
                continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail and decl_start_offset is not None:
        abs_start = base_offset + decl_start_offset
        abs_end = base_offset + max(decl_start_offset, n - 1)
        decls.append(
            _RawBraceDecl(
                kind="stmt",
                header=tail,
                doc=pending_doc,
                start_offset=decl_start_offset,
                body_open_offset=n,
                body_close_offset=n,
                end_offset=n,
                start_line=_offset_to_line(line_starts, abs_start),
                end_line=_offset_to_line(line_starts, abs_end),
            )
        )

    return decls


def _normalize_header_one_line(header: str) -> str:
    lines = [ln.strip() for ln in header.splitlines() if ln.strip()]
    return " ".join(lines)


def _classify_brace_block_header(
    header: str,
    language: str,
    *,
    inside_class: str | None = None,
) -> tuple[Literal["namespace", "class", "function", "method", "other"], str, str | None]:
    """Classify a `{ ... }` block header into `(role, symbol_name, parent_class_override)`."""
    flat = _normalize_header_one_line(header)
    if not flat:
        return ("other", "", None)
    if len(flat) > 480:
        flat = flat[:480]

    # Strip leading attributes / decorators (`@Decorator(...)`, `[HttpPost]`, `#[inline]`)
    cleaned = re.sub(r"^(?:@[A-Za-z0-9_$.]+(?:\([^)]*\))?\s+|#\[[^\]]*\]\s+|\[[^\]]+\]\s+)+", "", flat)
    first_tok_match = _IDENT_RE.match(cleaned)
    if first_tok_match and first_tok_match.group(0) in _BRACE_CONTROL_KEYWORDS:
        return ("other", "", None)

    if inside_class is None:
        ns_m = _NAMESPACE_RE.search(cleaned)
        if ns_m and "(" not in cleaned.split(ns_m.group("name"), 1)[0]:
            return ("namespace", ns_m.group("name"), None)

    if language == "Go":
        td_m = _GO_TYPE_STRUCT_RE.search(cleaned)
        if td_m:
            return ("class", td_m.group("name"), None)
        fn_m = _GO_FUNC_RE.search(cleaned)
        if fn_m:
            recv = fn_m.group("recv")
            name = fn_m.group("name")
            if recv:
                return ("method", name, recv)
            return ("function", name, None)
        return ("other", "", None)

    if language == "Rust":
        if inside_class is None:
            impl_m = _RUST_IMPL_RE.search(cleaned)
            if impl_m and not _RUST_FN_RE.search(cleaned):
                return ("namespace", impl_m.group("type"), impl_m.group("type"))
        ct_m = _CONTAINER_TYPE_RE.search(cleaned)
        if ct_m and "(" not in cleaned.split(ct_m.group("name"), 1)[0]:
            return ("class", ct_m.group("name"), None)
        rfn_m = _RUST_FN_RE.search(cleaned)
        if rfn_m:
            role: Literal["method", "function"] = "method" if inside_class else "function"
            return (role, rfn_m.group("name"), inside_class)
        return ("other", "", None)

    ct_m = _CONTAINER_TYPE_RE.search(cleaned)
    if ct_m and "(" not in cleaned.split(ct_m.group("name"), 1)[0]:
        return ("class", ct_m.group("name"), None)

    if language in ("TypeScript", "JavaScript"):
        tf_m = _TS_FUNC_RE.search(cleaned)
        if tf_m:
            return ("method" if inside_class else "function", tf_m.group("name"), inside_class)
        if "=>" in cleaned:
            ar_m = _TS_ARROW_RE.search(cleaned)
            if ar_m:
                return ("method" if inside_class else "function", ar_m.group("name"), inside_class)

    # Generic method/function signature `modifiers ReturnType Name<T>(params)`
    if "=" in cleaned.split("(", 1)[0] and "=>" not in cleaned and "operator" not in cleaned:
        return ("other", "", None)

    paren_idx = cleaned.find("(")
    if paren_idx > 0:
        prefix = cleaned[: paren_idx + 1]
        candidates = list(_GENERIC_METHOD_BEFORE_PAREN_RE.finditer(prefix))
        if candidates:
            sym_name = candidates[-1].group("name")
            if sym_name not in _BRACE_CONTROL_KEYWORDS:
                return ("method" if inside_class else "function", sym_name, inside_class)

    return ("other", "", None)


def _strip_brace_comments_and_strings(source: str, language: str) -> str:
    """Replace comments and string literals with spaces so regex call scanning sees pure code."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if source.startswith("//", i):
            nl = source.find("\n", i)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
            continue
        if source.startswith("/*", i):
            eb = source.find("*/", i + 2)
            i = n if eb == -1 else eb + 2
            out.append(" ")
            continue
        if language == "C#" and source.startswith('@"', i):
            i = _advance_past_string(source, i, language)
            out.append('""')
            continue
        if (
            language == "Rust"
            and ch == "r"
            and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_"))
            and i + 1 < n
            and source[i + 1] in ('"', "#")
        ):
            nxt = _advance_past_string(source, i, language)
            if nxt > i + 1:
                i = nxt
                out.append('""')
                continue
        if ch in ('"', "'", "`"):
            i = _advance_past_string(source, i, language)
            out.append('""')
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_QUALIFIED_CALL_RE = re.compile(
    r"(?P<qual>[A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\.|::|->)\s*(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>;{}()]*>)?\s*\("
)
_BARE_CALL_RE = re.compile(
    r"(?<![.\w$:])(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>;{}()]*>)?\s*\("
)


def _extract_brace_calls(
    body_source: str,
    language: str,
    *,
    self_qname: str,
    parent_class: str | None,
    by_qname: dict[str, SymbolNode],
    top_level_names: set[str],
    methods_by_short: dict[str, list[str]],
) -> tuple[str, ...]:
    cleaned = _strip_brace_comments_and_strings(body_source, language)
    calls: set[str] = set()

    for m in _QUALIFIED_CALL_RE.finditer(cleaned):
        qual = m.group("qual")
        name = m.group("name")
        if qual in ("this", "self", "Self", "base", "super") and parent_class:
            cand = f"{parent_class}.{name}"
            if cand in by_qname:
                calls.add(cand)
        elif f"{qual}.{name}" in by_qname:
            calls.add(f"{qual}.{name}")
        elif name not in _COMMON_METHOD_NOISE:
            cands = methods_by_short.get(name, ())
            if len(cands) == 1:
                calls.add(cands[0])

    for m in _BARE_CALL_RE.finditer(cleaned):
        name = m.group("name")
        if name in _BRACE_CONTROL_KEYWORDS:
            continue
        # Skip the symbol's own declaration header match
        if parent_class and f"{parent_class}.{name}" in by_qname:
            calls.add(f"{parent_class}.{name}")
        elif name in top_level_names:
            calls.add(name)

    calls.discard(self_qname)
    if parent_class:
        calls.discard(parent_class)
    return tuple(sorted(calls))


def _parse_brace_symbols_and_layout(
    source: str,
    language: str,
    file_path: str,
) -> tuple[SymbolGraph, list[_BraceLayoutItem], dict[str, str], dict[str, str]]:
    """Lexically index symbols, intra-file calls, and layout blocks for a brace-delimited file."""
    line_starts = _build_line_starts(source)
    total_lines = len(source.splitlines())
    total_tokens = estimate_file_tokens(file_path, source, language)

    raw_nodes: list[SymbolNode] = []
    body_by_qname: dict[str, str] = {}
    skel_with_doc: dict[str, str] = {}
    skel_no_doc: dict[str, str] = {}
    layout: list[_BraceLayoutItem] = []

    top_decls = _scan_brace_declarations(source, language, line_starts, base_offset=0)

    def _register_block(
        decl: _RawBraceDecl,
        sub_source: str,
        sub_base_offset: int,
        indent: str,
        inside_class: str | None,
    ) -> _BraceLayoutItem:
        full_slice = sub_source[decl.start_offset : decl.end_offset].strip("\r\n")
        hdr_flat = _normalize_header_one_line(decl.header)

        if decl.kind == "stmt":
            compact = f"{indent}{hdr_flat}"
            if language not in ("Go",) and not compact.endswith(";"):
                if not (
                    language in ("TypeScript", "JavaScript")
                    and hdr_flat.startswith(("import ", "export "))
                ):
                    compact = compact + ";"
            if len(compact) > 200:
                compact = compact[:180].rstrip() + " /* ... */;"
            return _BraceLayoutItem("preamble", None, compact, full_slice)

        role, sym_name, parent_override = _classify_brace_block_header(
            decl.header,
            language,
            inside_class=inside_class,
        )
        inner_src = sub_source[decl.body_open_offset + 1 : decl.body_close_offset]
        inner_base = sub_base_offset + decl.body_open_offset + 1

        if role == "namespace":
            # C# namespace or Rust `impl Type` / `mod name`
            inner_decls = _scan_brace_declarations(
                inner_src,
                language,
                line_starts,
                base_offset=inner_base,
            )
            child_items = [
                _register_block(
                    d,
                    inner_src,
                    inner_base,
                    indent + "    ",
                    parent_override,
                )
                for d in inner_decls
            ]
            compact_children = "\n".join(c.compact_text for c in child_items if c.compact_text)
            compact_ns = (
                f"{indent}{hdr_flat} {{\n{compact_children}\n{indent}}}"
                if compact_children
                else f"{indent}{hdr_flat} {{ ... }}"
            )
            return _BraceLayoutItem(
                kind="namespace",
                qname=None,
                compact_text=compact_ns,
                full_text=full_slice,
                header_text=f"{indent}{hdr_flat}",
                indent=indent,
                members=child_items,
            )

        if role == "class" and sym_name:
            cls_qname = f"{inside_class}.{sym_name}" if inside_class else sym_name
            doc_str = decl.doc or ""
            cls_node = SymbolNode(
                name=sym_name,
                qualified_name=cls_qname,
                kind="class",
                start_line=decl.start_line,
                end_line=decl.end_line,
                signature=hdr_flat,
                docstring=doc_str,
                source=full_slice,
                tokens=max(1, estimate_tokens(full_slice, is_code=True)),
                parent_class=inside_class,
            )
            raw_nodes.append(cls_node)
            body_by_qname[cls_qname] = inner_src

            inner_decls = _scan_brace_declarations(
                inner_src,
                language,
                line_starts,
                base_offset=inner_base,
            )
            members = [
                _register_block(d, inner_src, inner_base, indent + "    ", cls_qname)
                for d in inner_decls
            ]
            mem_lines = [m.compact_text for m in members if m.compact_text]
            doc_prefix = f"{indent}{doc_str}\n" if doc_str else ""
            if mem_lines:
                with_doc = f"{doc_prefix}{indent}{hdr_flat} {{\n" + "\n".join(mem_lines) + f"\n{indent}}}"
            else:
                with_doc = f"{doc_prefix}{indent}{hdr_flat} {{ ... }}"
            no_doc = f"{indent}{hdr_flat} {{ ... }}"
            skel_with_doc[cls_qname] = with_doc
            skel_no_doc[cls_qname] = no_doc

            return _BraceLayoutItem(
                kind="class",
                qname=cls_qname,
                compact_text=with_doc,
                full_text=full_slice,
                header_text=f"{indent}{hdr_flat}",
                indent=indent,
                members=members,
            )

        if role in ("function", "method") and sym_name:
            eff_parent = parent_override or inside_class
            qname = f"{eff_parent}.{sym_name}" if eff_parent else sym_name
            # Deduplicate overloaded methods in C#/Java/TS by appending line suffix only on collision
            if qname in body_by_qname:
                qname = f"{qname}@L{decl.start_line}"

            is_async = bool(re.search(r"\basync\b", hdr_flat))
            sym_kind: SymbolKind = (
                "method"
                if eff_parent is not None
                else ("async_function" if is_async else "function")
            )
            doc_str = decl.doc or ""
            doc_prefix = f"{indent}{doc_str}\n" if doc_str else ""
            with_doc = f"{doc_prefix}{indent}{hdr_flat} {{ ... }}"
            no_doc = f"{indent}{hdr_flat} {{ ... }}"
            skel_with_doc[qname] = with_doc
            skel_no_doc[qname] = no_doc

            fn_node = SymbolNode(
                name=sym_name,
                qualified_name=qname,
                kind=sym_kind,
                start_line=decl.start_line,
                end_line=decl.end_line,
                signature=hdr_flat,
                docstring=doc_str,
                source=full_slice,
                tokens=max(1, estimate_tokens(full_slice, is_code=True)),
                parent_class=eff_parent,
            )
            raw_nodes.append(fn_node)
            body_by_qname[qname] = inner_src
            return _BraceLayoutItem(
                kind="function",
                qname=qname,
                compact_text=with_doc,
                full_text=full_slice,
                header_text=f"{indent}{hdr_flat}",
                indent=indent,
            )

        compact_other = f"{indent}{hdr_flat} {{ ... }}"
        return _BraceLayoutItem("preamble", None, compact_other, full_slice)

    for d in top_decls:
        layout.append(_register_block(d, source, 0, "", None))

    # JavaScript / TypeScript IIFE module wrapper `(function init(...) { ... })(globalThis);`
    if not raw_nodes and language in ("JavaScript", "TypeScript"):
        first_brace = source.find("{")
        last_brace = source.rfind("}")
        if 0 <= first_brace < last_brace and "function" in source[:first_brace]:
            inner_iife = source[first_brace + 1 : last_brace]
            iife_decls = _scan_brace_declarations(
                inner_iife,
                language,
                line_starts,
                base_offset=first_brace + 1,
            )
            if iife_decls:
                layout.clear()
                for d in iife_decls:
                    layout.append(_register_block(d, inner_iife, first_brace + 1, "", None))

    prelim_by_qname = {n.qualified_name: n for n in raw_nodes}
    top_level_names = {n.name for n in raw_nodes if n.parent_class is None}
    methods_by_short: dict[str, list[str]] = {}
    for n in raw_nodes:
        if n.kind == "method":
            methods_by_short.setdefault(n.name, []).append(n.qualified_name)

    calls_map: dict[str, tuple[str, ...]] = {}
    called_by_sets: dict[str, set[str]] = {n.qualified_name: set() for n in raw_nodes}

    for n in raw_nodes:
        resolved_calls = _extract_brace_calls(
            body_by_qname.get(n.qualified_name, ""),
            language,
            self_qname=n.qualified_name,
            parent_class=n.parent_class,
            by_qname=prelim_by_qname,
            top_level_names=top_level_names,
            methods_by_short=methods_by_short,
        )
        calls_map[n.qualified_name] = resolved_calls
        for callee in resolved_calls:
            called_by_sets[callee].add(n.qualified_name)

    final_nodes = tuple(
        SymbolNode(
            name=n.name,
            qualified_name=n.qualified_name,
            kind=n.kind,
            start_line=n.start_line,
            end_line=n.end_line,
            signature=n.signature,
            docstring=n.docstring,
            source=n.source,
            tokens=n.tokens,
            parent_class=n.parent_class,
            calls=calls_map[n.qualified_name],
            called_by=tuple(sorted(called_by_sets[n.qualified_name])),
        )
        for n in raw_nodes
    )

    graph = SymbolGraph(
        file_path=file_path,
        language=language,
        total_lines=total_lines,
        total_tokens=total_tokens,
        symbols=final_nodes,
        by_qualified_name={n.qualified_name: n for n in final_nodes},
    )
    return graph, layout, skel_with_doc, skel_no_doc


# ---------------------------------------------------------------------------
# Public Symbol Graph & Intra-File Okapi BM25 Ranker
# ---------------------------------------------------------------------------


def build_symbol_graph(
    content: str,
    *,
    language: str | None = None,
    file_path: str = "monolith.py",
) -> SymbolGraph:
    """Index top-level & class-method symbols and build the intra-file symbol call graph."""
    resolved_lang = language or detect_language(str(file_path))
    if resolved_lang == "Python":
        parsed = _parse_python_symbols_and_layout(content, file_path)
        if parsed is not None:
            return parsed[0]
    elif resolved_lang in BRACE_SYMBOL_LANGUAGES:
        return _parse_brace_symbols_and_layout(content, resolved_lang, file_path)[0]

    return SymbolGraph(
        file_path=file_path,
        language=resolved_lang,
        total_lines=len(content.splitlines()),
        total_tokens=estimate_file_tokens(file_path, content, resolved_lang),
        symbols=(),
        by_qualified_name={},
    )


def rank_symbols_for_query(
    graph: SymbolGraph,
    query: str,
    *,
    k1: float = 1.5,
    b: float = 0.75,
) -> list[SymbolSearchHit]:
    """Score symbols inside `graph` against `query` using field-weighted Okapi BM25."""
    query_terms = [normalize_term(t) for t in tokenize_query(query)]
    dedup_terms: list[str] = []
    seen_q: set[str] = set()
    for qt in query_terms:
        if qt and qt not in seen_q:
            seen_q.add(qt)
            dedup_terms.append(qt)

    if not dedup_terms or not graph.symbols:
        return []

    # Score callable functions/methods directly; include standalone data classes/structs that lack methods
    classes_with_methods = {
        s.parent_class for s in graph.symbols if s.parent_class is not None
    }
    candidates = [
        s
        for s in graph.symbols
        if s.kind != "class" or s.qualified_name not in classes_with_methods
    ]
    if not candidates:
        candidates = list(graph.symbols)

    doc_tfs: list[Counter[str]] = []
    doc_name_sets: list[set[str]] = []
    doc_lengths: list[int] = []
    df: Counter[str] = Counter()

    for sym in candidates:
        name_toks = [normalize_term(t) for t in extract_subwords(sym.qualified_name)]
        sig_toks = [
            normalize_term(t)
            for t in extract_subwords(f"{sym.signature} {sym.docstring}")
        ]
        body_toks = [normalize_term(t) for t in extract_subwords(sym.source)]

        tf: Counter[str] = Counter()
        for t in body_toks:
            if t:
                tf[t] += 1
        for t in sig_toks:
            if t:
                tf[t] += 2
        for t in name_toks:
            if t:
                tf[t] += 5

        doc_tfs.append(tf)
        doc_name_sets.append({t for t in name_toks if t})
        doc_lengths.append(max(1, sum(tf.values())))
        for unique_t in tf:
            df[unique_t] += 1

    n_docs = len(candidates)
    avgdl = sum(doc_lengths) / max(1, n_docs)

    hits: list[SymbolSearchHit] = []
    for idx, sym in enumerate(candidates):
        tf = doc_tfs[idx]
        dl = doc_lengths[idx]
        name_set = doc_name_sets[idx]
        score = 0.0
        matched: list[str] = []

        for qt in dedup_terms:
            freq = tf.get(qt, 0)
            if freq <= 0:
                continue
            matched.append(qt)
            doc_freq = df.get(qt, 0)
            idf = math.log(1.0 + ((n_docs - doc_freq + 0.5) / (doc_freq + 0.5)))
            denom = freq + k1 * (1.0 - b + b * (dl / max(1.0, avgdl)))
            term_bm25 = idf * ((freq * (k1 + 1.0)) / max(1e-9, denom))
            if qt in name_set:
                term_bm25 *= 2.2
            score += term_bm25

        if score > 0.0:
            hits.append(
                SymbolSearchHit(
                    qualified_name=sym.qualified_name,
                    name=sym.name,
                    kind=sym.kind,
                    score=round(score, 6),
                    matched_terms=tuple(matched),
                )
            )

    hits.sort(
        key=lambda h: (
            -h.score,
            -len(h.matched_terms),
            graph.by_qualified_name[h.qualified_name].start_line,
        )
    )
    return hits


# ---------------------------------------------------------------------------
# Hybrid Assembly & 5-Tier Deterministic Budget Convergence
# ---------------------------------------------------------------------------


def _expand_symbol_neighborhood(
    graph: SymbolGraph,
    seed_qnames: Sequence[str],
    *,
    hops: int,
    direction: SymbolDirection,
) -> dict[str, int]:
    """Run BFS from `seed_qnames` up to `hops` along intra-file `calls` / `called_by`."""
    distances: dict[str, int] = {}
    queue: deque[tuple[str, int]] = deque()

    # If a whole class is explicitly targeted, seed its methods at distance 0 as well
    methods_by_class: dict[str, list[str]] = {}
    for sym in graph.symbols:
        if sym.parent_class is not None:
            methods_by_class.setdefault(sym.parent_class, []).append(sym.qualified_name)

    for qn in seed_qnames:
        if qn not in graph.by_qualified_name:
            continue
        if qn not in distances:
            distances[qn] = 0
            queue.append((qn, 0))
        sym = graph.by_qualified_name[qn]
        if sym.kind == "class":
            for m_qn in methods_by_class.get(qn, ()):
                if m_qn not in distances:
                    distances[m_qn] = 0
                    queue.append((m_qn, 0))

    while queue:
        curr_qn, dist = queue.popleft()
        if dist >= hops:
            continue
        node = graph.by_qualified_name.get(curr_qn)
        if node is None:
            continue

        neighbors: list[str] = []
        if direction in ("both", "callees"):
            neighbors.extend(node.calls)
        if direction in ("both", "callers"):
            neighbors.extend(node.called_by)

        for nb in neighbors:
            nb_node = graph.by_qualified_name.get(nb)
            if nb_node is None:
                continue
            # Avoid fanning out through an entire multi-method container class unless it has no methods
            if nb_node.kind == "class" and nb in methods_by_class:
                continue
            if nb not in distances:
                distances[nb] = dist + 1
                queue.append((nb, dist + 1))

    return distances


def _render_python_hybrid_code(
    layout: list[_PyLayoutItem],
    modes: dict[str, HybridSymbolMode],
    skel_with_doc: dict[str, list[str]],
    skel_no_doc: dict[str, list[str]],
    *,
    strip_skeleton_docs: bool,
    drop_consts: bool,
    full_overrides: dict[str, str],
) -> str:
    """Assemble top-to-bottom valid Python hybrid code with elided-run grouping."""
    out_lines: list[str] = []
    elided_run: list[str] = []

    def _flush_elided(indent: str = "") -> None:
        if not elided_run:
            return
        preview = ", ".join(elided_run[:5])
        more = f", +{len(elided_run) - 5} more" if len(elided_run) > 5 else ""
        out_lines.append(
            f"{indent}# ... [{len(elided_run)} unrelated symbol(s) elided: {preview}{more}] ..."
        )
        elided_run.clear()

    skel_table = skel_no_doc if strip_skeleton_docs else skel_with_doc

    for item in layout:
        if item.kind in ("docstring", "import"):
            _flush_elided()
            out_lines.extend(item.compact_lines)
        elif item.kind == "const":
            if not drop_consts:
                _flush_elided()
                out_lines.extend(item.compact_lines)
        elif item.kind == "function" and item.qname is not None:
            mode = modes.get(item.qname, "skeleton")
            if mode == "elided":
                elided_run.append(item.qname)
                continue
            _flush_elided()
            if out_lines and out_lines[-1] != "":
                out_lines.append("")
            if mode == "full":
                override = full_overrides.get(item.qname)
                if override is not None:
                    out_lines.extend(override.splitlines())
                else:
                    out_lines.extend(item.full_lines)
            else:
                out_lines.extend(skel_table[item.qname])
        elif item.kind == "class" and item.qname is not None:
            cls_mode = modes.get(item.qname, "skeleton")
            members = item.class_members or []
            method_qnames = [m.qname for m in members if m.kind == "method" and m.qname]

            if not method_qnames:
                if cls_mode == "elided":
                    elided_run.append(item.qname)
                    continue
                _flush_elided()
                if out_lines and out_lines[-1] != "":
                    out_lines.append("")
                if cls_mode == "full":
                    override = full_overrides.get(item.qname)
                    out_lines.extend(
                        override.splitlines() if override is not None else item.full_lines
                    )
                else:
                    out_lines.extend(skel_table[item.qname])
                continue

            any_method_visible = any(
                modes.get(mq, "skeleton") != "elided" for mq in method_qnames if mq
            )
            any_method_full = any(
                modes.get(mq, "skeleton") == "full" for mq in method_qnames if mq
            )

            if not any_method_visible and cls_mode == "elided":
                elided_run.append(item.qname)
                continue

            _flush_elided()
            if out_lines and out_lines[-1] != "":
                out_lines.append("")

            out_lines.extend(item.class_header_lines or [f"class {item.qname}:"])
            if item.class_doc_line and (any_method_full or not strip_skeleton_docs):
                out_lines.append(item.class_doc_line)

            cls_elided: list[str] = []
            emitted_body = False

            def _flush_cls_elided() -> None:
                nonlocal emitted_body
                if not cls_elided:
                    return
                preview = ", ".join(cls_elided[:4])
                more = f", +{len(cls_elided) - 4} more" if len(cls_elided) > 4 else ""
                out_lines.append(
                    f"    # ... [{len(cls_elided)} sibling method(s) elided: {preview}{more}] ..."
                )
                cls_elided.clear()
                emitted_body = True

            for mem in members:
                if mem.kind == "stmt":
                    if not drop_consts:
                        _flush_cls_elided()
                        out_lines.extend(mem.compact_lines)
                        emitted_body = True
                elif mem.kind == "method" and mem.qname is not None:
                    m_mode = modes.get(mem.qname, "skeleton")
                    if m_mode == "elided":
                        cls_elided.append(mem.qname.split(".", 1)[-1])
                        continue
                    _flush_cls_elided()
                    if m_mode == "full":
                        if out_lines and out_lines[-1] != "":
                            out_lines.append("")
                        override = full_overrides.get(mem.qname)
                        if override is not None:
                            out_lines.extend(override.splitlines())
                        else:
                            # Use exact method source lines (already indented at class depth)
                            out_lines.extend(
                                skel_with_doc[mem.qname]
                                if mem.qname not in full_overrides and not mem.qname
                                else []
                            )
                    else:
                        out_lines.extend(skel_table[mem.qname])
                    emitted_body = True

            _flush_cls_elided()
            if not emitted_body:
                out_lines.append("    ...")

    _flush_elided()
    while out_lines and out_lines[-1] == "":
        out_lines.pop()
    return ("\n".join(out_lines) + "\n") if out_lines else ""


def _render_python_hybrid_with_nodes(
    graph: SymbolGraph,
    layout: list[_PyLayoutItem],
    modes: dict[str, HybridSymbolMode],
    skel_with_doc: dict[str, list[str]],
    skel_no_doc: dict[str, list[str]],
    *,
    strip_skeleton_docs: bool,
    drop_consts: bool,
    full_overrides: dict[str, str],
) -> str:
    """Populate unmodified full method sources and render top-to-bottom Python hybrid code."""
    merged_overrides = dict(full_overrides)
    for qn, m in modes.items():
        if m == "full" and qn not in merged_overrides and qn in graph.by_qualified_name:
            merged_overrides[qn] = graph.by_qualified_name[qn].source
    return _render_python_hybrid_code(
        layout,
        modes,
        skel_with_doc,
        skel_no_doc,
        strip_skeleton_docs=strip_skeleton_docs,
        drop_consts=drop_consts,
        full_overrides=merged_overrides,
    )


def _render_brace_hybrid_items(
    graph: SymbolGraph,
    items: list[_BraceLayoutItem],
    modes: dict[str, HybridSymbolMode],
    skel_with_doc: dict[str, str],
    skel_no_doc: dict[str, str],
    *,
    strip_skeleton_docs: bool,
    drop_preambles: bool,
    full_overrides: dict[str, str],
    indent: str = "",
) -> list[str]:
    out: list[str] = []
    elided_run: list[str] = []
    skel_table = skel_no_doc if strip_skeleton_docs else skel_with_doc

    def _flush_elided() -> None:
        if not elided_run:
            return
        preview = ", ".join(elided_run[:5])
        more = f", +{len(elided_run) - 5} more" if len(elided_run) > 5 else ""
        out.append(
            f"{indent}// ... [{len(elided_run)} unrelated symbol(s) elided: {preview}{more}] ..."
        )
        elided_run.clear()

    for it in items:
        if it.kind == "preamble":
            if drop_preambles:
                stripped = it.compact_text.lstrip()
                if not stripped.startswith(
                    ("import ", "using ", "use ", "package ", "#include", "from ")
                ):
                    continue
            _flush_elided()
            out.append(it.compact_text)
        elif it.kind == "namespace":
            _flush_elided()
            child_lines = _render_brace_hybrid_items(
                graph,
                it.members or [],
                modes,
                skel_with_doc,
                skel_no_doc,
                strip_skeleton_docs=strip_skeleton_docs,
                drop_preambles=drop_preambles,
                full_overrides=full_overrides,
                indent=it.indent + "    ",
            )
            if child_lines:
                out.append(f"{it.header_text} {{")
                out.extend(child_lines)
                out.append(f"{it.indent}}}")
        elif it.kind == "function" and it.qname is not None:
            m = modes.get(it.qname, "skeleton")
            if m == "elided":
                elided_run.append(it.qname.split(".", 1)[-1])
                continue
            _flush_elided()
            if m == "full":
                src_txt = full_overrides.get(it.qname, it.full_text)
                if it.indent and not src_txt.startswith((" ", "\t")):
                    src_txt = "\n".join(f"{it.indent}{ln}" for ln in src_txt.splitlines())
                out.append(src_txt)
            else:
                out.append(skel_table[it.qname])
        elif it.kind == "class" and it.qname is not None:
            cls_mode = modes.get(it.qname, "skeleton")
            members = it.members or []
            method_qnames = [m.qname for m in members if m.kind == "function" and m.qname]
            if not method_qnames:
                if cls_mode == "elided":
                    elided_run.append(it.qname)
                    continue
                _flush_elided()
                if cls_mode == "full":
                    out.append(full_overrides.get(it.qname, it.full_text))
                else:
                    out.append(skel_table[it.qname])
                continue

            any_visible = any(
                modes.get(mq, "skeleton") != "elided" for mq in method_qnames if mq
            )
            if not any_visible and cls_mode == "elided":
                elided_run.append(it.qname)
                continue

            _flush_elided()
            child_lines = _render_brace_hybrid_items(
                graph,
                members,
                modes,
                skel_with_doc,
                skel_no_doc,
                strip_skeleton_docs=strip_skeleton_docs,
                drop_preambles=drop_preambles,
                full_overrides=full_overrides,
                indent=it.indent + "    ",
            )
            if child_lines:
                out.append(f"{it.header_text} {{")
                out.extend(child_lines)
                out.append(f"{it.indent}}}")
            else:
                out.append(f"{it.header_text} {{ ... }}")

    _flush_elided()
    return out


# ---------------------------------------------------------------------------
# Formatting Helpers (`markdown` | `xml` | `json`)
# ---------------------------------------------------------------------------


def format_symbol_list(
    graph: SymbolGraph,
    *,
    as_json: bool = False,
) -> str:
    """Format an intra-file symbol table & call-graph index as human-readable text or JSON."""
    if as_json:
        return (
            json.dumps(
                {
                    "file_path": graph.file_path,
                    "language": graph.language,
                    "total_lines": graph.total_lines,
                    "total_tokens": graph.total_tokens,
                    "total_symbols": len(graph.symbols),
                    "symbols": [s.to_dict() for s in graph.symbols],
                },
                indent=2,
            )
            + "\n"
        )

    lines = [
        f"Symbol Index: {graph.file_path} ({graph.language})",
        f"Total lines: {graph.total_lines:,} | Total tokens: ~{graph.total_tokens:,} | Symbols: {len(graph.symbols)}",
        "",
    ]
    for sym in graph.symbols:
        calls_info = f" -> calls: {', '.join(sym.calls[:5])}" if sym.calls else ""
        if len(sym.calls) > 5:
            calls_info += f" (+{len(sym.calls) - 5})"
        lines.append(
            f"  L{sym.start_line:>4}-L{sym.end_line:<4}  [{sym.kind:<14}]  "
            f"{sym.qualified_name:<34}  (~{sym.tokens:,} tok){calls_info}"
        )
    return "\n".join(lines) + "\n"


def format_hybrid_file_result(
    file_path: str,
    language: str,
    content: str,
    *,
    original_tokens: int,
    hybrid_tokens: int,
    budget: int | None,
    focal_symbols: Sequence[str],
    neighbor_symbols: Sequence[str],
    symbol_entries: Sequence[HybridSymbolEntry],
    redaction_count: int,
    output_format: BundleFormat = "markdown",
    compact_header: bool = False,
) -> str:
    """Render a `HybridFileResult` into `markdown`, `xml`, or `json` bundle format."""
    full_cnt = sum(1 for e in symbol_entries if e.mode == "full")
    skel_cnt = sum(1 for e in symbol_entries if e.mode == "skeleton")
    elided_cnt = sum(1 for e in symbol_entries if e.mode == "elided")
    saved_pct = (
        max(0.0, (1.0 - (hybrid_tokens / original_tokens)) * 100.0)
        if original_tokens > 0
        else 0.0
    )

    if output_format == "json":
        if compact_header:
            return (
                json.dumps(
                    {
                        "file_path": file_path,
                        "mode": "hybrid",
                        "hybrid_tokens": hybrid_tokens,
                        "content": content,
                    },
                    separators=(",", ":"),
                )
                + "\n"
            )
        payload: dict[str, Any] = {
            "file_path": file_path,
            "language": language,
            "mode": "hybrid",
            "metadata": {
                "original_tokens": original_tokens,
                "hybrid_tokens": hybrid_tokens,
                "compression_pct": round(saved_pct, 1),
                "budget": budget,
                "focal_symbols": list(focal_symbols),
                "neighbor_symbols": list(neighbor_symbols),
                "full_symbols": full_cnt,
                "skeleton_symbols": skel_cnt,
                "elided_symbols": elided_cnt,
                "total_symbols": len(symbol_entries),
                "redactions": redaction_count,
            },
            "content": content,
            "symbols": [e.to_dict() for e in symbol_entries if e.mode != "elided"][:80],
        }
        return json.dumps(payload, indent=2) + "\n"

    if output_format == "xml":
        if compact_header:
            return (
                f'<hybrid_file path={xml_quoteattr(_clean_xml_text(file_path))}'
                f' tokens="{hybrid_tokens}">'
                f"{xml_escape(_clean_xml_text(content))}</hybrid_file>\n"
            )
        budget_attr = f' budget="{budget}"' if budget is not None else ""
        parts = [
            f'<hybrid_file path={xml_quoteattr(_clean_xml_text(file_path))}'
            f' language={xml_quoteattr(_clean_xml_text(language))}'
            f' original_tokens="{original_tokens}" hybrid_tokens="{hybrid_tokens}"'
            f' full_symbols="{full_cnt}" skeleton_symbols="{skel_cnt}"'
            f' elided_symbols="{elided_cnt}" redactions="{redaction_count}"{budget_attr}>'
        ]
        if not compact_header and focal_symbols:
            parts.append("  <focal_symbols>")
            for qn in focal_symbols:
                parts.append(f"    <symbol name={xml_quoteattr(_clean_xml_text(qn))} />")
            parts.append("  </focal_symbols>")
        parts.append(f"  <content>{xml_escape(_clean_xml_text(content))}</content>")
        parts.append("</hybrid_file>\n")
        return "\n".join(parts)

    if output_format != "markdown":
        raise ValueError(f"Unsupported output_format: {output_format!r}")

    tag = _FENCE_TAG_BY_LANGUAGE.get(language, "text")
    fence = _fence_for(content)
    body = content if content.endswith("\n") else (content + "\n")

    if compact_header:
        return (
            f"# Hybrid Slice: {file_path} ({full_cnt} full, {skel_cnt} skel, "
            f"~{hybrid_tokens}/{original_tokens} tok)\n"
            f"{fence}{tag}\n{body}{fence}\n"
        )

    budget_note = f" | Budget: {budget:,}" if budget is not None else ""
    focal_note = ", ".join(f"`{s}`" for s in focal_symbols[:8]) or "(none)"
    if len(focal_symbols) > 8:
        focal_note += f" (+{len(focal_symbols) - 8} more)"
    neighbor_note = (
        f"\n- Call-graph neighbors: {', '.join(f'`{s}`' for s in neighbor_symbols[:8])}"
        if neighbor_symbols
        else ""
    )

    return (
        f"# Intra-File Hybrid Slice: {file_path}\n\n"
        f"- Language: {language} | Symbols: {full_cnt} full, {skel_cnt} skeleton"
        + (f", {elided_cnt} elided" if elided_cnt else "")
        + f" (of {len(symbol_entries)}) | Tokens: ~{hybrid_tokens:,} / ~{original_tokens:,} "
        f"({saved_pct:.1f}% saved){budget_note} | Redactions: {redaction_count}\n"
        f"- Focal symbols: {focal_note}{neighbor_note}\n\n"
        f"## {file_path} [hybrid]\n"
        f"{fence}{tag}\n{body}{fence}\n"
    )


# ---------------------------------------------------------------------------
# Primary Intra-File Hybrid Monolith Slicer
# ---------------------------------------------------------------------------


def slice_file_symbols(
    content: str,
    *,
    targets: Sequence[str] = (),
    query: str | None = None,
    hops: int = 1,
    direction: SymbolDirection = "both",
    budget: int | None = None,
    language: str | None = None,
    file_path: str = "monolith.py",
    redact: bool = True,
    output_format: BundleFormat = "markdown",
) -> HybridFileResult:
    """Slice a monolith file into focal full-code symbols + intra-file call-graph neighbors + sibling skeletons."""
    if hops < 0:
        raise ValueError("hops must be >= 0")
    if direction not in ("both", "callees", "callers"):
        raise ValueError(f"Unsupported symbol direction: {direction!r}")
    if budget is not None and (isinstance(budget, bool) or budget <= 0):
        raise ValueError("Token budget must be a positive integer")
    if output_format not in ("markdown", "xml", "json"):
        raise ValueError(f"Unsupported output_format: {output_format!r}")

    resolved_lang = language or detect_language(str(file_path))

    if redact:
        red = redact_secrets(content, file_path=file_path)
        clean_source = red.text
        redaction_count = red.total_count
    else:
        clean_source = content
        redaction_count = 0

    original_tokens = estimate_file_tokens(file_path, clean_source, resolved_lang)

    py_parsed = (
        _parse_python_symbols_and_layout(clean_source, file_path)
        if resolved_lang == "Python"
        else None
    )
    brace_parsed = (
        _parse_brace_symbols_and_layout(clean_source, resolved_lang, file_path)
        if resolved_lang in BRACE_SYMBOL_LANGUAGES
        else None
    )

    if py_parsed is not None:
        graph = py_parsed[0]
    elif brace_parsed is not None:
        graph = brace_parsed[0]
    else:
        graph = SymbolGraph(
            file_path=file_path,
            language=resolved_lang,
            total_lines=len(clean_source.splitlines()),
            total_tokens=original_tokens,
            symbols=(),
            by_qualified_name={},
        )

    # Fallback when file contains zero extractable symbols (e.g. script without defs or unsupported lang)
    if not graph.symbols:
        if targets:
            raise ValueError(
                f"No symbols in {file_path!r} matched target(s): {', '.join(targets)}"
            )
        fallback_code = clean_source
        if budget is not None:
            inner_cap = max(8, budget - 48)
            fallback_code = _compact_multiline_text_to_tokens(clean_source, inner_cap)
        hyb_tok = estimate_file_tokens(file_path, fallback_code, resolved_lang)
        rend = format_hybrid_file_result(
            file_path,
            resolved_lang,
            fallback_code,
            original_tokens=original_tokens,
            hybrid_tokens=hyb_tok,
            budget=budget,
            focal_symbols=(),
            neighbor_symbols=(),
            symbol_entries=(),
            redaction_count=redaction_count,
            output_format=output_format,
            compact_header=budget is not None and budget < 220,
        )
        rend_tok = estimate_tokens(rend, is_code=True)
        cur_fb_cap = max(4, (budget - 32) if budget is not None else 4)
        while budget is not None and rend_tok > budget:
            fallback_code = (
                _compact_multiline_text_to_tokens(clean_source, cur_fb_cap)
                if cur_fb_cap > 0
                else ""
            )
            hyb_tok = estimate_file_tokens(file_path, fallback_code, resolved_lang)
            rend = format_hybrid_file_result(
                file_path,
                resolved_lang,
                fallback_code,
                original_tokens=original_tokens,
                hybrid_tokens=hyb_tok,
                budget=budget,
                focal_symbols=(),
                neighbor_symbols=(),
                symbol_entries=(),
                redaction_count=redaction_count,
                output_format=output_format,
                compact_header=True,
            )
            rend_tok = estimate_tokens(rend, is_code=True)
            if cur_fb_cap == 0:
                break
            cur_fb_cap = cur_fb_cap // 2 if cur_fb_cap > 4 else 0

        return HybridFileResult(
            file_path=file_path,
            language=resolved_lang,
            content=fallback_code,
            rendered=rend,
            output_format=output_format,
            original_tokens=original_tokens,
            hybrid_tokens=hyb_tok,
            rendered_tokens=rend_tok,
            budget=budget,
            focal_symbols=(),
            neighbor_symbols=(),
            full_symbol_count=0,
            skeleton_symbol_count=0,
            elided_symbol_count=0,
            total_symbol_count=0,
            redaction_count=redaction_count,
            symbol_entries=(),
        )

    # 1. Score BM25 if query is supplied
    bm25_by_qname: dict[str, float] = {}
    ranked_hits: list[SymbolSearchHit] = []
    if query is not None and query.strip():
        ranked_hits = rank_symbols_for_query(graph, query)
        bm25_by_qname = {h.qualified_name: h.score for h in ranked_hits}

    # 2. Resolve focal seeds (`hop == 0`)
    focal_seeds: list[str] = []
    non_empty_targets = [t for t in targets if t.strip()]
    if non_empty_targets:
        focal_seeds = graph.resolve_targets(non_empty_targets)
        if not focal_seeds:
            raise ValueError(
                f"No symbols in {file_path!r} matched target(s): {', '.join(non_empty_targets)}"
            )

    if ranked_hits and not focal_seeds:
        top_score = ranked_hits[0].score
        focal_token_cap = int(budget * 0.62) if budget is not None else None
        used_seed_toks = 0
        for idx, hit in enumerate(ranked_hits):
            if idx >= 6:
                break
            if idx > 0 and hit.score < top_score * 0.38:
                break
            sym_toks = graph.by_qualified_name[hit.qualified_name].tokens
            if (
                idx > 0
                and focal_token_cap is not None
                and used_seed_toks + sym_toks > focal_token_cap
            ):
                continue
            focal_seeds.append(hit.qualified_name)
            used_seed_toks += sym_toks

    if not focal_seeds:
        # Default when neither --focus nor matching --query hits: select entrypoint symbol(s)
        callables = [s for s in graph.symbols if s.kind != "class"] or list(graph.symbols)
        entrypoints = [
            s.qualified_name
            for s in callables
            if s.name.lower().strip("_") in _ENTRYPOINT_SYMBOL_NAMES
        ]
        focal_seeds = entrypoints[:2] if entrypoints else [callables[0].qualified_name]

    # 3. Expand intra-file call graph up to `hops`
    hop_map = _expand_symbol_neighborhood(
        graph,
        focal_seeds,
        hops=hops,
        direction=direction,
    )

    classes_with_methods = {
        s.parent_class for s in graph.symbols if s.parent_class is not None
    }
    leaf_symbols = [
        s
        for s in graph.symbols
        if not (s.kind == "class" and s.qualified_name in classes_with_methods)
    ]

    # Initial symbol modes: focal & call-graph neighbors -> full, everything else -> skeleton
    modes: dict[str, HybridSymbolMode] = {}
    for sym in graph.symbols:
        if sym.kind == "class" and sym.qualified_name in classes_with_methods:
            modes[sym.qualified_name] = "skeleton"
        elif sym.qualified_name in hop_map:
            modes[sym.qualified_name] = "full"
        else:
            modes[sym.qualified_name] = "skeleton"

    focal_tuple = tuple(
        s.qualified_name for s in leaf_symbols if hop_map.get(s.qualified_name) == 0
    )
    neighbor_tuple = tuple(
        s.qualified_name
        for s in leaf_symbols
        if s.qualified_name in hop_map and hop_map[s.qualified_name] > 0
    )

    strip_skeleton_docs = False
    drop_consts = False
    compact_hdr = budget is not None and budget < 260
    full_overrides: dict[str, str] = {}

    def _build_entries() -> tuple[HybridSymbolEntry, ...]:
        entries_out: list[HybridSymbolEntry] = []
        for s in leaf_symbols:
            m = modes.get(s.qualified_name, "skeleton")
            if m == "full":
                ov = full_overrides.get(s.qualified_name)
                tok = estimate_tokens(ov, is_code=True) if ov is not None else s.tokens
            elif m == "elided":
                tok = 0
            else:
                if py_parsed is not None:
                    tbl = py_parsed[3] if strip_skeleton_docs else py_parsed[2]
                    tok = estimate_tokens("\n".join(tbl[s.qualified_name]), is_code=True)
                elif brace_parsed is not None:
                    tbl_b = brace_parsed[3] if strip_skeleton_docs else brace_parsed[2]
                    tok = estimate_tokens(tbl_b[s.qualified_name], is_code=True)
                else:
                    tok = max(1, estimate_tokens(s.signature, is_code=True))
            entries_out.append(
                HybridSymbolEntry(
                    qualified_name=s.qualified_name,
                    name=s.name,
                    kind=s.kind,
                    mode=m,
                    hop_distance=hop_map.get(s.qualified_name),
                    bm25_score=bm25_by_qname.get(s.qualified_name, 0.0),
                    start_line=s.start_line,
                    end_line=s.end_line,
                    tokens=tok,
                )
            )
        return tuple(entries_out)

    def _render_state() -> tuple[str, int, str, int, tuple[HybridSymbolEntry, ...]]:
        if py_parsed is not None:
            code = _render_python_hybrid_with_nodes(
                graph,
                py_parsed[1],
                modes,
                py_parsed[2],
                py_parsed[3],
                strip_skeleton_docs=strip_skeleton_docs,
                drop_consts=drop_consts,
                full_overrides=full_overrides,
            )
        else:
            assert brace_parsed is not None
            merged_ov = dict(full_overrides)
            for qn, m in modes.items():
                if m == "full" and qn not in merged_ov and qn in graph.by_qualified_name:
                    merged_ov[qn] = graph.by_qualified_name[qn].source
            lines_b = _render_brace_hybrid_items(
                graph,
                brace_parsed[1],
                modes,
                brace_parsed[2],
                brace_parsed[3],
                strip_skeleton_docs=strip_skeleton_docs,
                drop_preambles=drop_consts,
                full_overrides=merged_ov,
            )
            code = ("\n".join(lines_b) + "\n") if lines_b else ""

        hyb_tok = estimate_file_tokens(file_path, code, resolved_lang)
        sym_entries = _build_entries()
        rend = format_hybrid_file_result(
            file_path,
            resolved_lang,
            code,
            original_tokens=original_tokens,
            hybrid_tokens=hyb_tok,
            budget=budget,
            focal_symbols=focal_tuple,
            neighbor_symbols=neighbor_tuple,
            symbol_entries=sym_entries,
            redaction_count=redaction_count,
            output_format=output_format,
            compact_header=compact_hdr,
        )
        rend_tok = estimate_tokens(rend, is_code=True)
        return code, hyb_tok, rend, rend_tok, sym_entries

    # Compute distance-to-nearest-focal line distance for smart sibling elision priority
    focal_lines = [
        graph.by_qualified_name[qn].start_line
        for qn in focal_tuple
        if qn in graph.by_qualified_name
    ] or [1]
    focal_parent_classes = {
        graph.by_qualified_name[qn].parent_class
        for qn in focal_tuple
        if qn in graph.by_qualified_name and graph.by_qualified_name[qn].parent_class
    }

    def _line_dist_to_focal(sym: SymbolNode) -> int:
        return min(abs(sym.start_line - fl) for fl in focal_lines)

    # Order unselected skeletons from least-relevant / furthest to closest
    unselected_leafs = [s for s in leaf_symbols if s.qualified_name not in hop_map]
    unselected_elide_order = sorted(
        unselected_leafs,
        key=lambda s: (
            1 if s.parent_class in focal_parent_classes else 0,
            bm25_by_qname.get(s.qualified_name, 0.0),
            -_line_dist_to_focal(s),
            -s.tokens,
        ),
    )

    # Order call-graph neighbors (`hop >= 1`) from furthest hop & lowest BM25 to closest
    neighbor_degrade_order = sorted(
        [s for s in leaf_symbols if hop_map.get(s.qualified_name, 0) >= 1],
        key=lambda s: (
            -hop_map[s.qualified_name],
            bm25_by_qname.get(s.qualified_name, 0.0),
            -s.tokens,
        ),
    )

    # Order focal symbols (`hop == 0`) from lowest BM25 / secondary to primary #1 seed
    seed_rank = {qn: idx for idx, qn in enumerate(focal_seeds)}
    focal_degrade_order = sorted(
        [s for s in leaf_symbols if hop_map.get(s.qualified_name) == 0],
        key=lambda s: (
            -seed_rank.get(s.qualified_name, 999),
            bm25_by_qname.get(s.qualified_name, 0.0),
        ),
    )

    code, hyb_tok, rend, rend_tok, sym_entries = _render_state()

    if budget is not None and rend_tok > budget:
        # Tier 1: Strip skeleton docstrings first to shrink 200+ sibling stubs by ~45%
        strip_skeleton_docs = True
        code, hyb_tok, rend, rend_tok, sym_entries = _render_state()

    if budget is not None and rend_tok > budget:
        # Tier 1b: Degrade oversized hop>=1 neighbors (>18% of budget each) to skeleton
        # before eliding sibling signatures so full structural visibility is preserved.
        heavy_cap = max(450, int(budget * 0.18))
        for nb_sym in neighbor_degrade_order:
            if rend_tok <= budget:
                break
            if nb_sym.tokens > heavy_cap and modes.get(nb_sym.qualified_name) == "full":
                modes[nb_sym.qualified_name] = "skeleton"
                code, hyb_tok, rend, rend_tok, sym_entries = _render_state()

    if budget is not None and rend_tok > budget and unselected_elide_order:
        # Tier 2: Fast batch elision of distant unselected sibling skeletons BEFORE degrading
        # 1-hop call-graph neighbors so focal + 1-hop full implementations survive on monoliths!
        idx_elide = 0
        while rend_tok > budget and idx_elide < len(unselected_elide_order):
            over = rend_tok - budget
            # Estimate ~14 tokens saved per elided skeleton stub; batch aggressively when far over
            batch = max(1, min(len(unselected_elide_order) - idx_elide, over // 14 or 4))
            for s in unselected_elide_order[idx_elide : idx_elide + batch]:
                modes[s.qualified_name] = "elided"
            idx_elide += batch
            # Also mark empty parent classes whose methods are all elided as elided
            for s_cls in graph.symbols:
                if s_cls.kind == "class" and s_cls.qualified_name in classes_with_methods:
                    if all(
                        modes.get(m.qualified_name) == "elided"
                        for m in leaf_symbols
                        if m.parent_class == s_cls.qualified_name
                    ):
                        modes[s_cls.qualified_name] = "elided"
            code, hyb_tok, rend, rend_tok, sym_entries = _render_state()

    if budget is not None and rend_tok > budget:
        # Tier 3: Degrade outer call-graph neighbors (`hop >= 1`) from full -> skeleton
        for nb_sym in neighbor_degrade_order:
            if rend_tok <= budget:
                break
            modes[nb_sym.qualified_name] = "skeleton"
            code, hyb_tok, rend, rend_tok, sym_entries = _render_state()

    if budget is not None and rend_tok > budget:
        # Tier 4: Drop module-level non-import constants & switch to compact bundle header,
        # then elide neighbor skeletons if still above ultra-tight budget
        drop_consts = True
        compact_hdr = True
        code, hyb_tok, rend, rend_tok, sym_entries = _render_state()

        for nb_sym in neighbor_degrade_order:
            if rend_tok <= budget:
                break
            modes[nb_sym.qualified_name] = "elided"
            code, hyb_tok, rend, rend_tok, sym_entries = _render_state()

    if budget is not None and rend_tok > budget:
        # Tier 5: Degrade secondary focal symbols (`hop == 0`, preserving #1 primary focal symbol!)
        for f_sym in focal_degrade_order[:-1]:
            if rend_tok <= budget:
                break
            modes[f_sym.qualified_name] = "skeleton"
            code, hyb_tok, rend, rend_tok, sym_entries = _render_state()

        for f_sym in focal_degrade_order[:-1]:
            if rend_tok <= budget:
                break
            modes[f_sym.qualified_name] = "elided"
            code, hyb_tok, rend, rend_tok, sym_entries = _render_state()

        # Final surgical head+tail trim on primary focal symbol if primary symbol alone > budget
        if rend_tok > budget and focal_degrade_order:
            primary = focal_degrade_order[-1]
            overhead = max(24, rend_tok - primary.tokens + 16)
            target_sym_tok = max(8, budget - overhead)
            full_overrides[primary.qualified_name] = _compact_multiline_text_to_tokens(
                primary.source,
                target_sym_tok,
            )
            code, hyb_tok, rend, rend_tok, sym_entries = _render_state()

            # Guaranteed termination if tiny budget (< 90 tokens) cannot even hold imports
            cur_cap = max(4, budget - 24)
            while rend_tok > budget:
                trimmed_code = (
                    _compact_multiline_text_to_tokens(code, cur_cap) if cur_cap > 0 else ""
                )
                hyb_tok = estimate_file_tokens(file_path, trimmed_code, resolved_lang)
                code = trimmed_code
                rend = format_hybrid_file_result(
                    file_path,
                    resolved_lang,
                    code,
                    original_tokens=original_tokens,
                    hybrid_tokens=hyb_tok,
                    budget=budget,
                    focal_symbols=focal_tuple,
                    neighbor_symbols=neighbor_tuple,
                    symbol_entries=sym_entries,
                    redaction_count=redaction_count,
                    output_format=output_format,
                    compact_header=True,
                )
                rend_tok = estimate_tokens(rend, is_code=True)
                if cur_cap == 0:
                    break
                cur_cap = cur_cap // 2 if cur_cap > 4 else 0

    full_cnt = sum(1 for e in sym_entries if e.mode == "full")
    skel_cnt = sum(1 for e in sym_entries if e.mode == "skeleton")
    elided_cnt = sum(1 for e in sym_entries if e.mode == "elided")

    return HybridFileResult(
        file_path=file_path,
        language=resolved_lang,
        content=code,
        rendered=rend,
        output_format=output_format,
        original_tokens=original_tokens,
        hybrid_tokens=hyb_tok,
        rendered_tokens=rend_tok,
        budget=budget,
        focal_symbols=focal_tuple,
        neighbor_symbols=neighbor_tuple,
        full_symbol_count=full_cnt,
        skeleton_symbol_count=skel_cnt,
        elided_symbol_count=elided_cnt,
        total_symbol_count=len(sym_entries),
        redaction_count=redaction_count,
        symbol_entries=sym_entries,
    )


def slice_monolith_file(
    path: str | Path,
    *,
    targets: Sequence[str] = (),
    query: str | None = None,
    hops: int = 1,
    direction: SymbolDirection = "both",
    budget: int | None = None,
    redact: bool = True,
    output_format: BundleFormat = "markdown",
    display_path: str | None = None,
) -> HybridFileResult:
    """Read a source file from disk and slice it into an intra-file hybrid bundle."""
    target_path = Path(path)
    if not target_path.exists():
        raise FileNotFoundError(f"File does not exist: {path}")
    if target_path.is_dir():
        raise ValueError(f"Expected a source file, got directory: {path}")

    raw_text = target_path.read_text(encoding="utf-8", errors="replace")
    lang = detect_language(target_path.name)
    shown_path = display_path or target_path.name
    return slice_file_symbols(
        raw_text,
        targets=targets,
        query=query,
        hops=hops,
        direction=direction,
        budget=budget,
        language=lang,
        file_path=shown_path,
        redact=redact,
        output_format=output_format,
    )
