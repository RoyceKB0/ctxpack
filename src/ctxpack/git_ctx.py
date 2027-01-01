"""Surgical Git diff parser, AST/brace enclosing-symbol extractor, hotspot scorer, and PR context packer."""

from __future__ import annotations

import ast
import bisect
import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Sequence
from xml.sax.saxutils import escape as xml_escape, quoteattr as xml_quoteattr

from ctxpack.redactor import redact_secrets
from ctxpack.scanner import detect_language
from ctxpack.skeleton import BRACE_LANGUAGES, skeletonize, supports_skeleton
from ctxpack.tokenizer import estimate_file_tokens, estimate_tokens

DiffStatus = Literal["added", "modified", "deleted", "renamed"]
DiffMode = Literal["surgical", "patch_only"]
DiffOutputFormat = Literal["markdown", "xml", "json"]

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")
_NUMBERED_LINE_RE = re.compile(r"^(\s*\d+\s*\|\s*)(.*)$")
_ILLEGAL_XML_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_BACKTICK_RUN_RE = re.compile(r"`+")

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
    "Ruby": "ruby",
    "PHP": "php",
    "Lua": "lua",
    "Shell": "bash",
    "PowerShell": "powershell",
    "SQL": "sql",
    "Markdown": "markdown",
    "reStructuredText": "rst",
    "JSON": "json",
    "YAML": "yaml",
    "TOML": "toml",
    "INI": "ini",
    "XML": "xml",
    "HTML": "html",
    "CSS": "css",
    "DotEnv": "dotenv",
    "Dockerfile": "dockerfile",
    "Makefile": "makefile",
    "Protobuf": "protobuf",
    "GraphQL": "graphql",
    "GitIgnore": "gitignore",
    "Text": "text",
}

_BRACE_CONTROL_KEYWORDS: frozenset[str] = frozenset(
    {"if", "else", "for", "while", "switch", "try", "catch", "finally", "do", "match", "loop"}
)

_BRACE_MODIFIER_RE = re.compile(
    r"^(?:"
    r"export|default|declare|pub(?:\([^)]*\))?|public|private|protected|internal|"
    r"abstract|sealed|partial|static|readonly|final|override|virtual|extern|"
    r"unsafe|async|const|inline|constexpr|synchronized|native"
    r")\b\s*"
)

_LOW_PRIORITY_DIRS: frozenset[str] = frozenset(
    {"tests", "test", "__tests__", "spec", "specs", "examples", "benchmarks", "docs"}
)


# ---------------------------------------------------------------------------
# 1. Unified Diff Parser & Safe Git Runner
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class DiffHunk:
    """A single unified diff `@@ -old +new @@` hunk and its touched new-file line numbers."""

    old_start: int
    old_count: int
    new_start: int
    new_count: int
    header: str
    lines: tuple[str, ...]
    changed_new_lines: tuple[int, ...]


@dataclass(slots=True)
class FileDiff:
    """Parsed unified diff record for a single changed file."""

    old_path: str | None
    new_path: str | None
    rel_path: str
    status: DiffStatus
    hunks: tuple[DiffHunk, ...]
    added_lines: int
    deleted_lines: int
    patch_text: str


def _unquote_git_path(raw: str) -> str:
    """Decode git C-style quoted file paths (supporting octal UTF-8 byte escapes)."""
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        out = bytearray()
        i = 0
        n = len(inner)
        while i < n:
            if inner[i] == "\\" and i + 1 < n:
                nxt = inner[i + 1]
                if nxt in "01234567" and i + 3 < n and all(c in "01234567" for c in inner[i + 1 : i + 4]):
                    out.append(int(inner[i + 1 : i + 4], 8))
                    i += 4
                    continue
                escapes = {
                    "n": ord("\n"),
                    "t": ord("\t"),
                    "r": ord("\r"),
                    "\\": ord("\\"),
                    '"': ord('"'),
                    "a": 7,
                    "b": 8,
                    "f": 12,
                    "v": 11,
                }
                if nxt in escapes:
                    out.append(escapes[nxt])
                    i += 2
                    continue
                out.extend(nxt.encode("utf-8"))
                i += 2
                continue
            out.extend(inner[i].encode("utf-8"))
            i += 1
        return out.decode("utf-8", errors="replace")
    return s


def _clean_diff_marker_path(raw: str, expected_prefix: str) -> str | None:
    """Normalize a path from `--- a/foo` or `+++ b/foo` (returning None for /dev/null)."""
    s = raw.strip()
    if not s.startswith('"') and "\t" in s:
        s = s.split("\t", 1)[0].strip()
    s = _unquote_git_path(s).replace("\\", "/")
    if s in ("/dev/null", "dev/null"):
        return None
    if s.startswith(expected_prefix):
        s = s[len(expected_prefix) :]
    elif s.startswith(("a/", "b/")):
        s = s[2:]
    elif s.startswith("./"):
        s = s[2:]
    return s.lstrip("/") or None


def _parse_diff_git_header_paths(line: str) -> tuple[str | None, str | None]:
    """Extract (old_path, new_path) from `diff --git a/... b/...`."""
    rest = line[len("diff --git ") :].strip()
    if not rest:
        return None, None

    if rest.startswith('"'):
        # Parse one or two C-quoted tokens
        tokens: list[str] = []
        i = 0
        n = len(rest)
        while i < n and len(tokens) < 2:
            while i < n and rest[i].isspace():
                i += 1
            if i >= n:
                break
            if rest[i] == '"':
                j = i + 1
                while j < n:
                    if rest[j] == "\\":
                        j += 2
                        continue
                    if rest[j] == '"':
                        j += 1
                        break
                    j += 1
                tokens.append(rest[i:j])
                i = j
            else:
                j = rest.find(" ", i)
                if j == -1:
                    j = n
                tokens.append(rest[i:j])
                i = j
        if len(tokens) == 2:
            return (
                _clean_diff_marker_path(tokens[0], "a/"),
                _clean_diff_marker_path(tokens[1], "b/"),
            )

    # Unquoted `a/<old> b/<new>`: test all `" b/"` split candidates
    if rest.startswith("a/"):
        split_positions: list[int] = []
        pos = rest.find(" b/")
        while pos != -1:
            split_positions.append(pos)
            pos = rest.find(" b/", pos + 1)
        if split_positions:
            for sp in split_positions:
                left = rest[2:sp]
                right = rest[sp + 3 :]
                if left == right:
                    norm = left.replace("\\", "/").lstrip("/")
                    return norm, norm
            mid = split_positions[len(split_positions) // 2]
            return (
                rest[2:mid].replace("\\", "/").lstrip("/"),
                rest[mid + 3 :].replace("\\", "/").lstrip("/"),
            )

    parts = rest.split(None, 1)
    if len(parts) == 2:
        return (
            _clean_diff_marker_path(parts[0], "a/"),
            _clean_diff_marker_path(parts[1], "b/"),
        )
    return None, None


def _parse_binary_notice_paths(line: str) -> tuple[str | None, str | None] | None:
    """Parse `Binary files <old> and <new> differ` lines."""
    if not (line.startswith("Binary files ") and line.endswith(" differ")):
        return None
    inner = line[len("Binary files ") : -len(" differ")]
    if " and " not in inner:
        return None
    left_raw, right_raw = inner.rsplit(" and ", 1)
    return (
        _clean_diff_marker_path(left_raw, "a/"),
        _clean_diff_marker_path(right_raw, "b/"),
    )


def parse_unified_diff(diff_text: str) -> list[FileDiff]:
    """Parse a standard `git diff` or unified patch into structured `FileDiff` entries."""
    if not diff_text:
        return []

    cleaned = diff_text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = cleaned.splitlines()
    if not raw_lines:
        return []

    results: list[FileDiff] = []

    cur_lines: list[str] = []
    header_old: str | None = None
    header_new: str | None = None
    marker_old: str | None = None
    marker_new: str | None = None
    saw_old_marker = False
    saw_new_marker = False
    rename_from: str | None = None
    rename_to: str | None = None
    is_new_file = False
    is_deleted_file = False
    is_renamed = False
    has_active_file = False

    hunks: list[DiffHunk] = []
    in_hunk = False
    h_old_start = 0
    h_old_count = 0
    h_new_start = 0
    h_new_count = 0
    h_header = ""
    h_lines: list[str] = []
    h_changed_new: list[int] = []
    rem_old = 0
    rem_new = 0
    cur_new_ln = 0
    pending_pure_delete = False
    pending_delete_anchor = 0

    def _flush_hunk() -> None:
        nonlocal in_hunk, h_lines, h_changed_new, pending_pure_delete
        if not in_hunk:
            return
        if pending_pure_delete and h_new_count > 0:
            anchor = max(h_new_start, min(pending_delete_anchor, h_new_start + h_new_count - 1))
            if anchor >= 1:
                h_changed_new.append(anchor)
        pending_pure_delete = False
        unique_changed = tuple(sorted(set(h_changed_new)))
        hunks.append(
            DiffHunk(
                old_start=h_old_start,
                old_count=h_old_count,
                new_start=h_new_start,
                new_count=h_new_count,
                header=h_header,
                lines=tuple(h_lines),
                changed_new_lines=unique_changed,
            )
        )
        in_hunk = False
        h_lines = []
        h_changed_new = []

    def _flush_file() -> None:
        nonlocal cur_lines, header_old, header_new, marker_old, marker_new
        nonlocal saw_old_marker, saw_new_marker, rename_from, rename_to
        nonlocal is_new_file, is_deleted_file, is_renamed, has_active_file, hunks
        _flush_hunk()
        if not has_active_file:
            return

        old_p = rename_from or (marker_old if saw_old_marker else header_old)
        new_p = rename_to or (marker_new if saw_new_marker else header_new)

        if is_new_file or (saw_old_marker and marker_old is None):
            old_p = None
        if is_deleted_file or (saw_new_marker and marker_new is None):
            new_p = None

        status: DiffStatus
        if is_renamed or (old_p is not None and new_p is not None and old_p != new_p):
            status = "renamed"
        elif is_new_file or (old_p is None and new_p is not None):
            status = "added"
        elif is_deleted_file or (new_p is None and old_p is not None):
            status = "deleted"
        else:
            status = "modified"

        rel_p = new_p if new_p is not None else (old_p or "")
        if rel_p:
            added_cnt = 0
            deleted_cnt = 0
            for hk in hunks:
                for hl in hk.lines:
                    if hl.startswith("+"):
                        added_cnt += 1
                    elif hl.startswith("-"):
                        deleted_cnt += 1

            while cur_lines and cur_lines[-1] == "":
                cur_lines.pop()

            results.append(
                FileDiff(
                    old_path=old_p,
                    new_path=new_p,
                    rel_path=rel_p,
                    status=status,
                    hunks=tuple(hunks),
                    added_lines=added_cnt,
                    deleted_lines=deleted_cnt,
                    patch_text="\n".join(cur_lines),
                )
            )

        cur_lines = []
        header_old = None
        header_new = None
        marker_old = None
        marker_new = None
        saw_old_marker = False
        saw_new_marker = False
        rename_from = None
        rename_to = None
        is_new_file = False
        is_deleted_file = False
        is_renamed = False
        has_active_file = False
        hunks = []

    idx = 0
    total = len(raw_lines)
    while idx < total:
        line = raw_lines[idx]

        # Start of a new `diff --git` section always starts a fresh FileDiff
        if line.startswith("diff --git "):
            _flush_file()
            has_active_file = True
            header_old, header_new = _parse_diff_git_header_paths(line)
            cur_lines.append(line)
            idx += 1
            continue

        # Inside an active hunk whose line counts are not yet exhausted
        if in_hunk and (rem_old > 0 or rem_new > 0):
            hunk_hdr_match = _HUNK_HEADER_RE.match(line)
            if hunk_hdr_match is not None:
                _flush_hunk()
                continue

            if line.startswith("+"):
                h_lines.append(line)
                cur_lines.append(line)
                h_changed_new.append(cur_new_ln)
                pending_pure_delete = False
                cur_new_ln += 1
                rem_new = max(0, rem_new - 1)
                idx += 1
                continue

            if line.startswith("-"):
                h_lines.append(line)
                cur_lines.append(line)
                if not pending_pure_delete:
                    pending_pure_delete = True
                    pending_delete_anchor = cur_new_ln
                rem_old = max(0, rem_old - 1)
                idx += 1
                continue

            if line.startswith("\\"):
                h_lines.append(line)
                cur_lines.append(line)
                idx += 1
                continue

            if line.startswith(" ") or line == "":
                norm_ctx = line if line.startswith(" ") else " "
                h_lines.append(norm_ctx)
                cur_lines.append(line)
                if pending_pure_delete and h_new_count > 0:
                    anchor = max(
                        h_new_start,
                        min(pending_delete_anchor, h_new_start + h_new_count - 1),
                    )
                    if anchor >= 1:
                        h_changed_new.append(anchor)
                pending_pure_delete = False
                cur_new_ln += 1
                rem_old = max(0, rem_old - 1)
                rem_new = max(0, rem_new - 1)
                idx += 1
                continue

            # Unexpected non-hunk line ends malformed hunk cleanly
            _flush_hunk()
            continue

        # Trailing `\ No newline at end of file` right after hunk counts reach zero
        if in_hunk and rem_old == 0 and rem_new == 0:
            if line.startswith("\\"):
                h_lines.append(line)
                cur_lines.append(line)
                idx += 1
            _flush_hunk()
            continue

        # Hunk header `@@ -a,b +c,d @@`
        hunk_match = _HUNK_HEADER_RE.match(line)
        if hunk_match is not None:
            _flush_hunk()
            if not has_active_file:
                has_active_file = True
            h_old_start = int(hunk_match.group(1))
            h_old_count = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
            h_new_start = int(hunk_match.group(3))
            h_new_count = int(hunk_match.group(4)) if hunk_match.group(4) is not None else 1
            h_header = line
            rem_old = h_old_count
            rem_new = h_new_count
            cur_new_ln = h_new_start
            pending_pure_delete = False
            pending_delete_anchor = h_new_start
            in_hunk = True
            cur_lines.append(line)
            if rem_old == 0 and rem_new == 0:
                _flush_hunk()
            idx += 1
            continue

        # Plain unified diff (`--- ...` followed by `+++ ...`) without `diff --git`
        if line.startswith("--- ") and idx + 1 < total and raw_lines[idx + 1].startswith("+++ "):
            if has_active_file and (saw_old_marker or saw_new_marker or hunks):
                _flush_file()
            has_active_file = True
            saw_old_marker = True
            marker_old = _clean_diff_marker_path(line[4:], "a/")
            cur_lines.append(line)

            nxt_line = raw_lines[idx + 1]
            saw_new_marker = True
            marker_new = _clean_diff_marker_path(nxt_line[4:], "b/")
            cur_lines.append(nxt_line)
            idx += 2
            continue

        if has_active_file:
            if line.startswith("new file mode "):
                is_new_file = True
            elif line.startswith("deleted file mode "):
                is_deleted_file = True
            elif line.startswith("rename from "):
                is_renamed = True
                rename_from = _unquote_git_path(line[len("rename from ") :]).replace("\\", "/")
            elif line.startswith("rename to "):
                is_renamed = True
                rename_to = _unquote_git_path(line[len("rename to ") :]).replace("\\", "/")
            elif line.startswith("Binary files "):
                bin_paths = _parse_binary_notice_paths(line)
                if bin_paths is not None:
                    b_old, b_new = bin_paths
                    if b_old is None:
                        is_new_file = True
                        header_old = None
                    elif header_old is None:
                        header_old = b_old
                    if b_new is None:
                        is_deleted_file = True
                        header_new = None
                    elif header_new is None:
                        header_new = b_new
            cur_lines.append(line)
        else:
            # Standalone binary file diff line without `diff --git`
            bin_paths = _parse_binary_notice_paths(line)
            if bin_paths is not None:
                has_active_file = True
                header_old, header_new = bin_paths
                is_new_file = header_old is None
                is_deleted_file = header_new is None
                cur_lines.append(line)
                _flush_file()

        idx += 1

    _flush_file()
    return results


def collect_git_diff(
    root: str | Path,
    *,
    rev: str | None = None,
    staged: bool = False,
    context_lines: int = 3,
) -> str:
    """Run `git diff` safely inside `root` and return unified diff text."""
    if context_lines < 0:
        raise ValueError("context_lines must be >= 0")

    target = Path(root).resolve()
    if not target.exists():
        raise ValueError(f"Repository path does not exist: {root}")
    target_dir = target if target.is_dir() else target.parent

    if rev is not None:
        rev_clean = rev.strip()
        if not rev_clean:
            rev = None
        elif rev_clean.startswith("-"):
            raise ValueError(f"Invalid git revision specifier: {rev}")
        else:
            rev = rev_clean

    try:
        probe = subprocess.run(
            ["git", "-C", str(target_dir), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as exc:
        raise ValueError(f"Failed to execute git: {exc}") from exc

    if probe.returncode != 0 or probe.stdout.strip().lower() != "true":
        detail = probe.stderr.strip() or "not a git repository"
        raise ValueError(f"Not a git repository ({target_dir}): {detail}")

    cmd: list[str] = [
        "git",
        "-C",
        str(target_dir),
        "diff",
        "--no-color",
        "--no-ext-diff",
        f"-U{int(context_lines)}",
    ]
    if staged:
        cmd.append("--cached")
    if rev is not None:
        cmd.append(rev)
    if target.is_file():
        cmd.extend(["--", target.name])

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as exc:
        raise ValueError(f"Failed to execute git diff: {exc}") from exc

    if proc.returncode != 0:
        detail = proc.stderr.strip() or f"exit status {proc.returncode}"
        raise ValueError(f"git diff failed: {detail}")

    return proc.stdout


# ---------------------------------------------------------------------------
# 2. Surgical Enclosing-Symbol Context Extractor
# ---------------------------------------------------------------------------


def _merge_line_spans(
    spans: Sequence[tuple[int, int]],
    source_lines: Sequence[str],
) -> list[tuple[int, int]]:
    """Sort and merge overlapping intervals (or intervals separated only by blank lines)."""
    if not spans:
        return []
    total = len(source_lines)
    clamped = sorted(
        (max(1, s), min(total, e))
        for s, e in spans
        if s <= total and e >= 1 and s <= e
    )
    if not clamped:
        return []

    merged: list[tuple[int, int]] = [clamped[0]]
    for start, end in clamped[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end + 1:
            merged[-1] = (prev_start, max(prev_end, end))
            continue
        # Merge across tiny 1-2 line gaps when the gap contains only whitespace
        if start - prev_end <= 3 and all(
            not source_lines[ln - 1].strip() for ln in range(prev_end + 1, start)
        ):
            merged[-1] = (prev_start, max(prev_end, end))
            continue
        merged.append((start, end))
    return merged


def _format_sliced_lines(
    source_lines: Sequence[str],
    spans: Sequence[tuple[int, int]],
    *,
    include_line_numbers: bool = True,
    mark_outer_elisions: bool = False,
) -> str:
    """Format merged 1-based `(start, end)` line spans with `...` elision markers."""
    merged = _merge_line_spans(spans, source_lines)
    if not merged:
        return ""

    total = len(source_lines)
    width = max(3, len(str(merged[-1][1])))
    out: list[str] = []

    if mark_outer_elisions and merged[0][0] > 1:
        if any(source_lines[ln - 1].strip() for ln in range(1, merged[0][0])):
            out.append(f"{' ' * width}   ..." if include_line_numbers else "...")

    for idx, (start, end) in enumerate(merged):
        if idx > 0:
            prev_end = merged[idx - 1][1]
            if any(source_lines[ln - 1].strip() for ln in range(prev_end + 1, start)):
                out.append(f"{' ' * width}   ..." if include_line_numbers else "...")
        for ln in range(start, end + 1):
            raw = source_lines[ln - 1]
            if include_line_numbers:
                out.append(f"{ln:>{width}} | {raw}" if raw else f"{ln:>{width}} |")
            else:
                out.append(raw)

    if mark_outer_elisions and merged[-1][1] < total:
        if any(source_lines[ln - 1].strip() for ln in range(merged[-1][1] + 1, total + 1)):
            out.append(f"{' ' * width}   ..." if include_line_numbers else "...")

    return "\n".join(out)


def _ast_node_span(node: ast.AST) -> tuple[int, int]:
    """Return 1-based `(start_lineno, end_lineno)` including any Python decorators."""
    lineno = getattr(node, "lineno", 1)
    decorators = getattr(node, "decorator_list", ()) or ()
    dec_lines = [getattr(d, "lineno", lineno) for d in decorators]
    start = min([lineno, *dec_lines])
    end = getattr(node, "end_lineno", None) or lineno
    return start, max(start, end)


def _span_intersects(start: int, end: int, target_lines: Sequence[int]) -> bool:
    """Return True if sorted `target_lines` contains any line in `[start, end]`."""
    pos = bisect.bisect_left(target_lines, start)
    return pos < len(target_lines) and target_lines[pos] <= end


def _collect_referenced_names(nodes: Sequence[ast.AST]) -> set[str]:
    """Collect all `ast.Name` identifiers referenced within `nodes`."""
    names: set[str] = set()
    for root_node in nodes:
        for sub in ast.walk(root_node):
            if isinstance(sub, ast.Name):
                names.add(sub.id)
    return names


def _imported_bound_names(stmt: ast.Import | ast.ImportFrom) -> set[str]:
    bound: set[str] = set()
    for alias in stmt.names:
        if alias.name == "*":
            continue
        if alias.asname:
            bound.add(alias.asname)
        else:
            bound.add(alias.name.split(".", 1)[0])
    return bound


def _assigned_top_level_names(stmt: ast.stmt) -> set[str]:
    bound: set[str] = set()
    if isinstance(stmt, ast.Assign):
        for tgt in stmt.targets:
            for sub in ast.walk(tgt):
                if isinstance(sub, ast.Name):
                    bound.add(sub.id)
    elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
        bound.add(stmt.target.id)
    return bound


def _collect_python_class_spans(
    cls_node: ast.ClassDef,
    target_lines: Sequence[int],
    kept_ast_nodes: list[ast.AST],
) -> list[tuple[int, int]]:
    """Extract class header, compact fields/`__init__`, and every changed method/nested class."""
    cls_start, cls_end = _ast_node_span(cls_node)
    if not cls_node.body:
        return [(cls_start, cls_end)]

    spans: list[tuple[int, int]] = []
    first_child_start, _ = _ast_node_span(cls_node.body[0])
    header_end = max(cls_start, first_child_start - 1)
    spans.append((cls_start, header_end))

    any_method_changed = False
    for idx, item in enumerate(cls_node.body):
        item_start, item_end = _ast_node_span(item)
        item_touched = _span_intersects(item_start, item_end, target_lines)

        if isinstance(item, ast.ClassDef):
            if item_touched:
                any_method_changed = True
                spans.extend(_collect_python_class_spans(item, target_lines, kept_ast_nodes))
        elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
            is_init = item.name in ("__init__", "__post_init__", "__new__")
            if item_touched:
                any_method_changed = True
                spans.append((item_start, item_end))
                kept_ast_nodes.append(item)
            elif is_init and (item_end - item_start + 1) <= 35:
                spans.append((item_start, item_end))
                kept_ast_nodes.append(item)
        else:
            # Class docstring or class-level attribute/type annotation
            is_leading_doc = (
                idx == 0
                and isinstance(item, ast.Expr)
                and isinstance(item.value, ast.Constant)
                and isinstance(item.value.value, str)
                and (item_end - item_start + 1) <= 6
            )
            is_compact_field = isinstance(item, (ast.AnnAssign, ast.Assign)) and (
                item_end - item_start + 1
            ) <= 6
            if item_touched or is_leading_doc or is_compact_field:
                spans.append((item_start, item_end))
                kept_ast_nodes.append(item)

    if not any_method_changed and (cls_end - cls_start + 1) <= 45:
        kept_ast_nodes.append(cls_node)
        return [(cls_start, cls_end)]

    return spans


def _extract_python_enclosing(
    content: str,
    source_lines: Sequence[str],
    target_lines: Sequence[int],
    *,
    fallback_window: int,
    include_line_numbers: bool,
) -> str | None:
    """Use `ast.parse` to extract enclosing Python functions, classes, decorators, and imports."""
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return None

    spans: list[tuple[int, int]] = []
    kept_nodes: list[ast.AST] = []
    top_imports: list[tuple[ast.Import | ast.ImportFrom, int, int]] = []
    top_constants: list[tuple[ast.stmt, int, int]] = []

    for stmt in tree.body:
        s_start, s_end = _ast_node_span(stmt)
        touched = _span_intersects(s_start, s_end, target_lines)

        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            if touched:
                spans.append((s_start, s_end))
            else:
                top_imports.append((stmt, s_start, s_end))
            continue

        if isinstance(stmt, ast.ClassDef):
            if touched:
                spans.extend(_collect_python_class_spans(stmt, target_lines, kept_nodes))
            continue

        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if touched:
                spans.append((s_start, s_end))
                kept_nodes.append(stmt)
            continue

        if touched:
            spans.append((s_start, s_end))
            kept_nodes.append(stmt)
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign)) and (s_end - s_start + 1) <= 8:
            top_constants.append((stmt, s_start, s_end))

    # Pull in module imports and compact module constants referenced by the changed symbols
    if kept_nodes:
        referenced = _collect_referenced_names(kept_nodes)
        for imp_stmt, i_start, i_end in top_imports:
            if _imported_bound_names(imp_stmt) & referenced:
                spans.append((i_start, i_end))
        for cst_stmt, c_start, c_end in top_constants:
            if _assigned_top_level_names(cst_stmt) & referenced:
                spans.append((c_start, c_end))

    # Ensure every target line is covered (e.g. standalone comment lines between top-level defs)
    for ln in target_lines:
        if not any(s <= ln <= e for s, e in spans):
            w_start = max(1, ln - min(5, fallback_window))
            w_end = min(len(source_lines), ln + min(5, fallback_window))
            spans.append((w_start, w_end))

    return _format_sliced_lines(
        source_lines,
        spans,
        include_line_numbers=include_line_numbers,
        mark_outer_elisions=False,
    )


# ---------------------------------------------------------------------------
# Brace-Language Enclosing Declaration Span Scanner
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _BraceDeclSpan:
    kind: Literal["container", "type_block", "callable", "control", "stmt"]
    header: str
    name: str
    start_line: int
    open_brace_line: int
    end_line: int
    children: tuple[_BraceDeclSpan, ...] = ()


def _build_line_starts(text: str) -> list[int]:
    starts = [0]
    idx = text.find("\n")
    while idx != -1:
        starts.append(idx + 1)
        idx = text.find("\n", idx + 1)
    return starts


def _pos_to_line(line_starts: Sequence[int], pos: int) -> int:
    return bisect.bisect_right(line_starts, max(0, pos))


def _skip_string_literal(src: str, idx: int, language: str) -> int:
    """Advance past string, char, template, C# verbatim, or Rust raw string literal."""
    n = len(src)

    # Rust raw string r"..." / r#"..."#
    if language == "Rust" and src[idx] == "r":
        j = idx + 1
        hashes = 0
        while j < n and src[j] == "#":
            hashes += 1
            j += 1
        if j < n and src[j] == '"':
            closing = '"' + ("#" * hashes)
            end = src.find(closing, j + 1)
            return n if end == -1 else end + len(closing)

    # C# verbatim string @"..."
    if language == "C#" and src.startswith('@"', idx):
        j = idx + 2
        while j < n:
            if src[j] == '"':
                if j + 1 < n and src[j + 1] == '"':
                    j += 2
                    continue
                return j + 1
            j += 1
        return n

    quote = src[idx]

    # Rust lifetime `'a` vs char literal `'x'` / `'\n'`
    if language == "Rust" and quote == "'":
        if idx + 1 < n and (src[idx + 1].isalpha() or src[idx + 1] == "_"):
            if idx + 2 < n and src[idx + 2] == "'":
                return idx + 3
            j = idx + 1
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            return j

    # JS/TS template literal with nested `${ ... }` interpolation
    if quote == "`" and language in ("TypeScript", "JavaScript"):
        j = idx + 1
        while j < n:
            ch = src[j]
            if ch == "\\":
                j += 2
                continue
            if ch == "`":
                return j + 1
            if src.startswith("${", j):
                depth = 1
                j += 2
                while j < n and depth > 0:
                    c2 = src[j]
                    if src.startswith("//", j):
                        nl = src.find("\n", j)
                        j = n if nl == -1 else nl + 1
                        continue
                    if src.startswith("/*", j):
                        eb = src.find("*/", j + 2)
                        j = n if eb == -1 else eb + 2
                        continue
                    if c2 in ('"', "'", "`"):
                        j = _skip_string_literal(src, j, language)
                        continue
                    if c2 == "{":
                        depth += 1
                    elif c2 == "}":
                        depth -= 1
                    j += 1
                continue
            j += 1
        return n

    j = idx + 1
    while j < n:
        ch = src[j]
        if ch == "\\":
            j += 2
            continue
        if ch == quote:
            return j + 1
        if quote != "`" and ch == "\n":
            return j + 1
        j += 1
    return n


def _is_inline_import_brace(header_text: str, language: str) -> bool:
    stripped = header_text.lstrip()
    if language in ("TypeScript", "JavaScript"):
        last_stmt = stripped.rsplit(";", 1)[-1].lstrip()
        for prefix in ("import ", "import{", "export {", "export{", "export type {"):
            if last_stmt.startswith(prefix):
                return True
    if language == "Rust":
        last_stmt = stripped.rsplit(";", 1)[-1].lstrip()
        if last_stmt.startswith(("use ", "pub use ", "pub(crate) use ")):
            return True
    return False


def _brace_newline_terminates(header_text: str, language: str) -> bool:
    text = header_text.strip()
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
        first_ln = text.splitlines()[0].strip()
        if first_ln.startswith(("import ", "export type ", "type ", "export import ")):
            if first_ln.startswith("import ") and "{" in text and "from " not in text:
                return False
            return True
    return False


def _strip_leading_attrs_and_mods(raw_header: str, language: str) -> str:
    code_lines: list[str] = []
    collecting_attrs = True
    for raw_ln in raw_header.splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith("//"):
            continue
        if collecting_attrs and (
            (ln.startswith("@") and not ln.startswith("@interface"))
            or ln.startswith("#[")
            or (language == "C#" and ln.startswith("[") and ln.endswith("]"))
        ):
            continue
        collecting_attrs = False
        code_lines.append(ln)

    core = re.sub(r"/\*[\s\S]*?\*/", " ", " ".join(code_lines))
    core = re.sub(r"\s+", " ", core).strip()
    while True:
        m = _BRACE_MODIFIER_RE.match(core)
        if not m:
            break
        core = core[m.end() :].lstrip()
    return core


def _classify_brace_block(
    raw_header: str,
    language: str,
) -> tuple[Literal["container", "type_block", "callable", "control"], str]:
    bare = _strip_leading_attrs_and_mods(raw_header, language)
    if not bare:
        return "control", ""

    kw_match = re.match(r"^[A-Za-z_~][A-Za-z0-9_]*", bare)
    first_kw = kw_match.group(0) if kw_match else ""
    rest = bare[kw_match.end() :].lstrip() if kw_match else ""

    if first_kw in _BRACE_CONTROL_KEYWORDS:
        return "control", first_kw

    if rest.startswith("("):
        return "callable", first_kw

    if "=" in bare:
        if first_kw == "type" and language in ("TypeScript", "JavaScript"):
            name_m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)", rest)
            return "type_block", (name_m.group(1) if name_m else "type")
        name_m = re.match(r"^(?:const|let|var)?\s*([A-Za-z_][A-Za-z0-9_]*)", bare)
        return "callable", (name_m.group(1) if name_m else "")

    if first_kw in ("enum", "interface"):
        name_m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)", rest)
        return "type_block", (name_m.group(1) if name_m else first_kw)

    if first_kw in (
        "namespace",
        "module",
        "mod",
        "class",
        "record",
        "struct",
        "trait",
        "impl",
        "protocol",
        "extension",
        "object",
    ):
        if language in ("Go", "C", "Rust") and first_kw == "struct":
            name_m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)", rest)
            return "type_block", (name_m.group(1) if name_m else "struct")
        name_m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)", rest)
        return "container", (name_m.group(1) if name_m else first_kw)

    if language == "Go" and first_kw == "type":
        name_m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)", rest)
        tname = name_m.group(1) if name_m else "type"
        if re.search(r"\b(?:struct|interface)\s*$", bare):
            return "type_block", tname

    # Extract function / method identifier prior to `(`
    fn_name = first_kw
    before_paren = bare.split("(", 1)[0].strip()
    ident_matches = re.findall(r"[~A-Za-z_][A-Za-z0-9_]*", before_paren)
    if ident_matches:
        fn_name = ident_matches[-1]
    return "callable", fn_name


def _find_matching_brace(src: str, open_idx: int, end_limit: int, language: str) -> int:
    """Given `src[open_idx] == '{'`, return index of matching `}` (or `end_limit - 1`)."""
    depth = 1
    j = open_idx + 1
    while j < end_limit and depth > 0:
        ch = src[j]
        if src.startswith("//", j):
            nl = src.find("\n", j)
            j = end_limit if (nl == -1 or nl >= end_limit) else nl + 1
            continue
        if src.startswith("/*", j):
            eb = src.find("*/", j + 2)
            j = end_limit if (eb == -1 or eb + 2 >= end_limit) else eb + 2
            continue
        if language == "C#" and src.startswith('@"', j):
            j = min(end_limit, _skip_string_literal(src, j, language))
            continue
        if (
            language == "Rust"
            and ch == "r"
            and (j == 0 or not (src[j - 1].isalnum() or src[j - 1] == "_"))
            and j + 1 < end_limit
            and src[j + 1] in ('"', "#")
        ):
            nxt = _skip_string_literal(src, j, language)
            if nxt > j + 1:
                j = min(end_limit, nxt)
                continue
        if ch in ('"', "'", "`"):
            j = min(end_limit, _skip_string_literal(src, j, language))
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return max(open_idx, end_limit - 1)


def _scan_brace_region(
    src: str,
    start_pos: int,
    end_pos: int,
    language: str,
    line_starts: Sequence[int],
) -> list[_BraceDeclSpan]:
    """Scan `[start_pos, end_pos)` into declaration spans with exact 1-based line numbers."""
    spans: list[_BraceDeclSpan] = []
    decl_start: int | None = None
    has_code_token = False
    code_buf: list[str] = []

    paren_depth = 0
    bracket_depth = 0

    i = start_pos
    while i < end_pos:
        ch = src[i]

        if ch in " \t":
            if has_code_token:
                code_buf.append(ch)
            i += 1
            continue

        if ch == "\n":
            if paren_depth == 0 and bracket_depth == 0 and has_code_token:
                cur_text = "".join(code_buf)
                if _brace_newline_terminates(cur_text, language):
                    s_ln = _pos_to_line(line_starts, decl_start if decl_start is not None else i)
                    e_ln = _pos_to_line(line_starts, i)
                    spans.append(
                        _BraceDeclSpan(
                            kind="stmt",
                            header=cur_text.strip(),
                            name="",
                            start_line=s_ln,
                            open_brace_line=s_ln,
                            end_line=e_ln,
                        )
                    )
                    decl_start = None
                    has_code_token = False
                    code_buf.clear()
                    i += 1
                    continue

            # Blank line resets detached leading comments that were not immediately above code
            if not has_code_token and decl_start is not None:
                k = i + 1
                while k < end_pos and src[k] in " \t":
                    k += 1
                if k < end_pos and src[k] == "\n":
                    decl_start = None

            if has_code_token:
                code_buf.append("\n")
            i += 1
            continue

        # Line comment `// ...`
        if src.startswith("//", i):
            nl = src.find("\n", i)
            end_c = end_pos if (nl == -1 or nl > end_pos) else nl
            comment_txt = src[i:end_c].lstrip()
            if decl_start is None and comment_txt.startswith("///"):
                decl_start = i
            i = end_c
            continue

        # Block comment `/* ... */`
        if src.startswith("/*", i):
            eb = src.find("*/", i + 2)
            end_c = end_pos if (eb == -1 or eb + 2 > end_pos) else eb + 2
            if decl_start is None and src.startswith("/**", i) and not src.startswith("/***", i):
                decl_start = i
            elif has_code_token:
                code_buf.append(" ")
            i = end_c
            continue

        # Preprocessor directives `#include`, `#define`, `#pragma` in C/C++ (not Rust `#[attr]`)
        if (
            ch == "#"
            and language in ("C", "C++")
            and paren_depth == 0
            and bracket_depth == 0
            and not has_code_token
        ):
            p_start = i
            j = i
            while j < end_pos:
                nl = src.find("\n", j)
                if nl == -1 or nl >= end_pos:
                    j = end_pos
                    break
                if nl > j and src[nl - 1] == "\\":
                    j = nl + 1
                    continue
                j = nl
                break
            s_ln = _pos_to_line(line_starts, p_start)
            e_ln = _pos_to_line(line_starts, max(p_start, j - 1))
            spans.append(
                _BraceDeclSpan(
                    kind="stmt",
                    header=src[p_start:j].strip(),
                    name="",
                    start_line=s_ln,
                    open_brace_line=s_ln,
                    end_line=e_ln,
                )
            )
            decl_start = None
            has_code_token = False
            code_buf.clear()
            i = j + 1 if j < end_pos else end_pos
            continue

        if decl_start is None:
            decl_start = i
        has_code_token = True

        # C# verbatim string
        if language == "C#" and src.startswith('@"', i):
            nxt = min(end_pos, _skip_string_literal(src, i, language))
            code_buf.append(src[i:nxt])
            i = nxt
            continue

        # Rust raw string
        if (
            language == "Rust"
            and ch == "r"
            and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_"))
            and i + 1 < end_pos
            and src[i + 1] in ('"', "#")
        ):
            nxt = _skip_string_literal(src, i, language)
            if nxt > i + 1:
                nxt = min(end_pos, nxt)
                code_buf.append(src[i:nxt])
                i = nxt
                continue

        if ch in ('"', "'", "`"):
            nxt = min(end_pos, _skip_string_literal(src, i, language))
            code_buf.append(src[i:nxt])
            i = nxt
            continue

        if ch == "(":
            paren_depth += 1
            code_buf.append(ch)
            i += 1
            continue
        if ch == ")":
            paren_depth = max(0, paren_depth - 1)
            code_buf.append(ch)
            i += 1
            continue
        if ch == "[":
            bracket_depth += 1
            code_buf.append(ch)
            i += 1
            continue
        if ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
            code_buf.append(ch)
            i += 1
            continue

        if ch == "{" and paren_depth == 0 and bracket_depth == 0:
            hdr_text = "".join(code_buf)
            if _is_inline_import_brace(hdr_text, language):
                close_inline = _find_matching_brace(src, i, end_pos, language)
                code_buf.append(src[i : close_inline + 1])
                i = close_inline + 1
                continue

            close_idx = _find_matching_brace(src, i, end_pos, language)
            after_close = close_idx + 1
            k = after_close
            while k < end_pos and src[k] in " \t":
                k += 1
            if k < end_pos and src[k] == ";":
                after_close = k + 1

            raw_hdr = src[decl_start:i]
            kind, dname = _classify_brace_block(raw_hdr, language)
            s_ln = _pos_to_line(line_starts, decl_start)
            open_ln = _pos_to_line(line_starts, i)
            e_ln = _pos_to_line(line_starts, after_close - 1)

            children: tuple[_BraceDeclSpan, ...] = ()
            if kind == "container":
                children = tuple(
                    _scan_brace_region(src, i + 1, close_idx, language, line_starts)
                )

            spans.append(
                _BraceDeclSpan(
                    kind=kind,
                    header=hdr_text.strip(),
                    name=dname,
                    start_line=s_ln,
                    open_brace_line=open_ln,
                    end_line=e_ln,
                    children=children,
                )
            )
            decl_start = None
            has_code_token = False
            code_buf.clear()
            i = after_close
            continue

        if ch == ";" and paren_depth == 0 and bracket_depth == 0:
            stmt_txt = "".join(code_buf).strip()
            s_ln = _pos_to_line(line_starts, decl_start)
            e_ln = _pos_to_line(line_starts, i)
            if stmt_txt:
                spans.append(
                    _BraceDeclSpan(
                        kind="stmt",
                        header=stmt_txt + ";",
                        name="",
                        start_line=s_ln,
                        open_brace_line=s_ln,
                        end_line=e_ln,
                    )
                )
            decl_start = None
            has_code_token = False
            code_buf.clear()
            i += 1
            continue

        code_buf.append(ch)
        i += 1

    if has_code_token and decl_start is not None:
        tail = "".join(code_buf).strip()
        if tail:
            s_ln = _pos_to_line(line_starts, decl_start)
            e_ln = _pos_to_line(line_starts, end_pos - 1)
            spans.append(
                _BraceDeclSpan(
                    kind="stmt",
                    header=tail,
                    name="",
                    start_line=s_ln,
                    open_brace_line=s_ln,
                    end_line=e_ln,
                )
            )
    return spans


def _is_top_level_import_stmt(header: str, language: str) -> bool:
    first = header.lstrip()
    if language in ("TypeScript", "JavaScript"):
        return first.startswith("import ")
    if language == "C#":
        return first.startswith(("using ", "namespace "))
    if language == "Go":
        return first.startswith(("package ", "import ", "import("))
    if language == "Rust":
        return first.startswith(("use ", "pub use ", "mod "))
    if language in ("Java", "Kotlin"):
        return first.startswith(("package ", "import "))
    if language == "Swift":
        return first.startswith("import ")
    if language in ("C", "C++"):
        return first.startswith("#include")
    return False


def _collect_brace_container_spans(
    node: _BraceDeclSpan,
    target_lines: Sequence[int],
) -> list[tuple[int, int]]:
    """Extract container header/closing brace, constructor/compact fields, and changed members."""
    if not node.children:
        return [(node.start_line, node.end_line)]

    spans: list[tuple[int, int]] = [(node.start_line, node.open_brace_line)]
    is_namespace_like = node.header.lstrip().startswith(("namespace ", "module ", "mod "))

    any_child_matched = False
    for child in node.children:
        touched = _span_intersects(child.start_line, child.end_line, target_lines)
        if child.kind == "container":
            if touched:
                any_child_matched = True
                spans.extend(_collect_brace_container_spans(child, target_lines))
        elif child.kind == "type_block":
            if touched:
                any_child_matched = True
                spans.append((child.start_line, child.end_line))
        elif child.kind == "callable":
            is_ctor = (
                not is_namespace_like
                and (child.name == "constructor" or (node.name and child.name == node.name))
                and (child.end_line - child.start_line + 1) <= 35
            )
            if touched:
                any_child_matched = True
                spans.append((child.start_line, child.end_line))
            elif is_ctor:
                spans.append((child.start_line, child.end_line))
        else:
            is_compact_field = (
                not is_namespace_like
                and child.kind == "stmt"
                and (child.end_line - child.start_line + 1) <= 4
            )
            if touched:
                any_child_matched = True
                spans.append((child.start_line, child.end_line))
            elif is_compact_field:
                spans.append((child.start_line, child.end_line))

    spans.append((node.end_line, node.end_line))

    if not any_child_matched and (node.end_line - node.start_line + 1) <= 50:
        return [(node.start_line, node.end_line)]
    return spans


def _extract_brace_enclosing(
    content: str,
    source_lines: Sequence[str],
    target_lines: Sequence[int],
    language: str,
    *,
    fallback_window: int,
    include_line_numbers: bool,
) -> str:
    """Extract enclosing functions, methods, classes, and types for brace languages."""
    line_starts = _build_line_starts(content)
    top_decls = _scan_brace_region(content, 0, len(content), language, line_starts)

    spans: list[tuple[int, int]] = []
    import_spans: list[tuple[int, int]] = []

    for decl in top_decls:
        touched = _span_intersects(decl.start_line, decl.end_line, target_lines)
        if decl.kind == "stmt" and _is_top_level_import_stmt(decl.header, language):
            if touched:
                spans.append((decl.start_line, decl.end_line))
            else:
                import_spans.append((decl.start_line, decl.end_line))
            continue

        if not touched:
            continue

        if decl.kind == "container":
            spans.extend(_collect_brace_container_spans(decl, target_lines))
        else:
            spans.append((decl.start_line, decl.end_line))

    # Include compact top-level package/namespace/import header block (up to 12 lines) for context
    if spans and import_spans:
        total_imp_lines = sum(e - s + 1 for s, e in import_spans)
        if total_imp_lines <= 12:
            spans.extend(import_spans)

    # Guarantee every changed line is covered even if outside any brace declaration
    for ln in target_lines:
        if not any(s <= ln <= e for s, e in spans):
            w_start = max(1, ln - fallback_window)
            w_end = min(len(source_lines), ln + fallback_window)
            spans.append((w_start, w_end))

    return _format_sliced_lines(
        source_lines,
        spans,
        include_line_numbers=include_line_numbers,
        mark_outer_elisions=False,
    )


def _extract_window_fallback(
    source_lines: Sequence[str],
    target_lines: Sequence[int],
    *,
    window: int = 15,
    include_line_numbers: bool = True,
) -> str:
    """Merge overlapping `±window` line intervals around `target_lines` with `...` elisions."""
    total = len(source_lines)
    spans = [(max(1, ln - window), min(total, ln + window)) for ln in target_lines]
    return _format_sliced_lines(
        source_lines,
        spans,
        include_line_numbers=include_line_numbers,
        mark_outer_elisions=True,
    )


def extract_enclosing_context(
    content: str,
    changed_lines: Sequence[int],
    language: str = "Text",
    *,
    fallback_window: int = 15,
    include_line_numbers: bool = True,
) -> str:
    """Extract complete enclosing AST/brace functions & classes (or `±15` windows) around `changed_lines`."""
    if not content or not changed_lines:
        return ""

    norm = content.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    source_lines = norm.splitlines()
    total = len(source_lines)
    if total == 0:
        return ""

    valid_targets = sorted({int(ln) for ln in changed_lines if 1 <= int(ln) <= total})
    if not valid_targets:
        return ""

    win = max(1, int(fallback_window))

    if language == "Python":
        py_ctx = _extract_python_enclosing(
            norm,
            source_lines,
            valid_targets,
            fallback_window=win,
            include_line_numbers=include_line_numbers,
        )
        if py_ctx is not None:
            return py_ctx

    if language in BRACE_LANGUAGES:
        return _extract_brace_enclosing(
            norm,
            source_lines,
            valid_targets,
            language,
            fallback_window=win,
            include_line_numbers=include_line_numbers,
        )

    return _extract_window_fallback(
        source_lines,
        valid_targets,
        window=win,
        include_line_numbers=include_line_numbers,
    )


# ---------------------------------------------------------------------------
# 3. Git Churn Hotspot Scorer
# ---------------------------------------------------------------------------


def compute_git_hotspots(
    root: str | Path,
    *,
    max_commits: int = 80,
) -> dict[str, float]:
    """Compute normalized `0.0..1.0` commit-churn hotspot scores per relative POSIX path."""
    if max_commits <= 0:
        return {}

    target = Path(root).resolve()
    if not target.exists():
        return {}
    target_dir = target if target.is_dir() else target.parent

    try:
        prefix_proc = subprocess.run(
            ["git", "-C", str(target_dir), "rev-parse", "--show-prefix"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if prefix_proc.returncode != 0:
            return {}
        sub_prefix = prefix_proc.stdout.strip().replace("\\", "/")

        log_proc = subprocess.run(
            [
                "git",
                "-C",
                str(target_dir),
                "log",
                "-n",
                str(int(max_commits)),
                "--name-only",
                "--pretty=format:",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return {}

    if log_proc.returncode != 0 or not log_proc.stdout:
        return {}

    counts: dict[str, int] = {}
    for raw_ln in log_proc.stdout.splitlines():
        stripped = raw_ln.strip()
        if not stripped:
            continue
        rel = _unquote_git_path(stripped).replace("\\", "/").lstrip("/")
        if sub_prefix:
            if not rel.startswith(sub_prefix):
                continue
            rel = rel[len(sub_prefix) :]
        if not rel:
            continue
        counts[rel] = counts.get(rel, 0) + 1

    if not counts:
        return {}

    max_touches = max(counts.values())
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return {path: round(cnt / max_touches, 4) for path, cnt in ranked}


# ---------------------------------------------------------------------------
# 4. Budget-Fitted Diff Context Pack Builder
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class DiffEntry:
    """A single changed file entry inside a packed diff context bundle."""

    rel_path: str
    status: str
    language: str
    added_lines: int
    deleted_lines: int
    patch: str
    enclosing_context: str
    skeleton_context: str
    mode: DiffMode
    tokens: int
    redaction_count: int


@dataclass(slots=True)
class DiffBundleResult:
    """Complete budget-fitted git diff context bundle and telemetry."""

    entries: list[DiffEntry]
    omitted_files: list[str]
    total_tokens: int
    budget: int | None
    redaction_count: int
    output_format: DiffOutputFormat
    rendered: str


@dataclass(slots=True)
class _DiffCandidate:
    rel_path: str
    status: str
    language: str
    added_lines: int
    deleted_lines: int
    priority: float
    patch: str
    patch_tokens: int
    patch_redactions: int
    enclosing: str
    enclosing_tokens: int
    enclosing_redactions: int
    skeleton: str
    skeleton_tokens: int
    skeleton_redactions: int
    max_tier: int  # 3 = surgical+skeleton, 2 = surgical, 1 = patch_only


def _redact_patch_text(patch_text: str, *, file_path: str) -> tuple[str, int]:
    """Redact vendor tokens across multi-line diffs AND env-secret assignments on `+`/`-` lines."""
    if not patch_text:
        return patch_text, 0

    first_pass = redact_secrets(patch_text, file_path=file_path)
    total_count = first_pass.total_count

    in_hunk = False
    out_lines: list[str] = []
    for line in first_pass.text.splitlines():
        if line.startswith("diff --git "):
            in_hunk = False
            out_lines.append(line)
            continue
        if _HUNK_HEADER_RE.match(line) is not None:
            in_hunk = True
            out_lines.append(line)
            continue
        if in_hunk and line and line[0] in ("+", "-", " "):
            sub_red = redact_secrets(line[1:], file_path=file_path)
            if sub_red.total_count > 0:
                total_count += sub_red.total_count
                out_lines.append(line[0] + sub_red.text)
                continue
        out_lines.append(line)

    return "\n".join(out_lines), total_count


def _redact_context_slice(slice_text: str, *, file_path: str) -> tuple[str, int]:
    """Redact secrets inside line-numbered (`  42 | ...`) or raw extracted context slices."""
    if not slice_text:
        return slice_text, 0

    first_pass = redact_secrets(slice_text, file_path=file_path)
    total_count = first_pass.total_count

    out_lines: list[str] = []
    for line in first_pass.text.splitlines():
        m = _NUMBERED_LINE_RE.match(line)
        if m is not None:
            prefix, code_part = m.group(1), m.group(2)
            sub_red = redact_secrets(code_part, file_path=file_path)
            if sub_red.total_count > 0:
                total_count += sub_red.total_count
                out_lines.append(prefix + sub_red.text)
                continue
        out_lines.append(line)

    return "\n".join(out_lines), total_count


def _resolve_diff_source(
    rel_path: str,
    *,
    root_dir: Path | None,
    staged: bool,
    rev: str | None,
    normalized_lookup: dict[str, str],
) -> str | None:
    """Safely load new-file source content from `file_lookup`, git index, or sandboxed workspace."""
    norm_key = rel_path.replace("\\", "/").lstrip("/")
    if norm_key in normalized_lookup:
        return normalized_lookup[norm_key]

    if root_dir is None or not norm_key or norm_key.startswith("-"):
        return None

    candidate = (root_dir / norm_key).resolve()
    try:
        candidate.relative_to(root_dir)
    except ValueError:
        # Reject path-traversal attempts outside root_dir
        return None

    if staged:
        git_spec = f":{norm_key}"
    elif rev and ".." in rev:
        sep = "..." if "..." in rev else ".."
        target_rev = rev.split(sep, 1)[1].strip() or "HEAD"
        git_spec = f"{target_rev}:{norm_key}" if not target_rev.startswith("-") else None
    else:
        git_spec = None

    if git_spec is not None:
        try:
            proc = subprocess.run(
                ["git", "-C", str(root_dir), "show", git_spec],
                capture_output=True,
                check=False,
            )
            if proc.returncode == 0 and b"\x00" not in proc.stdout[:8192]:
                return (
                    proc.stdout.decode("utf-8", errors="replace")
                    .lstrip("\ufeff")
                    .replace("\r\n", "\n")
                    .replace("\r", "\n")
                )
        except OSError:
            pass

    if not candidate.is_file():
        return None

    try:
        raw = candidate.read_bytes()
    except OSError:
        return None

    if len(raw) > 2_097_152 or b"\x00" in raw[:8192]:
        return None

    try:
        decoded = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        decoded = raw.decode("utf-8", errors="replace")
    return decoded.replace("\r\n", "\n").replace("\r", "\n")


def _compute_diff_priority(fd: FileDiff, hotspot_score: float) -> float:
    """Score diff entry importance primarily by churn so lower-churn entries degrade first."""
    churn = float(fd.added_lines + fd.deleted_lines)
    parts = fd.rel_path.split("/")
    top_dir = parts[0].lower() if len(parts) > 1 else ""
    base_lower = parts[-1].lower()
    is_test = (
        top_dir in _LOW_PRIORITY_DIRS
        or base_lower.startswith("test_")
        or base_lower.endswith(("_test.py", "_test.go", ".test.ts", ".test.js", ".spec.ts", ".spec.js"))
    )
    role_bonus = 0.0 if is_test else 0.35
    status_bonus = 0.15 if fd.status != "deleted" else 0.0
    return round(churn + (hotspot_score * 2.5) + role_bonus + status_bonus, 4)


def _materialize_diff_entry(cand: _DiffCandidate, tier: int) -> DiffEntry:
    """Construct a `DiffEntry` at representation `tier` (3=surgical+skel, 2=surgical, 1=patch_only)."""
    if tier >= 3:
        tok = cand.patch_tokens + cand.enclosing_tokens + cand.skeleton_tokens
        red = cand.patch_redactions + cand.enclosing_redactions + cand.skeleton_redactions
        return DiffEntry(
            rel_path=cand.rel_path,
            status=cand.status,
            language=cand.language,
            added_lines=cand.added_lines,
            deleted_lines=cand.deleted_lines,
            patch=cand.patch,
            enclosing_context=cand.enclosing,
            skeleton_context=cand.skeleton,
            mode="surgical",
            tokens=tok,
            redaction_count=red,
        )
    if tier == 2:
        tok = cand.patch_tokens + cand.enclosing_tokens
        red = cand.patch_redactions + cand.enclosing_redactions
        return DiffEntry(
            rel_path=cand.rel_path,
            status=cand.status,
            language=cand.language,
            added_lines=cand.added_lines,
            deleted_lines=cand.deleted_lines,
            patch=cand.patch,
            enclosing_context=cand.enclosing,
            skeleton_context="",
            mode="surgical",
            tokens=tok,
            redaction_count=red,
        )
    return DiffEntry(
        rel_path=cand.rel_path,
        status=cand.status,
        language=cand.language,
        added_lines=cand.added_lines,
        deleted_lines=cand.deleted_lines,
        patch=cand.patch,
        enclosing_context="",
        skeleton_context="",
        mode="patch_only",
        tokens=cand.patch_tokens,
        redaction_count=cand.patch_redactions,
    )


def _fence_for_content(content: str) -> str:
    max_ticks = 2
    for match in _BACKTICK_RUN_RE.finditer(content):
        run_len = len(match.group(0))
        if run_len > max_ticks:
            max_ticks = run_len
    return "`" * max(3, max_ticks + 1)


def _clean_xml_text(text: str) -> str:
    return _ILLEGAL_XML_CHARS_RE.sub("", text)


def _render_markdown_diff_bundle(
    entries: Sequence[DiffEntry],
    omitted_files: Sequence[str],
    budget: int | None,
    redaction_count: int,
) -> str:
    surgical_cnt = sum(1 for e in entries if e.mode == "surgical")
    patch_cnt = sum(1 for e in entries if e.mode == "patch_only")
    total_add = sum(e.added_lines for e in entries)
    total_del = sum(e.deleted_lines for e in entries)
    content_toks = sum(e.tokens for e in entries)
    budget_lbl = f" / {budget} budget" if budget is not None else ""

    lines: list[str] = [
        "# Git Diff Context Bundle",
        "",
        (
            f"- Files included: {len(entries)} ({surgical_cnt} surgical, {patch_cnt} patch_only)"
            f" | Omitted: {len(omitted_files)}"
            f" | Changes: +{total_add} / -{total_del}"
            f" | Content tokens: ~{content_toks}{budget_lbl}"
            f" | Redactions: {redaction_count}"
        ),
    ]

    if entries or omitted_files:
        lines.append("")
        lines.append("## Changed Files")
        for e in entries:
            lines.append(
                f"- `{e.rel_path}` [{e.status} | {e.mode}] (+{e.added_lines} / -{e.deleted_lines}, ~{e.tokens} tokens)"
            )
        max_omitted_shown = 10
        for omitted in omitted_files[:max_omitted_shown]:
            lines.append(f"- `{omitted}` [omitted]")
        if len(omitted_files) > max_omitted_shown:
            lines.append(f"- ... (+{len(omitted_files) - max_omitted_shown} more omitted)")

    for e in entries:
        lang_tag = _FENCE_TAG_BY_LANGUAGE.get(e.language, "text")
        lines.append("")
        lines.append(f"## {e.rel_path} [{e.status} | {e.mode}] (+{e.added_lines} / -{e.deleted_lines})")

        if e.patch:
            lines.append("")
            lines.append("### Patch")
            p_fence = _fence_for_content(e.patch)
            lines.append(f"{p_fence}diff")
            lines.append(e.patch.rstrip("\n"))
            lines.append(p_fence)

        if e.enclosing_context:
            lines.append("")
            lines.append("### Enclosing Context")
            c_fence = _fence_for_content(e.enclosing_context)
            lines.append(f"{c_fence}{lang_tag}")
            lines.append(e.enclosing_context.rstrip("\n"))
            lines.append(c_fence)

        if e.skeleton_context:
            lines.append("")
            lines.append("### File Skeleton")
            s_fence = _fence_for_content(e.skeleton_context)
            lines.append(f"{s_fence}{lang_tag}")
            lines.append(e.skeleton_context.rstrip("\n"))
            lines.append(s_fence)

    lines.append("")
    return "\n".join(lines)


def _render_xml_diff_bundle(
    entries: Sequence[DiffEntry],
    omitted_files: Sequence[str],
    budget: int | None,
    redaction_count: int,
) -> str:
    surgical_cnt = sum(1 for e in entries if e.mode == "surgical")
    patch_cnt = sum(1 for e in entries if e.mode == "patch_only")
    content_toks = sum(e.tokens for e in entries)
    budget_attr = f' budget="{budget}"' if budget is not None else ""

    lines: list[str] = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        (
            f"<diff_context"
            f' files_included="{len(entries)}"'
            f' surgical_files="{surgical_cnt}"'
            f' patch_only_files="{patch_cnt}"'
            f' files_omitted="{len(omitted_files)}"'
            f' content_tokens="{content_toks}"'
            f"{budget_attr}"
            f' redactions="{redaction_count}">'
        ),
        "  <index>",
    ]

    for e in entries:
        lines.append(
            f"    <entry path={xml_quoteattr(_clean_xml_text(e.rel_path))}"
            f" status={xml_quoteattr(e.status)}"
            f" language={xml_quoteattr(e.language)}"
            f' mode="{e.mode}"'
            f' added="{e.added_lines}"'
            f' deleted="{e.deleted_lines}"'
            f' tokens="{e.tokens}" />'
        )
    for omitted in omitted_files[:15]:
        lines.append(f'    <entry path={xml_quoteattr(_clean_xml_text(omitted))} mode="omitted" />')
    lines.append("  </index>")
    lines.append("  <files>")

    for e in entries:
        lines.append(
            f"    <file path={xml_quoteattr(_clean_xml_text(e.rel_path))}"
            f" status={xml_quoteattr(e.status)}"
            f" language={xml_quoteattr(e.language)}"
            f' mode="{e.mode}"'
            f' added="{e.added_lines}"'
            f' deleted="{e.deleted_lines}"'
            f' tokens="{e.tokens}">'
        )
        lines.append(f"      <patch>{xml_escape(_clean_xml_text(e.patch))}</patch>")
        if e.enclosing_context:
            lines.append(
                f"      <enclosing_context>{xml_escape(_clean_xml_text(e.enclosing_context))}</enclosing_context>"
            )
        if e.skeleton_context:
            lines.append(
                f"      <skeleton_context>{xml_escape(_clean_xml_text(e.skeleton_context))}</skeleton_context>"
            )
        lines.append("    </file>")

    lines.append("  </files>")
    lines.append("</diff_context>\n")
    return "\n".join(lines)


def _render_json_diff_bundle(
    entries: Sequence[DiffEntry],
    omitted_files: Sequence[str],
    budget: int | None,
    redaction_count: int,
) -> str:
    payload = {
        "metadata": {
            "files_included": len(entries),
            "surgical_files": sum(1 for e in entries if e.mode == "surgical"),
            "patch_only_files": sum(1 for e in entries if e.mode == "patch_only"),
            "files_omitted": len(omitted_files),
            "added_lines": sum(e.added_lines for e in entries),
            "deleted_lines": sum(e.deleted_lines for e in entries),
            "content_tokens": sum(e.tokens for e in entries),
            "budget": budget,
            "redactions": redaction_count,
        },
        "entries": [
            {
                "rel_path": e.rel_path,
                "status": e.status,
                "language": e.language,
                "mode": e.mode,
                "added_lines": e.added_lines,
                "deleted_lines": e.deleted_lines,
                "tokens": e.tokens,
                "redactions": e.redaction_count,
                "patch": e.patch,
                "enclosing_context": e.enclosing_context,
                "skeleton_context": e.skeleton_context,
            }
            for e in entries
        ],
        "omitted_files": list(omitted_files),
    }
    return json.dumps(payload, indent=2) + "\n"


def format_diff_bundle(
    entries: Sequence[DiffEntry],
    omitted_files: Sequence[str],
    *,
    output_format: DiffOutputFormat = "markdown",
    budget: int | None = None,
    redaction_count: int = 0,
) -> str:
    """Render `DiffEntry` items into a `markdown`, `xml`, or `json` diff context document."""
    if output_format == "markdown":
        return _render_markdown_diff_bundle(entries, omitted_files, budget, redaction_count)
    if output_format == "xml":
        return _render_xml_diff_bundle(entries, omitted_files, budget, redaction_count)
    if output_format == "json":
        return _render_json_diff_bundle(entries, omitted_files, budget, redaction_count)
    raise ValueError(f"Unsupported diff bundle output format: {output_format}")


def _tier_estimated_cost(cand: _DiffCandidate, tier: int, wrap_overhead: int) -> int:
    if tier <= 0:
        return 4
    if tier == 1:
        return cand.patch_tokens + wrap_overhead
    if tier == 2:
        return cand.patch_tokens + cand.enclosing_tokens + wrap_overhead + 8
    return cand.patch_tokens + cand.enclosing_tokens + cand.skeleton_tokens + wrap_overhead + 16


def build_diff_bundle(
    root: str | Path | None = None,
    *,
    diff_text: str | None = None,
    rev: str | None = None,
    staged: bool = False,
    budget: int | None = None,
    include_skeleton: bool = True,
    redact: bool = True,
    output_format: DiffOutputFormat = "markdown",
    file_lookup: dict[str, str] | None = None,
) -> DiffBundleResult:
    """Build a secret-redacted, token-budgeted PR/diff context bundle with surgical enclosing symbols."""
    if budget is not None and budget <= 0:
        raise ValueError("Token budget must be a positive integer")
    if output_format not in ("markdown", "xml", "json"):
        raise ValueError(f"Unsupported diff bundle output format: {output_format}")
    if diff_text is None and root is None:
        raise ValueError("Either root or diff_text must be provided")

    root_dir: Path | None = None
    if root is not None:
        resolved_root = Path(root).resolve()
        if diff_text is None and not resolved_root.exists():
            raise ValueError(f"Repository path does not exist: {root}")
        if resolved_root.exists():
            root_dir = resolved_root if resolved_root.is_dir() else resolved_root.parent

    raw_patch = (
        diff_text
        if diff_text is not None
        else collect_git_diff(root, rev=rev, staged=staged)  # type: ignore[arg-type]
    )
    parsed_diffs = parse_unified_diff(raw_patch)

    norm_lookup: dict[str, str] = {}
    if file_lookup:
        for k, v in file_lookup.items():
            norm_lookup[k.replace("\\", "/").lstrip("/")] = v

    hotspots = compute_git_hotspots(root_dir) if root_dir is not None else {}

    candidates: list[_DiffCandidate] = []
    for fd in parsed_diffs:
        lang = detect_language(fd.rel_path)

        if redact:
            clean_patch, patch_red_cnt = _redact_patch_text(fd.patch_text, file_path=fd.rel_path)
        else:
            clean_patch, patch_red_cnt = fd.patch_text, 0
        patch_tok = estimate_tokens(clean_patch, is_code=True) if clean_patch else 0

        changed_lines = sorted({ln for hk in fd.hunks for ln in hk.changed_new_lines})
        source_text: str | None = None
        if fd.status != "deleted":
            source_text = _resolve_diff_source(
                fd.rel_path,
                root_dir=root_dir,
                staged=staged,
                rev=rev,
                normalized_lookup=norm_lookup,
            )

        clean_enclosing = ""
        enclosing_tok = 0
        enclosing_red_cnt = 0
        if source_text and changed_lines:
            raw_enclosing = extract_enclosing_context(source_text, changed_lines, lang)
            if raw_enclosing:
                if redact:
                    clean_enclosing, enclosing_red_cnt = _redact_context_slice(
                        raw_enclosing,
                        file_path=fd.rel_path,
                    )
                else:
                    clean_enclosing = raw_enclosing
                enclosing_tok = estimate_file_tokens(fd.rel_path, clean_enclosing, lang)

        clean_skeleton = ""
        skeleton_tok = 0
        skeleton_red_cnt = 0
        if include_skeleton and source_text and clean_enclosing and supports_skeleton(lang):
            sk_res = skeletonize(source_text, file_path=fd.rel_path, language=lang)
            if sk_res.supported and sk_res.content.strip():
                if redact:
                    sk_red = redact_secrets(sk_res.content, file_path=fd.rel_path)
                    clean_skeleton = sk_red.text
                    skeleton_red_cnt = sk_red.total_count
                else:
                    clean_skeleton = sk_res.content
                skeleton_tok = estimate_file_tokens(fd.rel_path, clean_skeleton, lang)

        if clean_enclosing and clean_skeleton:
            max_tier = 3
        elif clean_enclosing:
            max_tier = 2
        else:
            max_tier = 1

        prio = _compute_diff_priority(fd, hotspots.get(fd.rel_path, 0.0))
        candidates.append(
            _DiffCandidate(
                rel_path=fd.rel_path,
                status=fd.status,
                language=lang,
                added_lines=fd.added_lines,
                deleted_lines=fd.deleted_lines,
                priority=prio,
                patch=clean_patch,
                patch_tokens=patch_tok,
                patch_redactions=patch_red_cnt,
                enclosing=clean_enclosing,
                enclosing_tokens=enclosing_tok,
                enclosing_redactions=enclosing_red_cnt,
                skeleton=clean_skeleton,
                skeleton_tokens=skeleton_tok,
                skeleton_redactions=skeleton_red_cnt,
                max_tier=max_tier,
            )
        )

    # Rank highest-churn / highest-priority changed files first
    candidates.sort(key=lambda c: (-c.priority, c.rel_path))
    tiers: list[int] = [c.max_tier for c in candidates]

    def _build_current() -> tuple[list[DiffEntry], list[str], str, int, int]:
        inc: list[DiffEntry] = []
        omit: list[str] = []
        for cand, tr in zip(candidates, tiers):
            if tr > 0:
                inc.append(_materialize_diff_entry(cand, tr))
            else:
                omit.append(cand.rel_path)
        red_sum = sum(e.redaction_count for e in inc)
        doc = format_diff_bundle(
            inc,
            omit,
            output_format=output_format,
            budget=budget,
            redaction_count=red_sum,
        )
        tok = estimate_tokens(doc, is_code=True)
        return inc, omit, doc, tok, red_sum

    if budget is None or not candidates:
        entries, omitted, rendered, total_tok, red_total = _build_current()
        return DiffBundleResult(
            entries=entries,
            omitted_files=omitted,
            total_tokens=total_tok,
            budget=budget,
            redaction_count=red_total,
            output_format=output_format,
            rendered=rendered,
        )

    # Fast arithmetic pre-convergence for large multi-file PR diffs before exact BPE checks
    wrap_per_entry = 34 if output_format == "json" else (24 if output_format == "xml" else 18)
    base_overhead = 58 if output_format == "json" else 44
    est_total = base_overhead + sum(
        _tier_estimated_cost(c, t, wrap_per_entry) for c, t in zip(candidates, tiers)
    )

    def _step_degrade_once() -> bool:
        # Stage 1: Degrade lowest-churn entries from surgical+skeleton (3) -> surgical (2) -> patch_only (1)
        for idx in range(len(candidates) - 1, -1, -1):
            if tiers[idx] > 1:
                tiers[idx] -= 1
                return True
        # Stage 2: Omit lowest-churn patch_only (1) -> omitted (0), or drop oversized item
        for idx in range(len(candidates) - 1, -1, -1):
            if tiers[idx] == 1:
                tiers[idx] = 0
                return True
        return False

    # Coarse pre-trim only when estimated cost is far above budget (> 1.35x)
    while est_total > int(budget * 1.35) + 40:
        # Find next step and update est_total
        changed = False
        for idx in range(len(candidates) - 1, -1, -1):
            if tiers[idx] > 1:
                old_c = _tier_estimated_cost(candidates[idx], tiers[idx], wrap_per_entry)
                tiers[idx] -= 1
                new_c = _tier_estimated_cost(candidates[idx], tiers[idx], wrap_per_entry)
                est_total -= old_c - new_c
                changed = True
                break
        if not changed:
            for idx in range(len(candidates) - 1, -1, -1):
                if tiers[idx] == 1:
                    old_c = _tier_estimated_cost(candidates[idx], 1, wrap_per_entry)
                    tiers[idx] = 0
                    new_c = _tier_estimated_cost(candidates[idx], 0, wrap_per_entry)
                    est_total -= old_c - new_c
                    changed = True
                    break
        if not changed:
            break

    entries, omitted, rendered, total_tok, red_total = _build_current()

    # Exact budget convergence: degrade lowest-churn entries until rendered tokens <= budget
    while total_tok > budget:
        # If an individual high-churn entry at patch_only alone exceeds budget, omit oversized entries
        # when lower-churn entries are already degraded to patch_only/omitted.
        if all(t <= 1 for t in tiers):
            dropped_oversized = False
            for idx in range(len(candidates) - 1, -1, -1):
                if tiers[idx] == 1 and candidates[idx].patch_tokens > budget:
                    tiers[idx] = 0
                    dropped_oversized = True
                    break
            if dropped_oversized:
                entries, omitted, rendered, total_tok, red_total = _build_current()
                continue

        if not _step_degrade_once():
            break
        entries, omitted, rendered, total_tok, red_total = _build_current()

    # Ultra-small budget guard (when even empty boilerplate wrapper exceeds a tiny integer budget)
    if total_tok > budget and not entries:
        if output_format == "json":
            rendered = json.dumps(
                {
                    "metadata": {
                        "files_included": 0,
                        "surgical_files": 0,
                        "patch_only_files": 0,
                        "files_omitted": len(omitted),
                        "budget": budget,
                        "redactions": 0,
                    },
                    "entries": [],
                    "omitted_files": omitted if budget >= 45 else [],
                }
            ) + "\n"
        elif output_format == "xml":
            rendered = (
                f'<diff_context files_included="0" files_omitted="{len(omitted)}"'
                f' budget="{budget}" redactions="0"><index /><files /></diff_context>\n'
            )
        else:
            rendered = f"# Diff ({len(omitted)} omitted)\n"
        total_tok = estimate_tokens(rendered, is_code=True)

    return DiffBundleResult(
        entries=entries,
        omitted_files=omitted,
        total_tokens=total_tok,
        budget=budget,
        redaction_count=red_total,
        output_format=output_format,
        rendered=rendered,
    )
