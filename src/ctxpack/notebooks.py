"""High-compression structural skeletonizers for Jupyter (.ipynb), Lean 4 (.lean), Protobuf (.proto), and GraphQL (.graphql/.gql)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Literal

from ctxpack.json_limits import JsonLimitExceededError, JsonLimits, parse_json_bounded
from ctxpack.redactor import redact_secrets
from ctxpack.skeleton import skeletonize
from ctxpack.tokenizer import estimate_file_tokens, estimate_tokens

SpecialFormat = Literal["Jupyter", "Lean", "Protobuf", "GraphQL"]

SPECIAL_SKELETON_LANGUAGES: frozenset[str] = frozenset(
    {"Jupyter", "Lean", "Protobuf", "GraphQL"}
)

# Default bounded JSON limits for Jupyter notebooks: allows multi-megabyte base64 plots
# so they can be stripped safely while enforcing O(N) depth and node bomb protection.
DEFAULT_NOTEBOOK_JSON_LIMITS = JsonLimits(
    max_bytes=8_388_608,
    max_depth=32,
    max_total_nodes=100_000,
)

__all__ = [
    "DEFAULT_NOTEBOOK_JSON_LIMITS",
    "SPECIAL_SKELETON_LANGUAGES",
    "SpecialFormat",
    "SpecialSkeletonResult",
    "compact_ipynb",
    "detect_special_format",
    "skeletonize_graphql",
    "skeletonize_lean4",
    "skeletonize_protobuf",
    "skeletonize_special",
    "supports_special_skeleton",
]

_FORMAT_BY_EXTENSION: dict[str, SpecialFormat] = {
    ".ipynb": "Jupyter",
    ".lean": "Lean",
    ".proto": "Protobuf",
    ".graphql": "GraphQL",
    ".gql": "GraphQL",
    ".graphqls": "GraphQL",
}

_FORMAT_BY_NAME: dict[str, SpecialFormat] = {
    "jupyter": "Jupyter",
    "jupyter notebook": "Jupyter",
    "ipynb": "Jupyter",
    "lean": "Lean",
    "lean4": "Lean",
    "lean 4": "Lean",
    "protobuf": "Protobuf",
    "protocol buffers": "Protobuf",
    "proto": "Protobuf",
    "proto2": "Protobuf",
    "proto3": "Protobuf",
    "graphql": "GraphQL",
    "gql": "GraphQL",
}

_KERNEL_TO_SKELETON_LANG: dict[str, str] = {
    "python": "Python",
    "python3": "Python",
    "py": "Python",
    "ipython": "Python",
    "typescript": "TypeScript",
    "ts": "TypeScript",
    "tsx": "TypeScript",
    "deno": "TypeScript",
    "javascript": "JavaScript",
    "js": "JavaScript",
    "jsx": "JavaScript",
    "node": "JavaScript",
    "rust": "Rust",
    "go": "Go",
    "golang": "Go",
    "c#": "C#",
    "csharp": "C#",
    "dotnet": "C#",
    "java": "Java",
    "kotlin": "Kotlin",
    "swift": "Swift",
    "c": "C",
    "c++": "C++",
    "cpp": "C++",
    "cxx": "C++",
    "lean": "Lean",
    "lean4": "Lean",
    "lean 4": "Lean",
}

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07")
_PY_BLOCK_DEF_RE = re.compile(r"(?m)^[ \t]*(?:async[ \t]+def|def|class)\b")
_LEAN_BLOCK_DEF_RE = re.compile(r"(?m)^[ \t]*(?:theorem|lemma|def|instance|example)\b")

_BULKY_MIME_PREFIXES: tuple[str, ...] = (
    "image/",
    "audio/",
    "video/",
    "application/vnd.",
)
_BULKY_MIME_EXACT: frozenset[str] = frozenset(
    {
        "text/html",
        "application/javascript",
        "application/pdf",
        "application/octet-stream",
    }
)


@dataclass(slots=True)
class SpecialSkeletonResult:
    """Output of skeletonizing a notebook, formal proof, or schema file."""

    content: str
    format_name: str
    supported: bool
    original_tokens: int
    skeleton_tokens: int

    @property
    def saved_tokens(self) -> int:
        """Number of tokens saved by skeletonization."""
        return max(0, self.original_tokens - self.skeleton_tokens)

    @property
    def compression_ratio(self) -> float:
        """Fraction of tokens removed (0.0 to 1.0)."""
        if self.original_tokens <= 0:
            return 0.0
        return max(0.0, 1.0 - (self.skeleton_tokens / self.original_tokens))


def detect_special_format(
    file_path: str = "",
    language: str | None = None,
) -> SpecialFormat | None:
    """Resolve canonical special skeleton format from language name or file path."""
    for candidate in (language or "", file_path):
        raw = candidate.strip()
        if not raw:
            continue
        lowered = raw.lower()
        if lowered in _FORMAT_BY_NAME:
            return _FORMAT_BY_NAME[lowered]
        if lowered in _FORMAT_BY_EXTENSION:
            return _FORMAT_BY_EXTENSION[lowered]
        base = lowered.replace("\\", "/").rsplit("/", 1)[-1]
        dot_idx = base.rfind(".")
        if dot_idx != -1:
            ext = base[dot_idx:]
            if ext in _FORMAT_BY_EXTENSION:
                return _FORMAT_BY_EXTENSION[ext]
    return None


def supports_special_skeleton(language_or_path: str) -> bool:
    """Return True if `language_or_path` maps to Jupyter, Lean 4, Protobuf, or GraphQL."""
    if not language_or_path:
        return False
    return detect_special_format(file_path=language_or_path, language=language_or_path) is not None


# ---------------------------------------------------------------------------
# 1. Jupyter Notebook (.ipynb) Literate Compactor
# ---------------------------------------------------------------------------


def _format_byte_size(num_bytes: int) -> str:
    if num_bytes >= 1_048_576:
        return f"{num_bytes / 1_048_576:.1f} MB"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes} B"


def _join_ipynb_lines(raw: Any) -> str:
    """Join Jupyter `source` or `text` payloads (either str or list of lines)."""
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    if isinstance(raw, list):
        if not raw:
            return ""
        parts: list[str] = []
        last_idx = len(raw) - 1
        for idx, item in enumerate(raw):
            piece = item if isinstance(item, str) else str(item)
            if idx < last_idx and not piece.endswith(("\n", "\r")):
                parts.append(piece + "\n")
            else:
                parts.append(piece)
        return "".join(parts)
    if isinstance(raw, dict):
        return json.dumps(raw, ensure_ascii=False, separators=(",", ":"))
    return str(raw)


def _payload_byte_size(raw: Any) -> int:
    """Measure UTF-8 byte footprint of a MIME payload value inside `.ipynb`."""
    if raw is None:
        return 0
    if isinstance(raw, str):
        return len(raw.encode("utf-8"))
    if isinstance(raw, list):
        total = 0
        for item in raw:
            if isinstance(item, str):
                total += len(item.encode("utf-8"))
            else:
                total += len(str(item).encode("utf-8"))
        return total
    return len(json.dumps(raw, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def _clean_output_text(text: str, *, redact: bool, file_path: str) -> str:
    cleaned = _ANSI_ESCAPE_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")
    if redact and cleaned:
        cleaned = redact_secrets(cleaned, file_path=file_path).text
    return cleaned


def _preview_lines(lines: list[str], *, max_lines: int = 2, max_chars: int = 120) -> str:
    non_empty = [re.sub(r"\s+", " ", ln.strip()) for ln in lines if ln.strip()]
    if not non_empty:
        return ""
    picked = non_empty[:max_lines]
    joined = " | ".join(picked)
    if len(lines) > max_lines or len(non_empty) > max_lines:
        if len(joined) + 3 <= max_chars:
            joined = f"{joined}..."
    if len(joined) > max_chars:
        return joined[: max_chars - 3].rstrip() + "..."
    return joined


def _is_bulky_mime(mime: str) -> bool:
    low = mime.lower().strip()
    return low in _BULKY_MIME_EXACT or low.startswith(_BULKY_MIME_PREFIXES)


def _summarize_cell_outputs(
    outputs: list[Any],
    *,
    redact: bool,
    file_path: str,
    max_outputs: int = 8,
) -> list[str]:
    """Convert Jupyter cell outputs into concise 1-line `# [output: ...]` summaries."""
    summaries: list[str] = []
    omitted_extra = 0

    for out in outputs:
        if not isinstance(out, dict):
            continue
        if len(summaries) >= max_outputs:
            omitted_extra += 1
            continue

        out_type = str(out.get("output_type", "")).strip()

        if out_type == "stream":
            stream_name = str(out.get("name", "stdout")).strip() or "stdout"
            raw_text = _join_ipynb_lines(out.get("text", ""))
            clean_text = _clean_output_text(raw_text, redact=redact, file_path=file_path)
            lines = clean_text.splitlines()
            if not lines:
                continue
            unit = "line" if len(lines) == 1 else "lines"
            preview = _preview_lines(lines, max_lines=2, max_chars=120)
            if preview:
                summaries.append(f"# [output: stream {stream_name} ({len(lines)} {unit}): {preview}]")
            else:
                summaries.append(f"# [output: stream {stream_name} ({len(lines)} {unit})]")

        elif out_type == "error":
            ename = _clean_output_text(
                str(out.get("ename", "Error")).strip() or "Error",
                redact=redact,
                file_path=file_path,
            )
            evalue = _clean_output_text(
                str(out.get("evalue", "")).strip(),
                redact=redact,
                file_path=file_path,
            )
            if not evalue and isinstance(out.get("traceback"), list):
                tb_text = _clean_output_text(
                    _join_ipynb_lines(out["traceback"]),
                    redact=redact,
                    file_path=file_path,
                )
                tb_lines = [ln.strip() for ln in tb_text.splitlines() if ln.strip()]
                if tb_lines:
                    evalue = tb_lines[-1]

            evalue_one_line = re.sub(r"\s+", " ", evalue).strip()
            if len(evalue_one_line) > 160:
                evalue_one_line = evalue_one_line[:157].rstrip() + "..."
            if evalue_one_line:
                summaries.append(f"# [output: error {ename}: {evalue_one_line}]")
            else:
                summaries.append(f"# [output: error {ename}]")

        elif out_type in ("display_data", "execute_result"):
            data = out.get("data")
            if not isinstance(data, dict) or not data:
                continue

            emitted_image = False
            emitted_any_for_item = False

            for mime_key, payload in data.items():
                mime = str(mime_key).strip()
                if _is_bulky_mime(mime):
                    b_size = _payload_byte_size(payload)
                    summaries.append(f"# [output: {mime} ({_format_byte_size(b_size)} omitted)]")
                    emitted_any_for_item = True
                    if mime.lower().startswith("image/"):
                        emitted_image = True

            if "text/plain" in data:
                plain_raw = _join_ipynb_lines(data["text/plain"])
                plain_clean = _clean_output_text(plain_raw, redact=redact, file_path=file_path).strip()
                if plain_clean:
                    is_figure_placeholder = plain_clean.startswith(
                        ("<Figure size ", "<matplotlib.")
                    )
                    if not (emitted_image and is_figure_placeholder):
                        p_lines = plain_clean.splitlines()
                        preview = _preview_lines(p_lines, max_lines=2, max_chars=120)
                        if len(p_lines) <= 1:
                            summaries.append(f"# [output: text/plain: {preview}]")
                        else:
                            summaries.append(
                                f"# [output: text/plain ({len(p_lines)} lines): {preview}]"
                            )
                        emitted_any_for_item = True

            if not emitted_any_for_item and "application/json" in data:
                json_text = _clean_output_text(
                    _join_ipynb_lines(data["application/json"]),
                    redact=redact,
                    file_path=file_path,
                )
                preview = _preview_lines(json_text.splitlines(), max_lines=1, max_chars=120)
                summaries.append(f"# [output: application/json: {preview}]")

    if omitted_extra > 0:
        summaries.append(f"# [output: ... (+{omitted_extra} more outputs omitted)]")

    return summaries


def _detect_notebook_kernel_language(nb: dict[str, Any]) -> str:
    metadata = nb.get("metadata")
    if isinstance(metadata, dict):
        kernelspec = metadata.get("kernelspec")
        if isinstance(kernelspec, dict):
            ks_lang = kernelspec.get("language")
            if isinstance(ks_lang, str) and ks_lang.strip():
                return ks_lang.strip().lower()
        lang_info = metadata.get("language_info")
        if isinstance(lang_info, dict):
            li_name = lang_info.get("name")
            if isinstance(li_name, str) and li_name.strip():
                return li_name.strip().lower()
    return "python"


def _skeletonize_notebook_code_cell(code_text: str, kernel_lang: str) -> str:
    """Skeletonize large code cells while keeping short setup/import cells readable."""
    skel_lang = _KERNEL_TO_SKELETON_LANG.get(kernel_lang.lower())
    if skel_lang is None:
        return code_text

    non_empty = [
        ln
        for ln in code_text.splitlines()
        if ln.strip() and not ln.lstrip().startswith(("#", "//"))
    ]

    if skel_lang == "Python":
        has_block = bool(_PY_BLOCK_DEF_RE.search(code_text))
        if not has_block and len(non_empty) <= 8 and len(code_text) <= 320:
            return code_text

        magic_lines: list[str] = []
        py_lines: list[str] = []
        for ln in code_text.splitlines():
            stripped = ln.lstrip()
            if stripped.startswith(("%", "!")):
                if len(magic_lines) < 3:
                    magic_lines.append(ln.rstrip())
            else:
                py_lines.append(ln)

        py_source = "\n".join(py_lines).strip()
        if not py_source:
            return code_text

        res = skeletonize(py_source, language="Python")
        if not res.supported or not res.content.strip():
            return code_text

        compacted = res.content.rstrip()
        if magic_lines:
            compacted = "\n".join([*magic_lines, compacted])
        return compacted if len(compacted) < len(code_text) else code_text

    if skel_lang == "Lean":
        has_block = bool(_LEAN_BLOCK_DEF_RE.search(code_text))
        if not has_block and len(non_empty) <= 8 and len(code_text) <= 320:
            return code_text
        compacted = skeletonize_lean4(code_text, redact=False).rstrip()
        return compacted if compacted and len(compacted) < len(code_text) else code_text

    # Brace languages (TypeScript, JavaScript, Rust, Go, C#, Java, etc.)
    if "{" not in code_text and len(non_empty) <= 8 and len(code_text) <= 320:
        return code_text

    res = skeletonize(code_text, language=skel_lang)
    if not res.supported or not res.content.strip():
        return code_text
    compacted = res.content.rstrip()
    return compacted if len(compacted) < len(code_text) else code_text


def _extract_notebook_cells(nb: dict[str, Any]) -> list[dict[str, Any]]:
    if "cells" in nb:
        raw_cells = nb["cells"]
        if not isinstance(raw_cells, list):
            raise JsonLimitExceededError(
                "invalid_json",
                0,
                0,
                "Invalid Jupyter notebook structure: 'cells' must be a JSON array",
            )
        return [c for c in raw_cells if isinstance(c, dict)]

    # Support legacy nbformat v3 `worksheets` array
    if "worksheets" in nb and isinstance(nb["worksheets"], list):
        collected: list[dict[str, Any]] = []
        for ws in nb["worksheets"]:
            if isinstance(ws, dict) and isinstance(ws.get("cells"), list):
                for cell in ws["cells"]:
                    if isinstance(cell, dict):
                        collected.append(cell)
        return collected

    raise JsonLimitExceededError(
        "invalid_json",
        0,
        0,
        "Invalid Jupyter notebook structure: missing 'cells' array",
    )


def compact_ipynb(
    raw: str | bytes,
    *,
    skeleton_code: bool = False,
    redact: bool = True,
    limits: JsonLimits | None = None,
    file_path: str = "<notebook.ipynb>",
) -> str:
    """Parse a `.ipynb` notebook with bounded JSON safety and render compact `# %%` cells."""
    eff_limits = limits if limits is not None else DEFAULT_NOTEBOOK_JSON_LIMITS
    parsed = parse_json_bounded(raw, eff_limits)
    if not isinstance(parsed, dict):
        raise JsonLimitExceededError(
            "invalid_json",
            0,
            0,
            f"Invalid Jupyter notebook structure: expected JSON object, got {type(parsed).__name__}",
        )

    cells = _extract_notebook_cells(parsed)
    kernel_lang = _detect_notebook_kernel_language(parsed)

    blocks: list[str] = [f"# [notebook: language={kernel_lang}, cells={len(cells)}]"]

    for idx, cell in enumerate(cells, start=1):
        cell_type = str(cell.get("cell_type", "code")).strip().lower()
        # Legacy v3 "input" fallback alongside v4 "source"
        raw_source = cell.get("source") if "source" in cell else cell.get("input", "")
        source_text = _join_ipynb_lines(raw_source).replace("\r\n", "\n").rstrip()

        if redact and source_text:
            source_text = redact_secrets(source_text, file_path=file_path).text

        if cell_type == "heading":
            level_raw = cell.get("level", 1)
            level = level_raw if isinstance(level_raw, int) and 1 <= level_raw <= 6 else 1
            heading_prefix = "#" * level
            cell_lines = [
                "# %% [markdown]",
                f"{heading_prefix} {source_text}".rstrip(),
            ]
            blocks.append("\n".join(cell_lines))
            continue

        if cell_type == "markdown":
            cell_lines = ["# %% [markdown]"]
            if source_text:
                cell_lines.append(source_text)
            attachments = cell.get("attachments")
            if isinstance(attachments, dict) and attachments:
                for att_name, att_mimes in attachments.items():
                    if isinstance(att_mimes, dict):
                        for mime_k, b64_val in att_mimes.items():
                            b_sz = _payload_byte_size(b64_val)
                            cell_lines.append(
                                f"# [attachment: {att_name} ({mime_k}, {_format_byte_size(b_sz)} omitted)]"
                            )
            blocks.append("\n".join(cell_lines))
            continue

        if cell_type == "raw":
            cell_lines = [f"# %% [raw] (cell {idx})"]
            if source_text:
                cell_lines.append(source_text)
            blocks.append("\n".join(cell_lines))
            continue

        # Code cell
        code_body = source_text
        if skeleton_code and code_body:
            code_body = _skeletonize_notebook_code_cell(code_body, kernel_lang)

        cell_lines = [f"# %% [code] (cell {idx})"]
        if code_body:
            cell_lines.append(code_body)

        raw_outputs = cell.get("outputs")
        if isinstance(raw_outputs, list) and raw_outputs:
            output_summaries = _summarize_cell_outputs(
                raw_outputs,
                redact=redact,
                file_path=file_path,
            )
            cell_lines.extend(output_summaries)

        blocks.append("\n".join(cell_lines))

    return "\n\n".join(blocks) + "\n"


# ---------------------------------------------------------------------------
# 2. Lean 4 Formal Mathematics & Proof Skeletonizer (.lean)
# ---------------------------------------------------------------------------

_LEAN_MODIFIERS: frozenset[str] = frozenset(
    {
        "private",
        "protected",
        "noncomputable",
        "unsafe",
        "partial",
        "scoped",
        "local",
        "nonrec",
    }
)

_LEAN_PROOF_OR_VALUE_KWS: frozenset[str] = frozenset(
    {
        "theorem",
        "lemma",
        "example",
        "def",
        "abbrev",
        "instance",
        "opaque",
    }
)

_LEAN_THEOREM_LIKE_KWS: frozenset[str] = frozenset(
    {"theorem", "lemma", "example"}
)

_LEAN_TOP_COMMAND_KWS: frozenset[str] = (
    _LEAN_PROOF_OR_VALUE_KWS
    | _LEAN_MODIFIERS
    | frozenset(
        {
            "import",
            "public",
            "open",
            "universe",
            "universes",
            "variable",
            "variables",
            "namespace",
            "section",
            "mutual",
            "end",
            "export",
            "attribute",
            "set_option",
            "notation",
            "prefix",
            "infix",
            "infixl",
            "infixr",
            "postfix",
            "syntax",
            "elab",
            "macro",
            "macro_rules",
            "structure",
            "class",
            "inductive",
            "axiom",
            "constant",
            "deriving",
        }
    )
)


@dataclass(slots=True)
class _LeanDocSegment:
    indent: int
    text: str


@dataclass(slots=True)
class _LeanCodeLine:
    indent: int
    raw: str
    stripped: str


_LeanSegment = _LeanDocSegment | _LeanCodeLine | None


def _is_lean_ident_char(ch: str) -> bool:
    if ch.isalnum() or ch in ("_", "'", "?"):
        return True
    code = ord(ch)
    # Subscripts, superscripts, Greek/math identifiers, primes (exclude binders/arrows/operators)
    if ch in ("(", ")", "[", "]", "{", "}", "⦃", "⦄", "«", "»", ":", ",", ";", ".", "=", "|"):
        return False
    if ch in ("∀", "∃", "→", "←", "↔", "↦", "⊢", "⊨", "∧", "∨", "¬", "≤", "≥", "≠", "∈", "∉", "⊆", "⊂", "⟪", "⟫", "⟨", "⟩"):
        return False
    return code >= 0x80 and ch.isalpha()


def _line_indent(line: str) -> int:
    expanded = line.expandtabs(2)
    return len(expanded) - len(expanded.lstrip(" "))


def _advance_lean_char_literal(src: str, idx: int) -> int | None:
    """If `src[idx]` starts a Lean 4 `Char` literal `'c'` (not an identifier prime), return end."""
    n = len(src)
    if idx + 2 >= n or src[idx] != "'":
        return None
    if idx > 0 and _is_lean_ident_char(src[idx - 1]):
        return None
    if src[idx + 1] == "\\":
        j = idx + 2
        while j < n and j <= idx + 8 and src[j] != "\n":
            if src[j] == "'":
                return j + 1
            j += 1
        return None
    if src[idx + 1] not in ("'", "\n") and src[idx + 2] == "'":
        return idx + 3
    return None


def _advance_lean_string_or_guillemet(src: str, idx: int) -> int:
    """Advance past `"..."` string or `«...»` escaped identifier in Lean 4."""
    n = len(src)
    ch = src[idx]
    if ch == "«":
        end = src.find("»", idx + 1)
        return n if end == -1 else end + 1
    j = idx + 1
    while j < n:
        c = src[j]
        if c == "\\":
            j += 2
            continue
        if c == '"':
            return j + 1
        j += 1
    return n


def _lex_lean_segments(source: str) -> list[_LeanSegment]:
    """Strip non-doc comments (`--` and `/- ... -/`) while isolating `/-- ... -/` & `/-! ... -/`."""
    src = source.replace("\r\n", "\n").replace("\r", "\n")
    n = len(src)
    segments: list[_LeanSegment] = []
    line_buf: list[str] = []
    had_code_on_line = False
    had_comment_on_line = False

    def _flush_line() -> None:
        nonlocal had_code_on_line, had_comment_on_line
        raw_line = "".join(line_buf).rstrip(" \t")
        line_buf.clear()
        if raw_line.strip():
            segments.append(
                _LeanCodeLine(
                    indent=_line_indent(raw_line),
                    raw=raw_line,
                    stripped=raw_line.lstrip(" \t"),
                )
            )
        elif not had_comment_on_line:
            if segments and segments[-1] is not None:
                segments.append(None)
        had_code_on_line = False
        had_comment_on_line = False

    i = 0
    while i < n:
        ch = src[i]

        if ch == "\n":
            _flush_line()
            i += 1
            continue

        # Line comment `-- ...`
        if src.startswith("--", i):
            had_comment_on_line = True
            end_nl = src.find("\n", i + 2)
            i = n if end_nl == -1 else end_nl
            continue

        # Block comment or docstring `/- ... -/` (supports arbitrary nesting)
        if src.startswith("/-", i):
            is_doc = (
                (src.startswith("/--", i) and not src.startswith("/---", i))
                or src.startswith("/-!", i)
            )
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if src.startswith("/-", j):
                    depth += 1
                    j += 2
                elif src.startswith("-/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1

            block_text = src[i:j]
            if is_doc:
                # Determine indentation before `/--` on the current line
                cur_prefix = "".join(line_buf)
                if cur_prefix.strip():
                    _flush_line()
                    doc_indent = 0
                else:
                    doc_indent = _line_indent(cur_prefix)
                    line_buf.clear()
                segments.append(_LeanDocSegment(indent=doc_indent, text=block_text.strip()))
                # Skip trailing horizontal whitespace after `-/` on the same line;
                # if code immediately follows on the same line, preserve `doc_indent`.
                k = j
                while k < n and src[k] in " \t":
                    k += 1
                if k < n and src[k] == "\n":
                    i = k + 1
                    had_code_on_line = False
                    had_comment_on_line = False
                else:
                    if doc_indent > 0:
                        line_buf.append(" " * doc_indent)
                    i = k
            else:
                had_comment_on_line = True
                if had_code_on_line:
                    line_buf.append(" ")
                # If non-doc comment ended at EOL with no prior code, consume up to `\n`
                i = j
            continue

        # Double-quoted string or guillemet identifier
        if ch in ('"', "«"):
            nxt = _advance_lean_string_or_guillemet(src, i)
            line_buf.append(src[i:nxt])
            had_code_on_line = True
            i = nxt
            continue

        # Char literal `'c'` (distinct from identifier prime `x'`)
        if ch == "'":
            char_end = _advance_lean_char_literal(src, i)
            if char_end is not None:
                line_buf.append(src[i:char_end])
                had_code_on_line = True
                i = char_end
                continue

        if ch not in (" ", "\t"):
            had_code_on_line = True
        line_buf.append(ch)
        i += 1

    if line_buf:
        _flush_line()

    while segments and segments[-1] is None:
        segments.pop()
    return segments


def _consume_leading_lean_attr(text: str) -> tuple[str | None, str, bool]:
    """If `text` starts with `@[...]`, return `(attr_prefix, remainder, closed)`."""
    stripped = text.lstrip()
    if not stripped.startswith("@["):
        return None, stripped, True

    n = len(stripped)
    depth = 1
    i = 2
    while i < n and depth > 0:
        ch = stripped[i]
        if ch in ('"', "«"):
            i = _advance_lean_string_or_guillemet(stripped, i)
            continue
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        i += 1

    if depth > 0:
        return stripped, "", False
    return stripped[:i], stripped[i:].lstrip(), True


def _extract_lean_decl_keyword(stripped_line: str) -> tuple[str, int]:
    """Return `(primary_keyword, attr_end_offset)` for a clean Lean 4 code line."""
    cur = stripped_line
    offset = 0
    if cur.startswith("@["):
        attr_part, rest, closed = _consume_leading_lean_attr(cur)
        if not closed or not rest:
            return "@[", len(stripped_line)
        offset = len(stripped_line) - len(rest)
        cur = rest

    if cur.startswith("#"):
        first = cur.split(None, 1)[0]
        return first, offset

    words: list[str] = []
    scan = cur
    while scan:
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_']*)", scan)
        if not m:
            break
        w = m.group(1)
        words.append(w)
        scan = scan[m.end() :].lstrip()
        if w not in _LEAN_MODIFIERS and w not in ("public", "class"):
            break
        if len(words) >= 6:
            break

    if not words:
        return "", offset

    idx = 0
    while idx < len(words) - 1 and words[idx] in _LEAN_MODIFIERS:
        idx += 1

    if words[idx] == "public" and idx + 1 < len(words) and words[idx + 1] == "import":
        return "import", offset
    if words[idx] == "class" and idx + 1 < len(words) and words[idx + 1] == "inductive":
        return "inductive", offset

    return words[idx], offset


def _measure_lean_binder_delta(text: str, start_offset: int = 0) -> int:
    """Measure net binder depth change `( ) [ ] { } ⦃ ⦄` across a clean Lean code snippet."""
    n = len(text)
    i = start_offset
    delta = 0
    while i < n:
        ch = text[i]
        if ch in ('"', "«"):
            i = _advance_lean_string_or_guillemet(text, i)
            continue
        if ch == "'":
            ce = _advance_lean_char_literal(text, i)
            if ce is not None:
                i = ce
                continue
        if ch in ("(", "[", "{", "⦃"):
            delta += 1
        elif ch in (")", "]", "}", "⦄"):
            delta -= 1
        i += 1
    return delta


def _has_top_level_body_starter(text: str, start_offset: int = 0) -> bool:
    """Return True if `text` contains top-level `:=` (not belonging to `let`), `where`, or `|` arm."""
    kind, _pos = _find_lean_body_split(text, start_offset=start_offset)
    return kind is not None


def _find_lean_body_split(
    decl_text: str,
    *,
    start_offset: int = 0,
) -> tuple[Literal["assign", "where", "arms"] | None, int]:
    """Locate the top-level body boundary (`:=`, `where`, or `\n  | ...` equation arms)."""
    n = len(decl_text)
    i = start_offset
    binder_depth = 0
    pending_let_assigns = 0

    while i < n:
        ch = decl_text[i]
        if ch in ('"', "«"):
            i = _advance_lean_string_or_guillemet(decl_text, i)
            continue
        if ch == "'":
            ce = _advance_lean_char_literal(decl_text, i)
            if ce is not None:
                i = ce
                continue

        if ch in ("(", "[", "{", "⦃"):
            binder_depth += 1
            i += 1
            continue
        if ch in (")", "]", "}", "⦄"):
            binder_depth = max(0, binder_depth - 1)
            i += 1
            continue

        if binder_depth == 0:
            # Top-level `:=`
            if decl_text.startswith(":=", i):
                if pending_let_assigns > 0:
                    pending_let_assigns -= 1
                    i += 2
                    continue
                return "assign", i

            # Newline followed by indented `| pat => ...` pattern-matching arm
            if ch == "\n":
                k = i + 1
                while k < n and decl_text[k] in " \t":
                    k += 1
                if (
                    k < n
                    and decl_text[k] == "|"
                    and not decl_text.startswith("||", k)
                    and not decl_text.startswith("|>", k)
                ):
                    return "arms", i

            # Identifier check for `let` or `where`
            if _is_lean_ident_char(ch) and (i == 0 or not _is_lean_ident_char(decl_text[i - 1])):
                j = i + 1
                while j < n and _is_lean_ident_char(decl_text[j]):
                    j += 1
                word = decl_text[i:j]
                if word == "let":
                    pending_let_assigns += 1
                elif word == "where":
                    return "where", i
                i = j
                continue

        i += 1

    return None, -1


def _find_lean_where_header_split(decl_text: str, start_offset: int = 0) -> int:
    """Return index immediately after top-level `where` keyword, or -1 if absent."""
    n = len(decl_text)
    i = start_offset
    binder_depth = 0
    while i < n:
        ch = decl_text[i]
        if ch in ('"', "«"):
            i = _advance_lean_string_or_guillemet(decl_text, i)
            continue
        if ch == "'":
            ce = _advance_lean_char_literal(decl_text, i)
            if ce is not None:
                i = ce
                continue
        if ch in ("(", "[", "{", "⦃"):
            binder_depth += 1
            i += 1
            continue
        if ch in (")", "]", "}", "⦄"):
            binder_depth = max(0, binder_depth - 1)
            i += 1
            continue
        if binder_depth == 0 and _is_lean_ident_char(ch) and (
            i == 0 or not _is_lean_ident_char(decl_text[i - 1])
        ):
            j = i + 1
            while j < n and _is_lean_ident_char(decl_text[j]):
                j += 1
            if decl_text[i:j] == "where":
                return j
            i = j
            continue
        i += 1
    return -1


def _is_new_top_level_lean_item(stripped: str) -> bool:
    if stripped.startswith(("@[", "#")):
        return True
    kw, _ = _extract_lean_decl_keyword(stripped)
    return kw in _LEAN_TOP_COMMAND_KWS


def _collapse_lean_decl_text(decl_text: str, kw: str, *, attr_offset: int = 0) -> str:
    """Collapse a Lean 4 theorem/lemma/def/abbrev/instance/opaque body while preserving full signature."""
    split_kind, pos = _find_lean_body_split(decl_text, start_offset=attr_offset)
    if split_kind is None:
        return decl_text.rstrip()

    sig = decl_text[:pos].rstrip()

    if split_kind == "where":
        if kw in _LEAN_THEOREM_LIKE_KWS or kw == "instance":
            return f"{sig} := by sorry"
        return f"{sig} := ..."

    if split_kind == "arms":
        if kw in _LEAN_THEOREM_LIKE_KWS:
            return f"{sig} := by sorry"
        return f"{sig} := ..."

    # split_kind == "assign" (`:=`)
    rhs = decl_text[pos + 2 :].strip()
    if re.match(r"^by(?:\b|$)", rhs):
        return f"{sig} := by sorry"

    if kw in _LEAN_THEOREM_LIKE_KWS:
        if "\n" in rhs or len(rhs) > 36:
            return f"{sig} := by sorry"
        return f"{sig} := {rhs}" if rhs else f"{sig} := by sorry"

    # `def`, `abbrev`, `instance`, `opaque`: keep short 1-line definitions intact
    if "\n" not in rhs and len(rhs) <= 64 and not re.search(r"\bwhere\b", rhs):
        return f"{sig} := {rhs}" if rhs else f"{sig} := ..."
    return f"{sig} := ..."


def _collect_decl_block(
    segments: list[_LeanSegment],
    start_idx: int,
    decl_indent: int,
    attr_offset: int,
) -> tuple[str, int]:
    """Collect all lines belonging to a Lean 4 proof/value declaration starting at `start_idx`."""
    first = segments[start_idx]
    assert isinstance(first, _LeanCodeLine)

    lines: list[str] = [first.raw]
    binder_depth = max(0, _measure_lean_binder_delta(first.raw, first.indent + attr_offset))
    body_started = _has_top_level_body_starter("\n".join(lines), first.indent + attr_offset)

    n = len(segments)
    j = start_idx + 1
    while j < n:
        seg = segments[j]
        if seg is None:
            # Look ahead past blank lines to see if indented body continues
            k = j + 1
            while k < n and segments[k] is None:
                k += 1
            if k >= n:
                break
            nxt = segments[k]
            if isinstance(nxt, _LeanDocSegment):
                if nxt.indent <= decl_indent:
                    break
                j = k
                continue
            assert isinstance(nxt, _LeanCodeLine)
            if nxt.indent > decl_indent:
                j = k
                continue
            if nxt.indent == decl_indent and re.match(r"^where(?:\b|$)", nxt.stripped):
                j = k
                continue
            break

        if isinstance(seg, _LeanDocSegment):
            if seg.indent <= decl_indent:
                break
            # Indented docstring inside a local `where` helper block
            j += 1
            continue

        # seg is _LeanCodeLine
        if seg.indent < decl_indent and binder_depth == 0:
            break

        if seg.indent == decl_indent and binder_depth == 0:
            if re.match(r"^where(?:\b|$)", seg.stripped):
                lines.append(seg.raw)
                body_started = True
                j += 1
                continue
            if re.match(r"^deriving(?:\b|$)", seg.stripped):
                break
            if body_started or _is_new_top_level_lean_item(seg.stripped):
                break

        lines.append(seg.raw)
        binder_depth = max(0, binder_depth + _measure_lean_binder_delta(seg.raw))
        if not body_started and binder_depth == 0:
            body_started = _has_top_level_body_starter(
                "\n".join(lines), first.indent + attr_offset
            )
        j += 1

    return "\n".join(lines), j


def _emit_structure_or_class(
    segments: list[_LeanSegment],
    start_idx: int,
    struct_indent: int,
    attr_offset: int,
) -> tuple[list[str], int]:
    """Preserve `structure`/`class` headers & fields while collapsing embedded default tactic proofs."""
    first = segments[start_idx]
    assert isinstance(first, _LeanCodeLine)
    n = len(segments)

    # 1. Collect header up through `where` (or end of single/multi-line header without `where`)
    header_lines: list[str] = [first.raw]
    binder_depth = max(0, _measure_lean_binder_delta(first.raw, first.indent + attr_offset))
    j = start_idx + 1

    while (
        _find_lean_where_header_split("\n".join(header_lines), first.indent + attr_offset) == -1
        and j < n
    ):
        seg = segments[j]
        if seg is None or isinstance(seg, _LeanDocSegment):
            if binder_depth == 0:
                break
            j += 1
            continue
        if seg.indent <= struct_indent and binder_depth == 0:
            if not seg.stripped.startswith(("extends", ":", "(", "{", "[", "⦃", "where")):
                break
        header_lines.append(seg.raw)
        binder_depth = max(0, binder_depth + _measure_lean_binder_delta(seg.raw))
        j += 1

    header_joined = "\n".join(header_lines)
    where_end = _find_lean_where_header_split(header_joined, first.indent + attr_offset)

    out_lines: list[str] = []
    inline_after_where = ""
    if where_end != -1:
        before_after = header_joined[:where_end].rstrip()
        inline_after_where = header_joined[where_end:].strip()
        out_lines.append(before_after)
    else:
        out_lines.append(header_joined.rstrip())
        return out_lines, j

    if inline_after_where:
        field_indent_str = " " * (struct_indent + 2)
        out_lines.append(
            _collapse_lean_decl_text(f"{field_indent_str}{inline_after_where}", "def")
        )

    # 2. Walk indented fields inside `structure` / `class`
    while j < n:
        seg = segments[j]
        if seg is None:
            k = j + 1
            while k < n and segments[k] is None:
                k += 1
            if k >= n:
                break
            nxt = segments[k]
            nxt_indent = nxt.indent
            if nxt_indent <= struct_indent:
                break
            j = k
            continue

        if seg.indent <= struct_indent:
            if isinstance(seg, _LeanCodeLine) and re.match(r"^deriving(?:\b|$)", seg.stripped):
                out_lines.append(seg.raw)
                j += 1
            break

        if isinstance(seg, _LeanDocSegment):
            out_lines.append(_indent_multiline_doc(seg.text, seg.indent))
            j += 1
            continue

        # Field or constructor rename inside structure/class
        if re.match(r"^deriving(?:\b|$)", seg.stripped):
            out_lines.append(seg.raw)
            j += 1
            continue

        field_indent = seg.indent
        field_lines = [seg.raw]
        f_binder = max(0, _measure_lean_binder_delta(seg.raw))
        j += 1
        while j < n:
            sub = segments[j]
            if sub is None:
                k = j + 1
                while k < n and segments[k] is None:
                    k += 1
                if k < n and segments[k] is not None and segments[k].indent > field_indent:
                    j = k
                    continue
                break
            if isinstance(sub, _LeanDocSegment):
                if sub.indent <= field_indent:
                    break
                j += 1
                continue
            if sub.indent > field_indent or f_binder > 0:
                field_lines.append(sub.raw)
                f_binder = max(0, f_binder + _measure_lean_binder_delta(sub.raw))
                j += 1
                continue
            break

        field_joined = "\n".join(field_lines)
        out_lines.append(_collapse_lean_decl_text(field_joined, "def"))

    return out_lines, j


def _indent_multiline_doc(doc_text: str, indent: int) -> str:
    pad = " " * indent
    raw_lines = doc_text.splitlines()
    if not raw_lines:
        return ""
    if len(raw_lines) == 1:
        return f"{pad}{raw_lines[0]}"
    out = [f"{pad}{raw_lines[0]}"]
    for ln in raw_lines[1:]:
        if ln.startswith(pad) or not ln.strip():
            out.append(ln)
        else:
            out.append(f"{pad}{ln.lstrip()}" if indent > 0 else ln)
    return "\n".join(out)


def skeletonize_lean4(
    source: str,
    *,
    redact: bool = False,
    file_path: str = "<proof.lean>",
) -> str:
    """Skeletonize a Lean 4 file, preserving imports, docstrings, types, and theorem signatures."""
    if not source.strip():
        return source

    work_src = redact_secrets(source, file_path=file_path).text if redact else source
    segments = _lex_lean_segments(work_src)
    if not segments:
        return ""

    out: list[str] = []
    i = 0
    n = len(segments)

    while i < n:
        seg = segments[i]
        if seg is None:
            if out and out[-1] != "":
                out.append("")
            i += 1
            continue

        if isinstance(seg, _LeanDocSegment):
            out.append(_indent_multiline_doc(seg.text, seg.indent))
            i += 1
            continue

        # Multi-line standalone `@[...]` attribute block
        if seg.stripped.startswith("@["):
            _attr, _rest, closed = _consume_leading_lean_attr(seg.stripped)
            if not closed:
                attr_lines = [seg.raw]
                j = i + 1
                combined = seg.stripped
                while j < n:
                    s2 = segments[j]
                    if isinstance(s2, _LeanCodeLine):
                        attr_lines.append(s2.raw)
                        combined = combined + "\n" + s2.stripped
                        _, post_attr, now_closed = _consume_leading_lean_attr(combined)
                        if now_closed:
                            if not post_attr:
                                out.extend(attr_lines)
                                i = j + 1
                            else:
                                # Attribute closed and declaration started on line `j`
                                out.extend(attr_lines[:-1])
                                segments[j] = _LeanCodeLine(
                                    indent=seg.indent,
                                    raw=(" " * seg.indent) + s2.stripped,
                                    stripped=s2.stripped,
                                )
                                i = j
                            break
                    j += 1
                else:
                    out.extend(attr_lines)
                    i = j
                continue

        kw, attr_offset = _extract_lean_decl_keyword(seg.stripped)

        if kw == "@[":
            out.append(seg.raw)
            i += 1
            continue

        if kw in _LEAN_PROOF_OR_VALUE_KWS:
            decl_text, nxt_i = _collect_decl_block(segments, i, seg.indent, attr_offset)
            out.append(_collapse_lean_decl_text(decl_text, kw, attr_offset=seg.indent + attr_offset))
            i = nxt_i
            continue

        if kw in ("structure", "class"):
            struct_lines, nxt_i = _emit_structure_or_class(
                segments, i, seg.indent, attr_offset
            )
            out.extend(struct_lines)
            i = nxt_i
            continue

        if kw in ("elab", "macro"):
            decl_text, nxt_i = _collect_decl_block(segments, i, seg.indent, attr_offset)
            if "\n" in decl_text and "=>" in decl_text:
                arrow_idx = decl_text.find("=>")
                out.append(f"{decl_text[:arrow_idx].rstrip()} => ...")
            else:
                out.append(decl_text.rstrip())
            i = nxt_i
            continue

        # Preserved verbatim: `import`, `open`, `variable`, `universe`, `namespace`,
        # `section`, `mutual`, `end`, `inductive`, `axiom`, `constant`, `attribute`,
        # `notation`, `syntax`, `deriving`, etc.
        out.append(seg.raw)
        i += 1

    while out and out[-1] == "":
        out.pop()
    if not out:
        return ""
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# 3A. Protocol Buffers (.proto) Schema Skeletonizer
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _ProtoStmt:
    text: str


@dataclass(slots=True)
class _ProtoBlock:
    header: str
    body: str


_ProtoNode = _ProtoStmt | _ProtoBlock


def _advance_proto_string(src: str, idx: int) -> int:
    quote = src[idx]
    n = len(src)
    j = idx + 1
    while j < n:
        ch = src[j]
        if ch == "\\":
            j += 2
            continue
        if ch == quote:
            return j + 1
        j += 1
    return n


def _strip_proto_comments(source: str) -> str:
    """Strip `// ...` and `/* ... */` comments from `.proto` source while preserving strings."""
    n = len(source)
    out: list[str] = []
    i = 0
    while i < n:
        ch = source[i]
        if ch in ('"', "'"):
            nxt = _advance_proto_string(source, i)
            out.append(source[i:nxt])
            i = nxt
            continue
        if source.startswith("//", i):
            nl = source.find("\n", i + 2)
            i = n if nl == -1 else nl
            continue
        if source.startswith("/*", i):
            end = source.find("*/", i + 2)
            out.append(" ")
            i = n if end == -1 else end + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _parse_proto_level(src: str) -> list[_ProtoNode]:
    """Parse one brace level of comment-stripped `.proto` text into statements and blocks."""
    nodes: list[_ProtoNode] = []
    buf: list[str] = []
    paren_depth = 0
    bracket_depth = 0
    i = 0
    n = len(src)

    while i < n:
        ch = src[i]
        if ch in ('"', "'"):
            nxt = _advance_proto_string(src, i)
            buf.append(src[i:nxt])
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
            header_preview = re.sub(r"\s+", " ", "".join(buf)).strip()
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                c2 = src[j]
                if c2 in ('"', "'"):
                    j = _advance_proto_string(src, j)
                    continue
                if c2 == "{":
                    depth += 1
                elif c2 == "}":
                    depth -= 1
                j += 1

            inner = src[i + 1 : j - 1] if depth == 0 else src[i + 1 : j]
            # Consume optional trailing `;` after `}`
            k = j
            while k < n and src[k] in " \t\r\n":
                k += 1
            if k < n and src[k] == ";":
                j = k + 1

            # `option (...) = { ... };` has `=` before `{` and is a statement, not a type block
            first_word = header_preview.split(None, 1)[0] if header_preview else ""
            if first_word == "option" or "=" in header_preview:
                buf.clear()
                nodes.append(_ProtoStmt(text=f"{header_preview} {{ ... }};"))
            else:
                buf.clear()
                nodes.append(_ProtoBlock(header=header_preview, body=inner))
            i = j
            continue

        if ch == ";" and paren_depth == 0 and bracket_depth == 0:
            stmt = re.sub(r"\s+", " ", "".join(buf)).strip()
            buf.clear()
            if stmt:
                nodes.append(_ProtoStmt(text=f"{stmt};"))
            i += 1
            continue

        buf.append(ch)
        i += 1

    tail = re.sub(r"\s+", " ", "".join(buf)).strip()
    if tail:
        nodes.append(_ProtoStmt(text=tail))
    return nodes


def _strip_proto_field_options(stmt_text: str) -> str:
    """Remove trailing `[ ... ]` custom field options before `;` on a `.proto` field."""
    core = stmt_text[:-1].rstrip() if stmt_text.endswith(";") else stmt_text.rstrip()
    if not core.endswith("]"):
        return f"{core};"

    # Walk backward or forward to find the `[` after `= <number>`
    eq_idx = core.find("=")
    if eq_idx == -1:
        return f"{core};"

    i = eq_idx + 1
    n = len(core)
    while i < n:
        ch = core[i]
        if ch in ('"', "'"):
            i = _advance_proto_string(core, i)
            continue
        if ch == "[":
            cleaned = core[:i].rstrip()
            return f"{cleaned};"
        i += 1
    return f"{core};"


def _normalize_proto_rpc_header(header: str) -> str:
    core = header[:-1].rstrip() if header.endswith(";") else header.rstrip()
    core = re.sub(r"\s+", " ", core).strip()
    core = re.sub(r"\(\s+", "(", core)
    core = re.sub(r"\s+\)", ")", core)
    core = re.sub(r"^(rpc\s+[A-Za-z_][A-Za-z0-9_]*)\s+\(", r"\1(", core)
    return f"{core};"


def _emit_proto_message(
    header: str,
    body: str,
    indent: str,
    max_fields: int,
) -> list[str]:
    inner_indent = indent + "  "
    children = _parse_proto_level(body)
    direct_fields: list[str] = []
    nested_blocks: list[list[str]] = []

    for child in children:
        if isinstance(child, _ProtoStmt):
            first_kw = child.text.split(None, 1)[0] if child.text else ""
            if first_kw in ("option", "reserved", "extensions"):
                continue
            direct_fields.append(_strip_proto_field_options(child.text))
        elif isinstance(child, _ProtoBlock):
            kw = child.header.split(None, 1)[0] if child.header else ""
            if kw == "oneof":
                oneof_nodes = _parse_proto_level(child.body)
                oneof_fields = [
                    _strip_proto_field_options(n.text)
                    for n in oneof_nodes
                    if isinstance(n, _ProtoStmt)
                    and (n.text.split(None, 1)[0] if n.text else "") != "option"
                ]
                if oneof_fields:
                    compact_oneof = f"{child.header} {{ {' '.join(oneof_fields[:4])}"
                    if len(oneof_fields) > 4:
                        compact_oneof += f" /* +{len(oneof_fields) - 4} more */"
                    compact_oneof += " }"
                    direct_fields.append(compact_oneof)
            elif kw in ("message", "extend"):
                nested_blocks.append(
                    _emit_proto_message(child.header, child.body, inner_indent, max_fields)
                )
            elif kw == "enum":
                nested_blocks.append(
                    _emit_proto_enum(child.header, child.body, inner_indent, max_fields)
                )

    if not direct_fields and not nested_blocks:
        return [f"{indent}{header} {{}}"]

    lines = [f"{indent}{header} {{"]
    kept_fields = direct_fields[:max_fields]
    for fld in kept_fields:
        lines.append(f"{inner_indent}{fld}")
    if len(direct_fields) > max_fields:
        omitted = len(direct_fields) - max_fields
        lines.append(f"{inner_indent}// ... (+{omitted} more fields)")

    for blk in nested_blocks:
        lines.extend(blk)

    lines.append(f"{indent}}}")
    return lines


def _emit_proto_enum(
    header: str,
    body: str,
    indent: str,
    max_fields: int,
) -> list[str]:
    inner_indent = indent + "  "
    children = _parse_proto_level(body)
    values: list[str] = []
    for child in children:
        if isinstance(child, _ProtoStmt):
            first_kw = child.text.split(None, 1)[0] if child.text else ""
            if first_kw in ("option", "reserved"):
                continue
            values.append(_strip_proto_field_options(child.text))

    if not values:
        return [f"{indent}{header} {{}}"]

    lines = [f"{indent}{header} {{"]
    for val in values[:max_fields]:
        lines.append(f"{inner_indent}{val}")
    if len(values) > max_fields:
        lines.append(f"{inner_indent}// ... (+{len(values) - max_fields} more values)")
    lines.append(f"{indent}}}")
    return lines


def _emit_proto_service(header: str, body: str, indent: str) -> list[str]:
    inner_indent = indent + "  "
    children = _parse_proto_level(body)
    rpcs: list[str] = []
    for child in children:
        if isinstance(child, _ProtoStmt):
            if child.text.startswith("rpc "):
                rpcs.append(_normalize_proto_rpc_header(child.text))
        elif isinstance(child, _ProtoBlock):
            if child.header.startswith("rpc "):
                rpcs.append(_normalize_proto_rpc_header(child.header))

    if not rpcs:
        return [f"{indent}{header} {{}}"]
    lines = [f"{indent}{header} {{"]
    for rpc in rpcs:
        lines.append(f"{inner_indent}{rpc}")
    lines.append(f"{indent}}}")
    return lines


def skeletonize_protobuf(
    source: str,
    *,
    max_fields: int = 12,
    redact: bool = False,
    file_path: str = "<schema.proto>",
) -> str:
    """Skeletonize a Protocol Buffers (`.proto`) schema, capping wide messages and stripping options."""
    if not source.strip():
        return source
    cap = max(1, max_fields)
    work_src = redact_secrets(source, file_path=file_path).text if redact else source
    clean = _strip_proto_comments(work_src)
    nodes = _parse_proto_level(clean)

    header_stmts: list[str] = []
    block_sections: list[str] = []

    for node in nodes:
        if isinstance(node, _ProtoStmt):
            first_kw = node.text.split(None, 1)[0] if node.text else ""
            if first_kw in ("syntax", "edition", "package", "import"):
                header_stmts.append(node.text)
        elif isinstance(node, _ProtoBlock):
            first_kw = node.header.split(None, 1)[0] if node.header else ""
            if first_kw == "service":
                block_sections.append("\n".join(_emit_proto_service(node.header, node.body, "")))
            elif first_kw == "enum":
                block_sections.append(
                    "\n".join(_emit_proto_enum(node.header, node.body, "", cap))
                )
            elif first_kw in ("message", "extend"):
                block_sections.append(
                    "\n".join(_emit_proto_message(node.header, node.body, "", cap))
                )

    pieces: list[str] = []
    if header_stmts:
        pieces.append("\n".join(header_stmts))
    pieces.extend(block_sections)

    if not pieces:
        return work_src
    return "\n\n".join(pieces) + "\n"


# ---------------------------------------------------------------------------
# 3B. GraphQL (.graphql / .gql) Schema Skeletonizer
# ---------------------------------------------------------------------------

_GQL_TOKEN_RE = re.compile(
    r'"""(?:\\.|(?!"\"\")[\s\S])*"""'
    r'|"(?:\\.|[^"\\\n])*"'
    r"|\.\.\."
    r"|[_A-Za-z][_0-9A-Za-z]*"
    r"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?"
    r"|[!$&():=@\[\]{|}]"
)

_GQL_TOP_START_KWS: frozenset[str] = frozenset(
    {
        "schema",
        "scalar",
        "type",
        "interface",
        "union",
        "enum",
        "input",
        "directive",
        "extend",
    }
)


def _strip_graphql_descriptions_and_comments(source: str) -> str:
    """Strip `# ...` comments and GraphQL SDL `\"\"\"...\"\"\"` / `\"...\"` prose descriptions."""
    n = len(source)
    out: list[str] = []
    last_sig = ""
    i = 0

    while i < n:
        ch = source[i]

        if ch == "#":
            nl = source.find("\n", i + 1)
            i = n if nl == -1 else nl
            continue

        if source.startswith('"""', i):
            j = i + 3
            while j < n:
                if source[j] == "\\" and source.startswith('"""', j + 1):
                    j += 4
                    continue
                if source.startswith('"""', j):
                    j += 3
                    break
                j += 1
            if last_sig in ("=", ":", "[", ","):
                out.append('"..."')
                last_sig = '"'
            else:
                out.append("\n")
            i = j
            continue

        if ch == '"':
            j = i + 1
            while j < n:
                c2 = source[j]
                if c2 == "\\":
                    j += 2
                    continue
                if c2 == '"':
                    j += 1
                    break
                if c2 == "\n":
                    break
                j += 1
            literal = source[i:j]
            if last_sig in ("=", ":", "[", ","):
                if len(literal) > 42:
                    out.append('"..."')
                else:
                    out.append(literal)
                last_sig = '"'
            else:
                out.append("\n")
            i = j
            continue

        out.append(ch)
        if not ch.isspace():
            last_sig = ch
        i += 1

    return "".join(out)


def _format_gql_token_slice(tokens: list[str]) -> str:
    """Render a sequence of GraphQL SDL tokens onto a clean, idiomatic single line."""
    if not tokens:
        return ""
    parts: list[str] = []
    paren_depth = 0
    bracket_depth = 0
    prev = ""

    for idx, tok in enumerate(tokens):
        nxt = tokens[idx + 1] if idx + 1 < len(tokens) else ""

        if tok == "(":
            paren_depth += 1
            parts.append("(")
        elif tok == ")":
            paren_depth = max(0, paren_depth - 1)
            parts.append(")")
        elif tok == "[":
            if bracket_depth > 0 and prev != "[":
                parts.append(", [")
            elif prev in (":", "=", "|", "&"):
                parts.append(" [")
            else:
                parts.append("[")
            bracket_depth += 1
        elif tok == "]":
            bracket_depth = max(0, bracket_depth - 1)
            parts.append("]")
        elif tok in ("!", ":"):
            parts.append(tok)
        elif tok == "@":
            parts.append(" @" if parts else "@")
        elif tok in ("=", "|", "&"):
            parts.append(f" {tok} ")
        else:
            if not parts:
                parts.append(tok)
            elif prev in ("(", "[", "@"):
                parts.append(tok)
            elif bracket_depth > 0:
                parts.append(f", {tok}")
            elif prev == ":":
                parts.append(f" {tok}")
            elif prev in ("=", "|", "&"):
                parts.append(tok)
            elif paren_depth > 0 and nxt == ":" and prev not in ("(", ":"):
                # Insert comma separator between adjacent input arguments inside `(...)`
                parts.append(f", {tok}")
            else:
                parts.append(f" {tok}")

        prev = tok

    return re.sub(r" {2,}", " ", "".join(parts)).strip()


def _split_gql_block_items(body_tokens: list[str], *, is_enum: bool) -> list[str]:
    """Split tokens inside a GraphQL `{ ... }` block into individual formatted fields/values."""
    if not body_tokens:
        return []

    items: list[list[str]] = []
    current: list[str] = []
    paren_depth = 0
    bracket_depth = 0
    brace_depth = 0
    prev = ""

    for tok in body_tokens:
        is_ident = bool(tok) and (tok[0].isalpha() or tok[0] == "_")

        if (
            paren_depth == 0
            and bracket_depth == 0
            and brace_depth == 0
            and is_ident
            and current
        ):
            if is_enum:
                if prev != "@":
                    items.append(current)
                    current = []
            else:
                if prev not in (":", "=", "@", "|", "&"):
                    items.append(current)
                    current = []

        current.append(tok)
        if tok == "(":
            paren_depth += 1
        elif tok == ")":
            paren_depth = max(0, paren_depth - 1)
        elif tok == "[":
            bracket_depth += 1
        elif tok == "]":
            bracket_depth = max(0, bracket_depth - 1)
        elif tok == "{":
            brace_depth += 1
        elif tok == "}":
            brace_depth = max(0, brace_depth - 1)
        prev = tok

    if current:
        items.append(current)

    return [_format_gql_token_slice(it) for it in items if it]


def skeletonize_graphql(
    source: str,
    *,
    max_fields: int = 12,
    redact: bool = False,
    file_path: str = "<schema.graphql>",
) -> str:
    """Skeletonize a GraphQL (`.graphql`/`.gql`) schema, stripping descriptions and capping fields."""
    if not source.strip():
        return source

    cap = max(1, max_fields)
    work_src = redact_secrets(source, file_path=file_path).text if redact else source
    stripped = _strip_graphql_descriptions_and_comments(work_src)
    tokens = _GQL_TOKEN_RE.findall(stripped)
    if not tokens:
        return ""

    blocks: list[str] = []
    i = 0
    n = len(tokens)

    while i < n:
        # Collect header tokens up to `{` or next top-level GraphQL declaration start
        header_toks: list[str] = []
        paren_depth = 0
        bracket_depth = 0

        while i < n:
            tok = tokens[i]
            if paren_depth == 0 and bracket_depth == 0:
                if tok == "{":
                    break
                if (
                    header_toks
                    and tok in _GQL_TOP_START_KWS
                    and header_toks[-1] not in ("extend", ":", "=", "|", "&", "@", "on")
                ):
                    break
            header_toks.append(tok)
            if tok == "(":
                paren_depth += 1
            elif tok == ")":
                paren_depth = max(0, paren_depth - 1)
            elif tok == "[":
                bracket_depth += 1
            elif tok == "]":
                bracket_depth = max(0, bracket_depth - 1)
            i += 1

        header_str = _format_gql_token_slice(header_toks)
        if i >= n or tokens[i] != "{":
            if header_str:
                blocks.append(header_str)
            continue

        # Consume `{ ... }` block
        i += 1
        brace_depth = 1
        body_toks: list[str] = []
        while i < n and brace_depth > 0:
            t2 = tokens[i]
            if t2 == "{":
                brace_depth += 1
                body_toks.append(t2)
            elif t2 == "}":
                brace_depth -= 1
                if brace_depth > 0:
                    body_toks.append(t2)
            else:
                body_toks.append(t2)
            i += 1

        effective_kw = (
            header_toks[1]
            if len(header_toks) >= 2 and header_toks[0] == "extend"
            else (header_toks[0] if header_toks else "")
        )
        is_enum = effective_kw == "enum"
        entries = _split_gql_block_items(body_toks, is_enum=is_enum)

        if not entries:
            blocks.append(f"{header_str} {{}}")
            continue

        lines = [f"{header_str} {{"]
        for entry in entries[:cap]:
            lines.append(f"  {entry}")
        if len(entries) > cap:
            unit = "values" if is_enum else "fields"
            lines.append(f"  # ... (+{len(entries) - cap} more {unit})")
        lines.append("}")
        blocks.append("\n".join(lines))

    if not blocks:
        return work_src
    return "\n\n".join(blocks) + "\n"


# ---------------------------------------------------------------------------
# 4. Unified Special-Format Dispatcher
# ---------------------------------------------------------------------------


def _estimate_special_tokens(content: str, file_path: str, fmt: str | None) -> int:
    if file_path or fmt:
        return estimate_file_tokens(file_path or "source", content, fmt or "Text")
    return estimate_tokens(content, is_code=True)


def skeletonize_special(
    content: str,
    *,
    file_path: str = "",
    language: str | None = None,
    skeleton_code: bool = False,
    redact: bool = True,
    json_limits: JsonLimits | None = None,
    max_fields: int = 12,
    strict: bool = False,
) -> SpecialSkeletonResult:
    """Dispatch `.ipynb`, `.lean`, `.proto`, or `.graphql`/`.gql` to its structural skeletonizer."""
    fmt = detect_special_format(file_path=file_path, language=language)
    orig_tokens = _estimate_special_tokens(content, file_path, fmt or language)

    if fmt is None or not content.strip():
        return SpecialSkeletonResult(
            content=content,
            format_name=fmt or (language or "Unknown"),
            supported=False,
            original_tokens=orig_tokens,
            skeleton_tokens=orig_tokens,
        )

    eff_path = file_path or f"<{fmt.lower()}>"

    if fmt == "Jupyter":
        try:
            compacted = compact_ipynb(
                content,
                skeleton_code=skeleton_code,
                redact=redact,
                limits=json_limits,
                file_path=eff_path,
            )
        except JsonLimitExceededError as exc:
            if strict:
                raise
            if exc.limit_kind == "invalid_json":
                fallback = redact_secrets(content, file_path=eff_path).text if redact else content
                fb_tokens = _estimate_special_tokens(fallback, file_path, fmt)
                return SpecialSkeletonResult(
                    content=fallback,
                    format_name=fmt,
                    supported=False,
                    original_tokens=orig_tokens,
                    skeleton_tokens=fb_tokens,
                )
            sentinel = (
                f"# [notebook omitted: JSON {exc.limit_kind} exceeded "
                f"({exc.actual_value} > {exc.limit_value})]\n"
            )
            sent_tokens = _estimate_special_tokens(sentinel, file_path, fmt)
            return SpecialSkeletonResult(
                content=sentinel,
                format_name=fmt,
                supported=True,
                original_tokens=orig_tokens,
                skeleton_tokens=sent_tokens,
            )

        skel_tokens = _estimate_special_tokens(compacted, file_path, fmt)
        return SpecialSkeletonResult(
            content=compacted,
            format_name=fmt,
            supported=True,
            original_tokens=orig_tokens,
            skeleton_tokens=skel_tokens,
        )

    redacted_any = False
    work_text = content
    if redact:
        red_res = redact_secrets(content, file_path=eff_path)
        work_text = red_res.text
        redacted_any = red_res.total_count > 0

    if fmt == "Lean":
        skel_text = skeletonize_lean4(work_text, redact=False, file_path=eff_path)
    elif fmt == "Protobuf":
        skel_text = skeletonize_protobuf(
            work_text, max_fields=max_fields, redact=False, file_path=eff_path
        )
    else:
        skel_text = skeletonize_graphql(
            work_text, max_fields=max_fields, redact=False, file_path=eff_path
        )

    skel_tokens = _estimate_special_tokens(skel_text, file_path, fmt)

    # Avoid inflating an already-minimal single-line declaration when no secrets were redacted
    if not redacted_any and skel_tokens >= orig_tokens and len(content) <= len(skel_text):
        return SpecialSkeletonResult(
            content=content,
            format_name=fmt,
            supported=True,
            original_tokens=orig_tokens,
            skeleton_tokens=orig_tokens,
        )

    return SpecialSkeletonResult(
        content=skel_text,
        format_name=fmt,
        supported=True,
        original_tokens=orig_tokens,
        skeleton_tokens=skel_tokens,
    )
