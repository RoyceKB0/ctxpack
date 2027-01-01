"""Multi-language stack trace, panic, and compiler diagnostic parser and root-cause debug bundler."""

from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Sequence
from xml.sax.saxutils import escape as xml_escape, quoteattr as xml_quoteattr

from ctxpack.redactor import redact_secrets
from ctxpack.scanner import ScanOptions, ScannedFile, scan_repository
from ctxpack.skeleton import BRACE_LANGUAGES, skeletonize, supports_skeleton
from ctxpack.tokenizer import estimate_tokens

TraceEcosystem = Literal["python", "node", "dotnet", "go", "rust", "generic"]
TraceOutputFormat = Literal["markdown", "xml", "json"]

# Strip ANSI CSI / OSC escape sequences and UTF-8 BOMs
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
)
_PERCENT_HEX_RE = re.compile(r"%([0-9A-Fa-f]{2})")
_ILLEGAL_XML_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_BACKTICK_RUN_RE = re.compile(r"`+")

# Extra crash-log secret patterns complementing ctxpack.redactor.redact_secrets:
# 1. HTTP Authorization Bearer headers / JSON/dict header dumps
_BEARER_SECRET_RE = re.compile(
    r"(?i)(\bauthorization\b['\"\s:=]+bearer\s+)(?!\[REDACTED:)([A-Za-z0-9._~+/=-]{8,})"
)
# 2. URI connection strings with embedded password: scheme://[user]:password@host
_CONN_URI_SECRET_RE = re.compile(
    r"(\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver)"
    r"://[^:@/\s\"'`]*:)(?!\[REDACTED:)([^@/\s\"'`]{4,})(@)"
)
# 3. Key-value connection strings (e.g. ADO.NET / ODBC Password=...; or Pwd=...;)
_CONN_KV_SECRET_RE = re.compile(
    r"(?i)(\b(?:password|pwd)\s*=\s*)(?!\[REDACTED:)([^;\s\"']{4,})"
)
# 4. URL query-parameter credentials (?api_key=...&access_token=...)
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:api_key|apikey|access_token|auth_token|client_secret|secret)=)"
    r"(?!\[REDACTED:)([A-Za-z0-9._~+/=-]{8,})"
)

# ---------------------------------------------------------------------------
# Ecosystem Regexes
# ---------------------------------------------------------------------------

# Python: File "<path>", line <N>[, in <func>]
_PY_FILE_RE = re.compile(
    r'^\s*File "(?P<path>[^"]+)", line (?P<line>\d+)(?:, in (?P<sym>.+?))?\s*$'
)
_PY_EXCEPTION_LINE_RE = re.compile(
    r"^(?P<exc>(?:[A-Za-z_][A-Za-z0-9_]*\.)*[A-Z][A-Za-z0-9_]*(?:Error|Exception|Warning|Interrupt|Exit|Iteration|Fault))"
    r"(?::\s*(?P<msg>.*))?$"
)

# C# / .NET stack trace: at Namespace.Type.Method(...) in <path>:line <N>
_DOTNET_AT_RE = re.compile(
    r"^\s*at\s+(?P<sym>[^\r\n(]+?)\s*\(.*\)\s+in\s+(?P<path>.+?):line\s+(?P<line>\d+)\s*$"
)
_DOTNET_EXC_HEADLINE_RE = re.compile(
    r"^\s*(?:Unhandled exception\.\s*|--->\s*)?"
    r"(?P<exc>(?:[A-Za-z_][A-Za-z0-9_]*\.)+[A-Za-z_][A-Za-z0-9_]*Exception)"
    r"(?:\s*\([^)]*\))?:\s*(?P<msg>.+)$"
)

# Parenthesized compiler diagnostics:
#   tsc:     src/app.ts(12,5): error TS2322: ...
#   MSBuild: Program.cs(14,9): error CS0103: ... [App.csproj]
_PAREN_DIAG_RE = re.compile(
    r"^\s*(?P<path>(?:[A-Za-z]:[\\/])?[^(\r\n]+?)"
    r"\((?P<line>\d+),(?P<col>\d+)(?:,\d+,\d+)?\)\s*:\s*"
    r"(?P<sev>error|warning|fatal error)\s+"
    r"(?P<code>[A-Za-z]+\d+)\s*:\s*(?P<msg>.+?)\s*$"
)
_CSPROJ_SUFFIX_RE = re.compile(r"\s+\[[^\]]+\.(?:csproj|fsproj|vbproj|sln)\]\s*$", re.IGNORECASE)

# tsc --pretty / ESLint colon diagnostic:
#   src/app.ts:12:5 - error TS2322: ...
#   src/app.js:12:5: error Unexpected var (no-var)
_NODE_COLON_DIAG_RE = re.compile(
    r"^\s*(?P<path>(?:file:///(?:[A-Za-z]:/)?|(?:[A-Za-z]:[\\/]))?[^\s:(\r\n]+\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs))"
    r":(?P<line>\d+):(?P<col>\d+)\s*(?:-|:)\s*"
    r"(?P<msg>(?:error|warning)\b.+?)\s*$"
)

# Rust / Cargo diagnostics & panics & backtraces
_RUST_DIAG_HEAD_RE = re.compile(
    r"^\s*(?P<sev>error|warning)(?:\[(?P<code>[A-Z]\d+)\])?:\s*(?P<msg>.+?)\s*$"
)
_RUST_ARROW_RE = re.compile(
    r"^\s*-->\s+(?P<path>.+?):(?P<line>\d+):(?P<col>\d+)\s*$"
)
_RUST_PANIC_MODERN_RE = re.compile(
    r"^\s*thread\s+'(?P<thread>[^']+)'\s+panicked\s+at\s+"
    r"(?P<path>.+?):(?P<line>\d+):(?P<col>\d+):\s*$"
)
_RUST_PANIC_LEGACY_RE = re.compile(
    r"^\s*thread\s+'(?P<thread>[^']+)'\s+panicked\s+at\s+"
    r"'(?P<msg>[^']*)',\s*(?P<path>.+?):(?P<line>\d+):(?P<col>\d+)\s*$"
)
_RUST_BT_SYM_RE = re.compile(
    r"^\s*\d+:\s+(?:0x[0-9a-fA-F]+\s+-\s+)?(?P<sym>[A-Za-z_<][^\r\n]*?)\s*$"
)
_RUST_HASH_SUFFIX_RE = re.compile(r"::h[0-9a-fA-F]{16}$")
_RUST_BT_AT_RE = re.compile(
    r"^\s*at\s+(?P<path>.+?):(?P<line>\d+)(?::(?P<col>\d+))?\s*$"
)

# Go panic stack & go build diagnostics
_GO_PANIC_HEAD_RE = re.compile(r"^\s*(?P<head>(?:panic|fatal error):\s*.+?)\s*$")
_GO_GOROUTINE_RE = re.compile(r"^\s*goroutine\s+\d+\s+\[[^\]]+\]:\s*$")
_GO_CREATED_BY_RE = re.compile(
    r"^\s*created\s+by\s+(?P<sym>\S+?)(?:\s+in\s+goroutine\s+\d+)?\s*$"
)
_GO_FUNC_LINE_RE = re.compile(
    r"^(?P<sym>[A-Za-z0-9_./*\[\]-]+(?:\(\*?[A-Za-z0-9_.\[\]]+\))?\.[A-Za-z0-9_.\[\]*-]+)\(.*\)\s*$"
)
_GO_STACK_FILE_RE = re.compile(
    r"^(?:\t|\s{2,})(?P<path>(?:[A-Za-z]:[\\/])?[^\r\n:]+\.go):(?P<line>\d+)(?:\s+\+0x[0-9a-fA-F]+)?\s*$"
)
_GO_BUILD_DIAG_RE = re.compile(
    r"^\s*(?P<path>(?:[A-Za-z]:[\\/])?[^\s:]+\.go):(?P<line>\d+)(?::(?P<col>\d+))?:\s+(?P<msg>.+?)\s*$"
)

# Node.js / V8 stack frames & headlines
_V8_HEADLINE_RE = re.compile(
    r"^\s*(?:Uncaught\s+)?"
    r"(?P<head>(?:[A-Z][A-Za-z0-9_]*(?:Error|Exception)|Error)\b(?:\s*\[[^\]]+\])?:\s*.+?)\s*$"
)
_V8_AT_WITH_SYM_RE = re.compile(
    r"^\s*at\s+(?:async\s+)?(?P<sym>.+?)\s+\((?P<path>(?:file:///|[A-Za-z]:[\\/]|node:|webpack)[^)\r\n]*?|[^():\r\n]+?):(?P<line>\d+):(?P<col>\d+)\)\s*$"
)
_V8_AT_BARE_RE = re.compile(
    r"^\s*at\s+(?:async\s+)?(?P<path>(?:file:///|[A-Za-z]:[\\/]|node:|webpack)[^\r\n]*?|[^():\s\r\n]+?):(?P<line>\d+):(?P<col>\d+)\s*$"
)
_V8_BANNER_PATH_RE = re.compile(
    r"^\s*(?P<path>(?:file:///(?:[A-Za-z]:/)?|[A-Za-z]:[\\/])?[^\s:(\r\n]+\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)):(?P<line>\d+)\s*$"
)

# Java/Kotlin JVM style stack frame -> generic ecosystem
_JVM_AT_RE = re.compile(
    r"^\s*at\s+(?P<sym>[A-Za-z0-9_$.<>]+)\((?P<path>[A-Za-z0-9_$-]+\.(?:java|kt|kts)):(?P<line>\d+)\)\s*$"
)

# Ruby traceback style `<path>.rb:<line>:in `<sym>'` -> generic ecosystem
_RUBY_FRAME_RE = re.compile(
    r"^\s*(?:from\s+)?(?P<path>(?:[A-Za-z]:[\\/])?[^\s:]+\.rb):(?P<line>\d+):in\s+[`'](?P<sym>[^']+)'"
    r"(?::\s*(?P<msg>.+))?\s*$"
)

# Generic fallback for known source extensions: <path>:<line>(:<col>)?([: -] <msg>)?
_KNOWN_EXT_PATTERN = r"(?:py|pyi|ts|tsx|mts|cts|js|jsx|mjs|cjs|cs|go|rs|java|kt|swift|cpp|cc|cxx|hpp|c|h|rb|php)"
_GENERIC_LOC_RE = re.compile(
    rf"(?:^|[\s(])(?P<path>(?:file:///(?:[A-Za-z]:/)?|[A-Za-z]:[\\/])?[^\s:()\"'`]+\.{_KNOWN_EXT_PATTERN})"
    r":(?P<line>\d+)(?::(?P<col>\d+))?"
    r"(?:\s*(?::\s+|-\s+)(?P<msg>.+?))?\s*$"
)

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
    "Text": "text",
}

_BRACE_CONTROL_KEYWORDS: frozenset[str] = frozenset(
    {"if", "else", "for", "while", "switch", "try", "catch", "finally", "do", "match", "loop"}
)
_BRACE_CONTAINER_KEYWORDS: frozenset[str] = frozenset(
    {
        "namespace",
        "module",
        "mod",
        "class",
        "record",
        "interface",
        "struct",
        "trait",
        "impl",
        "protocol",
        "extension",
        "object",
        "enum",
    }
)
_BRACE_MODIFIER_RE = re.compile(
    r"^(?:export|default|declare|pub(?:\([^)]*\))?|public|private|protected|internal|"
    r"abstract|sealed|partial|static|readonly|final|override|virtual|extern|"
    r"unsafe|async|const|inline|constexpr)\b\s*"
)


@dataclass(slots=True, frozen=True)
class TraceFrame:
    """A single stack-trace frame, panic location, or compiler diagnostic."""

    raw_path: str
    line: int
    column: int | None = None
    symbol: str | None = None
    message: str | None = None
    ecosystem: TraceEcosystem = "generic"


@dataclass(slots=True, frozen=True)
class ResolvedFileTarget:
    """A scanned workspace file matched to one or more trace frames and ranked by priority."""

    file: ScannedFile
    frames: tuple[TraceFrame, ...]
    hit_lines: tuple[int, ...]
    symbols: tuple[str, ...]
    priority: float

    @property
    def rel_path(self) -> str:
        """Relative POSIX path of the matched workspace file."""
        return self.file.rel_path


@dataclass(slots=True)
class FrameResolution:
    """Workspace resolution outcome grouping matched files, unmatched frames, and external count."""

    matched: list[ResolvedFileTarget]
    unmatched_frames: list[TraceFrame]
    external_frame_count: int


@dataclass(slots=True)
class TraceFileContext:
    """Extracted focal crash window and optional structural skeleton for a matched workspace file."""

    rel_path: str
    language: str
    hit_lines: tuple[int, ...]
    symbols: tuple[str, ...]
    focal_snippet: str
    skeleton_summary: str | None
    tokens: int
    redaction_count: int


@dataclass(slots=True)
class TraceBundleResult:
    """Complete budget-fitted stack trace debug bundle and telemetry."""

    frames: list[TraceFrame]
    matched_files: list[TraceFileContext]
    unmatched_frames: list[TraceFrame]
    external_frame_count: int
    total_tokens: int
    budget: int | None
    redaction_count: int
    output_format: TraceOutputFormat
    rendered: str


# ---------------------------------------------------------------------------
# Sanitization & Secret Redaction Helpers
# ---------------------------------------------------------------------------


def strip_ansi_and_bom(text: str) -> str:
    """Strip UTF-8 BOM markers, ANSI escape codes, and normalize CRLF line endings."""
    if not text:
        return ""
    cleaned = text.replace("\ufeff", "")
    cleaned = _ANSI_ESCAPE_RE.sub("", cleaned)
    return cleaned.replace("\r\n", "\n").replace("\r", "\n")


def _redact_text_with_crash_secrets(text: str, *, file_path: str) -> tuple[str, int]:
    """Apply standard ctxpack secret redaction plus crash-log Bearer & connection-string rules."""
    if not text:
        return text, 0

    base = redact_secrets(text, file_path=file_path)
    out = base.text
    extra_count = 0

    def _sub_bearer(match: re.Match[str]) -> str:
        nonlocal extra_count
        extra_count += 1
        return f"{match.group(1)}[REDACTED:BEARER_TOKEN]"

    def _sub_conn_uri(match: re.Match[str]) -> str:
        nonlocal extra_count
        extra_count += 1
        return f"{match.group(1)}[REDACTED:CONNECTION_STRING]{match.group(3)}"

    def _sub_conn_kv(match: re.Match[str]) -> str:
        nonlocal extra_count
        extra_count += 1
        return f"{match.group(1)}[REDACTED:CONNECTION_STRING]"

    def _sub_query(match: re.Match[str]) -> str:
        nonlocal extra_count
        extra_count += 1
        return f"{match.group(1)}[REDACTED:API_KEY]"

    out = _BEARER_SECRET_RE.sub(_sub_bearer, out)
    out = _CONN_URI_SECRET_RE.sub(_sub_conn_uri, out)
    out = _CONN_KV_SECRET_RE.sub(_sub_conn_kv, out)
    out = _QUERY_SECRET_RE.sub(_sub_query, out)
    return out, base.total_count + extra_count


# ---------------------------------------------------------------------------
# 1. Multi-Language Stack Trace, Panic & Compiler Diagnostic Parser
# ---------------------------------------------------------------------------


def extract_trace_headlines(trace_text: str) -> list[str]:
    """Extract deduplicated exception, panic, and compiler error headlines from raw trace text."""
    cleaned = strip_ansi_and_bom(trace_text)
    headlines: list[str] = []
    seen: set[str] = set()

    def _add(item: str) -> None:
        norm = item.strip()
        if norm and norm not in seen:
            seen.add(norm)
            headlines.append(norm)

    lines = cleaned.splitlines()
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped:
            continue

        m_go = _GO_PANIC_HEAD_RE.match(line)
        if m_go:
            _add(m_go.group("head"))
            continue

        m_rp_leg = _RUST_PANIC_LEGACY_RE.match(line)
        if m_rp_leg:
            _add(f"panicked at '{m_rp_leg.group('msg')}'")
            continue

        m_rp_mod = _RUST_PANIC_MODERN_RE.match(line)
        if m_rp_mod:
            payload = ""
            if idx + 1 < len(lines) and lines[idx + 1].strip():
                payload = lines[idx + 1].strip()
            msg = f"panicked at {m_rp_mod.group('path')}:{m_rp_mod.group('line')}:{m_rp_mod.group('col')}"
            if payload:
                msg = f"{msg}: {payload}"
            _add(msg)
            continue

        m_rdiag = _RUST_DIAG_HEAD_RE.match(line)
        if m_rdiag and m_rdiag.group("sev") == "error":
            code = m_rdiag.group("code")
            prefix = f"error[{code}]" if code else "error"
            _add(f"{prefix}: {m_rdiag.group('msg')}")
            continue

        m_pdiag = _PAREN_DIAG_RE.match(line)
        if m_pdiag:
            msg = _CSPROJ_SUFFIX_RE.sub("", m_pdiag.group("msg")).strip()
            _add(f"{m_pdiag.group('sev')} {m_pdiag.group('code')}: {msg}")
            continue

        m_ndiag = _NODE_COLON_DIAG_RE.match(line)
        if m_ndiag:
            _add(m_ndiag.group("msg"))
            continue

        m_go_b = _GO_BUILD_DIAG_RE.match(line)
        if m_go_b:
            _add(f"{m_go_b.group('path')}:{m_go_b.group('line')}: {m_go_b.group('msg')}")
            continue

        m_dn_exc = _DOTNET_EXC_HEADLINE_RE.match(line)
        if m_dn_exc:
            _add(f"{m_dn_exc.group('exc')}: {m_dn_exc.group('msg')}")
            continue

        m_v8_exc = _V8_HEADLINE_RE.match(line)
        if m_v8_exc:
            _add(m_v8_exc.group("head"))
            continue

        if not line.startswith((" ", "\t")):
            m_py_exc = _PY_EXCEPTION_LINE_RE.match(line)
            if m_py_exc:
                _add(stripped)
                continue

    return headlines


def parse_trace_frames(trace_text: str) -> list[TraceFrame]:
    """Parse ordered stack-trace frames, panics, and compiler diagnostics across ecosystems."""
    cleaned = strip_ansi_and_bom(trace_text)
    if not cleaned.strip():
        return []

    lines = cleaned.splitlines()
    frames: list[TraceFrame] = []
    v8_banner_indices: list[tuple[int, str, int]] = []

    # Stateful parsers for multi-line formats
    last_py_frame_idx: int | None = None
    in_py_traceback = False

    pending_v8_headline: str | None = None
    pending_dotnet_headline: str | None = None

    pending_go_panic: str | None = None
    pending_go_symbol: str | None = None
    go_panic_attached_to_user_frame = False

    pending_rust_diag: str | None = None
    pending_rust_bt_sym: str | None = None
    pending_rust_panic_msg: str | None = None

    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            pending_go_symbol = None
            pending_rust_bt_sym = None
            i += 1
            continue

        if stripped.startswith("Traceback (most recent call last):"):
            in_py_traceback = True
            last_py_frame_idx = None
            i += 1
            continue

        # 1. Python frame: File "<path>", line <N>[, in <func>]
        m_py = _PY_FILE_RE.match(line)
        if m_py:
            in_py_traceback = True
            sym = m_py.group("sym")
            frames.append(
                TraceFrame(
                    raw_path=m_py.group("path").strip(),
                    line=max(1, int(m_py.group("line"))),
                    column=None,
                    symbol=sym.strip() if sym else None,
                    message=None,
                    ecosystem="python",
                )
            )
            last_py_frame_idx = len(frames) - 1
            i += 1
            continue

        # Attach Python exception headline to deepest frame of active Python traceback block
        if in_py_traceback and last_py_frame_idx is not None and not line.startswith((" ", "\t")):
            m_py_exc = _PY_EXCEPTION_LINE_RE.match(stripped)
            if m_py_exc:
                prev = frames[last_py_frame_idx]
                frames[last_py_frame_idx] = TraceFrame(
                    raw_path=prev.raw_path,
                    line=prev.line,
                    column=prev.column,
                    symbol=prev.symbol,
                    message=stripped,
                    ecosystem=prev.ecosystem,
                )
                last_py_frame_idx = None
                in_py_traceback = False
                i += 1
                continue

        # 2. C# / .NET stack trace frame: at Namespace.Class.Method(...) in <path>:line <N>
        m_dn = _DOTNET_AT_RE.match(line)
        if m_dn:
            msg = pending_dotnet_headline
            pending_dotnet_headline = None
            frames.append(
                TraceFrame(
                    raw_path=m_dn.group("path").strip(),
                    line=max(1, int(m_dn.group("line"))),
                    column=None,
                    symbol=m_dn.group("sym").strip(),
                    message=msg,
                    ecosystem="dotnet",
                )
            )
            i += 1
            continue

        # C# / .NET exception headline
        m_dn_head = _DOTNET_EXC_HEADLINE_RE.match(line)
        if m_dn_head:
            pending_dotnet_headline = f"{m_dn_head.group('exc')}: {m_dn_head.group('msg').strip()}"
            i += 1
            continue

        # 3. Parenthesized diagnostics: tsc `file.ts(10,5): error TS...` & MSBuild `File.cs(10,5): error CS...`
        m_pdiag = _PAREN_DIAG_RE.match(line)
        if m_pdiag:
            raw_p = m_pdiag.group("path").strip()
            code_upper = m_pdiag.group("code").upper()
            clean_msg = _CSPROJ_SUFFIX_RE.sub("", m_pdiag.group("msg")).strip()
            full_msg = f"{m_pdiag.group('sev')} {m_pdiag.group('code')}: {clean_msg}"
            p_low = raw_p.lower()
            if code_upper.startswith("TS") or p_low.endswith(
                (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
            ):
                eco: TraceEcosystem = "node"
            elif code_upper.startswith(("CS", "MSB", "CA", "IDE", "NU", "FS", "BC")) or p_low.endswith(
                (".cs", ".fs", ".vb", ".csproj")
            ):
                eco = "dotnet"
            else:
                eco = "generic"
            frames.append(
                TraceFrame(
                    raw_path=raw_p,
                    line=max(1, int(m_pdiag.group("line"))),
                    column=int(m_pdiag.group("col")),
                    symbol=None,
                    message=full_msg,
                    ecosystem=eco,
                )
            )
            i += 1
            continue

        # 4. Node / TypeScript --pretty / ESLint colon diagnostic
        m_ndiag = _NODE_COLON_DIAG_RE.match(line)
        if m_ndiag:
            frames.append(
                TraceFrame(
                    raw_path=m_ndiag.group("path").strip(),
                    line=max(1, int(m_ndiag.group("line"))),
                    column=int(m_ndiag.group("col")),
                    symbol=None,
                    message=m_ndiag.group("msg").strip(),
                    ecosystem="node",
                )
            )
            i += 1
            continue

        # 5. Rust / Cargo compiler headlines, `-->` pointers, panic headers, and backtraces
        m_rp_leg = _RUST_PANIC_LEGACY_RE.match(line)
        if m_rp_leg:
            msg = f"panicked at '{m_rp_leg.group('msg')}'"
            pending_rust_panic_msg = msg
            frames.append(
                TraceFrame(
                    raw_path=m_rp_leg.group("path").strip(),
                    line=max(1, int(m_rp_leg.group("line"))),
                    column=int(m_rp_leg.group("col")),
                    symbol=None,
                    message=msg,
                    ecosystem="rust",
                )
            )
            i += 1
            continue

        m_rp_mod = _RUST_PANIC_MODERN_RE.match(line)
        if m_rp_mod:
            payload = ""
            if i + 1 < n and lines[i + 1].strip() and not lines[i + 1].lstrip().startswith(("note:", "stack backtrace:")):
                payload = lines[i + 1].strip()
            msg = f"panicked at {m_rp_mod.group('path').strip()}:{m_rp_mod.group('line')}:{m_rp_mod.group('col')}"
            if payload:
                msg = f"{msg}: {payload}"
            pending_rust_panic_msg = msg
            frames.append(
                TraceFrame(
                    raw_path=m_rp_mod.group("path").strip(),
                    line=max(1, int(m_rp_mod.group("line"))),
                    column=int(m_rp_mod.group("col")),
                    symbol=None,
                    message=msg,
                    ecosystem="rust",
                )
            )
            i += 1
            continue

        m_rarrow = _RUST_ARROW_RE.match(line)
        if m_rarrow:
            frames.append(
                TraceFrame(
                    raw_path=m_rarrow.group("path").strip(),
                    line=max(1, int(m_rarrow.group("line"))),
                    column=int(m_rarrow.group("col")),
                    symbol=None,
                    message=pending_rust_diag,
                    ecosystem="rust",
                )
            )
            pending_rust_diag = None
            i += 1
            continue

        m_rdiag = _RUST_DIAG_HEAD_RE.match(line)
        if m_rdiag and (
            m_rdiag.group("code") is not None
            or (i + 1 < n and _RUST_ARROW_RE.match(lines[i + 1]))
            or (i + 2 < n and _RUST_ARROW_RE.match(lines[i + 2]))
        ):
            code = m_rdiag.group("code")
            prefix = f"{m_rdiag.group('sev')}[{code}]" if code else m_rdiag.group("sev")
            pending_rust_diag = f"{prefix}: {m_rdiag.group('msg').strip()}"
            i += 1
            continue

        m_rbt_sym = _RUST_BT_SYM_RE.match(line)
        if m_rbt_sym:
            raw_sym = _RUST_HASH_SUFFIX_RE.sub("", m_rbt_sym.group("sym").strip())
            pending_rust_bt_sym = raw_sym
            i += 1
            continue

        m_rbt_at = _RUST_BT_AT_RE.match(line)
        if m_rbt_at and (
            pending_rust_bt_sym is not None
            or m_rbt_at.group("path").strip().endswith(".rs")
            or "/rustc/" in m_rbt_at.group("path")
            or ".cargo/" in m_rbt_at.group("path")
        ):
            r_path = m_rbt_at.group("path").strip()
            col_s = m_rbt_at.group("col")
            is_ext_rust = (
                "/rustc/" in r_path
                or ".cargo/" in r_path
                or r_path.startswith("/library/")
            )
            msg = None
            if pending_rust_panic_msg is not None and not is_ext_rust:
                msg = pending_rust_panic_msg
                pending_rust_panic_msg = None
            frames.append(
                TraceFrame(
                    raw_path=r_path,
                    line=max(1, int(m_rbt_at.group("line"))),
                    column=int(col_s) if col_s is not None else None,
                    symbol=pending_rust_bt_sym,
                    message=msg,
                    ecosystem="rust",
                )
            )
            pending_rust_bt_sym = None
            i += 1
            continue

        # 6. Go panic headlines, function lines, `\t<path>.go:<line> +0x...`, and `go build` errors
        m_go_head = _GO_PANIC_HEAD_RE.match(line)
        if m_go_head:
            pending_go_panic = m_go_head.group("head").strip()
            go_panic_attached_to_user_frame = False
            i += 1
            continue

        if _GO_GOROUTINE_RE.match(line):
            pending_go_symbol = None
            i += 1
            continue

        m_go_file = _GO_STACK_FILE_RE.match(line)
        if m_go_file and (pending_go_symbol is not None or pending_go_panic is not None or line.startswith("\t")):
            g_path = m_go_file.group("path").strip()
            norm_g = g_path.replace("\\", "/")
            is_go_runtime = (
                "/go/src/runtime/" in norm_g
                or norm_g.startswith("runtime/")
                or (pending_go_symbol is not None and pending_go_symbol.startswith("runtime."))
            )
            msg = None
            if pending_go_panic is not None and not go_panic_attached_to_user_frame and not is_go_runtime:
                msg = pending_go_panic
                go_panic_attached_to_user_frame = True
            frames.append(
                TraceFrame(
                    raw_path=g_path,
                    line=max(1, int(m_go_file.group("line"))),
                    column=None,
                    symbol=pending_go_symbol,
                    message=msg,
                    ecosystem="go",
                )
            )
            pending_go_symbol = None
            i += 1
            continue

        m_go_created = _GO_CREATED_BY_RE.match(line)
        if m_go_created:
            pending_go_symbol = m_go_created.group("sym").strip()
            i += 1
            continue

        m_go_fn = _GO_FUNC_LINE_RE.match(stripped)
        if m_go_fn and i + 1 < n and _GO_STACK_FILE_RE.match(lines[i + 1]):
            pending_go_symbol = m_go_fn.group("sym").strip()
            i += 1
            continue

        m_go_build = _GO_BUILD_DIAG_RE.match(line)
        if m_go_build:
            col_s = m_go_build.group("col")
            frames.append(
                TraceFrame(
                    raw_path=m_go_build.group("path").strip(),
                    line=max(1, int(m_go_build.group("line"))),
                    column=int(col_s) if col_s is not None else None,
                    symbol=None,
                    message=m_go_build.group("msg").strip(),
                    ecosystem="go",
                )
            )
            i += 1
            continue

        # 7. Node.js / V8 headlines & `at ...` stack frames
        m_v8_sym = _V8_AT_WITH_SYM_RE.match(line)
        if m_v8_sym:
            msg = pending_v8_headline
            pending_v8_headline = None
            frames.append(
                TraceFrame(
                    raw_path=m_v8_sym.group("path").strip(),
                    line=max(1, int(m_v8_sym.group("line"))),
                    column=int(m_v8_sym.group("col")),
                    symbol=m_v8_sym.group("sym").strip(),
                    message=msg,
                    ecosystem="node",
                )
            )
            i += 1
            continue

        m_v8_bare = _V8_AT_BARE_RE.match(line)
        if m_v8_bare:
            msg = pending_v8_headline
            pending_v8_headline = None
            frames.append(
                TraceFrame(
                    raw_path=m_v8_bare.group("path").strip(),
                    line=max(1, int(m_v8_bare.group("line"))),
                    column=int(m_v8_bare.group("col")),
                    symbol=None,
                    message=msg,
                    ecosystem="node",
                )
            )
            i += 1
            continue

        m_v8_head = _V8_HEADLINE_RE.match(line)
        if m_v8_head:
            pending_v8_headline = m_v8_head.group("head").strip()
            # If a preceding Node parse-error banner line (`path.js:10`) was recorded and no
            # workspace `at ...` frame overrides it, attach this headline to that banner frame.
            if v8_banner_indices:
                b_idx, _bp, _bl = v8_banner_indices[-1]
                prev_b = frames[b_idx]
                if prev_b.message is None:
                    frames[b_idx] = TraceFrame(
                        raw_path=prev_b.raw_path,
                        line=prev_b.line,
                        column=prev_b.column,
                        symbol=prev_b.symbol,
                        message=pending_v8_headline,
                        ecosystem="node",
                    )
            i += 1
            continue

        m_v8_banner = _V8_BANNER_PATH_RE.match(line)
        if m_v8_banner:
            b_path = m_v8_banner.group("path").strip()
            b_line = max(1, int(m_v8_banner.group("line")))
            frames.append(
                TraceFrame(
                    raw_path=b_path,
                    line=b_line,
                    column=None,
                    symbol=None,
                    message=None,
                    ecosystem="node",
                )
            )
            v8_banner_indices.append((len(frames) - 1, _normalize_trace_path(b_path), b_line))
            i += 1
            continue

        # 8. JVM / Ruby / Generic `<path>:<line>(:<col>)?` fallback
        m_jvm = _JVM_AT_RE.match(line)
        if m_jvm:
            frames.append(
                TraceFrame(
                    raw_path=m_jvm.group("path").strip(),
                    line=max(1, int(m_jvm.group("line"))),
                    column=None,
                    symbol=m_jvm.group("sym").strip(),
                    message=None,
                    ecosystem="generic",
                )
            )
            i += 1
            continue

        m_rb = _RUBY_FRAME_RE.match(line)
        if m_rb:
            rb_msg = m_rb.group("msg")
            frames.append(
                TraceFrame(
                    raw_path=m_rb.group("path").strip(),
                    line=max(1, int(m_rb.group("line"))),
                    column=None,
                    symbol=m_rb.group("sym").strip(),
                    message=rb_msg.strip() if rb_msg else None,
                    ecosystem="generic",
                )
            )
            i += 1
            continue

        m_gen = _GENERIC_LOC_RE.search(line)
        if m_gen:
            col_s = m_gen.group("col")
            msg_s = m_gen.group("msg")
            frames.append(
                TraceFrame(
                    raw_path=m_gen.group("path").strip(),
                    line=max(1, int(m_gen.group("line"))),
                    column=int(col_s) if col_s is not None else None,
                    symbol=None,
                    message=msg_s.strip() if msg_s else None,
                    ecosystem="generic",
                )
            )
            i += 1
            continue

        i += 1

    # Prune redundant Node V8 source-preview banner lines (`/app/foo.js:29`) when a full
    # `at sym (/app/foo.js:29:18)` stack frame for the same file & line exists.
    if v8_banner_indices:
        rich_node_keys = {
            (_normalize_trace_path(f.raw_path), f.line)
            for idx, f in enumerate(frames)
            if f.ecosystem == "node" and (f.column is not None or f.symbol is not None)
        }
        drop_indices = {
            b_idx
            for b_idx, norm_p, b_ln in v8_banner_indices
            if (norm_p, b_ln) in rich_node_keys
        }
        if drop_indices:
            frames = [f for idx, f in enumerate(frames) if idx not in drop_indices]

    return frames


# ---------------------------------------------------------------------------
# 2. Smart Workspace Frame Resolver
# ---------------------------------------------------------------------------


def _normalize_trace_path(raw_path: str) -> str:
    """Normalize Windows, POSIX, file:/// URL, and bundler paths into clean POSIX segments."""
    p = raw_path.strip().strip("\"'")
    if not p:
        return ""

    # Synthetic runtime tags like `<frozen importlib._bootstrap>` or `node:internal/...`
    if (p.startswith("<") and p.endswith(">")) or p.startswith("node:"):
        return p

    low = p.lower()
    if low.startswith("file:///"):
        p = p[8:]
        # file:///C:/... keeps drive, whereas file:///app/... keeps leading /
        if not (len(p) >= 2 and p[0].isalpha() and p[1] == ":"):
            p = "/" + p
    elif low.startswith("file://localhost/"):
        p = "/" + p[17:]
    elif low.startswith("file://"):
        p = p[7:]
    elif low.startswith(("webpack-internal:///", "webpack:///")):
        p = p.split(":///", 1)[1]

    if "%" in p:
        p = _PERCENT_HEX_RE.sub(lambda m: chr(int(m.group(1), 16)), p)

    p = p.replace("\\", "/")

    # Strip Windows drive letter prefix (`C:/...` -> `...`) for suffix/relative matching
    if len(p) >= 2 and p[0].isalpha() and p[1] == ":":
        p = p[2:]

    parts: list[str] = []
    for seg in p.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)

    return "/".join(parts)


def is_external_frame(frame: TraceFrame) -> bool:
    """Return True if frame points to third-party packages, language stdlib, or runtime internals."""
    raw = frame.raw_path.strip()
    if not raw:
        return True
    if raw.startswith("<") and raw.endswith(">"):
        return True
    if raw in ("native", "unknown") or raw.startswith(("node:", "wasm://")):
        return True

    norm = _normalize_trace_path(raw).lower()
    padded = f"/{norm}/"

    external_markers = (
        "/node_modules/",
        "/site-packages/",
        "/dist-packages/",
        "/.venv/",
        "/venv/",
        "/usr/lib/python",
        "/usr/local/lib/python",
        "/lib/python3",
        "/appdata/local/programs/python/",
        "/frameworks/python.framework/",
        "/pkg/mod/",
        "/usr/local/go/src/",
        "/go/src/runtime/",
        "/rustc/",
        "/.cargo/registry/",
        "/.rustup/toolchains/",
        "/.nuget/packages/",
    )
    if any(marker in padded for marker in external_markers):
        return True

    if frame.ecosystem == "node" and norm.startswith("internal/"):
        return True
    if frame.ecosystem == "go" and norm.startswith("runtime/"):
        return True

    return False


def _common_trailing_segments(a_parts: Sequence[str], b_parts: Sequence[str], *, case_fold: bool) -> int:
    """Count matching trailing path segments between two split POSIX paths."""
    count = 0
    max_k = min(len(a_parts), len(b_parts))
    while count < max_k:
        sa = a_parts[-1 - count]
        sb = b_parts[-1 - count]
        if case_fold:
            if sa.lower() != sb.lower():
                break
        else:
            if sa != sb:
                break
        count += 1
    return count


def _match_frame_to_scanned_file(
    norm_path: str,
    files: Sequence[ScannedFile],
    exact_map: dict[str, ScannedFile],
    exact_lower_map: dict[str, list[ScannedFile]],
    by_basename: dict[str, list[tuple[ScannedFile, tuple[str, ...]]]],
    by_basename_lower: dict[str, list[tuple[ScannedFile, tuple[str, ...]]]],
) -> ScannedFile | None:
    """Match normalized trace path against workspace files via exact, suffix, or unique basename."""
    if not norm_path:
        return None

    # Tier 1: Exact relative path match
    if norm_path in exact_map:
        return exact_map[norm_path]
    low_exact = exact_lower_map.get(norm_path.lower())
    if low_exact and len(low_exact) == 1:
        return low_exact[0]

    trace_parts = tuple(norm_path.split("/"))
    basename = trace_parts[-1]

    # Tier 2 & 3 (case-sensitive first, then case-insensitive fallback for Windows paths)
    for case_fold, bucket in (
        (False, by_basename.get(basename, ())),
        (True, by_basename_lower.get(basename.lower(), ())),
    ):
        if not bucket:
            continue

        scored: list[tuple[int, ScannedFile]] = []
        for f, f_parts in bucket:
            common = _common_trailing_segments(trace_parts, f_parts, case_fold=case_fold)
            if common > 0:
                scored.append((common, f))

        if not scored:
            continue

        best_len = max(c for c, _ in scored)
        best_files = [f for c, f in scored if c == best_len]

        # Tier 2: Unique longest multi-segment suffix match (e.g. /app/src/api.py -> src/api.py)
        if best_len >= 2 and len(best_files) == 1:
            return best_files[0]

        # Tier 3: Unambiguous basename match across the entire repository
        if best_len == 1 and len(bucket) == 1:
            return best_files[0]

    return None


def _compute_frame_priority(frame: TraceFrame, index: int, total: int) -> float:
    """Score frame priority so deepest throw-site frames and primary compiler errors rank highest."""
    denom = max(1, total - 1)
    if frame.ecosystem == "python":
        # Python tracebacks print outermost caller first and deepest throw-site last.
        depth_score = 100.0 + (index / denom) * 100.0
    else:
        # V8/Node, .NET, Go panics, Rust backtraces, and compiler diagnostics put root cause first.
        depth_score = 200.0 - (index / denom) * 100.0

    bonus = 0.0
    if frame.message:
        msg_low = frame.message.lower()
        if "warning" in msg_low and "error" not in msg_low:
            bonus += 10.0
        else:
            bonus += 50.0

    return round(depth_score + bonus, 4)


def resolve_frames_to_files(
    frames: Sequence[TraceFrame],
    files: Sequence[ScannedFile],
) -> FrameResolution:
    """Resolve parsed trace frames to workspace files, filter externals, and rank by throw-site priority."""
    exact_map: dict[str, ScannedFile] = {}
    exact_lower_map: dict[str, list[ScannedFile]] = {}
    by_basename: dict[str, list[tuple[ScannedFile, tuple[str, ...]]]] = {}
    by_basename_lower: dict[str, list[tuple[ScannedFile, tuple[str, ...]]]] = {}

    for f in files:
        exact_map[f.rel_path] = f
        exact_lower_map.setdefault(f.rel_path.lower(), []).append(f)
        parts = tuple(f.rel_path.split("/"))
        bname = parts[-1]
        by_basename.setdefault(bname, []).append((f, parts))
        by_basename_lower.setdefault(bname.lower(), []).append((f, parts))

    external_count = 0
    unmatched: list[TraceFrame] = []

    grouped_frames: dict[str, list[TraceFrame]] = {}
    grouped_file: dict[str, ScannedFile] = {}
    best_priority: dict[str, float] = {}
    first_seen_order: dict[str, int] = {}

    total_frames = len(frames)
    for idx, frame in enumerate(frames):
        norm_p = _normalize_trace_path(frame.raw_path)

        # Allow exact workspace relative match before filtering external markers
        if norm_p not in exact_map and is_external_frame(frame):
            external_count += 1
            continue

        matched_file = _match_frame_to_scanned_file(
            norm_p,
            files,
            exact_map,
            exact_lower_map,
            by_basename,
            by_basename_lower,
        )
        if matched_file is None:
            unmatched.append(frame)
            continue

        rel = matched_file.rel_path
        prio = _compute_frame_priority(frame, idx, total_frames)
        grouped_file[rel] = matched_file
        grouped_frames.setdefault(rel, []).append(frame)
        if rel not in first_seen_order:
            first_seen_order[rel] = idx
        if prio > best_priority.get(rel, -1.0):
            best_priority[rel] = prio

    targets: list[ResolvedFileTarget] = []
    for rel, f_frames in grouped_frames.items():
        sc_file = grouped_file[rel]
        seen_lines: set[int] = set()
        ordered_lines: list[int] = []
        # Order hit lines by descending frame priority so hit_lines[0] is the primary crash site
        scored_f = sorted(
            f_frames,
            key=lambda fr: -_compute_frame_priority(fr, frames.index(fr), total_frames),
        )
        for fr in scored_f:
            if fr.line not in seen_lines:
                seen_lines.add(fr.line)
                ordered_lines.append(fr.line)

        seen_syms: set[str] = set()
        ordered_syms: list[str] = []
        for fr in scored_f:
            if fr.symbol and fr.symbol not in seen_syms:
                seen_syms.add(fr.symbol)
                ordered_syms.append(fr.symbol)

        multi_hit_boost = min(15.0, 3.0 * (len(f_frames) - 1))
        final_prio = round(best_priority[rel] + multi_hit_boost, 4)

        targets.append(
            ResolvedFileTarget(
                file=sc_file,
                frames=tuple(f_frames),
                hit_lines=tuple(sorted(ordered_lines)),
                symbols=tuple(ordered_syms),
                priority=final_prio,
            )
        )

    targets.sort(key=lambda t: (-t.priority, first_seen_order[t.rel_path], t.rel_path))
    return FrameResolution(
        matched=targets,
        unmatched_frames=unmatched,
        external_frame_count=external_count,
    )


# ---------------------------------------------------------------------------
# 3. Enclosing AST / Brace Function Extractor & Focal Snippet Formatter
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class _EnclosingSpan:
    start_line: int
    header_end_line: int
    end_line: int
    symbol: str | None


def _find_python_enclosing_span(source: str, hit_line: int) -> _EnclosingSpan | None:
    """Find the innermost Python function/method (or class) AST node containing hit_line."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None

    best_func: tuple[int, _EnclosingSpan] | None = None
    best_class: tuple[int, _EnclosingSpan] | None = None

    def _visit(nodes: Sequence[ast.stmt], prefix: str = "") -> None:
        nonlocal best_func, best_class
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                start = (
                    min(d.lineno for d in node.decorator_list)
                    if node.decorator_list
                    else node.lineno
                )
                end = getattr(node, "end_lineno", None) or node.lineno
                header_end = (node.body[0].lineno - 1) if node.body else node.lineno
                header_end = max(start, header_end)
                qual = f"{prefix}.{node.name}" if prefix else node.name
                if start <= hit_line <= end:
                    span_len = end - start
                    cand = _EnclosingSpan(start, header_end, end, qual)
                    if best_func is None or span_len <= best_func[0]:
                        best_func = (span_len, cand)
                _visit(node.body, qual)
            elif isinstance(node, ast.ClassDef):
                start = (
                    min(d.lineno for d in node.decorator_list)
                    if node.decorator_list
                    else node.lineno
                )
                end = getattr(node, "end_lineno", None) or node.lineno
                header_end = (node.body[0].lineno - 1) if node.body else node.lineno
                header_end = max(start, header_end)
                qual = f"{prefix}.{node.name}" if prefix else node.name
                if start <= hit_line <= end:
                    span_len = end - start
                    cand = _EnclosingSpan(start, header_end, end, qual)
                    if best_class is None or span_len <= best_class[0]:
                        best_class = (span_len, cand)
                _visit(node.body, qual)

    _visit(tree.body)
    if best_func is not None:
        return best_func[1]
    if best_class is not None:
        return best_class[1]
    return None


def _extract_brace_symbol(core_header: str) -> str | None:
    """Extract function or method identifier from a brace block declaration header."""
    cur = core_header.strip()
    while True:
        m = _BRACE_MODIFIER_RE.match(cur)
        if not m:
            break
        cur = cur[m.end() :].lstrip()

    # Go method: func (r *Repo) Save(...)
    m_go = re.match(r"^func\s*(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)", cur)
    if m_go:
        return m_go.group(1)

    # Rust / TS / JS / Swift: fn name(...) / function name(...)
    m_fn = re.match(r"^(?:fn|function|func)\s+([A-Za-z_][A-Za-z0-9_]*)", cur)
    if m_fn:
        return m_fn.group(1)

    # Arrow or assigned function: const handler = async (...) =>
    if "=" in cur and "(" in cur:
        lhs = cur.split("=", 1)[0].strip()
        m_var = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?$", lhs)
        if m_var:
            return m_var.group(1)

    # C# / Java / C++ / TS class method: ReturnType MethodName<T>(...)
    before_paren = cur.split("(", 1)[0].strip()
    before_generic = before_paren.split("<", 1)[0].strip()
    m_ident = re.search(r"([A-Za-z_~][A-Za-z0-9_]*)$", before_generic)
    if m_ident:
        cand = m_ident.group(1)
        if cand not in _BRACE_CONTROL_KEYWORDS and cand not in _BRACE_CONTAINER_KEYWORDS:
            return cand
    return None


def _scan_brace_spans(source: str, language: str) -> list[tuple[bool, _EnclosingSpan]]:
    """Scan brace-delimited source into (is_function_like, _EnclosingSpan) declarations."""
    results: list[tuple[bool, _EnclosingSpan]] = []
    n = len(source)

    # Precompute newline positions for O(log N) offset -> 1-based line conversion
    nl_positions = [idx for idx, ch in enumerate(source) if ch == "\n"]

    def _line_at(offset: int) -> int:
        lo, hi = 0, len(nl_positions)
        while lo < hi:
            mid = (lo + hi) // 2
            if nl_positions[mid] < offset:
                lo = mid + 1
            else:
                hi = mid
        return lo + 1

    def _skip_string(idx: int) -> int:
        quote = source[idx]
        j = idx + 1
        while j < n:
            ch = source[j]
            if ch == "\\":
                j += 2
                continue
            if ch == quote:
                return j + 1
            if quote != "`" and ch == "\n":
                return j + 1
            j += 1
        return n

    def _walk_region(reg_start: int, reg_end: int) -> None:
        stmt_start = reg_start
        paren_depth = 0
        bracket_depth = 0
        i = reg_start
        while i < reg_end:
            ch = source[i]
            if source.startswith("//", i):
                nl = source.find("\n", i, reg_end)
                nxt = reg_end if nl == -1 else nl + 1
                if not source[stmt_start:i].strip():
                    stmt_start = nxt
                i = nxt
                continue
            if source.startswith("/*", i):
                eb = source.find("*/", i + 2, reg_end)
                nxt = reg_end if eb == -1 else eb + 2
                if not source[stmt_start:i].strip():
                    stmt_start = nxt
                i = nxt
                continue
            if ch in ('"', "'", "`"):
                i = min(reg_end, _skip_string(i))
                continue
            if ch == "(":
                paren_depth += 1
                i += 1
                continue
            if ch == ")":
                paren_depth = max(0, paren_depth - 1)
                i += 1
                continue
            if ch == "[":
                bracket_depth += 1
                i += 1
                continue
            if ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
                i += 1
                continue

            if ch == ";" and paren_depth == 0 and bracket_depth == 0:
                stmt_start = i + 1
                i += 1
                continue

            if ch == "{" and paren_depth == 0 and bracket_depth == 0:
                raw_header = source[stmt_start:i]
                stripped_lead = raw_header.lstrip()
                if language in ("TypeScript", "JavaScript") and stripped_lead.startswith(
                    ("import ", "import{", "export {", "export type {")
                ):
                    eb = source.find("}", i + 1, reg_end)
                    if eb != -1:
                        i = eb + 1
                        continue

                # Find matching '}'
                depth = 1
                j = i + 1
                while j < reg_end and depth > 0:
                    c2 = source[j]
                    if source.startswith("//", j):
                        nl = source.find("\n", j, reg_end)
                        j = reg_end if nl == -1 else nl + 1
                        continue
                    if source.startswith("/*", j):
                        eb = source.find("*/", j + 2, reg_end)
                        j = reg_end if eb == -1 else eb + 2
                        continue
                    if c2 in ('"', "'", "`"):
                        j = min(reg_end, _skip_string(j))
                        continue
                    if c2 == "{":
                        depth += 1
                    elif c2 == "}":
                        depth -= 1
                    j += 1

                close_idx = max(i, j - 1)
                # Compute declaration start offset (first non-whitespace char of header)
                lead_ws = len(raw_header) - len(stripped_lead)
                decl_offset = stmt_start + lead_ws
                core_lines = [
                    ln.strip()
                    for ln in stripped_lead.splitlines()
                    if ln.strip() and not ln.strip().startswith(("//", "/*"))
                ]
                core = " ".join(
                    ln
                    for ln in core_lines
                    if not (
                        (ln.startswith("@") and not ln.startswith("@interface"))
                        or ln.startswith("#[")
                        or (language == "C#" and ln.startswith("[") and ln.endswith("]"))
                    )
                ).strip()

                bare = core
                while True:
                    m_mod = _BRACE_MODIFIER_RE.match(bare)
                    if not m_mod:
                        break
                    bare = bare[m_mod.end() :].lstrip()
                m_kw = re.match(r"^[A-Za-z_][A-Za-z0-9_]*", bare)
                kw = m_kw.group(0) if m_kw else ""
                after_kw = bare[m_kw.end() :].lstrip() if m_kw else ""

                if core and kw not in _BRACE_CONTROL_KEYWORDS:
                    is_container = (
                        kw in _BRACE_CONTAINER_KEYWORDS and not after_kw.startswith("(")
                    ) or (
                        language == "Go"
                        and kw == "type"
                        and bool(re.search(r"\b(?:struct|interface)\s*$", bare))
                    )
                    s_line = _line_at(decl_offset)
                    h_end = _line_at(i)
                    e_line = _line_at(close_idx)
                    sym = _extract_brace_symbol(core) if not is_container else kw
                    results.append((not is_container, _EnclosingSpan(s_line, h_end, e_line, sym)))
                    if is_container:
                        _walk_region(i + 1, close_idx)
                    else:
                        # Also scan nested closures/functions inside function bodies
                        _walk_region(i + 1, close_idx)

                stmt_start = j
                i = j
                continue

            i += 1

    _walk_region(0, n)
    return results


def _find_enclosing_span(source: str, language: str, hit_line: int) -> _EnclosingSpan | None:
    """Locate the innermost enclosing function/method (or type container) for hit_line."""
    if language == "Python":
        return _find_python_enclosing_span(source, hit_line)
    if language in BRACE_LANGUAGES:
        spans = _scan_brace_spans(source, language)
        best_fn: tuple[int, _EnclosingSpan] | None = None
        best_ct: tuple[int, _EnclosingSpan] | None = None
        for is_fn, sp in spans:
            if sp.start_line <= hit_line <= sp.end_line:
                length = sp.end_line - sp.start_line
                if is_fn:
                    if best_fn is None or length <= best_fn[0]:
                        best_fn = (length, sp)
                else:
                    if best_ct is None or length <= best_ct[0]:
                        best_ct = (length, sp)
        if best_fn is not None:
            return best_fn[1]
        if best_ct is not None:
            return best_ct[1]
    return None


def _merge_line_intervals(intervals: Sequence[tuple[int, int]], gap_merge: int = 2) -> list[tuple[int, int]]:
    """Sort and merge overlapping or near-adjacent 1-based inclusive line intervals."""
    if not intervals:
        return []
    ordered = sorted(intervals, key=lambda pair: (pair[0], pair[1]))
    merged: list[tuple[int, int]] = [ordered[0]]
    for start, end in ordered[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end + gap_merge:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged


def extract_focal_snippet(
    source: str,
    language: str,
    hit_lines: Sequence[int],
    *,
    context_lines: int = 8,
    include_enclosing: bool = True,
) -> tuple[str, tuple[str, ...]]:
    """Extract line-numbered crash snippet with `>>>` markers on exact hit_lines and enclosing scope."""
    src_lines = source.splitlines()
    if not src_lines:
        return "", ()

    total_lines = len(src_lines)
    ctx = max(0, context_lines)
    hit_set = {ln for ln in hit_lines if 1 <= ln <= total_lines}
    effective_centers = [min(max(1, ln), total_lines) for ln in hit_lines] or [1]

    max_full_fn_lines = max(45, ctx * 5)
    raw_intervals: list[tuple[int, int]] = []
    detected_symbols: list[str] = []
    seen_syms: set[str] = set()

    for center in effective_centers:
        win_start = max(1, center - ctx)
        win_end = min(total_lines, center + ctx)

        if include_enclosing:
            span = _find_enclosing_span(source, language, center)
            if span is not None:
                if span.symbol and span.symbol not in seen_syms:
                    seen_syms.add(span.symbol)
                    detected_symbols.append(span.symbol)
                span_len = span.end_line - span.start_line + 1
                if span_len <= max_full_fn_lines:
                    win_start = min(win_start, max(1, span.start_line))
                    win_end = max(win_end, min(total_lines, span.end_line))
                else:
                    # Huge function: keep its signature header + context window around crash line
                    hdr_start = max(1, span.start_line)
                    hdr_end = min(total_lines, max(span.start_line, span.header_end_line))
                    raw_intervals.append((hdr_start, hdr_end))

        raw_intervals.append((win_start, win_end))

    merged = _merge_line_intervals(raw_intervals)
    max_shown_line = max(end for _, end in merged)
    num_width = max(3, len(str(max_shown_line)))

    formatted: list[str] = []
    for idx, (start_ln, end_ln) in enumerate(merged):
        if idx > 0:
            formatted.append(f"    {'...':>{num_width}} |")
        for ln_no in range(start_ln, end_ln + 1):
            marker = ">>> " if ln_no in hit_set else "    "
            code_ln = src_lines[ln_no - 1]
            formatted.append(f"{marker}{ln_no:>{num_width}} | {code_ln}")

    return "\n".join(formatted), tuple(detected_symbols)


# ---------------------------------------------------------------------------
# 4. Rendering (Markdown, XML, JSON) & Budget-Fitted Debug Bundle
# ---------------------------------------------------------------------------


def _fence_for_content(content: str) -> str:
    max_ticks = 2
    for match in _BACKTICK_RUN_RE.finditer(content):
        run_len = len(match.group(0))
        if run_len > max_ticks:
            max_ticks = run_len
    return "`" * max(3, max_ticks + 1)


def _clean_xml_text(text: str) -> str:
    return _ILLEGAL_XML_CHARS_RE.sub("", text)


def _truncate_trace_log(sanitized_trace: str, max_lines: int) -> str:
    if max_lines <= 0 or not sanitized_trace.strip():
        return ""
    lines = [ln for ln in sanitized_trace.splitlines() if ln.strip()]
    if len(lines) <= max_lines:
        return "\n".join(lines)
    kept = lines[:max_lines]
    omitted = len(lines) - max_lines
    kept.append(f"... ({omitted} more trace lines omitted for token budget)")
    return "\n".join(kept)


def _render_trace_markdown(
    *,
    root_name: str,
    headlines: Sequence[str],
    frames: Sequence[TraceFrame],
    matched_files: Sequence[TraceFileContext],
    unmatched_frames: Sequence[TraceFrame],
    external_frame_count: int,
    budget: int | None,
    redaction_count: int,
    trace_excerpt: str,
    max_summary_frames: int | None = None,
) -> str:
    budget_label = f" | Budget: {budget} tokens" if budget is not None else ""
    lines: list[str] = [
        f"# Stack Trace Debug Bundle: {root_name}",
        "",
        (
            f"- Frames parsed: {len(frames)}"
            f" | Matched files: {len(matched_files)}"
            f" | Unmatched: {len(unmatched_frames)}"
            f" | External filtered: {external_frame_count}"
            f"{budget_label}"
            f" | Redactions: {redaction_count}"
        ),
    ]

    if headlines:
        lines.append(f"- Root error: {headlines[0]}")

    if frames and (max_summary_frames is None or max_summary_frames > 0):
        shown_frames = frames if max_summary_frames is None else frames[:max_summary_frames]
        lines.append("")
        lines.append("## Parsed Trace Frames")
        for idx, fr in enumerate(shown_frames, start=1):
            loc = f"{fr.raw_path}:{fr.line}" + (f":{fr.column}" if fr.column is not None else "")
            sym_part = f" in `{fr.symbol}`" if fr.symbol else ""
            msg_part = f" — {fr.message}" if fr.message else ""
            lines.append(f"{idx}. `{loc}` [{fr.ecosystem}]{sym_part}{msg_part}")
        if len(frames) > len(shown_frames):
            lines.append(f"- ... (+{len(frames) - len(shown_frames)} outer frames omitted)")

    if trace_excerpt:
        lines.append("")
        lines.append("## Sanitized Trace Log")
        fence = _fence_for_content(trace_excerpt)
        lines.append(f"{fence}text")
        lines.append(trace_excerpt)
        lines.append(fence)

    for ctx in matched_files:
        lines.append("")
        hit_csv = ", ".join(str(ln) for ln in ctx.hit_lines)
        sym_label = f" ({', '.join(ctx.symbols)})" if ctx.symbols else ""
        lines.append(f"## {ctx.rel_path} [lines {hit_csv}]{sym_label}")
        fence_focal = _fence_for_content(ctx.focal_snippet)
        lines.append(f"{fence_focal}text")
        if ctx.focal_snippet:
            lines.append(ctx.focal_snippet)
        lines.append(fence_focal)

        if ctx.skeleton_summary:
            lines.append("")
            lines.append(f"### Structural Skeleton: {ctx.rel_path}")
            tag = _FENCE_TAG_BY_LANGUAGE.get(ctx.language, "text")
            fence_sk = _fence_for_content(ctx.skeleton_summary)
            lines.append(f"{fence_sk}{tag}")
            lines.append(ctx.skeleton_summary.rstrip("\n"))
            lines.append(fence_sk)

    lines.append("")
    return "\n".join(lines)


def _render_trace_xml(
    *,
    root_name: str,
    headlines: Sequence[str],
    frames: Sequence[TraceFrame],
    matched_files: Sequence[TraceFileContext],
    unmatched_frames: Sequence[TraceFrame],
    external_frame_count: int,
    budget: int | None,
    redaction_count: int,
    trace_excerpt: str,
    max_summary_frames: int | None = None,
) -> str:
    budget_attr = f' budget="{budget}"' if budget is not None else ""
    lines: list[str] = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        (
            f"<trace_bundle"
            f" repository={xml_quoteattr(_clean_xml_text(root_name))}"
            f' frames_parsed="{len(frames)}"'
            f' matched_files="{len(matched_files)}"'
            f' unmatched_frames="{len(unmatched_frames)}"'
            f' external_frames="{external_frame_count}"'
            f"{budget_attr}"
            f' redactions="{redaction_count}">'
        ),
    ]

    if headlines:
        lines.append("  <headlines>")
        for hl in headlines[:3]:
            lines.append(f"    <headline>{xml_escape(_clean_xml_text(hl))}</headline>")
        lines.append("  </headlines>")

    if trace_excerpt:
        lines.append(f"  <sanitized_trace>{xml_escape(_clean_xml_text(trace_excerpt))}</sanitized_trace>")

    shown_frames = (
        frames
        if max_summary_frames is None
        else (frames[:max_summary_frames] if max_summary_frames > 0 else ())
    )
    if shown_frames:
        lines.append("  <frames>")
        for fr in shown_frames:
            col_attr = f' column="{fr.column}"' if fr.column is not None else ""
            sym_attr = f" symbol={xml_quoteattr(_clean_xml_text(fr.symbol))}" if fr.symbol else ""
            msg_attr = f" message={xml_quoteattr(_clean_xml_text(fr.message))}" if fr.message else ""
            lines.append(
                f"    <frame path={xml_quoteattr(_clean_xml_text(fr.raw_path))}"
                f' line="{fr.line}"'
                f"{col_attr}"
                f' ecosystem="{fr.ecosystem}"'
                f"{sym_attr}"
                f"{msg_attr} />"
            )
        lines.append("  </frames>")

    lines.append("  <matched_files>")
    for ctx in matched_files:
        hits_str = ",".join(str(x) for x in ctx.hit_lines)
        syms_str = ",".join(ctx.symbols)
        lines.append(
            f"    <file path={xml_quoteattr(_clean_xml_text(ctx.rel_path))}"
            f" language={xml_quoteattr(_clean_xml_text(ctx.language))}"
            f" hit_lines={xml_quoteattr(hits_str)}"
            f" symbols={xml_quoteattr(_clean_xml_text(syms_str))}"
            f' tokens="{ctx.tokens}"'
            f' redactions="{ctx.redaction_count}">'
        )
        lines.append(
            f"      <focal_snippet>{xml_escape(_clean_xml_text(ctx.focal_snippet))}</focal_snippet>"
        )
        if ctx.skeleton_summary:
            lines.append(
                f"      <skeleton_summary>{xml_escape(_clean_xml_text(ctx.skeleton_summary))}</skeleton_summary>"
            )
        lines.append("    </file>")
    lines.append("  </matched_files>")
    lines.append("</trace_bundle>\n")
    return "\n".join(lines)


def _frame_to_dict(fr: TraceFrame) -> dict[str, object]:
    return {
        "raw_path": fr.raw_path,
        "line": fr.line,
        "column": fr.column,
        "symbol": fr.symbol,
        "message": fr.message,
        "ecosystem": fr.ecosystem,
    }


def _render_trace_json(
    *,
    root_name: str,
    headlines: Sequence[str],
    frames: Sequence[TraceFrame],
    matched_files: Sequence[TraceFileContext],
    unmatched_frames: Sequence[TraceFrame],
    external_frame_count: int,
    budget: int | None,
    redaction_count: int,
    trace_excerpt: str,
    max_summary_frames: int | None = None,
    compact: bool = False,
) -> str:
    shown_frames = (
        frames
        if max_summary_frames is None
        else (frames[:max_summary_frames] if max_summary_frames > 0 else ())
    )
    shown_unmatched = (
        unmatched_frames
        if max_summary_frames is None
        else (unmatched_frames[:max_summary_frames] if max_summary_frames > 0 else ())
    )
    payload: dict[str, object] = {
        "repository": root_name,
        "metadata": {
            "frames_parsed": len(frames),
            "matched_files": len(matched_files),
            "unmatched_frames": len(unmatched_frames),
            "external_frame_count": external_frame_count,
            "budget": budget,
            "redactions": redaction_count,
            "headlines": list(headlines[:3]) if max_summary_frames != 0 else [],
        },
        "frames": [_frame_to_dict(fr) for fr in shown_frames],
        "matched_files": [
            {
                "rel_path": ctx.rel_path,
                "language": ctx.language,
                "hit_lines": list(ctx.hit_lines),
                "symbols": list(ctx.symbols),
                "focal_snippet": ctx.focal_snippet,
                "skeleton_summary": ctx.skeleton_summary,
                "tokens": ctx.tokens,
                "redactions": ctx.redaction_count,
            }
            for ctx in matched_files
        ],
        "unmatched_frames": [_frame_to_dict(fr) for fr in shown_unmatched],
    }
    if trace_excerpt:
        payload["sanitized_trace"] = trace_excerpt
    if compact:
        return json.dumps(payload, separators=(",", ":")) + "\n"
    return json.dumps(payload, indent=2) + "\n"


def _render_trace_output(
    output_format: TraceOutputFormat,
    *,
    root_name: str,
    headlines: Sequence[str],
    frames: Sequence[TraceFrame],
    matched_files: Sequence[TraceFileContext],
    unmatched_frames: Sequence[TraceFrame],
    external_frame_count: int,
    budget: int | None,
    redaction_count: int,
    trace_excerpt: str,
    max_summary_frames: int | None = None,
    compact_json: bool = False,
) -> str:
    if output_format == "markdown":
        return _render_trace_markdown(
            root_name=root_name,
            headlines=headlines,
            frames=frames,
            matched_files=matched_files,
            unmatched_frames=unmatched_frames,
            external_frame_count=external_frame_count,
            budget=budget,
            redaction_count=redaction_count,
            trace_excerpt=trace_excerpt,
            max_summary_frames=max_summary_frames,
        )
    if output_format == "xml":
        return _render_trace_xml(
            root_name=root_name,
            headlines=headlines,
            frames=frames,
            matched_files=matched_files,
            unmatched_frames=unmatched_frames,
            external_frame_count=external_frame_count,
            budget=budget,
            redaction_count=redaction_count,
            trace_excerpt=trace_excerpt,
            max_summary_frames=max_summary_frames,
        )
    if output_format == "json":
        return _render_trace_json(
            root_name=root_name,
            headlines=headlines,
            frames=frames,
            matched_files=matched_files,
            unmatched_frames=unmatched_frames,
            external_frame_count=external_frame_count,
            budget=budget,
            redaction_count=redaction_count,
            trace_excerpt=trace_excerpt,
            max_summary_frames=max_summary_frames,
            compact=compact_json,
        )
    raise ValueError(f"Unsupported trace bundle output format: {output_format}")


def _compute_ctx_tokens(focal_snippet: str, skeleton_summary: str | None) -> int:
    tok = estimate_tokens(focal_snippet, is_code=True) if focal_snippet else 0
    if skeleton_summary:
        tok += estimate_tokens(skeleton_summary, is_code=True)
    return tok


def build_trace_bundle(
    trace_text: str,
    files: Sequence[ScannedFile],
    *,
    root_name: str = "repository",
    budget: int | None = None,
    context_lines: int = 8,
    include_skeleton: bool = True,
    redact: bool = True,
    output_format: TraceOutputFormat = "markdown",
) -> TraceBundleResult:
    """Parse trace_text, resolve workspace files, extract focal crash windows, and fit to budget."""
    if budget is not None and budget <= 0:
        raise ValueError("Token budget must be a positive integer")
    if output_format not in ("markdown", "xml", "json"):
        raise ValueError(f"Unsupported output format: {output_format}")

    cleaned_trace = strip_ansi_and_bom(trace_text)
    if redact:
        sanitized_trace, trace_redactions = _redact_text_with_crash_secrets(
            cleaned_trace, file_path="<trace>"
        )
    else:
        sanitized_trace = cleaned_trace
        trace_redactions = 0

    frames = parse_trace_frames(sanitized_trace)
    headlines = extract_trace_headlines(sanitized_trace)
    resolution = resolve_frames_to_files(frames, files)

    redacted_source_by_rel: dict[str, str] = {}
    matched_contexts: list[TraceFileContext] = []

    for target in resolution.matched:
        sc_file = target.file
        if redact:
            clean_src, file_reds = _redact_text_with_crash_secrets(
                sc_file.content, file_path=sc_file.rel_path
            )
        else:
            clean_src = sc_file.content
            file_reds = 0
        redacted_source_by_rel[sc_file.rel_path] = clean_src

        focal_snippet, inferred_syms = extract_focal_snippet(
            clean_src,
            sc_file.language,
            target.hit_lines,
            context_lines=context_lines,
            include_enclosing=True,
        )

        merged_syms = list(target.symbols)
        for s in inferred_syms:
            if s not in merged_syms:
                merged_syms.append(s)

        skel_summary: str | None = None
        if include_skeleton and supports_skeleton(sc_file.language):
            sk = skeletonize(clean_src, file_path=sc_file.rel_path, language=sc_file.language)
            if sk.supported and sk.content.strip():
                skel_summary = sk.content.strip()

        matched_contexts.append(
            TraceFileContext(
                rel_path=sc_file.rel_path,
                language=sc_file.language,
                hit_lines=target.hit_lines,
                symbols=tuple(merged_syms),
                focal_snippet=focal_snippet,
                skeleton_summary=skel_summary,
                tokens=_compute_ctx_tokens(focal_snippet, skel_summary),
                redaction_count=file_reds,
            )
        )

    active_contexts = list(matched_contexts)
    trace_excerpt = _truncate_trace_log(sanitized_trace, 60)
    max_summary_frames: int | None = None
    compact_json = False

    def _total_redactions() -> int:
        return trace_redactions + sum(c.redaction_count for c in active_contexts)

    def _rerender() -> tuple[str, int]:
        text = _render_trace_output(
            output_format,
            root_name=root_name,
            headlines=headlines,
            frames=frames,
            matched_files=active_contexts,
            unmatched_frames=resolution.unmatched_frames,
            external_frame_count=resolution.external_frame_count,
            budget=budget,
            redaction_count=_total_redactions(),
            trace_excerpt=trace_excerpt,
            max_summary_frames=max_summary_frames,
            compact_json=compact_json,
        )
        return text, estimate_tokens(text, is_code=True)

    rendered, rendered_tokens = _rerender()

    if budget is not None and rendered_tokens > budget:
        # Stage 1: Trim and then drop raw trace log tail
        for max_ln in (20, 8, 0):
            trace_excerpt = _truncate_trace_log(sanitized_trace, max_ln)
            rendered, rendered_tokens = _rerender()
            if rendered_tokens <= budget:
                break

    if budget is not None and rendered_tokens > budget:
        # Stage 2: Drop skeleton summaries from shallowest outer files down to root-cause file
        for idx in range(len(active_contexts) - 1, -1, -1):
            ctx = active_contexts[idx]
            if ctx.skeleton_summary is not None:
                ctx.skeleton_summary = None
                ctx.tokens = _compute_ctx_tokens(ctx.focal_snippet, None)
                rendered, rendered_tokens = _rerender()
                if rendered_tokens <= budget:
                    break

    if budget is not None and rendered_tokens > budget:
        # Stage 3: Drop shallowest outer frames/files first while keeping root-cause active_contexts[0]
        while len(active_contexts) > 1 and rendered_tokens > budget:
            active_contexts.pop()
            rendered, rendered_tokens = _rerender()

    if budget is not None and rendered_tokens > budget:
        # Stage 4: Trim frame summary list & tighten focal window around root-cause hit line
        for cap_frames in (5, 2, 1, 0):
            max_summary_frames = cap_frames
            if output_format == "json":
                compact_json = True
            rendered, rendered_tokens = _rerender()
            if rendered_tokens <= budget:
                break

    if budget is not None and rendered_tokens > budget and active_contexts:
        root_ctx = active_contexts[0]
        root_target = resolution.matched[0]
        primary_hit = (root_target.frames[0].line,) if root_target.frames else root_ctx.hit_lines[:1]
        root_src = redacted_source_by_rel[root_ctx.rel_path]

        for tight_win, use_enclosing in ((4, False), (2, False), (1, False), (0, False)):
            tight_focal, _ = extract_focal_snippet(
                root_src,
                root_ctx.language,
                primary_hit,
                context_lines=tight_win,
                include_enclosing=use_enclosing,
            )
            root_ctx.focal_snippet = tight_focal
            root_ctx.tokens = _compute_ctx_tokens(tight_focal, None)
            rendered, rendered_tokens = _rerender()
            if rendered_tokens <= budget:
                break

    if budget is not None and rendered_tokens > budget:
        # Stage 5: Ultra-tiny budget guard — drop remaining file blocks or emit minimal valid shell
        if active_contexts:
            active_contexts.clear()
            headlines = ()
            rendered, rendered_tokens = _rerender()

        if rendered_tokens > budget:
            if output_format == "json":
                rendered = '{"matched_files":[]}\n'
            elif output_format == "xml":
                rendered = "<trace_bundle />\n"
            else:
                rendered = f"# {root_name[:16]}\n"
            rendered_tokens = estimate_tokens(rendered, is_code=True)

    return TraceBundleResult(
        frames=frames,
        matched_files=active_contexts,
        unmatched_frames=resolution.unmatched_frames,
        external_frame_count=resolution.external_frame_count,
        total_tokens=rendered_tokens,
        budget=budget,
        redaction_count=_total_redactions(),
        output_format=output_format,
        rendered=rendered,
    )


def pack_trace_from_repo(
    trace_text: str,
    root: str | Path = ".",
    *,
    budget: int | None = None,
    context_lines: int = 8,
    include_skeleton: bool = True,
    redact: bool = True,
    output_format: TraceOutputFormat = "markdown",
    scan_options: ScanOptions | None = None,
) -> TraceBundleResult:
    """Scan repository root and build a budget-fitted debug context bundle for trace_text."""
    target = Path(root).resolve()
    files = scan_repository(target, scan_options)
    root_name = target.name or str(target)
    return build_trace_bundle(
        trace_text,
        files,
        root_name=root_name,
        budget=budget,
        context_lines=context_lines,
        include_skeleton=include_skeleton,
        redact=redact,
        output_format=output_format,
    )
