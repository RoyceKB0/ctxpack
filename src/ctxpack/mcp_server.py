"""Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 stdio server for ctxpack."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import io
import json
from pathlib import Path
import re
import sys
from typing import Any, BinaryIO, Literal, Sequence, TextIO

from ctxpack import __version__
from ctxpack.git_ctx import build_diff_bundle
from ctxpack.graph import SliceDirection, build_dependency_graph, slice_around
from ctxpack.packer import BundleFormat, PackOptions, pack_files, pack_repository
from ctxpack.redactor import audit_files_for_secrets, redact_secrets
from ctxpack.scanner import ScanOptions, ScannedFile, scan_repository
from ctxpack.skeleton import skeletonize
from ctxpack.tokenizer import TokenProfile, profile_files
from ctxpack.trace import pack_trace_from_repo

PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS: frozenset[str] = frozenset({"2024-11-05", "2025-03-26"})
JSONRPC_VERSION = "2.0"

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

DEFAULT_MAX_FRAME_BYTES = 4_194_304
DEFAULT_MAX_JSON_DEPTH = 32
DEFAULT_MAX_BUDGET_CAP = 2_000_000
DEFAULT_MAX_TOOL_OUTPUT_CHARS = 400_000

RESOURCE_PROFILE_SUMMARY_URI = "ctxpack://profile/summary"
RESOURCE_MAP_FILES_URI = "ctxpack://map/files"

PROMPT_ARCHITECTURE_REVIEW = "architecture-review"
PROMPT_BUG_INVESTIGATION = "bug-investigation"

FramingMode = Literal["line", "content-length"]

_MAX_HEADER_COUNT = 64
_MAX_HEADER_LINE_BYTES = 8192
_DRAIN_CHUNK_BYTES = 65536
_HEADER_START_RE = re.compile(rb"^(?:content-length|content-type)\s*:", re.IGNORECASE)
_VALID_BUNDLE_FORMATS: frozenset[str] = frozenset({"markdown", "xml", "json"})
_VALID_SLICE_DIRECTIONS: frozenset[str] = frozenset({"both", "deps", "dependents"})


@dataclass(slots=True, frozen=True)
class McpJsonLimits:
    """Hard protocol frame, JSON nesting depth, token budget, and output caps."""

    max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES
    max_json_depth: int = DEFAULT_MAX_JSON_DEPTH
    max_budget_cap: int = DEFAULT_MAX_BUDGET_CAP
    max_tool_output_chars: int = DEFAULT_MAX_TOOL_OUTPUT_CHARS

    def __post_init__(self) -> None:
        if isinstance(self.max_frame_bytes, bool) or self.max_frame_bytes <= 0:
            raise ValueError("max_frame_bytes must be a positive integer")
        if isinstance(self.max_json_depth, bool) or self.max_json_depth <= 0:
            raise ValueError("max_json_depth must be a positive integer")
        if isinstance(self.max_budget_cap, bool) or self.max_budget_cap <= 0:
            raise ValueError("max_budget_cap must be a positive integer")
        if isinstance(self.max_tool_output_chars, bool) or self.max_tool_output_chars <= 0:
            raise ValueError("max_tool_output_chars must be a positive integer")


class _JsonRpcError(Exception):
    """Protocol-level JSON-RPC 2.0 error mapped to an error response frame."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


class _ToolExecutionError(Exception):
    """Tool-level execution or sandbox error mapped to an MCP isError=True result."""


@dataclass(slots=True, frozen=True)
class _FramedInput:
    """A single raw JSON-RPC message read from stdio together with its wire framing."""

    raw_bytes: bytes
    framing: FramingMode
    protocol_error: str | None = None
    error_code: int = PARSE_ERROR


def _check_raw_json_depth(text: str, max_depth: int) -> int:
    """Iteratively scan raw JSON text and raise _JsonRpcError(-32600) if nesting > max_depth."""
    in_string = False
    escape = False
    depth = 0
    observed_max = 0

    for ch in text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue

        if ch == '"':
            in_string = True
        elif ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                raise _JsonRpcError(
                    INVALID_REQUEST,
                    f"Invalid Request: JSON nesting depth exceeds max_json_depth ({max_depth}).",
                )
            if depth > observed_max:
                observed_max = depth
        elif ch == "}" or ch == "]":
            if depth > 0:
                depth -= 1

    return observed_max


def _check_parsed_json_depth(root_value: Any, max_depth: int) -> int:
    """Iteratively verify nesting depth of a pre-parsed dict/list without recursion."""
    if not isinstance(root_value, (dict, list)):
        return 0

    observed_max = 0
    # Track active ancestor container ids along paths using enter/exit markers
    active_ids: set[int] = set()
    stack: list[tuple[Any, int, bool]] = [(root_value, 1, False)]

    while stack:
        current, depth, exiting = stack.pop()
        obj_id = id(current)
        if exiting:
            active_ids.discard(obj_id)
            continue

        if depth > max_depth:
            raise _JsonRpcError(
                INVALID_REQUEST,
                f"Invalid Request: JSON nesting depth exceeds max_json_depth ({max_depth}).",
            )
        if obj_id in active_ids:
            raise _JsonRpcError(
                INVALID_REQUEST,
                "Invalid Request: cyclic container reference in message.",
            )
        if depth > observed_max:
            observed_max = depth

        active_ids.add(obj_id)
        stack.append((current, depth, True))

        if isinstance(current, dict):
            for val in current.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1, False))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1, False))

    return observed_max


def _build_tool_definitions() -> list[dict[str, Any]]:
    """Return fresh strict JSON Schema definitions for all 8 ctxpack MCP tools."""
    return [
        {
            "name": "ctxpack_tree",
            "description": (
                "Profile workspace BPE token usage broken down by directory, "
                "programming language, and top largest files."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "subpath": {
                        "type": "string",
                        "description": (
                            "Optional relative directory or file path inside the "
                            "workspace root (defaults to '.')."
                        ),
                    },
                    "top": {
                        "type": "integer",
                        "description": (
                            "Maximum number of largest files to include in top_files "
                            "(1-200, default 20)."
                        ),
                    },
                    "include": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": (
                            "Optional glob patterns restricting which files are profiled "
                            "(for example ['src/**/*.py'])."
                        ),
                    },
                    "exclude": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional glob patterns excluded from profiling.",
                    },
                },
                "required": [],
                "additionalProperties": False,
            },
        },
        {
            "name": "ctxpack_bundle",
            "description": (
                "Pack workspace files into a token-budgeted, secret-redacted context "
                "bundle in Markdown, XML, or JSON format."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "subpath": {
                        "type": "string",
                        "description": (
                            "Optional relative directory or file path inside the "
                            "workspace root (defaults to '.')."
                        ),
                    },
                    "budget": {
                        "type": "integer",
                        "description": (
                            "Optional positive token budget cap for the rendered bundle."
                        ),
                    },
                    "auto_skeleton": {
                        "type": "boolean",
                        "description": (
                            "Keep highest-priority files in full fidelity and degrade "
                            "lower-priority files to AST/brace skeletons to fit budget."
                        ),
                    },
                    "skeleton": {
                        "type": "boolean",
                        "description": (
                            "Compress all supported source files into structural API "
                            "skeletons (mutually exclusive with auto_skeleton)."
                        ),
                    },
                    "output_format": {
                        "type": "string",
                        "enum": ["markdown", "xml", "json"],
                        "description": (
                            "Bundle serialization format: 'markdown' (default), 'xml', or 'json'."
                        ),
                    },
                    "include": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional glob patterns restricting bundled files.",
                    },
                    "exclude": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional glob patterns excluded from the bundle.",
                    },
                },
                "required": [],
                "additionalProperties": False,
            },
        },
        {
            "name": "ctxpack_skeleton",
            "description": (
                "Compress one or more workspace files into structural AST or brace API "
                "signatures with token savings metrics."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": (
                            "Non-empty list of relative file paths inside the workspace "
                            "root to skeletonize."
                        ),
                    },
                },
                "required": ["paths"],
                "additionalProperties": False,
            },
        },
        {
            "name": "ctxpack_search",
            "description": (
                "Search gitignore-filtered workspace files by literal string or regular "
                "expression with bounded context lines and automatic secret redaction."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pattern": {
                        "type": "string",
                        "description": (
                            "Non-empty literal string or regular expression pattern to match."
                        ),
                    },
                    "is_regex": {
                        "type": "boolean",
                        "description": (
                            "Treat pattern as a regular expression when true, or exact "
                            "literal text when false (default false)."
                        ),
                    },
                    "context_lines": {
                        "type": "integer",
                        "description": (
                            "Number of surrounding lines before and after each match "
                            "(0-20, default 2)."
                        ),
                    },
                    "max_matches": {
                        "type": "integer",
                        "description": (
                            "Maximum total matches returned across the workspace "
                            "(1-500, default 50)."
                        ),
                    },
                    "include": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": (
                            "Optional glob patterns restricting which files are searched."
                        ),
                    },
                },
                "required": ["pattern"],
                "additionalProperties": False,
            },
        },
        {
            "name": "ctxpack_audit_secrets",
            "description": (
                "Scan workspace files for hardcoded credentials, API keys, private keys, "
                "and .env secrets, returning masked line and column findings."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "subpath": {
                        "type": "string",
                        "description": (
                            "Optional relative directory or file path inside the "
                            "workspace root (defaults to '.')."
                        ),
                    },
                    "include": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional glob patterns restricting scanned files.",
                    },
                    "exclude": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional glob patterns excluded from secret scanning.",
                    },
                },
                "required": [],
                "additionalProperties": False,
            },
        },
        {
            "name": "ctxpack_slice",
            "description": (
                "Compute an N-hop dependency graph blast-radius slice around target "
                "file(s) and pack the sliced modules into a secret-redacted context bundle."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "targets": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": (
                            "Non-empty list of relative file paths or unambiguous path "
                            "suffixes inside the workspace to slice around."
                        ),
                    },
                    "hops": {
                        "type": "integer",
                        "description": (
                            "Maximum dependency graph hop distance from targets "
                            "(0-10, default 2)."
                        ),
                    },
                    "direction": {
                        "type": "string",
                        "enum": ["both", "deps", "dependents"],
                        "description": (
                            "Graph traversal direction: 'both' (default), 'deps' "
                            "(imports), or 'dependents' (importers)."
                        ),
                    },
                    "budget": {
                        "type": "integer",
                        "description": (
                            "Optional positive token budget cap for the sliced context bundle."
                        ),
                    },
                    "output_format": {
                        "type": "string",
                        "enum": ["markdown", "xml", "json"],
                        "description": (
                            "Bundle serialization format: 'markdown' (default), 'xml', or 'json'."
                        ),
                    },
                },
                "required": ["targets"],
                "additionalProperties": False,
            },
        },
        {
            "name": "ctxpack_trace",
            "description": (
                "Parse a multi-language stack trace or compiler error log and pack "
                "root-cause enclosing source functions and skeletons into a debug bundle."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "trace_text": {
                        "type": "string",
                        "description": (
                            "Non-empty crash traceback, panic log, or compiler error text."
                        ),
                    },
                    "budget": {
                        "type": "integer",
                        "description": (
                            "Optional positive token budget cap for the debug bundle."
                        ),
                    },
                    "context_lines": {
                        "type": "integer",
                        "description": (
                            "Surrounding source lines around each crash frame (0-30, default 8)."
                        ),
                    },
                    "output_format": {
                        "type": "string",
                        "enum": ["markdown", "xml", "json"],
                        "description": (
                            "Bundle serialization format: 'markdown' (default), 'xml', or 'json'."
                        ),
                    },
                },
                "required": ["trace_text"],
                "additionalProperties": False,
            },
        },
        {
            "name": "ctxpack_diff",
            "description": (
                "Build a surgical git diff or patch review bundle combining unified hunks, "
                "enclosing AST or brace functions, and secret redaction."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rev": {
                        "type": "string",
                        "description": (
                            "Optional git revision or range to diff (for example 'HEAD~1..HEAD')."
                        ),
                    },
                    "staged": {
                        "type": "boolean",
                        "description": (
                            "Inspect staged git index changes (--cached) when true (default false)."
                        ),
                    },
                    "diff_text": {
                        "type": "string",
                        "description": (
                            "Optional raw unified diff patch text instead of running git diff."
                        ),
                    },
                    "budget": {
                        "type": "integer",
                        "description": (
                            "Optional positive token budget cap for the surgical diff bundle."
                        ),
                    },
                    "output_format": {
                        "type": "string",
                        "enum": ["markdown", "xml", "json"],
                        "description": (
                            "Bundle serialization format: 'markdown' (default), 'xml', or 'json'."
                        ),
                    },
                },
                "required": [],
                "additionalProperties": False,
            },
        },
        {
            "name": "ctxpack_delta",
            "description": (
                "Build a multi-turn incremental session delta bundle containing only "
                "added, modified, deleted ([DELETED] tombstones), and 1-hop signature-impacted "
                "dependent files relative to a workspace session manifest."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "manifest_path": {
                        "type": "string",
                        "description": (
                            "Relative workspace path to the session manifest JSON file "
                            "(for example '.ctxpack-manifest.json')."
                        ),
                    },
                    "include_impacted_dependents": {
                        "type": "boolean",
                        "description": (
                            "Include 1-hop dependent module skeletons when an imported file's "
                            "public signature changed (default true)."
                        ),
                    },
                    "update_manifest": {
                        "type": "boolean",
                        "description": (
                            "Update the manifest file on disk with current workspace hashes "
                            "after computing the delta (default false)."
                        ),
                    },
                    "budget": {
                        "type": "integer",
                        "description": (
                            "Optional positive token budget cap for the rendered delta bundle."
                        ),
                    },
                    "output_format": {
                        "type": "string",
                        "enum": ["markdown", "xml", "json"],
                        "description": (
                            "Bundle serialization format: 'markdown' (default), 'xml', or 'json'."
                        ),
                    },
                },
                "required": ["manifest_path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "ctxpack_symbols",
            "description": (
                "Index intra-file symbols or slice a monolith file into focal full-code "
                "symbols, call-graph neighbors, and sibling skeletons within a token budget."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Relative workspace path to the target source file.",
                    },
                    "targets": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": (
                            "Symbol names, 'Class.method' selectors, or wildcards to keep in full."
                        ),
                    },
                    "query": {
                        "type": "string",
                        "description": "BM25 query used to rank focal symbols inside the file.",
                    },
                    "hops": {
                        "type": "integer",
                        "description": "Intra-file call-graph hops around focal symbols (0-5, default 1).",
                    },
                    "direction": {
                        "type": "string",
                        "enum": ["both", "callees", "callers"],
                        "description": "Call-graph traversal direction (default 'both').",
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["slice", "list", "mermaid"],
                        "description": "Operation mode: 'slice' (default), 'list', or 'mermaid'.",
                    },
                    "budget": {
                        "type": "integer",
                        "description": "Optional positive token budget cap.",
                    },
                    "output_format": {
                        "type": "string",
                        "enum": ["markdown", "xml", "json"],
                        "description": "Output format: 'markdown' (default), 'xml', or 'json'.",
                    },
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
    ]


def _build_resource_definitions() -> list[dict[str, str]]:
    """Return MCP resource descriptors exposed by the workspace server."""
    return [
        {
            "uri": RESOURCE_PROFILE_SUMMARY_URI,
            "name": "Workspace Token Profile Summary",
            "description": (
                "JSON token, byte, line, directory, and language breakdown for the workspace."
            ),
            "mimeType": "application/json",
        },
        {
            "uri": RESOURCE_MAP_FILES_URI,
            "name": "Ranked Workspace File Index",
            "description": (
                "Ranked file index sorted by BPE token footprint with language and share metrics."
            ),
            "mimeType": "application/json",
        },
    ]


def _build_prompt_definitions() -> list[dict[str, Any]]:
    """Return structured MCP prompt templates exposed by the workspace server."""
    return [
        {
            "name": PROMPT_ARCHITECTURE_REVIEW,
            "description": (
                "Structured architectural review prompt guided by workspace token profile, "
                "API skeletons, and module boundaries."
            ),
            "arguments": [
                {
                    "name": "focus_area",
                    "description": (
                        "Optional subsystem, directory, or quality attribute to emphasize."
                    ),
                    "required": False,
                },
                {
                    "name": "token_budget",
                    "description": (
                        "Optional target token budget for context packing (for example '64000')."
                    ),
                    "required": False,
                },
            ],
        },
        {
            "name": PROMPT_BUG_INVESTIGATION,
            "description": (
                "Root-cause debugging prompt combining targeted symbol search, structural "
                "skeletons, and secret-safe context bundles."
            ),
            "arguments": [
                {
                    "name": "symptom",
                    "description": (
                        "Observed failure message, exception summary, or unexpected behavior."
                    ),
                    "required": True,
                },
                {
                    "name": "suspect_path",
                    "description": (
                        "Optional relative file or directory path where the defect likely lives."
                    ),
                    "required": False,
                },
            ],
        },
    ]


_TOOL_SCHEMA_BY_NAME: dict[str, dict[str, Any]] = {
    spec["name"]: spec for spec in _build_tool_definitions()
}


def _is_valid_jsonrpc_id(value: Any) -> bool:
    """Return True if value is a valid JSON-RPC 2.0 request identifier."""
    if value is None:
        return True
    if isinstance(value, bool):
        return False
    return isinstance(value, (str, int, float))


def _make_error_response(
    req_id: Any,
    code: int,
    message: str,
    data: Any = None,
) -> dict[str, Any]:
    safe_id = req_id if _is_valid_jsonrpc_id(req_id) else None
    err_obj: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err_obj["data"] = data
    return {
        "jsonrpc": JSONRPC_VERSION,
        "id": safe_id,
        "error": err_obj,
    }


def _make_result_response(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {
        "jsonrpc": JSONRPC_VERSION,
        "id": req_id,
        "result": result,
    }


def _make_tool_result(text: str, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }


def _validate_string_list(value: Any, field_name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise _ToolExecutionError(f"Argument '{field_name}' must be an array of strings.")
    return tuple(value)


def _validate_strict_int(
    value: Any,
    field_name: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _ToolExecutionError(f"Argument '{field_name}' must be an integer.")
    if minimum is not None and value < minimum:
        raise _ToolExecutionError(f"Argument '{field_name}' must be >= {minimum} (got {value}).")
    if maximum is not None and value > maximum:
        raise _ToolExecutionError(f"Argument '{field_name}' must be <= {maximum} (got {value}).")
    return value


def _validate_strict_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise _ToolExecutionError(f"Argument '{field_name}' must be a boolean.")
    return value


def _validate_output_format(raw_value: Any) -> BundleFormat:
    if raw_value is None:
        return "markdown"
    if not isinstance(raw_value, str) or raw_value not in _VALID_BUNDLE_FORMATS:
        raise _ToolExecutionError(
            "Argument 'output_format' must be one of 'markdown', 'xml', or 'json'."
        )
    return raw_value  # type: ignore[return-value]


def _serialize_profile_summary(
    root_name: str,
    subpath: str,
    profile: TokenProfile,
    *,
    top: int,
) -> dict[str, Any]:
    return {
        "workspace": root_name,
        "subpath": subpath,
        "total_files": profile.total_files,
        "total_tokens": profile.total_tokens,
        "total_bytes": profile.total_bytes,
        "total_lines": profile.total_lines,
        "per_directory": [
            {
                "directory": d.name,
                "tokens": d.tokens,
                "file_count": d.file_count,
                "size_bytes": d.size_bytes,
                "share": round(d.share, 4),
            }
            for d in profile.per_directory
        ],
        "per_language": [
            {
                "language": lang.name,
                "tokens": lang.tokens,
                "file_count": lang.file_count,
                "size_bytes": lang.size_bytes,
                "share": round(lang.share, 4),
            }
            for lang in profile.per_language
        ],
        "top_files": [
            {
                "path": f.rel_path,
                "directory": f.directory,
                "language": f.language,
                "tokens": f.tokens,
                "size_bytes": f.size_bytes,
                "line_count": f.line_count,
                "share": round(f.share, 4),
            }
            for f in profile.per_file[:top]
        ],
    }


@dataclass(slots=True, init=False)
class CtxpackMcpServer:
    """Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 server for ctxpack."""

    root: Path
    limits: McpJsonLimits
    verbose: bool
    stderr: TextIO | None
    initialized: bool

    def __init__(
        self,
        root: str | Path = ".",
        *,
        limits: McpJsonLimits | None = None,
        verbose: bool = False,
        stderr: TextIO | None = None,
    ) -> None:
        self.root = Path(root).resolve()
        self.limits = limits if limits is not None else McpJsonLimits()
        self.verbose = verbose
        self.stderr = stderr
        self.initialized = False

    def _log(self, message: str) -> None:
        """Write diagnostic log message exclusively to stderr when verbose is enabled."""
        if not self.verbose:
            return
        err_stream = self.stderr if self.stderr is not None else sys.stderr
        try:
            err_stream.write(f"[ctxpack-mcp] {message}\n")
            err_stream.flush()
        except OSError:
            pass

    def _make_bounded_tool_result(self, text: str, *, is_error: bool = False) -> dict[str, Any]:
        """Return MCP tool result enforcing self.limits.max_tool_output_chars."""
        cap = self.limits.max_tool_output_chars
        if len(text) > cap:
            provisional_omitted = len(text) - cap
            notice = (
                f"\n... [ctxpack-mcp: output truncated at {cap} chars; "
                f"{provisional_omitted}+ chars omitted]"
            )
            if cap > len(notice) + 16:
                keep = cap - len(notice)
                text = text[:keep] + notice
            else:
                text = text[:cap]
        return _make_tool_result(text, is_error=is_error)

    def _validate_budget_arg(self, raw_budget: Any) -> int | None:
        if raw_budget is None:
            return None
        return _validate_strict_int(
            raw_budget,
            "budget",
            minimum=1,
            maximum=self.limits.max_budget_cap,
        )

    def _resolve_sandboxed_path(self, raw_path: str | None, *, allow_root: bool) -> Path:
        """Resolve a user-supplied relative path strictly inside self.root."""
        if raw_path is None:
            if allow_root:
                return self.root
            raise _ToolExecutionError("Path must be a non-empty relative file path.")

        if not isinstance(raw_path, str):
            raise _ToolExecutionError("Path argument must be a string.")

        if "\x00" in raw_path:
            raise _ToolExecutionError("Invalid path containing NUL byte.")

        stripped = raw_path.strip()
        if not stripped or stripped == ".":
            if allow_root:
                return self.root
            raise _ToolExecutionError(
                "File path cannot be empty or refer to the workspace root directory."
            )

        if stripped.startswith(("/", "\\")):
            raise _ToolExecutionError(
                f"Path traversal rejected: '{raw_path}' must be relative to workspace root."
            )

        candidate_rel = Path(stripped)
        if candidate_rel.is_absolute() or candidate_rel.anchor:
            raise _ToolExecutionError(
                f"Path traversal rejected: absolute or rooted path '{raw_path}' "
                "is outside workspace sandbox."
            )

        try:
            resolved = (self.root / candidate_rel).resolve()
        except OSError as exc:
            raise _ToolExecutionError(f"Unable to resolve path '{raw_path}': {exc}") from exc

        if not resolved.is_relative_to(self.root):
            raise _ToolExecutionError(
                f"Path traversal rejected: '{raw_path}' resolves outside workspace root."
            )

        if not allow_root and resolved == self.root:
            raise _ToolExecutionError(
                f"Expected a file path inside workspace root, got directory '{raw_path}'."
            )

        return resolved

    def _validate_sandboxed_slice_target(self, raw_target: str) -> str:
        """Validate a slice target path or suffix without allowing workspace escape."""
        if "\x00" in raw_target:
            raise _ToolExecutionError("Invalid target path containing NUL byte.")
        stripped = raw_target.strip()
        if not stripped or stripped == ".":
            raise _ToolExecutionError("Slice target must be a non-empty file path or suffix.")
        if stripped.startswith(("/", "\\")):
            raise _ToolExecutionError(
                f"Path traversal rejected: '{raw_target}' must be relative to workspace root."
            )
        p = Path(stripped)
        if p.is_absolute() or p.anchor:
            raise _ToolExecutionError(
                f"Path traversal rejected: absolute or rooted target '{raw_target}' is forbidden."
            )
        norm = stripped.replace("\\", "/")
        segments = [seg for seg in norm.split("/") if seg]
        if not segments or ".." in segments:
            raise _ToolExecutionError(
                f"Path traversal rejected: '{raw_target}' contains parent '..' traversal."
            )
        # Also verify resolving relative to self.root stays inside self.root (blocks escaping symlinks)
        resolved = (self.root / "/".join(segments)).resolve()
        if not resolved.is_relative_to(self.root):
            raise _ToolExecutionError(
                f"Path traversal rejected: '{raw_target}' resolves outside workspace root."
            )
        return "/".join(segments)

    def _normalize_scanned_rel_paths(self, files: Sequence[ScannedFile]) -> list[ScannedFile]:
        """Re-anchor scanned files' rel_path relative to self.root for consistent reporting."""
        normalized: list[ScannedFile] = []
        for f in files:
            try:
                rel_to_root = f.path.resolve().relative_to(self.root).as_posix()
            except ValueError:
                rel_to_root = f.rel_path
            if rel_to_root == f.rel_path:
                normalized.append(f)
            else:
                normalized.append(
                    ScannedFile(
                        path=f.path,
                        rel_path=rel_to_root,
                        language=f.language,
                        content=f.content,
                        size_bytes=f.size_bytes,
                        mtime=f.mtime,
                        line_count=f.line_count,
                    )
                )
        return normalized

    def _check_allowed_arguments(self, tool_name: str, arguments: dict[str, Any]) -> None:
        schema = _TOOL_SCHEMA_BY_NAME[tool_name]["inputSchema"]
        allowed = set(schema["properties"].keys())
        unexpected = sorted(set(arguments.keys()) - allowed)
        if unexpected:
            joined = ", ".join(unexpected)
            raise _ToolExecutionError(
                f"Unexpected argument(s) for '{tool_name}': {joined}."
            )
        for req_key in schema.get("required", ()):
            if req_key not in arguments or arguments[req_key] is None:
                raise _ToolExecutionError(
                    f"Missing required argument '{req_key}' for '{tool_name}'."
                )

    # ------------------------------------------------------------------
    # Tool implementations (8 strict-schema tools)
    # ------------------------------------------------------------------

    def _tool_tree(self, arguments: dict[str, Any]) -> dict[str, Any]:
        self._check_allowed_arguments("ctxpack_tree", arguments)
        raw_subpath = arguments.get("subpath", ".")
        if raw_subpath is None:
            raw_subpath = "."
        target = self._resolve_sandboxed_path(raw_subpath, allow_root=True)
        if not target.exists():
            raise _ToolExecutionError(f"Workspace path does not exist: '{raw_subpath}'.")

        top_raw = arguments.get("top", 20)
        top = 20 if top_raw is None else _validate_strict_int(top_raw, "top", minimum=1, maximum=200)
        include = _validate_string_list(arguments.get("include"), "include")
        exclude = _validate_string_list(arguments.get("exclude"), "exclude")

        files = self._normalize_scanned_rel_paths(
            scan_repository(target, ScanOptions(include_globs=include, exclude_globs=exclude))
        )
        profile = profile_files(files)
        rel_sub = (
            "."
            if target == self.root
            else target.relative_to(self.root).as_posix()
        )
        payload = _serialize_profile_summary(
            self.root.name or str(self.root),
            rel_sub,
            profile,
            top=top,
        )
        return self._make_bounded_tool_result(json.dumps(payload, indent=2), is_error=False)

    def _tool_bundle(self, arguments: dict[str, Any]) -> dict[str, Any]:
        self._check_allowed_arguments("ctxpack_bundle", arguments)
        raw_subpath = arguments.get("subpath", ".")
        if raw_subpath is None:
            raw_subpath = "."
        target = self._resolve_sandboxed_path(raw_subpath, allow_root=True)
        if not target.exists():
            raise _ToolExecutionError(f"Workspace path does not exist: '{raw_subpath}'.")

        budget = self._validate_budget_arg(arguments.get("budget"))

        auto_skeleton_raw = arguments.get("auto_skeleton", False)
        auto_skeleton = (
            False
            if auto_skeleton_raw is None
            else _validate_strict_bool(auto_skeleton_raw, "auto_skeleton")
        )
        skeleton_raw = arguments.get("skeleton", False)
        skeleton = (
            False
            if skeleton_raw is None
            else _validate_strict_bool(skeleton_raw, "skeleton")
        )
        if skeleton and auto_skeleton:
            raise _ToolExecutionError(
                "Arguments 'skeleton' and 'auto_skeleton' cannot both be true."
            )

        output_format = _validate_output_format(arguments.get("output_format"))
        include = _validate_string_list(arguments.get("include"), "include")
        exclude = _validate_string_list(arguments.get("exclude"), "exclude")

        pack_opts = PackOptions(
            budget=budget,
            skeleton=skeleton,
            auto_skeleton=auto_skeleton,
            output_format=output_format,
            redact=True,
            scan_options=ScanOptions(include_globs=include, exclude_globs=exclude),
        )
        result = pack_repository(target, pack_opts)
        return self._make_bounded_tool_result(result.rendered, is_error=False)

    def _tool_skeleton(self, arguments: dict[str, Any]) -> dict[str, Any]:
        self._check_allowed_arguments("ctxpack_skeleton", arguments)
        paths_val = _validate_string_list(arguments.get("paths"), "paths")
        if not paths_val:
            raise _ToolExecutionError("Argument 'paths' must contain at least one relative file path.")

        resolved_targets: list[tuple[Path, str]] = []
        for raw_item in paths_val:
            resolved = self._resolve_sandboxed_path(raw_item, allow_root=False)
            if not resolved.exists():
                raise _ToolExecutionError(f"File does not exist: '{raw_item}'.")
            if not resolved.is_file():
                raise _ToolExecutionError(f"Path is not a regular file: '{raw_item}'.")
            rel_posix = resolved.relative_to(self.root).as_posix()
            resolved_targets.append((resolved, rel_posix))

        sections: list[str] = []
        total_orig = 0
        total_skel = 0

        for file_path, rel_posix in resolved_targets:
            scanned_list = scan_repository(file_path)
            if not scanned_list:
                raise _ToolExecutionError(
                    f"File '{rel_posix}' is binary, unreadable, or exceeds size limits."
                )
            scanned = scanned_list[0]
            clean_source = redact_secrets(scanned.content, file_path=rel_posix).text
            sk = skeletonize(clean_source, file_path=rel_posix, language=scanned.language)
            total_orig += sk.original_tokens
            total_skel += sk.skeleton_tokens
            ratio_pct = round(sk.compression_ratio * 100.0, 1)
            body = sk.content.rstrip("\n")
            sections.append(
                f"## {rel_posix} ({sk.language})\n"
                f"- Tokens: {sk.original_tokens} -> {sk.skeleton_tokens} "
                f"(saved {sk.saved_tokens}, -{ratio_pct}%)\n"
                f"- Structural skeleton supported: {sk.supported}\n\n"
                f"```\n{body}\n```"
            )

        total_saved = max(0, total_orig - total_skel)
        overall_pct = round(((total_saved / total_orig) * 100.0), 1) if total_orig > 0 else 0.0
        header = (
            f"# Structural Skeletons ({len(resolved_targets)} file(s))\n"
            f"- Total tokens: {total_orig} -> {total_skel} "
            f"(saved {total_saved}, -{overall_pct}%)\n"
        )
        return self._make_bounded_tool_result(
            header + "\n" + "\n\n".join(sections) + "\n",
            is_error=False,
        )

    def _tool_search(self, arguments: dict[str, Any]) -> dict[str, Any]:
        self._check_allowed_arguments("ctxpack_search", arguments)
        pattern = arguments.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            raise _ToolExecutionError("Argument 'pattern' must be a non-empty string.")

        is_regex_raw = arguments.get("is_regex", False)
        is_regex = (
            False
            if is_regex_raw is None
            else _validate_strict_bool(is_regex_raw, "is_regex")
        )

        ctx_raw = arguments.get("context_lines", 2)
        context_lines = (
            2
            if ctx_raw is None
            else _validate_strict_int(ctx_raw, "context_lines", minimum=0, maximum=20)
        )

        max_raw = arguments.get("max_matches", 50)
        max_matches = (
            50
            if max_raw is None
            else _validate_strict_int(max_raw, "max_matches", minimum=1, maximum=500)
        )

        include = _validate_string_list(arguments.get("include"), "include")

        if is_regex:
            try:
                rx = re.compile(pattern)
            except re.error as exc:
                raise _ToolExecutionError(f"Invalid regular expression '{pattern}': {exc}") from exc
        else:
            rx = re.compile(re.escape(pattern))

        files = scan_repository(self.root, ScanOptions(include_globs=include))
        matches_out: list[dict[str, Any]] = []
        truncated = False
        total_redactions = 0

        for scanned in files:
            red = redact_secrets(scanned.content, file_path=scanned.rel_path)
            lines = red.text.splitlines()
            n_lines = len(lines)
            matched_in_file = False

            for idx, line_text in enumerate(lines):
                found = rx.search(line_text)
                if found is None:
                    continue

                if len(matches_out) >= max_matches:
                    truncated = True
                    break

                matched_in_file = True
                start_idx = max(0, idx - context_lines)
                end_idx = min(n_lines, idx + context_lines + 1)
                excerpt = [
                    {
                        "line": line_idx + 1,
                        "is_match": line_idx == idx,
                        "text": lines[line_idx],
                    }
                    for line_idx in range(start_idx, end_idx)
                ]

                matches_out.append(
                    {
                        "path": scanned.rel_path,
                        "language": scanned.language,
                        "line": idx + 1,
                        "column": found.start() + 1,
                        "match_text": line_text,
                        "context": excerpt,
                    }
                )

            if matched_in_file and red.total_count > 0:
                total_redactions += red.total_count

            if truncated:
                break

        payload = {
            "pattern": pattern,
            "is_regex": is_regex,
            "match_count": len(matches_out),
            "truncated": truncated,
            "redactions_applied": total_redactions > 0,
            "matches": matches_out,
        }
        return self._make_bounded_tool_result(json.dumps(payload, indent=2), is_error=False)

    def _tool_audit_secrets(self, arguments: dict[str, Any]) -> dict[str, Any]:
        self._check_allowed_arguments("ctxpack_audit_secrets", arguments)
        raw_subpath = arguments.get("subpath", ".")
        if raw_subpath is None:
            raw_subpath = "."
        target = self._resolve_sandboxed_path(raw_subpath, allow_root=True)
        if not target.exists():
            raise _ToolExecutionError(f"Workspace path does not exist: '{raw_subpath}'.")

        include = _validate_string_list(arguments.get("include"), "include")
        exclude = _validate_string_list(arguments.get("exclude"), "exclude")

        files = self._normalize_scanned_rel_paths(
            scan_repository(target, ScanOptions(include_globs=include, exclude_globs=exclude))
        )
        findings = audit_files_for_secrets(files)
        counts_by_kind: dict[str, int] = {}
        for item in findings:
            counts_by_kind[item.kind] = counts_by_kind.get(item.kind, 0) + 1

        payload = {
            "workspace": self.root.name or str(self.root),
            "subpath": (
                "."
                if target == self.root
                else target.relative_to(self.root).as_posix()
            ),
            "scanned_files": len(files),
            "clean": len(findings) == 0,
            "finding_count": len(findings),
            "counts_by_kind": counts_by_kind,
            "findings": [
                {
                    "kind": item.kind,
                    "file_path": item.file_path,
                    "line": item.line,
                    "column": item.column,
                    "masked_preview": item.masked_preview,
                }
                for item in findings
            ],
        }
        return self._make_bounded_tool_result(json.dumps(payload, indent=2), is_error=False)

    def _tool_slice(self, arguments: dict[str, Any]) -> dict[str, Any]:
        self._check_allowed_arguments("ctxpack_slice", arguments)
        raw_targets = _validate_string_list(arguments.get("targets"), "targets")
        if not raw_targets:
            raise _ToolExecutionError("Argument 'targets' must contain at least one target path.")

        norm_targets = [self._validate_sandboxed_slice_target(item) for item in raw_targets]

        hops_raw = arguments.get("hops", 2)
        hops = 2 if hops_raw is None else _validate_strict_int(hops_raw, "hops", minimum=0, maximum=10)

        dir_raw = arguments.get("direction", "both")
        if dir_raw is None:
            dir_raw = "both"
        if not isinstance(dir_raw, str) or dir_raw not in _VALID_SLICE_DIRECTIONS:
            raise _ToolExecutionError(
                "Argument 'direction' must be one of 'both', 'deps', or 'dependents'."
            )
        direction: SliceDirection = dir_raw  # type: ignore[assignment]

        budget = self._validate_budget_arg(arguments.get("budget"))
        output_format = _validate_output_format(arguments.get("output_format"))

        files = scan_repository(self.root)
        graph = build_dependency_graph(files)
        sliced = slice_around(graph, norm_targets, hops=hops, direction=direction)
        if not sliced:
            joined = ", ".join(norm_targets)
            raise _ToolExecutionError(f"No workspace files matched slice target(s): {joined}.")

        pack_opts = PackOptions(
            budget=budget,
            auto_skeleton=budget is not None,
            output_format=output_format,
            redact=True,
            smart_rank=True,
            focus_targets=tuple(norm_targets),
            focus_hops=hops,
            focus_direction=direction,
            restrict_to_focus=True,
        )
        result = pack_files(
            files,
            root_name=self.root.name or str(self.root),
            options=pack_opts,
        )
        return self._make_bounded_tool_result(result.rendered, is_error=False)

    def _tool_trace(self, arguments: dict[str, Any]) -> dict[str, Any]:
        self._check_allowed_arguments("ctxpack_trace", arguments)
        trace_text = arguments.get("trace_text")
        if not isinstance(trace_text, str) or not trace_text.strip():
            raise _ToolExecutionError("Argument 'trace_text' must be a non-empty string.")

        budget = self._validate_budget_arg(arguments.get("budget"))
        ctx_raw = arguments.get("context_lines", 8)
        context_lines = (
            8
            if ctx_raw is None
            else _validate_strict_int(ctx_raw, "context_lines", minimum=0, maximum=30)
        )
        output_format = _validate_output_format(arguments.get("output_format"))

        result = pack_trace_from_repo(
            trace_text,
            self.root,
            budget=budget,
            context_lines=context_lines,
            include_skeleton=True,
            redact=True,
            output_format=output_format,
        )
        return self._make_bounded_tool_result(result.rendered, is_error=False)

    def _tool_diff(self, arguments: dict[str, Any]) -> dict[str, Any]:
        self._check_allowed_arguments("ctxpack_diff", arguments)

        rev_raw = arguments.get("rev")
        rev: str | None = None
        if rev_raw is not None:
            if not isinstance(rev_raw, str):
                raise _ToolExecutionError("Argument 'rev' must be a string.")
            stripped_rev = rev_raw.strip()
            if "\x00" in stripped_rev or stripped_rev.startswith("-"):
                raise _ToolExecutionError(f"Invalid git revision specifier: '{rev_raw}'.")
            rev = stripped_rev or None

        staged_raw = arguments.get("staged", False)
        staged = False if staged_raw is None else _validate_strict_bool(staged_raw, "staged")

        diff_text_raw = arguments.get("diff_text")
        diff_text: str | None = None
        if diff_text_raw is not None:
            if not isinstance(diff_text_raw, str):
                raise _ToolExecutionError("Argument 'diff_text' must be a string.")
            diff_text = diff_text_raw

        budget = self._validate_budget_arg(arguments.get("budget"))
        output_format = _validate_output_format(arguments.get("output_format"))

        result = build_diff_bundle(
            self.root,
            diff_text=diff_text,
            rev=rev,
            staged=staged,
            budget=budget,
            include_skeleton=True,
            redact=True,
            output_format=output_format,
        )
        return self._make_bounded_tool_result(result.rendered, is_error=False)

    def _tool_delta(self, arguments: dict[str, Any]) -> dict[str, Any]:
        from ctxpack.delta import pack_delta_repository

        self._check_allowed_arguments("ctxpack_delta", arguments)
        raw_manifest = arguments.get("manifest_path")
        manifest_file = self._resolve_sandboxed_path(raw_manifest, allow_root=False)
        if not manifest_file.is_file():
            raise _ToolExecutionError(f"Manifest file does not exist: '{raw_manifest}'.")

        inc_raw = arguments.get("include_impacted_dependents", True)
        include_deps = (
            True
            if inc_raw is None
            else _validate_strict_bool(inc_raw, "include_impacted_dependents")
        )
        upd_raw = arguments.get("update_manifest", False)
        update_manifest = (
            False if upd_raw is None else _validate_strict_bool(upd_raw, "update_manifest")
        )
        budget = self._validate_budget_arg(arguments.get("budget"))
        output_format = _validate_output_format(arguments.get("output_format"))

        result = pack_delta_repository(
            manifest_file,
            self.root,
            budget=budget,
            include_impacted_dependents=include_deps,
            redact=True,
            output_format=output_format,
            update_manifest=update_manifest,
        )
        return self._make_bounded_tool_result(result.rendered, is_error=False)

    def _tool_symbols(self, arguments: dict[str, Any]) -> dict[str, Any]:
        from ctxpack.symbols import (
            SymbolDirection,
            build_symbol_graph,
            format_symbol_list,
            slice_file_symbols,
        )

        self._check_allowed_arguments("ctxpack_symbols", arguments)
        raw_path = arguments.get("path")
        target_file = self._resolve_sandboxed_path(raw_path, allow_root=False)
        if target_file.is_dir():
            raise _ToolExecutionError(
                f"Expected a source file for 'path', got directory: '{raw_path}'."
            )
        if not target_file.is_file():
            raise _ToolExecutionError(f"Source file does not exist: '{raw_path}'.")

        raw_targets = arguments.get("targets")
        targets: list[str] = []
        if raw_targets is not None:
            if not isinstance(raw_targets, list) or not all(
                isinstance(x, str) and x.strip() for x in raw_targets
            ):
                raise _ToolExecutionError(
                    "Argument 'targets' must be an array of non-empty symbol strings."
                )
            targets = [x.strip() for x in raw_targets]

        raw_query = arguments.get("query")
        query: str | None = None
        if raw_query is not None:
            if not isinstance(raw_query, str):
                raise _ToolExecutionError("Argument 'query' must be a string.")
            query = raw_query

        raw_hops = arguments.get("hops", 1)
        hops = 1
        if raw_hops is not None:
            if isinstance(raw_hops, bool) or not isinstance(raw_hops, int):
                raise _ToolExecutionError("Argument 'hops' must be an integer between 0 and 5.")
            if raw_hops < 0 or raw_hops > 5:
                raise _ToolExecutionError("Argument 'hops' must be between 0 and 5.")
            hops = raw_hops

        raw_dir = arguments.get("direction", "both")
        direction: SymbolDirection = "both"
        if raw_dir is not None:
            if not isinstance(raw_dir, str) or raw_dir not in ("both", "callees", "callers"):
                raise _ToolExecutionError(
                    "Argument 'direction' must be 'both', 'callees', or 'callers'."
                )
            direction = raw_dir  # type: ignore[assignment]

        raw_mode = arguments.get("mode", "slice")
        mode = "slice"
        if raw_mode is not None:
            if not isinstance(raw_mode, str) or raw_mode not in ("slice", "list", "mermaid"):
                raise _ToolExecutionError(
                    "Argument 'mode' must be 'slice', 'list', or 'mermaid'."
                )
            mode = raw_mode

        budget = self._validate_budget_arg(arguments.get("budget"))
        output_format = _validate_output_format(arguments.get("output_format"))

        rel_display = target_file.relative_to(self.root).as_posix()
        raw_content = target_file.read_text(encoding="utf-8", errors="replace")

        if mode in ("list", "mermaid"):
            redacted = redact_secrets(raw_content, file_path=rel_display).text
            graph = build_symbol_graph(redacted, file_path=rel_display)
            if mode == "list":
                return self._make_bounded_tool_result(
                    format_symbol_list(graph, as_json=True), is_error=False
                )
            return self._make_bounded_tool_result(
                graph.render_mermaid(focus=targets), is_error=False
            )

        res = slice_file_symbols(
            raw_content,
            targets=targets,
            query=query,
            hops=hops,
            direction=direction,
            budget=budget,
            file_path=rel_display,
            redact=True,
            output_format=output_format,
        )
        return self._make_bounded_tool_result(res.rendered, is_error=False)

    # ------------------------------------------------------------------
    # JSON-RPC method handlers
    # ------------------------------------------------------------------

    def _handle_initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        client_version = params.get("protocolVersion")
        negotiated = (
            client_version
            if isinstance(client_version, str) and client_version in SUPPORTED_PROTOCOL_VERSIONS
            else PROTOCOL_VERSION
        )
        self.initialized = True
        return {
            "protocolVersion": negotiated,
            "capabilities": {
                "tools": {},
                "resources": {},
                "prompts": {},
            },
            "serverInfo": {
                "name": "ctxpack",
                "version": __version__,
            },
        }

    def _handle_tools_call(self, params: dict[str, Any]) -> dict[str, Any]:
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            raise _JsonRpcError(
                INVALID_PARAMS,
                "Invalid params: 'name' must be a non-empty tool name string.",
            )
        if tool_name not in _TOOL_SCHEMA_BY_NAME:
            raise _JsonRpcError(INVALID_PARAMS, f"Unknown tool: '{tool_name}'.")

        raw_args = params.get("arguments")
        if raw_args is None:
            arguments: dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            arguments = raw_args
        else:
            raise _JsonRpcError(
                INVALID_PARAMS,
                "Invalid params: 'arguments' must be a JSON object.",
            )

        try:
            if tool_name == "ctxpack_tree":
                return self._tool_tree(arguments)
            if tool_name == "ctxpack_bundle":
                return self._tool_bundle(arguments)
            if tool_name == "ctxpack_skeleton":
                return self._tool_skeleton(arguments)
            if tool_name == "ctxpack_search":
                return self._tool_search(arguments)
            if tool_name == "ctxpack_audit_secrets":
                return self._tool_audit_secrets(arguments)
            if tool_name == "ctxpack_slice":
                return self._tool_slice(arguments)
            if tool_name == "ctxpack_trace":
                return self._tool_trace(arguments)
            if tool_name == "ctxpack_diff":
                return self._tool_diff(arguments)
            if tool_name == "ctxpack_delta":
                return self._tool_delta(arguments)
            if tool_name == "ctxpack_symbols":
                return self._tool_symbols(arguments)
        except _ToolExecutionError as exc:
            return self._make_bounded_tool_result(f"Error: {exc}", is_error=True)
        except (OSError, ValueError) as exc:
            return self._make_bounded_tool_result(f"Error: {exc}", is_error=True)

        raise _JsonRpcError(INVALID_PARAMS, f"Unknown tool: '{tool_name}'.")

    def _handle_resources_read(self, params: dict[str, Any]) -> dict[str, Any]:
        uri = params.get("uri")
        if not isinstance(uri, str) or not uri:
            raise _JsonRpcError(
                INVALID_PARAMS,
                "Invalid params: 'uri' must be a non-empty resource URI string.",
            )

        if uri == RESOURCE_PROFILE_SUMMARY_URI:
            files = scan_repository(self.root)
            profile = profile_files(files)
            payload = _serialize_profile_summary(
                self.root.name or str(self.root),
                ".",
                profile,
                top=25,
            )
            return {
                "contents": [
                    {
                        "uri": RESOURCE_PROFILE_SUMMARY_URI,
                        "mimeType": "application/json",
                        "text": json.dumps(payload, indent=2),
                    }
                ]
            }

        if uri == RESOURCE_MAP_FILES_URI:
            files = scan_repository(self.root)
            profile = profile_files(files)
            payload = {
                "workspace": self.root.name or str(self.root),
                "total_files": profile.total_files,
                "total_tokens": profile.total_tokens,
                "files": [
                    {
                        "rank": idx + 1,
                        "path": item.rel_path,
                        "directory": item.directory,
                        "language": item.language,
                        "tokens": item.tokens,
                        "size_bytes": item.size_bytes,
                        "line_count": item.line_count,
                        "share": round(item.share, 4),
                    }
                    for idx, item in enumerate(profile.per_file)
                ],
            }
            return {
                "contents": [
                    {
                        "uri": RESOURCE_MAP_FILES_URI,
                        "mimeType": "application/json",
                        "text": json.dumps(payload, indent=2),
                    }
                ]
            }

        raise _JsonRpcError(INVALID_PARAMS, f"Unknown resource URI: '{uri}'.")

    def _handle_prompts_get(self, params: dict[str, Any]) -> dict[str, Any]:
        prompt_name = params.get("name")
        if not isinstance(prompt_name, str) or not prompt_name:
            raise _JsonRpcError(
                INVALID_PARAMS,
                "Invalid params: 'name' must be a non-empty prompt name string.",
            )

        raw_args = params.get("arguments")
        if raw_args is None:
            arguments: dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            arguments = raw_args
        else:
            raise _JsonRpcError(
                INVALID_PARAMS,
                "Invalid params: 'arguments' must be a JSON object.",
            )

        workspace_name = self.root.name or str(self.root)

        if prompt_name == PROMPT_ARCHITECTURE_REVIEW:
            focus_area = str(arguments.get("focus_area") or "entire workspace").strip()
            token_budget = str(arguments.get("token_budget") or "64000").strip()
            prompt_text = (
                f"Perform an architectural review of workspace `{workspace_name}` "
                f"(focus area: `{focus_area}`, target context budget: `{token_budget}` tokens).\n\n"
                "Recommended workflow using ctxpack MCP tools:\n"
                "1. Call `ctxpack_tree` to inspect directory/language token distribution and heavy modules.\n"
                "2. Call `ctxpack_slice` around key entrypoints or `ctxpack_bundle` with "
                f"`budget={token_budget}` and `auto_skeleton=true` to pack high-signal architecture.\n"
                "3. Call `ctxpack_audit_secrets` to verify zero hardcoded credentials exist.\n"
                "4. Summarize module boundaries, coupling hotspots, data flow, and concrete refactoring risks."
            )
            return {
                "description": (
                    f"Architectural review workflow for {workspace_name} ({focus_area})."
                ),
                "messages": [
                    {
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": prompt_text,
                        },
                    }
                ],
            }

        if prompt_name == PROMPT_BUG_INVESTIGATION:
            raw_symptom = arguments.get("symptom")
            symptom = (
                str(raw_symptom).strip()
                if raw_symptom is not None and str(raw_symptom).strip()
                else "unspecified failure — inspect failing tests and recent error paths"
            )
            suspect_path = str(arguments.get("suspect_path") or ".").strip()
            prompt_text = (
                f"Investigate the following defect in workspace `{workspace_name}`:\n"
                f"- Symptom: {symptom}\n"
                f"- Suspect scope: `{suspect_path}`\n\n"
                "Recommended root-cause workflow using ctxpack MCP tools:\n"
                "1. If a traceback or compiler log is available, call `ctxpack_trace` to pack root-cause frames.\n"
                "2. Call `ctxpack_search` and `ctxpack_slice` to inspect call sites and N-hop blast radius.\n"
                "3. Call `ctxpack_diff` to inspect recent changes if the regression followed an edit.\n"
                "4. Provide the exact root cause, minimal fix, and regression test cases."
            )
            return {
                "description": f"Bug investigation workflow for {workspace_name}.",
                "messages": [
                    {
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": prompt_text,
                        },
                    }
                ],
            }

        raise _JsonRpcError(INVALID_PARAMS, f"Unknown prompt: '{prompt_name}'.")

    def _dispatch_single_object(self, msg: Any) -> dict[str, Any] | None:
        if not isinstance(msg, dict):
            return _make_error_response(
                None,
                INVALID_REQUEST,
                "Invalid Request: JSON-RPC message must be a JSON object.",
            )

        has_id = "id" in msg
        raw_id = msg.get("id")

        if msg.get("jsonrpc") != JSONRPC_VERSION:
            return _make_error_response(
                raw_id if has_id else None,
                INVALID_REQUEST,
                "Invalid Request: 'jsonrpc' must equal '2.0'.",
            )

        if has_id and not _is_valid_jsonrpc_id(raw_id):
            return _make_error_response(
                None,
                INVALID_REQUEST,
                "Invalid Request: 'id' must be a string, number, or null.",
            )

        method = msg.get("method")
        if not isinstance(method, str) or not method:
            return _make_error_response(
                raw_id if has_id else None,
                INVALID_REQUEST,
                "Invalid Request: 'method' must be a non-empty string.",
            )

        # JSON-RPC 2.0 notifications omit "id" and MUST NOT emit any response frame.
        if not has_id:
            self._log(f"Received notification: {method}")
            return None

        raw_params = msg.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return _make_error_response(
                raw_id,
                INVALID_PARAMS,
                "Invalid params: MCP method parameters must be a JSON object.",
            )

        self._log(f"Handling request id={raw_id!r} method={method}")

        try:
            if method == "initialize":
                return _make_result_response(raw_id, self._handle_initialize(params))
            if method == "ping":
                return _make_result_response(raw_id, {})
            if method == "tools/list":
                return _make_result_response(raw_id, {"tools": _build_tool_definitions()})
            if method == "tools/call":
                return _make_result_response(raw_id, self._handle_tools_call(params))
            if method == "resources/list":
                return _make_result_response(
                    raw_id,
                    {"resources": _build_resource_definitions()},
                )
            if method == "resources/templates/list":
                return _make_result_response(raw_id, {"resourceTemplates": []})
            if method == "resources/read":
                return _make_result_response(raw_id, self._handle_resources_read(params))
            if method == "prompts/list":
                return _make_result_response(
                    raw_id,
                    {"prompts": _build_prompt_definitions()},
                )
            if method == "prompts/get":
                return _make_result_response(raw_id, self._handle_prompts_get(params))

            raise _JsonRpcError(METHOD_NOT_FOUND, f"Method not found: '{method}'.")
        except _JsonRpcError as exc:
            return _make_error_response(raw_id, exc.code, exc.message, exc.data)
        except Exception as exc:  # pragma: no cover - defensive protocol safety net
            self._log(f"Internal error handling {method}: {exc}")
            return _make_error_response(raw_id, INTERNAL_ERROR, f"Internal error: {exc}")

    def handle_message(
        self,
        message: dict[str, Any] | list[Any] | str | bytes,
    ) -> dict[str, Any] | list[dict[str, Any]] | None:
        """Process a parsed or serialized JSON-RPC 2.0 request/notification/batch."""
        parsed: Any = message
        if isinstance(message, (bytes, bytearray)):
            raw_bytes = bytes(message)
            if len(raw_bytes) > self.limits.max_frame_bytes:
                return _make_error_response(
                    None,
                    INVALID_REQUEST,
                    (
                        f"Invalid Request: frame size {len(raw_bytes)} bytes exceeds "
                        f"max_frame_bytes ({self.limits.max_frame_bytes})."
                    ),
                )
            try:
                text = raw_bytes.decode("utf-8-sig")
            except UnicodeDecodeError as exc:
                return _make_error_response(
                    None,
                    PARSE_ERROR,
                    f"Parse error: invalid UTF-8 payload ({exc}).",
                )
            try:
                _check_raw_json_depth(text, self.limits.max_json_depth)
            except _JsonRpcError as exc:
                return _make_error_response(None, exc.code, exc.message)
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                return _make_error_response(
                    None,
                    PARSE_ERROR,
                    f"Parse error: malformed JSON ({exc.msg}).",
                )
        elif isinstance(message, str):
            encoded_len = len(message.encode("utf-8", errors="replace"))
            if encoded_len > self.limits.max_frame_bytes:
                return _make_error_response(
                    None,
                    INVALID_REQUEST,
                    (
                        f"Invalid Request: frame size {encoded_len} bytes exceeds "
                        f"max_frame_bytes ({self.limits.max_frame_bytes})."
                    ),
                )
            cleaned = message.lstrip("\ufeff")
            try:
                _check_raw_json_depth(cleaned, self.limits.max_json_depth)
            except _JsonRpcError as exc:
                return _make_error_response(None, exc.code, exc.message)
            try:
                parsed = json.loads(cleaned)
            except json.JSONDecodeError as exc:
                return _make_error_response(
                    None,
                    PARSE_ERROR,
                    f"Parse error: malformed JSON ({exc.msg}).",
                )
        else:
            try:
                _check_parsed_json_depth(parsed, self.limits.max_json_depth)
            except _JsonRpcError as exc:
                return _make_error_response(None, exc.code, exc.message)

        if isinstance(parsed, list):
            if not parsed:
                return _make_error_response(
                    None,
                    INVALID_REQUEST,
                    "Invalid Request: JSON-RPC batch array must not be empty.",
                )
            responses: list[dict[str, Any]] = []
            for item in parsed:
                resp = self._dispatch_single_object(item)
                if resp is not None:
                    responses.append(resp)
            return responses if responses else None

        return self._dispatch_single_object(parsed)


def _read_exact(stream: BinaryIO, length: int) -> bytes:
    """Read up to length bytes from a binary stream until satisfied or EOF."""
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _drain_remainder_of_line(stream: BinaryIO) -> None:
    """Drain remaining bytes up to and including the next newline in fixed chunks."""
    while True:
        chunk = stream.readline(_DRAIN_CHUNK_BYTES)
        if not chunk or chunk.endswith(b"\n"):
            break


def _read_framed_message(
    stdin: BinaryIO,
    *,
    max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES,
) -> _FramedInput | None:
    """Auto-detect and read one bounded newline-delimited or Content-Length framed message."""
    read_cap = max_frame_bytes + 4
    while True:
        first_line = stdin.readline(read_cap)
        if not first_line:
            return None

        if len(first_line) > max_frame_bytes and not _HEADER_START_RE.match(
            first_line.lstrip(b"\xef\xbb\xbf").lstrip()
        ):
            if not first_line.endswith(b"\n"):
                _drain_remainder_of_line(stdin)
            return _FramedInput(
                raw_bytes=b"",
                framing="line",
                protocol_error=(
                    f"Invalid Request: JSON-RPC line exceeds max_frame_bytes "
                    f"({max_frame_bytes})."
                ),
                error_code=INVALID_REQUEST,
            )

        stripped_leading = first_line.lstrip(b"\xef\xbb\xbf").strip()
        if stripped_leading:
            if len(stripped_leading) > max_frame_bytes and not _HEADER_START_RE.match(
                stripped_leading
            ):
                return _FramedInput(
                    raw_bytes=b"",
                    framing="line",
                    protocol_error=(
                        f"Invalid Request: JSON-RPC line exceeds max_frame_bytes "
                        f"({max_frame_bytes})."
                    ),
                    error_code=INVALID_REQUEST,
                )
            break

    if _HEADER_START_RE.match(stripped_leading):
        headers: dict[str, str] = {}
        cur_line = stripped_leading
        header_count = 0

        while True:
            header_count += 1
            if header_count > _MAX_HEADER_COUNT:
                return _FramedInput(
                    raw_bytes=b"",
                    framing="content-length",
                    protocol_error="Invalid Request: too many header lines in frame.",
                    error_code=INVALID_REQUEST,
                )

            colon_idx = cur_line.find(b":")
            if colon_idx == -1:
                return _FramedInput(
                    raw_bytes=b"",
                    framing="content-length",
                    protocol_error="Parse error: malformed header line in Content-Length frame.",
                    error_code=PARSE_ERROR,
                )
            key = cur_line[:colon_idx].decode("ascii", errors="replace").strip().lower()
            val = cur_line[colon_idx + 1 :].decode("ascii", errors="replace").strip()
            headers[key] = val

            next_header_line = stdin.readline(_MAX_HEADER_LINE_BYTES + 2)
            if not next_header_line:
                return _FramedInput(
                    raw_bytes=b"",
                    framing="content-length",
                    protocol_error="Parse error: unexpected EOF inside Content-Length headers.",
                    error_code=PARSE_ERROR,
                )
            if len(next_header_line) > _MAX_HEADER_LINE_BYTES and not next_header_line.endswith(
                b"\n"
            ):
                _drain_remainder_of_line(stdin)
                return _FramedInput(
                    raw_bytes=b"",
                    framing="content-length",
                    protocol_error="Invalid Request: oversized header line in frame.",
                    error_code=INVALID_REQUEST,
                )
            if next_header_line in (b"\r\n", b"\n") or not next_header_line.strip():
                break
            cur_line = next_header_line.strip()

        raw_len = headers.get("content-length")
        if raw_len is None:
            return _FramedInput(
                raw_bytes=b"",
                framing="content-length",
                protocol_error="Parse error: missing Content-Length header.",
                error_code=PARSE_ERROR,
            )
        try:
            content_length = int(raw_len)
        except ValueError:
            return _FramedInput(
                raw_bytes=b"",
                framing="content-length",
                protocol_error=f"Parse error: invalid Content-Length '{raw_len}'.",
                error_code=PARSE_ERROR,
            )

        if content_length < 0:
            return _FramedInput(
                raw_bytes=b"",
                framing="content-length",
                protocol_error=(
                    f"Invalid Request: negative Content-Length ({content_length})."
                ),
                error_code=INVALID_REQUEST,
            )

        if content_length > max_frame_bytes:
            # Never allocate content_length bytes; on seekable in-memory streams, skip exact body if present.
            try:
                if stdin.seekable():
                    cur_pos = stdin.tell()
                    end_pos = stdin.seek(0, io.SEEK_END)
                    if end_pos - cur_pos >= content_length:
                        stdin.seek(cur_pos + content_length)
                    else:
                        stdin.seek(cur_pos)
            except (OSError, ValueError):
                pass

            return _FramedInput(
                raw_bytes=b"",
                framing="content-length",
                protocol_error=(
                    f"Invalid Request: Content-Length {content_length} exceeds "
                    f"max_frame_bytes ({max_frame_bytes})."
                ),
                error_code=INVALID_REQUEST,
            )

        body = _read_exact(stdin, content_length)
        if len(body) < content_length:
            return _FramedInput(
                raw_bytes=b"",
                framing="content-length",
                protocol_error=(
                    f"Parse error: truncated Content-Length body "
                    f"(expected {content_length} bytes, got {len(body)})."
                ),
                error_code=PARSE_ERROR,
            )
        return _FramedInput(raw_bytes=body, framing="content-length")

    return _FramedInput(raw_bytes=stripped_leading, framing="line")


def _write_framed_message(
    stdout: BinaryIO,
    payload: dict[str, Any] | list[dict[str, Any]],
    framing: FramingMode,
) -> None:
    """Write a JSON-RPC response frame matching the detected request framing."""
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "content-length":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stdout.write(header + encoded)
    else:
        stdout.write(encoded + b"\n")
    stdout.flush()


def serve_stdio(
    root: str | Path = ".",
    *,
    stdin: BinaryIO | None = None,
    stdout: BinaryIO | None = None,
    limits: McpJsonLimits | None = None,
    verbose: bool = False,
) -> int:
    """Run blocking MCP JSON-RPC 2.0 stdio transport loop, returning 0 on clean EOF."""
    in_stream: BinaryIO = stdin if stdin is not None else sys.stdin.buffer
    out_stream: BinaryIO = stdout if stdout is not None else sys.stdout.buffer
    effective_limits = limits if limits is not None else McpJsonLimits()
    server = CtxpackMcpServer(root=root, limits=effective_limits, verbose=verbose)

    try:
        while True:
            frame = _read_framed_message(
                in_stream,
                max_frame_bytes=effective_limits.max_frame_bytes,
            )
            if frame is None:
                break

            if frame.protocol_error is not None:
                err_resp = _make_error_response(None, frame.error_code, frame.protocol_error)
                _write_framed_message(out_stream, err_resp, frame.framing)
                continue

            response = server.handle_message(frame.raw_bytes)
            if response is not None:
                _write_framed_message(out_stream, response, frame.framing)
    except (BrokenPipeError, EOFError):
        return 0
    except KeyboardInterrupt:
        return 0

    return 0


def _main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ctxpack-mcp",
        description="Zero-dependency ctxpack MCP JSON-RPC 2.0 stdio server.",
    )
    parser.add_argument(
        "--root",
        default=".",
        help="Workspace root directory to serve (default: current directory).",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Emit diagnostic trace logs to stderr (stdout remains strictly JSON-RPC).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    return serve_stdio(args.root, verbose=args.verbose)


if __name__ == "__main__":
    raise SystemExit(_main())
