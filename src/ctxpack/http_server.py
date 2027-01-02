"""Production-hardened local HTTP REST API, Streamable HTTP MCP, OpenAPI 3.1 & Studio server."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import gzip
import hashlib
import hmac
import html
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import mimetypes
from pathlib import Path
import re
import sys
import threading
import time
from typing import Any, Literal, TextIO
from urllib.parse import parse_qs, unquote, urlsplit
from xml.sax.saxutils import escape as xml_escape, quoteattr as xml_quoteattr

from ctxpack import __version__
from ctxpack.git_ctx import build_diff_bundle
from ctxpack.graph import (
    SliceDirection,
    build_dependency_graph,
    render_mermaid_graph,
    render_repo_map,
    slice_around,
)
from ctxpack.mcp_server import CtxpackMcpServer
from ctxpack.models import (
    compute_window_budget,
    evaluate_window_fill,
    list_model_profiles,
    parse_token_spec,
)
from ctxpack.packer import BundleFormat, FocusDirection, PackOptions, pack_repository
from ctxpack.redactor import audit_files_for_secrets, redact_secrets
from ctxpack.scanner import ScanOptions, ScannedFile, scan_repository
from ctxpack.skeleton import skeletonize, supports_skeleton
from ctxpack.tokenizer import TokenProfile, estimate_file_tokens, estimate_tokens, profile_files
from ctxpack.trace import TraceOutputFormat, pack_trace_from_repo

# Optional sibling enhancements loaded lazily/safely at runtime if installed in workspace.
try:
    from ctxpack import json_limits as _json_limits_mod  # type: ignore[attr-defined]
except ImportError:
    _json_limits_mod = None  # type: ignore[assignment]

try:
    from ctxpack import ranker as _ranker_mod  # type: ignore[attr-defined]
except ImportError:
    _ranker_mod = None  # type: ignore[assignment]

try:
    from ctxpack import delta as _delta_mod  # type: ignore[attr-defined]
except ImportError:
    _delta_mod = None  # type: ignore[assignment]

try:
    from ctxpack import notebooks as _notebooks_mod  # type: ignore[attr-defined]
except ImportError:
    _notebooks_mod = None  # type: ignore[assignment]

_VALID_BUNDLE_FORMATS: frozenset[str] = frozenset({"markdown", "xml", "json"})
_VALID_DIRECTIONS: frozenset[str] = frozenset({"both", "deps", "dependents"})
_VALID_GRAPH_FORMATS: frozenset[str] = frozenset({"json", "mermaid", "map"})

_STATIC_MIME_OVERRIDES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".txt": "text/plain; charset=utf-8",
}

_READ_CHUNK_BYTES = 65_536
_MAX_TRACKED_CLIENT_BUCKETS = 4_096
_HARD_COMPACT_PARSE_DEPTH = 96
_GZIP_MIN_BYTES = 512
_ILLEGAL_XML_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class _HttpApiError(Exception):
    """Structured HTTP API exception mapped directly to an ErrorResponse JSON payload."""

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.extra_headers = extra_headers or {}


# ---------------------------------------------------------------------------
# Configuration & Rate Limiting
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class HttpServerLimits:
    """Hardened request, JSON payload, token-budget, and rate-limiting bounds for ctxpack serve."""

    max_request_body_bytes: int = 1_048_576
    max_url_length: int = 2048
    max_header_count: int = 64
    max_json_depth: int = 24
    max_json_keys: int = 200
    max_json_array_items: int = 500
    rate_limit_per_minute: int = 120
    rate_limit_burst: int = 30
    max_budget_cap: int = 2_000_000
    request_timeout_sec: float = 10.0
    max_sse_events: int = 20

    def __post_init__(self) -> None:
        int_Checks: tuple[tuple[str, int, int], ...] = (
            ("max_request_body_bytes", self.max_request_body_bytes, 1),
            ("max_url_length", self.max_url_length, 16),
            ("max_header_count", self.max_header_count, 1),
            ("max_json_depth", self.max_json_depth, 1),
            ("max_json_keys", self.max_json_keys, 1),
            ("max_json_array_items", self.max_json_array_items, 1),
            ("rate_limit_per_minute", self.rate_limit_per_minute, 1),
            ("rate_limit_burst", self.rate_limit_burst, 1),
            ("max_budget_cap", self.max_budget_cap, 1),
            ("max_sse_events", self.max_sse_events, 1),
        )
        for name, val, minimum in int_Checks:
            if isinstance(val, bool) or not isinstance(val, int) or val < minimum:
                raise ValueError(f"{name} must be an integer >= {minimum}, got {val!r}")
        if (
            isinstance(self.request_timeout_sec, bool)
            or not isinstance(self.request_timeout_sec, (int, float))
            or not math.isfinite(self.request_timeout_sec)
            or self.request_timeout_sec <= 0.0
        ):
            raise ValueError(
                f"request_timeout_sec must be a positive finite number, got {self.request_timeout_sec!r}"
            )

    def to_dict(self) -> dict[str, int | float]:
        """Serialize limits metadata for `/health` and diagnostics."""
        return {
            "max_request_body_bytes": self.max_request_body_bytes,
            "max_url_length": self.max_url_length,
            "max_header_count": self.max_header_count,
            "max_json_depth": self.max_json_depth,
            "max_json_keys": self.max_json_keys,
            "max_json_array_items": self.max_json_array_items,
            "rate_limit_per_minute": self.rate_limit_per_minute,
            "rate_limit_burst": self.rate_limit_burst,
            "max_budget_cap": self.max_budget_cap,
            "request_timeout_sec": float(self.request_timeout_sec),
            "max_sse_events": self.max_sse_events,
        }


@dataclass(slots=True)
class RateLimitDecision:
    """Outcome of a Token Bucket check with IETF draft RateLimit header values."""

    allowed: bool
    limit: int
    remaining: int
    reset_seconds: int
    retry_after_seconds: int


@dataclass(slots=True)
class _ClientBucket:
    tokens: float
    last_ts: float


class TokenBucketRateLimiter:
    """Thread-safe per-client-IP Token Bucket rate limiter with injectable clock."""

    __slots__ = ("_buckets", "_capacity", "_lock", "_refill_per_sec", "_time_fn")

    def __init__(
        self,
        *,
        rate_limit_per_minute: int,
        rate_limit_burst: int,
        time_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self._capacity = max(1, min(rate_limit_burst, rate_limit_per_minute))
        self._refill_per_sec = float(rate_limit_per_minute) / 60.0
        self._time_fn = time_fn
        self._buckets: dict[str, _ClientBucket] = {}
        self._lock = threading.Lock()

    @property
    def capacity(self) -> int:
        """Maximum burst token capacity for each client bucket."""
        return self._capacity

    def check(self, client_ip: str, *, consume: bool = True) -> RateLimitDecision:
        """Evaluate (and optionally consume 1 token from) the bucket for client_ip."""
        key = client_ip or "unknown"
        cap_f = float(self._capacity)

        with self._lock:
            now = float(self._time_fn())
            bucket = self._buckets.get(key)
            if bucket is None:
                if len(self._buckets) >= _MAX_TRACKED_CLIENT_BUCKETS:
                    oldest_ip = min(self._buckets, key=lambda k: self._buckets[k].last_ts)
                    del self._buckets[oldest_ip]
                bucket = _ClientBucket(tokens=cap_f, last_ts=now)
                self._buckets[key] = bucket
            else:
                elapsed = max(0.0, now - bucket.last_ts)
                if elapsed > 0.0:
                    bucket.tokens = min(cap_f, bucket.tokens + (elapsed * self._refill_per_sec))
                bucket.last_ts = now

            if not consume:
                rem = max(0, int(math.floor(bucket.tokens)))
                deficit = max(0.0, cap_f - bucket.tokens)
                reset_s = (
                    0
                    if deficit <= 0.0
                    else max(1, int(math.ceil(deficit / self._refill_per_sec)))
                )
                return RateLimitDecision(
                    allowed=True,
                    limit=self._capacity,
                    remaining=rem,
                    reset_seconds=reset_s,
                    retry_after_seconds=0,
                )

            if bucket.tokens >= 1.0:
                bucket.tokens -= 1.0
                rem = max(0, int(math.floor(bucket.tokens)))
                deficit = max(0.0, cap_f - bucket.tokens)
                reset_s = (
                    0
                    if deficit <= 0.0
                    else max(1, int(math.ceil(deficit / self._refill_per_sec)))
                )
                return RateLimitDecision(
                    allowed=True,
                    limit=self._capacity,
                    remaining=rem,
                    reset_seconds=reset_s,
                    retry_after_seconds=0,
                )

            needed = max(0.0, 1.0 - bucket.tokens)
            wait_sec = max(1, int(math.ceil(needed / self._refill_per_sec)))
            return RateLimitDecision(
                allowed=False,
                limit=self._capacity,
                remaining=0,
                reset_seconds=wait_sec,
                retry_after_seconds=wait_sec,
            )


# ---------------------------------------------------------------------------
# Iterative Non-Recursive JSON Guard & Payload Compactor
# ---------------------------------------------------------------------------


def _reject_nonstandard_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {token!r} is not permitted")


def scan_json_nesting_depth_iterative(text: str, *, max_depth: int) -> int:
    """Iteratively scan raw JSON text and raise _HttpApiError(422) if nesting exceeds max_depth.

    Runs in O(N) time and O(1) memory with zero recursion before `json.loads` is ever called,
    preventing deeply nested `[[[[...]]]]` JSON bombs from triggering CPython RecursionError.
    """
    in_string = False
    escape = False
    depth = 0
    peak_depth = 0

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
                raise _HttpApiError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "json_depth_exceeded",
                    f"JSON nesting depth exceeds maximum allowed limit of {max_depth}.",
                )
            if depth > peak_depth:
                peak_depth = depth
        elif ch == "}" or ch == "]":
            if depth > 0:
                depth -= 1

    return peak_depth


def validate_json_containers_iterative(
    value: Any,
    *,
    max_depth: int,
    max_keys: int,
    max_array_items: int,
) -> None:
    """Iteratively verify depth, dict key count, and array length on a parsed JSON tree."""
    if not isinstance(value, (dict, list)):
        return

    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        node, cur_depth = stack.pop()
        if cur_depth > max_depth:
            raise _HttpApiError(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                "json_depth_exceeded",
                f"JSON nesting depth {cur_depth} exceeds maximum allowed limit of {max_depth}.",
            )
        if isinstance(node, dict):
            if len(node) > max_keys:
                raise _HttpApiError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "json_keys_exceeded",
                    f"JSON object key count ({len(node)}) exceeds maximum allowed limit of {max_keys}.",
                )
            for child in node.values():
                if isinstance(child, (dict, list)):
                    stack.append((child, cur_depth + 1))
        elif isinstance(node, list):
            if len(node) > max_array_items:
                raise _HttpApiError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "json_array_exceeded",
                    f"JSON array length ({len(node)}) exceeds maximum allowed limit of {max_array_items}.",
                )
            for item in node:
                if isinstance(item, (dict, list)):
                    stack.append((item, cur_depth + 1))


def parse_bounded_json_body(raw_bytes: bytes, limits: HttpServerLimits) -> Any:
    """Decode and parse a bounded HTTP JSON request body without recursion risk."""
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST,
            "invalid_utf8",
            f"Request body is not valid UTF-8: {exc}",
        ) from exc

    stripped = text.strip()
    if not stripped:
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST,
            "empty_json_body",
            "Request body must contain a non-empty JSON payload.",
        )

    # Pre-parse iterative guard prevents CPython's C json decoder from recursing on bombs.
    safe_c_depth = min(limits.max_json_depth, _HARD_COMPACT_PARSE_DEPTH)
    scan_json_nesting_depth_iterative(stripped, max_depth=safe_c_depth)

    try:
        parsed = json.loads(stripped, parse_constant=_reject_nonstandard_json_constant)
    except RecursionError as exc:
        raise _HttpApiError(
            HTTPStatus.UNPROCESSABLE_ENTITY,
            "json_depth_exceeded",
            f"JSON nesting depth exceeds maximum allowed limit of {limits.max_json_depth}.",
        ) from exc
    except (json.JSONDecodeError, ValueError) as exc:
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST,
            "invalid_json",
            f"Malformed JSON in request body: {exc}",
        ) from exc

    validate_json_containers_iterative(
        parsed,
        max_depth=limits.max_json_depth,
        max_keys=limits.max_json_keys,
        max_array_items=limits.max_json_array_items,
    )
    return parsed


def _is_numeric_vector(items: list[Any]) -> bool:
    """Return True if items looks like a dense numeric/embedding vector."""
    if len(items) < 16:
        return False
    has_float = False
    for elem in items:
        if isinstance(elem, bool) or not isinstance(elem, (int, float)):
            return False
        if not math.isfinite(float(elem)):
            return False
        if isinstance(elem, float):
            has_float = True
    return has_float or len(items) >= 32


@dataclass(slots=True)
class _CompactFrame:
    source: Any
    depth: int
    parent: list[Any] | dict[str, Any]
    slot: int | str
    expanded: bool = False
    out_container: list[Any] | dict[str, Any] | None = None
    omitted_note: str | None = None


def _assign_compact_slot(
    parent: list[Any] | dict[str, Any],
    slot: int | str,
    value: Any,
) -> None:
    if isinstance(parent, list):
        parent[int(slot)] = value
    else:
        parent[str(slot)] = value


def compact_json_value_iterative(
    root_value: Any,
    *,
    max_depth: int = 6,
    max_array_items: int = 10,
    max_keys: int = 40,
    max_string_chars: int = 300,
    collapse_vectors: bool = True,
    redact: bool = True,
) -> tuple[Any, dict[str, int]]:
    """Iteratively compact a parsed JSON value while preserving schema structure and valid JSON."""
    stats: dict[str, int] = {
        "arrays_truncated": 0,
        "objects_truncated": 0,
        "strings_truncated": 0,
        "vectors_collapsed": 0,
        "depth_truncations": 0,
    }
    holder: list[Any] = [None]
    stack: list[_CompactFrame] = [
        _CompactFrame(source=root_value, depth=0, parent=holder, slot=0)
    ]

    while stack:
        frame = stack.pop()
        if frame.expanded:
            container = frame.out_container
            if frame.omitted_note is not None:
                if isinstance(container, list):
                    container.append(frame.omitted_note)
                elif isinstance(container, dict):
                    container["_truncated_keys"] = frame.omitted_note
            _assign_compact_slot(frame.parent, frame.slot, container)
            continue

        src = frame.source
        if src is None or isinstance(src, (bool, int, float)):
            _assign_compact_slot(frame.parent, frame.slot, src)
            continue

        if isinstance(src, str):
            text_val = redact_secrets(src, file_path="<json>").text if redact else src
            if len(text_val) > max_string_chars:
                stats["strings_truncated"] += 1
                omitted_chars = len(text_val) - max_string_chars
                _assign_compact_slot(
                    frame.parent,
                    frame.slot,
                    f"{text_val[:max_string_chars]}... (+{omitted_chars} chars)",
                )
            else:
                _assign_compact_slot(frame.parent, frame.slot, text_val)
            continue

        if isinstance(src, list):
            if not src:
                _assign_compact_slot(frame.parent, frame.slot, [])
                continue

            vec_threshold = min(8, max(1, max_array_items))
            if collapse_vectors and _is_numeric_vector(src) and len(src) > vec_threshold:
                stats["vectors_collapsed"] += 1
                preview_n = min(4, max_array_items)
                preview: list[Any] = [
                    round(float(v), 6) if isinstance(v, float) else v
                    for v in src[:preview_n]
                ]
                min_v = min(float(v) for v in src)
                max_v = max(float(v) for v in src)
                preview.append(
                    f"... (+{len(src) - preview_n} numbers, dim={len(src)}, "
                    f"min={min_v:.4g}, max={max_v:.4g})"
                )
                _assign_compact_slot(frame.parent, frame.slot, preview)
                continue

            if frame.depth >= max_depth:
                stats["depth_truncations"] += 1
                _assign_compact_slot(
                    frame.parent,
                    frame.slot,
                    [f"... ({len(src)} items truncated at max_depth={max_depth})"],
                )
                continue

            kept = src[:max_array_items]
            omitted_items = len(src) - len(kept)
            note: str | None = None
            if omitted_items > 0:
                stats["arrays_truncated"] += 1
                note = f"... (+{omitted_items} more items)"

            out_list: list[Any] = [None] * len(kept)
            frame.expanded = True
            frame.out_container = out_list
            frame.omitted_note = note
            stack.append(frame)
            for idx in range(len(kept) - 1, -1, -1):
                stack.append(
                    _CompactFrame(
                        source=kept[idx],
                        depth=frame.depth + 1,
                        parent=out_list,
                        slot=idx,
                    )
                )
            continue

        if isinstance(src, dict):
            if not src:
                _assign_compact_slot(frame.parent, frame.slot, {})
                continue

            if frame.depth >= max_depth:
                stats["depth_truncations"] += 1
                _assign_compact_slot(
                    frame.parent,
                    frame.slot,
                    {"_truncated": f"{len(src)} keys truncated at max_depth={max_depth}"},
                )
                continue

            all_items = list(src.items())
            kept_pairs = all_items[:max_keys]
            omitted_keys = len(all_items) - len(kept_pairs)
            key_note: str | None = None
            if omitted_keys > 0:
                stats["objects_truncated"] += 1
                key_note = f"+{omitted_keys} more keys"

            out_dict: dict[str, Any] = {}
            ordered_children: list[tuple[str, Any]] = []
            for raw_k, raw_v in kept_pairs:
                k_str = str(raw_k)
                if len(k_str) > max_string_chars:
                    k_str = f"{k_str[:max_string_chars]}..."
                out_dict[k_str] = None
                ordered_children.append((k_str, raw_v))

            frame.expanded = True
            frame.out_container = out_dict
            frame.omitted_note = key_note
            stack.append(frame)
            for k_str, raw_v in reversed(ordered_children):
                stack.append(
                    _CompactFrame(
                        source=raw_v,
                        depth=frame.depth + 1,
                        parent=out_dict,
                        slot=k_str,
                    )
                )
            continue

        _assign_compact_slot(frame.parent, frame.slot, str(src))

    return holder[0], stats


# ---------------------------------------------------------------------------
# OpenAPI 3.1.0 Specification Builder
# ---------------------------------------------------------------------------


def build_openapi_spec(*, host: str = "127.0.0.1", port: int = 8765) -> dict[str, Any]:
    """Return a complete, self-contained OpenAPI 3.1.0 specification for ctxpack serve."""
    err_ref = {"$ref": "#/components/schemas/ErrorResponse"}
    common_error_responses: dict[str, Any] = {
        "400": {
            "description": "Malformed request or invalid parameters",
            "content": {"application/json": {"schema": err_ref}},
        },
        "401": {
            "description": "Missing or invalid Bearer authentication token",
            "content": {"application/json": {"schema": err_ref}},
        },
        "403": {
            "description": "Workspace path traversal forbidden",
            "content": {"application/json": {"schema": err_ref}},
        },
        "413": {
            "description": "Request payload exceeds max_request_body_bytes",
            "content": {"application/json": {"schema": err_ref}},
        },
        "415": {
            "description": "Unsupported Content-Type (expected application/json)",
            "content": {"application/json": {"schema": err_ref}},
        },
        "422": {
            "description": "JSON depth/container limit or token budget cap exceeded",
            "content": {"application/json": {"schema": err_ref}},
        },
        "429": {
            "description": "Token bucket rate limit exceeded",
            "content": {"application/json": {"schema": err_ref}},
        },
    }

    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
    mcp_post_op: dict[str, Any] = {
        "operationId": "postMcpJsonRpc",
        "summary": "Streamable HTTP MCP JSON-RPC 2.0 endpoint",
        "description": (
            "Processes MCP 2024-11-05 and 2025-03-26 JSON-RPC 2.0 requests, notifications, "
            "and batches. Returns 202 Accepted with empty body for notifications."
        ),
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {
                    "schema": {
                        "oneOf": [
                            {"$ref": "#/components/schemas/JsonRpcRequest"},
                            {
                                "type": "array",
                                "items": {"$ref": "#/components/schemas/JsonRpcRequest"},
                            },
                        ]
                    }
                }
            },
        },
        "responses": {
            "200": {
                "description": "JSON-RPC 2.0 response object or batch response array",
                "content": {
                    "application/json": {
                        "schema": {
                            "oneOf": [
                                {"$ref": "#/components/schemas/JsonRpcResponse"},
                                {
                                    "type": "array",
                                    "items": {"$ref": "#/components/schemas/JsonRpcResponse"},
                                },
                            ]
                        }
                    }
                },
            },
            "202": {"description": "JSON-RPC 2.0 notification accepted with empty body"},
            **common_error_responses,
        },
    }

    return {
        "openapi": "3.1.0",
        "jsonSchemaDialect": "https://json-schema.org/draft/2020-12/schema",
        "info": {
            "title": "ctxpack Context Engineering HTTP & MCP API",
            "summary": "Hardened local REST API, OpenAPI 3.1 contract, and Streamable HTTP MCP server",
            "description": (
                "Zero-dependency context window engineering server providing repository token "
                "treemaps, model fill gauges, PageRank dependency graphs, AST/brace auto-skeleton "
                "bundles, blast-radius slices, surgical git diffs, stack-trace bundles, iterative "
                "JSON payload compaction, and Streamable HTTP MCP."
            ),
            "version": __version__,
            "license": {"name": "Apache-2.0"},
        },
        "servers": [
            {
                "url": f"http://{host_fmt}:{port}",
                "description": "Local ctxpack HTTP server",
            }
        ],
        "paths": {
            "/health": {
                "get": {
                    "operationId": "getHealth",
                    "summary": "Service health and active server safety limits",
                    "responses": {
                        "200": {
                            "description": "Server is healthy",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/HealthResponse"}
                                }
                            },
                        },
                        "429": common_error_responses["429"],
                    },
                }
            },
            "/openapi.json": {
                "get": {
                    "operationId": "getOpenApiSpec",
                    "summary": "OpenAPI 3.1.0 JSON specification",
                    "responses": {
                        "200": {
                            "description": "OpenAPI 3.1.0 document",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        }
                    },
                }
            },
            "/api/v1/tree": {
                "get": {
                    "operationId": "getTokenTree",
                    "summary": "Profile workspace BPE token distribution across directories, languages, and files",
                    "parameters": [
                        {
                            "name": "top",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "integer", "minimum": 1, "maximum": 500, "default": 20},
                        },
                        {
                            "name": "subpath",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string", "default": "."},
                        },
                        {
                            "name": "include",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string"},
                        },
                        {
                            "name": "exclude",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string"},
                        },
                    ],
                    "responses": {
                        "200": {
                            "description": "Workspace token treemap profile",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/TreeResponse"}
                                }
                            },
                        },
                        "400": common_error_responses["400"],
                        "401": common_error_responses["401"],
                        "403": common_error_responses["403"],
                        "404": {
                            "description": "Workspace subpath does not exist",
                            "content": {"application/json": {"schema": err_ref}},
                        },
                        "429": common_error_responses["429"],
                    },
                }
            },
            "/api/v1/models": {
                "get": {
                    "operationId": "getModelWindowFill",
                    "summary": "Evaluate token fill ratios and recommended packing modes across LLM context windows",
                    "parameters": [
                        {
                            "name": "tokens",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string"},
                        },
                        {
                            "name": "subpath",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string", "default": "."},
                        },
                    ],
                    "responses": {
                        "200": {
                            "description": "Context window utilization across model profiles",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/ModelsResponse"}
                                }
                            },
                        },
                        "400": common_error_responses["400"],
                        "401": common_error_responses["401"],
                        "403": common_error_responses["403"],
                        "429": common_error_responses["429"],
                    },
                }
            },
            "/api/v1/graph": {
                "get": {
                    "operationId": "getDependencyGraph",
                    "summary": "Compute intra-repository import graph, PageRank centrality, Mermaid flowchart, or Repo Map",
                    "parameters": [
                        {
                            "name": "max_nodes",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "integer", "minimum": 1, "maximum": 500, "default": 25},
                        },
                        {
                            "name": "format",
                            "in": "query",
                            "required": False,
                            "schema": {
                                "type": "string",
                                "enum": ["json", "mermaid", "map"],
                                "default": "json",
                            },
                        },
                        {
                            "name": "subpath",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string", "default": "."},
                        },
                    ],
                    "responses": {
                        "200": {
                            "description": "Dependency graph centrality and edges",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/GraphResponse"}
                                }
                            },
                        },
                        "400": common_error_responses["400"],
                        "401": common_error_responses["401"],
                        "403": common_error_responses["403"],
                        "429": common_error_responses["429"],
                    },
                }
            },
            "/api/v1/audit-secrets": {
                "get": {
                    "operationId": "getAuditSecrets",
                    "summary": "Scan workspace files for hardcoded credentials and secret tokens",
                    "parameters": [
                        {
                            "name": "subpath",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string", "default": "."},
                        },
                        {
                            "name": "include",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string"},
                        },
                        {
                            "name": "exclude",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string"},
                        },
                    ],
                    "responses": {
                        "200": {
                            "description": "Secret audit report",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/AuditSecretsResponse"}
                                }
                            },
                        },
                        "400": common_error_responses["400"],
                        "401": common_error_responses["401"],
                        "403": common_error_responses["403"],
                        "429": common_error_responses["429"],
                    },
                }
            },
            "/api/v1/events": {
                "get": {
                    "operationId": "streamWorkspaceEvents",
                    "summary": "Stream bounded Server-Sent Events (SSE) workspace token snapshots",
                    "parameters": [
                        {
                            "name": "max_events",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "integer", "minimum": 1, "maximum": 20, "default": 1},
                        },
                        {
                            "name": "interval_ms",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "integer", "minimum": 0, "maximum": 2000, "default": 50},
                        },
                        {
                            "name": "subpath",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string", "default": "."},
                        },
                    ],
                    "responses": {
                        "200": {
                            "description": "SSE stream emitting event: workspace_snapshot JSON frames",
                            "content": {
                                "text/event-stream": {"schema": {"type": "string"}},
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/WorkspaceSnapshotEvent"}
                                },
                            },
                        },
                        "400": common_error_responses["400"],
                        "401": common_error_responses["401"],
                        "403": common_error_responses["403"],
                        "404": {
                            "description": "Workspace subpath does not exist",
                            "content": {"application/json": {"schema": err_ref}},
                        },
                        "429": common_error_responses["429"],
                    },
                }
            },
            "/api/v1/bundle": {
                "post": {
                    "operationId": "createBundle",
                    "summary": "Pack repository files into a token-budgeted, secret-redacted context bundle",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/BundleRequest"}
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Packed context bundle and metadata",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/BundleResponse"}
                                }
                            },
                        },
                        **common_error_responses,
                    },
                }
            },
            "/api/v1/slice": {
                "post": {
                    "operationId": "createBlastRadiusSlice",
                    "summary": "Slice N-hop import/dependent blast radius around target files and pack context bundle",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/SliceRequest"}
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Blast-radius slice entries and packed bundle",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/SliceResponse"}
                                }
                            },
                        },
                        **common_error_responses,
                    },
                }
            },
            "/api/v1/diff": {
                "post": {
                    "operationId": "createDiffBundle",
                    "summary": "Pack surgical git diff hunks with enclosing AST/brace functions and skeletons",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/DiffRequest"}
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Surgical git diff bundle",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/DiffResponse"}
                                }
                            },
                        },
                        **common_error_responses,
                    },
                }
            },
            "/api/v1/trace": {
                "post": {
                    "operationId": "createTraceBundle",
                    "summary": "Parse stack traces or compiler errors into a root-cause focal debug bundle",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/TraceRequest"}
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Stack-trace root-cause context bundle",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/TraceResponse"}
                                }
                            },
                        },
                        **common_error_responses,
                    },
                }
            },
            "/api/v1/json/compact": {
                "post": {
                    "operationId": "compactJsonPayload",
                    "summary": "Iteratively compact bloated JSON payloads and float vectors within bounded token/depth limits",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/JsonCompactRequest"}
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Compacted valid JSON payload with token savings metrics",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/JsonCompactResponse"}
                                }
                            },
                        },
                        **common_error_responses,
                    },
                }
            },
            "/api/v1/delta": {
                "post": {
                    "operationId": "createSessionDelta",
                    "summary": "Pack minimal multi-turn session delta containing only changed/added/deleted files and impacted dependents",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/DeltaRequest"}
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Multi-turn context delta bundle and token savings telemetry",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/DeltaResponse"}
                                }
                            },
                        },
                        **common_error_responses,
                    },
                }
            },
            "/mcp": {"post": mcp_post_op},
            "/api/v1/mcp": {
                "post": {
                    **mcp_post_op,
                    "operationId": "postApiV1McpJsonRpc",
                }
            },
        },
        "components": {
            "securitySchemes": {
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "Optional Bearer token configured via --auth-token",
                }
            },
            "schemas": {
                "HttpLimitsInfo": {
                    "type": "object",
                    "required": [
                        "max_request_body_bytes",
                        "max_url_length",
                        "max_header_count",
                        "max_json_depth",
                        "max_json_keys",
                        "max_json_array_items",
                        "rate_limit_per_minute",
                        "rate_limit_burst",
                        "max_budget_cap",
                        "request_timeout_sec",
                        "max_sse_events",
                    ],
                    "properties": {
                        "max_request_body_bytes": {"type": "integer", "minimum": 1},
                        "max_url_length": {"type": "integer", "minimum": 16},
                        "max_header_count": {"type": "integer", "minimum": 1},
                        "max_json_depth": {"type": "integer", "minimum": 1},
                        "max_json_keys": {"type": "integer", "minimum": 1},
                        "max_json_array_items": {"type": "integer", "minimum": 1},
                        "rate_limit_per_minute": {"type": "integer", "minimum": 1},
                        "rate_limit_burst": {"type": "integer", "minimum": 1},
                        "max_budget_cap": {"type": "integer", "minimum": 1},
                        "request_timeout_sec": {"type": "number", "exclusiveMinimum": 0},
                        "max_sse_events": {"type": "integer", "minimum": 1},
                    },
                    "additionalProperties": False,
                },
                "HealthResponse": {
                    "type": "object",
                    "required": ["status", "service", "version", "root", "limits"],
                    "properties": {
                        "status": {"type": "string", "const": "ok"},
                        "service": {"type": "string", "const": "ctxpack"},
                        "version": {"type": "string", "minLength": 1},
                        "root": {"type": "string", "minLength": 1},
                        "limits": {"$ref": "#/components/schemas/HttpLimitsInfo"},
                    },
                    "additionalProperties": False,
                },
                "DirectoryTokenStat": {
                    "type": "object",
                    "required": ["directory", "tokens", "files", "bytes", "share"],
                    "properties": {
                        "directory": {"type": "string"},
                        "tokens": {"type": "integer", "minimum": 0},
                        "files": {"type": "integer", "minimum": 0},
                        "bytes": {"type": "integer", "minimum": 0},
                        "share": {"type": "number", "minimum": 0},
                    },
                    "additionalProperties": False,
                },
                "LanguageTokenStat": {
                    "type": "object",
                    "required": ["language", "tokens", "files", "bytes", "share"],
                    "properties": {
                        "language": {"type": "string"},
                        "tokens": {"type": "integer", "minimum": 0},
                        "files": {"type": "integer", "minimum": 0},
                        "bytes": {"type": "integer", "minimum": 0},
                        "share": {"type": "number", "minimum": 0},
                    },
                    "additionalProperties": False,
                },
                "FileTokenStatItem": {
                    "type": "object",
                    "required": [
                        "path",
                        "directory",
                        "language",
                        "tokens",
                        "lines",
                        "bytes",
                        "share",
                    ],
                    "properties": {
                        "path": {"type": "string"},
                        "directory": {"type": "string"},
                        "language": {"type": "string"},
                        "tokens": {"type": "integer", "minimum": 0},
                        "lines": {"type": "integer", "minimum": 0},
                        "bytes": {"type": "integer", "minimum": 0},
                        "share": {"type": "number", "minimum": 0},
                    },
                    "additionalProperties": False,
                },
                "TreeResponse": {
                    "type": "object",
                    "required": [
                        "root",
                        "subpath",
                        "total_tokens",
                        "total_files",
                        "total_lines",
                        "total_bytes",
                        "by_directory",
                        "by_language",
                        "top_files",
                        "files",
                    ],
                    "properties": {
                        "root": {"type": "string"},
                        "subpath": {"type": "string"},
                        "total_tokens": {"type": "integer", "minimum": 0},
                        "total_files": {"type": "integer", "minimum": 0},
                        "total_lines": {"type": "integer", "minimum": 0},
                        "total_bytes": {"type": "integer", "minimum": 0},
                        "by_directory": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/DirectoryTokenStat"},
                        },
                        "by_language": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/LanguageTokenStat"},
                        },
                        "top_files": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/FileTokenStatItem"},
                        },
                        "files": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/FileTokenStatItem"},
                        },
                    },
                    "additionalProperties": False,
                },
                "ModelFillItem": {
                    "type": "object",
                    "required": [
                        "id",
                        "provider",
                        "display_name",
                        "context_window",
                        "reserved_output",
                        "used_tokens",
                        "remaining_input_tokens",
                        "fill_ratio",
                        "fits",
                        "recommended_mode",
                    ],
                    "properties": {
                        "id": {"type": "string"},
                        "provider": {"type": "string"},
                        "display_name": {"type": "string"},
                        "context_window": {"type": "integer", "minimum": 1},
                        "reserved_output": {"type": "integer", "minimum": 0},
                        "used_tokens": {"type": "integer", "minimum": 0},
                        "remaining_input_tokens": {"type": "integer", "minimum": 0},
                        "fill_ratio": {"type": "number", "minimum": 0},
                        "fits": {"type": "boolean"},
                        "recommended_mode": {
                            "type": "string",
                            "enum": ["full", "auto-skeleton", "skeleton", "multi-chunk"],
                        },
                    },
                    "additionalProperties": False,
                },
                "ModelsResponse": {
                    "type": "object",
                    "required": ["root", "repo_tokens", "skeleton_repo_tokens", "models"],
                    "properties": {
                        "root": {"type": "string"},
                        "repo_tokens": {"type": "integer", "minimum": 0},
                        "skeleton_repo_tokens": {"type": ["integer", "null"]},
                        "models": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/ModelFillItem"},
                        },
                    },
                    "additionalProperties": False,
                },
                "GraphNodeItem": {
                    "type": "object",
                    "required": [
                        "path",
                        "language",
                        "pagerank",
                        "in_degree",
                        "out_degree",
                        "imports",
                        "imported_by",
                    ],
                    "properties": {
                        "path": {"type": "string"},
                        "language": {"type": "string"},
                        "pagerank": {"type": "number", "minimum": 0},
                        "in_degree": {"type": "integer", "minimum": 0},
                        "out_degree": {"type": "integer", "minimum": 0},
                        "imports": {"type": "array", "items": {"type": "string"}},
                        "imported_by": {"type": "array", "items": {"type": "string"}},
                    },
                    "additionalProperties": False,
                },
                "GraphEdgeItem": {
                    "type": "object",
                    "required": ["from", "to"],
                    "properties": {
                        "from": {"type": "string"},
                        "to": {"type": "string"},
                    },
                    "additionalProperties": False,
                },
                "GraphResponse": {
                    "type": "object",
                    "required": [
                        "root",
                        "format",
                        "node_count",
                        "edge_count",
                        "nodes",
                        "edges",
                        "rendered",
                    ],
                    "properties": {
                        "root": {"type": "string"},
                        "format": {"type": "string", "enum": ["json", "mermaid", "map"]},
                        "node_count": {"type": "integer", "minimum": 0},
                        "edge_count": {"type": "integer", "minimum": 0},
                        "nodes": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/GraphNodeItem"},
                        },
                        "edges": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/GraphEdgeItem"},
                        },
                        "rendered": {"type": "string"},
                    },
                    "additionalProperties": False,
                },
                "BundleRequest": {
                    "type": "object",
                    "properties": {
                        "subpath": {"type": "string", "default": "."},
                        "budget": {"type": ["integer", "string", "null"]},
                        "window": {"type": ["integer", "string", "null"]},
                        "model": {"type": ["string", "null"]},
                        "reserve_output": {"type": ["integer", "string", "null"]},
                        "fill_target": {"type": ["number", "null"]},
                        "skeleton": {"type": "boolean", "default": False},
                        "auto_skeleton": {"type": "boolean", "default": False},
                        "hybrid": {"type": "boolean", "default": False},
                        "smart_rank": {"type": "boolean", "default": False},
                        "kv_cache": {"type": "boolean", "default": False},
                        "repo_map": {"type": "boolean", "default": False},
                        "focus": {"type": "array", "items": {"type": "string"}},
                        "focus_hops": {"type": "integer", "minimum": 0, "default": 2},
                        "hops": {"type": "integer", "minimum": 0, "default": 2},
                        "focus_direction": {
                            "type": "string",
                            "enum": ["both", "deps", "dependents"],
                            "default": "both",
                        },
                        "query": {"type": ["string", "null"]},
                        "output_format": {
                            "type": "string",
                            "enum": ["markdown", "xml", "json"],
                            "default": "markdown",
                        },
                        "redact": {"type": "boolean", "default": True},
                        "include": {"type": "array", "items": {"type": "string"}},
                        "exclude": {"type": "array", "items": {"type": "string"}},
                    },
                    "additionalProperties": False,
                },
                "SecretFindingItem": {
                    "type": "object",
                    "required": ["file", "line", "column", "kind", "preview"],
                    "properties": {
                        "file": {"type": "string"},
                        "line": {"type": "integer", "minimum": 1},
                        "column": {"type": "integer", "minimum": 1},
                        "kind": {"type": "string"},
                        "preview": {"type": "string"},
                    },
                    "additionalProperties": False,
                },
                "AuditSecretsResponse": {
                    "type": "object",
                    "required": [
                        "root",
                        "subpath",
                        "files_scanned",
                        "clean",
                        "secrets_found",
                        "counts_by_kind",
                        "findings",
                    ],
                    "properties": {
                        "root": {"type": "string"},
                        "subpath": {"type": "string"},
                        "files_scanned": {"type": "integer", "minimum": 0},
                        "clean": {"type": "boolean"},
                        "secrets_found": {"type": "integer", "minimum": 0},
                        "counts_by_kind": {
                            "type": "object",
                            "additionalProperties": {"type": "integer", "minimum": 0},
                        },
                        "findings": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/SecretFindingItem"},
                        },
                    },
                    "additionalProperties": False,
                },
                "BundleMetadata": {
                    "type": "object",
                    "required": [
                        "files_included",
                        "full_files",
                        "skeleton_files",
                        "files_omitted",
                        "total_tokens",
                        "content_tokens",
                        "original_repo_tokens",
                        "budget",
                        "redactions",
                        "redactions_by_kind",
                    ],
                    "properties": {
                        "files_included": {"type": "integer", "minimum": 0},
                        "full_files": {"type": "integer", "minimum": 0},
                        "skeleton_files": {"type": "integer", "minimum": 0},
                        "files_omitted": {"type": "integer", "minimum": 0},
                        "total_tokens": {"type": "integer", "minimum": 0},
                        "content_tokens": {"type": "integer", "minimum": 0},
                        "original_repo_tokens": {"type": "integer", "minimum": 0},
                        "budget": {"type": ["integer", "null"]},
                        "redactions": {"type": "integer", "minimum": 0},
                        "redactions_by_kind": {
                            "type": "object",
                            "additionalProperties": {"type": "integer", "minimum": 0},
                        },
                    },
                    "additionalProperties": False,
                },
                "BundleFileItem": {
                    "type": "object",
                    "required": [
                        "path",
                        "language",
                        "mode",
                        "tokens",
                        "original_tokens",
                        "priority",
                        "redactions",
                    ],
                    "properties": {
                        "path": {"type": "string"},
                        "language": {"type": "string"},
                        "mode": {"type": "string", "enum": ["full", "hybrid", "skeleton"]},
                        "tokens": {"type": "integer", "minimum": 0},
                        "original_tokens": {"type": "integer", "minimum": 0},
                        "priority": {"type": "number"},
                        "redactions": {"type": "integer", "minimum": 0},
                    },
                    "additionalProperties": False,
                },
                "BundleResponse": {
                    "type": "object",
                    "required": [
                        "root",
                        "subpath",
                        "output_format",
                        "metadata",
                        "files",
                        "omitted_files",
                        "repo_map",
                        "rendered",
                    ],
                    "properties": {
                        "root": {"type": "string"},
                        "subpath": {"type": "string"},
                        "output_format": {"type": "string", "enum": ["markdown", "xml", "json"]},
                        "metadata": {"$ref": "#/components/schemas/BundleMetadata"},
                        "files": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/BundleFileItem"},
                        },
                        "omitted_files": {"type": "array", "items": {"type": "string"}},
                        "repo_map": {"type": "string"},
                        "rendered": {"type": "string"},
                    },
                    "additionalProperties": False,
                },
                "SliceRequest": {
                    "type": "object",
                    "required": ["targets"],
                    "properties": {
                        "targets": {
                            "type": "array",
                            "minItems": 1,
                            "items": {"type": "string", "minLength": 1},
                        },
                        "hops": {"type": "integer", "minimum": 0, "maximum": 20, "default": 2},
                        "direction": {
                            "type": "string",
                            "enum": ["both", "deps", "dependents"],
                            "default": "both",
                        },
                        "budget": {"type": ["integer", "string", "null"]},
                        "window": {"type": ["integer", "string", "null"]},
                        "model": {"type": ["string", "null"]},
                        "skeleton": {"type": "boolean", "default": False},
                        "auto_skeleton": {"type": "boolean", "default": False},
                        "hybrid": {"type": "boolean", "default": False},
                        "smart_rank": {"type": "boolean", "default": False},
                        "kv_cache": {"type": "boolean", "default": False},
                        "repo_map": {"type": "boolean", "default": False},
                        "output_format": {
                            "type": "string",
                            "enum": ["markdown", "xml", "json"],
                            "default": "markdown",
                        },
                        "redact": {"type": "boolean", "default": True},
                        "include": {"type": "array", "items": {"type": "string"}},
                        "exclude": {"type": "array", "items": {"type": "string"}},
                    },
                    "additionalProperties": False,
                },
                "SliceEntryItem": {
                    "type": "object",
                    "required": ["path", "distance", "relation", "score"],
                    "properties": {
                        "path": {"type": "string"},
                        "distance": {"type": "integer", "minimum": 0},
                        "relation": {
                            "type": "string",
                            "enum": ["target", "dependency", "dependent", "both"],
                        },
                        "score": {"type": "number", "minimum": 0},
                    },
                    "additionalProperties": False,
                },
                "SliceResponse": {
                    "type": "object",
                    "required": [
                        "root",
                        "targets",
                        "hops",
                        "direction",
                        "output_format",
                        "slice_entries",
                        "metadata",
                        "files",
                        "omitted_files",
                        "rendered",
                    ],
                    "properties": {
                        "root": {"type": "string"},
                        "targets": {"type": "array", "items": {"type": "string"}},
                        "hops": {"type": "integer", "minimum": 0},
                        "direction": {"type": "string", "enum": ["both", "deps", "dependents"]},
                        "output_format": {"type": "string", "enum": ["markdown", "xml", "json"]},
                        "slice_entries": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/SliceEntryItem"},
                        },
                        "metadata": {"$ref": "#/components/schemas/BundleMetadata"},
                        "files": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/BundleFileItem"},
                        },
                        "omitted_files": {"type": "array", "items": {"type": "string"}},
                        "rendered": {"type": "string"},
                    },
                    "additionalProperties": False,
                },
                "DiffRequest": {
                    "type": "object",
                    "properties": {
                        "rev": {"type": ["string", "null"]},
                        "staged": {"type": "boolean", "default": False},
                        "diff_text": {"type": ["string", "null"]},
                        "budget": {"type": ["integer", "string", "null"]},
                        "include_skeleton": {"type": "boolean", "default": True},
                        "redact": {"type": "boolean", "default": True},
                        "output_format": {
                            "type": "string",
                            "enum": ["markdown", "xml", "json"],
                            "default": "markdown",
                        },
                    },
                    "additionalProperties": False,
                },
                "DiffMetadata": {
                    "type": "object",
                    "required": [
                        "files_included",
                        "surgical_files",
                        "patch_only_files",
                        "files_omitted",
                        "added_lines",
                        "deleted_lines",
                        "total_tokens",
                        "budget",
                        "redactions",
                    ],
                    "properties": {
                        "files_included": {"type": "integer", "minimum": 0},
                        "surgical_files": {"type": "integer", "minimum": 0},
                        "patch_only_files": {"type": "integer", "minimum": 0},
                        "files_omitted": {"type": "integer", "minimum": 0},
                        "added_lines": {"type": "integer", "minimum": 0},
                        "deleted_lines": {"type": "integer", "minimum": 0},
                        "total_tokens": {"type": "integer", "minimum": 0},
                        "budget": {"type": ["integer", "null"]},
                        "redactions": {"type": "integer", "minimum": 0},
                    },
                    "additionalProperties": False,
                },
                "DiffEntryItem": {
                    "type": "object",
                    "required": [
                        "path",
                        "status",
                        "language",
                        "mode",
                        "added_lines",
                        "deleted_lines",
                        "tokens",
                        "redactions",
                    ],
                    "properties": {
                        "path": {"type": "string"},
                        "status": {
                            "type": "string",
                            "enum": ["added", "modified", "deleted", "renamed"],
                        },
                        "language": {"type": "string"},
                        "mode": {"type": "string", "enum": ["surgical", "patch_only"]},
                        "added_lines": {"type": "integer", "minimum": 0},
                        "deleted_lines": {"type": "integer", "minimum": 0},
                        "tokens": {"type": "integer", "minimum": 0},
                        "redactions": {"type": "integer", "minimum": 0},
                    },
                    "additionalProperties": False,
                },
                "DiffResponse": {
                    "type": "object",
                    "required": [
                        "root",
                        "output_format",
                        "metadata",
                        "files",
                        "omitted_files",
                        "rendered",
                    ],
                    "properties": {
                        "root": {"type": "string"},
                        "output_format": {"type": "string", "enum": ["markdown", "xml", "json"]},
                        "metadata": {"$ref": "#/components/schemas/DiffMetadata"},
                        "files": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/DiffEntryItem"},
                        },
                        "omitted_files": {"type": "array", "items": {"type": "string"}},
                        "rendered": {"type": "string"},
                    },
                    "additionalProperties": False,
                },
                "TraceRequest": {
                    "type": "object",
                    "required": ["trace_text"],
                    "properties": {
                        "trace_text": {"type": "string"},
                        "budget": {"type": ["integer", "string", "null"]},
                        "context_lines": {"type": "integer", "minimum": 0, "maximum": 100, "default": 8},
                        "include_skeleton": {"type": "boolean", "default": True},
                        "redact": {"type": "boolean", "default": True},
                        "output_format": {
                            "type": "string",
                            "enum": ["markdown", "xml", "json"],
                            "default": "markdown",
                        },
                        "include": {"type": "array", "items": {"type": "string"}},
                        "exclude": {"type": "array", "items": {"type": "string"}},
                    },
                    "additionalProperties": False,
                },
                "TraceMetadata": {
                    "type": "object",
                    "required": [
                        "frames_parsed",
                        "matched_files",
                        "unmatched_frames",
                        "external_frame_count",
                        "total_tokens",
                        "budget",
                        "redactions",
                    ],
                    "properties": {
                        "frames_parsed": {"type": "integer", "minimum": 0},
                        "matched_files": {"type": "integer", "minimum": 0},
                        "unmatched_frames": {"type": "integer", "minimum": 0},
                        "external_frame_count": {"type": "integer", "minimum": 0},
                        "total_tokens": {"type": "integer", "minimum": 0},
                        "budget": {"type": ["integer", "null"]},
                        "redactions": {"type": "integer", "minimum": 0},
                    },
                    "additionalProperties": False,
                },
                "TraceFrameItem": {
                    "type": "object",
                    "required": ["raw_path", "line", "column", "symbol", "message", "ecosystem"],
                    "properties": {
                        "raw_path": {"type": "string"},
                        "line": {"type": "integer", "minimum": 1},
                        "column": {"type": ["integer", "null"]},
                        "symbol": {"type": ["string", "null"]},
                        "message": {"type": ["string", "null"]},
                        "ecosystem": {"type": "string"},
                    },
                    "additionalProperties": False,
                },
                "TraceFileItem": {
                    "type": "object",
                    "required": ["path", "language", "hit_lines", "symbols", "tokens", "redactions"],
                    "properties": {
                        "path": {"type": "string"},
                        "language": {"type": "string"},
                        "hit_lines": {"type": "array", "items": {"type": "integer"}},
                        "symbols": {"type": "array", "items": {"type": "string"}},
                        "tokens": {"type": "integer", "minimum": 0},
                        "redactions": {"type": "integer", "minimum": 0},
                    },
                    "additionalProperties": False,
                },
                "TraceResponse": {
                    "type": "object",
                    "required": [
                        "root",
                        "output_format",
                        "metadata",
                        "frames",
                        "matched_files",
                        "rendered",
                    ],
                    "properties": {
                        "root": {"type": "string"},
                        "output_format": {"type": "string", "enum": ["markdown", "xml", "json"]},
                        "metadata": {"$ref": "#/components/schemas/TraceMetadata"},
                        "frames": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/TraceFrameItem"},
                        },
                        "matched_files": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/TraceFileItem"},
                        },
                        "rendered": {"type": "string"},
                    },
                    "additionalProperties": False,
                },
                "JsonCompactRequest": {
                    "type": "object",
                    "properties": {
                        "json_text": {"type": ["string", "null"]},
                        "data": {},
                        "token_budget": {"type": ["integer", "string", "null"]},
                        "max_depth": {"type": "integer", "minimum": 1, "maximum": 64, "default": 6},
                        "max_array_items": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": 500,
                            "default": 10,
                        },
                        "max_keys": {"type": "integer", "minimum": 1, "maximum": 200, "default": 40},
                        "max_string_chars": {
                            "type": "integer",
                            "minimum": 8,
                            "maximum": 100000,
                            "default": 300,
                        },
                        "collapse_vectors": {"type": "boolean", "default": True},
                        "collapse_float_vectors": {"type": "boolean", "default": True},
                    },
                    "additionalProperties": False,
                },
                "JsonCompactLimits": {
                    "type": "object",
                    "required": [
                        "max_depth",
                        "max_array_items",
                        "max_keys",
                        "max_string_chars",
                        "token_budget",
                        "collapse_vectors",
                    ],
                    "properties": {
                        "max_depth": {"type": "integer", "minimum": 1},
                        "max_array_items": {"type": "integer", "minimum": 0},
                        "max_keys": {"type": "integer", "minimum": 1},
                        "max_string_chars": {"type": "integer", "minimum": 1},
                        "token_budget": {"type": ["integer", "null"]},
                        "collapse_vectors": {"type": "boolean"},
                    },
                    "additionalProperties": False,
                },
                "JsonCompactStats": {
                    "type": "object",
                    "required": [
                        "arrays_truncated",
                        "objects_truncated",
                        "strings_truncated",
                        "vectors_collapsed",
                        "depth_truncations",
                    ],
                    "properties": {
                        "arrays_truncated": {"type": "integer", "minimum": 0},
                        "objects_truncated": {"type": "integer", "minimum": 0},
                        "strings_truncated": {"type": "integer", "minimum": 0},
                        "vectors_collapsed": {"type": "integer", "minimum": 0},
                        "depth_truncations": {"type": "integer", "minimum": 0},
                    },
                    "additionalProperties": False,
                },
                "JsonCompactResponse": {
                    "type": "object",
                    "required": [
                        "original_tokens",
                        "compacted_tokens",
                        "saved_tokens",
                        "savings_ratio",
                        "original_bytes",
                        "compacted_bytes",
                        "valid_json",
                        "limits_applied",
                        "stats",
                        "compacted_json",
                        "data",
                    ],
                    "properties": {
                        "original_tokens": {"type": "integer", "minimum": 0},
                        "compacted_tokens": {"type": "integer", "minimum": 0},
                        "saved_tokens": {"type": "integer", "minimum": 0},
                        "savings_ratio": {"type": "number", "minimum": 0},
                        "original_bytes": {"type": "integer", "minimum": 0},
                        "compacted_bytes": {"type": "integer", "minimum": 0},
                        "valid_json": {"type": "boolean"},
                        "limits_applied": {"$ref": "#/components/schemas/JsonCompactLimits"},
                        "stats": {"$ref": "#/components/schemas/JsonCompactStats"},
                        "compacted_json": {"type": "string"},
                        "data": {},
                    },
                    "additionalProperties": False,
                },
                "WorkspaceSnapshotEvent": {
                    "type": "object",
                    "required": [
                        "sequence",
                        "max_events",
                        "timestamp",
                        "root",
                        "subpath",
                        "total_tokens",
                        "total_files",
                        "total_lines",
                        "total_bytes",
                        "top_directories",
                    ],
                    "properties": {
                        "sequence": {"type": "integer", "minimum": 1},
                        "max_events": {"type": "integer", "minimum": 1},
                        "timestamp": {"type": "number", "minimum": 0},
                        "root": {"type": "string"},
                        "subpath": {"type": "string"},
                        "total_tokens": {"type": "integer", "minimum": 0},
                        "total_files": {"type": "integer", "minimum": 0},
                        "total_lines": {"type": "integer", "minimum": 0},
                        "total_bytes": {"type": "integer", "minimum": 0},
                        "top_directories": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/DirectoryTokenStat"},
                        },
                    },
                    "additionalProperties": False,
                },
                "DeltaRequest": {
                    "type": "object",
                    "properties": {
                        "baseline_hashes": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                        },
                        "manifest": {"type": ["object", "null"]},
                        "subpath": {"type": "string", "default": "."},
                        "budget": {"type": ["integer", "string", "null"]},
                        "window": {"type": ["integer", "string", "null"]},
                        "model": {"type": ["string", "null"]},
                        "reserve_output": {"type": ["integer", "string", "null"]},
                        "fill_target": {"type": ["number", "null"]},
                        "include_impacted_dependents": {"type": "boolean", "default": True},
                        "redact": {"type": "boolean", "default": True},
                        "output_format": {
                            "type": "string",
                            "enum": ["markdown", "xml", "json"],
                            "default": "markdown",
                        },
                        "include": {"type": "array", "items": {"type": "string"}},
                        "exclude": {"type": "array", "items": {"type": "string"}},
                    },
                    "additionalProperties": False,
                },
                "DeltaMetadata": {
                    "type": "object",
                    "required": [
                        "added_count",
                        "modified_count",
                        "deleted_count",
                        "impacted_dependent_count",
                        "unchanged_count",
                        "unchanged_saved_tokens",
                        "delta_tokens",
                        "baseline_tokens",
                        "savings_ratio",
                        "budget",
                        "redactions",
                    ],
                    "properties": {
                        "added_count": {"type": "integer", "minimum": 0},
                        "modified_count": {"type": "integer", "minimum": 0},
                        "deleted_count": {"type": "integer", "minimum": 0},
                        "impacted_dependent_count": {"type": "integer", "minimum": 0},
                        "unchanged_count": {"type": "integer", "minimum": 0},
                        "unchanged_saved_tokens": {"type": "integer", "minimum": 0},
                        "delta_tokens": {"type": "integer", "minimum": 0},
                        "baseline_tokens": {"type": "integer", "minimum": 0},
                        "savings_ratio": {"type": "number", "minimum": 0},
                        "budget": {"type": ["integer", "null"]},
                        "redactions": {"type": "integer", "minimum": 0},
                    },
                    "additionalProperties": False,
                },
                "DeltaEntryItem": {
                    "type": "object",
                    "required": [
                        "path",
                        "change_kind",
                        "language",
                        "presentation",
                        "tokens",
                        "redactions",
                    ],
                    "properties": {
                        "path": {"type": "string"},
                        "change_kind": {
                            "type": "string",
                            "enum": ["added", "modified", "deleted", "impacted_dependent"],
                        },
                        "language": {"type": "string"},
                        "presentation": {
                            "type": "string",
                            "enum": ["full", "surgical_diff", "skeleton", "tombstone"],
                        },
                        "tokens": {"type": "integer", "minimum": 0},
                        "redactions": {"type": "integer", "minimum": 0},
                    },
                    "additionalProperties": False,
                },
                "DeltaResponse": {
                    "type": "object",
                    "required": [
                        "root",
                        "subpath",
                        "output_format",
                        "metadata",
                        "entries",
                        "deleted_files",
                        "unchanged_files",
                        "current_hashes",
                        "rendered",
                    ],
                    "properties": {
                        "root": {"type": "string"},
                        "subpath": {"type": "string"},
                        "output_format": {"type": "string", "enum": ["markdown", "xml", "json"]},
                        "metadata": {"$ref": "#/components/schemas/DeltaMetadata"},
                        "entries": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/DeltaEntryItem"},
                        },
                        "deleted_files": {"type": "array", "items": {"type": "string"}},
                        "unchanged_files": {"type": "array", "items": {"type": "string"}},
                        "current_hashes": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                        },
                        "rendered": {"type": "string"},
                    },
                    "additionalProperties": False,
                },
                "JsonRpcRequest": {
                    "type": "object",
                    "required": ["jsonrpc", "method"],
                    "properties": {
                        "jsonrpc": {"type": "string", "const": "2.0"},
                        "id": {"type": ["string", "integer", "number", "null"]},
                        "method": {"type": "string", "minLength": 1},
                        "params": {"type": "object"},
                    },
                    "additionalProperties": True,
                },
                "JsonRpcErrorObject": {
                    "type": "object",
                    "required": ["code", "message"],
                    "properties": {
                        "code": {"type": "integer"},
                        "message": {"type": "string"},
                        "data": {},
                    },
                    "additionalProperties": False,
                },
                "JsonRpcResponse": {
                    "type": "object",
                    "required": ["jsonrpc", "id"],
                    "properties": {
                        "jsonrpc": {"type": "string", "const": "2.0"},
                        "id": {"type": ["string", "integer", "number", "null"]},
                        "result": {"type": "object"},
                        "error": {"$ref": "#/components/schemas/JsonRpcErrorObject"},
                    },
                    "additionalProperties": False,
                },
                "ErrorDetail": {
                    "type": "object",
                    "required": ["code", "message", "status"],
                    "properties": {
                        "code": {"type": "string"},
                        "message": {"type": "string"},
                        "status": {"type": "integer", "minimum": 400, "maximum": 599},
                    },
                    "additionalProperties": False,
                },
                "ErrorResponse": {
                    "type": "object",
                    "required": ["error"],
                    "properties": {
                        "error": {"$ref": "#/components/schemas/ErrorDetail"},
                    },
                    "additionalProperties": False,
                },
            },
        },
    }


# ---------------------------------------------------------------------------
# Workspace Sandbox & Parameter Validation Helpers
# ---------------------------------------------------------------------------


def _path_has_traversal_segment(raw_value: str) -> bool:
    norm = raw_value.replace("\\", "/")
    parts = [seg for seg in norm.split("/") if seg]
    return ".." in parts


def _resolve_sandboxed_workspace_path(root: Path, raw_subpath: str | None) -> tuple[Path, str]:
    """Resolve raw_subpath strictly inside root, raising 403 on escape and 404 if missing."""
    if raw_subpath is None:
        return root, "."
    if not isinstance(raw_subpath, str):
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST,
            "invalid_parameter",
            "Parameter 'subpath' must be a string.",
        )
    if "\x00" in raw_subpath:
        raise _HttpApiError(
            HTTPStatus.FORBIDDEN,
            "path_traversal_forbidden",
            "Invalid NUL byte in workspace subpath.",
        )

    stripped = raw_subpath.strip()
    if not stripped or stripped == ".":
        return root, "."

    if stripped.startswith(("/", "\\")):
        raise _HttpApiError(
            HTTPStatus.FORBIDDEN,
            "path_traversal_forbidden",
            f"Subpath '{raw_subpath}' must be relative to workspace root.",
        )

    cand = Path(stripped)
    if cand.is_absolute() or cand.anchor:
        raise _HttpApiError(
            HTTPStatus.FORBIDDEN,
            "path_traversal_forbidden",
            f"Absolute or rooted subpath '{raw_subpath}' is outside workspace sandbox.",
        )

    try:
        resolved = (root / cand).resolve()
    except OSError as exc:
        raise _HttpApiError(
            HTTPStatus.FORBIDDEN,
            "path_traversal_forbidden",
            f"Cannot resolve subpath '{raw_subpath}': {exc}",
        ) from exc

    if not resolved.is_relative_to(root):
        raise _HttpApiError(
            HTTPStatus.FORBIDDEN,
            "path_traversal_forbidden",
            f"Subpath '{raw_subpath}' resolves outside workspace root.",
        )

    if not resolved.exists():
        raise _HttpApiError(
            HTTPStatus.NOT_FOUND,
            "not_found",
            f"Workspace subpath does not exist: '{raw_subpath}'.",
        )

    rel_posix = "." if resolved == root else resolved.relative_to(root).as_posix()
    return resolved, rel_posix


def _validate_sandboxed_target_list(root: Path, targets: Sequence[str], field_name: str) -> tuple[str, ...]:
    """Validate focus/slice target strings against workspace path traversal."""
    cleaned: list[str] = []
    for item in targets:
        if not isinstance(item, str) or not item.strip():
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_parameter",
                f"Each entry in '{field_name}' must be a non-empty string.",
            )
        if "\x00" in item:
            raise _HttpApiError(
                HTTPStatus.FORBIDDEN,
                "path_traversal_forbidden",
                f"Invalid NUL byte in '{field_name}'.",
            )
        stripped = item.strip()
        if stripped.startswith(("/", "\\")) or Path(stripped).is_absolute() or Path(stripped).anchor:
            raise _HttpApiError(
                HTTPStatus.FORBIDDEN,
                "path_traversal_forbidden",
                f"Target '{item}' in '{field_name}' must be relative to workspace root.",
            )
        if _path_has_traversal_segment(stripped):
            try:
                resolved = (root / stripped).resolve()
            except OSError as exc:
                raise _HttpApiError(
                    HTTPStatus.FORBIDDEN,
                    "path_traversal_forbidden",
                    f"Invalid target path '{item}': {exc}",
                ) from exc
            if not resolved.is_relative_to(root):
                raise _HttpApiError(
                    HTTPStatus.FORBIDDEN,
                    "path_traversal_forbidden",
                    f"Target '{item}' in '{field_name}' escapes workspace root.",
                )
            cleaned.append(
                "." if resolved == root else resolved.relative_to(root).as_posix()
            )
        else:
            cleaned.append(stripped.replace("\\", "/"))
    return tuple(cleaned)


def _reanchor_scanned_files(root: Path, files: Sequence[ScannedFile]) -> list[ScannedFile]:
    out: list[ScannedFile] = []
    for sf in files:
        try:
            rel_posix = sf.path.resolve().relative_to(root).as_posix()
        except ValueError:
            rel_posix = sf.rel_path
        if rel_posix == sf.rel_path:
            out.append(sf)
        else:
            out.append(
                ScannedFile(
                    path=sf.path,
                    rel_path=rel_posix,
                    language=sf.language,
                    content=sf.content,
                    size_bytes=sf.size_bytes,
                    mtime=sf.mtime,
                    line_count=sf.line_count,
                )
            )
    return out


def _parse_query_globs(query: dict[str, list[str]], key: str) -> tuple[str, ...]:
    raw_items = query.get(key, ())
    globs: list[str] = []
    for item in raw_items:
        for sub in item.split(","):
            s = sub.strip()
            if s:
                globs.append(s)
    return tuple(globs)


def _expect_json_object(payload: Any, *, allowed_keys: frozenset[str] | None = None) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST,
            "invalid_request_object",
            "Request body must be a JSON object.",
        )
    if allowed_keys is not None:
        unknown = sorted(set(payload.keys()) - allowed_keys)
        if unknown:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "unknown_fields",
                f"Unknown request field(s): {', '.join(unknown)}.",
            )
    return payload


def _parse_strict_bool(value: Any, field_name: str, *, default: bool = False) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST,
            "invalid_parameter",
            f"Field '{field_name}' must be a boolean.",
        )
    return value


def _parse_strict_int(
    value: Any,
    field_name: str,
    *,
    default: int | None = None,
    minimum: int | None = None,
    maximum: int | None = None,
    status_on_range_error: int = HTTPStatus.BAD_REQUEST,
) -> int:
    if value is None:
        if default is not None:
            return default
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST,
            "missing_parameter",
            f"Field '{field_name}' is required.",
        )
    if isinstance(value, bool) or not isinstance(value, int):
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST,
            "invalid_parameter",
            f"Field '{field_name}' must be an integer.",
        )
    if minimum is not None and value < minimum:
        raise _HttpApiError(
            status_on_range_error,
            "parameter_out_of_range",
            f"Field '{field_name}' must be >= {minimum} (got {value}).",
        )
    if maximum is not None and value > maximum:
        raise _HttpApiError(
            status_on_range_error,
            "parameter_out_of_range",
            f"Field '{field_name}' must be <= {maximum} (got {value}).",
        )
    return value


def _parse_string_list(value: Any, field_name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise _HttpApiError(
            HTTPStatus.BAD_REQUEST,
            "invalid_parameter",
            f"Field '{field_name}' must be an array of strings.",
        )
    return tuple(x.strip() for x in value if x.strip())


def _resolve_api_budget(
    body: dict[str, Any],
    limits: HttpServerLimits,
    *,
    budget_key: str = "budget",
) -> int | None:
    raw_budget = body.get(budget_key)
    raw_model = body.get("model")
    raw_window = body.get("window")
    raw_reserve = body.get("reserve_output")
    raw_fill = body.get("fill_target")

    budget: int | None = None
    if raw_budget is not None:
        if isinstance(raw_budget, bool) or not isinstance(raw_budget, (int, str)):
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_budget",
                f"Field '{budget_key}' must be a positive integer or token shorthand (e.g. '32k').",
            )
        try:
            budget = parse_token_spec(raw_budget)
        except ValueError as exc:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_budget",
                f"Invalid '{budget_key}': {exc}",
            ) from exc
    elif raw_model is not None or raw_window is not None:
        if raw_model is not None and not isinstance(raw_model, str):
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_parameter",
                "Field 'model' must be a string.",
            )
        if raw_window is not None and (
            isinstance(raw_window, bool) or not isinstance(raw_window, (int, str))
        ):
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_parameter",
                "Field 'window' must be an integer or token shorthand string.",
            )
        reserve_int: int | None = None
        if raw_reserve is not None:
            if isinstance(raw_reserve, bool) or not isinstance(raw_reserve, (int, str)):
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_parameter",
                    "Field 'reserve_output' must be an integer or token shorthand.",
                )
            try:
                reserve_int = parse_token_spec(raw_reserve)
            except ValueError as exc:
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_parameter",
                    f"Invalid 'reserve_output': {exc}",
                ) from exc
        fill_f = 0.95
        if raw_fill is not None:
            if isinstance(raw_fill, bool) or not isinstance(raw_fill, (int, float)):
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_parameter",
                    "Field 'fill_target' must be a number in (0.0, 1.0].",
                )
            fill_f = float(raw_fill)
        try:
            budget = compute_window_budget(
                model=raw_model,
                window=raw_window,
                reserve_output=reserve_int,
                fill_target=fill_f,
            )
        except ValueError as exc:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_window_budget",
                str(exc),
            ) from exc

    if budget is not None and budget > limits.max_budget_cap:
        raise _HttpApiError(
            HTTPStatus.UNPROCESSABLE_ENTITY,
            "budget_cap_exceeded",
            f"Requested token budget ({budget:,}) exceeds server max_budget_cap ({limits.max_budget_cap:,}).",
        )
    return budget


def _select_query_focus_targets(
    files: Sequence[ScannedFile],
    query_text: str,
    *,
    top_k: int = 4,
) -> tuple[str, ...]:
    """Select top BM25-matching workspace files as focal seeds for natural-language queries."""
    terms = [t.lower() for t in re.findall(r"[A-Za-z0-9_]{2,}", query_text)]
    if not terms or not files:
        return ()

    # Delegate to ctxpack.ranker.rank_files_for_query if available
    if _ranker_mod is not None:
        score_fn = getattr(_ranker_mod, "rank_files_for_query", None)
        if callable(score_fn):
            try:
                ranked = score_fn(query_text, files)
                paths = [
                    getattr(item, "rel_path", "")
                    for item in ranked[:top_k]
                    if getattr(item, "score", 0.0) > 0.0
                ]
                if paths:
                    return tuple(p for p in paths if p)
            except Exception:
                pass

    n_docs = len(files)
    doc_lens: list[int] = []
    term_freqs: list[dict[str, int]] = []
    doc_freq: dict[str, int] = {t: 0 for t in set(terms)}

    for sf in files:
        path_boost_text = (sf.rel_path + " ") * 3
        tokens = [w.lower() for w in re.findall(r"[A-Za-z0-9_]{2,}", path_boost_text + sf.content)]
        doc_lens.append(max(1, len(tokens)))
        tf: dict[str, int] = {}
        for tok in tokens:
            if tok in doc_freq:
                tf[tok] = tf.get(tok, 0) + 1
        for t in tf:
            doc_freq[t] += 1
        term_freqs.append(tf)

    avg_dl = sum(doc_lens) / max(1, n_docs)
    k1 = 1.5
    b = 0.75
    scored: list[tuple[float, str]] = []

    for sf, dl, tf in zip(files, doc_lens, term_freqs):
        score = 0.0
        for t in set(terms):
            f = tf.get(t, 0)
            if f == 0:
                continue
            df = doc_freq.get(t, 0)
            idf = math.log(1.0 + ((n_docs - df + 0.5) / (df + 0.5)))
            denom = f + k1 * (1.0 - b + b * (dl / max(1.0, avg_dl)))
            score += idf * ((f * (k1 + 1.0)) / denom)
        if score > 0.0:
            scored.append((score, sf.rel_path))

    scored.sort(key=lambda item: (-item[0], item[1]))
    return tuple(rel for _sc, rel in scored[:top_k])


def _try_skeletonize_any(
    clean_content: str,
    *,
    rel_path: str,
    language: str,
) -> tuple[bool, str, int]:
    """Skeletonize source using core AST/brace skeletonizer or optional notebooks/special compactor."""
    if supports_skeleton(language):
        sk = skeletonize(clean_content, file_path=rel_path, language=language)
        if sk.supported:
            return True, sk.content, sk.skeleton_tokens

    if _notebooks_mod is not None:
        sup_fn = getattr(_notebooks_mod, "supports_special_skeleton", None)
        skel_fn = getattr(_notebooks_mod, "skeletonize_special", None)
        if callable(sup_fn) and callable(skel_fn):
            try:
                if sup_fn(rel_path) or sup_fn(language):
                    sp = skel_fn(
                        clean_content,
                        file_path=rel_path,
                        language=language,
                        skeleton_code=True,
                        redact=False,
                    )
                    if getattr(sp, "supported", False):
                        return True, str(sp.content), int(sp.skeleton_tokens)
            except Exception:
                pass

    return False, clean_content, estimate_file_tokens(rel_path, clean_content, language)


def _compute_skeleton_total_tokens(files: Sequence[ScannedFile], profile: TokenProfile) -> int:
    tok_by_path = {f.rel_path: f.tokens for f in profile.per_file}
    skel_total = 0
    for sf in files:
        supported, _skel_text, skel_tok = _try_skeletonize_any(
            sf.content,
            rel_path=sf.rel_path,
            language=sf.language,
        )
        if supported:
            skel_total += min(tok_by_path.get(sf.rel_path, skel_tok), skel_tok)
        else:
            skel_total += tok_by_path.get(sf.rel_path, 0)
    return skel_total


def compute_strong_etag(payload: bytes) -> str:
    """Compute a strong quoted SHA-256 ETag (`\"<64hex>\"`) for an HTTP payload."""
    return f'"{hashlib.sha256(payload).hexdigest()}"'


def if_none_match_matches(if_none_match_header: str | None, etag: str) -> bool:
    """Return True if an `If-None-Match` header matches `etag` (supporting `*`, lists, and `W/`)."""
    if not if_none_match_header:
        return False
    for raw_tag in if_none_match_header.split(","):
        cand = raw_tag.strip()
        if not cand:
            continue
        if cand == "*":
            return True
        if cand.startswith(("W/", "w/")):
            cand = cand[2:].strip()
        if cand == etag:
            return True
    return False


def client_accepts_gzip(accept_encoding_header: str | None) -> bool:
    """Parse `Accept-Encoding` quality weights and return True when `gzip` is allowed (`q > 0`)."""
    if not accept_encoding_header:
        return False
    gzip_q: float | None = None
    star_q: float | None = None

    for item in accept_encoding_header.split(","):
        token = item.strip()
        if not token:
            continue
        parts = [p.strip() for p in token.split(";")]
        coding = parts[0].lower()
        q_val = 1.0
        for param in parts[1:]:
            if param.lower().startswith("q="):
                try:
                    parsed_q = float(param[2:].strip())
                except ValueError:
                    parsed_q = 0.0
                if not math.isfinite(parsed_q) or parsed_q < 0.0 or parsed_q > 1.0:
                    q_val = 0.0
                else:
                    q_val = parsed_q
        if coding in ("gzip", "x-gzip"):
            gzip_q = q_val
        elif coding == "*":
            star_q = q_val

    if gzip_q is not None:
        return gzip_q > 0.0
    if star_q is not None:
        return star_q > 0.0
    return False


@dataclass(slots=True)
class _PreparedDeltaItem:
    rel_path: str
    change_kind: Literal["added", "modified", "deleted", "impacted_dependent"]
    language: str
    presentation: Literal["full", "surgical_diff", "skeleton", "tombstone"]
    full_content: str
    full_tokens: int
    skel_content: str
    skel_tokens: int
    can_skel: bool
    redactions: int


def _clean_xml_str(text: str) -> str:
    return _ILLEGAL_XML_CHARS_RE.sub("", text)


def _render_delta_bundle_text(
    root_name: str,
    active_items: Sequence[_PreparedDeltaItem],
    unchanged_files: Sequence[str],
    *,
    unchanged_saved_tokens: int,
    savings_ratio: float,
    budget: int | None,
    output_format: BundleFormat,
) -> str:
    added_cnt = sum(1 for x in active_items if x.change_kind == "added")
    mod_cnt = sum(1 for x in active_items if x.change_kind == "modified")
    del_cnt = sum(1 for x in active_items if x.change_kind == "deleted")
    dep_cnt = sum(1 for x in active_items if x.change_kind == "impacted_dependent")
    red_cnt = sum(x.redactions for x in active_items)
    pct_str = f"{savings_ratio * 100.0:.1f}%"

    if output_format == "json":
        obj = {
            "repository": root_name,
            "metadata": {
                "added": added_cnt,
                "modified": mod_cnt,
                "deleted": del_cnt,
                "impacted_dependents": dep_cnt,
                "unchanged_skipped": len(unchanged_files),
                "unchanged_saved_tokens": unchanged_saved_tokens,
                "savings_ratio": savings_ratio,
                "budget": budget,
                "redactions": red_cnt,
            },
            "entries": [
                {
                    "path": it.rel_path,
                    "change_kind": it.change_kind,
                    "language": it.language,
                    "presentation": it.presentation,
                    "tokens": (
                        it.skel_tokens if it.presentation == "skeleton" else it.full_tokens
                    ),
                    "content": (
                        it.skel_content if it.presentation == "skeleton" else it.full_content
                    ),
                }
                for it in active_items
            ],
            "unchanged_files": list(unchanged_files),
        }
        return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"

    if output_format == "xml":
        budget_attr = f' budget="{budget}"' if budget is not None else ""
        lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            (
                f"<delta_context"
                f" name={xml_quoteattr(_clean_xml_str(root_name))}"
                f' added="{added_cnt}"'
                f' modified="{mod_cnt}"'
                f' deleted="{del_cnt}"'
                f' impacted_dependents="{dep_cnt}"'
                f' unchanged_skipped="{len(unchanged_files)}"'
                f' unchanged_saved_tokens="{unchanged_saved_tokens}"'
                f' savings_ratio="{savings_ratio:.4f}"'
                f"{budget_attr}"
                f' redactions="{red_cnt}">'
            ),
            "  <entries>",
        ]
        for it in active_items:
            body_txt = it.skel_content if it.presentation == "skeleton" else it.full_content
            tok_val = it.skel_tokens if it.presentation == "skeleton" else it.full_tokens
            lines.append(
                f"    <entry path={xml_quoteattr(_clean_xml_str(it.rel_path))}"
                f' change_kind="{it.change_kind}"'
                f" language={xml_quoteattr(_clean_xml_str(it.language))}"
                f' presentation="{it.presentation}"'
                f' tokens="{tok_val}">'
                f"{xml_escape(_clean_xml_str(body_txt))}</entry>"
            )
        lines.append("  </entries>")
        lines.append("</delta_context>\n")
        return "\n".join(lines)

    budget_lbl = f" | Budget: {budget}" if budget is not None else ""
    md_lines = [
        f"# Context Turn Delta: {root_name}",
        "",
        (
            f"- Added: {added_cnt} | Modified: {mod_cnt} | Deleted: {del_cnt}"
            f" | Impacted dependents: {dep_cnt}"
            f" | Unchanged skipped: {len(unchanged_files)}"
            f" (~{unchanged_saved_tokens} tokens saved, {pct_str}){budget_lbl}"
        ),
    ]
    deleted_items = [it for it in active_items if it.change_kind == "deleted"]
    if deleted_items:
        md_lines.append("")
        md_lines.append("## Deleted Files")
        for it in deleted_items:
            md_lines.append(f"- `[DELETED]` `{it.rel_path}`")

    for it in active_items:
        if it.change_kind == "deleted":
            continue
        body_txt = (
            it.skel_content if it.presentation == "skeleton" else it.full_content
        ).rstrip("\n")
        md_lines.append("")
        md_lines.append(f"## {it.rel_path} [{it.change_kind} | {it.presentation}]")
        fence = "````" if "```" in body_txt else "```"
        md_lines.append(fence)
        if body_txt:
            md_lines.append(body_txt)
        md_lines.append(fence)

    md_lines.append("")
    return "\n".join(md_lines)


def _is_json_content_type(raw_ct: str | None) -> bool:
    if not raw_ct:
        return False
    media_type = raw_ct.split(";", 1)[0].strip().lower()
    return media_type == "application/json" or (
        media_type.startswith("application/") and media_type.endswith("+json")
    )


def _render_fallback_studio_html(root_name: str, version: str) -> str:
    esc_root = html.escape(root_name)
    esc_ver = html.escape(version)
    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        f"  <title>ctxpack v{esc_ver} — Context Window Server ({esc_root})</title>\n"
        "  <style>"
        "body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;"
        "max-width:760px;margin:3rem auto;padding:0 1.5rem;line-height:1.6}"
        "code{background:#1e293b;padding:0.15rem 0.4rem;border-radius:4px;color:#38bdf8}"
        "a{color:#38bdf8;text-decoration:none}a:hover{text-decoration:underline}"
        ".card{background:#1e293b;border:1px solid #334155;border-radius:8px;padding:1.25rem}"
        "  </style>\n"
        "</head>\n"
        "<body>\n"
        f"  <h1>ctxpack v{esc_ver} Live Context Server</h1>\n"
        '  <div class="card">\n'
        f"    <p>Workspace: <code>{esc_root}</code></p>\n"
        "    <ul>\n"
        '      <li><a href="/health"><code>GET /health</code></a> — Health &amp; safety limits</li>\n'
        '      <li><a href="/openapi.json"><code>GET /openapi.json</code></a> — OpenAPI 3.1.0 specification</li>\n'
        '      <li><a href="/api/v1/tree"><code>GET /api/v1/tree</code></a> — Workspace token treemap</li>\n'
        '      <li><a href="/api/v1/models"><code>GET /api/v1/models</code></a> — LLM context window fill gauges</li>\n'
        "      <li><a href=\"/api/v1/graph\"><code>GET /api/v1/graph</code></a> — PageRank dependency graph</li>\n"
        "      <li><a href=\"/api/v1/events\"><code>GET /api/v1/events</code></a> — Server-Sent Events snapshot stream</li>\n"
        "      <li><code>POST /api/v1/bundle</code> | <code>/api/v1/slice</code> | "
        "<code>/api/v1/diff</code> | <code>/api/v1/trace</code> | <code>/api/v1/delta</code> | "
        "<code>/api/v1/json/compact</code></li>\n"
        "      <li><code>POST /mcp</code> — Streamable HTTP MCP JSON-RPC 2.0 endpoint</li>\n"
        "    </ul>\n"
        "  </div>\n"
        "</body>\n"
        "</html>\n"
    )


# ---------------------------------------------------------------------------
# HTTP Server & Request Handler
# ---------------------------------------------------------------------------


class CtxpackHTTPServer(ThreadingHTTPServer):
    """Multi-threaded, rate-limited, sandboxed HTTP REST + MCP server for ctxpack."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        root: Path,
        limits: HttpServerLimits,
        auth_token: str | None = None,
        cors_origins: Sequence[str] = (),
        docs_dir: Path | None = None,
        time_fn: Callable[[], float] = time.monotonic,
        quiet: bool = True,
    ) -> None:
        self.root = root
        self.root_name = root.name or str(root)
        self.limits = limits
        self.auth_token = auth_token if (auth_token is not None and auth_token != "") else None
        self.cors_origins = tuple(o.strip() for o in cors_origins if o.strip())
        self.docs_dir = docs_dir
        self.time_fn = time_fn
        self.quiet = quiet
        self.rate_limiter = TokenBucketRateLimiter(
            rate_limit_per_minute=limits.rate_limit_per_minute,
            rate_limit_burst=limits.rate_limit_burst,
            time_fn=time_fn,
        )
        self.mcp_server = CtxpackMcpServer(root=root)
        self.mcp_lock = threading.Lock()
        super().__init__(server_address, CtxpackRequestHandler)

    @property
    def base_url(self) -> str:
        """Bound `http://<host>:<port>` URL of the running server."""
        raw_host = str(self.server_address[0])
        host_fmt = (
            f"[{raw_host}]" if ":" in raw_host and not raw_host.startswith("[") else raw_host
        )
        return f"http://{host_fmt}:{self.server_port}"


class CtxpackRequestHandler(BaseHTTPRequestHandler):
    """Hardened HTTP/1.1 request handler serving REST, OpenAPI 3.1, MCP, and Studio routes."""

    server_version = f"ctxpack/{__version__}"
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        self.timeout = srv.limits.request_timeout_sec
        super().setup()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        if srv.quiet:
            return
        super().log_message(format, *args)

    def _client_ip(self) -> str:
        addr = self.client_address
        if isinstance(addr, tuple) and addr:
            return str(addr[0])
        return "unknown"

    def _active_rate_decision(self) -> RateLimitDecision:
        existing: RateLimitDecision | None = getattr(self, "_rate_decision", None)
        if existing is not None:
            return existing
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        decision = srv.rate_limiter.check(self._client_ip(), consume=False)
        self._rate_decision = decision
        return decision

    def _write_common_headers(
        self,
        *,
        is_api: bool,
        vary_accept_encoding: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        decision = self._active_rate_decision()

        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store" if is_api else "no-cache")

        self.send_header("RateLimit-Limit", str(decision.limit))
        self.send_header("RateLimit-Remaining", str(decision.remaining))
        self.send_header("RateLimit-Reset", str(decision.reset_seconds))

        vary_parts: list[str] = []
        if srv.cors_origins:
            req_origin = self.headers.get("Origin") if hasattr(self, "headers") and self.headers else None
            if "*" in srv.cors_origins:
                self.send_header("Access-Control-Allow-Origin", "*")
            elif req_origin and req_origin in srv.cors_origins:
                self.send_header("Access-Control-Allow-Origin", req_origin)
                vary_parts.append("Origin")

        if vary_accept_encoding:
            vary_parts.append("Accept-Encoding")

        if vary_parts:
            self.send_header("Vary", ", ".join(vary_parts))

        if extra_headers:
            for hk, hv in extra_headers.items():
                self.send_header(hk, hv)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        *,
        content_type: str,
        is_api: bool = True,
        head_only: bool = False,
        enable_etag: bool = False,
        allow_gzip: bool = True,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.close_connection = True
        req_method = getattr(self, "command", "")
        has_req_headers = hasattr(self, "headers") and self.headers is not None

        etag: str | None = None
        if enable_etag and int(status) == int(HTTPStatus.OK):
            etag = compute_strong_etag(body)
            if req_method in ("GET", "HEAD") and has_req_headers:
                if if_none_match_matches(self.headers.get("If-None-Match"), etag):
                    self.send_response(HTTPStatus.NOT_MODIFIED)
                    self.send_header("ETag", etag)
                    self._write_common_headers(
                        is_api=is_api,
                        vary_accept_encoding=allow_gzip,
                        extra_headers=extra_headers,
                    )
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return

        wire_body = body
        is_gzipped = False
        if allow_gzip and len(body) >= _GZIP_MIN_BYTES and has_req_headers:
            if client_accepts_gzip(self.headers.get("Accept-Encoding")):
                wire_body = gzip.compress(body, compresslevel=6)
                is_gzipped = True

        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if etag is not None:
            self.send_header("ETag", etag)
        if is_gzipped:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(wire_body)))
        self._write_common_headers(
            is_api=is_api,
            vary_accept_encoding=allow_gzip,
            extra_headers=extra_headers,
        )
        self.send_header("Connection", "close")
        self.end_headers()
        if not head_only and wire_body:
            self.wfile.write(wire_body)

    def _send_json(
        self,
        status: int,
        payload: Any,
        *,
        head_only: bool = False,
        enable_etag: bool | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        use_etag = (
            (int(status) == int(HTTPStatus.OK) and getattr(self, "command", "") in ("GET", "HEAD"))
            if enable_etag is None
            else enable_etag
        )
        self._send_bytes(
            status,
            encoded,
            content_type="application/json; charset=utf-8",
            is_api=True,
            head_only=head_only,
            enable_etag=use_etag,
            allow_gzip=True,
            extra_headers=extra_headers,
        )

    def _send_api_error(
        self,
        status: int,
        code: str,
        message: str,
        *,
        head_only: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        payload = {
            "error": {
                "code": code,
                "message": message,
                "status": int(status),
            }
        }
        self._send_json(status, payload, head_only=head_only, extra_headers=extra_headers)

    def send_error(
        self,
        code: int,
        message: str | None = None,
        explain: str | None = None,
    ) -> None:
        """Override stdlib HTML error pages to always emit JSON ErrorResponse with security headers."""
        self.close_connection = True
        err_map: dict[int, str] = {
            400: "bad_request",
            414: "uri_too_long",
            431: "request_header_fields_too_large",
            501: "not_implemented",
        }
        err_code = err_map.get(int(code), f"http_{int(code)}")
        msg = message or explain or HTTPStatus(code).phrase
        try:
            self._send_api_error(int(code), err_code, msg)
        except OSError:
            pass

    # ------------------------------------------------------------------
    # Request Guards (URL length, Header count, Rate limit, Auth, Body)
    # ------------------------------------------------------------------

    def _run_preflight_guards(self, *, consume_rate_token: bool) -> tuple[str, dict[str, list[str]]]:
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        limits = srv.limits

        # 1. Header count limit -> 431
        if len(self.headers) > limits.max_header_count:
            self._rate_decision = srv.rate_limiter.check(self._client_ip(), consume=False)
            self.close_connection = True
            raise _HttpApiError(
                HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE,
                "too_many_headers",
                f"Header count ({len(self.headers)}) exceeds maximum limit of {limits.max_header_count}.",
            )

        # 2. URL length limit -> 414
        if len(self.path) > limits.max_url_length:
            self._rate_decision = srv.rate_limiter.check(self._client_ip(), consume=False)
            self.close_connection = True
            raise _HttpApiError(
                HTTPStatus.REQUEST_URI_TOO_LONG,
                "uri_too_long",
                f"Request URI length ({len(self.path)}) exceeds maximum limit of {limits.max_url_length}.",
            )

        # 3. Token Bucket Rate Limiter -> 429 + RateLimit-* + Retry-After
        decision = srv.rate_limiter.check(self._client_ip(), consume=consume_rate_token)
        self._rate_decision = decision
        if not decision.allowed:
            raise _HttpApiError(
                HTTPStatus.TOO_MANY_REQUESTS,
                "rate_limit_exceeded",
                "Rate limit exceeded. Retry after token bucket replenishes.",
                extra_headers={"Retry-After": str(decision.retry_after_seconds)},
            )

        parsed_url = urlsplit(self.path)
        raw_route = parsed_url.path or "/"
        decoded_route = unquote(raw_route)
        if "\x00" in decoded_route or _path_has_traversal_segment(decoded_route):
            raise _HttpApiError(
                HTTPStatus.FORBIDDEN,
                "path_traversal_forbidden",
                "Path traversal segments ('..') are forbidden.",
            )

        # Normalize trailing slash except for root '/'
        clean_route = decoded_route.rstrip("/") if decoded_route != "/" else "/"
        if not clean_route.startswith("/"):
            clean_route = "/" + clean_route
        query = parse_qs(parsed_url.query, keep_blank_values=False)
        return clean_route, query

    def _require_bearer_auth_if_configured(self) -> None:
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        expected = srv.auth_token
        if expected is None:
            return

        auth_hdr = self.headers.get("Authorization")
        if not auth_hdr:
            raise _HttpApiError(
                HTTPStatus.UNAUTHORIZED,
                "unauthorized",
                "Missing Authorization: Bearer <token> header.",
                extra_headers={"WWW-Authenticate": "Bearer"},
            )

        scheme, sep, credentials = auth_hdr.strip().partition(" ")
        token_candidate = credentials.strip() if sep else ""
        if scheme.lower() != "bearer" or not token_candidate:
            raise _HttpApiError(
                HTTPStatus.UNAUTHORIZED,
                "unauthorized",
                "Invalid Authorization scheme; expected 'Bearer <token>'.",
                extra_headers={"WWW-Authenticate": "Bearer"},
            )

        ok = hmac.compare_digest(
            token_candidate.encode("utf-8"),
            expected.encode("utf-8"),
        )
        if not ok:
            raise _HttpApiError(
                HTTPStatus.UNAUTHORIZED,
                "unauthorized",
                "Invalid Bearer authentication token.",
                extra_headers={"WWW-Authenticate": "Bearer"},
            )

    def _read_bounded_json_post_body(self) -> Any:
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        limits = srv.limits
        max_bytes = limits.max_request_body_bytes

        raw_cl = self.headers.get("Content-Length")
        transfer_enc = (self.headers.get("Transfer-Encoding") or "").strip().lower()

        # Fast-reject oversized Content-Length BEFORE checking Content-Type or reading bytes.
        content_length: int | None = None
        if raw_cl is not None:
            try:
                content_length = int(raw_cl.strip())
            except ValueError as exc:
                self.close_connection = True
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_content_length",
                    f"Malformed Content-Length header: {raw_cl!r}.",
                ) from exc
            if content_length < 0:
                self.close_connection = True
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_content_length",
                    "Content-Length must be non-negative.",
                )
            if content_length > max_bytes:
                self.close_connection = True
                raise _HttpApiError(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    "payload_too_large",
                    f"Content-Length ({content_length:,} bytes) exceeds maximum limit of {max_bytes:,} bytes.",
                )

        # Enforce Content-Type: application/json -> 415
        if not _is_json_content_type(self.headers.get("Content-Type")):
            if (content_length and content_length > 0) or "chunked" in transfer_enc:
                self.close_connection = True
            raise _HttpApiError(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                "POST endpoints require 'Content-Type: application/json'.",
            )

        if "chunked" in transfer_enc:
            raw_body = self._read_chunked_body_bounded(max_bytes)
        elif content_length is not None:
            raw_body = self._read_fixed_body_bounded(content_length)
        else:
            raw_body = b""

        return parse_bounded_json_body(raw_body, limits)

    def _read_fixed_body_bounded(self, length: int) -> bytes:
        if length == 0:
            return b""
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            piece = self.rfile.read(min(_READ_CHUNK_BYTES, remaining))
            if not piece:
                self.close_connection = True
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "truncated_body",
                    f"Truncated HTTP request body (expected {length} bytes, received {length - remaining}).",
                )
            chunks.append(piece)
            remaining -= len(piece)
        return b"".join(chunks)

    def _read_chunked_body_bounded(self, max_bytes: int) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            size_line = self.rfile.readline(4096)
            if not size_line:
                self.close_connection = True
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_chunked_encoding",
                    "Unexpected EOF while reading chunked request body.",
                )
            size_token = size_line.strip().split(b";", 1)[0].strip()
            try:
                chunk_size = int(size_token, 16)
            except ValueError as exc:
                self.close_connection = True
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_chunked_encoding",
                    "Malformed hexadecimal chunk size in Transfer-Encoding: chunked.",
                ) from exc
            if chunk_size < 0:
                self.close_connection = True
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_chunked_encoding",
                    "Negative chunk size in Transfer-Encoding: chunked.",
                )
            if chunk_size == 0:
                # Consume trailing CRLF / trailer headers up to blank line
                for _ in range(64):
                    trailer = self.rfile.readline(4096)
                    if not trailer or trailer in (b"\r\n", b"\n"):
                        break
                break
            if total + chunk_size > max_bytes:
                self.close_connection = True
                raise _HttpApiError(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    "payload_too_large",
                    f"Chunked request body exceeds maximum limit of {max_bytes:,} bytes.",
                )
            data = self._read_fixed_body_bounded(chunk_size)
            crlf = self.rfile.readline(8)
            if crlf not in (b"\r\n", b"\n"):
                self.close_connection = True
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_chunked_encoding",
                    "Missing chunk terminator CRLF.",
                )
            chunks.append(data)
            total += len(data)
        return b"".join(chunks)

    # ------------------------------------------------------------------
    # HTTP Method Entry Points
    # ------------------------------------------------------------------

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._rate_decision = None  # type: ignore[assignment]
        try:
            _route, _query = self._run_preflight_guards(consume_rate_token=False)
            extra = {
                "Allow": "GET, HEAD, POST, OPTIONS",
                "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS",
                "Access-Control-Allow-Headers": (
                    "Authorization, Content-Type, Accept, Accept-Encoding, If-None-Match, Mcp-Session-Id"
                ),
                "Access-Control-Max-Age": "600",
            }
            self._send_bytes(
                HTTPStatus.NO_CONTENT,
                b"",
                content_type="text/plain; charset=utf-8",
                is_api=True,
                head_only=True,
                allow_gzip=False,
                extra_headers=extra,
            )
        except _HttpApiError as exc:
            self._send_api_error(exc.status, exc.code, exc.message, extra_headers=exc.extra_headers)
        except (TimeoutError, OSError):
            self.close_connection = True

    def do_HEAD(self) -> None:  # noqa: N802
        self._dispatch_get_or_head(head_only=True)

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch_get_or_head(head_only=False)

    def _dispatch_get_or_head(self, *, head_only: bool) -> None:
        self._rate_decision = None  # type: ignore[assignment]
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        try:
            route, query = self._run_preflight_guards(consume_rate_token=True)

            if route == "/health":
                payload = {
                    "status": "ok",
                    "service": "ctxpack",
                    "version": __version__,
                    "root": srv.root_name,
                    "limits": srv.limits.to_dict(),
                }
                self._send_json(HTTPStatus.OK, payload, head_only=head_only)
                return

            if route == "/openapi.json":
                spec = build_openapi_spec(
                    host=str(srv.server_address[0]),
                    port=int(srv.server_port),
                )
                self._send_json(HTTPStatus.OK, spec, head_only=head_only)
                return

            if route.startswith("/api/") or route == "/mcp":
                self._require_bearer_auth_if_configured()

                if route == "/api/v1/tree":
                    self._handle_get_tree(query, head_only=head_only)
                    return
                if route == "/api/v1/models":
                    self._handle_get_models(query, head_only=head_only)
                    return
                if route == "/api/v1/graph":
                    self._handle_get_graph(query, head_only=head_only)
                    return
                if route == "/api/v1/audit-secrets":
                    self._handle_get_audit_secrets(query, head_only=head_only)
                    return
                if route == "/api/v1/events":
                    self._handle_get_events(query, head_only=head_only)
                    return
                if route in (
                    "/api/v1/bundle",
                    "/api/v1/slice",
                    "/api/v1/diff",
                    "/api/v1/trace",
                    "/api/v1/delta",
                    "/api/v1/json/compact",
                    "/mcp",
                    "/api/v1/mcp",
                ):
                    raise _HttpApiError(
                        HTTPStatus.METHOD_NOT_ALLOWED,
                        "method_not_allowed",
                        f"Endpoint '{route}' requires HTTP POST.",
                        extra_headers={"Allow": "POST, OPTIONS"},
                    )
                raise _HttpApiError(
                    HTTPStatus.NOT_FOUND,
                    "not_found",
                    f"Unknown API endpoint '{route}'.",
                )

            self._handle_static_studio(route, head_only=head_only)

        except _HttpApiError as exc:
            self._send_api_error(
                exc.status,
                exc.code,
                exc.message,
                head_only=head_only,
                extra_headers=exc.extra_headers,
            )
        except (TimeoutError, OSError):
            self.close_connection = True
        except Exception as exc:  # pragma: no cover - defensive 500 guard
            self._send_api_error(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "internal_error",
                f"Internal server error: {exc}",
                head_only=head_only,
            )

    def do_POST(self) -> None:  # noqa: N802
        self._rate_decision = None  # type: ignore[assignment]
        try:
            route, _query = self._run_preflight_guards(consume_rate_token=True)

            if route in (
                "/health",
                "/openapi.json",
                "/",
                "/index.html",
                "/styles.css",
                "/app.js",
                "/api/v1/tree",
                "/api/v1/models",
                "/api/v1/graph",
                "/api/v1/audit-secrets",
                "/api/v1/events",
            ):
                raise _HttpApiError(
                    HTTPStatus.METHOD_NOT_ALLOWED,
                    "method_not_allowed",
                    f"Endpoint '{route}' only accepts HTTP GET.",
                    extra_headers={"Allow": "GET, HEAD, OPTIONS"},
                )

            if route.startswith("/api/") or route == "/mcp":
                self._require_bearer_auth_if_configured()

            post_handlers: dict[str, Callable[[Any], None]] = {
                "/api/v1/bundle": self._handle_post_bundle,
                "/api/v1/slice": self._handle_post_slice,
                "/api/v1/diff": self._handle_post_diff,
                "/api/v1/trace": self._handle_post_trace,
                "/api/v1/delta": self._handle_post_delta,
                "/api/v1/json/compact": self._handle_post_json_compact,
                "/mcp": self._handle_post_mcp,
                "/api/v1/mcp": self._handle_post_mcp,
            }
            handler = post_handlers.get(route)
            if handler is None:
                raise _HttpApiError(
                    HTTPStatus.NOT_FOUND,
                    "not_found",
                    f"Unknown endpoint '{route}'.",
                )

            try:
                parsed_body = self._read_bounded_json_post_body()
            except _HttpApiError as parse_exc:
                if route in ("/mcp", "/api/v1/mcp") and parse_exc.code in (
                    "invalid_json",
                    "empty_json_body",
                ):
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {
                                "code": -32700,
                                "message": f"Parse error: {parse_exc.message}",
                            },
                        },
                    )
                    return
                raise
            handler(parsed_body)

        except _HttpApiError as exc:
            self._send_api_error(exc.status, exc.code, exc.message, extra_headers=exc.extra_headers)
        except (TimeoutError, OSError):
            self.close_connection = True
        except Exception as exc:  # pragma: no cover - defensive 500 guard
            self._send_api_error(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "internal_error",
                f"Internal server error: {exc}",
            )

    # ------------------------------------------------------------------
    # GET Route Handlers
    # ------------------------------------------------------------------

    def _handle_get_tree(self, query: dict[str, list[str]], *, head_only: bool) -> None:
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        top_str = query.get("top", ["20"])[0]
        try:
            top = int(top_str)
        except ValueError as exc:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_parameter",
                f"Query parameter 'top' must be an integer, got {top_str!r}.",
            ) from exc
        if top < 1 or top > 500:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "parameter_out_of_range",
                "Query parameter 'top' must be between 1 and 500.",
            )

        raw_subpath = query.get("subpath", ["."])[0]
        target_path, rel_subpath = _resolve_sandboxed_workspace_path(srv.root, raw_subpath)
        include = _parse_query_globs(query, "include")
        exclude = _parse_query_globs(query, "exclude")

        scanned = _reanchor_scanned_files(
            srv.root,
            scan_repository(target_path, ScanOptions(include_globs=include, exclude_globs=exclude)),
        )
        profile = profile_files(scanned)

        all_file_items = [
            {
                "path": f.rel_path,
                "directory": f.directory,
                "language": f.language,
                "tokens": f.tokens,
                "lines": f.line_count,
                "bytes": f.size_bytes,
                "share": round(f.share, 4),
            }
            for f in profile.per_file[:500]
        ]

        payload = {
            "root": srv.root_name,
            "subpath": rel_subpath,
            "total_tokens": profile.total_tokens,
            "total_files": profile.total_files,
            "total_lines": profile.total_lines,
            "total_bytes": profile.total_bytes,
            "by_directory": [
                {
                    "directory": g.name,
                    "tokens": g.tokens,
                    "files": g.file_count,
                    "bytes": g.size_bytes,
                    "share": round(g.share, 4),
                }
                for g in profile.per_directory[:top]
            ],
            "by_language": [
                {
                    "language": g.name,
                    "tokens": g.tokens,
                    "files": g.file_count,
                    "bytes": g.size_bytes,
                    "share": round(g.share, 4),
                }
                for g in profile.per_language[:top]
            ],
            "top_files": all_file_items[:top],
            "files": all_file_items,
        }
        self._send_json(HTTPStatus.OK, payload, head_only=head_only)

    def _handle_get_models(self, query: dict[str, list[str]], *, head_only: bool) -> None:
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        raw_tokens_list = query.get("tokens")
        if raw_tokens_list:
            try:
                repo_tokens = parse_token_spec(raw_tokens_list[0])
            except ValueError as exc:
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_parameter",
                    f"Invalid 'tokens' parameter: {exc}",
                ) from exc
            skel_tokens: int | None = None
        else:
            raw_subpath = query.get("subpath", ["."])[0]
            target_path, _ = _resolve_sandboxed_workspace_path(srv.root, raw_subpath)
            files = scan_repository(target_path)
            prof = profile_files(files)
            repo_tokens = prof.total_tokens
            skel_tokens = _compute_skeleton_total_tokens(files, prof)

        profiles = list_model_profiles()
        prof_by_id = {p.id: p for p in profiles}
        reports = evaluate_window_fill(
            repo_tokens,
            skeleton_repo_tokens=skel_tokens,
            profiles=profiles,
        )

        payload = {
            "root": srv.root_name,
            "repo_tokens": repo_tokens,
            "skeleton_repo_tokens": skel_tokens,
            "models": [
                {
                    "id": r.model_id,
                    "provider": prof_by_id[r.model_id].provider if r.model_id in prof_by_id else "",
                    "display_name": (
                        prof_by_id[r.model_id].display_name
                        if r.model_id in prof_by_id
                        else r.model_id
                    ),
                    "context_window": r.context_window,
                    "reserved_output": r.reserved_output,
                    "used_tokens": r.used_tokens,
                    "remaining_input_tokens": r.remaining_input_tokens,
                    "fill_ratio": r.fill_ratio,
                    "fits": r.fits,
                    "recommended_mode": r.recommended_mode,
                }
                for r in reports
            ],
        }
        self._send_json(HTTPStatus.OK, payload, head_only=head_only)

    def _handle_get_graph(self, query: dict[str, list[str]], *, head_only: bool) -> None:
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        raw_max = query.get("max_nodes", query.get("top", ["25"]))[0]
        try:
            max_nodes = int(raw_max)
        except ValueError as exc:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_parameter",
                f"Query parameter 'max_nodes' must be an integer, got {raw_max!r}.",
            ) from exc
        if max_nodes < 1 or max_nodes > 500:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "parameter_out_of_range",
                "Query parameter 'max_nodes' must be between 1 and 500.",
            )

        fmt = query.get("format", ["json"])[0].strip().lower()
        if fmt not in _VALID_GRAPH_FORMATS:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_parameter",
                "Query parameter 'format' must be 'json', 'mermaid', or 'map'.",
            )

        raw_subpath = query.get("subpath", ["."])[0]
        target_path, _ = _resolve_sandboxed_workspace_path(srv.root, raw_subpath)
        raw_focus = _parse_query_globs(query, "focus")
        focus = _validate_sandboxed_target_list(srv.root, raw_focus, "focus") if raw_focus else ()

        files = _reanchor_scanned_files(srv.root, scan_repository(target_path))
        graph = build_dependency_graph(files)
        top_nodes = graph.top_central(limit=max_nodes)

        rendered = ""
        if fmt == "mermaid":
            rendered = render_mermaid_graph(graph, max_nodes=max_nodes, focus=focus or None)
        elif fmt == "map":
            rendered = render_repo_map(files, graph, max_files=max_nodes)

        payload = {
            "root": srv.root_name,
            "format": fmt,
            "node_count": len(graph.nodes),
            "edge_count": graph.edge_count,
            "nodes": [
                {
                    "path": n.rel_path,
                    "language": n.language,
                    "pagerank": round(n.pagerank, 6),
                    "in_degree": n.in_degree,
                    "out_degree": n.out_degree,
                    "imports": list(n.imports),
                    "imported_by": list(n.imported_by),
                }
                for n in top_nodes
            ],
            "edges": [
                {"from": n.rel_path, "to": dep}
                for n in graph.nodes.values()
                for dep in n.imports
            ],
            "rendered": rendered,
        }
        self._send_json(HTTPStatus.OK, payload, head_only=head_only)

    def _handle_get_audit_secrets(self, query: dict[str, list[str]], *, head_only: bool) -> None:
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        raw_subpath = query.get("subpath", ["."])[0]
        target_path, rel_subpath = _resolve_sandboxed_workspace_path(srv.root, raw_subpath)
        include = _parse_query_globs(query, "include")
        exclude = _parse_query_globs(query, "exclude")

        files = _reanchor_scanned_files(
            srv.root,
            scan_repository(target_path, ScanOptions(include_globs=include, exclude_globs=exclude)),
        )
        findings = audit_files_for_secrets(files)
        by_kind: dict[str, int] = {}
        for item in findings:
            by_kind[item.kind] = by_kind.get(item.kind, 0) + 1

        payload = {
            "root": srv.root_name,
            "subpath": rel_subpath,
            "files_scanned": len(files),
            "clean": len(findings) == 0,
            "secrets_found": len(findings),
            "counts_by_kind": by_kind,
            "findings": [
                {
                    "file": item.file_path,
                    "line": item.line,
                    "column": item.column,
                    "kind": item.kind,
                    "preview": item.masked_preview,
                }
                for item in findings
            ],
        }
        self._send_json(HTTPStatus.OK, payload, head_only=head_only)

    def _handle_get_events(self, query: dict[str, list[str]], *, head_only: bool) -> None:
        """Stream bounded Server-Sent Events (`text/event-stream`) workspace snapshots."""
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        raw_max_events = query.get("max_events", ["1"])[0]
        try:
            parsed_max = int(raw_max_events)
        except ValueError as exc:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_parameter",
                f"Query parameter 'max_events' must be an integer, got {raw_max_events!r}.",
            ) from exc
        if parsed_max < 1:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "parameter_out_of_range",
                "Query parameter 'max_events' must be >= 1.",
            )
        max_events = min(parsed_max, srv.limits.max_sse_events)

        raw_interval = query.get("interval_ms", ["50"])[0]
        try:
            parsed_interval = int(raw_interval)
        except ValueError as exc:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_parameter",
                f"Query parameter 'interval_ms' must be an integer, got {raw_interval!r}.",
            ) from exc
        if parsed_interval < 0:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "parameter_out_of_range",
                "Query parameter 'interval_ms' must be >= 0.",
            )
        interval_ms = min(parsed_interval, 2000)

        raw_subpath = query.get("subpath", ["."])[0]
        target_path, rel_subpath = _resolve_sandboxed_workspace_path(srv.root, raw_subpath)

        self.close_connection = True
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self._write_common_headers(
            is_api=False,
            vary_accept_encoding=False,
            extra_headers={"X-Accel-Buffering": "no"},
        )
        self.send_header("Connection", "close")
        self.end_headers()

        if head_only:
            return

        for seq in range(1, max_events + 1):
            scanned = _reanchor_scanned_files(srv.root, scan_repository(target_path))
            profile = profile_files(scanned)
            snapshot = {
                "sequence": seq,
                "max_events": max_events,
                "timestamp": round(time.time(), 3),
                "root": srv.root_name,
                "subpath": rel_subpath,
                "total_tokens": profile.total_tokens,
                "total_files": profile.total_files,
                "total_lines": profile.total_lines,
                "total_bytes": profile.total_bytes,
                "top_directories": [
                    {
                        "directory": d.name,
                        "tokens": d.tokens,
                        "files": d.file_count,
                        "bytes": d.size_bytes,
                        "share": round(d.share, 4),
                    }
                    for d in profile.per_directory[:10]
                ],
            }
            encoded_data = json.dumps(snapshot, separators=(",", ":"), ensure_ascii=False)
            frame = f"id: {seq}\nevent: workspace_snapshot\ndata: {encoded_data}\n\n"
            self.wfile.write(frame.encode("utf-8"))
            self.wfile.flush()

            if seq < max_events and interval_ms > 0:
                time.sleep(interval_ms / 1000.0)

    # ------------------------------------------------------------------
    # POST Route Handlers
    # ------------------------------------------------------------------

    _BUNDLE_ALLOWED_KEYS: frozenset[str] = frozenset(
        {
            "subpath",
            "budget",
            "window",
            "model",
            "reserve_output",
            "fill_target",
            "skeleton",
            "auto_skeleton",
            "hybrid",
            "smart_rank",
            "kv_cache",
            "repo_map",
            "focus",
            "focus_hops",
            "hops",
            "focus_direction",
            "query",
            "output_format",
            "redact",
            "include",
            "exclude",
        }
    )

    def _handle_post_bundle(self, raw_body: Any) -> None:
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        body = _expect_json_object(raw_body, allowed_keys=self._BUNDLE_ALLOWED_KEYS)

        target_path, rel_subpath = _resolve_sandboxed_workspace_path(
            srv.root,
            body.get("subpath", "."),
        )
        budget = _resolve_api_budget(body, srv.limits)
        skeleton = _parse_strict_bool(body.get("skeleton"), "skeleton", default=False)
        auto_skeleton = _parse_strict_bool(body.get("auto_skeleton"), "auto_skeleton", default=False)
        if skeleton and auto_skeleton:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "conflicting_options",
                "Fields 'skeleton' and 'auto_skeleton' cannot both be true.",
            )

        smart_rank = _parse_strict_bool(body.get("smart_rank"), "smart_rank", default=False)
        hybrid = _parse_strict_bool(body.get("hybrid"), "hybrid", default=False)
        kv_cache = _parse_strict_bool(body.get("kv_cache"), "kv_cache", default=False)
        repo_map = _parse_strict_bool(body.get("repo_map"), "repo_map", default=False)
        redact = _parse_strict_bool(body.get("redact"), "redact", default=True)

        raw_focus = _parse_string_list(body.get("focus"), "focus")
        focus_targets = _validate_sandboxed_target_list(srv.root, raw_focus, "focus")
        raw_hops_val = body.get("focus_hops", body.get("hops"))
        focus_hops = _parse_strict_int(
            raw_hops_val,
            "focus_hops",
            default=2,
            minimum=0,
            maximum=20,
        )

        raw_dir = body.get("focus_direction", "both")
        if raw_dir is None:
            raw_dir = "both"
        if not isinstance(raw_dir, str) or raw_dir not in _VALID_DIRECTIONS:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_parameter",
                "Field 'focus_direction' must be 'both', 'deps', or 'dependents'.",
            )
        focus_direction: FocusDirection = raw_dir  # type: ignore[assignment]

        raw_fmt = body.get("output_format", "markdown")
        if raw_fmt is None:
            raw_fmt = "markdown"
        if not isinstance(raw_fmt, str) or raw_fmt not in _VALID_BUNDLE_FORMATS:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_parameter",
                "Field 'output_format' must be 'markdown', 'xml', or 'json'.",
            )
        output_format: BundleFormat = raw_fmt  # type: ignore[assignment]

        include = _parse_string_list(body.get("include"), "include")
        exclude = _parse_string_list(body.get("exclude"), "exclude")
        scan_opts = ScanOptions(include_globs=include, exclude_globs=exclude)

        raw_query = body.get("query")
        if raw_query is not None:
            if not isinstance(raw_query, str):
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_parameter",
                    "Field 'query' must be a string or null.",
                )
            if raw_query.strip() and not focus_targets:
                scanned_for_query = scan_repository(target_path, scan_opts)
                focus_targets = _select_query_focus_targets(scanned_for_query, raw_query.strip())

        pack_opts = PackOptions(
            budget=budget,
            skeleton=skeleton,
            auto_skeleton=auto_skeleton,
            output_format=output_format,
            redact=redact,
            scan_options=scan_opts,
            smart_rank=smart_rank,
            kv_cache_order=kv_cache,
            include_repo_map=repo_map,
            focus_targets=focus_targets,
            focus_hops=focus_hops,
            focus_direction=focus_direction,
            restrict_to_focus=False,
            hybrid_monoliths=hybrid,
            symbol_query=raw_query.strip() if isinstance(raw_query, str) and raw_query.strip() else None,
        )

        try:
            result = pack_repository(target_path, pack_opts)
        except ValueError as exc:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "bundle_error",
                str(exc),
            ) from exc

        payload = {
            "root": srv.root_name,
            "subpath": rel_subpath,
            "output_format": result.output_format,
            "metadata": {
                "files_included": len(result.entries),
                "full_files": result.full_count,
                "skeleton_files": result.skeleton_count,
                "files_omitted": len(result.omitted_files),
                "total_tokens": result.total_tokens,
                "content_tokens": result.content_tokens,
                "original_repo_tokens": result.original_repo_tokens,
                "budget": result.budget,
                "redactions": result.redaction_count,
                "redactions_by_kind": dict(result.redactions_by_kind),
            },
            "files": [
                {
                    "path": e.rel_path,
                    "language": e.language,
                    "mode": e.mode,
                    "tokens": e.tokens,
                    "original_tokens": e.original_tokens,
                    "priority": e.priority,
                    "redactions": e.redaction_count,
                }
                for e in result.entries
            ],
            "omitted_files": list(result.omitted_files),
            "repo_map": result.repo_map,
            "rendered": result.rendered,
        }
        self._send_json(HTTPStatus.OK, payload)

    _SLICE_ALLOWED_KEYS: frozenset[str] = frozenset(
        {
            "targets",
            "hops",
            "direction",
            "budget",
            "window",
            "model",
            "skeleton",
            "auto_skeleton",
            "hybrid",
            "smart_rank",
            "kv_cache",
            "repo_map",
            "output_format",
            "redact",
            "include",
            "exclude",
        }
    )

    def _handle_post_slice(self, raw_body: Any) -> None:
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        body = _expect_json_object(raw_body, allowed_keys=self._SLICE_ALLOWED_KEYS)

        if "targets" not in body or not isinstance(body["targets"], list) or not body["targets"]:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "missing_targets",
                "Field 'targets' must be a non-empty array of file path strings.",
            )
        targets = _validate_sandboxed_target_list(srv.root, body["targets"], "targets")
        hops = _parse_strict_int(body.get("hops"), "hops", default=2, minimum=0, maximum=20)

        raw_dir = body.get("direction", "both")
        if raw_dir is None:
            raw_dir = "both"
        if not isinstance(raw_dir, str) or raw_dir not in _VALID_DIRECTIONS:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_parameter",
                "Field 'direction' must be 'both', 'deps', or 'dependents'.",
            )
        direction: SliceDirection = raw_dir  # type: ignore[assignment]

        budget = _resolve_api_budget(body, srv.limits)
        skeleton = _parse_strict_bool(body.get("skeleton"), "skeleton", default=False)
        auto_skeleton = _parse_strict_bool(body.get("auto_skeleton"), "auto_skeleton", default=False)
        if skeleton and auto_skeleton:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "conflicting_options",
                "Fields 'skeleton' and 'auto_skeleton' cannot both be true.",
            )
        smart_rank = _parse_strict_bool(body.get("smart_rank"), "smart_rank", default=False)
        hybrid = _parse_strict_bool(body.get("hybrid"), "hybrid", default=False)
        kv_cache = _parse_strict_bool(body.get("kv_cache"), "kv_cache", default=False)
        repo_map = _parse_strict_bool(body.get("repo_map"), "repo_map", default=False)
        redact = _parse_strict_bool(body.get("redact"), "redact", default=True)

        raw_fmt = body.get("output_format", "markdown")
        if raw_fmt is None:
            raw_fmt = "markdown"
        if not isinstance(raw_fmt, str) or raw_fmt not in _VALID_BUNDLE_FORMATS:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_parameter",
                "Field 'output_format' must be 'markdown', 'xml', or 'json'.",
            )
        output_format: BundleFormat = raw_fmt  # type: ignore[assignment]

        include = _parse_string_list(body.get("include"), "include")
        exclude = _parse_string_list(body.get("exclude"), "exclude")
        scan_opts = ScanOptions(include_globs=include, exclude_globs=exclude)

        files = scan_repository(srv.root, scan_opts)
        graph = build_dependency_graph(files)
        sliced = slice_around(graph, targets, hops=hops, direction=direction)
        if not sliced:
            raise _HttpApiError(
                HTTPStatus.NOT_FOUND,
                "target_not_found",
                f"No scanned workspace files matched target(s): {', '.join(targets)}.",
            )

        pack_opts = PackOptions(
            budget=budget,
            skeleton=skeleton,
            auto_skeleton=auto_skeleton,
            output_format=output_format,
            redact=redact,
            scan_options=scan_opts,
            smart_rank=smart_rank,
            kv_cache_order=kv_cache,
            include_repo_map=repo_map,
            focus_targets=targets,
            focus_hops=hops,
            focus_direction=direction,
            restrict_to_focus=True,
        )
        result = pack_repository(srv.root, pack_opts)

        payload = {
            "root": srv.root_name,
            "targets": list(targets),
            "hops": hops,
            "direction": direction,
            "output_format": result.output_format,
            "slice_entries": [
                {
                    "path": s.rel_path,
                    "distance": s.distance,
                    "relation": s.relation,
                    "score": round(s.score, 6),
                }
                for s in sliced
            ],
            "metadata": {
                "files_included": len(result.entries),
                "full_files": result.full_count,
                "skeleton_files": result.skeleton_count,
                "files_omitted": len(result.omitted_files),
                "total_tokens": result.total_tokens,
                "content_tokens": result.content_tokens,
                "original_repo_tokens": result.original_repo_tokens,
                "budget": result.budget,
                "redactions": result.redaction_count,
                "redactions_by_kind": dict(result.redactions_by_kind),
            },
            "files": [
                {
                    "path": e.rel_path,
                    "language": e.language,
                    "mode": e.mode,
                    "tokens": e.tokens,
                    "original_tokens": e.original_tokens,
                    "priority": e.priority,
                    "redactions": e.redaction_count,
                }
                for e in result.entries
            ],
            "omitted_files": list(result.omitted_files),
            "rendered": result.rendered,
        }
        self._send_json(HTTPStatus.OK, payload)

    _DIFF_ALLOWED_KEYS: frozenset[str] = frozenset(
        {
            "rev",
            "staged",
            "diff_text",
            "budget",
            "include_skeleton",
            "redact",
            "output_format",
        }
    )

    def _handle_post_diff(self, raw_body: Any) -> None:
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        body = _expect_json_object(raw_body, allowed_keys=self._DIFF_ALLOWED_KEYS)

        raw_rev = body.get("rev")
        rev: str | None = None
        if raw_rev is not None:
            if not isinstance(raw_rev, str):
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_parameter",
                    "Field 'rev' must be a string or null.",
                )
            rev_stripped = raw_rev.strip()
            if rev_stripped.startswith("-"):
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_revision",
                    f"Invalid git revision specifier: {raw_rev!r}.",
                )
            rev = rev_stripped or None

        staged = _parse_strict_bool(body.get("staged"), "staged", default=False)
        raw_diff_text = body.get("diff_text")
        if raw_diff_text is not None and not isinstance(raw_diff_text, str):
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_parameter",
                "Field 'diff_text' must be a string or null.",
            )

        budget = _resolve_api_budget(body, srv.limits)
        include_skeleton = _parse_strict_bool(
            body.get("include_skeleton"),
            "include_skeleton",
            default=True,
        )
        redact = _parse_strict_bool(body.get("redact"), "redact", default=True)

        raw_fmt = body.get("output_format", "markdown")
        if raw_fmt is None:
            raw_fmt = "markdown"
        if not isinstance(raw_fmt, str) or raw_fmt not in _VALID_BUNDLE_FORMATS:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_parameter",
                "Field 'output_format' must be 'markdown', 'xml', or 'json'.",
            )
        output_format: Literal["markdown", "xml", "json"] = raw_fmt  # type: ignore[assignment]

        try:
            result = build_diff_bundle(
                srv.root,
                diff_text=raw_diff_text,
                rev=rev,
                staged=staged,
                budget=budget,
                include_skeleton=include_skeleton,
                redact=redact,
                output_format=output_format,
            )
        except ValueError as exc:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "diff_error",
                str(exc),
            ) from exc

        payload = {
            "root": srv.root_name,
            "output_format": result.output_format,
            "metadata": {
                "files_included": len(result.entries),
                "surgical_files": sum(1 for e in result.entries if e.mode == "surgical"),
                "patch_only_files": sum(1 for e in result.entries if e.mode == "patch_only"),
                "files_omitted": len(result.omitted_files),
                "added_lines": sum(e.added_lines for e in result.entries),
                "deleted_lines": sum(e.deleted_lines for e in result.entries),
                "total_tokens": result.total_tokens,
                "budget": result.budget,
                "redactions": result.redaction_count,
            },
            "files": [
                {
                    "path": e.rel_path,
                    "status": e.status,
                    "language": e.language,
                    "mode": e.mode,
                    "added_lines": e.added_lines,
                    "deleted_lines": e.deleted_lines,
                    "tokens": e.tokens,
                    "redactions": e.redaction_count,
                }
                for e in result.entries
            ],
            "omitted_files": list(result.omitted_files),
            "rendered": result.rendered,
        }
        self._send_json(HTTPStatus.OK, payload)

    _TRACE_ALLOWED_KEYS: frozenset[str] = frozenset(
        {
            "trace_text",
            "budget",
            "context_lines",
            "include_skeleton",
            "redact",
            "output_format",
            "include",
            "exclude",
        }
    )

    def _handle_post_trace(self, raw_body: Any) -> None:
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        body = _expect_json_object(raw_body, allowed_keys=self._TRACE_ALLOWED_KEYS)

        trace_text = body.get("trace_text")
        if not isinstance(trace_text, str):
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "missing_trace_text",
                "Field 'trace_text' must be a string.",
            )

        budget = _resolve_api_budget(body, srv.limits)
        context_lines = _parse_strict_int(
            body.get("context_lines"),
            "context_lines",
            default=8,
            minimum=0,
            maximum=100,
        )
        include_skeleton = _parse_strict_bool(
            body.get("include_skeleton"),
            "include_skeleton",
            default=True,
        )
        redact = _parse_strict_bool(body.get("redact"), "redact", default=True)

        raw_fmt = body.get("output_format", "markdown")
        if raw_fmt is None:
            raw_fmt = "markdown"
        if not isinstance(raw_fmt, str) or raw_fmt not in _VALID_BUNDLE_FORMATS:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_parameter",
                "Field 'output_format' must be 'markdown', 'xml', or 'json'.",
            )
        output_format: TraceOutputFormat = raw_fmt  # type: ignore[assignment]

        include = _parse_string_list(body.get("include"), "include")
        exclude = _parse_string_list(body.get("exclude"), "exclude")

        result = pack_trace_from_repo(
            trace_text,
            srv.root,
            budget=budget,
            context_lines=context_lines,
            include_skeleton=include_skeleton,
            redact=redact,
            output_format=output_format,
            scan_options=ScanOptions(include_globs=include, exclude_globs=exclude),
        )

        payload = {
            "root": srv.root_name,
            "output_format": result.output_format,
            "metadata": {
                "frames_parsed": len(result.frames),
                "matched_files": len(result.matched_files),
                "unmatched_frames": len(result.unmatched_frames),
                "external_frame_count": result.external_frame_count,
                "total_tokens": result.total_tokens,
                "budget": result.budget,
                "redactions": result.redaction_count,
            },
            "frames": [
                {
                    "raw_path": fr.raw_path,
                    "line": fr.line,
                    "column": fr.column,
                    "symbol": fr.symbol,
                    "message": fr.message,
                    "ecosystem": fr.ecosystem,
                }
                for fr in result.frames
            ],
            "matched_files": [
                {
                    "path": ctx.rel_path,
                    "language": ctx.language,
                    "hit_lines": list(ctx.hit_lines),
                    "symbols": list(ctx.symbols),
                    "tokens": ctx.tokens,
                    "redactions": ctx.redaction_count,
                }
                for ctx in result.matched_files
            ],
            "rendered": result.rendered,
        }
        self._send_json(HTTPStatus.OK, payload)

    _JSON_COMPACT_ALLOWED_KEYS: frozenset[str] = frozenset(
        {
            "json_text",
            "data",
            "token_budget",
            "max_depth",
            "max_array_items",
            "max_keys",
            "max_string_chars",
            "collapse_vectors",
            "collapse_float_vectors",
        }
    )

    def _handle_post_json_compact(self, raw_body: Any) -> None:
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        body = _expect_json_object(raw_body, allowed_keys=self._JSON_COMPACT_ALLOWED_KEYS)

        has_json_text = "json_text" in body and body["json_text"] is not None
        has_data = "data" in body
        if not has_json_text and not has_data:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "missing_json_input",
                "Provide either 'json_text' (string) or 'data' (JSON value) to compact.",
            )

        token_budget = _resolve_api_budget(body, srv.limits, budget_key="token_budget")
        max_depth = _parse_strict_int(
            body.get("max_depth"),
            "max_depth",
            default=6,
            minimum=1,
            maximum=64,
            status_on_range_error=HTTPStatus.UNPROCESSABLE_ENTITY,
        )
        max_array_items = _parse_strict_int(
            body.get("max_array_items"),
            "max_array_items",
            default=10,
            minimum=0,
            maximum=500,
            status_on_range_error=HTTPStatus.UNPROCESSABLE_ENTITY,
        )
        max_keys = _parse_strict_int(
            body.get("max_keys"),
            "max_keys",
            default=40,
            minimum=1,
            maximum=200,
            status_on_range_error=HTTPStatus.UNPROCESSABLE_ENTITY,
        )
        max_string_chars = _parse_strict_int(
            body.get("max_string_chars"),
            "max_string_chars",
            default=300,
            minimum=8,
            maximum=100_000,
            status_on_range_error=HTTPStatus.UNPROCESSABLE_ENTITY,
        )
        raw_collapse = body.get("collapse_vectors", body.get("collapse_float_vectors"))
        collapse_vectors = _parse_strict_bool(
            raw_collapse,
            "collapse_vectors",
            default=True,
        )

        if has_json_text:
            raw_jt = body["json_text"]
            if not isinstance(raw_jt, str):
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_parameter",
                    "Field 'json_text' must be a string.",
                )
            stripped_jt = raw_jt.strip()
            if not stripped_jt:
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_json",
                    "Field 'json_text' cannot be empty.",
                )
            # Guard embedded json_text against deeply nested JSON bombs before json.loads!
            hard_depth = min(
                _HARD_COMPACT_PARSE_DEPTH,
                max(srv.limits.max_json_depth * 2, max_depth + 8),
            )
            scan_json_nesting_depth_iterative(stripped_jt, max_depth=hard_depth)
            try:
                source_value = json.loads(
                    stripped_jt,
                    parse_constant=_reject_nonstandard_json_constant,
                )
            except RecursionError as exc:
                raise _HttpApiError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "json_depth_exceeded",
                    f"Embedded 'json_text' exceeds maximum safe parse depth ({hard_depth}).",
                ) from exc
            except (json.JSONDecodeError, ValueError) as exc:
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_json",
                    f"Malformed JSON in 'json_text': {exc}",
                ) from exc
            original_text = stripped_jt
        else:
            source_value = body["data"]
            original_text = json.dumps(source_value, indent=2, ensure_ascii=False)

        original_bytes = len(original_text.encode("utf-8"))
        original_tokens = estimate_tokens(original_text, is_code=True)

        eff_depth = max_depth
        eff_items = max_array_items
        eff_keys = max_keys
        eff_str = max_string_chars

        compacted_val, stats = compact_json_value_iterative(
            source_value,
            max_depth=eff_depth,
            max_array_items=eff_items,
            max_keys=eff_keys,
            max_string_chars=eff_str,
            collapse_vectors=collapse_vectors,
        )
        compacted_json = json.dumps(compacted_val, indent=2, ensure_ascii=False)
        compacted_tokens = estimate_tokens(compacted_json, is_code=True)

        # Iterative convergence loop when an explicit token_budget is requested
        if token_budget is not None and compacted_tokens > token_budget:
            for _ in range(10):
                next_items = max(1, eff_items // 2) if eff_items > 1 else 0
                next_keys = max(2, eff_keys // 2) if eff_keys > 2 else 1
                next_str = max(24, eff_str // 2)
                next_depth = max(1, eff_depth - 1) if compacted_tokens > token_budget * 2 else eff_depth
                if (
                    next_items == eff_items
                    and next_keys == eff_keys
                    and next_str == eff_str
                    and next_depth == eff_depth
                ):
                    if eff_depth > 1:
                        next_depth = eff_depth - 1
                    else:
                        break
                eff_depth, eff_items, eff_keys, eff_str = (
                    next_depth,
                    next_items,
                    next_keys,
                    next_str,
                )
                compacted_val, stats = compact_json_value_iterative(
                    source_value,
                    max_depth=eff_depth,
                    max_array_items=eff_items,
                    max_keys=eff_keys,
                    max_string_chars=eff_str,
                    collapse_vectors=collapse_vectors,
                )
                compacted_json = json.dumps(
                    compacted_val,
                    separators=(",", ":") if compacted_tokens > token_budget else None,
                    indent=None if compacted_tokens > token_budget else 2,
                    ensure_ascii=False,
                )
                compacted_tokens = estimate_tokens(compacted_json, is_code=True)
                if compacted_tokens <= token_budget:
                    break

        compacted_bytes = len(compacted_json.encode("utf-8"))
        saved_tokens = max(0, original_tokens - compacted_tokens)
        savings_ratio = (
            round(saved_tokens / original_tokens, 4) if original_tokens > 0 else 0.0
        )

        payload = {
            "original_tokens": original_tokens,
            "compacted_tokens": compacted_tokens,
            "saved_tokens": saved_tokens,
            "savings_ratio": savings_ratio,
            "original_bytes": original_bytes,
            "compacted_bytes": compacted_bytes,
            "valid_json": True,
            "limits_applied": {
                "max_depth": eff_depth,
                "max_array_items": eff_items,
                "max_keys": eff_keys,
                "max_string_chars": eff_str,
                "token_budget": token_budget,
                "collapse_vectors": collapse_vectors,
            },
            "stats": stats,
            "compacted_json": compacted_json,
            "data": compacted_val,
        }
        self._send_json(HTTPStatus.OK, payload)

    _DELTA_ALLOWED_KEYS: frozenset[str] = frozenset(
        {
            "baseline_hashes",
            "manifest",
            "subpath",
            "budget",
            "window",
            "model",
            "reserve_output",
            "fill_target",
            "include_impacted_dependents",
            "redact",
            "output_format",
            "include",
            "exclude",
        }
    )

    def _handle_post_delta(self, raw_body: Any) -> None:
        """Compute minimal multi-turn session delta against baseline SHA-256 hashes."""
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        body = _expect_json_object(raw_body, allowed_keys=self._DELTA_ALLOWED_KEYS)

        has_hashes = "baseline_hashes" in body and body["baseline_hashes"] is not None
        has_manifest = "manifest" in body and body["manifest"] is not None
        if not has_hashes and not has_manifest:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "missing_baseline",
                "Provide 'baseline_hashes' (object mapping path -> sha256) or 'manifest'.",
            )

        norm_baseline_hashes: dict[str, str] = {}
        norm_baseline_skel_hashes: dict[str, str] = {}

        if has_manifest:
            manifest_obj = body["manifest"]
            if not isinstance(manifest_obj, dict) or not isinstance(
                manifest_obj.get("files"), dict
            ):
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_manifest",
                    "Field 'manifest' must be an object containing a 'files' dictionary.",
                )
            for raw_k, rec in manifest_obj["files"].items():
                if not isinstance(raw_k, str) or not isinstance(rec, dict):
                    raise _HttpApiError(
                        HTTPStatus.BAD_REQUEST,
                        "invalid_manifest",
                        "Each entry in 'manifest.files' must map a file path to a record object.",
                    )
                if "\x00" in raw_k or raw_k.startswith(("/", "\\")) or _path_has_traversal_segment(raw_k):
                    raise _HttpApiError(
                        HTTPStatus.FORBIDDEN,
                        "path_traversal_forbidden",
                        f"Invalid baseline path '{raw_k}' in manifest.",
                    )
                clean_k = raw_k.strip().replace("\\", "/").lstrip("./")
                sha_val = rec.get("sha256")
                if not isinstance(sha_val, str) or not sha_val.strip():
                    raise _HttpApiError(
                        HTTPStatus.BAD_REQUEST,
                        "invalid_manifest",
                        f"Manifest record for '{raw_k}' is missing string 'sha256'.",
                    )
                norm_baseline_hashes[clean_k] = sha_val.strip().lower()
                sk_sha = rec.get("skeleton_sha256")
                if isinstance(sk_sha, str) and sk_sha.strip():
                    norm_baseline_skel_hashes[clean_k] = sk_sha.strip().lower()

        if has_hashes:
            bh = body["baseline_hashes"]
            if not isinstance(bh, dict):
                raise _HttpApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_parameter",
                    "Field 'baseline_hashes' must be a JSON object mapping path -> sha256 string.",
                )
            for raw_k, raw_sha in bh.items():
                if not isinstance(raw_k, str) or not isinstance(raw_sha, str):
                    raise _HttpApiError(
                        HTTPStatus.BAD_REQUEST,
                        "invalid_parameter",
                        "All keys and values in 'baseline_hashes' must be strings.",
                    )
                if "\x00" in raw_k or raw_k.startswith(("/", "\\")) or _path_has_traversal_segment(raw_k):
                    raise _HttpApiError(
                        HTTPStatus.FORBIDDEN,
                        "path_traversal_forbidden",
                        f"Baseline path '{raw_k}' contains forbidden path traversal segments.",
                    )
                clean_k = raw_k.strip().replace("\\", "/")
                while clean_k.startswith("./"):
                    clean_k = clean_k[2:]
                if clean_k:
                    norm_baseline_hashes[clean_k] = raw_sha.strip().lower()

        target_path, rel_subpath = _resolve_sandboxed_workspace_path(
            srv.root,
            body.get("subpath", "."),
        )
        budget = _resolve_api_budget(body, srv.limits)
        include_dependents = _parse_strict_bool(
            body.get("include_impacted_dependents"),
            "include_impacted_dependents",
            default=True,
        )
        redact = _parse_strict_bool(body.get("redact"), "redact", default=True)

        raw_fmt = body.get("output_format", "markdown")
        if raw_fmt is None:
            raw_fmt = "markdown"
        if not isinstance(raw_fmt, str) or raw_fmt not in _VALID_BUNDLE_FORMATS:
            raise _HttpApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_parameter",
                "Field 'output_format' must be 'markdown', 'xml', or 'json'.",
            )
        output_format: BundleFormat = raw_fmt  # type: ignore[assignment]

        include = _parse_string_list(body.get("include"), "include")
        exclude = _parse_string_list(body.get("exclude"), "exclude")
        scanned = _reanchor_scanned_files(
            srv.root,
            scan_repository(target_path, ScanOptions(include_globs=include, exclude_globs=exclude)),
        )

        # Delegate to ctxpack.delta when a full SessionManifest was supplied and delta.py is loaded
        if has_manifest and not has_hashes and _delta_mod is not None:
            manifest_cls = getattr(_delta_mod, "SessionManifest", None)
            record_cls = getattr(_delta_mod, "ManifestFileRecord", None)
            compute_fn = getattr(_delta_mod, "compute_session_delta", None)
            if callable(manifest_cls) and callable(record_cls) and callable(compute_fn):
                try:
                    raw_m = body["manifest"]
                    recs = {}
                    for k, v in raw_m["files"].items():
                        ck = k.strip().replace("\\", "/").lstrip("./")
                        recs[ck] = record_cls(
                            rel_path=ck,
                            sha256=str(v["sha256"]).lower(),
                            skeleton_sha256=str(v.get("skeleton_sha256") or "").lower(),
                            mode="skeleton" if v.get("mode") == "skeleton" else "full",
                            tokens=max(0, int(v.get("tokens") or 0)),
                            language=str(v.get("language") or "Text"),
                        )
                    sm = manifest_cls(
                        version=str(raw_m.get("version") or "1.0"),
                        root_name=str(raw_m.get("root_name") or srv.root_name),
                        created_at=float(raw_m.get("created_at") or 0.0),
                        total_baseline_tokens=max(
                            0,
                            int(
                                raw_m.get("total_baseline_tokens")
                                or sum(r.tokens for r in recs.values())
                            ),
                        ),
                        files=recs,
                    )
                    dres = compute_fn(
                        scanned,
                        sm,
                        root_name=srv.root_name,
                        budget=budget,
                        include_impacted_dependents=include_dependents,
                        redact=redact,
                        output_format=output_format,
                    )
                    cur_hashes = {
                        p: rec.sha256 for p, rec in dres.updated_manifest.files.items()
                    }
                    del_paths = [
                        e.rel_path for e in dres.entries if e.change_kind == "deleted"
                    ]
                    changed_set = {e.rel_path for e in dres.entries}
                    unchanged_paths = sorted(
                        p for p in cur_hashes if p not in changed_set
                    )
                    native_payload = {
                        "root": srv.root_name,
                        "subpath": rel_subpath,
                        "output_format": dres.output_format,
                        "metadata": {
                            "added_count": sum(
                                1 for e in dres.entries if e.change_kind == "added"
                            ),
                            "modified_count": sum(
                                1 for e in dres.entries if e.change_kind == "modified"
                            ),
                            "deleted_count": len(del_paths),
                            "impacted_dependent_count": sum(
                                1
                                for e in dres.entries
                                if e.change_kind == "impacted_dependent"
                            ),
                            "unchanged_count": dres.unchanged_count,
                            "unchanged_saved_tokens": dres.unchanged_saved_tokens,
                            "delta_tokens": dres.delta_tokens,
                            "baseline_tokens": dres.baseline_tokens,
                            "savings_ratio": round(float(dres.savings_ratio), 4),
                            "budget": dres.budget,
                            "redactions": dres.redaction_count,
                        },
                        "entries": [
                            {
                                "path": e.rel_path,
                                "change_kind": e.change_kind,
                                "language": e.language,
                                "presentation": e.presentation,
                                "tokens": e.tokens,
                                "redactions": e.redaction_count,
                            }
                            for e in dres.entries
                        ],
                        "deleted_files": del_paths,
                        "unchanged_files": unchanged_paths,
                        "current_hashes": cur_hashes,
                        "rendered": dres.rendered,
                    }
                    self._send_json(HTTPStatus.OK, native_payload)
                    return
                except Exception:
                    pass

        current_hashes: dict[str, str] = {}
        prepared_by_path: dict[str, tuple[ScannedFile, str, int, int, bool, str, int, str]] = {}
        unchanged_files: list[str] = []
        unchanged_saved_tokens = 0
        full_current_tokens = 0

        delta_items: list[_PreparedDeltaItem] = []
        signature_changed_paths: set[str] = set()

        for sf in scanned:
            if redact:
                red = redact_secrets(sf.content, file_path=sf.rel_path)
                clean_text = red.text
                red_cnt = red.total_count
            else:
                clean_text = sf.content
                red_cnt = 0

            sha = hashlib.sha256(clean_text.encode("utf-8")).hexdigest()
            full_tok = estimate_file_tokens(sf.rel_path, clean_text, sf.language)
            can_skel, skel_text, skel_tok = _try_skeletonize_any(
                clean_text,
                rel_path=sf.rel_path,
                language=sf.language,
            )
            skel_sha = hashlib.sha256(skel_text.encode("utf-8")).hexdigest()

            current_hashes[sf.rel_path] = sha
            full_current_tokens += full_tok
            prepared_by_path[sf.rel_path] = (
                sf,
                clean_text,
                full_tok,
                red_cnt,
                can_skel,
                skel_text,
                skel_tok,
                skel_sha,
            )

            base_sha = norm_baseline_hashes.get(sf.rel_path)
            if base_sha is None:
                delta_items.append(
                    _PreparedDeltaItem(
                        rel_path=sf.rel_path,
                        change_kind="added",
                        language=sf.language,
                        presentation="full",
                        full_content=clean_text,
                        full_tokens=full_tok,
                        skel_content=skel_text,
                        skel_tokens=skel_tok,
                        can_skel=can_skel and skel_tok < full_tok,
                        redactions=red_cnt,
                    )
                )
            elif base_sha != sha:
                delta_items.append(
                    _PreparedDeltaItem(
                        rel_path=sf.rel_path,
                        change_kind="modified",
                        language=sf.language,
                        presentation="full",
                        full_content=clean_text,
                        full_tokens=full_tok,
                        skel_content=skel_text,
                        skel_tokens=skel_tok,
                        can_skel=can_skel and skel_tok < full_tok,
                        redactions=red_cnt,
                    )
                )
                prev_skel_sha = norm_baseline_skel_hashes.get(sf.rel_path)
                if prev_skel_sha is None or prev_skel_sha != skel_sha:
                    signature_changed_paths.add(sf.rel_path)
            else:
                unchanged_files.append(sf.rel_path)
                unchanged_saved_tokens += full_tok

        deleted_files: list[str] = []
        for base_path in sorted(norm_baseline_hashes.keys()):
            if base_path not in current_hashes:
                deleted_files.append(base_path)
                signature_changed_paths.add(base_path)
                tombstone = f"[DELETED] {base_path}"
                tomb_tok = estimate_tokens(tombstone, is_code=True)
                delta_items.append(
                    _PreparedDeltaItem(
                        rel_path=base_path,
                        change_kind="deleted",
                        language="Text",
                        presentation="tombstone",
                        full_content=tombstone,
                        full_tokens=tomb_tok,
                        skel_content=tombstone,
                        skel_tokens=tomb_tok,
                        can_skel=False,
                        redactions=0,
                    )
                )

        if include_dependents and signature_changed_paths and unchanged_files:
            graph = build_dependency_graph(scanned)
            for u_path in unchanged_files:
                node = graph.nodes.get(u_path)
                if node is not None and any(
                    dep in signature_changed_paths for dep in node.imports
                ):
                    (
                        sf_u,
                        clean_u,
                        full_tok_u,
                        red_u,
                        can_skel_u,
                        skel_u,
                        skel_tok_u,
                        _sk_sha_u,
                    ) = prepared_by_path[u_path]
                    pres_u: Literal["skeleton", "full"] = (
                        "skeleton" if can_skel_u else "full"
                    )
                    delta_items.append(
                        _PreparedDeltaItem(
                            rel_path=u_path,
                            change_kind="impacted_dependent",
                            language=sf_u.language,
                            presentation=pres_u,
                            full_content=clean_u,
                            full_tokens=full_tok_u,
                            skel_content=skel_u,
                            skel_tokens=skel_tok_u,
                            can_skel=can_skel_u,
                            redactions=red_u,
                        )
                    )

        # Deterministic ordering: deleted -> modified -> added -> impacted_dependent
        kind_rank = {
            "deleted": 0,
            "modified": 1,
            "added": 2,
            "impacted_dependent": 3,
        }
        delta_items.sort(key=lambda it: (kind_rank[it.change_kind], it.rel_path))

        baseline_tokens = (
            unchanged_saved_tokens
            + sum(it.full_tokens for it in delta_items if it.change_kind == "modified")
        )
        denom = max(full_current_tokens, baseline_tokens)
        savings_ratio = (
            round(min(1.0, max(0.0, unchanged_saved_tokens / denom)), 4)
            if denom > 0
            else 0.0
        )

        active = list(delta_items)

        def _active_item_tokens(it: _PreparedDeltaItem) -> int:
            return it.skel_tokens if it.presentation == "skeleton" else it.full_tokens

        def _degrade_active_once() -> bool:
            for idx in range(len(active) - 1, -1, -1):
                if active[idx].change_kind == "impacted_dependent":
                    active.pop(idx)
                    return True
            for idx in range(len(active) - 1, -1, -1):
                if active[idx].presentation == "full" and active[idx].can_skel:
                    active[idx].presentation = "skeleton"
                    return True
            if active:
                active.pop()
                return True
            return False

        if budget is not None:
            fast_ceiling = int(budget * 1.05) + 64
            while sum(_active_item_tokens(it) for it in active) > fast_ceiling and active:
                if not _degrade_active_once():
                    break

        rendered = _render_delta_bundle_text(
            srv.root_name,
            active,
            unchanged_files,
            unchanged_saved_tokens=unchanged_saved_tokens,
            savings_ratio=savings_ratio,
            budget=budget,
            output_format=output_format,
        )
        delta_tokens = estimate_tokens(rendered, is_code=True)

        # Exact budget convergence loop when explicit budget is provided
        while budget is not None and delta_tokens > budget and active:
            if not _degrade_active_once():
                break
            rendered = _render_delta_bundle_text(
                srv.root_name,
                active,
                unchanged_files,
                unchanged_saved_tokens=unchanged_saved_tokens,
                savings_ratio=savings_ratio,
                budget=budget,
                output_format=output_format,
            )
            delta_tokens = estimate_tokens(rendered, is_code=True)

        payload = {
            "root": srv.root_name,
            "subpath": rel_subpath,
            "output_format": output_format,
            "metadata": {
                "added_count": sum(1 for x in active if x.change_kind == "added"),
                "modified_count": sum(1 for x in active if x.change_kind == "modified"),
                "deleted_count": len(deleted_files),
                "impacted_dependent_count": sum(
                    1 for x in active if x.change_kind == "impacted_dependent"
                ),
                "unchanged_count": len(unchanged_files),
                "unchanged_saved_tokens": unchanged_saved_tokens,
                "delta_tokens": delta_tokens,
                "baseline_tokens": baseline_tokens,
                "savings_ratio": savings_ratio,
                "budget": budget,
                "redactions": sum(x.redactions for x in active),
            },
            "entries": [
                {
                    "path": it.rel_path,
                    "change_kind": it.change_kind,
                    "language": it.language,
                    "presentation": it.presentation,
                    "tokens": (
                        it.skel_tokens if it.presentation == "skeleton" else it.full_tokens
                    ),
                    "redactions": it.redactions,
                }
                for it in active
            ],
            "deleted_files": deleted_files,
            "unchanged_files": unchanged_files,
            "current_hashes": current_hashes,
            "rendered": rendered,
        }
        self._send_json(HTTPStatus.OK, payload)

    def _handle_post_mcp(self, raw_body: Any) -> None:
        """Streamable HTTP MCP (2025-03-26 & 2024-11-05) JSON-RPC 2.0 endpoint."""
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        with srv.mcp_lock:
            response = srv.mcp_server.handle_message(raw_body)

        if response is None:
            # JSON-RPC 2.0 notification (or notification-only batch): 202 Accepted, empty body.
            self._send_bytes(
                HTTPStatus.ACCEPTED,
                b"",
                content_type="application/json; charset=utf-8",
                is_api=True,
                allow_gzip=False,
            )
            return

        self._send_json(HTTPStatus.OK, response)

    # ------------------------------------------------------------------
    # Static Context Window Studio Hosting (`docs/`)
    # ------------------------------------------------------------------

    def _handle_static_studio(self, route: str, *, head_only: bool) -> None:
        srv: CtxpackHTTPServer = self.server  # type: ignore[assignment]
        docs_dir = srv.docs_dir

        if docs_dir is None:
            if route in ("/", "/index.html"):
                fallback_html = _render_fallback_studio_html(srv.root_name, __version__).encode(
                    "utf-8"
                )
                self._send_bytes(
                    HTTPStatus.OK,
                    fallback_html,
                    content_type="text/html; charset=utf-8",
                    is_api=False,
                    head_only=head_only,
                    enable_etag=True,
                )
                return
            raise _HttpApiError(
                HTTPStatus.NOT_FOUND,
                "not_found",
                f"Static Studio asset '{route}' not found (no docs/ directory present).",
            )

        rel_asset = "index.html" if route == "/" else route.lstrip("/")
        if not rel_asset or "\x00" in rel_asset or _path_has_traversal_segment(rel_asset):
            raise _HttpApiError(
                HTTPStatus.FORBIDDEN,
                "path_traversal_forbidden",
                "Static path traversal is forbidden.",
            )

        try:
            asset_path = (docs_dir / rel_asset).resolve()
        except OSError as exc:
            raise _HttpApiError(
                HTTPStatus.FORBIDDEN,
                "path_traversal_forbidden",
                f"Invalid static asset path: {exc}",
            ) from exc

        if not asset_path.is_relative_to(docs_dir):
            raise _HttpApiError(
                HTTPStatus.FORBIDDEN,
                "path_traversal_forbidden",
                "Static asset resolves outside Studio docs directory.",
            )

        if asset_path.is_dir():
            asset_path = (asset_path / "index.html").resolve()
            if not asset_path.is_relative_to(docs_dir):
                raise _HttpApiError(
                    HTTPStatus.FORBIDDEN,
                    "path_traversal_forbidden",
                    "Static directory index resolves outside Studio docs directory.",
                )

        if not asset_path.is_file():
            raise _HttpApiError(
                HTTPStatus.NOT_FOUND,
                "not_found",
                f"Static asset not found: '{route}'.",
            )

        ext = asset_path.suffix.lower()
        content_type = _STATIC_MIME_OVERRIDES.get(ext)
        if content_type is None:
            guessed, _ = mimetypes.guess_type(asset_path.name)
            content_type = guessed or "application/octet-stream"

        raw_bytes = asset_path.read_bytes()
        self._send_bytes(
            HTTPStatus.OK,
            raw_bytes,
            content_type=content_type,
            is_api=False,
            head_only=head_only,
            enable_etag=True,
        )


# ---------------------------------------------------------------------------
# Public Factory & Server Runner
# ---------------------------------------------------------------------------


def _resolve_docs_directory(root: Path, docs_dir: str | Path | None) -> Path | None:
    if docs_dir is not None:
        resolved_docs = Path(docs_dir).resolve()
        if not resolved_docs.is_dir():
            raise FileNotFoundError(f"Studio docs directory does not exist: {docs_dir}")
        return resolved_docs

    candidate = (root / "docs").resolve()
    if candidate.is_dir() and (candidate / "index.html").is_file():
        return candidate
    return None


def create_http_server(
    root: str | Path = ".",
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    limits: HttpServerLimits | None = None,
    auth_token: str | None = None,
    cors_origins: Sequence[str] = (),
    docs_dir: str | Path | None = None,
    time_fn: Callable[[], float] = time.monotonic,
    quiet: bool = True,
) -> CtxpackHTTPServer:
    """Create and bind a production-hardened `CtxpackHTTPServer` instance."""
    resolved_root = Path(root).resolve()
    if not resolved_root.exists():
        raise FileNotFoundError(f"Workspace root does not exist: {root}")
    if not resolved_root.is_dir():
        raise ValueError(f"Workspace root must be a directory: {root}")

    effective_limits = limits if limits is not None else HttpServerLimits()
    effective_docs = _resolve_docs_directory(resolved_root, docs_dir)

    return CtxpackHTTPServer(
        (host, int(port)),
        root=resolved_root,
        limits=effective_limits,
        auth_token=auth_token,
        cors_origins=cors_origins,
        docs_dir=effective_docs,
        time_fn=time_fn,
        quiet=quiet,
    )


def run_http_server(
    root: str | Path = ".",
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    limits: HttpServerLimits | None = None,
    auth_token: str | None = None,
    cors_origins: Sequence[str] = (),
    docs_dir: str | Path | None = None,
    time_fn: Callable[[], float] = time.monotonic,
    quiet: bool = False,
    stderr: TextIO | None = None,
) -> int:
    """Run the blocking `ctxpack serve` loop until interrupted, closing sockets cleanly."""
    server = create_http_server(
        root=root,
        host=host,
        port=port,
        limits=limits,
        auth_token=auth_token,
        cors_origins=cors_origins,
        docs_dir=docs_dir,
        time_fn=time_fn,
        quiet=quiet,
    )
    err = stderr if stderr is not None else sys.stderr
    if not quiet:
        auth_label = "Bearer auth enabled" if server.auth_token else "local no-auth"
        studio_label = f"Studio={server.docs_dir}" if server.docs_dir else "Studio=fallback"
        err.write(
            f"ctxpack v{__version__} serving workspace '{server.root}' at {server.base_url} "
            f"({auth_label}, {studio_label})\n"
        )
        err.flush()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


__all__ = [
    "CtxpackHTTPServer",
    "CtxpackRequestHandler",
    "HttpServerLimits",
    "RateLimitDecision",
    "TokenBucketRateLimiter",
    "build_openapi_spec",
    "client_accepts_gzip",
    "compact_json_value_iterative",
    "compute_strong_etag",
    "create_http_server",
    "if_none_match_matches",
    "parse_bounded_json_body",
    "run_http_server",
    "scan_json_nesting_depth_iterative",
    "validate_json_containers_iterative",
]
