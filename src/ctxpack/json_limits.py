"""Hard JSON security validator and schema-preserving token-budgeted JSON/JSONL compactor."""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, replace
from typing import Any, Literal

from ctxpack.redactor import redact_secrets
from ctxpack.tokenizer import estimate_tokens

LimitKind = Literal["max_bytes", "max_depth", "max_total_nodes", "invalid_json"]

_HTTP_STATUS_BY_KIND: dict[LimitKind, int] = {
    "max_bytes": 413,
    "max_depth": 422,
    "max_total_nodes": 422,
    "invalid_json": 400,
}

# Priority keys retained first when truncating wide JSON objects (e.g. OpenAPI / API payloads).
PRIORITY_OBJECT_KEYS: tuple[str, ...] = (
    "id",
    "name",
    "type",
    "title",
    "status",
    "error",
    "message",
    "schema",
    "paths",
    "components",
    "properties",
    "required",
    "openapi",
    "info",
    "version",
    "$ref",
    "items",
    "summary",
    "description",
)

# Deterministic zero-backtracking lexical scanner for JSON structural tokens.
# Strings consume escaped quotes (\" and \\) in O(N) without recursion.
_SCAN_TOKEN_RE: re.Pattern[str] = re.compile(
    r'(?P<str>"[^"\\]*(?:\\(?:.|$)[^"\\]*)*(?:"|$))'
    r"|(?P<open>[\[{])"
    r"|(?P<close>[\]}])"
    r"|(?P<colon>:)"
    r"|(?P<comma>,)"
    r'|(?P<prim>[^\s"\[\]{},:]+)',
    re.DOTALL,
)

# Matches data:[<mediatype>][;param=val];base64,<data> inline payloads.
_DATA_URI_BASE64_RE: re.Pattern[str] = re.compile(
    r"^data:(?P<mime>[A-Za-z0-9.+/-]+)?(?P<params>(?:;[A-Za-z0-9.+=-]+)*);base64,"
    r"(?P<b64>[A-Za-z0-9+/=\s]{32,})$",
    re.IGNORECASE,
)

# Matches standalone raw base64 blobs (standard or URL-safe with padding/mixed classes).
_RAW_BASE64_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

# Masks sensitive URL query / fragment / form parameters.
_URL_QUERY_SECRET_RE: re.Pattern[str] = re.compile(
    r"(?P<sep>[?&#;])"
    r"(?P<key>"
    r"(?:x-)?api[_-]?key"
    r"|(?:access|auth|refresh|id|bearer|private)[_-]?token"
    r"|token"
    r"|client[_-]?secret"
    r"|app[_-]?secret"
    r"|secret[_-]?key"
    r"|secret"
    r"|password"
    r"|passwd"
    r"|pwd"
    r"|x-amz-signature"
    r"|x-amz-security-token"
    r")="
    r"(?P<val>[^&#;\s\"']+)",
    re.IGNORECASE,
)

# Masks basic-auth userinfo credentials embedded directly in URLs (scheme://user:pass@host).
_URL_USERINFO_SECRET_RE: re.Pattern[str] = re.compile(
    r"(?P<prefix>\b[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@\"']+:)(?P<pw>[^/\s@\"']+)(?=@)"
)


@dataclass(slots=True, frozen=True)
class JsonLimits:
    """Safety and compaction thresholds for bounded JSON/JSONL processing."""

    max_bytes: int = 2_097_152
    max_depth: int = 32
    max_total_nodes: int = 50_000
    max_keys_per_object: int = 100
    max_array_items: int = 10
    max_string_chars: int = 400
    collapse_numeric_vectors: bool = True
    vector_min_len: int = 24
    max_jsonl_records: int = 20

    def to_dict(self) -> dict[str, int | bool]:
        """Return limits as a plain JSON-serializable dictionary."""
        return {
            "max_bytes": self.max_bytes,
            "max_depth": self.max_depth,
            "max_total_nodes": self.max_total_nodes,
            "max_keys_per_object": self.max_keys_per_object,
            "max_array_items": self.max_array_items,
            "max_string_chars": self.max_string_chars,
            "collapse_numeric_vectors": self.collapse_numeric_vectors,
            "vector_min_len": self.vector_min_len,
            "max_jsonl_records": self.max_jsonl_records,
        }


class JsonLimitExceededError(ValueError):
    """Raised when a JSON payload violates byte, depth, node, or syntax limits."""

    limit_kind: LimitKind
    limit_value: int
    actual_value: int
    http_status: int

    def __init__(
        self,
        limit_kind: LimitKind,
        limit_value: int,
        actual_value: int,
        message: str | None = None,
    ) -> None:
        self.limit_kind = limit_kind
        self.limit_value = limit_value
        self.actual_value = actual_value
        self.http_status = _HTTP_STATUS_BY_KIND[limit_kind]

        if message is None:
            if limit_kind == "max_bytes":
                message = (
                    f"JSON payload size ({actual_value} bytes) exceeds "
                    f"max_bytes limit ({limit_value} bytes)"
                )
            elif limit_kind == "max_depth":
                message = (
                    f"JSON nesting depth ({actual_value}) exceeds "
                    f"max_depth limit ({limit_value})"
                )
            elif limit_kind == "max_total_nodes":
                message = (
                    f"JSON total node count ({actual_value}) exceeds "
                    f"max_total_nodes limit ({limit_value})"
                )
            else:
                message = f"Invalid JSON syntax at position {actual_value}"

        super().__init__(message)


@dataclass(slots=True)
class JsonCompactionStats:
    """Detailed structural metrics recorded during JSON/JSONL compaction."""

    original_tokens: int = 0
    compacted_tokens: int = 0
    arrays_truncated: int = 0
    objects_truncated: int = 0
    strings_truncated: int = 0
    vectors_collapsed: int = 0
    depth_pruned: int = 0
    redaction_count: int = 0
    observed_depth: int = 0

    def to_dict(self) -> dict[str, int]:
        """Return compaction metrics as a JSON-serializable dictionary."""
        return {
            "original_tokens": self.original_tokens,
            "compacted_tokens": self.compacted_tokens,
            "arrays_truncated": self.arrays_truncated,
            "objects_truncated": self.objects_truncated,
            "strings_truncated": self.strings_truncated,
            "vectors_collapsed": self.vectors_collapsed,
            "depth_pruned": self.depth_pruned,
            "redaction_count": self.redaction_count,
            "observed_depth": self.observed_depth,
        }


@dataclass(slots=True)
class JsonCompactionResult:
    """Compacted JSON/JSONL output text together with validity and token savings stats."""

    content: str
    is_jsonl: bool
    valid_json: bool
    stats: JsonCompactionStats

    @property
    def saved_tokens(self) -> int:
        """Number of tokens saved by JSON compaction."""
        return max(0, self.stats.original_tokens - self.stats.compacted_tokens)

    @property
    def compression_ratio(self) -> float:
        """Fraction of tokens removed (0.0 to 1.0)."""
        if self.stats.original_tokens <= 0:
            return 0.0
        return max(0.0, 1.0 - (self.stats.compacted_tokens / self.stats.original_tokens))


def _decode_and_check_bytes(raw: str | bytes, max_bytes: int) -> str:
    """Enforce UTF-8 byte ceiling and strip leading UTF-8 BOM if present."""
    if isinstance(raw, bytes):
        byte_len = len(raw)
        if byte_len > max_bytes:
            raise JsonLimitExceededError("max_bytes", max_bytes, byte_len)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise JsonLimitExceededError(
                "invalid_json",
                0,
                exc.start,
                f"Invalid UTF-8 byte sequence in JSON payload: {exc}",
            ) from exc
    elif isinstance(raw, str):
        try:
            encoded = raw.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise JsonLimitExceededError(
                "invalid_json",
                0,
                exc.start,
                f"Invalid UTF-8 string in JSON payload: {exc}",
            ) from exc
        byte_len = len(encoded)
        if byte_len > max_bytes:
            raise JsonLimitExceededError("max_bytes", max_bytes, byte_len)
        text = raw
    else:
        raise TypeError(f"Expected str or bytes, got {type(raw).__name__}")

    if text.startswith("\ufeff"):
        text = text[1:]
    return text


def _scan_json_structure_text(
    text: str,
    *,
    max_depth: int,
    max_total_nodes: int,
) -> tuple[int, int]:
    """Iteratively measure (observed_max_depth, estimated_nodes) without recursion."""
    depth = 0
    observed_max_depth = 0
    nodes = 0
    container_stack: list[str] = []
    prev_was_str = False

    for match in _SCAN_TOKEN_RE.finditer(text):
        kind = match.lastgroup
        tok = match.group()
        if kind == "open":
            depth += 1
            if depth > observed_max_depth:
                observed_max_depth = depth
            nodes += 1
            container_stack.append(tok)
            prev_was_str = False
        elif kind == "close":
            if depth > 0:
                depth -= 1
            if container_stack:
                container_stack.pop()
            prev_was_str = False
        elif kind == "str":
            nodes += 1
            prev_was_str = True
        elif kind == "colon":
            # An object key followed by ':' inside '{...}' is not a separate value node.
            if prev_was_str and container_stack and container_stack[-1] == "{":
                nodes -= 1
            prev_was_str = False
        elif kind == "prim":
            nodes += 1
            prev_was_str = False
        else:
            prev_was_str = False

    if observed_max_depth > max_depth:
        raise JsonLimitExceededError("max_depth", max_depth, observed_max_depth)
    if nodes > max_total_nodes:
        raise JsonLimitExceededError("max_total_nodes", max_total_nodes, nodes)

    return observed_max_depth, nodes


def validate_json_structure(
    raw: str | bytes,
    *,
    max_bytes: int = 2_097_152,
    max_depth: int = 32,
    max_total_nodes: int = 50_000,
) -> tuple[int, int]:
    """Iteratively scan raw JSON to measure and enforce byte, depth, and node limits.

    Returns `(observed_max_depth, estimated_nodes)` in O(N) time and O(depth) space
    without calling `json.loads` or risking Python `RecursionError`.
    """
    text = _decode_and_check_bytes(raw, max_bytes)
    return _scan_json_structure_text(
        text,
        max_depth=max_depth,
        max_total_nodes=max_total_nodes,
    )


def _reject_nonstandard_constant(token: str) -> Any:
    """Reject non-RFC-8259 constants (NaN, Infinity, -Infinity) during strict parsing."""
    raise ValueError(f"Non-standard JSON constant is not allowed: {token}")


def parse_json_bounded(
    raw: str | bytes,
    limits: JsonLimits | None = None,
) -> Any:
    """Validate byte, depth, and node ceilings iteratively, then parse JSON safely."""
    cfg = limits if limits is not None else JsonLimits()
    text = _decode_and_check_bytes(raw, cfg.max_bytes)
    _scan_json_structure_text(
        text,
        max_depth=cfg.max_depth,
        max_total_nodes=cfg.max_total_nodes,
    )
    try:
        return json.loads(text, parse_constant=_reject_nonstandard_constant)
    except json.JSONDecodeError as exc:
        raise JsonLimitExceededError(
            "invalid_json",
            0,
            exc.pos,
            f"Invalid JSON at line {exc.lineno} column {exc.colno}: {exc.msg}",
        ) from exc
    except ValueError as exc:
        raise JsonLimitExceededError(
            "invalid_json",
            0,
            0,
            f"Invalid JSON value: {exc}",
        ) from exc
    except RecursionError as exc:
        raise JsonLimitExceededError(
            "max_depth",
            cfg.max_depth,
            cfg.max_depth + 1,
        ) from exc


def _json_type_name(val: Any) -> str:
    """Return the JSON Schema primitive or container type name for a Python value."""
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "boolean"
    if isinstance(val, int):
        return "integer"
    if isinstance(val, float):
        return "number"
    if isinstance(val, str):
        return "string"
    if isinstance(val, list):
        return "array"
    if isinstance(val, dict):
        return "object"
    return type(val).__name__


def _measure_python_value_depth(root: Any, *, max_scan_nodes: int = 250_000) -> int:
    """Measure nesting depth of an in-memory Python JSON structure iteratively."""
    if not isinstance(root, (dict, list)):
        return 0

    max_depth = 0
    scanned = 0
    stack: list[tuple[Any, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            max_depth = depth
        scanned += 1
        if scanned >= max_scan_nodes:
            break
        if isinstance(node, dict):
            for child in node.values():
                if isinstance(child, (dict, list)):
                    stack.append((child, depth + 1))
        elif isinstance(node, list):
            for child in node:
                if isinstance(child, (dict, list)):
                    stack.append((child, depth + 1))
    return max_depth


def _is_numeric_vector(arr: list[Any], min_len: int) -> bool:
    """Return True if `arr` is a pure finite int/float vector of length >= `min_len`."""
    effective_min = max(1, min_len)
    if len(arr) < effective_min:
        return False
    for item in arr:
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            return False
        if isinstance(item, float) and not math.isfinite(item):
            return False
    return True


def _collapse_vector(arr: list[int | float]) -> dict[str, Any]:
    """Collapse a numeric embedding vector into a compact statistical summary dict."""
    has_float = any(isinstance(x, float) for x in arr)
    elem_kind = "float" if has_float else "int"
    head_preview = list(arr[:4])
    return {
        "__ctxpack_vector__": f"{elem_kind}[{len(arr)}]",
        "min": min(arr),
        "max": max(arr),
        "head": head_preview,
    }


def _item_shape_signature(item: Any) -> tuple[Any, ...]:
    """Compute a hashable structural shape key for array sampling."""
    if isinstance(item, dict):
        # Sort up to 32 keys to distinguish distinct object variants in O(1).
        keys = sorted(str(k) for k in item.keys())
        if len(keys) > 32:
            return ("object", tuple(keys[:32]), len(keys))
        return ("object", tuple(keys))
    if isinstance(item, list):
        return ("array",)
    return (_json_type_name(item),)


def _select_representative_indices(items: list[Any], max_items: int) -> list[int]:
    """Select head items, distinct heterogeneous shape representatives, and 1 tail item."""
    n = len(items)
    if max_items <= 0 or n == 0:
        return []
    if n <= max_items:
        return list(range(n))
    if max_items == 1:
        return [0]

    head_budget = max_items - 1
    tail_idx = n - 1

    selected_set: set[int] = {0}
    seen_shapes: set[tuple[Any, ...]] = {
        _item_shape_signature(items[0]),
        _item_shape_signature(items[tail_idx]),
    }

    # First pass: capture first occurrence of any distinct item shape in 1..n-2.
    for idx in range(1, tail_idx):
        if len(selected_set) >= head_budget:
            break
        sig = _item_shape_signature(items[idx])
        if sig not in seen_shapes:
            seen_shapes.add(sig)
            selected_set.add(idx)

    # Second pass: fill remaining slots sequentially from head items.
    for idx in range(1, tail_idx):
        if len(selected_set) >= head_budget:
            break
        if idx not in selected_set:
            selected_set.add(idx)

    ordered = sorted(selected_set)
    ordered.append(tail_idx)
    return ordered


def infer_item_schema(
    items: list[Any],
    *,
    max_fields: int = 16,
    max_sample: int = 256,
    include_indices: list[int] | None = None,
) -> dict[str, Any]:
    """Infer a compact JSON-Schema-like structural summary across array elements."""
    n = len(items)
    if n == 0:
        return {"type": "unknown"}

    if n <= max_sample:
        sampled = items
    else:
        chosen: set[int] = {
            (i * (n - 1)) // max(1, max_sample - 1) for i in range(max_sample)
        }
        if include_indices:
            for idx in include_indices:
                if 0 <= idx < n:
                    chosen.add(idx)
        sampled = [items[idx] for idx in sorted(chosen)]

    top_types: list[str] = []
    top_types_seen: set[str] = set()
    dict_items: list[dict[str, Any]] = []
    distinct_dict_shapes: set[tuple[Any, ...]] = set()

    for it in sampled:
        t_name = _json_type_name(it)
        if t_name not in top_types_seen:
            top_types_seen.add(t_name)
            top_types.append(t_name)
        if isinstance(it, dict):
            dict_items.append(it)
            distinct_dict_shapes.add(_item_shape_signature(it))

    if len(top_types) == 1 and top_types[0] == "object" and dict_items:
        if max_fields <= 0:
            compact_obj_schema: dict[str, Any] = {"type": "object"}
            if len(distinct_dict_shapes) > 1:
                compact_obj_schema["variants"] = len(distinct_dict_shapes)
            return compact_obj_schema

        # Rank keys by priority list first, then appearance order.
        field_types: dict[str, list[str]] = {}
        for d in dict_items:
            for raw_k, v in d.items():
                k = str(raw_k)
                vt = _json_type_name(v)
                slot = field_types.setdefault(k, [])
                if vt not in slot:
                    slot.append(vt)

        priority_rank = {k: i for i, k in enumerate(PRIORITY_OBJECT_KEYS)}
        all_keys = list(field_types.keys())
        ordered_keys = sorted(
            all_keys,
            key=lambda key: (priority_rank.get(key, len(PRIORITY_OBJECT_KEYS)), all_keys.index(key)),
        )

        props: dict[str, str | list[str]] = {}
        for key in ordered_keys[:max_fields]:
            types_for_key = field_types[key]
            props[key] = types_for_key[0] if len(types_for_key) == 1 else types_for_key

        schema: dict[str, Any] = {"type": "object", "properties": props}
        if len(distinct_dict_shapes) > 1:
            schema["variants"] = len(distinct_dict_shapes)
        if len(ordered_keys) > max_fields:
            schema["additional_fields"] = len(ordered_keys) - max_fields
        return schema

    if len(top_types) == 1:
        return {"type": top_types[0]}
    return {"type": top_types}


def _select_object_keys(obj: dict[Any, Any], max_keys: int) -> list[Any]:
    """Select up to `max_keys` keys from `obj`, prioritizing high-signal schema/API keys."""
    if max_keys <= 0 or not obj:
        return []
    if len(obj) <= max_keys:
        return list(obj.keys())

    # Map normalized string key -> original key for exact lookup.
    str_to_orig: dict[str, Any] = {}
    for orig_k in obj.keys():
        sk = str(orig_k)
        if sk not in str_to_orig:
            str_to_orig[sk] = orig_k

    selected: list[Any] = []
    selected_ids: set[int] = set()

    for prio_key in PRIORITY_OBJECT_KEYS:
        if len(selected) >= max_keys:
            break
        if prio_key in str_to_orig:
            orig = str_to_orig[prio_key]
            selected.append(orig)
            selected_ids.add(id(orig))

    if len(selected) < max_keys:
        for orig_k in obj.keys():
            if len(selected) >= max_keys:
                break
            if id(orig_k) not in selected_ids:
                selected.append(orig_k)
                selected_ids.add(id(orig_k))

    return selected


def _looks_like_raw_base64_blob(text: str) -> bool:
    """Detect raw base64-encoded binary blobs while avoiding normal paths, URLs, and words."""
    stripped = text.strip()
    if len(stripped) < 120:
        return False
    # Handle multiline base64 blocks or single-line base64 strings.
    compact = "".join(stripped.split()) if "\n" in stripped else stripped
    if len(compact) < 120 or (len(compact) % 4) != 0:
        return False
    if compact.startswith("/"):
        return False
    if not _RAW_BASE64_RE.fullmatch(compact):
        return False

    has_upper = any(c.isupper() for c in compact)
    has_lower = any(c.islower() for c in compact)
    has_digit = any(c.isdigit() for c in compact)
    has_b64_punct = ("+" in compact) or ("/" in compact) or compact.endswith("=")
    return (has_upper + has_lower + has_digit + has_b64_punct) >= 3


def _redact_string_secrets(value: str) -> tuple[str, int]:
    """Run token/env secret redaction plus URL query-param and userinfo secret masking."""
    if not value:
        return value, 0

    red_res = redact_secrets(value)
    cur = red_res.text
    count = red_res.total_count

    def _mask_query_param(match: re.Match[str]) -> str:
        nonlocal count
        val = match.group("val")
        if val.startswith("[REDACTED:"):
            return match.group(0)
        count += 1
        return f"{match.group('sep')}{match.group('key')}=[REDACTED:URL_SECRET]"

    if "=" in cur and ("?" in cur or "&" in cur or "#" in cur or ";" in cur):
        cur = _URL_QUERY_SECRET_RE.sub(_mask_query_param, cur)

    def _mask_userinfo(match: re.Match[str]) -> str:
        nonlocal count
        pw = match.group("pw")
        if pw.startswith("[REDACTED:"):
            return match.group(0)
        count += 1
        return f"{match.group('prefix')}[REDACTED:URL_SECRET]"

    if "://" in cur and "@" in cur:
        cur = _URL_USERINFO_SECRET_RE.sub(_mask_userinfo, cur)

    return cur, count


def _truncate_clean_string(text: str, max_chars: int) -> str:
    """Truncate `text` so the returned string (including summary suffix) fits `max_chars`."""
    cap = max(0, max_chars)
    if len(text) <= cap:
        return text
    if cap == 0:
        return ""
    if cap < 4:
        return text[:cap]
    if cap < 24:
        return text[: cap - 3] + "..."

    omitted_est = len(text) - cap
    suffix = f"... [+{omitted_est} chars]"
    keep = max(1, cap - len(suffix))
    omitted = len(text) - keep
    suffix = f"... [+{omitted} chars]"
    if keep + len(suffix) > cap:
        keep = max(1, cap - len(suffix))
        omitted = len(text) - keep
        suffix = f"... [+{omitted} chars]"

    # Never split mid-way through a `[REDACTED:...]` placeholder.
    red_start = text.rfind("[REDACTED:", 0, keep)
    if red_start != -1:
        red_end = text.find("]", red_start)
        if red_end == -1 or red_end >= keep:
            if red_start >= 1:
                keep = red_start
                omitted = len(text) - keep
                suffix = f"... [+{omitted} chars]"

    return f"{text[:keep]}{suffix}"


def _compact_string(
    raw_str: str,
    *,
    max_string_chars: int,
    redact: bool,
    stats: JsonCompactionStats,
) -> str:
    """Inspect a string for data-URIs, secrets, base64 blobs, and length truncation."""
    data_match = _DATA_URI_BASE64_RE.match(raw_str)
    if data_match is not None:
        mime = data_match.group("mime") or "application/octet-stream"
        summary = f"[ctxpack:data-uri {mime};base64 ({len(raw_str)} chars)]"
        stats.strings_truncated += 1
        if len(summary) > max_string_chars and max_string_chars >= 16:
            return _truncate_clean_string(summary, max_string_chars)
        return summary

    cur = raw_str
    if redact:
        cur, added_redactions = _redact_string_secrets(cur)
        stats.redaction_count += added_redactions

    if "[REDACTED:" not in cur and _looks_like_raw_base64_blob(cur):
        summary = f"[ctxpack:base64 ({len(raw_str)} chars)]"
        stats.strings_truncated += 1
        if len(summary) > max_string_chars and max_string_chars >= 16:
            return _truncate_clean_string(summary, max_string_chars)
        return summary

    if len(cur) > max_string_chars:
        stats.strings_truncated += 1
        return _truncate_clean_string(cur, max_string_chars)

    return cur


def _compact_scalar(
    val: Any,
    *,
    cfg: JsonLimits,
    redact: bool,
    stats: JsonCompactionStats,
) -> Any:
    """Compact or sanitize a non-container JSON scalar value."""
    if isinstance(val, str):
        return _compact_string(
            val,
            max_string_chars=cfg.max_string_chars,
            redact=redact,
            stats=stats,
        )
    if isinstance(val, float) and not math.isfinite(val):
        # Ensure strict RFC 8259 output validity even if caller passed NaN/Inf floats in Python.
        return str(val)
    return val


def _depth_pruned_sentinel(node: dict[Any, Any] | list[Any]) -> dict[str, str]:
    """Build a valid JSON sentinel summarizing a depth-pruned container subtree."""
    if isinstance(node, dict):
        return {"__ctxpack_max_depth__": f"object({len(node)} keys)"}
    return {"__ctxpack_max_depth__": f"array({len(node)} items)"}


def compact_json_value(
    value: Any,
    limits: JsonLimits | None = None,
    *,
    redact: bool = True,
) -> tuple[Any, JsonCompactionStats]:
    """Iteratively compact an arbitrary parsed JSON value while preserving schema validity."""
    cfg = limits if limits is not None else JsonLimits()
    stats = JsonCompactionStats(observed_depth=_measure_python_value_depth(value))

    if not isinstance(value, (dict, list)):
        return _compact_scalar(value, cfg=cfg, redact=redact, stats=stats), stats

    # Root holder allows completely uniform iterative assignment without recursion.
    root_holder: list[Any] = [None]
    # Stack entries: (target_container, target_key_or_idx, source_container, depth)
    work_stack: list[tuple[Any, Any, dict[Any, Any] | list[Any], int]] = [
        (root_holder, 0, value, 1)
    ]

    while work_stack:
        parent_target, slot_key, node, depth = work_stack.pop()

        if depth > cfg.max_depth:
            stats.depth_pruned += 1
            parent_target[slot_key] = _depth_pruned_sentinel(node)
            continue

        if isinstance(node, list):
            if cfg.collapse_numeric_vectors and _is_numeric_vector(node, cfg.vector_min_len):
                stats.vectors_collapsed += 1
                parent_target[slot_key] = _collapse_vector(node)
                continue

            total_len = len(node)
            truncated = total_len > cfg.max_array_items
            if truncated:
                stats.arrays_truncated += 1
                kept_indices = _select_representative_indices(node, cfg.max_array_items)
                omitted_count = total_len - len(kept_indices)
                schema_fields = 0 if cfg.max_depth <= 0 else min(16, max(0, cfg.max_keys_per_object))
                sentinel: dict[str, Any] | None = {
                    "__ctxpack_truncated_items__": omitted_count,
                    "item_schema": infer_item_schema(
                        node,
                        max_fields=schema_fields,
                        include_indices=kept_indices,
                    ),
                }
            else:
                kept_indices = list(range(total_len))
                sentinel = None

            out_len = len(kept_indices) + (1 if sentinel is not None else 0)
            out_list: list[Any] = [None] * out_len
            if sentinel is not None:
                out_list[-1] = sentinel

            child_frames: list[tuple[Any, Any, dict[Any, Any] | list[Any], int]] = []
            for out_idx, src_idx in enumerate(kept_indices):
                item = node[src_idx]
                if isinstance(item, (dict, list)):
                    child_frames.append((out_list, out_idx, item, depth + 1))
                else:
                    out_list[out_idx] = _compact_scalar(
                        item, cfg=cfg, redact=redact, stats=stats
                    )

            parent_target[slot_key] = out_list
            # Push in reverse order so LIFO stack visits left-to-right deterministically.
            for frame in reversed(child_frames):
                work_stack.append(frame)

        elif isinstance(node, dict):
            total_keys = len(node)
            truncated = total_keys > cfg.max_keys_per_object
            if truncated:
                stats.objects_truncated += 1
                kept_keys = _select_object_keys(node, cfg.max_keys_per_object)
                omitted_keys = total_keys - len(kept_keys)
            else:
                kept_keys = list(node.keys())
                omitted_keys = 0

            out_dict: dict[str, Any] = {}
            child_frames = []
            for orig_k in kept_keys:
                key_str = str(orig_k)
                if redact and len(key_str) >= 8:
                    key_str, key_reds = _redact_string_secrets(key_str)
                    stats.redaction_count += key_reds
                raw_val = node[orig_k]
                if isinstance(raw_val, (dict, list)):
                    # Pre-create key slot to lock exact priority insertion order.
                    out_dict[key_str] = None
                    child_frames.append((out_dict, key_str, raw_val, depth + 1))
                else:
                    out_dict[key_str] = _compact_scalar(
                        raw_val, cfg=cfg, redact=redact, stats=stats
                    )

            if truncated:
                out_dict["__ctxpack_truncated_keys__"] = omitted_keys

            parent_target[slot_key] = out_dict
            for frame in reversed(child_frames):
                work_stack.append(frame)

    return root_holder[0], stats


def _render_json_value(value: Any, indent: int | None) -> str:
    """Serialize a compacted JSON value with strict RFC 8259 validity."""
    if indent is None:
        return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    return json.dumps(value, ensure_ascii=False, allow_nan=False, indent=indent)


def _compact_jsonl_records(
    records: list[Any],
    *,
    cfg: JsonLimits,
    redact: bool,
    raw_observed_depth: int,
    compact_separators: bool,
) -> tuple[str, JsonCompactionStats]:
    """Compact a list of parsed JSONL records into valid newline-delimited JSON."""
    agg_stats = JsonCompactionStats(observed_depth=raw_observed_depth)
    total_records = len(records)

    if total_records > cfg.max_jsonl_records:
        agg_stats.arrays_truncated += 1
        kept_indices = _select_representative_indices(records, cfg.max_jsonl_records)
        omitted_records = total_records - len(kept_indices)
        schema_fields = 0 if cfg.max_depth <= 0 else min(16, max(0, cfg.max_keys_per_object))
        sentinel: dict[str, Any] | None = {
            "__ctxpack_truncated_jsonl_records__": omitted_records,
            "record_schema": infer_item_schema(
                records,
                max_fields=schema_fields,
                include_indices=kept_indices,
            ),
        }
    else:
        kept_indices = list(range(total_records))
        sentinel = None

    seps = (",", ":") if compact_separators else (", ", ": ")
    out_lines: list[str] = []
    for idx in kept_indices:
        comp_rec, rec_stats = compact_json_value(records[idx], limits=cfg, redact=redact)
        agg_stats.arrays_truncated += rec_stats.arrays_truncated
        agg_stats.objects_truncated += rec_stats.objects_truncated
        agg_stats.strings_truncated += rec_stats.strings_truncated
        agg_stats.vectors_collapsed += rec_stats.vectors_collapsed
        agg_stats.depth_pruned += rec_stats.depth_pruned
        agg_stats.redaction_count += rec_stats.redaction_count
        out_lines.append(
            json.dumps(comp_rec, ensure_ascii=False, allow_nan=False, separators=seps)
        )

    if sentinel is not None:
        out_lines.append(
            json.dumps(sentinel, ensure_ascii=False, allow_nan=False, separators=seps)
        )

    return "\n".join(out_lines), agg_stats


def _build_budget_step_down_tiers(
    base: JsonLimits,
    base_indent: int | None,
    observed_depth: int,
    *,
    is_jsonl: bool,
) -> list[tuple[JsonLimits, int | None, bool]]:
    """Generate ordered (JsonLimits, indent, compact_jsonl_seps) tiers for budget fitting.

    Follows strict step-down priority:
    1. Tighter `max_array_items` (and `max_jsonl_records` when `is_jsonl`)
    2. Tighter `max_keys_per_object`
    3. Tighter `max_string_chars`
    4. Tighter `max_depth`
    5. `indent=None` compact separators `(",", ":")`
    6. Ultra-compact floor tiers for small emergency budgets
    """
    tiers: list[tuple[JsonLimits, int | None, bool]] = [(base, base_indent, base_indent is None)]
    cur = base
    cur_indent = base_indent
    compact_seps = base_indent is None

    # 1. Step down max_array_items (and max_jsonl_records for JSONL)
    for arr_cap in (5, 3, 2, 1):
        changed = False
        new_arr = cur.max_array_items
        new_jrec = cur.max_jsonl_records
        if arr_cap < cur.max_array_items:
            new_arr = arr_cap
            changed = True
        if is_jsonl and arr_cap * 2 < cur.max_jsonl_records:
            new_jrec = max(1, arr_cap * 2)
            changed = True
        if changed:
            cur = replace(cur, max_array_items=new_arr, max_jsonl_records=new_jrec)
            tiers.append((cur, cur_indent, compact_seps))

    if is_jsonl and cur.max_jsonl_records > 1:
        cur = replace(cur, max_jsonl_records=1)
        tiers.append((cur, cur_indent, compact_seps))

    # 2. Step down max_keys_per_object
    for key_cap in (40, 20, 10, 5, 3):
        if key_cap < cur.max_keys_per_object:
            cur = replace(cur, max_keys_per_object=key_cap)
            tiers.append((cur, cur_indent, compact_seps))

    # 3. Step down max_string_chars (and tighten vector_min_len to 8)
    for str_cap in (200, 100, 48, 24):
        if str_cap < cur.max_string_chars:
            new_vec_len = min(cur.vector_min_len, 8)
            cur = replace(cur, max_string_chars=str_cap, vector_min_len=new_vec_len)
            tiers.append((cur, cur_indent, compact_seps))

    # 4. Step down max_depth
    effective_depth_ceiling = min(cur.max_depth, max(1, observed_depth))
    for depth_cap in (8, 5, 3, 2, 1):
        if depth_cap < effective_depth_ceiling and depth_cap < cur.max_depth:
            cur = replace(cur, max_depth=depth_cap)
            tiers.append((cur, cur_indent, compact_seps))

    # 5. Switch to indent=None compact separators (",", ":")
    if cur_indent is not None or not compact_seps:
        cur_indent = None
        compact_seps = True
        tiers.append((cur, None, True))

    # 6. Emergency floor tiers for extremely small token budgets
    floor_1 = replace(
        cur,
        max_array_items=1,
        max_jsonl_records=1,
        max_keys_per_object=1,
        max_string_chars=16,
        max_depth=min(cur.max_depth, 1),
    )
    if floor_1 != cur:
        cur = floor_1
        tiers.append((cur, None, True))

    if cur.max_depth > 0:
        cur = replace(cur, max_depth=0)
        tiers.append((cur, None, True))

    return tiers


def compact_json_text(
    text: str,
    *,
    limits: JsonLimits | None = None,
    token_budget: int | None = None,
    is_jsonl: bool = False,
    redact: bool = True,
    indent: int | None = 2,
) -> JsonCompactionResult:
    """Validate and schema-compact raw `.json` or `.jsonl`/`.ndjson` text within `token_budget`."""
    cfg = limits if limits is not None else JsonLimits()
    clean_text = _decode_and_check_bytes(text, cfg.max_bytes)
    original_tokens = estimate_tokens(clean_text, is_code=True)

    if is_jsonl:
        non_empty_lines = [ln.strip() for ln in clean_text.splitlines() if ln.strip()]
        if not non_empty_lines:
            empty_stats = JsonCompactionStats(
                original_tokens=0,
                compacted_tokens=0,
                observed_depth=0,
            )
            return JsonCompactionResult(
                content="",
                is_jsonl=True,
                valid_json=True,
                stats=empty_stats,
            )

        records: list[Any] = []
        max_line_depth = 0
        cumulative_nodes = 0
        per_line_limits = replace(cfg)
        for line in non_empty_lines:
            line_depth, line_nodes = _scan_json_structure_text(
                line,
                max_depth=cfg.max_depth,
                max_total_nodes=cfg.max_total_nodes,
            )
            cumulative_nodes += line_nodes
            if cumulative_nodes > cfg.max_total_nodes:
                raise JsonLimitExceededError(
                    "max_total_nodes", cfg.max_total_nodes, cumulative_nodes
                )
            if line_depth > max_line_depth:
                max_line_depth = line_depth
            records.append(parse_json_bounded(line, limits=per_line_limits))

        tiers = (
            _build_budget_step_down_tiers(cfg, indent, max_line_depth, is_jsonl=True)
            if token_budget is not None
            else [(cfg, indent, indent is None)]
        )

        best_content = ""
        best_stats = JsonCompactionStats(observed_depth=max_line_depth)
        for tier_cfg, _tier_indent, compact_seps in tiers:
            rendered, tier_stats = _compact_jsonl_records(
                records,
                cfg=tier_cfg,
                redact=redact,
                raw_observed_depth=max_line_depth,
                compact_separators=compact_seps,
            )
            comp_tok = estimate_tokens(rendered, is_code=True)
            tier_stats.original_tokens = original_tokens
            tier_stats.compacted_tokens = comp_tok
            best_content = rendered
            best_stats = tier_stats
            if token_budget is None or comp_tok <= token_budget:
                break

        return JsonCompactionResult(
            content=best_content,
            is_jsonl=True,
            valid_json=True,
            stats=best_stats,
        )

    # Standard single-document JSON path
    parsed = parse_json_bounded(clean_text, limits=cfg)
    raw_depth = _measure_python_value_depth(parsed)

    tiers = (
        _build_budget_step_down_tiers(cfg, indent, raw_depth, is_jsonl=False)
        if token_budget is not None
        else [(cfg, indent, indent is None)]
    )

    best_content = ""
    best_stats = JsonCompactionStats(observed_depth=raw_depth)
    for tier_cfg, tier_indent, _compact_seps in tiers:
        compacted_val, tier_stats = compact_json_value(parsed, limits=tier_cfg, redact=redact)
        rendered = _render_json_value(compacted_val, tier_indent)
        comp_tok = estimate_tokens(rendered, is_code=True)
        tier_stats.original_tokens = original_tokens
        tier_stats.compacted_tokens = comp_tok
        tier_stats.observed_depth = raw_depth
        best_content = rendered
        best_stats = tier_stats
        if token_budget is None or comp_tok <= token_budget:
            break

    return JsonCompactionResult(
        content=best_content,
        is_jsonl=False,
        valid_json=True,
        stats=best_stats,
    )


__all__ = [
    "JsonCompactionResult",
    "JsonCompactionStats",
    "JsonLimitExceededError",
    "JsonLimits",
    "LimitKind",
    "PRIORITY_OBJECT_KEYS",
    "compact_json_text",
    "compact_json_value",
    "infer_item_schema",
    "parse_json_bounded",
    "validate_json_structure",
]
