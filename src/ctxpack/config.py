"""Zero-dependency .ctxpack.toml and pyproject.toml configuration & profile loader."""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal, Mapping

from ctxpack.json_limits import JsonLimits

try:
    import tomllib as _stdlib_tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback path
    _stdlib_tomllib = None  # type: ignore[assignment]

ConfigFormat = Literal["markdown", "xml", "json"]

_VALID_FORMATS: frozenset[str] = frozenset({"markdown", "xml", "json"})

_KNOWN_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "budget",
        "model",
        "window",
        "reserve_output",
        "fill_target",
        "format",
        "output_format",
        "skeleton",
        "auto_skeleton",
        "redact",
        "respect_gitignore",
        "smart_rank",
        "kv_cache",
        "kv_cache_order",
        "repo_map",
        "include_repo_map",
        "include",
        "exclude",
        "extend_include",
        "extend_exclude",
        "focus",
        "focus_targets",
        "hops",
        "focus_hops",
        "top",
        "json_limits",
        "http",
    }
)

_KNOWN_JSON_LIMIT_KEYS: frozenset[str] = frozenset(
    {
        "max_bytes",
        "max_depth",
        "max_total_nodes",
        "max_keys_per_object",
        "max_keys",
        "max_array_items",
        "max_items",
        "max_string_chars",
        "max_str",
        "collapse_numeric_vectors",
        "vector_min_len",
        "max_jsonl_records",
    }
)

_KNOWN_HTTP_KEYS: frozenset[str] = frozenset(
    {
        "host",
        "port",
        "max_request_body_bytes",
        "max_body_bytes",
        "max_json_depth",
        "max_json_keys",
        "max_json_array_items",
        "rate_limit_per_minute",
        "rate_limit",
        "rate_limit_burst",
        "max_response_bytes",
        "timeout_sec",
        "timeout",
        "max_redirects",
        "allow_private_net",
        "cors_origins",
    }
)


class ConfigError(ValueError):
    """Raised when a ctxpack TOML configuration file or profile is invalid."""


@dataclass(slots=True, frozen=True)
class HttpConfig:
    """Optional `[http]` configuration settings for `ctxpack serve` and `ctxpack fetch`."""

    host: str | None = None
    port: int | None = None
    max_request_body_bytes: int | None = None
    max_json_depth: int | None = None
    max_json_keys: int | None = None
    max_json_array_items: int | None = None
    rate_limit_per_minute: int | None = None
    rate_limit_burst: int | None = None
    max_response_bytes: int | None = None
    timeout_sec: float | None = None
    max_redirects: int | None = None
    allow_private_net: bool | None = None
    cors_origins: tuple[str, ...] = ()


@dataclass(slots=True, frozen=True)
class CtxpackConfig:
    """Resolved ctxpack configuration merged from base defaults and optional named profile."""

    budget: int | str | None = None
    model: str | None = None
    window: int | str | None = None
    reserve_output: int | str | None = None
    fill_target: float | None = None
    output_format: ConfigFormat | None = None
    skeleton: bool | None = None
    auto_skeleton: bool | None = None
    redact: bool | None = None
    respect_gitignore: bool | None = None
    smart_rank: bool | None = None
    kv_cache: bool | None = None
    repo_map: bool | None = None
    include: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    focus: tuple[str, ...] = ()
    hops: int | None = None
    top: int | None = None
    source_path: Path | None = None
    active_profile: str | None = None
    available_profiles: tuple[str, ...] = ()
    json_limits: JsonLimits | None = None
    http: HttpConfig | None = None


# ---------------------------------------------------------------------------
# Minimal Pure-Stdlib TOML Subset Parser (Python 3.10 fallback + directly testable)
# ---------------------------------------------------------------------------

_INT_RE = re.compile(r"^[+-]?(?:0x[0-9a-fA-F_]+|[0-9][0-9_]*)$")
_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9][0-9_]*\.[0-9_]*(?:[eE][+-]?[0-9_]+)?|[0-9][0-9_]*[eE][+-]?[0-9_]+)$")


def _strip_toml_comment(line: str) -> str:
    """Strip trailing `# ...` comment outside single or double quotes."""
    in_quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_quote == '"' and ch == "\\":
            escaped = True
            continue
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
            continue
        if ch == "#":
            return line[:idx]
    return line


def _unescape_basic_string(inner: str) -> str:
    out: list[str] = []
    i = 0
    n = len(inner)
    escapes = {
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "b": "\b",
        "f": "\f",
        '"': '"',
        "\\": "\\",
    }
    while i < n:
        ch = inner[i]
        if ch == "\\" and i + 1 < n:
            nxt = inner[i + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
                continue
            if nxt == "u" and i + 5 < n:
                out.append(chr(int(inner[i + 2 : i + 6], 16)))
                i += 6
                continue
            if nxt == "U" and i + 9 < n:
                out.append(chr(int(inner[i + 2 : i + 10], 16)))
                i += 10
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_top_level(expr: str, sep: str) -> list[str]:
    """Split expr by sep while ignoring separators inside quotes, brackets, or braces."""
    parts: list[str] = []
    cur: list[str] = []
    in_quote: str | None = None
    escaped = False
    bracket_depth = 0
    brace_depth = 0

    for ch in expr:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if in_quote == '"' and ch == "\\":
            cur.append(ch)
            escaped = True
            continue
        if in_quote is not None:
            cur.append(ch)
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
            cur.append(ch)
            continue
        if ch == "[":
            bracket_depth += 1
            cur.append(ch)
            continue
        if ch == "]":
            bracket_depth -= 1
            cur.append(ch)
            continue
        if ch == "{":
            brace_depth += 1
            cur.append(ch)
            continue
        if ch == "}":
            brace_depth -= 1
            cur.append(ch)
            continue
        if ch == sep and bracket_depth == 0 and brace_depth == 0:
            parts.append("".join(cur))
            cur.clear()
            continue
        cur.append(ch)

    if bracket_depth != 0 or brace_depth != 0 or in_quote is not None:
        raise ConfigError(f"Unbalanced brackets or quotes in TOML expression: {expr!r}")

    parts.append("".join(cur))
    return parts


def _split_dotted_key(raw_key: str) -> list[str]:
    segments = _split_top_level(raw_key.strip(), ".")
    cleaned: list[str] = []
    for seg in segments:
        s = seg.strip()
        if not s:
            raise ConfigError(f"Empty key segment in TOML key: {raw_key!r}")
        if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
            s = _unescape_basic_string(s[1:-1]) if s[0] == '"' else s[1:-1]
        elif not re.fullmatch(r"[A-Za-z0-9_-]+", s):
            raise ConfigError(f"Invalid TOML bare key segment: {s!r}")
        cleaned.append(s)
    return cleaned


def _parse_toml_value(raw_val: str, line_no: int) -> Any:
    val = raw_val.strip()
    if not val:
        raise ConfigError(f"Line {line_no}: Missing TOML value")

    if val.startswith('"""') and val.endswith('"""') and len(val) >= 6:
        inner = val[3:-3]
        if inner.startswith("\n"):
            inner = inner[1:]
        return _unescape_basic_string(inner)

    if val.startswith("'''") and val.endswith("'''") and len(val) >= 6:
        inner = val[3:-3]
        if inner.startswith("\n"):
            inner = inner[1:]
        return inner

    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        return _unescape_basic_string(val[1:-1])

    if val.startswith("'") and val.endswith("'") and len(val) >= 2:
        return val[1:-1]

    if val == "true":
        return True
    if val == "false":
        return False

    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        items: list[Any] = []
        for elem in _split_top_level(inner, ","):
            e_clean = elem.strip()
            if not e_clean:
                continue
            items.append(_parse_toml_value(e_clean, line_no))
        return items

    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        tbl: dict[str, Any] = {}
        if not inner:
            return tbl
        for pair in _split_top_level(inner, ","):
            p_clean = pair.strip()
            if not p_clean:
                continue
            eq_idx = _find_top_level_equals(p_clean)
            if eq_idx == -1:
                raise ConfigError(f"Line {line_no}: Invalid inline table entry {p_clean!r}")
            k_segs = _split_dotted_key(p_clean[:eq_idx])
            v_parsed = _parse_toml_value(p_clean[eq_idx + 1 :], line_no)
            _assign_nested(tbl, k_segs, v_parsed, line_no)
        return tbl

    if _INT_RE.match(val):
        clean_num = val.replace("_", "")
        base = 16 if clean_num.lower().lstrip("+-").startswith("0x") else 10
        return int(clean_num, base)

    if _FLOAT_RE.match(val):
        return float(val.replace("_", ""))

    raise ConfigError(f"Line {line_no}: Unsupported or malformed TOML value {val!r}")


def _find_top_level_equals(line: str) -> int:
    in_quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_quote == '"' and ch == "\\":
            escaped = True
            continue
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
            continue
        if ch == "=":
            return idx
    return -1


def _assign_nested(target: dict[str, Any], keys: list[str], value: Any, line_no: int) -> None:
    cur = target
    for k in keys[:-1]:
        existing = cur.get(k)
        if existing is None:
            nxt: dict[str, Any] = {}
            cur[k] = nxt
            cur = nxt
        elif isinstance(existing, dict):
            cur = existing
        else:
            raise ConfigError(f"Line {line_no}: Key {k!r} conflicts with scalar value")
    leaf = keys[-1]
    if leaf in cur:
        raise ConfigError(f"Line {line_no}: Duplicate TOML key {leaf!r}")
    cur[leaf] = value


def _expression_complete(rhs: str) -> bool:
    """Check whether multi-line brackets, braces, or triple-quoted strings are closed."""
    stripped = rhs.lstrip()
    for triple in ('"""', "'''"):
        if stripped.startswith(triple):
            return len(stripped) >= 6 and stripped.rstrip().endswith(triple)

    in_quote: str | None = None
    escaped = False
    brackets = 0
    braces = 0
    for ch in rhs:
        if escaped:
            escaped = False
            continue
        if in_quote == '"' and ch == "\\":
            escaped = True
            continue
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
            continue
        if ch == "[":
            brackets += 1
        elif ch == "]":
            brackets -= 1
        elif ch == "{":
            braces += 1
        elif ch == "}":
            braces -= 1
    return in_quote is None and brackets <= 0 and braces <= 0


def _parse_toml_fallback(text: str) -> dict[str, Any]:
    """Parse a clean TOML subset using only Python built-ins (for Python 3.10)."""
    cleaned = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    root: dict[str, Any] = {}
    current_table = root

    lines = cleaned.split("\n")
    idx = 0
    n = len(lines)

    while idx < n:
        line_no = idx + 1
        raw = lines[idx]
        # Preserve raw line if we need multi-line triple-quoted strings, otherwise strip comments
        no_comment = _strip_toml_comment(raw).strip()
        if not no_comment:
            idx += 1
            continue

        if no_comment.startswith("[[") and no_comment.endswith("]]"):
            header_key = no_comment[2:-2].strip()
            segs = _split_dotted_key(header_key)
            cur = root
            for k in segs[:-1]:
                slot = cur.setdefault(k, {})
                if not isinstance(slot, dict):
                    raise ConfigError(f"Line {line_no}: Invalid table parent {k!r}")
                cur = slot
            arr = cur.setdefault(segs[-1], [])
            if not isinstance(arr, list):
                raise ConfigError(f"Line {line_no}: Expected array of tables for {segs[-1]!r}")
            new_tbl: dict[str, Any] = {}
            arr.append(new_tbl)
            current_table = new_tbl
            idx += 1
            continue

        if no_comment.startswith("[") and no_comment.endswith("]"):
            header_key = no_comment[1:-1].strip()
            segs = _split_dotted_key(header_key)
            cur = root
            for k in segs:
                existing = cur.get(k)
                if existing is None:
                    nxt: dict[str, Any] = {}
                    cur[k] = nxt
                    cur = nxt
                elif isinstance(existing, dict):
                    cur = existing
                else:
                    raise ConfigError(f"Line {line_no}: Table {k!r} conflicts with non-table")
            current_table = cur
            idx += 1
            continue

        eq_pos = _find_top_level_equals(no_comment)
        if eq_pos == -1:
            raise ConfigError(f"Line {line_no}: Expected 'key = value' or '[table]', got {no_comment!r}")

        key_part = no_comment[:eq_pos].strip()
        # Check raw line after '=' in case of multi-line """...""" containing '#'
        raw_eq = _find_top_level_equals(raw)
        raw_rhs = raw[raw_eq + 1 :].lstrip() if raw_eq != -1 else no_comment[eq_pos + 1 :].lstrip()

        if raw_rhs.startswith(('"""', "'''")):
            acc = [raw_rhs]
            while not _expression_complete("\n".join(acc)):
                idx += 1
                if idx >= n:
                    raise ConfigError(f"Line {line_no}: Unterminated multiline string")
                acc.append(lines[idx])
            rhs_final = _strip_toml_comment(acc[-1]) if not acc[-1].rstrip().endswith(('"""', "'''")) else "\n".join(acc)
            if len(acc) > 1:
                rhs_final = "\n".join(acc)
        else:
            acc = [no_comment[eq_pos + 1 :]]
            while not _expression_complete("\n".join(acc)):
                idx += 1
                if idx >= n:
                    raise ConfigError(f"Line {line_no}: Unterminated multiline array or inline table")
                acc.append(_strip_toml_comment(lines[idx]))
            rhs_final = "\n".join(acc)

        key_segs = _split_dotted_key(key_part)
        parsed_val = _parse_toml_value(rhs_final, line_no)
        _assign_nested(current_table, key_segs, parsed_val, line_no)
        idx += 1

    return root


def parse_toml_text(text: str, *, force_fallback: bool = False) -> dict[str, Any]:
    """Parse TOML text using stdlib tomllib (Python 3.11+) or pure-stdlib fallback (3.10)."""
    cleaned = text.lstrip("\ufeff")
    if _stdlib_tomllib is not None and not force_fallback:
        try:
            return _stdlib_tomllib.loads(cleaned)
        except _stdlib_tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"Invalid TOML syntax: {exc}") from exc
    return _parse_toml_fallback(cleaned)


# ---------------------------------------------------------------------------
# Schema Validation, Discovery & Profile Resolution
# ---------------------------------------------------------------------------


def _expect_bool(val: Any, key: str) -> bool:
    if not isinstance(val, bool):
        raise ConfigError(f"Configuration key {key!r} must be a boolean, got {type(val).__name__}")
    return val


def _expect_int(val: Any, key: str, *, min_value: int = 1) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ConfigError(f"Configuration key {key!r} must be an integer, got {type(val).__name__}")
    if val < min_value:
        raise ConfigError(f"Configuration key {key!r} must be >= {min_value}, got {val}")
    return val


def _expect_token_spec(val: Any, key: str) -> int | str:
    if isinstance(val, bool):
        raise ConfigError(f"Configuration key {key!r} must be an integer or token shorthand string")
    if isinstance(val, int):
        if val <= 0:
            raise ConfigError(f"Configuration key {key!r} must be positive, got {val}")
        return val
    if isinstance(val, str):
        s = val.strip()
        if not s:
            raise ConfigError(f"Configuration key {key!r} cannot be empty")
        return s
    raise ConfigError(f"Configuration key {key!r} must be an integer or string, got {type(val).__name__}")


def _expect_str_tuple(val: Any, key: str) -> tuple[str, ...]:
    if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
        raise ConfigError(f"Configuration key {key!r} must be an array of strings")
    return tuple(x.strip() for x in val if x.strip())


def _apply_section_mapping(base: CtxpackConfig, section: Mapping[str, Any]) -> CtxpackConfig:
    """Validate and overlay a TOML dictionary onto an immutable CtxpackConfig."""
    unknown = set(section.keys()) - _KNOWN_CONFIG_KEYS
    if unknown:
        bad_list = ", ".join(sorted(unknown))
        raise ConfigError(f"Unknown ctxpack configuration key(s): {bad_list}")

    updates: dict[str, Any] = {}

    if "budget" in section:
        updates["budget"] = _expect_token_spec(section["budget"], "budget")

    if "model" in section:
        m = section["model"]
        if not isinstance(m, str) or not m.strip():
            raise ConfigError("Configuration key 'model' must be a non-empty string")
        updates["model"] = m.strip()

    if "window" in section:
        updates["window"] = _expect_token_spec(section["window"], "window")

    if "reserve_output" in section:
        updates["reserve_output"] = _expect_token_spec(section["reserve_output"], "reserve_output")

    if "fill_target" in section:
        ft = section["fill_target"]
        if isinstance(ft, bool) or not isinstance(ft, (int, float)):
            raise ConfigError("Configuration key 'fill_target' must be a number in (0.0, 1.0]")
        ft_float = float(ft)
        if ft_float <= 0.0 or ft_float > 1.0:
            raise ConfigError(f"Configuration key 'fill_target' must be in (0.0, 1.0], got {ft_float}")
        updates["fill_target"] = ft_float

    fmt_raw = section.get("output_format", section.get("format"))
    if fmt_raw is not None:
        if not isinstance(fmt_raw, str) or fmt_raw.lower() not in _VALID_FORMATS:
            raise ConfigError(
                f"Configuration key 'format' must be one of markdown, xml, json (got {fmt_raw!r})"
            )
        updates["output_format"] = fmt_raw.lower()

    if "skeleton" in section:
        updates["skeleton"] = _expect_bool(section["skeleton"], "skeleton")
    if "auto_skeleton" in section:
        updates["auto_skeleton"] = _expect_bool(section["auto_skeleton"], "auto_skeleton")
    if "redact" in section:
        updates["redact"] = _expect_bool(section["redact"], "redact")
    if "respect_gitignore" in section:
        updates["respect_gitignore"] = _expect_bool(
            section["respect_gitignore"], "respect_gitignore"
        )
    if "smart_rank" in section:
        updates["smart_rank"] = _expect_bool(section["smart_rank"], "smart_rank")

    if "kv_cache" in section or "kv_cache_order" in section:
        key_used = "kv_cache" if "kv_cache" in section else "kv_cache_order"
        updates["kv_cache"] = _expect_bool(section[key_used], key_used)

    if "repo_map" in section or "include_repo_map" in section:
        key_used = "repo_map" if "repo_map" in section else "include_repo_map"
        updates["repo_map"] = _expect_bool(section[key_used], key_used)

    inc = base.include
    if "include" in section:
        inc = _expect_str_tuple(section["include"], "include")
    if "extend_include" in section:
        inc = inc + _expect_str_tuple(section["extend_include"], "extend_include")
    if inc != base.include:
        updates["include"] = inc

    exc = base.exclude
    if "exclude" in section:
        exc = _expect_str_tuple(section["exclude"], "exclude")
    if "extend_exclude" in section:
        exc = exc + _expect_str_tuple(section["extend_exclude"], "extend_exclude")
    if exc != base.exclude:
        updates["exclude"] = exc

    if "focus" in section or "focus_targets" in section:
        key_used = "focus" if "focus" in section else "focus_targets"
        updates["focus"] = _expect_str_tuple(section[key_used], key_used)

    if "hops" in section or "focus_hops" in section:
        key_used = "hops" if "hops" in section else "focus_hops"
        updates["hops"] = _expect_int(section[key_used], key_used, min_value=0)

    if "top" in section:
        updates["top"] = _expect_int(section["top"], "top", min_value=1)

    if "json_limits" in section:
        raw_jl = section["json_limits"]
        if not isinstance(raw_jl, Mapping):
            raise ConfigError("Configuration section 'json_limits' must be a TOML table")
        updates["json_limits"] = _parse_json_limits_table(base.json_limits, raw_jl)

    if "http" in section:
        raw_http = section["http"]
        if not isinstance(raw_http, Mapping):
            raise ConfigError("Configuration section 'http' must be a TOML table")
        updates["http"] = _parse_http_table(base.http, raw_http)

    merged = replace(base, **updates)
    if merged.skeleton is True and merged.auto_skeleton is True:
        raise ConfigError("Cannot set both 'skeleton = true' and 'auto_skeleton = true'")
    return merged


def _parse_size_or_int(val: Any, key: str, *, min_value: int = 1) -> int:
    if isinstance(val, bool):
        raise ConfigError(f"Configuration key {key!r} must be an integer or byte/token shorthand")
    if isinstance(val, int):
        if val < min_value:
            raise ConfigError(f"Configuration key {key!r} must be >= {min_value}, got {val}")
        return val
    if isinstance(val, str):
        from ctxpack.models import parse_token_spec

        try:
            parsed = parse_token_spec(val)
        except ValueError as exc:
            raise ConfigError(f"Invalid shorthand for {key!r}: {exc}") from exc
        if parsed < min_value:
            raise ConfigError(f"Configuration key {key!r} must be >= {min_value}, got {parsed}")
        return parsed
    raise ConfigError(f"Configuration key {key!r} must be an integer, got {type(val).__name__}")


def _parse_json_limits_table(
    existing: JsonLimits | None,
    tbl: Mapping[str, Any],
) -> JsonLimits:
    unknown = set(tbl.keys()) - _KNOWN_JSON_LIMIT_KEYS
    if unknown:
        raise ConfigError(
            f"Unknown key(s) in [json_limits]: {', '.join(sorted(unknown))}"
        )
    cur = existing if existing is not None else JsonLimits()
    kw: dict[str, Any] = {}
    if "max_bytes" in tbl:
        kw["max_bytes"] = _parse_size_or_int(tbl["max_bytes"], "json_limits.max_bytes", min_value=64)
    if "max_depth" in tbl:
        kw["max_depth"] = _expect_int(tbl["max_depth"], "json_limits.max_depth", min_value=1)
    if "max_total_nodes" in tbl:
        kw["max_total_nodes"] = _parse_size_or_int(
            tbl["max_total_nodes"], "json_limits.max_total_nodes", min_value=1
        )
    if "max_keys_per_object" in tbl or "max_keys" in tbl:
        k_key = "max_keys_per_object" if "max_keys_per_object" in tbl else "max_keys"
        kw["max_keys_per_object"] = _expect_int(tbl[k_key], f"json_limits.{k_key}", min_value=1)
    if "max_array_items" in tbl or "max_items" in tbl:
        i_key = "max_array_items" if "max_array_items" in tbl else "max_items"
        kw["max_array_items"] = _expect_int(tbl[i_key], f"json_limits.{i_key}", min_value=1)
    if "max_string_chars" in tbl or "max_str" in tbl:
        s_key = "max_string_chars" if "max_string_chars" in tbl else "max_str"
        kw["max_string_chars"] = _expect_int(tbl[s_key], f"json_limits.{s_key}", min_value=8)
    if "collapse_numeric_vectors" in tbl:
        kw["collapse_numeric_vectors"] = _expect_bool(
            tbl["collapse_numeric_vectors"], "json_limits.collapse_numeric_vectors"
        )
    if "vector_min_len" in tbl:
        kw["vector_min_len"] = _expect_int(
            tbl["vector_min_len"], "json_limits.vector_min_len", min_value=4
        )
    if "max_jsonl_records" in tbl:
        kw["max_jsonl_records"] = _expect_int(
            tbl["max_jsonl_records"], "json_limits.max_jsonl_records", min_value=1
        )
    return replace(cur, **kw)


def _parse_http_table(
    existing: HttpConfig | None,
    tbl: Mapping[str, Any],
) -> HttpConfig:
    unknown = set(tbl.keys()) - _KNOWN_HTTP_KEYS
    if unknown:
        raise ConfigError(f"Unknown key(s) in [http]: {', '.join(sorted(unknown))}")
    cur = existing if existing is not None else HttpConfig()
    kw: dict[str, Any] = {}
    if "host" in tbl:
        h = tbl["host"]
        if not isinstance(h, str) or not h.strip():
            raise ConfigError("Configuration key 'http.host' must be a non-empty string")
        kw["host"] = h.strip()
    if "port" in tbl:
        p = _expect_int(tbl["port"], "http.port", min_value=0)
        if p > 65535:
            raise ConfigError(f"Configuration key 'http.port' must be <= 65535, got {p}")
        kw["port"] = p
    if "max_request_body_bytes" in tbl or "max_body_bytes" in tbl:
        b_key = "max_request_body_bytes" if "max_request_body_bytes" in tbl else "max_body_bytes"
        kw["max_request_body_bytes"] = _parse_size_or_int(tbl[b_key], f"http.{b_key}", min_value=64)
    if "max_json_depth" in tbl:
        kw["max_json_depth"] = _expect_int(tbl["max_json_depth"], "http.max_json_depth", min_value=1)
    if "max_json_keys" in tbl:
        kw["max_json_keys"] = _expect_int(tbl["max_json_keys"], "http.max_json_keys", min_value=1)
    if "max_json_array_items" in tbl:
        kw["max_json_array_items"] = _expect_int(
            tbl["max_json_array_items"], "http.max_json_array_items", min_value=1
        )
    if "rate_limit_per_minute" in tbl or "rate_limit" in tbl:
        r_key = "rate_limit_per_minute" if "rate_limit_per_minute" in tbl else "rate_limit"
        kw["rate_limit_per_minute"] = _expect_int(tbl[r_key], f"http.{r_key}", min_value=1)
    if "rate_limit_burst" in tbl:
        kw["rate_limit_burst"] = _expect_int(
            tbl["rate_limit_burst"], "http.rate_limit_burst", min_value=1
        )
    if "max_response_bytes" in tbl:
        kw["max_response_bytes"] = _parse_size_or_int(
            tbl["max_response_bytes"], "http.max_response_bytes", min_value=64
        )
    if "timeout_sec" in tbl or "timeout" in tbl:
        t_key = "timeout_sec" if "timeout_sec" in tbl else "timeout"
        tv = tbl[t_key]
        if isinstance(tv, bool) or not isinstance(tv, (int, float)) or float(tv) <= 0.0:
            raise ConfigError(f"Configuration key 'http.{t_key}' must be a positive number")
        kw["timeout_sec"] = float(tv)
    if "max_redirects" in tbl:
        kw["max_redirects"] = _expect_int(tbl["max_redirects"], "http.max_redirects", min_value=0)
    if "allow_private_net" in tbl:
        kw["allow_private_net"] = _expect_bool(
            tbl["allow_private_net"], "http.allow_private_net"
        )
    if "cors_origins" in tbl:
        kw["cors_origins"] = _expect_str_tuple(tbl["cors_origins"], "http.cors_origins")
    return replace(cur, **kw)


def _extract_root_and_profiles(
    parsed: Mapping[str, Any],
    *,
    is_pyproject: bool,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]], bool]:
    """Return (base_settings, profiles_map, has_ctxpack_config)."""
    if is_pyproject:
        tool_tbl = parsed.get("tool")
        if not isinstance(tool_tbl, Mapping) or "ctxpack" not in tool_tbl:
            return {}, {}, False
        raw_root = tool_tbl["ctxpack"]
        if not isinstance(raw_root, Mapping):
            raise ConfigError("[tool.ctxpack] in pyproject.toml must be a TOML table")
    else:
        # Allow `.ctxpack.toml` to either place keys at top-level or under `[tool.ctxpack]`
        tool_tbl = parsed.get("tool")
        if (
            isinstance(tool_tbl, Mapping)
            and isinstance(tool_tbl.get("ctxpack"), Mapping)
            and set(parsed.keys()) == {"tool"}
        ):
            raw_root = tool_tbl["ctxpack"]
        else:
            raw_root = parsed

    base_settings: dict[str, Any] = {}
    profiles_map: dict[str, dict[str, Any]] = {}

    for k, v in raw_root.items():
        if k == "profiles":
            if not isinstance(v, Mapping):
                raise ConfigError("'profiles' must be a table of named profile tables")
            for prof_name, prof_tbl in v.items():
                if not isinstance(prof_tbl, Mapping):
                    raise ConfigError(f"Profile {prof_name!r} must be a TOML table")
                profiles_map[str(prof_name)] = dict(prof_tbl)
        elif k in ("defaults", "bundle") and isinstance(v, Mapping):
            for sub_k, sub_v in v.items():
                base_settings[sub_k] = sub_v
        else:
            base_settings[k] = v

    return base_settings, profiles_map, True


def discover_config_file(start_path: str | Path = ".") -> Path | None:
    """Locate `.ctxpack.toml`, `ctxpack.toml`, or a `[tool.ctxpack]`-enabled `pyproject.toml`."""
    resolved = Path(start_path).resolve()
    search_dir = resolved if resolved.is_dir() else resolved.parent

    for directory in (search_dir, *search_dir.parents):
        for candidate_name in (".ctxpack.toml", "ctxpack.toml"):
            candidate = directory / candidate_name
            if candidate.is_file():
                return candidate

        pyproject = directory / "pyproject.toml"
        if pyproject.is_file():
            try:
                parsed = parse_toml_text(pyproject.read_text(encoding="utf-8-sig"))
            except (OSError, ConfigError):
                continue
            _base, _profs, present = _extract_root_and_profiles(parsed, is_pyproject=True)
            if present:
                return pyproject

    return None


def load_config_from_text(
    toml_text: str,
    *,
    is_pyproject: bool = False,
    profile: str | None = None,
    source_path: Path | None = None,
    force_fallback_parser: bool = False,
) -> CtxpackConfig:
    """Parse and validate a CtxpackConfig directly from TOML text."""
    parsed = parse_toml_text(toml_text, force_fallback=force_fallback_parser)
    base_dict, profiles_map, present = _extract_root_and_profiles(
        parsed, is_pyproject=is_pyproject
    )

    avail = tuple(sorted(profiles_map.keys()))
    if not present:
        if profile is not None:
            raise ConfigError(
                f"Profile {profile!r} requested, but no [tool.ctxpack] configuration was found"
            )
        return CtxpackConfig(source_path=source_path, available_profiles=())

    cfg = CtxpackConfig(
        source_path=source_path,
        active_profile=profile,
        available_profiles=avail,
    )
    cfg = _apply_section_mapping(cfg, base_dict)

    if profile is not None:
        if profile not in profiles_map:
            known = ", ".join(avail) if avail else "(none defined)"
            raise ConfigError(
                f"Unknown ctxpack profile {profile!r}. Available profiles: {known}"
            )
        # If base config set skeleton/auto_skeleton and profile flips the opposite mode to True,
        # clear the conflicting base boolean automatically before applying the profile overlay.
        prof_section = profiles_map[profile]
        if prof_section.get("skeleton") is True and "auto_skeleton" not in prof_section:
            cfg = replace(cfg, auto_skeleton=False if cfg.auto_skeleton else cfg.auto_skeleton)
        elif prof_section.get("auto_skeleton") is True and "skeleton" not in prof_section:
            cfg = replace(cfg, skeleton=False if cfg.skeleton else cfg.skeleton)

        cfg = _apply_section_mapping(cfg, prof_section)

    return cfg


def load_config(
    start_path: str | Path = ".",
    *,
    config_path: str | Path | None = None,
    profile: str | None = None,
) -> CtxpackConfig:
    """Load ctxpack configuration from an explicit TOML file or auto-discovered project config."""
    if config_path is not None:
        resolved_cfg = Path(config_path).resolve()
        if not resolved_cfg.is_file():
            raise FileNotFoundError(f"Configuration file does not exist: {config_path}")
        is_pyproject = resolved_cfg.name.lower() == "pyproject.toml"
        raw_text = resolved_cfg.read_text(encoding="utf-8-sig")
        return load_config_from_text(
            raw_text,
            is_pyproject=is_pyproject,
            profile=profile,
            source_path=resolved_cfg,
        )

    discovered = discover_config_file(start_path)
    if discovered is None:
        if profile is not None:
            raise ConfigError(
                f"Profile {profile!r} requested, but no .ctxpack.toml or [tool.ctxpack] was found"
            )
        return CtxpackConfig()

    is_pyproject = discovered.name.lower() == "pyproject.toml"
    raw_text = discovered.read_text(encoding="utf-8-sig")
    return load_config_from_text(
        raw_text,
        is_pyproject=is_pyproject,
        profile=profile,
        source_path=discovered,
    )
