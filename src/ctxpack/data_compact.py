"""Schema-preserving structured data compactor for CSV/TSV tables, SQL dumps, and YAML sequences."""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass
from typing import Literal, Sequence

from ctxpack.redactor import redact_secrets
from ctxpack.tokenizer import estimate_file_tokens, estimate_tokens

DataFormat = Literal["csv", "tsv", "sql", "yaml"]

__all__ = [
    "DataCompactionResult",
    "DataFormat",
    "DataLimits",
    "compact_structured_data",
    "detect_data_format",
    "supports_data_compaction",
]

_FORMAT_BY_EXTENSION: dict[str, DataFormat] = {
    ".csv": "csv",
    ".tsv": "tsv",
    ".sql": "sql",
    ".yaml": "yaml",
    ".yml": "yaml",
}

_FORMAT_BY_LANGUAGE: dict[str, DataFormat] = {
    "csv": "csv",
    "tsv": "tsv",
    "sql": "sql",
    "yaml": "yaml",
    "yml": "yaml",
}

_INT_RE = re.compile(r"^[+-]?(?:0|[1-9]\d*)$")
_FLOAT_RE = re.compile(
    r"^[+-]?(?:(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?|\d+[eE][+-]?\d+)$"
)
_ISO_DATE_RE = re.compile(
    r"^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])"
    r"(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$"
)
_BOOL_LITERALS: frozenset[str] = frozenset({"true", "false"})
_NULL_LITERALS: frozenset[str] = frozenset({"", "null", "none", "na", "n/a", "nan"})

_SQL_COPY_HEADER_RE = re.compile(
    r"^[ \t]*COPY\b[^;\n]*\bFROM[ \t]+stdin[ \t]*;[ \t]*(?:--.*)?$",
    re.IGNORECASE,
)
_SQL_COPY_END_RE = re.compile(r"^[ \t]*\\\.[ \t]*$")
_SQL_INSERT_HEAD_RE = re.compile(
    r"^\s*INSERT\s+(?:IGNORE\s+|OR\s+[A-Za-z]+\s+)?INTO\s+(?P<table>(?:\"[^\"]+\"|`[^`]+`|\[[^\]]+\]|[A-Za-z0-9_.])+)",
    re.IGNORECASE,
)
_DOLLAR_TAG_RE = re.compile(r"^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")

_YAML_BLOCK_SCALAR_RE = re.compile(r":\s*[|>][+-]?\d*\s*(?:#.*)?$")
_CSV_TAIL_ROWS = 2


@dataclass(slots=True, frozen=True)
class DataLimits:
    """Bounds for compacting tabular CSV/TSV files, SQL bulk dumps, and YAML sequences."""

    max_rows: int = 12
    max_columns: int = 32
    max_cell_chars: int = 160
    max_yaml_list_items: int = 10
    max_sql_insert_rows: int = 3

    def __post_init__(self) -> None:
        for field_name in (
            "max_rows",
            "max_columns",
            "max_cell_chars",
            "max_yaml_list_items",
            "max_sql_insert_rows",
        ):
            val = getattr(self, field_name)
            if isinstance(val, bool) or not isinstance(val, int) or val < 1:
                raise ValueError(f"DataLimits.{field_name} must be a positive integer, got {val!r}")


@dataclass(slots=True)
class DataCompactionResult:
    """Compacted structured data payload together with token savings telemetry."""

    content: str
    data_format: str
    supported: bool
    original_tokens: int
    compacted_tokens: int

    @property
    def saved_tokens(self) -> int:
        """Number of tokens saved by structured data compaction."""
        return max(0, self.original_tokens - self.compacted_tokens)

    @property
    def compression_ratio(self) -> float:
        """Fraction of tokens removed (0.0 to 1.0)."""
        if self.original_tokens <= 0:
            return 0.0
        return max(0.0, 1.0 - (self.compacted_tokens / self.original_tokens))


def detect_data_format(
    file_path: str = "",
    language: str | None = None,
) -> DataFormat | None:
    """Detect canonical structured data format (`csv`, `tsv`, `sql`, `yaml`) or return None."""
    for candidate in (file_path, language or ""):
        raw = candidate.strip()
        if not raw:
            continue
        lower = raw.lower().replace("\\", "/")
        if lower in _FORMAT_BY_LANGUAGE:
            return _FORMAT_BY_LANGUAGE[lower]
        if lower in _FORMAT_BY_EXTENSION:
            return _FORMAT_BY_EXTENSION[lower]
        name = lower.rsplit("/", 1)[-1]
        dot_idx = name.rfind(".")
        if dot_idx != -1:
            ext = name[dot_idx:]
            if ext in _FORMAT_BY_EXTENSION:
                return _FORMAT_BY_EXTENSION[ext]
    return None


def supports_data_compaction(language_or_path: str) -> bool:
    """Return True if `language_or_path` is a supported structured data format (CSV/TSV/SQL/YAML)."""
    return detect_data_format(file_path=language_or_path, language=language_or_path) is not None


# ---------------------------------------------------------------------------
# CSV / TSV Table & Schema Compactor
# ---------------------------------------------------------------------------


def _classify_scalar_cell(raw_value: str) -> str:
    val = raw_value.strip()
    lower = val.lower()
    if lower in _NULL_LITERALS:
        return "empty"
    if lower in _BOOL_LITERALS:
        return "bool"
    if _INT_RE.match(val) is not None:
        return "int"
    if _FLOAT_RE.match(val) is not None:
        return "float"
    if _ISO_DATE_RE.match(val) is not None:
        return "iso-date"
    return "string"


def _infer_column_type(values: Sequence[str]) -> tuple[str, int]:
    """Infer `(col_type, non_null_count)` across column cell values."""
    seen_types: set[str] = set()
    non_null = 0
    for raw in values:
        kind = _classify_scalar_cell(raw)
        if kind == "empty":
            continue
        non_null += 1
        seen_types.add(kind)

    if non_null == 0:
        return "empty", 0
    if len(seen_types) == 1:
        return next(iter(seen_types)), non_null
    if seen_types <= {"int", "float"}:
        return "float", non_null
    return "string", non_null


def _truncate_cell(value: str, max_chars: int) -> tuple[str, bool]:
    if len(value) <= max_chars:
        return value, False
    if max_chars <= 3:
        return value[:max_chars], True
    return value[: max_chars - 3] + "...", True


def _serialize_delimited_rows(rows: Sequence[Sequence[str]], delimiter: str) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=delimiter, lineterminator="\n")
    for r in rows:
        writer.writerow(r)
    return buf.getvalue()


def _compact_delimited_table(text: str, *, delimiter: str, limits: DataLimits) -> str:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    try:
        parsed_rows = list(csv.reader(io.StringIO(normalized), delimiter=delimiter))
    except csv.Error:
        raw_lines = normalized.splitlines()
        if len(raw_lines) <= limits.max_rows + _CSV_TAIL_ROWS + 1:
            return text
        header = raw_lines[0]
        data_lines = raw_lines[1:]
        omitted = len(data_lines) - limits.max_rows - _CSV_TAIL_ROWS
        kept = [
            header,
            *data_lines[: limits.max_rows],
            f"# [ctxpack: omitted {omitted} rows of {len(data_lines)} total]",
            *data_lines[-_CSV_TAIL_ROWS:],
        ]
        return "\n".join(kept) + "\n"

    # Drop purely empty rows (such as trailing blank newline rows)
    non_empty_rows = [row for row in parsed_rows if any(cell != "" for cell in row) or len(row) > 1]
    if not non_empty_rows:
        return text

    header_raw = non_empty_rows[0]
    data_rows = non_empty_rows[1:]
    total_rows = len(data_rows)
    total_cols = max((len(r) for r in non_empty_rows), default=len(header_raw))
    shown_cols = min(total_cols, limits.max_columns)

    any_col_truncated = total_cols > limits.max_columns
    any_row_omitted = total_rows > limits.max_rows + _CSV_TAIL_ROWS

    # Infer schema across data rows for each displayed column
    schema_parts: list[str] = []
    for col_idx in range(shown_cols):
        raw_col_name = header_raw[col_idx].strip() if col_idx < len(header_raw) else ""
        col_name = raw_col_name or f"col_{col_idx + 1}"
        col_name_short, _ = _truncate_cell(col_name, 48)
        col_vals = [r[col_idx] if col_idx < len(r) else "" for r in data_rows]
        col_type, non_null = _infer_column_type(col_vals)
        schema_parts.append(f"{col_name_short}: {col_type} ({non_null} non-null)")

    if any_col_truncated:
        schema_parts.append(f"... (+{total_cols - shown_cols} omitted columns)")

    def _prepare_row(row: Sequence[str]) -> tuple[list[str], bool]:
        trimmed: list[str] = []
        cell_cut = len(row) > shown_cols
        for cell in row[:shown_cols]:
            short_cell, was_cut = _truncate_cell(cell, limits.max_cell_chars)
            if was_cut:
                cell_cut = True
            trimmed.append(short_cell)
        return trimmed, cell_cut

    prep_header, header_cut = _prepare_row(header_raw)

    if not any_row_omitted:
        prep_data: list[list[str]] = []
        any_cell_cut = header_cut or any_col_truncated
        for r in data_rows:
            pr, cut = _prepare_row(r)
            if cut:
                any_cell_cut = True
            prep_data.append(pr)
        if not any_cell_cut:
            return text
        schema_line = f"# [ctxpack schema ({total_rows} rows, {total_cols} cols): {', '.join(schema_parts)}]\n"
        return schema_line + _serialize_delimited_rows([prep_header, *prep_data], delimiter)

    head_rows = [_prepare_row(r)[0] for r in data_rows[: limits.max_rows]]
    tail_rows = [_prepare_row(r)[0] for r in data_rows[-_CSV_TAIL_ROWS:]]
    omitted_count = total_rows - limits.max_rows - _CSV_TAIL_ROWS

    schema_comment = (
        f"# [ctxpack schema ({total_rows} rows, {total_cols} cols): {', '.join(schema_parts)}]\n"
    )
    head_block = _serialize_delimited_rows([prep_header, *head_rows], delimiter)
    omitted_comment = f"# [ctxpack: omitted {omitted_count} rows of {total_rows} total]\n"
    tail_block = _serialize_delimited_rows(tail_rows, delimiter)
    return schema_comment + head_block + omitted_comment + tail_block


# ---------------------------------------------------------------------------
# SQL Dump Compactor (Preserves 100% DDL; compacts INSERT VALUES & COPY blocks)
# ---------------------------------------------------------------------------


def _advance_sql_literal_or_comment(src: str, idx: int) -> int:
    """If `src[idx]` starts a SQL string, identifier quote, dollar quote, or comment, return index past it."""
    n = len(src)
    ch = src[idx]

    # Line comment `-- ...`
    if ch == "-" and idx + 1 < n and src[idx + 1] == "-":
        nl = src.find("\n", idx + 2)
        return n if nl == -1 else nl + 1

    # Block comment `/* ... */`
    if ch == "/" and idx + 1 < n and src[idx + 1] == "*":
        end_blk = src.find("*/", idx + 2)
        return n if end_blk == -1 else end_blk + 2

    # Single-quoted, double-quoted, or backtick-quoted SQL string/identifier
    if ch in ("'", '"', "`"):
        quote = ch
        j = idx + 1
        while j < n:
            c2 = src[j]
            if c2 == "\\" and quote in ("'", '"'):
                j += 2
                continue
            if c2 == quote:
                # Doubled quote escape (`'it''s'` or `"a""b"`)
                if j + 1 < n and src[j + 1] == quote:
                    j += 2
                    continue
                return j + 1
            j += 1
        return n

    # PostgreSQL dollar-quoted literal `$$...$$` or `$tag$...$tag$`
    if ch == "$":
        m = _DOLLAR_TAG_RE.match(src[idx:])
        if m is not None:
            tag = m.group(0)
            end_tag = src.find(tag, idx + len(tag))
            return n if end_tag == -1 else end_tag + len(tag)

    return idx


def _find_values_keyword_outside_quotes(stmt: str) -> tuple[int, int] | None:
    """Find top-level `VALUES` keyword span `(start, end)` in an INSERT statement."""
    n = len(stmt)
    paren_depth = 0
    i = 0
    while i < n:
        nxt = _advance_sql_literal_or_comment(stmt, i)
        if nxt > i:
            i = nxt
            continue
        ch = stmt[i]
        if ch == "(":
            paren_depth += 1
            i += 1
            continue
        if ch == ")":
            paren_depth = max(0, paren_depth - 1)
            i += 1
            continue
        if paren_depth == 0 and (i == 0 or not (stmt[i - 1].isalnum() or stmt[i - 1] == "_")):
            if stmt[i : i + 6].upper() == "VALUES":
                after = i + 6
                if after == n or not (stmt[after].isalnum() or stmt[after] == "_"):
                    return i, after
        i += 1
    return None


def _parse_insert_value_tuples(
    stmt: str,
) -> tuple[str, str, list[str], str] | None:
    """Parse an `INSERT INTO <table> ... VALUES (...), (...) [ON CONFLICT ...];` statement.

    Returns `(normalized_table, prefix_up_to_values, tuple_strings, trailing_clause_with_semi)`
    or None if `stmt` is not a `VALUES`-based `INSERT` statement.
    """
    stripped_leading = stmt.lstrip()
    # Skip leading SQL comments before testing INSERT head
    probe_idx = 0
    n_lead = len(stripped_leading)
    while probe_idx < n_lead:
        while probe_idx < n_lead and stripped_leading[probe_idx].isspace():
            probe_idx += 1
        if probe_idx >= n_lead:
            break
        if stripped_leading.startswith("--", probe_idx) or stripped_leading.startswith(
            "/*", probe_idx
        ):
            probe_idx = _advance_sql_literal_or_comment(stripped_leading, probe_idx)
        else:
            break

    head_match = _SQL_INSERT_HEAD_RE.match(stripped_leading[probe_idx:])
    if head_match is None:
        return None

    raw_table = head_match.group("table").strip().strip('"`[]').lower()
    val_span = _find_values_keyword_outside_quotes(stmt)
    if val_span is None:
        return None

    _val_start, val_end = val_span
    prefix = stmt[:val_end].rstrip()

    tuples: list[str] = []
    n = len(stmt)
    i = val_end
    trailing_start = n

    while i < n:
        while i < n and stmt[i].isspace():
            i += 1
        if i >= n:
            break
        if stmt.startswith("--", i) or stmt.startswith("/*", i):
            i = _advance_sql_literal_or_comment(stmt, i)
            continue

        if stmt[i] != "(":
            trailing_start = i
            break

        # Scan balanced tuple `(...)`
        tup_start = i
        depth = 0
        while i < n:
            nxt = _advance_sql_literal_or_comment(stmt, i)
            if nxt > i:
                i = nxt
                continue
            if stmt[i] == "(":
                depth += 1
            elif stmt[i] == ")":
                depth -= 1
                if depth == 0:
                    i += 1
                    break
            i += 1

        if depth != 0:
            return None
        tuples.append(stmt[tup_start:i])

        # Consume whitespace/comments and check for `,` leading to next tuple
        while i < n:
            while i < n and stmt[i].isspace():
                i += 1
            if i < n and (stmt.startswith("--", i) or stmt.startswith("/*", i)):
                i = _advance_sql_literal_or_comment(stmt, i)
            else:
                break

        if i < n and stmt[i] == ",":
            i += 1
            continue

        trailing_start = i
        break

    if not tuples:
        return None

    trailing = stmt[trailing_start:].strip()
    if not trailing:
        trailing = ";"
    return raw_table, prefix, tuples, trailing


def _split_sql_statements_in_chunk(chunk: str) -> list[str]:
    """Split a non-COPY SQL text chunk into top-level `;`-terminated statements & trailing comments."""
    statements: list[str] = []
    n = len(chunk)
    stmt_start = 0
    i = 0

    while i < n:
        nxt = _advance_sql_literal_or_comment(chunk, i)
        if nxt > i:
            i = nxt
            continue
        if chunk[i] == ";":
            end_idx = i + 1
            # Include horizontal trailing whitespace + newline on the semicolon line
            while end_idx < n and chunk[end_idx] in (" ", "\t"):
                end_idx += 1
            if end_idx < n and chunk[end_idx] == "\n":
                end_idx += 1
            statements.append(chunk[stmt_start:end_idx])
            stmt_start = end_idx
            i = end_idx
            continue
        i += 1

    if stmt_start < n:
        tail = chunk[stmt_start:]
        if tail.strip():
            statements.append(tail)

    return statements


def _compact_sql_dump(text: str, *, limits: DataLimits) -> str:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.splitlines(keepends=True)

    output_parts: list[str] = []
    sql_buffer: list[str] = []

    single_insert_table: str | None = None
    single_insert_seen = 0
    single_insert_omitted = 0

    def _flush_single_insert_omission() -> None:
        nonlocal single_insert_table, single_insert_seen, single_insert_omitted
        if single_insert_omitted > 0:
            output_parts.append(
                f"-- [ctxpack: omitted {single_insert_omitted} bulk data rows]\n"
            )
        single_insert_table = None
        single_insert_seen = 0
        single_insert_omitted = 0

    def _process_sql_buffer() -> None:
        nonlocal single_insert_table, single_insert_seen, single_insert_omitted
        if not sql_buffer:
            return
        chunk = "".join(sql_buffer)
        sql_buffer.clear()

        for stmt in _split_sql_statements_in_chunk(chunk):
            parsed_ins = _parse_insert_value_tuples(stmt)
            if parsed_ins is None:
                _flush_single_insert_omission()
                output_parts.append(stmt)
                continue

            table_name, prefix, tuples, trailing = parsed_ins
            if len(tuples) > limits.max_sql_insert_rows:
                _flush_single_insert_omission()
                kept = tuples[: limits.max_sql_insert_rows]
                omitted = len(tuples) - limits.max_sql_insert_rows
                multiline = "\n" in stmt.strip()
                if multiline:
                    joined_tuples = ",\n  ".join(kept)
                    suffix = trailing if trailing.startswith(";") else f" {trailing}"
                    compacted_stmt = f"{prefix}\n  {joined_tuples}{suffix}\n"
                else:
                    joined_tuples = ", ".join(kept)
                    suffix = trailing if trailing.startswith(";") else f" {trailing}"
                    compacted_stmt = f"{prefix} {joined_tuples}{suffix}\n"
                output_parts.append(compacted_stmt)
                output_parts.append(f"-- [ctxpack: omitted {omitted} bulk data rows]\n")
            elif len(tuples) == 1:
                if single_insert_table == table_name:
                    single_insert_seen += 1
                    if single_insert_seen <= limits.max_sql_insert_rows:
                        output_parts.append(stmt if stmt.endswith("\n") else stmt + "\n")
                    else:
                        single_insert_omitted += 1
                else:
                    _flush_single_insert_omission()
                    single_insert_table = table_name
                    single_insert_seen = 1
                    output_parts.append(stmt if stmt.endswith("\n") else stmt + "\n")
            else:
                _flush_single_insert_omission()
                output_parts.append(stmt)

    idx = 0
    num_lines = len(lines)
    while idx < num_lines:
        ln = lines[idx]
        if _SQL_COPY_HEADER_RE.match(ln.rstrip("\r\n")) is not None:
            _process_sql_buffer()
            _flush_single_insert_omission()

            output_parts.append(ln if ln.endswith("\n") else ln + "\n")
            idx += 1
            copy_rows: list[str] = []
            terminator_line: str | None = None

            while idx < num_lines:
                data_ln = lines[idx]
                idx += 1
                if _SQL_COPY_END_RE.match(data_ln.rstrip("\r\n")) is not None:
                    terminator_line = data_ln if data_ln.endswith("\n") else data_ln + "\n"
                    break
                copy_rows.append(data_ln if data_ln.endswith("\n") else data_ln + "\n")

            kept_copy = copy_rows[: limits.max_sql_insert_rows]
            output_parts.extend(kept_copy)
            omitted_copy = len(copy_rows) - len(kept_copy)
            if omitted_copy > 0:
                output_parts.append(f"-- [ctxpack: omitted {omitted_copy} bulk data rows]\n")
            if terminator_line is not None:
                output_parts.append(terminator_line)
            continue

        sql_buffer.append(ln)
        idx += 1

    _process_sql_buffer()
    _flush_single_insert_omission()
    return "".join(output_parts)


# ---------------------------------------------------------------------------
# Indentation-Aware YAML Sequence Compactor
# ---------------------------------------------------------------------------


def _leading_spaces(line: str) -> int:
    count = 0
    for ch in line:
        if ch == " ":
            count += 1
        elif ch == "\t":
            count += 2
        else:
            break
    return count


def _is_yaml_sequence_item_line(line: str) -> tuple[bool, int]:
    """Return `(True, indent)` if `line` opens a YAML sequence item (`- ` or bare `-`)."""
    stripped_nl = line.rstrip("\r\n")
    indent = _leading_spaces(stripped_nl)
    rest = stripped_nl[indent:]
    if not rest.startswith("-"):
        return False, indent
    if rest.startswith("---"):
        # YAML document separator, not a sequence item
        return False, indent
    if len(rest) == 1 or rest[1] in (" ", "\t"):
        return True, indent
    return False, indent


def _compact_yaml_lines(lines: Sequence[str], *, max_items: int) -> list[str]:
    out: list[str] = []
    n = len(lines)
    i = 0

    while i < n:
        ln = lines[i]
        stripped = ln.strip()

        if not stripped or stripped.startswith("#"):
            out.append(ln)
            i += 1
            continue

        # Preserve literal/folded block scalars (`|` / `>`) verbatim so `- ` inside prose isn't cut
        if _YAML_BLOCK_SCALAR_RE.search(ln.rstrip("\r\n")) is not None:
            parent_indent = _leading_spaces(ln)
            out.append(ln)
            i += 1
            while i < n:
                sub_ln = lines[i]
                sub_stripped = sub_ln.strip()
                if not sub_stripped or _leading_spaces(sub_ln) > parent_indent:
                    out.append(sub_ln)
                    i += 1
                else:
                    break
            continue

        is_seq, seq_indent = _is_yaml_sequence_item_line(ln)
        if not is_seq:
            out.append(ln)
            i += 1
            continue

        # Collect all consecutive items belonging to this sequence at `seq_indent`
        items: list[list[str]] = []
        trailing_trivia: list[str] = []

        while i < n:
            cur_ln = lines[i]
            cur_is_seq, cur_indent = _is_yaml_sequence_item_line(cur_ln)
            if not (cur_is_seq and cur_indent == seq_indent):
                break

            item_lines: list[str] = [cur_ln]
            i += 1
            pending_trivia: list[str] = []

            while i < n:
                nxt_ln = lines[i]
                nxt_stripped = nxt_ln.strip()
                if not nxt_stripped or nxt_stripped.startswith("#"):
                    pending_trivia.append(nxt_ln)
                    i += 1
                    continue

                nxt_indent = _leading_spaces(nxt_ln)
                if nxt_indent > seq_indent:
                    item_lines.extend(pending_trivia)
                    pending_trivia.clear()
                    item_lines.append(nxt_ln)
                    i += 1
                    continue

                # `nxt_ln` is at `<= seq_indent`: end of current item
                break

            # Determine if `pending_trivia` precedes another sibling item in this sequence
            if pending_trivia:
                if i < n:
                    peek_seq, peek_indent = _is_yaml_sequence_item_line(lines[i])
                    if peek_seq and peek_indent == seq_indent:
                        item_lines.extend(pending_trivia)
                    else:
                        trailing_trivia.extend(pending_trivia)
                else:
                    trailing_trivia.extend(pending_trivia)

            items.append(item_lines)

        kept_items = items[:max_items]
        for item_block in kept_items:
            out.append(item_block[0])
            if len(item_block) > 1:
                out.extend(_compact_yaml_lines(item_block[1:], max_items=max_items))

        omitted_items = len(items) - len(kept_items)
        if omitted_items > 0:
            pad = " " * seq_indent
            out.append(f"{pad}# [ctxpack: omitted {omitted_items} YAML sequence items]")

        out.extend(trailing_trivia)

    return out


def _compact_yaml_document(text: str, *, limits: DataLimits) -> str:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = normalized.splitlines()
    compacted_lines = _compact_yaml_lines(raw_lines, max_items=limits.max_yaml_list_items)
    trailing_nl = "\n" if normalized.endswith("\n") else ""
    return "\n".join(compacted_lines) + trailing_nl


# ---------------------------------------------------------------------------
# Public Entry Point
# ---------------------------------------------------------------------------


def compact_structured_data(
    content: str,
    *,
    file_path: str = "",
    language: str | None = None,
    limits: DataLimits | None = None,
    redact: bool = True,
) -> DataCompactionResult:
    """Compact structured CSV/TSV, SQL dump, or YAML content while preserving schema & DDL."""
    eff_limits = limits or DataLimits()
    fmt = detect_data_format(file_path=file_path, language=language)

    clean_text = (
        redact_secrets(content, file_path=file_path or "<data>").text if redact else content
    )

    if file_path or language:
        orig_tokens = estimate_file_tokens(file_path or f"data.{fmt or 'txt'}", clean_text, language)
    else:
        orig_tokens = estimate_tokens(clean_text, is_code=True)

    if fmt is None or not clean_text.strip():
        return DataCompactionResult(
            content=clean_text,
            data_format=fmt or "unknown",
            supported=False,
            original_tokens=orig_tokens,
            compacted_tokens=orig_tokens,
        )

    if fmt == "csv":
        compacted = _compact_delimited_table(clean_text, delimiter=",", limits=eff_limits)
    elif fmt == "tsv":
        compacted = _compact_delimited_table(clean_text, delimiter="\t", limits=eff_limits)
    elif fmt == "sql":
        compacted = _compact_sql_dump(clean_text, limits=eff_limits)
    elif fmt == "yaml":
        compacted = _compact_yaml_document(clean_text, limits=eff_limits)
    else:
        return DataCompactionResult(
            content=clean_text,
            data_format=str(fmt),
            supported=False,
            original_tokens=orig_tokens,
            compacted_tokens=orig_tokens,
        )

    if file_path or language:
        comp_tokens = estimate_file_tokens(file_path or f"data.{fmt}", compacted, language)
    else:
        comp_tokens = estimate_tokens(compacted, is_code=True)

    return DataCompactionResult(
        content=compacted,
        data_format=fmt,
        supported=True,
        original_tokens=orig_tokens,
        compacted_tokens=comp_tokens,
    )
