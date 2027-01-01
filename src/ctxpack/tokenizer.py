"""Heuristic BPE token estimator calibrated for source code vs prose."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Sequence

from ctxpack.scanner import PROSE_LANGUAGES, ScannedFile, detect_language

# Pre-tokenization regex matching BPE splits:
# 1. Newline + horizontal indentation merged as BPE whitespace chunks
# 2. Horizontal space runs
# 3. Identifier / word runs
# 4. 1-to-3 digit chunks (matches cl100k_base / o200k_base \p{N}{1,3})
# 5. Common multi-character operators & empty bracket pairs
# 6. Single punctuation / symbol characters
_PIECE_RE = re.compile(
    r"(?P<nl>\n[ \t]*)"
    r"|(?P<ws>[ \t]+)"
    r"|(?P<word>[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<num>\d{1,3})"
    r"|(?P<op>->|=>|==|!=|<=|>=|\+=|-=|\*=|/=|::|\.\.\.|\(\)|\[\]|\{\})"
    r"|(?P<sym>[^\s\w])"
    r"|(?P<uni>\w+)"
)

# Splits snake_case and camelCase/PascalCase identifiers into BPE subword units
_SUBWORD_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z][a-z]|\d|_|$)|\d+")

_CODE_BYTES_PER_TOKEN = 3.45
_PROSE_BYTES_PER_TOKEN = 4.15


@dataclass(slots=True)
class FileTokenStat:
    """Per-file token, byte, and line metrics."""

    rel_path: str
    directory: str
    language: str
    tokens: int
    size_bytes: int
    line_count: int
    share: float


@dataclass(slots=True)
class GroupTokenStat:
    """Aggregated token metrics for a directory or language bucket."""

    name: str
    tokens: int
    file_count: int
    size_bytes: int
    share: float


@dataclass(slots=True)
class TokenProfile:
    """Complete token breakdown across files, directories, and languages."""

    total_tokens: int
    total_files: int
    total_bytes: int
    total_lines: int
    per_file: list[FileTokenStat]
    per_directory: list[GroupTokenStat]
    per_language: list[GroupTokenStat]


def _estimate_word_tokens(word: str, *, is_code: bool) -> int:
    """Estimate BPE subword tokens for an identifier or natural-language word."""
    length = len(word)
    if length <= 5:
        return 1

    if not is_code and "_" not in word and word.islower():
        # Common English prose words merge deeper in BPE vocabularies
        if length <= 9:
            return 1
        return (length + 5) // 6

    subwords = _SUBWORD_RE.findall(word)
    if not subwords:
        return max(1, (length + 4) // 5)

    count = 0
    # Count underscore separators when present in snake_case
    underscores = word.count("_")
    if underscores > 0:
        # Leading/embedded underscores commonly merge with adjacent lowercase subword ~50% of the time
        count += (underscores + 1) // 2

    for sub in subwords:
        sub_len = len(sub)
        if sub_len <= 7:
            count += 1
        else:
            count += (sub_len + 5) // 6

    return max(1, count)


def estimate_tokens(text: str, *, is_code: bool = True) -> int:
    """Estimate BPE token count for text, calibrated separately for code vs prose."""
    if not text:
        return 0

    piece_tokens = 0
    for match in _PIECE_RE.finditer(text):
        kind = match.lastgroup
        val = match.group()
        if kind == "word":
            piece_tokens += _estimate_word_tokens(val, is_code=is_code)
        elif kind == "nl":
            indent_len = len(val) - 1
            if indent_len == 0:
                piece_tokens += 1
            else:
                # Tabs count as 1 token each; 4-8 spaces merge into single BPE indentation tokens
                tabs = val.count("\t")
                spaces = indent_len - tabs
                piece_tokens += 1 + tabs + (spaces // 8)
        elif kind == "ws":
            if len(val) > 1:
                piece_tokens += max(1, (len(val) + 3) // 4)
            # Single spaces normally attach as leading-space prefix to the following word in BPE
        elif kind in ("num", "op", "sym"):
            piece_tokens += 1
        elif kind == "uni":
            utf8_len = len(val.encode("utf-8"))
            piece_tokens += max(1, (utf8_len + 2) // 3)

    utf8_bytes = len(text.encode("utf-8"))
    bytes_per_tok = _CODE_BYTES_PER_TOKEN if is_code else _PROSE_BYTES_PER_TOKEN
    byte_estimate = utf8_bytes / bytes_per_tok

    # Blend structural subword pre-tokenization with language-calibrated byte density
    blended = (0.72 * piece_tokens) + (0.28 * byte_estimate)
    return max(1, round(blended))


def estimate_file_tokens(
    rel_path: str,
    content: str,
    language: str | None = None,
) -> int:
    """Estimate BPE token count for a specific file using its detected language mode."""
    lang = language or detect_language(rel_path)
    is_code = lang not in PROSE_LANGUAGES
    return estimate_tokens(content, is_code=is_code)


def _directory_bucket(rel_path: str) -> str:
    """Return immediate directory POSIX path for rel_path ('.' for root files)."""
    slash_idx = rel_path.rfind("/")
    if slash_idx == -1:
        return "."
    return rel_path[:slash_idx]


def profile_files(files: Iterable[ScannedFile]) -> TokenProfile:
    """Aggregate token counts per file, per directory, and per language."""
    file_list: Sequence[ScannedFile] = list(files)
    raw_file_stats: list[tuple[ScannedFile, int]] = []

    total_tokens = 0
    total_bytes = 0
    total_lines = 0

    dir_acc: dict[str, list[int]] = {}
    lang_acc: dict[str, list[int]] = {}

    for f in file_list:
        tok = estimate_tokens(f.content, is_code=not f.is_prose)
        raw_file_stats.append((f, tok))
        total_tokens += tok
        total_bytes += f.size_bytes
        total_lines += f.line_count

        d_name = _directory_bucket(f.rel_path)
        d_slot = dir_acc.setdefault(d_name, [0, 0, 0])
        d_slot[0] += tok
        d_slot[1] += 1
        d_slot[2] += f.size_bytes

        l_slot = lang_acc.setdefault(f.language, [0, 0, 0])
        l_slot[0] += tok
        l_slot[1] += 1
        l_slot[2] += f.size_bytes

    denom = total_tokens if total_tokens > 0 else 1

    per_file = [
        FileTokenStat(
            rel_path=f.rel_path,
            directory=_directory_bucket(f.rel_path),
            language=f.language,
            tokens=tok,
            size_bytes=f.size_bytes,
            line_count=f.line_count,
            share=(tok / denom) if total_tokens > 0 else 0.0,
        )
        for f, tok in raw_file_stats
    ]
    per_file.sort(key=lambda item: (-item.tokens, item.rel_path))

    per_directory = [
        GroupTokenStat(
            name=name,
            tokens=vals[0],
            file_count=vals[1],
            size_bytes=vals[2],
            share=(vals[0] / denom) if total_tokens > 0 else 0.0,
        )
        for name, vals in dir_acc.items()
    ]
    per_directory.sort(key=lambda item: (-item.tokens, item.name))

    per_language = [
        GroupTokenStat(
            name=name,
            tokens=vals[0],
            file_count=vals[1],
            size_bytes=vals[2],
            share=(vals[0] / denom) if total_tokens > 0 else 0.0,
        )
        for name, vals in lang_acc.items()
    ]
    per_language.sort(key=lambda item: (-item.tokens, item.name))

    return TokenProfile(
        total_tokens=total_tokens,
        total_files=len(file_list),
        total_bytes=total_bytes,
        total_lines=total_lines,
        per_file=per_file,
        per_directory=per_directory,
        per_language=per_language,
    )
