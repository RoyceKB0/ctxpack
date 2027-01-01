"""High-precision secret detector and redactor for codebase context bundles."""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from typing import Iterable

from ctxpack.scanner import ScannedFile


@dataclass(slots=True, frozen=True)
class SecretMatch:
    """Audit record for a single detected secret instance."""

    kind: str
    file_path: str
    line: int
    column: int
    masked_preview: str


@dataclass(slots=True)
class RedactionResult:
    """Redacted text together with structured audit counts and matches."""

    text: str
    matches: list[SecretMatch] = field(default_factory=list)
    counts_by_kind: dict[str, int] = field(default_factory=dict)

    @property
    def total_count(self) -> int:
        """Total number of secrets redacted."""
        return len(self.matches)


@dataclass(slots=True, frozen=True)
class _PatternRule:
    kind: str
    regex: re.Pattern[str]


# Evaluated in strict priority order so specific vendor prefixes claim spans first.
_TOKEN_RULES: tuple[_PatternRule, ...] = (
    _PatternRule(
        kind="PRIVATE_KEY",
        regex=re.compile(
            r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
        ),
    ),
    _PatternRule(
        kind="AWS_KEY",
        regex=re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    ),
    _PatternRule(
        kind="GITHUB_TOKEN",
        regex=re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9_]{30,255}|github_pat_[A-Za-z0-9_]{22,255})\b"
        ),
    ),
    _PatternRule(
        kind="ANTHROPIC_KEY",
        regex=re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,200}\b"),
    ),
    _PatternRule(
        kind="OPENAI_KEY",
        regex=re.compile(r"\bsk-(?:proj-|svcacct-|live-|test-)?[A-Za-z0-9_-]{20,200}\b"),
    ),
    _PatternRule(
        kind="GOOGLE_API_KEY",
        regex=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ),
    _PatternRule(
        kind="SLACK_TOKEN",
        regex=re.compile(
            r"\bxox(?:b|p|a|r|s|o)-[0-9A-Za-z-]{10,200}\b"
            r"|https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}"
        ),
    ),
    _PatternRule(
        kind="JWT",
        regex=re.compile(
            r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
        ),
    ),
)

# Matches secret assignments in .env files and configuration constants.
_ENV_ASSIGNMENT_RE = re.compile(
    r"(?m)^(?P<indent>[ \t]*(?:export[ \t]+)?)"
    r"(?P<key>[A-Z][A-Z0-9_]*)"
    r"(?P<eq>[ \t]*=[ \t]*)"
    r"(?:(?P<dq>\"(?P<dq_val>[^\"\n]+)\")"
    r"|(?P<sq>'(?P<sq_val>[^'\n]+)')"
    r"|(?P<bare_val>[^\s#\"'\n]+))"
)

_STRICT_SECRET_SUFFIXES: tuple[str, ...] = (
    "_SECRET",
    "_SECRET_KEY",
    "_CLIENT_SECRET",
    "_PASSWORD",
    "_PASSWD",
    "_API_KEY",
    "_APIKEY",
    "_ACCESS_KEY",
    "_PRIVATE_KEY",
    "_AUTH_TOKEN",
    "_ACCESS_TOKEN",
    "_REFRESH_TOKEN",
    "_BEARER_TOKEN",
)

_STRICT_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "SECRET",
        "SECRET_KEY",
        "CLIENT_SECRET",
        "PASSWORD",
        "PASSWD",
        "API_KEY",
        "APIKEY",
        "ACCESS_KEY",
        "PRIVATE_KEY",
        "AUTH_TOKEN",
        "ACCESS_TOKEN",
    }
)

_DOTENV_EXTRA_SUFFIXES: tuple[str, ...] = ("_TOKEN", "_KEY", "_PWD")
_DOTENV_EXTRA_KEYS: frozenset[str] = frozenset({"TOKEN"})

_PLACEHOLDER_VALUES: frozenset[str] = frozenset(
    {
        "none",
        "null",
        "true",
        "false",
        "undefined",
        "changeme",
        "change_me",
        "password",
        "secret",
        "your_api_key",
        "your_api_key_here",
        "your_secret_here",
        "your_token_here",
        "replace_me",
        "placeholder",
        "example",
        "dummy",
        "redacted",
    }
)


def _is_dotenv_path(file_path: str) -> bool:
    name = file_path.replace("\\", "/").rsplit("/", 1)[-1]
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def _is_sensitive_env_key(key: str, *, is_dotenv: bool) -> bool:
    if key in _STRICT_SECRET_KEYS or key.endswith(_STRICT_SECRET_SUFFIXES):
        return True
    if is_dotenv and (key in _DOTENV_EXTRA_KEYS or key.endswith(_DOTENV_EXTRA_SUFFIXES)):
        return True
    return False


def _looks_like_real_secret_value(raw_val: str, *, is_dotenv: bool, was_quoted: bool) -> bool:
    val = raw_val.strip()
    if len(val) < 8:
        return False

    lower = val.lower()
    if lower in _PLACEHOLDER_VALUES:
        return False
    if lower.startswith(("your_", "your-", "example", "dummy", "test_", "fake_", "mock_", "<", "${", "$(")):
        return False
    if val.startswith(("$", "%", "{{", "[REDACTED:")):
        return False
    if set(val) <= {"*", "x", "X", ".", "-", "_"}:
        return False
    if val.isdigit():
        return False

    # Reject code expressions if unquoted
    if not was_quoted and any(ch in val for ch in "()[]{},;"):
        return False

    # Reject uppercase environment variable name references like "OPENAI_API_KEY"
    if re.fullmatch(r"[A-Z][A-Z0-9_]+", val):
        return False

    # In general source files (non-.env), avoid flagging plain paths or human labels
    if not is_dotenv:
        if " " in val:
            return False
        if val.startswith(("/", "./", "../", "http://", "https://")):
            return False
        # Require mixed character classes typical of real credentials
        classes = (
            any(c.islower() for c in val)
            + any(c.isupper() for c in val)
            + any(c.isdigit() for c in val)
            + any(not c.isalnum() for c in val)
        )
        if classes < 2 and len(val) < 20:
            return False

    return True


def _overlaps(start: int, end: int, claimed: list[tuple[int, int, str]]) -> bool:
    for c_start, c_end, _ in claimed:
        if start < c_end and end > c_start:
            return True
    return False


def _mask_secret_token(raw: str, kind: str) -> str:
    """Create a safe non-leaking preview snippet for audit output."""
    first_line = raw.splitlines()[0] if raw else ""
    if len(first_line) <= 8:
        return f"[REDACTED:{kind}]"
    return f"{first_line[:4]}...({kind})"


def _collect_secret_spans(text: str, file_path: str) -> list[tuple[int, int, str]]:
    """Return non-overlapping (start, end, kind) spans sorted by start position."""
    claimed: list[tuple[int, int, str]] = []

    for rule in _TOKEN_RULES:
        for match in rule.regex.finditer(text):
            s, e = match.span()
            if not _overlaps(s, e, claimed):
                claimed.append((s, e, rule.kind))

    is_dotenv = _is_dotenv_path(file_path)
    for match in _ENV_ASSIGNMENT_RE.finditer(text):
        key = match.group("key")
        if not _is_sensitive_env_key(key, is_dotenv=is_dotenv):
            continue

        if match.group("dq_val") is not None:
            val_group = "dq_val"
            was_quoted = True
        elif match.group("sq_val") is not None:
            val_group = "sq_val"
            was_quoted = True
        else:
            val_group = "bare_val"
            was_quoted = False

        val = match.group(val_group)
        if val is None or not _looks_like_real_secret_value(
            val, is_dotenv=is_dotenv, was_quoted=was_quoted
        ):
            continue

        s, e = match.span(val_group)
        if not _overlaps(s, e, claimed):
            claimed.append((s, e, "ENV_SECRET"))

    claimed.sort(key=lambda item: item[0])
    return claimed


def _build_line_offsets(text: str) -> list[int]:
    offsets = [0]
    idx = text.find("\n")
    while idx != -1:
        offsets.append(idx + 1)
        idx = text.find("\n", idx + 1)
    return offsets


def _offset_to_line_col(offsets: list[int], pos: int) -> tuple[int, int]:
    line_idx = bisect.bisect_right(offsets, pos) - 1
    return line_idx + 1, (pos - offsets[line_idx]) + 1


def redact_secrets(text: str, *, file_path: str = "<memory>") -> RedactionResult:
    """Scan text for secrets and replace every match with [REDACTED:<KIND>]."""
    if not text:
        return RedactionResult(text=text)

    spans = _collect_secret_spans(text, file_path)
    if not spans:
        return RedactionResult(text=text)

    offsets = _build_line_offsets(text)
    pieces: list[str] = []
    matches: list[SecretMatch] = []
    counts: dict[str, int] = {}
    cursor = 0

    for start, end, kind in spans:
        pieces.append(text[cursor:start])
        replacement = f"[REDACTED:{kind}]"
        pieces.append(replacement)
        cursor = end

        line, col = _offset_to_line_col(offsets, start)
        matches.append(
            SecretMatch(
                kind=kind,
                file_path=file_path,
                line=line,
                column=col,
                masked_preview=_mask_secret_token(text[start:end], kind),
            )
        )
        counts[kind] = counts.get(kind, 0) + 1

    pieces.append(text[cursor:])
    return RedactionResult(
        text="".join(pieces),
        matches=matches,
        counts_by_kind=counts,
    )


def scan_secrets(text: str, *, file_path: str = "<memory>") -> list[SecretMatch]:
    """Scan text and return detected SecretMatch records without allocating redacted output."""
    return redact_secrets(text, file_path=file_path).matches


def audit_files_for_secrets(files: Iterable[ScannedFile]) -> list[SecretMatch]:
    """Scan a sequence of ScannedFiles and collect all detected SecretMatches."""
    findings: list[SecretMatch] = []
    for f in files:
        findings.extend(scan_secrets(f.content, file_path=f.rel_path))
    return findings
