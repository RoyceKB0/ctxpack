"""Multi-turn context session manifest and minimal turn-delta context packer."""

from __future__ import annotations

import difflib
import hashlib
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Mapping, Sequence
from xml.sax.saxutils import escape as xml_escape, quoteattr as xml_quoteattr

from ctxpack.git_ctx import extract_enclosing_context
from ctxpack.graph import build_dependency_graph
from ctxpack.packer import BundleFormat, EntryMode, PackedEntry, PackResult
from ctxpack.redactor import redact_secrets
from ctxpack.scanner import ScanOptions, ScannedFile, scan_repository
from ctxpack.skeleton import skeletonize, supports_skeleton
from ctxpack.tokenizer import estimate_file_tokens, estimate_tokens

MANIFEST_VERSION: str = "1.0"
SUPPORTED_MANIFEST_VERSIONS: frozenset[str] = frozenset({"1.0", "1.5.0", "2.0.0"})
MAX_MANIFEST_BYTES: int = 8 * 1024 * 1024
MAX_MANIFEST_FILES: int = 50_000

DeltaChangeKind = Literal["added", "modified", "deleted", "impacted_dependent"]
DeltaPresentation = Literal["full", "surgical_diff", "skeleton", "tombstone"]

_VALID_ENTRY_MODES: frozenset[str] = frozenset({"full", "hybrid", "skeleton"})
_VALID_BUNDLE_FORMATS: frozenset[str] = frozenset({"markdown", "xml", "json"})
_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdefABCDEF")

_ROOT_MANIFEST_KEYS: frozenset[str] = frozenset(
    {"version", "root_name", "created_at", "total_baseline_tokens", "files"}
)
_RECORD_MANIFEST_KEYS: frozenset[str] = frozenset(
    {"rel_path", "sha256", "skeleton_sha256", "mode", "tokens", "language"}
)

_LOW_PRIORITY_TOP_DIRS: frozenset[str] = frozenset(
    {"tests", "test", "__tests__", "spec", "specs", "examples", "benchmarks", "bench", "docs"}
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
    "Lua": "lua",
    "Shell": "bash",
    "PowerShell": "powershell",
    "SQL": "sql",
    "Markdown": "markdown",
    "reStructuredText": "rst",
    "JSON": "json",
    "JSONL": "json",
    "CSV": "csv",
    "TSV": "tsv",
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
    "Jupyter": "python",
    "Lean": "lean",
    "GitIgnore": "gitignore",
    "Text": "text",
}

_ILLEGAL_XML_TRANS: dict[int, None] = {
    code: None
    for code in (*range(0x00, 0x09), 0x0B, 0x0C, *range(0x0E, 0x20))
}

__all__ = [
    "DeltaBundleResult",
    "DeltaChangeKind",
    "DeltaEntry",
    "DeltaPresentation",
    "MANIFEST_VERSION",
    "MAX_MANIFEST_BYTES",
    "MAX_MANIFEST_FILES",
    "ManifestFileRecord",
    "SUPPORTED_MANIFEST_VERSIONS",
    "SessionManifest",
    "build_manifest_from_files",
    "build_manifest_from_hashes",
    "build_manifest_from_repository",
    "build_surgical_diff",
    "compute_session_delta",
    "format_delta_bundle",
    "load_manifest",
    "manifest_from_dict",
    "manifest_to_dict",
    "pack_delta_repository",
    "save_manifest",
]


# ---------------------------------------------------------------------------
# 1. Session Manifest Data Model & Persistence
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class ManifestFileRecord:
    """Deterministic hash and token record for a single file in a session baseline."""

    rel_path: str
    sha256: str
    skeleton_sha256: str
    mode: EntryMode
    tokens: int
    language: str


@dataclass(slots=True)
class SessionManifest:
    """Turn-1 baseline snapshot storing cryptographic hashes and token counts (never raw content)."""

    version: str
    root_name: str
    created_at: float
    total_baseline_tokens: int
    files: dict[str, ManifestFileRecord]


@dataclass(slots=True)
class DeltaEntry:
    """A single changed, added, deleted, or signature-impacted file in a turn-delta bundle."""

    rel_path: str
    change_kind: DeltaChangeKind
    language: str
    presentation: DeltaPresentation
    content: str
    tokens: int
    baseline_tokens: int
    redaction_count: int


@dataclass(slots=True)
class DeltaBundleResult:
    """Complete multi-turn delta context bundle, token savings telemetry, and updated manifest."""

    root_name: str
    entries: list[DeltaEntry]
    unchanged_count: int
    unchanged_saved_tokens: int
    delta_tokens: int
    baseline_tokens: int
    savings_ratio: float
    budget: int | None
    redaction_count: int
    output_format: BundleFormat
    rendered: str
    updated_manifest: SessionManifest


@dataclass(slots=True)
class _PreparedCurrentFile:
    scanned: ScannedFile
    rel_path: str
    language: str
    clean_text: str
    full_tokens: int
    sha256: str
    skel_text: str
    skel_tokens: int
    skeleton_sha256: str
    can_skeletonize: bool
    redaction_count: int


@dataclass(slots=True)
class _DeltaCandidate:
    rel_path: str
    change_kind: DeltaChangeKind
    language: str
    priority: float
    baseline_tokens: int
    full_content: str
    full_tokens: int
    full_redactions: int
    surgical_content: str
    surgical_tokens: int
    surgical_redactions: int
    has_surgical: bool
    skel_content: str
    skel_tokens: int
    skel_redactions: int
    can_skeletonize: bool
    tombstone_content: str
    tombstone_tokens: int


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _is_sha256_hex(value: str) -> bool:
    return len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _normalize_rel_path(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValueError("Manifest relative path must be a string")
    if "\x00" in raw:
        raise ValueError("Manifest relative path cannot contain NUL bytes")
    norm = raw.strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    if not norm or norm.startswith("/"):
        raise ValueError(f"Invalid relative path in manifest: {raw!r}")
    parts = norm.split("/")
    if any(not p or p in (".", "..") for p in parts):
        raise ValueError(f"Invalid path segment in manifest relative path: {raw!r}")
    return "/".join(parts)


def _prepare_current_file(file: ScannedFile, *, redact: bool) -> _PreparedCurrentFile:
    rel_path = _normalize_rel_path(file.rel_path)
    lang = file.language or "Text"
    norm_source = file.content.replace("\r\n", "\n").replace("\r", "\n")

    if redact:
        red = redact_secrets(norm_source, file_path=rel_path)
        clean_text = red.text
        redaction_count = red.total_count
    else:
        clean_text = norm_source
        redaction_count = 0

    full_tokens = estimate_file_tokens(rel_path, clean_text, lang)
    content_sha = _sha256_text(clean_text)

    if clean_text.strip() and supports_skeleton(lang):
        sk = skeletonize(clean_text, file_path=rel_path, language=lang)
        skel_text = sk.content
        skel_tokens = sk.skeleton_tokens
        can_skel = sk.supported and skel_tokens < full_tokens
        skel_sha = _sha256_text(skel_text) if sk.supported else content_sha
    else:
        skel_text = clean_text
        skel_tokens = full_tokens
        can_skel = False
        skel_sha = content_sha

    normalized_scanned = (
        file
        if file.rel_path == rel_path
        else ScannedFile(
            path=file.path,
            rel_path=rel_path,
            language=lang,
            content=file.content,
            size_bytes=file.size_bytes,
            mtime=file.mtime,
            line_count=file.line_count,
        )
    )

    return _PreparedCurrentFile(
        scanned=normalized_scanned,
        rel_path=rel_path,
        language=lang,
        clean_text=clean_text,
        full_tokens=full_tokens,
        sha256=content_sha,
        skel_text=skel_text,
        skel_tokens=skel_tokens,
        skeleton_sha256=skel_sha,
        can_skeletonize=can_skel,
        redaction_count=redaction_count,
    )


def build_manifest_from_files(
    files: Sequence[ScannedFile],
    pack_result: PackResult | None = None,
    *,
    redact: bool = True,
    root_name: str | None = None,
    created_at: float | None = None,
) -> SessionManifest:
    """Build a deterministic SHA-256 baseline manifest without storing raw file contents or secrets."""
    resolved_root = (
        root_name
        if root_name is not None
        else (pack_result.root_name if pack_result is not None else "repository")
    )
    if not resolved_root.strip():
        resolved_root = "repository"

    packed_by_path: dict[str, PackedEntry] = {}
    if pack_result is not None:
        for entry in pack_result.entries:
            packed_by_path[_normalize_rel_path(entry.rel_path)] = entry

    prepared_list = [_prepare_current_file(f, redact=redact) for f in files]
    prepared_list.sort(key=lambda item: item.rel_path)

    records: dict[str, ManifestFileRecord] = {}
    total_tokens = 0

    for prep in prepared_list:
        if pack_result is not None:
            packed = packed_by_path.get(prep.rel_path)
            if packed is not None:
                mode: EntryMode = packed.mode
                tok = max(0, int(packed.tokens))
            else:
                # File existed in Turn 1 scan but was omitted from Turn 1 bundle
                mode = "skeleton" if prep.can_skeletonize else "full"
                tok = 0
        else:
            mode = "full"
            tok = prep.full_tokens

        rec = ManifestFileRecord(
            rel_path=prep.rel_path,
            sha256=prep.sha256,
            skeleton_sha256=prep.skeleton_sha256,
            mode=mode,
            tokens=tok,
            language=prep.language,
        )
        records[prep.rel_path] = rec
        total_tokens += tok

    ts = float(created_at) if created_at is not None else round(time.time(), 3)
    return SessionManifest(
        version=MANIFEST_VERSION,
        root_name=resolved_root,
        created_at=ts,
        total_baseline_tokens=total_tokens,
        files=records,
    )


def build_manifest_from_repository(
    root: str | Path = ".",
    *,
    pack_result: PackResult | None = None,
    redact: bool = True,
    scan_options: ScanOptions | None = None,
) -> SessionManifest:
    """Scan a repository directory and build a SHA-256 SessionManifest."""
    target = Path(root).resolve()
    files = scan_repository(target, scan_options)
    inferred_name = target.name or str(target)
    return build_manifest_from_files(
        files,
        pack_result,
        redact=redact,
        root_name=pack_result.root_name if pack_result is not None else inferred_name,
    )


def build_manifest_from_hashes(
    baseline_hashes: Mapping[str, str],
    *,
    root_name: str = "repository",
    created_at: float | None = None,
) -> SessionManifest:
    """Construct a SessionManifest from a `{rel_path: sha256_hex}` dictionary."""
    if not isinstance(baseline_hashes, Mapping):
        raise ValueError("baseline_hashes must be a mapping of relative paths to SHA-256 digests")
    if len(baseline_hashes) > MAX_MANIFEST_FILES:
        raise ValueError(
            f"baseline_hashes count ({len(baseline_hashes)}) exceeds maximum ({MAX_MANIFEST_FILES})"
        )

    records: dict[str, ManifestFileRecord] = {}
    for raw_path, raw_sha in sorted(baseline_hashes.items(), key=lambda kv: str(kv[0])):
        norm_path = _normalize_rel_path(raw_path)
        if not isinstance(raw_sha, str) or not _is_sha256_hex(raw_sha):
            raise ValueError(f"Invalid SHA-256 hex digest for {norm_path!r}")
        digest = raw_sha.lower()
        records[norm_path] = ManifestFileRecord(
            rel_path=norm_path,
            sha256=digest,
            skeleton_sha256=digest,
            mode="full",
            tokens=0,
            language="Text",
        )

    ts = float(created_at) if created_at is not None else round(time.time(), 3)
    return SessionManifest(
        version=MANIFEST_VERSION,
        root_name=root_name.strip() or "repository",
        created_at=ts,
        total_baseline_tokens=0,
        files=records,
    )


def manifest_to_dict(manifest: SessionManifest) -> dict[str, Any]:
    """Convert a SessionManifest to a JSON-serializable dictionary (hashes and telemetry only)."""
    if not isinstance(manifest, SessionManifest):
        raise ValueError("manifest must be a SessionManifest instance")

    files_payload: dict[str, dict[str, Any]] = {}
    for rel_path in sorted(manifest.files.keys()):
        rec = manifest.files[rel_path]
        norm_path = _normalize_rel_path(rel_path)
        if _normalize_rel_path(rec.rel_path) != norm_path:
            raise ValueError(
                f"Manifest record key {rel_path!r} does not match record rel_path {rec.rel_path!r}"
            )
        if not _is_sha256_hex(rec.sha256) or not _is_sha256_hex(rec.skeleton_sha256):
            raise ValueError(f"Manifest record {norm_path!r} contains invalid SHA-256 digest")
        if rec.mode not in _VALID_ENTRY_MODES:
            raise ValueError(f"Manifest record {norm_path!r} has invalid mode {rec.mode!r}")
        if isinstance(rec.tokens, bool) or not isinstance(rec.tokens, int) or rec.tokens < 0:
            raise ValueError(f"Manifest record {norm_path!r} has invalid token count")

        files_payload[norm_path] = {
            "rel_path": norm_path,
            "sha256": rec.sha256.lower(),
            "skeleton_sha256": rec.skeleton_sha256.lower(),
            "mode": rec.mode,
            "tokens": rec.tokens,
            "language": rec.language,
        }

    return {
        "version": manifest.version,
        "root_name": manifest.root_name,
        "created_at": float(manifest.created_at),
        "total_baseline_tokens": int(manifest.total_baseline_tokens),
        "files": files_payload,
    }


def manifest_from_dict(
    payload: Mapping[str, Any],
    *,
    max_files: int = MAX_MANIFEST_FILES,
) -> SessionManifest:
    """Validate and deserialize a SessionManifest dictionary, raising ValueError on schema errors."""
    if not isinstance(payload, Mapping):
        raise ValueError("Manifest root must be a JSON object")

    actual_keys = set(payload.keys())
    missing_root = _ROOT_MANIFEST_KEYS - actual_keys
    if missing_root:
        joined = ", ".join(sorted(missing_root))
        raise ValueError(f"Manifest JSON missing required field(s): {joined}")
    extra_root = actual_keys - _ROOT_MANIFEST_KEYS
    if extra_root:
        joined = ", ".join(sorted(extra_root))
        raise ValueError(f"Manifest JSON contains unexpected field(s): {joined}")

    version = payload["version"]
    if not isinstance(version, str) or version not in SUPPORTED_MANIFEST_VERSIONS:
        raise ValueError(
            f"Unsupported manifest schema version {version!r}; expected one of "
            f"{sorted(SUPPORTED_MANIFEST_VERSIONS)}"
        )

    root_name = payload["root_name"]
    if not isinstance(root_name, str) or not root_name.strip() or len(root_name) > 512:
        raise ValueError("Manifest root_name must be a non-empty string (<= 512 chars)")

    created_at = payload["created_at"]
    if (
        isinstance(created_at, bool)
        or not isinstance(created_at, (int, float))
        or created_at != created_at
        or created_at in (float("inf"), float("-inf"))
        or created_at < 0
    ):
        raise ValueError("Manifest created_at must be a finite non-negative timestamp")

    total_baseline_tokens = payload["total_baseline_tokens"]
    if (
        isinstance(total_baseline_tokens, bool)
        or not isinstance(total_baseline_tokens, int)
        or total_baseline_tokens < 0
    ):
        raise ValueError("Manifest total_baseline_tokens must be a non-negative integer")

    raw_files = payload["files"]
    if not isinstance(raw_files, dict):
        raise ValueError("Manifest files field must be a JSON object")
    if len(raw_files) > max_files:
        raise ValueError(
            f"Manifest file record count ({len(raw_files)}) exceeds limit ({max_files})"
        )

    records: dict[str, ManifestFileRecord] = {}
    for raw_key, raw_rec in raw_files.items():
        norm_key = _normalize_rel_path(raw_key)
        if not isinstance(raw_rec, dict):
            raise ValueError(f"Manifest entry for {norm_key!r} must be a JSON object")

        rec_keys = set(raw_rec.keys())
        missing_rec = _RECORD_MANIFEST_KEYS - rec_keys
        if missing_rec:
            joined = ", ".join(sorted(missing_rec))
            raise ValueError(f"Manifest entry {norm_key!r} missing required field(s): {joined}")
        extra_rec = rec_keys - _RECORD_MANIFEST_KEYS
        if extra_rec:
            joined = ", ".join(sorted(extra_rec))
            raise ValueError(f"Manifest entry {norm_key!r} contains unexpected field(s): {joined}")

        rec_rel_path = _normalize_rel_path(raw_rec["rel_path"])
        if rec_rel_path != norm_key:
            raise ValueError(
                f"Manifest entry key {norm_key!r} does not match record rel_path {rec_rel_path!r}"
            )

        sha256_val = raw_rec["sha256"]
        if not isinstance(sha256_val, str) or not _is_sha256_hex(sha256_val):
            raise ValueError(f"Manifest entry {norm_key!r} has invalid sha256 hex digest")

        skel_sha_val = raw_rec["skeleton_sha256"]
        if not isinstance(skel_sha_val, str) or not _is_sha256_hex(skel_sha_val):
            raise ValueError(f"Manifest entry {norm_key!r} has invalid skeleton_sha256 hex digest")

        mode_val = raw_rec["mode"]
        if not isinstance(mode_val, str) or mode_val not in _VALID_ENTRY_MODES:
            raise ValueError(
                f"Manifest entry {norm_key!r} has invalid mode {mode_val!r} (expected 'full', 'hybrid', or 'skeleton')"
            )
        typed_mode: EntryMode = (
            "skeleton"
            if mode_val == "skeleton"
            else ("hybrid" if mode_val == "hybrid" else "full")
        )

        tok_val = raw_rec["tokens"]
        if isinstance(tok_val, bool) or not isinstance(tok_val, int) or tok_val < 0:
            raise ValueError(f"Manifest entry {norm_key!r} tokens must be a non-negative integer")

        lang_val = raw_rec["language"]
        if not isinstance(lang_val, str) or not lang_val.strip() or len(lang_val) > 128:
            raise ValueError(f"Manifest entry {norm_key!r} language must be a non-empty string")

        records[norm_key] = ManifestFileRecord(
            rel_path=norm_key,
            sha256=sha256_val.lower(),
            skeleton_sha256=skel_sha_val.lower(),
            mode=typed_mode,
            tokens=tok_val,
            language=lang_val,
        )

    return SessionManifest(
        version=version,
        root_name=root_name,
        created_at=float(created_at),
        total_baseline_tokens=total_baseline_tokens,
        files=records,
    )


def save_manifest(manifest: SessionManifest, path: str | Path) -> None:
    """Serialize a SessionManifest deterministically to disk as UTF-8 JSON."""
    payload = manifest_to_dict(manifest)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2) + "\n"
    target.write_text(serialized, encoding="utf-8")


def load_manifest(
    path: str | Path,
    *,
    max_bytes: int = MAX_MANIFEST_BYTES,
    max_files: int = MAX_MANIFEST_FILES,
) -> SessionManifest:
    """Load and validate a SessionManifest from disk, rejecting malformed or oversized files."""
    if max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    if max_files <= 0:
        raise ValueError("max_files must be a positive integer")

    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Manifest file does not exist: {path}")
    if target.is_dir():
        raise ValueError(f"Manifest path is a directory, not a file: {path}")

    try:
        st = target.stat()
    except OSError as exc:
        raise ValueError(f"Unable to stat manifest file {path}: {exc}") from exc

    if st.st_size > max_bytes:
        raise ValueError(
            f"Manifest file size ({st.st_size} bytes) exceeds maximum allowed ({max_bytes} bytes)"
        )

    try:
        raw_bytes = target.read_bytes()
    except OSError as exc:
        raise ValueError(f"Unable to read manifest file {path}: {exc}") from exc

    if len(raw_bytes) > max_bytes:
        raise ValueError(
            f"Manifest file size ({len(raw_bytes)} bytes) exceeds maximum allowed ({max_bytes} bytes)"
        )

    try:
        raw_text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Manifest file is not valid UTF-8: {exc}") from exc

    try:
        decoded = json.loads(raw_text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"Invalid manifest JSON: {exc}") from exc

    if not isinstance(decoded, dict):
        raise ValueError("Manifest root must be a JSON object")

    return manifest_from_dict(decoded, max_files=max_files)


# ---------------------------------------------------------------------------
# 2. Surgical Unified Diff + Enclosing Symbol Helper
# ---------------------------------------------------------------------------


def build_surgical_diff(
    old_content: str,
    new_content: str,
    *,
    rel_path: str,
    language: str = "Text",
    context_lines: int = 2,
) -> str:
    """Build a compact unified diff + enclosing AST/brace symbol context for a modified file."""
    norm_old = old_content.replace("\r\n", "\n").replace("\r", "\n")
    norm_new = new_content.replace("\r\n", "\n").replace("\r", "\n")

    old_lines = norm_old.splitlines()
    new_lines = norm_new.splitlines()

    diff_lines = list(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
            n=max(0, context_lines),
            lineterm="",
        )
    )
    if not diff_lines:
        return ""

    changed_new_lines: list[int] = []
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
    for tag, _i1, _i2, j1, j2 in matcher.get_opcodes():
        if tag in ("replace", "insert"):
            changed_new_lines.extend(range(j1 + 1, j2 + 1))
        elif tag == "delete" and new_lines:
            anchor = min(len(new_lines), max(1, j1 + 1))
            changed_new_lines.append(anchor)

    enclosing = ""
    if changed_new_lines and norm_new:
        enclosing = extract_enclosing_context(norm_new, changed_new_lines, language)

    patch_block = "\n".join(diff_lines)
    if enclosing:
        return f"{patch_block}\n\n# Enclosing Context\n{enclosing}\n"
    return f"{patch_block}\n"


# ---------------------------------------------------------------------------
# 3. Turn-Delta Bundle Rendering (Markdown, XML, JSON)
# ---------------------------------------------------------------------------


def _fence_for_content(content: str) -> str:
    max_run = 2
    cur_run = 0
    for ch in content:
        if ch == "`":
            cur_run += 1
            if cur_run > max_run:
                max_run = cur_run
        else:
            cur_run = 0
    return "`" * max(3, max_run + 1)


def _clean_xml_text(text: str) -> str:
    return text.translate(_ILLEGAL_XML_TRANS)


def _count_by_kind(entries: Sequence[DeltaEntry]) -> dict[DeltaChangeKind, int]:
    counts: dict[DeltaChangeKind, int] = {
        "modified": 0,
        "added": 0,
        "deleted": 0,
        "impacted_dependent": 0,
    }
    for e in entries:
        counts[e.change_kind] += 1
    return counts


def _render_markdown_delta_bundle(
    root_name: str,
    entries: Sequence[DeltaEntry],
    omitted_files: Sequence[str],
    *,
    unchanged_count: int,
    unchanged_saved_tokens: int,
    baseline_tokens: int,
    savings_ratio: float,
    budget: int | None,
    redaction_count: int,
) -> str:
    counts = _count_by_kind(entries)
    content_toks = sum(e.tokens for e in entries)
    savings_pct = savings_ratio * 100.0
    budget_lbl = f" / {budget} budget" if budget is not None else ""
    omitted_lbl = f" | Omitted: {len(omitted_files)}" if omitted_files else ""

    if entries:
        nonzero = [
            f"{counts[k]} {k}"
            for k in ("modified", "added", "deleted", "impacted_dependent")
            if counts[k] > 0
        ]
        breakdown = f"{len(entries)} ({', '.join(nonzero)})"
    else:
        breakdown = "0 (no changes since baseline)"

    lines: list[str] = [
        f"# Turn-Delta Context Bundle: {root_name}",
        "",
        (
            f"- Entries: {breakdown}{omitted_lbl}"
            f" | Unchanged files skipped: {unchanged_count}"
            f" | Tokens saved vs baseline: ~{unchanged_saved_tokens} ({savings_pct:.1f}% savings)"
            f" | Content tokens: ~{content_toks}{budget_lbl}"
            f" | Redactions: {redaction_count}"
        ),
    ]

    if len(entries) > 1 or omitted_files:
        lines.append("")
        lines.append("## Delta Index")
        for e in entries:
            lines.append(
                f"- `{e.rel_path}` [{e.change_kind} | {e.presentation}] (~{e.tokens} tokens)"
            )
        max_omitted_shown = 10
        for omitted in omitted_files[:max_omitted_shown]:
            lines.append(f"- `{omitted}` [omitted]")
        if len(omitted_files) > max_omitted_shown:
            lines.append(f"- ... (+{len(omitted_files) - max_omitted_shown} more omitted)")

    for e in entries:
        lines.append("")
        lines.append(f"## {e.rel_path} [{e.change_kind} | {e.presentation}]")
        if e.presentation == "tombstone":
            lines.append(e.content.rstrip("\n"))
        else:
            tag = (
                "diff"
                if e.presentation == "surgical_diff"
                else _FENCE_TAG_BY_LANGUAGE.get(e.language, "text")
            )
            fence = _fence_for_content(e.content)
            body = e.content.rstrip("\n")
            lines.append(f"{fence}{tag}")
            if body:
                lines.append(body)
            lines.append(fence)

    lines.append("")
    return "\n".join(lines)


def _render_xml_delta_bundle(
    root_name: str,
    entries: Sequence[DeltaEntry],
    omitted_files: Sequence[str],
    *,
    unchanged_count: int,
    unchanged_saved_tokens: int,
    baseline_tokens: int,
    savings_ratio: float,
    budget: int | None,
    redaction_count: int,
) -> str:
    content_toks = sum(e.tokens for e in entries)
    savings_pct = savings_ratio * 100.0
    budget_attr = f' budget="{budget}"' if budget is not None else ""
    omitted_attr = f' files_omitted="{len(omitted_files)}"' if omitted_files else ""

    lines: list[str] = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        (
            f"<turn_delta_context"
            f" name={xml_quoteattr(_clean_xml_text(root_name))}"
            f' entries_included="{len(entries)}"'
            f' unchanged_files_skipped="{unchanged_count}"'
            f' tokens_saved_vs_baseline="{unchanged_saved_tokens}"'
            f' baseline_tokens="{baseline_tokens}"'
            f' content_tokens="{content_toks}"'
            f' savings_ratio="{savings_ratio:.4f}"'
            f' savings_percent="{savings_pct:.1f}%"'
            f"{omitted_attr}"
            f"{budget_attr}"
            f' redactions="{redaction_count}">'
        ),
        "  <index>",
    ]

    for e in entries:
        lines.append(
            f"    <entry path={xml_quoteattr(_clean_xml_text(e.rel_path))}"
            f' change_kind="{e.change_kind}"'
            f' presentation="{e.presentation}"'
            f" language={xml_quoteattr(_clean_xml_text(e.language))}"
            f' tokens="{e.tokens}"'
            f' baseline_tokens="{e.baseline_tokens}" />'
        )
    for omitted in omitted_files[:15]:
        lines.append(
            f'    <entry path={xml_quoteattr(_clean_xml_text(omitted))} presentation="omitted" />'
        )
    lines.append("  </index>")
    lines.append("  <entries>")

    for e in entries:
        escaped_body = xml_escape(_clean_xml_text(e.content))
        lines.append(
            f"    <entry path={xml_quoteattr(_clean_xml_text(e.rel_path))}"
            f' change_kind="{e.change_kind}"'
            f' presentation="{e.presentation}"'
            f" language={xml_quoteattr(_clean_xml_text(e.language))}"
            f' tokens="{e.tokens}"'
            f' baseline_tokens="{e.baseline_tokens}"'
            f' redactions="{e.redaction_count}">{escaped_body}</entry>'
        )

    lines.append("  </entries>")
    lines.append("</turn_delta_context>\n")
    return "\n".join(lines)


def _render_json_delta_bundle(
    root_name: str,
    entries: Sequence[DeltaEntry],
    omitted_files: Sequence[str],
    *,
    unchanged_count: int,
    unchanged_saved_tokens: int,
    baseline_tokens: int,
    savings_ratio: float,
    budget: int | None,
    redaction_count: int,
) -> str:
    counts = _count_by_kind(entries)
    payload: dict[str, Any] = {
        "repository": root_name,
        "metadata": {
            "entries_included": len(entries),
            "unchanged_files_skipped": unchanged_count,
            "tokens_saved_vs_baseline": unchanged_saved_tokens,
            "unchanged_saved_tokens": unchanged_saved_tokens,
            "content_tokens": sum(e.tokens for e in entries),
            "baseline_tokens": baseline_tokens,
            "savings_ratio": round(savings_ratio, 4),
            "savings_percent": round(savings_ratio * 100.0, 1),
            "files_omitted": len(omitted_files),
            "budget": budget,
            "redactions": redaction_count,
            "counts_by_kind": counts,
        },
        "entries": [
            {
                "rel_path": e.rel_path,
                "change_kind": e.change_kind,
                "language": e.language,
                "presentation": e.presentation,
                "tokens": e.tokens,
                "baseline_tokens": e.baseline_tokens,
                "redactions": e.redaction_count,
                "content": e.content,
            }
            for e in entries
        ],
        "omitted_files": list(omitted_files),
    }
    return json.dumps(payload, indent=2) + "\n"


def format_delta_bundle(
    root_name: str,
    entries: Sequence[DeltaEntry],
    omitted_files: Sequence[str] = (),
    *,
    unchanged_count: int = 0,
    unchanged_saved_tokens: int = 0,
    baseline_tokens: int = 0,
    savings_ratio: float = 0.0,
    output_format: BundleFormat = "markdown",
    budget: int | None = None,
    redaction_count: int = 0,
) -> str:
    """Render turn-delta entries into markdown, xml, or json bundle text."""
    if output_format == "markdown":
        return _render_markdown_delta_bundle(
            root_name,
            entries,
            omitted_files,
            unchanged_count=unchanged_count,
            unchanged_saved_tokens=unchanged_saved_tokens,
            baseline_tokens=baseline_tokens,
            savings_ratio=savings_ratio,
            budget=budget,
            redaction_count=redaction_count,
        )
    if output_format == "xml":
        return _render_xml_delta_bundle(
            root_name,
            entries,
            omitted_files,
            unchanged_count=unchanged_count,
            unchanged_saved_tokens=unchanged_saved_tokens,
            baseline_tokens=baseline_tokens,
            savings_ratio=savings_ratio,
            budget=budget,
            redaction_count=redaction_count,
        )
    if output_format == "json":
        return _render_json_delta_bundle(
            root_name,
            entries,
            omitted_files,
            unchanged_count=unchanged_count,
            unchanged_saved_tokens=unchanged_saved_tokens,
            baseline_tokens=baseline_tokens,
            savings_ratio=savings_ratio,
            budget=budget,
            redaction_count=redaction_count,
        )
    raise ValueError(f"Unsupported bundle format: {output_format}")


# ---------------------------------------------------------------------------
# 4. Incremental Turn-Delta Engine
# ---------------------------------------------------------------------------


def _score_delta_candidate(
    rel_path: str,
    change_kind: DeltaChangeKind,
    *,
    signature_changed: bool = False,
) -> float:
    parts = rel_path.split("/")
    top_dir = parts[0].lower() if len(parts) > 1 else ""
    basename = parts[-1].lower()
    is_test_or_doc = (
        top_dir in _LOW_PRIORITY_TOP_DIRS
        or basename.startswith("test_")
        or basename.endswith(
            ("_test.py", "_test.go", ".test.ts", ".test.js", ".spec.ts", ".spec.js", ".md")
        )
    )
    role_bonus = 0.0 if is_test_or_doc else 12.0
    depth_penalty = min(6.0, max(0, len(parts) - 1) * 0.75)

    if change_kind == "modified":
        base = 300.0 + (20.0 if signature_changed else 0.0)
    elif change_kind == "added":
        base = 220.0
    elif change_kind == "deleted":
        base = 160.0
    else:
        # impacted_dependent
        base = 90.0

    return round(base + role_bonus - depth_penalty, 3)


def _available_tiers(cand: _DeltaCandidate) -> tuple[DeltaPresentation, ...]:
    """Return ordered fidelity tiers from richest to most compact for a candidate."""
    if cand.change_kind == "deleted":
        return ("tombstone",)
    if cand.change_kind == "impacted_dependent":
        return ("skeleton",)

    tiers: list[DeltaPresentation] = ["full"]
    cur_tok = cand.full_tokens
    if cand.has_surgical and cand.surgical_tokens < cur_tok:
        tiers.append("surgical_diff")
        cur_tok = cand.surgical_tokens
    if cand.can_skeletonize and cand.skel_tokens < cur_tok:
        tiers.append("skeleton")
    return tuple(tiers)


def _materialize_delta_entry(
    cand: _DeltaCandidate,
    presentation: DeltaPresentation,
) -> DeltaEntry:
    if presentation == "tombstone":
        return DeltaEntry(
            rel_path=cand.rel_path,
            change_kind=cand.change_kind,
            language=cand.language,
            presentation="tombstone",
            content=cand.tombstone_content,
            tokens=cand.tombstone_tokens,
            baseline_tokens=cand.baseline_tokens,
            redaction_count=0,
        )
    if presentation == "surgical_diff":
        return DeltaEntry(
            rel_path=cand.rel_path,
            change_kind=cand.change_kind,
            language=cand.language,
            presentation="surgical_diff",
            content=cand.surgical_content,
            tokens=cand.surgical_tokens,
            baseline_tokens=cand.baseline_tokens,
            redaction_count=cand.surgical_redactions,
        )
    if presentation == "skeleton":
        return DeltaEntry(
            rel_path=cand.rel_path,
            change_kind=cand.change_kind,
            language=cand.language,
            presentation="skeleton",
            content=cand.skel_content,
            tokens=cand.skel_tokens,
            baseline_tokens=cand.baseline_tokens,
            redaction_count=cand.skel_redactions,
        )
    return DeltaEntry(
        rel_path=cand.rel_path,
        change_kind=cand.change_kind,
        language=cand.language,
        presentation="full",
        content=cand.full_content,
        tokens=cand.full_tokens,
        baseline_tokens=cand.baseline_tokens,
        redaction_count=cand.full_redactions,
    )


def _compute_savings_ratio(delta_tokens: int, baseline_tokens: int) -> float:
    if baseline_tokens <= 0:
        return 0.0
    ratio = 1.0 - (delta_tokens / baseline_tokens)
    return round(max(0.0, min(1.0, ratio)), 4)


def compute_session_delta(
    files: Sequence[ScannedFile],
    baseline: SessionManifest,
    *,
    root_name: str = "repository",
    budget: int | None = None,
    include_impacted_dependents: bool = True,
    redact: bool = True,
    output_format: BundleFormat = "markdown",
    previous_contents: Mapping[str, str] | None = None,
) -> DeltaBundleResult:
    """Compute a budget-fitted turn-delta bundle against a Turn-1 SessionManifest."""
    if budget is not None and budget <= 0:
        raise ValueError("Token budget must be a positive integer")
    if output_format not in _VALID_BUNDLE_FORMATS:
        raise ValueError(f"Unsupported bundle format: {output_format}")

    resolved_root = root_name.strip() or baseline.root_name or "repository"

    norm_prev: dict[str, str] = {}
    if previous_contents:
        for raw_k, raw_v in previous_contents.items():
            norm_prev[_normalize_rel_path(raw_k)] = raw_v

    current_by_path: dict[str, _PreparedCurrentFile] = {}
    for f in files:
        prep = _prepare_current_file(f, redact=redact)
        current_by_path[prep.rel_path] = prep

    baseline_by_path: dict[str, ManifestFileRecord] = {
        _normalize_rel_path(k): rec for k, rec in baseline.files.items()
    }

    deleted_records: list[ManifestFileRecord] = []
    added_files: list[_PreparedCurrentFile] = []
    modified_files: list[tuple[_PreparedCurrentFile, ManifestFileRecord, bool]] = []
    unchanged_files: dict[str, tuple[_PreparedCurrentFile, ManifestFileRecord]] = {}
    signature_breaking_paths: set[str] = set()

    for rel_path in sorted(baseline_by_path.keys()):
        base_rec = baseline_by_path[rel_path]
        if rel_path not in current_by_path:
            deleted_records.append(base_rec)
            signature_breaking_paths.add(rel_path)

    for rel_path in sorted(current_by_path.keys()):
        cur = current_by_path[rel_path]
        base_rec = baseline_by_path.get(rel_path)
        if base_rec is None:
            added_files.append(cur)
        elif cur.sha256 != base_rec.sha256:
            sig_changed = cur.skeleton_sha256 != base_rec.skeleton_sha256
            modified_files.append((cur, base_rec, sig_changed))
            if sig_changed:
                signature_breaking_paths.add(rel_path)
        else:
            unchanged_files[rel_path] = (cur, base_rec)

    # Identify 1-hop unchanged dependents importing modified/deleted signature-breaking targets
    impacted_paths: set[str] = set()
    if include_impacted_dependents and signature_breaking_paths and unchanged_files:
        graph_files: list[ScannedFile] = [
            current_by_path[p].scanned for p in sorted(current_by_path.keys())
        ]
        # Add synthetic empty ScannedFile stubs for deleted files so imports targeting
        # deleted modules still resolve as intra-repository edges in build_dependency_graph.
        for del_rec in deleted_records:
            graph_files.append(
                ScannedFile(
                    path=Path(del_rec.rel_path),
                    rel_path=del_rec.rel_path,
                    language=del_rec.language,
                    content="",
                    size_bytes=0,
                    mtime=0.0,
                    line_count=0,
                )
            )
        dep_graph = build_dependency_graph(graph_files)
        for target_path in sorted(signature_breaking_paths):
            for dependent_path in dep_graph.dependents_of(target_path):
                if dependent_path in unchanged_files:
                    impacted_paths.add(dependent_path)

    # Effective baseline token denominator (supports both full manifests and hash-only manifests)
    recorded_baseline_sum = sum(rec.tokens for rec in baseline_by_path.values())
    effective_baseline_tokens = max(baseline.total_baseline_tokens, recorded_baseline_sum)
    if effective_baseline_tokens == 0 and baseline_by_path:
        effective_baseline_tokens = sum(
            current_by_path[p].full_tokens for p in baseline_by_path if p in current_by_path
        )

    skipped_unchanged_paths = [p for p in sorted(unchanged_files.keys()) if p not in impacted_paths]
    unchanged_count = len(skipped_unchanged_paths)
    unchanged_saved_tokens = sum(
        (
            unchanged_files[p][1].tokens
            if unchanged_files[p][1].tokens > 0 or baseline.total_baseline_tokens > 0
            else unchanged_files[p][0].full_tokens
        )
        for p in skipped_unchanged_paths
    )

    candidates: list[_DeltaCandidate] = []

    for cur, base_rec, sig_changed in modified_files:
        base_tok = (
            base_rec.tokens
            if (base_rec.tokens > 0 or baseline.total_baseline_tokens > 0)
            else cur.full_tokens
        )
        has_surgical = False
        surgical_text = ""
        surgical_tok = cur.full_tokens
        surgical_redactions = cur.redaction_count

        if cur.rel_path in norm_prev:
            raw_prev = norm_prev[cur.rel_path]
            if redact:
                prev_red = redact_secrets(raw_prev, file_path=cur.rel_path)
                clean_prev = prev_red.text
                prev_red_cnt = prev_red.total_count
            else:
                clean_prev = raw_prev
                prev_red_cnt = 0

            built_diff = build_surgical_diff(
                clean_prev,
                cur.clean_text,
                rel_path=cur.rel_path,
                language=cur.language,
            )
            if built_diff:
                s_tok = estimate_file_tokens(cur.rel_path, built_diff, cur.language)
                if 0 < s_tok < cur.full_tokens:
                    has_surgical = True
                    surgical_text = built_diff
                    surgical_tok = s_tok
                    surgical_redactions = max(cur.redaction_count, prev_red_cnt)

        candidates.append(
            _DeltaCandidate(
                rel_path=cur.rel_path,
                change_kind="modified",
                language=cur.language,
                priority=_score_delta_candidate(
                    cur.rel_path, "modified", signature_changed=sig_changed
                ),
                baseline_tokens=base_tok,
                full_content=cur.clean_text,
                full_tokens=cur.full_tokens,
                full_redactions=cur.redaction_count,
                surgical_content=surgical_text,
                surgical_tokens=surgical_tok,
                surgical_redactions=surgical_redactions,
                has_surgical=has_surgical,
                skel_content=cur.skel_text,
                skel_tokens=cur.skel_tokens,
                skel_redactions=cur.redaction_count,
                can_skeletonize=cur.can_skeletonize,
                tombstone_content="",
                tombstone_tokens=0,
            )
        )

    for cur in added_files:
        candidates.append(
            _DeltaCandidate(
                rel_path=cur.rel_path,
                change_kind="added",
                language=cur.language,
                priority=_score_delta_candidate(cur.rel_path, "added"),
                baseline_tokens=0,
                full_content=cur.clean_text,
                full_tokens=cur.full_tokens,
                full_redactions=cur.redaction_count,
                surgical_content="",
                surgical_tokens=cur.full_tokens,
                surgical_redactions=cur.redaction_count,
                has_surgical=False,
                skel_content=cur.skel_text,
                skel_tokens=cur.skel_tokens,
                skel_redactions=cur.redaction_count,
                can_skeletonize=cur.can_skeletonize,
                tombstone_content="",
                tombstone_tokens=0,
            )
        )

    for del_rec in deleted_records:
        tombstone = f"[DELETED] {del_rec.rel_path}"
        tomb_tok = estimate_tokens(tombstone, is_code=True)
        candidates.append(
            _DeltaCandidate(
                rel_path=del_rec.rel_path,
                change_kind="deleted",
                language=del_rec.language,
                priority=_score_delta_candidate(del_rec.rel_path, "deleted"),
                baseline_tokens=del_rec.tokens,
                full_content=tombstone,
                full_tokens=tomb_tok,
                full_redactions=0,
                surgical_content="",
                surgical_tokens=tomb_tok,
                surgical_redactions=0,
                has_surgical=False,
                skel_content=tombstone,
                skel_tokens=tomb_tok,
                skel_redactions=0,
                can_skeletonize=False,
                tombstone_content=tombstone,
                tombstone_tokens=tomb_tok,
            )
        )

    for dep_path in sorted(impacted_paths):
        cur, base_rec = unchanged_files[dep_path]
        base_tok = (
            base_rec.tokens
            if (base_rec.tokens > 0 or baseline.total_baseline_tokens > 0)
            else cur.full_tokens
        )
        candidates.append(
            _DeltaCandidate(
                rel_path=cur.rel_path,
                change_kind="impacted_dependent",
                language=cur.language,
                priority=_score_delta_candidate(cur.rel_path, "impacted_dependent"),
                baseline_tokens=base_tok,
                full_content=cur.clean_text,
                full_tokens=cur.full_tokens,
                full_redactions=cur.redaction_count,
                surgical_content="",
                surgical_tokens=cur.skel_tokens,
                surgical_redactions=cur.redaction_count,
                has_surgical=False,
                skel_content=cur.skel_text,
                skel_tokens=cur.skel_tokens,
                skel_redactions=cur.redaction_count,
                can_skeletonize=True,
                tombstone_content="",
                tombstone_tokens=0,
            )
        )

    candidates.sort(key=lambda c: (-c.priority, c.rel_path))

    tier_lists: list[tuple[DeltaPresentation, ...]] = [_available_tiers(c) for c in candidates]
    # tier_idx[i] indexes into tier_lists[i]; -1 means omitted under tight budget
    tier_idx: list[int] = [0 for _ in candidates]

    def _build_current() -> tuple[list[DeltaEntry], list[str], str, int, float, int]:
        inc: list[DeltaEntry] = []
        omit: list[str] = []
        for idx, cand in enumerate(candidates):
            t_pos = tier_idx[idx]
            if t_pos >= 0:
                inc.append(_materialize_delta_entry(cand, tier_lists[idx][t_pos]))
            elif cand.change_kind != "impacted_dependent":
                omit.append(cand.rel_path)

        # Dynamically recompute unchanged count & saved tokens if an impacted_dependent was dropped
        active_impacted = {e.rel_path for e in inc if e.change_kind == "impacted_dependent"}
        cur_skipped = [p for p in sorted(unchanged_files.keys()) if p not in active_impacted]
        cur_unchanged_cnt = len(cur_skipped)
        cur_saved_toks = sum(
            (
                unchanged_files[p][1].tokens
                if unchanged_files[p][1].tokens > 0 or baseline.total_baseline_tokens > 0
                else unchanged_files[p][0].full_tokens
            )
            for p in cur_skipped
        )
        red_sum = sum(e.redaction_count for e in inc)

        # Two-step exact sync so rendered savings % matches final BPE delta_tokens
        prelim_doc = format_delta_bundle(
            resolved_root,
            inc,
            omit,
            unchanged_count=cur_unchanged_cnt,
            unchanged_saved_tokens=cur_saved_toks,
            baseline_tokens=effective_baseline_tokens,
            savings_ratio=0.95,
            output_format=output_format,
            budget=budget,
            redaction_count=red_sum,
        )
        prelim_tok = estimate_tokens(prelim_doc, is_code=True)
        ratio = _compute_savings_ratio(prelim_tok, effective_baseline_tokens)

        final_doc = format_delta_bundle(
            resolved_root,
            inc,
            omit,
            unchanged_count=cur_unchanged_cnt,
            unchanged_saved_tokens=cur_saved_toks,
            baseline_tokens=effective_baseline_tokens,
            savings_ratio=ratio,
            output_format=output_format,
            budget=budget,
            redaction_count=red_sum,
        )
        final_tok = estimate_tokens(final_doc, is_code=True)
        final_ratio = _compute_savings_ratio(final_tok, effective_baseline_tokens)
        return inc, omit, final_doc, final_tok, final_ratio, red_sum

    def _degrade_once() -> bool:
        # Stage 1: Drop lowest-priority impacted_dependent skeletons first
        for idx in range(len(candidates) - 1, -1, -1):
            if candidates[idx].change_kind == "impacted_dependent" and tier_idx[idx] >= 0:
                tier_idx[idx] = -1
                return True

        # Stage 2: Omit impossible modified/added entries whose minimum tier alone exceeds budget
        if budget is not None:
            for idx in range(len(candidates) - 1, -1, -1):
                if (
                    tier_idx[idx] >= 0
                    and candidates[idx].change_kind in ("added", "modified")
                ):
                    min_entry = _materialize_delta_entry(
                        candidates[idx], tier_lists[idx][-1]
                    )
                    if min_entry.tokens > budget:
                        tier_idx[idx] = -1
                        return True

        # Stage 3: Degrade modified/added entries (full -> surgical_diff -> skeleton)
        for idx in range(len(candidates) - 1, -1, -1):
            if tier_idx[idx] >= 0 and tier_idx[idx] + 1 < len(tier_lists[idx]):
                tier_idx[idx] += 1
                return True

        # Stage 4: Omit lowest-priority added/modified entries before dropping tombstones
        for idx in range(len(candidates) - 1, -1, -1):
            if (
                tier_idx[idx] >= 0
                and candidates[idx].change_kind in ("added", "modified")
            ):
                tier_idx[idx] = -1
                return True

        # Stage 5: Omit tombstones only as absolute last resort under ultra-small budgets
        for idx in range(len(candidates) - 1, -1, -1):
            if tier_idx[idx] >= 0:
                tier_idx[idx] = -1
                return True

        return False

    def _approx_active_tokens() -> int:
        total = 0
        for idx, cand in enumerate(candidates):
            t_pos = tier_idx[idx]
            if t_pos >= 0:
                total += _materialize_delta_entry(cand, tier_lists[idx][t_pos]).tokens
        return total

    if budget is not None:
        fast_ceiling = int(budget * 1.05) + 64
        while _approx_active_tokens() > fast_ceiling:
            if not _degrade_once():
                break

    entries, omitted, rendered, delta_tokens, savings_ratio, red_total = _build_current()

    while budget is not None and delta_tokens > budget:
        if not _degrade_once():
            break
        entries, omitted, rendered, delta_tokens, savings_ratio, red_total = _build_current()

    # Ultra-small budget fallback when standard multi-line boilerplate header exceeds tiny budget
    if budget is not None and delta_tokens > budget and not entries:
        active_unchanged = len(unchanged_files)
        all_saved = sum(
            (
                unchanged_files[p][1].tokens
                if unchanged_files[p][1].tokens > 0 or baseline.total_baseline_tokens > 0
                else unchanged_files[p][0].full_tokens
            )
            for p in unchanged_files
        )
        if output_format == "json":
            rendered = (
                json.dumps(
                    {
                        "repository": resolved_root,
                        "metadata": {
                            "entries_included": 0,
                            "unchanged_files_skipped": active_unchanged,
                            "tokens_saved_vs_baseline": all_saved,
                            "files_omitted": len(omitted),
                            "budget": budget,
                            "redactions": 0,
                        },
                        "entries": [],
                        "omitted_files": [],
                    },
                    separators=(",", ":"),
                )
                + "\n"
            )
            if estimate_tokens(rendered, is_code=True) > budget:
                rendered = (
                    json.dumps(
                        {
                            "repository": resolved_root,
                            "entries": [],
                            "unchanged_files_skipped": active_unchanged,
                        },
                        separators=(",", ":"),
                    )
                    + "\n"
                )
        elif output_format == "xml":
            rendered = (
                f'<turn_delta_context name={xml_quoteattr(_clean_xml_text(resolved_root))}'
                f' entries_included="0" unchanged_files_skipped="{active_unchanged}"'
                f' tokens_saved_vs_baseline="{all_saved}" budget="{budget}" redactions="0">'
                f"<index /><entries /></turn_delta_context>\n"
            )
            if estimate_tokens(rendered, is_code=True) > budget:
                rendered = (
                    f'<turn_delta_context entries_included="0"'
                    f' unchanged_files_skipped="{active_unchanged}" />\n'
                )
        else:
            rendered = (
                f"# Turn-Delta: {resolved_root} (0 included, {active_unchanged} skipped, "
                f"~{all_saved} saved)\n"
            )
            if estimate_tokens(rendered, is_code=True) > budget:
                rendered = f"# Turn-Delta ({active_unchanged} skipped)\n"
        delta_tokens = estimate_tokens(rendered, is_code=True)
        savings_ratio = _compute_savings_ratio(delta_tokens, effective_baseline_tokens)

    # Recompute final skipped unchanged stats corresponding to final included entries
    final_impacted = {e.rel_path for e in entries if e.change_kind == "impacted_dependent"}
    final_skipped = [p for p in sorted(unchanged_files.keys()) if p not in final_impacted]
    final_unchanged_count = len(final_skipped)
    final_unchanged_saved = sum(
        (
            unchanged_files[p][1].tokens
            if unchanged_files[p][1].tokens > 0 or baseline.total_baseline_tokens > 0
            else unchanged_files[p][0].full_tokens
        )
        for p in final_skipped
    )

    # Build updated SessionManifest representing the new workspace baseline after this turn
    included_by_path = {e.rel_path: e for e in entries}
    updated_records: dict[str, ManifestFileRecord] = {}
    updated_total_tokens = 0
    for rel_path in sorted(current_by_path.keys()):
        cur = current_by_path[rel_path]
        inc_entry = included_by_path.get(rel_path)
        prev_rec = baseline_by_path.get(rel_path)

        if inc_entry is not None and inc_entry.change_kind in ("added", "modified"):
            next_mode: EntryMode = (
                "skeleton" if inc_entry.presentation == "skeleton" else "full"
            )
            next_tokens = (
                cur.skel_tokens if next_mode == "skeleton" else cur.full_tokens
            )
        elif prev_rec is not None and cur.sha256 == prev_rec.sha256:
            next_mode = prev_rec.mode
            next_tokens = prev_rec.tokens if prev_rec.tokens > 0 else cur.full_tokens
        else:
            next_mode = "full"
            next_tokens = cur.full_tokens

        updated_records[rel_path] = ManifestFileRecord(
            rel_path=rel_path,
            sha256=cur.sha256,
            skeleton_sha256=cur.skeleton_sha256,
            mode=next_mode,
            tokens=next_tokens,
            language=cur.language,
        )
        updated_total_tokens += next_tokens

    updated_manifest = SessionManifest(
        version=MANIFEST_VERSION,
        root_name=resolved_root,
        created_at=round(time.time(), 3),
        total_baseline_tokens=updated_total_tokens,
        files=updated_records,
    )

    return DeltaBundleResult(
        root_name=resolved_root,
        entries=entries,
        unchanged_count=final_unchanged_count,
        unchanged_saved_tokens=final_unchanged_saved,
        delta_tokens=delta_tokens,
        baseline_tokens=effective_baseline_tokens,
        savings_ratio=savings_ratio,
        budget=budget,
        redaction_count=red_total,
        output_format=output_format,
        rendered=rendered,
        updated_manifest=updated_manifest,
    )


def pack_delta_repository(
    manifest_path: str | Path,
    root: str | Path = ".",
    *,
    budget: int | None = None,
    include_impacted_dependents: bool = True,
    redact: bool = True,
    output_format: BundleFormat = "markdown",
    update_manifest: bool = False,
    scan_options: ScanOptions | None = None,
    previous_contents: Mapping[str, str] | None = None,
) -> DeltaBundleResult:
    """Load baseline manifest, scan workspace, compute turn delta, and optionally update manifest."""
    baseline = load_manifest(manifest_path)
    target = Path(root).resolve()
    resolved_manifest = Path(manifest_path).resolve()
    files = [
        sf
        for sf in scan_repository(target, scan_options)
        if sf.path.resolve() != resolved_manifest
    ]
    root_name = target.name or baseline.root_name or str(target)

    result = compute_session_delta(
        files,
        baseline,
        root_name=root_name,
        budget=budget,
        include_impacted_dependents=include_impacted_dependents,
        redact=redact,
        output_format=output_format,
        previous_contents=previous_contents,
    )

    if update_manifest:
        save_manifest(result.updated_manifest, manifest_path)

    return result
