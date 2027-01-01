"""ctxpack: Zero-dependency codebase context packer and AST signature skeletonizer."""

from __future__ import annotations

__version__ = "0.1.0"

from ctxpack.packer import (
    BundleFormat,
    EntryMode,
    PackedEntry,
    PackOptions,
    PackResult,
    compute_file_priority,
    format_bundle,
    pack_files,
    pack_repository,
)
from ctxpack.redactor import (
    RedactionResult,
    SecretMatch,
    audit_files_for_secrets,
    redact_secrets,
    scan_secrets,
)
from ctxpack.scanner import (
    ScannedFile,
    ScanOptions,
    detect_language,
    is_binary_bytes,
    scan_repository,
)
from ctxpack.skeleton import (
    SkeletonResult,
    skeletonize,
    supports_skeleton,
)
from ctxpack.tokenizer import (
    FileTokenStat,
    GroupTokenStat,
    TokenProfile,
    estimate_file_tokens,
    estimate_tokens,
    profile_files,
)

__all__ = [
    "__version__",
    "BundleFormat",
    "EntryMode",
    "FileTokenStat",
    "GroupTokenStat",
    "PackOptions",
    "PackResult",
    "PackedEntry",
    "RedactionResult",
    "ScanOptions",
    "ScannedFile",
    "SecretMatch",
    "SkeletonResult",
    "TokenProfile",
    "audit_files_for_secrets",
    "compute_file_priority",
    "detect_language",
    "estimate_file_tokens",
    "estimate_tokens",
    "format_bundle",
    "is_binary_bytes",
    "pack_files",
    "pack_repository",
    "profile_files",
    "redact_secrets",
    "scan_repository",
    "scan_secrets",
    "skeletonize",
    "supports_skeleton",
]
