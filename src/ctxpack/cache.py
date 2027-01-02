"""Content-addressed incremental analysis cache for tokenization, redaction, and skeletonization."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import TYPE_CHECKING, Any

from ctxpack.redactor import redact_secrets
from ctxpack.scanner import ScannedFile
from ctxpack.skeleton import skeletonize, supports_skeleton
from ctxpack.tokenizer import estimate_file_tokens

if TYPE_CHECKING:
    from ctxpack.data_compact import DataLimits
    from ctxpack.json_limits import JsonLimits

DEFAULT_CACHE_FILENAME: str = ".ctxpack-cache.json"
CACHE_SCHEMA_VERSION: int = 1
DEFAULT_MAX_CACHE_ENTRIES: int = 5000
DEFAULT_MAX_CACHE_BYTES: int = 8_388_608

_SHA256_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdef")


def _is_int_not_bool(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_valid_sha256_hex(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in _SHA256_HEX_CHARS for ch in value)
    )


def _is_dotenv_rel_path(rel_path: str) -> bool:
    name = rel_path.replace("\\", "/").rsplit("/", 1)[-1]
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def _file_extension_lower(rel_path: str) -> str:
    name = rel_path.replace("\\", "/").rsplit("/", 1)[-1]
    dot_idx = name.rfind(".")
    if dot_idx == -1:
        return ""
    return name[dot_idx:].lower()


def _limits_signature(
    language: str,
    json_limits: JsonLimits | None,
    data_limits: DataLimits | None,
) -> str:
    if language in ("JSON", "JSONL") and json_limits is not None:
        return f"jl:{repr(json_limits)}"
    if language in ("CSV", "TSV", "SQL", "YAML") and data_limits is not None:
        return f"dl:{repr(data_limits)}"
    return ""


def compute_content_sha256(content: str) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of UTF-8 encoded text."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def resolve_cache_path(
    root: str | Path = ".",
    cache_path: str | Path | None = None,
) -> Path:
    """Resolve an explicit cache file path or default `.ctxpack-cache.json` under root."""
    if cache_path is not None:
        candidate = Path(cache_path)
        if candidate.exists() and candidate.is_dir():
            return (candidate / DEFAULT_CACHE_FILENAME).resolve()
        return candidate.resolve()

    target = Path(root).resolve()
    base_dir = target.parent if target.is_file() else target
    return (base_dir / DEFAULT_CACHE_FILENAME).resolve()


@dataclass(slots=True, frozen=True)
class CachedFileArtifact:
    """Immutable cached analysis artifact for a single scanned repository file."""

    rel_path: str
    language: str
    size_bytes: int
    mtime: float
    content_sha256: str
    redacted_tokens: int
    redaction_count: int
    redactions_by_kind: dict[str, int]
    can_skeletonize: bool
    skeleton_content: str | None
    skeleton_tokens: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize artifact metadata into a JSON-compatible dictionary."""
        return {
            "rel_path": self.rel_path,
            "language": self.language,
            "size_bytes": self.size_bytes,
            "mtime": round(self.mtime, 6),
            "content_sha256": self.content_sha256,
            "redacted_tokens": self.redacted_tokens,
            "redaction_count": self.redaction_count,
            "redactions_by_kind": dict(self.redactions_by_kind),
            "can_skeletonize": self.can_skeletonize,
            "skeleton_content": self.skeleton_content,
            "skeleton_tokens": self.skeleton_tokens,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CachedFileArtifact:
        """Validate and deserialize a CachedFileArtifact from a parsed JSON mapping."""
        if not isinstance(data, Mapping):
            raise ValueError("CachedFileArtifact payload must be a JSON object")

        rel_path = data.get("rel_path")
        language = data.get("language")
        size_bytes = data.get("size_bytes")
        mtime = data.get("mtime")
        content_sha256 = data.get("content_sha256")
        redacted_tokens = data.get("redacted_tokens")
        redaction_count = data.get("redaction_count")
        redactions_by_kind_raw = data.get("redactions_by_kind")
        can_skeletonize = data.get("can_skeletonize")
        skeleton_content = data.get("skeleton_content")
        skeleton_tokens = data.get("skeleton_tokens")

        if not isinstance(rel_path, str) or not rel_path:
            raise ValueError("Invalid rel_path in cached artifact")
        if not isinstance(language, str) or not language:
            raise ValueError("Invalid language in cached artifact")
        if not _is_int_not_bool(size_bytes) or int(size_bytes) < 0:
            raise ValueError("Invalid size_bytes in cached artifact")
        if isinstance(mtime, bool) or not isinstance(mtime, (int, float)):
            raise ValueError("Invalid mtime in cached artifact")
        if not _is_valid_sha256_hex(content_sha256):
            raise ValueError("Invalid content_sha256 in cached artifact")
        if not _is_int_not_bool(redacted_tokens) or int(redacted_tokens) < 0:
            raise ValueError("Invalid redacted_tokens in cached artifact")
        if not _is_int_not_bool(redaction_count) or int(redaction_count) < 0:
            raise ValueError("Invalid redaction_count in cached artifact")
        if not isinstance(redactions_by_kind_raw, Mapping):
            raise ValueError("Invalid redactions_by_kind in cached artifact")

        cleaned_kinds: dict[str, int] = {}
        for kind, count in redactions_by_kind_raw.items():
            if not isinstance(kind, str) or not kind or not _is_int_not_bool(count) or int(count) < 0:
                raise ValueError("Invalid redactions_by_kind entry in cached artifact")
            cleaned_kinds[kind] = int(count)

        if not isinstance(can_skeletonize, bool):
            raise ValueError("Invalid can_skeletonize in cached artifact")
        if skeleton_content is not None and not isinstance(skeleton_content, str):
            raise ValueError("Invalid skeleton_content in cached artifact")
        if not _is_int_not_bool(skeleton_tokens) or int(skeleton_tokens) < 0:
            raise ValueError("Invalid skeleton_tokens in cached artifact")

        # Defense-in-depth: sanitize loaded skeleton_content so disk manipulation can never inject secrets
        safe_skeleton: str | None = None
        if skeleton_content is not None:
            safe_skeleton = redact_secrets(skeleton_content, file_path=rel_path).text

        return cls(
            rel_path=rel_path,
            language=language,
            size_bytes=int(size_bytes),
            mtime=round(float(mtime), 6),
            content_sha256=str(content_sha256),
            redacted_tokens=int(redacted_tokens),
            redaction_count=int(redaction_count),
            redactions_by_kind=cleaned_kinds,
            can_skeletonize=can_skeletonize,
            skeleton_content=safe_skeleton,
            skeleton_tokens=int(skeleton_tokens),
        )


@dataclass(slots=True)
class CacheStats:
    """Runtime hit, miss, eviction, and saved-skeletonization telemetry for PackCache."""

    hits: int = 0
    misses: int = 0
    evictions: int = 0
    saved_skeletonizations: int = 0

    @property
    def total_lookups(self) -> int:
        """Total cache lookups executed (`hits + misses`)."""
        return self.hits + self.misses

    @property
    def hit_ratio(self) -> float:
        """Ratio of hits over total lookups (`0.0` when no lookups have executed)."""
        total = self.hits + self.misses
        if total <= 0:
            return 0.0
        return self.hits / total

    def to_dict(self) -> dict[str, int | float]:
        """Serialize cache telemetry into a JSON-compatible dictionary."""
        return {
            "hits": self.hits,
            "misses": self.misses,
            "evictions": self.evictions,
            "saved_skeletonizations": self.saved_skeletonizations,
            "hit_ratio": round(self.hit_ratio, 6),
        }


@dataclass(slots=True)
class _CacheRecord:
    key: str
    artifact: CachedFileArtifact
    redact: bool
    skeleton_evaluated: bool
    limits_sig: str
    mem_redacted_text: str | None = None


class PackCache:
    """Bounded content-addressed incremental cache for file redaction, token counts, and skeletons.

    Supports pure in-memory operation (`cache_path=None`) as well as bounded atomic JSON persistence
    on disk (default `.ctxpack-cache.json`). Raw unredacted secrets are NEVER written to disk:
    `redact=False` entries live strictly in memory, and persisted `skeleton_content` values are
    always secret-redacted prior to caching.
    """

    def __init__(
        self,
        cache_path: str | Path | None = None,
        *,
        max_entries: int = DEFAULT_MAX_CACHE_ENTRIES,
        max_cache_bytes: int = DEFAULT_MAX_CACHE_BYTES,
        auto_load: bool = True,
    ) -> None:
        if not _is_int_not_bool(max_entries) or max_entries <= 0:
            raise ValueError("max_entries must be a positive integer")
        if not _is_int_not_bool(max_cache_bytes) or max_cache_bytes <= 0:
            raise ValueError("max_cache_bytes must be a positive integer")

        resolved_path: Path | None = None
        if cache_path is not None:
            cand = Path(cache_path)
            if cand.exists() and cand.is_dir():
                resolved_path = (cand / DEFAULT_CACHE_FILENAME).resolve()
            else:
                resolved_path = cand.resolve()

        self._cache_path: Path | None = resolved_path
        self._max_entries: int = int(max_entries)
        self._max_cache_bytes: int = int(max_cache_bytes)
        self._records: OrderedDict[str, _CacheRecord] = OrderedDict()
        # Stage 1 stat index: (rel_path, size_bytes, norm_mtime, redact, limits_sig) -> record_key
        self._stat_index: dict[tuple[str, int, float, bool, str], str] = {}
        self.stats: CacheStats = CacheStats()
        self.recovered_from_corruption: bool = False
        self._dirty: bool = False

        if auto_load and self._cache_path is not None:
            self.load()

    @property
    def cache_path(self) -> Path | None:
        """Filesystem path of the backing JSON cache file, or None if purely in-memory."""
        return self._cache_path

    @property
    def max_entries(self) -> int:
        """Maximum number of cached entries retained in LRU memory/disk tables."""
        return self._max_entries

    @property
    def max_cache_bytes(self) -> int:
        """Maximum serialized byte size permitted for the persisted JSON cache file."""
        return self._max_cache_bytes

    @property
    def dirty(self) -> bool:
        """Return True if persistable cache records changed since the last load/save."""
        return self._dirty

    def __len__(self) -> int:
        return len(self._records)

    def __enter__(self) -> PackCache:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if self._cache_path is not None and self._dirty:
            self.save()

    @staticmethod
    def _make_content_key(
        *,
        content_sha256: str,
        language: str,
        rel_path: str,
        redact: bool,
        limits_sig: str,
    ) -> str:
        redact_bit = "1" if redact else "0"
        dotenv_bit = "1" if _is_dotenv_rel_path(rel_path) else "0"
        ext = _file_extension_lower(rel_path)
        return f"{redact_bit}:{language}:{dotenv_bit}:{ext}:{limits_sig}:{content_sha256}"

    def _index_stat_for_record(self, rec: _CacheRecord) -> None:
        art = rec.artifact
        stat_key = (
            art.rel_path,
            art.size_bytes,
            round(art.mtime, 6),
            rec.redact,
            rec.limits_sig,
        )
        self._stat_index[stat_key] = rec.key

    def _prune_stat_keys_for_record_key(self, record_key: str) -> None:
        stale = [sk for sk, rk in self._stat_index.items() if rk == record_key]
        for sk in stale:
            del self._stat_index[sk]

    def _evict_oldest(self) -> bool:
        if not self._records:
            return False
        evicted_key, evicted_rec = self._records.popitem(last=False)
        self._prune_stat_keys_for_record_key(evicted_key)
        self.stats.evictions += 1
        if evicted_rec.redact:
            self._dirty = True
        return True

    def _enforce_entry_cap(self) -> None:
        while len(self._records) > self._max_entries:
            self._evict_oldest()

    def clear(self) -> None:
        """Remove all cached entries from memory and mark persistent storage dirty."""
        had_persisted = any(r.redact for r in self._records.values())
        self._records.clear()
        self._stat_index.clear()
        if had_persisted:
            self._dirty = True

    def invalidate(self, rel_path: str) -> int:
        """Remove all cached records associated with `rel_path`, returning count removed."""
        norm = rel_path.replace("\\", "/")
        to_delete = [
            key for key, rec in self._records.items() if rec.artifact.rel_path == norm
        ]
        for key in to_delete:
            rec = self._records.pop(key)
            self._prune_stat_keys_for_record_key(key)
            if rec.redact:
                self._dirty = True

        extra_stats = [sk for sk in self._stat_index if sk[0] == norm]
        for sk in extra_stats:
            del self._stat_index[sk]
        return len(to_delete)

    def invalidate_stat(self, rel_path: str) -> int:
        """Drop Stage 1 stat pointers for `rel_path` while preserving content-addressed SHA entries."""
        norm = rel_path.replace("\\", "/")
        matching = [sk for sk in self._stat_index if sk[0] == norm]
        for sk in matching:
            del self._stat_index[sk]
        return len(matching)

    def _reconstruct_clean_text(
        self,
        file: ScannedFile,
        rec: _CacheRecord,
    ) -> str:
        if not rec.redact or rec.artifact.redaction_count == 0:
            return file.content
        if rec.mem_redacted_text is not None:
            return rec.mem_redacted_text
        # Cold disk hit on a file known to contain secrets: redact in-memory without re-tokenizing
        redacted = redact_secrets(file.content, file_path=file.rel_path).text
        rec.mem_redacted_text = redacted
        return redacted

    def _compute_skeleton_fields(
        self,
        file: ScannedFile,
        clean_text: str,
        redacted_tokens: int,
        *,
        redact: bool,
        json_limits: JsonLimits | None,
        data_limits: DataLimits | None,
    ) -> tuple[bool, str | None, int]:
        if not supports_skeleton(file.language):
            return False, None, redacted_tokens

        sk = skeletonize(
            clean_text,
            file_path=file.rel_path,
            language=file.language,
            json_limits=json_limits,
            data_limits=data_limits,
        )
        if sk.supported and sk.skeleton_tokens < redacted_tokens:
            skel_content = sk.content
            if redact:
                # Guarantee zero secret leakage even after structural/schema compaction
                skel_content = redact_secrets(skel_content, file_path=file.rel_path).text
            return True, skel_content, sk.skeleton_tokens

        return False, None, redacted_tokens

    def get_or_compute(
        self,
        file: ScannedFile,
        *,
        redact: bool = True,
        compute_skeleton: bool = True,
        json_limits: JsonLimits | None = None,
        data_limits: DataLimits | None = None,
    ) -> tuple[str, CachedFileArtifact]:
        """Retrieve cached `(clean_redacted_text, artifact)` or compute and store on miss.

        Uses a 2-stage lookup:
        1. Stage 1 checks `(rel_path, size_bytes, round(mtime, 6), redact)` fast-path index
           (verified against SHA-256 to eliminate sub-millisecond same-size write races on NTFS).
        2. Stage 2 checks content-addressed `sha256(content.encode("utf-8"))` so git branch
           switches or touched mtimes with identical content still score full cache hits.
        """
        norm_mtime = round(float(file.mtime), 6)
        lim_sig = _limits_signature(file.language, json_limits, data_limits)
        digest = compute_content_sha256(file.content)

        stat_key = (file.rel_path, file.size_bytes, norm_mtime, redact, lim_sig)
        matched_rec: _CacheRecord | None = None

        # Stage 1: Metadata stat fast-path lookup
        cand_record_key = self._stat_index.get(stat_key)
        if cand_record_key is not None:
            cand_rec = self._records.get(cand_record_key)
            if (
                cand_rec is not None
                and cand_rec.artifact.content_sha256 == digest
                and cand_rec.artifact.language == file.language
            ):
                matched_rec = cand_rec
            else:
                # Stale stat entry (e.g. evicted record or sub-ms same-size file overwrite)
                del self._stat_index[stat_key]

        # Stage 2: Content-addressed SHA-256 lookup (handles git branch switches / mtime touches)
        content_key = self._make_content_key(
            content_sha256=digest,
            language=file.language,
            rel_path=file.rel_path,
            redact=redact,
            limits_sig=lim_sig,
        )
        if matched_rec is None:
            matched_rec = self._records.get(content_key)

        if matched_rec is not None:
            self.stats.hits += 1
            self._records.move_to_end(matched_rec.key)
            clean_text = self._reconstruct_clean_text(file, matched_rec)
            art = matched_rec.artifact

            if compute_skeleton:
                if matched_rec.skeleton_evaluated:
                    if art.can_skeletonize or supports_skeleton(file.language):
                        self.stats.saved_skeletonizations += 1
                else:
                    can_skel, skel_text, skel_tok = self._compute_skeleton_fields(
                        file,
                        clean_text,
                        art.redacted_tokens,
                        redact=redact,
                        json_limits=json_limits,
                        data_limits=data_limits,
                    )
                    art = replace(
                        art,
                        can_skeletonize=can_skel,
                        skeleton_content=skel_text,
                        skeleton_tokens=skel_tok,
                    )
                    matched_rec.artifact = art
                    matched_rec.skeleton_evaluated = True
                    if redact:
                        self._dirty = True

            if (
                art.rel_path != file.rel_path
                or art.size_bytes != file.size_bytes
                or art.mtime != norm_mtime
            ):
                art = replace(
                    art,
                    rel_path=file.rel_path,
                    size_bytes=file.size_bytes,
                    mtime=norm_mtime,
                )
                matched_rec.artifact = art
                if redact:
                    self._dirty = True

            self._index_stat_for_record(matched_rec)
            return clean_text, replace(art, redactions_by_kind=dict(art.redactions_by_kind))

        # Cache miss: compute redaction, token estimate, and optional structural skeleton
        self.stats.misses += 1

        if redact:
            red = redact_secrets(file.content, file_path=file.rel_path)
            clean_text = red.text
            redaction_count = red.total_count
            redactions_by_kind = dict(red.counts_by_kind)
        else:
            clean_text = file.content
            redaction_count = 0
            redactions_by_kind = {}

        redacted_tokens = estimate_file_tokens(file.rel_path, clean_text, file.language)

        if compute_skeleton:
            can_skel, skel_text, skel_tok = self._compute_skeleton_fields(
                file,
                clean_text,
                redacted_tokens,
                redact=redact,
                json_limits=json_limits,
                data_limits=data_limits,
            )
            skel_evaluated = True
        else:
            can_skel = False
            skel_text = None
            skel_tok = redacted_tokens
            skel_evaluated = False

        artifact = CachedFileArtifact(
            rel_path=file.rel_path,
            language=file.language,
            size_bytes=file.size_bytes,
            mtime=norm_mtime,
            content_sha256=digest,
            redacted_tokens=redacted_tokens,
            redaction_count=redaction_count,
            redactions_by_kind=redactions_by_kind,
            can_skeletonize=can_skel,
            skeleton_content=skel_text,
            skeleton_tokens=skel_tok,
        )
        new_rec = _CacheRecord(
            key=content_key,
            artifact=artifact,
            redact=redact,
            skeleton_evaluated=skel_evaluated,
            limits_sig=lim_sig,
            mem_redacted_text=clean_text if (redact and redaction_count > 0) else None,
        )
        self._records[content_key] = new_rec
        self._records.move_to_end(content_key)
        self._index_stat_for_record(new_rec)
        if redact:
            self._dirty = True
        self._enforce_entry_cap()

        return clean_text, replace(artifact, redactions_by_kind=dict(artifact.redactions_by_kind))

    def load(self) -> int:
        """Load persisted cache entries from `cache_path`, recovering gracefully on corruption."""
        if self._cache_path is None or not self._cache_path.exists():
            return 0

        if not self._cache_path.is_file():
            self.recovered_from_corruption = True
            return 0

        try:
            st = self._cache_path.stat()
            # Guard against unbounded/corrupt multi-hundred-MB files on disk
            hard_read_cap = max(self._max_cache_bytes * 4, 16_777_216)
            if st.st_size > hard_read_cap:
                self.recovered_from_corruption = True
                self.clear()
                self._dirty = True
                return 0
            raw_text = self._cache_path.read_text(encoding="utf-8")
            payload = json.loads(raw_text)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
            self.recovered_from_corruption = True
            self._records.clear()
            self._stat_index.clear()
            self._dirty = True
            return 0

        if not isinstance(payload, dict):
            self.recovered_from_corruption = True
            self._records.clear()
            self._stat_index.clear()
            self._dirty = True
            return 0

        version = payload.get("schema_version")
        entries_raw = payload.get("entries")
        if version != CACHE_SCHEMA_VERSION or not isinstance(entries_raw, list):
            self.recovered_from_corruption = True
            self._records.clear()
            self._stat_index.clear()
            self._dirty = True
            return 0

        self._records.clear()
        self._stat_index.clear()
        loaded_count = 0
        had_bad_entry = False

        for item in entries_raw:
            if not isinstance(item, Mapping):
                had_bad_entry = True
                continue
            try:
                art_raw = item.get("artifact", item)
                artifact = CachedFileArtifact.from_dict(art_raw)
                skel_eval_raw = item.get("skeleton_evaluated", artifact.skeleton_content is not None)
                if not isinstance(skel_eval_raw, bool):
                    raise ValueError("Invalid skeleton_evaluated flag")
                limits_sig_raw = item.get("limits_sig", "")
                if not isinstance(limits_sig_raw, str):
                    raise ValueError("Invalid limits_sig")
            except (ValueError, TypeError):
                had_bad_entry = True
                continue

            key = self._make_content_key(
                content_sha256=artifact.content_sha256,
                language=artifact.language,
                rel_path=artifact.rel_path,
                redact=True,
                limits_sig=limits_sig_raw,
            )
            rec = _CacheRecord(
                key=key,
                artifact=artifact,
                redact=True,
                skeleton_evaluated=skel_eval_raw,
                limits_sig=limits_sig_raw,
                mem_redacted_text=None,
            )
            self._records[key] = rec
            self._records.move_to_end(key)
            self._index_stat_for_record(rec)
            loaded_count += 1

        if had_bad_entry:
            self.recovered_from_corruption = True

        prev_len = len(self._records)
        self._enforce_entry_cap()
        self._dirty = had_bad_entry or (len(self._records) < prev_len)
        return len(self._records)

    def _serialize_persistable_bytes(self, records: Iterable[_CacheRecord]) -> bytes:
        serialized_entries: list[dict[str, Any]] = []
        for rec in records:
            if not rec.redact:
                continue
            art = rec.artifact
            if art.skeleton_content is not None:
                safe_skel = redact_secrets(art.skeleton_content, file_path=art.rel_path).text
                if safe_skel != art.skeleton_content:
                    art = replace(art, skeleton_content=safe_skel)
                    rec.artifact = art
            serialized_entries.append(
                {
                    "skeleton_evaluated": rec.skeleton_evaluated,
                    "limits_sig": rec.limits_sig,
                    "artifact": art.to_dict(),
                }
            )

        envelope = {
            "schema_version": CACHE_SCHEMA_VERSION,
            "entries": serialized_entries,
        }
        return (json.dumps(envelope, separators=(",", ":"), ensure_ascii=False) + "\n").encode(
            "utf-8"
        )

    def save(self) -> Path | None:
        """Atomically persist redacted cache entries to `cache_path` within `max_cache_bytes`."""
        if self._cache_path is None:
            return None

        self._enforce_entry_cap()
        encoded = self._serialize_persistable_bytes(self._records.values())

        # Enforce max_cache_bytes cap by evicting oldest persistable LRU entries first
        while len(encoded) > self._max_cache_bytes and any(
            r.redact for r in self._records.values()
        ):
            # Pop the oldest redact=True entry (or oldest overall entry)
            oldest_persist_key = next(k for k, r in self._records.items() if r.redact)
            del self._records[oldest_persist_key]
            self._prune_stat_keys_for_record_key(oldest_persist_key)
            self.stats.evictions += 1
            encoded = self._serialize_persistable_bytes(self._records.values())

        parent_dir = self._cache_path.parent
        parent_dir.mkdir(parents=True, exist_ok=True)

        tmp_name: str | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=parent_dir,
                prefix=".ctxpack-cache-",
                suffix=".tmp",
                delete=False,
            ) as tmp_file:
                tmp_name = tmp_file.name
                tmp_file.write(encoded)
                tmp_file.flush()
                try:
                    os.fsync(tmp_file.fileno())
                except OSError:
                    pass

            os.replace(tmp_name, self._cache_path)
            tmp_name = None
        finally:
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass

        self._dirty = False
        return self._cache_path


__all__ = [
    "CACHE_SCHEMA_VERSION",
    "CachedFileArtifact",
    "CacheStats",
    "DEFAULT_CACHE_FILENAME",
    "DEFAULT_MAX_CACHE_BYTES",
    "DEFAULT_MAX_CACHE_ENTRIES",
    "PackCache",
    "compute_content_sha256",
    "resolve_cache_path",
]
