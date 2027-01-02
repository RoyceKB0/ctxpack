"""Debounced workspace watcher and live context bundle auto-refresher (`ctxpack watch`)."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
import os
from pathlib import Path
import tempfile
import time
from typing import Any

from ctxpack.cache import DEFAULT_CACHE_FILENAME, PackCache, compute_content_sha256
from ctxpack.packer import PackOptions, PackResult, pack_files
from ctxpack.scanner import ScannedFile, scan_repository

FileFingerprint = tuple[int, float, str]


@dataclass(slots=True, frozen=True)
class WorkspaceChangeEvent:
    """Snapshot delta and token budget telemetry emitted when watched workspace files change."""

    timestamp: float
    added: tuple[str, ...]
    modified: tuple[str, ...]
    deleted: tuple[str, ...]
    total_tokens: int
    token_delta: int
    files_included: int
    fill_ratio: float | None

    @property
    def has_changes(self) -> bool:
        """Return True if at least one file was added, modified, or deleted."""
        return bool(self.added or self.modified or self.deleted)

    def to_dict(self) -> dict[str, Any]:
        """Serialize workspace change event into a JSON-compatible dictionary."""
        return {
            "timestamp": self.timestamp,
            "added": list(self.added),
            "modified": list(self.modified),
            "deleted": list(self.deleted),
            "has_changes": self.has_changes,
            "total_tokens": self.total_tokens,
            "token_delta": self.token_delta,
            "files_included": self.files_included,
            "fill_ratio": self.fill_ratio,
        }


def format_watch_event_line(event: WorkspaceChangeEvent) -> str:
    """Format a concise single-line terminal status summary for a WorkspaceChangeEvent."""
    sign = "+" if event.token_delta >= 0 else ""
    fill_part = (
        f" | fill: {event.fill_ratio * 100.0:.1f}%"
        if event.fill_ratio is not None
        else ""
    )
    return (
        f"[watch] +{len(event.added)} ~{len(event.modified)} -{len(event.deleted)} files"
        f" | {event.total_tokens:,} tok ({sign}{event.token_delta:,})"
        f" | included: {event.files_included}{fill_part}"
    )


def _rel_path_within_root(candidate: Path, root: Path) -> str | None:
    """Return POSIX path of candidate relative to root if inside root, else None."""
    cand_resolved = candidate.resolve()
    root_resolved = root.resolve()
    if root_resolved.is_file():
        if os.path.normcase(str(cand_resolved)) == os.path.normcase(str(root_resolved)):
            return root_resolved.name
        return None

    try:
        return cand_resolved.relative_to(root_resolved).as_posix()
    except ValueError:
        if os.name == "nt":
            cand_norm = Path(os.path.normcase(str(cand_resolved)))
            root_norm = Path(os.path.normcase(str(root_resolved)))
            try:
                return cand_norm.relative_to(root_norm).as_posix()
            except ValueError:
                return None
        return None


def _is_atomic_temp_filename(basename: str) -> bool:
    return (
        basename.startswith((".ctxpack-cache-", ".ctxpack-watch-"))
        and basename.endswith(".tmp")
    )


def _write_text_atomically(destination: Path, text: str) -> None:
    """Atomically write UTF-8 text to destination using a sibling temporary file + os.replace."""
    parent_dir = destination.parent
    parent_dir.mkdir(parents=True, exist_ok=True)
    encoded = text.encode("utf-8")

    tmp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=parent_dir,
            prefix=".ctxpack-watch-",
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

        os.replace(tmp_name, destination)
        tmp_name = None
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


class ContextWatcher:
    """Incremental polling workspace watcher and live context bundle auto-refresher.

    Maintains `{rel_path: (size_bytes, mtime, sha256)}` fingerprints alongside a `PackCache`
    to detect `added`, `modified`, and `deleted` workspace files while automatically excluding
    its own `output_path` and `.ctxpack-cache.json` to prevent self-trigger loops.
    """

    def __init__(
        self,
        root: str | Path = ".",
        *,
        output_path: str | Path | None = None,
        pack_options: PackOptions | None = None,
        cache: PackCache | None = None,
        window_tokens: int | None = None,
        debounce_sec: float = 0.0,
        time_fn: Callable[[], float] = time.time,
        debounce_sleep_fn: Callable[[float], None] = time.sleep,
        extra_ignore_paths: Sequence[str | Path] = (),
    ) -> None:
        target = Path(root).resolve()
        if not target.exists():
            raise FileNotFoundError(f"Path does not exist: {root}")

        if window_tokens is not None and (isinstance(window_tokens, bool) or window_tokens <= 0):
            raise ValueError("window_tokens must be a positive integer or None")
        if isinstance(debounce_sec, bool) or debounce_sec < 0.0:
            raise ValueError("debounce_sec must be >= 0.0")

        resolved_output = Path(output_path).resolve() if output_path is not None else None
        if (
            resolved_output is not None
            and target.is_file()
            and os.path.normcase(str(resolved_output)) == os.path.normcase(str(target))
        ):
            raise ValueError("output_path cannot overwrite the watched source file")

        self._root: Path = target
        self._root_name: str = target.name or str(target)
        self._output_path: Path | None = resolved_output
        self._pack_options: PackOptions = pack_options or PackOptions()
        self._cache: PackCache = cache if cache is not None else PackCache()
        self._window_tokens: int | None = window_tokens
        self._debounce_sec: float = float(debounce_sec)
        self._time_fn: Callable[[], float] = time_fn
        self._debounce_sleep_fn: Callable[[float], None] = debounce_sleep_fn
        self._extra_ignore_paths: tuple[Path, ...] = tuple(
            Path(p).resolve() for p in extra_ignore_paths
        )

        self._excluded_abs_norm: frozenset[str] = self._build_excluded_abs_norm()
        self._excluded_rel_norm: frozenset[str] = self._build_excluded_rel_norm()

        self._snapshot: dict[str, FileFingerprint] = {}
        self._initialized: bool = False
        self._last_tokens: int = 0
        self._last_result: PackResult | None = None
        self._last_event: WorkspaceChangeEvent | None = None
        self._cycle_count: int = 0

    @property
    def root(self) -> Path:
        """Resolved root directory (or file) watched by this watcher."""
        return self._root

    @property
    def root_name(self) -> str:
        """Display name of the watched root."""
        return self._root_name

    @property
    def output_path(self) -> Path | None:
        """Resolved output bundle file path updated on changes, or None."""
        return self._output_path

    @property
    def pack_options(self) -> PackOptions:
        """Active PackOptions used to render refreshed context bundles."""
        return self._pack_options

    @property
    def cache(self) -> PackCache:
        """Active PackCache instance accelerating incremental bundle refreshes."""
        return self._cache

    @property
    def last_result(self) -> PackResult | None:
        """Most recent PackResult produced by `step()`, or None before initial build."""
        return self._last_result

    @property
    def last_event(self) -> WorkspaceChangeEvent | None:
        """Most recent WorkspaceChangeEvent emitted by `step()`, or None before initial build."""
        return self._last_event

    @property
    def snapshot(self) -> dict[str, FileFingerprint]:
        """Copy of current `{rel_path: (size_bytes, mtime, sha256)}` workspace fingerprints."""
        return dict(self._snapshot)

    @property
    def cycle_count(self) -> int:
        """Total number of poll cycles executed via `step()`."""
        return self._cycle_count

    def _normalize_rel_key(self, rel_path: str) -> str:
        norm = rel_path.replace("\\", "/")
        return norm.lower() if os.name == "nt" else norm

    def _build_excluded_abs_norm(self) -> frozenset[str]:
        candidates: list[Path] = list(self._extra_ignore_paths)
        if self._output_path is not None:
            candidates.append(self._output_path)
        if self._cache.cache_path is not None:
            candidates.append(self._cache.cache_path)
        return frozenset(os.path.normcase(str(p.resolve())) for p in candidates)

    def _build_excluded_rel_norm(self) -> frozenset[str]:
        rels: set[str] = set()
        candidates: list[Path] = list(self._extra_ignore_paths)
        if self._output_path is not None:
            candidates.append(self._output_path)
        if self._cache.cache_path is not None:
            candidates.append(self._cache.cache_path)

        for cand in candidates:
            rel = _rel_path_within_root(cand, self._root)
            if rel is not None:
                rels.add(self._normalize_rel_key(rel))
        return frozenset(rels)

    def _is_excluded_file(self, file: ScannedFile) -> bool:
        basename = file.rel_path.rsplit("/", 1)[-1]
        if basename == DEFAULT_CACHE_FILENAME or _is_atomic_temp_filename(basename):
            return True
        if os.name == "nt" and basename.lower() == DEFAULT_CACHE_FILENAME.lower():
            return True
        if self._normalize_rel_key(file.rel_path) in self._excluded_rel_norm:
            return True
        if os.path.normcase(str(file.path.resolve())) in self._excluded_abs_norm:
            return True
        return False

    def _scan_and_fingerprint(
        self,
    ) -> tuple[list[ScannedFile], dict[str, FileFingerprint]]:
        raw_files = scan_repository(self._root, self._pack_options.scan_options)
        filtered: list[ScannedFile] = []
        fingerprints: dict[str, FileFingerprint] = {}

        for f in raw_files:
            if self._is_excluded_file(f):
                continue
            filtered.append(f)
            norm_mtime = round(float(f.mtime), 6)
            prev_fp = self._snapshot.get(f.rel_path)
            # Compute SHA-256 directly on loaded content so sub-ms same-size NTFS writes are caught
            digest = compute_content_sha256(f.content)
            if (
                prev_fp is not None
                and prev_fp[0] == f.size_bytes
                and prev_fp[1] == norm_mtime
                and prev_fp[2] == digest
            ):
                fingerprints[f.rel_path] = prev_fp
            else:
                fingerprints[f.rel_path] = (f.size_bytes, norm_mtime, digest)

        return filtered, fingerprints

    @staticmethod
    def _diff_snapshots(
        previous: dict[str, FileFingerprint],
        current: dict[str, FileFingerprint],
    ) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
        prev_keys = set(previous)
        curr_keys = set(current)
        added = tuple(sorted(curr_keys - prev_keys))
        deleted = tuple(sorted(prev_keys - curr_keys))
        modified = tuple(
            sorted(k for k in (curr_keys & prev_keys) if current[k][2] != previous[k][2])
        )
        return added, modified, deleted

    def _compute_fill_ratio(self, total_tokens: int) -> float | None:
        capacity = (
            self._window_tokens
            if self._window_tokens is not None
            else self._pack_options.budget
        )
        if capacity is None or capacity <= 0:
            return None
        return round(total_tokens / capacity, 4)

    def _pack_with_cache(self, files: Sequence[ScannedFile]) -> PackResult:
        opts = self._pack_options
        if hasattr(opts, "cache"):
            if getattr(opts, "cache", None) is None:
                opts = replace(opts, cache=self._cache)
            return pack_files(files, root_name=self._root_name, options=opts)

        # Standalone compatibility before PackOptions.cache is wired in packer.py
        need_skel = opts.skeleton or opts.auto_skeleton
        for f in files:
            self._cache.get_or_compute(
                f,
                redact=opts.redact,
                compute_skeleton=need_skel,
                json_limits=opts.json_limits,
                data_limits=opts.data_limits,
            )
        return pack_files(files, root_name=self._root_name, options=opts)

    def step(self) -> tuple[WorkspaceChangeEvent | None, PackResult | None]:
        """Execute a single workspace poll cycle.

        Returns `(event, pack_result)` on the initial build or whenever tracked workspace files
        were added, modified, or deleted (atomically writing `output_path` if configured).
        Returns `(None, None)` when no workspace changes occurred since the previous cycle.
        """
        self._cycle_count += 1
        files, curr_snapshot = self._scan_and_fingerprint()
        added, modified, deleted = self._diff_snapshots(self._snapshot, curr_snapshot)

        if self._initialized and not (added or modified or deleted):
            return None, None

        # Optional burst debounce coalescing on post-initial edits
        if self._initialized and self._debounce_sec > 0.0:
            max_debounce_rounds = 3
            for _ in range(max_debounce_rounds):
                self._debounce_sleep_fn(self._debounce_sec)
                next_files, next_snapshot = self._scan_and_fingerprint()
                step_a, step_m, step_d = self._diff_snapshots(curr_snapshot, next_snapshot)
                files = next_files
                curr_snapshot = next_snapshot
                if not (step_a or step_m or step_d):
                    break
            added, modified, deleted = self._diff_snapshots(self._snapshot, curr_snapshot)
            if not (added or modified or deleted):
                return None, None

        for rel_del in deleted:
            self._cache.invalidate_stat(rel_del)

        pack_opts = self._pack_options
        if pack_opts.smart_rank and pack_opts.git_hotspots is None and self._root.is_dir():
            from ctxpack.git_ctx import compute_git_hotspots

            hotspots = compute_git_hotspots(self._root)
            if hotspots:
                self._pack_options = replace(pack_opts, git_hotspots=hotspots)

        result = self._pack_with_cache(files)

        if self._output_path is not None:
            _write_text_atomically(self._output_path, result.rendered)

        if self._cache.cache_path is not None and self._cache.dirty:
            self._cache.save()

        token_delta = result.total_tokens - self._last_tokens
        event = WorkspaceChangeEvent(
            timestamp=float(self._time_fn()),
            added=added,
            modified=modified,
            deleted=deleted,
            total_tokens=result.total_tokens,
            token_delta=token_delta,
            files_included=len(result.entries),
            fill_ratio=self._compute_fill_ratio(result.total_tokens),
        )

        self._snapshot = curr_snapshot
        self._initialized = True
        self._last_tokens = result.total_tokens
        self._last_result = result
        self._last_event = event
        return event, result

    def run(
        self,
        *,
        poll_interval_sec: float = 1.0,
        max_cycles: int | None = None,
        on_event: Callable[[WorkspaceChangeEvent, PackResult], None] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> list[WorkspaceChangeEvent]:
        """Run a polling watch loop, exiting cleanly on `max_cycles` or `KeyboardInterrupt`."""
        if isinstance(poll_interval_sec, bool) or poll_interval_sec < 0.0:
            raise ValueError("poll_interval_sec must be >= 0.0")
        if max_cycles is not None and (isinstance(max_cycles, bool) or max_cycles <= 0):
            raise ValueError("max_cycles must be a positive integer or None")

        emitted: list[WorkspaceChangeEvent] = []
        cycles = 0
        try:
            while max_cycles is None or cycles < max_cycles:
                cycles += 1
                event, result = self.step()
                if event is not None and result is not None:
                    emitted.append(event)
                    if on_event is not None:
                        on_event(event, result)
                if max_cycles is not None and cycles >= max_cycles:
                    break
                sleep_fn(poll_interval_sec)
        except KeyboardInterrupt:
            pass
        finally:
            if self._cache.cache_path is not None and self._cache.dirty:
                self._cache.save()

        return emitted


__all__ = [
    "ContextWatcher",
    "FileFingerprint",
    "WorkspaceChangeEvent",
    "format_watch_event_line",
]
