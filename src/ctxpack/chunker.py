"""Multi-chunk context window splitter (`ctxpack split`) with shared Global Repository Map."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape, quoteattr as xml_quoteattr

from ctxpack.packer import BundleFormat, EntryMode, PackedEntry, compute_file_priority
from ctxpack.redactor import redact_secrets
from ctxpack.scanner import ScanOptions, ScannedFile, scan_repository
from ctxpack.skeleton import skeletonize, supports_skeleton
from ctxpack.tokenizer import estimate_file_tokens, estimate_tokens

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
    "GitIgnore": "gitignore",
    "Text": "text",
}

_TEST_TOP_DIRS: frozenset[str] = frozenset(
    {"tests", "test", "__tests__", "spec", "specs"}
)
_SECONDARY_TOP_DIRS: frozenset[str] = frozenset(
    {"docs", "examples", "benchmarks", "bench", "scripts"}
)
_MODULE_INTRO_NAMES: frozenset[str] = frozenset(
    {
        "readme.md",
        "readme.rst",
        "pyproject.toml",
        "package.json",
        "cargo.toml",
        "go.mod",
        "__init__.py",
        "index.ts",
        "index.tsx",
        "index.js",
        "mod.rs",
        "lib.rs",
    }
)

_ILLEGAL_XML_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_BACKTICK_RUN_RE = re.compile(r"`+")


@dataclass(slots=True)
class ContextChunk:
    """A single self-contained context window chunk (Part k of N)."""

    index: int
    total_chunks: int
    entries: list[PackedEntry]
    tokens: int
    budget: int
    fill_ratio: float
    directories: tuple[str, ...]
    rendered: str


@dataclass(slots=True)
class ChunkSplitResult:
    """Multi-chunk split result covering an entire repository within per-chunk token budgets."""

    root_name: str
    chunks: list[ContextChunk]
    oversized_skeletonized: list[str]
    omitted_oversized: list[str]
    total_files: int
    total_tokens: int
    chunk_budget: int
    output_format: BundleFormat

    @property
    def chunk_count(self) -> int:
        """Number of emitted context chunks."""
        return len(self.chunks)

    @property
    def content_tokens(self) -> int:
        """Total raw file content tokens packed across all chunks."""
        return sum(e.tokens for c in self.chunks for e in c.entries)

    @property
    def redaction_count(self) -> int:
        """Total secret redactions across all packed entries."""
        return sum(e.redaction_count for c in self.chunks for e in c.entries)


@dataclass(slots=True)
class _ChunkCandidate:
    rel_path: str
    directory: str
    language: str
    priority: float
    full_content: str
    full_tokens: int
    skel_content: str
    skel_tokens: int
    can_skeletonize: bool
    redaction_count: int


@dataclass(slots=True, frozen=True)
class _DirMapRow:
    directory: str
    file_count: int
    parts: tuple[int, ...]


@dataclass(slots=True, frozen=True)
class _FileMapRow:
    rel_path: str
    part: int
    mode: EntryMode


def _directory_of(rel_path: str) -> str:
    slash_idx = rel_path.rfind("/")
    return "." if slash_idx == -1 else rel_path[:slash_idx]


def _directory_locality_key(directory: str) -> tuple[int, str]:
    if directory == ".":
        return (0, "")
    top = directory.split("/", 1)[0].lower()
    if top in _TEST_TOP_DIRS:
        return (3, directory)
    if top in _SECONDARY_TOP_DIRS:
        return (2, directory)
    return (1, directory)


def _file_within_dir_key(cand: _ChunkCandidate) -> tuple[int, str]:
    basename = cand.rel_path.rsplit("/", 1)[-1].lower()
    is_intro = 0 if basename in _MODULE_INTRO_NAMES else 1
    return (is_intro, cand.rel_path)


def _make_packed_entry(cand: _ChunkCandidate, mode: EntryMode) -> PackedEntry:
    if mode == "skeleton" and cand.can_skeletonize:
        return PackedEntry(
            rel_path=cand.rel_path,
            language=cand.language,
            mode="skeleton",
            content=cand.skel_content,
            tokens=cand.skel_tokens,
            original_tokens=cand.full_tokens,
            priority=cand.priority,
            redaction_count=cand.redaction_count,
        )
    return PackedEntry(
        rel_path=cand.rel_path,
        language=cand.language,
        mode="full",
        content=cand.full_content,
        tokens=cand.full_tokens,
        original_tokens=cand.full_tokens,
        priority=cand.priority,
        redaction_count=cand.redaction_count,
    )


def _fence_for_content(content: str) -> str:
    max_ticks = 2
    for match in _BACKTICK_RUN_RE.finditer(content):
        run_len = len(match.group(0))
        if run_len > max_ticks:
            max_ticks = run_len
    return "`" * max(3, max_ticks + 1)


def _clean_xml_text(text: str) -> str:
    return _ILLEGAL_XML_CHARS_RE.sub("", text)


def _format_parts_compact(parts: Sequence[int]) -> str:
    if not parts:
        return ""
    if len(parts) == 1:
        return f"Part {parts[0]}"
    if parts[-1] - parts[0] == len(parts) - 1:
        return f"Parts {parts[0]}-{parts[-1]}"
    return "Parts " + ",".join(str(p) for p in parts)


def _build_global_map_rows(
    chunks_entries: Sequence[Sequence[PackedEntry]],
) -> tuple[list[_DirMapRow], list[_FileMapRow]]:
    dir_counts: dict[str, int] = {}
    dir_parts: dict[str, list[int]] = {}
    file_rows: list[_FileMapRow] = []

    for part_idx, entries in enumerate(chunks_entries, start=1):
        for entry in entries:
            d = _directory_of(entry.rel_path)
            dir_counts[d] = dir_counts.get(d, 0) + 1
            plist = dir_parts.setdefault(d, [])
            if not plist or plist[-1] != part_idx:
                plist.append(part_idx)
            file_rows.append(_FileMapRow(rel_path=entry.rel_path, part=part_idx, mode=entry.mode))

    dir_rows = [
        _DirMapRow(
            directory=d,
            file_count=dir_counts[d],
            parts=tuple(sorted(set(dir_parts[d]))),
        )
        for d in sorted(dir_counts, key=_directory_locality_key)
    ]
    return dir_rows, file_rows


def _select_map_limits(
    chunk_budget: int,
    output_format: BundleFormat,
    map_detail_level: int,
    total_dirs: int,
    total_files: int,
) -> tuple[int, int]:
    """Choose (max_dirs_shown, max_files_shown) so the Global Map never crowds out payload."""
    if map_detail_level <= 0:
        return (0, 0)

    map_token_cap = min(2_400, max(0, int(chunk_budget * 0.28)))
    per_dir_tok = 16 if output_format == "json" else (12 if output_format == "xml" else 9)
    per_file_tok = 18 if output_format == "json" else (13 if output_format == "xml" else 9)

    if map_detail_level == 1:
        max_dirs = min(total_dirs, max(1, map_token_cap // per_dir_tok)) if map_token_cap >= per_dir_tok else 0
        return (max_dirs, 0)

    dir_cap = max(per_dir_tok, int(map_token_cap * 0.40))
    max_dirs = min(total_dirs, dir_cap // per_dir_tok) if map_token_cap >= per_dir_tok else 0
    used_by_dirs = max_dirs * per_dir_tok
    rem_for_files = max(0, map_token_cap - used_by_dirs)
    max_files = min(total_files, rem_for_files // per_file_tok)
    return (max_dirs, max_files)


def _render_markdown_chunk(
    *,
    root_name: str,
    index: int,
    total_chunks: int,
    entries: Sequence[PackedEntry],
    chunk_budget: int,
    include_global_map: bool,
    dir_rows: Sequence[_DirMapRow],
    file_rows: Sequence[_FileMapRow],
    max_dirs: int,
    max_files: int,
) -> str:
    content_toks = sum(e.tokens for e in entries)
    full_cnt = sum(1 for e in entries if e.mode == "full")
    skel_cnt = sum(1 for e in entries if e.mode == "skeleton")
    total_repo_files = len(file_rows)

    lines: list[str] = [
        f"# Context Chunk: {root_name} (Part {index} of {total_chunks})",
        "",
        (
            f"- Part: {index}/{total_chunks}"
            f" | Chunk files: {len(entries)} ({full_cnt} full, {skel_cnt} skeleton)"
            f" | Repo files: {total_repo_files}"
            f" | Content tokens: ~{content_toks} / {chunk_budget} budget"
        ),
    ]

    if include_global_map:
        lines.append("")
        lines.append(f"## Part {index} of {total_chunks} | Global File Index & Directory Map")
        if max_dirs > 0 and dir_rows:
            lines.append("### Directory Map")
            for dr in dir_rows[:max_dirs]:
                flabel = "file" if dr.file_count == 1 else "files"
                lines.append(
                    f"- `{dr.directory}` ({dr.file_count} {flabel} -> {_format_parts_compact(dr.parts)})"
                )
            if len(dir_rows) > max_dirs:
                lines.append(f"- ... (+{len(dir_rows) - max_dirs} more directories)")

        if max_files > 0 and file_rows:
            lines.append("### Global File Index")
            for fr in file_rows[:max_files]:
                here = " (this chunk)" if fr.part == index else ""
                lines.append(f"- `{fr.rel_path}` -> Part {fr.part} [{fr.mode}]{here}")
            if len(file_rows) > max_files:
                lines.append(
                    f"- ... (+{len(file_rows) - max_files} more files across Parts 1-{total_chunks})"
                )
        elif file_rows and max_dirs == 0:
            lines.append(f"- {total_repo_files} total files distributed across Parts 1-{total_chunks}")

    for e in entries:
        lines.append("")
        lines.append(f"## {e.rel_path} [{e.mode}]")
        tag = _FENCE_TAG_BY_LANGUAGE.get(e.language, "text")
        fence = _fence_for_content(e.content)
        body = e.content.rstrip("\n")
        lines.append(f"{fence}{tag}")
        if body:
            lines.append(body)
        lines.append(fence)

    lines.append("")
    return "\n".join(lines)


def _render_xml_chunk(
    *,
    root_name: str,
    index: int,
    total_chunks: int,
    entries: Sequence[PackedEntry],
    chunk_budget: int,
    include_global_map: bool,
    dir_rows: Sequence[_DirMapRow],
    file_rows: Sequence[_FileMapRow],
    max_dirs: int,
    max_files: int,
) -> str:
    content_toks = sum(e.tokens for e in entries)
    full_cnt = sum(1 for e in entries if e.mode == "full")
    skel_cnt = sum(1 for e in entries if e.mode == "skeleton")
    redactions = sum(e.redaction_count for e in entries)

    lines: list[str] = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        (
            f"<context_chunk"
            f" repository={xml_quoteattr(_clean_xml_text(root_name))}"
            f' part="{index}"'
            f' total_parts="{total_chunks}"'
            f' label="Part {index} of {total_chunks}"'
            f' files_in_chunk="{len(entries)}"'
            f' full_files="{full_cnt}"'
            f' skeleton_files="{skel_cnt}"'
            f' total_files="{len(file_rows)}"'
            f' content_tokens="{content_toks}"'
            f' budget="{chunk_budget}"'
            f' redactions="{redactions}">'
        ),
    ]

    if include_global_map:
        map_title = f"Part {index} of {total_chunks} | Global File Index & Directory Map"
        lines.append(f"  <global_map title={xml_quoteattr(map_title)}>")
        lines.append(f'    <directories total="{len(dir_rows)}">')
        for dr in dir_rows[:max_dirs]:
            parts_csv = ",".join(str(p) for p in dr.parts)
            lines.append(
                f"      <directory path={xml_quoteattr(dr.directory)}"
                f' files="{dr.file_count}"'
                f' parts="{parts_csv}" />'
            )
        lines.append("    </directories>")
        lines.append(f'    <file_index total="{len(file_rows)}">')
        for fr in file_rows[:max_files]:
            curr = "true" if fr.part == index else "false"
            lines.append(
                f"      <entry path={xml_quoteattr(fr.rel_path)}"
                f' part="{fr.part}"'
                f' mode="{fr.mode}"'
                f' current_chunk="{curr}" />'
            )
        lines.append("    </file_index>")
        lines.append("  </global_map>")

    lines.append("  <files>")
    for e in entries:
        escaped_body = xml_escape(_clean_xml_text(e.content))
        lines.append(
            f"    <file path={xml_quoteattr(e.rel_path)}"
            f" language={xml_quoteattr(e.language)}"
            f' mode="{e.mode}"'
            f' tokens="{e.tokens}">{escaped_body}</file>'
        )
    lines.append("  </files>")
    lines.append("</context_chunk>\n")
    return "\n".join(lines)


def _render_json_chunk(
    *,
    root_name: str,
    index: int,
    total_chunks: int,
    entries: Sequence[PackedEntry],
    chunk_budget: int,
    include_global_map: bool,
    dir_rows: Sequence[_DirMapRow],
    file_rows: Sequence[_FileMapRow],
    max_dirs: int,
    max_files: int,
) -> str:
    chunk_dirs = list(dict.fromkeys(_directory_of(e.rel_path) for e in entries))
    payload: dict[str, object] = {
        "repository": root_name,
        "part": index,
        "total_parts": total_chunks,
        "label": f"Part {index} of {total_chunks}",
        "metadata": {
            "chunk_index": index,
            "total_chunks": total_chunks,
            "files_in_chunk": len(entries),
            "full_files": sum(1 for e in entries if e.mode == "full"),
            "skeleton_files": sum(1 for e in entries if e.mode == "skeleton"),
            "total_repo_files": len(file_rows),
            "content_tokens": sum(e.tokens for e in entries),
            "budget": chunk_budget,
            "redactions": sum(e.redaction_count for e in entries),
            "directories": chunk_dirs,
        },
    }

    if include_global_map:
        payload["global_map"] = {
            "title": f"Part {index} of {total_chunks} | Global File Index & Directory Map",
            "total_directories": len(dir_rows),
            "total_files": len(file_rows),
            "directories": [
                {
                    "directory": dr.directory,
                    "files": dr.file_count,
                    "parts": list(dr.parts),
                }
                for dr in dir_rows[:max_dirs]
            ],
            "files": [
                {
                    "path": fr.rel_path,
                    "part": fr.part,
                    "mode": fr.mode,
                    "in_this_chunk": fr.part == index,
                }
                for fr in file_rows[:max_files]
            ],
        }

    payload["files"] = [
        {
            "path": e.rel_path,
            "language": e.language,
            "mode": e.mode,
            "tokens": e.tokens,
            "original_tokens": e.original_tokens,
            "priority": e.priority,
            "redactions": e.redaction_count,
            "content": e.content,
        }
        for e in entries
    ]
    return json.dumps(payload, indent=2) + "\n"


def _render_single_chunk(
    *,
    root_name: str,
    index: int,
    total_chunks: int,
    entries: Sequence[PackedEntry],
    chunk_budget: int,
    output_format: BundleFormat,
    include_global_map: bool,
    dir_rows: Sequence[_DirMapRow],
    file_rows: Sequence[_FileMapRow],
    map_detail_level: int,
) -> str:
    max_dirs, max_files = _select_map_limits(
        chunk_budget=chunk_budget,
        output_format=output_format,
        map_detail_level=map_detail_level if include_global_map else 0,
        total_dirs=len(dir_rows),
        total_files=len(file_rows),
    )
    if output_format == "markdown":
        return _render_markdown_chunk(
            root_name=root_name,
            index=index,
            total_chunks=total_chunks,
            entries=entries,
            chunk_budget=chunk_budget,
            include_global_map=include_global_map,
            dir_rows=dir_rows,
            file_rows=file_rows,
            max_dirs=max_dirs,
            max_files=max_files,
        )
    if output_format == "xml":
        return _render_xml_chunk(
            root_name=root_name,
            index=index,
            total_chunks=total_chunks,
            entries=entries,
            chunk_budget=chunk_budget,
            include_global_map=include_global_map,
            dir_rows=dir_rows,
            file_rows=file_rows,
            max_dirs=max_dirs,
            max_files=max_files,
        )
    if output_format == "json":
        return _render_json_chunk(
            root_name=root_name,
            index=index,
            total_chunks=total_chunks,
            entries=entries,
            chunk_budget=chunk_budget,
            include_global_map=include_global_map,
            dir_rows=dir_rows,
            file_rows=file_rows,
            max_dirs=max_dirs,
            max_files=max_files,
        )
    raise ValueError(f"Unsupported bundle format: {output_format}")


def _estimate_entry_packed_cost(entry: PackedEntry, output_format: BundleFormat) -> int:
    if output_format == "json":
        # JSON indentation + string escaping (\n, \") adds ~12% + fixed field overhead
        return int(entry.tokens * 1.12) + 34
    if output_format == "xml":
        return int(entry.tokens * 1.03) + 20
    return entry.tokens + 14


def _probe_solitary_entry_fits(
    entry: PackedEntry,
    *,
    root_name: str,
    chunk_budget: int,
    output_format: BundleFormat,
    include_global_map: bool,
) -> bool:
    """Test if a single entry can fit inside its own chunk within chunk_budget."""
    dir_row = _DirMapRow(directory=_directory_of(entry.rel_path), file_count=1, parts=(1,))
    file_row = _FileMapRow(rel_path=entry.rel_path, part=1, mode=entry.mode)
    # Test from normal map detail down to minimal title-only map detail
    for detail in (2, 1, 0):
        rendered = _render_single_chunk(
            root_name=root_name,
            index=1,
            total_chunks=1,
            entries=(entry,),
            chunk_budget=chunk_budget,
            output_format=output_format,
            include_global_map=include_global_map,
            dir_rows=(dir_row,),
            file_rows=(file_row,),
            map_detail_level=detail,
        )
        if estimate_tokens(rendered, is_code=True) <= chunk_budget:
            return True
    return False


def _estimate_usable_chunk_payload(
    *,
    root_name: str,
    chunk_budget: int,
    output_format: BundleFormat,
    include_global_map: bool,
    dir_count: int,
    file_count: int,
) -> int:
    """Measure empty-chunk + global-map overhead to compute usable per-chunk payload tokens."""
    dummy_dirs = [
        _DirMapRow(directory=f"src/module_{i}", file_count=3, parts=(1,))
        for i in range(dir_count)
    ]
    dummy_files = [
        _FileMapRow(rel_path=f"src/module_{i % max(1, dir_count)}/file_{i}.py", part=1, mode="full")
        for i in range(file_count)
    ]
    empty_rendered = _render_single_chunk(
        root_name=root_name,
        index=1,
        total_chunks=max(1, (file_count // 4) + 1),
        entries=(),
        chunk_budget=chunk_budget,
        output_format=output_format,
        include_global_map=include_global_map,
        dir_rows=dummy_dirs,
        file_rows=dummy_files,
        map_detail_level=2,
    )
    overhead = estimate_tokens(empty_rendered, is_code=True)
    return max(1, chunk_budget - overhead)


def split_files_into_chunks(
    files: Sequence[ScannedFile],
    *,
    root_name: str = "repository",
    chunk_budget: int = 32_000,
    skeleton: bool = False,
    redact: bool = True,
    output_format: BundleFormat = "markdown",
    include_global_map: bool = True,
) -> ChunkSplitResult:
    """Split scanned repository files across N directory-coherent, budget-bounded chunks."""
    if isinstance(chunk_budget, bool) or chunk_budget <= 0:
        raise ValueError("chunk_budget must be a positive integer")
    if output_format not in ("markdown", "xml", "json"):
        raise ValueError(f"Unsupported bundle format: {output_format!r}")

    if not files:
        return ChunkSplitResult(
            root_name=root_name,
            chunks=[],
            oversized_skeletonized=[],
            omitted_oversized=[],
            total_files=0,
            total_tokens=0,
            chunk_budget=chunk_budget,
            output_format=output_format,
        )

    mtimes = [f.mtime for f in files]
    min_mt = min(mtimes)
    max_mt = max(mtimes)

    candidates: list[_ChunkCandidate] = []
    for f in files:
        if redact:
            red = redact_secrets(f.content, file_path=f.rel_path)
            clean_text = red.text
            red_cnt = red.total_count
        else:
            clean_text = f.content
            red_cnt = 0

        full_tok = estimate_file_tokens(f.rel_path, clean_text, f.language)
        can_skel = False
        skel_text = clean_text
        skel_tok = full_tok

        if supports_skeleton(f.language):
            sk = skeletonize(clean_text, file_path=f.rel_path, language=f.language)
            if sk.supported and sk.skeleton_tokens < full_tok:
                can_skel = True
                skel_text = sk.content
                skel_tok = sk.skeleton_tokens

        prio = compute_file_priority(f, min_mtime=min_mt, max_mtime=max_mt)
        candidates.append(
            _ChunkCandidate(
                rel_path=f.rel_path,
                directory=_directory_of(f.rel_path),
                language=f.language,
                priority=prio,
                full_content=clean_text,
                full_tokens=full_tok,
                skel_content=skel_text,
                skel_tokens=skel_tok,
                can_skeletonize=can_skel,
                redaction_count=red_cnt,
            )
        )

    # Sort by directory/module locality so sibling files are grouped together
    candidates.sort(
        key=lambda c: (_directory_locality_key(c.directory), _file_within_dir_key(c))
    )
    cand_by_path: dict[str, _ChunkCandidate] = {c.rel_path: c for c in candidates}

    oversized_skeletonized: list[str] = []
    omitted_oversized: list[str] = []
    packable_entries: list[PackedEntry] = []

    fast_safe_threshold = int(chunk_budget * (0.55 if output_format == "json" else 0.65)) - 60

    for cand in candidates:
        preferred_mode: EntryMode = "skeleton" if (skeleton and cand.can_skeletonize) else "full"
        entry = _make_packed_entry(cand, preferred_mode)

        if entry.tokens <= fast_safe_threshold or _probe_solitary_entry_fits(
            entry,
            root_name=root_name,
            chunk_budget=chunk_budget,
            output_format=output_format,
            include_global_map=include_global_map,
        ):
            packable_entries.append(entry)
            continue

        # Full entry alone exceeds a single chunk_budget -> try auto-skeleton fallback
        if entry.mode == "full" and cand.can_skeletonize:
            skel_entry = _make_packed_entry(cand, "skeleton")
            if _probe_solitary_entry_fits(
                skel_entry,
                root_name=root_name,
                chunk_budget=chunk_budget,
                output_format=output_format,
                include_global_map=include_global_map,
            ):
                oversized_skeletonized.append(cand.rel_path)
                packable_entries.append(skel_entry)
                continue

        omitted_oversized.append(cand.rel_path)

    if not packable_entries:
        return ChunkSplitResult(
            root_name=root_name,
            chunks=[],
            oversized_skeletonized=oversized_skeletonized,
            omitted_oversized=omitted_oversized,
            total_files=0,
            total_tokens=0,
            chunk_budget=chunk_budget,
            output_format=output_format,
        )

    # Group surviving entries by directory while preserving locality order
    dir_groups: list[list[PackedEntry]] = []
    current_dir: str | None = None
    for entry in packable_entries:
        d = _directory_of(entry.rel_path)
        if d != current_dir:
            dir_groups.append([entry])
            current_dir = d
        else:
            dir_groups[-1].append(entry)

    usable_cap = _estimate_usable_chunk_payload(
        root_name=root_name,
        chunk_budget=chunk_budget,
        output_format=output_format,
        include_global_map=include_global_map,
        dir_count=len(dir_groups),
        file_count=len(packable_entries),
    )

    # Pack directory groups into chunks, keeping sibling files together whenever a directory
    # fits intact in a fresh chunk and the current chunk is already well utilized (>= 65%).
    chunks_entries: list[list[PackedEntry]] = []
    current_chunk: list[PackedEntry] = []
    current_used = 0

    for group in dir_groups:
        group_cost = sum(_estimate_entry_packed_cost(e, output_format) for e in group)

        if current_chunk and (current_used + group_cost <= usable_cap):
            current_chunk.extend(group)
            current_used += group_cost
            continue

        if (
            current_chunk
            and group_cost <= usable_cap
            and current_used >= int(usable_cap * 0.40)
        ):
            chunks_entries.append(current_chunk)
            current_chunk = list(group)
            current_used = group_cost
            continue

        for entry in group:
            cost = _estimate_entry_packed_cost(entry, output_format)
            if current_chunk and (current_used + cost > usable_cap):
                chunks_entries.append(current_chunk)
                current_chunk = [entry]
                current_used = cost
            else:
                current_chunk.append(entry)
                current_used += cost

    if current_chunk:
        chunks_entries.append(current_chunk)

    # Exact rendered-token convergence loop: guarantees `chunk.tokens <= chunk_budget`
    # and 100% consistent Global Map part numbers across every emitted chunk.
    map_detail_level = 2
    rendered_texts: list[str] = []
    rendered_tokens: list[int] = []

    while chunks_entries:
        total_chunks = len(chunks_entries)
        dir_rows, file_rows = _build_global_map_rows(chunks_entries)
        rendered_texts = []
        rendered_tokens = []
        overflow_idx: int | None = None

        for idx, entries in enumerate(chunks_entries):
            text = _render_single_chunk(
                root_name=root_name,
                index=idx + 1,
                total_chunks=total_chunks,
                entries=entries,
                chunk_budget=chunk_budget,
                output_format=output_format,
                include_global_map=include_global_map,
                dir_rows=dir_rows,
                file_rows=file_rows,
                map_detail_level=map_detail_level,
            )
            toks = estimate_tokens(text, is_code=True)
            rendered_texts.append(text)
            rendered_tokens.append(toks)
            if overflow_idx is None and toks > chunk_budget:
                overflow_idx = idx

        if overflow_idx is None:
            break

        over_entries = chunks_entries[overflow_idx]
        if len(over_entries) > 1:
            spilled = over_entries.pop()
            if overflow_idx + 1 < len(chunks_entries):
                chunks_entries[overflow_idx + 1].insert(0, spilled)
            else:
                chunks_entries.append([spilled])
            continue

        # Solitary entry in chunks_entries[overflow_idx] exceeded chunk_budget once the
        # full N-chunk Global Map was attached.
        sole_entry = over_entries[0]
        cand = cand_by_path[sole_entry.rel_path]
        if sole_entry.mode == "full" and cand.can_skeletonize:
            over_entries[0] = _make_packed_entry(cand, "skeleton")
            if sole_entry.rel_path not in oversized_skeletonized:
                oversized_skeletonized.append(sole_entry.rel_path)
            continue

        if include_global_map and map_detail_level > 0:
            map_detail_level -= 1
            continue

        # Even solitary skeleton with minimal header exceeds chunk_budget -> omit
        if sole_entry.rel_path in oversized_skeletonized:
            oversized_skeletonized.remove(sole_entry.rel_path)
        if sole_entry.rel_path not in omitted_oversized:
            omitted_oversized.append(sole_entry.rel_path)
        del chunks_entries[overflow_idx]

    total_chunks = len(chunks_entries)
    final_chunks: list[ContextChunk] = []
    for idx, entries in enumerate(chunks_entries):
        toks = rendered_tokens[idx]
        dirs = tuple(dict.fromkeys(_directory_of(e.rel_path) for e in entries))
        final_chunks.append(
            ContextChunk(
                index=idx + 1,
                total_chunks=total_chunks,
                entries=entries,
                tokens=toks,
                budget=chunk_budget,
                fill_ratio=round(toks / chunk_budget, 4),
                directories=dirs,
                rendered=rendered_texts[idx],
            )
        )

    return ChunkSplitResult(
        root_name=root_name,
        chunks=final_chunks,
        oversized_skeletonized=oversized_skeletonized,
        omitted_oversized=omitted_oversized,
        total_files=sum(len(c.entries) for c in final_chunks),
        total_tokens=sum(c.tokens for c in final_chunks),
        chunk_budget=chunk_budget,
        output_format=output_format,
    )


def split_repository(
    root: str | Path = ".",
    *,
    chunk_budget: int = 32_000,
    skeleton: bool = False,
    redact: bool = True,
    output_format: BundleFormat = "markdown",
    include_global_map: bool = True,
    scan_options: ScanOptions | None = None,
) -> ChunkSplitResult:
    """Scan a repository path and split all discovered files across budget-fitted chunks."""
    target = Path(root).resolve()
    files = scan_repository(target, scan_options)
    root_name = target.name or str(target)
    return split_files_into_chunks(
        files,
        root_name=root_name,
        chunk_budget=chunk_budget,
        skeleton=skeleton,
        redact=redact,
        output_format=output_format,
        include_global_map=include_global_map,
    )


split_repository_chunks = split_repository

__all__ = [
    "ChunkSplitResult",
    "ContextChunk",
    "split_files_into_chunks",
    "split_repository",
    "split_repository_chunks",
]
