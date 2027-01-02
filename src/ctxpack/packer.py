"""Token-budget repository context packer with PageRank smart-ranking, blast-radius slicing, KV-cache ordering, and adaptive auto-skeleton degradation."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Mapping, Sequence
from xml.sax.saxutils import escape as xml_escape, quoteattr as xml_quoteattr

from ctxpack.redactor import redact_secrets
from ctxpack.scanner import ScanOptions, ScannedFile, scan_repository
from ctxpack.skeleton import skeletonize, supports_skeleton
from ctxpack.tokenizer import estimate_file_tokens, estimate_tokens

if TYPE_CHECKING:
    from ctxpack.cache import PackCache
    from ctxpack.data_compact import DataLimits
    from ctxpack.json_limits import JsonLimits

BundleFormat = Literal["markdown", "xml", "json"]
EntryMode = Literal["full", "hybrid", "skeleton"]
FocusDirection = Literal["both", "deps", "dependents"]

_DOC_PRIORITY_NAMES: frozenset[str] = frozenset(
    {"readme.md", "readme.rst", "readme.txt", "readme", "architecture.md"}
)

_MANIFEST_NAMES: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "package.json",
        "cargo.toml",
        "go.mod",
        "setup.cfg",
        "composer.json",
    }
)

_ENTRYPOINT_NAMES: frozenset[str] = frozenset(
    {
        "__main__.py",
        "__init__.py",
        "cli.py",
        "main.py",
        "app.py",
        "server.py",
        "api.py",
        "index.ts",
        "index.tsx",
        "index.js",
        "main.ts",
        "main.js",
        "server.ts",
        "app.ts",
        "main.go",
        "main.rs",
        "lib.rs",
        "mod.rs",
        "program.cs",
        "startup.cs",
    }
)

_CORE_TOP_DIRS: frozenset[str] = frozenset(
    {"src", "lib", "pkg", "cmd", "internal", "core", "app", "bin", "include"}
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

_ILLEGAL_XML_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_BACKTICK_RUN_RE = re.compile(r"`+")


@dataclass(slots=True)
class PackOptions:
    """Configuration options for bundling a repository into an LLM context payload."""

    budget: int | None = None
    skeleton: bool = False
    auto_skeleton: bool = False
    output_format: BundleFormat = "markdown"
    redact: bool = True
    scan_options: ScanOptions = field(default_factory=ScanOptions)
    smart_rank: bool = False
    kv_cache_order: bool = False
    include_repo_map: bool = False
    focus_targets: Sequence[str] = field(default_factory=tuple)
    focus_hops: int = 2
    focus_direction: FocusDirection = "both"
    restrict_to_focus: bool = False
    hybrid_monoliths: bool = False
    symbol_targets: Sequence[str] = field(default_factory=tuple)
    symbol_query: str | None = None
    git_hotspots: Mapping[str, float] | None = None
    json_limits: JsonLimits | None = None
    data_limits: DataLimits | None = None
    cache: PackCache | None = None


@dataclass(slots=True)
class PackedEntry:
    """A single file entry included in a packed repository bundle."""

    rel_path: str
    language: str
    mode: EntryMode
    content: str
    tokens: int
    original_tokens: int
    priority: float
    redaction_count: int


@dataclass(slots=True)
class PackResult:
    """Complete packed context bundle together with budget and redaction telemetry."""

    root_name: str
    entries: list[PackedEntry]
    omitted_files: list[str]
    total_tokens: int
    content_tokens: int
    original_repo_tokens: int
    budget: int | None
    redaction_count: int
    redactions_by_kind: dict[str, int]
    output_format: BundleFormat
    rendered: str
    repo_map: str = ""

    @property
    def full_count(self) -> int:
        """Count of files included in full fidelity."""
        return sum(1 for e in self.entries if e.mode == "full")

    @property
    def hybrid_count(self) -> int:
        """Count of files sliced via intra-file hybrid symbol packing."""
        return sum(1 for e in self.entries if e.mode == "hybrid")

    @property
    def skeleton_count(self) -> int:
        """Count of files degraded to structural skeletons."""
        return sum(1 for e in self.entries if e.mode == "skeleton")


@dataclass(slots=True)
class _PreparedCandidate:
    rel_path: str
    language: str
    priority: float
    full_content: str
    full_tokens: int
    skel_content: str
    skel_tokens: int
    can_skeletonize: bool
    redaction_count: int
    hybrid_content: str = ""
    hybrid_tokens: int = 0
    can_hybridize: bool = False


def compute_file_priority(
    file: ScannedFile,
    *,
    min_mtime: float = 0.0,
    max_mtime: float = 0.0,
) -> float:
    """Score file importance for budget allocation (higher = prioritize full fidelity)."""
    parts = file.rel_path.split("/")
    basename_lower = parts[-1].lower()
    top_dir_lower = parts[0].lower() if len(parts) > 1 else ""
    is_test_file = (
        top_dir_lower in _LOW_PRIORITY_TOP_DIRS
        or basename_lower.startswith("test_")
        or basename_lower.endswith(
            ("_test.py", "_test.go", ".test.ts", ".test.js", ".spec.ts", ".spec.js")
        )
    )

    score = 30.0

    if basename_lower in _DOC_PRIORITY_NAMES and len(parts) <= 2:
        score = 115.0
    elif basename_lower in _MANIFEST_NAMES and len(parts) == 1:
        score = 100.0
    elif basename_lower in _ENTRYPOINT_NAMES and not is_test_file:
        score = 90.0 if basename_lower != "__init__.py" else 78.0
    elif top_dir_lower in _CORE_TOP_DIRS and not is_test_file:
        score = 62.0
    elif basename_lower in ("license", "license.md", "license.txt", ".gitignore", ".dockerignore"):
        score = 8.0
    elif is_test_file:
        score = 18.0
    elif top_dir_lower.startswith("."):
        score = 22.0

    # Recency boost (up to +25 points for the most recently modified files)
    if max_mtime > min_mtime:
        norm_recency = (file.mtime - min_mtime) / (max_mtime - min_mtime)
        score += max(0.0, min(1.0, norm_recency)) * 25.0

    # Slight preference for shallower hierarchy depth
    depth_penalty = max(0, len(parts) - 1) * 1.5
    return round(score - depth_penalty, 3)


def _fence_for_content(content: str) -> str:
    max_ticks = 2
    for match in _BACKTICK_RUN_RE.finditer(content):
        run_len = len(match.group(0))
        if run_len > max_ticks:
            max_ticks = run_len
    return "`" * max(3, max_ticks + 1)


def _render_markdown_bundle(
    root_name: str,
    entries: Sequence[PackedEntry],
    omitted_files: Sequence[str],
    budget: int | None,
    redaction_count: int,
    repo_map: str = "",
) -> str:
    content_toks = sum(e.tokens for e in entries)
    full_cnt = sum(1 for e in entries if e.mode == "full")
    hybrid_cnt = sum(1 for e in entries if e.mode == "hybrid")
    skel_cnt = sum(1 for e in entries if e.mode == "skeleton")
    budget_label = f" / {budget} budget" if budget is not None else ""
    mode_breakdown = (
        f"{full_cnt} full, {hybrid_cnt} hybrid, {skel_cnt} skeleton"
        if hybrid_cnt > 0
        else f"{full_cnt} full, {skel_cnt} skeleton"
    )

    lines: list[str] = [
        f"# Context Bundle: {root_name}",
        "",
        (
            f"- Files included: {len(entries)} ({mode_breakdown})"
            f" | Omitted: {len(omitted_files)}"
            f" | Content tokens: ~{content_toks}{budget_label}"
            f" | Redactions: {redaction_count}"
        ),
    ]

    if repo_map:
        lines.append("")
        lines.append(repo_map.rstrip("\n"))

    if entries or omitted_files:
        lines.append("")
        lines.append("## File Index")
        for e in entries:
            lines.append(f"- `{e.rel_path}` [{e.mode}] (~{e.tokens} tokens)")
        max_omitted_shown = 10
        for omitted in omitted_files[:max_omitted_shown]:
            lines.append(f"- `{omitted}` [omitted]")
        if len(omitted_files) > max_omitted_shown:
            extra = len(omitted_files) - max_omitted_shown
            lines.append(f"- ... (+{extra} more omitted)")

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


def _clean_xml_text(text: str) -> str:
    return _ILLEGAL_XML_CHARS_RE.sub("", text)


def _render_xml_bundle(
    root_name: str,
    entries: Sequence[PackedEntry],
    omitted_files: Sequence[str],
    budget: int | None,
    redaction_count: int,
    repo_map: str = "",
) -> str:
    content_toks = sum(e.tokens for e in entries)
    full_cnt = sum(1 for e in entries if e.mode == "full")
    hybrid_cnt = sum(1 for e in entries if e.mode == "hybrid")
    skel_cnt = sum(1 for e in entries if e.mode == "skeleton")
    budget_attr = f' budget="{budget}"' if budget is not None else ""
    hybrid_attr = f' hybrid_files="{hybrid_cnt}"' if hybrid_cnt > 0 else ""

    lines: list[str] = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        (
            f"<repository_context"
            f" name={xml_quoteattr(_clean_xml_text(root_name))}"
            f' files_included="{len(entries)}"'
            f' full_files="{full_cnt}"'
            f"{hybrid_attr}"
            f' skeleton_files="{skel_cnt}"'
            f' files_omitted="{len(omitted_files)}"'
            f' content_tokens="{content_toks}"'
            f"{budget_attr}"
            f' redactions="{redaction_count}">'
        ),
    ]

    if repo_map:
        lines.append(
            f"  <repository_map>{xml_escape(_clean_xml_text(repo_map.strip()))}</repository_map>"
        )

    lines.append("  <index>")
    for e in entries:
        lines.append(
            f"    <entry path={xml_quoteattr(e.rel_path)}"
            f" language={xml_quoteattr(e.language)}"
            f' mode="{e.mode}"'
            f' tokens="{e.tokens}" />'
        )
    for omitted in omitted_files[:15]:
        lines.append(f'    <entry path={xml_quoteattr(omitted)} mode="omitted" />')
    lines.append("  </index>")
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
    lines.append("</repository_context>\n")
    return "\n".join(lines)


def _render_json_bundle(
    root_name: str,
    entries: Sequence[PackedEntry],
    omitted_files: Sequence[str],
    budget: int | None,
    redaction_count: int,
    redactions_by_kind: dict[str, int],
    repo_map: str = "",
) -> str:
    hybrid_cnt = sum(1 for e in entries if e.mode == "hybrid")
    meta_dict: dict[str, object] = {
        "files_included": len(entries),
        "full_files": sum(1 for e in entries if e.mode == "full"),
        "skeleton_files": sum(1 for e in entries if e.mode == "skeleton"),
        "files_omitted": len(omitted_files),
        "content_tokens": sum(e.tokens for e in entries),
        "budget": budget,
        "redactions": redaction_count,
        "redactions_by_kind": redactions_by_kind,
    }
    if hybrid_cnt > 0:
        meta_dict["hybrid_files"] = hybrid_cnt
    payload: dict[str, object] = {
        "repository": root_name,
        "metadata": meta_dict,
    }
    if repo_map:
        payload["repository_map"] = repo_map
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
    payload["omitted_files"] = list(omitted_files)
    return json.dumps(payload, indent=2) + "\n"


def format_bundle(
    root_name: str,
    entries: Sequence[PackedEntry],
    omitted_files: Sequence[str],
    *,
    output_format: BundleFormat = "markdown",
    budget: int | None = None,
    redaction_count: int = 0,
    redactions_by_kind: dict[str, int] | None = None,
    repo_map: str = "",
) -> str:
    """Render packed entries into markdown, xml, or json bundle text."""
    if output_format == "markdown":
        return _render_markdown_bundle(
            root_name, entries, omitted_files, budget, redaction_count, repo_map=repo_map
        )
    if output_format == "xml":
        return _render_xml_bundle(
            root_name, entries, omitted_files, budget, redaction_count, repo_map=repo_map
        )
    if output_format == "json":
        return _render_json_bundle(
            root_name,
            entries,
            omitted_files,
            budget,
            redaction_count,
            redactions_by_kind or {},
            repo_map=repo_map,
        )
    raise ValueError(f"Unsupported bundle format: {output_format}")


def _wrapper_overhead_per_file(output_format: BundleFormat) -> int:
    if output_format == "json":
        return 30
    if output_format == "xml":
        return 18
    return 12


def _base_header_overhead(output_format: BundleFormat, total_files: int) -> int:
    base = 40 if output_format != "json" else 65
    return base + min(total_files, 15) * 6


def _make_entry(cand: _PreparedCandidate, mode: EntryMode) -> PackedEntry:
    if mode == "hybrid" and cand.can_hybridize:
        return PackedEntry(
            rel_path=cand.rel_path,
            language=cand.language,
            mode="hybrid",
            content=cand.hybrid_content,
            tokens=cand.hybrid_tokens,
            original_tokens=cand.full_tokens,
            priority=cand.priority,
            redaction_count=cand.redaction_count,
        )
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


def pack_files(
    files: Sequence[ScannedFile],
    *,
    root_name: str = "repository",
    options: PackOptions | None = None,
) -> PackResult:
    """Pack an already-scanned sequence of files according to PackOptions."""
    opts = options or PackOptions()
    if opts.budget is not None and opts.budget <= 0:
        raise ValueError("Token budget must be a positive integer")
    if opts.skeleton and opts.auto_skeleton:
        raise ValueError("Cannot enable both skeleton and auto_skeleton simultaneously")
    if opts.focus_hops < 0:
        raise ValueError("focus_hops must be >= 0")

    raw_file_focus_targets: list[str] = []
    inline_symbol_by_file_hint: list[tuple[str, str]] = []
    for ft in opts.focus_targets:
        if "::" in ft:
            f_part, sym_part = ft.split("::", 1)
            f_part = f_part.strip()
            sym_part = sym_part.strip()
            if f_part:
                raw_file_focus_targets.append(f_part)
            if sym_part:
                inline_symbol_by_file_hint.append((f_part, sym_part))
        else:
            raw_file_focus_targets.append(ft)

    need_graph = opts.smart_rank or opts.include_repo_map or bool(raw_file_focus_targets)
    dep_graph = None
    slice_dist_by_path: dict[str, int] = {}
    focal_seed_paths: frozenset[str] = frozenset()
    repo_map_text = ""

    if need_graph and files:
        from ctxpack.graph import build_dependency_graph, render_repo_map, slice_around

        dep_graph = build_dependency_graph(files)

        if raw_file_focus_targets:
            sliced = slice_around(
                dep_graph,
                raw_file_focus_targets,
                hops=opts.focus_hops,
                direction=opts.focus_direction,
            )
            if not sliced:
                joined = ", ".join(raw_file_focus_targets)
                raise ValueError(f"No scanned files matched focus target(s): {joined}")
            slice_dist_by_path = {s.rel_path: s.distance for s in sliced}
            focal_seed_paths = frozenset(s.rel_path for s in sliced if s.distance == 0)

        if opts.include_repo_map:
            max_map_files = 35
            if opts.budget is not None and opts.budget < 2500:
                max_map_files = max(5, opts.budget // 100)
            repo_map_text = render_repo_map(files, dep_graph, max_files=max_map_files)
            if opts.budget is not None:
                map_tok = estimate_tokens(repo_map_text, is_code=True)
                if map_tok > int(opts.budget * 0.45):
                    repo_map_text = render_repo_map(files, dep_graph, max_files=6)
                    if estimate_tokens(repo_map_text, is_code=True) > int(opts.budget * 0.45):
                        repo_map_text = ""
    elif raw_file_focus_targets and not files:
        joined = ", ".join(raw_file_focus_targets)
        raise ValueError(f"No scanned files matched focus target(s): {joined}")

    max_pagerank = 0.0
    if opts.smart_rank and dep_graph is not None and dep_graph.nodes:
        max_pagerank = max((n.pagerank for n in dep_graph.nodes.values()), default=0.0)

    mtimes = [f.mtime for f in files]
    min_mt = min(mtimes) if mtimes else 0.0
    max_mt = max(mtimes) if mtimes else 0.0

    total_redactions = 0
    redactions_by_kind: dict[str, int] = {}
    original_repo_tokens = 0
    candidates: list[_PreparedCandidate] = []
    outside_focus_omitted: list[str] = []

    for f in files:
        if (
            opts.restrict_to_focus
            and raw_file_focus_targets
            and f.rel_path not in slice_dist_by_path
        ):
            outside_focus_omitted.append(f.rel_path)
            original_repo_tokens += estimate_file_tokens(f.rel_path, f.content, f.language)
            continue

        need_skel = opts.skeleton or opts.auto_skeleton or opts.hybrid_monoliths
        can_skel = False

        if opts.cache is not None:
            clean_text, art = opts.cache.get_or_compute(
                f,
                redact=opts.redact,
                compute_skeleton=need_skel,
                json_limits=opts.json_limits,
                data_limits=opts.data_limits,
            )
            file_redactions = art.redaction_count
            total_redactions += file_redactions
            for kind, cnt in art.redactions_by_kind.items():
                redactions_by_kind[kind] = redactions_by_kind.get(kind, 0) + cnt
            full_tok = art.redacted_tokens
            original_repo_tokens += full_tok
            if need_skel and art.can_skeletonize and art.skeleton_content is not None and art.skeleton_tokens < full_tok:
                can_skel = True
                skel_text = art.skeleton_content
                skel_tok = art.skeleton_tokens
            else:
                skel_text = clean_text
                skel_tok = full_tok
        else:
            if opts.redact:
                red = redact_secrets(f.content, file_path=f.rel_path)
                clean_text = red.text
                file_redactions = red.total_count
                total_redactions += file_redactions
                for kind, cnt in red.counts_by_kind.items():
                    redactions_by_kind[kind] = redactions_by_kind.get(kind, 0) + cnt
            else:
                clean_text = f.content
                file_redactions = 0

            full_tok = estimate_file_tokens(f.rel_path, clean_text, f.language)
            original_repo_tokens += full_tok

            skel_text = clean_text
            skel_tok = full_tok

            if need_skel and supports_skeleton(f.language):
                sk = skeletonize(
                    clean_text,
                    file_path=f.rel_path,
                    language=f.language,
                    json_limits=opts.json_limits,
                    data_limits=opts.data_limits,
                )
                if sk.supported and sk.skeleton_tokens < full_tok:
                    can_skel = True
                    skel_text = sk.content
                    skel_tok = sk.skeleton_tokens

        prio = compute_file_priority(f, min_mtime=min_mt, max_mtime=max_mt)

        if opts.smart_rank:
            if dep_graph is not None and max_pagerank > 0.0 and f.rel_path in dep_graph.nodes:
                prio += (dep_graph.nodes[f.rel_path].pagerank / max_pagerank) * 45.0
            if opts.git_hotspots:
                prio += float(opts.git_hotspots.get(f.rel_path, 0.0)) * 18.0

        if f.rel_path in slice_dist_by_path:
            dist = slice_dist_by_path[f.rel_path]
            prio += 400.0 if dist == 0 else (180.0 / dist)

        candidates.append(
            _PreparedCandidate(
                rel_path=f.rel_path,
                language=f.language,
                priority=round(prio, 3),
                full_content=clean_text,
                full_tokens=full_tok,
                skel_content=skel_text,
                skel_tokens=skel_tok,
                can_skeletonize=can_skel,
                redaction_count=file_redactions,
            )
        )

    # Sort descending by priority, breaking ties deterministically by relative path
    candidates.sort(key=lambda c: (-c.priority, c.rel_path))

    selected_modes: dict[str, EntryMode] = {}
    repo_map_cost = estimate_tokens(repo_map_text, is_code=True) if repo_map_text else 0

    def _prepare_hybrid_candidate(c: _PreparedCandidate, cap_tokens: int | None) -> bool:
        if c.can_hybridize:
            return True
        from ctxpack.symbols import slice_file_symbols, supports_symbol_slicing

        if not supports_symbol_slicing(c.language):
            return False

        matched_syms: list[str] = list(opts.symbol_targets)
        for f_hint, sym_name in inline_symbol_by_file_hint:
            if not f_hint or c.rel_path == f_hint or c.rel_path.endswith("/" + f_hint) or Path(c.rel_path).name == Path(f_hint).name:
                matched_syms.append(sym_name)

        try:
            hyb = slice_file_symbols(
                c.full_content,
                targets=matched_syms,
                query=opts.symbol_query,
                hops=max(1, min(opts.focus_hops, 2)),
                budget=cap_tokens,
                language=c.language,
                file_path=c.rel_path,
                redact=False,
            )
        except ValueError:
            return False

        if hyb.total_symbol_count == 0:
            return False
        if hyb.hybrid_tokens >= c.full_tokens and not matched_syms:
            return False
        c.can_hybridize = True
        c.hybrid_content = hyb.content
        c.hybrid_tokens = hyb.hybrid_tokens
        return True

    if opts.budget is None:
        for c in candidates:
            has_inline_sym = any(
                not fh or c.rel_path == fh or c.rel_path.endswith("/" + fh) or Path(c.rel_path).name == Path(fh).name
                for fh, _ in inline_symbol_by_file_hint
            )
            if opts.hybrid_monoliths and (
                has_inline_sym or bool(opts.symbol_targets) or bool(opts.symbol_query)
            ) and (not focal_seed_paths or c.rel_path in focal_seed_paths):
                if _prepare_hybrid_candidate(c, None):
                    selected_modes[c.rel_path] = "hybrid"
                    continue
            if opts.skeleton and c.can_skeletonize:
                selected_modes[c.rel_path] = "skeleton"
            elif opts.auto_skeleton and c.can_skeletonize and c.priority < 30.0:
                selected_modes[c.rel_path] = "skeleton"
            else:
                selected_modes[c.rel_path] = "full"
    else:
        per_file_wrap = _wrapper_overhead_per_file(opts.output_format)
        header_cost = _base_header_overhead(opts.output_format, len(candidates)) + repo_map_cost
        usable_budget = max(0, opts.budget - header_cost)
        monolith_threshold = max(350, int(usable_budget * 0.40))

        if opts.hybrid_monoliths and usable_budget > 0:
            hybrid_cap = max(120, int(usable_budget * 0.62))
            for c in candidates:
                is_focal_or_top = (c.rel_path in focal_seed_paths) or (not focal_seed_paths)
                has_inline_sym = any(
                    not fh or c.rel_path == fh or c.rel_path.endswith("/" + fh) or Path(c.rel_path).name == Path(fh).name
                    for fh, _ in inline_symbol_by_file_hint
                )
                if is_focal_or_top and (
                    c.full_tokens > monolith_threshold
                    or has_inline_sym
                    or bool(opts.symbol_targets)
                    or bool(opts.symbol_query)
                ):
                    _prepare_hybrid_candidate(c, hybrid_cap)

        if opts.auto_skeleton or opts.hybrid_monoliths:
            total_full_with_wrap = sum(c.full_tokens + per_file_wrap for c in candidates)
            has_explicit_sym_filter = bool(
                inline_symbol_by_file_hint or opts.symbol_targets or opts.symbol_query
            )
            if total_full_with_wrap <= usable_budget and not (
                opts.hybrid_monoliths and has_explicit_sym_filter
            ):
                for c in candidates:
                    selected_modes[c.rel_path] = "full"
            else:
                top_upgrade_headroom = 0
                for c in candidates:
                    if c.can_hybridize:
                        delta = c.hybrid_tokens - (c.skel_tokens if c.can_skeletonize else 0)
                        if 0 < delta <= int(usable_budget * 0.65):
                            top_upgrade_headroom = delta
                        break
                    if c.can_skeletonize:
                        delta = c.full_tokens - c.skel_tokens
                        if 0 < delta <= int(usable_budget * 0.55):
                            top_upgrade_headroom = delta
                        break

                floor_cap = max(1, usable_budget - top_upgrade_headroom)
                used = 0
                for c in candidates:
                    min_mode: EntryMode = (
                        "skeleton"
                        if c.can_skeletonize
                        else ("hybrid" if c.can_hybridize else "full")
                    )
                    min_cost = (
                        c.skel_tokens
                        if min_mode == "skeleton"
                        else (c.hybrid_tokens if min_mode == "hybrid" else c.full_tokens)
                    ) + per_file_wrap
                    if used + min_cost <= floor_cap:
                        selected_modes[c.rel_path] = min_mode
                        used += min_cost

                for c in candidates:
                    cur_m = selected_modes.get(c.rel_path)
                    if cur_m == "skeleton":
                        prefer_hybrid_only = opts.hybrid_monoliths and (
                            c.full_tokens > monolith_threshold or has_explicit_sym_filter
                        )
                        if not prefer_hybrid_only:
                            full_delta = c.full_tokens - c.skel_tokens
                            if full_delta > 0 and used + full_delta <= usable_budget:
                                selected_modes[c.rel_path] = "full"
                                used += full_delta
                                continue
                        if opts.hybrid_monoliths and c.can_hybridize:
                            hyb_delta = c.hybrid_tokens - c.skel_tokens
                            if used + hyb_delta <= usable_budget:
                                selected_modes[c.rel_path] = "hybrid"
                                used = max(0, used + hyb_delta)

                for c in candidates:
                    if c.rel_path not in selected_modes:
                        min_mode = (
                            "skeleton"
                            if c.can_skeletonize
                            else ("hybrid" if c.can_hybridize else "full")
                        )
                        min_cost = (
                            c.skel_tokens
                            if min_mode == "skeleton"
                            else (c.hybrid_tokens if min_mode == "hybrid" else c.full_tokens)
                        ) + per_file_wrap
                        if used + min_cost <= usable_budget:
                            selected_modes[c.rel_path] = min_mode
                            used += min_cost
        else:
            used = 0
            for c in candidates:
                mode = "skeleton" if (opts.skeleton and c.can_skeletonize) else "full"
                cost = (c.skel_tokens if mode == "skeleton" else c.full_tokens) + per_file_wrap
                if used + cost <= usable_budget:
                    selected_modes[c.rel_path] = mode
                    used += cost

    def _build_lists() -> tuple[list[PackedEntry], list[str]]:
        inc: list[PackedEntry] = []
        omit: list[str] = []
        for c in candidates:
            m = selected_modes.get(c.rel_path)
            if m is not None:
                inc.append(_make_entry(c, m))
            else:
                omit.append(c.rel_path)
        if opts.kv_cache_order and inc:
            from ctxpack.models import order_entries_for_kv_cache

            inc = order_entries_for_kv_cache(inc, volatile_paths=focal_seed_paths)
        omit.extend(outside_focus_omitted)
        return inc, omit

    entries, omitted = _build_lists()
    rendered = format_bundle(
        root_name,
        entries,
        omitted,
        output_format=opts.output_format,
        budget=opts.budget,
        redaction_count=sum(e.redaction_count for e in entries),
        redactions_by_kind=redactions_by_kind,
        repo_map=repo_map_text,
    )
    rendered_tokens = estimate_tokens(rendered, is_code=True)

    # Exact budget convergence guard
    while opts.budget is not None and rendered_tokens > opts.budget:
        if selected_modes:
            downgraded = False
            if opts.auto_skeleton or opts.hybrid_monoliths:
                for c in reversed(candidates):
                    cur_m = selected_modes.get(c.rel_path)
                    if (
                        cur_m == "full"
                        and opts.hybrid_monoliths
                        and c.can_hybridize
                        and c.hybrid_tokens < c.full_tokens
                    ):
                        selected_modes[c.rel_path] = "hybrid"
                        downgraded = True
                        break
                    if cur_m == "hybrid" and opts.hybrid_monoliths and c.hybrid_tokens > 140:
                        over = max(32, rendered_tokens - opts.budget + 24)
                        tighter_cap = max(90, c.hybrid_tokens - over)
                        c.can_hybridize = False
                        prev_hyb_tok = c.hybrid_tokens
                        if _prepare_hybrid_candidate(c, tighter_cap) and c.hybrid_tokens < prev_hyb_tok:
                            downgraded = True
                            break
                        c.can_hybridize = True
                    if cur_m in ("full", "hybrid") and c.can_skeletonize:
                        cur_tok = c.hybrid_tokens if cur_m == "hybrid" else c.full_tokens
                        if c.skel_tokens < cur_tok:
                            selected_modes[c.rel_path] = "skeleton"
                            downgraded = True
                            break
            if not downgraded:
                for c in reversed(candidates):
                    if c.rel_path in selected_modes:
                        del selected_modes[c.rel_path]
                        break
        elif repo_map_text:
            repo_map_text = ""
        else:
            break

        entries, omitted = _build_lists()
        rendered = format_bundle(
            root_name,
            entries,
            omitted,
            output_format=opts.output_format,
            budget=opts.budget,
            redaction_count=sum(e.redaction_count for e in entries),
            redactions_by_kind=redactions_by_kind,
            repo_map=repo_map_text,
        )
        rendered_tokens = estimate_tokens(rendered, is_code=True)

    included_redactions = sum(e.redaction_count for e in entries)
    return PackResult(
        root_name=root_name,
        entries=entries,
        omitted_files=omitted,
        total_tokens=rendered_tokens,
        content_tokens=sum(e.tokens for e in entries),
        original_repo_tokens=original_repo_tokens,
        budget=opts.budget,
        redaction_count=included_redactions if opts.budget is not None else total_redactions,
        redactions_by_kind=redactions_by_kind,
        output_format=opts.output_format,
        rendered=rendered,
        repo_map=repo_map_text,
    )


def pack_repository(
    root: str | Path = ".",
    options: PackOptions | None = None,
) -> PackResult:
    """Scan root path and bundle files into a budget-fitted context document."""
    opts = options or PackOptions()
    target = Path(root).resolve()
    files = scan_repository(target, opts.scan_options)
    root_name = target.name or str(target)

    if opts.smart_rank and opts.git_hotspots is None and target.is_dir():
        from ctxpack.git_ctx import compute_git_hotspots

        hotspots = compute_git_hotspots(target)
        if hotspots:
            opts = replace(opts, git_hotspots=hotspots)

    result = pack_files(files, root_name=root_name, options=opts)
    if opts.cache is not None and opts.cache.cache_path is not None:
        opts.cache.save()
    return result
