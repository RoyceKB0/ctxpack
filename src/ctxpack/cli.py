"""Command-line interface for ctxpack v2.0.0 (17-command context window, monolith slicer & HTTP/MCP suite)."""

from __future__ import annotations

import argparse
from dataclasses import replace
import json
import sys
from pathlib import Path
from typing import Any, Literal, Sequence, TextIO

from ctxpack import __version__
from ctxpack.cache import PackCache, resolve_cache_path
from ctxpack.chunker import split_repository
from ctxpack.config import CtxpackConfig, load_config
from ctxpack.delta import (
    build_manifest_from_files,
    pack_delta_repository,
    save_manifest,
)
from ctxpack.envelopes import EnvelopeProvider, render_http_envelope
from ctxpack.git_ctx import build_diff_bundle, compute_git_hotspots
from ctxpack.graph import (
    SliceDirection,
    build_dependency_graph,
    render_mermaid_graph,
    render_repo_map,
    slice_around,
)
from ctxpack.http_fetch import (
    HttpFetchLimits,
    fetch_url_context,
    pack_urls,
    parse_header_specs,
)
from ctxpack.http_server import HttpServerLimits, run_http_server
from ctxpack.json_limits import (
    JsonLimitExceededError,
    JsonLimits,
    compact_json_text,
)
from ctxpack.mcp_server import serve_stdio
from ctxpack.models import (
    MODEL_PROFILES,
    compute_window_budget,
    evaluate_window_fill,
    parse_token_spec,
    render_models_table,
)
from ctxpack.packer import BundleFormat, PackOptions, PackResult, pack_files, pack_repository
from ctxpack.ranker import (
    pack_query_context,
    rank_files_for_query,
    render_relevance_leaderboard,
)
from ctxpack.redactor import audit_files_for_secrets, redact_secrets
from ctxpack.scanner import ScanOptions, ScannedFile, detect_language, scan_repository
from ctxpack.skeleton import skeletonize, supports_skeleton
from ctxpack.symbols import (
    build_symbol_graph,
    format_symbol_list,
    slice_monolith_file,
)
from ctxpack.tokenizer import GroupTokenStat, TokenProfile, profile_files
from ctxpack.trace import pack_trace_from_repo
from ctxpack.watcher import ContextWatcher, WorkspaceChangeEvent, format_watch_event_line


def _supports_unicode_bars(stream: TextIO) -> bool:
    encoding = getattr(stream, "encoding", None) or "ascii"
    try:
        "█░✓✗─".encode(encoding)
        return encoding.lower().startswith("utf")
    except (LookupError, UnicodeEncodeError):
        return False


def _render_bar(share: float, width: int, *, unicode_bars: bool) -> str:
    clamped = max(0.0, min(1.0, share))
    filled = round(clamped * width)
    fill_ch = "█" if unicode_bars else "#"
    empty_ch = "░" if unicode_bars else "."
    return (fill_ch * filled) + (empty_ch * (width - filled))


def _format_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def _render_group_section(
    title: str,
    groups: Sequence[GroupTokenStat],
    top: int,
    *,
    unicode_bars: bool,
    bar_width: int = 24,
) -> list[str]:
    shown = list(groups[:top])
    if not shown:
        return []
    label_width = min(36, max(14, max(len(g.name) for g in shown)))
    lines = [f"{title}:"]
    for g in shown:
        name_disp = g.name if len(g.name) <= label_width else ("..." + g.name[-(label_width - 3) :])
        bar = _render_bar(g.share, bar_width, unicode_bars=unicode_bars)
        pct = g.share * 100.0
        files_lbl = "file " if g.file_count == 1 else "files"
        lines.append(
            f"  {name_disp:<{label_width}}  {bar}  {g.tokens:>8,} tok  ({pct:5.1f}%)  [{g.file_count:>3} {files_lbl}]"
        )
    if len(groups) > top:
        lines.append(f"  ... ({len(groups) - top} additional entries omitted)")
    return lines


def render_tree_report(
    root_name: str,
    profile: TokenProfile,
    *,
    top: int = 20,
    unicode_bars: bool = True,
) -> str:
    """Render an ASCII/Unicode horizontal bar-chart token treemap report."""
    lines: list[str] = [
        f"ctxpack token treemap: {root_name}",
        (
            f"Total: {profile.total_tokens:,} tokens | "
            f"{profile.total_files:,} files | "
            f"{profile.total_lines:,} lines | "
            f"{_format_bytes(profile.total_bytes)}"
        ),
        "",
    ]

    if profile.total_files == 0:
        lines.append("No text files matched scan filters.")
        return "\n".join(lines) + "\n"

    lines.extend(
        _render_group_section(
            "By Directory",
            profile.per_directory,
            top,
            unicode_bars=unicode_bars,
        )
    )
    lines.append("")
    lines.extend(
        _render_group_section(
            "By Language",
            profile.per_language,
            top,
            unicode_bars=unicode_bars,
        )
    )
    lines.append("")

    top_files = profile.per_file[:top]
    file_label_width = min(44, max(16, max(len(f.rel_path) for f in top_files)))
    lines.append(f"Top Files (up to {top}):")
    for f in top_files:
        path_disp = (
            f.rel_path
            if len(f.rel_path) <= file_label_width
            else ("..." + f.rel_path[-(file_label_width - 3) :])
        )
        bar = _render_bar(f.share, 20, unicode_bars=unicode_bars)
        pct = f.share * 100.0
        lines.append(
            f"  {path_disp:<{file_label_width}}  {bar}  {f.tokens:>8,} tok  ({pct:5.1f}%)  [{f.language}]"
        )
    if len(profile.per_file) > top:
        lines.append(f"  ... ({len(profile.per_file) - top} smaller files omitted)")

    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Argument Parser Helpers
# ---------------------------------------------------------------------------


def _add_config_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        default=None,
        metavar="TOML_FILE",
        help="Path to .ctxpack.toml or pyproject.toml configuration file",
    )
    parser.add_argument(
        "--profile",
        default=None,
        metavar="NAME",
        help="Named configuration profile from [profiles.<name>] or [tool.ctxpack.profiles.<name>]",
    )


def _add_scan_filter_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--include",
        action="append",
        default=[],
        metavar="GLOB",
        help="Include only files matching glob pattern (repeatable)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Exclude files or directories matching glob pattern (repeatable)",
    )
    parser.add_argument(
        "--no-gitignore",
        action="store_true",
        default=None,
        help="Do not filter files using .gitignore rules",
    )


def _add_common_scan_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Repository directory or file path to scan (default: current directory)",
    )
    _add_scan_filter_args(parser)
    _add_config_args(parser)


def _add_window_budget_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--budget",
        default=None,
        metavar="TOKENS",
        help="Explicit token budget (integer or shorthand like 32k, 128k, 1m)",
    )
    parser.add_argument(
        "--model",
        default=None,
        metavar="MODEL",
        help="Target LLM profile id or alias (e.g. gpt-4o, claude-sonnet-4, qwen-coder-32k, gemini-2m)",
    )
    parser.add_argument(
        "--window",
        default=None,
        metavar="TOKENS",
        help="Context window capacity shorthand (e.g. 32k, 128k, 200k, 1m, 2m)",
    )
    parser.add_argument(
        "--reserve-output",
        default=None,
        metavar="TOKENS",
        help="Tokens reserved for model generation output when computing window budget",
    )
    parser.add_argument(
        "--fill-target",
        type=float,
        default=None,
        metavar="RATIO",
        help="Fraction of available input window to fill (0.0-1.0, default: 0.95)",
    )


def _add_envelope_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--envelope",
        choices=("openai", "anthropic", "gemini"),
        default=None,
        help="Wrap packed bundle in a validated OpenAI, Anthropic (cache_control), or Gemini HTTP JSON envelope",
    )
    parser.add_argument(
        "--envelope-curl",
        action="store_true",
        help="When --envelope is set, emit a shell-safe curl invocation using provider env-var keys",
    )
    parser.add_argument(
        "--prompt",
        default="Analyze this repository context.",
        help="User task prompt embedded inside --envelope payload",
    )
    parser.add_argument(
        "--system-prompt",
        default=None,
        help="Custom system/developer instruction embedded inside --envelope payload",
    )


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level ctxpack v2.0.0 CLI ArgumentParser (17 subcommands)."""
    parser = argparse.ArgumentParser(
        prog="ctxpack",
        description=(
            "Zero-dependency context window, multi-turn delta, JSON-limits, and MCP/HTTP suite: "
            "AST, JSON/SQL/CSV, Jupyter .ipynb & Lean 4 skeletonizer, SHA-256 cache & watcher, "
            "PageRank blast-radius slicer, BM25 query filler, SSRF-hardened HTTP fetcher, "
            "OpenAPI 3.1 REST + ETag/gzip/SSE + HTTP/stdio MCP server, and treemap studio."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"ctxpack {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="<command>")

    # 1. ctxpack tree
    tree_parser = subparsers.add_parser(
        "tree",
        help="Display horizontal bar-chart token treemap by directory, language, and file",
    )
    _add_common_scan_args(tree_parser)
    tree_parser.add_argument(
        "--top",
        type=int,
        default=None,
        help="Maximum rows per treemap section (default: 20)",
    )
    tree_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON token profile instead of bar charts",
    )
    tree_parser.add_argument(
        "--ascii",
        action="store_true",
        help="Force pure-ASCII bar chart characters (# and .)",
    )

    # 2. ctxpack bundle
    bundle_parser = subparsers.add_parser(
        "bundle",
        help="Pack repository (and optional remote URLs) into a token-budgeted context bundle or LLM HTTP envelope",
    )
    _add_common_scan_args(bundle_parser)
    _add_window_budget_args(bundle_parser)
    skel_group = bundle_parser.add_mutually_exclusive_group()
    skel_group.add_argument(
        "--skeleton",
        action="store_true",
        default=None,
        help="Skeletonize all supported code, JSON, CSV, SQL, and YAML files",
    )
    skel_group.add_argument(
        "--auto-skeleton",
        action="store_true",
        default=None,
        help="Keep high-priority files in full and degrade remaining code/data files to skeletons to fit budget",
    )
    bundle_parser.add_argument(
        "--smart-rank",
        action="store_true",
        default=None,
        help="Boost priority of architectural hubs using PageRank import centrality and git churn hotspots",
    )
    bundle_parser.add_argument(
        "--kv-cache",
        action="store_true",
        default=None,
        help="Order packed files into 3 deterministic tiers (manifests -> skeletons -> full) for LLM KV-cache reuse",
    )
    bundle_parser.add_argument(
        "--repo-map",
        action="store_true",
        default=None,
        help="Prepend a PageRank-ordered architectural Repository Map with exported symbols",
    )
    bundle_parser.add_argument(
        "--focus",
        action="append",
        default=[],
        metavar="TARGET",
        help="Prioritize N-hop dependency blast radius around TARGET file/suffix (repeatable)",
    )
    bundle_parser.add_argument(
        "--hops",
        type=int,
        default=None,
        help="Dependency hop distance when --focus is specified (default: 2)",
    )
    bundle_parser.add_argument(
        "--direction",
        choices=("both", "deps", "dependents"),
        default="both",
        help="Dependency traversal direction for --focus (default: both)",
    )
    bundle_parser.add_argument(
        "--hybrid",
        action="store_true",
        default=False,
        help="Slice oversized monolith files intra-file (full focal/call-graph symbols + skeleton siblings)",
    )
    bundle_parser.add_argument(
        "--symbol-query",
        default=None,
        metavar="QUERY",
        help="Optional intra-file BM25 query used to rank focal symbols when --hybrid is active",
    )
    bundle_parser.add_argument(
        "--json-max-depth",
        type=int,
        default=None,
        metavar="N",
        help="Override maximum JSON nesting depth during JSON file skeleton compaction",
    )
    bundle_parser.add_argument(
        "--json-max-items",
        type=int,
        default=None,
        metavar="N",
        help="Override maximum retained array elements during JSON file skeleton compaction",
    )
    bundle_parser.add_argument(
        "--json-max-keys",
        type=int,
        default=None,
        metavar="N",
        help="Override maximum retained object keys during JSON file skeleton compaction",
    )
    bundle_parser.add_argument(
        "--json-max-str",
        type=int,
        default=None,
        metavar="N",
        help="Override maximum string length during JSON file skeleton compaction",
    )
    bundle_parser.add_argument(
        "--json-max-bytes",
        default=None,
        metavar="BYTES",
        help="Override maximum byte limit for JSON file compaction (e.g. 2m)",
    )
    bundle_parser.add_argument(
        "--include-url",
        action="append",
        default=[],
        metavar="URL",
        help="Fetch remote HTTP/HTTPS document or OpenAPI/GitHub URL and merge into bundle (repeatable)",
    )
    bundle_parser.add_argument(
        "--header",
        action="append",
        default=[],
        metavar="K:V",
        help="Custom HTTP header for --include-url requests (repeatable)",
    )
    bundle_parser.add_argument(
        "--allow-private-net",
        action="store_true",
        default=None,
        help="Permit loopback/private-network targets when using --include-url",
    )
    bundle_parser.add_argument(
        "--cache",
        nargs="?",
        const="",
        default=None,
        metavar="CACHE_FILE",
        help="Enable SHA-256 incremental pack cache (defaults to <root>/.ctxpack-cache.json)",
    )
    bundle_parser.add_argument(
        "--save-manifest",
        default=None,
        metavar="MANIFEST_FILE",
        help="Save SHA-256 multi-turn baseline manifest (e.g. .ctxpack-manifest.json) for `ctxpack delta`",
    )
    _add_envelope_args(bundle_parser)
    bundle_parser.add_argument(
        "--format",
        choices=("markdown", "xml", "json"),
        default=None,
        dest="output_format",
        help="Output bundle format (default: markdown)",
    )
    bundle_parser.add_argument(
        "--no-redact",
        action="store_true",
        default=None,
        help="Disable automatic secret redaction",
    )
    bundle_parser.add_argument(
        "-o",
        "--output",
        default=None,
        metavar="FILE",
        help="Write packed bundle or HTTP envelope to FILE instead of stdout",
    )

    # 3. ctxpack slice
    slice_parser = subparsers.add_parser(
        "slice",
        help="Pack only the N-hop import/dependent blast radius around focal target file(s)",
    )
    slice_parser.add_argument(
        "targets",
        nargs="+",
        help="Target file path(s) or unambiguous path suffixes (e.g. packer.py src/ctxpack/cli.py)",
    )
    slice_parser.add_argument(
        "--root",
        "--path",
        "-C",
        default=None,
        dest="root",
        metavar="DIR",
        help="Repository root directory (default: current directory)",
    )
    _add_scan_filter_args(slice_parser)
    _add_config_args(slice_parser)
    _add_window_budget_args(slice_parser)
    slice_skel_group = slice_parser.add_mutually_exclusive_group()
    slice_skel_group.add_argument(
        "--skeleton",
        action="store_true",
        default=None,
        help="Skeletonize all sliced files to structural signatures",
    )
    slice_skel_group.add_argument(
        "--auto-skeleton",
        action="store_true",
        default=None,
        help="Keep focal seed files in full and degrade outer hop neighbors to skeletons as needed",
    )
    slice_parser.add_argument(
        "--hops",
        type=int,
        default=None,
        help="Maximum import/dependent hop radius from target files (default: 2)",
    )
    slice_parser.add_argument(
        "--direction",
        choices=("both", "deps", "dependents"),
        default="both",
        help="Graph traversal direction: both, deps (imports), or dependents (importers)",
    )
    slice_parser.add_argument(
        "--smart-rank",
        action="store_true",
        default=None,
        help="Combine blast-radius distance with PageRank centrality",
    )
    slice_parser.add_argument(
        "--kv-cache",
        action="store_true",
        default=None,
        help="Order sliced entries into KV-cache prefix tiers placing focal targets at the prompt tail",
    )
    slice_parser.add_argument(
        "--repo-map",
        action="store_true",
        default=None,
        help="Include global architectural Repository Map header",
    )
    slice_parser.add_argument(
        "--list",
        action="store_true",
        dest="list_only",
        help="List matched blast-radius files, hop distances, and relations without bundling source",
    )
    slice_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="When combined with --list, emit slice table as JSON (otherwise sets --format json)",
    )
    _add_envelope_args(slice_parser)
    slice_parser.add_argument(
        "--format",
        choices=("markdown", "xml", "json"),
        default=None,
        dest="output_format",
        help="Output bundle format (default: markdown)",
    )
    slice_parser.add_argument(
        "--no-redact",
        action="store_true",
        default=None,
        help="Disable automatic secret redaction",
    )
    slice_parser.add_argument(
        "-o",
        "--output",
        default=None,
        metavar="FILE",
        help="Write sliced context bundle to FILE instead of stdout",
    )

    # 4. ctxpack diff
    diff_parser = subparsers.add_parser(
        "diff",
        help="Pack git diff hunks with surgical enclosing AST/brace functions and file skeletons",
    )
    diff_parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Git repository directory (default: current directory)",
    )
    _add_config_args(diff_parser)
    _add_window_budget_args(diff_parser)
    diff_parser.add_argument(
        "--rev",
        default=None,
        metavar="REV",
        help="Git revision or range to diff (e.g. HEAD~1, main...HEAD)",
    )
    diff_parser.add_argument(
        "--staged",
        "--cached",
        action="store_true",
        dest="staged",
        help="Pack staged index changes (`git diff --staged`)",
    )
    diff_parser.add_argument(
        "--patch-file",
        default=None,
        metavar="FILE",
        help="Read unified diff patch from FILE instead of invoking git diff",
    )
    diff_parser.add_argument(
        "--stdin",
        action="store_true",
        help="Read unified diff patch from standard input",
    )
    diff_parser.add_argument(
        "--no-skeleton",
        action="store_true",
        help="Omit structural file skeleton summaries alongside surgical enclosing functions",
    )
    diff_parser.add_argument(
        "--format",
        choices=("markdown", "xml", "json"),
        default=None,
        dest="output_format",
        help="Output diff bundle format (default: markdown)",
    )
    diff_parser.add_argument(
        "--no-redact",
        action="store_true",
        default=None,
        help="Disable automatic secret redaction in patches and enclosing source",
    )
    diff_parser.add_argument(
        "-o",
        "--output",
        default=None,
        metavar="FILE",
        help="Write diff context bundle to FILE instead of stdout",
    )

    # 5. ctxpack trace
    trace_parser = subparsers.add_parser(
        "trace",
        help="Parse stack traces or compiler errors into a root-cause crash window debug bundle",
    )
    trace_parser.add_argument(
        "trace_file",
        nargs="?",
        default=None,
        help="Path to crash log / traceback file, or '-' for stdin",
    )
    trace_parser.add_argument(
        "--stdin",
        action="store_true",
        help="Read stack trace or compiler error output from standard input",
    )
    trace_parser.add_argument(
        "--root",
        "--path",
        "-C",
        default=".",
        dest="root",
        metavar="DIR",
        help="Workspace root directory to resolve stack frames against (default: current directory)",
    )
    _add_scan_filter_args(trace_parser)
    _add_config_args(trace_parser)
    _add_window_budget_args(trace_parser)
    trace_parser.add_argument(
        "--context-lines",
        type=int,
        default=8,
        help="Context lines around hit lines when extracting focal snippets (default: 8)",
    )
    trace_parser.add_argument(
        "--no-skeleton",
        action="store_true",
        help="Omit sibling structural file skeletons from matched crash files",
    )
    trace_parser.add_argument(
        "--format",
        choices=("markdown", "xml", "json"),
        default=None,
        dest="output_format",
        help="Output trace bundle format (default: markdown)",
    )
    trace_parser.add_argument(
        "--no-redact",
        action="store_true",
        default=None,
        help="Disable automatic secret redaction in crash logs and source snippets",
    )
    trace_parser.add_argument(
        "-o",
        "--output",
        default=None,
        metavar="FILE",
        help="Write debug bundle to FILE instead of stdout",
    )

    # 6. ctxpack split
    split_parser = subparsers.add_parser(
        "split",
        help="Split an entire repository across N self-contained context window chunks with a Global Map",
    )
    _add_common_scan_args(split_parser)
    _add_window_budget_args(split_parser)
    split_parser.add_argument(
        "--chunk-budget",
        default=None,
        metavar="TOKENS",
        help="Alias for --budget specifying maximum tokens per emitted chunk (default: 32k)",
    )
    split_parser.add_argument(
        "--skeleton",
        action="store_true",
        default=None,
        help="Skeletonize all supported source files before multi-chunk packing",
    )
    split_parser.add_argument(
        "--no-global-map",
        action="store_true",
        help="Omit the shared Global File Index & Directory Map header from each chunk",
    )
    split_parser.add_argument(
        "--format",
        choices=("markdown", "xml", "json"),
        default=None,
        dest="output_format",
        help="Output format for each chunk (default: markdown)",
    )
    split_parser.add_argument(
        "--no-redact",
        action="store_true",
        default=None,
        help="Disable automatic secret redaction",
    )
    split_parser.add_argument(
        "--out-dir",
        "-o",
        "--output",
        default=None,
        dest="out_dir",
        metavar="DIR",
        help="Write part-01-of-0N.{md,xml,json} files into DIR",
    )
    split_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit top-level JSON split manifest containing chunk metadata and rendered payloads",
    )

    # 7. ctxpack graph
    graph_parser = subparsers.add_parser(
        "graph",
        help="Analyze multi-language imports, PageRank centrality, Mermaid diagrams, and Repo Maps",
    )
    _add_common_scan_args(graph_parser)
    graph_parser.add_argument(
        "--format",
        choices=("table", "mermaid", "map", "json"),
        default="table",
        dest="graph_format",
        help="Graph output format: table, mermaid, map, or json (default: table)",
    )
    graph_parser.add_argument(
        "--mermaid",
        action="store_true",
        help="Shortcut for --format mermaid",
    )
    graph_parser.add_argument(
        "--map",
        action="store_true",
        dest="as_map",
        help="Shortcut for --format map",
    )
    graph_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Shortcut for --format json",
    )
    graph_parser.add_argument(
        "--top",
        type=int,
        default=None,
        help="Maximum modules to include in centrality table, Mermaid chart, or map (default: 25)",
    )
    graph_parser.add_argument(
        "--focus",
        action="append",
        default=[],
        metavar="TARGET",
        help="Focus Mermaid diagram on N-hop subgraph around TARGET (repeatable)",
    )
    graph_parser.add_argument(
        "-o",
        "--output",
        default=None,
        metavar="FILE",
        help="Write graph output to FILE instead of stdout",
    )

    # 8. ctxpack models
    models_parser = subparsers.add_parser(
        "models",
        help="Evaluate repository token footprint across LLM context windows (8K to 2M)",
    )
    _add_common_scan_args(models_parser)
    models_parser.add_argument(
        "--tokens",
        default=None,
        metavar="TOKENS",
        help="Evaluate a specific token count (e.g. 95k) instead of scanning a directory",
    )
    models_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON evaluation across all model profiles",
    )
    models_parser.add_argument(
        "--ascii",
        action="store_true",
        help="Force pure-ASCII fill-gauge bars (# and .)",
    )

    # 9. ctxpack mcp
    mcp_parser = subparsers.add_parser(
        "mcp",
        help="Start the zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 stdio server",
    )
    mcp_parser.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Optional workspace root directory (default: current directory)",
    )
    mcp_parser.add_argument(
        "--root",
        default=None,
        metavar="DIR",
        help="Workspace root directory served over MCP tools/resources (default: current directory)",
    )
    mcp_parser.add_argument(
        "--verbose",
        action="store_true",
        help="Write MCP diagnostic logs to stderr (stdout remains strictly JSON-RPC frames)",
    )

    # 10. ctxpack audit-secrets
    audit_parser = subparsers.add_parser(
        "audit-secrets",
        help="Scan repository for hardcoded secrets and exit non-zero if any are detected",
    )
    _add_common_scan_args(audit_parser)
    audit_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit audit findings as structured JSON",
    )

    # 11. ctxpack json
    json_parser = subparsers.add_parser(
        "json",
        help="Validate JSON byte/depth/node limits and schema-compact JSON/JSONL within a token budget",
    )
    json_parser.add_argument(
        "json_file",
        nargs="?",
        default=None,
        help="Path to .json or .jsonl/.ndjson file, or '-' for stdin",
    )
    json_parser.add_argument(
        "--stdin",
        action="store_true",
        help="Read raw JSON or JSONL payload from standard input",
    )
    _add_config_args(json_parser)
    json_parser.add_argument(
        "--budget",
        default=None,
        metavar="TOKENS",
        help="Target maximum token budget for compacted JSON output (e.g. 2k, 8k)",
    )
    json_parser.add_argument(
        "--max-bytes",
        default=None,
        metavar="BYTES",
        help="Hard UTF-8 byte ceiling before parsing (default: 2m)",
    )
    json_parser.add_argument(
        "--max-depth",
        type=int,
        default=None,
        metavar="N",
        help="Maximum allowed JSON object/array nesting depth (default: 32)",
    )
    json_parser.add_argument(
        "--max-nodes",
        type=int,
        default=None,
        metavar="N",
        help="Maximum total JSON container & scalar nodes allowed (default: 50000)",
    )
    json_parser.add_argument(
        "--max-items",
        type=int,
        default=None,
        metavar="N",
        help="Maximum representative items retained per array (default: 10)",
    )
    json_parser.add_argument(
        "--max-keys",
        type=int,
        default=None,
        metavar="N",
        help="Maximum keys retained per wide JSON object (default: 100)",
    )
    json_parser.add_argument(
        "--max-str",
        type=int,
        default=None,
        metavar="N",
        help="Maximum characters retained per string value (default: 400)",
    )
    json_parser.add_argument(
        "--no-collapse-vectors",
        action="store_true",
        help="Disable collapsing numeric float/int embedding arrays",
    )
    json_parser.add_argument(
        "--jsonl",
        action="store_true",
        help="Parse and compact multi-record JSON Lines (.jsonl / .ndjson)",
    )
    json_parser.add_argument(
        "--compact",
        action="store_true",
        help="Emit single-line compact JSON separators instead of 2-space indentation",
    )
    json_parser.add_argument(
        "--stats",
        "--report-json",
        action="store_true",
        dest="report_stats",
        help="Emit JSON wrapper containing both compacted payload and token-savings telemetry",
    )
    json_parser.add_argument(
        "--no-redact",
        action="store_true",
        default=None,
        help="Disable automatic secret & URL query-token redaction",
    )
    json_parser.add_argument(
        "-o",
        "--output",
        default=None,
        metavar="FILE",
        help="Write compacted JSON output to FILE instead of stdout",
    )

    # 12. ctxpack query
    query_parser = subparsers.add_parser(
        "query",
        help="Fill a context window using Okapi BM25 + subword + 1-hop dependency graph ranking",
    )
    query_parser.add_argument(
        "query",
        help="Natural-language or symbol query (e.g. 'json depth limit in HttpServer')",
    )
    _add_common_scan_args(query_parser)
    _add_window_budget_args(query_parser)
    q_skel_group = query_parser.add_mutually_exclusive_group()
    q_skel_group.add_argument(
        "--auto-skeleton",
        action="store_true",
        default=None,
        help="Keep top BM25 hits in full and degrade supporting files to skeletons (default)",
    )
    q_skel_group.add_argument(
        "--no-auto-skeleton",
        action="store_true",
        help="Include only full-fidelity files without skeleton degradation",
    )
    q_skel_group.add_argument(
        "--skeleton",
        action="store_true",
        default=None,
        help="Skeletonize all files in the query context pack",
    )
    query_parser.add_argument(
        "--kv-cache",
        action="store_true",
        default=None,
        help="Order packed query context into 3-tier KV-cache prefix structure",
    )
    query_parser.add_argument(
        "--hybrid",
        action="store_true",
        default=False,
        help="Slice oversized matched monolith files intra-file instead of dropping all bodies to skeleton",
    )
    query_parser.add_argument(
        "--repo-map",
        action="store_true",
        default=None,
        help="Include architectural Repository Map alongside Relevance Leaderboard (default)",
    )
    query_parser.add_argument(
        "--no-repo-map",
        action="store_true",
        help="Omit architectural Repository Map section",
    )
    query_parser.add_argument(
        "--list",
        action="store_true",
        dest="list_only",
        help="Display ranked BM25 + graph relevance hits without packing source files",
    )
    query_parser.add_argument(
        "--top",
        type=int,
        default=15,
        help="Maximum hits shown when --list is specified (default: 15)",
    )
    query_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit ranked hits as JSON when --list is set (otherwise sets --format json)",
    )
    _add_envelope_args(query_parser)
    query_parser.add_argument(
        "--format",
        choices=("markdown", "xml", "json"),
        default=None,
        dest="output_format",
        help="Output bundle format (default: markdown)",
    )
    query_parser.add_argument(
        "--no-redact",
        action="store_true",
        default=None,
        help="Disable automatic secret redaction",
    )
    query_parser.add_argument(
        "--cache",
        nargs="?",
        const="",
        default=None,
        metavar="CACHE_FILE",
        help="Enable SHA-256 incremental analysis cache",
    )
    query_parser.add_argument(
        "--save-manifest",
        default=None,
        metavar="MANIFEST_FILE",
        help="Save SHA-256 multi-turn baseline manifest for `ctxpack delta`",
    )
    query_parser.add_argument(
        "-o",
        "--output",
        default=None,
        metavar="FILE",
        help="Write query context bundle to FILE instead of stdout",
    )

    # 13. ctxpack fetch
    fetch_parser = subparsers.add_parser(
        "fetch",
        help="Fetch remote HTTP/HTTPS specs, GitHub blobs, or docs with SSRF & byte-cap protection",
    )
    fetch_parser.add_argument(
        "urls",
        nargs="+",
        help="One or more HTTP/HTTPS URLs to fetch and pack",
    )
    _add_config_args(fetch_parser)
    _add_window_budget_args(fetch_parser)
    fetch_parser.add_argument(
        "--max-bytes",
        default=None,
        metavar="BYTES",
        help="Maximum response size in bytes per URL (default: 2m)",
    )
    fetch_parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        metavar="SEC",
        help="Per-request HTTP timeout in seconds (default: 15.0)",
    )
    fetch_parser.add_argument(
        "--max-redirects",
        type=int,
        default=None,
        metavar="N",
        help="Maximum validated HTTP redirects allowed per URL (default: 4)",
    )
    fetch_parser.add_argument(
        "--allow-private-net",
        action="store_true",
        default=None,
        help="Allow fetching loopback / RFC1918 / link-local hosts (blocked by default for SSRF safety)",
    )
    fetch_parser.add_argument(
        "--header",
        action="append",
        default=[],
        metavar="K:V",
        help="Custom request header 'Name: Value' (repeatable; stripped on cross-host redirects)",
    )
    fetch_parser.add_argument(
        "--no-auto-skeleton",
        action="store_true",
        help="Disable automatic skeleton/JSON compaction when fitting budget",
    )
    _add_envelope_args(fetch_parser)
    fetch_parser.add_argument(
        "--format",
        choices=("markdown", "xml", "json"),
        default=None,
        dest="output_format",
        help="Output bundle format (default: markdown)",
    )
    fetch_parser.add_argument(
        "--no-redact",
        action="store_true",
        default=None,
        help="Disable automatic secret & URL query-parameter redaction",
    )
    fetch_parser.add_argument(
        "-o",
        "--output",
        default=None,
        metavar="FILE",
        help="Write fetched context bundle to FILE instead of stdout",
    )

    # 14. ctxpack serve
    serve_parser = subparsers.add_parser(
        "serve",
        help="Run hardened local HTTP REST API, OpenAPI 3.1, Streamable HTTP MCP (/mcp), and Studio server",
    )
    serve_parser.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Workspace root directory to serve (default: current directory)",
    )
    serve_parser.add_argument(
        "--root",
        default=None,
        metavar="DIR",
        help="Workspace root directory (overrides positional path)",
    )
    _add_config_args(serve_parser)
    serve_parser.add_argument(
        "--host",
        default=None,
        help="Bind host address (default: 127.0.0.1)",
    )
    serve_parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Bind TCP port (default: 8765; use 0 for OS-assigned ephemeral port)",
    )
    serve_parser.add_argument(
        "--max-body-bytes",
        default=None,
        metavar="BYTES",
        help="Maximum HTTP request body bytes before 413 rejection (default: 1m)",
    )
    serve_parser.add_argument(
        "--max-json-depth",
        type=int,
        default=None,
        metavar="N",
        help="Maximum request JSON nesting depth before 422 rejection (default: 24)",
    )
    serve_parser.add_argument(
        "--max-json-keys",
        type=int,
        default=None,
        metavar="N",
        help="Maximum keys per request JSON object (default: 200)",
    )
    serve_parser.add_argument(
        "--max-json-items",
        type=int,
        default=None,
        metavar="N",
        help="Maximum items per request JSON array (default: 500)",
    )
    serve_parser.add_argument(
        "--rate-limit",
        type=int,
        default=None,
        metavar="RPM",
        help="Per-IP Token Bucket refill rate in requests/minute (default: 120)",
    )
    serve_parser.add_argument(
        "--rate-burst",
        type=int,
        default=None,
        metavar="BURST",
        help="Per-IP Token Bucket burst capacity (default: 30)",
    )
    serve_parser.add_argument(
        "--auth-token",
        default=None,
        metavar="TOKEN",
        help="Require 'Authorization: Bearer <TOKEN>' on /api/* and /mcp endpoints",
    )
    serve_parser.add_argument(
        "--cors-origin",
        action="append",
        default=[],
        metavar="ORIGIN",
        help="Allowed CORS Origin header value (repeatable)",
    )
    serve_parser.add_argument(
        "--docs-dir",
        default=None,
        metavar="DIR",
        help="Directory containing Context Window Studio static assets (index.html, styles.css, app.js)",
    )
    serve_parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress HTTP access log lines on stderr",
    )

    # 15. ctxpack delta
    delta_parser = subparsers.add_parser(
        "delta",
        help="Pack only changed, added, deleted ([DELETED]), and 1-hop signature-impacted files vs a session manifest",
    )
    delta_parser.add_argument(
        "--manifest",
        "-m",
        required=True,
        metavar="MANIFEST_FILE",
        help="Path to baseline session manifest JSON created by `ctxpack bundle --save-manifest`",
    )
    _add_common_scan_args(delta_parser)
    _add_window_budget_args(delta_parser)
    delta_parser.add_argument(
        "--update-manifest",
        action="store_true",
        help="Update MANIFEST_FILE in place with current workspace SHA-256 hashes after packing",
    )
    delta_parser.add_argument(
        "--no-dependents",
        action="store_true",
        help="Do not attach 1-hop dependent skeletons when public module signatures change",
    )
    delta_parser.add_argument(
        "--format",
        choices=("markdown", "xml", "json"),
        default=None,
        dest="output_format",
        help="Output delta bundle format (default: markdown)",
    )
    delta_parser.add_argument(
        "--no-redact",
        action="store_true",
        default=None,
        help="Disable automatic secret redaction",
    )
    delta_parser.add_argument(
        "-o",
        "--output",
        default=None,
        metavar="FILE",
        help="Write turn-delta bundle to FILE instead of stdout",
    )

    # 16. ctxpack watch
    watch_parser = subparsers.add_parser(
        "watch",
        help="Watch workspace for file changes and atomically auto-refresh a cached context bundle",
    )
    _add_common_scan_args(watch_parser)
    _add_window_budget_args(watch_parser)
    watch_skel_group = watch_parser.add_mutually_exclusive_group()
    watch_skel_group.add_argument(
        "--skeleton",
        action="store_true",
        default=None,
        help="Skeletonize all supported code, data, Jupyter, and Lean 4 files",
    )
    watch_skel_group.add_argument(
        "--auto-skeleton",
        action="store_true",
        default=None,
        help="Keep high-priority files in full and degrade remaining files to skeletons",
    )
    watch_parser.add_argument(
        "--smart-rank",
        action="store_true",
        default=None,
        help="Enable PageRank import centrality and git churn priority boosting",
    )
    watch_parser.add_argument(
        "--kv-cache",
        action="store_true",
        default=None,
        help="Order packed entries into 3-tier KV-cache prefix structure",
    )
    watch_parser.add_argument(
        "--repo-map",
        action="store_true",
        default=None,
        help="Include PageRank architectural Repository Map header",
    )
    watch_parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        metavar="SEC",
        help="Polling interval in seconds (default: 1.0)",
    )
    watch_parser.add_argument(
        "--once",
        action="store_true",
        help="Execute a single incremental cached watch cycle and exit immediately",
    )
    watch_parser.add_argument(
        "--max-cycles",
        type=int,
        default=None,
        metavar="N",
        help="Stop automatically after N poll cycles",
    )
    watch_parser.add_argument(
        "--cache",
        nargs="?",
        const="",
        default=None,
        metavar="CACHE_FILE",
        help="Persist incremental SHA-256 analysis cache to CACHE_FILE (defaults to <root>/.ctxpack-cache.json)",
    )
    watch_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit newline-delimited JSON change telemetry events",
    )
    watch_parser.add_argument(
        "--format",
        choices=("markdown", "xml", "json"),
        default=None,
        dest="output_format",
        help="Output bundle format written to -o FILE (default: markdown)",
    )
    watch_parser.add_argument(
        "--no-redact",
        action="store_true",
        default=None,
        help="Disable automatic secret redaction",
    )
    watch_parser.add_argument(
        "-o",
        "--output",
        default=None,
        metavar="FILE",
        help="Output context bundle file updated atomically on workspace changes",
    )

    # 17. ctxpack symbols
    symbols_parser = subparsers.add_parser(
        "symbols",
        help="Slice a single monolith file intra-file: keep focal & call-graph symbols in full and skeletonize sibling symbols",
    )
    symbols_parser.add_argument(
        "file",
        help="Target source file path to index or slice intra-file",
    )
    _add_config_args(symbols_parser)
    _add_window_budget_args(symbols_parser)
    symbols_parser.add_argument(
        "--focus",
        nargs="+",
        action="extend",
        default=[],
        metavar="SYM",
        help="Focal symbol name(s), Class.method selector(s), or wildcards (e.g. do_POST parse_*)",
    )
    symbols_parser.add_argument(
        "--query",
        "-q",
        default=None,
        metavar="QUERY",
        help="Natural-language or code BM25 query used to rank focal symbols inside the file",
    )
    symbols_parser.add_argument(
        "--hops",
        type=int,
        default=1,
        metavar="N",
        help="Intra-file call-graph expansion hops around focal symbols (default: 1)",
    )
    symbols_parser.add_argument(
        "--direction",
        choices=("both", "callees", "callers"),
        default="both",
        help="Intra-file call-graph traversal direction (default: both)",
    )
    sym_mode_group = symbols_parser.add_mutually_exclusive_group()
    sym_mode_group.add_argument(
        "--list",
        action="store_true",
        dest="list_only",
        help="List all indexed functions, classes, methods, line spans, and call edges",
    )
    sym_mode_group.add_argument(
        "--graph",
        choices=("mermaid",),
        default=None,
        help="Render the intra-file symbol call graph as a Mermaid flowchart diagram",
    )
    symbols_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit symbol index as JSON with --list (otherwise sets --format json)",
    )
    symbols_parser.add_argument(
        "--format",
        choices=("markdown", "xml", "json"),
        default=None,
        dest="output_format",
        help="Output hybrid slice format: markdown (default), xml, or json",
    )
    symbols_parser.add_argument(
        "--no-redact",
        action="store_true",
        default=None,
        help="Disable automatic secret redaction",
    )
    symbols_parser.add_argument(
        "-o",
        "--output",
        default=None,
        metavar="FILE",
        help="Write hybrid slice, symbol list, or Mermaid graph to FILE instead of stdout",
    )

    return parser


# ---------------------------------------------------------------------------
# Configuration, Limits & Budget Resolution Helpers
# ---------------------------------------------------------------------------


def _resolve_cfg(start_path: str | Path, args: argparse.Namespace) -> CtxpackConfig:
    cfg_path = getattr(args, "config", None)
    prof = getattr(args, "profile", None)
    return load_config(start_path, config_path=cfg_path, profile=prof)


def _resolve_scan_options(args: argparse.Namespace, cfg: CtxpackConfig) -> ScanOptions:
    cli_no_gi = getattr(args, "no_gitignore", None)
    if cli_no_gi is True:
        respect_gi = False
    elif cfg.respect_gitignore is not None:
        respect_gi = cfg.respect_gitignore
    else:
        respect_gi = True

    cli_inc = tuple(getattr(args, "include", ()) or ())
    cli_exc = tuple(getattr(args, "exclude", ()) or ())
    effective_inc = cli_inc if cli_inc else cfg.include
    effective_exc = tuple(dict.fromkeys([*cfg.exclude, *cli_exc]))

    return ScanOptions(
        respect_gitignore=respect_gi,
        include_globs=effective_inc,
        exclude_globs=effective_exc,
    )


def _resolve_effective_budget(
    args: argparse.Namespace,
    cfg: CtxpackConfig,
    *,
    default_budget: int | None = None,
) -> int | None:
    """Resolve explicit `--budget` or `--model`/`--window` capacity into a positive token integer."""
    raw_budget = getattr(args, "budget", None)
    if raw_budget is None:
        raw_budget = getattr(args, "chunk_budget", None)

    cli_model = getattr(args, "model", None)
    cli_window = getattr(args, "window", None)
    cli_reserve = getattr(args, "reserve_output", None)
    cli_fill = getattr(args, "fill_target", None)

    if raw_budget is not None:
        try:
            return parse_token_spec(raw_budget)
        except ValueError as exc:
            raise ValueError(f"Token budget must be a positive integer or shorthand ({exc})") from exc

    if cli_model is not None or cli_window is not None:
        eff_reserve = (
            parse_token_spec(cli_reserve)
            if cli_reserve is not None
            else (parse_token_spec(cfg.reserve_output) if cfg.reserve_output is not None else None)
        )
        eff_fill = (
            cli_fill
            if cli_fill is not None
            else (cfg.fill_target if cfg.fill_target is not None else 0.95)
        )
        return compute_window_budget(
            model=cli_model,
            window=cli_window,
            reserve_output=eff_reserve,
            fill_target=eff_fill,
        )

    if cfg.budget is not None:
        return parse_token_spec(cfg.budget)

    if cfg.model is not None or cfg.window is not None:
        eff_reserve = (
            parse_token_spec(cli_reserve)
            if cli_reserve is not None
            else (parse_token_spec(cfg.reserve_output) if cfg.reserve_output is not None else None)
        )
        eff_fill = (
            cli_fill
            if cli_fill is not None
            else (cfg.fill_target if cfg.fill_target is not None else 0.95)
        )
        return compute_window_budget(
            model=cfg.model,
            window=cfg.window,
            reserve_output=eff_reserve,
            fill_target=eff_fill,
        )

    return default_budget


def _resolve_output_format(args: argparse.Namespace, cfg: CtxpackConfig) -> BundleFormat:
    cli_fmt = getattr(args, "output_format", None)
    if cli_fmt in ("markdown", "xml", "json"):
        return cli_fmt
    if cfg.output_format in ("markdown", "xml", "json"):
        return cfg.output_format
    return "markdown"


def _resolve_redact(args: argparse.Namespace, cfg: CtxpackConfig) -> bool:
    if getattr(args, "no_redact", None) is True:
        return False
    if cfg.redact is not None:
        return cfg.redact
    return True


def _resolve_bundle_json_limits(
    args: argparse.Namespace,
    cfg: CtxpackConfig,
) -> JsonLimits | None:
    base = cfg.json_limits
    kw: dict[str, Any] = {}
    if getattr(args, "json_max_depth", None) is not None:
        if args.json_max_depth <= 0:
            raise ValueError("--json-max-depth must be >= 1")
        kw["max_depth"] = args.json_max_depth
    if getattr(args, "json_max_items", None) is not None:
        if args.json_max_items <= 0:
            raise ValueError("--json-max-items must be >= 1")
        kw["max_array_items"] = args.json_max_items
    if getattr(args, "json_max_keys", None) is not None:
        if args.json_max_keys <= 0:
            raise ValueError("--json-max-keys must be >= 1")
        kw["max_keys_per_object"] = args.json_max_keys
    if getattr(args, "json_max_str", None) is not None:
        if args.json_max_str < 8:
            raise ValueError("--json-max-str must be >= 8")
        kw["max_string_chars"] = args.json_max_str
    if getattr(args, "json_max_bytes", None) is not None:
        kw["max_bytes"] = parse_token_spec(args.json_max_bytes)

    if not kw:
        return base
    return replace(base if base is not None else JsonLimits(), **kw)


def _resolve_fetch_limits(args: argparse.Namespace, cfg: CtxpackConfig) -> HttpFetchLimits:
    base = HttpFetchLimits()
    hcfg = cfg.http
    kw: dict[str, Any] = {}
    if hcfg is not None:
        if hcfg.max_response_bytes is not None:
            kw["max_response_bytes"] = hcfg.max_response_bytes
        if hcfg.timeout_sec is not None:
            kw["timeout_sec"] = hcfg.timeout_sec
        if hcfg.max_redirects is not None:
            kw["max_redirects"] = hcfg.max_redirects
        if hcfg.allow_private_net is not None:
            kw["allow_private_net"] = hcfg.allow_private_net

    if getattr(args, "max_bytes", None) is not None:
        kw["max_response_bytes"] = parse_token_spec(args.max_bytes)
    if getattr(args, "timeout", None) is not None:
        if args.timeout <= 0:
            raise ValueError("--timeout must be positive")
        kw["timeout_sec"] = float(args.timeout)
    if getattr(args, "max_redirects", None) is not None:
        if args.max_redirects < 0:
            raise ValueError("--max-redirects must be >= 0")
        kw["max_redirects"] = int(args.max_redirects)
    if getattr(args, "allow_private_net", None) is True:
        kw["allow_private_net"] = True

    return replace(base, **kw) if kw else base


def _maybe_wrap_envelope(result: PackResult, args: argparse.Namespace) -> str:
    provider: EnvelopeProvider | None = getattr(args, "envelope", None)
    if provider is None:
        return result.rendered
    payload_file = Path(args.output).name if getattr(args, "output", None) else "payload.json"
    return render_http_envelope(
        result,
        provider=provider,
        prompt=getattr(args, "prompt", "Analyze this repository context."),
        model=getattr(args, "model", None),
        system_prompt=getattr(args, "system_prompt", None),
        as_curl=bool(getattr(args, "envelope_curl", False)),
        payload_file=payload_file,
    )


def _write_or_print(
    rendered: str,
    output_path: str | None,
    stdout: TextIO,
    stderr: TextIO,
    summary_msg: str,
) -> None:
    if output_path:
        out_p = Path(output_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered, encoding="utf-8")
        stderr.write(f"Wrote {out_p} ({summary_msg})\n")
    else:
        stdout.write(rendered)


# ---------------------------------------------------------------------------
# Subcommand Handlers
# ---------------------------------------------------------------------------


def _cmd_tree(args: argparse.Namespace, stdout: TextIO) -> int:
    target = Path(args.path).resolve()
    cfg = _resolve_cfg(target, args)
    top = args.top if args.top is not None else (cfg.top if cfg.top is not None else 20)
    if top <= 0:
        raise ValueError("--top must be a positive integer")

    files = scan_repository(target, _resolve_scan_options(args, cfg))
    profile = profile_files(files)
    root_name = target.name or str(target)

    if args.as_json:
        payload = {
            "root": root_name,
            "total_tokens": profile.total_tokens,
            "total_files": profile.total_files,
            "total_lines": profile.total_lines,
            "total_bytes": profile.total_bytes,
            "by_directory": [
                {
                    "directory": g.name,
                    "tokens": g.tokens,
                    "files": g.file_count,
                    "bytes": g.size_bytes,
                    "share": round(g.share, 4),
                }
                for g in profile.per_directory[:top]
            ],
            "by_language": [
                {
                    "language": g.name,
                    "tokens": g.tokens,
                    "files": g.file_count,
                    "bytes": g.size_bytes,
                    "share": round(g.share, 4),
                }
                for g in profile.per_language[:top]
            ],
            "top_files": [
                {
                    "path": f.rel_path,
                    "directory": f.directory,
                    "language": f.language,
                    "tokens": f.tokens,
                    "lines": f.line_count,
                    "bytes": f.size_bytes,
                    "share": round(f.share, 4),
                }
                for f in profile.per_file[:top]
            ],
        }
        stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0

    use_unicode = (not args.ascii) and _supports_unicode_bars(stdout)
    stdout.write(render_tree_report(root_name, profile, top=top, unicode_bars=use_unicode))
    return 0


def _resolve_skeleton_modes(
    args: argparse.Namespace,
    cfg: CtxpackConfig,
) -> tuple[bool, bool]:
    if getattr(args, "skeleton", None) is True:
        return True, False
    if getattr(args, "auto_skeleton", None) is True:
        return False, True
    return bool(cfg.skeleton), bool(cfg.auto_skeleton)


def _cmd_bundle(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    target = Path(args.path).resolve()
    cfg = _resolve_cfg(target, args)
    budget = _resolve_effective_budget(args, cfg)
    skel, auto_skel = _resolve_skeleton_modes(args, cfg)
    fmt = _resolve_output_format(args, cfg)
    redact = _resolve_redact(args, cfg)

    smart_rank = True if args.smart_rank is True else bool(cfg.smart_rank)
    kv_cache = True if args.kv_cache is True else bool(cfg.kv_cache)
    repo_map = True if args.repo_map is True else bool(cfg.repo_map)

    cli_focus = tuple(args.focus or ())
    focus_targets = cli_focus if cli_focus else cfg.focus
    hops = args.hops if args.hops is not None else (cfg.hops if cfg.hops is not None else 2)
    j_limits = _resolve_bundle_json_limits(args, cfg)
    scan_opts = _resolve_scan_options(args, cfg)

    pack_cache: PackCache | None = None
    if args.cache is not None:
        c_path = resolve_cache_path(target, args.cache if args.cache else None)
        pack_cache = PackCache(c_path)

    pack_opts = PackOptions(
        budget=budget,
        skeleton=skel,
        auto_skeleton=auto_skel,
        output_format=fmt,
        redact=redact,
        scan_options=scan_opts,
        smart_rank=smart_rank,
        kv_cache_order=kv_cache,
        include_repo_map=repo_map,
        focus_targets=focus_targets,
        focus_hops=hops,
        focus_direction=args.direction,
        restrict_to_focus=False,
        hybrid_monoliths=bool(getattr(args, "hybrid", False)),
        symbol_query=getattr(args, "symbol_query", None),
        json_limits=j_limits,
        cache=pack_cache,
    )

    extra_urls = tuple(args.include_url or ())
    scanned_files: list[ScannedFile] | None = None
    if extra_urls or args.save_manifest:
        scanned_files = scan_repository(target, scan_opts)
        for u in extra_urls:
            fetch_limits = _resolve_fetch_limits(args, cfg)
            headers = parse_header_specs(args.header) if args.header else None
            fetched = fetch_url_context(
                u,
                limits=fetch_limits,
                headers=headers,
                compact_json=True,
                redact=redact,
            )
            scanned_files.append(fetched.to_scanned_file())
        if smart_rank and target.is_dir():
            hotspots = compute_git_hotspots(target)
            if hotspots:
                pack_opts = replace(pack_opts, git_hotspots=hotspots)
        root_name = target.name or str(target)
        result = pack_files(scanned_files, root_name=root_name, options=pack_opts)
        if pack_cache is not None and pack_cache.cache_path is not None:
            pack_cache.save()
    else:
        result = pack_repository(target, pack_opts)

    if args.save_manifest and scanned_files is not None:
        manifest = build_manifest_from_files(
            scanned_files,
            pack_result=result,
            redact=redact,
            root_name=result.root_name,
        )
        save_manifest(manifest, args.save_manifest)

    final_output = _maybe_wrap_envelope(result, args)
    summary = (
        f"{len(result.entries)} files: "
        f"{result.full_count} full, {result.skeleton_count} skeleton, "
        f"{len(result.omitted_files)} omitted | "
        f"~{result.total_tokens:,} tokens | "
        f"{result.redaction_count} redactions"
    )
    _write_or_print(final_output, args.output, stdout, stderr, summary)
    return 0


def _cmd_slice(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    raw_targets = list(args.targets)
    if args.root is not None:
        root_dir = Path(args.root).resolve()
    elif len(raw_targets) >= 2 and Path(raw_targets[0]).is_dir():
        root_dir = Path(raw_targets[0]).resolve()
        raw_targets = raw_targets[1:]
    else:
        root_dir = Path(".").resolve()

    norm_targets: list[str] = []
    for t in raw_targets:
        tp = Path(t)
        if tp.exists():
            try:
                norm_targets.append(tp.resolve().relative_to(root_dir).as_posix())
                continue
            except ValueError:
                pass
        norm_targets.append(t.replace("\\", "/"))

    cfg = _resolve_cfg(root_dir, args)
    hops = args.hops if args.hops is not None else (cfg.hops if cfg.hops is not None else 2)
    direction: SliceDirection = args.direction
    scan_opts = _resolve_scan_options(args, cfg)

    if args.list_only:
        files = scan_repository(root_dir, scan_opts)
        graph = build_dependency_graph(files)
        sliced = slice_around(graph, norm_targets, hops=hops, direction=direction)
        if not sliced:
            raise ValueError(f"No scanned files matched slice target(s): {', '.join(norm_targets)}")
        if args.as_json:
            payload = {
                "root": root_dir.name or str(root_dir),
                "targets": norm_targets,
                "hops": hops,
                "direction": direction,
                "entries": [
                    {
                        "path": s.rel_path,
                        "distance": s.distance,
                        "relation": s.relation,
                        "score": round(s.score, 6),
                    }
                    for s in sliced
                ],
            }
            stdout.write(json.dumps(payload, indent=2) + "\n")
        else:
            stdout.write(
                f"ctxpack blast-radius slice ({len(sliced)} files, hops={hops}, direction={direction}):\n"
            )
            for s in sliced:
                stdout.write(
                    f"  [hop {s.distance}]  {s.rel_path:<42}  ({s.relation}, score={s.score:.4f})\n"
                )
        return 0

    budget = _resolve_effective_budget(args, cfg)
    skel, auto_skel = _resolve_skeleton_modes(args, cfg)
    fmt: BundleFormat = "json" if args.as_json else _resolve_output_format(args, cfg)
    redact = _resolve_redact(args, cfg)
    smart_rank = True if args.smart_rank is True else bool(cfg.smart_rank)
    kv_cache = True if args.kv_cache is True else bool(cfg.kv_cache)
    repo_map = True if args.repo_map is True else bool(cfg.repo_map)

    pack_opts = PackOptions(
        budget=budget,
        skeleton=skel,
        auto_skeleton=auto_skel,
        output_format=fmt,
        redact=redact,
        scan_options=scan_opts,
        smart_rank=smart_rank,
        kv_cache_order=kv_cache,
        include_repo_map=repo_map,
        focus_targets=tuple(norm_targets),
        focus_hops=hops,
        focus_direction=direction,
        restrict_to_focus=True,
        json_limits=cfg.json_limits,
    )
    result = pack_repository(root_dir, pack_opts)
    final_output = _maybe_wrap_envelope(result, args)
    summary = (
        f"sliced {len(result.entries)} files: "
        f"{result.full_count} full, {result.skeleton_count} skeleton | "
        f"~{result.total_tokens:,} tokens | "
        f"{result.redaction_count} redactions"
    )
    _write_or_print(final_output, args.output, stdout, stderr, summary)
    return 0


def _cmd_diff(
    args: argparse.Namespace,
    stdout: TextIO,
    stderr: TextIO,
    stdin: TextIO,
) -> int:
    target = Path(args.path).resolve()
    cfg = _resolve_cfg(target if target.exists() else Path("."), args)
    budget = _resolve_effective_budget(args, cfg)
    fmt = _resolve_output_format(args, cfg)
    redact = _resolve_redact(args, cfg)

    diff_text: str | None = None
    if args.patch_file:
        patch_p = Path(args.patch_file)
        if not patch_p.is_file():
            raise FileNotFoundError(f"Patch file does not exist: {args.patch_file}")
        diff_text = patch_p.read_text(encoding="utf-8-sig")
    elif args.stdin:
        diff_text = stdin.read().lstrip("\ufeff")

    result = build_diff_bundle(
        target if target.exists() else None,
        diff_text=diff_text,
        rev=args.rev,
        staged=bool(args.staged),
        budget=budget,
        include_skeleton=not bool(args.no_skeleton),
        redact=redact,
        output_format=fmt,
    )
    summary = (
        f"{len(result.entries)} changed files, {len(result.omitted_files)} omitted | "
        f"~{result.total_tokens:,} tokens | "
        f"{result.redaction_count} redactions"
    )
    _write_or_print(result.rendered, args.output, stdout, stderr, summary)
    return 0


def _cmd_trace(
    args: argparse.Namespace,
    stdout: TextIO,
    stderr: TextIO,
    stdin: TextIO,
) -> int:
    root_dir = Path(args.root).resolve()
    if not root_dir.exists():
        raise FileNotFoundError(f"Path does not exist: {args.root}")

    cfg = _resolve_cfg(root_dir, args)
    budget = _resolve_effective_budget(args, cfg)
    fmt = _resolve_output_format(args, cfg)
    redact = _resolve_redact(args, cfg)

    if args.trace_file and args.trace_file != "-":
        tf_path = Path(args.trace_file)
        if not tf_path.is_file():
            raise FileNotFoundError(f"Trace file does not exist: {args.trace_file}")
        trace_text = tf_path.read_text(encoding="utf-8-sig")
    elif args.stdin or args.trace_file == "-" or not getattr(stdin, "isatty", lambda: True)():
        trace_text = stdin.read().lstrip("\ufeff")
    else:
        raise ValueError(
            "Provide a trace log file (`ctxpack trace crash.log`) or pass `--stdin`"
        )

    result = pack_trace_from_repo(
        trace_text,
        root_dir,
        budget=budget,
        context_lines=args.context_lines,
        include_skeleton=not bool(args.no_skeleton),
        redact=redact,
        output_format=fmt,
        scan_options=_resolve_scan_options(args, cfg),
    )
    summary = (
        f"{len(result.frames)} frames -> {len(result.matched_files)} workspace files | "
        f"~{result.total_tokens:,} tokens | "
        f"{result.redaction_count} redactions"
    )
    _write_or_print(result.rendered, args.output, stdout, stderr, summary)
    return 0


def _cmd_split(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    target = Path(args.path).resolve()
    cfg = _resolve_cfg(target, args)
    chunk_budget = _resolve_effective_budget(args, cfg, default_budget=32_000)
    assert chunk_budget is not None
    fmt = _resolve_output_format(args, cfg)
    redact = _resolve_redact(args, cfg)
    skel = True if args.skeleton is True else bool(cfg.skeleton)

    result = split_repository(
        target,
        chunk_budget=chunk_budget,
        skeleton=skel,
        redact=redact,
        output_format=fmt,
        include_global_map=not bool(args.no_global_map),
        scan_options=_resolve_scan_options(args, cfg),
    )

    ext_map = {"markdown": "md", "xml": "xml", "json": "json"}
    ext = ext_map[fmt]
    written_files: list[str] = []

    if args.out_dir:
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        width = max(2, len(str(result.chunk_count)))
        for ch in result.chunks:
            fname = f"part-{ch.index:0{width}d}-of-{result.chunk_count:0{width}d}.{ext}"
            dest = out_dir / fname
            dest.write_text(ch.rendered, encoding="utf-8")
            written_files.append(dest.as_posix())
        if not args.as_json:
            stderr.write(
                f"Wrote {result.chunk_count} chunk(s) to {out_dir} "
                f"({result.total_files} files | ~{result.total_tokens:,} total tokens | "
                f"budget {result.chunk_budget:,}/chunk)\n"
            )

    if args.as_json:
        payload = {
            "repository": result.root_name,
            "chunk_count": result.chunk_count,
            "chunk_budget": result.chunk_budget,
            "total_files": result.total_files,
            "total_tokens": result.total_tokens,
            "output_format": result.output_format,
            "oversized_skeletonized": result.oversized_skeletonized,
            "omitted_oversized": result.omitted_oversized,
            "written_files": written_files,
            "chunks": [
                {
                    "index": c.index,
                    "total_chunks": c.total_chunks,
                    "tokens": c.tokens,
                    "budget": c.budget,
                    "fill_ratio": c.fill_ratio,
                    "files": [e.rel_path for e in c.entries],
                    "directories": list(c.directories),
                    **({"rendered": c.rendered} if not args.out_dir else {}),
                }
                for c in result.chunks
            ],
        }
        stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0

    if not args.out_dir:
        sep = "\n" + ("=" * 72) + "\n\n" if fmt == "markdown" else "\n"
        stdout.write(sep.join(c.rendered.rstrip("\n") for c in result.chunks) + "\n")
    return 0


def _cmd_graph(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    target = Path(args.path).resolve()
    cfg = _resolve_cfg(target, args)
    top = args.top if args.top is not None else (cfg.top if cfg.top is not None else 25)
    if top <= 0:
        raise ValueError("--top must be a positive integer")

    g_fmt: Literal["table", "mermaid", "map", "json"] = args.graph_format
    if args.mermaid:
        g_fmt = "mermaid"
    elif args.as_map:
        g_fmt = "map"
    elif args.as_json:
        g_fmt = "json"

    files = scan_repository(target, _resolve_scan_options(args, cfg))
    graph = build_dependency_graph(files)
    focus = tuple(args.focus or ()) or cfg.focus

    if g_fmt == "mermaid":
        rendered = render_mermaid_graph(graph, max_nodes=top, focus=focus or None)
    elif g_fmt == "map":
        rendered = render_repo_map(files, graph, max_files=top)
    elif g_fmt == "json":
        top_nodes = graph.top_central(limit=top)
        edges = [
            {"from": n.rel_path, "to": dep}
            for n in graph.nodes.values()
            for dep in n.imports
        ]
        payload: dict[str, Any] = {
            "root": target.name or str(target),
            "node_count": len(graph.nodes),
            "edge_count": graph.edge_count,
            "top_central": [
                {
                    "path": n.rel_path,
                    "language": n.language,
                    "pagerank": round(n.pagerank, 6),
                    "in_degree": n.in_degree,
                    "out_degree": n.out_degree,
                    "imports": list(n.imports),
                    "imported_by": list(n.imported_by),
                }
                for n in top_nodes
            ],
            "edges": edges,
        }
        rendered = json.dumps(payload, indent=2) + "\n"
    else:
        top_nodes = graph.top_central(limit=top)
        root_name = target.name or str(target)
        lines = [
            f"ctxpack dependency graph: {root_name}",
            f"Modules: {len(graph.nodes)} | Internal import edges: {graph.edge_count}",
            "",
        ]
        if not top_nodes:
            lines.append("No source files discovered.")
        else:
            pw = min(46, max(16, max(len(n.rel_path) for n in top_nodes)))
            lines.append(
                f"  {'Module':<{pw}}  {'PageRank':>10}  {'In-Deg':>7}  {'Out-Deg':>8}  {'Language'}"
            )
            lines.append(f"  {'-' * (pw + 42)}")
            for n in top_nodes:
                disp = n.rel_path if len(n.rel_path) <= pw else ("..." + n.rel_path[-(pw - 3) :])
                lines.append(
                    f"  {disp:<{pw}}  {n.pagerank:>10.4f}  {n.in_degree:>7}  {n.out_degree:>8}  {n.language}"
                )
        rendered = "\n".join(lines) + "\n"

    summary = f"{len(graph.nodes)} modules, {graph.edge_count} edges, format={g_fmt}"
    _write_or_print(rendered, args.output, stdout, stderr, summary)
    return 0


def _compute_skeleton_total_tokens(files: Sequence[ScannedFile], profile: TokenProfile) -> int:
    tok_by_path = {f.rel_path: f.tokens for f in profile.per_file}
    skel_total = 0
    for sf in files:
        if supports_skeleton(sf.language):
            sk = skeletonize(sf.content, file_path=sf.rel_path, language=sf.language)
            skel_total += min(tok_by_path.get(sf.rel_path, sk.skeleton_tokens), sk.skeleton_tokens)
        else:
            skel_total += tok_by_path.get(sf.rel_path, 0)
    return skel_total


def _cmd_models(args: argparse.Namespace, stdout: TextIO) -> int:
    if args.tokens is not None:
        repo_tokens = parse_token_spec(args.tokens)
        skel_tokens: int | None = None
    else:
        target = Path(args.path).resolve()
        cfg = _resolve_cfg(target, args)
        files = scan_repository(target, _resolve_scan_options(args, cfg))
        prof = profile_files(files)
        repo_tokens = prof.total_tokens
        skel_tokens = _compute_skeleton_total_tokens(files, prof)

    reports = evaluate_window_fill(repo_tokens, skeleton_repo_tokens=skel_tokens)
    if args.as_json:
        prof_by_id = {p.id: p for p in MODEL_PROFILES}
        payload = {
            "repo_tokens": repo_tokens,
            "skeleton_repo_tokens": skel_tokens,
            "models": [
                {
                    "id": r.model_id,
                    "provider": prof_by_id[r.model_id].provider if r.model_id in prof_by_id else "",
                    "display_name": prof_by_id[r.model_id].display_name if r.model_id in prof_by_id else r.model_id,
                    "context_window": r.context_window,
                    "reserved_output": r.reserved_output,
                    "used_tokens": r.used_tokens,
                    "remaining_input_tokens": r.remaining_input_tokens,
                    "fill_ratio": r.fill_ratio,
                    "fits": r.fits,
                    "recommended_mode": r.recommended_mode,
                }
                for r in reports
            ],
        }
        stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0

    ascii_only = bool(args.ascii) or not _supports_unicode_bars(stdout)
    stdout.write(render_models_table(reports, ascii_only=ascii_only))
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    eff_root = args.root if args.root is not None else (args.path if args.path is not None else ".")
    target = Path(eff_root).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Path does not exist: {eff_root}")
    return serve_stdio(target, verbose=bool(args.verbose))


def _cmd_audit_secrets(args: argparse.Namespace, stdout: TextIO) -> int:
    target = Path(args.path).resolve()
    cfg = _resolve_cfg(target, args)
    files = scan_repository(target, _resolve_scan_options(args, cfg))
    findings = audit_files_for_secrets(files)

    if args.as_json:
        by_kind: dict[str, int] = {}
        for item in findings:
            by_kind[item.kind] = by_kind.get(item.kind, 0) + 1
        payload = {
            "files_scanned": len(files),
            "secrets_found": len(findings),
            "counts_by_kind": by_kind,
            "findings": [
                {
                    "file": item.file_path,
                    "line": item.line,
                    "column": item.column,
                    "kind": item.kind,
                    "preview": item.masked_preview,
                }
                for item in findings
            ],
        }
        stdout.write(json.dumps(payload, indent=2) + "\n")
        return 1 if findings else 0

    if not findings:
        stdout.write(f"No secrets detected across {len(files)} scanned files.\n")
        return 0

    stdout.write(f"Detected {len(findings)} potential secret(s) across {len(files)} scanned files:\n")
    for item in findings:
        stdout.write(
            f"  {item.file_path}:{item.line}:{item.column}  [{item.kind}]  {item.masked_preview}\n"
        )
    return 1


def _cmd_json(
    args: argparse.Namespace,
    stdout: TextIO,
    stderr: TextIO,
    stdin: TextIO,
) -> int:
    start_dir = (
        Path(args.json_file).resolve().parent
        if (args.json_file and args.json_file != "-" and Path(args.json_file).exists())
        else Path(".").resolve()
    )
    cfg = _resolve_cfg(start_dir, args)
    base_jl = cfg.json_limits if cfg.json_limits is not None else JsonLimits()

    jl_kw: dict[str, Any] = {}
    if args.max_bytes is not None:
        jl_kw["max_bytes"] = parse_token_spec(args.max_bytes)
    if args.max_depth is not None:
        if args.max_depth <= 0:
            raise ValueError("--max-depth must be >= 1")
        jl_kw["max_depth"] = args.max_depth
    if args.max_nodes is not None:
        if args.max_nodes <= 0:
            raise ValueError("--max-nodes must be >= 1")
        jl_kw["max_total_nodes"] = args.max_nodes
    if args.max_items is not None:
        if args.max_items <= 0:
            raise ValueError("--max-items must be >= 1")
        jl_kw["max_array_items"] = args.max_items
    if args.max_keys is not None:
        if args.max_keys <= 0:
            raise ValueError("--max-keys must be >= 1")
        jl_kw["max_keys_per_object"] = args.max_keys
    if args.max_str is not None:
        if args.max_str < 8:
            raise ValueError("--max-str must be >= 8")
        jl_kw["max_string_chars"] = args.max_str
    if args.no_collapse_vectors:
        jl_kw["collapse_numeric_vectors"] = False

    eff_limits = replace(base_jl, **jl_kw) if jl_kw else base_jl
    budget = parse_token_spec(args.budget) if args.budget is not None else None
    redact = _resolve_redact(args, cfg)

    is_jsonl = bool(args.jsonl)
    if args.json_file and args.json_file != "-":
        jf_path = Path(args.json_file)
        if not jf_path.is_file():
            raise FileNotFoundError(f"JSON file does not exist: {args.json_file}")
        if jf_path.name.lower().endswith((".jsonl", ".ndjson")):
            is_jsonl = True
        file_size = jf_path.stat().st_size
        if file_size > eff_limits.max_bytes:
            raise JsonLimitExceededError("max_bytes", eff_limits.max_bytes, file_size)
        raw_text = jf_path.read_text(encoding="utf-8-sig")
    elif args.stdin or args.json_file == "-" or not getattr(stdin, "isatty", lambda: True)():
        # Read bounded prefix (+1 char) so multi-GB piped inputs fail fast without RAM exhaustion
        raw_text = stdin.read(eff_limits.max_bytes + 2)
    else:
        raise ValueError("Provide a JSON file (`ctxpack json data.json`) or pass `--stdin`")

    res = compact_json_text(
        raw_text,
        limits=eff_limits,
        token_budget=budget,
        is_jsonl=is_jsonl,
        redact=redact,
        indent=None if args.compact else 2,
    )

    if args.report_stats:
        report_obj = {
            "valid_json": res.valid_json,
            "is_jsonl": res.is_jsonl,
            "saved_tokens": res.saved_tokens,
            "compression_ratio": round(res.compression_ratio, 4),
            "stats": res.stats.to_dict(),
            "compacted": res.content,
        }
        rendered = json.dumps(report_obj, indent=2) + "\n"
    else:
        rendered = res.content if res.content.endswith("\n") else (res.content + "\n")

    summary = (
        f"{res.stats.original_tokens:,} -> {res.stats.compacted_tokens:,} tokens "
        f"({res.compression_ratio * 100:.1f}% saved) | "
        f"depth={res.stats.observed_depth} | "
        f"{res.stats.redaction_count} redactions"
    )
    _write_or_print(rendered, args.output, stdout, stderr, summary)
    return 0


def _cmd_query(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    target = Path(args.path).resolve()
    cfg = _resolve_cfg(target, args)
    scan_opts = _resolve_scan_options(args, cfg)
    files = scan_repository(target, scan_opts)
    root_name = target.name or str(target)

    if args.list_only:
        hits = rank_files_for_query(args.query, files)
        top = max(1, int(args.top))
        if args.as_json:
            payload = {
                "query": args.query,
                "root": root_name,
                "total_files": len(files),
                "hits": [
                    {
                        "path": h.rel_path,
                        "language": h.language,
                        "score": h.score,
                        "bm25_score": h.bm25_score,
                        "graph_boost": h.graph_boost,
                        "matched_terms": list(h.matched_terms),
                        "matched_symbols": list(h.matched_symbols),
                    }
                    for h in hits[:top]
                ],
            }
            stdout.write(json.dumps(payload, indent=2) + "\n")
        else:
            stdout.write(render_relevance_leaderboard(args.query, hits, max_items=top))
        return 0

    budget = _resolve_effective_budget(args, cfg, default_budget=64_000)
    assert budget is not None
    fmt: BundleFormat = "json" if args.as_json else _resolve_output_format(args, cfg)
    redact = _resolve_redact(args, cfg)

    auto_skel = not bool(args.no_auto_skeleton)
    if args.skeleton is True:
        auto_skel = True
    kv_cache = True if args.kv_cache is True else bool(cfg.kv_cache)
    include_map = not bool(args.no_repo_map)
    if args.repo_map is True:
        include_map = True

    result, _hits = pack_query_context(
        args.query,
        files,
        root_name=root_name,
        budget=budget,
        auto_skeleton=auto_skel,
        hybrid_monoliths=bool(getattr(args, "hybrid", False)),
        kv_cache_order=kv_cache,
        include_repo_map=include_map,
        redact=redact,
        output_format=fmt,
    )
    if args.cache is not None:
        c_path = resolve_cache_path(target, args.cache if args.cache else None)
        q_cache = PackCache(c_path)
        for sf in files:
            q_cache.get_or_compute(sf, redact=redact, compute_skeleton=auto_skel)
        q_cache.save()
    if args.save_manifest:
        manifest = build_manifest_from_files(
            files,
            pack_result=result,
            redact=redact,
            root_name=result.root_name,
        )
        save_manifest(manifest, args.save_manifest)
    final_output = _maybe_wrap_envelope(result, args)
    summary = (
        f"query '{args.query}': {len(result.entries)} files "
        f"({result.full_count} full, {result.skeleton_count} skeleton) | "
        f"~{result.total_tokens:,} / {budget:,} tokens | "
        f"{result.redaction_count} redactions"
    )
    _write_or_print(final_output, args.output, stdout, stderr, summary)
    return 0


def _cmd_fetch(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    cfg = _resolve_cfg(Path("."), args)
    budget = _resolve_effective_budget(args, cfg)
    fmt = _resolve_output_format(args, cfg)
    redact = _resolve_redact(args, cfg)
    fetch_limits = _resolve_fetch_limits(args, cfg)
    headers = parse_header_specs(args.header) if args.header else None

    result = pack_urls(
        args.urls,
        budget=budget,
        limits=fetch_limits,
        headers=headers,
        auto_skeleton=not bool(args.no_auto_skeleton),
        redact=redact,
        output_format=fmt,
    )
    final_output = _maybe_wrap_envelope(result, args)
    summary = (
        f"fetched {len(result.entries)} URL(s) | "
        f"~{result.total_tokens:,} tokens | "
        f"{result.redaction_count} redactions"
    )
    _write_or_print(final_output, args.output, stdout, stderr, summary)
    return 0


def _cmd_serve(args: argparse.Namespace, stderr: TextIO) -> int:
    eff_root_str = args.root if args.root is not None else (args.path if args.path is not None else ".")
    target = Path(eff_root_str).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Path does not exist: {eff_root_str}")

    cfg = _resolve_cfg(target, args)
    hcfg = cfg.http

    host = args.host or (hcfg.host if hcfg and hcfg.host else "127.0.0.1")
    port = (
        args.port
        if args.port is not None
        else (hcfg.port if (hcfg and hcfg.port is not None) else 8765)
    )

    lim_kw: dict[str, Any] = {}
    if hcfg is not None:
        if hcfg.max_request_body_bytes is not None:
            lim_kw["max_request_body_bytes"] = hcfg.max_request_body_bytes
        if hcfg.max_json_depth is not None:
            lim_kw["max_json_depth"] = hcfg.max_json_depth
        if hcfg.max_json_keys is not None:
            lim_kw["max_json_keys"] = hcfg.max_json_keys
        if hcfg.max_json_array_items is not None:
            lim_kw["max_json_array_items"] = hcfg.max_json_array_items
        if hcfg.rate_limit_per_minute is not None:
            lim_kw["rate_limit_per_minute"] = hcfg.rate_limit_per_minute
        if hcfg.rate_limit_burst is not None:
            lim_kw["rate_limit_burst"] = hcfg.rate_limit_burst

    if args.max_body_bytes is not None:
        lim_kw["max_request_body_bytes"] = parse_token_spec(args.max_body_bytes)
    if args.max_json_depth is not None:
        lim_kw["max_json_depth"] = args.max_json_depth
    if args.max_json_keys is not None:
        lim_kw["max_json_keys"] = args.max_json_keys
    if args.max_json_items is not None:
        lim_kw["max_json_array_items"] = args.max_json_items
    if args.rate_limit is not None:
        lim_kw["rate_limit_per_minute"] = args.rate_limit
    if args.rate_burst is not None:
        lim_kw["rate_limit_burst"] = args.rate_burst

    srv_limits = replace(HttpServerLimits(), **lim_kw) if lim_kw else HttpServerLimits()

    cli_cors = tuple(args.cors_origin or ())
    cors = cli_cors if cli_cors else (hcfg.cors_origins if hcfg else ())

    docs_dir: Path | None = None
    if args.docs_dir is not None:
        docs_dir = Path(args.docs_dir).resolve()
    else:
        for cand_docs in (target / "docs", Path(__file__).resolve().parents[2] / "docs"):
            if (cand_docs / "index.html").is_file():
                docs_dir = cand_docs
                break

    return run_http_server(
        target,
        host=host,
        port=port,
        limits=srv_limits,
        auth_token=args.auth_token,
        cors_origins=cors,
        docs_dir=docs_dir,
        quiet=bool(args.quiet),
        stderr=stderr,
    )


def _cmd_delta(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    target = Path(args.path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Path does not exist: {args.path}")
    manifest_p = Path(args.manifest)
    if not manifest_p.is_file():
        raise FileNotFoundError(f"Manifest file does not exist: {args.manifest}")

    cfg = _resolve_cfg(target, args)
    budget = _resolve_effective_budget(args, cfg)
    fmt = _resolve_output_format(args, cfg)
    redact = _resolve_redact(args, cfg)

    result = pack_delta_repository(
        manifest_p,
        target,
        budget=budget,
        include_impacted_dependents=not bool(args.no_dependents),
        redact=redact,
        output_format=fmt,
        update_manifest=bool(args.update_manifest),
        scan_options=_resolve_scan_options(args, cfg),
    )
    summary = (
        f"{len(result.entries)} delta entries, {result.unchanged_count} unchanged skipped | "
        f"~{result.delta_tokens:,} tok ({result.savings_ratio * 100:.1f}% saved vs {result.baseline_tokens:,} baseline) | "
        f"{result.redaction_count} redactions"
    )
    _write_or_print(result.rendered, args.output, stdout, stderr, summary)
    return 0


def _cmd_watch(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    target = Path(args.path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Path does not exist: {args.path}")
    if args.interval <= 0:
        raise ValueError("--interval must be positive")
    if args.max_cycles is not None and args.max_cycles <= 0:
        raise ValueError("--max-cycles must be a positive integer")

    cfg = _resolve_cfg(target, args)
    budget = _resolve_effective_budget(args, cfg)
    skel, auto_skel = _resolve_skeleton_modes(args, cfg)
    fmt = _resolve_output_format(args, cfg)
    redact = _resolve_redact(args, cfg)
    smart_rank = True if args.smart_rank is True else bool(cfg.smart_rank)
    kv_cache = True if args.kv_cache is True else bool(cfg.kv_cache)
    repo_map = True if args.repo_map is True else bool(cfg.repo_map)

    if args.cache is not None:
        c_path = resolve_cache_path(target, args.cache if args.cache else None)
        pack_cache = PackCache(c_path)
    else:
        pack_cache = PackCache()

    pack_opts = PackOptions(
        budget=budget,
        skeleton=skel,
        auto_skeleton=auto_skel,
        output_format=fmt,
        redact=redact,
        scan_options=_resolve_scan_options(args, cfg),
        smart_rank=smart_rank,
        kv_cache_order=kv_cache,
        include_repo_map=repo_map,
        json_limits=cfg.json_limits,
        cache=pack_cache,
    )

    out_path = Path(args.output) if args.output else None
    watcher = ContextWatcher(
        target,
        output_path=out_path,
        pack_options=pack_opts,
        cache=pack_cache,
        window_tokens=budget,
    )

    max_cycles = 1 if args.once else args.max_cycles

    def _on_change(ev: WorkspaceChangeEvent, pack_res: PackResult) -> None:
        if pack_cache.cache_path is not None:
            pack_cache.save()
        if args.as_json:
            stdout.write(json.dumps(ev.to_dict()) + "\n")
            stdout.flush()
        elif out_path is not None:
            stdout.write(format_watch_event_line(ev) + "\n")
            stdout.flush()
        else:
            stdout.write(pack_res.rendered)
            stdout.flush()
            stderr.write(format_watch_event_line(ev) + "\n")

    watcher.run(
        poll_interval_sec=float(args.interval),
        max_cycles=max_cycles,
        on_event=_on_change,
    )
    return 0


def _cmd_symbols(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    target_file = Path(args.file)
    if not target_file.exists():
        raise FileNotFoundError(f"File does not exist: {args.file}")
    if target_file.is_dir():
        raise ValueError(f"Expected a source file for `ctxpack symbols`, got directory: {args.file}")

    cfg = _resolve_cfg(target_file.parent.resolve(), args)
    redact = _resolve_redact(args, cfg)

    # Support multi-arg `--focus a b`, repeated `--focus`, and comma-separated `--focus a,b`
    focus_targets: list[str] = []
    for raw_item in args.focus or ():
        for part in str(raw_item).split(","):
            cleaned = part.strip()
            if cleaned:
                focus_targets.append(cleaned)

    if args.list_only or args.graph is not None:
        raw_text = target_file.read_text(encoding="utf-8", errors="replace")
        if redact:
            raw_text = redact_secrets(raw_text, file_path=target_file.name).text
        lang = detect_language(target_file.name)
        graph = build_symbol_graph(raw_text, language=lang, file_path=target_file.name)
        if args.list_only:
            rendered = format_symbol_list(graph, as_json=bool(args.as_json))
            summary = f"{len(graph.symbols)} symbols indexed (~{graph.total_tokens:,} tokens)"
        else:
            rendered = graph.render_mermaid(focus=focus_targets)
            summary = f"Mermaid symbol call graph ({len(graph.symbols)} symbols)"
        _write_or_print(rendered, args.output, stdout, stderr, summary)
        return 0

    budget = _resolve_effective_budget(args, cfg)
    fmt: BundleFormat = "json" if args.as_json else _resolve_output_format(args, cfg)
    res = slice_monolith_file(
        target_file,
        targets=focus_targets,
        query=args.query,
        hops=int(args.hops),
        direction=args.direction,
        budget=budget,
        redact=redact,
        output_format=fmt,
    )
    summary = (
        f"{res.full_symbol_count} full, {res.skeleton_symbol_count} skeleton, "
        f"{res.elided_symbol_count} elided | "
        f"~{res.hybrid_tokens:,} / ~{res.original_tokens:,} tok "
        f"({res.compression_ratio * 100:.1f}% saved) | "
        f"{res.redaction_count} redactions"
    )
    _write_or_print(res.rendered, args.output, stdout, stderr, summary)
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    stdin: TextIO | None = None,
) -> int:
    """Entry point for the `ctxpack` CLI."""
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    inp = stdin if stdin is not None else sys.stdin
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        if not args.command:
            parser.print_help(out)
            return 0

        if args.command == "tree":
            return _cmd_tree(args, out)
        if args.command == "bundle":
            return _cmd_bundle(args, out, err)
        if args.command == "slice":
            return _cmd_slice(args, out, err)
        if args.command == "diff":
            return _cmd_diff(args, out, err, inp)
        if args.command == "trace":
            return _cmd_trace(args, out, err, inp)
        if args.command == "split":
            return _cmd_split(args, out, err)
        if args.command == "graph":
            return _cmd_graph(args, out, err)
        if args.command == "models":
            return _cmd_models(args, out)
        if args.command == "mcp":
            return _cmd_mcp(args)
        if args.command == "audit-secrets":
            return _cmd_audit_secrets(args, out)
        if args.command == "json":
            return _cmd_json(args, out, err, inp)
        if args.command == "query":
            return _cmd_query(args, out, err)
        if args.command == "fetch":
            return _cmd_fetch(args, out, err)
        if args.command == "serve":
            return _cmd_serve(args, err)
        if args.command == "delta":
            return _cmd_delta(args, out, err)
        if args.command == "watch":
            return _cmd_watch(args, out, err)
        if args.command == "symbols":
            return _cmd_symbols(args, out, err)
    except BrokenPipeError:
        return 0
    except (FileNotFoundError, ValueError) as exc:
        err.write(f"ctxpack: error: {exc}\n")
        return 2

    parser.print_help(err)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
