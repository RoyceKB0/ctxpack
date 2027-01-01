"""Command-line interface for ctxpack v1.0.0 (10-command context window engineering suite)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Literal, Sequence, TextIO

from ctxpack import __version__
from ctxpack.chunker import split_repository
from ctxpack.config import CtxpackConfig, load_config
from ctxpack.git_ctx import build_diff_bundle
from ctxpack.graph import (
    SliceDirection,
    build_dependency_graph,
    render_mermaid_graph,
    render_repo_map,
    slice_around,
)
from ctxpack.mcp_server import serve_stdio
from ctxpack.models import (
    MODEL_PROFILES,
    compute_window_budget,
    evaluate_window_fill,
    parse_token_spec,
    render_models_table,
)
from ctxpack.packer import BundleFormat, PackOptions, pack_repository
from ctxpack.redactor import audit_files_for_secrets
from ctxpack.scanner import ScanOptions, ScannedFile, scan_repository
from ctxpack.skeleton import skeletonize, supports_skeleton
from ctxpack.tokenizer import GroupTokenStat, TokenProfile, profile_files
from ctxpack.trace import pack_trace_from_repo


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
        help="Target LLM profile id or alias (e.g. gpt-4o, claude-sonnet, qwen-coder-32k, gemini-1m)",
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


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level ctxpack v1.0.0 CLI ArgumentParser (10 subcommands)."""
    parser = argparse.ArgumentParser(
        prog="ctxpack",
        description=(
            "Zero-dependency context window engineering suite: AST signature skeletonizer, "
            "PageRank blast-radius slicer, surgical git diff & stack-trace packers, "
            "KV-cache window optimizer, multi-chunk splitter, and MCP stdio server."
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
        help="Pack repository into a token-budgeted Markdown, XML, or JSON context bundle",
    )
    _add_common_scan_args(bundle_parser)
    _add_window_budget_args(bundle_parser)
    skel_group = bundle_parser.add_mutually_exclusive_group()
    skel_group.add_argument(
        "--skeleton",
        action="store_true",
        default=None,
        help="Skeletonize all supported source files to structural API signatures",
    )
    skel_group.add_argument(
        "--auto-skeleton",
        action="store_true",
        default=None,
        help="Keep high-priority files in full and degrade remaining files to skeletons to fit budget",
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
        help="Write packed bundle to FILE instead of stdout",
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

    return parser


# ---------------------------------------------------------------------------
# Configuration & Budget Resolution Helpers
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

    # CLI --model or --window overrides config file budget
    if cli_model is not None or cli_window is not None:
        eff_reserve = (
            parse_token_spec(cli_reserve)
            if cli_reserve is not None
            else (parse_token_spec(cfg.reserve_output) if cfg.reserve_output is not None else None)
        )
        eff_fill = cli_fill if cli_fill is not None else (cfg.fill_target if cfg.fill_target is not None else 0.95)
        return compute_window_budget(
            model=cli_model,
            window=cli_window,
            reserve_output=eff_reserve,
            fill_target=eff_fill,
        )

    # Fall back to config file budget or config file model/window
    if cfg.budget is not None:
        return parse_token_spec(cfg.budget)

    if cfg.model is not None or cfg.window is not None:
        eff_reserve = (
            parse_token_spec(cli_reserve)
            if cli_reserve is not None
            else (parse_token_spec(cfg.reserve_output) if cfg.reserve_output is not None else None)
        )
        eff_fill = cli_fill if cli_fill is not None else (cfg.fill_target if cfg.fill_target is not None else 0.95)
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
    if args.skeleton is True:
        return True, False
    if args.auto_skeleton is True:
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
        focus_targets=focus_targets,
        focus_hops=hops,
        focus_direction=args.direction,
        restrict_to_focus=False,
    )
    result = pack_repository(target, pack_opts)
    summary = (
        f"{len(result.entries)} files: "
        f"{result.full_count} full, {result.skeleton_count} skeleton, "
        f"{len(result.omitted_files)} omitted | "
        f"~{result.total_tokens:,} tokens | "
        f"{result.redaction_count} redactions"
    )
    _write_or_print(result.rendered, args.output, stdout, stderr, summary)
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

    # Normalize target paths if given as paths inside root_dir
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
    )
    result = pack_repository(root_dir, pack_opts)
    summary = (
        f"sliced {len(result.entries)} files: "
        f"{result.full_count} full, {result.skeleton_count} skeleton | "
        f"~{result.total_tokens:,} tokens | "
        f"{result.redaction_count} redactions"
    )
    _write_or_print(result.rendered, args.output, stdout, stderr, summary)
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
    except BrokenPipeError:
        return 0
    except (FileNotFoundError, ValueError) as exc:
        err.write(f"ctxpack: error: {exc}\n")
        return 2

    parser.print_help(err)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
