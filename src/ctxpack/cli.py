"""Command-line interface for ctxpack (`tree`, `bundle`, `audit-secrets`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence, TextIO

from ctxpack import __version__
from ctxpack.packer import BundleFormat, PackOptions, pack_repository
from ctxpack.redactor import audit_files_for_secrets
from ctxpack.scanner import ScanOptions, scan_repository
from ctxpack.tokenizer import GroupTokenStat, TokenProfile, profile_files


def _supports_unicode_bars(stream: TextIO) -> bool:
    encoding = getattr(stream, "encoding", None) or "ascii"
    try:
        "█░".encode(encoding)
        # In Windows PowerShell 5.1 cp1252 cannot encode █, whereas utf-8 and cp437 can.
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


def _add_common_scan_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Repository directory or file path to scan (default: current directory)",
    )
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
        help="Do not filter files using .gitignore rules",
    )


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level ctxpack CLI ArgumentParser."""
    parser = argparse.ArgumentParser(
        prog="ctxpack",
        description=(
            "Zero-dependency codebase context packer, AST signature skeletonizer, "
            "secret redactor, and token-budget profiler."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"ctxpack {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="<command>")

    # ctxpack tree
    tree_parser = subparsers.add_parser(
        "tree",
        help="Display horizontal bar-chart token treemap by directory, language, and file",
    )
    _add_common_scan_args(tree_parser)
    tree_parser.add_argument(
        "--top",
        type=int,
        default=20,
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

    # ctxpack bundle
    bundle_parser = subparsers.add_parser(
        "bundle",
        help="Pack repository files into a budget-fitted Markdown, XML, or JSON context bundle",
    )
    _add_common_scan_args(bundle_parser)
    bundle_parser.add_argument(
        "--budget",
        type=int,
        default=None,
        metavar="TOKENS",
        help="Maximum estimated BPE token budget for the rendered bundle",
    )
    skel_group = bundle_parser.add_mutually_exclusive_group()
    skel_group.add_argument(
        "--skeleton",
        action="store_true",
        help="Skeletonize all supported source files to structural API signatures",
    )
    skel_group.add_argument(
        "--auto-skeleton",
        action="store_true",
        help="Keep high-priority files in full and degrade remaining files to skeletons to fit budget",
    )
    bundle_parser.add_argument(
        "--format",
        choices=("markdown", "xml", "json"),
        default="markdown",
        dest="output_format",
        help="Output bundle format (default: markdown)",
    )
    bundle_parser.add_argument(
        "--no-redact",
        action="store_true",
        help="Disable automatic secret redaction",
    )
    bundle_parser.add_argument(
        "-o",
        "--output",
        default=None,
        metavar="FILE",
        help="Write packed bundle to FILE instead of stdout",
    )

    # ctxpack audit-secrets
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


def _make_scan_options(args: argparse.Namespace) -> ScanOptions:
    return ScanOptions(
        respect_gitignore=not getattr(args, "no_gitignore", False),
        include_globs=tuple(getattr(args, "include", ()) or ()),
        exclude_globs=tuple(getattr(args, "exclude", ()) or ()),
    )


def _cmd_tree(
    args: argparse.Namespace,
    stdout: TextIO,
) -> int:
    if args.top <= 0:
        raise ValueError("--top must be a positive integer")

    target = Path(args.path).resolve()
    files = scan_repository(target, _make_scan_options(args))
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
                for g in profile.per_directory[: args.top]
            ],
            "by_language": [
                {
                    "language": g.name,
                    "tokens": g.tokens,
                    "files": g.file_count,
                    "bytes": g.size_bytes,
                    "share": round(g.share, 4),
                }
                for g in profile.per_language[: args.top]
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
                for f in profile.per_file[: args.top]
            ],
        }
        stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0

    use_unicode = (not args.ascii) and _supports_unicode_bars(stdout)
    stdout.write(
        render_tree_report(
            root_name,
            profile,
            top=args.top,
            unicode_bars=use_unicode,
        )
    )
    return 0


def _cmd_bundle(
    args: argparse.Namespace,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    fmt: BundleFormat = args.output_format
    pack_opts = PackOptions(
        budget=args.budget,
        skeleton=bool(args.skeleton),
        auto_skeleton=bool(args.auto_skeleton),
        output_format=fmt,
        redact=not bool(args.no_redact),
        scan_options=_make_scan_options(args),
    )
    result = pack_repository(args.path, pack_opts)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(result.rendered, encoding="utf-8")
        stderr.write(
            f"Wrote {out_path} ({len(result.entries)} files: "
            f"{result.full_count} full, {result.skeleton_count} skeleton, "
            f"{len(result.omitted_files)} omitted | "
            f"~{result.total_tokens:,} tokens | "
            f"{result.redaction_count} redactions)\n"
        )
    else:
        stdout.write(result.rendered)

    return 0


def _cmd_audit_secrets(
    args: argparse.Namespace,
    stdout: TextIO,
) -> int:
    target = Path(args.path).resolve()
    files = scan_repository(target, _make_scan_options(args))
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
) -> int:
    """Entry point for the `ctxpack` CLI."""
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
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
        if args.command == "audit-secrets":
            return _cmd_audit_secrets(args, out)
    except BrokenPipeError:
        return 0
    except (FileNotFoundError, ValueError) as exc:
        err.write(f"ctxpack: error: {exc}\n")
        return 2

    parser.print_help(err)
    return 2
