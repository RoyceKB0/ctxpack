"""Multi-language intra-repository dependency graph, PageRank centrality, blast-radius slicing, Mermaid rendering, and architectural repo maps."""

from __future__ import annotations

import ast
import re
import sys
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Iterable, Literal, Sequence

from ctxpack.scanner import ScannedFile

SliceRelation = Literal["target", "dependency", "dependent", "both"]
SliceDirection = Literal["both", "deps", "dependents"]

__all__ = [
    "DependencyGraph",
    "GraphNode",
    "SliceDirection",
    "SliceEntry",
    "SliceRelation",
    "build_dependency_graph",
    "render_mermaid_graph",
    "render_repo_map",
    "slice_around",
]

_STDLIB_MODULES: frozenset[str] = getattr(sys, "stdlib_module_names", frozenset())

_TS_JS_EXTENSIONS: tuple[str, ...] = (
    ".ts",
    ".tsx",
    ".mts",
    ".cts",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".d.ts",
    ".json",
)

_TS_JS_INDEX_EXTENSIONS: tuple[str, ...] = (
    ".ts",
    ".tsx",
    ".mts",
    ".cts",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
)

_TS_ESM_EXTENSION_MAP: dict[str, tuple[str, ...]] = {
    ".js": (".ts", ".tsx", ".d.ts"),
    ".jsx": (".tsx", ".ts"),
    ".mjs": (".mts", ".ts"),
    ".cjs": (".cts", ".ts"),
}

_PY_SOURCE_ROOT_NAMES: frozenset[str] = frozenset({"src", "lib", "python"})

# Regex patterns for Python syntax-error fallback
_PY_FROM_IMPORT_PAREN_RE = re.compile(
    r"^[ \t]*from[ \t]+(\.*)[ \t]*([A-Za-z_][A-Za-z0-9_.]*)?[ \t]+import[ \t]*\(([^)]*)\)",
    re.MULTILINE,
)
_PY_FROM_IMPORT_LINE_RE = re.compile(
    r"^[ \t]*from[ \t]+(\.*)[ \t]*([A-Za-z_][A-Za-z0-9_.]*)?[ \t]+import[ \t]+([^\n#\\(]+)",
    re.MULTILINE,
)
_PY_IMPORT_LINE_RE = re.compile(
    r"^[ \t]*import[ \t]+([^\n#\\(]+)",
    re.MULTILINE,
)

# Regex patterns for TypeScript / JavaScript imports
_TS_IMPORT_FROM_RE = re.compile(
    r"""\bimport\s+(?:type\s+)?(?:[A-Za-z0-9_$*\s,]|(?:\{[^};()]*\}))+?\s*from\s*['"]([^'"]+)['"]""",
)
_TS_EXPORT_FROM_RE = re.compile(
    r"""\bexport\s+(?:type\s+)?(?:\*(?:\s+as\s+[A-Za-z0-9_$]+)?|\{[^};()]*\})\s*from\s*['"]([^'"]+)['"]""",
)
_TS_SIDE_EFFECT_IMPORT_RE = re.compile(
    r"""(?:^|[;\n])\s*import\s*['"]([^'"]+)['"]""",
)
_TS_DYNAMIC_OR_REQUIRE_RE = re.compile(
    r"""\b(?:import|require)\s*\(\s*['"]([^'"]+)['"]\s*\)""",
)

# Regex patterns for Rust modules and use declarations
_RUST_PATH_MOD_RE = re.compile(
    r"""#\[\s*path\s*=\s*"([^"]+)"\s*\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*;""",
)
_RUST_MOD_DECL_RE = re.compile(
    r"""(?:^|[;\n{}])\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*;""",
)
_RUST_USE_DECL_RE = re.compile(
    r"""(?:^|[;\n{}])\s*(?:pub(?:\([^)]*\))?\s+)?use\s+([^;]+);""",
)

# Regex patterns for Go module and import declarations
_GO_MOD_LINE_RE = re.compile(
    r"""^[ \t]*module[ \t]+(?:"([^"]+)"|([^\s/]+(?:/[^\s]+)*))""",
    re.MULTILINE,
)
_GO_IMPORT_BLOCK_RE = re.compile(r"""\bimport\s*\(([\s\S]*?)\)""")
_GO_IMPORT_SINGLE_RE = re.compile(
    r"""\bimport\s+(?:[A-Za-z0-9_.]+\s+)?(?:"([^"]+)"|`([^`]+)`)"""
)
_GO_STRING_SPEC_RE = re.compile(r"""(?:"([^"]+)"|`([^`]+)`)""")

# Regex patterns for C# namespaces and using directives
_CS_NAMESPACE_RE = re.compile(
    r"""\bnamespace\s+([A-Za-z_][A-Za-z0-9_.]*)\s*(?:;|\{)"""
)
_CS_USING_RE = re.compile(
    r"""(?:^|[;\n{}])\s*(?:global\s+)?using\s+(?:(static)\s+)?(?:[A-Za-z_][A-Za-z0-9_]*\s*=\s*)?([A-Za-z_][A-Za-z0-9_.]*)\s*;"""
)

# Regex patterns for C / C++ #include directives
_C_INCLUDE_QUOTED_RE = re.compile(
    r'^[ \t]*#[ \t]*include[ \t]*"([^"]+)"',
    re.MULTILINE,
)
_C_INCLUDE_ANGLE_RE = re.compile(
    r"^[ \t]*#[ \t]*include[ \t]*<([^>]+)>",
    re.MULTILINE,
)

# Regex patterns for repository map top-level symbol extraction
_PY_FALLBACK_SYMBOL_RE = re.compile(
    r"^(?:async[ \t]+def|def|class)[ \t]+([A-Za-z_][A-Za-z0-9_]*)",
    re.MULTILINE,
)
_TS_EXPORT_SYMBOL_RE = re.compile(
    r"""^[ \t]*export[ \t]+(?:default[ \t]+)?(?:declare[ \t]+)?(?:abstract[ \t]+)?(?:async[ \t]+)?(?:class|interface|type|enum|function|const|let|var)[ \t]+([A-Za-z_$][A-Za-z0-9_$]*)""",
    re.MULTILINE,
)
_TS_NAMED_EXPORT_BRACE_RE = re.compile(
    r"""^[ \t]*export[ \t]+(?:type[ \t]+)?\{([^}]+)\}(?![ \t]*from\b)""",
    re.MULTILINE,
)
_TS_TOP_DECL_RE = re.compile(
    r"""^(?:async[ \t]+)?(?:class|interface|type|enum|function)[ \t]+([A-Za-z_$][A-Za-z0-9_$]*)""",
    re.MULTILINE,
)
_RUST_PUB_SYMBOL_RE = re.compile(
    r"""^[ \t]*pub(?:\([^)]*\))?[ \t]+(?:async[ \t]+)?(?:unsafe[ \t]+)?(?:struct|enum|trait|fn|type|mod|const|static)[ \t]+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)""",
    re.MULTILINE,
)
_GO_EXPORT_SYMBOL_RE = re.compile(
    r"""^(?:type[ \t]+([A-Z][A-Za-z0-9_]*)|func[ \t]+(?:\([^)]*\)[ \t]*)?([A-Z][A-Za-z0-9_]*))""",
    re.MULTILINE,
)
_CS_TYPE_SYMBOL_RE = re.compile(
    r"""\b(?:public|internal)[ \t]+(?:(?:abstract|sealed|static|partial|readonly|unsafe)[ \t]+)*(?:class|record(?:\s+struct|\s+class)?|struct|interface|enum)[ \t]+([A-Za-z_][A-Za-z0-9_]*)"""
)
_C_CPP_TYPE_SYMBOL_RE = re.compile(
    r"""^[ \t]*(?:template[ \t]*<[^>]*>[ \t]*)?(?:typedef[ \t]+)?(?:class|struct|enum(?:[ \t]+class)?)[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b[^;]*\{""",
    re.MULTILINE,
)
_C_CPP_FUNC_SYMBOL_RE = re.compile(
    r"""^(?:[A-Za-z_][A-Za-z0-9_:*&<> \t]*?[ \t]+\*?)([A-Za-z_][A-Za-z0-9_]*)[ \t]*\([^;()]*\)[ \t]*(?:const[ \t]*)?(?:\{|;)""",
    re.MULTILINE,
)
_JAVA_KT_SWIFT_SYMBOL_RE = re.compile(
    r"""^[ \t]*(?:(?:public|internal|open|final|abstract|sealed|data)[ \t]+)*(?:class|interface|enum|object|struct|protocol|fun|func)[ \t]+([A-Za-z_][A-Za-z0-9_]*)""",
    re.MULTILINE,
)

_C_CONTROL_NAMES: frozenset[str] = frozenset(
    {"if", "for", "while", "switch", "catch", "return", "sizeof", "defined"}
)


@dataclass(slots=True)
class GraphNode:
    """A repository file node in the internal dependency graph with centrality metrics."""

    rel_path: str
    language: str
    imports: tuple[str, ...]
    imported_by: tuple[str, ...]
    pagerank: float
    in_degree: int
    out_degree: int


@dataclass(slots=True)
class DependencyGraph:
    """Directed intra-repository import graph (`importer -> imported`) and PageRank scores."""

    nodes: dict[str, GraphNode]
    edge_count: int

    def dependencies_of(self, rel_path: str) -> tuple[str, ...]:
        """Return sorted intra-repo relative paths directly imported by rel_path."""
        node = self.nodes.get(rel_path)
        if node is None:
            node = self.nodes.get(_normalize_rel_path(rel_path))
        return node.imports if node is not None else ()

    def dependents_of(self, rel_path: str) -> tuple[str, ...]:
        """Return sorted intra-repo relative paths that directly import rel_path."""
        node = self.nodes.get(rel_path)
        if node is None:
            node = self.nodes.get(_normalize_rel_path(rel_path))
        return node.imported_by if node is not None else ()

    def top_central(self, limit: int = 20) -> list[GraphNode]:
        """Return up to limit GraphNodes ordered by descending PageRank centrality."""
        if limit <= 0 or not self.nodes:
            return []
        ranked = sorted(
            self.nodes.values(),
            key=lambda n: (-n.pagerank, -n.in_degree, -n.out_degree, n.rel_path),
        )
        return ranked[:limit]


@dataclass(slots=True)
class SliceEntry:
    """A file discovered within the BFS blast radius around target seed files."""

    rel_path: str
    distance: int
    relation: SliceRelation
    score: float


# ---------------------------------------------------------------------------
# POSIX Path & Comment Stripping Helpers
# ---------------------------------------------------------------------------


def _normalize_rel_path(raw: str) -> str:
    """Normalize a path query string to canonical repository-relative POSIX form."""
    norm = raw.strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _dirname_posix(rel_path: str) -> str:
    idx = rel_path.rfind("/")
    return "" if idx == -1 else rel_path[:idx]


def _basename_posix(rel_path: str) -> str:
    idx = rel_path.rfind("/")
    return rel_path if idx == -1 else rel_path[idx + 1 :]


def _join_and_norm_posix(base_dir: str, rel_spec: str) -> str | None:
    """Join base_dir and rel_spec in POSIX format, normalizing '.' and '..'.

    Returns None if '..' traverses above the repository root.
    """
    combined = f"{base_dir}/{rel_spec}" if base_dir else rel_spec
    parts: list[str] = []
    for part in combined.replace("\\", "/").split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(part)
    return "/".join(parts)


def _climb_dir_posix(base_dir: str, levels: int) -> str | None:
    """Climb levels parent directories from base_dir; return None if escaping root."""
    if levels <= 0:
        return base_dir
    parts = [p for p in base_dir.split("/") if p]
    if levels > len(parts):
        return None
    return "/".join(parts[: len(parts) - levels])


def _strip_c_style_comments(source: str, *, allow_backtick_strings: bool = True) -> str:
    """Strip // line comments and /* */ block comments while preserving string literals."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if ch == "/" and i + 1 < n:
            nxt = source[i + 1]
            if nxt == "/":
                nl = source.find("\n", i + 2)
                if nl == -1:
                    break
                out.append("\n")
                i = nl + 1
                continue
            if nxt == "*":
                end_blk = source.find("*/", i + 2)
                if end_blk == -1:
                    break
                # Preserve newlines so line-anchored patterns still align
                newline_cnt = source.count("\n", i + 2, end_blk)
                out.append("\n" * newline_cnt if newline_cnt else " ")
                i = end_blk + 2
                continue

        if ch in ('"', "'") or (allow_backtick_strings and ch == "`"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c2 = source[i]
                out.append(c2)
                if c2 == "\\" and i + 1 < n:
                    out.append(source[i + 1])
                    i += 2
                    continue
                i += 1
                if c2 == quote:
                    break
                if quote != "`" and c2 == "\n":
                    break
            continue

        out.append(ch)
        i += 1
    return "".join(out)


# ---------------------------------------------------------------------------
# Python Import Analysis
# ---------------------------------------------------------------------------


def _build_python_module_index(py_paths: Sequence[str]) -> dict[str, str]:
    """Build mapping from dotted Python module name -> canonical intra-repo rel_path."""
    all_py_set = set(py_paths)

    # Discover package roots:
    # 1. Repo root ("")
    # 2. Any directory named src / lib / python containing Python code
    # 3. Parent directory of any top-level package chain containing __init__.py
    source_roots: set[str] = {""}

    for p in py_paths:
        parts = p.split("/")
        for idx, seg in enumerate(parts[:-1]):
            if seg in _PY_SOURCE_ROOT_NAMES:
                source_roots.add("/".join(parts[: idx + 1]))

        if parts[-1] in ("__init__.py", "__init__.pyi") and len(parts) >= 2:
            # Walk up while parent directories also have __init__.py
            pkg_idx = len(parts) - 2
            while pkg_idx > 0:
                parent_dir = "/".join(parts[:pkg_idx])
                if (
                    f"{parent_dir}/__init__.py" in all_py_set
                    or f"{parent_dir}/__init__.pyi" in all_py_set
                ):
                    pkg_idx -= 1
                else:
                    break
            root_dir = "/".join(parts[:pkg_idx])
            source_roots.add(root_dir)

    # Order roots so explicit package roots (e.g. "src") register cleanly, and prefer .py over .pyi
    ordered_roots = sorted(source_roots, key=lambda r: (-len(r), r))
    ordered_files = sorted(
        py_paths,
        key=lambda p: (1 if p.endswith(".pyi") else 0, p.count("/"), p),
    )

    module_map: dict[str, str] = {}
    for root in ordered_roots:
        prefix = f"{root}/" if root else ""
        for p in ordered_files:
            if prefix and not p.startswith(prefix):
                continue
            sub = p[len(prefix) :]
            if sub.endswith(".pyi"):
                stem = sub[:-4]
            elif sub.endswith(".py"):
                stem = sub[:-3]
            else:
                continue

            segs = stem.split("/")
            if segs[-1] == "__init__":
                segs = segs[:-1]
            if not segs:
                continue
            if not all(s.isidentifier() for s in segs):
                continue

            mod_name = ".".join(segs)
            if mod_name not in module_map:
                module_map[mod_name] = p

    return module_map


def _probe_python_rel_module(base_path: str, all_paths: set[str]) -> str | None:
    """Resolve a repository-relative Python module stem against .py, __init__.py, or .pyi."""
    if base_path:
        candidates = (
            f"{base_path}.py",
            f"{base_path}/__init__.py",
            f"{base_path}.pyi",
            f"{base_path}/__init__.pyi",
        )
    else:
        candidates = ("__init__.py", "__init__.pyi")

    for cand in candidates:
        if cand in all_paths:
            return cand
    return None


def _resolve_python_import_spec(
    cur_dir: str,
    level: int,
    module: str | None,
    imported_names: Sequence[str],
    module_map: dict[str, str],
    all_paths: set[str],
) -> set[str]:
    """Resolve a single Python import / from-import statement to intra-repo target paths."""
    targets: set[str] = set()

    if level > 0:
        anchor_dir = _climb_dir_posix(cur_dir, level - 1)
        if anchor_dir is None:
            return targets

        mod_rel = module.replace(".", "/") if module else ""
        target_base = _join_and_norm_posix(anchor_dir, mod_rel) if mod_rel else anchor_dir
        if target_base is None:
            return targets

        matched_any_sub = False
        need_base_pkg = False
        for name in imported_names:
            if name == "*":
                need_base_pkg = True
                continue
            sub_base = _join_and_norm_posix(target_base, name)
            sub_hit = _probe_python_rel_module(sub_base, all_paths) if sub_base is not None else None
            if sub_hit is not None:
                targets.add(sub_hit)
                matched_any_sub = True
            else:
                need_base_pkg = True

        if need_base_pkg or not imported_names or not matched_any_sub:
            base_hit = _probe_python_rel_module(target_base, all_paths)
            if base_hit is not None:
                targets.add(base_hit)
        return targets

    # Absolute import (level == 0)
    if not imported_names:
        # Plain `import a.b.c` -> module holds `"a.b.c"`
        if not module:
            return targets
        if module in module_map:
            targets.add(module_map[module])
            return targets
        # Progressive prefix fallback (e.g. `import pkg.sub` or script-local sibling)
        parts = module.split(".")
        for idx in range(len(parts) - 1, 0, -1):
            prefix = ".".join(parts[:idx])
            if prefix in module_map:
                targets.add(module_map[prefix])
                return targets
        if parts[0] not in _STDLIB_MODULES and cur_dir:
            rel_base = _join_and_norm_posix(cur_dir, "/".join(parts))
            if rel_base is not None:
                sib = _probe_python_rel_module(rel_base, all_paths)
                if sib is not None:
                    targets.add(sib)
        return targets

    # `from module import name1, name2`
    if not module:
        return targets

    need_base = False
    for name in imported_names:
        if name == "*":
            need_base = True
            continue
        sub_mod = f"{module}.{name}"
        if sub_mod in module_map:
            targets.add(module_map[sub_mod])
        else:
            # Also check sibling script package if cur_dir has local subpackage
            sib_sub = None
            if module.split(".")[0] not in _STDLIB_MODULES and cur_dir:
                cand_sub = _join_and_norm_posix(cur_dir, f"{module.replace('.', '/')}/{name}")
                if cand_sub is not None:
                    sib_sub = _probe_python_rel_module(cand_sub, all_paths)
            if sib_sub is not None:
                targets.add(sib_sub)
            else:
                need_base = True

    if need_base:
        if module in module_map:
            targets.add(module_map[module])
        else:
            parts = module.split(".")
            found_prefix = False
            for idx in range(len(parts) - 1, 0, -1):
                prefix = ".".join(parts[:idx])
                if prefix in module_map:
                    targets.add(module_map[prefix])
                    found_prefix = True
                    break
            if not found_prefix and parts[0] not in _STDLIB_MODULES and cur_dir:
                rel_base = _join_and_norm_posix(cur_dir, "/".join(parts))
                if rel_base is not None:
                    sib = _probe_python_rel_module(rel_base, all_paths)
                    if sib is not None:
                        targets.add(sib)

    return targets


def _parse_python_alias_list(raw_names: str) -> list[str]:
    """Parse comma-separated `a, b as c` import items into clean symbol names."""
    names: list[str] = []
    for chunk in raw_names.split(","):
        cleaned = chunk.split("#", 1)[0].strip()
        if not cleaned:
            continue
        if cleaned == "*":
            names.append("*")
            continue
        # Strip `as alias`
        token = re.split(r"\s+as\s+", cleaned, maxsplit=1)[0].strip()
        if token and all(seg.isidentifier() for seg in token.split(".")):
            names.append(token)
    return names


def _extract_python_edges_regex_fallback(
    content: str,
    cur_dir: str,
    module_map: dict[str, str],
    all_paths: set[str],
) -> set[str]:
    """Regex fallback import extractor when Python source contains syntax errors."""
    edges: set[str] = set()

    for match in _PY_FROM_IMPORT_PAREN_RE.finditer(content):
        dots, mod_name, names_block = match.group(1), match.group(2), match.group(3)
        names = _parse_python_alias_list(names_block)
        if names:
            edges.update(
                _resolve_python_import_spec(
                    cur_dir,
                    len(dots),
                    mod_name or None,
                    names,
                    module_map,
                    all_paths,
                )
            )

    for match in _PY_FROM_IMPORT_LINE_RE.finditer(content):
        dots, mod_name, names_line = match.group(1), match.group(2), match.group(3)
        names = _parse_python_alias_list(names_line)
        if names:
            edges.update(
                _resolve_python_import_spec(
                    cur_dir,
                    len(dots),
                    mod_name or None,
                    names,
                    module_map,
                    all_paths,
                )
            )

    for match in _PY_IMPORT_LINE_RE.finditer(content):
        for mod_token in _parse_python_alias_list(match.group(1)):
            edges.update(
                _resolve_python_import_spec(
                    cur_dir,
                    0,
                    mod_token,
                    (),
                    module_map,
                    all_paths,
                )
            )

    return edges


def _extract_python_edges(
    file: ScannedFile,
    module_map: dict[str, str],
    all_paths: set[str],
) -> set[str]:
    """Extract resolved intra-repo dependencies for a Python source file."""
    cur_dir = _dirname_posix(file.rel_path)
    try:
        tree = ast.parse(file.content)
    except (SyntaxError, ValueError):
        return _extract_python_edges_regex_fallback(
            file.content,
            cur_dir,
            module_map,
            all_paths,
        )

    edges: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                edges.update(
                    _resolve_python_import_spec(
                        cur_dir,
                        0,
                        alias.name,
                        (),
                        module_map,
                        all_paths,
                    )
                )
        elif isinstance(node, ast.ImportFrom):
            names = [alias.name for alias in node.names if alias.name]
            edges.update(
                _resolve_python_import_spec(
                    cur_dir,
                    node.level,
                    node.module,
                    names,
                    module_map,
                    all_paths,
                )
            )
    return edges


# ---------------------------------------------------------------------------
# TypeScript / JavaScript Import Analysis
# ---------------------------------------------------------------------------


def _probe_ts_js_target(candidate_base: str, all_paths: set[str]) -> str | None:
    """Resolve a normalized TS/JS path stem against exact, ESM .js->.ts, extensions, and /index.*."""
    if candidate_base in all_paths:
        return candidate_base

    # TypeScript ESM `.js` / `.jsx` / `.mjs` / `.cjs` -> `.ts` / `.tsx` / `.mts` / `.cts`
    for js_ext, ts_replacements in _TS_ESM_EXTENSION_MAP.items():
        if candidate_base.endswith(js_ext):
            stem = candidate_base[: -len(js_ext)]
            for ts_ext in ts_replacements:
                mapped = f"{stem}{ts_ext}"
                if mapped in all_paths:
                    return mapped

    # Extensionless file resolution
    for ext in _TS_JS_EXTENSIONS:
        cand = f"{candidate_base}{ext}"
        if cand in all_paths:
            return cand

    # Directory barrel `/index.*` resolution
    for ext in _TS_JS_INDEX_EXTENSIONS:
        barrel = f"{candidate_base}/index{ext}" if candidate_base else f"index{ext}"
        if barrel in all_paths:
            return barrel

    return None


def _resolve_ts_js_specifier(
    cur_dir: str,
    specifier: str,
    all_paths: set[str],
) -> str | None:
    """Resolve a TS/JS module specifier (relative or `@/` / `~/` repo alias) to rel_path."""
    spec = specifier.strip()
    if not spec:
        return None
    # Strip query/hash suffixes used by bundlers (e.g. `./worker.ts?worker`)
    spec = spec.split("?", 1)[0].split("#", 1)[0]
    if not spec:
        return None

    if spec in (".", "..") or spec.startswith(("./", "../")):
        joined = _join_and_norm_posix(cur_dir, spec)
        if joined is None:
            return None
        return _probe_ts_js_target(joined, all_paths)

    # Support common `@/...` and `~/...` intra-repo path aliases
    if spec.startswith(("@/", "~/")):
        sub = spec[2:]
        for root_prefix in ("src", ""):
            joined = _join_and_norm_posix(root_prefix, sub)
            if joined is not None:
                hit = _probe_ts_js_target(joined, all_paths)
                if hit is not None:
                    return hit

    return None


def _extract_ts_js_edges(file: ScannedFile, all_paths: set[str]) -> set[str]:
    """Extract resolved intra-repo dependencies for a TypeScript or JavaScript file."""
    cur_dir = _dirname_posix(file.rel_path)
    stripped = _strip_c_style_comments(file.content, allow_backtick_strings=True)

    specifiers: list[str] = []
    for rx in (
        _TS_IMPORT_FROM_RE,
        _TS_EXPORT_FROM_RE,
        _TS_SIDE_EFFECT_IMPORT_RE,
        _TS_DYNAMIC_OR_REQUIRE_RE,
    ):
        for match in rx.finditer(stripped):
            specifiers.append(match.group(1))

    edges: set[str] = set()
    for spec in specifiers:
        resolved = _resolve_ts_js_specifier(cur_dir, spec, all_paths)
        if resolved is not None:
            edges.add(resolved)
    return edges


# ---------------------------------------------------------------------------
# Rust Import Analysis
# ---------------------------------------------------------------------------


def _find_rust_crate_dir(rel_path: str, all_paths: set[str]) -> str:
    """Find the enclosing crate root directory (containing lib.rs or main.rs) for rel_path."""
    cur = _dirname_posix(rel_path)
    while True:
        lib_cand = f"{cur}/lib.rs" if cur else "lib.rs"
        main_cand = f"{cur}/main.rs" if cur else "main.rs"
        if lib_cand in all_paths or main_cand in all_paths:
            return cur
        if not cur:
            break
        cur = _dirname_posix(cur)

    if rel_path.startswith("src/"):
        return "src"
    return ""


def _expand_rust_use_tree(expr: str) -> list[str]:
    """Expand nested Rust `use a::{b, c::{d, self}}` trees into flat `::`-delimited paths."""
    cleaned = re.sub(r"\s+", " ", expr).strip()
    if not cleaned:
        return []

    brace_open = cleaned.find("{")
    if brace_open == -1:
        # Strip `as Alias`
        base = re.split(r"\s+as\s+", cleaned, maxsplit=1)[0].strip()
        return [base] if base else []

    # Locate matching top-level '}'
    depth = 0
    brace_close = -1
    for idx in range(brace_open, len(cleaned)):
        if cleaned[idx] == "{":
            depth += 1
        elif cleaned[idx] == "}":
            depth -= 1
            if depth == 0:
                brace_close = idx
                break

    if brace_close == -1:
        return []

    prefix = cleaned[:brace_open].strip()
    if prefix.endswith("::"):
        prefix = prefix[:-2].strip()

    inner = cleaned[brace_open + 1 : brace_close]
    # Split inner on top-level commas
    parts: list[str] = []
    start = 0
    sub_depth = 0
    for idx, ch in enumerate(inner):
        if ch == "{":
            sub_depth += 1
        elif ch == "}":
            sub_depth = max(0, sub_depth - 1)
        elif ch == "," and sub_depth == 0:
            seg = inner[start:idx].strip()
            if seg:
                parts.append(seg)
            start = idx + 1
    tail = inner[start:].strip()
    if tail:
        parts.append(tail)

    expanded: list[str] = []
    for part in parts:
        for child in _expand_rust_use_tree(part):
            if child == "self":
                if prefix:
                    expanded.append(prefix)
            elif prefix:
                expanded.append(f"{prefix}::{child}")
            else:
                expanded.append(child)
    return expanded


def _probe_rust_module_dir_or_file(mod_path: str, all_paths: set[str], *, allow_root: bool = False) -> str | None:
    """Resolve a Rust module path prefix to `<path>.rs`, `<path>/mod.rs`, or crate root."""
    if mod_path:
        file_cand = f"{mod_path}.rs"
        if file_cand in all_paths:
            return file_cand
        mod_cand = f"{mod_path}/mod.rs"
        if mod_cand in all_paths:
            return mod_cand
        if allow_root:
            for root_name in ("lib.rs", "main.rs"):
                rc = f"{mod_path}/{root_name}"
                if rc in all_paths:
                    return rc
    elif allow_root:
        for root_name in ("lib.rs", "main.rs", "mod.rs"):
            if root_name in all_paths:
                return root_name
    return None


def _extract_rust_edges(file: ScannedFile, all_paths: set[str]) -> set[str]:
    """Extract resolved intra-repo `mod` and `use` dependencies for a Rust source file."""
    stripped = _strip_c_style_comments(file.content, allow_backtick_strings=False)
    cur_dir = _dirname_posix(file.rel_path)
    base_name = _basename_posix(file.rel_path)
    crate_dir = _find_rust_crate_dir(file.rel_path, all_paths)

    # Logical module namespace directory for Rust 2015 (`mod.rs`/`lib.rs`/`main.rs`) & 2018 (`foo.rs`)
    is_dir_root_file = base_name in ("lib.rs", "main.rs", "mod.rs")
    if is_dir_root_file:
        logical_mod_dir = cur_dir
    else:
        stem = base_name[:-3] if base_name.endswith(".rs") else base_name
        logical_mod_dir = f"{cur_dir}/{stem}" if cur_dir else stem

    edges: set[str] = set()
    explicit_path_mods: set[str] = set()

    # 1. `#[path = "..."] mod foo;`
    for match in _RUST_PATH_MOD_RE.finditer(stripped):
        custom_path, mod_ident = match.group(1), match.group(2)
        explicit_path_mods.add(mod_ident)
        joined = _join_and_norm_posix(cur_dir, custom_path)
        if joined is not None and joined in all_paths:
            edges.add(joined)

    # 2. Standard `mod foo;`
    for match in _RUST_MOD_DECL_RE.finditer(stripped):
        mod_ident = match.group(1)
        if mod_ident in explicit_path_mods:
            continue

        search_bases = [cur_dir] if is_dir_root_file else [logical_mod_dir, cur_dir]
        for sbase in search_bases:
            cand_prefix = f"{sbase}/{mod_ident}" if sbase else mod_ident
            hit = _probe_rust_module_dir_or_file(cand_prefix, all_paths)
            if hit is not None:
                edges.add(hit)
                break

    # 3. `use crate::...`, `use self::...`, `use super::...`
    for match in _RUST_USE_DECL_RE.finditer(stripped):
        raw_use = match.group(1).strip()
        for full_use_path in _expand_rust_use_tree(raw_use):
            path_clean = full_use_path.lstrip(":")
            segs = [
                s[2:] if s.startswith("r#") else s
                for s in path_clean.split("::")
                if s and s != "*"
            ]
            if not segs:
                continue

            anchor: str | None = None
            idx = 0
            if segs[0] == "crate":
                anchor = crate_dir
                idx = 1
            elif segs[0] == "self":
                anchor = logical_mod_dir
                idx = 1
            elif segs[0] == "super":
                supers = 0
                while idx < len(segs) and segs[idx] == "super":
                    supers += 1
                    idx += 1
                anchor = _climb_dir_posix(logical_mod_dir, supers)
            else:
                # Rust 2015 crate-root relative or sibling child module `use foo::Bar;`
                child_cand = (
                    f"{logical_mod_dir}/{segs[0]}" if logical_mod_dir else segs[0]
                )
                if _probe_rust_module_dir_or_file(child_cand, all_paths) is not None:
                    anchor = logical_mod_dir
                elif _probe_rust_module_dir_or_file(
                    f"{crate_dir}/{segs[0]}" if crate_dir else segs[0],
                    all_paths,
                ) is not None:
                    anchor = crate_dir

            if anchor is None:
                continue

            rem = segs[idx:]
            for k in range(len(rem), -1, -1):
                joined = _join_and_norm_posix(anchor, "/".join(rem[:k])) if k > 0 else anchor
                if joined is None:
                    continue
                hit = _probe_rust_module_dir_or_file(
                    joined,
                    all_paths,
                    allow_root=(k == 0),
                )
                if hit is not None:
                    edges.add(hit)
                    break

    return edges


# ---------------------------------------------------------------------------
# Go Import Analysis
# ---------------------------------------------------------------------------


def _discover_go_modules(files: Sequence[ScannedFile]) -> list[tuple[str, str]]:
    """Return `(go_mod_dir, module_path)` pairs sorted by longest module_path first."""
    modules: list[tuple[str, str]] = []
    for f in files:
        if _basename_posix(f.rel_path) != "go.mod":
            continue
        stripped = _strip_c_style_comments(f.content, allow_backtick_strings=True)
        m = _GO_MOD_LINE_RE.search(stripped)
        if m is not None:
            mod_path = (m.group(1) or m.group(2) or "").strip()
            if mod_path:
                modules.append((_dirname_posix(f.rel_path), mod_path))
    modules.sort(key=lambda item: (-len(item[1]), item[0]))
    return modules


def _extract_go_edges(
    file: ScannedFile,
    go_modules: Sequence[tuple[str, str]],
    go_files_by_dir: dict[str, list[str]],
) -> set[str]:
    """Extract resolved intra-repo package import edges for a Go source file."""
    stripped = _strip_c_style_comments(file.content, allow_backtick_strings=True)
    cur_dir = _dirname_posix(file.rel_path)

    import_specs: list[str] = []
    for blk in _GO_IMPORT_BLOCK_RE.finditer(stripped):
        for sm in _GO_STRING_SPEC_RE.finditer(blk.group(1)):
            spec = sm.group(1) or sm.group(2)
            if spec:
                import_specs.append(spec)

    without_blocks = _GO_IMPORT_BLOCK_RE.sub("", stripped)
    for sm in _GO_IMPORT_SINGLE_RE.finditer(without_blocks):
        spec = sm.group(1) or sm.group(2)
        if spec:
            import_specs.append(spec)

    edges: set[str] = set()
    for spec in import_specs:
        target_dir: str | None = None
        if spec in (".", "..") or spec.startswith(("./", "../")):
            target_dir = _join_and_norm_posix(cur_dir, spec)
        else:
            for mod_dir, mod_path in go_modules:
                if spec == mod_path:
                    target_dir = mod_dir
                    break
                if spec.startswith(mod_path + "/"):
                    sub = spec[len(mod_path) + 1 :]
                    target_dir = _join_and_norm_posix(mod_dir, sub)
                    break

        if target_dir is None:
            continue

        pkg_files = go_files_by_dir.get(target_dir, ())
        non_test = [p for p in pkg_files if not p.endswith("_test.go")]
        edges.update(non_test if non_test else pkg_files)

    return edges


# ---------------------------------------------------------------------------
# C# Import Analysis
# ---------------------------------------------------------------------------


def _build_csharp_namespace_index(cs_files: Sequence[ScannedFile]) -> dict[str, list[str]]:
    """Map C# namespace declarations -> sorted list of intra-repo `.cs` rel_paths."""
    ns_map: dict[str, set[str]] = defaultdict(set)
    for f in cs_files:
        stripped = _strip_c_style_comments(f.content, allow_backtick_strings=False)
        for m in _CS_NAMESPACE_RE.finditer(stripped):
            ns_map[m.group(1)].add(f.rel_path)
    return {ns: sorted(paths) for ns, paths in ns_map.items()}


def _extract_csharp_edges(
    file: ScannedFile,
    ns_index: dict[str, list[str]],
) -> set[str]:
    """Extract resolved intra-repo dependencies from C# `using` directives."""
    if not ns_index:
        return set()

    stripped = _strip_c_style_comments(file.content, allow_backtick_strings=False)

    edges: set[str] = set()
    for match in _CS_USING_RE.finditer(stripped):
        is_static = match.group(1) is not None
        target_ns = match.group(2)

        if target_ns in ns_index:
            edges.update(ns_index[target_ns])
        elif "." in target_ns:
            # For `using static Namespace.TypeName;` or `using Alias = Namespace.TypeName;`
            parent_ns = target_ns.rsplit(".", 1)[0]
            if parent_ns in ns_index and (is_static or "=" in match.group(0)):
                edges.update(ns_index[parent_ns])

    return edges


# ---------------------------------------------------------------------------
# C / C++ `#include` Analysis
# ---------------------------------------------------------------------------


def _resolve_c_include(
    cur_dir: str,
    inc_spec: str,
    *,
    quoted: bool,
    all_paths: set[str],
    all_paths_sorted: Sequence[str],
) -> str | None:
    """Resolve a C/C++ `#include` path to an intra-repo header/source file."""
    norm_inc = inc_spec.strip().replace("\\", "/").lstrip("/")
    if not norm_inc:
        return None

    if quoted:
        rel_cand = _join_and_norm_posix(cur_dir, norm_inc)
        if rel_cand is not None and rel_cand in all_paths:
            return rel_cand

    root_cand = _join_and_norm_posix("", norm_inc)
    if root_cand is not None and root_cand in all_paths:
        return root_cand

    for inc_root in ("include", "src"):
        prefixed = _join_and_norm_posix(inc_root, norm_inc)
        if prefixed is not None and prefixed in all_paths:
            return prefixed

    # Angle-bracket includes without directory `/` (e.g. `<stdio.h>`, `<vector>`) are system headers
    if not quoted and "/" not in norm_inc:
        return None

    suffix = f"/{norm_inc}"
    matches = [p for p in all_paths_sorted if p.endswith(suffix)]
    if len(matches) == 1:
        return matches[0]
    return None


def _extract_c_cpp_edges(
    file: ScannedFile,
    all_paths: set[str],
    all_paths_sorted: Sequence[str],
) -> set[str]:
    """Extract resolved intra-repo `#include` dependencies for a C or C++ file."""
    stripped = _strip_c_style_comments(file.content, allow_backtick_strings=False)
    cur_dir = _dirname_posix(file.rel_path)

    edges: set[str] = set()
    for match in _C_INCLUDE_QUOTED_RE.finditer(stripped):
        hit = _resolve_c_include(
            cur_dir,
            match.group(1),
            quoted=True,
            all_paths=all_paths,
            all_paths_sorted=all_paths_sorted,
        )
        if hit is not None:
            edges.add(hit)

    for match in _C_INCLUDE_ANGLE_RE.finditer(stripped):
        hit = _resolve_c_include(
            cur_dir,
            match.group(1),
            quoted=False,
            all_paths=all_paths,
            all_paths_sorted=all_paths_sorted,
        )
        if hit is not None:
            edges.add(hit)

    return edges


# ---------------------------------------------------------------------------
# Graph Construction & Deterministic Power-Iteration PageRank
# ---------------------------------------------------------------------------


def _compute_pagerank(
    sorted_nodes: Sequence[str],
    imports_by_node: dict[str, tuple[str, ...]],
    imported_by_node: dict[str, tuple[str, ...]],
    *,
    damping: float,
    iterations: int,
) -> dict[str, float]:
    """Run deterministic power-iteration PageRank with dangling-node mass redistribution."""
    n = len(sorted_nodes)
    if n == 0:
        return {}

    uniform = 1.0 / n
    ranks: dict[str, float] = {path: uniform for path in sorted_nodes}
    if iterations <= 0:
        return ranks

    out_deg: dict[str, int] = {path: len(imports_by_node[path]) for path in sorted_nodes}
    dangling_nodes = [path for path in sorted_nodes if out_deg[path] == 0]

    for _ in range(iterations):
        dangling_mass = sum(ranks[u] for u in dangling_nodes)
        base = ((1.0 - damping) / n) + (damping * dangling_mass / n)

        next_ranks: dict[str, float] = {}
        for v in sorted_nodes:
            inbound_sum = 0.0
            for u in imported_by_node[v]:
                inbound_sum += ranks[u] / out_deg[u]
            next_ranks[v] = base + damping * inbound_sum
        ranks = next_ranks

    total = sum(ranks.values())
    if total > 0.0:
        ranks = {path: score / total for path, score in ranks.items()}
    return ranks


def build_dependency_graph(
    files: Sequence[ScannedFile],
    *,
    damping: float = 0.85,
    iterations: int = 40,
) -> DependencyGraph:
    """Build a multi-language intra-repo dependency graph and compute PageRank centrality."""
    if not (0.0 <= damping <= 1.0):
        raise ValueError(f"damping must be between 0.0 and 1.0, got {damping}")
    if iterations < 0:
        raise ValueError(f"iterations must be >= 0, got {iterations}")

    if not files:
        return DependencyGraph(nodes={}, edge_count=0)

    file_by_path: dict[str, ScannedFile] = {}
    normalized_files: list[ScannedFile] = []
    for f in files:
        norm_path = _normalize_rel_path(f.rel_path)
        if not norm_path:
            continue
        if norm_path != f.rel_path:
            norm_file = ScannedFile(
                path=f.path,
                rel_path=norm_path,
                language=f.language,
                content=f.content,
                size_bytes=f.size_bytes,
                mtime=f.mtime,
                line_count=f.line_count,
            )
        else:
            norm_file = f
        file_by_path[norm_path] = norm_file
        normalized_files.append(norm_file)

    sorted_paths = sorted(file_by_path.keys())
    all_paths_set = set(sorted_paths)

    # Pre-build language-specific indices
    py_paths = [
        p
        for p in sorted_paths
        if file_by_path[p].language == "Python" or p.endswith((".py", ".pyi"))
    ]
    py_module_map = _build_python_module_index(py_paths) if py_paths else {}

    go_modules = _discover_go_modules(normalized_files)
    go_files_by_dir: dict[str, list[str]] = defaultdict(list)
    for p in sorted_paths:
        if file_by_path[p].language == "Go" or p.endswith(".go"):
            go_files_by_dir[_dirname_posix(p)].append(p)

    cs_files = [
        file_by_path[p]
        for p in sorted_paths
        if file_by_path[p].language == "C#" or p.endswith(".cs")
    ]
    cs_ns_index = _build_csharp_namespace_index(cs_files) if cs_files else {}

    adj_out: dict[str, set[str]] = {p: set() for p in sorted_paths}
    adj_in: dict[str, set[str]] = {p: set() for p in sorted_paths}

    for p in sorted_paths:
        sf = file_by_path[p]
        lang = sf.language
        lower_p = p.lower()

        raw_targets: set[str]
        if lang == "Python" or lower_p.endswith((".py", ".pyi")):
            raw_targets = _extract_python_edges(sf, py_module_map, all_paths_set)
        elif lang in ("TypeScript", "JavaScript") or lower_p.endswith(
            (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
        ):
            raw_targets = _extract_ts_js_edges(sf, all_paths_set)
        elif lang == "Rust" or lower_p.endswith(".rs"):
            raw_targets = _extract_rust_edges(sf, all_paths_set)
        elif lang == "Go" or lower_p.endswith(".go"):
            raw_targets = _extract_go_edges(sf, go_modules, go_files_by_dir)
        elif lang == "C#" or lower_p.endswith(".cs"):
            raw_targets = _extract_csharp_edges(sf, cs_ns_index)
        elif lang in ("C", "C++") or lower_p.endswith(
            (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hxx")
        ):
            raw_targets = _extract_c_cpp_edges(sf, all_paths_set, sorted_paths)
        else:
            raw_targets = set()

        for target in raw_targets:
            if target != p and target in all_paths_set:
                adj_out[p].add(target)
                adj_in[target].add(p)

    imports_by_node: dict[str, tuple[str, ...]] = {
        p: tuple(sorted(adj_out[p])) for p in sorted_paths
    }
    imported_by_node: dict[str, tuple[str, ...]] = {
        p: tuple(sorted(adj_in[p])) for p in sorted_paths
    }

    pageranks = _compute_pagerank(
        sorted_paths,
        imports_by_node,
        imported_by_node,
        damping=damping,
        iterations=iterations,
    )

    nodes: dict[str, GraphNode] = {}
    edge_count = 0
    for p in sorted_paths:
        imps = imports_by_node[p]
        imp_by = imported_by_node[p]
        edge_count += len(imps)
        nodes[p] = GraphNode(
            rel_path=p,
            language=file_by_path[p].language,
            imports=imps,
            imported_by=imp_by,
            pagerank=pageranks[p],
            in_degree=len(imp_by),
            out_degree=len(imps),
        )

    return DependencyGraph(nodes=nodes, edge_count=edge_count)


# ---------------------------------------------------------------------------
# Blast-Radius BFS Slicing (`slice_around`)
# ---------------------------------------------------------------------------


def _resolve_target_queries(
    graph: DependencyGraph,
    targets: Sequence[str],
) -> list[str]:
    """Match target POSIX paths or unambiguous path-segment suffixes against graph.nodes."""
    if not graph.nodes or not targets:
        return []

    all_paths = list(graph.nodes.keys())
    lower_to_paths: dict[str, list[str]] = defaultdict(list)
    for p in all_paths:
        lower_to_paths[p.lower()].append(p)

    resolved: list[str] = []
    seen: set[str] = set()

    for raw in targets:
        query = _normalize_rel_path(raw)
        if not query:
            continue

        matched: str | None = None
        if query in graph.nodes:
            matched = query
        else:
            ci_exact = lower_to_paths.get(query.lower(), ())
            if len(ci_exact) == 1:
                matched = ci_exact[0]
            else:
                suffix = f"/{query}"
                sfx_hits = [p for p in all_paths if p.endswith(suffix)]
                if len(sfx_hits) == 1:
                    matched = sfx_hits[0]
                elif not sfx_hits:
                    suffix_lower = suffix.lower()
                    ci_sfx_hits = [p for p in all_paths if p.lower().endswith(suffix_lower)]
                    if len(ci_sfx_hits) == 1:
                        matched = ci_sfx_hits[0]

        if matched is not None and matched not in seen:
            seen.add(matched)
            resolved.append(matched)

    return resolved


def _bfs_distances(
    graph: DependencyGraph,
    seeds: Sequence[str],
    *,
    hops: int,
    follow_deps: bool,
    follow_dependents: bool,
) -> dict[str, int]:
    """Compute shortest hop distances up to hops from seeds along enabled edge directions."""
    distances: dict[str, int] = {s: 0 for s in seeds}
    if hops <= 0:
        return distances

    queue: deque[str] = deque(seeds)
    while queue:
        cur = queue.popleft()
        cur_dist = distances[cur]
        if cur_dist >= hops:
            continue

        node = graph.nodes[cur]
        neighbors: list[str] = []
        if follow_deps:
            neighbors.extend(node.imports)
        if follow_dependents:
            neighbors.extend(node.imported_by)

        nxt_dist = cur_dist + 1
        for nb in neighbors:
            if nb not in distances:
                distances[nb] = nxt_dist
                queue.append(nb)

    return distances


def slice_around(
    graph: DependencyGraph,
    targets: Sequence[str],
    *,
    hops: int = 2,
    direction: SliceDirection = "both",
) -> list[SliceEntry]:
    """Return BFS blast-radius files around targets sorted by `(distance, -score, rel_path)`."""
    if direction not in ("both", "deps", "dependents"):
        raise ValueError(f"direction must be 'both', 'deps', or 'dependents', got {direction!r}")
    if hops < 0:
        raise ValueError(f"hops must be >= 0, got {hops}")

    seeds = _resolve_target_queries(graph, targets)
    if not seeds:
        return []
    seed_set = set(seeds)

    if direction == "deps":
        distances = _bfs_distances(
            graph,
            seeds,
            hops=hops,
            follow_deps=True,
            follow_dependents=False,
        )
        dep_reach = distances
        rev_reach: dict[str, int] = {}
    elif direction == "dependents":
        distances = _bfs_distances(
            graph,
            seeds,
            hops=hops,
            follow_deps=False,
            follow_dependents=True,
        )
        dep_reach = {}
        rev_reach = distances
    else:
        distances = _bfs_distances(
            graph,
            seeds,
            hops=hops,
            follow_deps=True,
            follow_dependents=True,
        )
        dep_reach = _bfs_distances(
            graph,
            seeds,
            hops=hops,
            follow_deps=True,
            follow_dependents=False,
        )
        rev_reach = _bfs_distances(
            graph,
            seeds,
            hops=hops,
            follow_deps=False,
            follow_dependents=True,
        )

    entries: list[SliceEntry] = []
    for rel_path, dist in distances.items():
        node = graph.nodes[rel_path]
        if rel_path in seed_set:
            relation: SliceRelation = "target"
        elif direction == "deps":
            relation = "dependency"
        elif direction == "dependents":
            relation = "dependent"
        else:
            in_dep = rel_path in dep_reach
            in_rev = rel_path in rev_reach
            if in_dep and in_rev:
                relation = "both"
            elif in_dep:
                relation = "dependency"
            elif in_rev:
                relation = "dependent"
            else:
                relation = "both"

        score = (1.0 + node.pagerank) / (2.0**dist)
        entries.append(
            SliceEntry(
                rel_path=rel_path,
                distance=dist,
                relation=relation,
                score=score,
            )
        )

    entries.sort(key=lambda e: (e.distance, -e.score, e.rel_path))
    return entries


# ---------------------------------------------------------------------------
# Mermaid Flowchart Renderer (`render_mermaid_graph`)
# ---------------------------------------------------------------------------


def _escape_mermaid_label(label: str) -> str:
    """Escape characters inside a double-quoted Mermaid node label `n0["..."]`."""
    return (
        label.replace("&", "&amp;")
        .replace('"', "&quot;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def render_mermaid_graph(
    graph: DependencyGraph,
    *,
    max_nodes: int = 25,
    focus: Sequence[str] | None = None,
) -> str:
    """Render top PageRank modules (or a focused blast-radius subgraph) as valid Mermaid `flowchart LR`."""
    lines: list[str] = ["flowchart LR"]
    if max_nodes <= 0 or not graph.nodes:
        return "flowchart LR\n"

    selected_paths: list[str]
    if focus:
        sliced = slice_around(graph, focus, hops=2, direction="both")
        selected_paths = [entry.rel_path for entry in sliced[:max_nodes]]
    else:
        selected_paths = [node.rel_path for node in graph.top_central(limit=max_nodes)]

    if not selected_paths:
        return "flowchart LR\n"

    id_by_path: dict[str, str] = {}
    for idx, rel_path in enumerate(selected_paths):
        node_id = f"n{idx}"
        id_by_path[rel_path] = node_id
        lines.append(f'    {node_id}["{_escape_mermaid_label(rel_path)}"]')

    for rel_path in selected_paths:
        src_id = id_by_path[rel_path]
        for dep_path in graph.nodes[rel_path].imports:
            dst_id = id_by_path.get(dep_path)
            if dst_id is not None:
                lines.append(f"    {src_id} --> {dst_id}")

    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Top-Level Exported Symbol Extraction & Architectural Repo Map (`render_repo_map`)
# ---------------------------------------------------------------------------


def _dedupe_preserve_order(items: Iterable[str], limit: int) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
            if len(out) >= limit:
                break
    return out


def _extract_python_top_symbols(content: str, limit: int) -> list[str]:
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError):
        raw = [
            m.group(1)
            for m in _PY_FALLBACK_SYMBOL_RE.finditer(content)
            if not m.group(1).startswith("_")
        ]
        return _dedupe_preserve_order(raw, limit)

    explicit_all: list[str] = []
    defined: list[str] = []

    for stmt in tree.body:
        if isinstance(stmt, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if not stmt.name.startswith("_"):
                defined.append(stmt.name)
        elif isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name) and target.id == "__all__":
                    if isinstance(stmt.value, (ast.List, ast.Tuple, ast.Set)):
                        for elt in stmt.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                explicit_all.append(elt.value)
        elif isinstance(stmt, ast.AnnAssign):
            if isinstance(stmt.target, ast.Name) and stmt.target.id == "__all__":
                if isinstance(stmt.value, (ast.List, ast.Tuple, ast.Set)):
                    for elt in stmt.value.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                            explicit_all.append(elt.value)

    if explicit_all:
        # Prioritize defined classes/functions first, then remaining __all__ exports
        defined_set = set(defined)
        ordered = [s for s in defined if s in explicit_all] + [
            s for s in explicit_all if s not in defined_set
        ]
        return _dedupe_preserve_order(ordered, limit)

    return _dedupe_preserve_order(defined, limit)


def _extract_top_symbols(file: ScannedFile, *, max_symbols: int = 10) -> list[str]:
    """Extract top-level exported class, type, and function names for a source file."""
    lang = file.language
    lower_p = file.rel_path.lower()

    if lang == "Python" or lower_p.endswith((".py", ".pyi")):
        return _extract_python_top_symbols(file.content, max_symbols)

    if lang in ("TypeScript", "JavaScript") or lower_p.endswith(
        (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
    ):
        stripped = _strip_c_style_comments(file.content, allow_backtick_strings=True)
        exported = [m.group(1) for m in _TS_EXPORT_SYMBOL_RE.finditer(stripped)]
        for bm in _TS_NAMED_EXPORT_BRACE_RE.finditer(stripped):
            for chunk in bm.group(1).split(","):
                tok = chunk.strip()
                if not tok:
                    continue
                if tok.startswith("type "):
                    tok = tok[5:].strip()
                parts = re.split(r"\s+as\s+", tok, maxsplit=1)
                alias = parts[-1].strip()
                if alias and alias != "default":
                    exported.append(alias)
        if exported:
            return _dedupe_preserve_order(exported, max_symbols)
        top = [m.group(1) for m in _TS_TOP_DECL_RE.finditer(stripped)]
        return _dedupe_preserve_order(top, max_symbols)

    if lang == "Rust" or lower_p.endswith(".rs"):
        stripped = _strip_c_style_comments(file.content, allow_backtick_strings=False)
        syms = [m.group(1) for m in _RUST_PUB_SYMBOL_RE.finditer(stripped)]
        return _dedupe_preserve_order(syms, max_symbols)

    if lang == "Go" or lower_p.endswith(".go"):
        stripped = _strip_c_style_comments(file.content, allow_backtick_strings=True)
        syms = [
            m.group(1) or m.group(2)
            for m in _GO_EXPORT_SYMBOL_RE.finditer(stripped)
            if (m.group(1) or m.group(2))
        ]
        return _dedupe_preserve_order(syms, max_symbols)

    if lang == "C#" or lower_p.endswith(".cs"):
        stripped = _strip_c_style_comments(file.content, allow_backtick_strings=False)
        syms = [m.group(1) for m in _CS_TYPE_SYMBOL_RE.finditer(stripped)]
        return _dedupe_preserve_order(syms, max_symbols)

    if lang in ("C", "C++") or lower_p.endswith(
        (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hxx")
    ):
        stripped = _strip_c_style_comments(file.content, allow_backtick_strings=False)
        types = [m.group(1) for m in _C_CPP_TYPE_SYMBOL_RE.finditer(stripped)]
        funcs = [
            m.group(1)
            for m in _C_CPP_FUNC_SYMBOL_RE.finditer(stripped)
            if m.group(1) not in _C_CONTROL_NAMES
        ]
        return _dedupe_preserve_order([*types, *funcs], max_symbols)

    if lang in ("Java", "Kotlin", "Swift"):
        stripped = _strip_c_style_comments(file.content, allow_backtick_strings=False)
        syms = [m.group(1) for m in _JAVA_KT_SWIFT_SYMBOL_RE.finditer(stripped)]
        return _dedupe_preserve_order(syms, max_symbols)

    return []


def render_repo_map(
    files: Sequence[ScannedFile],
    graph: DependencyGraph | None = None,
    *,
    max_files: int = 40,
) -> str:
    """Render a compact architectural repository map ranked by PageRank centrality."""
    if max_files <= 0 or not files:
        return ""

    dep_graph = graph if graph is not None else build_dependency_graph(files)
    if not dep_graph.nodes:
        return ""

    file_by_path: dict[str, ScannedFile] = {
        _normalize_rel_path(f.rel_path): f for f in files
    }

    top_nodes = dep_graph.top_central(limit=max_files)
    total_nodes = len(dep_graph.nodes)
    edge_word = "edge" if dep_graph.edge_count == 1 else "edges"

    lines: list[str] = [
        f"## Repository Map (top {len(top_nodes)} of {total_nodes} files by PageRank, {dep_graph.edge_count} internal {edge_word})",
        "",
    ]

    for node in top_nodes:
        sf = file_by_path.get(node.rel_path)
        symbols = _extract_top_symbols(sf) if sf is not None else []
        metrics = f"{node.language} | pr={node.pagerank:.4f}, in={node.in_degree}, out={node.out_degree}"
        if symbols:
            sym_list = ", ".join(f"`{sym}`" for sym in symbols)
            lines.append(f"- `{node.rel_path}` ({metrics}): {sym_list}")
        else:
            lines.append(f"- `{node.rel_path}` ({metrics})")

    omitted_cnt = total_nodes - len(top_nodes)
    if omitted_cnt > 0:
        lines.append(f"- ... (+{omitted_cnt} more files)")

    return "\n".join(lines) + "\n"
