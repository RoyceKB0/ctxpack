"""AST and brace-aware structural signature skeletonizer for source code compression."""

from __future__ import annotations

import ast
import copy
import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from ctxpack.scanner import detect_language
from ctxpack.tokenizer import estimate_file_tokens

if TYPE_CHECKING:
    from ctxpack.data_compact import DataLimits
    from ctxpack.json_limits import JsonLimits

BRACE_LANGUAGES: frozenset[str] = frozenset(
    {
        "TypeScript",
        "JavaScript",
        "C#",
        "Go",
        "Rust",
        "Java",
        "Kotlin",
        "Swift",
        "C",
        "C++",
    }
)

DATA_COMPACT_LANGUAGES: frozenset[str] = frozenset(
    {"JSON", "JSONL", "CSV", "TSV", "SQL", "YAML"}
)

SPECIAL_LANGUAGES: frozenset[str] = frozenset(
    {"Jupyter", "Lean", "Protobuf", "GraphQL"}
)

SUPPORTED_SKELETON_LANGUAGES: frozenset[str] = frozenset(
    {"Python"} | BRACE_LANGUAGES | DATA_COMPACT_LANGUAGES | SPECIAL_LANGUAGES
)


@dataclass(slots=True)
class SkeletonResult:
    """Output of skeletonizing a source file along with compression metrics."""

    content: str
    language: str
    supported: bool
    original_tokens: int
    skeleton_tokens: int

    @property
    def saved_tokens(self) -> int:
        """Number of tokens saved by skeletonization."""
        return max(0, self.original_tokens - self.skeleton_tokens)

    @property
    def compression_ratio(self) -> float:
        """Fraction of tokens removed (0.0 to 1.0)."""
        if self.original_tokens <= 0:
            return 0.0
        return max(0.0, 1.0 - (self.skeleton_tokens / self.original_tokens))


def supports_skeleton(language: str) -> bool:
    """Return True if language supports structural signature skeletonization."""
    return language in SUPPORTED_SKELETON_LANGUAGES


# ---------------------------------------------------------------------------
# Python AST Skeletonizer
# ---------------------------------------------------------------------------


def _extract_compact_docstring(body: list[ast.stmt], max_lines: int = 2) -> str | None:
    """Extract and compact a leading docstring from a module, class, or function body."""
    if not body:
        return None
    first = body[0]
    if not isinstance(first, ast.Expr):
        return None
    val = first.value
    if not isinstance(val, ast.Constant) or not isinstance(val.value, str):
        return None

    raw_lines = [ln.strip() for ln in val.value.strip().splitlines()]
    non_empty: list[str] = []
    for ln in raw_lines:
        if not ln:
            if non_empty:
                break
            continue
        non_empty.append(ln)
        if len(non_empty) >= max_lines:
            break

    if not non_empty:
        return None
    return " ".join(non_empty)


def _format_docstring_line(doc: str, indent: str) -> str:
    escaped = doc.replace('"""', '\\"\\"\\"')
    return f'{indent}"""{escaped}"""'


def _compact_expr_node(expr: ast.expr, max_chars: int = 64) -> ast.expr:
    """Keep compact scalar/type expressions intact and collapse large literals to Ellipsis."""
    unparsed = ast.unparse(expr)
    if "\n" not in unparsed and len(unparsed) <= max_chars:
        return expr
    return ast.Constant(value=Ellipsis)


def _is_type_checking_guard(test: ast.expr) -> bool:
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
        return True
    return False


def _render_function_header(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    indent: str,
) -> list[str]:
    """Render decorator list and full typed function signature via ast.unparse."""
    cloned = copy.copy(node)
    cloned_args = copy.copy(node.args)
    cloned_args.defaults = [_compact_expr_node(d, 40) for d in node.args.defaults]
    cloned_args.kw_defaults = [
        _compact_expr_node(d, 40) if d is not None else None for d in node.args.kw_defaults
    ]
    cloned.args = cloned_args
    cloned.body = [ast.Expr(value=ast.Constant(value=Ellipsis))]
    ast.fix_missing_locations(cloned)

    unparsed_lines = ast.unparse(cloned).splitlines()
    # All lines except the final "    ..." body line make up decorators + signature
    header_lines = [f"{indent}{ln}" for ln in unparsed_lines[:-1]]
    return header_lines


def _render_class_header(node: ast.ClassDef, indent: str) -> list[str]:
    """Render class decorators and class inheritance header via ast.unparse."""
    cloned = copy.copy(node)
    cloned.body = [ast.Expr(value=ast.Constant(value=Ellipsis))]
    ast.fix_missing_locations(cloned)
    unparsed_lines = ast.unparse(cloned).splitlines()
    return [f"{indent}{ln}" for ln in unparsed_lines[:-1]]


def _emit_python_stmts(
    stmts: list[ast.stmt],
    indent: str = "",
    *,
    is_module_top: bool = False,
) -> list[str]:
    """Convert a sequence of Python AST statements into compact skeleton lines."""
    lines: list[str] = []
    doc = _extract_compact_docstring(stmts)
    start_idx = 1 if (doc is not None and stmts and isinstance(stmts[0], ast.Expr)) else 0
    if doc is not None:
        lines.append(_format_docstring_line(doc, indent))

    type_alias_cls = getattr(ast, "TypeAlias", None)

    for stmt in stmts[start_idx:]:
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            for ln in ast.unparse(stmt).splitlines():
                lines.append(f"{indent}{ln}")

        elif type_alias_cls is not None and isinstance(stmt, type_alias_cls):
            for ln in ast.unparse(stmt).splitlines():
                lines.append(f"{indent}{ln}")

        elif isinstance(stmt, ast.AnnAssign):
            cloned_ann = copy.copy(stmt)
            if cloned_ann.value is not None:
                cloned_ann.value = _compact_expr_node(cloned_ann.value, 64)
            ast.fix_missing_locations(cloned_ann)
            lines.append(f"{indent}{ast.unparse(cloned_ann)}")

        elif isinstance(stmt, ast.Assign):
            cloned_assign = copy.copy(stmt)
            cloned_assign.value = _compact_expr_node(cloned_assign.value, 64)
            ast.fix_missing_locations(cloned_assign)
            lines.append(f"{indent}{ast.unparse(cloned_assign)}")

        elif isinstance(stmt, ast.If) and _is_type_checking_guard(stmt.test):
            inner = _emit_python_stmts(stmt.body, indent + "    ")
            if inner:
                lines.append(f"{indent}if {ast.unparse(stmt.test)}:")
                lines.extend(inner)

        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if is_module_top and lines and lines[-1] != "":
                lines.append("")
            lines.extend(_render_function_header(stmt, indent))
            fn_doc = _extract_compact_docstring(stmt.body)
            body_indent = indent + "    "
            if fn_doc is not None:
                lines.append(_format_docstring_line(fn_doc, body_indent))
            lines.append(f"{body_indent}...")

        elif isinstance(stmt, ast.ClassDef):
            if is_module_top and lines and lines[-1] != "":
                lines.append("")
            lines.extend(_render_class_header(stmt, indent))
            body_indent = indent + "    "
            class_body_lines = _emit_python_stmts(stmt.body, body_indent)
            if not class_body_lines:
                lines.append(f"{body_indent}...")
            else:
                lines.extend(class_body_lines)

    # Trim trailing blank lines
    while lines and lines[-1] == "":
        lines.pop()
    return lines


def _skeletonize_python(source: str) -> str:
    """Parse Python source with stdlib ast and emit a structural signature skeleton."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return source

    lines = _emit_python_stmts(tree.body, "", is_module_top=True)
    if not lines:
        return ""
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Brace-Aware Multi-Language Structural Skeletonizer
# (TypeScript, JavaScript, C#, Go, Rust, Java, Kotlin, Swift, C, C++)
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _StmtItem:
    header: str
    doc: str | None = None


@dataclass(slots=True)
class _BlockItem:
    header: str
    body: str
    trailing_semi: bool = False
    doc: str | None = None


_BraceItem = _StmtItem | _BlockItem

_CONTROL_KEYWORDS: frozenset[str] = frozenset(
    {"if", "else", "for", "while", "switch", "try", "catch", "finally", "do", "match", "loop"}
)

_MODIFIER_PREFIX_RE = re.compile(
    r"^(?:"
    r"export|default|declare|pub(?:\([^)]*\))?|public|private|protected|internal|"
    r"abstract|sealed|partial|static|readonly|final|override|virtual|extern|"
    r"unsafe|async|const|inline|constexpr"
    r")\b\s*"
)

_CSHARP_ACCESSOR_RE = re.compile(
    r"^(?:(?:public|private|protected|internal)\s+)?(?:get|set|init)\s*;(?:\s*(?:public|private|protected|internal)\s*(?:get|set|init)\s*;)*$"
)


def _advance_past_string(src: str, idx: int, language: str) -> int:
    """Given src[idx] at the start of a string/char literal, return index after literal."""
    n = len(src)

    # Rust raw string r#"..."# or r"..."
    if language == "Rust" and src[idx] == "r":
        j = idx + 1
        hashes = 0
        while j < n and src[j] == "#":
            hashes += 1
            j += 1
        if j < n and src[j] == '"':
            closing = '"' + ("#" * hashes)
            end = src.find(closing, j + 1)
            return n if end == -1 else end + len(closing)

    # C# verbatim string @"..." or interpolated verbatim $@"..." / @$"..."
    if language == "C#" and src.startswith('@"', idx):
        j = idx + 2
        while j < n:
            if src[j] == '"':
                if j + 1 < n and src[j + 1] == '"':
                    j += 2
                    continue
                return j + 1
            j += 1
        return n

    quote = src[idx]

    # Rust lifetime ('a, 'static) vs character literal ('x', '\n')
    if language == "Rust" and quote == "'":
        if idx + 1 < n and (src[idx + 1].isalpha() or src[idx + 1] == "_"):
            # Character literal has closing quote right after 1 char: 'x'
            if idx + 2 < n and src[idx + 2] == "'":
                return idx + 3
            # Otherwise it is a lifetime token like 'a or 'static
            j = idx + 1
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            return j

    j = idx + 1
    while j < n:
        ch = src[j]
        if ch == "\\":
            j += 2
            continue
        if ch == quote:
            return j + 1
        if quote != "`" and ch == "\n":
            # Single/double quoted non-raw strings cannot span unescaped newlines
            return j + 1
        j += 1
    return n


def _compact_doc_comment(raw_comment: str) -> str | None:
    """Extract a 1-line summary from JSDoc (/** ... */) or triple-slash (/// ...) comments."""
    stripped = raw_comment.strip()
    if stripped.startswith("///"):
        lines: list[str] = []
        for ln in stripped.splitlines():
            clean = ln.strip().lstrip("/").strip()
            if clean.startswith(("<param", "<returns", "<exception", "<remarks")):
                continue
            # Strip inline XML tags such as <summary>Text</summary>
            clean = re.sub(r"</?[A-Za-z][^>]*>", "", clean).strip()
            if clean:
                lines.append(clean)
                break
        return f"/// {lines[0]}" if lines else None

    if stripped.startswith("/**") and not stripped.startswith("/***"):
        inner = stripped[3:-2].strip() if stripped.endswith("*/") else stripped[3:].strip()
        for ln in inner.splitlines():
            clean = ln.strip().lstrip("*").strip()
            if not clean or clean.startswith("@"):
                continue
            return f"/** {clean} */"
    return None


def _can_terminate_on_newline(buf: str, language: str) -> bool:
    """Determine if accumulated statement buffer is complete at a newline without ';'."""
    text = buf.strip()
    if not text:
        return False

    # Never terminate mid-attribute, mid-decorator, or after trailing punctuation/operators
    if text.endswith((",", "(", "[", "=", ":", "->", "=>", ".", "+", "-", "*", "/", "|", "&", "<")):
        return False

    last_line = text.rsplit("\n", 1)[-1].strip()
    if (
        (last_line.startswith("@") and not last_line.startswith("@interface"))
        or last_line.startswith("#[")
        or (language == "C#" and last_line.startswith("[") and last_line.endswith("]"))
    ):
        return False

    if language == "Go":
        first_word = text.split(None, 1)[0]
        if first_word in ("package", "import", "type", "const", "var"):
            return True
        return False

    if language in ("TypeScript", "JavaScript"):
        first_line = text.splitlines()[0].strip()
        if first_line.startswith(("import ", "export type ", "type ", "export import ")):
            # If `import { ... }` hasn't seen `from '...'` yet, wait for `from`
            if first_line.startswith("import ") and "{" in text and "from " not in text:
                return False
            return True

    return False


def _is_inline_import_brace(buf_text: str, language: str) -> bool:
    """Return True if '{' belongs to an import/re-export/use list rather than a code block."""
    stripped = buf_text.lstrip()
    if language in ("TypeScript", "JavaScript"):
        if stripped.startswith(("import ", "import{", "export {", "export{", "export type {")):
            return True
    if language == "Rust":
        if stripped.startswith(("use ", "pub use ", "pub(crate) use ")):
            return True
    return False


def _parse_brace_level(src: str, language: str) -> list[_BraceItem]:
    """Lexically scan one brace level into _StmtItem and _BlockItem declarations."""
    items: list[_BraceItem] = []
    buf: list[str] = []
    pending_doc: str | None = None

    paren_depth = 0
    bracket_depth = 0

    i = 0
    n = len(src)
    while i < n:
        ch = src[i]

        # Line comments
        if src.startswith("//", i):
            end_nl = src.find("\n", i)
            if end_nl == -1:
                end_nl = n
            comment_line = src[i:end_nl]
            if comment_line.lstrip().startswith("///") and not "".join(buf).strip():
                # Coalesce consecutive /// lines
                j = end_nl + 1
                doc_lines = [comment_line]
                while j < n:
                    # Skip horizontal indentation
                    k = j
                    while k < n and src[k] in " \t":
                        k += 1
                    if src.startswith("///", k):
                        nxt_nl = src.find("\n", k)
                        if nxt_nl == -1:
                            nxt_nl = n
                        doc_lines.append(src[k:nxt_nl])
                        end_nl = nxt_nl
                        j = nxt_nl + 1
                    else:
                        break
                pending_doc = _compact_doc_comment("\n".join(doc_lines))
            i = end_nl
            continue

        # Block comments
        if src.startswith("/*", i):
            end_blk = src.find("*/", i + 2)
            end_pos = n if end_blk == -1 else end_blk + 2
            raw_blk = src[i:end_pos]
            if raw_blk.startswith("/**") and not "".join(buf).strip():
                doc = _compact_doc_comment(raw_blk)
                if doc:
                    pending_doc = doc
            else:
                buf.append(" ")
            i = end_pos
            continue

        # C# verbatim strings @"..."
        if language == "C#" and src.startswith('@"', i):
            nxt = _advance_past_string(src, i, language)
            buf.append(src[i:nxt])
            i = nxt
            continue

        # Rust raw strings r"..." or r#"..."#
        if (
            language == "Rust"
            and ch == "r"
            and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_"))
            and i + 1 < n
            and src[i + 1] in ('"', "#")
        ):
            nxt = _advance_past_string(src, i, language)
            if nxt > i + 1:
                buf.append(src[i:nxt])
                i = nxt
                continue

        # Standard strings / chars / template literals
        if ch in ('"', "'", "`"):
            nxt = _advance_past_string(src, i, language)
            buf.append(src[i:nxt])
            i = nxt
            continue

        if ch == "(":
            paren_depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch == ")":
            paren_depth = max(0, paren_depth - 1)
            buf.append(ch)
            i += 1
            continue
        if ch == "[":
            bracket_depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
            buf.append(ch)
            i += 1
            continue

        # Top-level brace block start (excluding inline `import { A } from ...` / `use a::{b, c};`)
        if ch == "{" and paren_depth == 0 and bracket_depth == 0:
            current_buf = "".join(buf)
            if _is_inline_import_brace(current_buf, language):
                end_brace = src.find("}", i + 1)
                if end_brace != -1:
                    buf.append(src[i : end_brace + 1])
                    i = end_brace + 1
                    continue
            header = current_buf.strip()
            buf.clear()

            # Find matching closing '}'
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                c2 = src[j]
                if src.startswith("//", j):
                    nl = src.find("\n", j)
                    j = n if nl == -1 else nl + 1
                    continue
                if src.startswith("/*", j):
                    eb = src.find("*/", j + 2)
                    j = n if eb == -1 else eb + 2
                    continue
                if language == "C#" and src.startswith('@"', j):
                    j = _advance_past_string(src, j, language)
                    continue
                if (
                    language == "Rust"
                    and c2 == "r"
                    and (j == 0 or not (src[j - 1].isalnum() or src[j - 1] == "_"))
                    and j + 1 < n
                    and src[j + 1] in ('"', "#")
                ):
                    nxt = _advance_past_string(src, j, language)
                    if nxt > j + 1:
                        j = nxt
                        continue
                if c2 in ('"', "'", "`"):
                    j = _advance_past_string(src, j, language)
                    continue
                if c2 == "{":
                    depth += 1
                elif c2 == "}":
                    depth -= 1
                j += 1

            body_content = src[i + 1 : j - 1] if depth == 0 else src[i + 1 : j]

            # Consume optional trailing semicolon right after '}'
            k = j
            while k < n and src[k] in " \t":
                k += 1
            trailing_semi = False
            if k < n and src[k] == ";":
                trailing_semi = True
                j = k + 1

            items.append(
                _BlockItem(
                    header=header,
                    body=body_content,
                    trailing_semi=trailing_semi,
                    doc=pending_doc,
                )
            )
            pending_doc = None
            i = j
            continue

        # Statement terminator ';'
        if ch == ";" and paren_depth == 0 and bracket_depth == 0:
            stmt_text = "".join(buf).strip()
            buf.clear()
            if stmt_text:
                items.append(_StmtItem(header=stmt_text + ";", doc=pending_doc))
            pending_doc = None
            i += 1
            continue

        # Semicolon-free newline boundary (Go, TS/JS imports/types)
        if ch == "\n" and paren_depth == 0 and bracket_depth == 0:
            current = "".join(buf)
            if _can_terminate_on_newline(current, language):
                items.append(_StmtItem(header=current.strip(), doc=pending_doc))
                buf.clear()
                pending_doc = None
                i += 1
                continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        items.append(_StmtItem(header=tail, doc=pending_doc))

    return items


def _split_leading_attributes(header: str, language: str) -> tuple[list[str], str]:
    """Separate leading decorator/attribute lines (@Dec, #[attr], [Attr]) from declaration core."""
    attr_lines: list[str] = []
    remaining_lines: list[str] = []
    collecting_attrs = True

    for raw_ln in header.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        if collecting_attrs and (
            (ln.startswith("@") and not ln.startswith("@interface"))
            or ln.startswith("#[")
            or (language == "C#" and ln.startswith("[") and ln.endswith("]"))
        ):
            attr_lines.append(ln)
        else:
            collecting_attrs = False
            remaining_lines.append(ln)

    core = re.sub(r"\s+", " ", " ".join(remaining_lines)).strip()
    return attr_lines, core


def _strip_modifiers(core_header: str) -> str:
    """Strip visibility and declaration modifiers to reveal the structural keyword."""
    cur = core_header.strip()
    while True:
        m = _MODIFIER_PREFIX_RE.match(cur)
        if not m:
            break
        cur = cur[m.end() :].lstrip()
    return cur


def _classify_block(core_header: str, language: str) -> str:
    """Classify a brace block into 'skip', 'container', 'enum', or 'collapse'."""
    if not core_header:
        return "skip"

    bare = _strip_modifiers(core_header)
    first_token_match = re.match(r"^[A-Za-z_][A-Za-z0-9_]*", bare)
    first_kw = first_token_match.group(0) if first_token_match else ""
    rest_after_kw = bare[first_token_match.end() :].lstrip() if first_token_match else ""

    if first_kw in _CONTROL_KEYWORDS:
        return "skip"

    # A method named `record(...)`, `object(...)`, or `module(...)` has `(` right after its name
    if rest_after_kw.startswith("("):
        return "collapse"

    # Assignment to an object/array/struct literal: `const MAP = { ... }` or `export const fn = () => { ... }`
    if "=" in bare:
        lhs, _sep, _rhs = bare.partition("=")
        # TypeScript `type Foo = { ... }` is a structural type container, not a value literal
        if first_kw == "type" and language in ("TypeScript", "JavaScript"):
            return "container"
        # Everything else with `=` before `{` (arrow functions, object literals) collapses
        if not bare.startswith("operator"):
            return "collapse"

    if first_kw == "enum":
        return "enum"

    if first_kw in (
        "namespace",
        "module",
        "mod",
        "class",
        "record",
        "interface",
        "struct",
        "trait",
        "impl",
        "protocol",
        "extension",
        "object",
    ):
        return "container"

    if language == "Go" and first_kw == "type":
        if re.search(r"\b(?:struct|interface)\s*$", bare):
            return "container"

    return "collapse"


def _compact_statement(stmt_header: str, language: str) -> str | None:
    """Normalize and compact a non-brace declaration statement."""
    attrs, core = _split_leading_attributes(stmt_header, language)
    if not core:
        return None

    first_word = core.split(None, 1)[0]
    if first_word in _CONTROL_KEYWORDS or first_word in ("return", "throw", "break", "continue"):
        return None

    trailing_semi = core.endswith(";")
    body_core = core[:-1].rstrip() if trailing_semi else core

    # Preserve Go grouped import/const/var blocks compactly on multiple lines
    if language == "Go" and first_word in ("import", "const", "var") and "(" in stmt_header:
        cleaned_lines = [ln.strip() for ln in stmt_header.splitlines() if ln.strip()]
        if len(cleaned_lines) <= 16:
            return "\n".join(cleaned_lines)
        return f"{first_word} ( ... )"

    # Collapse expression-bodied methods / arrow functions (`=> expr`)
    if "=>" in body_core and not body_core.lstrip().startswith(("type ", "export type ")):
        lhs, _arrow, rhs = body_core.partition("=>")
        rhs_clean = rhs.strip()
        if len(rhs_clean) > 32:
            body_core = f"{lhs.rstrip()} => ..."
    # Collapse oversized constant RHS initializers (`const DATA = [ ... ]`)
    elif "=" in body_core and not body_core.lstrip().startswith(("type ", "export type ")):
        # Ensure `=` is not `==`, `!=`, `<=`, `>=`
        eq_match = re.search(r"(?<![=!<>])=(?![=>])", body_core)
        if eq_match:
            lhs = body_core[: eq_match.start()].rstrip()
            rhs = body_core[eq_match.end() :].lstrip()
            if len(rhs) > 64:
                body_core = f"{lhs} = ..."

    semi = ";" if trailing_semi else ""
    if attrs:
        return "\n".join([*attrs, f"{body_core}{semi}"])
    return f"{body_core}{semi}"


def _format_enum_body(body_src: str, indent: str) -> list[str]:
    """Extract clean enum variant declarations while dropping comments and method bodies."""
    # Strip comments and nested method bodies if present (e.g. Rust/Java enum blocks)
    items = _parse_brace_level(body_src, "Rust")
    raw_text = body_src
    if any(isinstance(it, _BlockItem) for it in items):
        out: list[str] = []
        for it in items:
            if isinstance(it, _StmtItem):
                for part in it.header.split(","):
                    p = re.sub(r"\s+", " ", part).strip()
                    if p:
                        out.append(f"{indent}{p},")
            elif isinstance(it, _BlockItem):
                _attrs, core = _split_leading_attributes(it.header, "Rust")
                out.append(f"{indent}{core} {{ ... }}")
        return out

    # Simple comma/newline separated enum members
    cleaned: list[str] = []
    # Strip line and block comments
    no_block = re.sub(r"/\*[\s\S]*?\*/", "", raw_text)
    for raw_ln in no_block.splitlines():
        ln = raw_ln.split("//", 1)[0].strip()
        if ln:
            cleaned.append(f"{indent}{ln}")
    if len(cleaned) > 20:
        return [*cleaned[:16], f"{indent}..."]
    return cleaned


def _emit_brace_items(items: list[_BraceItem], language: str, indent: str = "") -> list[str]:
    """Recursively render parsed brace items into compact structural signatures."""
    lines: list[str] = []

    for item in items:
        if isinstance(item, _StmtItem):
            compacted = _compact_statement(item.header, language)
            if compacted is None:
                continue
            if item.doc:
                lines.append(f"{indent}{item.doc}")
            for ln in compacted.splitlines():
                lines.append(f"{indent}{ln}")

        elif isinstance(item, _BlockItem):
            attrs, core = _split_leading_attributes(item.header, language)
            kind = _classify_block(core, language)
            if kind == "skip":
                continue

            if item.doc:
                lines.append(f"{indent}{item.doc}")
            for attr in attrs:
                lines.append(f"{indent}{attr}")

            semi = ";" if item.trailing_semi else ""

            # C# property check: keep `{ get; init; }` or collapse full accessor blocks
            if language == "C#" and kind == "collapse" and "(" not in core:
                body_norm = re.sub(r"\s+", " ", item.body).strip()
                if _CSHARP_ACCESSOR_RE.match(body_norm):
                    lines.append(f"{indent}{core} {{ {body_norm} }}")
                    continue
                if re.search(r"\b(?:get|set|init)\b", body_norm):
                    has_set = bool(re.search(r"\bset\b", body_norm))
                    has_init = bool(re.search(r"\binit\b", body_norm))
                    acc = "get; init;" if has_init else ("get; set;" if has_set else "get;")
                    lines.append(f"{indent}{core} {{ {acc} }}")
                    continue

            if kind == "enum":
                enum_lines = _format_enum_body(item.body, indent + "    ")
                if not enum_lines:
                    lines.append(f"{indent}{core} {{}}{semi}")
                else:
                    lines.append(f"{indent}{core} {{")
                    lines.extend(enum_lines)
                    lines.append(f"{indent}}}{semi}")

            elif kind == "container":
                bare_kw = _strip_modifiers(core).split(None, 1)[0] if core else ""
                if language == "Rust" and bare_kw == "struct":
                    field_lines = _format_enum_body(item.body, indent + "    ")
                    if not field_lines:
                        lines.append(f"{indent}{core} {{}}{semi}")
                    else:
                        lines.append(f"{indent}{core} {{")
                        lines.extend(field_lines)
                        lines.append(f"{indent}}}{semi}")
                else:
                    child_items = _parse_brace_level(item.body, language)
                    child_lines = _emit_brace_items(child_items, language, indent + "    ")
                    if not child_lines:
                        lines.append(f"{indent}{core} {{}}{semi}")
                    else:
                        lines.append(f"{indent}{core} {{")
                        lines.extend(child_lines)
                        lines.append(f"{indent}}}{semi}")

            else:
                lines.append(f"{indent}{core} {{ ... }}{semi}")

    return lines


def _skeletonize_brace_language(source: str, language: str) -> str:
    items = _parse_brace_level(source, language)
    lines = _emit_brace_items(items, language, "")
    if not lines:
        return source
    return "\n".join(lines) + "\n"


def _compact_json_for_skeleton(
    source: str,
    *,
    file_path: str,
    lang: str,
    json_limits: JsonLimits | None,
) -> str:
    from ctxpack.json_limits import JsonLimitExceededError, compact_json_text

    is_jsonl = (lang == "JSONL") or file_path.lower().endswith((".jsonl", ".ndjson"))
    try:
        res = compact_json_text(
            source,
            limits=json_limits,
            is_jsonl=is_jsonl,
            redact=False,
        )
        return res.content
    except JsonLimitExceededError as exc:
        if exc.limit_kind == "invalid_json":
            return source
        return (
            json.dumps(
                {
                    "__ctxpack_json_limit_exceeded__": {
                        "kind": exc.limit_kind,
                        "limit": exc.limit_value,
                        "actual": exc.actual_value,
                    }
                },
                indent=2,
            )
            + "\n"
        )


def skeletonize(
    source: str,
    *,
    file_path: str = "",
    language: str | None = None,
    json_limits: JsonLimits | None = None,
    data_limits: DataLimits | None = None,
) -> SkeletonResult:
    """Extract structural signature or schema-compacted skeleton and report token savings."""
    lang = language or (detect_language(file_path) if file_path else "Python")
    orig_tokens = estimate_file_tokens(file_path or "source", source, lang)

    if not source.strip() or not supports_skeleton(lang):
        return SkeletonResult(
            content=source,
            language=lang,
            supported=False,
            original_tokens=orig_tokens,
            skeleton_tokens=orig_tokens,
        )

    if lang == "Python":
        skel_text = _skeletonize_python(source)
    elif lang in ("JSON", "JSONL"):
        skel_text = _compact_json_for_skeleton(
            source, file_path=file_path, lang=lang, json_limits=json_limits
        )
    elif lang in ("CSV", "TSV", "SQL", "YAML"):
        from ctxpack.data_compact import compact_structured_data

        skel_text = compact_structured_data(
            source,
            file_path=file_path,
            language=lang,
            limits=data_limits,
            redact=False,
        ).content
    elif lang in SPECIAL_LANGUAGES:
        from ctxpack.json_limits import JsonLimitExceededError
        from ctxpack.notebooks import skeletonize_special

        try:
            skel_text = skeletonize_special(
                source,
                file_path=file_path,
                language=lang,
                skeleton_code=True,
                redact=False,
            ).content
        except JsonLimitExceededError as exc:
            if exc.limit_kind == "invalid_json":
                skel_text = source
            else:
                skel_text = (
                    f"# [ctxpack: {lang} file exceeded JSON safety limit "
                    f"({exc.limit_kind}: {exc.actual_value} > {exc.limit_value})]\n"
                )
    else:
        skel_text = _skeletonize_brace_language(source, lang)

    skel_tokens = estimate_file_tokens(file_path or "source", skel_text, lang)

    # Never inflate a tiny already-minimal signature file
    if skel_tokens >= orig_tokens and len(source) <= len(skel_text):
        return SkeletonResult(
            content=source,
            language=lang,
            supported=True,
            original_tokens=orig_tokens,
            skeleton_tokens=orig_tokens,
        )

    return SkeletonResult(
        content=skel_text,
        language=lang,
        supported=True,
        original_tokens=orig_tokens,
        skeleton_tokens=skel_tokens,
    )
