"""Gitignore-aware recursive repository scanner with binary and noise filtering."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

DEFAULT_IGNORE_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".tox",
        ".nox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".eggs",
        "htmlcov",
    }
)

DEFAULT_LOCKFILES: frozenset[str] = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "Pipfile.lock",
        "uv.lock",
        "Cargo.lock",
        "composer.lock",
        "Gemfile.lock",
        "go.sum",
        "bun.lockb",
        "bun.lock",
        "packages.lock.json",
        ".ctxpack-cache.json",
        ".ctxpack-manifest.json",
    }
)

DEFAULT_BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".tiff",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".whl",
        ".pyc",
        ".pyo",
        ".pyd",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".bin",
        ".obj",
        ".o",
        ".a",
        ".lib",
        ".class",
        ".jar",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".mp3",
        ".mp4",
        ".wav",
        ".ogg",
        ".webm",
        ".avi",
        ".mov",
        ".sqlite",
        ".sqlite3",
        ".db",
        ".parquet",
    }
)

LANGUAGE_BY_EXTENSION: dict[str, str] = {
    ".py": "Python",
    ".pyi": "Python",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".mts": "TypeScript",
    ".cts": "TypeScript",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".cs": "C#",
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".swift": "Swift",
    ".c": "C",
    ".h": "C",
    ".cpp": "C++",
    ".cc": "C++",
    ".cxx": "C++",
    ".hpp": "C++",
    ".hxx": "C++",
    ".rb": "Ruby",
    ".php": "PHP",
    ".lua": "Lua",
    ".sh": "Shell",
    ".bash": "Shell",
    ".zsh": "Shell",
    ".ps1": "PowerShell",
    ".sql": "SQL",
    ".md": "Markdown",
    ".mdx": "Markdown",
    ".rst": "reStructuredText",
    ".txt": "Text",
    ".json": "JSON",
    ".jsonc": "JSON",
    ".jsonl": "JSONL",
    ".ndjson": "JSONL",
    ".csv": "CSV",
    ".tsv": "TSV",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".toml": "TOML",
    ".ini": "INI",
    ".cfg": "INI",
    ".xml": "XML",
    ".svg": "XML",
    ".html": "HTML",
    ".htm": "HTML",
    ".css": "CSS",
    ".scss": "CSS",
    ".env": "DotEnv",
    ".proto": "Protobuf",
    ".graphql": "GraphQL",
    ".gql": "GraphQL",
    ".graphqls": "GraphQL",
    ".ipynb": "Jupyter",
    ".lean": "Lean",
}

LANGUAGE_BY_FILENAME: dict[str, str] = {
    "Dockerfile": "Dockerfile",
    "Makefile": "Makefile",
    "GNUmakefile": "Makefile",
    "CMakeLists.txt": "CMake",
    "LICENSE": "Text",
    ".gitignore": "GitIgnore",
    ".dockerignore": "GitIgnore",
}

PROSE_LANGUAGES: frozenset[str] = frozenset(
    {"Markdown", "reStructuredText", "Text"}
)

_BINARY_CHECK_BYTES = 8192


@dataclass(slots=True)
class ScanOptions:
    """Configuration options for repository scanning."""

    respect_gitignore: bool = True
    use_default_excludes: bool = True
    include_globs: Sequence[str] = field(default_factory=tuple)
    exclude_globs: Sequence[str] = field(default_factory=tuple)
    max_file_bytes: int = 1_048_576


@dataclass(slots=True)
class ScannedFile:
    """A text source file discovered during repository scanning."""

    path: Path
    rel_path: str
    language: str
    content: str
    size_bytes: int
    mtime: float
    line_count: int

    @property
    def is_prose(self) -> bool:
        """Return True if this file is natural-language prose rather than code."""
        return self.language in PROSE_LANGUAGES


@dataclass(slots=True)
class _GitIgnoreRule:
    """Compiled representation of a single .gitignore pattern line."""

    base_dir: str
    pattern: str
    regex: re.Pattern[str]
    negated: bool
    dir_only: bool
    anchored: bool

    def matches(self, rel_path: str, is_dir: bool) -> bool:
        """Test whether rel_path (POSIX relative to scan root) matches this rule."""
        if self.base_dir:
            prefix = self.base_dir + "/"
            if not rel_path.startswith(prefix):
                return False
            sub_path = rel_path[len(prefix) :]
        else:
            sub_path = rel_path

        if not sub_path:
            return False

        # Direct match on the candidate path itself
        if (not self.dir_only or is_dir) and self.regex.match(sub_path) is not None:
            return True

        # Ancestor directory check: if a rule ignores (or dir-unignores) a parent
        # directory, descendants inherit that match unless overridden by a later rule.
        if not self.negated or self.dir_only:
            parts = sub_path.split("/")
            for idx in range(1, len(parts)):
                ancestor = "/".join(parts[:idx])
                if self.regex.match(ancestor) is not None:
                    return True

        return False


def detect_language(rel_path: str) -> str:
    """Infer language display name from a relative POSIX file path."""
    name = rel_path.rsplit("/", 1)[-1]
    if name in LANGUAGE_BY_FILENAME:
        return LANGUAGE_BY_FILENAME[name]
    if name.startswith(".env"):
        return "DotEnv"
    dot_idx = name.rfind(".")
    if dot_idx != -1:
        ext = name[dot_idx:].lower()
        if ext in LANGUAGE_BY_EXTENSION:
            return LANGUAGE_BY_EXTENSION[ext]
    return "Text"


def is_binary_bytes(sample: bytes) -> bool:
    """Return True if the byte sample appears to be binary (contains NUL bytes or control noise)."""
    window = sample[:_BINARY_CHECK_BYTES]
    if not window:
        return False
    if b"\x00" in window:
        return True
    # Check ratio of non-whitespace control characters
    control_count = 0
    for byte in window:
        if byte < 32 and byte not in (9, 10, 13, 12, 27):
            control_count += 1
    return (control_count / len(window)) > 0.30


def _glob_to_regex_str(pattern: str, *, anchored: bool) -> str:
    """Translate a gitignore-style glob pattern into a regular expression string."""
    out: list[str] = ["^"]
    if not anchored:
        out.append("(?:.+/)?")

    i = 0
    n = len(pattern)
    while i < n:
        # Handle **/ at pattern start or /**/ in middle or /** at end
        if pattern.startswith("**/", i) and (i == 0 or pattern[i - 1] == "/"):
            out.append("(?:.+/)?")
            i += 3
            continue
        if pattern[i:] == "/**" and i > 0:
            out.append("/.+")
            i += 3
            continue
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
            continue

        ch = pattern[i]
        if ch == "\\":
            if i + 1 < n:
                out.append(re.escape(pattern[i + 1]))
                i += 2
            else:
                out.append(r"\\")
                i += 1
        elif ch == "*":
            out.append("[^/]*")
            i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        elif ch == "[":
            end = pattern.find("]", i + 1)
            if end == -1:
                out.append(r"\[")
                i += 1
            else:
                inner = pattern[i + 1 : end]
                if inner.startswith("!"):
                    inner = "^" + inner[1:]
                elif inner.startswith("^"):
                    inner = "\\" + inner
                out.append(f"[{inner}]")
                i = end + 1
        else:
            out.append(re.escape(ch))
            i += 1

    out.append("$")
    return "".join(out)


def _parse_gitignore_lines(lines: Iterable[str], base_dir: str) -> list[_GitIgnoreRule]:
    """Parse lines from a .gitignore file anchored at base_dir."""
    rules: list[_GitIgnoreRule] = []
    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if not line:
            continue

        # Strip unescaped trailing spaces
        while line.endswith(" ") and not line.endswith("\\ "):
            line = line[:-1]
        if not line:
            continue

        if line.startswith("#"):
            continue

        negated = False
        if line.startswith("!"):
            negated = True
            line = line[1:]
        elif line.startswith(r"\!") or line.startswith(r"\#"):
            line = line[1:]

        dir_only = False
        if line.endswith("/") and not line.endswith(r"\/"):
            dir_only = True
            line = line.rstrip("/")

        if not line:
            continue

        anchored = False
        if line.startswith("/"):
            anchored = True
            line = line.lstrip("/")
        elif "/" in line:
            anchored = True

        if not line:
            continue

        rx = re.compile(_glob_to_regex_str(line, anchored=anchored))
        rules.append(
            _GitIgnoreRule(
                base_dir=base_dir,
                pattern=line,
                regex=rx,
                negated=negated,
                dir_only=dir_only,
                anchored=anchored,
            )
        )
    return rules


def _compile_user_glob(glob_pattern: str) -> re.Pattern[str]:
    """Compile a CLI --include or --exclude glob pattern."""
    norm = glob_pattern.strip().replace("\\", "/")
    if norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    if norm.endswith("/"):
        norm = norm + "**"
    anchored = "/" in norm and not norm.startswith("**/")
    return re.compile(_glob_to_regex_str(norm, anchored=anchored))


def _is_ignored_by_rules(rel_path: str, is_dir: bool, rules: Sequence[_GitIgnoreRule]) -> bool:
    """Evaluate active .gitignore rules in order, returning True if ignored."""
    ignored = False
    for rule in rules:
        if rule.matches(rel_path, is_dir):
            ignored = not rule.negated
    return ignored


def _read_text_if_valid(path: Path, max_file_bytes: int) -> tuple[str, int, float] | None:
    """Read file as UTF-8/Latin-1 text if within size limits and non-binary."""
    try:
        st = path.stat()
    except OSError:
        return None

    if st.st_size > max_file_bytes:
        return None

    try:
        raw = path.read_bytes()
    except OSError:
        return None

    if is_binary_bytes(raw):
        return None

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            return None

    # Normalize CRLF -> LF for deterministic cross-platform token & AST handling
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return normalized, st.st_size, st.st_mtime


def _count_lines(content: str) -> int:
    if not content:
        return 0
    lines = content.count("\n")
    if not content.endswith("\n"):
        lines += 1
    return lines


def scan_repository(root: str | Path, options: ScanOptions | None = None) -> list[ScannedFile]:
    """Recursively scan root directory (or single file) and return discovered ScannedFiles."""
    opts = options or ScanOptions()
    target = Path(root).resolve()

    if not target.exists():
        raise FileNotFoundError(f"Path does not exist: {root}")

    if target.is_file():
        loaded = _read_text_if_valid(target, opts.max_file_bytes)
        if loaded is None:
            return []
        content, size_bytes, mtime = loaded
        rel = target.name
        return [
            ScannedFile(
                path=target,
                rel_path=rel,
                language=detect_language(rel),
                content=content,
                size_bytes=size_bytes,
                mtime=mtime,
                line_count=_count_lines(content),
            )
        ]

    include_regexes = [_compile_user_glob(g) for g in opts.include_globs if g.strip()]
    exclude_regexes = [_compile_user_glob(g) for g in opts.exclude_globs if g.strip()]

    # Map directory relative POSIX path -> rules loaded up to and including that directory
    inherited_rules_by_dir: dict[str, list[_GitIgnoreRule]] = {}
    scanned: list[ScannedFile] = []

    for current_dir, dirnames, filenames in os.walk(target, topdown=True):
        cur_path = Path(current_dir)
        rel_dir = "" if cur_path == target else cur_path.relative_to(target).as_posix()

        parent_rel = ""
        if rel_dir:
            slash_idx = rel_dir.rfind("/")
            parent_rel = "" if slash_idx == -1 else rel_dir[:slash_idx]

        active_rules = list(inherited_rules_by_dir.get(parent_rel, ())) if rel_dir else []
        if opts.respect_gitignore:
            gitignore_file = cur_path / ".gitignore"
            if gitignore_file.is_file():
                try:
                    gi_text = gitignore_file.read_text(encoding="utf-8", errors="replace")
                    active_rules.extend(_parse_gitignore_lines(gi_text.splitlines(), rel_dir))
                except OSError:
                    pass
        inherited_rules_by_dir[rel_dir] = active_rules

        has_negations = any(r.negated for r in active_rules)

        # Deterministically sort and prune subdirectories
        dirnames.sort()
        kept_dirs: list[str] = []
        for dname in dirnames:
            if dname == ".git":
                continue
            if opts.use_default_excludes and (
                dname in DEFAULT_IGNORE_DIRS or dname.endswith(".egg-info")
            ):
                continue

            child_rel = f"{rel_dir}/{dname}" if rel_dir else dname
            if any(rx.match(child_rel) is not None for rx in exclude_regexes):
                continue

            # Only prune gitignore-matched directories early when no negation rules are active
            # and no child .gitignore might override parent exclusions.
            if (
                opts.respect_gitignore
                and not has_negations
                and _is_ignored_by_rules(child_rel, True, active_rules)
                and not (cur_path / dname / ".gitignore").is_file()
            ):
                continue

            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        filenames.sort()
        for fname in filenames:
            file_rel = f"{rel_dir}/{fname}" if rel_dir else fname
            full_path = cur_path / fname

            if full_path.is_symlink():
                continue

            if include_regexes and not any(rx.match(file_rel) is not None for rx in include_regexes):
                continue

            if any(rx.match(file_rel) is not None for rx in exclude_regexes):
                continue

            if opts.use_default_excludes:
                if fname in DEFAULT_LOCKFILES and not include_regexes:
                    continue
                dot_idx = fname.rfind(".")
                if dot_idx != -1 and fname[dot_idx:].lower() in DEFAULT_BINARY_EXTENSIONS:
                    continue

            if opts.respect_gitignore and _is_ignored_by_rules(file_rel, False, active_rules):
                continue

            loaded = _read_text_if_valid(full_path, opts.max_file_bytes)
            if loaded is None:
                continue

            content, size_bytes, mtime = loaded
            scanned.append(
                ScannedFile(
                    path=full_path,
                    rel_path=file_rel,
                    language=detect_language(file_rel),
                    content=content,
                    size_bytes=size_bytes,
                    mtime=mtime,
                    line_count=_count_lines(content),
                )
            )

    scanned.sort(key=lambda f: f.rel_path)
    return scanned
