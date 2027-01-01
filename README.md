# ctxpack

[![CI](https://github.com/RoyceKB0/ctxpack/actions/workflows/ci.yml/badge.svg)](https://github.com/RoyceKB0/ctxpack/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero-2ea44f)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**`ctxpack`** is a fast, pure-Python (`>=3.10`, **zero external runtime dependencies**) codebase context packer, AST signature skeletonizer, automatic secret redactor, and token-budget profiler CLI & library built for LLM code reviews, prompt engineering, and autonomous agent pipelines.

Instead of blindly concatenating repositories until they overflow context windows—or abruptly truncating half the codebase—`ctxpack` profiles token distribution, strips secrets before they leave your machine, and progressively degrades lower-priority files into structural API skeletons (`--auto-skeleton`) so an entire repository fits cleanly inside an exact token budget.

---

## Key Capabilities

- **Gitignore-Aware Repository Scanner (`ctxpack.scanner`)**: Recursively walks repositories honoring root and nested `.gitignore` rules (wildcards, anchored paths, directory rules, and `!` negations), skips binary/NUL-byte payloads and lockfiles (`package-lock.json`, `poetry.lock`, `Cargo.lock`, `uv.lock`, etc.), and supports repeatable `--include` / `--exclude` globs.
- **Calibrated BPE Token Profiler (`ctxpack.tokenizer`)**: Heuristic subword + byte-density estimator calibrated separately for source code (snake_case/camelCase identifier splitting, punctuation density, indentation runs) versus natural-language prose, aggregated per file, directory, and language.
- **Structural Signature Skeletonizer (`ctxpack.skeleton`)**: Compresses source files by **70–87%** while keeping full API clarity:
  - **Python (`.py`, `.pyi`)**: Powered by Python's stdlib `ast` module—preserving module/class/function docstrings, imports, `TYPE_CHECKING` blocks, constants, decorators, class hierarchies, and full PEP 484/604/695 typed signatures while replacing method bodies with `...` (always emitting valid, parseable Python).
  - **Multi-Language Brace Extractor**: Lexical string/comment-immune brace analyzer for **TypeScript / JavaScript** (`.ts`, `.tsx`, `.js`, `.jsx`), **C#** (`.cs`), **Go** (`.go`), **Rust** (`.rs`, including lifetimes `'a` and raw strings `r#"..."#`), **Java**, **Kotlin**, **Swift**, and **C / C++**.
- **Adaptive Token-Budget Fitting (`--auto-skeleton`)**: Scores files by architectural priority (`README`, project manifests, CLI/service entrypoints, core `src/` modules, and `mtime` recency). Includes top-priority files in full fidelity and automatically degrades lower-priority modules and tests to structural skeletons to maximize repository coverage under `--budget`.
- **Automatic Secret Redaction & Pre-Commit Auditing (`ctxpack.redactor`)**: Detects and replaces AWS access keys (`AKIA...`, `ASIA...`), GitHub classic & fine-grained PATs (`ghp_...`, `github_pat_...`), OpenAI (`sk-...`), Anthropic (`sk-ant-...`), and Google (`AIza...`) API keys, Slack bot tokens & webhooks, multi-line PEM private keys, JWT bearer strings, and `.env` credential assignments with `[REDACTED:<KIND>]`.

---

## Packing Pipeline Architecture

```mermaid
flowchart LR
    A["Repository Root"] --> B["Scanner (.gitignore, NUL-byte & lockfile filter)"]
    B --> C["Secret Redactor ([REDACTED:KIND] + audit count)"]
    C --> D["Priority Scorer (Entrypoints, README & mtime recency)"]
    D --> E{"Fits --budget?"}
    E -->|"Yes"| F["Include Full Source"]
    E -->|"--auto-skeleton"| G["AST / Brace Skeletonizer (70-87% compression)"]
    F --> H["Formatter (Markdown, XML, or JSON Bundle)"]
    G --> H
```

---

## Installation

`ctxpack` requires only Python **3.10 or newer** and uses zero third-party packages.

```bash
git clone https://github.com/RoyceKB0/ctxpack.git
cd ctxpack
python -m pip install -e .
```

You can also invoke `ctxpack` directly from source without installing via `PYTHONPATH=src python -m ctxpack`.

---

## Quick Start

### 1. Profile Repository Token Footprint (`ctxpack tree`)

```bash
ctxpack tree . --top 8
```

```text
ctxpack token treemap: ctxpack
Total: 46,010 tokens | 20 files | 4,298 lines | 141.1 KB

By Directory:
  src/ctxpack        █████████████████░░░░░░░    32,329 tok  ( 70.3%)  [  9 files]
  tests              ██████░░░░░░░░░░░░░░░░░░    12,444 tok  ( 27.0%)  [  6 files]
  .                  ░░░░░░░░░░░░░░░░░░░░░░░░       878 tok  (  1.9%)  [  4 files]
  .github/workflows  ░░░░░░░░░░░░░░░░░░░░░░░░       359 tok  (  0.8%)  [  1 file ]

By Language:
  Python          ███████████████████████░    44,773 tok  ( 97.3%)  [ 14 files]
  TOML            ░░░░░░░░░░░░░░░░░░░░░░░░       488 tok  (  1.1%)  [  1 file ]
  YAML            ░░░░░░░░░░░░░░░░░░░░░░░░       359 tok  (  0.8%)  [  1 file ]
  Text            ░░░░░░░░░░░░░░░░░░░░░░░░       261 tok  (  0.6%)  [  2 files]
  GitIgnore       ░░░░░░░░░░░░░░░░░░░░░░░░        97 tok  (  0.2%)  [  1 file ]
  Markdown        ░░░░░░░░░░░░░░░░░░░░░░░░        32 tok  (  0.1%)  [  1 file ]

Top Files (up to 8):
  src/ctxpack/skeleton.py       ████░░░░░░░░░░░░░░░░     9,959 tok  ( 21.6%)  [Python]
  src/ctxpack/packer.py         ███░░░░░░░░░░░░░░░░░     6,806 tok  ( 14.8%)  [Python]
  src/ctxpack/scanner.py        ██░░░░░░░░░░░░░░░░░░     5,129 tok  ( 11.1%)  [Python]
  src/ctxpack/cli.py            ██░░░░░░░░░░░░░░░░░░     4,224 tok  (  9.2%)  [Python]
  tests/test_packer_and_cli.py  ██░░░░░░░░░░░░░░░░░░     3,607 tok  (  7.8%)  [Python]
  src/ctxpack/redactor.py       █░░░░░░░░░░░░░░░░░░░     3,322 tok  (  7.2%)  [Python]
  tests/test_skeleton.py        █░░░░░░░░░░░░░░░░░░░     3,051 tok  (  6.6%)  [Python]
  src/ctxpack/tokenizer.py      █░░░░░░░░░░░░░░░░░░░     2,382 tok  (  5.2%)  [Python]
```

### 2. Pack a Repository Within a Strict Token Budget (`ctxpack bundle`)

```bash
# Keep README, entrypoints, and recent edits in full; skeletonize remaining modules to fit 8,000 tokens
ctxpack bundle . --budget 8000 --auto-skeleton -o context.md

# Emit Claude-friendly XML with full signature skeletonization across Python/TS/Go/Rust/C#
ctxpack bundle . --skeleton --format xml -o context.xml

# Filter to specific source paths and emit structured JSON metadata
ctxpack bundle . --include "src/**" --exclude "**/__pycache__/**" --format json -o context.json
```

### 3. Scan for Leaked Credentials in CI or Pre-Commit (`ctxpack audit-secrets`)

```bash
ctxpack audit-secrets .
```

Exits with status code `0` when clean and `1` when potential secrets are detected—reporting `file:line:column`, `[KIND]`, and a non-leaking masked preview:

```text
Detected 2 potential secret(s) across 14 scanned files:
  .env.local:3:19  [GITHUB_TOKEN]  ghp_...(GITHUB_TOKEN)
  src/config.py:12:14  [AWS_KEY]  AKIA...(AWS_KEY)
```

---

## Skeletonization Compression Benchmarks

Measured directly on `ctxpack`'s own `src/ctxpack/` modules using `ctxpack.skeleton.skeletonize`:

| Source Module | Lines | Full Tokens | Skeleton Tokens | Token Reduction |
| :--- | ---: | ---: | ---: | ---: |
| `src/ctxpack/cli.py` | 441 | 4,224 | 520 | **87.7%** |
| `src/ctxpack/skeleton.py` | 886 | 9,959 | 1,420 | **85.7%** |
| `src/ctxpack/scanner.py` | 572 | 5,129 | 918 | **82.1%** |
| `src/ctxpack/packer.py` | 652 | 6,806 | 1,311 | **80.7%** |
| `src/ctxpack/redactor.py` | 337 | 3,322 | 796 | **76.0%** |
| `src/ctxpack/tokenizer.py` | 241 | 2,382 | 610 | **74.4%** |
| `src/ctxpack/__init__.py` | 76 | 450 | 199 | **55.8%** |
| **Total (`src/ctxpack/*.py`)** | **3,205** | **32,272** | **5,774** | **82.1%** |

### Example: Before vs. After Skeletonization

**Original Python (`148` tokens):**

```python
@dataclass(slots=True)
class TokenBucket:
    """Rate limiter state for burst-capable request throttling."""

    rate: float
    burst: int = 10

    def try_consume(self, permits: int = 1, *, now: float | None = None) -> bool:
        """Attempt to consume permits from the active bucket."""
        if permits <= 0:
            raise ValueError("permits must be positive")
        timestamp = time.monotonic() if now is None else now
        elapsed = max(0.0, timestamp - self._last_refill)
        self._tokens = min(float(self.burst), self._tokens + elapsed * self.rate)
        self._last_refill = timestamp
        if self._tokens >= permits:
            self._tokens -= permits
            return True
        return False
```

**Skeletonized Output (`46` tokens — 68.9% smaller, 100% valid Python AST):**

```python
@dataclass(slots=True)
class TokenBucket:
    """Rate limiter state for burst-capable request throttling."""
    rate: float
    burst: int = 10
    def try_consume(self, permits: int = 1, *, now: float | None = None) -> bool:
        """Attempt to consume permits from the active bucket."""
        ...
```

---

## CLI Reference

### `ctxpack tree [path]`

| Flag | Description |
| :--- | :--- |
| `--top N` | Maximum entries displayed per directory, language, and file chart (default: `20`). |
| `--json` | Output structured JSON profile instead of horizontal bar charts. |
| `--ascii` | Force pure-ASCII `#` and `.` bars (auto-selected on non-UTF-8 consoles). |
| `--include GLOB` | Include only files matching glob pattern (repeatable). |
| `--exclude GLOB` | Exclude files or directories matching glob pattern (repeatable). |
| `--no-gitignore` | Disable `.gitignore` rule filtering. |

### `ctxpack bundle [path]`

| Flag | Description |
| :--- | :--- |
| `--budget TOKENS` | Maximum estimated BPE token budget for the rendered bundle output. |
| `--skeleton` | Skeletonize all supported code files to structural API signatures. |
| `--auto-skeleton` | Include high-priority files in full and degrade remaining files to skeletons within `--budget`. |
| `--format {markdown,xml,json}` | Output document format (default: `markdown`). |
| `--no-redact` | Disable automatic secret redaction (redaction is **enabled by default**). |
| `-o, --output FILE` | Write bundle to `FILE` and print pack telemetry summary to `stderr`. |
| `--include GLOB` | Include only files matching glob pattern (repeatable). |
| `--exclude GLOB` | Exclude files or directories matching glob pattern (repeatable). |
| `--no-gitignore` | Disable `.gitignore` rule filtering. |

### `ctxpack audit-secrets [path]`

| Flag | Description |
| :--- | :--- |
| `--json` | Output structured JSON report containing file, line, column, kind, and masked preview. |
| `--include GLOB` | Include only files matching glob pattern (repeatable). |
| `--exclude GLOB` | Exclude files or directories matching glob pattern (repeatable). |
| `--no-gitignore` | Disable `.gitignore` rule filtering. |

**Exit Codes:**
- `0`: Command succeeded (or zero secrets found during `audit-secrets`).
- `1`: One or more secrets detected by `ctxpack audit-secrets`.
- `2`: Invalid CLI arguments or target path does not exist.

---

## Python Library API

Every capability in `ctxpack` is typed (`py.typed`) and usable programmatically:

```python
from ctxpack import (
    PackOptions,
    ScanOptions,
    pack_repository,
    profile_files,
    redact_secrets,
    scan_repository,
    skeletonize,
)

# 1. Pack a repository into XML within an 8,000-token budget
bundle = pack_repository(
    ".",
    PackOptions(
        budget=8000,
        auto_skeleton=True,
        output_format="xml",
        redact=True,
        scan_options=ScanOptions(exclude_globs=("docs/**",)),
    ),
)
print(f"Packed {len(bundle.entries)} files ({bundle.full_count} full, {bundle.skeleton_count} skeleton)")
print(f"Rendered tokens: {bundle.total_tokens} | Redactions: {bundle.redaction_count}")

# 2. Skeletonize source code directly in memory
skel = skeletonize(open("src/ctxpack/packer.py", encoding="utf-8").read(), file_path="packer.py")
print(f"Saved {skel.saved_tokens} tokens ({skel.compression_ratio * 100:.1f}%)")

# 3. Scan & profile token usage across files
files = scan_repository(".")
profile = profile_files(files)
for lang in profile.per_language:
    print(f"{lang.name}: {lang.tokens:,} tokens ({lang.share * 100:.1f}%)")

# 4. Redact secrets from arbitrary strings
sample_env = "DATABASE_PASSWORD=" + "Pr0d_Vault_Secret_99!"
clean = redact_secrets(sample_env, file_path=".env")
print(clean.text, clean.counts_by_kind)
```

---

## Development & Testing

Run the full zero-dependency `unittest` suite locally:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## License

Released under the [MIT License](LICENSE).
