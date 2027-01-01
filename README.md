# ctxpack

[![CI](https://github.com/RoyceKB0/ctxpack/actions/workflows/ci.yml/badge.svg)](https://github.com/RoyceKB0/ctxpack/actions/workflows/ci.yml)
[![Live Studio](https://img.shields.io/badge/Live_Workbench-Context_Window_Studio-7c3aed)](https://roycekb0.github.io/ctxpack/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![MCP 2024-11-05](https://img.shields.io/badge/MCP-stdio_2024--11--05-0ea5e9)](src/ctxpack/mcp_server.py)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero-2ea44f)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**`ctxpack` v1.0.0** is a fast, pure-Python (`>=3.10`, **zero external runtime dependencies**) **Context Window Engineering Suite** for LLM code reviews, prompt caching, root-cause debugging, and Model Context Protocol (MCP) agent pipelines.

> **Interactive Workbench:** Explore squarified token treemaps, 3-tier KV-cache prefix ordering, N-hop PageRank blast-radius slicing, and live 32K–2M context window fill gauges in the browser (100% offline client-side CSP, or drag-and-drop your own `ctxpack tree --json` / `ctxpack bundle --format json` output):
> **[https://roycekb0.github.io/ctxpack/](https://roycekb0.github.io/ctxpack/)**

---

## Why `ctxpack`?

Naive repository concatenators either overflow context windows, abruptly truncate half the codebase, break prompt-cache prefixes on every edit, or leak `.env` credentials into LLM prompts. `ctxpack` treats the context window as a budgeted systems resource:

1. **Fill Any Window (`8K` to `2M`) Without Overflow**: Pass `--window 128k` or `--model claude-sonnet-4` (with automatic output-token reservation and `--fill-target 0.95`) instead of guessing raw token numbers.
2. **AST & Brace-Aware Signature Skeletonization (`70–87%` Compression)**: Uses Python's stdlib `ast` module for `.py` files and string/comment-immune lexical brace analyzers across TypeScript, JavaScript, C#, Go, Rust, Java, Kotlin, Swift, and C/C++—preserving imports, types, decorators, docstrings, and method signatures while replacing bodies with `...`.
3. **PageRank Smart-Ranking & N-Hop Blast-Radius Slicing (`--smart-rank`, `ctxpack slice`)**: Resolves intra-repository imports across Python, TS/JS, Rust, Go, C#, and C/C++, runs power-iteration PageRank + git commit-churn hotspot scoring, and slices tight N-hop dependency subgraphs around focal files.
4. **3-Tier KV-Cache Prefix Ordering (`--kv-cache`)**: Deterministically orders packed entries into **Tier 0** (immutable manifests & top-level docs) $\rightarrow$ **Tier 1** (stable structural API skeletons) $\rightarrow$ **Tier 2** (active full-source files, with volatile focal edits placed last) to maximize Anthropic, OpenAI, and Gemini prefix KV-cache hit rates across iterative coding turns.
5. **Surgical PR Diff & Crash Traceback Packers (`ctxpack diff`, `ctxpack trace`)**: Extracts only changed diff hunks + complete enclosing AST/brace functions (or `>>>`-annotated crash throw sites across Python, Node/TS, C#/.NET, Go, and Rust logs) fitted strictly to `--budget`.
6. **Zero-Dependency MCP Stdio Server (`ctxpack mcp`)**: Exposes 5 sandboxed workspace context tools, resources, and review/debug prompts over JSON-RPC 2.0 (`2024-11-05` & `Content-Length` auto-framing) with zero stdout noise.
7. **Automatic Secret Redaction (`ctxpack.redactor`)**: Replaces AWS keys, GitHub PATs, OpenAI/Anthropic/Google API keys, Slack tokens/webhooks, PEM private keys, JWTs, and `.env` secrets with `[REDACTED:<KIND>]` across bundles, diffs, traces, chunks, and MCP responses.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Inputs["Workspace & Diagnostic Inputs"]
        R["Repository Files (.gitignore & NUL-byte filtered)"]
        G["Git Diff / PR Patch"]
        T["Stack Trace / Compiler Log"]
        C[".ctxpack.toml / [tool.ctxpack] Profiles"]
    end

    subgraph Engine["ctxpack v1.0.0 Core Engine (Zero Dependencies)"]
        RED["Secret Redactor ([REDACTED:KIND])"]
        GR["Multi-Lang Import Graph + PageRank + Git Hotspots"]
        SK["Python AST & Polyglot Brace Skeletonizer"]
        WIN["Model Window Solver (8K..2M) + 3-Tier KV-Cache Sorter"]
    end

    subgraph Outputs["Deliverables & Agent Interfaces"]
        B["Budget-Fitted Bundles (Markdown / XML / JSON)"]
        CH["Multi-Chunk Splits (Part 1..N + Global Repo Map)"]
        MCP["MCP JSON-RPC 2.0 Stdio Server (5 Tools)"]
        WEB["Context Window Studio (GitHub Pages Treemap)"]
    end

    R --> RED
    G --> RED
    T --> RED
    C --> WIN
    RED --> GR
    GR --> SK
    SK --> WIN
    WIN --> B
    WIN --> CH
    WIN --> MCP
    B --> WEB
```

---

## Installation

Requires Python **3.10 or newer** with zero third-party runtime dependencies:

```bash
git clone https://github.com/RoyceKB0/ctxpack.git
cd ctxpack
python -m pip install -e .
```

Or run directly from a checkout without installing:

```bash
PYTHONPATH=src python -m ctxpack --help
```

---

## Quick Start Across All 10 CLI Commands

### 1. Evaluate Model Context Windows (`ctxpack models`)

See immediately how your repository fits across local `8K–64K`, frontier `128K–200K`, and long-context `1M–2M` models, along with the recommended packing strategy:

```bash
ctxpack models .
```

```text
ctxpack Context Window Fill-Gauge (Repository: 307,971 tokens)

  Model                 Window   Reserve  Context Fill-Gauge           Remaining  Status  Recommended
  ───────────────────────────────────────────────────────────────────────────────────────────────────
  llama-3-8k             8,192     2,048  [████████████████]  >999%            0  ✗ OVER  multi-chunk
  ollama-16k            16,384     4,096  [████████████████]  >999%            0  ✗ OVER  multi-chunk
  qwen-coder-32k        32,768     4,096  [████████████████]  >999%            0  ✗ OVER  multi-chunk
  deepseek-r1-64k       65,536     8,192  [████████████████] 537.1%            0  ✗ OVER  multi-chunk
  gpt-4o               128,000    16,384  [████████████████] 275.9%            0  ✗ OVER  auto-skeleton
  deepseek-v3          131,072     8,192  [████████████████] 250.6%            0  ✗ OVER  auto-skeleton
  claude-sonnet-4      200,000    16,000  [████████████████] 167.4%            0  ✗ OVER  auto-skeleton
  o3                   200,000    32,768  [████████████████] 184.2%            0  ✗ OVER  auto-skeleton
  claude-sonnet-1m   1,000,000    32,000  [█████░░░░░░░░░░░]  31.8%      660,029  ✓ FITS  full
  gemini-2.5-pro     1,048,576    65,536  [█████░░░░░░░░░░░]  31.3%      675,069  ✓ FITS  full
  gemini-2m          2,097,152    65,536  [██░░░░░░░░░░░░░░]  15.2%    1,723,645  ✓ FITS  full
```

### 2. Pack a Repository to Fill a Context Window (`ctxpack bundle`)

```bash
# Fill a 128K window (reserving output headroom) with PageRank smart-ranking,
# adaptive AST skeletonization, architectural repo map, and 3-tier KV-cache ordering:
ctxpack bundle . --window 128k --auto-skeleton --smart-rank --kv-cache --repo-map -o context.md

# Target a named model profile directly and emit Claude-friendly XML:
ctxpack bundle . --model claude-sonnet-4 --auto-skeleton --kv-cache --format xml -o context.xml
```

### 3. N-Hop Dependency Blast-Radius Slicing (`ctxpack slice`)

Pack *only* the target file(s) and their N-hop intra-repository imports & dependents:

```bash
# Inspect the 1-hop dependency blast radius around packer.py:
ctxpack slice packer.py --hops 1 --list

# Bundle the 2-hop blast radius keeping packer.py in full and degrading outer hops as needed:
ctxpack slice src/ctxpack/packer.py --hops 2 --window 64k --auto-skeleton --kv-cache -o slice.md
```

### 4. Surgical Git Diff & PR Review Packer (`ctxpack diff`)

Extracts changed hunks alongside complete enclosing Python `ast` / brace-language functions and sibling file skeletons:

```bash
# Pack uncommitted or staged git changes with enclosing functions fitted to 16K tokens:
ctxpack diff . --staged --budget 16k -o pr-review.md

# Diff a branch range or pipe a unified patch via --stdin:
ctxpack diff . --rev HEAD~1..HEAD --window 64k --format markdown -o commit-review.md
git diff | ctxpack diff . --stdin --budget 12k
```

### 5. Stack Trace & Compiler Diagnostic Root-Cause Packer (`ctxpack trace`)

Parses Python tracebacks, Node.js/V8 stacks, TypeScript `tsc`, C#/.NET & MSBuild `CS*` errors, Go panics, and Rust `cargo` diagnostics (stripping ANSI colors & UTF-8 BOMs), resolves workspace files across container/OS path prefixes, marks crash lines with `>>>`, and redacts secrets from logs:

```bash
pytest 2>&1 | ctxpack trace --stdin --root . --budget 12k -o bug-context.md
ctxpack trace crash.log --root . --format xml -o bug-context.xml
```

### 6. Multi-Chunk Context Window Splitter (`ctxpack split`)

Feed 100% of a massive codebase across `N` directory-coherent chunks (`part-01-of-0N.md`), each carrying a shared `Global File Index & Directory Map` header:

```bash
ctxpack split . --window 32k --out-dir ./chunks
```

### 7. Dependency Centrality, Architectural Map & Mermaid Graph (`ctxpack graph`)

```bash
ctxpack graph . --top 15
ctxpack graph . --format mermaid --focus packer.py -o deps.mmd
ctxpack graph . --format map
```

### 8. Token Footprint Treemap (`ctxpack tree`)

```bash
ctxpack tree . --top 8
ctxpack tree . --json > tree.json  # Drag-and-drop directly into Context Window Studio!
```

### 9. Pre-Commit & CI Secret Auditing (`ctxpack audit-secrets`)

```bash
ctxpack audit-secrets .          # Exits 0 when clean, 1 if secrets are found
ctxpack audit-secrets . --json
```

### 10. Built-In MCP Stdio Server (`ctxpack mcp`)

Start the zero-dependency JSON-RPC 2.0 MCP server (`2024-11-05` & `2025-03-26`):

```bash
ctxpack mcp --root /path/to/repository
```

Add `ctxpack` to **Claude Desktop**, **Cursor**, or **Antigravity** (`mcp.json` / `claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "ctxpack": {
      "command": "ctxpack",
      "args": ["mcp", "--root", "/path/to/your/workspace"]
    }
  }
}
```

Exposed MCP capabilities (verified `0` errors / `0` warnings / `0` stdout noise under `mcp-doctor probe`):
- **Tools**: `ctxpack_tree`, `ctxpack_bundle`, `ctxpack_skeleton`, `ctxpack_search`, `ctxpack_audit_secrets` (all sandboxed against path traversal outside `--root` with automatic secret redaction).
- **Resources**: `ctxpack://profile/summary`, `ctxpack://map/files`.
- **Prompts**: `architecture-review`, `bug-investigation`.

---

## Declarative Project Profiles (`.ctxpack.toml` / `pyproject.toml`)

Configure reusable team presets in `.ctxpack.toml` (or under `[tool.ctxpack]` in `pyproject.toml`):

```toml
# .ctxpack.toml
window = "128k"
auto_skeleton = true
smart_rank = true
kv_cache = true
repo_map = true
exclude = ["docs/**", "**/*.snap"]

[profiles.pr-review]
window = "64k"
format = "xml"

[profiles.api-surface]
skeleton = true
budget = "16k"
include = ["src/**"]
```

Run any profile with:

```bash
ctxpack bundle . --profile pr-review -o review.xml
```

---

## Skeletonization Compression Benchmarks

Measured on `ctxpack`'s core Python modules (`ast`-verified parseable Python output):

| Module | Full Tokens | Skeleton Tokens | Token Reduction |
| :--- | ---: | ---: | ---: |
| `src/ctxpack/cli.py` | 15,429 | 1,682 | **89.1%** |
| `src/ctxpack/skeleton.py` | 9,959 | 1,420 | **85.7%** |
| `src/ctxpack/scanner.py` | 5,129 | 918 | **82.1%** |
| `src/ctxpack/packer.py` | 7,890 | 1,498 | **81.0%** |
| `src/ctxpack/redactor.py` | 3,322 | 796 | **76.0%** |
| `src/ctxpack/tokenizer.py` | 2,382 | 610 | **74.4%** |

---

## Python SDK Reference

Every subsystem in `ctxpack` is strictly typed (`py.typed`) and importable as a clean Python library:

```python
from ctxpack import (
    PackOptions,
    ScanOptions,
    build_dependency_graph,
    compute_window_budget,
    evaluate_window_fill,
    pack_repository,
    pack_trace_from_repo,
    redact_secrets,
    scan_repository,
    skeletonize,
    slice_around,
    split_repository,
)

# 1. Compute safe input budget for a 128K model window and pack with PageRank + KV-cache tiers
budget = compute_window_budget(model="gpt-4o", fill_target=0.95)
bundle = pack_repository(
    ".",
    PackOptions(
        budget=budget,
        auto_skeleton=True,
        smart_rank=True,
        kv_cache_order=True,
        include_repo_map=True,
        scan_options=ScanOptions(exclude_globs=("docs/**",)),
    ),
)
print(f"Packed {len(bundle.entries)} files ({bundle.full_count} full, {bundle.skeleton_count} skeleton)")

# 2. Build multi-language import graph & slice 1-hop blast radius around packer.py
files = scan_repository(".", ScanOptions(include_globs=("src/**",)))
graph = build_dependency_graph(files)
blast_radius = slice_around(graph, ["packer.py"], hops=1)
print("Top central module:", graph.top_central(1)[0].rel_path, "Slice count:", len(blast_radius))

# 3. Pack a root-cause crash debug bundle from a traceback
tb = 'Traceback (most recent call last):\n  File "src/ctxpack/packer.py", line 120, in pack_files\nValueError: bad budget\n'
debug_pack = pack_trace_from_repo(tb, ".", budget=4000)
print("Matched crash files:", [m.rel_path for m in debug_pack.matched_files])

# 4. Split repository into self-contained 32K chunks & evaluate window fill gauges
chunks = split_repository(".", chunk_budget=32_000, scan_options=ScanOptions(include_globs=("src/**",)))
reports = evaluate_window_fill(bundle.original_repo_tokens)
sample_env = "DATABASE_PASSWORD=" + "Pr0d_Vault_Secret_99!"
clean = redact_secrets(sample_env, file_path=".env")
skel = skeletonize(files[0].content, file_path=files[0].rel_path)
print(f"Chunks: {chunks.chunk_count} | Models evaluated: {len(reports)} | Redactions: {clean.total_count}")
```

---

## Development & Testing

Run the complete zero-dependency test suite (`245+` unit & integration tests across all 10 subsystems and Web Studio assets):

```bash
PYTHONPATH=src python -W error -m unittest discover -s tests -v
```

## License

Released under the [MIT License](LICENSE).
