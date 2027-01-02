# ctxpack

[![CI](https://github.com/RoyceKB0/ctxpack/actions/workflows/ci.yml/badge.svg)](https://github.com/RoyceKB0/ctxpack/actions/workflows/ci.yml)
[![Live Studio](https://img.shields.io/badge/Live_Workbench-Context_Window_Studio-7c3aed)](https://roycekb0.github.io/ctxpack/)
[![GitHub Action](https://img.shields.io/badge/GitHub_Action-RoyceKB0%2Fctxpack%40v2-2088FF?logo=githubactions&logoColor=white)](action.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![OpenAPI 3.1 + HTTP MCP](https://img.shields.io/badge/HTTP_%26_MCP-OpenAPI_3.1_%7C_10--Tool_MCP-0ea5e9)](src/ctxpack/http_server.py)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero-2ea44f)](pyproject.toml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

**`ctxpack` v2.0.0** is a fast, pure-Python (`>=3.10`, **zero external runtime dependencies**) **Context Window, Intra-File Monolith Hybrid Slicer, Multi-Turn Session Delta, JSON-Limits & MCP/HTTP Engineering Suite** for LLM code reviews, prompt caching, formal verification (Lean 4), literate notebooks (`.ipynb`), root-cause debugging, and autonomous agent pipelines.

> **Interactive Workbench:** Explore squarified token treemaps, an interactive **Monolith Intra-File Hybrid Slicer (`ctxpack symbols`)**, a **5-Turn Session Delta (`ctxpack delta`) & KV-Cache Savings Simulator**, **JSON / Jupyter `.ipynb` / Lean 4 `.lean` Compactor Lab**, BM25 task query ranking, `.ctxpack.toml` & GitHub Action YAML exporters, and live same-origin `ctxpack serve` workspace syncing in the browser:
> **[https://roycekb0.github.io/ctxpack/](https://roycekb0.github.io/ctxpack/)**

---

## Key Capabilities (`v2.0.0`)

1. **Intra-File Monolith Symbol Slicer & Hybrid File Packer (`ctxpack symbols`, `--hybrid`)**:
   - Indexes top-level functions, classes, and methods + builds an **Intra-File Symbol Call Graph** across Python (`ast`) and Brace Languages (`TypeScript`, `JavaScript`, `C#`, `Go`, `Rust`, `Java`, `C++`). Slices 10,000-line / 200-function single-file monoliths by keeping **focal symbols + 1-hop intra-file call-graph neighbors in 100% FULL code** while **skeletonizing the remaining 200 unrelated sibling functions** in original top-to-bottom order (`85–97%` token savings within `--budget`).
2. **Multi-Turn Session Delta Packer (`ctxpack delta`, `--save-manifest`)**:
   - Snapshots SHA-256 content + skeleton hashes on Turn 1 (storing **zero raw code or secrets** on disk) and transmits *only* added, modified, `[DELETED]` tombstone, and 1-hop signature-impacted dependent files on Turns 2..N—saving **90–98% of baseline tokens** across iterative coding sessions.
3. **Content-Addressed Incremental Cache & Live Workspace Watcher (`ctxpack watch`, `--cache`)**:
   - Two-stage `(stat + SHA-256)` cache (`PackCache`) eliminates redundant tokenization, secret scanning, and AST/brace skeletonization across branch switches and live edits, while `ctxpack watch` debounces workspace edits and atomically updates `-o context.md` with zero self-trigger loops.
4. **Polyglot Code, Data, Jupyter Notebook (`.ipynb`) & Lean 4 Proof (`.lean`) Skeletonizers (`70–98%` Compression)**:
   - **Source Code**: Python stdlib `ast` signature extractor + comment/string-immune lexical brace extractors across TypeScript, JavaScript, C#, Go, Rust, Java, Kotlin, Swift, and C/C++.
   - **Lean 4 Formal Mathematics (`.lean`)**: Preserves `import`, `/-- ... -/` docstrings, `@[...]` attributes, `namespace`/`section`, `structure`/`class`/`inductive` fields, and full Unicode `theorem`/`lemma`/`def` type signatures (`∀`, `‖·‖`, `ℝ`, `ℕ`) while collapsing tactic proofs (`:= by ...` $\rightarrow$ `:= by sorry`).
   - **Jupyter Notebooks (`.ipynb`), Protobuf (`.proto`) & GraphQL (`.graphql`)**: Strips 500 KB base64 PNG plots & HTML dumps from `.ipynb` cells into clean `# %% [markdown]` / `# %% [code]` blocks while retaining stdout previews & exception headlines, and compacts wide `.proto` / `.graphql` schemas.
   - **Bounded JSON/JSONL (`ctxpack json`) & Data (`CSV`/`TSV`/`SQL`/`YAML`)**: Iterative $O(N)$ zero-recursion JSON bomb guard (`max_bytes=2MB`, `max_depth=32`, `max_total_nodes=50,000`) + float embedding-vector collapsing (`{"__ctxpack_vector__": "float[1536]", ...}`), `CREATE TABLE`-preserving SQL bulk `INSERT`/`COPY` collapsing, and CSV column-schema inference.
5. **Hardened REST API, OpenAPI 3.1, `ETag`/Gzip/SSE & Streamable HTTP MCP Server (`ctxpack serve`)**:
   - Serves `/health`, `/openapi.json` (**OpenAPI 3.1.0**), `/api/v1/{tree,models,graph,events,bundle,slice,diff,trace,delta,json/compact}`, **`POST /mcp` Streamable HTTP MCP**, and live Context Window Studio—with strong SHA-256 `ETag` / `304 Not Modified` caching, `Accept-Encoding: gzip` compression, bounded `text/event-stream` SSE snapshots, `401`/`403`/`413`/`415`/`422` guards, and Token Bucket `429` `RateLimit-*` headers.
6. **Official Zero-Install Composite GitHub Action (`uses: RoyceKB0/ctxpack@v2` & `@v1`) & 10-Tool MCP Server**:
   - Runs secret scanning, PR surgical diff bundling, and `$GITHUB_STEP_SUMMARY` Token Treemaps & Context Window Fill Gauges with zero `pip install` overhead, plus a sandboxed **10-tool MCP server** (`ctxpack_tree`, `ctxpack_bundle`, `ctxpack_skeleton`, `ctxpack_search`, `ctxpack_audit_secrets`, `ctxpack_slice`, `ctxpack_trace`, `ctxpack_diff`, `ctxpack_delta`, `ctxpack_symbols`).

---

## System Architecture

```mermaid
flowchart LR
    subgraph Inputs["Workspace, Formal Proofs & Remote Sources"]
        CODE["Code + Lean 4 (.lean) + Jupyter (.ipynb) + JSON/SQL/CSV"]
        DIFF["Git Diffs, Stack Traces & Turn-1 Session Manifests"]
        REMOTE["Remote URLs (SSRF-Guarded HTTP Fetch)"]
    end

    subgraph Engine["ctxpack v2.0.0 Zero-Dependency Engine"]
        CACHE["SHA-256 PackCache + O(N) JSON Bomb & Secret Redactor"]
        GRAPH["PageRank Import Graph + Intra-File Symbol Call Graph + Okapi BM25"]
        SKEL["Hybrid Monolith Slicer + AST / Brace / Lean 4 (:= by sorry) / .ipynb"]
        WIN["8K-2M Window Solver + 3-Tier KV-Cache Prefix Sorter"]
    end

    subgraph Surfaces["17-Command CLI, HTTP/SSE, 10-Tool MCP & GitHub Action"]
        BUNDLES["Bundles, Intra-File Hybrid Slices, Turn Deltas & Live Watcher"]
        HTTP["ctxpack serve (OpenAPI 3.1 + ETag/Gzip + SSE + POST /mcp)"]
        MCP["ctxpack mcp (10-Tool JSON-RPC 2.0 Stdio Server)"]
        GHA["GitHub Action (uses: RoyceKB0/ctxpack@v2)"]
        WEB["Context Window Studio (GitHub Pages & Live Sync)"]
    end

    CODE --> CACHE
    DIFF --> CACHE
    REMOTE --> CACHE
    CACHE --> GRAPH
    GRAPH --> SKEL
    SKEL --> WIN
    WIN --> BUNDLES
    WIN --> HTTP
    WIN --> MCP
    WIN --> GHA
    HTTP --> WEB
```

---

## Installation

Requires Python **3.10 or newer** with zero third-party runtime dependencies:

```bash
git clone https://github.com/RoyceKB0/ctxpack.git
cd ctxpack
python -m pip install -e .
```

Or run directly from source without installation via `PYTHONPATH=src python -m ctxpack --help`.

---

## Official GitHub Action (`uses: RoyceKB0/ctxpack@v2`)

Add token profiling, pre-merge secret auditing, and automatic `$GITHUB_STEP_SUMMARY` Context Window Fill Reports to any repository (`@v2` and `@v1` major tags both supported):

```yaml
name: Context & Secret Audit
on: [push, pull_request]

permissions:
  contents: read

jobs:
  ctxpack:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Profile context window & audit secrets
        id: ctx
        uses: RoyceKB0/ctxpack@v2
        with:
          mode: "bundle"          # bundle | diff | tree | audit-secrets
          window: "128k"
          auto-skeleton: "true"
          audit-secrets: "true"
          output-file: "ctxpack-bundle.md"
          write-summary: "true"
```

---

## Quick Start Across All 17 CLI Subcommands

### 0. Intra-File Monolith Hybrid Slicer (`symbols`, `--hybrid`)

```bash
# Keep do_POST + 1-hop intra-file callees/callers in FULL code while skeletonizing 200+ sibling functions <= 8K tokens:
ctxpack symbols src/ctxpack/http_server.py --focus do_POST --hops 1 --budget 8k -o post-slice.md

# Slice a monolith by Okapi BM25 query, inspect its JSON symbol table, or render a Mermaid intra-file call graph:
ctxpack symbols src/ctxpack/http_server.py --query "do_POST json depth" --budget 8k
ctxpack symbols src/ctxpack/http_server.py --list --json
ctxpack symbols src/ctxpack/http_server.py --graph mermaid --focus do_POST -o call-graph.mmd

# Automatically pack oversized monoliths in hybrid mode during repo queries or focal bundles:
ctxpack query "do_POST json depth" . --window 32k --hybrid -o hybrid-query.md
ctxpack bundle . --focus src/ctxpack/http_server.py::do_POST --budget 12k --hybrid -o hybrid-bundle.md
```

### 1–2. Multi-Turn Session Baseline & Incremental Turn Delta (`bundle --save-manifest`, `delta`)

```bash
# Turn 1: Pack 128K baseline with SHA-256 analysis cache and record hashes-only session manifest:
ctxpack bundle . --window 128k --auto-skeleton --smart-rank --kv-cache --repo-map \
  --cache --save-manifest .ctxpack-manifest.json -o turn1-context.md

# Turn 2+: Pack ONLY modified/added/[DELETED] files + 1-hop signature-impacted caller skeletons (~94% fewer tokens):
ctxpack delta --manifest .ctxpack-manifest.json . --window 128k --update-manifest -o turn2-delta.md
```

### 3. Live Cached Workspace Auto-Refresher (`watch`)

```bash
# Continuously watch workspace edits and atomically refresh context.md using SHA-256 PackCache:
ctxpack watch . --window 128k --auto-skeleton --kv-cache --cache -o context.md

# Run a single cached build cycle and emit JSON telemetry:
ctxpack watch . --once --json
```

### 4–6. Window Fill Gauges, BM25 Query Filling & Bounded JSON Compaction (`models`, `query`, `json`)

```bash
ctxpack models .
ctxpack query "etag gzip and session delta" . --window 64k --kv-cache -o query-pack.md
ctxpack json response.json --max-depth 16 --max-items 5 --budget 2k -o compact.json
```

### 7–8. Hardened OpenAPI 3.1 + `ETag`/Gzip/SSE + HTTP MCP Server & SSRF-Safe Fetcher (`serve`, `fetch`)

```bash
# Serve REST API, /openapi.json, ETag/304 + gzip, GET /api/v1/events SSE, POST /api/v1/delta, POST /mcp & Studio:
ctxpack serve . --host 127.0.0.1 --port 8765 --max-body-bytes 1m --max-json-depth 24 --rate-limit 120

# Fetch remote specs/docs/GitHub blobs with DNS-pinned SSRF protection (blocks 127.0.0.1 & 169.254.169.254):
ctxpack fetch https://github.com/RoyceKB0/ctxpack/blob/main/pyproject.toml --budget 8k -o remote.md
```

### 9–16. Slicing, Surgical Diffs, Tracebacks, Multi-Chunk Splits, Graphs, 9-Tool Stdio MCP & Secret Audits

```bash
ctxpack slice src/ctxpack/delta.py --hops 1 --window 64k --auto-skeleton -o slice.md
ctxpack diff . --rev HEAD~1..HEAD --budget 16k -o pr-review.md
pytest 2>&1 | ctxpack trace --stdin --root . --budget 12k -o crash-pack.md
ctxpack split . --window 32k --out-dir ./chunks
ctxpack graph . --format mermaid --focus delta.py -o deps.mmd
ctxpack tree . --top 10
ctxpack audit-secrets .
ctxpack mcp --root .
```

---

## 10-Tool MCP Configuration (Claude Desktop / Cursor / Antigravity)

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

Tools exposed over both `ctxpack mcp` (stdio) and `ctxpack serve` (`POST /mcp`):
`ctxpack_tree`, `ctxpack_bundle`, `ctxpack_skeleton`, `ctxpack_search`, `ctxpack_audit_secrets`, `ctxpack_slice`, `ctxpack_trace`, `ctxpack_diff`, `ctxpack_delta`, and `ctxpack_symbols`.

---

## Python SDK Reference

```python
from ctxpack import (
    PackCache,
    PackOptions,
    ScanOptions,
    build_http_envelope,
    build_manifest_from_files,
    compute_session_delta,
    pack_files,
    scan_repository,
    skeletonize_lean4,
    slice_monolith_file,
)

# 1. Intra-file hybrid slice of a 5,100-line monolith (focal + 1-hop full, siblings skeletonized)
hyb = slice_monolith_file("src/ctxpack/http_server.py", targets=["do_POST"], hops=1, budget=8000)

# 2. Pack repository with content-addressed SHA-256 PackCache & compute Turn-2 delta
cache = PackCache()
files = scan_repository(".", ScanOptions(include_globs=("src/**",)))
turn1 = pack_files(
    files,
    root_name="ctxpack",
    options=PackOptions(budget=64_000, auto_skeleton=True, smart_rank=True, kv_cache_order=True, cache=cache),
)
baseline = build_manifest_from_files(files, pack_result=turn1)
delta = compute_session_delta(files, baseline, root_name="ctxpack")
envelope = build_http_envelope(turn1, provider="anthropic", prompt="Audit cache & delta invariants.")

# 3. Skeletonize a Lean 4 formal theorem proof directly
lean_skel = skeletonize_lean4(
    "theorem add_zero_right (n : Nat) : n + 0 = n := by\n  induction n with\n  | zero => rfl\n  | succ k ih => simp [ih]\n"
)
print(f"Hybrid monolith: {hyb.full_symbol_count} full, {hyb.skeleton_symbol_count} skel ({hyb.compression_ratio*100:.1f}% saved)")
print(f"Cache entries: {len(files)} | Unchanged skipped: {delta.unchanged_count} ({delta.savings_ratio*100:.1f}% saved)")
print("Lean 4 skeleton:", lean_skel.strip())
```

---

## Security, Governance & Testing

- Security architecture & coordinated vulnerability disclosure: [SECURITY.md](SECURITY.md)
- Contributor workflow & zero-dependency contract: [CONTRIBUTING.md](CONTRIBUTING.md)

Run the complete zero-dependency test suite (`625` unit, intra-file symbol slicer, security, HTTP/SSE/ETag/gzip, MCP, Lean 4/Jupyter, GitHub Action, and Studio tests):

```bash
PYTHONPATH=src python -W error -m unittest discover -s tests -v
```

## License

Released under the [Apache License 2.0](LICENSE).
