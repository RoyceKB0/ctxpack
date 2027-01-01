# ctxpack

[![CI](https://github.com/RoyceKB0/ctxpack/actions/workflows/ci.yml/badge.svg)](https://github.com/RoyceKB0/ctxpack/actions/workflows/ci.yml)
[![Live Studio](https://img.shields.io/badge/Live_Workbench-Context_Window_Studio-7c3aed)](https://roycekb0.github.io/ctxpack/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![OpenAPI 3.1 + HTTP MCP](https://img.shields.io/badge/HTTP_%26_MCP-OpenAPI_3.1_%7C_Streamable_MCP-0ea5e9)](src/ctxpack/http_server.py)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero-2ea44f)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**`ctxpack` v1.2.0** is a fast, pure-Python (`>=3.10`, **zero external runtime dependencies**) **Context Window, JSON-Limits & MCP/HTTP Engineering Suite** for LLM code reviews, prompt caching, root-cause debugging, and autonomous agent servers.

> **Interactive Workbench:** Explore squarified token treemaps, 3-tier KV-cache prefix ordering, BM25 task query ranking, an interactive **JSON Safety Limits & Float-Vector Compactor Lab**, Anthropic/OpenAI/Gemini HTTP envelope export, and live same-origin `ctxpack serve` workspace syncing in the browser:
> **[https://roycekb0.github.io/ctxpack/](https://roycekb0.github.io/ctxpack/)**

---

## Key Capabilities (`v1.2.0`)

1. **Fill Any Context Window (`8K` to `2M`) + BM25 Task Query Ranking (`ctxpack bundle`, `ctxpack query`)**:
   - Pass `--window 128k` or `--model claude-sonnet-4` (with output-token reservation & `--fill-target 0.95`), or fill the window around a natural-language task via **Okapi BM25 + camelCase/snake_case subword + 1-hop dependency graph propagation** (`ctxpack query "json depth limit in HttpServer"`).
2. **AST Code Skeletonizer + Bounded JSON / CSV / SQL / YAML Compactor (`70–98%` Compression)**:
   - **Code**: Python stdlib `ast` signature extractor + string/comment-immune lexical brace extractors across TypeScript, JavaScript, C#, Go, Rust, Java, Kotlin, Swift, and C/C++.
   - **JSON & JSONL (`ctxpack json`)**: Iterative zero-recursion byte/depth/node validator (`max_bytes=2MB`, `max_depth=32`, `max_total_nodes=50,000` — blocks 5,000-deep `[[[[` bombs in $O(N)$ without `RecursionError`) + schema-preserving compactor collapsing float embedding vectors (`{"__ctxpack_vector__": "float[1536]", ...}`), sampling heterogeneous arrays with inferred `item_schema`, retaining OpenAPI priority keys, and redacting credentials.
   - **Structured Data (`ctxpack.data_compact`)**: Automatic `--skeleton` / `--auto-skeleton` compaction for `.csv`/`.tsv` (column type & non-null schema inference + head/tail rows), `.sql` dumps (100% `CREATE TABLE` DDL preserved while collapsing bulk `INSERT` & PostgreSQL `COPY` rows), and `.yaml` long sequences.
3. **Hardened REST API, OpenAPI 3.1 & Streamable HTTP MCP Server (`ctxpack serve`)**:
   - Local multi-threaded server providing `GET /health`, `GET /openapi.json` (**OpenAPI 3.1.0**), `/api/v1/{tree,models,graph,bundle,slice,diff,trace,json/compact}`, **`POST /mcp` Streamable HTTP MCP**, and same-origin static hosting for Context Window Studio—hardened with `413` body caps, `414`/`431` URI/header caps, `415` media-type checks, `422` iterative JSON bomb protection, `403` path-traversal sandboxing, `401` `hmac.compare_digest` Bearer auth, and per-IP Token Bucket `429` rate limiting (`RateLimit-*` + `Retry-After` headers).
4. **SSRF-Hardened Remote HTTP Context Fetcher (`ctxpack fetch`, `--include-url`)**:
   - Streams remote OpenAPI specs, docs, and GitHub `/blob/` URLs (auto-normalized to `raw.githubusercontent.com`) with 16 KB chunked `max_response_bytes` + gzip/deflate decompression-bomb cutoffs, HTML-to-Markdown extraction, DNS-pinned SSRF blocking of loopback/RFC1918/link-local cloud metadata (`169.254.169.254`) and IPv4-mapped IPv6 addresses, and cross-origin redirect `Authorization` header stripping.
5. **3-Tier KV-Cache Prefix Ordering & LLM HTTP API Envelopes (`--kv-cache`, `--envelope`)**:
   - Orders entries into **Tier 0** (immutable manifests/docs) $\rightarrow$ **Tier 1** (stable skeletons) $\rightarrow$ **Tier 2** (active full files) and emits byte-validated **Anthropic** (`/v1/messages` splitting Block 1 `cache_control: {"type": "ephemeral"}` prefix from Block 2 active suffix), **OpenAI** (`/v1/chat/completions`), and **Gemini** (`generateContent`) HTTP JSON payloads or shell-safe `curl` commands.
6. **8-Tool Stdio & HTTP MCP Server (`ctxpack mcp`) + Automatic Secret Redaction (`ctxpack audit-secrets`)**:
   - Exposes `ctxpack_tree`, `ctxpack_bundle`, `ctxpack_skeleton`, `ctxpack_search`, `ctxpack_audit_secrets`, `ctxpack_slice`, `ctxpack_trace`, and `ctxpack_diff` with 4 MB frame & 32-depth JSON-RPC guards and `[REDACTED:<KIND>]` masking across AWS, GitHub, OpenAI, Anthropic, Google, Slack, PEM, JWT, URL query tokens, and `.env` secrets.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Sources["Local & Remote Inputs"]
        REPO["Workspace Files (Code + JSON/CSV/SQL/YAML)"]
        GIT["Git Diffs & Stack Traces"]
        HTTP_IN["Remote URLs (SSRF-Guarded HTTP Fetch)"]
    end

    subgraph Core["ctxpack v1.2.0 Zero-Dependency Engine"]
        GUARD["Iterative JSON Depth/Byte Guard + Secret Redactor"]
        RANK["PageRank Import Graph + Okapi BM25 Query Ranker"]
        COMP["AST/Brace Skeletonizer + Float-Vector/SQL/CSV Compactor"]
        KV["8K-2M Window Solver + 3-Tier KV-Cache Prefix Sorter"]
    end

    subgraph Delivery["14-Command CLI, HTTP/OpenAPI & MCP Surfaces"]
        BUNDLE["Bundles & Multi-Chunk Splits (MD / XML / JSON)"]
        ENV["LLM HTTP Envelopes (Anthropic cache_control / OpenAI / Gemini)"]
        SERVE["ctxpack serve (REST + OpenAPI 3.1 + POST /mcp + RateLimit)"]
        STDIO["ctxpack mcp (8-Tool JSON-RPC 2.0 Stdio Server)"]
        STUDIO["Context Window Studio (Live Sync & Offline GitHub Pages)"]
    end

    REPO --> GUARD
    GIT --> GUARD
    HTTP_IN --> GUARD
    GUARD --> RANK
    RANK --> COMP
    COMP --> KV
    KV --> BUNDLE
    KV --> ENV
    KV --> SERVE
    KV --> STDIO
    SERVE --> STUDIO
```

---

## Installation

Requires Python **3.10 or newer** with zero third-party runtime dependencies:

```bash
git clone https://github.com/RoyceKB0/ctxpack.git
cd ctxpack
python -m pip install -e .
```

Or invoke directly from source via `PYTHONPATH=src python -m ctxpack --help`.

---

## Quick Start Across All 14 CLI Subcommands

### 1–2. Window Fill Gauges & Smart Context Packing (`models`, `bundle`)

```bash
# Evaluate repository footprint across 8K..2M model windows:
ctxpack models .

# Pack for a 128K window with PageRank smart-ranking, AST + JSON/SQL/CSV auto-skeletons, and KV-cache tiers:
ctxpack bundle . --window 128k --auto-skeleton --smart-rank --kv-cache --repo-map -o context.md

# Merge a remote OpenAPI spec into the bundle and emit an Anthropic prompt-cached HTTP JSON envelope:
ctxpack bundle . --window 200k --auto-skeleton --kv-cache \
  --include-url https://example.com/openapi.json \
  --envelope anthropic --prompt "Audit auth & rate-limit boundaries" -o anthropic_req.json
```

### 3. BM25 + 1-Hop Graph Task Query Filler (`query`)

```bash
# Rank matching modules & symbols via Okapi BM25 + 1-hop dependency graph propagation:
ctxpack query "json depth limit in HttpServer" . --list

# Fill a 64K context window around top BM25 hits (full source) + skeletonized graph neighbors:
ctxpack query "json depth limit in HttpServer" . --window 64k --kv-cache -o query-pack.md
```

### 4. Bounded JSON Safety Validator & Schema Compactor (`json`)

```bash
# Collapse 1,536-float embedding vectors, sample long arrays with inferred item_schema, and fit 2K tokens:
ctxpack json response.json --max-depth 16 --max-items 5 --budget 2k -o compact.json

# Pipe JSON Lines (.jsonl) with token-savings telemetry:
cat events.jsonl | ctxpack json --stdin --jsonl --stats
```

### 5. SSRF-Hardened Remote HTTP Context Fetcher (`fetch`)

```bash
# Fetch & pack GitHub source blobs, HTML docs (converted to Markdown), or JSON APIs (blocks 127.0.0.1 & 169.254.169.254 by default):
ctxpack fetch https://github.com/RoyceKB0/ctxpack/blob/main/pyproject.toml --budget 8k -o remote.md
```

### 6. Hardened REST API, OpenAPI 3.1 & Streamable HTTP MCP Server (`serve`)

```bash
# Serve REST endpoints, /openapi.json, Streamable HTTP MCP (POST /mcp), and live Context Window Studio:
ctxpack serve . --host 127.0.0.1 --port 8765 --max-body-bytes 1m --max-json-depth 24 --rate-limit 120
```

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/health` | `GET` | Service health, version, workspace root, and active byte/depth/rate limits. |
| `/openapi.json` | `GET` | Complete **OpenAPI 3.1.0** schema for contract validation & client codegen. |
| `/api/v1/tree`, `/models`, `/graph` | `GET` | JSON token treemap, model fill-gauge reports, and PageRank/Mermaid graph. |
| `/api/v1/bundle`, `/slice`, `/diff`, `/trace` | `POST` | Budget-fitted workspace, blast-radius, git diff, and traceback bundles. |
| `/api/v1/json/compact` | `POST` | Bounded JSON validation (`413`/`422`) and schema-preserving token compaction. |
| `/mcp` (`/api/v1/mcp`) | `POST` | **Streamable HTTP MCP** JSON-RPC 2.0 endpoint (`200` response / `202` notification). |
| `/` (`/index.html`, `/app.js`) | `GET` | Interactive Context Window Studio connected live to the workspace. |

### 7–14. Slicing, Surgical Diffs, Tracebacks, Multi-Chunk Splits, Graphs, Stdio MCP & Secret Audits

```bash
ctxpack slice src/ctxpack/http_server.py --hops 1 --window 64k --auto-skeleton -o slice.md
ctxpack diff . --rev HEAD~1..HEAD --budget 16k -o pr-review.md
pytest 2>&1 | ctxpack trace --stdin --root . --budget 12k -o crash-pack.md
ctxpack split . --window 32k --out-dir ./chunks
ctxpack graph . --format mermaid --focus http_server.py -o deps.mmd
ctxpack tree . --top 10
ctxpack audit-secrets .
ctxpack mcp --root .
```

---

## MCP Configuration (8 Sandboxed Workspace Tools)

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
`ctxpack_tree`, `ctxpack_bundle`, `ctxpack_skeleton`, `ctxpack_search`, `ctxpack_audit_secrets`, `ctxpack_slice`, `ctxpack_trace`, and `ctxpack_diff`—guarded by `McpJsonLimits(max_frame_bytes=4_194_304, max_json_depth=32)`.

---

## Declarative Configuration (`.ctxpack.toml` / `pyproject.toml`)

```toml
window = "128k"
auto_skeleton = true
smart_rank = true
kv_cache = true
repo_map = true

[json_limits]
max_bytes = "2m"
max_depth = 24
max_items = 8
max_keys = 80
collapse_numeric_vectors = true

[http]
host = "127.0.0.1"
port = 8765
max_body_bytes = "1m"
rate_limit = 120
allow_private_net = false

[profiles.pr-review]
window = "64k"
format = "xml"
```

---

## Python SDK Reference

```python
from ctxpack import (
    JsonLimits,
    PackOptions,
    ScanOptions,
    build_http_envelope,
    compact_json_text,
    compute_window_budget,
    pack_repository,
    query_repository,
)

# 1. BM25 + 1-hop dependency graph context window fill
query_pack, hits = query_repository(
    "json depth limit and token bucket rate limiter",
    ".",
    window="64k",
    kv_cache_order=True,
    scan_options=ScanOptions(include_globs=("src/**",)),
)
print(f"Top BM25 hit: {hits[0].rel_path} (score={hits[0].score:.2f}) | Packed: {len(query_pack.entries)} files")

# 2. Build an Anthropic prompt-cached HTTP API request envelope
envelope = build_http_envelope(
    query_pack,
    provider="anthropic",
    prompt="Review request body, JSON depth, and rate-limit enforcement.",
)
print("Anthropic Block 1 cache_control:", envelope["messages"][0]["content"][0]["cache_control"])

# 3. Validate & compact bloated JSON with float-vector collapsing
raw_json = '{"embedding": [' + ", ".join("0.0125" for _ in range(64)) + '], "ok": true}'
compacted = compact_json_text(raw_json, limits=JsonLimits(max_depth=16, vector_min_len=16))
budget = compute_window_budget(model="gpt-4o")
bundle = pack_repository(".", PackOptions(budget=budget, auto_skeleton=True, smart_rank=True))
print(f"JSON saved {compacted.saved_tokens} tokens | Repo bundle: {bundle.total_tokens} tokens")
```

---

## Development & Testing

Run the full zero-dependency test suite (`420+` unit, security, HTTP, MCP, and Studio integration tests):

```bash
PYTHONPATH=src python -W error -m unittest discover -s tests -v
```

## License

Released under the [MIT License](LICENSE).
