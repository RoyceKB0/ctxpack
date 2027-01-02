# Contributing to `ctxpack`

Thank you for helping improve `ctxpack`. This guide covers our zero-dependency engineering contract, local test workflow, instructions for adding language skeletonizers and format compactors, and contract verification with `mcp-doctor` and `apicontract-diff`.

---

## 1. Core Engineering Invariants

1. **Zero Runtime Dependencies (`dependencies = []`)**:
   - `ctxpack` targets Python **3.10+** using **only the Python standard library** (`ast`, `dataclasses`, `hashlib`, `hmac`, `http.server`, `ipaddress`, `json`, `pathlib`, `re`, `subprocess`, `urllib`, `zlib`).
   - Do not add third-party packages to `[project].dependencies` in `pyproject.toml`. `ctxpack` must run instantaneously from source (`PYTHONPATH=src python -m ctxpack`) and inside our composite GitHub Action (`action.yml`) with zero `pip install` latency.
2. **Strict Typing & Determinism**:
   - Begin every module with `from __future__ import annotations`, maintain full PEP 561 typing (`src/ctxpack/py.typed`), normalize repository-relative paths to forward-slash POSIX form, and avoid wall-clock nondeterminism or live external internet calls in unit tests.
3. **Security by Default**:
   - Keep `redact=True` as the default across all packing, diffing, tracing, notebook, cache, HTTP, and MCP code paths.
   - Preserve iterative $O(N)$ bounds on untrusted inputs (`JsonLimits`, `HttpServerLimits`, `HttpFetchLimits`, `McpJsonLimits`).
   - Never interpolate `${{ inputs.* }}` directly inside GitHub Actions `run:` blocks; always bind workflow inputs via `env:`.

---

## 2. Local Development & Test Suite

Clone the repository and run the full test suite with warnings promoted to errors (`-W error`):

```bash
git clone https://github.com/RoyceKB0/ctxpack.git
cd ctxpack

# Linux / macOS (bash / zsh)
PYTHONPATH=src python -W error -m unittest discover -s tests -v
```

On Windows PowerShell:

```powershell
$env:PYTHONPATH = "src"
python -W error -m unittest discover -s tests -v
```

Optional editable install and Studio JavaScript syntax check:

```bash
python -m pip install -e .
node --check docs/app.js
ctxpack audit-secrets .
```

All tests must pass across Python 3.10+ with **zero** `DeprecationWarning`, `ResourceWarning`, or unclosed socket/file handles.

---

## 3. Adding Language Skeletonizers & Format Compactors

`ctxpack` compresses source code and structured artifacts by `70–98%` while preserving signatures, public contracts, and schemas. To add or extend a language skeletonizer:

1. **Register Language Detection (`src/ctxpack/scanner.py`)**:
   - Map the file extension (e.g. `.rs`, `.lean`, `.ipynb`, `.proto`, `.graphql`) in `LANGUAGE_BY_EXTENSION` so `detect_language()` classifies files deterministically.
   - Add the Markdown fence identifier to `_FENCE_TAG_BY_LANGUAGE` in `src/ctxpack/packer.py` and `src/ctxpack/git_ctx.py`.
2. **Implement Structural Extraction**:
   - **Source Languages (`src/ctxpack/skeleton.py`)**: Add an AST walker (for Python) or lexical state-machine signature extractor (for brace/declaration languages) that ignores braces and keywords inside string literals, raw strings, line comments, and block comments.
   - **Structured Data (`src/ctxpack/data_compact.py`)**: Preserve full DDL / header schemas while sampling representative rows within `DataLimits`.
   - **Notebooks, Formal Proofs & IDLs (`src/ctxpack/notebooks.py`)**: Strip non-semantic bloat (such as base64 image payloads in `.ipynb` outputs or tactic proof bodies `:= by ...` collapsed to `:= by sorry` in Lean 4 `.lean` files) while keeping types, theorems, imports, and markdown narrative intact.
   - Wire the language into `supports_skeleton()` and `skeletonize()` in `src/ctxpack/skeleton.py`.
3. **Enforce Skeletonizer Invariants**:
   - Never raise unhandled syntax exceptions on malformed user files; degrade gracefully and return a valid `SkeletonResult`.
   - Ensure `skeleton_tokens <= original_tokens` and confirm `redact_secrets()` masks credentials in skeletonized output.
4. **Add Unit & Integration Coverage (`tests/`)**:
   - Test nested declarations, multi-line signatures, comments/strings containing unbalanced delimiters, malformed inputs, and `--auto-skeleton` budget convergence.

---

## 4. Verifying MCP Tool Schemas (`mcp-doctor`)

Whenever you add or modify tools, resources, or prompts in `src/ctxpack/mcp_server.py` (served over both `ctxpack mcp` stdio and `ctxpack serve` `POST /mcp`), probe the live stdio server with [`mcp-doctor`](https://github.com/RoyceKB0/mcp-doctor) in `--strict` mode:

```bash
# Probe live JSON-RPC 2.0 handshake, stdout framing purity, strict tool schemas & BPE token cost
PYTHONPATH=src npx -y github:RoyceKB0/mcp-doctor probe --strict -- python -m ctxpack mcp --root .
```

If you have a sibling checkout of `mcp-doctor`:

```bash
PYTHONPATH=src node ../mcp-doctor/bin/mcp-doctor.js probe --strict -- python -m ctxpack mcp --root .
```

Every MCP change must finish with **`0` errors and `0` warnings** (root `inputSchema.type == "object"`, every `required` entry defined in `properties`, typed array `items`, clean descriptions, and zero non-JSON-RPC bytes on `stdout`).

---

## 5. Verifying `/openapi.json` Contracts (`apicontract-diff`)

Whenever you update HTTP routes, query parameters, status codes, or component schemas in `src/ctxpack/http_server.py` (`build_openapi_spec()`), verify OpenAPI 3.1.0 contract compatibility with [`apicontract-diff`](https://github.com/RoyceKB0/apicontract-diff):

```bash
# 1. Export the candidate OpenAPI 3.1.0 specification
PYTHONPATH=src python -c "import json; from ctxpack.http_server import build_openapi_spec; print(json.dumps(build_openapi_spec(), indent=2))" > openapi-candidate.json

# 2. Check for unintended breaking SemVer changes against the baseline spec
apicontract-diff compare openapi-baseline.json openapi-candidate.json --fail-on breaking

# 3. Validate live response payloads against internal #/components/schemas/... pointers
PYTHONPATH=src python -c "import json; from ctxpack.http_server import HttpServerLimits; print(json.dumps({'status':'ok','version':'1.5.0','workspace':'.','limits':HttpServerLimits().to_dict()}))" > health-sample.json
apicontract-diff validate openapi-candidate.json health-sample.json --pointer "#/components/schemas/HealthResponse"
```

---

## 6. Pull Request Checklist

- [ ] `PYTHONPATH=src python -W error -m unittest discover -s tests -v` passes 100% with zero warnings.
- [ ] `ctxpack audit-secrets .` reports zero credential findings, and no placeholder markers remain in code or docs.
- [ ] `mcp-doctor probe --strict` passes when `mcp_server.py` is touched; `apicontract-diff` passes when `http_server.py` is touched.
- [ ] `node --check docs/app.js` exits `0` when Context Window Studio assets under `docs/` are touched.
- [ ] Commit messages follow Conventional Commits (`feat:`, `fix:`, `perf:`, `security:`, `docs:`, `test:`).
