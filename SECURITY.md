# Security Policy & Hardening Architecture

`ctxpack` processes untrusted source repositories, arbitrary JSON/data payloads, git diffs, stack traces, and remote HTTP endpoints before feeding LLM context windows and MCP agents. Security boundaries are enforced directly in the zero-dependency Python standard-library core rather than delegated to external proxies.

---

## Supported Versions

| Version | Supported | Python Runtime | Notes |
| :--- | :--- | :--- | :--- |
| `1.5.x` | Yes | Python `>= 3.10` | Active security updates across CLI, HTTP, MCP, Fetcher, and GitHub Action |
| `< 1.5.0` | No | Python `>= 3.10` | Upgrade to `v1.5.0` or pin `uses: RoyceKB0/ctxpack@v1` |

---

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities (such as SSRF bypasses, path-traversal escapes, credential-redaction misses, denial-of-service payloads, or GitHub Actions injection vectors).

1. **Preferred Channel — GitHub Private Vulnerability Reporting**:
   Submit a confidential advisory at **[https://github.com/RoyceKB0/ctxpack/security/advisories/new](https://github.com/RoyceKB0/ctxpack/security/advisories/new)**.
2. **What to Include**:
   - Affected surface (`ctxpack json`, `ctxpack fetch`, `ctxpack serve`, `ctxpack mcp`, `ctxpack.redactor`, or `action.yml`).
   - Minimal deterministic reproduction payload or command (Python version, OS, flags).
   - Impact assessment (confidentiality, workspace boundary escape, or resource exhaustion).
3. **Disclosure & Remediation Timeline**:
   - **Acknowledgment**: Within **48 hours** of submission.
   - **Triage & Severity Classification**: Within **5 business days**.
   - **Fix & Coordinated Release**: Critical and high-severity fixes target a patched release within **7–14 days**, with reporter credit in the GitHub Security Advisory unless anonymity is requested.

Good-faith security research conducted against local `ctxpack` instances without disrupting third-party infrastructure is explicitly authorized.

---

## Built-In Defense-in-Depth Architecture

### 1. $O(N)$ Non-Recursive JSON Bomb Protection (`ctxpack.json_limits`)

Standard recursive JSON validators and AST walks remain vulnerable to deeply nested bracket payloads (`[` $\times 5000$) that trigger Python `RecursionError` crashes or quadratic memory spikes. `ctxpack` validates every untrusted JSON and JSONL payload through an **iterative, zero-recursion lexical scanner** before full object materialization:

- **`max_bytes` (`2,097,152` bytes / 2 MB default)**: Enforced upfront on UTF-8 byte length before token scanning (`HTTP 413 Content Too Large` / CLI exit `2`).
- **`max_depth` (`32` levels default; `24` in `ctxpack serve`)**: Tracked via an explicit iterative bracket stack (`[` / `{`) immune to escaped string contents (`\"`, `\\`), rejecting deep nesting bombs in $O(N)$ time and $O(D)$ auxiliary space (`HTTP 422 Unprocessable Content`).
- **`max_total_nodes` (`50,000` nodes default)**: Bounds total structural elements (`{...}`, `[...]`, primitives, and strings) so sparse million-element arrays (`[0,0,0,...]`) cannot exhaust allocator memory even within `max_bytes`.
- **Base64 & Data-URI Scrubbing**: Automatically collapses inline `data:*;base64,...` blobs and high-entropy raw base64 payloads during compaction while masking sensitive URL query parameters and `scheme://user:pass@host` basic-auth credentials.

### 2. SSRF & Open-Redirect Defense (`ctxpack fetch` & `--include-url`)

When fetching remote OpenAPI specifications, documentation pages, or GitHub source blobs (`ctxpack.http_fetch`), `ctxpack` enforces strict network egress controls by default (`allow_private_net=False`):

- **DNS & IP Classification Guard (`validate_url_target`)**: Resolves target hostnames before socket connection and blocks:
  - IPv4 & IPv6 loopback (`127.0.0.0/8`, `::1`, `localhost`, `ip6-localhost`) and `0.0.0.0/8`
  - RFC 1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and Carrier-Grade NAT (`100.64.0.0/10`)
  - Link-local & Cloud Instance Metadata Services (`169.254.0.0/16` including `169.254.169.254` AWS/GCP/Azure IMDS, `fe80::/10`, `metadata.google.internal`)
  - **IPv4-mapped IPv6 addresses** (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`), NAT64 (`64:ff9b::/96`), multicast, and IETF reserved blocks
  - Non-HTTP(S) schemes (`file://`, `ftp://`, `gopher://`, `data:`)
- **Hop-by-Hop Redirect Re-Validation & Credential Stripping**: Automatic `urllib` redirects are disabled in favor of a bounded manual redirect handler that re-runs `validate_url_target` on every `301`/`302`/`303`/`307`/`308` `Location` target (blocking public-to-`169.254.169.254` open-redirect chains) and strips `Authorization`, `Proxy-Authorization`, `Cookie`, and `Cookie2` headers across cross-origin hops.
- **Streaming Gzip-Bomb Cutoff**: Responses are read in `16 KiB` chunks with incremental `zlib` decompression tracking; streams exceeding `max_response_bytes` either on the wire or after decompression abort immediately without buffering the full payload in RAM.

### 3. HTTP & MCP Transport Hardening (`ctxpack serve` & `ctxpack mcp`)

Both the multi-threaded REST / Streamable HTTP MCP server (`src/ctxpack/http_server.py`) and the stdio JSON-RPC 2.0 MCP server (`src/ctxpack/mcp_server.py`) enforce strict local service isolation:

- **Loopback Default**: `ctxpack serve` binds exclusively to `127.0.0.1` unless a different interface is explicitly configured.
- **Constant-Time Bearer Authentication**: When `--auth-token` is configured, `Authorization: Bearer <token>` headers are verified with `hmac.compare_digest` (`401 Unauthorized` + `WWW-Authenticate: Bearer`) to eliminate byte-by-byte timing side channels.
- **Workspace Path-Traversal Sandboxing**: Every relative file, focus target, slice target, and static asset path is canonicalized with `Path.resolve()` and checked against the configured workspace root; `../` escapes, null bytes, and out-of-tree symlink targets are rejected with `403 Forbidden` (HTTP) or `isError: true` (MCP).
- **Per-IP Token Bucket Rate Limiting**: `TokenBucketRateLimiter` enforces configurable burst and per-minute quotas (`120 req/min`, burst `30` default), returning `429 Too Many Requests` with standard `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`, and `Retry-After` headers while capping tracked client buckets (`4,096`) to bound memory consumption.
- **Protocol Envelope Caps**:
  - HTTP: `max_request_body_bytes = 1 MiB` (`413`), `max_url_length = 2,048` (`414`), `max_header_count = 64` (`431`), strict `application/json` `Content-Type` validation (`415`), and bounded SSE event counts on `GET /api/v1/events`.
  - MCP (`McpJsonLimits`): `max_frame_bytes = 4 MiB` across both newline-delimited and `Content-Length` wire framing, `max_json_depth = 32` (`-32600 Invalid Request`), `max_budget_cap = 2,000,000`, and `max_tool_output_chars = 400,000`.
- **Context Window Studio CSP**: Static Studio responses and `docs/index.html` enforce `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'`, alongside `X-Content-Type-Options: nosniff` and `X-Frame-Options: DENY`—guaranteeing zero external CDN dependencies or third-party telemetry.

### 4. Automatic Credential Redaction & GitHub Action Injection Immunity

- **Default-On Secret Redaction (`ctxpack.redactor`)**: Enabled across `bundle`, `query`, `slice`, `diff`, `trace`, `split`, `json`, `fetch`, Jupyter `.ipynb` notebooks, content-addressed `PackCache` entries, HTTP endpoints, and MCP tools. Priority-ordered scanners replace PEM private keys, AWS keys (`AKIA`/`ASIA`), GitHub PATs (`ghp_`/`github_pat_`), Anthropic keys (`sk-ant-`), OpenAI keys (`sk-`/`sk-proj-`), Google API keys (`AIza`), Slack tokens & incoming webhook URLs, JWTs, URL credentials, and `.env` secret assignments with `[REDACTED:<KIND>]`.
- **Composite GitHub Action Hardening (`action.yml`)**: All workflow `inputs.*` are bound strictly to step `env:` variables and read via `os.environ` inside Python—with **zero** `${{ inputs.* }}` inline shell interpolation inside `run:` blocks—preventing untrusted branch names, paths, or revision strings from executing arbitrary shell commands. Execution sets `PYTHONPATH` directly to `$GITHUB_ACTION_PATH/src` with zero runtime `pip install` network fetches.
