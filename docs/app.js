"use strict";

(function initCtxpackStudio(globalScope) {
  const SVG_NS = "http://www.w3.org/2000/svg";
  const TREEMAP_WIDTH = 960;
  const TREEMAP_HEIGHT = 540;
  const MAX_ENVELOPE_BYTES = 10485760;

  const MODEL_PRESETS = [
    {
      id: "local-32k",
      label: "Local 32K",
      cliWindow: "32k",
      tierBadge: "32K Local (Ollama / Qwen / Llama)",
      contextWindow: 32000,
      defaultReserve: 4000,
    },
    {
      id: "gpt4o-128k",
      label: "GPT-4o / DeepSeek 128K",
      cliWindow: "128k",
      tierBadge: "128K Frontier Standard",
      contextWindow: 128000,
      defaultReserve: 16000,
    },
    {
      id: "claude-200k",
      label: "Claude / o3 200K",
      cliWindow: "200k",
      tierBadge: "200K Deep Reasoning",
      contextWindow: 200000,
      defaultReserve: 16000,
    },
    {
      id: "gemini-1m",
      label: "Gemini / Claude 1M",
      cliWindow: "1m",
      tierBadge: "1M Long-Context Frontier",
      contextWindow: 1000000,
      defaultReserve: 32000,
    },
    {
      id: "gemini-2m",
      label: "Gemini 2M",
      cliWindow: "2m",
      tierBadge: "2M Monorepo Scale",
      contextWindow: 2000000,
      defaultReserve: 64000,
    },
  ];

  const MANIFEST_BASENAMES = new Set([
    "readme.md",
    "readme.rst",
    "architecture.md",
    "pyproject.toml",
    "package.json",
    "cargo.toml",
    "go.mod",
    "composer.json",
    ".ctxpack.toml",
  ]);

  const ENTRYPOINT_BASENAMES = new Set([
    "__init__.py",
    "__main__.py",
    "cli.py",
    "packer.py",
    "http_server.py",
    "main.py",
    "app.py",
    "server.py",
    "index.ts",
    "server.ts",
    "gateway.ts",
    "main.go",
    "lib.rs",
    "main.rs",
    "program.cs",
  ]);

  const SKELETON_SUPPORTED_LANGS = new Set([
    "Python",
    "TypeScript",
    "JavaScript",
    "Go",
    "C#",
    "Rust",
    "Java",
    "C++",
    "C",
    "JSON",
    "YAML",
    "SQL",
    "Jupyter",
    "Lean",
  ]);

  const PRIORITY_JSON_KEYS = [
    "openapi",
    "info",
    "id",
    "name",
    "type",
    "title",
    "status",
    "error",
    "message",
    "schema",
    "paths",
    "components",
    "properties",
    "required",
  ];

  const LANG_PALETTE = {
    Python: { fill: "#2563eb", skelFill: "#1d448f", accent: "#60a5fa" },
    TypeScript: { fill: "#0891b2", skelFill: "#135e73", accent: "#22d3ee" },
    JavaScript: { fill: "#0284c7", skelFill: "#11537a", accent: "#38bdf8" },
    Go: { fill: "#059669", skelFill: "#0c5e45", accent: "#34d399" },
    "C#": { fill: "#7c3aed", skelFill: "#52289c", accent: "#c084fc" },
    Rust: { fill: "#ea580c", skelFill: "#963b0d", accent: "#fb923c" },
    Lean: { fill: "#0d9488", skelFill: "#115e59", accent: "#2dd4bf" },
    Jupyter: { fill: "#d97706", skelFill: "#854d0e", accent: "#fbbf24" },
    Docs: { fill: "#ca8a04", skelFill: "#7c5709", accent: "#facc15" },
  };

  function getLangVisual(language) {
    if (LANG_PALETTE[language]) {
      return LANG_PALETTE[language];
    }
    return LANG_PALETTE.Docs;
  }

  function estimateApproxTokens(text) {
    if (!text) return 0;
    const str = String(text);
    const punctMatches = str.match(/[{}[\](),:;<>="']/g);
    const punctCount = punctMatches ? punctMatches.length : 0;
    return Math.max(1, Math.ceil((str.length + punctCount * 0.45) / 3.8));
  }

  function utf8ByteLength(text) {
    const str = String(text || "");
    if (typeof TextEncoder !== "undefined") {
      return new TextEncoder().encode(str).length;
    }
    return Buffer.byteLength(str, "utf8");
  }

  function makeRepoFile(path, language, fullTokens, skelRatio, imports, symbols) {
    const canSkel = SKELETON_SUPPORTED_LANGS.has(language) && skelRatio < 0.98;
    const skelTokens = canSkel
      ? Math.max(48, Math.round(fullTokens * skelRatio))
      : fullTokens;
    return {
      path: path,
      language: language,
      fullTokens: fullTokens,
      skelTokens: skelTokens,
      canSkeletonize: canSkel && skelTokens < fullTokens,
      imports: imports || [],
      symbols: symbols || [],
      customFullPreview: null,
      customSkelPreview: null,
    };
  }

  const SAMPLE_REPOS = {
    ctxpack: {
      id: "ctxpack",
      name: "ctxpack",
      title: "ctxpack v1.5 (Python Context Engine)",
      queryPresets: [
        "delta session manifest dependents",
        "ipynb lean4 proof skeletonizer",
        "json depth limit http server",
        "pagerank blast radius slice",
      ],
      files: [
        makeRepoFile("README.md", "Markdown", 3240, 1.0, [], ["Architecture", "16 CLI Subcommands", "GitHub Action"]),
        makeRepoFile("pyproject.toml", "TOML", 490, 1.0, [], ["project", "project.scripts", "tool.ctxpack"]),
        makeRepoFile(".ctxpack.toml", "TOML", 370, 1.0, [], ["json_limits", "http", "profiles.pr-review"]),
        makeRepoFile("action.yml", "YAML", 620, 0.45, [], ["inputs.mode", "inputs.window", "runs.composite"]),
        makeRepoFile(".github/workflows/ci.yml", "YAML", 580, 1.0, [], ["jobs.test", "uses: ./"]),
        makeRepoFile("src/ctxpack/__init__.py", "Python", 560, 0.45, [
          "src/ctxpack/packer.py",
          "src/ctxpack/skeleton.py",
          "src/ctxpack/graph.py",
          "src/ctxpack/models.py",
          "src/ctxpack/chunker.py",
          "src/ctxpack/json_limits.py",
          "src/ctxpack/http_server.py",
          "src/ctxpack/ranker.py",
          "src/ctxpack/envelopes.py",
          "src/ctxpack/cache.py",
          "src/ctxpack/watcher.py",
          "src/ctxpack/delta.py",
          "src/ctxpack/notebooks.py",
        ], ["__version__", "__all__"]),
        makeRepoFile("src/ctxpack/__main__.py", "Python", 140, 0.6, ["src/ctxpack/cli.py"], ["main"]),
        makeRepoFile("src/ctxpack/scanner.py", "Python", 2560, 0.25, [], ["ScanOptions", "ScannedFile", "scan_repository"]),
        makeRepoFile("src/ctxpack/tokenizer.py", "Python", 1960, 0.27, ["src/ctxpack/scanner.py"], ["TokenProfile", "estimate_tokens", "profile_files"]),
        makeRepoFile("src/ctxpack/redactor.py", "Python", 2340, 0.24, ["src/ctxpack/scanner.py"], ["SecretFinding", "redact_secrets", "audit_files_for_secrets"]),
        makeRepoFile("src/ctxpack/json_limits.py", "Python", 3460, 0.24, [
          "src/ctxpack/tokenizer.py",
          "src/ctxpack/redactor.py",
        ], ["JsonLimits", "JsonLimitExceededError", "validate_json_structure", "parse_json_bounded", "compact_json_text"]),
        makeRepoFile("src/ctxpack/data_compact.py", "Python", 2620, 0.25, [
          "src/ctxpack/tokenizer.py",
          "src/ctxpack/redactor.py",
        ], ["DataLimits", "compact_structured_data", "supports_data_compaction"]),
        makeRepoFile("src/ctxpack/notebooks.py", "Python", 3380, 0.23, [
          "src/ctxpack/tokenizer.py",
          "src/ctxpack/redactor.py",
          "src/ctxpack/json_limits.py",
        ], ["SpecialSkeletonResult", "compact_ipynb", "skeletonize_lean4", "skeletonize_special"]),
        makeRepoFile("src/ctxpack/skeleton.py", "Python", 4890, 0.22, [
          "src/ctxpack/tokenizer.py",
          "src/ctxpack/json_limits.py",
          "src/ctxpack/data_compact.py",
          "src/ctxpack/notebooks.py",
        ], ["SkeletonResult", "skeletonize", "supports_skeleton"]),
        makeRepoFile("src/ctxpack/cache.py", "Python", 2740, 0.24, [
          "src/ctxpack/scanner.py",
          "src/ctxpack/tokenizer.py",
          "src/ctxpack/skeleton.py",
          "src/ctxpack/redactor.py",
        ], ["CachedFileArtifact", "CacheStats", "PackCache"]),
        makeRepoFile("src/ctxpack/watcher.py", "Python", 2480, 0.24, [
          "src/ctxpack/cache.py",
          "src/ctxpack/packer.py",
          "src/ctxpack/scanner.py",
        ], ["WorkspaceChangeEvent", "ContextWatcher"]),
        makeRepoFile("src/ctxpack/delta.py", "Python", 3720, 0.23, [
          "src/ctxpack/scanner.py",
          "src/ctxpack/skeleton.py",
          "src/ctxpack/redactor.py",
          "src/ctxpack/graph.py",
          "src/ctxpack/packer.py",
        ], ["SessionManifest", "DeltaEntry", "DeltaBundleResult", "compute_session_delta", "pack_delta_repository"]),
        makeRepoFile("src/ctxpack/config.py", "Python", 2040, 0.26, [
          "src/ctxpack/json_limits.py",
        ], ["CtxpackConfig", "load_config", "resolve_profile"]),
        makeRepoFile("src/ctxpack/graph.py", "Python", 4180, 0.24, ["src/ctxpack/scanner.py"], ["GraphNode", "DependencyGraph", "build_dependency_graph", "slice_around", "render_repo_map"]),
        makeRepoFile("src/ctxpack/models.py", "Python", 2890, 0.26, [
          "src/ctxpack/packer.py",
          "src/ctxpack/tokenizer.py",
        ], ["ModelWindowProfile", "compute_window_budget", "evaluate_window_fill", "order_entries_for_kv_cache"]),
        makeRepoFile("src/ctxpack/symbols.py", "Python", 4860, 0.22, [
          "src/ctxpack/scanner.py",
          "src/ctxpack/skeleton.py",
          "src/ctxpack/ranker.py",
          "src/ctxpack/tokenizer.py",
          "src/ctxpack/redactor.py",
        ], ["SymbolNode", "SymbolGraph", "HybridFileResult", "build_symbol_graph", "slice_file_symbols", "slice_monolith_file"]),
        makeRepoFile("src/ctxpack/packer.py", "Python", 5380, 0.23, [
          "src/ctxpack/scanner.py",
          "src/ctxpack/skeleton.py",
          "src/ctxpack/tokenizer.py",
          "src/ctxpack/redactor.py",
          "src/ctxpack/graph.py",
          "src/ctxpack/models.py",
          "src/ctxpack/json_limits.py",
          "src/ctxpack/cache.py",
        ], ["PackOptions", "PackedEntry", "PackResult", "compute_file_priority", "pack_files", "pack_repository"]),
        makeRepoFile("src/ctxpack/ranker.py", "Python", 2940, 0.24, [
          "src/ctxpack/scanner.py",
          "src/ctxpack/graph.py",
          "src/ctxpack/skeleton.py",
          "src/ctxpack/packer.py",
        ], ["RankedFileHit", "rank_files_for_query", "pack_query_context"]),
        makeRepoFile("src/ctxpack/envelopes.py", "Python", 2320, 0.25, [
          "src/ctxpack/packer.py",
        ], ["EnvelopeLimits", "build_http_envelope", "render_http_envelope"]),
        makeRepoFile("src/ctxpack/http_fetch.py", "Python", 3580, 0.24, [
          "src/ctxpack/scanner.py",
          "src/ctxpack/redactor.py",
          "src/ctxpack/packer.py",
          "src/ctxpack/json_limits.py",
        ], ["HttpFetchLimits", "validate_url_target", "html_to_markdown", "fetch_url_context", "pack_urls"]),
        makeRepoFile("src/ctxpack/http_server.py", "Python", 5120, 0.23, [
          "src/ctxpack/packer.py",
          "src/ctxpack/graph.py",
          "src/ctxpack/json_limits.py",
          "src/ctxpack/mcp_server.py",
          "src/ctxpack/models.py",
          "src/ctxpack/delta.py",
          "src/ctxpack/watcher.py",
        ], ["HttpServerLimits", "CtxpackHTTPServer", "create_http_server", "run_http_server"]),
        makeRepoFile("src/ctxpack/chunker.py", "Python", 3150, 0.24, [
          "src/ctxpack/scanner.py",
          "src/ctxpack/packer.py",
          "src/ctxpack/skeleton.py",
          "src/ctxpack/tokenizer.py",
        ], ["ContextChunk", "ChunkSplitResult", "split_files_into_chunks"]),
        makeRepoFile("src/ctxpack/git_ctx.py", "Python", 3420, 0.23, [
          "src/ctxpack/scanner.py",
          "src/ctxpack/skeleton.py",
          "src/ctxpack/redactor.py",
        ], ["DiffHunk", "FileDiff", "build_diff_bundle", "compute_git_hotspots"]),
        makeRepoFile("src/ctxpack/trace.py", "Python", 3080, 0.24, [
          "src/ctxpack/scanner.py",
          "src/ctxpack/skeleton.py",
          "src/ctxpack/graph.py",
        ], ["TraceFrame", "parse_trace_frames", "pack_trace_from_repo"]),
        makeRepoFile("src/ctxpack/mcp_server.py", "Python", 3680, 0.24, [
          "src/ctxpack/packer.py",
          "src/ctxpack/graph.py",
          "src/ctxpack/trace.py",
          "src/ctxpack/git_ctx.py",
          "src/ctxpack/models.py",
        ], ["McpJsonLimits", "CtxpackMcpServer", "serve_stdio"]),
        makeRepoFile("src/ctxpack/cli.py", "Python", 5320, 0.23, [
          "src/ctxpack/config.py",
          "src/ctxpack/packer.py",
          "src/ctxpack/graph.py",
          "src/ctxpack/git_ctx.py",
          "src/ctxpack/trace.py",
          "src/ctxpack/models.py",
          "src/ctxpack/chunker.py",
          "src/ctxpack/mcp_server.py",
          "src/ctxpack/json_limits.py",
          "src/ctxpack/http_fetch.py",
          "src/ctxpack/http_server.py",
          "src/ctxpack/ranker.py",
          "src/ctxpack/envelopes.py",
          "src/ctxpack/cache.py",
          "src/ctxpack/watcher.py",
          "src/ctxpack/delta.py",
        ], ["build_parser", "render_tree_report", "main"]),
        makeRepoFile("tests/test_packer_and_cli.py", "Python", 3120, 0.21, [
          "src/ctxpack/cli.py",
          "src/ctxpack/packer.py",
        ], ["TestPackerAndCli"]),
        makeRepoFile("tests/test_delta.py", "Python", 2280, 0.21, ["src/ctxpack/delta.py"], ["TestSessionDelta"]),
        makeRepoFile("tests/test_symbols.py", "Python", 2460, 0.21, ["src/ctxpack/symbols.py"], ["SymbolIndexerAndCallGraphTests"]),
        makeRepoFile("tests/test_notebooks.py", "Python", 2190, 0.21, ["src/ctxpack/notebooks.py"], ["TestNotebooksAndLean4"]),
        makeRepoFile("tests/test_cache_and_watcher.py", "Python", 2240, 0.21, [
          "src/ctxpack/cache.py",
          "src/ctxpack/watcher.py",
        ], ["TestCacheAndWatcher"]),
        makeRepoFile("tests/test_http_server.py", "Python", 2640, 0.21, ["src/ctxpack/http_server.py"], ["TestHttpServer"]),
      ],
    },

    polyglot: {
      id: "polyglot",
      name: "fincore-monorepo",
      title: "Polyglot Microservices Monorepo (TS + Go + C#)",
      queryPresets: [
        "fraud velocity risk scoring",
        "double entry journal wal",
        "jwt jwks rate limiter gateway",
      ],
      files: [
        makeRepoFile("README.md", "Markdown", 3100, 1.0, [], ["System Topology", "SLO Contracts"]),
        makeRepoFile("package.json", "JSON", 620, 1.0, [], ["workspaces", "scripts"]),
        makeRepoFile("go.mod", "Text", 340, 1.0, [], ["module github.com/fincore/ledger"]),
        makeRepoFile("deploy/k8s-mesh.yaml", "YAML", 2450, 0.35, [], ["GatewayDeployment", "LedgerStatefulSet"]),
        makeRepoFile("packages/contracts/ledger_rpc.ts", "TypeScript", 4200, 0.28, [], ["LedgerTransferReq", "PostingReceipt", "IdempotencyHeader"]),
        makeRepoFile("packages/contracts/telemetry.ts", "TypeScript", 3100, 0.27, [], ["SpanContext", "emitAuditEvent"]),
        makeRepoFile("services/gateway-ts/src/index.ts", "TypeScript", 4600, 0.25, [
          "services/gateway-ts/src/router.ts",
          "services/gateway-ts/src/auth_jwt.ts",
          "packages/contracts/telemetry.ts",
        ], ["bootstrapGateway", "GracefulShutdown"]),
        makeRepoFile("services/gateway-ts/src/router.ts", "TypeScript", 6900, 0.24, [
          "services/gateway-ts/src/rate_limiter.ts",
          "services/gateway-ts/src/rpc_bridge.ts",
          "packages/contracts/ledger_rpc.ts",
        ], ["mountV2Routes", "dispatchTransfer"]),
        makeRepoFile("services/gateway-ts/src/auth_jwt.ts", "TypeScript", 5200, 0.24, [
          "packages/contracts/telemetry.ts",
        ], ["verifyJwksSignature", "PrincipalClaims"]),
        makeRepoFile("services/gateway-ts/src/rate_limiter.ts", "TypeScript", 4850, 0.23, [
          "packages/contracts/telemetry.ts",
        ], ["TokenBucketLimiter", "computeRetryAfter"]),
        makeRepoFile("services/gateway-ts/src/rpc_bridge.ts", "TypeScript", 5400, 0.25, [
          "packages/contracts/ledger_rpc.ts",
          "services/ledger-go/cmd/ledgerd/main.go",
          "services/risk-cs/Program.cs",
        ], ["LedgerGrpcClient", "RiskEngineClient"]),
        makeRepoFile("services/ledger-go/cmd/ledgerd/main.go", "Go", 3800, 0.26, [
          "services/ledger-go/internal/engine/journal.go",
          "services/ledger-go/internal/store/wal.go",
        ], ["main", "serveGrpc"]),
        makeRepoFile("services/ledger-go/internal/engine/journal.go", "Go", 8900, 0.23, [
          "services/ledger-go/internal/engine/balance.go",
          "services/ledger-go/internal/store/wal.go",
        ], ["JournalEngine", "CommitDoubleEntry", "ValidateZeroSum"]),
        makeRepoFile("services/ledger-go/internal/engine/balance.go", "Go", 6100, 0.24, [
          "services/ledger-go/internal/store/snapshot.go",
        ], ["AccountSnapshot", "ApplyDelta"]),
        makeRepoFile("services/ledger-go/internal/store/wal.go", "Go", 7800, 0.22, [
          "services/ledger-go/internal/store/snapshot.go",
        ], ["WriteAheadLog", "AppendBatch", "ReplayFromLSN"]),
        makeRepoFile("services/ledger-go/internal/store/snapshot.go", "Go", 5300, 0.25, [], ["CheckpointStore", "VerifyCRC32C"]),
        makeRepoFile("services/risk-cs/Program.cs", "C#", 3400, 0.27, [
          "services/risk-cs/Scoring/FraudPipeline.cs",
          "services/risk-cs/Rules/VelocityEvaluator.cs",
        ], ["Program", "ConfigurePipeline"]),
        makeRepoFile("services/risk-cs/Scoring/FraudPipeline.cs", "C#", 8400, 0.24, [
          "services/risk-cs/Rules/VelocityEvaluator.cs",
          "services/risk-cs/Scoring/FeatureStore.cs",
        ], ["FraudPipeline", "EvaluateTransactionAsync", "RiskVerdict"]),
        makeRepoFile("services/risk-cs/Rules/VelocityEvaluator.cs", "C#", 7100, 0.23, [
          "services/risk-cs/Scoring/FeatureStore.cs",
        ], ["VelocityEvaluator", "SlidingWindowCounter"]),
        makeRepoFile("services/risk-cs/Scoring/FeatureStore.cs", "C#", 6200, 0.25, [], ["FeatureStore", "GetEntityVectorAsync"]),
        makeRepoFile("services/gateway-ts/test/router.test.ts", "TypeScript", 6400, 0.2, [
          "services/gateway-ts/src/router.ts",
        ], ["describeGatewayRoutes"]),
        makeRepoFile("services/ledger-go/internal/engine/journal_test.go", "Go", 6700, 0.2, [
          "services/ledger-go/internal/engine/journal.go",
        ], ["TestDoubleEntryIdempotency"]),
        makeRepoFile("services/risk-cs/Tests/FraudPipelineTests.cs", "C#", 5900, 0.2, [
          "services/risk-cs/Scoring/FraudPipeline.cs",
        ], ["FraudPipelineTests"]),
      ],
    },

    saas: {
      id: "saas",
      name: "orbitcloud-saas",
      title: "Large Full-Stack SaaS (340K -> 128K Auto-Skeleton Fit)",
      queryPresets: [
        "hnsw simd bm25 hybrid search",
        "stripe billing usage metering",
        "saml rbac tenant shard isolation",
      ],
      files: [
        makeRepoFile("README.md", "Markdown", 3800, 1.0, [], ["Architecture", "Multi-Region Tenancy"]),
        makeRepoFile("pyproject.toml", "TOML", 750, 1.0, [], ["project", "dependencies"]),
        makeRepoFile("package.json", "JSON", 950, 1.0, [], ["dependencies", "scripts"]),
        makeRepoFile("Cargo.toml", "TOML", 500, 1.0, [], ["workspace", "members"]),
        makeRepoFile("backend/api/main.py", "Python", 8200, 0.22, [
          "backend/api/auth_rbac.py",
          "backend/api/tenancy.py",
          "backend/api/billing_engine.py",
          "backend/api/search_proxy.py",
        ], ["create_app", "lifespan_pool"]),
        makeRepoFile("backend/api/auth_rbac.py", "Python", 13400, 0.21, [
          "backend/db/models.py",
          "backend/api/tenancy.py",
        ], ["RBACPolicyEngine", "verify_saml_assertion", "ScopedPermission"]),
        makeRepoFile("backend/api/tenancy.py", "Python", 10800, 0.22, [
          "backend/db/models.py",
          "backend/db/pool.py",
        ], ["TenantIsolationMiddleware", "resolve_shard_dsn"]),
        makeRepoFile("backend/api/billing_engine.py", "Python", 16400, 0.21, [
          "backend/db/models.py",
          "backend/workers/metering_job.py",
        ], ["UsageLedger", "reconcile_stripe_invoices", "compute_tiered_overage"]),
        makeRepoFile("backend/api/search_proxy.py", "Python", 11200, 0.22, [
          "engine/indexer-rs/src/lib.rs",
          "backend/api/tenancy.py",
        ], ["HybridSearchClient", "rerank_semantic_hits"]),
        makeRepoFile("backend/api/webhooks.py", "Python", 12600, 0.21, [
          "backend/db/models.py",
          "backend/workers/dispatcher.py",
        ], ["WebhookSigner", "deliver_signed_event"]),
        makeRepoFile("backend/db/models.py", "Python", 15800, 0.23, [
          "backend/db/pool.py",
        ], ["Organization", "Workspace", "Subscription", "AuditLogEntry"]),
        makeRepoFile("backend/db/pool.py", "Python", 9400, 0.22, [], ["AsyncShardPool", "acquire_readonly_replica"]),
        makeRepoFile("backend/workers/dispatcher.py", "Python", 14200, 0.2, [
          "backend/db/pool.py",
          "backend/workers/metering_job.py",
        ], ["OutboxRelayWorker", "claim_lease_batch"]),
        makeRepoFile("backend/workers/metering_job.py", "Python", 13600, 0.2, [
          "backend/db/models.py",
        ], ["AggregateHourlyTokens", "flush_rollup_window"]),
        makeRepoFile("frontend/web/src/app_shell.tsx", "TypeScript", 9600, 0.22, [
          "frontend/web/src/state/store.ts",
          "frontend/web/src/studio/canvas_editor.tsx",
          "frontend/web/src/billing/usage_dashboard.tsx",
        ], ["AppShell", "WorkspaceRouter"]),
        makeRepoFile("frontend/web/src/state/store.ts", "TypeScript", 12800, 0.22, [
          "frontend/web/src/api/client.ts",
        ], ["createWorkspaceStore", "OptimisticMutationQueue"]),
        makeRepoFile("frontend/web/src/api/client.ts", "TypeScript", 11400, 0.23, [], ["TypedApiClient", "withExponentialBackoff"]),
        makeRepoFile("frontend/web/src/studio/canvas_editor.tsx", "TypeScript", 19800, 0.2, [
          "frontend/web/src/state/store.ts",
          "frontend/web/src/studio/viewport_math.ts",
        ], ["CanvasEditor", "useVirtualSelection", "commitGraphPatch"]),
        makeRepoFile("frontend/web/src/studio/viewport_math.ts", "TypeScript", 11600, 0.22, [], ["QuadTreeIndex", "projectScreenToWorld"]),
        makeRepoFile("frontend/web/src/billing/usage_dashboard.tsx", "TypeScript", 14800, 0.2, [
          "frontend/web/src/api/client.ts",
          "frontend/web/src/charts/timeseries.tsx",
        ], ["UsageDashboard", "QuotaForecastCard"]),
        makeRepoFile("frontend/web/src/charts/timeseries.tsx", "TypeScript", 15200, 0.2, [
          "frontend/web/src/studio/viewport_math.ts",
        ], ["TimeSeriesCanvas", "downsampleLTTB"]),
        makeRepoFile("engine/indexer-rs/src/lib.rs", "Rust", 10400, 0.23, [
          "engine/indexer-rs/src/hnsw.rs",
          "engine/indexer-rs/src/bm25.rs",
        ], ["HybridShard", "query_top_k", "commit_segment"]),
        makeRepoFile("engine/indexer-rs/src/hnsw.rs", "Rust", 18600, 0.2, [
          "engine/indexer-rs/src/simd_dist.rs",
        ], ["HnswGraph", "search_layer", "insert_vector"]),
        makeRepoFile("engine/indexer-rs/src/bm25.rs", "Rust", 15400, 0.21, [], ["InvertedIndex", "score_bm25_wand"]),
        makeRepoFile("engine/indexer-rs/src/simd_dist.rs", "Rust", 11800, 0.21, [], ["cosine_f32x8", "dot_product_avx2"]),
        makeRepoFile("infra/migrations/0042_sharded_ledger.sql", "SQL", 6200, 0.28, [], ["billing_events_partitioned"]),
        makeRepoFile("tests/backend/test_billing_reconcile.py", "Python", 17400, 0.19, [
          "backend/api/billing_engine.py",
        ], ["TestBillingReconciliation"]),
        makeRepoFile("tests/backend/test_tenant_isolation.py", "Python", 15600, 0.19, [
          "backend/api/tenancy.py",
          "backend/api/auth_rbac.py",
        ], ["TestCrossTenantBoundary"]),
        makeRepoFile("tests/frontend/canvas_editor.spec.ts", "TypeScript", 18000, 0.19, [
          "frontend/web/src/studio/canvas_editor.tsx",
        ], ["testCanvasUndoRedo"]),
      ],
    },
  };

  /* =========================================================================
   * 1. DEPENDENCY GRAPH, PAGERANK & BLAST-RADIUS SLICER
   * ========================================================================= */
  function buildDependencyGraph(files) {
    const byPath = new Map();
    for (const f of files) {
      byPath.set(f.path, f);
    }

    const nodes = {};
    for (const f of files) {
      nodes[f.path] = {
        path: f.path,
        language: f.language,
        imports: [],
        importedBy: [],
        pagerank: 0,
        rankIndex: 1,
      };
    }

    let edgeCount = 0;
    for (const f of files) {
      const seen = new Set();
      const rawImports = Array.isArray(f.imports) ? f.imports : [];
      for (const target of rawImports) {
        if (target !== f.path && byPath.has(target) && !seen.has(target)) {
          seen.add(target);
          nodes[f.path].imports.push(target);
          nodes[target].importedBy.push(f.path);
          edgeCount += 1;
        }
      }
    }

    const paths = Object.keys(nodes);
    const n = paths.length;
    if (n > 0) {
      const damping = 0.85;
      let scores = {};
      for (const p of paths) {
        scores[p] = 1 / n;
      }

      for (let iter = 0; iter < 40; iter += 1) {
        const next = {};
        let danglingMass = 0;
        for (const p of paths) {
          if (nodes[p].imports.length === 0) {
            danglingMass += scores[p];
          }
          next[p] = (1 - damping) / n;
        }
        const sharedDangling = (damping * danglingMass) / n;
        for (const p of paths) {
          next[p] += sharedDangling;
        }
        for (const p of paths) {
          const outs = nodes[p].imports;
          if (outs.length > 0) {
            const share = (damping * scores[p]) / outs.length;
            for (const dest of outs) {
              next[dest] += share;
            }
          }
        }
        scores = next;
      }

      let totalScore = 0;
      for (const p of paths) {
        totalScore += scores[p];
      }
      for (const p of paths) {
        nodes[p].pagerank = totalScore > 0 ? scores[p] / totalScore : 0;
      }

      const ranked = paths.slice().sort((a, b) => {
        if (nodes[b].pagerank !== nodes[a].pagerank) {
          return nodes[b].pagerank - nodes[a].pagerank;
        }
        return a.localeCompare(b);
      });
      ranked.forEach((p, idx) => {
        nodes[p].rankIndex = idx + 1;
      });
    }

    return { nodes: nodes, edgeCount: edgeCount };
  }

  function sliceAround(graph, targetPath, hops, direction) {
    const result = new Map();
    if (!targetPath || !graph.nodes[targetPath]) {
      return result;
    }

    const maxHops = Math.max(1, Number(hops) || 2);
    const dir = direction || "both";
    result.set(targetPath, { distance: 0, relation: "target" });

    let frontier = [targetPath];
    for (let step = 1; step <= maxHops; step += 1) {
      const nextFrontier = [];
      for (const curr of frontier) {
        const node = graph.nodes[curr];
        if (!node) continue;

        if (dir === "both" || dir === "deps") {
          for (const dep of node.imports) {
            if (!result.has(dep)) {
              result.set(dep, { distance: step, relation: "dependency" });
              nextFrontier.push(dep);
            }
          }
        }
        if (dir === "both" || dir === "dependents") {
          for (const caller of node.importedBy) {
            if (!result.has(caller)) {
              result.set(caller, { distance: step, relation: "dependent" });
              nextFrontier.push(caller);
            }
          }
        }
      }
      frontier = nextFrontier;
      if (frontier.length === 0) break;
    }

    return result;
  }

  /* =========================================================================
   * 2. OKAPI BM25 + SUBWORD + 1-HOP GRAPH QUERY RANKER (`ctxpack query`)
   * ========================================================================= */
  const QUERY_STOPWORDS = new Set([
    "the", "and", "for", "with", "from", "into", "that", "this", "how", "where", "when", "are", "in", "to", "of", "on",
  ]);

  function normalizeSubword(word) {
    let w = word.toLowerCase();
    if (w.length >= 6 && w.endsWith("ing")) w = w.slice(0, -3);
    else if (w.length >= 5 && w.endsWith("ed")) w = w.slice(0, -2);
    else if (w.length >= 5 && w.endsWith("es")) w = w.slice(0, -2);
    else if (w.length >= 5 && w.endsWith("er")) w = w.slice(0, -2);
    else if (w.length >= 4 && w.endsWith("s") && !w.endsWith("ss")) w = w.slice(0, -1);
    return w;
  }

  function tokenizeQueryTerms(rawText) {
    if (!rawText || typeof rawText !== "string") return [];
    const expanded = rawText
      .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
      .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
      .replace(/[^A-Za-z0-9]+/g, " ");

    const out = [];
    for (const part of expanded.split(/\s+/)) {
      if (!part) continue;
      const norm = normalizeSubword(part);
      if (norm.length >= 2 && !QUERY_STOPWORDS.has(norm)) {
        out.push(norm);
      }
    }
    return out;
  }

  function rankFilesForQuery(query, files, graph) {
    const queryTerms = Array.from(new Set(tokenizeQueryTerms(query)));
    if (queryTerms.length === 0 || !files || files.length === 0) {
      return [];
    }

    const nDocs = files.length;
    const docInfos = [];
    const dfByTerm = new Map();

    for (const file of files) {
      const pathTerms = tokenizeQueryTerms(file.path);
      const symTerms = tokenizeQueryTerms((file.symbols || []).join(" "));
      const bodyTerms = tokenizeQueryTerms(
        (file.language || "") +
          " " +
          (file.customFullPreview || "") +
          " " +
          (file.customSkelPreview || "")
      );
      const allTerms = pathTerms.concat(symTerms, bodyTerms);

      const tf = new Map();
      for (const t of allTerms) {
        tf.set(t, (tf.get(t) || 0) + 1);
      }
      const pathSet = new Set(pathTerms);
      const symSet = new Set(symTerms);

      for (const uniqueTerm of tf.keys()) {
        dfByTerm.set(uniqueTerm, (dfByTerm.get(uniqueTerm) || 0) + 1);
      }

      docInfos.push({
        file: file,
        length: Math.max(4, allTerms.length),
        tf: tf,
        pathSet: pathSet,
        symSet: symSet,
      });
    }

    const avgDl = docInfos.reduce((acc, d) => acc + d.length, 0) / Math.max(1, nDocs);
    const k1 = 1.5;
    const b = 0.75;

    const rawBm25ByPath = new Map();
    const matchedTermsByPath = new Map();

    for (const doc of docInfos) {
      let score = 0;
      const matched = [];
      for (const qTerm of queryTerms) {
        const freq = doc.tf.get(qTerm) || 0;
        if (freq <= 0) continue;
        matched.push(qTerm);

        const df = dfByTerm.get(qTerm) || 0;
        const idf = Math.log(1 + (nDocs - df + 0.5) / (df + 0.5));
        const tfNorm =
          (freq * (k1 + 1)) / (freq + k1 * (1 - b + b * (doc.length / Math.max(1, avgDl))));
        let termScore = idf * tfNorm;
        if (doc.pathSet.has(qTerm)) termScore *= 3.5;
        if (doc.symSet.has(qTerm)) termScore *= 2.5;
        score += termScore;
      }

      rawBm25ByPath.set(doc.file.path, score);
      matchedTermsByPath.set(doc.file.path, matched);
    }

    const hits = [];
    for (const file of files) {
      const bm25 = rawBm25ByPath.get(file.path) || 0;
      let graphBoost = 0;
      const node = graph && graph.nodes ? graph.nodes[file.path] : null;
      if (node) {
        const neighbors = node.imports.concat(node.importedBy);
        let bestNeighbor = 0;
        let sumNeighbors = 0;
        for (const nb of neighbors) {
          const nbScore = rawBm25ByPath.get(nb) || 0;
          if (nbScore > bestNeighbor) bestNeighbor = nbScore;
          sumNeighbors += nbScore;
        }
        if (bestNeighbor > 0) {
          graphBoost = 0.35 * bestNeighbor + 0.08 * Math.max(0, sumNeighbors - bestNeighbor);
        }
      }

      const prTie = node ? node.pagerank * 0.25 : 0;
      const totalScore = bm25 + graphBoost + (bm25 > 0 || graphBoost > 0 ? prTie : 0);
      if (totalScore > 0.01) {
        hits.push({
          path: file.path,
          language: file.language,
          score: Math.round(totalScore * 1000) / 1000,
          bm25Score: Math.round(bm25 * 1000) / 1000,
          graphBoost: Math.round(graphBoost * 1000) / 1000,
          matchedTerms: matchedTermsByPath.get(file.path) || [],
          isDirectMatch: bm25 > 0,
        });
      }
    }

    hits.sort((a, b) => {
      if (b.score !== a.score) return b.score - a.score;
      return a.path.localeCompare(b.path);
    });
    return hits;
  }

  /* =========================================================================
   * 3. SQUARIFIED TREEMAP LAYOUT (Bruls, Huizing, van Wijk 2000)
   * ========================================================================= */
  function worstAspectRatio(rowAreas, sideLength) {
    if (rowAreas.length === 0 || sideLength <= 0) {
      return Infinity;
    }
    let sum = 0;
    let rMax = -Infinity;
    let rMin = Infinity;
    for (let i = 0; i < rowAreas.length; i += 1) {
      const a = rowAreas[i];
      sum += a;
      if (a > rMax) rMax = a;
      if (a < rMin) rMin = a;
    }
    if (sum <= 0 || rMin <= 0) {
      return Infinity;
    }
    const s2 = sum * sum;
    const w2 = sideLength * sideLength;
    return Math.max((w2 * rMax) / s2, s2 / (w2 * rMin));
  }

  function squarifyTreemap(items, bounds) {
    const out = [];
    if (!items || items.length === 0 || bounds.width <= 0 || bounds.height <= 0) {
      return out;
    }

    const valid = items
      .map((item) => ({
        item: item,
        weight: Math.max(1, Number(item.weight) || 1),
      }))
      .sort((a, b) => b.weight - a.weight);

    const totalWeight = valid.reduce((acc, entry) => acc + entry.weight, 0);
    const totalArea = bounds.width * bounds.height;
    const scaled = valid.map((entry) => ({
      item: entry.item,
      area: (entry.weight / totalWeight) * totalArea,
    }));

    let rect = {
      x: bounds.x,
      y: bounds.y,
      width: bounds.width,
      height: bounds.height,
    };

    function commitRow(row) {
      const rowArea = row.reduce((acc, r) => acc + r.area, 0);
      if (rect.width >= rect.height) {
        const stripWidth = rect.height > 0 ? rowArea / rect.height : 0;
        let cursorY = rect.y;
        for (let i = 0; i < row.length; i += 1) {
          const h = stripWidth > 0 ? row[i].area / stripWidth : 0;
          out.push({
            item: row[i].item,
            x: rect.x,
            y: cursorY,
            width: Math.max(0, stripWidth),
            height: Math.max(0, h),
          });
          cursorY += h;
        }
        rect = {
          x: rect.x + stripWidth,
          y: rect.y,
          width: Math.max(0, rect.width - stripWidth),
          height: rect.height,
        };
      } else {
        const stripHeight = rect.width > 0 ? rowArea / rect.width : 0;
        let cursorX = rect.x;
        for (let i = 0; i < row.length; i += 1) {
          const w = stripHeight > 0 ? row[i].area / stripHeight : 0;
          out.push({
            item: row[i].item,
            x: cursorX,
            y: rect.y,
            width: Math.max(0, w),
            height: Math.max(0, stripHeight),
          });
          cursorX += w;
        }
        rect = {
          x: rect.x,
          y: rect.y + stripHeight,
          width: rect.width,
          height: Math.max(0, rect.height - stripHeight),
        };
      }
    }

    let currentRow = [];
    for (let i = 0; i < scaled.length; i += 1) {
      const next = scaled[i];
      const shortSide = Math.max(1e-6, Math.min(rect.width, rect.height));
      if (currentRow.length === 0) {
        currentRow.push(next);
      } else {
        const currAreas = currentRow.map((r) => r.area);
        const nextAreas = currAreas.concat(next.area);
        if (worstAspectRatio(nextAreas, shortSide) <= worstAspectRatio(currAreas, shortSide)) {
          currentRow.push(next);
        } else {
          commitRow(currentRow);
          currentRow = [next];
        }
      }
    }
    if (currentRow.length > 0) {
      commitRow(currentRow);
    }

    return out;
  }

  /* =========================================================================
   * 4. CONTEXT WINDOW PACKING & KV-CACHE PREFIX SIMULATOR
   * ========================================================================= */
  function isTierZeroManifest(relPath) {
    const parts = relPath.split("/");
    const base = parts[parts.length - 1].toLowerCase();
    return parts.length <= 2 && MANIFEST_BASENAMES.has(base);
  }

  function computeBasePriority(file) {
    const parts = file.path.split("/");
    const base = parts[parts.length - 1].toLowerCase();
    const topDir = parts.length > 1 ? parts[0].toLowerCase() : "";
    const isTest =
      topDir === "tests" ||
      topDir === "test" ||
      base.startsWith("test_") ||
      base.endsWith("_test.go") ||
      base.endsWith(".test.ts") ||
      base.endsWith(".spec.ts") ||
      base.endsWith("tests.cs");

    let score = 36;
    if (isTierZeroManifest(file.path)) {
      score = base.startsWith("readme") ? 115 : 102;
    } else if (ENTRYPOINT_BASENAMES.has(base) && !isTest) {
      score = base === "__init__.py" ? 78 : 92;
    } else if (
      (topDir === "src" || topDir === "services" || topDir === "packages" || topDir === "backend" || topDir === "frontend" || topDir === "engine") &&
      !isTest
    ) {
      score = 64;
    } else if (isTest) {
      score = 19;
    }

    const depthPenalty = Math.max(0, parts.length - 1) * 1.4;
    return Math.round((score - depthPenalty) * 100) / 100;
  }

  function simulateContextPack(repo, graph, config) {
    const contextWindow = Math.max(2000, Number(config.contextWindow) || 128000);
    const reserveOutput = Math.min(
      contextWindow - 500,
      Math.max(0, Number(config.reserveOutput) || 0)
    );
    const strategy = config.strategy || "auto-skeleton";
    const smartRank = Boolean(config.smartRank);
    const kvCacheOrder = Boolean(config.kvCacheOrder);
    const includeRepoMap = Boolean(config.includeRepoMap);
    const pinnedPaths = config.pinnedPaths || new Set();
    const excludedPaths = config.excludedPaths || new Set();
    const focusTarget = config.focusTarget || null;
    const sliceHops = Number(config.sliceHops) || 2;
    const sliceDir = config.sliceDir || "both";
    const taskQuery = (config.taskQuery || "").trim();

    const sliceMap = focusTarget
      ? sliceAround(graph, focusTarget, sliceHops, sliceDir)
      : null;

    const queryHitsList = taskQuery
      ? rankFilesForQuery(taskQuery, repo.files, graph)
      : [];
    const queryHitByPath = new Map();
    let maxQueryScore = 0;
    queryHitsList.forEach((h, idx) => {
      h.rank = idx + 1;
      queryHitByPath.set(h.path, h);
      if (h.score > maxQueryScore) maxQueryScore = h.score;
    });

    const baseFramingTokens = 380;
    const repoMapTokens = includeRepoMap
      ? Math.min(2600, Math.round(repo.files.length * 44 + 220))
      : 0;
    const staticHeaderTokens = baseFramingTokens + repoMapTokens;
    const perFileWrap = 14;

    const usableInputBudget = Math.max(0, contextWindow - reserveOutput);
    const fileBudget = Math.max(0, usableInputBudget - staticHeaderTokens);

    let maxPr = 0;
    for (const f of repo.files) {
      const pr = graph.nodes[f.path] ? graph.nodes[f.path].pagerank : 0;
      if (pr > maxPr) maxPr = pr;
    }

    const candidates = [];
    const omittedRecords = [];
    let rawRepoTokens = 0;
    let activeScopeRawTokens = 0;

    for (const f of repo.files) {
      rawRepoTokens += f.fullTokens;

      if (excludedPaths.has(f.path)) {
        omittedRecords.push({ file: f, reason: "excluded" });
        continue;
      }

      const sliceInfo = sliceMap ? sliceMap.get(f.path) : null;
      if (sliceMap && !sliceInfo && !pinnedPaths.has(f.path)) {
        omittedRecords.push({ file: f, reason: "outside-slice" });
        continue;
      }

      activeScopeRawTokens += f.fullTokens;
      let priority = computeBasePriority(f);
      if (smartRank && maxPr > 0 && graph.nodes[f.path]) {
        priority += (graph.nodes[f.path].pagerank / maxPr) * 46;
      }
      if (sliceInfo) {
        if (sliceInfo.distance === 0) priority += 400;
        else if (sliceInfo.distance === 1) priority += 180;
        else if (sliceInfo.distance === 2) priority += 90;
        else priority += 45;
      }

      const qHit = queryHitByPath.get(f.path) || null;
      if (qHit && maxQueryScore > 0) {
        const normQ = qHit.score / maxQueryScore;
        priority += qHit.isDirectMatch ? 120 + normQ * 220 : 48 + normQ * 85;
      }

      if (pinnedPaths.has(f.path)) {
        priority += 1000;
      }

      candidates.push({
        file: f,
        priority: Math.round(priority * 100) / 100,
        pinned: pinnedPaths.has(f.path),
        sliceInfo: sliceInfo,
        queryHit: qHit,
      });
    }

    candidates.sort((a, b) => {
      if (b.priority !== a.priority) return b.priority - a.priority;
      return a.file.path.localeCompare(b.file.path);
    });

    const selectedModes = new Map();
    let usedFileTokens = 0;

    for (const c of candidates) {
      if (c.pinned) {
        selectedModes.set(c.file.path, "full");
        usedFileTokens += c.file.fullTokens + perFileWrap;
      }
    }

    const unpinned = candidates.filter((c) => !c.pinned);

    if (strategy === "full") {
      for (const c of unpinned) {
        const cost = c.file.fullTokens + perFileWrap;
        if (usedFileTokens + cost <= fileBudget) {
          selectedModes.set(c.file.path, "full");
          usedFileTokens += cost;
        }
      }
    } else if (strategy === "skeleton") {
      for (const c of unpinned) {
        const mode = c.file.canSkeletonize ? "skeleton" : "full";
        const cost = (mode === "skeleton" ? c.file.skelTokens : c.file.fullTokens) + perFileWrap;
        if (usedFileTokens + cost <= fileBudget) {
          selectedModes.set(c.file.path, mode);
          usedFileTokens += cost;
        }
      }
    } else {
      const allFullCost = unpinned.reduce(
        (acc, c) => acc + c.file.fullTokens + perFileWrap,
        usedFileTokens
      );

      if (allFullCost <= fileBudget) {
        for (const c of unpinned) {
          selectedModes.set(c.file.path, "full");
          usedFileTokens += c.file.fullTokens + perFileWrap;
        }
      } else {
        let topUpgradeHeadroom = 0;
        for (const c of unpinned) {
          if (c.file.canSkeletonize) {
            const delta = c.file.fullTokens - c.file.skelTokens;
            const remaining = Math.max(0, fileBudget - usedFileTokens);
            if (delta > 0 && delta <= Math.floor(remaining * 0.52)) {
              topUpgradeHeadroom = delta;
            }
            break;
          }
        }

        const floorCap = Math.max(usedFileTokens, fileBudget - topUpgradeHeadroom);

        for (const c of unpinned) {
          const minMode = c.file.canSkeletonize ? "skeleton" : "full";
          const minCost =
            (minMode === "skeleton" ? c.file.skelTokens : c.file.fullTokens) + perFileWrap;
          if (usedFileTokens + minCost <= floorCap) {
            selectedModes.set(c.file.path, minMode);
            usedFileTokens += minCost;
          }
        }

        for (const c of unpinned) {
          if (selectedModes.get(c.file.path) === "skeleton") {
            const delta = c.file.fullTokens - c.file.skelTokens;
            if (delta > 0 && usedFileTokens + delta <= fileBudget) {
              selectedModes.set(c.file.path, "full");
              usedFileTokens += delta;
            }
          }
        }

        for (const c of unpinned) {
          if (!selectedModes.has(c.file.path)) {
            const minMode = c.file.canSkeletonize ? "skeleton" : "full";
            const minCost =
              (minMode === "skeleton" ? c.file.skelTokens : c.file.fullTokens) + perFileWrap;
            if (usedFileTokens + minCost <= fileBudget) {
              selectedModes.set(c.file.path, minMode);
              usedFileTokens += minCost;
            }
          }
        }
      }
    }

    const packedEntries = [];
    let budgetOmittedCount = 0;
    let budgetOmittedTokens = 0;

    for (const c of candidates) {
      const mode = selectedModes.get(c.file.path);
      if (mode) {
        const packedTok = mode === "skeleton" ? c.file.skelTokens : c.file.fullTokens;
        const tier = isTierZeroManifest(c.file.path)
          ? 0
          : mode === "skeleton"
          ? 1
          : 2;
        packedEntries.push({
          path: c.file.path,
          file: c.file,
          mode: mode,
          tokens: packedTok + perFileWrap,
          rawTokens: c.file.fullTokens,
          priority: c.priority,
          tier: tier,
          pinned: c.pinned,
          sliceInfo: c.sliceInfo,
          queryHit: c.queryHit,
        });
      } else {
        budgetOmittedCount += 1;
        budgetOmittedTokens += c.file.fullTokens;
        omittedRecords.push({ file: c.file, reason: "budget-overflow" });
      }
    }

    const orderedEntries = packedEntries.slice();
    if (kvCacheOrder) {
      orderedEntries.sort((a, b) => {
        if (a.tier !== b.tier) return a.tier - b.tier;
        if (a.tier === 2 && focusTarget) {
          const aIsFocus = a.path === focusTarget ? 1 : 0;
          const bIsFocus = b.path === focusTarget ? 1 : 0;
          if (aIsFocus !== bIsFocus) return aIsFocus - bIsFocus;
        }
        return a.path.localeCompare(b.path);
      });
    }

    let tier0FileTokens = 0;
    let tier1SkelTokens = 0;
    let tier2FullTokens = 0;
    let tier0Count = 0;
    let tier1Count = 0;
    let tier2Count = 0;
    let fullCount = 0;
    let skeletonCount = 0;
    let rawOfIncluded = 0;

    for (const e of orderedEntries) {
      rawOfIncluded += e.rawTokens;
      if (e.mode === "full") fullCount += 1;
      else skeletonCount += 1;

      if (e.tier === 0) {
        tier0FileTokens += e.tokens;
        tier0Count += 1;
      } else if (e.tier === 1) {
        tier1SkelTokens += e.tokens;
        tier1Count += 1;
      } else {
        tier2FullTokens += e.tokens;
        tier2Count += 1;
      }
    }

    const prefixSegmentTokens = (orderedEntries.length > 0 || includeRepoMap)
      ? staticHeaderTokens + tier0FileTokens
      : 0;
    const fullSegmentTokens = tier2FullTokens;
    const skelSegmentTokens = tier1SkelTokens;
    const totalUsedInput = prefixSegmentTokens + fullSegmentTokens + skelSegmentTokens;
    const hardWindowOverflow = Math.max(0, totalUsedInput + reserveOutput - contextWindow);
    const slackTokens = Math.max(0, contextWindow - totalUsedInput - reserveOutput);

    const stablePrefixTokens = prefixSegmentTokens + skelSegmentTokens + Math.round(fullSegmentTokens * 0.42);
    const orderedKvHitPct = totalUsedInput > 0
      ? Math.min(96.5, Math.max(38.0, (stablePrefixTokens / totalUsedInput) * 100))
      : 0;
    const unorderedKvHitPct = totalUsedInput > 0
      ? Math.min(34.0, Math.max(11.5, (staticHeaderTokens / totalUsedInput) * 100 + 14.2))
      : 0;

    const entryByPath = new Map();
    for (const e of orderedEntries) {
      entryByPath.set(e.path, e);
    }
    const omittedReasonByPath = new Map();
    for (const o of omittedRecords) {
      omittedReasonByPath.set(o.file.path, o.reason);
    }

    return {
      contextWindow: contextWindow,
      reserveOutput: reserveOutput,
      usableInputBudget: usableInputBudget,
      rawRepoTokens: rawRepoTokens,
      activeScopeRawTokens: activeScopeRawTokens,
      prefixSegmentTokens: prefixSegmentTokens,
      fullSegmentTokens: fullSegmentTokens,
      skelSegmentTokens: skelSegmentTokens,
      totalUsedInput: totalUsedInput,
      slackTokens: slackTokens,
      hardWindowOverflow: hardWindowOverflow,
      budgetOmittedCount: budgetOmittedCount,
      budgetOmittedTokens: budgetOmittedTokens,
      totalOmittedCount: omittedRecords.length,
      orderedEntries: orderedEntries,
      entryByPath: entryByPath,
      omittedReasonByPath: omittedReasonByPath,
      sliceMap: sliceMap,
      queryHits: queryHitsList,
      queryHitByPath: queryHitByPath,
      fullCount: fullCount,
      skeletonCount: skeletonCount,
      tier0Count: tier0Count,
      tier1Count: tier1Count,
      tier2Count: tier2Count,
      tier0Tokens: prefixSegmentTokens,
      tier1Tokens: skelSegmentTokens,
      tier2Tokens: fullSegmentTokens,
      savedBySkeletonTokens: Math.max(0, rawOfIncluded - (tier0FileTokens + tier1SkelTokens + tier2FullTokens)),
      orderedKvHitPct: orderedKvHitPct,
      unorderedKvHitPct: unorderedKvHitPct,
    };
  }

  /* =========================================================================
   * 5. ITERATIVE JSON SAFETY LIMITS & SCHEMA-PRESERVING COMPACTOR (`ctxpack json`)
   * ========================================================================= */
  function makeJsonLimitError(limitKind, limitValue, actualValue, httpStatus, detail) {
    const err = new Error(detail);
    err.limitKind = limitKind;
    err.limitValue = limitValue;
    err.actualValue = actualValue;
    err.httpStatus = httpStatus;
    return err;
  }

  function validateJsonStructureJs(rawText, limits) {
    const opts = limits || {};
    const maxBytes = Number(opts.maxBytes) || 2097152;
    const maxDepth = Number(opts.maxDepth) || 32;
    const maxTotalNodes = Number(opts.maxTotalNodes) || 50000;

    const str = String(rawText == null ? "" : rawText);
    const byteLen = utf8ByteLength(str);
    if (byteLen > maxBytes) {
      throw makeJsonLimitError(
        "max_bytes",
        maxBytes,
        byteLen,
        413,
        "HTTP 413 Payload Too Large: JSON byte length " + byteLen + " exceeds max_bytes=" + maxBytes
      );
    }

    const clean = str.charCodeAt(0) === 0xfeff ? str.slice(1) : str;
    let inString = false;
    let escaped = false;
    let depth = 0;
    let observedMaxDepth = 0;
    let estimatedNodes = 0;
    let expectingScalar = true;

    for (let i = 0; i < clean.length; i += 1) {
      const ch = clean.charAt(i);
      if (inString) {
        if (escaped) {
          escaped = false;
        } else if (ch === "\\") {
          escaped = true;
        } else if (ch === '"') {
          inString = false;
        }
        continue;
      }

      if (ch === '"') {
        inString = true;
        if (expectingScalar) {
          estimatedNodes += 1;
          expectingScalar = false;
          if (estimatedNodes > maxTotalNodes) {
            throw makeJsonLimitError(
              "max_total_nodes",
              maxTotalNodes,
              estimatedNodes,
              422,
              "HTTP 422 Unprocessable Entity: JSON node count exceeded max_total_nodes=" + maxTotalNodes
            );
          }
        }
      } else if (ch === "{" || ch === "[") {
        depth += 1;
        if (depth > observedMaxDepth) {
          observedMaxDepth = depth;
        }
        if (depth > maxDepth) {
          throw makeJsonLimitError(
            "max_depth",
            maxDepth,
            depth,
            422,
            "HTTP 422 Unprocessable Entity: JSON nesting depth " + depth + " exceeds max_depth=" + maxDepth
          );
        }
        estimatedNodes += 1;
        if (estimatedNodes > maxTotalNodes) {
          throw makeJsonLimitError(
            "max_total_nodes",
            maxTotalNodes,
            estimatedNodes,
            422,
            "HTTP 422 Unprocessable Entity: JSON node count exceeded max_total_nodes=" + maxTotalNodes
          );
        }
        expectingScalar = true;
      } else if (ch === "}" || ch === "]") {
        depth = Math.max(0, depth - 1);
        expectingScalar = false;
      } else if (ch === "," || ch === ":") {
        expectingScalar = true;
      } else if (ch !== " " && ch !== "\t" && ch !== "\n" && ch !== "\r") {
        if (expectingScalar) {
          estimatedNodes += 1;
          expectingScalar = false;
          if (estimatedNodes > maxTotalNodes) {
            throw makeJsonLimitError(
              "max_total_nodes",
              maxTotalNodes,
              estimatedNodes,
              422,
              "HTTP 422 Unprocessable Entity: JSON node count exceeded max_total_nodes=" + maxTotalNodes
            );
          }
        }
      }
    }

    return {
      observedMaxDepth: observedMaxDepth,
      estimatedNodes: estimatedNodes,
      byteLength: byteLen,
    };
  }

  function redactStringSecretsJs(str) {
    let redactions = 0;
    let out = str;

    const patterns = [
      { re: /\bsk-[A-Za-z0-9_-]{16,}\b/g, rep: "[REDACTED:API_KEY]" },
      { re: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, rep: "[REDACTED:GITHUB_TOKEN]" },
      { re: /\bAKIA[0-9A-Z]{16}\b/g, rep: "[REDACTED:AWS_KEY]" },
      { re: /\bBearer\s+[A-Za-z0-9._-]{16,}\b/g, rep: "Bearer [REDACTED:TOKEN]" },
      {
        re: /([?&](?:api_key|apikey|token|access_token|client_secret|password|sig)=)[^&\s"']+/gi,
        rep: "$1[REDACTED]",
      },
    ];

    for (const p of patterns) {
      out = out.replace(p.re, (match, g1) => {
        redactions += 1;
        if (p.rep.startsWith("$1") && typeof g1 === "string") {
          return g1 + "[REDACTED]";
        }
        return p.rep;
      });
    }

    return { text: out, count: redactions };
  }

  function inferCompactItemSchema(items) {
    const sample = items.slice(0, 40);
    if (sample.length === 0) return "empty";
    const first = sample[0];
    if (first && typeof first === "object" && !Array.isArray(first)) {
      const fieldTypes = {};
      for (const obj of sample) {
        if (!obj || typeof obj !== "object" || Array.isArray(obj)) continue;
        for (const k of Object.keys(obj).slice(0, 12)) {
          const v = obj[k];
          const t = v === null ? "null" : Array.isArray(v) ? "array" : typeof v;
          if (!fieldTypes[k]) fieldTypes[k] = t;
        }
      }
      return fieldTypes;
    }
    return Array.isArray(first) ? "array" : typeof first;
  }

  function compactJsonValueJs(rootValue, limits) {
    const opts = limits || {};
    const maxDepth = Math.max(1, Number(opts.maxDepth) || 16);
    const maxArrayItems = Math.max(1, Number(opts.maxArrayItems) || 10);
    const maxKeys = Math.max(2, Number(opts.maxKeys) || 100);
    const maxStringChars = Math.max(24, Number(opts.maxStringChars) || 400);
    const collapseVectors = opts.collapseVectors !== false;
    const vectorMinLen = Math.max(8, Number(opts.vectorMinLen) || 24);
    const shouldRedact = opts.redact !== false;

    const stats = {
      arraysTruncated: 0,
      objectsTruncated: 0,
      stringsTruncated: 0,
      vectorsCollapsed: 0,
      depthPruned: 0,
      redactions: 0,
    };

    function transform(val, depth) {
      if (val === null || typeof val === "boolean" || typeof val === "number") {
        return val;
      }

      if (typeof val === "string") {
        let s = val;
        if (shouldRedact) {
          const red = redactStringSecretsJs(s);
          s = red.text;
          stats.redactions += red.count;
        }
        if (/^data:[^;]{1,64};base64,/i.test(s) && s.length > 96) {
          stats.stringsTruncated += 1;
          return s.slice(0, 48) + "… [ctxpack: base64 blob " + s.length + " chars]";
        }
        if (s.length > maxStringChars) {
          stats.stringsTruncated += 1;
          return s.slice(0, maxStringChars) + "… [+" + (s.length - maxStringChars) + " chars]";
        }
        return s;
      }

      if (Array.isArray(val)) {
        if (
          collapseVectors &&
          val.length >= vectorMinLen &&
          val.every((x) => typeof x === "number" && Number.isFinite(x))
        ) {
          let minV = Infinity;
          let maxV = -Infinity;
          for (let i = 0; i < val.length; i += 1) {
            if (val[i] < minV) minV = val[i];
            if (val[i] > maxV) maxV = val[i];
          }
          stats.vectorsCollapsed += 1;
          return {
            __ctxpack_vector__: "float[" + val.length + "]",
            min: Number(minV.toFixed(4)),
            max: Number(maxV.toFixed(4)),
            head: val.slice(0, 4).map((x) => Number(x.toFixed(4))),
          };
        }

        if (depth >= maxDepth) {
          stats.depthPruned += 1;
          return { __ctxpack_max_depth__: "array[" + val.length + "]" };
        }

        if (val.length <= maxArrayItems) {
          return val.map((item) => transform(item, depth + 1));
        }

        stats.arraysTruncated += 1;
        const selectedIndices = [];
        const seenShapes = new Set();

        function shapeSig(x) {
          if (x && typeof x === "object" && !Array.isArray(x)) {
            return Object.keys(x).sort().join("|");
          }
          return typeof x;
        }

        const headSlots = Math.max(1, maxArrayItems - (maxArrayItems >= 3 ? 2 : 1));
        for (let i = 0; i < Math.min(headSlots, val.length); i += 1) {
          selectedIndices.push(i);
          seenShapes.add(shapeSig(val[i]));
        }

        // Pull one heterogeneous shape representative if a distinct object schema exists mid-array
        if (selectedIndices.length < maxArrayItems) {
          for (let i = headSlots; i < val.length - 1; i += 1) {
            const sig = shapeSig(val[i]);
            if (!seenShapes.has(sig)) {
              selectedIndices.push(i);
              seenShapes.add(sig);
              break;
            }
          }
        }

        // Append tail item if slots allow
        const lastIdx = val.length - 1;
        if (selectedIndices.length < maxArrayItems && !selectedIndices.includes(lastIdx)) {
          selectedIndices.push(lastIdx);
        }

        const outArr = selectedIndices.map((idx) => transform(val[idx], depth + 1));
        outArr.push({
          __ctxpack_truncated_items__: val.length - selectedIndices.length,
          item_schema: inferCompactItemSchema(val),
        });
        return outArr;
      }

      if (typeof val === "object") {
        const allKeys = Object.keys(val);
        if (depth >= maxDepth) {
          stats.depthPruned += 1;
          return { __ctxpack_max_depth__: "object{" + allKeys.length + "}" };
        }

        let chosenKeys = allKeys;
        let omittedKeyCount = 0;
        if (allKeys.length > maxKeys) {
          stats.objectsTruncated += 1;
          const prioRank = new Map();
          PRIORITY_JSON_KEYS.forEach((k, idx) => prioRank.set(k, idx));
          const sorted = allKeys.slice().sort((a, b) => {
            const ra = prioRank.has(a.toLowerCase()) ? prioRank.get(a.toLowerCase()) : 999;
            const rb = prioRank.has(b.toLowerCase()) ? prioRank.get(b.toLowerCase()) : 999;
            if (ra !== rb) return ra - rb;
            return allKeys.indexOf(a) - allKeys.indexOf(b);
          });
          chosenKeys = sorted.slice(0, maxKeys);
          omittedKeyCount = allKeys.length - chosenKeys.length;
        }

        const outObj = {};
        for (const k of chosenKeys) {
          outObj[k] = transform(val[k], depth + 1);
        }
        if (omittedKeyCount > 0) {
          outObj.__ctxpack_truncated_keys__ = omittedKeyCount;
        }
        return outObj;
      }

      return String(val);
    }

    const compacted = transform(rootValue, 0);
    return { value: compacted, stats: stats };
  }

  function compactJsonTextJs(rawText, limits) {
    const opts = limits || {};
    const strictDepthGuard = opts.strictDepthReject !== false;
    const structure = validateJsonStructureJs(rawText, {
      maxBytes: opts.maxBytes || 2097152,
      maxDepth: strictDepthGuard ? (Number(opts.maxDepth) || 32) : 256,
      maxTotalNodes: opts.maxTotalNodes || 50000,
    });

    const clean = String(rawText).replace(/^\uFEFF/, "");
    let parsed;
    try {
      parsed = JSON.parse(clean);
    } catch (err) {
      throw makeJsonLimitError(
        "invalid_json",
        0,
        0,
        400,
        "HTTP 400 Bad Request: Invalid JSON syntax — " + err.message
      );
    }

    const originalTokens = estimateApproxTokens(clean);
    const compactedRes = compactJsonValueJs(parsed, opts);
    const formatted = JSON.stringify(compactedRes.value, null, 2);
    const compactedTokens = estimateApproxTokens(formatted);
    const savedTokens = Math.max(0, originalTokens - compactedTokens);
    const savingsPct = originalTokens > 0 ? (savedTokens / originalTokens) * 100 : 0;

    return {
      content: formatted,
      validJson: true,
      stats: Object.assign({}, compactedRes.stats, {
        observedDepth: structure.observedMaxDepth,
        originalTokens: originalTokens,
        compactedTokens: compactedTokens,
        savedTokens: savedTokens,
        savingsPct: Math.round(savingsPct * 10) / 10,
      }),
    };
  }

  function buildJsonCliCommand(opts) {
    const fmt = opts && opts.formatKind ? opts.formatKind : "json";
    if (fmt === "monolith-hybrid") {
      return "ctxpack symbols monolith.py --focus do_POST --hops 1 --budget 8k -o slice.md";
    }
    if (fmt === "ipynb") {
      return "ctxpack bundle notebook.ipynb --skeleton -o notebook_compact.md";
    }
    if (fmt === "lean4") {
      return "ctxpack bundle Theorem.lean --skeleton -o theorem_skel.md";
    }
    const parts = ["ctxpack", "json", "payload.json"];
    parts.push("--max-depth", String(opts.maxDepth || 16));
    parts.push("--max-items", String(opts.maxArrayItems || 4));
    parts.push("--max-keys", String(opts.maxKeys || 14));
    parts.push("--max-str", String(opts.maxStringChars || 140));
    parts.push("-o", "compact.json");
    return parts.join(" ");
  }

  function compactIpynbJs(rawText, limits) {
    const opts = limits || {};
    const strictDepthGuard = opts.strictDepthReject !== false;
    const structure = validateJsonStructureJs(rawText, {
      maxBytes: opts.maxBytes || 2097152,
      maxDepth: strictDepthGuard ? Math.max(12, Number(opts.maxDepth) || 32) : 256,
      maxTotalNodes: opts.maxTotalNodes || 50000,
    });

    const clean = String(rawText).replace(/^\uFEFF/, "");
    let nb;
    try {
      nb = JSON.parse(clean);
    } catch (err) {
      throw makeJsonLimitError("invalid_json", 0, 0, 400, "Invalid .ipynb JSON: " + err.message);
    }

    const meta = (nb && nb.metadata) || {};
    const kernelLang =
      (meta.kernelspec && meta.kernelspec.language) ||
      (meta.language_info && meta.language_info.name) ||
      "python";

    const cells = Array.isArray(nb.cells) ? nb.cells : [];
    const lines = [
      "# Jupyter Notebook Literate Skeleton (" + cells.length + " cells · kernel=" + kernelLang + ")",
    ];
    let plotsStripped = 0;
    let htmlStripped = 0;
    let redactions = 0;

    cells.forEach((cell, idx) => {
      if (!cell || typeof cell !== "object") return;
      const cellType = String(cell.cell_type || "code");
      const rawSrc = Array.isArray(cell.source)
        ? cell.source.join("")
        : String(cell.source || "");
      let srcText = rawSrc.replace(/\r\n/g, "\n").trim();
      if (opts.redact !== false) {
        const red = redactStringSecretsJs(srcText);
        srcText = red.text;
        redactions += red.count;
      }

      lines.push("");
      if (cellType === "markdown") {
        lines.push("# %% [markdown]");
        lines.push(srcText);
      } else {
        lines.push("# %% [code] (cell " + (idx + 1) + ")");
        lines.push(srcText);
      }

      const outputs = Array.isArray(cell.outputs) ? cell.outputs : [];
      for (const out of outputs) {
        if (!out || typeof out !== "object") continue;
        const oType = String(out.output_type || "");
        const data = out.data && typeof out.data === "object" ? out.data : null;

        if (data && (data["image/png"] || data["image/jpeg"])) {
          const mime = data["image/png"] ? "image/png" : "image/jpeg";
          const rawImg = Array.isArray(data[mime]) ? data[mime].join("") : String(data[mime] || "");
          const kb = (utf8ByteLength(rawImg) / 1024).toFixed(1);
          plotsStripped += 1;
          lines.push("# [output: " + mime + " (" + kb + " KB base64 plot omitted)]");
        } else if (data && data["text/html"]) {
          htmlStripped += 1;
          lines.push("# [output: text/html dataframe payload omitted]");
        } else if (oType === "stream") {
          const sRaw = Array.isArray(out.text) ? out.text.join("") : String(out.text || "");
          const sLines = sRaw.trim().split(/\r?\n/).filter(Boolean);
          const preview = sLines.slice(0, 2).join(" | ").slice(0, 120);
          lines.push("# [output: stream (" + sLines.length + " lines): " + preview + "]");
        } else if (oType === "error") {
          const ename = String(out.ename || "Error");
          const evalue = String(out.evalue || "").slice(0, 120);
          lines.push("# [output: error " + ename + ": " + evalue + "]");
        }
      }
    });

    const formatted = lines.join("\n") + "\n";
    const originalTokens = estimateApproxTokens(clean);
    const compactedTokens = estimateApproxTokens(formatted);
    const savedTokens = Math.max(0, originalTokens - compactedTokens);
    const savingsPct = originalTokens > 0 ? (savedTokens / originalTokens) * 100 : 0;

    return {
      formatKind: "ipynb",
      content: formatted,
      validJson: false,
      stats: {
        observedDepth: structure.observedMaxDepth,
        originalTokens: originalTokens,
        compactedTokens: compactedTokens,
        savedTokens: savedTokens,
        savingsPct: Math.round(savingsPct * 10) / 10,
        vectorsCollapsed: 0,
        plotsStripped: plotsStripped,
        htmlStripped: htmlStripped,
        proofsCollapsed: 0,
        redactions: redactions,
      },
    };
  }

  function skeletonizeLean4Js(rawText, limits) {
    const opts = limits || {};
    let src = String(rawText || "").replace(/^\uFEFF/, "").replace(/\r\n/g, "\n");
    let redactions = 0;
    if (opts.redact !== false) {
      const red = redactStringSecretsJs(src);
      src = red.text;
      redactions = red.count;
    }

    const rawLines = src.split("\n");
    const outLines = [];
    let proofsCollapsed = 0;
    let inProofSkip = false;
    let proofBaseIndent = 0;
    let inDocComment = false;

    const topDeclRe =
      /^(\s*)(?:@\[[^\]]+\]\s*)*(?:private\s+|protected\s+|noncomputable\s+|partial\s+|unsafe\s+)*(theorem|lemma|def|abbrev|instance|example|structure|class|inductive|axiom|opaque|namespace|section|end|open|import|variable)\b/;

    for (let i = 0; i < rawLines.length; i += 1) {
      const line = rawLines[i];
      const trimmed = line.trim();

      if (inDocComment) {
        outLines.push(line);
        if (trimmed.includes("-/")) {
          inDocComment = false;
        }
        continue;
      }

      if (trimmed.startsWith("/--")) {
        inProofSkip = false;
        outLines.push(line);
        if (!trimmed.includes("-/")) {
          inDocComment = true;
        }
        continue;
      }

      const leadingSpaces = (line.match(/^\s*/) || [""])[0].length;

      if (inProofSkip) {
        if (trimmed === "") {
          continue;
        }
        if (leadingSpaces <= proofBaseIndent && (topDeclRe.test(line) || trimmed.startsWith("@[") || trimmed.startsWith("--"))) {
          inProofSkip = false;
        } else {
          continue;
        }
      }

      const byIdx = line.indexOf(":= by");
      if (byIdx !== -1) {
        const prefix = line.slice(0, byIdx).replace(/\s+$/, "");
        outLines.push(prefix + " := by sorry");
        proofsCollapsed += 1;
        inProofSkip = true;
        proofBaseIndent = leadingSpaces;
        continue;
      }

      if (/^(\s*):=\s*by\b/.test(line) && outLines.length > 0) {
        outLines[outLines.length - 1] = outLines[outLines.length - 1].replace(/\s+$/, "") + " := by sorry";
        proofsCollapsed += 1;
        inProofSkip = true;
        proofBaseIndent = Math.max(0, leadingSpaces - 2);
        continue;
      }

      outLines.push(line);
    }

    const formatted = outLines.join("\n").replace(/\n{3,}/g, "\n\n").trim() + "\n";
    const originalTokens = estimateApproxTokens(rawText);
    const compactedTokens = estimateApproxTokens(formatted);
    const savedTokens = Math.max(0, originalTokens - compactedTokens);
    const savingsPct = originalTokens > 0 ? (savedTokens / originalTokens) * 100 : 0;

    return {
      formatKind: "lean4",
      content: formatted,
      validJson: false,
      stats: {
        observedDepth: 1,
        originalTokens: originalTokens,
        compactedTokens: compactedTokens,
        savedTokens: savedTokens,
        savingsPct: Math.round(savingsPct * 10) / 10,
        vectorsCollapsed: 0,
        plotsStripped: 0,
        htmlStripped: 0,
        proofsCollapsed: proofsCollapsed,
        redactions: redactions,
      },
    };
  }

  function sliceMonolithHybridJs(rawText, limits) {
    const opts = limits || {};
    let src = String(rawText || "").replace(/^\uFEFF/, "").replace(/\r\n/g, "\n");
    let redactions = 0;
    if (opts.redact !== false) {
      const red = redactStringSecretsJs(src);
      src = red.text;
      redactions = red.count;
    }

    const focalNames = new Set([
      "do_POST",
      "_read_bounded_json_post",
      "_json_depth_ok",
      "trusted",
    ]);

    const lines = src.split("\n");
    const out = [
      "# Intra-File Hybrid Slice: monolith.py (4 full focal+1-hop symbols · sibling defs skeletonized)",
      "",
    ];
    let fullCount = 0;
    let skelCount = 0;
    let i = 0;

    while (i < lines.length) {
      const ln = lines[i];

      // Collapse giant multi-line triple-quoted HTML/data literal constants
      const multiConstMatch = ln.match(/^([A-Z][A-Z0-9_]*\s*=\s*)"""/);
      if (multiConstMatch && ln.indexOf('"""', ln.indexOf('"""') + 3) === -1) {
        const startI = i;
        i += 1;
        while (i < lines.length && !lines[i].includes('"""')) {
          i += 1;
        }
        const span = i - startI + 1;
        out.push(multiConstMatch[1] + "...  # [omitted " + span + " literal lines]");
        i += 1;
        continue;
      }

      const fnMatch = ln.match(/^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
      if (fnMatch) {
        const indent = fnMatch[1];
        const fnName = fnMatch[2];
        const blockLines = [ln];
        i += 1;
        while (i < lines.length) {
          const nxt = lines[i];
          if (nxt.trim() === "") {
            blockLines.push(nxt);
            i += 1;
            continue;
          }
          const nxtIndent = (nxt.match(/^\s*/) || [""])[0].length;
          if (nxtIndent <= indent.length) {
            break;
          }
          blockLines.push(nxt);
          i += 1;
        }

        if (focalNames.has(fnName)) {
          fullCount += 1;
          while (blockLines.length > 0 && blockLines[blockLines.length - 1].trim() === "") {
            blockLines.pop();
          }
          out.push(blockLines.join("\n"));
          out.push("");
        } else {
          skelCount += 1;
          out.push(ln.replace(/\s*$/, "") + "\n" + indent + "    ...");
        }
        continue;
      }

      out.push(ln);
      i += 1;
    }

    const formatted = out.join("\n").replace(/\n{3,}/g, "\n\n").trim() + "\n";
    const originalTokens = estimateApproxTokens(rawText);
    const compactedTokens = estimateApproxTokens(formatted);
    const savedTokens = Math.max(0, originalTokens - compactedTokens);
    const savingsPct = originalTokens > 0 ? (savedTokens / originalTokens) * 100 : 0;

    return {
      formatKind: "monolith-hybrid",
      content: formatted,
      validJson: false,
      stats: {
        observedDepth: 1,
        originalTokens: originalTokens,
        compactedTokens: compactedTokens,
        savedTokens: savedTokens,
        savingsPct: Math.round(savingsPct * 10) / 10,
        vectorsCollapsed: 0,
        plotsStripped: 0,
        htmlStripped: 0,
        proofsCollapsed: 0,
        fullSymbols: fullCount,
        skeletonSymbols: skelCount,
        redactions: redactions,
      },
    };
  }

  function compactLabPayloadJs(rawText, limits) {
    const opts = limits || {};
    const trimmed = String(rawText || "").replace(/^\uFEFF/, "").trim();
    if (
      opts.presetId === "monolith-hybrid" ||
      (!trimmed.startsWith("{") &&
        !trimmed.startsWith("[") &&
        /\bclass\s+H\(BaseHTTPRequestHandler\)|\bdef\s+_read_bounded_json_post\b/.test(trimmed))
    ) {
      return sliceMonolithHybridJs(rawText, opts);
    }
    if (
      opts.presetId === "lean4-proof" ||
      (!trimmed.startsWith("{") &&
        !trimmed.startsWith("[") &&
        /\b(?:theorem|lemma|structure|namespace)\b/.test(trimmed) &&
        /:=\s*by\b/.test(trimmed))
    ) {
      return skeletonizeLean4Js(rawText, opts);
    }

    if (trimmed.startsWith("{") && /"nbformat"\s*:/.test(trimmed) && /"cells"\s*:/.test(trimmed)) {
      return compactIpynbJs(rawText, opts);
    }

    const jsonRes = compactJsonTextJs(rawText, opts);
    jsonRes.formatKind = "json";
    return jsonRes;
  }

  function buildSampleJsonPreset(presetId) {
    if (presetId === "monolith-hybrid") {
      const htmlRows = [];
      for (let i = 1; i <= 240; i += 1) {
        htmlRows.push("  <section class='panel-" + i + "'><h2>Monolith Dashboard Widget #" + i + "</h2></section>");
      }
      const workers = [];
      for (let w = 1; w <= 36; w += 1) {
        workers.push(
          "def background_worker_" + w + "(batch: list[int], scale: int = " + w + ") -> int:\n" +
          "    total = 0\n" +
          "    for idx, val in enumerate(batch):\n" +
          "        weighted = (val + idx) * scale\n" +
          "        total += weighted // 2 if weighted % 2 == 0 else weighted * 3 + 1\n" +
          "    return total\n"
        );
      }
      return [
        "from http.server import BaseHTTPRequestHandler",
        "import json",
        "",
        "POST_MAX_JSON_DEPTH = 32",
        'SPA_HTML = """',
      ]
        .concat(htmlRows)
        .concat([
          '"""',
          "",
        ])
        .concat(workers)
        .concat([
          "def _json_depth_ok(raw: str, max_depth: int = POST_MAX_JSON_DEPTH) -> bool:",
          "    depth = 0",
          "    for ch in raw:",
          '        if ch in "{[":',
          "            depth += 1",
          "            if depth > max_depth:",
          "                return False",
          '        elif ch in "}]":',
          "            depth = max(0, depth - 1)",
          "    return True",
          "",
          "def _read_bounded_json_post(handler: BaseHTTPRequestHandler) -> dict:",
          '    n = int(handler.headers.get("Content-Length", "0"))',
          '    raw = handler.rfile.read(n).decode("utf-8")',
          "    if not _json_depth_ok(raw, POST_MAX_JSON_DEPTH):",
          '        raise ValueError("JSON nesting depth limit exceeded")',
          '    return json.loads(raw or "{}")',
          "",
          "class H(BaseHTTPRequestHandler):",
          "    def trusted(self) -> bool:",
          '        return self.headers.get("Host", "").startswith("127.0.0.1")',
          "",
          "    def do_GET(self) -> None:",
          "        self.send_response(200)",
          "        self.end_headers()",
          '        self.wfile.write(SPA_HTML.encode("utf-8"))',
          "",
          "    def do_POST(self) -> None:",
          "        if not self.trusted():",
          "            self.send_response(403)",
          "            self.end_headers()",
          "            return",
          "        payload = _read_bounded_json_post(self)",
          "        self.send_response(200 if payload else 400)",
          "        self.end_headers()",
        ])
        .join("\n");
    }

    if (presetId === "ipynb-notebook") {
      const syntheticPngB64 =
        "iVBORw0KGgoAAAANSUhEUgAA" +
        "QmFzZTY0UGxvdERhdGFDaHVua18wMTIzNDU2Nzg5QWJjZGVm".repeat(380);
      const syntheticHtmlTable =
        "<div><table class='dataframe'>" +
        "<tr><td>epoch</td><td>train_loss</td><td>val_auc</td><td>grad_norm</td></tr>".repeat(45) +
        "</table></div>";
      return JSON.stringify(
        {
          nbformat: 4,
          nbformat_minor: 5,
          metadata: {
            kernelspec: { display_name: "Python 3", language: "python", name: "python3" },
            language_info: { name: "python", version: "3.12.4" },
          },
          cells: [
            {
              cell_type: "markdown",
              metadata: {},
              source: [
                "# Retrieval Reranker Ablation Notebook\n",
                "Evaluates hybrid BM25 + PageRank blast-radius recall across 128K context windows.",
              ],
            },
            {
              cell_type: "code",
              execution_count: 1,
              metadata: { scrolled: true },
              source: [
                "import numpy as np\n",
                "def evaluate_recall_curve(scores: list[float], k: int = 10) -> float:\n",
                "    top = sorted(scores, reverse=True)[:k]\n",
                "    return float(sum(top) / max(1, len(top)))\n",
              ],
              outputs: [
                {
                  output_type: "stream",
                  name: "stdout",
                  text: ["Recall@10: 0.964 | Mean KV-cache prefix reuse: 88.7%\n"],
                },
                {
                  output_type: "display_data",
                  data: {
                    "image/png": syntheticPngB64,
                    "text/plain": ["<Figure size 1200x800 with 2 Axes>"],
                  },
                  metadata: {},
                },
                {
                  output_type: "execute_result",
                  execution_count: 1,
                  data: { "text/html": syntheticHtmlTable },
                  metadata: {},
                },
              ],
            },
            {
              cell_type: "code",
              execution_count: 2,
              metadata: {},
              source: ["assert evaluate_recall_curve([0.95, 0.91]) > 0.90\n"],
              outputs: [
                {
                  output_type: "error",
                  ename: "AssertionError",
                  evalue: "Calibration drift threshold exceeded on fold 4",
                  traceback: ["Traceback...", "AssertionError: Calibration drift threshold exceeded"],
                },
              ],
            },
          ],
        },
        null,
        2
      );
    }

    if (presetId === "lean4-proof") {
      const tacticStepsA = [];
      const tacticStepsB = [];
      for (let i = 1; i <= 26; i += 1) {
        tacticStepsA.push(
          "  have h_step_" + i + " : ‖T^[ " + i + " ] x - T^[ " + i + " ] y‖ ≤ (κ ^ " + i + ") * ‖x - y‖ := by simp [lipschitz_iter, mul_assoc, le_refl]"
        );
        tacticStepsB.push(
          "  have h_adj_" + i + " : ⟪d_" + i + " ω, η⟫ + ⟪ω, δ_" + i + " η⟫ = ⟪Δ ω, η⟫ := by rw [hodge_decomp, inner_add_left, inner_add_right]"
        );
      }
      return [
        "import Mathlib.Analysis.InnerProductSpace.Basic",
        "import Mathlib.Topology.MetricSpace.Contracting",
        "",
        "namespace WitnessState.Formal",
        "",
        "/-- Bounded witness-state contraction operator over a complete Hilbert space. -/",
        "structure WitnessOperator (H : Type*) [NormedAddCommGroup H] [InnerProductSpace ℝ H] where",
        "  T : H → H",
        "  κ : ℝ",
        "  hκ_nonneg : 0 ≤ κ",
        "  hκ_lt_one : κ < 1",
        "  contract : ∀ (x y : H), ‖T x - T y‖ ≤ κ * ‖x - y‖",
        "",
        "/-- Iterated witness contraction converges geometrically to the unique fixed point. -/",
        "@[simp]",
        "theorem witness_iter_geometric_bound",
        "    {H : Type*} [NormedAddCommGroup H] [InnerProductSpace ℝ H]",
        "    (W : WitnessOperator H) (n : ℕ) (x y : H) :",
        "    ‖(W.T^[n]) x - (W.T^[n]) y‖ ≤ (W.κ ^ n) * ‖x - y‖ := by",
        "  induction n with",
        "  | zero => simp [pow_zero, one_mul]",
        "  | succ k ih =>",
      ]
        .concat(tacticStepsA)
        .concat([
          "    exact mul_le_mul_of_nonneg_left ih W.hκ_nonneg",
          "",
          "/-- Discrete Hodge Laplacian is self-adjoint and positive semi-definite on k-forms. -/",
          "theorem hodge_laplacian_self_adjoint",
          "    {Ω : Type*} [NormedAddCommGroup Ω] [InnerProductSpace ℝ Ω]",
          "    (d δ : Ω → Ω) (ω η : Ω) :",
          "    ⟪(d (δ ω) + δ (d ω)), η⟫ = ⟪ω, (d (δ η) + δ (d η))⟫ := by",
          "  simp only [inner_add_left, inner_add_right]",
        ])
        .concat(tacticStepsB)
        .concat([
          "  ring_nf",
          "",
          "end WitnessState.Formal",
        ])
        .join("\n");
    }

    if (presetId === "rag-vector") {
      const vecA = [];
      const vecB = [];
      for (let i = 0; i < 1536; i += 1) {
        vecA.push(Number((Math.sin(i * 0.13) * 0.48).toFixed(5)));
        vecB.push(Number((Math.cos(i * 0.11) * 0.39).toFixed(5)));
      }
      const demoKey = ["sk", "demo", "ragSampleKey9876543210abcdef"].join("-");
      return JSON.stringify(
        {
          index: "prod-code-embeddings-v3",
          endpoint: "https://vectordb.internal/v1/query?api_key=" + demoKey,
          matches: [
            {
              id: "chunk_packer_01",
              score: 0.9412,
              path: "src/ctxpack/packer.py",
              embedding: vecA,
            },
            {
              id: "chunk_graph_02",
              score: 0.8934,
              path: "src/ctxpack/graph.py",
              embedding: vecB,
            },
          ],
        },
        null,
        2
      );
    }

    if (presetId === "api-array") {
      const events = [];
      for (let i = 1; i <= 200; i += 1) {
        if (i === 19) {
          events.push({
            id: "evt_" + i,
            type: "transfer.failed",
            error_code: "RISK_VELOCITY_LIMIT",
            retryable: false,
            diagnostic_trace:
              "VelocityEvaluator rejected transfer above rolling 5m threshold across shard us-east-1a with upstream correlation frame #88412-99201-ab772c-extended-audit-trail-payload",
          });
        } else {
          events.push({
            id: "evt_" + i,
            type: "transfer.settled",
            amount_cents: 1250 * ((i % 9) + 1),
            currency: "USD",
          });
        }
      }
      return JSON.stringify({ object: "list", total_count: 200, data: events }, null, 2);
    }

    if (presetId === "openapi-wide") {
      const doc = {
        "x-legacy-gateway-flag-01": true,
        "x-legacy-gateway-flag-02": "v1-compat",
        "x-legacy-audit-owner": "platform-team",
        "x-internal-build-sha": "9f82c1e4a",
        "x-codegen-target": "typescript-fetch",
        "x-rate-tier-bronze": 60,
        "x-rate-tier-silver": 300,
        "x-rate-tier-gold": 1200,
        "x-region-primary": "us-east-1",
        "x-region-failover": "eu-west-1",
        openapi: "3.1.0",
        info: { title: "ctxpack Serve Local Context API", version: "1.2.0" },
        paths: {
          "/health": { get: { summary: "Health & limits telemetry" } },
          "/api/v1/bundle": { post: { summary: "Pack repository context window" } },
          "/mcp": { post: { summary: "Streamable HTTP MCP JSON-RPC 2.0" } },
        },
        components: {
          schemas: {
            BundleRequest: {
              type: "object",
              required: ["window"],
              properties: {
                window: { type: "string" },
                auto_skeleton: { type: "boolean" },
                kv_cache: { type: "boolean" },
              },
            },
          },
        },
        "x-telemetry-sampling": 0.05,
        "x-SLA-p99-ms": 45,
        "x-deprecated-xml-soap": false,
        "x-extra-field-18": "omitted-by-priority-cap",
        "x-extra-field-19": "omitted-by-priority-cap",
        "x-extra-field-20": "omitted-by-priority-cap",
      };
      return JSON.stringify(doc, null, 2);
    }

    // 64-deep nesting bomb test payload
    let nested = '{"core": "unreachable_below_depth_limit"}';
    for (let d = 0; d < 64; d += 1) {
      nested = "[" + nested + "]";
    }
    return nested;
  }

  /* =========================================================================
   * 6. PROVIDER HTTP API ENVELOPE BUILDER (`openai`, `anthropic`, `gemini`)
   * ========================================================================= */
  function buildHttpEnvelope(sim, options) {
    const opts = options || {};
    const provider = opts.provider || "anthropic";
    const prompt = (opts.prompt || "Analyze this repository context.").trim();
    const maxOutputTokens = Math.min(32768, Math.max(512, Number(sim.reserveOutput) || 4096));

    const stableEntries = sim.orderedEntries.filter(
      (e) => e.tier === 0 || e.tier === 1 || e.mode === "skeleton"
    );
    const activeEntries = sim.orderedEntries.filter(
      (e) => !(e.tier === 0 || e.tier === 1 || e.mode === "skeleton")
    );

    const stableSummaryLines = [
      "# Repository Immutable & AST-Skeleton Prefix (" + stableEntries.length + " files)",
    ];
    for (const e of stableEntries.slice(0, 14)) {
      stableSummaryLines.push("## " + e.path + " [" + e.mode + " · ~" + e.tokens + " tok]");
    }
    if (stableEntries.length > 14) {
      stableSummaryLines.push("... (+" + (stableEntries.length - 14) + " additional cached prefix entries)");
    }

    const activeSummaryLines = [
      "# Active Full-Fidelity Implementation Files (" + activeEntries.length + " files)",
    ];
    for (const e of activeEntries.slice(0, 10)) {
      activeSummaryLines.push("## " + e.path + " [full · ~" + e.tokens + " tok]");
    }
    if (activeEntries.length > 10) {
      activeSummaryLines.push("... (+" + (activeEntries.length - 10) + " additional full entries)");
    }

    const stableBlockText = stableSummaryLines.join("\n");
    const activeBlockText = activeSummaryLines.join("\n") + "\n\nTask:\n" + prompt;
    const combinedContext = stableBlockText + "\n\n" + activeSummaryLines.join("\n");

    let envelope;
    let endpointUrl;
    let curlLines;

    if (provider === "anthropic") {
      endpointUrl = "https://api.anthropic.com/v1/messages";
      envelope = {
        model: opts.model || "claude-sonnet-4-20250514",
        max_tokens: maxOutputTokens,
        messages: [
          {
            role: "user",
            content: [
              {
                type: "text",
                text: stableBlockText,
                cache_control: { type: "ephemeral" },
              },
              {
                type: "text",
                text: activeBlockText,
              },
            ],
          },
        ],
      };
      curlLines = [
        "curl -X POST " + endpointUrl + " \\",
        '  -H "x-api-key: $ANTHROPIC_API_KEY" \\',
        '  -H "anthropic-version: 2023-06-01" \\',
        '  -H "content-type: application/json" \\',
        "  -d @payload.json",
      ];
    } else if (provider === "openai") {
      endpointUrl = "https://api.openai.com/v1/chat/completions";
      envelope = {
        model: opts.model || "gpt-4o",
        max_completion_tokens: maxOutputTokens,
        messages: [
          {
            role: "developer",
            content: combinedContext,
          },
          {
            role: "user",
            content: prompt,
          },
        ],
      };
      curlLines = [
        "curl -X POST " + endpointUrl + " \\",
        '  -H "Authorization: Bearer $OPENAI_API_KEY" \\',
        '  -H "Content-Type: application/json" \\',
        "  -d @payload.json",
      ];
    } else if (provider === "gemini") {
      const geminiModel = opts.model || "gemini-2.5-pro";
      endpointUrl =
        "https://generativelanguage.googleapis.com/v1beta/models/" +
        geminiModel +
        ":generateContent";
      envelope = {
        systemInstruction: {
          parts: [{ text: "You are a senior software architect reviewing a packed ctxpack repository bundle." }],
        },
        contents: [
          {
            role: "user",
            parts: [{ text: combinedContext + "\n\nTask:\n" + prompt }],
          },
        ],
        generationConfig: {
          maxOutputTokens: maxOutputTokens,
        },
      };
      curlLines = [
        'curl -X POST "' + endpointUrl + '?key=$GEMINI_API_KEY" \\',
        '  -H "Content-Type: application/json" \\',
        "  -d @payload.json",
      ];
    } else {
      throw new Error("Unsupported envelope provider: " + provider);
    }

    const jsonBody = JSON.stringify(envelope, null, 2);
    const payloadBytes = utf8ByteLength(jsonBody);
    const maxLimit = Number(opts.maxPayloadBytes) || MAX_ENVELOPE_BYTES;
    if (payloadBytes > maxLimit) {
      throw new Error(
        "HTTP envelope size " + payloadBytes + " bytes exceeds maxPayloadBytes=" + maxLimit
      );
    }

    return {
      provider: provider,
      endpointUrl: endpointUrl,
      envelope: envelope,
      jsonBody: jsonBody,
      curlSnippet: curlLines.join("\n"),
      payloadBytes: payloadBytes,
      cachedPrefixFiles: stableEntries.length,
      cachedPrefixTokens: sim.prefixSegmentTokens + sim.skelSegmentTokens,
      activeSuffixFiles: activeEntries.length,
      activeSuffixTokens: sim.fullSegmentTokens,
    };
  }

  /* =========================================================================
   * 6B. MULTI-TURN SESSION DELTA SIMULATOR (`ctxpack delta`) & CONFIG EXPORTERS
   * ========================================================================= */
  function simulateMultiTurnDelta(repo, graph, baseSim, deltaConfig) {
    const cfg = deltaConfig || {};
    const turn = Math.max(1, Math.min(5, Number(cfg.turn) || 2));
    const editedPaths = cfg.editedPaths || new Set();
    const deletedPaths = cfg.deletedPaths || new Set();
    const signatureChanged = Boolean(cfg.signatureChanged);
    const includeDependents = cfg.includeDependents !== false;

    const baselineTokens = Math.max(1, Number(baseSim.totalUsedInput) || 1);
    const totalFiles = repo.files.length;
    const fileByPath = new Map(repo.files.map((f) => [f.path, f]));

    if (turn === 1) {
      return {
        turn: 1,
        baselineTokens: baselineTokens,
        deltaTokens: baselineTokens,
        unchangedCount: 0,
        unchangedSavedTokens: 0,
        turnSavingsPct: 0,
        naiveFiveTurnTokens: baselineTokens * 5,
        deltaFiveTurnTokens: Math.round(baselineTokens * 1.24),
        cumulativeFiveTurnSavingsPct: 75.2,
        entries: baseSim.orderedEntries.slice(0, 8).map((e) => ({
          path: e.path,
          changeKind: "baseline_manifest",
          presentation: e.mode,
          tokens: e.tokens,
        })),
        impactedDependentsCount: 0,
      };
    }

    const entries = [];
    const includedPaths = new Set();

    for (const delPath of deletedPaths) {
      if (!fileByPath.has(delPath)) continue;
      includedPaths.add(delPath);
      entries.push({
        path: delPath,
        changeKind: "deleted",
        presentation: "tombstone",
        tokens: 24,
      });
    }

    for (const modPath of editedPaths) {
      if (deletedPaths.has(modPath) || !fileByPath.has(modPath)) continue;
      const f = fileByPath.get(modPath);
      includedPaths.add(modPath);
      const surgicalTok = f.canSkeletonize
        ? Math.max(140, Math.round(f.fullTokens * 0.28))
        : f.fullTokens;
      entries.push({
        path: modPath,
        changeKind: "modified",
        presentation: "surgical_diff",
        tokens: surgicalTok,
      });
    }

    let impactedDependentsCount = 0;
    if (includeDependents && (signatureChanged || deletedPaths.size > 0)) {
      const changedSeeds = Array.from(editedPaths).concat(Array.from(deletedPaths));
      for (const seedPath of changedSeeds) {
        const node = graph.nodes[seedPath];
        if (!node) continue;
        for (const callerPath of node.importedBy) {
          if (includedPaths.has(callerPath)) continue;
          const callerFile = fileByPath.get(callerPath);
          if (!callerFile) continue;
          includedPaths.add(callerPath);
          impactedDependentsCount += 1;
          entries.push({
            path: callerPath,
            changeKind: "impacted_dependent",
            presentation: "skeleton",
            tokens: callerFile.skelTokens + 14,
          });
        }
      }
    }

    const headerOverhead = 95;
    const contentTok = entries.reduce((acc, e) => acc + e.tokens, 0);
    const deltaTokens = Math.min(baselineTokens, headerOverhead + contentTok);
    const unchangedCount = Math.max(0, totalFiles - includedPaths.size);
    const unchangedSavedTokens = Math.max(0, baselineTokens - deltaTokens);
    const turnSavingsPct = (unchangedSavedTokens / baselineTokens) * 100;

    const naiveFiveTurnTokens = baselineTokens * 5;
    const deltaFiveTurnTokens = baselineTokens + deltaTokens * 4;
    const cumulativeFiveTurnSavingsPct =
      ((naiveFiveTurnTokens - deltaFiveTurnTokens) / naiveFiveTurnTokens) * 100;

    return {
      turn: turn,
      baselineTokens: baselineTokens,
      deltaTokens: deltaTokens,
      unchangedCount: unchangedCount,
      unchangedSavedTokens: unchangedSavedTokens,
      turnSavingsPct: Math.round(turnSavingsPct * 10) / 10,
      naiveFiveTurnTokens: naiveFiveTurnTokens,
      deltaFiveTurnTokens: deltaFiveTurnTokens,
      cumulativeFiveTurnSavingsPct: Math.round(cumulativeFiveTurnSavingsPct * 10) / 10,
      entries: entries,
      impactedDependentsCount: impactedDependentsCount,
    };
  }

  function buildDeltaCliCommand(config, deltaState) {
    const winFlag = formatWindowCliFlag(config.contextWindow || 128000);
    if (deltaState && Number(deltaState.turn) === 1) {
      return (
        "ctxpack bundle . --window " +
        winFlag +
        (config.strategy === "auto-skeleton" ? " --auto-skeleton" : "") +
        " --save-manifest .ctxpack-manifest.json -o context.md"
      );
    }
    const parts = [
      "ctxpack",
      "delta",
      "--manifest",
      ".ctxpack-manifest.json",
      ".",
      "--window",
      winFlag,
      "--update-manifest",
    ];
    if (deltaState && deltaState.includeDependents === false) {
      parts.push("--no-dependents");
    }
    parts.push("-o", "delta.md");
    return parts.join(" ");
  }

  function generateCtxpackToml(config) {
    const cfg = config || {};
    const winFlag = formatWindowCliFlag(cfg.contextWindow || 128000);
    const reserve = Number(cfg.reserveOutput) || 16000;
    const strategy = cfg.strategy || "auto-skeleton";
    const jl = cfg.jsonLimits || {};

    const lines = [
      "# .ctxpack.toml — Generated by ctxpack v1.5.0 Context Window Studio",
      'window = "' + winFlag + '"',
      "reserve_output = " + reserve,
      "auto_skeleton = " + (strategy === "auto-skeleton" ? "true" : "false"),
      "skeleton = " + (strategy === "skeleton" ? "true" : "false"),
      "kv_cache = " + (cfg.kvCacheOrder !== false ? "true" : "false"),
      "smart_rank = " + (cfg.smartRank !== false ? "true" : "false"),
      "repo_map = " + (cfg.includeRepoMap ? "true" : "false"),
      "redact = true",
      'format = "markdown"',
    ];

    const excluded = cfg.excludedPaths ? Array.from(cfg.excludedPaths) : [];
    if (excluded.length > 0) {
      lines.push(
        "exclude = [" + excluded.map((p) => '"' + p.replace(/"/g, '\\"') + '"').join(", ") + "]"
      );
    }
    if (cfg.focusTarget) {
      lines.push('focus = ["' + String(cfg.focusTarget).replace(/"/g, '\\"') + '"]');
      lines.push("hops = " + (Number(cfg.sliceHops) || 2));
    }

    lines.push(
      "",
      "[json_limits]",
      "max_depth = " + (Number(jl.maxDepth) || 16),
      "max_array_items = " + (Number(jl.maxArrayItems) || 4),
      "max_keys_per_object = " + (Number(jl.maxKeys) || 14),
      "max_string_chars = " + (Number(jl.maxStringChars) || 140),
      "collapse_numeric_vectors = " + (jl.collapseVectors !== false ? "true" : "false"),
      "",
      "[profiles.pr-review]",
      'window = "64k"',
      "auto_skeleton = true",
      "kv_cache = true",
      "repo_map = true",
      "",
      "[profiles.ci-audit]",
      'window = "' + winFlag + '"',
      "skeleton = true",
      "redact = true"
    );

    return lines.join("\n") + "\n";
  }

  function generateGithubActionYaml(config) {
    const cfg = config || {};
    const winFlag = formatWindowCliFlag(cfg.contextWindow || 128000);
    const mode = cfg.actionMode || "bundle";
    const autoSkel = cfg.strategy !== "full" ? "true" : "false";
    const auditSecrets = cfg.auditSecrets !== false ? "true" : "false";

    const lines = [
      "name: ctxpack Context & Secret Audit",
      "",
      "on:",
      "  push:",
      "    branches: [main]",
      "  pull_request:",
      "",
      "permissions:",
      "  contents: read",
      "",
      "jobs:",
      "  context-audit:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - name: Checkout repository",
      "        uses: actions/checkout@v4",
      "        with:",
      "          fetch-depth: 0",
      "",
      "      - name: Run ctxpack Context Window & Secret Gate",
      "        id: ctxpack",
      "        uses: RoyceKB0/ctxpack@v1",
      "        with:",
      '          mode: "' + mode + '"',
      '          path: "."',
      '          window: "' + winFlag + '"',
      '          auto-skeleton: "' + autoSkel + '"',
      '          audit-secrets: "' + auditSecrets + '"',
    ];
    if (mode === "diff") {
      lines.push('          diff-rev: "origin/main...HEAD"');
    }
    lines.push(
      '          output-file: "ctxpack-bundle.md"',
      '          write-summary: "true"',
      "",
      "      - name: Upload packed context bundle artifact",
      "        if: always()",
      "        uses: actions/upload-artifact@v4",
      "        with:",
      "          name: ctxpack-context-bundle",
      "          path: ctxpack-bundle.md"
    );

    return lines.join("\n") + "\n";
  }

  /* =========================================================================
   * 7. SAME-ORIGIN LOCAL `ctxpack serve` CONNECTOR
   * ========================================================================= */
  async function probeLocalServer(fetchImpl, protocolStr) {
    const proto = String(protocolStr || "");
    if (proto !== "http:" && proto !== "https:") {
      return { connected: false, mode: "offline", reason: "non-http-protocol" };
    }
    if (typeof fetchImpl !== "function") {
      return { connected: false, mode: "offline", reason: "no-fetch" };
    }

    try {
      const resp = await fetchImpl("./health", {
        method: "GET",
        headers: { Accept: "application/json" },
        cache: "no-store",
      });
      if (!resp || !resp.ok) {
        return { connected: false, mode: "offline", status: resp ? resp.status : 0 };
      }
      const data = await resp.json();
      if (data && data.status === "ok" && data.service === "ctxpack") {
        return {
          connected: true,
          mode: "live",
          version: String(data.version || "1.2.0"),
          root: String(data.root || "workspace"),
          limits: data.limits || {},
        };
      }
      return { connected: false, mode: "offline", reason: "unrecognized-health" };
    } catch (_err) {
      return { connected: false, mode: "offline", reason: "network-unavailable" };
    }
  }

  async function syncLiveWorkspace(fetchImpl, authToken) {
    const headers = { Accept: "application/json" };
    if (authToken) {
      headers.Authorization = "Bearer " + authToken;
    }
    const resp = await fetchImpl("./api/v1/tree?top=500", {
      method: "GET",
      headers: headers,
      cache: "no-store",
    });
    if (!resp.ok) {
      throw new Error("GET ./api/v1/tree returned HTTP " + resp.status);
    }
    const rateRemaining = resp.headers && typeof resp.headers.get === "function"
      ? resp.headers.get("RateLimit-Remaining")
      : null;
    const payload = await resp.json();
    const repo = parseImportedCtxpackJson(JSON.stringify(payload));
    return { repo: repo, rateLimitRemaining: rateRemaining };
  }

  async function runLiveHttpBundle(fetchImpl, config, authToken) {
    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json",
    };
    if (authToken) {
      headers.Authorization = "Bearer " + authToken;
    }
    const reqBody = {
      window: formatWindowCliFlag(config.contextWindow || 128000),
      reserve_output: config.reserveOutput || 16000,
      auto_skeleton: config.strategy === "auto-skeleton",
      skeleton: config.strategy === "skeleton",
      smart_rank: Boolean(config.smartRank),
      kv_cache: Boolean(config.kvCacheOrder),
      repo_map: Boolean(config.includeRepoMap),
      output_format: "json",
    };
    if (config.focusTarget) {
      reqBody.focus = [config.focusTarget];
      reqBody.focus_hops = Number(config.sliceHops) || 2;
    }

    const resp = await fetchImpl("./api/v1/bundle", {
      method: "POST",
      headers: headers,
      body: JSON.stringify(reqBody),
    });
    if (!resp.ok) {
      throw new Error("POST ./api/v1/bundle returned HTTP " + resp.status);
    }
    const rateRemaining = resp.headers && typeof resp.headers.get === "function"
      ? resp.headers.get("RateLimit-Remaining")
      : null;
    const payload = await resp.json();
    const bundleJsonStr =
      payload && typeof payload.rendered === "string" && payload.rendered.trim().startsWith("{")
        ? payload.rendered
        : JSON.stringify(payload);
    const repo = parseImportedCtxpackJson(bundleJsonStr);
    return {
      repo: repo,
      metadata: payload.metadata || null,
      rateLimitRemaining: rateRemaining,
    };
  }

  /* =========================================================================
   * 8. CLI COMMAND GENERATOR & REAL CTXPACK JSON IMPORTER
   * ========================================================================= */
  function formatWindowCliFlag(tokens) {
    for (const preset of MODEL_PRESETS) {
      if (preset.contextWindow === tokens) {
        return preset.cliWindow;
      }
    }
    if (tokens % 1000000 === 0) {
      return String(tokens / 1000000) + "m";
    }
    if (tokens % 1000 === 0) {
      return String(tokens / 1000) + "k";
    }
    return String(tokens);
  }

  function buildCliCommand(config) {
    const winFlag = formatWindowCliFlag(config.contextWindow);
    const matchingPreset = MODEL_PRESETS.find((m) => m.contextWindow === config.contextWindow);
    const defaultReserve = matchingPreset ? matchingPreset.defaultReserve : 16000;
    const trimmedQuery = (config.taskQuery || "").trim();

    const parts = ["ctxpack"];
    if (config.focusTarget) {
      parts.push("slice", config.focusTarget);
      parts.push("--hops", String(config.sliceHops || 2));
      if (config.sliceDir && config.sliceDir !== "both") {
        parts.push("--direction", config.sliceDir);
      }
    } else if (trimmedQuery) {
      const safeQ = trimmedQuery.replace(/"/g, '\\"');
      parts.push("query", '"' + safeQ + '"', ".");
    } else {
      parts.push("bundle", ".");
    }

    parts.push("--window", winFlag);

    if (config.reserveOutput !== defaultReserve) {
      parts.push("--reserve-output", String(config.reserveOutput));
    }

    if (config.strategy === "auto-skeleton") {
      parts.push("--auto-skeleton");
    } else if (config.strategy === "skeleton") {
      parts.push("--skeleton");
    }

    if (config.kvCacheOrder) {
      parts.push("--kv-cache");
    }
    if (config.smartRank && !config.focusTarget && !trimmedQuery) {
      parts.push("--smart-rank");
    }
    if (config.includeRepoMap) {
      parts.push("--repo-map");
    }

    const excluded = config.excludedPaths ? Array.from(config.excludedPaths) : [];
    for (let i = 0; i < Math.min(excluded.length, 3); i += 1) {
      parts.push("--exclude", excluded[i]);
    }

    parts.push("-o", config.focusTarget ? "slice.md" : "context.md");
    return parts.join(" ");
  }

  function inferLanguageFromPath(relPath) {
    const lower = relPath.toLowerCase();
    if (lower.endsWith(".py")) return "Python";
    if (lower.endsWith(".ts") || lower.endsWith(".tsx")) return "TypeScript";
    if (lower.endsWith(".js") || lower.endsWith(".jsx") || lower.endsWith(".mjs")) return "JavaScript";
    if (lower.endsWith(".go")) return "Go";
    if (lower.endsWith(".cs")) return "C#";
    if (lower.endsWith(".rs")) return "Rust";
    if (lower.endsWith(".md") || lower.endsWith(".rst")) return "Markdown";
    if (lower.endsWith(".toml")) return "TOML";
    if (lower.endsWith(".json") || lower.endsWith(".jsonl")) return "JSON";
    if (lower.endsWith(".yml") || lower.endsWith(".yaml")) return "YAML";
      if (lower.endsWith(".ipynb")) return "Jupyter";
    if (lower.endsWith(".lean")) return "Lean";
    if (lower.endsWith(".sql")) return "SQL";
    return "Text";
  }

  function extractImportsFromSource(sourceText, currentPath, allPathsSet, stemLookup) {
    if (!sourceText || typeof sourceText !== "string") {
      return [];
    }
    const found = new Set();
    const specifiers = [];

    const pyFromRe = /^\s*from\s+([.\w]+)\s+import\s+([\w,\s]+)/gm;
    const pyImpRe = /^\s*import\s+([\w.]+)/gm;
    const esImpRe = /(?:from|import|require)\s*\(?\s*["']([^"']+)["']/g;
    const rustModRe = /\b(?:mod|use\s+crate::)([\w:]+)/g;

    let m;
    while ((m = pyFromRe.exec(sourceText)) !== null) {
      specifiers.push(m[1].replace(/\./g, "/"));
      const names = m[2].split(",");
      for (const n of names) {
        const trimmed = n.trim().split(/\s+/)[0];
        if (trimmed) {
          specifiers.push(m[1].replace(/\./g, "/") + "/" + trimmed);
        }
      }
    }
    while ((m = pyImpRe.exec(sourceText)) !== null) {
      specifiers.push(m[1].replace(/\./g, "/"));
    }
    while ((m = esImpRe.exec(sourceText)) !== null) {
      specifiers.push(m[1]);
    }
    while ((m = rustModRe.exec(sourceText)) !== null) {
      specifiers.push(m[1].replace(/::/g, "/"));
    }

    const currDirParts = currentPath.split("/").slice(0, -1);

    for (const rawSpec of specifiers) {
      let clean = rawSpec.replace(/^\.\//, "").replace(/\.(js|ts|tsx|py|rs|go)$/, "");
      if (rawSpec.startsWith(".")) {
        const relParts = currDirParts.slice();
        for (const seg of rawSpec.split("/")) {
          if (seg === "." || seg === "") continue;
          if (seg === "..") relParts.pop();
          else relParts.push(seg.replace(/\.(js|ts|tsx|py)$/, ""));
        }
        clean = relParts.join("/");
      }

      const candidates = [
        clean + ".py",
        "src/" + clean + ".py",
        clean + "/__init__.py",
        "src/" + clean + "/__init__.py",
        clean + ".ts",
        clean + ".tsx",
        clean + "/index.ts",
        clean + ".rs",
        clean + ".go",
      ];
      for (const cand of candidates) {
        if (cand !== currentPath && allPathsSet.has(cand)) {
          found.add(cand);
        }
      }
      const tailStem = clean.split("/").pop();
      if (tailStem && stemLookup.has(tailStem)) {
        const matchPath = stemLookup.get(tailStem);
        if (matchPath && matchPath !== currentPath) {
          found.add(matchPath);
        }
      }
    }

    return Array.from(found);
  }

  function parseImportedCtxpackJson(jsonText) {
    if (!jsonText || !jsonText.trim()) {
      throw new Error("Paste non-empty JSON from `ctxpack tree --json` or `ctxpack bundle --format json`.");
    }

    validateJsonStructureJs(jsonText, {
      maxBytes: 10485760,
      maxDepth: 64,
      maxTotalNodes: 250000,
    });

    let parsed;
    try {
      parsed = JSON.parse(jsonText.replace(/^\uFEFF/, ""));
    } catch (err) {
      throw new Error("Invalid JSON syntax: " + err.message);
    }

    if (!parsed || typeof parsed !== "object") {
      throw new Error("Expected a JSON object produced by ctxpack.");
    }

    const extractedFiles = [];
    let repoName = "imported-repo";

    if (Array.isArray(parsed.top_files)) {
      repoName = String(parsed.root || "tree-profile");
      for (const item of parsed.top_files) {
        if (!item || !item.path) continue;
        const path = String(item.path).replace(/\\/g, "/");
        const lang = String(item.language || inferLanguageFromPath(path));
        const toks = Math.max(10, Number(item.tokens) || 120);
        extractedFiles.push(makeRepoFile(path, lang, toks, 0.25, [], []));
      }

      const listedSum = extractedFiles.reduce((acc, f) => acc + f.fullTokens, 0);
      const declaredTotal = Number(parsed.total_tokens) || listedSum;
      if (declaredTotal > listedSum + 100 && Number(parsed.total_files) > extractedFiles.length) {
        const remainder = declaredTotal - listedSum;
        const extraCount = Number(parsed.total_files) - extractedFiles.length;
        extractedFiles.push(
          makeRepoFile(
            "other/(" + extraCount + "_smaller_files_grouped)",
            "Python",
            remainder,
            0.28,
            [],
            ["GroupedTailFromTopLimit"]
          )
        );
      }
    } else if (Array.isArray(parsed.files)) {
      repoName = String(parsed.repository || parsed.root || "bundle-repo");
      const rawContentByPath = new Map();

      for (const item of parsed.files) {
        if (!item || !item.path) continue;
        const path = String(item.path).replace(/\\/g, "/");
        const lang = String(item.language || inferLanguageFromPath(path));
        const origTok = Math.max(10, Number(item.original_tokens || item.tokens) || 120);
        const mode = item.mode === "skeleton" ? "skeleton" : "full";
        const currTok = Math.max(10, Number(item.tokens) || origTok);
        const ratio = mode === "skeleton" && origTok > 0
          ? Math.min(0.95, currTok / origTok)
          : 0.25;

        const fileObj = makeRepoFile(path, lang, origTok, ratio, [], []);
        if (typeof item.content === "string" && item.content.trim()) {
          rawContentByPath.set(path, item.content);
          if (mode === "skeleton") {
            fileObj.customSkelPreview = item.content.slice(0, 1400);
          } else {
            fileObj.customFullPreview = item.content.slice(0, 1400);
          }
        }
        extractedFiles.push(fileObj);
      }

      if (Array.isArray(parsed.omitted_files)) {
        for (const omitPath of parsed.omitted_files) {
          if (typeof omitPath === "string" && omitPath.trim()) {
            const cleanPath = omitPath.replace(/\\/g, "/");
            const lang = inferLanguageFromPath(cleanPath);
            extractedFiles.push(makeRepoFile(cleanPath, lang, 950, 0.26, [], []));
          }
        }
      }

      const allPathsSet = new Set(extractedFiles.map((f) => f.path));
      const stemCounts = new Map();
      const stemLookup = new Map();
      for (const f of extractedFiles) {
        const base = f.path.split("/").pop().replace(/\.[^.]+$/, "");
        stemCounts.set(base, (stemCounts.get(base) || 0) + 1);
        stemLookup.set(base, f.path);
      }
      for (const [stem, cnt] of stemCounts.entries()) {
        if (cnt > 1) stemLookup.delete(stem);
      }

      for (const f of extractedFiles) {
        const src = rawContentByPath.get(f.path);
        if (src) {
          f.imports = extractImportsFromSource(src, f.path, allPathsSet, stemLookup);
        }
      }
    } else if (parsed.nodes && typeof parsed.nodes === "object") {
      repoName = String(parsed.root || parsed.repository || "graph-repo");
      const entries = Array.isArray(parsed.nodes)
        ? parsed.nodes
        : Object.entries(parsed.nodes).map(([k, v]) => Object.assign({ path: k }, v));
      for (const node of entries) {
        if (!node) continue;
        const rawPath = node.path || node.rel_path;
        if (!rawPath) continue;
        const path = String(rawPath).replace(/\\/g, "/");
        const lang = String(node.language || inferLanguageFromPath(path));
        const toks = Math.max(80, Number(node.tokens) || 1800);
        const imps = Array.isArray(node.imports)
          ? node.imports.map((x) => String(x).replace(/\\/g, "/"))
          : [];
        extractedFiles.push(makeRepoFile(path, lang, toks, 0.25, imps, []));
      }
    } else {
      throw new Error(
        "Unrecognized JSON structure. Expected `top_files` (from `ctxpack tree --json`) or `files` (from `ctxpack bundle --format json`)."
      );
    }

    if (extractedFiles.length === 0) {
      throw new Error("The imported JSON contained zero repository files.");
    }

    const hasAnyEdges = extractedFiles.some((f) => f.imports && f.imports.length > 0);
    if (!hasAnyEdges && extractedFiles.length > 2) {
      const codeFiles = extractedFiles.filter((f) => SKELETON_SUPPORTED_LANGS.has(f.language));
      if (codeFiles.length >= 2) {
        const hub = codeFiles[0];
        for (let i = 1; i < Math.min(codeFiles.length, 6); i += 1) {
          hub.imports.push(codeFiles[i].path);
        }
      }
    }

    return {
      id: "custom",
      name: repoName,
      title: repoName + " (Imported JSON)",
      queryPresets: ["main entrypoint router", "config schema validation"],
      files: extractedFiles,
    };
  }

  /* =========================================================================
   * 9. SYNTHETIC CODE & AST SKELETON PREVIEW RENDERER
   * ========================================================================= */
  function buildFilePreviewText(file, previewKind) {
    if (previewKind === "skeleton" && file.customSkelPreview) {
      return file.customSkelPreview;
    }
    if (previewKind === "full" && file.customFullPreview) {
      return file.customFullPreview;
    }

    const syms = file.symbols && file.symbols.length > 0
      ? file.symbols
      : ["CoreModule", "executePipeline"];
    const primary = syms[0];
    const secondary = syms[1] || "validateContext";
    const savedPct = file.fullTokens > 0
      ? Math.round((1 - file.skelTokens / file.fullTokens) * 100)
      : 0;

    if (!file.canSkeletonize) {
      return (
        "# " + file.path + " (" + file.language + " · " + file.fullTokens.toLocaleString() + " tokens)\n" +
        "# Non-code manifest / documentation preserved verbatim in Tier 0 Static Prefix.\n\n" +
        syms.map((s) => "- " + s).join("\n")
      );
    }

    if (file.language === "Python") {
      if (previewKind === "skeleton") {
        return (
          '"""AST Signature Skeleton for ' + file.path + " (-" + savedPct + '% tokens)."""\n' +
          "from __future__ import annotations\n\n" +
          "class " + primary + ":\n" +
          '    """Preserves public class/method signatures, types & docstrings."""\n' +
          "    def " + secondary + "(self, budget: int, *, kv_cache: bool = True) -> PackResult: ...\n"
        );
      }
      return (
        '"""Full-fidelity implementation of ' + file.path + '."""\n' +
        "from __future__ import annotations\n\n" +
        "class " + primary + ":\n" +
        '    """Full implementation body retained for focal active files."""\n' +
        "    def " + secondary + "(self, budget: int, *, kv_cache: bool = True) -> PackResult:\n" +
        "        usable = max(0, budget - self._header_overhead)\n" +
        "        entries = self._allocate_adaptive_budget(usable)\n" +
        "        if kv_cache:\n" +
        "            entries = order_entries_for_kv_cache(entries)\n" +
        "        return self._finalize_bundle(entries, budget=budget)\n"
      );
    }

    if (file.language === "TypeScript" || file.language === "JavaScript") {
      if (previewKind === "skeleton") {
        return (
          "// AST Signature Skeleton: " + file.path + " (-" + savedPct + "% tokens)\n" +
          "export interface " + primary + " {\n  readonly requestId: string;\n  readonly budgetTokens: number;\n}\n\n" +
          "export async function " + secondary + "(ctx: " + primary + "): Promise<Response> { /* ... */ }\n"
        );
      }
      return (
        "// Full Source: " + file.path + "\n" +
        "export interface " + primary + " {\n  readonly requestId: string;\n  readonly budgetTokens: number;\n}\n\n" +
        "export async function " + secondary + "(ctx: " + primary + "): Promise<Response> {\n" +
        "  const span = startTelemetrySpan(ctx.requestId);\n" +
        "  const payload = await dispatchDownstreamRpc(ctx);\n" +
        "  span.finish();\n" +
        "  return Response.json(payload, { status: 200 });\n}\n"
      );
    }

    if (file.language === "Go") {
      if (previewKind === "skeleton") {
        return (
          "// AST Signature Skeleton: " + file.path + " (-" + savedPct + "% tokens)\n" +
          "type " + primary + " struct { /* fields preserved */ }\n\n" +
          "func (e *" + primary + ") " + secondary + "(ctx context.Context, batch []Entry) (uint64, error) { /* ... */ }\n"
        );
      }
      return (
        "// Full Source: " + file.path + "\n" +
        "type " + primary + " struct {\n\tmu sync.RWMutex\n\twal *WriteAheadLog\n}\n\n" +
        "func (e *" + primary + ") " + secondary + "(ctx context.Context, batch []Entry) (uint64, error) {\n" +
        "\te.mu.Lock()\n\tdefer e.mu.Unlock()\n\treturn e.wal.AppendVerifiedBatch(ctx, batch)\n}\n"
      );
    }

    if (file.language === "C#") {
      if (previewKind === "skeleton") {
        return (
          "// AST Signature Skeleton: " + file.path + " (-" + savedPct + "% tokens)\n" +
          "public sealed class " + primary + "\n{\n" +
          "    public Task<RiskVerdict> " + secondary + "(TransactionEvent evt, CancellationToken ct) { /* ... */ }\n}\n"
        );
      }
      return (
        "// Full Source: " + file.path + "\n" +
        "public sealed class " + primary + "\n{\n" +
        "    public async Task<RiskVerdict> " + secondary + "(TransactionEvent evt, CancellationToken ct)\n    {\n" +
        "        var vector = await _features.GetEntityVectorAsync(evt.AccountId, ct);\n" +
        "        return VelocityRules.Score(evt, vector);\n    }\n}\n"
      );
    }

    if (previewKind === "skeleton") {
      return (
        "// AST Signature Skeleton: " + file.path + " (-" + savedPct + "% tokens)\n" +
        "pub struct " + primary + " { /* ... */ }\n" +
        "pub fn " + secondary + "(query: &[f32], top_k: usize) -> Vec<ScoredDoc> { /* ... */ }\n"
      );
    }
    return (
      "// Full Source: " + file.path + "\n" +
      "pub struct " + primary + " { pub dim: usize, pub layers: Vec<Layer> }\n" +
      "pub fn " + secondary + "(query: &[f32], top_k: usize) -> Vec<ScoredDoc> {\n" +
      "    let mut heap = BinaryHeap::with_capacity(top_k);\n" +
      "    search_hnsw_simd(query, top_k, &mut heap)\n}\n"
    );
  }

  /* =========================================================================
   * 10. INTERACTIVE BROWSER WORKBENCH CONTROLLER
   * ========================================================================= */
  function bootstrapDomStudio() {
    const dom = {
      serverModePill: document.getElementById("server-mode-pill"),
      serverStatusDot: document.getElementById("server-status-dot"),
      serverModeLabel: document.getElementById("server-mode-label"),
      syncLiveTreeBtn: document.getElementById("sync-live-tree-btn"),
      liveHttpPackBtn: document.getElementById("live-http-pack-btn"),
      jumpDeltaLabBtn: document.getElementById("jump-delta-lab-btn"),
      jumpJsonLabBtn: document.getElementById("jump-json-lab-btn"),
      jumpAutomationBtn: document.getElementById("jump-automation-btn"),
      openImportBtn: document.getElementById("open-import-btn"),
      exportReportBtn: document.getElementById("export-report-btn"),

      repoPresets: document.getElementById("repo-presets"),
      presetCtxpack: document.getElementById("preset-ctxpack"),
      presetPolyglot: document.getElementById("preset-polyglot"),
      presetSaas: document.getElementById("preset-saas"),
      customRepoPill: document.getElementById("custom-repo-pill"),
      repoHeadlineStats: document.getElementById("repo-headline-stats"),

      bm25QueryInput: document.getElementById("bm25-query-input"),
      clearQueryBtn: document.getElementById("clear-query-btn"),
      queryPresetChips: document.getElementById("query-preset-chips"),
      bm25QueryStats: document.getElementById("bm25-query-stats"),

      cliCommandText: document.getElementById("cli-command-text"),
      liveServerTelemetry: document.getElementById("live-server-telemetry"),
      cliSecondaryHint: document.getElementById("cli-secondary-hint"),
      copyCliBtn: document.getElementById("copy-cli-btn"),

      activeModelBadge: document.getElementById("active-model-badge"),
      modelPresets: document.getElementById("model-presets"),
      windowNumberInput: document.getElementById("window-number-input"),
      windowDisplayVal: document.getElementById("window-display-val"),
      windowSlider: document.getElementById("window-slider"),
      reserveDisplayVal: document.getElementById("reserve-display-val"),
      reserveSlider: document.getElementById("reserve-slider"),
      usableBudgetLabel: document.getElementById("usable-budget-label"),

      strategyGroup: document.getElementById("strategy-group"),
      stratAutoSkeleton: document.getElementById("strat-auto-skeleton"),
      stratFull: document.getElementById("strat-full"),
      stratSkeleton: document.getElementById("strat-skeleton"),
      toggleKvCache: document.getElementById("toggle-kv-cache"),
      kvHitBadge: document.getElementById("kv-hit-badge"),
      toggleSmartRank: document.getElementById("toggle-smart-rank"),
      toggleRepoMap: document.getElementById("toggle-repo-map"),

      gaugeStatusPill: document.getElementById("gauge-status-pill"),
      gaugeSummaryText: document.getElementById("gauge-summary-text"),
      gaugeCompressionSaved: document.getElementById("gauge-compression-saved"),
      gaugeUtilizationPct: document.getElementById("gauge-utilization-pct"),
      fillBarTrack: document.getElementById("fill-bar-track"),
      segPrefix: document.getElementById("seg-prefix"),
      segFull: document.getElementById("seg-full"),
      segSkeleton: document.getElementById("seg-skeleton"),
      segReserve: document.getElementById("seg-reserve"),
      segSlack: document.getElementById("seg-slack"),
      overflowBanner: document.getElementById("overflow-banner"),
      overflowTitle: document.getElementById("overflow-title"),
      overflowDetail: document.getElementById("overflow-detail"),
      applyAutoskelFixBtn: document.getElementById("apply-autoskel-fix-btn"),

      legendPrefixVal: document.getElementById("legend-prefix-val"),
      legendPrefixPct: document.getElementById("legend-prefix-pct"),
      legendFullVal: document.getElementById("legend-full-val"),
      legendFullPct: document.getElementById("legend-full-pct"),
      legendSkeletonVal: document.getElementById("legend-skeleton-val"),
      legendSkeletonPct: document.getElementById("legend-skeleton-pct"),
      legendReserveVal: document.getElementById("legend-reserve-val"),
      legendReservePct: document.getElementById("legend-reserve-pct"),
      legendSlackCard: document.getElementById("legend-slack-card"),
      legendSlackSwatch: document.getElementById("legend-slack-swatch"),
      legendSlackTitle: document.getElementById("legend-slack-title"),
      legendSlackVal: document.getElementById("legend-slack-val"),
      legendSlackPct: document.getElementById("legend-slack-pct"),

      kvPipelineStrip: document.getElementById("kv-pipeline-strip"),
      kvCacheTelemetry: document.getElementById("kv-cache-telemetry"),
      kvTier0Stat: document.getElementById("kv-tier0-stat"),
      kvTier1Stat: document.getElementById("kv-tier1-stat"),
      kvTier2Stat: document.getElementById("kv-tier2-stat"),

      treemapSearch: document.getElementById("treemap-search"),
      layoutGroupedBtn: document.getElementById("layout-grouped-btn"),
      layoutFlatBtn: document.getElementById("layout-flat-btn"),
      metricRawBtn: document.getElementById("metric-raw-btn"),
      metricPackedBtn: document.getElementById("metric-packed-btn"),
      clickSliceToggle: document.getElementById("click-slice-toggle"),
      sliceHopsSelect: document.getElementById("slice-hops-select"),
      sliceDirSelect: document.getElementById("slice-dir-select"),
      toggleDepArcs: document.getElementById("toggle-dep-arcs"),
      resetOverridesBtn: document.getElementById("reset-overrides-btn"),
      activeSliceBar: document.getElementById("active-slice-bar"),
      activeSliceText: document.getElementById("active-slice-text"),
      clearSliceBtn: document.getElementById("clear-slice-btn"),

      treemapStage: document.getElementById("treemap-stage"),
      treemapSvg: document.getElementById("treemap-svg"),
      treemapDirsLayer: document.getElementById("treemap-dirs-layer"),
      treemapTilesLayer: document.getElementById("treemap-tiles-layer"),
      treemapArcsLayer: document.getElementById("treemap-arcs-layer"),
      treemapTooltip: document.getElementById("treemap-tooltip"),

      inspLangBadge: document.getElementById("insp-lang-badge"),
      inspModeBadge: document.getElementById("insp-mode-badge"),
      inspHopBadge: document.getElementById("insp-hop-badge"),
      inspBm25Badge: document.getElementById("insp-bm25-badge"),
      inspPath: document.getElementById("insp-path"),
      inspSliceBtn: document.getElementById("insp-slice-btn"),
      inspPinBtn: document.getElementById("insp-pin-btn"),
      inspExcludeBtn: document.getElementById("insp-exclude-btn"),
      inspFullTokens: document.getElementById("insp-full-tokens"),
      inspSkelTokens: document.getElementById("insp-skel-tokens"),
      inspPagerank: document.getElementById("insp-pagerank"),
      inspTierPrio: document.getElementById("insp-tier-prio"),
      inspImportsHeading: document.getElementById("insp-imports-heading"),
      inspImportsList: document.getElementById("insp-imports-list"),
      inspDependentsHeading: document.getElementById("insp-dependents-heading"),
      inspDependentsList: document.getElementById("insp-dependents-list"),
      previewTabSkel: document.getElementById("preview-tab-skel"),
      previewTabFull: document.getElementById("preview-tab-full"),
      inspCodePreview: document.getElementById("insp-code-preview"),
      streamCountBadge: document.getElementById("stream-count-badge"),
      packedStreamList: document.getElementById("packed-stream-list"),

      deltaSimulatorCard: document.getElementById("delta-simulator-card"),
      deltaSavingsBadge: document.getElementById("delta-savings-badge"),
      deltaTurnPills: document.getElementById("delta-turn-pills"),
      deltaSigChangedToggle: document.getElementById("delta-sig-changed-toggle"),
      deltaIncludeDepsToggle: document.getElementById("delta-include-deps-toggle"),
      deltaEditedCountBadge: document.getElementById("delta-edited-count-badge"),
      deltaFilesPicker: document.getElementById("delta-files-picker"),
      deltaTurnHeadline: document.getElementById("delta-turn-headline"),
      deltaFiveTurnSummary: document.getElementById("delta-five-turn-summary"),
      deltaNaiveBar: document.getElementById("delta-naive-bar"),
      deltaNaiveTok: document.getElementById("delta-naive-tok"),
      deltaSurgicalBar: document.getElementById("delta-surgical-bar"),
      deltaSurgicalTok: document.getElementById("delta-surgical-tok"),
      deltaUnchangedSkipped: document.getElementById("delta-unchanged-skipped"),
      deltaPayloadList: document.getElementById("delta-payload-list"),
      deltaCliCommand: document.getElementById("delta-cli-command"),
      copyDeltaCliBtn: document.getElementById("copy-delta-cli-btn"),

      v12LabsGrid: document.getElementById("v12-labs-grid"),
      jsonLimitsLabCard: document.getElementById("json-limits-lab-card"),
      jsonSavingsBadge: document.getElementById("json-savings-badge"),
      jsonLabPresets: document.getElementById("json-lab-presets"),
      jsonMaxItems: document.getElementById("json-max-items"),
      jsonMaxDepth: document.getElementById("json-max-depth"),
      jsonMaxKeys: document.getElementById("json-max-keys"),
      jsonMaxStr: document.getElementById("json-max-str"),
      jsonCollapseVectors: document.getElementById("json-collapse-vectors"),
      jsonRedactSecrets: document.getElementById("json-redact-secrets"),
      jsonStrictDepthReject: document.getElementById("json-strict-depth-reject"),
      jsonBeforeStats: document.getElementById("json-before-stats"),
      jsonAfterStats: document.getElementById("json-after-stats"),
      jsonLabInput: document.getElementById("json-lab-input"),
      jsonLabOutput: document.getElementById("json-lab-output"),
      jsonGuardAlert: document.getElementById("json-guard-alert"),
      jsonCliCommand: document.getElementById("json-cli-command"),
      copyCompactedJsonBtn: document.getElementById("copy-compacted-json-btn"),
      copyJsonCliBtn: document.getElementById("copy-json-cli-btn"),

      envelopeLabCard: document.getElementById("envelope-lab-card"),
      envelopeSizeBadge: document.getElementById("envelope-size-badge"),
      envelopeProviderPills: document.getElementById("envelope-provider-pills"),
      envFmtJson: document.getElementById("env-fmt-json"),
      envFmtCurl: document.getElementById("env-fmt-curl"),
      envelopePromptInput: document.getElementById("envelope-prompt-input"),
      envelopeCacheCallout: document.getElementById("envelope-cache-callout"),
      envelopeCacheDetail: document.getElementById("envelope-cache-detail"),
      envelopeOutputPre: document.getElementById("envelope-output-pre"),
      envelopeCliCommand: document.getElementById("envelope-cli-command"),
      copyEnvelopeBtn: document.getElementById("copy-envelope-btn"),
      copyEnvelopeCliBtn: document.getElementById("copy-envelope-cli-btn"),

      automationExportCard: document.getElementById("automation-export-card"),
      automationSyncBadge: document.getElementById("automation-sync-badge"),
      tabExportToml: document.getElementById("tab-export-toml"),
      tabExportGhAction: document.getElementById("tab-export-gh-action"),
      ghActionModeSelect: document.getElementById("gh-action-mode-select"),
      ghActionAuditToggle: document.getElementById("gh-action-audit-toggle"),
      downloadAutomationBtn: document.getElementById("download-automation-btn"),
      copyAutomationBtn: document.getElementById("copy-automation-btn"),
      automationOutputPre: document.getElementById("automation-output-pre"),

      modelsMatrixTbody: document.getElementById("models-matrix-tbody"),

      importModal: document.getElementById("import-modal"),
      importCloseX: document.getElementById("import-close-x"),
      importDropzone: document.getElementById("import-dropzone"),
      importFileInput: document.getElementById("import-file-input"),
      importBrowseBtn: document.getElementById("import-browse-btn"),
      loadSampleTreeJson: document.getElementById("load-sample-tree-json"),
      loadSampleBundleJson: document.getElementById("load-sample-bundle-json"),
      importJsonTextarea: document.getElementById("import-json-textarea"),
      importErrorMsg: document.getElementById("import-error-msg"),
      importCancelBtn: document.getElementById("import-cancel-btn"),
      importApplyBtn: document.getElementById("import-apply-btn"),
    };

    const state = {
      activeRepoId: "ctxpack",
      customRepo: null,
      graph: buildDependencyGraph(SAMPLE_REPOS.ctxpack.files),
      contextWindow: 128000,
      reserveOutput: 16000,
      strategy: "auto-skeleton",
      kvCacheOrder: true,
      smartRank: true,
      includeRepoMap: false,
      treemapGrouped: true,
      areaMetric: "raw",
      clickToSlice: true,
      sliceHops: 2,
      sliceDir: "both",
      showDepArcs: true,
      searchQuery: "",
      taskQuery: "",
      focusTarget: null,
      inspectedPath: "src/ctxpack/packer.py",
      hoveredPath: null,
      previewTab: "skeleton",
      pinnedPaths: new Set(),
      excludedPaths: new Set(),
      tileCenters: new Map(),
      lastSim: null,

      serverConnected: false,
      serverRootName: "",
      serverAuthToken: "",

      envelopeProvider: "anthropic",
      envelopeAsCurl: false,
      activeJsonPreset: "rag-vector",

      deltaTurn: 2,
      deltaEditedPaths: new Set(["src/ctxpack/packer.py"]),
      deltaDeletedPaths: new Set(),
      deltaSignatureChanged: false,
      deltaIncludeDependents: true,

      automationTab: "toml",
      ghActionMode: "bundle",
      ghActionAuditSecrets: true,
    };

    function getActiveRepo() {
      if (state.activeRepoId === "custom" && state.customRepo) {
        return state.customRepo;
      }
      return SAMPLE_REPOS[state.activeRepoId] || SAMPLE_REPOS.ctxpack;
    }

    function fmtNum(n) {
      return Math.round(n).toLocaleString("en-US");
    }

    function fmtCompactTok(n) {
      if (n >= 1000000) return (n / 1000000).toFixed(2).replace(/\.00$/, "") + "M";
      if (n >= 10000) return Math.round(n / 1000) + "k";
      if (n >= 1000) return (n / 1000).toFixed(1) + "k";
      return String(Math.round(n));
    }

    function pctStr(part, whole) {
      if (whole <= 0) return "0.0%";
      return ((part / whole) * 100).toFixed(1) + "%";
    }

    function copyTextWithFlash(btn, text, copiedLabel) {
      const prev = btn.textContent;
      const flash = () => {
        btn.textContent = copiedLabel || "Copied!";
        setTimeout(() => {
          btn.textContent = prev;
        }, 1300);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(flash).catch(flash);
      } else {
        flash();
      }
    }

    function renderQueryPresetChips(repo) {
      dom.queryPresetChips.replaceChildren();
      const presets = repo.queryPresets || [];
      for (const qText of presets) {
        const chip = document.createElement("button");
        chip.type = "button";
        chip.className = "query-chip";
        chip.textContent = qText;
        chip.addEventListener("click", () => {
          state.taskQuery = qText;
          state.focusTarget = null;
          dom.bm25QueryInput.value = qText;
          renderAll();
        });
        dom.queryPresetChips.appendChild(chip);
      }
    }

    function selectRepository(repoId) {
      state.activeRepoId = repoId;
      const repo = getActiveRepo();
      state.graph = buildDependencyGraph(repo.files);
      state.focusTarget = null;
      state.hoveredPath = null;
      state.taskQuery = "";
      dom.bm25QueryInput.value = "";
      state.pinnedPaths.clear();
      state.excludedPaths.clear();

      let bestFile = repo.files[0];
      let bestPr = -1;
      for (const f of repo.files) {
        const pr = state.graph.nodes[f.path] ? state.graph.nodes[f.path].pagerank : 0;
        const codeBoost = SKELETON_SUPPORTED_LANGS.has(f.language) ? 1 : 0;
        if (codeBoost * 10 + pr > bestPr) {
          bestPr = codeBoost * 10 + pr;
          bestFile = f;
        }
      }
      state.inspectedPath = bestFile ? bestFile.path : "";
      state.deltaEditedPaths = new Set(bestFile ? [bestFile.path] : []);
      state.deltaDeletedPaths.clear();
      state.deltaTurn = 2;
      state.deltaSignatureChanged = false;
      dom.deltaSigChangedToggle.checked = false;
      renderQueryPresetChips(repo);
      renderAll();
    }

    function syncModelPresetPills() {
      const buttons = dom.modelPresets.querySelectorAll(".model-pill");
      let matchedPreset = null;
      buttons.forEach((btn) => {
        const preset = MODEL_PRESETS.find((p) => p.id === btn.dataset.model);
        const isMatch = Boolean(preset && preset.contextWindow === state.contextWindow);
        btn.classList.toggle("active", isMatch);
        if (isMatch) matchedPreset = preset;
      });
      dom.activeModelBadge.textContent = matchedPreset
        ? matchedPreset.tierBadge
        : "Custom " + fmtCompactTok(state.contextWindow) + " Window";
    }

    function renderHeaderAndCli(repo, sim) {
      const presetButtons = dom.repoPresets.querySelectorAll(".preset-pill");
      presetButtons.forEach((btn) => {
        btn.classList.toggle("active", btn.dataset.repo === state.activeRepoId);
      });

      const langs = new Set(repo.files.map((f) => f.language));
      dom.repoHeadlineStats.textContent =
        repo.files.length +
        " files · " +
        fmtNum(sim.rawRepoTokens) +
        " raw tokens · " +
        langs.size +
        " languages · " +
        state.graph.edgeCount +
        " import edges";

      dom.clearQueryBtn.hidden = !state.taskQuery.trim();
      if (state.taskQuery.trim()) {
        const directCnt = sim.queryHits.filter((h) => h.isDirectMatch).length;
        const graphCnt = sim.queryHits.length - directCnt;
        dom.bm25QueryStats.hidden = false;
        dom.bm25QueryStats.textContent =
          directCnt + " BM25 hits + " + graphCnt + " 1-hop neighbors ranked";
      } else {
        dom.bm25QueryStats.hidden = true;
      }

      const cli = buildCliCommand(state);
      dom.cliCommandText.textContent = cli;

      if (sim.budgetOmittedCount > 0 && !state.focusTarget && !state.taskQuery.trim()) {
        const estChunks = Math.max(2, Math.ceil(sim.rawRepoTokens / Math.max(4000, sim.usableInputBudget)));
        dom.cliSecondaryHint.hidden = false;
        dom.cliSecondaryHint.textContent =
          "Zero-loss multi-chunk (" +
          estChunks +
          " parts): ctxpack split . --window " +
          formatWindowCliFlag(state.contextWindow);
      } else {
        dom.cliSecondaryHint.hidden = true;
      }

      const hasOverrides = state.pinnedPaths.size > 0 || state.excludedPaths.size > 0;
      dom.resetOverridesBtn.hidden = !hasOverrides;
      if (hasOverrides) {
        dom.resetOverridesBtn.textContent =
          "Reset Overrides (" + (state.pinnedPaths.size + state.excludedPaths.size) + ")";
      }
    }

    function renderFillGauge(repo, sim) {
      syncModelPresetPills();

      dom.windowSlider.value = String(state.contextWindow);
      dom.windowNumberInput.value = String(state.contextWindow);
      dom.windowDisplayVal.textContent = fmtNum(state.contextWindow) + " tok";

      const maxReserve = Math.min(256000, Math.floor(state.contextWindow * 0.5));
      dom.reserveSlider.max = String(Math.max(1000, maxReserve));
      if (state.reserveOutput > maxReserve) {
        state.reserveOutput = maxReserve;
      }
      dom.reserveSlider.value = String(state.reserveOutput);
      dom.reserveDisplayVal.textContent =
        fmtNum(state.reserveOutput) + " tok (" + pctStr(state.reserveOutput, state.contextWindow) + ")";
      dom.usableBudgetLabel.textContent = "Usable Input: " + fmtNum(sim.usableInputBudget) + " tok";

      const stratBtns = dom.strategyGroup.querySelectorAll(".seg-btn");
      stratBtns.forEach((btn) => {
        btn.classList.toggle("active", btn.dataset.strategy === state.strategy);
      });

      const activeHit = state.kvCacheOrder ? sim.orderedKvHitPct : sim.unorderedKvHitPct;
      dom.kvHitBadge.textContent = Math.round(activeHit) + "% hit";

      const denom = Math.max(sim.contextWindow, sim.totalUsedInput + sim.reserveOutput);
      const wPrefix = (sim.prefixSegmentTokens / denom) * 100;
      const wFull = (sim.fullSegmentTokens / denom) * 100;
      const wSkel = (sim.skelSegmentTokens / denom) * 100;
      const wReserve = (sim.reserveOutput / denom) * 100;
      const wSlack = Math.max(0, 100 - (wPrefix + wFull + wSkel + wReserve));

      dom.segPrefix.style.width = wPrefix.toFixed(3) + "%";
      dom.segFull.style.width = wFull.toFixed(3) + "%";
      dom.segSkeleton.style.width = wSkel.toFixed(3) + "%";
      dom.segReserve.style.width = wReserve.toFixed(3) + "%";
      dom.segSlack.style.width = wSlack.toFixed(3) + "%";
      dom.segSlack.classList.toggle("has-omitted", sim.budgetOmittedCount > 0);

      const totalWindowUsed = sim.totalUsedInput + sim.reserveOutput;
      const utilRatio = Math.min(100, (totalWindowUsed / sim.contextWindow) * 100);
      dom.fillBarTrack.setAttribute("aria-valuenow", String(Math.round(utilRatio)));

      if (sim.hardWindowOverflow > 0) {
        dom.gaugeStatusPill.className = "status-pill overflow";
        dom.gaugeStatusPill.textContent = "PINNED OVERFLOW (+" + fmtNum(sim.hardWindowOverflow) + " TOK)";
      } else if (sim.budgetOmittedCount > 0) {
        dom.gaugeStatusPill.className = "status-pill partial";
        dom.gaugeStatusPill.textContent =
          "BUDGET CAPPED · " + sim.budgetOmittedCount + " OMITTED";
      } else if (state.focusTarget) {
        dom.gaugeStatusPill.className = "status-pill fit";
        dom.gaugeStatusPill.textContent =
          "BLAST-RADIUS SLICE FIT (" + sim.orderedEntries.length + " FILES)";
      } else if (state.taskQuery.trim()) {
        dom.gaugeStatusPill.className = "status-pill fit";
        dom.gaugeStatusPill.textContent =
          "BM25 QUERY PACKED (" + sim.queryHits.length + " RANKED)";
      } else {
        dom.gaugeStatusPill.className = "status-pill fit";
        dom.gaugeStatusPill.textContent = "100% REPO FIT · ZERO OMITTED";
      }

      dom.gaugeSummaryText.textContent =
        sim.orderedEntries.length +
        " packed (" +
        sim.fullCount +
        " full, " +
        sim.skeletonCount +
        " AST skeleton) · " +
        fmtNum(sim.totalUsedInput) +
        " input + " +
        fmtNum(sim.reserveOutput) +
        " output reserve";

      if (sim.savedBySkeletonTokens > 0) {
        dom.gaugeCompressionSaved.hidden = false;
        dom.gaugeCompressionSaved.textContent =
          "AST Skeletons saved " + fmtNum(sim.savedBySkeletonTokens) + " tok";
      } else {
        dom.gaugeCompressionSaved.hidden = true;
      }

      dom.gaugeUtilizationPct.textContent =
        fmtNum(totalWindowUsed) + " / " + fmtNum(sim.contextWindow) + " (" + utilRatio.toFixed(1) + "%)";

      if (sim.budgetOmittedCount > 0 || sim.hardWindowOverflow > 0) {
        dom.overflowBanner.hidden = false;
        if (sim.hardWindowOverflow > 0) {
          dom.overflowTitle.textContent = "Hard Context Window Overflow:";
          dom.overflowDetail.textContent =
            "Pinned full files exceed window capacity by " +
            fmtNum(sim.hardWindowOverflow) +
            " tokens. Unpin files or select a larger model window.";
          dom.applyAutoskelFixBtn.hidden = true;
        } else {
          dom.overflowTitle.textContent = "Omitted Overflow Warning:";
          dom.overflowDetail.textContent =
            sim.budgetOmittedCount +
            " lower-priority files (" +
            fmtNum(sim.budgetOmittedTokens) +
            " raw tokens) exceeded the " +
            fmtNum(sim.usableInputBudget) +
            "-token usable input budget.";
          dom.applyAutoskelFixBtn.hidden = state.strategy === "auto-skeleton";
        }
      } else {
        dom.overflowBanner.hidden = true;
      }

      dom.legendPrefixVal.textContent = fmtNum(sim.prefixSegmentTokens) + " tok";
      dom.legendPrefixPct.textContent = pctStr(sim.prefixSegmentTokens, sim.contextWindow);

      dom.legendFullVal.textContent = fmtNum(sim.fullSegmentTokens) + " tok";
      dom.legendFullPct.textContent = pctStr(sim.fullSegmentTokens, sim.contextWindow);

      dom.legendSkeletonVal.textContent = fmtNum(sim.skelSegmentTokens) + " tok";
      dom.legendSkeletonPct.textContent = pctStr(sim.skelSegmentTokens, sim.contextWindow);

      dom.legendReserveVal.textContent = fmtNum(sim.reserveOutput) + " tok";
      dom.legendReservePct.textContent = pctStr(sim.reserveOutput, sim.contextWindow);

      if (sim.budgetOmittedCount > 0 || sim.hardWindowOverflow > 0) {
        dom.legendSlackCard.classList.add("warn-state");
        dom.legendSlackSwatch.className = "swatch swatch-overflow";
        dom.legendSlackTitle.textContent = "Omitted Overflow / Slack";
        dom.legendSlackVal.textContent =
          sim.budgetOmittedCount + " omitted (" + fmtCompactTok(sim.budgetOmittedTokens) + ")";
        dom.legendSlackPct.textContent = fmtCompactTok(sim.slackTokens) + " free";
      } else {
        dom.legendSlackCard.classList.remove("warn-state");
        dom.legendSlackSwatch.className = "swatch swatch-slack";
        dom.legendSlackTitle.textContent = "Free Window Slack";
        dom.legendSlackVal.textContent = fmtNum(sim.slackTokens) + " tok";
        dom.legendSlackPct.textContent = pctStr(sim.slackTokens, sim.contextWindow);
      }

      dom.kvPipelineStrip.classList.toggle("disabled-kv", !state.kvCacheOrder);
      dom.kvTier0Stat.textContent =
        sim.tier0Count + " files · " + fmtCompactTok(sim.tier0Tokens) + " tok";
      dom.kvTier1Stat.textContent =
        sim.tier1Count + " skel · " + fmtCompactTok(sim.tier1Tokens) + " tok";
      dom.kvTier2Stat.textContent =
        sim.tier2Count + " full · " + fmtCompactTok(sim.tier2Tokens) + " tok";

      if (state.kvCacheOrder) {
        dom.kvCacheTelemetry.textContent =
          " Deterministic 3-tier prefix active — Est. multi-turn KV-cache hit: " +
          sim.orderedKvHitPct.toFixed(1) +
          "% (vs " +
          sim.unorderedKvHitPct.toFixed(1) +
          "% priority-sorted)";
      } else {
        dom.kvCacheTelemetry.textContent =
          "KV-cache ordering disabled (sorted by priority descending — top-of-prompt edits invalidate ~" +
          (100 - sim.unorderedKvHitPct).toFixed(0) +
          "% of downstream prefix)";
      }
    }

    function createSvgEl(tag, attrs) {
      const el = document.createElementNS(SVG_NS, tag);
      if (attrs) {
        for (const [k, v] of Object.entries(attrs)) {
          el.setAttribute(k, String(v));
        }
      }
      return el;
    }

    function getGroupName(relPath) {
      const parts = relPath.split("/");
      if (parts.length === 1) return "(root)";
      if (
        parts.length >= 3 &&
        (parts[0] === "src" ||
          parts[0] === "services" ||
          parts[0] === "packages" ||
          parts[0] === "backend" ||
          parts[0] === "frontend" ||
          parts[0] === "engine")
      ) {
        return parts[0] + "/" + parts[1];
      }
      return parts[0];
    }

    function renderTreemap(repo, sim) {
      dom.treemapDirsLayer.replaceChildren();
      dom.treemapTilesLayer.replaceChildren();
      dom.treemapArcsLayer.replaceChildren();
      state.tileCenters.clear();

      if (state.focusTarget && state.graph.nodes[state.focusTarget]) {
        dom.activeSliceBar.hidden = false;
        const sliceCount = sim.sliceMap ? sim.sliceMap.size : 0;
        dom.activeSliceText.textContent =
          "Blast-Radius Slice: " +
          state.focusTarget +
          " (--hops " +
          state.sliceHops +
          " · " +
          sliceCount +
          " reachable files in subgraph)";
      } else {
        dom.activeSliceBar.hidden = true;
      }

      const filterText = state.searchQuery.trim().toLowerCase();
      const hasActiveTaskQuery = Boolean(state.taskQuery.trim()) && sim.queryHits.length > 0;

      const weightedFiles = repo.files.map((file) => {
        const entry = sim.entryByPath.get(file.path);
        const weight = state.areaMetric === "packed"
          ? (entry ? entry.tokens : Math.max(45, Math.round(file.fullTokens * 0.08)))
          : file.fullTokens;
        return {
          file: file,
          entry: entry || null,
          weight: Math.max(20, weight),
          group: getGroupName(file.path),
        };
      });

      let tileLayouts = [];

      if (state.treemapGrouped) {
        const groupsMap = new Map();
        for (const wf of weightedFiles) {
          if (!groupsMap.has(wf.group)) {
            groupsMap.set(wf.group, []);
          }
          groupsMap.get(wf.group).push(wf);
        }

        const dirItems = [];
        for (const [groupName, items] of groupsMap.entries()) {
          const sumW = items.reduce((acc, it) => acc + it.weight, 0);
          dirItems.push({ groupName: groupName, items: items, weight: sumW });
        }

        const dirBoxes = squarifyTreemap(dirItems, {
          x: 2,
          y: 2,
          width: TREEMAP_WIDTH - 4,
          height: TREEMAP_HEIGHT - 4,
        });

        for (const dbox of dirBoxes) {
          const gName = dbox.item.groupName;
          const dirRect = createSvgEl("rect", {
            x: dbox.x + 1.5,
            y: dbox.y + 1.5,
            width: Math.max(0, dbox.width - 3),
            height: Math.max(0, dbox.height - 3),
            rx: 5,
            class: "dir-group-rect",
          });
          dom.treemapDirsLayer.appendChild(dirRect);

          const showHeader = dbox.width >= 68 && dbox.height >= 42;
          const headerH = showHeader ? 17 : 3;
          if (showHeader) {
            const maxChars = Math.max(4, Math.floor((dbox.width - 12) / 6.4));
            const labelText = gName.length > maxChars
              ? gName.slice(0, maxChars - 1) + "…"
              : gName;
            const dirLbl = createSvgEl("text", {
              x: dbox.x + 7,
              y: dbox.y + 13,
              class: "dir-group-label",
            });
            dirLbl.textContent = labelText;
            dom.treemapDirsLayer.appendChild(dirLbl);
          }

          const innerBounds = {
            x: dbox.x + 3.5,
            y: dbox.y + headerH + 2,
            width: Math.max(2, dbox.width - 7),
            height: Math.max(2, dbox.height - headerH - 5.5),
          };
          const subLayouts = squarifyTreemap(dbox.item.items, innerBounds);
          tileLayouts = tileLayouts.concat(subLayouts);
        }
      } else {
        tileLayouts = squarifyTreemap(weightedFiles, {
          x: 4,
          y: 4,
          width: TREEMAP_WIDTH - 8,
          height: TREEMAP_HEIGHT - 8,
        });
      }

      for (const box of tileLayouts) {
        const file = box.item.file;
        const entry = box.item.entry;
        const mode = entry ? entry.mode : "omitted";
        const palette = getLangVisual(file.language);
        const qHit = sim.queryHitByPath.get(file.path) || null;

        const pad = 1.2;
        const rx = Math.max(0, box.x + pad);
        const ry = Math.max(0, box.y + pad);
        const rw = Math.max(1, box.width - pad * 2);
        const rh = Math.max(1, box.height - pad * 2);

        state.tileCenters.set(file.path, {
          x: rx + rw / 2,
          y: ry + rh / 2,
        });

        let fillColor = "#1a2234";
        if (mode === "full") {
          fillColor = palette.fill;
        } else if (mode === "skeleton") {
          fillColor = palette.skelFill;
        }

        const matchesFilter =
          !filterText ||
          file.path.toLowerCase().includes(filterText) ||
          file.language.toLowerCase().includes(filterText) ||
          file.symbols.some((s) => s.toLowerCase().includes(filterText));

        const dimmedByQuery = hasActiveTaskQuery && !qHit;

        const g = createSvgEl("g", {
          class:
            "treemap-tile" +
            (state.inspectedPath === file.path ? " is-selected" : "") +
            (state.focusTarget === file.path ? " is-slice-target" : "") +
            (qHit ? " is-bm25-hit" : "") +
            (!matchesFilter || dimmedByQuery ? " is-dimmed" : ""),
          tabindex: "0",
          role: "button",
          "data-path": file.path,
          "aria-label": file.path + " (" + mode + ", " + file.fullTokens + " tokens)",
        });

        const baseRect = createSvgEl("rect", {
          x: rx,
          y: ry,
          width: rw,
          height: rh,
          rx: 3.5,
          fill: fillColor,
          class: "tile-rect",
        });
        if (mode === "omitted") {
          baseRect.setAttribute("stroke-dasharray", "3 2");
        }
        g.appendChild(baseRect);

        if (mode === "skeleton") {
          g.appendChild(
            createSvgEl("rect", {
              x: rx,
              y: ry,
              width: rw,
              height: rh,
              rx: 3.5,
              fill: "url(#skel-hatch-pattern)",
              "pointer-events": "none",
            })
          );
        } else if (mode === "omitted") {
          g.appendChild(
            createSvgEl("rect", {
              x: rx,
              y: ry,
              width: rw,
              height: rh,
              rx: 3.5,
              fill: "url(#omit-hatch-pattern)",
              "pointer-events": "none",
            })
          );
        }

        const basename = file.path.split("/").pop();
        if (rw >= 46 && rh >= 22) {
          const maxNameChars = Math.max(4, Math.floor((rw - 10) / 6.6));
          const dispName = basename.length > maxNameChars
            ? basename.slice(0, maxNameChars - 1) + "…"
            : basename;
          const nameText = createSvgEl("text", {
            x: rx + 6,
            y: ry + 14,
            class: "tile-label-name",
          });
          nameText.textContent = dispName;
          g.appendChild(nameText);
        }

        if (rw >= 68 && rh >= 38) {
          const savedPct = file.fullTokens > 0
            ? Math.round((1 - file.skelTokens / file.fullTokens) * 100)
            : 0;
          let modeTag = "FULL";
          if (mode === "skeleton") {
            modeTag = "SKEL -" + savedPct + "%";
          } else if (mode === "omitted") {
            modeTag = state.excludedPaths.has(file.path) ? "EXCL" : "OMIT";
          }
          if (state.pinnedPaths.has(file.path)) {
            modeTag = "PIN · FULL";
          }

          const tokStr = fmtCompactTok(entry ? entry.tokens : file.fullTokens) + " · " + modeTag;
          const maxMetaChars = Math.max(5, Math.floor((rw - 10) / 5.9));
          const dispMeta = tokStr.length > maxMetaChars
            ? tokStr.slice(0, maxMetaChars - 1) + "…"
            : tokStr;
          const metaText = createSvgEl("text", {
            x: rx + 6,
            y: ry + 28,
            class: "tile-label-meta",
          });
          metaText.textContent = dispMeta;
          g.appendChild(metaText);
        }

        if (rw >= 96 && rh >= 52) {
          let pillLabel = "";
          if (qHit) {
            pillLabel = qHit.isDirectMatch ? "BM25 #" + qHit.rank : "+1-HOP";
          } else if (sim.sliceMap && sim.sliceMap.has(file.path)) {
            const d = sim.sliceMap.get(file.path).distance;
            pillLabel = d === 0 ? "0-HOP SEED" : d + "-HOP";
          } else if (state.graph.nodes[file.path] && state.graph.nodes[file.path].rankIndex <= 5) {
            pillLabel = "PR #" + state.graph.nodes[file.path].rankIndex;
          }
          if (pillLabel) {
            const badgeW = pillLabel.length * 5.8 + 10;
            g.appendChild(
              createSvgEl("rect", {
                x: rx + rw - badgeW - 5,
                y: ry + rh - 18,
                width: badgeW,
                height: 14,
                rx: 3,
                class: "tile-badge-bg",
              })
            );
            const bt = createSvgEl("text", {
              x: rx + rw - badgeW / 2 - 5,
              y: ry + rh - 8,
              "text-anchor": "middle",
              class: "tile-badge-text",
            });
            bt.textContent = pillLabel;
            g.appendChild(bt);
          }
        }

        g.addEventListener("mouseenter", (ev) => {
          state.hoveredPath = file.path;
          showTooltip(ev, file, entry, sim);
          renderDependencyArcs();
        });
        g.addEventListener("mousemove", (ev) => {
          positionTooltip(ev);
        });
        g.addEventListener("mouseleave", () => {
          state.hoveredPath = null;
          dom.treemapTooltip.hidden = true;
          renderDependencyArcs();
        });
        g.addEventListener("click", () => {
          handleTileActivate(file.path);
        });
        g.addEventListener("keydown", (ev) => {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            handleTileActivate(file.path);
          }
        });

        dom.treemapTilesLayer.appendChild(g);
      }

      renderDependencyArcs();
    }

    function renderDependencyArcs() {
      dom.treemapArcsLayer.replaceChildren();
      if (!state.showDepArcs) return;

      const anchorPath = state.hoveredPath || state.focusTarget || state.inspectedPath;
      if (!anchorPath || !state.graph.nodes[anchorPath]) return;

      const srcCenter = state.tileCenters.get(anchorPath);
      if (!srcCenter) return;

      const node = state.graph.nodes[anchorPath];

      function drawCurve(fromPt, toPt, cssClass, markerId) {
        const dx = toPt.x - fromPt.x;
        const dy = toPt.y - fromPt.y;
        const dist = Math.hypot(dx, dy);
        if (dist < 10) return;
        const bend = Math.min(55, dist * 0.22);
        const mx = (fromPt.x + toPt.x) / 2 - (dy / dist) * bend;
        const my = (fromPt.y + toPt.y) / 2 + (dx / dist) * bend;
        const d =
          "M " +
          fromPt.x.toFixed(1) +
          " " +
          fromPt.y.toFixed(1) +
          " Q " +
          mx.toFixed(1) +
          " " +
          my.toFixed(1) +
          " " +
          toPt.x.toFixed(1) +
          " " +
          toPt.y.toFixed(1);
        dom.treemapArcsLayer.appendChild(
          createSvgEl("path", {
            d: d,
            class: cssClass,
            "marker-end": "url(#" + markerId + ")",
          })
        );
      }

      for (const depPath of node.imports) {
        const destCenter = state.tileCenters.get(depPath);
        if (destCenter) {
          drawCurve(srcCenter, destCenter, "dep-arc-import", "arrow-import");
        }
      }
      for (const callerPath of node.importedBy) {
        const callerCenter = state.tileCenters.get(callerPath);
        if (callerCenter) {
          drawCurve(callerCenter, srcCenter, "dep-arc-dependent", "arrow-dependent");
        }
      }
    }

    function showTooltip(ev, file, entry, sim) {
      const node = state.graph.nodes[file.path];
      const mode = entry ? entry.mode.toUpperCase() : "OMITTED";
      const savedPct = file.fullTokens > 0
        ? Math.round((1 - file.skelTokens / file.fullTokens) * 100)
        : 0;
      const prPct = node ? (node.pagerank * 100).toFixed(2) + "% (#" + node.rankIndex + ")" : "0%";

      dom.treemapTooltip.replaceChildren();

      const title = document.createElement("div");
      title.className = "tt-path";
      title.textContent = file.path;
      dom.treemapTooltip.appendChild(title);

      const rows = [
        ["Language / Mode", file.language + " · " + mode],
        ["Full -> AST Skeleton", fmtNum(file.fullTokens) + " -> " + fmtNum(file.skelTokens) + " (-" + savedPct + "%)"],
        ["PageRank Centrality", prPct],
        ["Graph Degree", (node ? node.imports.length : 0) + " imports · " + (node ? node.importedBy.length : 0) + " callers"],
      ];
      const qHit = sim.queryHitByPath.get(file.path);
      if (qHit) {
        rows.push([
          "BM25 Query Score",
          qHit.score.toFixed(2) + (qHit.isDirectMatch ? " (direct)" : " (1-hop boost)"),
        ]);
      }
      if (sim.sliceMap && sim.sliceMap.has(file.path)) {
        const info = sim.sliceMap.get(file.path);
        rows.push(["Blast Radius", info.distance + "-hop (" + info.relation + ")"]);
      }

      for (const [k, v] of rows) {
        const row = document.createElement("div");
        row.className = "tt-row";
        const spanK = document.createElement("span");
        spanK.textContent = k;
        const strongV = document.createElement("strong");
        strongV.textContent = v;
        row.appendChild(spanK);
        row.appendChild(strongV);
        dom.treemapTooltip.appendChild(row);
      }

      dom.treemapTooltip.hidden = false;
      positionTooltip(ev);
    }

    function positionTooltip(ev) {
      const rect = dom.treemapStage.getBoundingClientRect();
      const ttWidth = 280;
      const ttHeight = 128;
      let left = ev.clientX - rect.left + 14;
      let top = ev.clientY - rect.top + 14;
      if (left + ttWidth > rect.width - 8) {
        left = Math.max(8, ev.clientX - rect.left - ttWidth - 12);
      }
      if (top + ttHeight > rect.height - 8) {
        top = Math.max(8, ev.clientY - rect.top - ttHeight - 12);
      }
      dom.treemapTooltip.style.left = left + "px";
      dom.treemapTooltip.style.top = top + "px";
    }

    function handleTileActivate(relPath) {
      state.inspectedPath = relPath;
      if (state.clickToSlice) {
        if (state.focusTarget === relPath) {
          state.focusTarget = null;
        } else {
          state.focusTarget = relPath;
        }
      }
      renderAll();
    }

    function renderInspector(repo, sim) {
      const file = repo.files.find((f) => f.path === state.inspectedPath) || repo.files[0];
      if (!file) return;
      state.inspectedPath = file.path;

      const entry = sim.entryByPath.get(file.path);
      const node = state.graph.nodes[file.path];
      const mode = entry ? entry.mode : "omitted";
      const savedPct = file.fullTokens > 0
        ? Math.round((1 - file.skelTokens / file.fullTokens) * 100)
        : 0;

      dom.inspLangBadge.textContent = file.language;
      dom.inspModeBadge.className = "mode-badge mode-" + mode;
      if (mode === "skeleton") {
        dom.inspModeBadge.textContent = "SKEL -" + savedPct + "%";
      } else if (mode === "full") {
        dom.inspModeBadge.textContent = state.pinnedPaths.has(file.path) ? "PINNED FULL" : "FULL 100%";
      } else {
        const reason = sim.omittedReasonByPath.get(file.path);
        dom.inspModeBadge.textContent = reason === "excluded"
          ? "EXCLUDED"
          : reason === "outside-slice"
          ? "OUTSIDE SLICE"
          : "OMITTED";
      }

      if (sim.sliceMap && sim.sliceMap.has(file.path)) {
        const sInfo = sim.sliceMap.get(file.path);
        dom.inspHopBadge.hidden = false;
        dom.inspHopBadge.textContent =
          sInfo.distance === 0 ? "0-HOP TARGET" : sInfo.distance + "-HOP " + sInfo.relation.toUpperCase();
      } else {
        dom.inspHopBadge.hidden = true;
      }

      const qHit = sim.queryHitByPath.get(file.path);
      if (qHit) {
        dom.inspBm25Badge.hidden = false;
        dom.inspBm25Badge.textContent = qHit.isDirectMatch
          ? "BM25 #" + qHit.rank + " (" + qHit.score.toFixed(1) + ")"
          : "1-HOP GRAPH BOOST";
      } else {
        dom.inspBm25Badge.hidden = true;
      }

      dom.inspPath.textContent = file.path;

      const isSlicedHere = state.focusTarget === file.path;
      dom.inspSliceBtn.textContent = isSlicedHere
        ? "Clear Blast-Radius Slice"
        : "Slice " + state.sliceHops + "-Hop Blast Radius";
      dom.inspSliceBtn.classList.toggle("is-active", isSlicedHere);

      const isPinned = state.pinnedPaths.has(file.path);
      dom.inspPinBtn.textContent = isPinned ? "Pinned Full ★" : "Pin Full";
      dom.inspPinBtn.classList.toggle("is-active", isPinned);

      const isExcluded = state.excludedPaths.has(file.path);
      dom.inspExcludeBtn.textContent = isExcluded ? "Excluded (Restore)" : "Exclude";
      dom.inspExcludeBtn.classList.toggle("is-excluded", isExcluded);

      dom.inspFullTokens.textContent = fmtNum(file.fullTokens) + " tok";
      dom.inspSkelTokens.textContent = file.canSkeletonize
        ? fmtNum(file.skelTokens) + " tok (-" + savedPct + "%)"
        : "Verbatim (Manifest)";

      dom.inspPagerank.textContent = node
        ? (node.pagerank * 100).toFixed(2) + "% (#" + node.rankIndex + "/" + repo.files.length + ")"
        : "0.00%";

      if (entry) {
        dom.inspTierPrio.textContent = "Tier " + entry.tier + " · Prio " + entry.priority.toFixed(1);
      } else {
        dom.inspTierPrio.textContent = "Not in prompt";
      }

      function populateDepChips(container, pathsList) {
        container.replaceChildren();
        if (!pathsList || pathsList.length === 0) {
          const empty = document.createElement("span");
          empty.className = "dep-empty";
          empty.textContent = "None in repository";
          container.appendChild(empty);
          return;
        }
        for (const p of pathsList) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "dep-chip";
          btn.textContent = p.split("/").slice(-2).join("/");
          btn.title = p;
          btn.addEventListener("click", () => {
            state.inspectedPath = p;
            renderAll();
          });
          container.appendChild(btn);
        }
      }

      const importsArr = node ? node.imports : [];
      const callersArr = node ? node.importedBy : [];
      dom.inspImportsHeading.textContent = "Imports / Dependencies (" + importsArr.length + ")";
      dom.inspDependentsHeading.textContent = "Imported By / Callers (" + callersArr.length + ")";
      populateDepChips(dom.inspImportsList, importsArr);
      populateDepChips(dom.inspDependentsList, callersArr);

      dom.previewTabSkel.classList.toggle("active", state.previewTab === "skeleton");
      dom.previewTabFull.classList.toggle("active", state.previewTab === "full");
      dom.inspCodePreview.textContent = buildFilePreviewText(file, state.previewTab);

      dom.streamCountBadge.textContent = sim.orderedEntries.length + " packed";
      dom.packedStreamList.replaceChildren();
      sim.orderedEntries.forEach((e, idx) => {
        const row = document.createElement("div");
        row.className = "stream-row" + (e.path === state.inspectedPath ? " active" : "");
        row.setAttribute("role", "listitem");

        const left = document.createElement("div");
        left.className = "stream-left";

        const tierSpan = document.createElement("span");
        tierSpan.className = "stream-tier-tag t" + e.tier + "-tag";
        tierSpan.textContent = state.kvCacheOrder ? "T" + e.tier : "#" + (idx + 1);

        const pathSpan = document.createElement("span");
        pathSpan.className = "stream-path";
        pathSpan.textContent = e.path;

        left.appendChild(tierSpan);
        left.appendChild(pathSpan);

        const right = document.createElement("span");
        right.className = "stream-tok";
        right.textContent =
          (e.mode === "skeleton" ? "SKEL " : "FULL ") + fmtCompactTok(e.tokens);

        row.appendChild(left);
        row.appendChild(right);
        row.addEventListener("click", () => {
          state.inspectedPath = e.path;
          renderAll();
        });
        dom.packedStreamList.appendChild(row);
      });
    }

    function renderDeltaSimulator(repo, sim) {
      const turnBtns = dom.deltaTurnPills.querySelectorAll(".model-pill");
      turnBtns.forEach((btn) => {
        btn.classList.toggle("active", Number(btn.dataset.turn) === state.deltaTurn);
      });

      dom.deltaSigChangedToggle.checked = state.deltaSignatureChanged;
      dom.deltaIncludeDepsToggle.checked = state.deltaIncludeDependents;

      const deltaRes = simulateMultiTurnDelta(repo, state.graph, sim, {
        turn: state.deltaTurn,
        editedPaths: state.deltaEditedPaths,
        deletedPaths: state.deltaDeletedPaths,
        signatureChanged: state.deltaSignatureChanged,
        includeDependents: state.deltaIncludeDependents,
      });

      dom.deltaEditedCountBadge.textContent =
        state.deltaEditedPaths.size +
        " edited" +
        (state.deltaDeletedPaths.size > 0 ? " · " + state.deltaDeletedPaths.size + " deleted" : "");

      dom.deltaFilesPicker.replaceChildren();
      const candidateFiles = repo.files.slice(0, 18);
      for (const f of candidateFiles) {
        const isEd = state.deltaEditedPaths.has(f.path);
        const isDel = state.deltaDeletedPaths.has(f.path);

        const row = document.createElement("div");
        row.className =
          "delta-file-row" + (isDel ? " is-deleted" : isEd ? " is-edited" : "");

        const lbl = document.createElement("label");
        lbl.className = "delta-file-check";
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.checked = isEd && !isDel;
        cb.addEventListener("change", () => {
          if (state.deltaTurn === 1) state.deltaTurn = 2;
          state.deltaDeletedPaths.delete(f.path);
          if (cb.checked) state.deltaEditedPaths.add(f.path);
          else state.deltaEditedPaths.delete(f.path);
          renderDeltaSimulator(repo, sim);
        });
        const nameSpan = document.createElement("span");
        nameSpan.textContent = f.path;
        lbl.appendChild(cb);
        lbl.appendChild(nameSpan);

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "delta-del-btn" + (isDel ? " active" : "");
        delBtn.textContent = isDel ? "[DELETED]" : "Del";
        delBtn.addEventListener("click", () => {
          if (state.deltaTurn === 1) state.deltaTurn = 5;
          if (isDel) {
            state.deltaDeletedPaths.delete(f.path);
          } else {
            state.deltaEditedPaths.delete(f.path);
            state.deltaDeletedPaths.add(f.path);
          }
          renderDeltaSimulator(repo, sim);
        });

        row.appendChild(lbl);
        row.appendChild(delBtn);
        dom.deltaFilesPicker.appendChild(row);
      }

      if (state.deltaTurn === 1) {
        dom.deltaSavingsBadge.textContent = "Turn 1 SHA-256 Baseline";
        dom.deltaTurnHeadline.textContent =
          "Turn 1 transmits baseline bundle & writes hashes to .ctxpack-manifest.json";
      } else {
        dom.deltaSavingsBadge.textContent =
          deltaRes.turnSavingsPct.toFixed(1) + "% turn token savings";
        dom.deltaTurnHeadline.textContent =
          "Turn " +
          state.deltaTurn +
          " Delta: " +
          fmtNum(deltaRes.deltaTokens) +
          " tok sent vs " +
          fmtNum(deltaRes.baselineTokens) +
          " tok full re-send (" +
          deltaRes.impactedDependentsCount +
          " 1-hop callers attached)";
      }

      dom.deltaFiveTurnSummary.textContent =
        "5-Turn Session: " +
        fmtCompactTok(deltaRes.deltaFiveTurnTokens) +
        " vs " +
        fmtCompactTok(deltaRes.naiveFiveTurnTokens) +
        " (-" +
        deltaRes.cumulativeFiveTurnSavingsPct.toFixed(1) +
        "%)";

      dom.deltaNaiveBar.style.width = "100%";
      dom.deltaNaiveTok.textContent = fmtCompactTok(deltaRes.baselineTokens) + " tok";
      const surgPct = Math.max(
        2.5,
        Math.min(100, (deltaRes.deltaTokens / Math.max(1, deltaRes.baselineTokens)) * 100)
      );
      dom.deltaSurgicalBar.style.width = surgPct.toFixed(1) + "%";
      dom.deltaSurgicalTok.textContent = fmtCompactTok(deltaRes.deltaTokens) + " tok";

      dom.deltaUnchangedSkipped.textContent =
        deltaRes.unchangedCount +
        " unchanged skipped (-" +
        fmtCompactTok(deltaRes.unchangedSavedTokens) +
        " tok)";

      dom.deltaPayloadList.replaceChildren();
      if (deltaRes.entries.length === 0) {
        const emptyRow = document.createElement("div");
        emptyRow.className = "delta-entry-item";
        emptyRow.textContent = "Zero files changed since manifest baseline (~99.8% tokens saved)";
        dom.deltaPayloadList.appendChild(emptyRow);
      } else {
        for (const de of deltaRes.entries) {
          const item = document.createElement("div");
          item.className = "delta-entry-item";
          const left = document.createElement("div");
          left.className = "stream-left";
          const pill = document.createElement("span");
          const kindCls =
            de.changeKind === "deleted"
              ? "kind-deleted"
              : de.changeKind === "impacted_dependent"
              ? "kind-dependent"
              : de.changeKind === "baseline_manifest"
              ? "kind-baseline"
              : "kind-modified";
          pill.className = "delta-kind-pill " + kindCls;
          pill.textContent =
            de.changeKind === "impacted_dependent"
              ? "1-HOP CALLER SKEL"
              : de.changeKind === "deleted"
              ? "[DELETED]"
              : de.changeKind === "baseline_manifest"
              ? "MANIFEST"
              : "MODIFIED";
          const pSpan = document.createElement("span");
          pSpan.className = "stream-path";
          pSpan.textContent = de.path;
          left.appendChild(pill);
          left.appendChild(pSpan);

          const rSpan = document.createElement("span");
          rSpan.className = "stream-tok";
          rSpan.textContent = fmtNum(de.tokens) + " tok";
          item.appendChild(left);
          item.appendChild(rSpan);
          dom.deltaPayloadList.appendChild(item);
        }
      }

      dom.deltaCliCommand.textContent = buildDeltaCliCommand(state, {
        turn: state.deltaTurn,
        includeDependents: state.deltaIncludeDependents,
      });
    }

    function getActiveJsonLimitsOpts() {
      return {
        presetId: state.activeJsonPreset,
        maxArrayItems: Math.max(1, Number(dom.jsonMaxItems.value) || 4),
        maxDepth: Math.max(2, Number(dom.jsonMaxDepth.value) || 16),
        maxKeys: Math.max(3, Number(dom.jsonMaxKeys.value) || 14),
        maxStringChars: Math.max(32, Number(dom.jsonMaxStr.value) || 140),
        collapseVectors: dom.jsonCollapseVectors.checked,
        redact: dom.jsonRedactSecrets.checked,
        strictDepthReject: dom.jsonStrictDepthReject.checked,
      };
    }

    function renderAutomationExporter() {
      dom.tabExportToml.classList.toggle("active", state.automationTab === "toml");
      dom.tabExportGhAction.classList.toggle("active", state.automationTab === "gh-action");

      const jlOpts = getActiveJsonLimitsOpts();
      if (state.automationTab === "toml") {
        dom.automationOutputPre.textContent = generateCtxpackToml({
          contextWindow: state.contextWindow,
          reserveOutput: state.reserveOutput,
          strategy: state.strategy,
          kvCacheOrder: state.kvCacheOrder,
          smartRank: state.smartRank,
          includeRepoMap: state.includeRepoMap,
          excludedPaths: state.excludedPaths,
          focusTarget: state.focusTarget,
          sliceHops: state.sliceHops,
          jsonLimits: jlOpts,
        });
        dom.downloadAutomationBtn.textContent = "Download .ctxpack.toml";
        dom.copyAutomationBtn.textContent = "Copy .ctxpack.toml";
      } else {
        dom.automationOutputPre.textContent = generateGithubActionYaml({
          contextWindow: state.contextWindow,
          strategy: state.strategy,
          actionMode: state.ghActionMode,
          auditSecrets: state.ghActionAuditSecrets,
        });
        dom.downloadAutomationBtn.textContent = "Download ctxpack.yml";
        dom.copyAutomationBtn.textContent = "Copy Workflow YAML";
      }
      dom.automationSyncBadge.textContent =
        "Synced · " + formatWindowCliFlag(state.contextWindow) + " · " + state.strategy;
    }

    function renderJsonLimitsLab() {
      const opts = getActiveJsonLimitsOpts();

      const raw = dom.jsonLabInput.value || "";
      const beforeTok = estimateApproxTokens(raw);
      dom.jsonBeforeStats.textContent = fmtNum(beforeTok) + " tok (" + fmtNum(utf8ByteLength(raw)) + " B)";

      try {
        const res = compactLabPayloadJs(raw, opts);
        dom.jsonCliCommand.textContent = buildJsonCliCommand(
          Object.assign({}, opts, { formatKind: res.formatKind })
        );
        dom.jsonGuardAlert.hidden = true;
        dom.jsonLabOutput.textContent = res.content;
        dom.jsonAfterStats.textContent =
          fmtNum(res.stats.compactedTokens) +
          " tok · " +
          (res.formatKind === "lean4"
            ? res.stats.proofsCollapsed + " proofs sorry'd"
            : res.formatKind === "ipynb"
            ? res.stats.plotsStripped + " base64 plots stripped"
            : "depth " + res.stats.observedDepth);

        const badgeParts = ["-" + res.stats.savingsPct.toFixed(1) + "% tok"];
        if (res.stats.vectorsCollapsed > 0) {
          badgeParts.push(res.stats.vectorsCollapsed + " vec collapsed");
        }
        if (res.stats.plotsStripped > 0) {
          badgeParts.push(res.stats.plotsStripped + " PNG stripped");
        }
        if (res.stats.proofsCollapsed > 0) {
          badgeParts.push(res.stats.proofsCollapsed + " proofs collapsed");
        }
        if (res.stats.redactions > 0) {
          badgeParts.push(res.stats.redactions + " redacted");
        }
        dom.jsonSavingsBadge.textContent = badgeParts.join(" · ");
      } catch (err) {
        dom.jsonCliCommand.textContent = buildJsonCliCommand(opts);
        dom.jsonGuardAlert.hidden = false;
        dom.jsonGuardAlert.textContent = err.message;
        dom.jsonLabOutput.textContent =
          "// Blocked by iterative non-recursive JSON safety guard before JSON.parse\n// " +
          err.message;
        dom.jsonAfterStats.textContent = "HTTP " + (err.httpStatus || 400) + " Blocked";
        dom.jsonSavingsBadge.textContent = "Guard Triggered (" + (err.limitKind || "error") + ")";
      }

      renderAutomationExporter();
    }

    function renderEnvelopeLab(sim) {
      const buttons = dom.envelopeProviderPills.querySelectorAll(".model-pill");
      buttons.forEach((btn) => {
        btn.classList.toggle("active", btn.dataset.provider === state.envelopeProvider);
      });
      dom.envFmtJson.classList.toggle("active", !state.envelopeAsCurl);
      dom.envFmtCurl.classList.toggle("active", state.envelopeAsCurl);

      try {
        const envRes = buildHttpEnvelope(sim, {
          provider: state.envelopeProvider,
          prompt: dom.envelopePromptInput.value,
        });

        const kb = (envRes.payloadBytes / 1024).toFixed(1);
        dom.envelopeSizeBadge.textContent = kb + " KB / 10 MB Guard OK";

        if (state.envelopeProvider === "anthropic") {
          dom.envelopeCacheDetail.textContent =
            "Block 1 (cache_control: ephemeral): " +
            envRes.cachedPrefixFiles +
            " prefix/skeleton files (~" +
            fmtNum(envRes.cachedPrefixTokens) +
            " tok) · Block 2: " +
            envRes.activeSuffixFiles +
            " active full files (~" +
            fmtNum(envRes.activeSuffixTokens) +
            " tok)";
        } else if (state.envelopeProvider === "openai") {
          dom.envelopeCacheDetail.textContent =
            "Automatic 1,024-token prefix KV caching aligned via Tier 0 -> Tier 1 -> Tier 2 developer message ordering";
        } else {
          dom.envelopeCacheDetail.textContent =
            "Gemini systemInstruction + deterministic prefix-ordered contents (" +
            sim.orderedEntries.length +
            " packed files)";
        }

        dom.envelopeOutputPre.textContent = state.envelopeAsCurl
          ? envRes.curlSnippet + "\n\n# --- payload.json ---\n" + envRes.jsonBody
          : envRes.jsonBody;

        const baseCli = buildCliCommand(state).replace(/\s+-o\s+\S+$/, "");
        dom.envelopeCliCommand.textContent =
          baseCli +
          " --envelope " +
          state.envelopeProvider +
          (state.envelopeAsCurl ? " --envelope-curl" : "") +
          " -o " +
          (state.envelopeAsCurl ? "request.sh" : "payload.json");
      } catch (err) {
        dom.envelopeSizeBadge.textContent = "Limit Exceeded";
        dom.envelopeOutputPre.textContent = "// " + err.message;
      }
    }

    function renderModelsMatrix(repo) {
      dom.modelsMatrixTbody.replaceChildren();

      for (const preset of MODEL_PRESETS) {
        const fullSim = simulateContextPack(repo, state.graph, {
          contextWindow: preset.contextWindow,
          reserveOutput: preset.defaultReserve,
          strategy: "full",
          smartRank: state.smartRank,
          kvCacheOrder: state.kvCacheOrder,
          includeRepoMap: state.includeRepoMap,
          pinnedPaths: state.pinnedPaths,
          excludedPaths: state.excludedPaths,
          focusTarget: state.focusTarget,
          sliceHops: state.sliceHops,
          sliceDir: state.sliceDir,
          taskQuery: state.taskQuery,
        });

        const autoSim = simulateContextPack(repo, state.graph, {
          contextWindow: preset.contextWindow,
          reserveOutput: preset.defaultReserve,
          strategy: "auto-skeleton",
          smartRank: state.smartRank,
          kvCacheOrder: state.kvCacheOrder,
          includeRepoMap: state.includeRepoMap,
          pinnedPaths: state.pinnedPaths,
          excludedPaths: state.excludedPaths,
          focusTarget: state.focusTarget,
          sliceHops: state.sliceHops,
          sliceDir: state.sliceDir,
          taskQuery: state.taskQuery,
        });

        const skelSim = simulateContextPack(repo, state.graph, {
          contextWindow: preset.contextWindow,
          reserveOutput: preset.defaultReserve,
          strategy: "skeleton",
          smartRank: state.smartRank,
          kvCacheOrder: state.kvCacheOrder,
          includeRepoMap: state.includeRepoMap,
          pinnedPaths: state.pinnedPaths,
          excludedPaths: state.excludedPaths,
          focusTarget: state.focusTarget,
          sliceHops: state.sliceHops,
          sliceDir: state.sliceDir,
          taskQuery: state.taskQuery,
        });

        let recMode = "multi-chunk (`ctxpack split`)";
        let recClass = "overflow";
        if (fullSim.budgetOmittedCount === 0) {
          recMode = "full (100% verbatim)";
          recClass = "fit";
        } else if (autoSim.budgetOmittedCount === 0) {
          recMode = "auto-skeleton (100% fit)";
          recClass = "fit";
        } else if (skelSim.budgetOmittedCount === 0) {
          recMode = "skeleton (all signatures)";
          recClass = "partial";
        }

        const rawDemandPct = (fullSim.activeScopeRawTokens / Math.max(1, fullSim.usableInputBudget)) * 100;
        const autoPct = ((autoSim.totalUsedInput + preset.defaultReserve) / preset.contextWindow) * 100;

        const tr = document.createElement("tr");
        if (preset.contextWindow === state.contextWindow) {
          tr.classList.add("active-model-row");
        }

        function makeBarCell(pctVal, color) {
          const td = document.createElement("td");
          const wrap = document.createElement("div");
          wrap.className = "mini-bar-wrap";
          const bar = document.createElement("div");
          bar.className = "mini-bar";
          const fill = document.createElement("div");
          fill.className = "mini-bar-fill";
          fill.style.width = Math.min(100, pctVal).toFixed(1) + "%";
          fill.style.background = color;
          bar.appendChild(fill);
          const lbl = document.createElement("span");
          lbl.textContent = pctVal.toFixed(1) + "%";
          wrap.appendChild(bar);
          wrap.appendChild(lbl);
          td.appendChild(wrap);
          return td;
        }

        const tdName = document.createElement("td");
        tdName.textContent = preset.label;
        const tdWin = document.createElement("td");
        tdWin.textContent = fmtNum(preset.contextWindow) + " tok";
        const tdRes = document.createElement("td");
        tdRes.textContent = fmtNum(preset.defaultReserve) + " tok";

        const rawColor = rawDemandPct <= 100 ? "#3b82f6" : "#ef4444";
        const autoColor = autoSim.budgetOmittedCount === 0 ? "#10b981" : "#f59e0b";

        const tdRec = document.createElement("td");
        const pill = document.createElement("span");
        pill.className = "status-pill " + recClass;
        pill.textContent = recMode;
        tdRec.appendChild(pill);

        tr.appendChild(tdName);
        tr.appendChild(tdWin);
        tr.appendChild(tdRes);
        tr.appendChild(makeBarCell(rawDemandPct, rawColor));
        tr.appendChild(makeBarCell(autoPct, autoColor));
        tr.appendChild(tdRec);

        tr.addEventListener("click", () => {
          state.contextWindow = preset.contextWindow;
          state.reserveOutput = preset.defaultReserve;
          renderAll();
        });

        dom.modelsMatrixTbody.appendChild(tr);
      }
    }

    function renderAll() {
      const repo = getActiveRepo();
      const sim = simulateContextPack(repo, state.graph, state);
      state.lastSim = sim;

      renderHeaderAndCli(repo, sim);
      renderFillGauge(repo, sim);
      renderTreemap(repo, sim);
      renderInspector(repo, sim);
      renderDeltaSimulator(repo, sim);
      renderEnvelopeLab(sim);
      renderAutomationExporter();
      renderModelsMatrix(repo);
    }

    /* =======================================================================
     * SAME-ORIGIN `ctxpack serve` AUTO-DETECTION & LIVE ACTIONS
     * ======================================================================= */
    async function refreshServerConnection() {
      const proto = typeof window !== "undefined" && window.location ? window.location.protocol : "";
      const fetchFn = typeof window !== "undefined" && typeof window.fetch === "function"
        ? window.fetch.bind(window)
        : null;
      const status = await probeLocalServer(fetchFn, proto);
      state.serverConnected = status.connected;
      state.serverRootName = status.root || "";

      if (status.connected) {
        dom.serverModePill.className = "connection-pill live";
        dom.serverModeLabel.textContent =
          "Live Server · ctxpack serve (" + status.root + ")";
        dom.syncLiveTreeBtn.hidden = false;
        dom.liveHttpPackBtn.hidden = false;
      } else {
        dom.serverModePill.className = "connection-pill offline";
        dom.serverModeLabel.textContent = "Offline Studio Mode";
        dom.syncLiveTreeBtn.hidden = true;
        dom.liveHttpPackBtn.hidden = true;
      }
    }

    dom.serverModePill.addEventListener("click", () => {
      refreshServerConnection();
    });

    dom.syncLiveTreeBtn.addEventListener("click", async () => {
      if (typeof window === "undefined" || typeof window.fetch !== "function") return;
      try {
        const res = await syncLiveWorkspace(window.fetch.bind(window), state.serverAuthToken);
        state.customRepo = res.repo;
        dom.customRepoPill.hidden = false;
        dom.customRepoPill.textContent = res.repo.name + " (Live Tree · " + res.repo.files.length + ")";
        if (res.rateLimitRemaining !== null) {
          dom.liveServerTelemetry.hidden = false;
          dom.liveServerTelemetry.textContent =
            "GET /api/v1/tree OK · RateLimit-Remaining: " + res.rateLimitRemaining;
        }
        selectRepository("custom");
      } catch (err) {
        dom.liveServerTelemetry.hidden = false;
        dom.liveServerTelemetry.textContent = err.message;
      }
    });

    dom.liveHttpPackBtn.addEventListener("click", async () => {
      if (typeof window === "undefined" || typeof window.fetch !== "function") return;
      try {
        const res = await runLiveHttpBundle(window.fetch.bind(window), state, state.serverAuthToken);
        state.customRepo = res.repo;
        dom.customRepoPill.hidden = false;
        dom.customRepoPill.textContent = res.repo.name + " (Live Bundle · " + res.repo.files.length + ")";
        dom.liveServerTelemetry.hidden = false;
        dom.liveServerTelemetry.textContent =
          "POST /api/v1/bundle OK" +
          (res.rateLimitRemaining !== null ? " · RateLimit-Remaining: " + res.rateLimitRemaining : "");
        selectRepository("custom");
      } catch (err) {
        dom.liveServerTelemetry.hidden = false;
        dom.liveServerTelemetry.textContent = err.message;
      }
    });

    dom.jumpDeltaLabBtn.addEventListener("click", () => {
      dom.deltaSimulatorCard.scrollIntoView({ behavior: "smooth", block: "start" });
    });

    dom.jumpJsonLabBtn.addEventListener("click", () => {
      dom.jsonLimitsLabCard.scrollIntoView({ behavior: "smooth", block: "start" });
    });

    dom.jumpAutomationBtn.addEventListener("click", () => {
      dom.automationExportCard.scrollIntoView({ behavior: "smooth", block: "start" });
    });

    dom.deltaTurnPills.addEventListener("click", (ev) => {
      const btn = ev.target.closest(".model-pill");
      if (!btn || !btn.dataset.turn) return;
      const turnNum = Number(btn.dataset.turn) || 2;
      state.deltaTurn = turnNum;
      const repo = getActiveRepo();
      const codeFiles = repo.files.filter((f) => SKELETON_SUPPORTED_LANGS.has(f.language));
      const primary = (codeFiles.find((f) => state.graph.nodes[f.path] && state.graph.nodes[f.path].importedBy.length >= 2) || codeFiles[0] || repo.files[0]);
      const secondary = codeFiles[1] || repo.files[Math.min(1, repo.files.length - 1)];

      state.deltaDeletedPaths.clear();
      if (turnNum === 1) {
        state.deltaSignatureChanged = false;
      } else if (turnNum === 2) {
        state.deltaEditedPaths = new Set(primary ? [primary.path] : []);
        state.deltaSignatureChanged = false;
      } else if (turnNum === 3) {
        state.deltaEditedPaths = new Set(primary ? [primary.path] : []);
        state.deltaSignatureChanged = true;
      } else if (turnNum === 4) {
        state.deltaEditedPaths = new Set([primary.path, secondary.path].filter(Boolean));
        state.deltaSignatureChanged = true;
      } else if (turnNum === 5) {
        state.deltaEditedPaths = new Set(primary ? [primary.path] : []);
        if (secondary && secondary.path !== primary.path) {
          state.deltaDeletedPaths.add(secondary.path);
        }
        state.deltaSignatureChanged = false;
      }
      renderDeltaSimulator(repo, state.lastSim);
    });

    dom.deltaSigChangedToggle.addEventListener("change", () => {
      state.deltaSignatureChanged = dom.deltaSigChangedToggle.checked;
      if (state.deltaTurn === 1) state.deltaTurn = 3;
      renderDeltaSimulator(getActiveRepo(), state.lastSim);
    });

    dom.deltaIncludeDepsToggle.addEventListener("change", () => {
      state.deltaIncludeDependents = dom.deltaIncludeDepsToggle.checked;
      renderDeltaSimulator(getActiveRepo(), state.lastSim);
    });

    dom.copyDeltaCliBtn.addEventListener("click", () => {
      copyTextWithFlash(dom.copyDeltaCliBtn, dom.deltaCliCommand.textContent || "", "Copied CLI!");
    });

    dom.tabExportToml.addEventListener("click", () => {
      state.automationTab = "toml";
      renderAutomationExporter();
    });

    dom.tabExportGhAction.addEventListener("click", () => {
      state.automationTab = "gh-action";
      renderAutomationExporter();
    });

    dom.ghActionModeSelect.addEventListener("change", () => {
      state.ghActionMode = dom.ghActionModeSelect.value || "bundle";
      state.automationTab = "gh-action";
      renderAutomationExporter();
    });

    dom.ghActionAuditToggle.addEventListener("change", () => {
      state.ghActionAuditSecrets = dom.ghActionAuditToggle.checked;
      renderAutomationExporter();
    });

    dom.copyAutomationBtn.addEventListener("click", () => {
      copyTextWithFlash(dom.copyAutomationBtn, dom.automationOutputPre.textContent || "", "Copied!");
    });

    dom.downloadAutomationBtn.addEventListener("click", () => {
      const content = dom.automationOutputPre.textContent || "";
      const filename = state.automationTab === "toml" ? ".ctxpack.toml" : "ctxpack.yml";
      const mime = state.automationTab === "toml" ? "application/toml" : "text/yaml";
      const blob = new Blob([content], { type: mime });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    });

    /* =======================================================================
     * CORE WORKBENCH EVENT LISTENERS
     * ======================================================================= */
    dom.repoPresets.addEventListener("click", (ev) => {
      const btn = ev.target.closest(".preset-pill");
      if (!btn || !btn.dataset.repo) return;
      selectRepository(btn.dataset.repo);
    });

    dom.bm25QueryInput.addEventListener("input", () => {
      state.taskQuery = dom.bm25QueryInput.value;
      if (state.taskQuery.trim()) {
        state.focusTarget = null;
      }
      renderAll();
    });

    dom.clearQueryBtn.addEventListener("click", () => {
      state.taskQuery = "";
      dom.bm25QueryInput.value = "";
      renderAll();
    });

    dom.modelPresets.addEventListener("click", (ev) => {
      const btn = ev.target.closest(".model-pill");
      if (!btn) return;
      const preset = MODEL_PRESETS.find((p) => p.id === btn.dataset.model);
      if (!preset) return;
      state.contextWindow = preset.contextWindow;
      state.reserveOutput = preset.defaultReserve;
      renderAll();
    });

    dom.windowSlider.addEventListener("input", () => {
      state.contextWindow = Math.max(2000, Math.min(2000000, Number(dom.windowSlider.value) || 128000));
      renderAll();
    });

    dom.windowNumberInput.addEventListener("change", () => {
      const v = Math.max(2000, Math.min(2000000, Number(dom.windowNumberInput.value) || 128000));
      state.contextWindow = v;
      renderAll();
    });

    dom.reserveSlider.addEventListener("input", () => {
      state.reserveOutput = Math.max(0, Number(dom.reserveSlider.value) || 0);
      renderAll();
    });

    dom.strategyGroup.addEventListener("click", (ev) => {
      const btn = ev.target.closest(".seg-btn");
      if (!btn || !btn.dataset.strategy) return;
      state.strategy = btn.dataset.strategy;
      renderAll();
    });

    dom.applyAutoskelFixBtn.addEventListener("click", () => {
      state.strategy = "auto-skeleton";
      renderAll();
    });

    dom.toggleKvCache.addEventListener("change", () => {
      state.kvCacheOrder = dom.toggleKvCache.checked;
      renderAll();
    });

    dom.toggleSmartRank.addEventListener("change", () => {
      state.smartRank = dom.toggleSmartRank.checked;
      renderAll();
    });

    dom.toggleRepoMap.addEventListener("change", () => {
      state.includeRepoMap = dom.toggleRepoMap.checked;
      renderAll();
    });

    dom.treemapSearch.addEventListener("input", () => {
      state.searchQuery = dom.treemapSearch.value;
      renderTreemap(getActiveRepo(), state.lastSim);
    });

    dom.layoutGroupedBtn.addEventListener("click", () => {
      state.treemapGrouped = true;
      dom.layoutGroupedBtn.classList.add("active");
      dom.layoutFlatBtn.classList.remove("active");
      renderTreemap(getActiveRepo(), state.lastSim);
    });

    dom.layoutFlatBtn.addEventListener("click", () => {
      state.treemapGrouped = false;
      dom.layoutFlatBtn.classList.add("active");
      dom.layoutGroupedBtn.classList.remove("active");
      renderTreemap(getActiveRepo(), state.lastSim);
    });

    dom.metricRawBtn.addEventListener("click", () => {
      state.areaMetric = "raw";
      dom.metricRawBtn.classList.add("active");
      dom.metricPackedBtn.classList.remove("active");
      renderTreemap(getActiveRepo(), state.lastSim);
    });

    dom.metricPackedBtn.addEventListener("click", () => {
      state.areaMetric = "packed";
      dom.metricPackedBtn.classList.add("active");
      dom.metricRawBtn.classList.remove("active");
      renderTreemap(getActiveRepo(), state.lastSim);
    });

    dom.clickSliceToggle.addEventListener("change", () => {
      state.clickToSlice = dom.clickSliceToggle.checked;
    });

    dom.sliceHopsSelect.addEventListener("change", () => {
      state.sliceHops = Number(dom.sliceHopsSelect.value) || 2;
      renderAll();
    });

    dom.sliceDirSelect.addEventListener("change", () => {
      state.sliceDir = dom.sliceDirSelect.value || "both";
      renderAll();
    });

    dom.toggleDepArcs.addEventListener("change", () => {
      state.showDepArcs = dom.toggleDepArcs.checked;
      renderDependencyArcs();
    });

    dom.clearSliceBtn.addEventListener("click", () => {
      state.focusTarget = null;
      renderAll();
    });

    dom.resetOverridesBtn.addEventListener("click", () => {
      state.pinnedPaths.clear();
      state.excludedPaths.clear();
      renderAll();
    });

    dom.inspSliceBtn.addEventListener("click", () => {
      if (!state.inspectedPath) return;
      state.focusTarget = state.focusTarget === state.inspectedPath ? null : state.inspectedPath;
      renderAll();
    });

    dom.inspPinBtn.addEventListener("click", () => {
      const p = state.inspectedPath;
      if (!p) return;
      if (state.pinnedPaths.has(p)) {
        state.pinnedPaths.delete(p);
      } else {
        state.excludedPaths.delete(p);
        state.pinnedPaths.add(p);
      }
      renderAll();
    });

    dom.inspExcludeBtn.addEventListener("click", () => {
      const p = state.inspectedPath;
      if (!p) return;
      if (state.excludedPaths.has(p)) {
        state.excludedPaths.delete(p);
      } else {
        state.pinnedPaths.delete(p);
        state.excludedPaths.add(p);
      }
      renderAll();
    });

    dom.previewTabSkel.addEventListener("click", () => {
      state.previewTab = "skeleton";
      renderInspector(getActiveRepo(), state.lastSim);
    });

    dom.previewTabFull.addEventListener("click", () => {
      state.previewTab = "full";
      renderInspector(getActiveRepo(), state.lastSim);
    });

    dom.copyCliBtn.addEventListener("click", () => {
      copyTextWithFlash(dom.copyCliBtn, dom.cliCommandText.textContent || "", "Copied CLI!");
    });

    /* =======================================================================
     * JSON LIMITS LAB & HTTP ENVELOPE LAB LISTENERS
     * ======================================================================= */
    function loadJsonPreset(presetId) {
      state.activeJsonPreset = presetId;
      const pills = dom.jsonLabPresets.querySelectorAll(".model-pill");
      pills.forEach((p) => {
        p.classList.toggle("active", p.dataset.jsonPreset === presetId);
      });
      dom.jsonLabInput.value = buildSampleJsonPreset(presetId);
      renderJsonLimitsLab();
    }

    dom.jsonLabPresets.addEventListener("click", (ev) => {
      const btn = ev.target.closest(".model-pill");
      if (!btn || !btn.dataset.jsonPreset) return;
      loadJsonPreset(btn.dataset.jsonPreset);
    });

    [
      dom.jsonMaxItems,
      dom.jsonMaxDepth,
      dom.jsonMaxKeys,
      dom.jsonMaxStr,
      dom.jsonCollapseVectors,
      dom.jsonRedactSecrets,
      dom.jsonStrictDepthReject,
      dom.jsonLabInput,
    ].forEach((el) => {
      el.addEventListener("input", renderJsonLimitsLab);
      el.addEventListener("change", renderJsonLimitsLab);
    });

    dom.copyCompactedJsonBtn.addEventListener("click", () => {
      copyTextWithFlash(dom.copyCompactedJsonBtn, dom.jsonLabOutput.textContent || "", "Copied JSON!");
    });

    dom.copyJsonCliBtn.addEventListener("click", () => {
      copyTextWithFlash(dom.copyJsonCliBtn, dom.jsonCliCommand.textContent || "", "Copied CLI!");
    });

    dom.envelopeProviderPills.addEventListener("click", (ev) => {
      const btn = ev.target.closest(".model-pill");
      if (!btn || !btn.dataset.provider) return;
      state.envelopeProvider = btn.dataset.provider;
      renderEnvelopeLab(state.lastSim);
    });

    dom.envFmtJson.addEventListener("click", () => {
      state.envelopeAsCurl = false;
      renderEnvelopeLab(state.lastSim);
    });

    dom.envFmtCurl.addEventListener("click", () => {
      state.envelopeAsCurl = true;
      renderEnvelopeLab(state.lastSim);
    });

    dom.envelopePromptInput.addEventListener("input", () => {
      renderEnvelopeLab(state.lastSim);
    });

    dom.copyEnvelopeBtn.addEventListener("click", () => {
      copyTextWithFlash(dom.copyEnvelopeBtn, dom.envelopeOutputPre.textContent || "", "Copied!");
    });

    dom.copyEnvelopeCliBtn.addEventListener("click", () => {
      copyTextWithFlash(dom.copyEnvelopeCliBtn, dom.envelopeCliCommand.textContent || "", "Copied CLI!");
    });

    dom.exportReportBtn.addEventListener("click", () => {
      const repo = getActiveRepo();
      const sim = state.lastSim;
      if (!sim) return;
      const report = {
        generator: "ctxpack-context-window-studio/1.2.0",
        repository: repo.name,
        cli_command: buildCliCommand(state),
        window: {
          capacity_tokens: sim.contextWindow,
          reserve_output_tokens: sim.reserveOutput,
          usable_input_budget: sim.usableInputBudget,
          used_input_tokens: sim.totalUsedInput,
          prefix_tokens: sim.prefixSegmentTokens,
          full_focal_tokens: sim.fullSegmentTokens,
          ast_skeleton_tokens: sim.skelSegmentTokens,
          slack_tokens: sim.slackTokens,
          estimated_kv_cache_hit_pct: Number(
            (state.kvCacheOrder ? sim.orderedKvHitPct : sim.unorderedKvHitPct).toFixed(1)
          ),
        },
        packed_files: sim.orderedEntries.map((e) => ({
          path: e.path,
          mode: e.mode,
          tier: e.tier,
          packed_tokens: e.tokens,
          raw_tokens: e.rawTokens,
        })),
      };
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = repo.name + "-ctxpack-window-report.json";
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    });

    /* =======================================================================
     * IMPORT CTXPACK JSON MODAL LOGIC
     * ======================================================================= */
    function openModal() {
      dom.importErrorMsg.hidden = true;
      dom.importModal.hidden = false;
      dom.importJsonTextarea.focus();
    }

    function closeModal() {
      dom.importModal.hidden = true;
    }

    dom.openImportBtn.addEventListener("click", openModal);
    dom.importCloseX.addEventListener("click", closeModal);
    dom.importCancelBtn.addEventListener("click", closeModal);
    dom.importModal.addEventListener("click", (ev) => {
      if (ev.target === dom.importModal) closeModal();
    });

    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        if (!dom.importModal.hidden) {
          closeModal();
        } else if (state.focusTarget) {
          state.focusTarget = null;
          renderAll();
        }
      }
    });

    dom.importBrowseBtn.addEventListener("click", () => {
      dom.importFileInput.click();
    });

    function readUploadedJsonFile(file) {
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        dom.importJsonTextarea.value = String(reader.result || "");
        dom.importErrorMsg.hidden = true;
      };
      reader.readAsText(file);
    }

    dom.importFileInput.addEventListener("change", () => {
      if (dom.importFileInput.files && dom.importFileInput.files[0]) {
        readUploadedJsonFile(dom.importFileInput.files[0]);
      }
    });

    dom.importDropzone.addEventListener("dragover", (ev) => {
      ev.preventDefault();
      dom.importDropzone.classList.add("dragover");
    });
    dom.importDropzone.addEventListener("dragleave", () => {
      dom.importDropzone.classList.remove("dragover");
    });
    dom.importDropzone.addEventListener("drop", (ev) => {
      ev.preventDefault();
      dom.importDropzone.classList.remove("dragover");
      if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0]) {
        readUploadedJsonFile(ev.dataTransfer.files[0]);
      }
    });

    dom.loadSampleTreeJson.addEventListener("click", () => {
      const demoTree = {
        root: "vector-gateway",
        total_tokens: 46800,
        total_files: 8,
        total_lines: 5120,
        total_bytes: 184200,
        top_files: [
          { path: "README.md", directory: "(root)", language: "Markdown", tokens: 2400 },
          { path: "pyproject.toml", directory: "(root)", language: "TOML", tokens: 420 },
          { path: "src/gateway/server.py", directory: "src/gateway", language: "Python", tokens: 9800 },
          { path: "src/gateway/router.py", directory: "src/gateway", language: "Python", tokens: 8400 },
          { path: "src/gateway/embeddings.py", directory: "src/gateway", language: "Python", tokens: 7900 },
          { path: "src/gateway/cache.py", directory: "src/gateway", language: "Python", tokens: 6100 },
          { path: "ui/dashboard.tsx", directory: "ui", language: "TypeScript", tokens: 6400 },
          { path: "tests/test_gateway.py", directory: "tests", language: "Python", tokens: 5380 },
        ],
      };
      dom.importJsonTextarea.value = JSON.stringify(demoTree, null, 2);
      dom.importErrorMsg.hidden = true;
    });

    dom.loadSampleBundleJson.addEventListener("click", () => {
      const demoBundle = {
        repository: "quantum-auth",
        metadata: {
          files_included: 5,
          full_files: 3,
          skeleton_files: 2,
          files_omitted: 1,
          content_tokens: 14200,
          budget: 32000,
          redactions: 1,
        },
        files: [
          {
            path: "README.md",
            language: "Markdown",
            mode: "full",
            tokens: 1800,
            original_tokens: 1800,
            priority: 115.0,
            content: "# Quantum Auth Service\nZero-trust token issuer and verifier.\n",
          },
          {
            path: "src/auth/issuer.py",
            language: "Python",
            mode: "full",
            tokens: 5400,
            original_tokens: 5400,
            priority: 92.0,
            content:
              "from auth.keys import KeyRing\nfrom auth.claims import validate_claims\n\nclass TokenIssuer:\n    def issue(self, sub: str) -> str:\n        return KeyRing.sign(validate_claims(sub))\n",
          },
          {
            path: "src/auth/keys.py",
            language: "Python",
            mode: "skeleton",
            tokens: 1150,
            original_tokens: 4800,
            priority: 68.0,
            content: "class KeyRing:\n    @staticmethod\n    def sign(payload: dict) -> str: ...\n",
          },
          {
            path: "src/auth/claims.py",
            language: "Python",
            mode: "skeleton",
            tokens: 980,
            original_tokens: 4100,
            priority: 66.0,
            content: "def validate_claims(sub: str) -> dict: ...\n",
          },
          {
            path: "tests/test_issuer.py",
            language: "Python",
            mode: "full",
            tokens: 3200,
            original_tokens: 3200,
            priority: 21.0,
            content: "from auth.issuer import TokenIssuer\n",
          },
        ],
        omitted_files: ["tests/test_legacy_migration.py"],
      };
      dom.importJsonTextarea.value = JSON.stringify(demoBundle, null, 2);
      dom.importErrorMsg.hidden = true;
    });

    dom.importApplyBtn.addEventListener("click", () => {
      try {
        const imported = parseImportedCtxpackJson(dom.importJsonTextarea.value);
        state.customRepo = imported;
        dom.customRepoPill.hidden = false;
        dom.customRepoPill.textContent = imported.name + " (" + imported.files.length + " files)";
        closeModal();
        selectRepository("custom");
      } catch (err) {
        dom.importErrorMsg.hidden = false;
        dom.importErrorMsg.textContent = err.message;
      }
    });

    renderQueryPresetChips(getActiveRepo());
    loadJsonPreset("rag-vector");
    renderAll();
    refreshServerConnection();
  }

  const exportedApi = {
    MODEL_PRESETS: MODEL_PRESETS,
    SAMPLE_REPOS: SAMPLE_REPOS,
    estimateApproxTokens: estimateApproxTokens,
    buildDependencyGraph: buildDependencyGraph,
    sliceAround: sliceAround,
    tokenizeQueryTerms: tokenizeQueryTerms,
    rankFilesForQuery: rankFilesForQuery,
    squarifyTreemap: squarifyTreemap,
    simulateContextPack: simulateContextPack,
    validateJsonStructureJs: validateJsonStructureJs,
    compactJsonValueJs: compactJsonValueJs,
    compactJsonTextJs: compactJsonTextJs,
    compactIpynbJs: compactIpynbJs,
    skeletonizeLean4Js: skeletonizeLean4Js,
    sliceMonolithHybridJs: sliceMonolithHybridJs,
    compactLabPayloadJs: compactLabPayloadJs,
    buildJsonCliCommand: buildJsonCliCommand,
    buildSampleJsonPreset: buildSampleJsonPreset,
    simulateMultiTurnDelta: simulateMultiTurnDelta,
    buildDeltaCliCommand: buildDeltaCliCommand,
    generateCtxpackToml: generateCtxpackToml,
    generateGithubActionYaml: generateGithubActionYaml,
    buildHttpEnvelope: buildHttpEnvelope,
    probeLocalServer: probeLocalServer,
    syncLiveWorkspace: syncLiveWorkspace,
    runLiveHttpBundle: runLiveHttpBundle,
    buildCliCommand: buildCliCommand,
    parseImportedCtxpackJson: parseImportedCtxpackJson,
  };

  globalScope.CtxpackStudio = exportedApi;

  if (typeof document !== "undefined" && document.getElementById("treemap-svg")) {
    bootstrapDomStudio();
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
