"use strict";

(function initCtxpackStudio(globalScope) {
  const SVG_NS = "http://www.w3.org/2000/svg";
  const TREEMAP_WIDTH = 960;
  const TREEMAP_HEIGHT = 540;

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
  ]);

  const LANG_PALETTE = {
    Python: { fill: "#2563eb", skelFill: "#1d448f", accent: "#60a5fa" },
    TypeScript: { fill: "#0891b2", skelFill: "#135e73", accent: "#22d3ee" },
    JavaScript: { fill: "#0284c7", skelFill: "#11537a", accent: "#38bdf8" },
    Go: { fill: "#059669", skelFill: "#0c5e45", accent: "#34d399" },
    "C#": { fill: "#7c3aed", skelFill: "#52289c", accent: "#c084fc" },
    Rust: { fill: "#ea580c", skelFill: "#963b0d", accent: "#fb923c" },
    Docs: { fill: "#ca8a04", skelFill: "#7c5709", accent: "#facc15" },
  };

  function getLangVisual(language) {
    if (LANG_PALETTE[language]) {
      return LANG_PALETTE[language];
    }
    return LANG_PALETTE.Docs;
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
      title: "ctxpack v1.0 (Python Context Engine)",
      files: [
        makeRepoFile("README.md", "Markdown", 2640, 1.0, [], ["Architecture", "CLI Subcommands", "MCP Config"]),
        makeRepoFile("pyproject.toml", "TOML", 460, 1.0, [], ["project", "project.scripts", "tool.ctxpack"]),
        makeRepoFile(".ctxpack.toml", "TOML", 310, 1.0, [], ["profiles.review", "profiles.debug"]),
        makeRepoFile(".github/workflows/ci.yml", "YAML", 490, 1.0, [], ["jobs.test", "matrix.python-version"]),
        makeRepoFile("src/ctxpack/__init__.py", "Python", 420, 0.45, [
          "src/ctxpack/packer.py",
          "src/ctxpack/skeleton.py",
          "src/ctxpack/graph.py",
          "src/ctxpack/models.py",
          "src/ctxpack/chunker.py",
        ], ["__version__", "__all__"]),
        makeRepoFile("src/ctxpack/__main__.py", "Python", 140, 0.6, ["src/ctxpack/cli.py"], ["main"]),
        makeRepoFile("src/ctxpack/scanner.py", "Python", 2480, 0.25, [], ["ScanOptions", "ScannedFile", "scan_repository"]),
        makeRepoFile("src/ctxpack/tokenizer.py", "Python", 1960, 0.27, ["src/ctxpack/scanner.py"], ["TokenProfile", "estimate_tokens", "profile_files"]),
        makeRepoFile("src/ctxpack/redactor.py", "Python", 2340, 0.24, ["src/ctxpack/scanner.py"], ["SecretFinding", "redact_secrets", "audit_files_for_secrets"]),
        makeRepoFile("src/ctxpack/skeleton.py", "Python", 4620, 0.22, ["src/ctxpack/tokenizer.py"], ["SkeletonResult", "skeletonize", "supports_skeleton"]),
        makeRepoFile("src/ctxpack/config.py", "Python", 1840, 0.26, [], ["CtxpackConfig", "load_config", "resolve_profile"]),
        makeRepoFile("src/ctxpack/graph.py", "Python", 4180, 0.24, ["src/ctxpack/scanner.py"], ["GraphNode", "DependencyGraph", "build_dependency_graph", "slice_around", "render_repo_map"]),
        makeRepoFile("src/ctxpack/models.py", "Python", 2890, 0.26, [
          "src/ctxpack/packer.py",
          "src/ctxpack/tokenizer.py",
        ], ["ModelWindowProfile", "compute_window_budget", "evaluate_window_fill", "order_entries_for_kv_cache"]),
        makeRepoFile("src/ctxpack/packer.py", "Python", 5120, 0.23, [
          "src/ctxpack/scanner.py",
          "src/ctxpack/skeleton.py",
          "src/ctxpack/tokenizer.py",
          "src/ctxpack/redactor.py",
          "src/ctxpack/graph.py",
          "src/ctxpack/models.py",
        ], ["PackOptions", "PackedEntry", "PackResult", "compute_file_priority", "pack_files", "pack_repository"]),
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
        ], ["DiffHunk", "EnclosingSymbol", "pack_git_diff", "compute_git_hotspots"]),
        makeRepoFile("src/ctxpack/trace.py", "Python", 3080, 0.24, [
          "src/ctxpack/scanner.py",
          "src/ctxpack/skeleton.py",
          "src/ctxpack/graph.py",
        ], ["TraceFrame", "ParsedTrace", "parse_stack_trace", "pack_trace_context"]),
        makeRepoFile("src/ctxpack/mcp_server.py", "Python", 3260, 0.25, [
          "src/ctxpack/packer.py",
          "src/ctxpack/graph.py",
          "src/ctxpack/trace.py",
          "src/ctxpack/models.py",
        ], ["McpStdioServer", "handle_jsonrpc_request", "serve_mcp_stdio"]),
        makeRepoFile("src/ctxpack/cli.py", "Python", 4350, 0.24, [
          "src/ctxpack/config.py",
          "src/ctxpack/packer.py",
          "src/ctxpack/graph.py",
          "src/ctxpack/git_ctx.py",
          "src/ctxpack/trace.py",
          "src/ctxpack/models.py",
          "src/ctxpack/chunker.py",
          "src/ctxpack/mcp_server.py",
          "src/ctxpack/redactor.py",
          "src/ctxpack/scanner.py",
          "src/ctxpack/tokenizer.py",
        ], ["build_parser", "render_tree_report", "main"]),
        makeRepoFile("tests/test_packer_and_cli.py", "Python", 2680, 0.21, [
          "src/ctxpack/cli.py",
          "src/ctxpack/packer.py",
        ], ["TestPackerAndCli"]),
        makeRepoFile("tests/test_graph.py", "Python", 1950, 0.21, ["src/ctxpack/graph.py"], ["TestDependencyGraph"]),
        makeRepoFile("tests/test_models_and_chunker.py", "Python", 1890, 0.21, [
          "src/ctxpack/models.py",
          "src/ctxpack/chunker.py",
        ], ["TestModelsAndChunker"]),
        makeRepoFile("tests/test_git_ctx.py", "Python", 1620, 0.21, ["src/ctxpack/git_ctx.py"], ["TestGitDiffContext"]),
        makeRepoFile("tests/test_trace.py", "Python", 1580, 0.21, ["src/ctxpack/trace.py"], ["TestStackTracePacker"]),
        makeRepoFile("tests/test_mcp_server.py", "Python", 1540, 0.22, ["src/ctxpack/mcp_server.py"], ["TestMcpServer"]),
      ],
    },

    polyglot: {
      id: "polyglot",
      name: "fincore-monorepo",
      title: "Polyglot Microservices Monorepo (TS + Go + C#)",
      files: [
        makeRepoFile("README.md", "Markdown", 3100, 1.0, [], ["System Topology", "SLO Contracts"]),
        makeRepoFile("package.json", "JSON", 620, 1.0, [], ["workspaces", "scripts"]),
        makeRepoFile("go.mod", "Text", 340, 1.0, [], ["module github.com/fincore/ledger"]),
        makeRepoFile("deploy/k8s-mesh.yaml", "YAML", 2450, 1.0, [], ["GatewayDeployment", "LedgerStatefulSet"]),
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
        makeRepoFile("infra/migrations/0042_sharded_ledger.sql", "SQL", 6200, 1.0, [], [" billing_events_partitioned"]),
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
   * 2. SQUARIFIED TREEMAP LAYOUT (Bruls, Huizing, van Wijk 2000)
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
   * 3. CONTEXT WINDOW PACKING & KV-CACHE PREFIX SIMULATOR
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

    const sliceMap = focusTarget
      ? sliceAround(graph, focusTarget, sliceHops, sliceDir)
      : null;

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
      if (pinnedPaths.has(f.path)) {
        priority += 1000;
      }

      candidates.push({
        file: f,
        priority: Math.round(priority * 100) / 100,
        pinned: pinnedPaths.has(f.path),
        sliceInfo: sliceInfo,
      });
    }

    candidates.sort((a, b) => {
      if (b.priority !== a.priority) return b.priority - a.priority;
      return a.file.path.localeCompare(b.file.path);
    });

    const selectedModes = new Map();
    let usedFileTokens = 0;

    // Step 0: Honor user-pinned full files unconditionally so pin intent is always respected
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
      // 3-Phase Auto-Skeleton Fit mirroring src/ctxpack/packer.py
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

        // Phase 1: Pack maximum architectural coverage as skeletons
        for (const c of unpinned) {
          const minMode = c.file.canSkeletonize ? "skeleton" : "full";
          const minCost =
            (minMode === "skeleton" ? c.file.skelTokens : c.file.fullTokens) + perFileWrap;
          if (usedFileTokens + minCost <= floorCap) {
            selectedModes.set(c.file.path, minMode);
            usedFileTokens += minCost;
          }
        }

        // Phase 2: Upgrade highest-priority hubs from skeleton -> full
        for (const c of unpinned) {
          if (selectedModes.get(c.file.path) === "skeleton") {
            const delta = c.file.fullTokens - c.file.skelTokens;
            if (delta > 0 && usedFileTokens + delta <= fileBudget) {
              selectedModes.set(c.file.path, "full");
              usedFileTokens += delta;
            }
          }
        }

        // Phase 3: Fill remaining budget slack with additional skeletons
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
        });
      } else {
        budgetOmittedCount += 1;
        budgetOmittedTokens += c.file.fullTokens;
        omittedRecords.push({ file: c.file, reason: "budget-overflow" });
      }
    }

    // Order entries: KV-Cache 3-Tier Prefix vs Priority Descending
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

    // Estimated multi-turn KV-cache prefix hit rate across iterative edits to active focal files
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
   * 4. CLI COMMAND GENERATOR & REAL CTXPACK JSON IMPORTER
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

    const parts = ["ctxpack"];
    if (config.focusTarget) {
      parts.push("slice", config.focusTarget);
      parts.push("--hops", String(config.sliceHops || 2));
      if (config.sliceDir && config.sliceDir !== "both") {
        parts.push("--direction", config.sliceDir);
      }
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
    if (config.smartRank && !config.focusTarget) {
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
    if (lower.endsWith(".json")) return "JSON";
    if (lower.endsWith(".yml") || lower.endsWith(".yaml")) return "YAML";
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

    // Schema A: `ctxpack tree --json` -> { root, total_tokens, top_files: [...] }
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
      // Schema B: `ctxpack bundle --format json` -> { repository, metadata, files: [...], omitted_files: [...] }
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
      // Schema C: `ctxpack graph --format json` -> { nodes: { "src/a.py": { language, imports, ... } } }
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

    // Synthesize lightweight directory-coherent edges if tree --json had no source bodies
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
      files: extractedFiles,
    };
  }

  /* =========================================================================
   * 5. SYNTHETIC CODE & AST SKELETON PREVIEW RENDERER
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
   * 6. INTERACTIVE BROWSER WORKBENCH CONTROLLER
   * ========================================================================= */
  function bootstrapDomStudio() {
    const dom = {
      openImportBtn: document.getElementById("open-import-btn"),
      exportReportBtn: document.getElementById("export-report-btn"),
      repoPresets: document.getElementById("repo-presets"),
      presetCtxpack: document.getElementById("preset-ctxpack"),
      presetPolyglot: document.getElementById("preset-polyglot"),
      presetSaas: document.getElementById("preset-saas"),
      customRepoPill: document.getElementById("custom-repo-pill"),
      repoHeadlineStats: document.getElementById("repo-headline-stats"),
      cliCommandText: document.getElementById("cli-command-text"),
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
      focusTarget: null,
      inspectedPath: "src/ctxpack/packer.py",
      hoveredPath: null,
      previewTab: "skeleton",
      pinnedPaths: new Set(),
      excludedPaths: new Set(),
      tileCenters: new Map(),
      lastSim: null,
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

    function selectRepository(repoId) {
      state.activeRepoId = repoId;
      const repo = getActiveRepo();
      state.graph = buildDependencyGraph(repo.files);
      state.focusTarget = null;
      state.hoveredPath = null;
      state.pinnedPaths.clear();
      state.excludedPaths.clear();

      // Pick highest-PageRank code file for immediate rich inspector telemetry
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

      const cli = buildCliCommand(state);
      dom.cliCommandText.textContent = cli;

      if (sim.budgetOmittedCount > 0 && !state.focusTarget) {
        const estChunks = Math.max(2, Math.ceil(sim.rawRepoTokens / Math.max(4000, sim.usableInputBudget)));
        dom.cliSecondaryHint.hidden = false;
        dom.cliSecondaryHint.textContent =
          "Zero-loss multi-chunk alternative (" +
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

      // Overflow callout banner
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

      // 5 Legend Telemetry Cards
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

      // KV-Cache Pipeline Strip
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
      if (parts.length >= 3 && (parts[0] === "src" || parts[0] === "services" || parts[0] === "packages" || parts[0] === "backend" || parts[0] === "frontend" || parts[0] === "engine")) {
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

      const query = state.searchQuery.trim().toLowerCase();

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

        const matchesSearch =
          !query ||
          file.path.toLowerCase().includes(query) ||
          file.language.toLowerCase().includes(query) ||
          file.symbols.some((s) => s.toLowerCase().includes(query));

        const g = createSvgEl("g", {
          class:
            "treemap-tile" +
            (state.inspectedPath === file.path ? " is-selected" : "") +
            (state.focusTarget === file.path ? " is-slice-target" : "") +
            (!matchesSearch ? " is-dimmed" : ""),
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

        // Hop distance or top PageRank badge on roomy tiles
        if (rw >= 104 && rh >= 54) {
          let pillLabel = "";
          if (sim.sliceMap && sim.sliceMap.has(file.path)) {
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
      const ttWidth = 275;
      const ttHeight = 118;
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

      // Ordered Prompt Stream List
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
      renderModelsMatrix(repo);
    }

    /* =======================================================================
     * EVENT LISTENERS
     * ======================================================================= */
    dom.repoPresets.addEventListener("click", (ev) => {
      const btn = ev.target.closest(".preset-pill");
      if (!btn || !btn.dataset.repo) return;
      selectRepository(btn.dataset.repo);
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
      const cmd = dom.cliCommandText.textContent || "";
      const flashCopied = () => {
        const prev = dom.copyCliBtn.textContent;
        dom.copyCliBtn.textContent = "Copied CLI!";
        setTimeout(() => {
          dom.copyCliBtn.textContent = prev;
        }, 1400);
      };

      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(cmd).then(flashCopied).catch(flashCopied);
      } else {
        flashCopied();
      }
    });

    dom.exportReportBtn.addEventListener("click", () => {
      const repo = getActiveRepo();
      const sim = state.lastSim;
      if (!sim) return;
      const report = {
        generator: "ctxpack-context-window-studio/1.0.0",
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
            content: "from auth.keys import KeyRing\nfrom auth.claims import validate_claims\n\nclass TokenIssuer:\n    def issue(self, sub: str) -> str:\n        return KeyRing.sign(validate_claims(sub))\n",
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

    renderAll();
  }

  const exportedApi = {
    MODEL_PRESETS: MODEL_PRESETS,
    SAMPLE_REPOS: SAMPLE_REPOS,
    buildDependencyGraph: buildDependencyGraph,
    sliceAround: sliceAround,
    squarifyTreemap: squarifyTreemap,
    simulateContextPack: simulateContextPack,
    buildCliCommand: buildCliCommand,
    parseImportedCtxpackJson: parseImportedCtxpackJson,
  };

  globalScope.CtxpackStudio = exportedApi;

  if (typeof document !== "undefined" && document.getElementById("treemap-svg")) {
    bootstrapDomStudio();
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
