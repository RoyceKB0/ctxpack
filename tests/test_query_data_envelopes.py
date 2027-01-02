"""Tests for BM25 + graph query ranker, structured data compactor, and LLM HTTP API envelopes."""

from __future__ import annotations

import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from ctxpack.data_compact import (
    DataCompactionResult,
    DataLimits,
    compact_structured_data,
    detect_data_format,
    supports_data_compaction,
)
from ctxpack.envelopes import (
    EnvelopeLimits,
    build_http_envelope,
    render_http_envelope,
)
from ctxpack.packer import PackedEntry, PackResult, format_bundle
from ctxpack.ranker import (
    RankedFileHit,
    extract_subwords,
    normalize_term,
    pack_query_context,
    query_repository,
    rank_files_for_query,
    tokenize_query,
)
from ctxpack.scanner import ScannedFile, detect_language


def _make_scanned_file(rel_path: str, content: str, language: str | None = None) -> ScannedFile:
    lang = language or detect_language(rel_path)
    encoded = content.encode("utf-8")
    line_count = content.count("\n") + (0 if content.endswith("\n") or not content else 1)
    return ScannedFile(
        path=Path(rel_path),
        rel_path=rel_path,
        language=lang,
        content=content,
        size_bytes=len(encoded),
        mtime=1_700_000_000.0,
        line_count=line_count,
    )


def _make_verbose_python_source(
    class_name: str,
    *,
    imports: tuple[str, ...] = (),
    extra_doc: str = "",
    methods: int = 6,
) -> str:
    lines: list[str] = [f'"""Service module for {class_name}. {extra_doc}"""', ""]
    for imp in imports:
        lines.append(imp)
    if imports:
        lines.append("")
    lines.append(f"class {class_name}:")
    for idx in range(methods):
        lines.extend(
            [
                f"    def execute_stage_{idx}(self, items: list[int], factor: int = {idx + 2}) -> int:",
                f'        """Process batch stage {idx} for {class_name}."""',
                "        total = 0",
                "        for pos, val in enumerate(items):",
                "            step = (val + pos) * factor",
                "            if step % 2 == 0:",
                "                total += step // 2",
                "            else:",
                "                total += step * 3 + 1",
                "        return total",
                "",
            ]
        )
    return "\n".join(lines)


class RankerAndQueryPackTests(unittest.TestCase):
    def test_tokenize_query_splits_camel_case_and_filters_stopwords(self) -> None:
        tokens = tokenize_query("json depth limit in HttpServer")
        self.assertEqual(tokens, ["json", "depth", "limit", "http", "server", "httpserver"])

        snake_tokens = tokenize_query("how does parse_json_bounded work with Http2Client?")
        self.assertIn("parse", snake_tokens)
        self.assertIn("json", snake_tokens)
        self.assertIn("bounded", snake_tokens)
        self.assertIn("parsejsonbounded", snake_tokens)
        self.assertIn("http", snake_tokens)
        self.assertIn("2", snake_tokens)
        self.assertIn("client", snake_tokens)
        self.assertIn("http2client", snake_tokens)
        self.assertNotIn("how", snake_tokens)
        self.assertNotIn("with", snake_tokens)

        # Fallback when query only has stopwords
        self.assertEqual(tokenize_query("in the"), ["in", "the"])
        self.assertEqual(tokenize_query("   "), [])

    def test_normalize_term_lightweight_suffix_unification(self) -> None:
        for variant in ("limit", "limits", "limiting", "limited", "limiter"):
            self.assertEqual(normalize_term(variant), "limit")

        for variant in ("parse", "parsed", "parsing", "parser", "parsers"):
            self.assertEqual(normalize_term(variant), "pars")

        for variant in ("server", "servers", "serve", "serving", "served"):
            self.assertEqual(normalize_term(variant), "serv")

        self.assertEqual(normalize_term("queries"), normalize_term("query"))
        self.assertEqual(normalize_term("running"), normalize_term("runner"))
        self.assertEqual(extract_subwords("HttpServer_v2"), ["http", "server", "v", "2", "httpserverv2"])

    def test_bm25_camel_and_snake_subword_ranking(self) -> None:
        files = [
            _make_scanned_file(
                "src/http_server.py",
                "class HttpServer:\n"
                "    def check_max_json_depth(self, payload: str, max_json_depth: int = 32) -> bool:\n"
                "        return len(payload) <= max_json_depth\n",
            ),
            _make_scanned_file(
                "src/json_utils.py",
                "def format_json_pretty(obj: dict) -> str:\n"
                "    return str(obj)\n",
            ),
            _make_scanned_file(
                "src/math_helpers.py",
                "def clamp_float(x: float, lo: float, hi: float) -> float:\n"
                "    return lo if x < lo else (hi if x > hi else x)\n",
            ),
        ]

        hits = rank_files_for_query("maxJsonDepth in HttpServer", files)
        self.assertEqual(len(hits), 3)
        self.assertEqual(hits[0].rel_path, "src/http_server.py")
        self.assertEqual(hits[1].rel_path, "src/json_utils.py")
        self.assertEqual(hits[2].rel_path, "src/math_helpers.py")
        self.assertGreater(hits[0].bm25_score, hits[1].bm25_score)
        self.assertEqual(hits[2].bm25_score, 0.0)
        self.assertIn("HttpServer", hits[0].matched_symbols)
        self.assertIn("check_max_json_depth", hits[0].matched_symbols)

    def test_path_and_basename_boost_outranks_incidental_mentions(self) -> None:
        files = [
            _make_scanned_file(
                "src/misc/notes.py",
                "# token validator reminder\n"
                "VALUE = 'token validator Reference token validator'\n",
            ),
            _make_scanned_file(
                "src/auth/token_validator.py",
                "def verify_signature(raw: str) -> bool:\n"
                "    # single mention of token validator\n"
                "    return bool(raw)\n",
            ),
        ]
        hits = rank_files_for_query("token validator", files)
        self.assertEqual(hits[0].rel_path, "src/auth/token_validator.py")
        self.assertGreater(hits[0].score, hits[1].score)

    def test_symbol_declaration_boost_and_matched_symbols_extraction(self) -> None:
        files = [
            _make_scanned_file(
                "src/alpha.py",
                "# rate limit guard documentation\n"
                "MESSAGE = 'rate limit guard active'\n",
            ),
            _make_scanned_file(
                "src/beta.py",
                "class RateLimitGuard:\n"
                "    def enforce_rate_limit(self) -> bool:\n"
                "        return True\n",
            ),
        ]
        hits = rank_files_for_query("rate limit guard", files)
        self.assertEqual(hits[0].rel_path, "src/beta.py")
        self.assertIn("RateLimitGuard", hits[0].matched_symbols)
        self.assertIn("enforce_rate_limit", hits[0].matched_symbols)
        self.assertEqual(hits[1].matched_symbols, ())

    def test_one_hop_dependency_graph_propagation_pulls_imported_helpers(self) -> None:
        files = [
            _make_scanned_file(
                "src/app/http_server.py",
                "from app.wire_frame import WireFrameCodec\n\n"
                "class HttpServer:\n"
                "    def dispatch_http_request(self, raw: bytes) -> bytes:\n"
                "        codec = WireFrameCodec()\n"
                "        return codec.encode(raw)\n",
            ),
            _make_scanned_file(
                "src/app/wire_frame.py",
                "class WireFrameCodec:\n"
                "    def encode(self, buf: bytes) -> bytes:\n"
                "        return buf\n",
            ),
            _make_scanned_file(
                "src/app/billing_ledger.py",
                "class BillingLedger:\n"
                "    def compute_tax(self, cents: int) -> int:\n"
                "        return cents // 10\n",
            ),
        ]
        hits = rank_files_for_query("dispatch request in HttpServer", files)
        by_path: dict[str, RankedFileHit] = {h.rel_path: h for h in hits}

        self.assertEqual(hits[0].rel_path, "src/app/http_server.py")
        self.assertEqual(hits[1].rel_path, "src/app/wire_frame.py")
        self.assertEqual(hits[2].rel_path, "src/app/billing_ledger.py")

        # wire_frame.py has zero lexical overlap with the query, yet gains 1-hop graph boost!
        self.assertEqual(by_path["src/app/wire_frame.py"].bm25_score, 0.0)
        self.assertGreater(
            by_path["src/app/wire_frame.py"].graph_boost,
            0.35 * by_path["src/app/http_server.py"].bm25_score,
        )
        self.assertGreater(
            by_path["src/app/wire_frame.py"].score,
            by_path["src/app/billing_ledger.py"].score,
        )

    def test_pagerank_tie_breaker_orders_central_hub_above_leaf(self) -> None:
        files = [
            _make_scanned_file("src/pkg/core_hub.py", "class CoreHub:\n    pass\n"),
            _make_scanned_file("src/pkg/leaf_unused.py", "class LeafUnused:\n    pass\n"),
            _make_scanned_file("src/pkg/a.py", "from pkg.core_hub import CoreHub\n"),
            _make_scanned_file("src/pkg/b.py", "from pkg.core_hub import CoreHub\n"),
            _make_scanned_file("src/pkg/c.py", "from pkg.core_hub import CoreHub\n"),
        ]
        hits = rank_files_for_query("nonexistent_xyz_token", files)
        by_path = {h.rel_path: h for h in hits}
        self.assertEqual(hits[0].rel_path, "src/pkg/core_hub.py")
        self.assertGreater(
            by_path["src/pkg/core_hub.py"].graph_boost,
            by_path["src/pkg/leaf_unused.py"].graph_boost,
        )

    def test_pack_query_context_tight_budget_convergence_and_auto_skeleton(self) -> None:
        files = [
            _make_scanned_file(
                "src/pkg/http_server.py",
                _make_verbose_python_source(
                    "HttpServer",
                    imports=("from pkg.json_limits import JsonLimits",),
                    extra_doc="Primary HTTP server enforcing JSON depth limit.",
                    methods=6,
                ),
            ),
            _make_scanned_file(
                "src/pkg/json_limits.py",
                _make_verbose_python_source(
                    "JsonLimits",
                    extra_doc="Bounded non-recursive depth guard.",
                    methods=6,
                ),
            ),
            _make_scanned_file(
                "src/pkg/telemetry.py",
                _make_verbose_python_source("TelemetryCollector", methods=7),
            ),
            _make_scanned_file(
                "src/pkg/archive_worker.py",
                _make_verbose_python_source("ArchiveWorker", methods=7),
            ),
            _make_scanned_file(
                "src/pkg/report_exporter.py",
                _make_verbose_python_source("ReportExporter", methods=7),
            ),
        ]

        for tight_budget in (450, 900, 1450):
            res, hits = pack_query_context(
                "json depth limit in HttpServer",
                files,
                budget=tight_budget,
                auto_skeleton=True,
            )
            self.assertLessEqual(res.total_tokens, tight_budget)
            self.assertEqual(hits[0].rel_path, "src/pkg/http_server.py")
            self.assertGreater(len(res.entries), 0)

        full_res, _ = pack_query_context(
            "json depth limit in HttpServer",
            files,
            budget=16_000,
            auto_skeleton=True,
        )
        mid_budget = int(full_res.total_tokens * 0.62)
        mid_res, _ = pack_query_context(
            "json depth limit in HttpServer",
            files,
            budget=mid_budget,
            auto_skeleton=True,
        )
        self.assertLessEqual(mid_res.total_tokens, mid_budget)
        self.assertIn("## Relevance Leaderboard", mid_res.rendered)
        modes = {e.rel_path: e.mode for e in mid_res.entries}
        self.assertEqual(modes.get("src/pkg/http_server.py"), "full")
        self.assertGreater(mid_res.skeleton_count, 0)

    def test_pack_query_context_generous_budget_upgrades_all_to_full(self) -> None:
        files = [
            _make_scanned_file(
                "src/server.py",
                _make_verbose_python_source("HttpServer", methods=3),
            ),
            _make_scanned_file(
                "src/helpers.py",
                _make_verbose_python_source("HelperCodec", methods=3),
            ),
        ]
        res, hits = pack_query_context("HttpServer", files, budget=32_000, auto_skeleton=True)
        self.assertLessEqual(res.total_tokens, 32_000)
        self.assertEqual(len(hits), 2)
        self.assertEqual(len(res.omitted_files), 0)
        self.assertEqual(res.full_count, 2)
        self.assertEqual(res.skeleton_count, 0)

    def test_pack_query_context_kv_cache_order_and_secret_redaction(self) -> None:
        fake_key = "sk-proj-" + ("A1b2C3d4" * 5)
        files = [
            _make_scanned_file("pyproject.toml", '[project]\nname = "demo"\nversion = "1.2.0"\n'),
            _make_scanned_file("README.md", "# Demo\n\nOverview.\n"),
            _make_scanned_file(
                "src/background.py",
                _make_verbose_python_source("BackgroundJob", methods=5),
            ),
            _make_scanned_file(
                "src/focal_auth.py",
                f'API_SECRET = "{fake_key}"\n\n'
                + _make_verbose_python_source("FocalAuthEngine", methods=3),
            ),
        ]
        res, _ = pack_query_context(
            "FocalAuthEngine",
            files,
            budget=950,
            auto_skeleton=True,
            kv_cache_order=True,
            redact=True,
        )
        self.assertLessEqual(res.total_tokens, 950)
        self.assertNotIn(fake_key, res.rendered)
        self.assertIn("[REDACTED:", res.rendered)
        self.assertGreaterEqual(res.redaction_count, 1)

        ordered_paths = [e.rel_path for e in res.entries]
        if "pyproject.toml" in ordered_paths and "src/focal_auth.py" in ordered_paths:
            self.assertLess(
                ordered_paths.index("pyproject.toml"),
                ordered_paths.index("src/focal_auth.py"),
            )

    def test_pack_query_context_xml_and_json_formats_parse_cleanly(self) -> None:
        files = [
            _make_scanned_file("src/router.py", "class HttpRouter:\n    def route(self) -> str:\n        return 'ok'\n"),
            _make_scanned_file("src/models.py", "class RouteSpec:\n    path: str = '/'\n"),
        ]
        json_res, _ = pack_query_context("HttpRouter", files, budget=2_000, output_format="json")
        self.assertLessEqual(json_res.total_tokens, 2_000)
        parsed_json = json.loads(json_res.rendered)
        self.assertEqual(parsed_json["metadata"]["files_included"], 2)

        xml_res, _ = pack_query_context("HttpRouter", files, budget=2_000, output_format="xml")
        self.assertLessEqual(xml_res.total_tokens, 2_000)
        xml_root = ET.fromstring(xml_res.rendered)
        self.assertEqual(xml_root.tag, "repository_context")

    def test_query_repository_scans_disk_and_supports_window_spec(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "http_server.py").write_text(
                "from .limits import JsonLimits\n\nclass HttpServer:\n    pass\n",
                encoding="utf-8",
            )
            (root / "src" / "limits.py").write_text(
                "class JsonLimits:\n    max_depth: int = 32\n",
                encoding="utf-8",
            )
            res, hits = query_repository("HttpServer", root, window="16k")
            self.assertEqual(hits[0].rel_path, "src/http_server.py")
            self.assertEqual(hits[1].rel_path, "src/limits.py")
            self.assertLessEqual(res.total_tokens, res.budget or 16_000)

    def test_ranker_validation_guards_and_empty_inputs(self) -> None:
        self.assertEqual(rank_files_for_query("anything", []), [])
        empty_res, empty_hits = pack_query_context("anything", [], budget=500)
        self.assertEqual(empty_hits, [])
        self.assertEqual(empty_res.entries, [])
        self.assertLessEqual(empty_res.total_tokens, 500)

        sample = [_make_scanned_file("a.py", "x = 1\n")]
        with self.assertRaises(ValueError):
            rank_files_for_query("x", sample, k1=-1.0)
        with self.assertRaises(ValueError):
            rank_files_for_query("x", sample, b=1.5)
        with self.assertRaises(ValueError):
            pack_query_context("x", sample, budget=0)
        with self.assertRaises(ValueError):
            pack_query_context("x", sample, budget=True)  # type: ignore[arg-type]

    def test_pack_query_context_compacts_structured_data_files_under_auto_skeleton(self) -> None:
        csv_lines = ["id,username,score"] + [f"{i},user_{i},{i * 1.5:.2f}" for i in range(1, 251)]
        files = [
            _make_scanned_file(
                "src/loader.py",
                "def load_user_scores() -> list[dict]:\n    return []\n",
            ),
            _make_scanned_file("data/scores.csv", "\n".join(csv_lines) + "\n"),
        ]
        res, _ = pack_query_context("load_user_scores", files, budget=550, auto_skeleton=True)
        self.assertLessEqual(res.total_tokens, 550)
        by_path = {e.rel_path: e for e in res.entries}
        self.assertIn("src/loader.py", by_path)
        self.assertIn("data/scores.csv", by_path)
        self.assertEqual(by_path["data/scores.csv"].mode, "skeleton")
        self.assertIn("ctxpack: omitted", by_path["data/scores.csv"].content)


class StructuredDataCompactionTests(unittest.TestCase):
    def test_supports_data_compaction_extensions_and_languages(self) -> None:
        for positive in (
            "users.csv",
            "data/metrics.TSV",
            "db/dump.sql",
            "k8s/deploy.yaml",
            "docker-compose.yml",
            ".csv",
            "CSV",
            "tsv",
            "SQL",
            "YAML",
            "yml",
        ):
            self.assertTrue(supports_data_compaction(positive), positive)

        for negative in ("main.py", "payload.json", "Python", "Markdown", ""):
            self.assertFalse(supports_data_compaction(negative), negative)

        self.assertEqual(detect_data_format("data/users.csv", language="Text"), "csv")
        self.assertEqual(detect_data_format("", language="SQL"), "sql")

    def test_500_row_csv_schema_inference_and_head_tail_compaction(self) -> None:
        rows = ["id,name,balance,active,created_at,notes"]
        for i in range(1, 501):
            name_cell = f'"User {i}, Team {(i % 5) + 1}"' if i % 3 == 0 else f"user_{i}"
            bal_cell = "" if i % 50 == 0 else f"{i * 12.75:.2f}"
            bool_cell = "true" if i % 2 == 0 else "false"
            date_cell = f"2026-03-{(i % 28) + 1:02d}T12:30:00Z"
            notes_cell = ""
            rows.append(f"{i},{name_cell},{bal_cell},{bool_cell},{date_cell},{notes_cell}")
        csv_text = "\n".join(rows) + "\n"

        res: DataCompactionResult = compact_structured_data(csv_text, file_path="exports/users.csv")
        self.assertTrue(res.supported)
        self.assertEqual(res.data_format, "csv")
        self.assertGreater(res.saved_tokens, 0)
        self.assertGreater(res.compression_ratio, 0.85)

        out = res.content
        self.assertIn("# [ctxpack schema (500 rows, 6 cols):", out)
        self.assertIn("id: int (500 non-null)", out)
        self.assertIn("name: string (500 non-null)", out)
        self.assertIn("balance: float (490 non-null)", out)
        self.assertIn("active: bool (500 non-null)", out)
        self.assertIn("created_at: iso-date (500 non-null)", out)
        self.assertIn("notes: empty (0 non-null)", out)
        # Default max_rows=12 + 2 tail rows => 500 - 14 = 486 omitted
        self.assertIn("# [ctxpack: omitted 486 rows of 500 total]", out)
        # Head row 1 & row 12 present, middle row 250 omitted, tail rows 499 & 500 present
        self.assertIn("\n1,user_1,12.75,false,", out)
        self.assertIn("\n12,", out)
        self.assertNotIn("\n250,", out)
        self.assertIn("\n499,user_499,", out)
        self.assertIn("\n500,user_500,", out)

    def test_tsv_compaction_and_wide_column_and_cell_truncation(self) -> None:
        headers = [f"c{idx}" for idx in range(40)]
        long_val = "X" * 300
        lines = ["\t".join(headers)]
        for r_idx in range(25):
            row = [long_val if c_idx == 0 else str(r_idx * 10 + c_idx) for c_idx in range(40)]
            lines.append("\t".join(row))
        tsv_text = "\n".join(lines) + "\n"

        limits = DataLimits(max_rows=5, max_columns=8, max_cell_chars=32)
        res = compact_structured_data(tsv_text, file_path="wide.tsv", limits=limits)
        self.assertTrue(res.supported)
        self.assertEqual(res.data_format, "tsv")
        self.assertIn("(+32 omitted columns)", res.content)
        self.assertIn("# [ctxpack: omitted 18 rows of 25 total]", res.content)
        self.assertIn(("X" * 29) + "...", res.content)
        self.assertNotIn("X" * 40, res.content)

    def test_small_csv_within_limits_is_not_inflated(self) -> None:
        tiny_csv = "id,label\n1,alpha\n2,beta\n3,gamma\n"
        res = compact_structured_data(tiny_csv, file_path="tiny.csv")
        self.assertTrue(res.supported)
        self.assertEqual(res.content, tiny_csv)
        self.assertEqual(res.saved_tokens, 0)

    def test_1000_row_sql_multi_row_insert_and_copy_collapsing_preserves_ddl(self) -> None:
        ddl_prefix = (
            "-- Database schema dump\n"
            "CREATE TYPE account_status AS ENUM ('active', 'suspended');\n\n"
            "CREATE TABLE accounts (\n"
            "    id BIGINT PRIMARY KEY,\n"
            "    email TEXT NOT NULL,\n"
            "    note TEXT,\n"
            "    status account_status DEFAULT 'active'\n"
            ");\n\n"
            "ALTER TABLE accounts ADD COLUMN created_at TIMESTAMPTZ DEFAULT now();\n"
            "CREATE UNIQUE INDEX idx_accounts_email ON accounts (email);\n"
            "CREATE VIEW active_accounts AS SELECT id, email FROM accounts WHERE status = 'active';\n\n"
            "CREATE FUNCTION touch_updated_at() RETURNS trigger AS $$\n"
            "BEGIN\n"
            "    NEW.note := 'touched; ok';\n"
            "    RETURN NEW;\n"
            "END;\n"
            "$$ LANGUAGE plpgsql;\n\n"
            "CREATE TRIGGER trg_accounts_touch BEFORE UPDATE ON accounts\n"
            "    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();\n\n"
        )
        insert_tuples = [
            f"({i}, 'acct_{i}@example.com', 'note ({i}); it''s valid, ok', 'active')"
            for i in range(1, 1001)
        ]
        bulk_insert = (
            "INSERT INTO accounts (id, email, note, status) VALUES\n  "
            + ",\n  ".join(insert_tuples)
            + ";\n\n"
        )
        copy_rows = [f"{i}\tlogin_event_{i}\t2026-04-01T00:00:00Z" for i in range(1, 1001)]
        copy_block = (
            "CREATE TABLE audit_log (id BIGINT, action TEXT, ts TEXT);\n"
            "COPY audit_log (id, action, ts) FROM stdin;\n"
            + "\n".join(copy_rows)
            + "\n\\.\n"
        )
        full_sql = ddl_prefix + bulk_insert + copy_block

        res = compact_structured_data(full_sql, file_path="schema_and_seed.sql")
        self.assertTrue(res.supported)
        self.assertEqual(res.data_format, "sql")
        self.assertGreater(res.compression_ratio, 0.85)

        out = res.content
        # 100% of DDL preserved intact
        self.assertIn("CREATE TYPE account_status AS ENUM", out)
        self.assertIn("CREATE TABLE accounts (", out)
        self.assertIn("ALTER TABLE accounts ADD COLUMN created_at", out)
        self.assertIn("CREATE UNIQUE INDEX idx_accounts_email", out)
        self.assertIn("CREATE VIEW active_accounts", out)
        self.assertIn("CREATE FUNCTION touch_updated_at() RETURNS trigger AS $$", out)
        self.assertIn("CREATE TRIGGER trg_accounts_touch", out)
        self.assertIn("CREATE TABLE audit_log", out)
        self.assertIn("COPY audit_log (id, action, ts) FROM stdin;", out)
        self.assertIn("\n\\.\n", out)

        # First 3 sample rows kept, row 4..1000 omitted in both INSERT and COPY
        self.assertEqual(out.count("-- [ctxpack: omitted 997 bulk data rows]"), 2)
        self.assertIn("acct_1@example.com", out)
        self.assertIn("acct_3@example.com", out)
        self.assertNotIn("acct_4@example.com", out)
        self.assertNotIn("acct_1000@example.com", out)
        self.assertIn("1\tlogin_event_1\t", out)
        self.assertIn("3\tlogin_event_3\t", out)
        self.assertNotIn("4\tlogin_event_4\t", out)

    def test_1000_consecutive_single_row_sql_inserts_collapsed(self) -> None:
        stmts = ["CREATE TABLE metrics (id INT PRIMARY KEY, val INT);"]
        for i in range(1, 1001):
            stmts.append(f"INSERT INTO metrics VALUES ({i}, {i * 10});")
        stmts.append("CREATE INDEX idx_metrics_val ON metrics (val);")
        sql_text = "\n".join(stmts) + "\n"

        res = compact_structured_data(sql_text, file_path="single_inserts.sql")
        self.assertTrue(res.supported)
        self.assertIn("CREATE TABLE metrics", res.content)
        self.assertIn("CREATE INDEX idx_metrics_val", res.content)
        self.assertIn("INSERT INTO metrics VALUES (1, 10);", res.content)
        self.assertIn("INSERT INTO metrics VALUES (3, 30);", res.content)
        self.assertNotIn("INSERT INTO metrics VALUES (4, 40);", res.content)
        self.assertIn("-- [ctxpack: omitted 997 bulk data rows]", res.content)

    def test_sql_on_conflict_clause_preserved_on_multi_row_insert(self) -> None:
        tuples = ", ".join(f"({i}, 'k{i}')" for i in range(1, 21))
        sql = f"INSERT INTO kv (id, k) VALUES {tuples} ON CONFLICT (id) DO NOTHING;\n"
        res = compact_structured_data(
            sql,
            language="SQL",
            limits=DataLimits(max_sql_insert_rows=2),
        )
        self.assertIn("(1, 'k1'), (2, 'k2') ON CONFLICT (id) DO NOTHING;", res.content)
        self.assertIn("-- [ctxpack: omitted 18 bulk data rows]", res.content)

    def test_yaml_long_sequence_compaction_preserves_mappings_and_nested_structure(self) -> None:
        yaml_lines = [
            "---",
            "version: '1.2'",
            "description: |",
            "  Release highlights:",
            "  - item 1 inside literal block",
            "  - item 2 inside literal block",
            "  - item 3 inside literal block",
            "  - item 4 inside literal block",
            "services:",
            "  api:",
            "    host: 127.0.0.1",
            "    port: 8765",
            "  endpoints:",
        ]
        for idx in range(1, 86):
            yaml_lines.extend(
                [
                    f"    - path: /api/v1/resource_{idx}",
                    "      method: GET",
                    f"      rate_limit: {idx * 10}",
                ]
            )
        yaml_lines.extend(
            [
                "observability:",
                "  log_level: info",
                "  metrics_enabled: true",
            ]
        )
        yaml_text = "\n".join(yaml_lines) + "\n"

        res = compact_structured_data(
            yaml_text,
            file_path="config/gateway.yaml",
            limits=DataLimits(max_yaml_list_items=4),
        )
        self.assertTrue(res.supported)
        self.assertEqual(res.data_format, "yaml")
        self.assertGreater(res.compression_ratio, 0.70)

        out = res.content
        # Block scalar bullets untouched even though max_yaml_list_items=4
        self.assertIn("  - item 4 inside literal block", out)
        # First 4 sequence items kept, remaining 81 omitted
        self.assertIn("    - path: /api/v1/resource_1", out)
        self.assertIn("    - path: /api/v1/resource_4", out)
        self.assertNotIn("/api/v1/resource_5", out)
        self.assertIn("    # [ctxpack: omitted 81 YAML sequence items]", out)
        # Trailing sibling mapping section preserved intact
        self.assertIn("observability:\n  log_level: info\n  metrics_enabled: true", out)

    def test_yaml_nested_inner_list_compaction(self) -> None:
        lines = ["clusters:"]
        for c_idx in range(1, 4):
            lines.append(f"  - name: cluster-{c_idx}")
            lines.append("    nodes:")
            for n_idx in range(1, 21):
                lines.append(f"      - node-{c_idx}-{n_idx}")
        yaml_text = "\n".join(lines) + "\n"

        res = compact_structured_data(
            yaml_text,
            file_path="clusters.yml",
            limits=DataLimits(max_yaml_list_items=5),
        )
        self.assertEqual(res.content.count("      # [ctxpack: omitted 15 YAML sequence items]"), 3)
        self.assertIn("      - node-1-5", res.content)
        self.assertNotIn("node-1-6", res.content)

    def test_data_compaction_redacts_embedded_secrets(self) -> None:
        secret = "AKIA" + "1234567890ABCDEF"
        csv_data = f"id,aws_key\n1,{secret}\n2,normal_value\n"
        redacted = compact_structured_data(csv_data, file_path="keys.csv", redact=True)
        self.assertNotIn(secret, redacted.content)
        self.assertIn("[REDACTED:AWS_KEY]", redacted.content)

        unredacted = compact_structured_data(csv_data, file_path="keys.csv", redact=False)
        self.assertIn(secret, unredacted.content)

    def test_unsupported_format_and_empty_input_graceful_passthrough(self) -> None:
        py_res = compact_structured_data("def f():\n    return 1\n", file_path="mod.py")
        self.assertFalse(py_res.supported)
        self.assertEqual(py_res.saved_tokens, 0)
        self.assertEqual(py_res.compression_ratio, 0.0)

        empty_res = compact_structured_data("   \n", file_path="empty.csv")
        self.assertFalse(empty_res.supported)
        self.assertEqual(empty_res.compression_ratio, 0.0)

    def test_data_limits_validation_rejects_non_positive_or_bool(self) -> None:
        with self.assertRaises(ValueError):
            DataLimits(max_rows=0)
        with self.assertRaises(ValueError):
            DataLimits(max_columns=-2)
        with self.assertRaises(ValueError):
            DataLimits(max_sql_insert_rows=True)  # type: ignore[arg-type]

    def test_malformed_csv_quote_fallback_does_not_crash(self) -> None:
        broken_lines = ["id,broken_quote"] + [f'{i},"unclosed_{i}\nstill_open' for i in range(30)]
        res = compact_structured_data("\n".join(broken_lines), file_path="broken.csv")
        self.assertTrue(res.supported)
        self.assertLessEqual(res.compacted_tokens, res.original_tokens)


class HttpEnvelopesTests(unittest.TestCase):
    def _sample_mixed_pack_result(self) -> PackResult:
        entries = [
            PackedEntry(
                rel_path="pyproject.toml",
                language="TOML",
                mode="full",
                content='[project]\nname = "ctxpack"\nversion = "1.2.0"\n',
                tokens=18,
                original_tokens=18,
                priority=100.0,
                redaction_count=0,
            ),
            PackedEntry(
                rel_path="README.md",
                language="Markdown",
                mode="full",
                content="# ctxpack\n\nContext window packer.\n",
                tokens=12,
                original_tokens=12,
                priority=115.0,
                redaction_count=0,
            ),
            PackedEntry(
                rel_path="src/ctxpack/helpers.py",
                language="Python",
                mode="skeleton",
                content="def helper_fn(x: int) -> int:\n    ...\n",
                tokens=14,
                original_tokens=80,
                priority=45.0,
                redaction_count=0,
            ),
            PackedEntry(
                rel_path="src/ctxpack/server.py",
                language="Python",
                mode="full",
                content="class HttpServer:\n    def serve(self) -> None:\n        print('serving')\n",
                tokens=24,
                original_tokens=24,
                priority=92.0,
                redaction_count=0,
            ),
        ]
        repo_map = "## Repository Map (top 2 of 4 files by PageRank, 1 internal edge)\n\n- `src/ctxpack/helpers.py`\n"
        rendered = format_bundle(
            "ctxpack",
            entries,
            ["tests/test_extra.py"],
            output_format="markdown",
            budget=4000,
            repo_map=repo_map,
        )
        return PackResult(
            root_name="ctxpack",
            entries=entries,
            omitted_files=["tests/test_extra.py"],
            total_tokens=140,
            content_tokens=68,
            original_repo_tokens=134,
            budget=4000,
            redaction_count=0,
            redactions_by_kind={},
            output_format="markdown",
            rendered=rendered,
            repo_map=repo_map,
        )

    def test_anthropic_envelope_splits_ephemeral_cached_prefix_and_active_suffix(self) -> None:
        pack_res = self._sample_mixed_pack_result()
        env = build_http_envelope(
            pack_res,
            provider="anthropic",
            prompt="Review HttpServer error handling.",
        )

        self.assertIn("model", env)
        self.assertEqual(env["max_tokens"], 8192)
        self.assertEqual(len(env["messages"]), 1)
        msg = env["messages"][0]
        self.assertEqual(msg["role"], "user")
        blocks = msg["content"]
        self.assertEqual(len(blocks), 2)

        block1, block2 = blocks[0], blocks[1]
        self.assertEqual(block1["type"], "text")
        self.assertEqual(block1["cache_control"], {"type": "ephemeral"})
        self.assertIn("pyproject.toml", block1["text"])
        self.assertIn("README.md", block1["text"])
        self.assertIn("src/ctxpack/helpers.py", block1["text"])
        self.assertIn("## Repository Map", block1["text"])
        # Active full source file must be isolated in Block 2, NOT polluting Block 1 cache prefix
        self.assertNotIn("src/ctxpack/server.py", block1["text"])

        self.assertEqual(block2["type"], "text")
        self.assertNotIn("cache_control", block2)
        self.assertIn("src/ctxpack/server.py", block2["text"])
        self.assertIn("class HttpServer:", block2["text"])
        self.assertIn("Review HttpServer error handling.", block2["text"])

    def test_anthropic_envelope_when_all_entries_are_active_full_or_all_skeleton(self) -> None:
        only_full_entry = PackedEntry(
            rel_path="src/only.py",
            language="Python",
            mode="full",
            content="x = 42\n",
            tokens=5,
            original_tokens=5,
            priority=50.0,
            redaction_count=0,
        )
        only_full_res = PackResult(
            root_name="demo",
            entries=[only_full_entry],
            omitted_files=[],
            total_tokens=30,
            content_tokens=5,
            original_repo_tokens=5,
            budget=1000,
            redaction_count=0,
            redactions_by_kind={},
            output_format="markdown",
            rendered=format_bundle("demo", [only_full_entry], []),
        )
        env_full = build_http_envelope(only_full_res, provider="anthropic", prompt="Explain x.")
        blocks_full = env_full["messages"][0]["content"]
        self.assertEqual(len(blocks_full), 2)
        self.assertEqual(blocks_full[0]["cache_control"], {"type": "ephemeral"})
        self.assertIn("src/only.py", blocks_full[1]["text"])
        self.assertIn("Explain x.", blocks_full[1]["text"])

        only_skel_entry = PackedEntry(
            rel_path="src/skel.py",
            language="Python",
            mode="skeleton",
            content="def f() -> None:\n    ...\n",
            tokens=8,
            original_tokens=30,
            priority=50.0,
            redaction_count=0,
        )
        only_skel_res = PackResult(
            root_name="demo",
            entries=[only_skel_entry],
            omitted_files=[],
            total_tokens=35,
            content_tokens=8,
            original_repo_tokens=30,
            budget=1000,
            redaction_count=0,
            redactions_by_kind={},
            output_format="markdown",
            rendered=format_bundle("demo", [only_skel_entry], []),
        )
        env_skel = build_http_envelope(only_skel_res, provider="anthropic", prompt="Check API.")
        blocks_skel = env_skel["messages"][0]["content"]
        self.assertEqual(blocks_skel[0]["cache_control"], {"type": "ephemeral"})
        self.assertIn("src/skel.py", blocks_skel[0]["text"])
        self.assertEqual(blocks_skel[1]["text"], "Check API.")

    def test_openai_envelope_standard_and_reasoning_developer_role(self) -> None:
        pack_res = self._sample_mixed_pack_result()
        gpt_env = build_http_envelope(pack_res, provider="openai", prompt="Audit endpoints.")
        self.assertEqual(gpt_env["model"], "gpt-4o")
        self.assertEqual(gpt_env["max_tokens"], 8192)
        self.assertEqual(gpt_env["messages"][0]["role"], "system")
        self.assertIn("class HttpServer:", gpt_env["messages"][0]["content"])
        self.assertEqual(gpt_env["messages"][1], {"role": "user", "content": "Audit endpoints."})

        o3_env = build_http_envelope(pack_res, provider="openai", model="o3", prompt="Audit.")
        self.assertEqual(o3_env["model"], "o3")
        self.assertEqual(o3_env["messages"][0]["role"], "developer")

    def test_gemini_generate_content_envelope_schema(self) -> None:
        pack_res = self._sample_mixed_pack_result()
        gem_env = build_http_envelope(pack_res, provider="gemini", prompt="Summarize modules.")
        self.assertNotIn("model", gem_env)
        self.assertIn("systemInstruction", gem_env)
        self.assertEqual(gem_env["generationConfig"]["maxOutputTokens"], 8192)
        self.assertEqual(len(gem_env["contents"]), 1)
        parts = gem_env["contents"][0]["parts"]
        self.assertEqual(len(parts), 2)
        self.assertIn("class HttpServer:", parts[0]["text"])
        self.assertEqual(parts[1]["text"], "Summarize modules.")

    def test_max_payload_bytes_limit_enforced_across_providers(self) -> None:
        pack_res = self._sample_mixed_pack_result()
        tiny_limit = EnvelopeLimits(max_payload_bytes=250)
        for provider in ("openai", "anthropic", "gemini"):
            with self.assertRaises(ValueError):
                build_http_envelope(pack_res, provider=provider, limits=tiny_limit)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                render_http_envelope(pack_res, provider=provider, limits=tiny_limit)  # type: ignore[arg-type]

    def test_as_curl_emits_env_var_wrappers_without_hardcoded_keys(self) -> None:
        pack_res = self._sample_mixed_pack_result()

        openai_curl = render_http_envelope(pack_res, provider="openai", as_curl=True)
        self.assertIn("curl -X POST https://api.openai.com/v1/chat/completions", openai_curl)
        self.assertIn('-H "Content-Type: application/json"', openai_curl)
        self.assertIn("$OPENAI_API_KEY", openai_curl)
        self.assertIn("-d @payload.json", openai_curl)

        anthropic_curl = render_http_envelope(pack_res, provider="anthropic", as_curl=True)
        self.assertIn("curl -X POST https://api.anthropic.com/v1/messages", anthropic_curl)
        self.assertIn("$ANTHROPIC_API_KEY", anthropic_curl)
        self.assertIn("anthropic-version: 2023-06-01", anthropic_curl)
        self.assertIn("-d @payload.json", anthropic_curl)

        gemini_curl = render_http_envelope(
            pack_res,
            provider="gemini",
            model="gemini-2.5-flash",
            as_curl=True,
        )
        self.assertIn(
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
            gemini_curl,
        )
        self.assertIn("$GEMINI_API_KEY", gemini_curl)
        self.assertIn("-d @payload.json", gemini_curl)

    def test_as_curl_rejects_shell_injection_in_model_or_payload_file(self) -> None:
        pack_res = self._sample_mixed_pack_result()
        with self.assertRaises(ValueError):
            render_http_envelope(
                pack_res,
                provider="gemini",
                model="gemini-2.5-pro; rm -rf /",
                as_curl=True,
            )
        with self.assertRaises(ValueError):
            render_http_envelope(
                pack_res,
                provider="openai",
                as_curl=True,
                payload_file="payload.json && whoami",
            )

    def test_envelope_limits_and_provider_validation(self) -> None:
        pack_res = self._sample_mixed_pack_result()
        with self.assertRaises(ValueError):
            EnvelopeLimits(max_payload_bytes=0)
        with self.assertRaises(ValueError):
            EnvelopeLimits(max_output_tokens=-10)
        with self.assertRaises(ValueError):
            EnvelopeLimits(max_payload_bytes=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            build_http_envelope(pack_res, provider="cohere")  # type: ignore[arg-type]

    def test_custom_system_prompt_and_max_output_tokens_propagated(self) -> None:
        pack_res = self._sample_mixed_pack_result()
        lim = EnvelopeLimits(max_output_tokens=2048)

        ant = build_http_envelope(
            pack_res,
            provider="anthropic",
            system_prompt="Custom security reviewer.",
            limits=lim,
        )
        self.assertEqual(ant["system"], "Custom security reviewer.")
        self.assertEqual(ant["max_tokens"], 2048)

        gem = build_http_envelope(
            pack_res,
            provider="gemini",
            system_prompt="Custom security reviewer.",
            limits=lim,
        )
        self.assertEqual(
            gem["systemInstruction"]["parts"][0]["text"],
            "Custom security reviewer.",
        )
        self.assertEqual(gem["generationConfig"]["maxOutputTokens"], 2048)

    def test_render_http_envelope_json_roundtrip_all_providers(self) -> None:
        pack_res = self._sample_mixed_pack_result()
        for provider in ("openai", "anthropic", "gemini"):
            rendered_json = render_http_envelope(pack_res, provider=provider, as_curl=False)  # type: ignore[arg-type]
            parsed = json.loads(rendered_json)
            expected = build_http_envelope(pack_res, provider=provider)  # type: ignore[arg-type]
            self.assertEqual(parsed, expected)

    def test_end_to_end_query_to_anthropic_envelope_pipeline(self) -> None:
        files = [
            _make_scanned_file("README.md", "# Demo App\n"),
            _make_scanned_file(
                "src/app/server.py",
                "from app.codec import FrameCodec\n\nclass HttpServer:\n    pass\n",
            ),
            _make_scanned_file(
                "src/app/codec.py",
                _make_verbose_python_source("FrameCodec", methods=5),
            ),
        ]
        packed, hits = pack_query_context("HttpServer", files, budget=500, auto_skeleton=True)
        self.assertEqual(hits[0].rel_path, "src/app/server.py")
        raw_json = render_http_envelope(
            packed,
            provider="anthropic",
            prompt="Inspect FrameCodec integration with HttpServer.",
        )
        body = json.loads(raw_json)
        blocks = body["messages"][0]["content"]
        self.assertEqual(blocks[0]["cache_control"], {"type": "ephemeral"})
        self.assertIn("README.md", blocks[0]["text"])
        self.assertIn("src/app/server.py", blocks[1]["text"])

    def test_query_hybrid_monoliths_slices_giant_file_instead_of_dropping_bodies(self) -> None:
        parts = ["import json\n"]
        for idx in range(70):
            parts.append(
                f"def unrelated_worker_{idx}(n: int) -> int:\n"
                "    acc = 0\n"
                "    for k in range(12):\n"
                f"        acc += (n + k) * {idx + 2}\n"
                "    return acc\n"
            )
        parts.append(
            "def _check_json_depth(raw: str) -> bool:\n"
            "    return raw.count('[') <= 32\n\n"
            "def do_POST(payload: str) -> dict:\n"
            "    if not _check_json_depth(payload):\n"
            "        raise ValueError('depth exceeded')\n"
            "    return json.loads(payload)\n"
        )
        monolith_src = "\n".join(parts)
        files = [
            _make_scanned_file("README.md", "# Service\n"),
            _make_scanned_file("src/monolith.py", monolith_src),
        ]

        # Without hybrid_monoliths, 4,500-token monolith cannot fit in 1,800 budget -> degrades to skeleton
        plain_res, _ = pack_query_context(
            "do_POST json depth",
            files,
            budget=1800,
            auto_skeleton=True,
            hybrid_monoliths=False,
        )
        plain_by_path = {e.rel_path: e for e in plain_res.entries}
        self.assertEqual(plain_by_path["src/monolith.py"].mode, "skeleton")

        # With hybrid_monoliths=True, monolith is packed as mode="hybrid" keeping do_POST in full!
        hyb_res, _ = pack_query_context(
            "do_POST json depth",
            files,
            budget=1800,
            auto_skeleton=True,
            hybrid_monoliths=True,
        )
        self.assertLessEqual(hyb_res.total_tokens, 1800)
        self.assertEqual(hyb_res.hybrid_count, 1)
        hyb_by_path = {e.rel_path: e for e in hyb_res.entries}
        self.assertEqual(hyb_by_path["src/monolith.py"].mode, "hybrid")
        self.assertIn("if not _check_json_depth(payload):", hyb_by_path["src/monolith.py"].content)
        self.assertNotIn("acc += (n + k) * 20", hyb_by_path["src/monolith.py"].content)
        self.assertIn("hybrid", hyb_res.rendered)

    def test_packer_inline_symbol_focus_and_hybrid_xml_json_manifest_roundtrip(self) -> None:
        from ctxpack.delta import build_manifest_from_files, manifest_from_dict, manifest_to_dict
        from ctxpack.packer import PackOptions, pack_files

        parts = ["import os\n"]
        for idx in range(45):
            parts.append(
                f"def batch_job_{idx}(v: int) -> int:\n"
                f"    step = v * {idx + 3}\n"
                "    return step + 1\n"
            )
        parts.append(
            "def verify_hmac(sig: str) -> bool:\n"
            "    return sig.startswith('sha256=')\n\n"
            "def handle_webhook(sig: str) -> str:\n"
            "    return 'ok' if verify_hmac(sig) else 'denied'\n"
        )
        files = [
            _make_scanned_file("README.md", "# Webhook\n"),
            _make_scanned_file("src/webhook.py", "\n".join(parts)),
        ]

        for fmt in ("markdown", "xml", "json"):
            res = pack_files(
                files,
                root_name="demo",
                options=PackOptions(
                    budget=1200,
                    auto_skeleton=True,
                    hybrid_monoliths=True,
                    focus_targets=("src/webhook.py::handle_webhook",),
                    output_format=fmt,  # type: ignore[arg-type]
                ),
            )
            self.assertLessEqual(res.total_tokens, 1200)
            self.assertEqual(res.hybrid_count, 1)
            by_p = {e.rel_path: e for e in res.entries}
            self.assertEqual(by_p["src/webhook.py"].mode, "hybrid")
            self.assertIn("verify_hmac(sig)", by_p["src/webhook.py"].content)

            if fmt == "json":
                parsed = json.loads(res.rendered)
                self.assertEqual(parsed["metadata"]["hybrid_files"], 1)
            elif fmt == "xml":
                self.assertIn('hybrid_files="1"', res.rendered)

            manifest = build_manifest_from_files(files, pack_result=res)
            restored = manifest_from_dict(manifest_to_dict(manifest))
            self.assertEqual(restored.files["src/webhook.py"].mode, "hybrid")


if __name__ == "__main__":
    unittest.main()
