"""Tests for budget-fitting context packing, output formats, and CLI subcommands."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from ctxpack.cli import main
from ctxpack.packer import PackOptions, pack_repository


def _build_verbose_python_module(class_name: str, method_count: int = 5) -> str:
    lines = [
        f'"""Module providing {class_name} services."""',
        "",
        "from __future__ import annotations",
        "",
        f"class {class_name}:",
    ]
    for idx in range(method_count):
        lines.extend(
            [
                f"    def compute_step_{idx}(self, values: list[int], scale: int = {idx + 2}) -> int:",
                f'        """Execute computation stage {idx} over numeric batch."""',
                "        acc = 0",
                "        for offset, item in enumerate(values):",
                "            weighted = (item + offset) * scale",
                "            if weighted % 2 == 0:",
                "                acc += weighted // 2",
                "            else:",
                "                acc += weighted * 3 + 1",
                "        return acc",
                "",
            ]
        )
    return "\n".join(lines)


class PackerAndCliTests(unittest.TestCase):
    def test_auto_skeleton_budget_fitting_keeps_entrypoints_full_and_degrades_rest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text(
                "# Demo Service\n\nPrimary service architecture overview.\n",
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "cli.py").write_text(
                '"""CLI entry point."""\n\ndef run(argv: list[str]) -> int:\n    return len(argv)\n',
                encoding="utf-8",
            )
            (root / "src" / "worker_a.py").write_text(
                _build_verbose_python_module("WorkerAlpha", method_count=6),
                encoding="utf-8",
            )
            (root / "src" / "worker_b.py").write_text(
                _build_verbose_python_module("WorkerBeta", method_count=6),
                encoding="utf-8",
            )
            (root / "tests" / "test_workers.py").write_text(
                _build_verbose_python_module("WorkerTestSuite", method_count=6),
                encoding="utf-8",
            )

            full_unbounded = pack_repository(root, PackOptions(budget=None))
            tight_budget = max(900, full_unbounded.total_tokens // 2)

            auto_res = pack_repository(
                root,
                PackOptions(budget=tight_budget, auto_skeleton=True),
            )
            plain_res = pack_repository(
                root,
                PackOptions(budget=tight_budget, auto_skeleton=False),
            )

            self.assertLessEqual(auto_res.total_tokens, tight_budget)
            self.assertGreater(auto_res.full_count, 0)
            self.assertGreater(auto_res.skeleton_count, 0)
            # Auto-skeleton should cover strictly more files within the same token budget
            self.assertGreater(len(auto_res.entries), len(plain_res.entries))

            modes_by_path = {e.rel_path: e.mode for e in auto_res.entries}
            self.assertEqual(modes_by_path.get("README.md"), "full")
            self.assertEqual(modes_by_path.get("src/cli.py"), "full")

    def test_auto_skeleton_recency_boost_prefers_recently_modified_peer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            old_file = root / "src" / "alpha_service.py"
            recent_file = root / "src" / "zeta_service.py"

            old_file.write_text(_build_verbose_python_module("AlphaService", 5), encoding="utf-8")
            recent_file.write_text(_build_verbose_python_module("ZetaService", 5), encoding="utf-8")

            os.utime(old_file, (1_700_000_000, 1_700_000_000))
            os.utime(recent_file, (1_700_100_000, 1_700_100_000))

            # Budget permits one full module + one skeleton module, not two full modules
            unbounded = pack_repository(root)
            mid_budget = int(unbounded.total_tokens * 0.82)

            res = pack_repository(root, PackOptions(budget=mid_budget, auto_skeleton=True))
            self.assertLessEqual(res.total_tokens, mid_budget)
            modes = {e.rel_path: e.mode for e in res.entries}
            self.assertEqual(modes.get("src/zeta_service.py"), "full")
            self.assertEqual(modes.get("src/alpha_service.py"), "skeleton")

    def test_markdown_bundle_dynamic_backtick_fencing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text(
                "# Guide\n\n```python\nprint('nested fence')\n```\n",
                encoding="utf-8",
            )
            res = pack_repository(root, PackOptions(output_format="markdown"))
            self.assertIn("````markdown", res.rendered)

    def test_xml_bundle_is_well_formed_parseable_xml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tricky.py").write_text(
                'EXPR = "a < b & c > d and ]]> tag"\n',
                encoding="utf-8",
            )
            res = pack_repository(root, PackOptions(output_format="xml"))
            xml_root = ET.fromstring(res.rendered)
            self.assertEqual(xml_root.tag, "repository_context")
            files_el = xml_root.find("files")
            self.assertIsNotNone(files_el)
            file_nodes = list(files_el) if files_el is not None else []
            self.assertEqual(len(file_nodes), 1)
            self.assertEqual(file_nodes[0].attrib["path"], "tricky.py")
            self.assertIn("]]> tag", file_nodes[0].text or "")

    def test_json_bundle_redaction_and_no_redact_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tok = "".join(["gh", "p_", "mN4pQ6rS" * 5])
            (root / "client.py").write_text(f'TOKEN = "{tok}"\n', encoding="utf-8")

            redacted = pack_repository(root, PackOptions(output_format="json", redact=True))
            parsed_red = json.loads(redacted.rendered)
            self.assertEqual(parsed_red["metadata"]["redactions"], 1)
            self.assertNotIn(tok, redacted.rendered)
            self.assertIn("[REDACTED:GITHUB_TOKEN]", parsed_red["files"][0]["content"])

            raw = pack_repository(root, PackOptions(output_format="json", redact=False))
            parsed_raw = json.loads(raw.rendered)
            self.assertEqual(parsed_raw["metadata"]["redactions"], 0)
            self.assertIn(tok, parsed_raw["files"][0]["content"])

    def test_cli_tree_ascii_and_json_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "main.py").write_text("def main() -> None:\n    pass\n", encoding="utf-8")

            out_ascii = io.StringIO()
            code_ascii = main(["tree", str(root), "--ascii", "--top", "5"], stdout=out_ascii)
            self.assertEqual(code_ascii, 0)
            self.assertIn("By Directory:", out_ascii.getvalue())
            self.assertIn("main.py", out_ascii.getvalue())

            out_json = io.StringIO()
            code_json = main(["tree", str(root), "--json"], stdout=out_json)
            self.assertEqual(code_json, 0)
            payload = json.loads(out_json.getvalue())
            self.assertEqual(payload["total_files"], 1)
            self.assertEqual(payload["by_language"][0]["language"], "Python")

    def test_cli_bundle_writes_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / "app.py").write_text(_build_verbose_python_module("App", 3), encoding="utf-8")
            out_md = Path(tmp) / "out" / "context.md"

            out = io.StringIO()
            err = io.StringIO()
            rc = main(
                ["bundle", str(repo), "--skeleton", "-o", str(out_md)],
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, 0)
            self.assertTrue(out_md.is_file())
            written = out_md.read_text(encoding="utf-8")
            self.assertIn("## app.py [skeleton]", written)
            self.assertIn("Wrote", err.getvalue())

    def test_cli_audit_secrets_exit_codes_and_non_leaking_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clean_file = root / "clean.py"
            clean_file.write_text("X = 42\n", encoding="utf-8")

            out_clean = io.StringIO()
            self.assertEqual(main(["audit-secrets", str(root)], stdout=out_clean), 0)
            self.assertIn("No secrets detected", out_clean.getvalue())

            leaked = "".join(["AK", "IA", "8Z7Y6X5W4V3U2T1S"])
            (root / "creds.py").write_text(f'AWS_ID = "{leaked}"\n', encoding="utf-8")

            out_dirty = io.StringIO()
            self.assertEqual(main(["audit-secrets", str(root)], stdout=out_dirty), 1)
            report = out_dirty.getvalue()
            self.assertIn("creds.py:1:", report)
            self.assertIn("[AWS_KEY]", report)
            self.assertNotIn(leaked, report)

            out_json = io.StringIO()
            self.assertEqual(main(["audit-secrets", str(root), "--json"], stdout=out_json), 1)
            parsed = json.loads(out_json.getvalue())
            self.assertEqual(parsed["secrets_found"], 1)

    def test_cli_error_handling_for_missing_path_and_invalid_budget(self) -> None:
        err = io.StringIO()
        out = io.StringIO()
        rc_missing = main(["tree", "/nonexistent/ctxpack/path/xyz987"], stdout=out, stderr=err)
        self.assertEqual(rc_missing, 2)
        self.assertIn("ctxpack: error:", err.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            err2 = io.StringIO()
            rc_budget = main(["bundle", tmp, "--budget", "0"], stdout=out, stderr=err2)
            self.assertEqual(rc_budget, 2)
            self.assertIn("positive integer", err2.getvalue())

    def test_module_subprocess_version_and_help(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        env = dict(os.environ)
        env["PYTHONPATH"] = str(repo_root / "src")

        ver = subprocess.run(
            [sys.executable, "-m", "ctxpack", "--version"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(ver.returncode, 0)
        self.assertIn("ctxpack 2.0.0", ver.stdout)

        cli_direct = subprocess.run(
            [sys.executable, "-W", "error", "-m", "ctxpack.cli", "--version"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(cli_direct.returncode, 0)
        self.assertEqual(cli_direct.stderr, "")
        self.assertIn("ctxpack 2.0.0", cli_direct.stdout)

        hlp = subprocess.run(
            [sys.executable, "-m", "ctxpack", "--help"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(hlp.returncode, 0)
        for subcmd in (
            "tree",
            "bundle",
            "slice",
            "diff",
            "trace",
            "split",
            "graph",
            "models",
            "mcp",
            "audit-secrets",
            "json",
            "query",
            "fetch",
            "serve",
            "delta",
            "watch",
            "symbols",
        ):
            self.assertIn(subcmd, hlp.stdout)

    def test_smart_rank_kv_cache_and_repo_map_bundle_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Engine\n\nOverview.\n", encoding="utf-8")
            (root / "pyproject.toml").write_text('[project]\nname = "eng"\n', encoding="utf-8")
            (root / "src").mkdir()
            (root / "src" / "core.py").write_text(
                _build_verbose_python_module("CoreHub", 4), encoding="utf-8"
            )
            (root / "src" / "service.py").write_text(
                "from core import CoreHub\n\n" + _build_verbose_python_module("Service", 4),
                encoding="utf-8",
            )
            (root / "tests").mkdir()
            (root / "tests" / "test_service.py").write_text(
                "from service import Service\n\n" + _build_verbose_python_module("ServiceTests", 4),
                encoding="utf-8",
            )

            res = pack_repository(
                root,
                PackOptions(
                    budget=1200,
                    auto_skeleton=True,
                    smart_rank=True,
                    kv_cache_order=True,
                    include_repo_map=True,
                ),
            )
            self.assertLessEqual(res.total_tokens, 1200)
            self.assertTrue(res.repo_map)
            self.assertIn("## Repository Map", res.rendered)

            # KV-cache order puts Tier 0 static docs/manifests before Tier 1 skeletons before Tier 2 full code
            paths = [e.rel_path for e in res.entries]
            self.assertIn("README.md", paths[:3])

            xml_res = pack_repository(
                root,
                PackOptions(output_format="xml", include_repo_map=True, smart_rank=True),
            )
            xml_root = ET.fromstring(xml_res.rendered)
            self.assertIsNotNone(xml_root.find("repository_map"))

            json_res = pack_repository(
                root,
                PackOptions(output_format="json", include_repo_map=True),
            )
            parsed_json = json.loads(json_res.rendered)
            self.assertIn("repository_map", parsed_json)

    def test_focus_targets_and_cli_slice_subcommand(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "db.py").write_text("class Db:\n    pass\n", encoding="utf-8")
            (root / "src" / "repo.py").write_text(
                "from db import Db\n\nclass Repo:\n    pass\n", encoding="utf-8"
            )
            (root / "src" / "unrelated.py").write_text(
                "class Unrelated:\n    pass\n", encoding="utf-8"
            )

            out_list = io.StringIO()
            rc_list = main(
                ["slice", "repo.py", "--root", str(root), "--hops", "1", "--list", "--json"],
                stdout=out_list,
            )
            self.assertEqual(rc_list, 0)
            list_payload = json.loads(out_list.getvalue())
            sliced_paths = {e["path"] for e in list_payload["entries"]}
            self.assertEqual(sliced_paths, {"src/repo.py", "src/db.py"})

            out_bundle = io.StringIO()
            rc_bundle = main(
                [
                    "slice",
                    "repo.py",
                    "--root",
                    str(root),
                    "--hops",
                    "1",
                    "--window",
                    "32k",
                    "--auto-skeleton",
                    "--kv-cache",
                ],
                stdout=out_bundle,
            )
            self.assertEqual(rc_bundle, 0)
            text = out_bundle.getvalue()
            self.assertIn("## src/repo.py", text)
            self.assertIn("## src/db.py", text)
            self.assertNotIn("## src/unrelated.py", text)

            err_bad = io.StringIO()
            rc_bad = main(
                ["slice", "does_not_exist.py", "--root", str(root)],
                stdout=io.StringIO(),
                stderr=err_bad,
            )
            self.assertEqual(rc_bad, 2)

    def test_cli_bundle_with_ctxpack_toml_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".ctxpack.toml").write_text(
                'window = "64k"\nauto_skeleton = true\nsmart_rank = true\n\n'
                '[profiles.xml-compact]\nbudget = "2k"\nformat = "xml"\nkv_cache = true\n',
                encoding="utf-8",
            )
            (root / "app.py").write_text(_build_verbose_python_module("App", 3), encoding="utf-8")

            out = io.StringIO()
            rc = main(["bundle", str(root), "--profile", "xml-compact"], stdout=out)
            self.assertEqual(rc, 0)
            xml_root = ET.fromstring(out.getvalue())
            self.assertEqual(xml_root.attrib["budget"], "2000")

    def test_cli_diff_subcommand_with_bom_patch_and_stdin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "calc.py").write_text(
                "def add(a: int, b: int) -> int:\n    return a + b\n",
                encoding="utf-8",
            )
            patch = (
                "diff --git a/calc.py b/calc.py\n"
                "--- a/calc.py\n"
                "+++ b/calc.py\n"
                "@@ -1,2 +1,2 @@\n"
                " def add(a: int, b: int) -> int:\n"
                "-    return a\n"
                "+    return a + b\n"
            )
            patch_file = root / "change.patch"
            patch_file.write_bytes(b"\xef\xbb\xbf" + patch.encode("utf-8"))

            out_file = io.StringIO()
            rc = main(
                ["diff", str(root), "--patch-file", str(patch_file), "--budget", "4k"],
                stdout=out_file,
            )
            self.assertEqual(rc, 0)
            self.assertIn("calc.py", out_file.getvalue())
            self.assertIn("def add(a: int, b: int) -> int:", out_file.getvalue())

            out_stdin = io.StringIO()
            rc_in = main(
                ["diff", str(root), "--stdin", "--format", "json"],
                stdout=out_stdin,
                stdin=io.StringIO("\ufeff" + patch),
            )
            self.assertEqual(rc_in, 0)
            parsed = json.loads(out_stdin.getvalue())
            self.assertEqual(parsed["metadata"]["files_included"], 1)

    def test_cli_trace_subcommand_with_bom_file_and_stdin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "handler.py").write_text(
                "def handle(x: int) -> int:\n    return 100 // x\n",
                encoding="utf-8",
            )
            tb = (
                "Traceback (most recent call last):\n"
                '  File "/app/src/handler.py", line 2, in handle\n'
                "    return 100 // x\n"
                "ZeroDivisionError: integer division or modulo by zero\n"
            )
            tb_file = root / "crash.log"
            tb_file.write_bytes(b"\xef\xbb\xbf" + tb.encode("utf-8"))

            out = io.StringIO()
            rc = main(
                ["trace", str(tb_file), "--root", str(root), "--budget", "4k"],
                stdout=out,
            )
            self.assertEqual(rc, 0)
            self.assertIn("src/handler.py", out.getvalue())
            self.assertIn(">>>", out.getvalue())

            out_stdin = io.StringIO()
            rc2 = main(
                ["trace", "--stdin", "--root", str(root), "--format", "json"],
                stdout=out_stdin,
                stdin=io.StringIO("\ufeff" + tb),
            )
            self.assertEqual(rc2, 0)
            parsed = json.loads(out_stdin.getvalue())
            self.assertEqual(len(parsed["matched_files"]), 1)

    def test_cli_split_graph_and_models_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "a.py").write_text(_build_verbose_python_module("Alpha", 4), encoding="utf-8")
            (root / "src" / "b.py").write_text(
                "from a import Alpha\n\n" + _build_verbose_python_module("Beta", 4),
                encoding="utf-8",
            )
            chunks_dir = Path(tmp) / "chunks_out"

            out_split = io.StringIO()
            err_split = io.StringIO()
            rc_split = main(
                ["split", str(root), "--budget", "700", "--out-dir", str(chunks_dir), "--json"],
                stdout=out_split,
                stderr=err_split,
            )
            self.assertEqual(rc_split, 0)
            split_json = json.loads(out_split.getvalue())
            self.assertGreaterEqual(split_json["chunk_count"], 2)
            self.assertEqual(len(list(chunks_dir.glob("part-*.md"))), split_json["chunk_count"])

            for fmt_flag, expected in (
                (["--mermaid"], "flowchart LR"),
                (["--map"], "## Repository Map"),
                (["--json"], '"edge_count"'),
                ([], "PageRank"),
            ):
                out_g = io.StringIO()
                self.assertEqual(main(["graph", str(root), *fmt_flag], stdout=out_g), 0)
                self.assertIn(expected, out_g.getvalue())

            out_m = io.StringIO()
            self.assertEqual(main(["models", str(root), "--ascii"], stdout=out_m), 0)
            self.assertIn("Context Window Fill-Gauge", out_m.getvalue())

            out_mj = io.StringIO()
            self.assertEqual(main(["models", "--tokens", "95k", "--json"], stdout=out_mj), 0)
            mj = json.loads(out_mj.getvalue())
            self.assertEqual(mj["repo_tokens"], 95000)

    def test_cli_mcp_subprocess_stdio_roundtrip(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        env = dict(os.environ)
        env["PYTHONPATH"] = str(repo_root / "src")

        req_lines = "\n".join(
            [
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {},
                            "clientInfo": {"name": "test", "version": "1.0.0"},
                        },
                    }
                ),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            ]
        ) + "\n"

        proc = subprocess.run(
            [sys.executable, "-W", "error", "-m", "ctxpack", "mcp", "--root", str(repo_root)],
            input=req_lines,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stderr, "")
        resp_lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        self.assertEqual(len(resp_lines), 2)
        init_resp = json.loads(resp_lines[0])
        tools_resp = json.loads(resp_lines[1])
        self.assertEqual(init_resp["result"]["serverInfo"]["version"], "2.0.0")
        self.assertEqual(len(tools_resp["result"]["tools"]), 10)

    def test_auto_skeleton_compacts_bloated_json_sql_csv_and_yaml_in_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Data Repo\n\nOverview.\n", encoding="utf-8")
            bloated_json = {
                "items": [{"id": i, "label": f"item_{i}", "active": True} for i in range(500)],
                "embedding": [round(i * 0.001, 4) for i in range(256)],
            }
            (root / "catalog.json").write_text(
                json.dumps(bloated_json, indent=2), encoding="utf-8"
            )
            sql_lines = [
                "CREATE TABLE events (id INT PRIMARY KEY, kind VARCHAR(64));",
                "INSERT INTO events VALUES "
                + ", ".join(f"({i}, 'evt_{i}')" for i in range(150))
                + ";",
            ]
            (root / "dump.sql").write_text("\n".join(sql_lines) + "\n", encoding="utf-8")
            csv_lines = ["id,email,score"] + [
                f"{i},user{i}@example.com,{i * 1.5}" for i in range(200)
            ]
            (root / "metrics.csv").write_text("\n".join(csv_lines) + "\n", encoding="utf-8")
            yaml_lines = ["service: demo", "endpoints:"] + [
                f"  - /api/v1/item/{i}" for i in range(80)
            ]
            (root / "routes.yaml").write_text("\n".join(yaml_lines) + "\n", encoding="utf-8")

            for rel_name in (
                "README.md",
                "catalog.json",
                "dump.sql",
                "metrics.csv",
                "routes.yaml",
            ):
                os.utime(root / rel_name, (1_700_000_000.0, 1_700_000_000.0))

            res = pack_repository(
                root,
                PackOptions(budget=1200, auto_skeleton=True),
            )
            self.assertLessEqual(res.total_tokens, 1200)
            self.assertEqual(len(res.entries), 5)
            by_path = {e.rel_path: e for e in res.entries}
            self.assertEqual(by_path["README.md"].mode, "full")
            self.assertEqual(by_path["catalog.json"].mode, "skeleton")
            self.assertEqual(by_path["dump.sql"].mode, "skeleton")
            self.assertEqual(by_path["metrics.csv"].mode, "skeleton")
            self.assertEqual(by_path["routes.yaml"].mode, "skeleton")
            parsed_compacted = json.loads(by_path["catalog.json"].content)
            self.assertIn("__ctxpack_vector__", parsed_compacted["embedding"])
            self.assertIn("CREATE TABLE events", by_path["dump.sql"].content)
            self.assertIn("omitted", by_path["dump.sql"].content)
            self.assertIn("omitted", by_path["metrics.csv"].content)

    def test_cli_json_compaction_and_5000_depth_bomb_and_byte_limit_rejection(self) -> None:
        payload = json.dumps(
            {
                "vector": [0.125 * (i % 7) for i in range(128)],
                "records": [{"id": i, "msg": f"hello_{i}"} for i in range(60)],
            }
        )
        out = io.StringIO()
        err = io.StringIO()
        rc = main(
            ["json", "--stdin", "--max-items", "4", "--budget", "500"],
            stdout=out,
            stderr=err,
            stdin=io.StringIO(payload),
        )
        self.assertEqual(rc, 0)
        parsed = json.loads(out.getvalue())
        self.assertIn("__ctxpack_vector__", parsed["vector"])

        # 5,000-deep nested JSON bomb must reject cleanly (exit 2) without RecursionError
        bomb = ("[" * 5000) + "1" + ("]" * 5000)
        err_bomb = io.StringIO()
        rc_bomb = main(
            ["json", "--stdin"],
            stdout=io.StringIO(),
            stderr=err_bomb,
            stdin=io.StringIO(bomb),
        )
        self.assertEqual(rc_bomb, 2)
        self.assertIn("max_depth", err_bomb.getvalue())

        # Oversized byte payload must reject cleanly (exit 2)
        with tempfile.TemporaryDirectory() as tmp:
            big_file = Path(tmp) / "big.json"
            big_file.write_text('{"blob": "' + ("a" * 4000) + '"}', encoding="utf-8")
            err_big = io.StringIO()
            rc_big = main(
                ["json", str(big_file), "--max-bytes", "512"],
                stdout=io.StringIO(),
                stderr=err_big,
            )
            self.assertEqual(rc_big, 2)
            self.assertIn("max_bytes", err_big.getvalue())

    def test_cli_query_bm25_and_anthropic_envelope_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Demo\n", encoding="utf-8")
            (root / "src").mkdir()
            (root / "src" / "rate_limiter.py").write_text(
                "def check_rate_limit_bucket(ip: str) -> bool:\n    return bool(ip)\n",
                encoding="utf-8",
            )
            (root / "src" / "other.py").write_text(
                _build_verbose_python_module("OtherModule", 4),
                encoding="utf-8",
            )

            out_list = io.StringIO()
            self.assertEqual(
                main(["query", "rate limit bucket", str(root), "--list", "--json"], stdout=out_list),
                0,
            )
            ranked = json.loads(out_list.getvalue())
            self.assertEqual(ranked["hits"][0]["path"], "src/rate_limiter.py")

            out_env = io.StringIO()
            self.assertEqual(
                main(
                    [
                        "query",
                        "rate limit bucket",
                        str(root),
                        "--budget",
                        "2k",
                        "--kv-cache",
                        "--envelope",
                        "anthropic",
                        "--prompt",
                        "Audit rate limiter",
                    ],
                    stdout=out_env,
                ),
                0,
            )
            env_json = json.loads(out_env.getvalue())
            blocks = env_json["messages"][0]["content"]
            self.assertEqual(blocks[0]["cache_control"], {"type": "ephemeral"})

            out_curl = io.StringIO()
            self.assertEqual(
                main(
                    ["bundle", str(root), "--budget", "2k", "--envelope", "openai", "--envelope-curl"],
                    stdout=out_curl,
                ),
                0,
            )
            self.assertIn("OPENAI_API_KEY", out_curl.getvalue())

    def test_cli_fetch_ssrf_block_and_live_http_server_include_url(self) -> None:
        import threading
        from ctxpack.http_server import create_http_server

        # Default SSRF protection blocks link-local metadata and loopback
        for blocked_url in (
            "http://169.254.169.254/latest/meta-data",
            "http://127.0.0.1:9/health",
        ):
            err_ssrf = io.StringIO()
            rc_ssrf = main(["fetch", blocked_url], stdout=io.StringIO(), stderr=err_ssrf)
            self.assertEqual(rc_ssrf, 2)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("def run() -> int:\n    return 1\n", encoding="utf-8")
            srv = create_http_server(root, host="127.0.0.1", port=0, quiet=True)
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                openapi_url = f"{srv.base_url}/openapi.json"
                out_fetch = io.StringIO()
                rc_fetch = main(
                    ["fetch", openapi_url, "--allow-private-net", "--budget", "4k"],
                    stdout=out_fetch,
                )
                self.assertEqual(rc_fetch, 0)
                self.assertIn("openapi", out_fetch.getvalue().lower())

                out_inc = io.StringIO()
                rc_inc = main(
                    [
                        "bundle",
                        str(root),
                        "--include-url",
                        f"{srv.base_url}/health",
                        "--allow-private-net",
                        "--envelope",
                        "gemini",
                    ],
                    stdout=out_inc,
                )
                self.assertEqual(rc_inc, 0)
                gem_env = json.loads(out_inc.getvalue())
                self.assertIn("contents", gem_env)
            finally:
                srv.shutdown()
                srv.server_close()
                thread.join(timeout=3.0)

    def test_cli_multi_turn_save_manifest_and_delta_and_cache_and_watch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as out_tmp:
            root = Path(tmp)
            out_dir = Path(out_tmp)
            (root / "src").mkdir()
            (root / "src" / "core.py").write_text(
                "def compute(x: int) -> int:\n    return x * 2\n",
                encoding="utf-8",
            )
            (root / "src" / "caller.py").write_text(
                "from core import compute\n\ndef run() -> int:\n    return compute(5)\n",
                encoding="utf-8",
            )
            (root / "src" / "untouched.py").write_text(
                _build_verbose_python_module("UntouchedService", 5),
                encoding="utf-8",
            )

            manifest_file = root / ".ctxpack-manifest.json"
            cache_file = root / ".ctxpack-cache.json"
            bundle_out = out_dir / "turn1.md"

            rc_t1 = main(
                [
                    "bundle",
                    str(root),
                    "--auto-skeleton",
                    "--cache",
                    str(cache_file),
                    "--save-manifest",
                    str(manifest_file),
                    "-o",
                    str(bundle_out),
                ],
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            self.assertEqual(rc_t1, 0)
            self.assertTrue(manifest_file.is_file())
            self.assertTrue(cache_file.is_file())

            # Turn 2: Signature-changing edit on core.py pulls in caller.py skeleton while skipping untouched.py
            (root / "src" / "core.py").write_text(
                "def compute(x: int, factor: int = 3) -> int:\n    return x * factor\n",
                encoding="utf-8",
            )
            out_delta = io.StringIO()
            rc_delta = main(
                [
                    "delta",
                    "--manifest",
                    str(manifest_file),
                    str(root),
                    "--update-manifest",
                ],
                stdout=out_delta,
                stderr=io.StringIO(),
            )
            self.assertEqual(rc_delta, 0)
            delta_md = out_delta.getvalue()
            self.assertIn("src/core.py", delta_md)
            self.assertIn("src/caller.py", delta_md)
            self.assertNotIn("class UntouchedService", delta_md)
            self.assertNotIn(".ctxpack-manifest.json", delta_md)
            self.assertNotIn(".ctxpack-cache.json", delta_md)

            # Watch --once writes output bundle atomically and emits change telemetry
            watch_bundle = out_dir / "watched.md"
            out_watch = io.StringIO()
            rc_watch = main(
                [
                    "watch",
                    str(root),
                    "--once",
                    "--auto-skeleton",
                    "--cache",
                    str(cache_file),
                    "-o",
                    str(watch_bundle),
                ],
                stdout=out_watch,
                stderr=io.StringIO(),
            )
            self.assertEqual(rc_watch, 0)
            self.assertTrue(watch_bundle.is_file())
            self.assertIn("[watch]", out_watch.getvalue())

            out_watch_json = io.StringIO()
            self.assertEqual(
                main(["watch", str(root), "--once", "--json"], stdout=out_watch_json),
                0,
            )
            ev = json.loads(out_watch_json.getvalue().strip())
            self.assertGreater(ev["files_included"], 0)

    def test_auto_skeleton_compacts_jupyter_ipynb_and_lean4_proof_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            notebook = {
                "nbformat": 4,
                "nbformat_minor": 5,
                "metadata": {"kernelspec": {"language": "python"}},
                "cells": [
                    {"cell_type": "markdown", "metadata": {}, "source": ["# Experiment\n"]},
                    {
                        "cell_type": "code",
                        "metadata": {},
                        "execution_count": 1,
                        "source": [
                            "def train_model(steps: int = 100) -> float:\n",
                            "    loss = 1.0\n",
                            "    for s in range(steps):\n",
                            "        loss *= 0.99\n",
                            "    return loss\n",
                        ],
                        "outputs": [
                            {
                                "output_type": "display_data",
                                "data": {"image/png": "iVBORw0KGgoAAAANSUhEUgAA" * 600},
                                "metadata": {},
                            }
                        ],
                    },
                ],
            }
            (root / "analysis.ipynb").write_text(json.dumps(notebook), encoding="utf-8")

            lean_src = (
                "import Mathlib.Data.Nat.Basic\n\n"
                "/-- Commutativity corollary for weighted step offsets. -/\n"
                "theorem step_offset_comm (a b c : Nat) : a + b + c = b + a + c := by\n"
                "  have h1 : a + b = b + a := Nat.add_comm a b\n"
                "  rw [h1]\n"
                "  simp [Nat.add_assoc]\n"
                "  omega\n"
            )
            (root / "Proofs.lean").write_text(lean_src, encoding="utf-8")

            res = pack_repository(root, PackOptions(skeleton=True))
            by_path = {e.rel_path: e for e in res.entries}
            self.assertEqual(by_path["analysis.ipynb"].mode, "skeleton")
            self.assertNotIn("iVBORw0KGgoAAAANSUhEUgAA", by_path["analysis.ipynb"].content)
            self.assertIn("# %% [code]", by_path["analysis.ipynb"].content)

            self.assertEqual(by_path["Proofs.lean"].mode, "skeleton")
            self.assertIn("theorem step_offset_comm (a b c : Nat)", by_path["Proofs.lean"].content)
            self.assertIn(":= by sorry", by_path["Proofs.lean"].content)
            self.assertNotIn("Nat.add_comm", by_path["Proofs.lean"].content)

    def test_cli_symbols_focus_query_list_mermaid_and_hybrid_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            parts = ["import json\n"]
            for idx in range(50):
                parts.append(
                    f"def helper_job_{idx}(x: int) -> int:\n"
                    f"    val = (x + {idx}) * 3\n"
                    "    return val + 1\n"
                )
            parts.append(
                "def _json_depth_ok(raw: str) -> bool:\n"
                "    return raw.count('[') <= 32\n\n"
                "def do_POST(body: str) -> dict:\n"
                "    if not _json_depth_ok(body):\n"
                "        raise ValueError('depth limit')\n"
                "    return json.loads(body)\n"
            )
            mono_path = root / "monolith.py"
            mono_path.write_text("\n".join(parts), encoding="utf-8")

            # 1. ctxpack symbols --focus do_POST --hops 1 --budget 900
            out_focus = io.StringIO()
            rc_focus = main(
                [
                    "symbols",
                    str(mono_path),
                    "--focus",
                    "do_POST",
                    "--hops",
                    "1",
                    "--budget",
                    "900",
                ],
                stdout=out_focus,
                stderr=io.StringIO(),
            )
            self.assertEqual(rc_focus, 0)
            focus_md = out_focus.getvalue()
            self.assertIn("if not _json_depth_ok(body):", focus_md)
            self.assertNotIn("val = (x + 25) * 3", focus_md)

            # 2. ctxpack symbols --query "do_POST json depth"
            out_q = io.StringIO()
            self.assertEqual(
                main(
                    ["symbols", str(mono_path), "--query", "do_POST json depth", "--budget", "900"],
                    stdout=out_q,
                    stderr=io.StringIO(),
                ),
                0,
            )
            self.assertIn("_json_depth_ok", out_q.getvalue())

            # 3. ctxpack symbols --list --json & --graph mermaid
            out_list = io.StringIO()
            self.assertEqual(
                main(["symbols", str(mono_path), "--list", "--json"], stdout=out_list),
                0,
            )
            parsed_list = json.loads(out_list.getvalue())
            self.assertEqual(parsed_list["total_symbols"], 52)

            out_mmd = io.StringIO()
            self.assertEqual(
                main(["symbols", str(mono_path), "--graph", "mermaid", "--focus", "do_POST"], stdout=out_mmd),
                0,
            )
            self.assertIn("flowchart LR", out_mmd.getvalue())

            # 4. ctxpack query --hybrid & ctxpack bundle --focus monolith.py::do_POST --hybrid
            out_q_hyb = io.StringIO()
            self.assertEqual(
                main(
                    ["query", "do_POST json depth", str(root), "--budget", "900", "--hybrid"],
                    stdout=out_q_hyb,
                    stderr=io.StringIO(),
                ),
                0,
            )
            self.assertIn("[hybrid]", out_q_hyb.getvalue())

            out_b_hyb = io.StringIO()
            self.assertEqual(
                main(
                    [
                        "bundle",
                        str(root),
                        "--focus",
                        "monolith.py::do_POST",
                        "--budget",
                        "900",
                        "--hybrid",
                    ],
                    stdout=out_b_hyb,
                    stderr=io.StringIO(),
                ),
                0,
            )
            self.assertIn("[hybrid]", out_b_hyb.getvalue())

            # 5. Error handling on directory or missing file
            self.assertEqual(
                main(["symbols", str(root)], stdout=io.StringIO(), stderr=io.StringIO()),
                2,
            )
            self.assertEqual(
                main(["symbols", str(root / "missing.py")], stdout=io.StringIO(), stderr=io.StringIO()),
                2,
            )

    def test_cli_symbols_multi_focus_xml_format_and_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            fp = td / "service.py"
            fp.write_text(
                "def alpha() -> int:\n    return 1\n\n"
                "def beta() -> int:\n    return 2\n\n"
                "def gamma() -> int:\n    return 3\n",
                encoding="utf-8",
            )
            out_xml_file = td / "slice.xml"
            err = io.StringIO()
            rc = main(
                [
                    "symbols",
                    str(fp),
                    "--focus",
                    "alpha",
                    "beta",
                    "--hops",
                    "0",
                    "--format",
                    "xml",
                    "-o",
                    str(out_xml_file),
                ],
                stdout=io.StringIO(),
                stderr=err,
            )
            self.assertEqual(rc, 0)
            self.assertTrue(out_xml_file.is_file())
            xml_root = ET.fromstring(out_xml_file.read_text(encoding="utf-8"))
            self.assertEqual(xml_root.tag, "hybrid_file")
            self.assertEqual(xml_root.attrib["full_symbols"], "2")
            self.assertEqual(xml_root.attrib["skeleton_symbols"], "1")

    def test_cli_symbols_json_flag_and_window_shorthand(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "router.ts"
            fp.write_text(
                "export function validate(s: string): boolean {\n  return s.length > 0;\n}\n\n"
                "export function handle(s: string): boolean {\n  return validate(s);\n}\n",
                encoding="utf-8",
            )
            out_json = io.StringIO()
            rc = main(
                ["symbols", str(fp), "--focus", "handle", "--window", "16k", "--json"],
                stdout=out_json,
                stderr=io.StringIO(),
            )
            self.assertEqual(rc, 0)
            payload = json.loads(out_json.getvalue())
            self.assertEqual(payload["mode"], "hybrid")
            self.assertEqual(payload["metadata"]["full_symbols"], 2)

    def test_cli_symbols_list_human_readable_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "calc.py"
            fp.write_text(
                "def add(a: int, b: int) -> int:\n    return a + b\n\n"
                "def double(x: int) -> int:\n    return add(x, x)\n",
                encoding="utf-8",
            )
            out_txt = io.StringIO()
            self.assertEqual(main(["symbols", str(fp), "--list"], stdout=out_txt), 0)
            self.assertIn("Symbol Index: calc.py", out_txt.getvalue())
            self.assertIn("calls: add", out_txt.getvalue())

    def test_cli_symbols_no_redact_flag_preserves_raw_text_when_requested(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tok = "".join(["AK", "IA", "9X8Y7Z6W5V4U3T2S"])
            fp = Path(tmp) / "cfg.py"
            fp.write_text(f'def get_key() -> str:\n    return "{tok}"\n', encoding="utf-8")

            red_out = io.StringIO()
            self.assertEqual(
                main(["symbols", str(fp), "--focus", "get_key"], stdout=red_out),
                0,
            )
            self.assertNotIn(tok, red_out.getvalue())
            self.assertIn("[REDACTED:AWS_KEY]", red_out.getvalue())

            raw_out = io.StringIO()
            self.assertEqual(
                main(["symbols", str(fp), "--focus", "get_key", "--no-redact"], stdout=raw_out),
                0,
            )
            self.assertIn(tok, raw_out.getvalue())

    def test_cli_bundle_symbol_query_with_hybrid_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            parts = ["import math\n"]
            for idx in range(40):
                parts.append(f"def step_{idx}(v: int) -> int:\n    return (v + {idx}) * 2\n")
            parts.append(
                "def verify_merkle_proof(leaf: str) -> bool:\n"
                "    return leaf.startswith('0x')\n"
            )
            (root / "crypto.py").write_text("\n".join(parts), encoding="utf-8")
            out = io.StringIO()
            rc = main(
                [
                    "bundle",
                    str(root),
                    "--hybrid",
                    "--symbol-query",
                    "merkle proof",
                    "--budget",
                    "800",
                ],
                stdout=out,
                stderr=io.StringIO(),
            )
            self.assertEqual(rc, 0)
            self.assertIn("[hybrid]", out.getvalue())
            self.assertIn("leaf.startswith('0x')", out.getvalue())

    def test_sdk_top_level_symbol_exports_accessible(self) -> None:
        import ctxpack

        self.assertEqual(ctxpack.__version__, "2.0.0")
        for attr in (
            "SymbolNode",
            "SymbolGraph",
            "HybridFileResult",
            "build_symbol_graph",
            "slice_file_symbols",
            "slice_monolith_file",
            "supports_symbol_slicing",
        ):
            self.assertTrue(hasattr(ctxpack, attr), f"Missing top-level export {attr}")


if __name__ == "__main__":
    unittest.main()
