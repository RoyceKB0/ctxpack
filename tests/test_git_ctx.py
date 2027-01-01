"""Unit tests for ctxpack.git_ctx (unified diff parser, surgical AST/brace extractor, hotspots, diff bundles)."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from ctxpack.git_ctx import (
    DiffBundleResult,
    DiffEntry,
    DiffHunk,
    FileDiff,
    build_diff_bundle,
    collect_git_diff,
    compute_git_hotspots,
    extract_enclosing_context,
    format_diff_bundle,
    parse_unified_diff,
)


def _run_git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr}")
    return proc


def _init_temp_git_repo(repo: Path) -> None:
    _run_git(repo, "init")
    _run_git(repo, "config", "user.name", "Test Author")
    _run_git(repo, "config", "user.email", "test@example.com")
    _run_git(repo, "config", "commit.gpgsign", "false")
    _run_git(repo, "config", "core.autocrlf", "false")


class TestUnifiedDiffParser(unittest.TestCase):
    """Tests for parse_unified_diff across git and plain unified patch edge cases."""

    def test_parse_modified_multi_hunk_diff(self) -> None:
        patch = (
            "diff --git a/src/service.py b/src/service.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/service.py\n"
            "+++ b/src/service.py\n"
            "@@ -2,4 +2,5 @@ import os\n"
            " def alpha():\n"
            "-    return 1\n"
            "+    val = 2\n"
            "+    return val\n"
            " \n"
            "@@ -20,3 +21,3 @@ def omega():\n"
            "     x = 10\n"
            "-    return x\n"
            "+    return x + 1\n"
        )
        files = parse_unified_diff(patch)
        self.assertEqual(len(files), 1)
        fd = files[0]
        self.assertIsInstance(fd, FileDiff)
        self.assertEqual(fd.rel_path, "src/service.py")
        self.assertEqual(fd.old_path, "src/service.py")
        self.assertEqual(fd.new_path, "src/service.py")
        self.assertEqual(fd.status, "modified")
        self.assertEqual(fd.added_lines, 3)
        self.assertEqual(fd.deleted_lines, 2)
        self.assertEqual(len(fd.hunks), 2)

        h0, h1 = fd.hunks
        self.assertIsInstance(h0, DiffHunk)
        self.assertEqual((h0.old_start, h0.old_count, h0.new_start, h0.new_count), (2, 4, 2, 5))
        self.assertEqual(h0.changed_new_lines, (3, 4))
        self.assertEqual(h1.changed_new_lines, (22,))

    def test_parse_added_and_deleted_files(self) -> None:
        patch = (
            "diff --git a/src/new_api.py b/src/new_api.py\n"
            "new file mode 100644\n"
            "index 0000000..abcdef1\n"
            "--- /dev/null\n"
            "+++ b/src/new_api.py\n"
            "@@ -0,0 +1,3 @@\n"
            "+def ping() -> str:\n"
            '+    return "pong"\n'
            "+\n"
            "diff --git a/src/obsolete.py b/src/obsolete.py\n"
            "deleted file mode 100644\n"
            "index 1234567..0000000\n"
            "--- a/src/obsolete.py\n"
            "+++ /dev/null\n"
            "@@ -1,2 +0,0 @@\n"
            "-OLD_FLAG = True\n"
            "- legacy()\n"
        )
        files = parse_unified_diff(patch)
        self.assertEqual(len(files), 2)

        added, deleted = files
        self.assertEqual(added.status, "added")
        self.assertIsNone(added.old_path)
        self.assertEqual(added.new_path, "src/new_api.py")
        self.assertEqual(added.rel_path, "src/new_api.py")
        self.assertEqual(added.added_lines, 3)
        self.assertEqual(added.deleted_lines, 0)
        self.assertEqual(added.hunks[0].changed_new_lines, (1, 2, 3))

        self.assertEqual(deleted.status, "deleted")
        self.assertEqual(deleted.old_path, "src/obsolete.py")
        self.assertIsNone(deleted.new_path)
        self.assertEqual(deleted.rel_path, "src/obsolete.py")
        self.assertEqual(deleted.added_lines, 0)
        self.assertEqual(deleted.deleted_lines, 2)
        self.assertEqual(deleted.hunks[0].changed_new_lines, ())

    def test_parse_renamed_with_and_without_hunks(self) -> None:
        patch = (
            "diff --git a/src/old_name.py b/src/new_name.py\n"
            "similarity index 100%\n"
            "rename from src/old_name.py\n"
            "rename to src/new_name.py\n"
            "diff --git a/pkg/v1.ts b/pkg/v2.ts\n"
            "similarity index 88%\n"
            "rename from pkg/v1.ts\n"
            "rename to pkg/v2.ts\n"
            "index aaaaaaa..bbbbbbb 100644\n"
            "--- a/pkg/v1.ts\n"
            "+++ b/pkg/v2.ts\n"
            "@@ -1,2 +1,2 @@\n"
            "-export const VERSION = 1;\n"
            "+export const VERSION = 2;\n"
            " export const READY = true;\n"
        )
        files = parse_unified_diff(patch)
        self.assertEqual(len(files), 2)

        pure_rename, edited_rename = files
        self.assertEqual(pure_rename.status, "renamed")
        self.assertEqual(pure_rename.old_path, "src/old_name.py")
        self.assertEqual(pure_rename.new_path, "src/new_name.py")
        self.assertEqual(pure_rename.rel_path, "src/new_name.py")
        self.assertEqual(pure_rename.hunks, ())

        self.assertEqual(edited_rename.status, "renamed")
        self.assertEqual(edited_rename.old_path, "pkg/v1.ts")
        self.assertEqual(edited_rename.new_path, "pkg/v2.ts")
        self.assertEqual(edited_rename.rel_path, "pkg/v2.ts")
        self.assertEqual(edited_rename.added_lines, 1)
        self.assertEqual(edited_rename.deleted_lines, 1)
        self.assertEqual(edited_rename.hunks[0].changed_new_lines, (1,))

    def test_parse_single_line_hunk_headers_bom_and_no_newline_marker(self) -> None:
        patch = (
            "\ufeffdiff --git a/flag.txt b/flag.txt\r\n"
            "--- a/flag.txt\r\n"
            "+++ b/flag.txt\r\n"
            "@@ -1 +1,2 @@\r\n"
            "-disabled\r\n"
            "+enabled\r\n"
            "+verified\r\n"
            "\\ No newline at end of file\r\n"
        )
        files = parse_unified_diff(patch)
        self.assertEqual(len(files), 1)
        hk = files[0].hunks[0]
        self.assertEqual(hk.old_start, 1)
        self.assertEqual(hk.old_count, 1)
        self.assertEqual(hk.new_start, 1)
        self.assertEqual(hk.new_count, 2)
        self.assertEqual(hk.changed_new_lines, (1, 2))
        self.assertTrue(any(ln.startswith("\\") for ln in hk.lines))

    def test_parse_binary_notices_and_quoted_paths(self) -> None:
        patch = (
            'diff --git "a/assets/my icon.png" "b/assets/my icon.png"\n'
            "new file mode 100644\n"
            'Binary files /dev/null and "b/assets/my icon.png" differ\n'
            "diff --git a/data/cache.bin b/data/cache.bin\n"
            "Binary files a/data/cache.bin and b/data/cache.bin differ\n"
        )
        files = parse_unified_diff(patch)
        self.assertEqual(len(files), 2)
        self.assertEqual(files[0].rel_path, "assets/my icon.png")
        self.assertEqual(files[0].status, "added")
        self.assertEqual(files[0].hunks, ())
        self.assertEqual(files[1].rel_path, "data/cache.bin")
        self.assertEqual(files[1].status, "modified")

    def test_parse_plain_unified_diff_with_tricky_plus_minus_prefixes(self) -> None:
        patch = (
            "--- a/counter.cpp\t2026-02-01 10:00:00\n"
            "+++ b/counter.cpp\t2026-02-01 10:01:00\n"
            "@@ -1,3 +1,3 @@\n"
            " int step(int x) {\n"
            "---x;\n"
            "+++x;\n"
            " }\n"
            "--- a/notes.md\t2026-02-01 10:00:00\n"
            "+++ b/notes.md\t2026-02-01 10:01:00\n"
            "@@ -1,2 +1,3 @@\n"
            " ---\n"
            "+title: Guide\n"
            " ---\n"
        )
        files = parse_unified_diff(patch)
        self.assertEqual(len(files), 2)
        self.assertEqual(files[0].rel_path, "counter.cpp")
        self.assertEqual(files[0].added_lines, 1)
        self.assertEqual(files[0].deleted_lines, 1)
        self.assertEqual(files[0].hunks[0].changed_new_lines, (2,))
        self.assertEqual(files[1].rel_path, "notes.md")
        self.assertEqual(files[1].added_lines, 1)
        self.assertEqual(files[1].hunks[0].changed_new_lines, (2,))

    def test_pure_deletion_hunk_anchors_changed_new_line(self) -> None:
        patch = (
            "diff --git a/app.py b/app.py\n"
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -1,4 +1,3 @@\n"
            " def cleanup():\n"
            "     keep = True\n"
            "-    dead_call()\n"
            "     return keep\n"
        )
        files = parse_unified_diff(patch)
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].deleted_lines, 1)
        self.assertEqual(files[0].added_lines, 0)
        self.assertEqual(files[0].hunks[0].changed_new_lines, (3,))

    def test_parse_empty_diff_returns_empty_list(self) -> None:
        self.assertEqual(parse_unified_diff(""), [])
        self.assertEqual(parse_unified_diff("\ufeff   \n\n"), [])


class TestSurgicalEnclosingExtractor(unittest.TestCase):
    """Tests for AST (Python), brace-depth (TS/C#/Rust/Go), and prose window extraction."""

    def test_python_top_level_decorated_async_function_and_needed_imports(self) -> None:
        source = (
            "import asyncio\n"
            "import json\n"
            "\n"
            "RETRY_LIMIT = 3\n"
            "UNUSED_GIANT_CONST = [1, 2, 3, 4, 5]\n"
            "\n"
            "def unrelated_helper(x: int) -> int:\n"
            "    return x * 2\n"
            "\n"
            "@route('/sync')\n"
            "@authenticated\n"
            "async def sync_records(payload: str) -> dict:\n"
            "    for _ in range(RETRY_LIMIT):\n"
            "        await asyncio.sleep(0.01)\n"
            "    return json.loads(payload)\n"
        )
        # Line 14 (`await asyncio.sleep(0.01)`) changed
        ctx = extract_enclosing_context(source, [14], "Python")
        self.assertIn("import asyncio", ctx)
        self.assertIn("import json", ctx)
        self.assertIn("RETRY_LIMIT = 3", ctx)
        self.assertIn("@route('/sync')", ctx)
        self.assertIn("@authenticated", ctx)
        self.assertIn("async def sync_records(payload: str) -> dict:", ctx)
        self.assertIn("return json.loads(payload)", ctx)
        self.assertNotIn("def unrelated_helper", ctx)
        self.assertNotIn("UNUSED_GIANT_CONST", ctx)
        self.assertIn("...", ctx)

    def test_python_class_method_change_includes_class_header_init_and_decorators(self) -> None:
        source = (
            "from dataclasses import dataclass\n"
            "\n"
            "class AuditLogger:\n"
            '    """Structured audit logger."""\n'
            "    channel: str = 'security'\n"
            "\n"
            "    def __init__(self, sink: str) -> None:\n"
            "        self.sink = sink\n"
            "\n"
            "    def unrelated_export(self) -> list[str]:\n"
            "        items = []\n"
            "        items.append(self.sink)\n"
            "        return items\n"
            "\n"
            "    @staticmethod\n"
            "    def format_event(actor: str, action: str) -> str:\n"
            "        clean = actor.strip()\n"
            "        return f'{clean}:{action}'\n"
        )
        # Line 17 (`clean = actor.strip()`) changed
        ctx = extract_enclosing_context(source, [17], "Python")
        self.assertIn("class AuditLogger:", ctx)
        self.assertIn("def __init__(self, sink: str) -> None:", ctx)
        self.assertIn("@staticmethod", ctx)
        self.assertIn("def format_event(actor: str, action: str) -> str:", ctx)
        self.assertNotIn("def unrelated_export", ctx)
        self.assertIn("...", ctx)

    def test_python_syntax_error_falls_back_to_line_window(self) -> None:
        broken_source = "\n".join(
            [f"line_{i} = {i}" for i in range(1, 50)]
            + ["def broken_wip(a, b:", "    return a + b"]
        )
        ctx = extract_enclosing_context(broken_source, [50], "Python")
        self.assertIn("def broken_wip(a, b:", ctx)
        self.assertIn("line_40 = 40", ctx)
        self.assertNotIn("line_1 = 1", ctx)
        self.assertIn("...", ctx)

    def test_typescript_enclosing_function_ignores_braces_in_strings_and_comments(self) -> None:
        ts_source = (
            'import { Request, Response } from "express";\n'
            "\n"
            "export function untouchedUtil(a: number): number {\n"
            "  return a + 1;\n"
            "}\n"
            "\n"
            "/** Handle webhook payload safely. */\n"
            "export async function handleWebhook(req: Request, res: Response): Promise<void> {\n"
            "  // Unbalanced brace in comment: {{{ }\n"
            '  const literal = "{ not_a_block {{{ ";\n'
            "  const tpl = `nested ${req ? { ok: true }.ok : false} }}`;\n"
            "  /* block comment }}} {{{ */\n"
            "  if (!req) {\n"
            "    res.status(400).send(literal + tpl);\n"
            "    return;\n"
            "  }\n"
            "  res.status(200).send('ok');\n"
            "}\n"
            "\n"
            "export function trailingUnused(): string {\n"
            '  return "bye";\n'
            "}\n"
        )
        # Line 14 inside nested `if (!req)` inside `handleWebhook`
        ctx = extract_enclosing_context(ts_source, [14], "TypeScript")
        self.assertIn("/** Handle webhook payload safely. */", ctx)
        self.assertIn("export async function handleWebhook", ctx)
        self.assertIn("res.status(200).send('ok');", ctx)
        self.assertNotIn("untouchedUtil", ctx)
        self.assertNotIn("trailingUnused", ctx)

    def test_csharp_namespace_class_constructor_and_attributed_method(self) -> None:
        cs_source = (
            "using System;\n"
            "using System.Threading.Tasks;\n"
            "\n"
            "namespace Billing.Api\n"
            "{\n"
            "    [ApiController]\n"
            "    public class InvoiceController\n"
            "    {\n"
            "        private readonly IBillingClient _client;\n"
            "\n"
            "        public InvoiceController(IBillingClient client)\n"
            "        {\n"
            "            _client = client;\n"
            "        }\n"
            "\n"
            "        public string UnrelatedHealthCheck()\n"
            "        {\n"
            '            return @"verbatim {{ not a brace }}";\n'
            "        }\n"
            "\n"
            '        [HttpPost("/invoices")]\n'
            "        public async Task<string> CreateInvoiceAsync(decimal total)\n"
            "        {\n"
            '            var raw = @"template {""amount"": 10} {{{";\n'
            "            if (total <= 0)\n"
            "            {\n"
            '                throw new ArgumentException("bad total");\n'
            "            }\n"
            "            return await _client.SendAsync(raw, total);\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        # Line 27 (`throw new ArgumentException`) changed
        ctx = extract_enclosing_context(cs_source, [27], "C#")
        self.assertIn("namespace Billing.Api", ctx)
        self.assertIn("[ApiController]", ctx)
        self.assertIn("public class InvoiceController", ctx)
        self.assertIn("public InvoiceController(IBillingClient client)", ctx)
        self.assertIn('[HttpPost("/invoices")]', ctx)
        self.assertIn("public async Task<string> CreateInvoiceAsync(decimal total)", ctx)
        self.assertIn("return await _client.SendAsync(raw, total);", ctx)
        self.assertNotIn("UnrelatedHealthCheck", ctx)

    def test_rust_impl_method_with_lifetimes_and_raw_strings(self) -> None:
        rs_source = (
            "pub struct Parser<'a> {\n"
            "    input: &'a str,\n"
            "}\n"
            "\n"
            "impl<'a> Parser<'a> {\n"
            "    pub fn skipped_method(&self) -> usize {\n"
            "        self.input.len()\n"
            "    }\n"
            "\n"
            "    pub fn next_token(&self) -> &'a str {\n"
            '        let _delim = r#"raw { unbalanced {{{ string"#;\n'
            "        let _ch = '{';\n"
            "        self.input.trim()\n"
            "    }\n"
            "}\n"
        )
        ctx = extract_enclosing_context(rs_source, [13], "Rust")
        self.assertIn("impl<'a> Parser<'a> {", ctx)
        self.assertIn("pub fn next_token(&self) -> &'a str {", ctx)
        self.assertIn("self.input.trim()", ctx)
        self.assertNotIn("skipped_method", ctx)

    def test_prose_fallback_merges_overlapping_windows_and_marks_elisions(self) -> None:
        doc_lines = [f"Paragraph line {i}: documentation details." for i in range(1, 101)]
        doc = "\n".join(doc_lines)

        # Lines 20 and 28 overlap within +-15 -> merged into [5..43]; line 85 -> [70..100]
        ctx = extract_enclosing_context(doc, [20, 28, 85], "Markdown")
        self.assertIn("Paragraph line 5:", ctx)
        self.assertIn("Paragraph line 24:", ctx)
        self.assertIn("Paragraph line 43:", ctx)
        self.assertNotIn("Paragraph line 1:", ctx)
        self.assertNotIn("Paragraph line 55:", ctx)
        self.assertIn("Paragraph line 85:", ctx)
        self.assertGreaterEqual(ctx.count("..."), 2)

    def test_raw_mode_without_line_numbers_and_empty_inputs(self) -> None:
        code = "def greet(name: str) -> str:\n    return f'hi {name}'\n"
        raw_ctx = extract_enclosing_context(code, [2], "Python", include_line_numbers=False)
        self.assertEqual(raw_ctx, code.rstrip("\n"))
        self.assertEqual(extract_enclosing_context("", [1], "Python"), "")
        self.assertEqual(extract_enclosing_context(code, [], "Python"), "")
        self.assertEqual(extract_enclosing_context(code, [999], "Python"), "")

    def test_go_receiver_method_and_struct_extraction(self) -> None:
        go_src = (
            "package gateway\n"
            "\n"
            'import "net/http"\n'
            "\n"
            "type Config struct {\n"
            "    Port int\n"
            "}\n"
            "\n"
            "func unusedPing() string {\n"
            '    return "ok"\n'
            "}\n"
            "\n"
            "func (c *Config) Listen(mux *http.ServeMux) error {\n"
            "    if c.Port <= 0 {\n"
            "        c.Port = 8080\n"
            "    }\n"
            "    return nil\n"
            "}\n"
        )
        ctx = extract_enclosing_context(go_src, [15], "Go")
        self.assertIn("package gateway", ctx)
        self.assertIn("func (c *Config) Listen(mux *http.ServeMux) error {", ctx)
        self.assertIn("c.Port = 8080", ctx)
        self.assertNotIn("unusedPing", ctx)

    def test_cpp_function_with_preprocessor_directives(self) -> None:
        cpp_src = (
            "#include <cstdint>\n"
            "#define MAX_BUF \\\n"
            "    1024\n"
            "\n"
            "uint32_t skipped_crc() {\n"
            "    return 0;\n"
            "}\n"
            "\n"
            "uint32_t compute_hash(const char* data, int len) {\n"
            "    uint32_t acc = 2166136261u;\n"
            "    for (int i = 0; i < len; ++i) {\n"
            "        acc ^= static_cast<uint8_t>(data[i]);\n"
            "    }\n"
            "    return acc;\n"
            "}\n"
        )
        ctx = extract_enclosing_context(cpp_src, [12], "C++")
        self.assertIn("#include <cstdint>", ctx)
        self.assertIn("uint32_t compute_hash(const char* data, int len) {", ctx)
        self.assertNotIn("skipped_crc", ctx)

    def test_typescript_arrow_function_and_class_constructor_extraction(self) -> None:
        ts_src = (
            "export const unusedArrow = (n: number): number => {\n"
            "  return n * 2;\n"
            "};\n"
            "\n"
            "export const transformBatch = async (items: string[]): Promise<string[]> => {\n"
            "  return items.map((it) => it.trim().toLowerCase());\n"
            "};\n"
            "\n"
            "export class WorkerPool {\n"
            "  private readonly size: number;\n"
            "  constructor(size: number) {\n"
            "    this.size = size;\n"
            "  }\n"
            "  public idleCount(): number {\n"
            "    return this.size;\n"
            "  }\n"
            "  public dispatch(job: string): boolean {\n"
            "    return job.length > 0 && this.size > 0;\n"
            "  }\n"
            "}\n"
        )
        ctx = extract_enclosing_context(ts_src, [6, 18], "TypeScript")
        self.assertIn("export const transformBatch = async", ctx)
        self.assertIn("export class WorkerPool {", ctx)
        self.assertIn("constructor(size: number) {", ctx)
        self.assertIn("public dispatch(job: string): boolean {", ctx)
        self.assertNotIn("unusedArrow", ctx)
        self.assertNotIn("idleCount", ctx)


class TestDiffBundleRedactionBudgetAndFormats(unittest.TestCase):
    """Tests for build_diff_bundle secret redaction, budget degradation, and output renderers."""

    def setUp(self) -> None:
        self.fake_openai = "sk-proj-" + ("A1b2C3d4E5f6" * 3)
        self.fake_gh = "ghp_" + ("9x8Y7z6W5v4U" * 3)
        self.fake_db_pwd = "ProdDbS3cret!Pass9876"

    def test_redacts_secrets_in_patch_enclosing_and_skeleton(self) -> None:
        py_src = (
            f'DEFAULT_TOKEN = "{self.fake_gh}"\n'
            "\n"
            "def connect_service() -> dict:\n"
            f'    OPENAI_API_KEY = "{self.fake_openai}"\n'
            f'    DATABASE_PASSWORD = "{self.fake_db_pwd}"\n'
            '    return {"key": OPENAI_API_KEY, "pw": DATABASE_PASSWORD}\n'
        )
        patch = (
            "diff --git a/src/auth_cfg.py b/src/auth_cfg.py\n"
            "--- a/src/auth_cfg.py\n"
            "+++ b/src/auth_cfg.py\n"
            "@@ -3,2 +3,4 @@ def connect_service() -> dict:\n"
            f'+    OPENAI_API_KEY = "{self.fake_openai}"\n'
            f'+    DATABASE_PASSWORD = "{self.fake_db_pwd}"\n'
            '     return {"key": OPENAI_API_KEY, "pw": DATABASE_PASSWORD}\n'
        )
        res = build_diff_bundle(
            diff_text=patch,
            file_lookup={"src/auth_cfg.py": py_src},
            include_skeleton=True,
            redact=True,
            output_format="markdown",
        )
        self.assertIsInstance(res, DiffBundleResult)
        self.assertNotIn(self.fake_openai, res.rendered)
        self.assertNotIn(self.fake_gh, res.rendered)
        self.assertNotIn(self.fake_db_pwd, res.rendered)
        self.assertIn("[REDACTED:OPENAI_KEY]", res.rendered)
        self.assertIn("[REDACTED:GITHUB_TOKEN]", res.rendered)
        self.assertIn("[REDACTED:ENV_SECRET]", res.rendered)
        self.assertGreaterEqual(res.redaction_count, 4)

        # Verify redact=False leaves raw content untouched when explicitly opted out
        unredacted = build_diff_bundle(
            diff_text=patch,
            file_lookup={"src/auth_cfg.py": py_src},
            redact=False,
        )
        self.assertEqual(unredacted.redaction_count, 0)
        self.assertIn(self.fake_openai, unredacted.rendered)

    def test_path_traversal_in_diff_never_reads_outside_root(self) -> None:
        with tempfile.TemporaryDirectory() as outer_tmp:
            outer_path = Path(outer_tmp)
            secret_outside = outer_path / "outside.py"
            secret_outside.write_text("TOP_LEVEL_OUTSIDE_MARKER = 99999\n", encoding="utf-8")

            sandbox_root = outer_path / "repo"
            sandbox_root.mkdir()

            malicious_patch = (
                "diff --git a/../outside.py b/../outside.py\n"
                "--- a/../outside.py\n"
                "+++ b/../outside.py\n"
                "@@ -1 +1 @@\n"
                "-old\n"
                "+new\n"
            )
            res = build_diff_bundle(root=sandbox_root, diff_text=malicious_patch)
            self.assertEqual(len(res.entries), 1)
            self.assertEqual(res.entries[0].mode, "patch_only")
            self.assertEqual(res.entries[0].enclosing_context, "")
            self.assertNotIn("TOP_LEVEL_OUTSIDE_MARKER", res.rendered)

    def test_budget_degrades_lower_churn_entries_progressively(self) -> None:
        high_src = "\n".join(
            [
                "class OrderEngine:",
                "    def __init__(self, tax_rate: float) -> None:",
                "        self.tax_rate = tax_rate",
                "",
                "    def compute_invoice(self, amounts: list[float]) -> float:",
                *[f"        step_{i} = sum(amounts) * (1.0 + {i} * 0.01)" for i in range(1, 18)],
                "        return step_17 * (1.0 + self.tax_rate)",
                "",
                "    def archive_orders(self, ids: list[int]) -> int:",
                *[f"        archived_{i} = len(ids) + {i}" for i in range(1, 15)],
                "        return archived_14",
            ]
        )
        low_src = "\n".join(
            [
                "class FormattingHelper:",
                "    def __init__(self, prefix: str) -> None:",
                "        self.prefix = prefix",
                "",
                "    def render_tag(self, value: str) -> str:",
                *[f"        part_{i} = f'{{self.prefix}}-{{value}}-{i}'" for i in range(1, 16)],
                "        return part_15",
                "",
                "    def unused_pad(self, width: int) -> str:",
                *[f"        pad_{i} = ' ' * (width + {i})" for i in range(1, 15)],
                "        return pad_14",
            ]
        )

        high_added = "\n".join(
            f"+        step_{i} = sum(amounts) * (1.0 + {i} * 0.01)" for i in range(1, 13)
        )
        patch = (
            "diff --git a/src/low_churn.py b/src/low_churn.py\n"
            "--- a/src/low_churn.py\n"
            "+++ b/src/low_churn.py\n"
            "@@ -5,3 +5,4 @@ class FormattingHelper:\n"
            "     def render_tag(self, value: str) -> str:\n"
            "+        part_1 = f'{self.prefix}-{value}-1'\n"
            "         return part_15\n"
            "diff --git a/src/high_churn.py b/src/high_churn.py\n"
            "--- a/src/high_churn.py\n"
            "+++ b/src/high_churn.py\n"
            "@@ -5,3 +5,15 @@ class OrderEngine:\n"
            "     def compute_invoice(self, amounts: list[float]) -> float:\n"
            f"{high_added}\n"
            "         return step_17 * (1.0 + self.tax_rate)\n"
        )
        lookup = {
            "src/high_churn.py": high_src,
            "src/low_churn.py": low_src,
        }

        full_bundle = build_diff_bundle(diff_text=patch, file_lookup=lookup, include_skeleton=True)
        self.assertEqual([e.rel_path for e in full_bundle.entries], ["src/high_churn.py", "src/low_churn.py"])
        self.assertTrue(all(e.mode == "surgical" and e.skeleton_context for e in full_bundle.entries))

        # Stage 1 budget: drops skeleton on low_churn first while keeping both in surgical mode
        skel_drop_budget = full_bundle.total_tokens - 15
        stage1_bundle = build_diff_bundle(
            diff_text=patch,
            file_lookup=lookup,
            budget=skel_drop_budget,
            include_skeleton=True,
        )
        self.assertLessEqual(stage1_bundle.total_tokens, skel_drop_budget)
        s1_by_path = {e.rel_path: e for e in stage1_bundle.entries}
        self.assertEqual(s1_by_path["src/high_churn.py"].mode, "surgical")
        self.assertTrue(bool(s1_by_path["src/high_churn.py"].skeleton_context))
        self.assertEqual(s1_by_path["src/low_churn.py"].skeleton_context, "")

        # Stage 2 budget: degrades low_churn to patch_only while keeping high_churn in surgical mode
        mid_budget = int(full_bundle.total_tokens * 0.72)
        mid_bundle = build_diff_bundle(
            diff_text=patch,
            file_lookup=lookup,
            budget=mid_budget,
            include_skeleton=True,
        )
        self.assertLessEqual(mid_bundle.total_tokens, mid_budget)
        by_path = {e.rel_path: e for e in mid_bundle.entries}
        self.assertEqual(by_path["src/high_churn.py"].mode, "surgical")
        self.assertEqual(by_path["src/low_churn.py"].mode, "patch_only")
        self.assertEqual(by_path["src/low_churn.py"].enclosing_context, "")

        # Stage 3 tight budget: just below combined patch_only cost -> omits low_churn while keeping high_churn
        both_patch_only = build_diff_bundle(diff_text=patch)
        tight_budget = both_patch_only.total_tokens - 15
        tight_bundle = build_diff_bundle(
            diff_text=patch,
            file_lookup=lookup,
            budget=tight_budget,
            include_skeleton=True,
        )
        self.assertLessEqual(tight_bundle.total_tokens, tight_budget)
        self.assertIn("src/low_churn.py", tight_bundle.omitted_files)
        self.assertEqual([e.rel_path for e in tight_bundle.entries], ["src/high_churn.py"])

    def test_invalid_arguments_raise_value_error(self) -> None:
        with self.assertRaises(ValueError):
            build_diff_bundle(diff_text="", budget=0)
        with self.assertRaises(ValueError):
            build_diff_bundle(diff_text="", budget=-50)
        with self.assertRaises(ValueError):
            build_diff_bundle(root=None, diff_text=None)
        with self.assertRaises(ValueError):
            format_diff_bundle([], [], output_format="yaml")  # type: ignore[arg-type]

    def test_markdown_xml_and_json_renderers_produce_valid_documents(self) -> None:
        src = (
            "def render_snippet(tag: str) -> str:\n"
            '    """Example with ```markdown``` fences & <xml> chars."""\n'
            '    return f"<{tag}> & \\"quoted\\""\n'
        )
        patch = (
            "diff --git a/src/render.py b/src/render.py\n"
            "--- a/src/render.py\n"
            "+++ b/src/render.py\n"
            "@@ -1,2 +1,3 @@\n"
            " def render_snippet(tag: str) -> str:\n"
            '+    """Example with ```markdown``` fences & <xml> chars."""\n'
            '     return f"<{tag}> & \\"quoted\\""\n'
        )
        lookup = {"src/render.py": src}

        md_res = build_diff_bundle(diff_text=patch, file_lookup=lookup, output_format="markdown")
        self.assertIn("# Git Diff Context Bundle", md_res.rendered)
        self.assertIn("````python", md_res.rendered)
        self.assertIn("### Patch", md_res.rendered)
        self.assertIn("### Enclosing Context", md_res.rendered)

        xml_res = build_diff_bundle(diff_text=patch, file_lookup=lookup, output_format="xml", budget=1500)
        xml_root = ET.fromstring(xml_res.rendered)
        self.assertEqual(xml_root.tag, "diff_context")
        self.assertEqual(xml_root.attrib["files_included"], "1")
        file_nodes = xml_root.findall("./files/file")
        self.assertEqual(len(file_nodes), 1)
        self.assertEqual(file_nodes[0].attrib["path"], "src/render.py")

        json_res = build_diff_bundle(diff_text=patch, file_lookup=lookup, output_format="json", budget=1500)
        parsed_json = json.loads(json_res.rendered)
        self.assertEqual(parsed_json["metadata"]["files_included"], 1)
        self.assertEqual(parsed_json["entries"][0]["rel_path"], "src/render.py")
        self.assertEqual(parsed_json["entries"][0]["mode"], "surgical")

    def test_multiline_private_key_redaction_preserves_ast_line_alignment(self) -> None:
        pem_hdr = "-----BEGIN " + "RSA PRIVATE KEY-----"
        pem_ftr = "-----END " + "RSA PRIVATE KEY-----"
        pem_block = (
            f"{pem_hdr}\n"
            "MIIEpAIBAAKCAQEA0123456789abcdef0123456789abcdef\n"
            "abcdef0123456789abcdef0123456789abcdef0123456789\n"
            f"{pem_ftr}"
        )
        src = (
            f'EMBEDDED_KEY = """{pem_block}"""\n'
            "\n"
            "def untouched_fn() -> int:\n"
            "    return 10\n"
            "\n"
            "def sign_payload(msg: str) -> str:\n"
            "    prefix = EMBEDDED_KEY[:8]\n"
            "    return f'{prefix}:{msg}'\n"
        )
        patch = (
            "diff --git a/src/crypto.py b/src/crypto.py\n"
            "--- a/src/crypto.py\n"
            "+++ b/src/crypto.py\n"
            "@@ -1,2 +1,5 @@\n"
            f'+EMBEDDED_KEY = """{pem_hdr}\n'
            "+MIIEpAIBAAKCAQEA0123456789abcdef0123456789abcdef\n"
            "+abcdef0123456789abcdef0123456789abcdef0123456789\n"
            f'+{pem_ftr}"""\n'
            " \n"
            "@@ -9,2 +10,3 @@ def sign_payload(msg: str) -> str:\n"
            "+    prefix = EMBEDDED_KEY[:8]\n"
            "     return f'{prefix}:{msg}'\n"
        )
        res = build_diff_bundle(diff_text=patch, file_lookup={"src/crypto.py": src})
        self.assertNotIn("MIIEpAIBAAKCAQEA", res.rendered)
        self.assertIn("[REDACTED:PRIVATE_KEY]", res.rendered)
        self.assertIn("def sign_payload(msg: str) -> str:", res.entries[0].enclosing_context)
        self.assertNotIn("def untouched_fn", res.entries[0].enclosing_context)

    def test_include_skeleton_false_and_mixed_added_modified_deleted_statuses(self) -> None:
        patch = (
            "diff --git a/src/added.py b/src/added.py\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/src/added.py\n"
            "@@ -0,0 +1,2 @@\n"
            "+def fresh() -> bool:\n"
            "+    return True\n"
            "diff --git a/src/removed.py b/src/removed.py\n"
            "deleted file mode 100644\n"
            "--- a/src/removed.py\n"
            "+++ /dev/null\n"
            "@@ -1,2 +0,0 @@\n"
            "-def old() -> bool:\n"
            "-    return False\n"
        )
        res = build_diff_bundle(
            diff_text=patch,
            file_lookup={"src/added.py": "def fresh() -> bool:\n    return True\n"},
            include_skeleton=False,
        )
        by_path = {e.rel_path: e for e in res.entries}
        self.assertIsInstance(by_path["src/added.py"], DiffEntry)
        self.assertEqual(by_path["src/added.py"].mode, "surgical")
        self.assertEqual(by_path["src/added.py"].skeleton_context, "")
        self.assertEqual(by_path["src/removed.py"].mode, "patch_only")
        self.assertEqual(by_path["src/removed.py"].status, "deleted")

    def test_ultra_small_budget_omits_all_entries_within_budget(self) -> None:
        patch = (
            "diff --git a/a.py b/a.py\n"
            "--- a/a.py\n"
            "+++ b/a.py\n"
            "@@ -1 +1 @@\n"
            "-x = 1\n"
            "+x = 2\n"
        )
        res = build_diff_bundle(
            diff_text=patch,
            file_lookup={"a.py": "x = 2\n"},
            budget=15,
            output_format="markdown",
        )
        self.assertLessEqual(res.total_tokens, 15)
        self.assertEqual(res.entries, [])
        self.assertEqual(res.omitted_files, ["a.py"])


class TestRealScratchGitRepositoryIntegration(unittest.TestCase):
    """End-to-end git runner, staged/rev diff, and hotspot tests inside scratch temp git repos."""

    def test_collect_git_diff_unstaged_staged_and_revision_ranges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_temp_git_repo(repo)

            src_dir = repo / "src"
            src_dir.mkdir()
            calc_file = src_dir / "calc.py"
            calc_file.write_text(
                "def add(a: int, b: int) -> int:\n    return a + b\n\n"
                "def multiply(a: int, b: int) -> int:\n    return a * b\n",
                encoding="utf-8",
            )
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "feat: initial calculator")

            # Commit 2: modify multiply
            calc_file.write_text(
                "def add(a: int, b: int) -> int:\n    return a + b\n\n"
                "def multiply(a: int, b: int) -> int:\n    result = a * b\n    return result\n",
                encoding="utf-8",
            )
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "refactor: expand multiply")

            rev_diff = collect_git_diff(repo, rev="HEAD~1..HEAD")
            self.assertIn("result = a * b", rev_diff)

            rev_bundle = build_diff_bundle(repo, rev="HEAD~1..HEAD")
            self.assertEqual(len(rev_bundle.entries), 1)
            self.assertEqual(rev_bundle.entries[0].mode, "surgical")
            self.assertIn("def multiply(a: int, b: int) -> int:", rev_bundle.entries[0].enclosing_context)
            self.assertNotIn("return a + b", rev_bundle.entries[0].enclosing_context)

            # Staged change vs working tree unstaged change
            calc_file.write_text(
                "def add(a: int, b: int) -> int:\n    staged_sum = a + b\n    return staged_sum\n\n"
                "def multiply(a: int, b: int) -> int:\n    result = a * b\n    return result\n",
                encoding="utf-8",
            )
            _run_git(repo, "add", "src/calc.py")

            # Further unstaged edit in working tree
            calc_file.write_text(
                "def add(a: int, b: int) -> int:\n    staged_sum = a + b\n    return staged_sum\n\n"
                "def multiply(a: int, b: int) -> int:\n    unstaged_prod = a * b\n    return unstaged_prod\n",
                encoding="utf-8",
            )

            staged_diff = collect_git_diff(repo, staged=True)
            self.assertIn("staged_sum", staged_diff)
            self.assertNotIn("unstaged_prod", staged_diff)

            unstaged_diff = collect_git_diff(repo, staged=False)
            self.assertIn("unstaged_prod", unstaged_diff)
            self.assertNotIn("+    staged_sum", unstaged_diff)

            # Staged bundle reads exact staged blob from git index (not unstaged working tree!)
            staged_bundle = build_diff_bundle(repo, staged=True)
            self.assertIn("staged_sum", staged_bundle.entries[0].enclosing_context)
            self.assertNotIn("unstaged_prod", staged_bundle.entries[0].enclosing_context)

    def test_collect_git_diff_errors_on_non_git_dir_and_bad_revision(self) -> None:
        with tempfile.TemporaryDirectory() as plain_tmp:
            with self.assertRaises(ValueError):
                collect_git_diff(plain_tmp)

        with tempfile.TemporaryDirectory() as git_tmp:
            repo = Path(git_tmp)
            _init_temp_git_repo(repo)
            with self.assertRaises(ValueError):
                collect_git_diff(repo, rev="--output=hack")
            with self.assertRaises(ValueError):
                collect_git_diff(repo, rev="nonexistent_branch_xyz_999")
            with self.assertRaises(ValueError):
                collect_git_diff(repo, context_lines=-1)

    def test_compute_git_hotspots_normalization_and_graceful_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as plain_tmp:
            self.assertEqual(compute_git_hotspots(plain_tmp), {})
            self.assertEqual(compute_git_hotspots(Path(plain_tmp) / "missing_dir"), {})

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_temp_git_repo(repo)
            # Empty initialized repo with 0 commits returns {} cleanly
            self.assertEqual(compute_git_hotspots(repo), {})

            (repo / "src").mkdir()
            hot = repo / "src" / "engine.py"
            warm = repo / "src" / "router.py"
            cold = repo / "README.md"

            # Commit 1: all 3 files
            hot.write_text("v = 1\n", encoding="utf-8")
            warm.write_text("r = 1\n", encoding="utf-8")
            cold.write_text("# Doc\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "c1")

            # Commit 2: hot + warm
            hot.write_text("v = 2\n", encoding="utf-8")
            warm.write_text("r = 2\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "c2")

            # Commit 3: hot only
            hot.write_text("v = 3\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "c3")

            # Commit 4: hot only
            hot.write_text("v = 4\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "c4")

            scores = compute_git_hotspots(repo)
            self.assertEqual(scores["src/engine.py"], 1.0)
            self.assertEqual(scores["src/router.py"], 0.5)
            self.assertEqual(scores["README.md"], 0.25)

            # Subdirectory query normalizes relative to `repo / "src"`
            sub_scores = compute_git_hotspots(repo / "src")
            self.assertEqual(sub_scores["engine.py"], 1.0)
            self.assertEqual(sub_scores["router.py"], 0.5)
            self.assertNotIn("README.md", sub_scores)

            # max_commits limit works
            recent_two = compute_git_hotspots(repo, max_commits=2)
            self.assertEqual(list(recent_two.keys()), ["src/engine.py"])
            self.assertEqual(recent_two["src/engine.py"], 1.0)
            self.assertEqual(compute_git_hotspots(repo, max_commits=0), {})

    def test_historical_commit_range_resolves_target_revision_blob(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_temp_git_repo(repo)
            mod = repo / "worker.py"

            mod.write_text("def run():\n    return 'v1'\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "v1")

            mod.write_text("def run():\n    step = 'v2_historical'\n    return step\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "v2")

            mod.write_text("def run():\n    return 'v3_head'\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "v3")

            hist_bundle = build_diff_bundle(repo, rev="HEAD~2..HEAD~1")
            self.assertEqual(len(hist_bundle.entries), 1)
            self.assertEqual(hist_bundle.entries[0].mode, "surgical")
            self.assertIn("v2_historical", hist_bundle.entries[0].enclosing_context)
            self.assertNotIn("v3_head", hist_bundle.entries[0].enclosing_context)


if __name__ == "__main__":
    unittest.main()
