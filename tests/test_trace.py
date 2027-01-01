"""Comprehensive unit tests for multi-language stack trace parsing, resolution, and debug bundling."""

from __future__ import annotations

import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from ctxpack.scanner import ScannedFile
from ctxpack.tokenizer import estimate_tokens
from ctxpack.trace import (
    FrameResolution,
    TraceBundleResult,
    TraceFileContext,
    TraceFrame,
    build_trace_bundle,
    extract_focal_snippet,
    extract_trace_headlines,
    is_external_frame,
    pack_trace_from_repo,
    parse_trace_frames,
    resolve_frames_to_files,
    strip_ansi_and_bom,
)


def _make_scanned_file(rel_path: str, content: str, language: str) -> ScannedFile:
    normalized = content.replace("\r\n", "\n")
    line_count = normalized.count("\n") + (0 if normalized.endswith("\n") or not normalized else 1)
    return ScannedFile(
        path=Path("/repo") / rel_path,
        rel_path=rel_path,
        language=language,
        content=normalized,
        size_bytes=len(normalized.encode("utf-8")),
        mtime=1_700_000_000.0,
        line_count=line_count,
    )


class TraceParserTests(unittest.TestCase):
    def test_python_standard_traceback_parsing_and_headline(self) -> None:
        raw = (
            "Traceback (most recent call last):\n"
            '  File "/app/src/cli.py", line 18, in main\n'
            "    run_pipeline(payload)\n"
            '  File "/app/src/service.py", line 52, in run_pipeline\n'
            "    return parse_amount(payload['price'])\n"
            '  File "/app/src/parser.py", line 91, in parse_amount\n'
            "    return int(raw_val)\n"
            "ValueError: invalid literal for int() with base 10: '19.99'\n"
        )
        frames = parse_trace_frames(raw)
        self.assertEqual(len(frames), 3)
        self.assertEqual(frames[0].ecosystem, "python")
        self.assertEqual(frames[0].raw_path, "/app/src/cli.py")
        self.assertEqual(frames[0].line, 18)
        self.assertEqual(frames[0].symbol, "main")
        self.assertIsNone(frames[0].message)

        self.assertEqual(frames[2].raw_path, "/app/src/parser.py")
        self.assertEqual(frames[2].line, 91)
        self.assertEqual(frames[2].symbol, "parse_amount")
        self.assertEqual(
            frames[2].message,
            "ValueError: invalid literal for int() with base 10: '19.99'",
        )

        headlines = extract_trace_headlines(raw)
        self.assertIn("ValueError: invalid literal for int() with base 10: '19.99'", headlines)

    def test_python_syntax_error_without_symbol(self) -> None:
        raw = (
            '  File "src/broken_mod.py", line 14\n'
            "    def broken(x, y)\n"
            "                    ^\n"
            "SyntaxError: expected ':'\n"
        )
        frames = parse_trace_frames(raw)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0].ecosystem, "python")
        self.assertEqual(frames[0].raw_path, "src/broken_mod.py")
        self.assertEqual(frames[0].line, 14)
        self.assertIsNone(frames[0].symbol)
        self.assertEqual(frames[0].message, "SyntaxError: expected ':'")

    def test_python_chained_exceptions_preserve_all_frames(self) -> None:
        raw = (
            "Traceback (most recent call last):\n"
            '  File "src/db.py", line 30, in connect\n'
            "    sock.open()\n"
            "ConnectionRefusedError: [Errno 111] Connection refused\n"
            "\n"
            "The above exception was the direct cause of the following exception:\n"
            "\n"
            "Traceback (most recent call last):\n"
            '  File "src/api.py", line 77, in handle_request\n'
            "    db.connect()\n"
            "RuntimeError: upstream database unavailable\n"
        )
        frames = parse_trace_frames(raw)
        self.assertEqual(len(frames), 2)
        self.assertEqual(frames[0].raw_path, "src/db.py")
        self.assertEqual(frames[0].message, "ConnectionRefusedError: [Errno 111] Connection refused")
        self.assertEqual(frames[1].raw_path, "src/api.py")
        self.assertEqual(frames[1].message, "RuntimeError: upstream database unavailable")

    def test_node_v8_stack_trace_with_symbols_bare_paths_and_file_urls(self) -> None:
        raw = (
            "/app/src/users.ts:29\n"
            "  return user.profile.email;\n"
            "                      ^\n"
            "\n"
            "TypeError: Cannot read properties of undefined (reading 'email')\n"
            "    at getUserEmail (/app/src/users.ts:29:23)\n"
            "    at async UserController.show (file:///app/src/controllers/user.ts:64:14)\n"
            "    at /app/src/router.js:108:7\n"
            "    at process.processTicksAndRejections (node:internal/process/task_queues:95:5)\n"
        )
        frames = parse_trace_frames(raw)
        # Leading `/app/src/users.ts:29` preview banner is deduplicated against rich line 29:23 frame
        self.assertEqual(len(frames), 4)
        self.assertEqual(frames[0].ecosystem, "node")
        self.assertEqual(frames[0].raw_path, "/app/src/users.ts")
        self.assertEqual(frames[0].line, 29)
        self.assertEqual(frames[0].column, 23)
        self.assertEqual(frames[0].symbol, "getUserEmail")
        self.assertEqual(
            frames[0].message,
            "TypeError: Cannot read properties of undefined (reading 'email')",
        )

        self.assertEqual(frames[1].raw_path, "file:///app/src/controllers/user.ts")
        self.assertEqual(frames[1].line, 64)
        self.assertEqual(frames[1].column, 14)
        self.assertEqual(frames[1].symbol, "UserController.show")

        self.assertEqual(frames[2].raw_path, "/app/src/router.js")
        self.assertEqual(frames[2].line, 108)
        self.assertEqual(frames[2].column, 7)
        self.assertIsNone(frames[2].symbol)

        self.assertEqual(frames[3].raw_path, "node:internal/process/task_queues")
        self.assertTrue(is_external_frame(frames[3]))

    def test_typescript_tsc_parenthesized_and_pretty_colon_diagnostics(self) -> None:
        raw = (
            "src/auth/token.ts(47,13): error TS2345: Argument of type 'string | undefined' is not assignable to parameter of type 'string'.\n"
            "src/ui/Card.tsx:19:7 - error TS2322: Type 'number' is not assignable to type 'string'.\n"
            "src/legacy/helper.js:8:5: error Unexpected var, use let or const instead (no-var)\n"
        )
        frames = parse_trace_frames(raw)
        self.assertEqual(len(frames), 3)
        self.assertEqual(frames[0].ecosystem, "node")
        self.assertEqual(frames[0].raw_path, "src/auth/token.ts")
        self.assertEqual(frames[0].line, 47)
        self.assertEqual(frames[0].column, 13)
        self.assertIn("TS2345", frames[0].message or "")

        self.assertEqual(frames[1].ecosystem, "node")
        self.assertEqual(frames[1].raw_path, "src/ui/Card.tsx")
        self.assertEqual(frames[1].line, 19)
        self.assertEqual(frames[1].column, 7)
        self.assertIn("TS2322", frames[1].message or "")

        self.assertEqual(frames[2].ecosystem, "node")
        self.assertEqual(frames[2].raw_path, "src/legacy/helper.js")
        self.assertEqual(frames[2].line, 8)
        self.assertEqual(frames[2].column, 5)

    def test_csharp_dotnet_stack_trace_and_tuple_parameters(self) -> None:
        raw = (
            "Unhandled exception. System.NullReferenceException: Object reference not set to an instance of an object.\n"
            r"   at OrderApi.Services.PaymentProcessor.ChargeAsync((Guid OrderId, Decimal Amount) req, CancellationToken ct) in C:\work\OrderApi\Services\PaymentProcessor.cs:line 114"
            "\n"
            r"   at OrderApi.Controllers.CheckoutController.Post(CheckoutDto dto) in C:\work\OrderApi\Controllers\CheckoutController.cs:line 42"
            "\n"
        )
        frames = parse_trace_frames(raw)
        self.assertEqual(len(frames), 2)
        self.assertEqual(frames[0].ecosystem, "dotnet")
        self.assertEqual(
            frames[0].raw_path,
            r"C:\work\OrderApi\Services\PaymentProcessor.cs",
        )
        self.assertEqual(frames[0].line, 114)
        self.assertEqual(frames[0].symbol, "OrderApi.Services.PaymentProcessor.ChargeAsync")
        self.assertEqual(
            frames[0].message,
            "System.NullReferenceException: Object reference not set to an instance of an object.",
        )

        self.assertEqual(frames[1].ecosystem, "dotnet")
        self.assertEqual(frames[1].line, 42)
        self.assertEqual(frames[1].symbol, "OrderApi.Controllers.CheckoutController.Post")

    def test_csharp_msbuild_cs_compiler_diagnostics(self) -> None:
        raw = (
            r"Services\OrderService.cs(63,17): error CS0103: The name 'discountRate' does not exist in the current context [C:\work\OrderApi\OrderApi.csproj]"
            "\n"
            r"Program.cs(12,5,12,18): warning CS0168: The variable 'unused' is declared but never used [C:\work\OrderApi\OrderApi.csproj]"
            "\n"
        )
        frames = parse_trace_frames(raw)
        self.assertEqual(len(frames), 2)
        self.assertEqual(frames[0].ecosystem, "dotnet")
        self.assertEqual(frames[0].raw_path, r"Services\OrderService.cs")
        self.assertEqual(frames[0].line, 63)
        self.assertEqual(frames[0].column, 17)
        self.assertEqual(
            frames[0].message,
            "error CS0103: The name 'discountRate' does not exist in the current context",
        )
        self.assertEqual(frames[1].ecosystem, "dotnet")
        self.assertIn("warning CS0168", frames[1].message or "")

    def test_go_panic_goroutine_stack_pairing_and_runtime_skip(self) -> None:
        raw = (
            "panic: runtime error: invalid memory address or nil pointer dereference\n"
            "[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x4a2f10]\n"
            "\n"
            "goroutine 18 [running]:\n"
            "runtime.gopanic(0x6b2e40, 0xc000010030)\n"
            "\t/usr/local/go/src/runtime/panic.go:914 +0x21f\n"
            "github.com/acme/billing/internal/ledger.(*Engine).PostEntry(0xc00012a000, 0x0)\n"
            "\t/workspace/internal/ledger/engine.go:89 +0x145\n"
            "main.runWorker({0xc00009a000, 0x4})\n"
            "\t/workspace/cmd/billing/main.go:31 +0x88\n"
        )
        frames = parse_trace_frames(raw)
        self.assertEqual(len(frames), 3)
        self.assertTrue(is_external_frame(frames[0]))

        self.assertEqual(frames[1].ecosystem, "go")
        self.assertEqual(frames[1].raw_path, "/workspace/internal/ledger/engine.go")
        self.assertEqual(frames[1].line, 89)
        self.assertEqual(
            frames[1].symbol,
            "github.com/acme/billing/internal/ledger.(*Engine).PostEntry",
        )
        self.assertEqual(
            frames[1].message,
            "panic: runtime error: invalid memory address or nil pointer dereference",
        )

        self.assertEqual(frames[2].ecosystem, "go")
        self.assertEqual(frames[2].raw_path, "/workspace/cmd/billing/main.go")
        self.assertEqual(frames[2].line, 31)
        self.assertEqual(frames[2].symbol, "main.runWorker")

    def test_go_build_compiler_diagnostics(self) -> None:
        raw = (
            "# github.com/acme/billing/internal/ledger\n"
            "internal/ledger/engine.go:89:14: undefined: EntryStatus\n"
            "./cmd/billing/main.go:24:9: cannot use cfg (variable of type *Config) as string value\n"
        )
        frames = parse_trace_frames(raw)
        self.assertEqual(len(frames), 2)
        self.assertEqual(frames[0].ecosystem, "go")
        self.assertEqual(frames[0].raw_path, "internal/ledger/engine.go")
        self.assertEqual(frames[0].line, 89)
        self.assertEqual(frames[0].column, 14)
        self.assertEqual(frames[0].message, "undefined: EntryStatus")

    def test_rust_cargo_compiler_arrow_diagnostics(self) -> None:
        raw = (
            "error[E0382]: borrow of moved value: `payload`\n"
            "   --> src/parser/lexer.rs:132:21\n"
            "    |\n"
            "132 |     consume(payload);\n"
            "    |             ^^^^^^^ value used here after move\n"
        )
        frames = parse_trace_frames(raw)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0].ecosystem, "rust")
        self.assertEqual(frames[0].raw_path, "src/parser/lexer.rs")
        self.assertEqual(frames[0].line, 132)
        self.assertEqual(frames[0].column, 21)
        self.assertEqual(frames[0].message, "error[E0382]: borrow of moved value: `payload`")

    def test_rust_modern_and_legacy_panic_plus_backtrace(self) -> None:
        raw_modern = (
            "thread 'main' panicked at src/engine.rs:77:13:\n"
            "index out of bounds: the len is 3 but the index is 5\n"
            "stack backtrace:\n"
            "   0: rust_begin_unwind\n"
            "             at /rustc/82e1608dfa6e0b5569232559e3d385fea5a93112/library/std/src/panicking.rs:645:5\n"
            "   1: my_crate::engine::process_batch::h0123456789abcdef\n"
            "             at ./src/engine.rs:77\n"
            "   2: my_crate::main::hfedcba9876543210\n"
            "             at ./src/main.rs:19:5\n"
        )
        frames = parse_trace_frames(raw_modern)
        self.assertEqual(len(frames), 4)
        self.assertEqual(frames[0].ecosystem, "rust")
        self.assertEqual(frames[0].raw_path, "src/engine.rs")
        self.assertEqual(frames[0].line, 77)
        self.assertEqual(frames[0].column, 13)
        self.assertIn("index out of bounds", frames[0].message or "")

        self.assertTrue(is_external_frame(frames[1]))
        self.assertEqual(frames[2].symbol, "my_crate::engine::process_batch")
        self.assertEqual(frames[2].raw_path, "./src/engine.rs")
        self.assertEqual(frames[2].line, 77)
        self.assertEqual(frames[3].symbol, "my_crate::main")
        self.assertEqual(frames[3].line, 19)
        self.assertEqual(frames[3].column, 5)

        raw_legacy = "thread 'worker' panicked at 'assertion failed: x > 0', src/lib.rs:41:9\n"
        leg_frames = parse_trace_frames(raw_legacy)
        self.assertEqual(len(leg_frames), 1)
        self.assertEqual(leg_frames[0].raw_path, "src/lib.rs")
        self.assertEqual(leg_frames[0].line, 41)
        self.assertEqual(leg_frames[0].column, 9)
        self.assertIn("assertion failed", leg_frames[0].message or "")

    def test_generic_fallback_cpp_java_ruby_diagnostics(self) -> None:
        raw = (
            "src/native/matrix.cpp:42:9: error: use of undeclared identifier 'stride'\n"
            "        at com.acme.jobs.Runner.execute(Runner.java:58)\n"
            "app/models/invoice.rb:19:in `finalize': total must be positive (RuntimeError)\n"
        )
        frames = parse_trace_frames(raw)
        self.assertEqual(len(frames), 3)
        self.assertEqual(frames[0].ecosystem, "generic")
        self.assertEqual(frames[0].raw_path, "src/native/matrix.cpp")
        self.assertEqual(frames[0].line, 42)
        self.assertEqual(frames[0].column, 9)
        self.assertIn("undeclared identifier", frames[0].message or "")

        self.assertEqual(frames[1].ecosystem, "generic")
        self.assertEqual(frames[1].raw_path, "Runner.java")
        self.assertEqual(frames[1].line, 58)
        self.assertEqual(frames[1].symbol, "com.acme.jobs.Runner.execute")

        self.assertEqual(frames[2].ecosystem, "generic")
        self.assertEqual(frames[2].raw_path, "app/models/invoice.rb")
        self.assertEqual(frames[2].line, 19)
        self.assertEqual(frames[2].symbol, "finalize")

    def test_utf8_bom_and_ansi_escape_stripping(self) -> None:
        colored = (
            "\ufeff\x1b[1m\x1b[31merror[E0425]\x1b[0m\x1b[1m: cannot find value `missing_var` in this scope\x1b[0m\r\n"
            "  \x1b[38;5;12m-->\x1b[0m \x1b[36msrc/main.rs:14:9\x1b[0m\r\n"
        )
        stripped = strip_ansi_and_bom(colored)
        self.assertNotIn("\ufeff", stripped)
        self.assertNotIn("\x1b", stripped)
        self.assertNotIn("\r", stripped)

        frames = parse_trace_frames(colored)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0].ecosystem, "rust")
        self.assertEqual(frames[0].raw_path, "src/main.rs")
        self.assertEqual(frames[0].line, 14)
        self.assertEqual(frames[0].column, 9)
        self.assertEqual(
            frames[0].message,
            "error[E0425]: cannot find value `missing_var` in this scope",
        )


class FrameResolverTests(unittest.TestCase):
    def test_resolver_matches_exact_windows_backslash_posix_container_and_file_url(self) -> None:
        calc_file = _make_scanned_file(
            "src/core/calc.py",
            "def add(a: int, b: int) -> int:\n    return a + b\n",
            "Python",
        )
        ts_file = _make_scanned_file(
            "src/web/handler.ts",
            "export function handle() {\n  return 42;\n}\n",
            "TypeScript",
        )
        frames = [
            TraceFrame(r"C:\Users\alice\repo\src\core\calc.py", 2, None, "add", None, "python"),
            TraceFrame("/app/container/src/core/calc.py", 1, None, "add", None, "python"),
            TraceFrame("./src/web/handler.ts", 2, 3, "handle", None, "node"),
            TraceFrame("file:///C:/Users/alice/repo/src/web/handler.ts", 1, 1, "handle", None, "node"),
        ]
        res = resolve_frames_to_files(frames, [calc_file, ts_file])
        self.assertEqual(res.external_frame_count, 0)
        self.assertEqual(len(res.unmatched_frames), 0)
        by_path = {t.rel_path: t for t in res.matched}
        self.assertEqual(by_path["src/core/calc.py"].hit_lines, (1, 2))
        self.assertEqual(by_path["src/web/handler.ts"].hit_lines, (1, 2))

    def test_resolver_unambiguous_vs_ambiguous_basename(self) -> None:
        unique_cs = _make_scanned_file(
            "services/billing/InvoiceEngine.cs",
            "class InvoiceEngine {}\n",
            "C#",
        )
        util_a = _make_scanned_file("pkg_a/utils.py", "x = 1\n", "Python")
        util_b = _make_scanned_file("pkg_b/utils.py", "x = 2\n", "Python")

        frames = [
            TraceFrame("/var/build/InvoiceEngine.cs", 1, 1, None, "error CS0103: bad", "dotnet"),
            TraceFrame("/completely/foreign/utils.py", 1, None, "fn", None, "python"),
            TraceFrame("/var/app/pkg_b/utils.py", 1, None, "fn", None, "python"),
        ]
        res = resolve_frames_to_files(frames, [unique_cs, util_a, util_b])
        matched_paths = [t.rel_path for t in res.matched]
        self.assertIn("services/billing/InvoiceEngine.cs", matched_paths)
        self.assertIn("pkg_b/utils.py", matched_paths)
        self.assertNotIn("pkg_a/utils.py", matched_paths)
        self.assertEqual(len(res.unmatched_frames), 1)
        self.assertEqual(res.unmatched_frames[0].raw_path, "/completely/foreign/utils.py")

    def test_resolver_filters_external_third_party_and_stdlib_frames(self) -> None:
        # Workspace intentionally has `src/index.js` and `src/decoder.py` to ensure external
        # `node_modules/.../index.js` and `/usr/lib/python.../decoder.py` NEVER basename-match!
        ws_index = _make_scanned_file("src/index.js", "console.log('hi');\n", "JavaScript")
        ws_decoder = _make_scanned_file("src/decoder.py", "def decode(): pass\n", "Python")

        frames = [
            TraceFrame("/app/node_modules/express/lib/router/index.js", 45, 12, "next", None, "node"),
            TraceFrame("node:internal/process/task_queues", 95, 5, "ticks", None, "node"),
            TraceFrame("/usr/lib/python3.12/json/decoder.py", 337, None, "raw_decode", None, "python"),
            TraceFrame(
                r"C:\proj\.venv\Lib\site-packages\requests\sessions.py",
                589,
                None,
                "request",
                None,
                "python",
            ),
            TraceFrame("<frozen importlib._bootstrap>", 241, None, "_call_with_frames_removed", None, "python"),
            TraceFrame("src/index.js", 1, 1, "boot", "Error: boom", "node"),
        ]
        res: FrameResolution = resolve_frames_to_files(frames, [ws_index, ws_decoder])
        self.assertEqual(res.external_frame_count, 5)
        self.assertEqual(len(res.unmatched_frames), 0)
        self.assertEqual([t.rel_path for t in res.matched], ["src/index.js"])

    def test_resolver_ranks_python_deepest_throw_site_first(self) -> None:
        f_main = _make_scanned_file("src/main.py", "def main():\n    run()\n", "Python")
        f_svc = _make_scanned_file("src/service.py", "def run():\n    query()\n", "Python")
        f_db = _make_scanned_file("src/db.py", "def query():\n    raise RuntimeError('fail')\n", "Python")

        raw = (
            "Traceback (most recent call last):\n"
            '  File "/app/src/main.py", line 2, in main\n'
            '  File "/app/src/service.py", line 2, in run\n'
            '  File "/app/src/db.py", line 2, in query\n'
            "RuntimeError: fail\n"
        )
        frames = parse_trace_frames(raw)
        res = resolve_frames_to_files(frames, [f_main, f_svc, f_db])
        self.assertEqual(
            [t.rel_path for t in res.matched],
            ["src/db.py", "src/service.py", "src/main.py"],
        )

    def test_resolver_ranks_v8_and_dotnet_top_throw_site_first(self) -> None:
        f_auth = _make_scanned_file("src/auth.ts", "export function verify() {}\n", "TypeScript")
        f_mid = _make_scanned_file("src/middleware.ts", "export function guard() {}\n", "TypeScript")
        f_srv = _make_scanned_file("src/server.ts", "export function serve() {}\n", "TypeScript")

        raw = (
            "Error: Invalid signature\n"
            "    at verify (/app/src/auth.ts:1:10)\n"
            "    at guard (/app/src/middleware.ts:1:10)\n"
            "    at serve (/app/src/server.ts:1:10)\n"
        )
        frames = parse_trace_frames(raw)
        res = resolve_frames_to_files(frames, [f_srv, f_mid, f_auth])
        self.assertEqual(
            [t.rel_path for t in res.matched],
            ["src/auth.ts", "src/middleware.ts", "src/server.ts"],
        )


class SnippetAndBundleTests(unittest.TestCase):
    def test_focal_snippet_python_ast_enclosing_function_and_markers(self) -> None:
        py_src = (
            "import math\n"
            "\n"
            "def unrelated_helper(x: int) -> int:\n"
            "    return x + 1\n"
            "\n"
            "@logged\n"
            "def compute_ratio(numerator: float, denominator: float) -> float:\n"
            "    scaled = numerator * 100.0\n"
            "    if denominator < 0:\n"
            "        scaled = -scaled\n"
            "    result = scaled / denominator\n"
            "    return round(result, 4)\n"
            "\n"
            "def trailing_fn() -> None:\n"
            "    pass\n"
        )
        snippet, syms = extract_focal_snippet(py_src, "Python", [11], context_lines=1)
        self.assertIn("compute_ratio", syms)
        # Even with context_lines=1, enclosing @logged + def compute_ratio .. return is captured
        self.assertIn("@logged", snippet)
        self.assertIn("def compute_ratio", snippet)
        self.assertIn("return round(result, 4)", snippet)
        self.assertNotIn("def trailing_fn", snippet)

        hit_marked = [ln for ln in snippet.splitlines() if ln.startswith(">>> ")]
        self.assertEqual(len(hit_marked), 1)
        self.assertIn("11 |     result = scaled / denominator", hit_marked[0])

    def test_focal_snippet_brace_language_enclosing_method_ignores_brace_strings(self) -> None:
        ts_src = (
            "import { Client } from './client';\n"
            "\n"
            "export class OrderProcessor {\n"
            "  public ping(): string {\n"
            "    return 'ok';\n"
            "  }\n"
            "\n"
            "  public async executeOrder(orderId: string): Promise<number> {\n"
            "    const template = '{ unbalanced } brace in string';\n"
            "    // } unbalanced brace in comment\n"
            "    const raw = await this.fetch(orderId, template);\n"
            "    if (!raw) {\n"
            "      throw new Error('Order missing');\n"
            "    }\n"
            "    return raw.total;\n"
            "  }\n"
            "}\n"
        )
        snippet, syms = extract_focal_snippet(ts_src, "TypeScript", [13], context_lines=1)
        self.assertIn("executeOrder", syms)
        self.assertIn("public async executeOrder", snippet)
        self.assertIn("return raw.total;", snippet)
        self.assertNotIn("public ping()", snippet)
        self.assertTrue(
            any(ln.startswith(">>> ") and "throw new Error('Order missing');" in ln for ln in snippet.splitlines())
        )

    def test_focal_snippet_huge_function_keeps_signature_header_plus_crash_window(self) -> None:
        body_lines = ["def massive_pipeline(items: list[int], factor: int = 3) -> int:"]
        for idx in range(1, 90):
            body_lines.append(f"    step_{idx} = {idx} * factor")
        body_lines.append("    crash_val = items[999] // 0")
        for idx in range(91, 110):
            body_lines.append(f"    tail_{idx} = step_1 + {idx}")
        body_lines.append("    return tail_109")
        huge_py = "\n".join(body_lines) + "\n"

        crash_line = 91  # 1-based index of `crash_val = items[999] // 0`
        snippet, syms = extract_focal_snippet(huge_py, "Python", [crash_line], context_lines=2)
        self.assertIn("massive_pipeline", syms)
        self.assertIn("def massive_pipeline", snippet)
        self.assertIn("... |", snippet)
        self.assertTrue(
            any(ln.startswith(">>> ") and "crash_val = items[999] // 0" in ln for ln in snippet.splitlines())
        )
        # Should NOT dump all 111 lines
        self.assertLess(len(snippet.splitlines()), 25)

    def test_skeleton_summary_attached_and_toggleable(self) -> None:
        py_src = (
            "class Calculator:\n"
            "    def safe_add(self, a: int, b: int) -> int:\n"
            "        total = a + b\n"
            "        return total\n"
            "\n"
            "    def divide(self, a: int, b: int) -> float:\n"
            "        return a / b\n"
        )
        sc = _make_scanned_file("src/calc.py", py_src, "Python")
        trace = (
            "Traceback (most recent call last):\n"
            '  File "src/calc.py", line 7, in divide\n'
            "ZeroDivisionError: division by zero\n"
        )

        with_skel = build_trace_bundle(trace, [sc], include_skeleton=True)
        self.assertEqual(len(with_skel.matched_files), 1)
        ctx: TraceFileContext = with_skel.matched_files[0]
        self.assertIsNotNone(ctx.skeleton_summary)
        self.assertIn("def safe_add", ctx.skeleton_summary or "")

        no_skel = build_trace_bundle(trace, [sc], include_skeleton=False)
        self.assertIsNone(no_skel.matched_files[0].skeleton_summary)

    def test_secret_redaction_in_both_crash_logs_and_source_code(self) -> None:
        bearer_tok = "live_tok_9876543210abcdef9876543210"
        pg_pass = "Pr0dDbS3cr3tP@ss!"
        ado_pass = "AzSqlSuperSecret99!"
        openai_key = "sk-proj-" + ("A1b2C3d4" * 4)

        src = (
            f'OPENAI_API_KEY = "{openai_key}"\n'
            "def call_upstream(url: str) -> None:\n"
            "    raise RuntimeError('Failed calling upstream')\n"
        )
        sc = _make_scanned_file("src/client.py", src, "Python")
        trace = (
            "Traceback (most recent call last):\n"
            '  File "/app/src/client.py", line 3, in call_upstream\n'
            f"RuntimeError: HTTP 500 with Authorization: Bearer {bearer_tok} "
            f"db=postgresql://app_admin:{pg_pass}@db.internal:5432/orders "
            f"conn='Server=tcp:db.windows.net;User Id=sa;Password={ado_pass};'\n"
        )

        bundle = build_trace_bundle(trace, [sc], redact=True)
        self.assertGreaterEqual(bundle.redaction_count, 4)
        for secret in (bearer_tok, pg_pass, ado_pass, openai_key):
            self.assertNotIn(secret, bundle.rendered)
            self.assertNotIn(secret, bundle.matched_files[0].focal_snippet)

        self.assertIn("[REDACTED:BEARER_TOKEN]", bundle.rendered)
        self.assertIn("[REDACTED:CONNECTION_STRING]", bundle.rendered)
        self.assertIn("[REDACTED:OPENAI_KEY]", bundle.matched_files[0].focal_snippet)

        unredacted = build_trace_bundle(trace, [sc], redact=False)
        self.assertEqual(unredacted.redaction_count, 0)
        self.assertIn(bearer_tok, unredacted.rendered)

    def test_strict_budget_convergence_preserves_root_cause_over_outer_frames(self) -> None:
        def _verbose_mod(fn_name: str, crash_expr: str) -> str:
            lines = ["import os\n"]
            for k in range(6):
                lines.append(
                    f"def helper_{k}(x: int) -> int:\n"
                    f"    val = (x + {k}) * 17\n"
                    f"    return val - {k}\n"
                )
            lines.append(
                f"def {fn_name}(payload: dict[str, int]) -> int:\n"
                "    acc = sum(payload.values())\n"
                f"    return {crash_expr}\n"
            )
            return "\n".join(lines) + "\n"

        f_entry = _make_scanned_file("src/entry.py", _verbose_mod("boot", "run_mid(payload)"), "Python")
        f_mid = _make_scanned_file("src/mid.py", _verbose_mod("run_mid", "deep_crash(payload)"), "Python")
        f_root = _make_scanned_file("src/root_cause.py", _verbose_mod("deep_crash", "acc // 0"), "Python")

        trace = (
            "Traceback (most recent call last):\n"
            '  File "/app/src/entry.py", line 22, in boot\n'
            '  File "/app/src/mid.py", line 22, in run_mid\n'
            '  File "/app/src/root_cause.py", line 22, in deep_crash\n'
            "ZeroDivisionError: integer division or modulo by zero\n"
        )

        unbounded = build_trace_bundle(trace, [f_entry, f_mid, f_root], budget=None)
        self.assertEqual(len(unbounded.matched_files), 3)
        self.assertEqual(unbounded.matched_files[0].rel_path, "src/root_cause.py")

        # Tight budget that forces dropping outer frames & skeletons while keeping root_cause.py
        tight_budget = 220
        tight = build_trace_bundle(trace, [f_entry, f_mid, f_root], budget=tight_budget)
        self.assertLessEqual(tight.total_tokens, tight_budget)
        self.assertEqual(tight.total_tokens, estimate_tokens(tight.rendered, is_code=True))
        self.assertGreaterEqual(len(tight.matched_files), 1)
        self.assertEqual(tight.matched_files[0].rel_path, "src/root_cause.py")
        self.assertLess(len(tight.matched_files), 3)
        self.assertIn(">>>", tight.matched_files[0].focal_snippet)

        # Ultra-tiny stress budgets must still strictly satisfy total_tokens <= budget
        for tiny in (110, 60, 25):
            tiny_res = build_trace_bundle(trace, [f_entry, f_mid, f_root], budget=tiny)
            self.assertLessEqual(tiny_res.total_tokens, tiny)

    def test_strict_budget_convergence_across_xml_and_json_formats(self) -> None:
        f_a = _make_scanned_file(
            "src/alpha.ts",
            "\n".join([f"export function fnA{i}(x: number) {{ return x + {i}; }}" for i in range(15)]) + "\n",
            "TypeScript",
        )
        f_b = _make_scanned_file(
            "src/beta.ts",
            "\n".join([f"export function fnB{i}(x: number) {{ return x * {i}; }}" for i in range(15)]) + "\n",
            "TypeScript",
        )
        trace = (
            "TypeError: invalid operand\n"
            "    at fnA3 (/app/src/alpha.ts:4:10)\n"
            "    at fnB8 (/app/src/beta.ts:9:10)\n"
        )

        for fmt in ("xml", "json"):
            for b in (450, 180, 90):
                res = build_trace_bundle(trace, [f_a, f_b], budget=b, output_format=fmt)
                self.assertLessEqual(res.total_tokens, b)
                if fmt == "xml":
                    elem = ET.fromstring(res.rendered)
                    self.assertEqual(elem.tag, "trace_bundle")
                else:
                    parsed = json.loads(res.rendered)
                    self.assertIsInstance(parsed, dict)
                    self.assertIn("matched_files", parsed)

    def test_markdown_xml_and_json_rendering_structure_and_backtick_fencing(self) -> None:
        py_with_ticks = (
            "def render_doc() -> str:\n"
            '    sample = """```python\nprint(1)\n```"""\n'
            "    raise ValueError(sample)\n"
        )
        sc = _make_scanned_file("src/docgen.py", py_with_ticks, "Python")
        trace = (
            "Traceback (most recent call last):\n"
            '  File "src/docgen.py", line 3, in render_doc\n'
            "ValueError: bad markdown\x07\n"
        )

        md_res = build_trace_bundle(trace, [sc], output_format="markdown")
        self.assertIn("````", md_res.rendered)
        self.assertIn("# Stack Trace Debug Bundle:", md_res.rendered)

        xml_res = build_trace_bundle(trace, [sc], output_format="xml")
        root_el = ET.fromstring(xml_res.rendered)
        self.assertEqual(root_el.attrib["matched_files"], "1")
        file_els = root_el.findall("./matched_files/file")
        self.assertEqual(len(file_els), 1)
        self.assertEqual(file_els[0].attrib["path"], "src/docgen.py")

        json_res = build_trace_bundle(trace, [sc], output_format="json")
        payload = json.loads(json_res.rendered)
        self.assertEqual(payload["metadata"]["matched_files"], 1)
        self.assertEqual(payload["matched_files"][0]["rel_path"], "src/docgen.py")
        self.assertEqual(payload["matched_files"][0]["hit_lines"], [3])

    def test_pack_trace_from_repo_end_to_end_and_validation_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "worker.go").write_text(
                "package main\n\n"
                "func helper() int {\n\treturn 7\n}\n\n"
                "func processJob(items []string) string {\n"
                "\treturn items[5]\n"
                "}\n",
                encoding="utf-8",
            )
            go_panic = (
                "panic: runtime error: index out of range [5] with length 1\n\n"
                "goroutine 1 [running]:\n"
                "main.processJob({0xc000014080, 0x1, 0x1})\n"
                f"\t{root.as_posix()}/src/worker.go:8 +0x65\n"
            )
            res: TraceBundleResult = pack_trace_from_repo(go_panic, root, budget=1200)
            self.assertEqual(len(res.matched_files), 1)
            self.assertEqual(res.matched_files[0].rel_path, "src/worker.go")
            self.assertIn(">>>", res.matched_files[0].focal_snippet)
            self.assertLessEqual(res.total_tokens, 1200)

            with self.assertRaises(ValueError):
                pack_trace_from_repo(go_panic, root, budget=0)
            with self.assertRaises(ValueError):
                build_trace_bundle(go_panic, [], budget=-10)
            with self.assertRaises(ValueError):
                build_trace_bundle(go_panic, [], output_format="yaml")  # type: ignore[arg-type]

    def test_mixed_polyglot_microservice_crash_log(self) -> None:
        f_node = _make_scanned_file(
            "gateway/src/proxy.ts",
            "export async function forwardRequest() {\n  throw new Error('502 Bad Gateway');\n}\n",
            "TypeScript",
        )
        f_py = _make_scanned_file(
            "worker/app/tasks.py",
            "def process_task(data: dict) -> None:\n    raise KeyError('account_id')\n",
            "Python",
        )
        f_go = _make_scanned_file(
            "ledger/internal/store.go",
            "package internal\n\nfunc Commit() {\n\tpanic(\"corrupt wal\")\n}\n",
            "Go",
        )
        polyglot_log = (
            "[ledger] panic: corrupt wal\n"
            "goroutine 4 [running]:\n"
            "acme/ledger/internal.Commit()\n"
            "\t/srv/ledger/internal/store.go:4 +0x29\n"
            "\n"
            "[worker] Traceback (most recent call last):\n"
            '  File "/srv/worker/app/tasks.py", line 2, in process_task\n'
            "KeyError: 'account_id'\n"
            "\n"
            "[gateway] Error: 502 Bad Gateway\n"
            "    at forwardRequest (/srv/gateway/src/proxy.ts:2:9)\n"
        )
        bundle = build_trace_bundle(polyglot_log, [f_node, f_py, f_go])
        ecosystems = {fr.ecosystem for fr in bundle.frames}
        self.assertEqual(ecosystems, {"go", "python", "node"})
        matched_paths = {ctx.rel_path for ctx in bundle.matched_files}
        self.assertEqual(
            matched_paths,
            {"gateway/src/proxy.ts", "worker/app/tasks.py", "ledger/internal/store.go"},
        )

    def test_node_syntax_error_banner_without_workspace_at_frame(self) -> None:
        broken_js = _make_scanned_file(
            "src/broken.js",
            "const ok = 1;\nconst bad = {;\n",
            "JavaScript",
        )
        raw = (
            "/app/src/broken.js:2\n"
            "const bad = {;\n"
            "             ^\n"
            "\n"
            "SyntaxError: Unexpected token ';'\n"
            "    at wrapSafe (node:internal/modules/cjs/loader:1281:20)\n"
            "    at Module._compile (node:internal/modules/cjs/loader:1321:27)\n"
        )
        bundle = build_trace_bundle(raw, [broken_js])
        self.assertEqual(bundle.external_frame_count, 2)
        self.assertEqual(len(bundle.matched_files), 1)
        self.assertEqual(bundle.matched_files[0].rel_path, "src/broken.js")
        self.assertEqual(bundle.matched_files[0].hit_lines, (2,))
        self.assertIn("SyntaxError: Unexpected token ';'", bundle.rendered)

    def test_file_url_percent_decoding_and_case_insensitive_windows_path(self) -> None:
        sc = _make_scanned_file(
            "src/core/calc_engine.py",
            "def run() -> int:\n    return 1 // 0\n",
            "Python",
        )
        frames = parse_trace_frames(
            '  File "file:///C:/My%20Workspace/Repo/SRC/Core/Calc_Engine.py", line 2, in run\n'
            "ZeroDivisionError: division by zero\n"
        )
        res = resolve_frames_to_files(frames, [sc])
        self.assertEqual(len(res.matched), 1)
        self.assertEqual(res.matched[0].rel_path, "src/core/calc_engine.py")

    def test_multiple_hit_lines_in_single_file_marks_all_exact_lines(self) -> None:
        src = (
            "def outer(n: int) -> int:\n"
            "    return inner(n - 1)\n"
            "\n"
            "def inner(n: int) -> int:\n"
            "    return 100 // n\n"
        )
        sc = _make_scanned_file("src/recur.py", src, "Python")
        trace = (
            "Traceback (most recent call last):\n"
            '  File "src/recur.py", line 2, in outer\n'
            '  File "src/recur.py", line 5, in inner\n'
            "ZeroDivisionError: division by zero\n"
        )
        bundle = build_trace_bundle(trace, [sc])
        self.assertEqual(len(bundle.matched_files), 1)
        ctx = bundle.matched_files[0]
        self.assertEqual(ctx.hit_lines, (2, 5))
        marked = [ln for ln in ctx.focal_snippet.splitlines() if ln.startswith(">>> ")]
        self.assertEqual(len(marked), 2)

    def test_out_of_range_line_number_skew_does_not_crash(self) -> None:
        sc = _make_scanned_file(
            "src/short.py",
            "def tiny() -> int:\n    return 1\n",
            "Python",
        )
        trace = (
            "Traceback (most recent call last):\n"
            '  File "src/short.py", line 999, in tiny\n'
            "RuntimeError: stale line number\n"
        )
        bundle = build_trace_bundle(trace, [sc])
        self.assertEqual(len(bundle.matched_files), 1)
        self.assertIn("def tiny", bundle.matched_files[0].focal_snippet)

    def test_empty_and_plain_info_log_produce_zero_frames_clean_bundle(self) -> None:
        sc = _make_scanned_file("src/app.py", "print('ok')\n", "Python")
        for log_text in (
            "",
            "2026-05-01T12:34:56Z INFO Server listening on https://api.example.com:8443/v1\n",
        ):
            bundle = build_trace_bundle(log_text, [sc])
            self.assertEqual(bundle.frames, [])
            self.assertEqual(bundle.matched_files, [])
            self.assertEqual(bundle.unmatched_frames, [])
            self.assertEqual(bundle.external_frame_count, 0)

    def test_dataclasses_use_slots_and_trace_frame_is_frozen(self) -> None:
        fr = TraceFrame("src/app.py", 10, 4, "run", "ValueError: bad", "python")
        self.assertFalse(hasattr(fr, "__dict__"))
        with self.assertRaises(Exception):
            fr.line = 99  # type: ignore[misc]

        sc = _make_scanned_file("src/app.py", "def run():\n    pass\n", "Python")
        res = resolve_frames_to_files([fr], [sc])
        self.assertFalse(hasattr(res, "__dict__"))
        self.assertFalse(hasattr(res.matched[0], "__dict__"))

        bundle = build_trace_bundle('  File "src/app.py", line 1, in run\nValueError: x\n', [sc])
        self.assertFalse(hasattr(bundle, "__dict__"))
        self.assertFalse(hasattr(bundle.matched_files[0], "__dict__"))


if __name__ == "__main__":
    unittest.main()
