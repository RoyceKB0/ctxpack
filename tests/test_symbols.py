"""Tests for intra-file symbol indexing, call-graph resolution, and hybrid monolith slicing (`ctxpack.symbols`)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

from ctxpack.symbols import (
    BRACE_SYMBOL_LANGUAGES,
    SYMBOL_LANGUAGES,
    build_symbol_graph,
    format_symbol_list,
    rank_symbols_for_query,
    slice_file_symbols,
    slice_monolith_file,
    supports_symbol_slicing,
)


def _build_synthetic_python_monolith(function_count: int = 215) -> str:
    """Build a realistic ~4,000-line / 220-symbol single-file Python monolith with giant HTML string."""
    parts: list[str] = [
        '"""Single-file local companion HTTP monolith."""',
        "",
        "from __future__ import annotations",
        "import json",
        "from http.server import BaseHTTPRequestHandler",
        "",
        "POST_MAX_JSON_DEPTH = 32",
        'SPA_HTML = """\n' + ("<div class='card'>Monolith UI Widget</div>\n" * 1600) + '"""',
        "",
    ]
    for idx in range(function_count):
        parts.append(
            f"def worker_task_{idx}(items: list[int], weight: int = {idx + 1}) -> int:\n"
            f'    """Compute stage {idx} weighted aggregation over items."""\n'
            "    total = 0\n"
            "    for pos, val in enumerate(items):\n"
            "        step = (val + pos) * weight\n"
            "        total += step // 2 if step % 2 == 0 else step * 3 + 1\n"
            "    return total\n"
        )

    parts.append(
        '''
def _json_depth_ok(raw: str, max_depth: int = POST_MAX_JSON_DEPTH) -> bool:
    """Iteratively verify JSON nesting depth without recursion."""
    in_str = False
    esc = False
    depth = 0
    for ch in raw:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                return False
        elif ch in "}]":
            depth = max(0, depth - 1)
    return True


def _read_bounded_json_post(handler: BaseHTTPRequestHandler) -> dict[str, object]:
    """Read bounded HTTP POST JSON body and enforce iterative depth limit."""
    length = int(handler.headers.get("Content-Length", "0"))
    raw = handler.rfile.read(length).decode("utf-8")
    if not _json_depth_ok(raw, POST_MAX_JSON_DEPTH):
        raise ValueError("JSON nesting depth limit exceeded")
    parsed = json.loads(raw or "{}")
    if not isinstance(parsed, dict):
        raise ValueError("Expected JSON object")
    return parsed


class H(BaseHTTPRequestHandler):
    """HTTP request handler serving UI and JSON API routes."""

    def trusted(self) -> bool:
        """Verify request originates from trusted localhost origin."""
        host = self.headers.get("Host", "")
        return host.startswith("127.0.0.1")

    def do_GET(self) -> None:
        """Serve embedded single-page application HTML."""
        body = SPA_HTML.encode("utf-8")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        """Handle bounded JSON API POST mutations."""
        if not self.trusted():
            self.send_response(403)
            self.end_headers()
            return
        payload = _read_bounded_json_post(self)
        self.send_response(200 if payload is not None else 400)
        self.end_headers()
'''
    )
    return "\n".join(parts) + "\n"


class SymbolIndexerAndCallGraphTests(unittest.TestCase):
    def test_supports_symbol_slicing_languages(self) -> None:
        self.assertTrue(supports_symbol_slicing("Python"))
        for lang in ("TypeScript", "JavaScript", "C#", "Go", "Rust", "Java", "C++"):
            self.assertIn(lang, BRACE_SYMBOL_LANGUAGES)
            self.assertIn(lang, SYMBOL_LANGUAGES)
            self.assertTrue(supports_symbol_slicing(lang))
        self.assertFalse(supports_symbol_slicing("Markdown"))
        self.assertFalse(supports_symbol_slicing("JSON"))

    def test_python_ast_indexing_decorators_async_classes_and_call_graph(self) -> None:
        src = '''"""Service module."""

def low_level_parse(raw: str) -> dict:
    """Parse raw text."""
    return {"raw": raw}

async def fetch_remote(url: str) -> dict:
    """Async fetch."""
    return low_level_parse(url)

def shadowed_test(low_level_parse: object) -> str:
    # Local parameter shadows top-level low_level_parse; must NOT create call edge!
    return str(low_level_parse)

class ApiController:
    """REST controller."""

    @staticmethod
    def normalize_path(path: str) -> str:
        return path.strip("/")

    def dispatch(self, path: str) -> dict:
        clean = self.normalize_path(path)
        routes = {"/parse": low_level_parse}
        handler = routes.get(clean, low_level_parse)
        return handler(clean)
'''
        graph = build_symbol_graph(src, language="Python", file_path="service.py")
        qnames = [s.qualified_name for s in graph.symbols]
        self.assertEqual(
            qnames,
            [
                "low_level_parse",
                "fetch_remote",
                "shadowed_test",
                "ApiController",
                "ApiController.normalize_path",
                "ApiController.dispatch",
            ],
        )

        fetch_sym = graph.by_qualified_name["fetch_remote"]
        self.assertEqual(fetch_sym.kind, "async_function")
        self.assertEqual(fetch_sym.calls, ("low_level_parse",))

        shadow_sym = graph.by_qualified_name["shadowed_test"]
        self.assertEqual(shadow_sym.calls, ())

        norm_sym = graph.by_qualified_name["ApiController.normalize_path"]
        self.assertEqual(norm_sym.kind, "method")
        self.assertIn("@staticmethod", norm_sym.source)

        disp_sym = graph.by_qualified_name["ApiController.dispatch"]
        self.assertIn("ApiController.normalize_path", disp_sym.calls)
        self.assertIn("low_level_parse", disp_sym.calls)

        parse_sym = graph.by_qualified_name["low_level_parse"]
        self.assertEqual(
            parse_sym.called_by,
            ("ApiController.dispatch", "fetch_remote"),
        )

    def test_220_function_python_monolith_focus_and_bm25_query_within_8000_tokens(self) -> None:
        monolith = _build_synthetic_python_monolith(215)

        # 1. Explicit --focus do_POST --hops 1 --budget 8000
        focus_res = slice_file_symbols(
            monolith,
            targets=("do_POST",),
            hops=1,
            budget=8000,
            language="Python",
            file_path="monolith_app.py",
        )
        self.assertGreater(focus_res.original_tokens, 30_000)
        self.assertLessEqual(focus_res.rendered_tokens, 8000)
        self.assertLessEqual(focus_res.hybrid_tokens, 8000)
        self.assertGreater(focus_res.compression_ratio, 0.80)
        self.assertEqual(focus_res.focal_symbols, ("H.do_POST",))
        self.assertIn("_read_bounded_json_post", focus_res.neighbor_symbols)
        self.assertIn("H.trusted", focus_res.neighbor_symbols)

        # Focal method & 1-hop callees retain full implementation bodies
        self.assertIn("payload = _read_bounded_json_post(self)", focus_res.content)
        self.assertIn('length = int(handler.headers.get("Content-Length", "0"))', focus_res.content)
        # Giant 1,600-line SPA_HTML literal is collapsed rather than blowing the token budget
        self.assertNotIn("Monolith UI Widget</div>\n<div", focus_res.content)
        # Hundreds of unrelated worker functions are preserved as compact skeletons
        self.assertGreaterEqual(focus_res.skeleton_symbol_count, 180)
        self.assertIn("def worker_task_0(", focus_res.content)
        self.assertNotIn("total += step // 2", focus_res.content)

        # 2. Natural-language BM25 --query "do_POST json depth" --budget 8000
        query_res = slice_file_symbols(
            monolith,
            query="do_POST json depth",
            hops=1,
            budget=8000,
            language="Python",
            file_path="monolith_app.py",
        )
        self.assertLessEqual(query_res.rendered_tokens, 8000)
        self.assertTrue(
            {"_json_depth_ok", "_read_bounded_json_post", "H.do_POST"}
            & set(query_res.focal_symbols)
        )
        self.assertIn("JSON nesting depth limit exceeded", query_res.content)
        self.assertIn("in_str = False", query_res.content)

    def test_hops_zero_vs_two_and_call_directions(self) -> None:
        src = """
def step_c(v: int) -> int:
    return v * 10

def step_b(v: int) -> int:
    return step_c(v) + 1

def step_a(v: int) -> int:
    return step_b(v) + 2
"""
        h0 = slice_file_symbols(src, targets=["step_b"], hops=0)
        self.assertEqual(h0.full_symbol_count, 1)
        self.assertIn("return step_c(v) + 1", h0.content)
        self.assertNotIn("return v * 10", h0.content)
        self.assertNotIn("return step_b(v) + 2", h0.content)

        callees_only = slice_file_symbols(
            src, targets=["step_b"], hops=1, direction="callees"
        )
        self.assertIn("return v * 10", callees_only.content)
        self.assertNotIn("return step_b(v) + 2", callees_only.content)

        callers_only = slice_file_symbols(
            src, targets=["step_b"], hops=1, direction="callers"
        )
        self.assertIn("return step_b(v) + 2", callers_only.content)
        self.assertNotIn("return v * 10", callers_only.content)

        h2 = slice_file_symbols(src, targets=["step_a"], hops=2, direction="callees")
        self.assertEqual(h2.full_symbol_count, 3)
        self.assertIn("return v * 10", h2.content)

    def test_typescript_functions_arrow_functions_and_class_methods(self) -> None:
        ts_src = """import { Request, Response } from './types';

export const parseHeader = (raw: string): string => {
  const trimmed = raw.trim();
  return trimmed.toLowerCase();
};

export async function verifySignature(header: string): Promise<boolean> {
  const clean = parseHeader(header);
  return clean.startsWith('sig_');
}

export function unrelatedFormatter(items: string[]): string {
  return items.map((x) => x.toUpperCase()).join(', ');
}

export class WebhookRouter {
  /** Validate and route incoming webhook. */
  async handlePost(req: Request): Promise<boolean> {
    const ok = await verifySignature(req.signature);
    return ok && this.recordAudit(req.id);
  }

  private recordAudit(id: string): boolean {
    return id.length > 0;
  }

  handleHealth(): string {
    return 'ok';
  }
}
"""
        res = slice_file_symbols(
            ts_src,
            targets=["handlePost"],
            hops=1,
            language="TypeScript",
            file_path="router.ts",
        )
        self.assertEqual(res.focal_symbols, ("WebhookRouter.handlePost",))
        self.assertIn("verifySignature", res.neighbor_symbols)
        self.assertIn("WebhookRouter.recordAudit", res.neighbor_symbols)
        self.assertIn("const ok = await verifySignature(req.signature);", res.content)
        self.assertIn("return id.length > 0;", res.content)
        # 2-hop parseHeader and unrelated siblings remain compact skeletons
        self.assertNotIn("const trimmed = raw.trim();", res.content)
        self.assertNotIn("items.map", res.content)
        self.assertIn("handleHealth(): string { ... }", res.content)

    def test_csharp_namespace_class_and_implicit_this_calls(self) -> None:
        cs_src = """using System;
using System.Threading.Tasks;

namespace RateForge.Concurrency
{
    public sealed class AdaptiveLimiter
    {
        public async Task<bool> AcquireAsync(int rttMs)
        {
            double gradient = ComputeGradient(rttMs);
            return gradient >= 0.75;
        }

        private double ComputeGradient(int sampleRtt)
        {
            return sampleRtt <= 0 ? 1.0 : 10.0 / sampleRtt;
        }

        public void ResetMetrics()
        {
            Console.WriteLine("reset");
        }
    }
}
"""
        res = slice_file_symbols(
            cs_src,
            targets=["AcquireAsync"],
            hops=1,
            language="C#",
            file_path="AdaptiveLimiter.cs",
        )
        self.assertEqual(res.focal_symbols, ("AdaptiveLimiter.AcquireAsync",))
        self.assertIn("AdaptiveLimiter.ComputeGradient", res.neighbor_symbols)
        self.assertIn("double gradient = ComputeGradient(rttMs);", res.content)
        self.assertIn("return sampleRtt <= 0 ? 1.0 : 10.0 / sampleRtt;", res.content)
        self.assertNotIn('Console.WriteLine("reset")', res.content)
        self.assertIn("public void ResetMetrics() { ... }", res.content)

    def test_go_receiver_methods_and_top_level_functions(self) -> None:
        go_src = """package server

import "net/http"

type Gateway struct {
    maxBytes int
}

func decodePayload(raw []byte) bool {
    return len(raw) > 0
}

func (g *Gateway) ServePOST(w http.ResponseWriter, body []byte) {
    if decodePayload(body) {
        w.WriteHeader(200)
    }
}

func (g *Gateway) ServeGET(w http.ResponseWriter) {
    w.WriteHeader(204)
}
"""
        graph = build_symbol_graph(go_src, language="Go", file_path="gateway.go")
        self.assertIn("Gateway.ServePOST", graph.by_qualified_name)
        self.assertEqual(
            graph.by_qualified_name["Gateway.ServePOST"].calls, ("decodePayload",)
        )

        res = slice_file_symbols(
            go_src,
            targets=["Gateway.ServePOST"],
            hops=1,
            language="Go",
            file_path="gateway.go",
        )
        self.assertIn("if decodePayload(body)", res.content)
        self.assertIn("return len(raw) > 0", res.content)
        self.assertNotIn("w.WriteHeader(204)", res.content)

    def test_rust_impl_methods_and_raw_string_brace_immunity(self) -> None:
        rs_src = '''use std::collections::HashMap;

pub struct FrameParser {
    max_depth: usize,
}

pub fn check_depth(input: &str, limit: usize) -> bool {
    let pattern = r#"raw { unbalanced {{{ brace string"#;
    input.len() < limit && !pattern.is_empty()
}

impl FrameParser {
    pub fn parse_frame(&self, payload: &str) -> bool {
        self.precheck(payload) && check_depth(payload, self.max_depth)
    }

    fn precheck(&self, payload: &str) -> bool {
        !payload.is_empty()
    }

    pub fn stats(&self) -> HashMap<String, usize> {
        HashMap::new()
    }
}
'''
        res = slice_file_symbols(
            rs_src,
            targets=["parse_frame"],
            hops=1,
            language="Rust",
            file_path="parser.rs",
        )
        self.assertEqual(res.focal_symbols, ("FrameParser.parse_frame",))
        self.assertIn("check_depth", res.neighbor_symbols)
        self.assertIn("FrameParser.precheck", res.neighbor_symbols)
        self.assertIn("raw { unbalanced {{{ brace string", res.content)
        self.assertNotIn("HashMap::new()", res.content)

    def test_wildcard_targets_qualified_suffix_and_unknown_target_errors(self) -> None:
        src = """
def parse_json(s: str) -> str:
    return s

def parse_yaml(s: str) -> str:
    return s

def dump_text(s: str) -> str:
    return s
"""
        res = slice_file_symbols(src, targets=["app.py::parse_*"], hops=0)
        self.assertEqual(res.focal_symbols, ("parse_json", "parse_yaml"))
        self.assertEqual(res.full_symbol_count, 2)
        self.assertEqual(res.skeleton_symbol_count, 1)

        with self.assertRaises(ValueError):
            slice_file_symbols(src, targets=["nonexistent_symbol_xyz"])

    def test_xml_and_json_output_formats_and_secret_redaction(self) -> None:
        secret = "sk" + "-proj-" + ("A9b8C7d6E5f4" * 4)
        src = f'''
API_TOKEN = "{secret}"

def send_authenticated(msg: str) -> str:
    bearer = "{secret}"
    return f"{{bearer}}:{{msg}}"

def other_helper(x: int) -> int:
    return x + 1
'''
        xml_res = slice_file_symbols(
            src,
            targets=["send_authenticated"],
            output_format="xml",
            redact=True,
        )
        self.assertEqual(xml_res.redaction_count, 2)
        self.assertNotIn(secret, xml_res.content)
        self.assertNotIn(secret, xml_res.rendered)
        root_el = ET.fromstring(xml_res.rendered)
        self.assertEqual(root_el.tag, "hybrid_file")

        json_res = slice_file_symbols(
            src,
            targets=["send_authenticated"],
            output_format="json",
            redact=True,
        )
        parsed = json.loads(json_res.rendered)
        self.assertEqual(parsed["mode"], "hybrid")
        self.assertEqual(parsed["metadata"]["redactions"], 2)
        self.assertNotIn(secret, parsed["content"])

        raw_res = slice_file_symbols(
            src,
            targets=["send_authenticated"],
            redact=False,
        )
        self.assertEqual(raw_res.redaction_count, 0)
        self.assertIn(secret, raw_res.content)

    def test_ultra_tight_budget_convergence_across_all_tiers(self) -> None:
        monolith = _build_synthetic_python_monolith(40)
        for tight_budget in (1200, 350, 90):
            for fmt in ("markdown", "xml", "json"):
                res = slice_file_symbols(
                    monolith,
                    targets=["do_POST"],
                    hops=1,
                    budget=tight_budget,
                    output_format=fmt,  # type: ignore[arg-type]
                )
                self.assertLessEqual(
                    res.rendered_tokens,
                    tight_budget,
                    f"Exceeded budget={tight_budget} in format={fmt}: got {res.rendered_tokens}",
                )

    def test_mermaid_graph_symbol_list_and_disk_monolith_slicer(self) -> None:
        src = """
def validate(x: int) -> bool:
    return x > 0

def process(x: int) -> int:
    return x * 2 if validate(x) else 0
"""
        graph = build_symbol_graph(src, file_path="demo.py")
        mmd = graph.render_mermaid(focus=["process"])
        self.assertIn("flowchart LR", mmd)
        self.assertIn("-->", mmd)

        txt_list = format_symbol_list(graph, as_json=False)
        self.assertIn("Symbol Index: demo.py", txt_list)
        self.assertIn("calls: validate", txt_list)

        json_list = json.loads(format_symbol_list(graph, as_json=True))
        self.assertEqual(json_list["total_symbols"], 2)

        hits = rank_symbols_for_query(graph, "validate positive")
        self.assertEqual(hits[0].qualified_name, "validate")

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            fp = td / "demo.py"
            fp.write_text(src, encoding="utf-8")
            disk_res = slice_monolith_file(fp, targets=["process"], hops=1)
            self.assertEqual(disk_res.full_symbol_count, 2)

            with self.assertRaises(FileNotFoundError):
                slice_monolith_file(td / "missing.py")
            with self.assertRaises(ValueError):
                slice_monolith_file(td)

    def test_validation_errors_and_syntax_error_graceful_fallback(self) -> None:
        with self.assertRaises(ValueError):
            slice_file_symbols("def a(): pass\n", hops=-1)
        with self.assertRaises(ValueError):
            slice_file_symbols("def a(): pass\n", budget=0)
        with self.assertRaises(ValueError):
            slice_file_symbols("def a(): pass\n", budget=True)  # type: ignore[arg-type]

        broken_py = "def incomplete_syntax(:\n    x = 1\n"
        fallback = slice_file_symbols(broken_py, budget=120, file_path="broken.py")
        self.assertLessEqual(fallback.rendered_tokens, 120)
        self.assertEqual(fallback.total_symbol_count, 0)

    def test_symbol_node_properties_and_serialization(self) -> None:
        src = "def alpha(x: int) -> int:\n    return x + 1\n"
        graph = build_symbol_graph(src, file_path="a.py")
        sym = graph.symbols[0]
        self.assertEqual(sym.line_span, 2)
        d = sym.to_dict()
        self.assertEqual(d["name"], "alpha")
        self.assertEqual(d["qualified_name"], "alpha")
        self.assertEqual(d["kind"], "function")

    def test_hybrid_result_metrics_and_entry_serialization(self) -> None:
        src = _build_synthetic_python_monolith(12)
        res = slice_file_symbols(src, targets=["do_POST"], hops=1)
        self.assertGreater(res.saved_tokens, 0)
        self.assertGreater(res.compression_ratio, 0.25)
        entry_dicts = [e.to_dict() for e in res.symbol_entries]
        self.assertTrue(any(d["mode"] == "full" for d in entry_dicts))
        self.assertTrue(any(d["mode"] == "skeleton" for d in entry_dicts))

    def test_whole_class_focus_expands_all_class_methods(self) -> None:
        src = """
class Engine:
    def start(self) -> str:
        return "started"

    def stop(self) -> str:
        return "stopped"

def unrelated() -> int:
    return 42
"""
        res = slice_file_symbols(src, targets=["Engine"], hops=0)
        self.assertIn("Engine.start", res.focal_symbols)
        self.assertIn("Engine.stop", res.focal_symbols)
        self.assertIn('return "started"', res.content)
        self.assertIn('return "stopped"', res.content)
        self.assertNotIn("return 42", res.content)

    def test_case_insensitive_target_resolution_fallback(self) -> None:
        src = """
def ComputeChecksum(data: bytes) -> int:
    return len(data)

def OtherFn() -> int:
    return 0
"""
        res = slice_file_symbols(src, targets=["computechecksum"], hops=0)
        self.assertEqual(res.focal_symbols, ("ComputeChecksum",))
        self.assertIn("return len(data)", res.content)

    def test_python_super_method_call_resolution(self) -> None:
        src = """
class BaseHandler:
    def prepare(self) -> int:
        return 7

class ChildHandler(BaseHandler):
    def execute(self) -> int:
        return super().prepare() + 1
"""
        res = slice_file_symbols(src, targets=["ChildHandler.execute"], hops=1)
        self.assertIn("BaseHandler.prepare", res.neighbor_symbols)
        self.assertIn("return 7", res.content)

    def test_default_entrypoint_selection_when_no_focus_or_query(self) -> None:
        src = """
def helper_one(x: int) -> int:
    return x * 2

def main() -> int:
    return helper_one(21)

def unused_tail(z: int) -> int:
    return z - 1
"""
        res = slice_file_symbols(src, hops=1)
        self.assertEqual(res.focal_symbols, ("main",))
        self.assertEqual(res.neighbor_symbols, ("helper_one",))
        self.assertIn("return helper_one(21)", res.content)
        self.assertIn("return x * 2", res.content)
        self.assertNotIn("return z - 1", res.content)

    def test_zero_bm25_hit_query_falls_back_cleanly(self) -> None:
        src = """
def run(x: int) -> int:
    return x + 5

def extra(y: int) -> int:
    return y + 9
"""
        res = slice_file_symbols(src, query="zzzz_unmatched_quantum_term", hops=0)
        self.assertEqual(res.focal_symbols, ("run",))
        self.assertIn("return x + 5", res.content)

    def test_brace_comments_and_strings_do_not_create_false_call_edges(self) -> None:
        js_src = """
function decoyTarget() {
  return 999;
}

function activeEntry() {
  // decoyTarget() in line comment
  /* decoyTarget() in block comment */
  const label = "decoyTarget() in string literal";
  return label.length;
}
"""
        graph = build_symbol_graph(js_src, language="JavaScript", file_path="app.js")
        self.assertEqual(graph.by_qualified_name["activeEntry"].calls, ())

    def test_java_and_cpp_brace_symbol_slicing(self) -> None:
        java_src = """package demo;

public class OrderService {
    public int submitOrder(int qty) {
        return validateQty(qty) ? qty * 10 : 0;
    }

    private boolean validateQty(int qty) {
        return qty > 0;
    }

    public void archiveOldOrders() {
        System.out.println("archiving");
    }
}
"""
        java_res = slice_file_symbols(
            java_src, targets=["submitOrder"], hops=1, language="Java", file_path="OrderService.java"
        )
        self.assertIn("OrderService.validateQty", java_res.neighbor_symbols)
        self.assertNotIn('System.out.println("archiving")', java_res.content)

        cpp_src = """#include <string>

int clampValue(int v) {
    return v < 0 ? 0 : v;
}

int computeScore(int raw) {
    return clampValue(raw) * 2;
}

int unusedHelper(int x) {
    return x + 42;
}
"""
        cpp_res = slice_file_symbols(
            cpp_src, targets=["computeScore"], hops=1, language="C++", file_path="score.cpp"
        )
        self.assertIn("clampValue", cpp_res.neighbor_symbols)
        self.assertIn("return v < 0 ? 0 : v;", cpp_res.content)
        self.assertNotIn("return x + 42;", cpp_res.content)

    def test_csharp_verbatim_string_with_escaped_quotes_and_braces(self) -> None:
        cs_src = '''
public class Parser {
    public string Run() {
        string tpl = @"hello ""{{world}}"" {";
        return Normalize(tpl);
    }

    private string Normalize(string s) {
        return s.Trim();
    }
}
'''
        res = slice_file_symbols(cs_src, targets=["Run"], hops=1, language="C#", file_path="P.cs")
        self.assertIn("Parser.Normalize", res.neighbor_symbols)
        self.assertIn("return s.Trim();", res.content)

    def test_markdown_dynamic_backtick_fencing_on_triple_backticks_in_source(self) -> None:
        src = 'def render_md() -> str:\n    return "```python\\nprint(1)\\n```"\n'
        res = slice_file_symbols(src, targets=["render_md"], output_format="markdown")
        self.assertIn("````python", res.rendered)

    def test_mermaid_empty_graph_and_invalid_max_nodes(self) -> None:
        empty_graph = build_symbol_graph("# Just markdown\n", language="Markdown", file_path="a.md")
        self.assertIn("No symbols indexed", empty_graph.render_mermaid())
        with self.assertRaises(ValueError):
            empty_graph.render_mermaid(max_nodes=0)

    def test_unsupported_language_without_targets_graceful_slice(self) -> None:
        md = "# Architecture\n\nParagraph one.\n\nParagraph two.\n"
        res = slice_file_symbols(md, language="Markdown", file_path="ARCH.md", budget=80)
        self.assertLessEqual(res.rendered_tokens, 80)
        self.assertEqual(res.language, "Markdown")

    def test_unsupported_direction_and_format_raise_value_error(self) -> None:
        with self.assertRaises(ValueError):
            slice_file_symbols("def a(): pass\n", direction="sideways")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            slice_file_symbols("def a(): pass\n", output_format="yaml")  # type: ignore[arg-type]

    def test_large_module_constants_and_type_checking_guard_preserved_compactly(self) -> None:
        src = """from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

SMALL_LIMIT: int = 64
HUGE_TABLE: dict[str, str] = {
""" + "\n".join(f'    "key_{i}": "value_{i}_" * 8,' for i in range(40)) + """
}

def check_limit(n: int) -> bool:
    return n <= SMALL_LIMIT
"""
        res = slice_file_symbols(src, targets=["check_limit"], hops=0)
        self.assertIn("if TYPE_CHECKING:", res.content)
        self.assertIn("SMALL_LIMIT: int = 64", res.content)
        self.assertIn("HUGE_TABLE: dict[str, str] = ...", res.content)
        self.assertNotIn('"key_35"', res.content)

    def test_javascript_iife_wrapper_unwraps_inner_functions_and_zero_symbol_tiny_budgets(self) -> None:
        iife_js = '''"use strict";
(function initModule(globalScope) {
  function helperCalc(x) {
    return x * 2;
  }

  function runPipeline(v) {
    return helperCalc(v) + 1;
  }

  function unrelatedUi() {
    return "ui";
  }

  globalScope.App = { runPipeline };
})(typeof globalThis !== "undefined" ? globalThis : window);
'''
        res = slice_file_symbols(
            iife_js,
            targets=["runPipeline"],
            hops=1,
            language="JavaScript",
            file_path="app.js",
        )
        self.assertEqual(res.focal_symbols, ("runPipeline",))
        self.assertEqual(res.neighbor_symbols, ("helperCalc",))
        self.assertIn("return x * 2;", res.content)
        self.assertNotIn('return "ui";', res.content)

        # Zero-symbol long first-line file must terminate cleanly at tiny budgets (32..96)
        css_blob = "/* " + ("header-style-token " * 30) + "*/\n" + (".card { color: #fff; }\n" * 80)
        for b in (96, 64, 40):
            fb = slice_file_symbols(css_blob, language="CSS", file_path="styles.css", budget=b)
            self.assertLessEqual(fb.rendered_tokens, b)


if __name__ == "__main__":
    unittest.main()
