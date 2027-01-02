"""Tests for the zero-dependency ctxpack MCP JSON-RPC 2.0 stdio server (v1.2.0)."""

from __future__ import annotations

import io
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from typing import Any

from ctxpack import __version__
from ctxpack.mcp_server import (
    DEFAULT_MAX_BUDGET_CAP,
    DEFAULT_MAX_FRAME_BYTES,
    DEFAULT_MAX_JSON_DEPTH,
    DEFAULT_MAX_TOOL_OUTPUT_CHARS,
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    PROTOCOL_VERSION,
    CtxpackMcpServer,
    McpJsonLimits,
    serve_stdio,
)
from ctxpack.redactor import audit_files_for_secrets
from ctxpack.scanner import scan_repository

_VALID_SCHEMA_TYPES: frozenset[str] = frozenset(
    {"object", "string", "number", "integer", "boolean", "array", "null"}
)
_TOOL_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")

_EXPECTED_EIGHT_TOOLS = [
    "ctxpack_tree",
    "ctxpack_bundle",
    "ctxpack_skeleton",
    "ctxpack_search",
    "ctxpack_audit_secrets",
    "ctxpack_slice",
    "ctxpack_trace",
    "ctxpack_diff",
    "ctxpack_delta",
    "ctxpack_symbols",
]


def _dyn(*parts: str) -> str:
    """Assemble synthetic secret test tokens at runtime so source contains zero literals."""
    return "".join(parts)


def _encode_content_length_frame(
    payload: dict[str, Any] | str | bytes,
    *,
    extra_headers: tuple[str, ...] = (),
) -> bytes:
    if isinstance(payload, bytes):
        body = payload
    elif isinstance(payload, str):
        body = payload.encode("utf-8")
    else:
        body = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
    header_lines = [f"Content-Length: {len(body)}", *extra_headers]
    header_blob = ("\r\n".join(header_lines) + "\r\n\r\n").encode("ascii")
    return header_blob + body


def _decode_content_length_frames(raw_output: bytes) -> list[dict[str, Any]]:
    stream = io.BytesIO(raw_output)
    decoded: list[dict[str, Any]] = []
    while True:
        first = stream.readline()
        if not first:
            break
        if not first.strip():
            continue
        headers: dict[str, str] = {}
        cur = first
        while cur and cur.strip():
            key, _, val = cur.decode("ascii").partition(":")
            headers[key.strip().lower()] = val.strip()
            cur = stream.readline()
        length = int(headers["content-length"])
        body = stream.read(length)
        if len(body) != length:
            raise AssertionError(f"Expected {length} body bytes, got {len(body)}")
        decoded.append(json.loads(body.decode("utf-8")))
    return decoded


class CtxpackMcpServerTests(unittest.TestCase):
    """Comprehensive protocol, schema, limits, sandbox, redaction, and framing tests."""

    def _populate_sample_workspace(self, root: Path) -> dict[str, str]:
        openai_key = _dyn("sk", "-proj-", "AbCdEfGh" * 4)
        aws_key = _dyn("AK", "IA", "9Z8Y" * 4)
        gh_pat = _dyn("gh", "p_", "QwErTy12" * 5)

        (root / "README.md").write_text(
            "# Sample Workspace\n\nModular context engineering demo.\n",
            encoding="utf-8",
        )
        (root / "src").mkdir(parents=True, exist_ok=True)
        (root / "src" / "engine.py").write_text(
            '"""Core computation engine."""\n\n'
            "from __future__ import annotations\n\n\n"
            "class ContextEngine:\n"
            '    """Ranks and packs workspace modules."""\n\n'
            "    def compute_score(self, weights: list[int], scale: int = 3) -> int:\n"
            '        """Compute weighted score across items."""\n'
            "        total = 0\n"
            "        for idx, item in enumerate(weights):\n"
            "            if item > 0:\n"
            "                total += (item + idx) * scale\n"
            "            else:\n"
            "                total -= scale\n"
            "        return total\n\n"
            "    def reset_cache(self) -> None:\n"
            '        """Clear internal state."""\n'
            "        state = [x * 2 for x in range(16)]\n"
            "        if not state:\n"
            "            raise RuntimeError('unreachable')\n",
            encoding="utf-8",
        )
        (root / "src" / "service.py").write_text(
            '"""High-level orchestration service importing engine."""\n\n'
            "from __future__ import annotations\n\n"
            "from engine import ContextEngine\n\n\n"
            "def run_pipeline(items: list[int], divisor: int) -> int:\n"
            "    eng = ContextEngine()\n"
            "    raw = eng.compute_score(items)\n"
            "    return raw // divisor\n",
            encoding="utf-8",
        )
        (root / "src" / "unrelated.py").write_text(
            '"""Standalone utility with zero dependency edges."""\n\n'
            "def format_banner(title: str) -> str:\n"
            "    return f'=== {title} ==='\n",
            encoding="utf-8",
        )
        (root / "src" / "client.ts").write_text(
            "export interface RpcRequest {\n"
            "  id: number;\n"
            "  method: string;\n"
            "}\n\n"
            "export function sendRpc(req: RpcRequest): string {\n"
            "  const encoded = JSON.stringify(req);\n"
            "  return encoded.trim();\n"
            "}\n",
            encoding="utf-8",
        )
        (root / "src" / "credentials.py").write_text(
            "# Auth configuration\n"
            "def build_headers() -> dict[str, str]:\n"
            f'    api_token = "{openai_key}"\n'
            f'    backup_aws = "{aws_key}"\n'
            '    return {"Authorization": f"Bearer {api_token}", "X-Aws": backup_aws}\n',
            encoding="utf-8",
        )
        (root / ".env").write_text(
            f"GITHUB_ACCESS_TOKEN={gh_pat}\nSAFE_PORT=8080\n",
            encoding="utf-8",
        )
        return {
            "openai_key": openai_key,
            "aws_key": aws_key,
            "gh_pat": gh_pat,
        }

    # ------------------------------------------------------------------
    # 1. Handshake, protocol negotiation, notifications, ping
    # ------------------------------------------------------------------

    def test_initialize_default_and_echoed_protocol_versions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = CtxpackMcpServer(tmp)

            resp_default = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": PROTOCOL_VERSION},
                }
            )
            assert isinstance(resp_default, dict)
            result = resp_default["result"]
            self.assertEqual(result["protocolVersion"], "2024-11-05")
            self.assertEqual(
                result["capabilities"],
                {"tools": {}, "resources": {}, "prompts": {}},
            )
            self.assertEqual(
                result["serverInfo"],
                {"name": "ctxpack", "version": __version__},
            )
            self.assertTrue(server.initialized)

            resp_2025 = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26"},
                }
            )
            assert isinstance(resp_2025, dict)
            self.assertEqual(resp_2025["result"]["protocolVersion"], "2025-03-26")

            resp_fallback = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "initialize",
                    "params": {"protocolVersion": "1999-01-01"},
                }
            )
            assert isinstance(resp_fallback, dict)
            self.assertEqual(resp_fallback["result"]["protocolVersion"], PROTOCOL_VERSION)

    def test_initialize_without_params_uses_default_protocol_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = CtxpackMcpServer(tmp)
            resp = server.handle_message({"jsonrpc": "2.0", "id": 99, "method": "initialize"})
            assert isinstance(resp, dict)
            self.assertEqual(resp["result"]["protocolVersion"], PROTOCOL_VERSION)

    def test_notifications_produce_complete_silence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = CtxpackMcpServer(tmp)
            self.assertIsNone(
                server.handle_message(
                    {"jsonrpc": "2.0", "method": "notifications/initialized"}
                )
            )
            self.assertIsNone(
                server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/cancelled",
                        "params": {"requestId": 99},
                    }
                )
            )
            self.assertIsNone(
                server.handle_message({"jsonrpc": "2.0", "method": "ping"})
            )

    def test_ping_returns_empty_result_object(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = CtxpackMcpServer(tmp)
            resp = server.handle_message({"jsonrpc": "2.0", "id": "p-1", "method": "ping"})
            self.assertEqual(resp, {"jsonrpc": "2.0", "id": "p-1", "result": {}})

    # ------------------------------------------------------------------
    # 2. Strict JSON Schema audit across all 8 tools
    # ------------------------------------------------------------------

    def test_tools_list_exposes_eight_strictly_typed_schemas(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = CtxpackMcpServer(tmp)
            resp = server.handle_message({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
            assert isinstance(resp, dict)
            tools = resp["result"]["tools"]
            self.assertEqual(len(tools), 10)
            self.assertEqual([t["name"] for t in tools], _EXPECTED_EIGHT_TOOLS)

            for tool in tools:
                name = tool["name"]
                self.assertRegex(name, _TOOL_NAME_RE)
                self.assertIsInstance(tool.get("description"), str)
                self.assertTrue(tool["description"].strip(), f"Empty description on {name}")

                schema = tool["inputSchema"]
                self.assertEqual(schema.get("type"), "object", f"Root type!=object on {name}")
                self.assertIs(
                    schema.get("additionalProperties"),
                    False,
                    f"additionalProperties must be False on {name}",
                )

                props = schema.get("properties")
                self.assertIsInstance(props, dict)
                self.assertGreater(len(props), 0)

                required = schema.get("required", [])
                self.assertIsInstance(required, list)
                self.assertEqual(len(required), len(set(required)))
                for req_key in required:
                    self.assertIsInstance(req_key, str)
                    self.assertIn(
                        req_key,
                        props,
                        f"Orphan required key '{req_key}' missing from properties on {name}",
                    )

                for prop_name, prop_schema in props.items():
                    self.assertIsInstance(prop_schema, dict)
                    prop_type = prop_schema.get("type")
                    self.assertIn(
                        prop_type,
                        _VALID_SCHEMA_TYPES,
                        f"Invalid type {prop_type!r} on {name}.{prop_name}",
                    )
                    desc = prop_schema.get("description")
                    self.assertIsInstance(desc, str)
                    self.assertTrue(
                        desc.strip(),
                        f"Missing description on {name}.{prop_name}",
                    )
                    if prop_type == "array":
                        items = prop_schema.get("items")
                        self.assertIsInstance(
                            items,
                            dict,
                            f"Array property {name}.{prop_name} missing items schema",
                        )
                        self.assertIn(items.get("type"), _VALID_SCHEMA_TYPES)

    def test_tools_list_returns_fresh_copy_safe_from_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = CtxpackMcpServer(tmp)
            first = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            assert isinstance(first, dict)
            first["result"]["tools"][0]["name"] = "mutated_name"

            second = server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            assert isinstance(second, dict)
            self.assertEqual(second["result"]["tools"][0]["name"], "ctxpack_tree")

    # ------------------------------------------------------------------
    # 3. McpJsonLimits: 4MB frame cap, 32-depth guard, budget & output caps
    # ------------------------------------------------------------------

    def test_mcp_json_limits_defaults_and_validation(self) -> None:
        defaults = McpJsonLimits()
        self.assertEqual(defaults.max_frame_bytes, DEFAULT_MAX_FRAME_BYTES)
        self.assertEqual(defaults.max_frame_bytes, 4_194_304)
        self.assertEqual(defaults.max_json_depth, DEFAULT_MAX_JSON_DEPTH)
        self.assertEqual(defaults.max_json_depth, 32)
        self.assertEqual(defaults.max_budget_cap, DEFAULT_MAX_BUDGET_CAP)
        self.assertEqual(defaults.max_budget_cap, 2_000_000)
        self.assertEqual(defaults.max_tool_output_chars, DEFAULT_MAX_TOOL_OUTPUT_CHARS)
        self.assertEqual(defaults.max_tool_output_chars, 400_000)

        for bad_kwargs in (
            {"max_frame_bytes": 0},
            {"max_frame_bytes": -10},
            {"max_frame_bytes": True},
            {"max_json_depth": 0},
            {"max_budget_cap": 0},
            {"max_tool_output_chars": -1},
        ):
            with self.assertRaises(ValueError):
                McpJsonLimits(**bad_kwargs)  # type: ignore[arg-type]

    def test_deep_1000_and_5000_json_array_bomb_rejected_without_recursion_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = CtxpackMcpServer(tmp)

            for depth in (33, 1000, 5000):
                bomb_str = ("[" * depth) + ("]" * depth)
                resp = server.handle_message(bomb_str)
                assert isinstance(resp, dict)
                self.assertEqual(resp["error"]["code"], INVALID_REQUEST)
                self.assertIn("max_json_depth", resp["error"]["message"])

                resp_bytes = server.handle_message(bomb_str.encode("utf-8"))
                assert isinstance(resp_bytes, dict)
                self.assertEqual(resp_bytes["error"]["code"], INVALID_REQUEST)

    def test_deep_1000_nested_json_object_bomb_rejected_in_stdio_and_handle_message(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            nested_params = ('{"a":' * 1000) + "1" + ("}" * 1000)
            raw_msg = (
                f'{{"jsonrpc":"2.0","id":9,"method":"ping","params":{nested_params}}}\n'
            ).encode("utf-8")

            stdin = io.BytesIO(raw_msg + b'{"jsonrpc":"2.0","id":10,"method":"ping"}\n')
            stdout = io.BytesIO()
            self.assertEqual(serve_stdio(tmp, stdin=stdin, stdout=stdout), 0)

            lines = [
                json.loads(ln)
                for ln in stdout.getvalue().decode("utf-8").splitlines()
                if ln.strip()
            ]
            self.assertEqual(len(lines), 2)
            self.assertEqual(lines[0]["error"]["code"], INVALID_REQUEST)
            self.assertEqual(lines[1], {"jsonrpc": "2.0", "id": 10, "result": {}})

    def test_deep_pre_parsed_python_dict_rejected_iteratively_without_recursion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = CtxpackMcpServer(tmp)
            # Construct 500-deep dict iteratively so Python itself never recurses
            root_params: dict[str, Any] = {}
            cursor = root_params
            for _ in range(500):
                nxt: dict[str, Any] = {}
                cursor["child"] = nxt
                cursor = nxt

            msg = {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "ping",
                "params": root_params,
            }
            resp = server.handle_message(msg)
            assert isinstance(resp, dict)
            self.assertEqual(resp["error"]["code"], INVALID_REQUEST)

    def test_brackets_inside_json_strings_do_not_trigger_false_depth_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._populate_sample_workspace(root)
            server = CtxpackMcpServer(root)

            # 300 literal '[' characters inside a valid JSON string argument (depth is only 3)
            safe_msg = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_search",
                        "arguments": {
                            "pattern": r"\"[[[[" + ("[" * 300),
                            "is_regex": False,
                        },
                    },
                }
            )
            resp = server.handle_message(safe_msg)
            assert isinstance(resp, dict)
            self.assertIn("result", resp)
            self.assertFalse(resp["result"]["isError"])

    def test_oversized_multi_gb_content_length_header_rejected_without_allocation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            huge_header = b"Content-Length: 999999999999\r\n\r\n"
            valid_ping = _encode_content_length_frame(
                {"jsonrpc": "2.0", "id": 2, "method": "ping"}
            )
            stdin = io.BytesIO(huge_header + valid_ping)
            stdout = io.BytesIO()

            self.assertEqual(serve_stdio(tmp, stdin=stdin, stdout=stdout), 0)
            responses = _decode_content_length_frames(stdout.getvalue())
            self.assertEqual(len(responses), 2)
            self.assertEqual(responses[0]["error"]["code"], INVALID_REQUEST)
            self.assertIn("max_frame_bytes", responses[0]["error"]["message"])
            self.assertEqual(responses[1], {"jsonrpc": "2.0", "id": 2, "result": {}})

    def test_negative_content_length_and_oversized_body_recovery_in_stdio(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tight_limits = McpJsonLimits(max_frame_bytes=256)
            neg_frame = b"Content-Length: -42\r\n\r\n"
            oversized_frame = _encode_content_length_frame(
                {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"pad": "X" * 600}}
            )
            valid_frame = _encode_content_length_frame(
                {"jsonrpc": "2.0", "id": 3, "method": "ping"}
            )
            stdin = io.BytesIO(neg_frame + oversized_frame + valid_frame)
            stdout = io.BytesIO()

            self.assertEqual(
                serve_stdio(tmp, stdin=stdin, stdout=stdout, limits=tight_limits),
                0,
            )
            responses = _decode_content_length_frames(stdout.getvalue())
            self.assertEqual(len(responses), 3)
            self.assertEqual(responses[0]["error"]["code"], INVALID_REQUEST)
            self.assertEqual(responses[1]["error"]["code"], INVALID_REQUEST)
            self.assertEqual(responses[2], {"jsonrpc": "2.0", "id": 3, "result": {}})

    def test_oversized_newline_frame_and_handle_message_frame_size_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tight_limits = McpJsonLimits(max_frame_bytes=200)
            server = CtxpackMcpServer(tmp, limits=tight_limits)

            big_str = '{"jsonrpc":"2.0","id":1,"method":"ping","pad":"' + ("Z" * 400) + '"}'
            direct_resp = server.handle_message(big_str)
            assert isinstance(direct_resp, dict)
            self.assertEqual(direct_resp["error"]["code"], INVALID_REQUEST)

            direct_bytes_resp = server.handle_message(big_str.encode("utf-8"))
            assert isinstance(direct_bytes_resp, dict)
            self.assertEqual(direct_bytes_resp["error"]["code"], INVALID_REQUEST)

            stream_in = io.BytesIO(
                big_str.encode("utf-8")
                + b"\n"
                + b'{"jsonrpc":"2.0","id":5,"method":"ping"}\n'
            )
            stream_out = io.BytesIO()
            self.assertEqual(
                serve_stdio(tmp, stdin=stream_in, stdout=stream_out, limits=tight_limits),
                0,
            )
            lines = [
                json.loads(ln)
                for ln in stream_out.getvalue().decode("utf-8").splitlines()
                if ln.strip()
            ]
            self.assertEqual(len(lines), 2)
            self.assertEqual(lines[0]["error"]["code"], INVALID_REQUEST)
            self.assertEqual(lines[1], {"jsonrpc": "2.0", "id": 5, "result": {}})

    def test_max_budget_cap_and_max_tool_output_chars_truncation_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._populate_sample_workspace(root)
            capped_server = CtxpackMcpServer(
                root,
                limits=McpJsonLimits(max_budget_cap=10_000, max_tool_output_chars=180),
            )

            # Budget above max_budget_cap -> MCP isError=True across budget-accepting tools
            for tool_name, extra in (
                ("ctxpack_bundle", {}),
                ("ctxpack_slice", {"targets": ["src/service.py"]}),
                ("ctxpack_trace", {"trace_text": '  File "src/service.py", line 8\nValueError'}),
                ("ctxpack_diff", {"diff_text": "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-a\n+b\n"}),
            ):
                resp = capped_server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 90,
                        "method": "tools/call",
                        "params": {
                            "name": tool_name,
                            "arguments": {"budget": 25_000, **extra},
                        },
                    }
                )
                assert isinstance(resp, dict)
                self.assertTrue(
                    resp["result"]["isError"],
                    f"Expected max_budget_cap error on {tool_name}",
                )

            # Output larger than 180 chars is truncated cleanly within cap
            bundle_resp = capped_server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 91,
                    "method": "tools/call",
                    "params": {"name": "ctxpack_bundle", "arguments": {}},
                }
            )
            assert isinstance(bundle_resp, dict)
            out_text = bundle_resp["result"]["content"][0]["text"]
            self.assertLessEqual(len(out_text), 180)
            self.assertIn("[ctxpack-mcp: output truncated", out_text)

    # ------------------------------------------------------------------
    # 4. Live tool calls: original 5 tools
    # ------------------------------------------------------------------

    def test_tool_ctxpack_tree_profiles_workspace_and_subpath(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._populate_sample_workspace(root)
            server = CtxpackMcpServer(root)

            resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 20,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_tree",
                        "arguments": {"top": 2, "include": ["src/**"]},
                    },
                }
            )
            assert isinstance(resp, dict)
            tool_res = resp["result"]
            self.assertFalse(tool_res["isError"])
            data = json.loads(tool_res["content"][0]["text"])
            self.assertEqual(data["total_files"], 5)
            self.assertGreater(data["total_tokens"], 0)
            self.assertEqual(len(data["top_files"]), 2)
            langs = {entry["language"] for entry in data["per_language"]}
            self.assertIn("Python", langs)
            self.assertIn("TypeScript", langs)

    def test_tool_ctxpack_bundle_formats_budget_and_secret_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secrets = self._populate_sample_workspace(root)
            server = CtxpackMcpServer(root)

            md_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 21,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_bundle",
                        "arguments": {
                            "budget": 900,
                            "auto_skeleton": True,
                            "output_format": "markdown",
                        },
                    },
                }
            )
            assert isinstance(md_resp, dict)
            md_res = md_resp["result"]
            self.assertFalse(md_res["isError"])
            md_text = md_res["content"][0]["text"]
            self.assertIn("# Context Bundle:", md_text)
            for raw_secret in secrets.values():
                self.assertNotIn(raw_secret, md_text)
            self.assertIn("[REDACTED:", md_text)

            json_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 22,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_bundle",
                        "arguments": {
                            "subpath": "src",
                            "skeleton": True,
                            "output_format": "json",
                        },
                    },
                }
            )
            assert isinstance(json_resp, dict)
            bundle_json = json.loads(json_resp["result"]["content"][0]["text"])
            self.assertGreaterEqual(bundle_json["metadata"]["skeleton_files"], 1)
            serialized = json.dumps(bundle_json)
            for raw_secret in secrets.values():
                self.assertNotIn(raw_secret, serialized)

    def test_bundle_xml_format_produces_valid_xml_with_redactions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secrets = self._populate_sample_workspace(root)
            server = CtxpackMcpServer(root)
            resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 70,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_bundle",
                        "arguments": {"output_format": "xml"},
                    },
                }
            )
            assert isinstance(resp, dict)
            xml_text = resp["result"]["content"][0]["text"]
            self.assertIn("<repository_context", xml_text)
            self.assertIn("</repository_context>", xml_text)
            for raw_secret in secrets.values():
                self.assertNotIn(raw_secret, xml_text)

    def test_tool_ctxpack_skeleton_multi_language_and_secret_safe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secrets = self._populate_sample_workspace(root)
            server = CtxpackMcpServer(root)

            resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 23,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_skeleton",
                        "arguments": {
                            "paths": [
                                "src/engine.py",
                                "src/client.ts",
                                "src/credentials.py",
                            ]
                        },
                    },
                }
            )
            assert isinstance(resp, dict)
            res = resp["result"]
            self.assertFalse(res["isError"])
            text = res["content"][0]["text"]
            self.assertIn("# Structural Skeletons (3 file(s))", text)
            self.assertIn("class ContextEngine:", text)
            self.assertIn("def compute_score(self, weights: list[int], scale: int=3) -> int:", text)
            self.assertIn("export interface RpcRequest", text)
            self.assertIn("export function sendRpc(req: RpcRequest): string", text)
            for raw_secret in secrets.values():
                self.assertNotIn(raw_secret, text)

    def test_tool_ctxpack_search_literal_regex_truncation_and_secret_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secrets = self._populate_sample_workspace(root)
            server = CtxpackMcpServer(root)

            sec_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 24,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_search",
                        "arguments": {
                            "pattern": "api_token",
                            "is_regex": False,
                            "context_lines": 3,
                        },
                    },
                }
            )
            assert isinstance(sec_resp, dict)
            sec_res = sec_resp["result"]
            self.assertFalse(sec_res["isError"])
            raw_json_text = sec_res["content"][0]["text"]
            for raw_secret in secrets.values():
                self.assertNotIn(raw_secret, raw_json_text)

            parsed = json.loads(raw_json_text)
            self.assertGreaterEqual(parsed["match_count"], 1)
            self.assertTrue(parsed["redactions_applied"])
            self.assertIn("[REDACTED:OPENAI_KEY]", raw_json_text)
            self.assertIn("[REDACTED:AWS_KEY]", raw_json_text)

            rx_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 25,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_search",
                        "arguments": {
                            "pattern": r"def\s+[a-z_]+\(",
                            "is_regex": True,
                            "context_lines": 1,
                            "max_matches": 1,
                            "include": ["src/**/*.py"],
                        },
                    },
                }
            )
            assert isinstance(rx_resp, dict)
            rx_payload = json.loads(rx_resp["result"]["content"][0]["text"])
            self.assertEqual(rx_payload["match_count"], 1)
            self.assertTrue(rx_payload["truncated"])

    def test_tool_ctxpack_audit_secrets_masks_previews_and_reports_locations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secrets = self._populate_sample_workspace(root)
            server = CtxpackMcpServer(root)

            resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 26,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_audit_secrets",
                        "arguments": {},
                    },
                }
            )
            assert isinstance(resp, dict)
            res = resp["result"]
            self.assertFalse(res["isError"])
            raw_text = res["content"][0]["text"]
            for raw_secret in secrets.values():
                self.assertNotIn(raw_secret, raw_text)

            audit = json.loads(raw_text)
            self.assertFalse(audit["clean"])
            self.assertEqual(audit["finding_count"], 3)
            self.assertEqual(audit["counts_by_kind"]["OPENAI_KEY"], 1)
            self.assertEqual(audit["counts_by_kind"]["AWS_KEY"], 1)
            self.assertEqual(audit["counts_by_kind"]["GITHUB_TOKEN"], 1)

            clean_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 27,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_audit_secrets",
                        "arguments": {"subpath": "src/engine.py"},
                    },
                }
            )
            assert isinstance(clean_resp, dict)
            clean_audit = json.loads(clean_resp["result"]["content"][0]["text"])
            self.assertTrue(clean_audit["clean"])
            self.assertEqual(clean_audit["finding_count"], 0)

    # ------------------------------------------------------------------
    # 5. Live tool calls: 3 new Round 3 tools (slice, trace, diff)
    # ------------------------------------------------------------------

    def test_tool_ctxpack_slice_packs_dependency_neighborhood_and_excludes_unrelated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._populate_sample_workspace(root)
            server = CtxpackMcpServer(root)

            # service.py imports engine.py; unrelated.py has no edges to either
            resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 201,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_slice",
                        "arguments": {
                            "targets": ["service.py"],
                            "hops": 1,
                            "direction": "deps",
                            "budget": 1200,
                            "output_format": "json",
                        },
                    },
                }
            )
            assert isinstance(resp, dict)
            res = resp["result"]
            self.assertFalse(res["isError"])
            bundle = json.loads(res["content"][0]["text"])
            included_paths = [f["path"] for f in bundle["files"]]
            self.assertIn("src/service.py", included_paths)
            self.assertIn("src/engine.py", included_paths)
            self.assertNotIn("src/unrelated.py", included_paths)

    def test_tool_ctxpack_slice_dependents_direction_and_unmatched_target_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._populate_sample_workspace(root)
            server = CtxpackMcpServer(root)

            rev_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 202,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_slice",
                        "arguments": {
                            "targets": ["src/engine.py"],
                            "hops": 1,
                            "direction": "dependents",
                        },
                    },
                }
            )
            assert isinstance(rev_resp, dict)
            self.assertFalse(rev_resp["result"]["isError"])
            md = rev_resp["result"]["content"][0]["text"]
            self.assertIn("src/engine.py", md)
            self.assertIn("src/service.py", md)
            self.assertNotIn("## src/unrelated.py", md)

            missing_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 203,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_slice",
                        "arguments": {"targets": ["no_such_module.py"]},
                    },
                }
            )
            assert isinstance(missing_resp, dict)
            self.assertTrue(missing_resp["result"]["isError"])

    def test_tool_ctxpack_trace_resolves_crash_frames_and_redacts_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secrets = self._populate_sample_workspace(root)
            server = CtxpackMcpServer(root)

            traceback_log = (
                "Traceback (most recent call last):\n"
                f"  # Auth header leaked: Bearer {secrets['openai_key']}\n"
                '  File "/app/src/service.py", line 10, in run_pipeline\n'
                "    return raw // divisor\n"
                "ZeroDivisionError: integer division or modulo by zero\n"
            )
            resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 204,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_trace",
                        "arguments": {
                            "trace_text": traceback_log,
                            "budget": 1500,
                            "context_lines": 5,
                            "output_format": "markdown",
                        },
                    },
                }
            )
            assert isinstance(resp, dict)
            res = resp["result"]
            self.assertFalse(res["isError"])
            rendered = res["content"][0]["text"]
            self.assertIn("src/service.py", rendered)
            self.assertIn(">>>", rendered)
            self.assertNotIn(secrets["openai_key"], rendered)

            # Empty trace_text -> MCP isError=True
            empty_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 205,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_trace",
                        "arguments": {"trace_text": "   "},
                    },
                }
            )
            assert isinstance(empty_resp, dict)
            self.assertTrue(empty_resp["result"]["isError"])

    def test_tool_ctxpack_diff_surgical_patch_text_and_secret_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secrets = self._populate_sample_workspace(root)
            server = CtxpackMcpServer(root)

            leaked_key = _dyn("sk", "-proj-", "ZzYyXxWw" * 4)
            patch_text = (
                "diff --git a/src/service.py b/src/service.py\n"
                "index 1111111..2222222 100644\n"
                "--- a/src/service.py\n"
                "+++ b/src/service.py\n"
                "@@ -7,4 +7,5 @@ def run_pipeline(items: list[int], divisor: int) -> int:\n"
                "     eng = ContextEngine()\n"
                "     raw = eng.compute_score(items)\n"
                f'+    audit_key = "{leaked_key}"\n'
                "     return raw // divisor\n"
            )
            resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 206,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_diff",
                        "arguments": {
                            "diff_text": patch_text,
                            "budget": 1400,
                            "output_format": "markdown",
                        },
                    },
                }
            )
            assert isinstance(resp, dict)
            res = resp["result"]
            self.assertFalse(res["isError"])
            rendered = res["content"][0]["text"]
            self.assertIn("src/service.py", rendered)
            self.assertIn("def run_pipeline", rendered)
            self.assertNotIn(leaked_key, rendered)
            for raw_secret in secrets.values():
                self.assertNotIn(raw_secret, rendered)
            self.assertIn("[REDACTED:OPENAI_KEY]", rendered)

    def test_tool_ctxpack_diff_live_git_repo_and_option_injection_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Non-git directory without diff_text -> clean MCP isError=True
            non_git_server = CtxpackMcpServer(root)
            non_git_resp = non_git_server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 207,
                    "method": "tools/call",
                    "params": {"name": "ctxpack_diff", "arguments": {}},
                }
            )
            assert isinstance(non_git_resp, dict)
            self.assertTrue(non_git_resp["result"]["isError"])

            # Option-injection rev -> clean MCP isError=True
            inj_resp = non_git_server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 208,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_diff",
                        "arguments": {"rev": "--output=/tmp/evil"},
                    },
                }
            )
            assert isinstance(inj_resp, dict)
            self.assertTrue(inj_resp["result"]["isError"])

            # Initialize temporary git repo to exercise live git diff via ctxpack_diff
            subprocess.run(["git", "init"], cwd=root, capture_output=True, check=True)
            subprocess.run(
                ["git", "config", "user.email", "test@example.com"],
                cwd=root,
                capture_output=True,
                check=True,
            )
            subprocess.run(
                ["git", "config", "user.name", "Test"],
                cwd=root,
                capture_output=True,
                check=True,
            )
            (root / "calc.py").write_text(
                "def add(a: int, b: int) -> int:\n    return a + b\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "calc.py"], cwd=root, capture_output=True, check=True)
            subprocess.run(
                ["git", "commit", "-m", "chore: initial"],
                cwd=root,
                capture_output=True,
                check=True,
            )
            (root / "calc.py").write_text(
                "def add(a: int, b: int) -> int:\n    return a + b + 1\n",
                encoding="utf-8",
            )

            live_resp = non_git_server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 209,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_diff",
                        "arguments": {"output_format": "json"},
                    },
                }
            )
            assert isinstance(live_resp, dict)
            self.assertFalse(live_resp["result"]["isError"])
            diff_json = json.loads(live_resp["result"]["content"][0]["text"])
            self.assertEqual(diff_json["metadata"]["files_included"], 1)
            self.assertEqual(diff_json["entries"][0]["rel_path"], "calc.py")

    # ------------------------------------------------------------------
    # 6. Strict path-traversal sandboxing & tool error handling
    # ------------------------------------------------------------------

    def test_path_traversal_rejected_across_all_sandboxed_tools_including_slice(self) -> None:
        with tempfile.TemporaryDirectory() as outer_tmp:
            outer = Path(outer_tmp)
            workspace = outer / "repo"
            sibling_collision = outer / "repo_evil"
            workspace.mkdir()
            sibling_collision.mkdir()

            self._populate_sample_workspace(workspace)
            outside_file = outer / "outside_secret.py"
            outside_file.write_text("TOP_SECRET_MARKER = 'DO_NOT_READ'\n", encoding="utf-8")
            collision_file = sibling_collision / "steal.py"
            collision_file.write_text("COLLISION_MARKER = 'DO_NOT_READ'\n", encoding="utf-8")

            server = CtxpackMcpServer(workspace)

            traversal_vectors = [
                "../outside_secret.py",
                "..\\outside_secret.py",
                "src/../../outside_secret.py",
                "../repo_evil/steal.py",
                "/etc/passwd",
                "\\Windows\\win.ini",
                str(outside_file.resolve()),
            ]

            for vector in traversal_vectors:
                for tool_name, args in (
                    ("ctxpack_tree", {"subpath": vector}),
                    ("ctxpack_bundle", {"subpath": vector}),
                    ("ctxpack_skeleton", {"paths": [vector]}),
                    ("ctxpack_audit_secrets", {"subpath": vector}),
                    ("ctxpack_slice", {"targets": [vector]}),
                ):
                    resp = server.handle_message(
                        {
                            "jsonrpc": "2.0",
                            "id": 100,
                            "method": "tools/call",
                            "params": {"name": tool_name, "arguments": args},
                        }
                    )
                    assert isinstance(resp, dict)
                    self.assertIn("result", resp, f"Expected tool error result on {tool_name}({vector})")
                    tool_result = resp["result"]
                    self.assertTrue(
                        tool_result["isError"],
                        f"Traversal vector {vector!r} was NOT blocked by {tool_name}",
                    )
                    err_msg = tool_result["content"][0]["text"]
                    self.assertNotIn("DO_NOT_READ", err_msg)

    def test_unknown_tool_and_invalid_tool_arguments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._populate_sample_workspace(root)
            server = CtxpackMcpServer(root)

            unknown_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 30,
                    "method": "tools/call",
                    "params": {"name": "ctxpack_nonexistent", "arguments": {}},
                }
            )
            assert isinstance(unknown_resp, dict)
            self.assertEqual(unknown_resp["error"]["code"], INVALID_PARAMS)

            bad_args_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 31,
                    "method": "tools/call",
                    "params": {"name": "ctxpack_tree", "arguments": ["bad"]},
                }
            )
            assert isinstance(bad_args_resp, dict)
            self.assertEqual(bad_args_resp["error"]["code"], INVALID_PARAMS)

            extra_prop_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 32,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_tree",
                        "arguments": {"unknown_flag": True},
                    },
                }
            )
            assert isinstance(extra_prop_resp, dict)
            self.assertTrue(extra_prop_resp["result"]["isError"])

            bad_rx_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 33,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_search",
                        "arguments": {"pattern": "[unclosed", "is_regex": True},
                    },
                }
            )
            assert isinstance(bad_rx_resp, dict)
            self.assertTrue(bad_rx_resp["result"]["isError"])

            conflict_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 34,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_bundle",
                        "arguments": {"skeleton": True, "auto_skeleton": True},
                    },
                }
            )
            assert isinstance(conflict_resp, dict)
            self.assertTrue(conflict_resp["result"]["isError"])

            bool_budget_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 35,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_bundle",
                        "arguments": {"budget": True},
                    },
                }
            )
            assert isinstance(bool_budget_resp, dict)
            self.assertTrue(bool_budget_resp["result"]["isError"])

            bad_dir_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 355,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_slice",
                        "arguments": {"targets": ["service.py"], "direction": "sideways"},
                    },
                }
            )
            assert isinstance(bad_dir_resp, dict)
            self.assertTrue(bad_dir_resp["result"]["isError"])

    def test_skeleton_rejects_missing_file_or_directory_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._populate_sample_workspace(root)
            server = CtxpackMcpServer(root)

            missing_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 36,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_skeleton",
                        "arguments": {"paths": ["src/does_not_exist.py"]},
                    },
                }
            )
            assert isinstance(missing_resp, dict)
            self.assertTrue(missing_resp["result"]["isError"])

            dir_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 37,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_skeleton",
                        "arguments": {"paths": ["src"]},
                    },
                }
            )
            assert isinstance(dir_resp, dict)
            self.assertTrue(dir_resp["result"]["isError"])

    def test_tree_exclude_glob_and_nonexistent_subpath_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._populate_sample_workspace(root)
            server = CtxpackMcpServer(root)

            excl_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 71,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_tree",
                        "arguments": {"subpath": "src", "exclude": ["**/*.ts"]},
                    },
                }
            )
            assert isinstance(excl_resp, dict)
            data = json.loads(excl_resp["result"]["content"][0]["text"])
            langs = {entry["language"] for entry in data["per_language"]}
            self.assertEqual(langs, {"Python"})

            missing_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 72,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_tree",
                        "arguments": {"subpath": "no_such_dir"},
                    },
                }
            )
            assert isinstance(missing_resp, dict)
            self.assertTrue(missing_resp["result"]["isError"])

    def test_search_respects_gitignore_and_zero_context_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._populate_sample_workspace(root)
            (root / ".gitignore").write_text("ignored_dir/\n", encoding="utf-8")
            (root / "ignored_dir").mkdir()
            (root / "ignored_dir" / "secret_notes.py").write_text(
                "UNIQUE_IGNORED_SYMBOL = 42\n",
                encoding="utf-8",
            )
            server = CtxpackMcpServer(root)

            ignored_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 73,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_search",
                        "arguments": {"pattern": "UNIQUE_IGNORED_SYMBOL"},
                    },
                }
            )
            assert isinstance(ignored_resp, dict)
            ignored_data = json.loads(ignored_resp["result"]["content"][0]["text"])
            self.assertEqual(ignored_data["match_count"], 0)

            zero_ctx_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 74,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_search",
                        "arguments": {
                            "pattern": "def compute_score",
                            "context_lines": 0,
                        },
                    },
                }
            )
            assert isinstance(zero_ctx_resp, dict)
            zero_ctx_data = json.loads(zero_ctx_resp["result"]["content"][0]["text"])
            self.assertEqual(zero_ctx_data["match_count"], 1)
            self.assertEqual(len(zero_ctx_data["matches"][0]["context"]), 1)

    def test_search_direct_secret_substring_query_cannot_exfiltrate_secret(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secrets = self._populate_sample_workspace(root)
            server = CtxpackMcpServer(root)

            probe_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 75,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_search",
                        "arguments": {
                            "pattern": secrets["openai_key"][:12],
                            "is_regex": False,
                        },
                    },
                }
            )
            assert isinstance(probe_resp, dict)
            raw_text = probe_resp["result"]["content"][0]["text"]
            for raw_secret in secrets.values():
                self.assertNotIn(raw_secret, raw_text)
            self.assertEqual(json.loads(raw_text)["match_count"], 0)

    def test_audit_secrets_include_and_exclude_globs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._populate_sample_workspace(root)
            server = CtxpackMcpServer(root)

            resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 76,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_audit_secrets",
                        "arguments": {
                            "include": ["src/**/*.py"],
                            "exclude": ["src/credentials.py"],
                        },
                    },
                }
            )
            assert isinstance(resp, dict)
            data = json.loads(resp["result"]["content"][0]["text"])
            self.assertTrue(data["clean"])
            self.assertEqual(data["finding_count"], 0)

    # ------------------------------------------------------------------
    # 7. Resources & Prompts
    # ------------------------------------------------------------------

    def test_resources_list_and_read_profile_and_ranked_map(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._populate_sample_workspace(root)
            server = CtxpackMcpServer(root)

            list_resp = server.handle_message(
                {"jsonrpc": "2.0", "id": 40, "method": "resources/list"}
            )
            assert isinstance(list_resp, dict)
            resources = list_resp["result"]["resources"]
            uris = [r["uri"] for r in resources]
            self.assertEqual(
                uris,
                ["ctxpack://profile/summary", "ctxpack://map/files"],
            )

            prof_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 41,
                    "method": "resources/read",
                    "params": {"uri": "ctxpack://profile/summary"},
                }
            )
            assert isinstance(prof_resp, dict)
            prof_contents = prof_resp["result"]["contents"]
            self.assertEqual(len(prof_contents), 1)
            self.assertEqual(prof_contents[0]["mimeType"], "application/json")
            prof_json = json.loads(prof_contents[0]["text"])
            self.assertEqual(prof_json["total_files"], 7)
            self.assertGreater(prof_json["total_tokens"], 0)

            map_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 42,
                    "method": "resources/read",
                    "params": {"uri": "ctxpack://map/files"},
                }
            )
            assert isinstance(map_resp, dict)
            map_json = json.loads(map_resp["result"]["contents"][0]["text"])
            files = map_json["files"]
            self.assertEqual(len(files), 7)
            self.assertEqual([f["rank"] for f in files], [1, 2, 3, 4, 5, 6, 7])
            token_seq = [f["tokens"] for f in files]
            self.assertEqual(token_seq, sorted(token_seq, reverse=True))

            unknown_uri_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 43,
                    "method": "resources/read",
                    "params": {"uri": "ctxpack://unknown/resource"},
                }
            )
            assert isinstance(unknown_uri_resp, dict)
            self.assertEqual(unknown_uri_resp["error"]["code"], INVALID_PARAMS)

    def test_resources_read_rejects_missing_uri_with_32602(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = CtxpackMcpServer(tmp)
            resp = server.handle_message(
                {"jsonrpc": "2.0", "id": 79, "method": "resources/read", "params": {}}
            )
            assert isinstance(resp, dict)
            self.assertEqual(resp["error"]["code"], INVALID_PARAMS)

    def test_prompts_list_and_get_structured_templates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            server = CtxpackMcpServer(root)

            list_resp = server.handle_message(
                {"jsonrpc": "2.0", "id": 50, "method": "prompts/list"}
            )
            assert isinstance(list_resp, dict)
            prompts = list_resp["result"]["prompts"]
            self.assertEqual(
                [p["name"] for p in prompts],
                ["architecture-review", "bug-investigation"],
            )

            arch_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 51,
                    "method": "prompts/get",
                    "params": {
                        "name": "architecture-review",
                        "arguments": {
                            "focus_area": "src/ctxpack",
                            "token_budget": "128000",
                        },
                    },
                }
            )
            assert isinstance(arch_resp, dict)
            arch_msg = arch_resp["result"]["messages"][0]
            self.assertEqual(arch_msg["role"], "user")
            self.assertIn("src/ctxpack", arch_msg["content"]["text"])
            self.assertIn("128000", arch_msg["content"]["text"])

            bug_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 52,
                    "method": "prompts/get",
                    "params": {
                        "name": "bug-investigation",
                        "arguments": {
                            "symptom": "KeyError in parser stage",
                            "suspect_path": "src/engine.py",
                        },
                    },
                }
            )
            assert isinstance(bug_resp, dict)
            bug_text = bug_resp["result"]["messages"][0]["content"]["text"]
            self.assertIn("KeyError in parser stage", bug_text)
            self.assertIn("src/engine.py", bug_text)

            bad_prompt = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 53,
                    "method": "prompts/get",
                    "params": {"name": "unknown-prompt"},
                }
            )
            assert isinstance(bad_prompt, dict)
            self.assertEqual(bad_prompt["error"]["code"], INVALID_PARAMS)

    def test_prompts_get_default_arguments_and_invalid_arguments_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = CtxpackMcpServer(tmp)

            default_bug = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 77,
                    "method": "prompts/get",
                    "params": {"name": "bug-investigation"},
                }
            )
            assert isinstance(default_bug, dict)
            self.assertIn("messages", default_bug["result"])

            bad_args = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 78,
                    "method": "prompts/get",
                    "params": {"name": "architecture-review", "arguments": "invalid"},
                }
            )
            assert isinstance(bad_args, dict)
            self.assertEqual(bad_args["error"]["code"], INVALID_PARAMS)

    # ------------------------------------------------------------------
    # 8. JSON-RPC 2.0 error codes & batch handling
    # ------------------------------------------------------------------

    def test_malformed_json_returns_parse_error_32700(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = CtxpackMcpServer(tmp)
            resp_str = server.handle_message("{broken json")
            assert isinstance(resp_str, dict)
            self.assertEqual(resp_str["error"]["code"], PARSE_ERROR)
            self.assertIsNone(resp_str["id"])

            resp_bytes = server.handle_message(b"\xff\xfeinvalid-utf8")
            assert isinstance(resp_bytes, dict)
            self.assertEqual(resp_bytes["error"]["code"], PARSE_ERROR)

    def test_unknown_method_returns_32601_and_invalid_requests_return_32600(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = CtxpackMcpServer(tmp)

            unknown = server.handle_message(
                {"jsonrpc": "2.0", "id": 60, "method": "custom/doesNotExist"}
            )
            assert isinstance(unknown, dict)
            self.assertEqual(unknown["id"], 60)
            self.assertEqual(unknown["error"]["code"], METHOD_NOT_FOUND)

            bad_ver = server.handle_message(
                {"jsonrpc": "1.0", "id": 61, "method": "ping"}
            )
            assert isinstance(bad_ver, dict)
            self.assertEqual(bad_ver["error"]["code"], INVALID_REQUEST)

            bool_id = server.handle_message(
                {"jsonrpc": "2.0", "id": True, "method": "ping"}
            )
            assert isinstance(bool_id, dict)
            self.assertEqual(bool_id["error"]["code"], INVALID_REQUEST)
            self.assertIsNone(bool_id["id"])

            empty_batch = server.handle_message([])
            assert isinstance(empty_batch, dict)
            self.assertEqual(empty_batch["error"]["code"], INVALID_REQUEST)

            non_obj_params = server.handle_message(
                {"jsonrpc": "2.0", "id": 62, "method": "tools/list", "params": [1, 2]}
            )
            assert isinstance(non_obj_params, dict)
            self.assertEqual(non_obj_params["error"]["code"], INVALID_PARAMS)

    def test_batch_requests_skip_notifications_and_preserve_request_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = CtxpackMcpServer(tmp)
            batch_resp = server.handle_message(
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    {"jsonrpc": "2.0", "id": 2, "method": "resources/templates/list"},
                ]
            )
            assert isinstance(batch_resp, list)
            self.assertEqual(len(batch_resp), 2)
            self.assertEqual(batch_resp[0]["id"], 1)
            self.assertEqual(batch_resp[1]["id"], 2)
            self.assertEqual(batch_resp[1]["result"], {"resourceTemplates": []})

            notif_only = server.handle_message(
                [{"jsonrpc": "2.0", "method": "notifications/initialized"}]
            )
            self.assertIsNone(notif_only)

    # ------------------------------------------------------------------
    # 9. serve_stdio over BytesIO: newline-delimited & Content-Length framing
    # ------------------------------------------------------------------

    def test_serve_stdio_newline_delimited_framing_zero_stdout_noise(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._populate_sample_workspace(root)

            requests = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": PROTOCOL_VERSION},
                },
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "ctxpack_tree", "arguments": {"top": 3}},
                },
            ]
            raw_in = ("\n".join(json.dumps(r) for r in requests) + "\n").encode("utf-8")
            stdin = io.BytesIO(raw_in)
            stdout = io.BytesIO()

            exit_code = serve_stdio(root, stdin=stdin, stdout=stdout)
            self.assertEqual(exit_code, 0)

            output_text = stdout.getvalue().decode("utf-8")
            self.assertNotIn("Content-Length:", output_text)
            lines = [ln for ln in output_text.splitlines() if ln.strip()]
            self.assertEqual(len(lines), 4)
            decoded = [json.loads(ln) for ln in lines]
            self.assertEqual([msg["id"] for msg in decoded], [1, 2, 3, 4])
            self.assertEqual(len(decoded[2]["result"]["tools"]), 10)

    def test_serve_stdio_content_length_header_framing_with_multiline_unicode_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._populate_sample_workspace(root)

            frames = b"".join(
                [
                    _encode_content_length_frame(
                        {
                            "jsonrpc": "2.0",
                            "id": 101,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2024-11-05",
                                "clientInfo": {"name": "lsp-probe-λ", "version": "1.0"},
                            },
                        },
                        extra_headers=("Content-Type: application/vscode-jsonrpc; charset=utf-8",),
                    ),
                    _encode_content_length_frame(
                        {"jsonrpc": "2.0", "method": "notifications/initialized"}
                    ),
                    _encode_content_length_frame(
                        {
                            "jsonrpc": "2.0",
                            "id": 102,
                            "method": "prompts/get",
                            "params": {
                                "name": "bug-investigation",
                                "arguments": {"symptom": "Unicode café crash — λ"},
                            },
                        }
                    ),
                ]
            )
            stdin = io.BytesIO(frames)
            stdout = io.BytesIO()

            exit_code = serve_stdio(root, stdin=stdin, stdout=stdout)
            self.assertEqual(exit_code, 0)

            raw_out = stdout.getvalue()
            self.assertTrue(raw_out.startswith(b"Content-Length: "))
            responses = _decode_content_length_frames(raw_out)
            self.assertEqual(len(responses), 2)
            self.assertEqual(responses[0]["id"], 101)
            self.assertEqual(responses[1]["id"], 102)
            self.assertIn(
                "Unicode café crash — λ",
                responses[1]["result"]["messages"][0]["content"]["text"],
            )

    def test_serve_stdio_mixed_framing_bom_and_parse_error_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            part1 = "\ufeff{not-json}\n".encode("utf-8")
            part2 = b'{"jsonrpc":"2.0","id":7,"method":"ping"}\n'
            part3 = _encode_content_length_frame(
                {"jsonrpc": "2.0", "id": 8, "method": "ping"}
            )
            stdin = io.BytesIO(part1 + part2 + part3)
            stdout = io.BytesIO()

            exit_code = serve_stdio(tmp, stdin=stdin, stdout=stdout)
            self.assertEqual(exit_code, 0)

            out_stream = io.BytesIO(stdout.getvalue())
            line1 = json.loads(out_stream.readline().decode("utf-8"))
            self.assertEqual(line1["error"]["code"], PARSE_ERROR)

            line2 = json.loads(out_stream.readline().decode("utf-8"))
            self.assertEqual(line2["id"], 7)
            self.assertEqual(line2["result"], {})

            rem = out_stream.read()
            self.assertTrue(rem.startswith(b"Content-Length: "))
            cl_resps = _decode_content_length_frames(rem)
            self.assertEqual(len(cl_resps), 1)
            self.assertEqual(cl_resps[0]["id"], 8)

    def test_serve_stdio_invalid_content_length_header_emits_parse_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_frame = b"Content-Length: not-an-int\r\n\r\n"
            stdin = io.BytesIO(bad_frame)
            stdout = io.BytesIO()

            exit_code = serve_stdio(tmp, stdin=stdin, stdout=stdout)
            self.assertEqual(exit_code, 0)
            decoded = _decode_content_length_frames(stdout.getvalue())
            self.assertEqual(len(decoded), 1)
            self.assertEqual(decoded[0]["error"]["code"], PARSE_ERROR)

    def test_serve_stdio_truncated_content_length_body_emits_parse_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            truncated = b'Content-Length: 50\r\n\r\n{"jsonrpc":"2.0"'
            stdin = io.BytesIO(truncated)
            stdout = io.BytesIO()
            self.assertEqual(serve_stdio(tmp, stdin=stdin, stdout=stdout), 0)
            decoded = _decode_content_length_frames(stdout.getvalue())
            self.assertEqual(len(decoded), 1)
            self.assertEqual(decoded[0]["error"]["code"], PARSE_ERROR)

    def test_serve_stdio_missing_content_length_header_emits_parse_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing_cl = b"Content-Type: application/vscode-jsonrpc\r\n\r\n"
            stdin = io.BytesIO(missing_cl)
            stdout = io.BytesIO()
            self.assertEqual(serve_stdio(tmp, stdin=stdin, stdout=stdout), 0)
            decoded = _decode_content_length_frames(stdout.getvalue())
            self.assertEqual(len(decoded), 1)
            self.assertEqual(decoded[0]["error"]["code"], PARSE_ERROR)

    def test_verbose_logging_writes_exclusively_to_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            err_buf = io.StringIO()
            server = CtxpackMcpServer(tmp, verbose=True, stderr=err_buf)
            resp = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "ping"})
            self.assertEqual(resp, {"jsonrpc": "2.0", "id": 1, "result": {}})
            self.assertIn("[ctxpack-mcp]", err_buf.getvalue())

    def test_mcp_server_sources_have_zero_secret_false_positives(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        owned_files = [
            repo_root / "src" / "ctxpack" / "mcp_server.py",
            repo_root / "tests" / "test_mcp_server.py",
        ]
        for path in owned_files:
            scanned = scan_repository(path)
            self.assertEqual(len(scanned), 1)
            self.assertEqual(audit_files_for_secrets(scanned), [])

    def test_tool_ctxpack_delta_roundtrip_and_path_traversal_rejection(self) -> None:
        from ctxpack.delta import build_manifest_from_repository, save_manifest

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("def greet() -> str:\n    return 'v1'\n", encoding="utf-8")
            manifest = build_manifest_from_repository(root)
            save_manifest(manifest, root / ".ctxpack-manifest.json")
            (root / "a.py").write_text("def greet() -> str:\n    return 'v2'\n", encoding="utf-8")

            server = CtxpackMcpServer(root)
            ok_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 91,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_delta",
                        "arguments": {"manifest_path": ".ctxpack-manifest.json"},
                    },
                }
            )
            assert isinstance(ok_resp, dict)
            self.assertFalse(ok_resp["result"].get("isError", False))
            self.assertIn("a.py", ok_resp["result"]["content"][0]["text"])

            escape_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 92,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_delta",
                        "arguments": {"manifest_path": "../../outside-manifest.json"},
                    },
                }
            )
            assert isinstance(escape_resp, dict)
            self.assertTrue(escape_resp["result"]["isError"])

    def test_tool_ctxpack_symbols_slice_list_mermaid_and_sandbox_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = _dyn("gh", "p_", "Z8y7X6w5V4" * 4)
            (root / "monolith.py").write_text(
                f'TOKEN = "{secret}"\n\n'
                "def check_depth(raw: str) -> bool:\n"
                "    return raw.count('[') <= 32\n\n"
                "def do_POST(body: str) -> str:\n"
                "    return 'ok' if check_depth(body) else 'bad'\n\n"
                "def unrelated(n: int) -> int:\n"
                "    return n * 3\n",
                encoding="utf-8",
            )
            server = CtxpackMcpServer(root)

            # 1. slice mode with focus target + 1-hop expansion + automatic redaction
            slice_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 101,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_symbols",
                        "arguments": {
                            "path": "monolith.py",
                            "targets": ["do_POST"],
                            "hops": 1,
                            "budget": 800,
                        },
                    },
                }
            )
            assert isinstance(slice_resp, dict)
            self.assertFalse(slice_resp["result"].get("isError", False))
            txt = slice_resp["result"]["content"][0]["text"]
            self.assertIn("check_depth(body)", txt)
            self.assertNotIn("n * 3", txt)
            self.assertNotIn(secret, txt)

            # 2. list mode returns valid JSON symbol index
            list_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 102,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_symbols",
                        "arguments": {"path": "monolith.py", "mode": "list"},
                    },
                }
            )
            assert isinstance(list_resp, dict)
            self.assertFalse(list_resp["result"].get("isError", False))
            sym_idx = json.loads(list_resp["result"]["content"][0]["text"])
            self.assertEqual(sym_idx["total_symbols"], 3)

            # 3. mermaid mode returns flowchart LR
            mmd_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 103,
                    "method": "tools/call",
                    "params": {
                        "name": "ctxpack_symbols",
                        "arguments": {
                            "path": "monolith.py",
                            "mode": "mermaid",
                            "targets": ["do_POST"],
                        },
                    },
                }
            )
            assert isinstance(mmd_resp, dict)
            self.assertIn("flowchart LR", mmd_resp["result"]["content"][0]["text"])

            # 4. Path traversal & directory rejection
            for bad_args in (
                {"path": "../../../etc/passwd"},
                {"path": "."},
                {"path": "monolith.py", "hops": 99},
                {"path": "monolith.py", "mode": "invalid"},
            ):
                bad_resp = server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 104,
                        "method": "tools/call",
                        "params": {"name": "ctxpack_symbols", "arguments": bad_args},
                    }
                )
                assert isinstance(bad_resp, dict)
                self.assertTrue(bad_resp["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
