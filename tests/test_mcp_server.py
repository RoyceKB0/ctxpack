"""Tests for the zero-dependency ctxpack MCP JSON-RPC 2.0 stdio server."""

from __future__ import annotations

import io
import json
from pathlib import Path
import re
import tempfile
import unittest
from typing import Any

from ctxpack import __version__
from ctxpack.mcp_server import (
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    PROTOCOL_VERSION,
    CtxpackMcpServer,
    serve_stdio,
)
from ctxpack.redactor import audit_files_for_secrets
from ctxpack.scanner import scan_repository

_VALID_SCHEMA_TYPES: frozenset[str] = frozenset(
    {"object", "string", "number", "integer", "boolean", "array", "null"}
)
_TOOL_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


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
    """Comprehensive protocol, schema, sandbox, redaction, and framing tests."""

    def _populate_sample_workspace(self, root: Path) -> dict[str, str]:
        openai_key = _dyn("sk", "-proj-", "AbCdEfGh" * 4)
        aws_key = _dyn("AK", "IA", "9Z8Y" * 4)
        gh_pat = _dyn("gh", "p_", "QwErTy12" * 5)

        (root / "README.md").write_text(
            "# Sample Workspace\n\n modular context engineering demo.\n",
            encoding="utf-8",
        )
        (root / "src").mkdir(parents=True, exist_ok=True)
        (root / "src" / "engine.py").write_text(
            '"""Core computation engine."""\n\n'
            "from __future__ import annotations\n\n\n"
            "class ContextEngine:\n"
            '    """ Ranks and packs workspace modules."""\n\n'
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
    # 2. Strict JSON Schema audit across all 5 tools
    # ------------------------------------------------------------------

    def test_tools_list_exposes_five_strictly_typed_schemas(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = CtxpackMcpServer(tmp)
            resp = server.handle_message({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
            assert isinstance(resp, dict)
            tools = resp["result"]["tools"]
            self.assertEqual(len(tools), 5)

            expected_names = [
                "ctxpack_tree",
                "ctxpack_bundle",
                "ctxpack_skeleton",
                "ctxpack_search",
                "ctxpack_audit_secrets",
            ]
            self.assertEqual([t["name"] for t in tools], expected_names)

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
    # 3. Live tool calls: tree, bundle, skeleton, search, audit_secrets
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
            self.assertEqual(data["total_files"], 3)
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

            # Search right on top of the secret-bearing function to verify context & match redaction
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

            # Regex search with max_matches=1 truncation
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

            # Clean single-file subpath check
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
    # 4. Strict path-traversal sandboxing & tool error handling
    # ------------------------------------------------------------------

    def test_path_traversal_rejected_across_all_sandboxed_tools(self) -> None:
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

            # Unknown tool -> JSON-RPC -32602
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

            # Non-object arguments -> JSON-RPC -32602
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

            # Additional unexpected property -> MCP isError=True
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

            # Invalid regex in ctxpack_search -> MCP isError=True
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

            # Mutually exclusive skeleton & auto_skeleton -> MCP isError=True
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

            # Boolean disguised as int for budget -> MCP isError=True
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

    # ------------------------------------------------------------------
    # 5. Resources & Prompts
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
            self.assertEqual(prof_json["total_files"], 5)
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
            self.assertEqual(len(files), 5)
            self.assertEqual([f["rank"] for f in files], [1, 2, 3, 4, 5])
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

    # ------------------------------------------------------------------
    # 6. JSON-RPC 2.0 error codes & batch handling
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

            # Notification-only batch emits None
            notif_only = server.handle_message(
                [{"jsonrpc": "2.0", "method": "notifications/initialized"}]
            )
            self.assertIsNone(notif_only)

    # ------------------------------------------------------------------
    # 7. serve_stdio over BytesIO: newline-delimited & Content-Length framing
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
            # 5 inputs minus 1 notification = 4 clean single-line JSON-RPC responses
            self.assertEqual(len(lines), 4)
            decoded = [json.loads(ln) for ln in lines]
            self.assertEqual([msg["id"] for msg in decoded], [1, 2, 3, 4])
            self.assertEqual(len(decoded[2]["result"]["tools"]), 5)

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
            # 1) UTF-8 BOM + malformed line -> line-framed -32700
            # 2) Valid line-framed ping -> line-framed result
            # 3) Content-Length framed ping -> Content-Length framed result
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

    def test_initialize_without_params_uses_default_protocol_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = CtxpackMcpServer(tmp)
            resp = server.handle_message({"jsonrpc": "2.0", "id": 99, "method": "initialize"})
            assert isinstance(resp, dict)
            self.assertEqual(resp["result"]["protocolVersion"], PROTOCOL_VERSION)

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
                            "pattern": "compute_score",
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

    def test_resources_read_rejects_missing_uri_with_32602(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = CtxpackMcpServer(tmp)
            resp = server.handle_message(
                {"jsonrpc": "2.0", "id": 79, "method": "resources/read", "params": {}}
            )
            assert isinstance(resp, dict)
            self.assertEqual(resp["error"]["code"], INVALID_PARAMS)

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


if __name__ == "__main__":
    unittest.main()
