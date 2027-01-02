"""Comprehensive unit & security tests for ctxpack.http_server (REST, OpenAPI 3.1, HTTP MCP & Studio)."""

from __future__ import annotations

from contextlib import closing, contextmanager
import gzip
import hashlib
from http.client import HTTPConnection
import json
from pathlib import Path
import re
import tempfile
import threading
from typing import Any, Iterator
import unittest

from ctxpack import __version__
from ctxpack.http_server import (
    CtxpackHTTPServer,
    HttpServerLimits,
    build_openapi_spec,
    client_accepts_gzip,
    compute_strong_etag,
    create_http_server,
    if_none_match_matches,
)


def _write_sample_workspace(root: Path, *, with_docs: bool = True) -> None:
    """Populate a realistic multi-file Python + JSON sample workspace for HTTP tests."""
    (root / "README.md").write_text(
        "# Sample Workspace\n\nContext engineering test repository.\n",
        encoding="utf-8",
    )
    (root / "pyproject.toml").write_text(
        '[project]\nname = "sample-pkg"\nversion = "0.1.0"\n',
        encoding="utf-8",
    )
    src_dir = root / "src" / "sample"
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "__init__.py").write_text(
        '"""Sample package."""\n\nfrom sample.engine import compute_total\n\n__all__ = ["compute_total"]\n',
        encoding="utf-8",
    )
    (src_dir / "helpers.py").write_text(
        "def normalize_amount(value: float) -> float:\n"
        "    if value < 0:\n"
        '        raise ValueError("negative value")\n'
        "    return round(value, 2)\n",
        encoding="utf-8",
    )
    (src_dir / "engine.py").write_text(
        "from sample.helpers import normalize_amount\n\n"
        "def compute_total(items: list[float], tax_rate: float = 0.08) -> float:\n"
        "    subtotal = sum(normalize_amount(x) for x in items)\n"
        "    return round(subtotal * (1.0 + tax_rate), 2)\n",
        encoding="utf-8",
    )
    tests_dir = root / "tests"
    tests_dir.mkdir(parents=True, exist_ok=True)
    (tests_dir / "test_engine.py").write_text(
        "from sample.engine import compute_total\n\n"
        "def test_basic() -> None:\n"
        "    assert compute_total([10.0, 20.0], tax_rate=0.1) == 33.0\n",
        encoding="utf-8",
    )

    if with_docs:
        docs_dir = root / "docs"
        docs_dir.mkdir(parents=True, exist_ok=True)
        (docs_dir / "index.html").write_text(
            "<!doctype html><html><head><title>Context Window Studio</title></head>"
            "<body><div id='studio-root'>Studio Ready</div></body></html>\n",
            encoding="utf-8",
        )
        (docs_dir / "styles.css").write_text(
            "body { background: #0f172a; color: #f8fafc; }\n",
            encoding="utf-8",
        )
        (docs_dir / "app.js").write_text(
            '"use strict";\nwindow.__CTXPACK_STUDIO_LOADED__ = true;\n',
            encoding="utf-8",
        )


@contextmanager
def _running_server(server: CtxpackHTTPServer) -> Iterator[CtxpackHTTPServer]:
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.02},
        daemon=True,
    )
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join(timeout=5.0)
        server.server_close()


def _http_request(
    port: int,
    method: str,
    path: str,
    *,
    body: bytes | str | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    payload: bytes | None = body.encode("utf-8") if isinstance(body, str) else body

    req_headers: dict[str, str] = {"Connection": "close"}
    if headers:
        req_headers.update(headers)

    with closing(HTTPConnection("127.0.0.1", port, timeout=5.0)) as conn:
        conn.request(method, path, body=payload, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, raw


def _json_post(
    port: int,
    path: str,
    obj: Any,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], Any]:
    hdrs = {"Content-Type": "application/json; charset=utf-8"}
    if headers:
        hdrs.update(headers)
    raw_body = json.dumps(obj).encode("utf-8")
    status, resp_headers, raw = _http_request(port, "POST", path, body=raw_body, headers=hdrs)
    parsed = json.loads(raw.decode("utf-8")) if raw else None
    return status, resp_headers, parsed


def _assert_matches_openapi_schema(
    testcase: unittest.TestCase,
    spec: dict[str, Any],
    schema_name: str,
    instance: Any,
) -> None:
    """Recursively validate a live JSON payload against `#/components/schemas/<schema_name>`."""
    schemas = spec["components"]["schemas"]
    testcase.assertIn(schema_name, schemas)

    def _check(schema: dict[str, Any], val: Any, path: str) -> None:
        if "$ref" in schema:
            ref_target = schema["$ref"].split("/")[-1]
            _check(schemas[ref_target], val, path)
            return

        if "type" in schema:
            expected = schema["type"]
            allowed = [expected] if isinstance(expected, str) else list(expected)
            ok = False
            for t in allowed:
                if t == "null" and val is None:
                    ok = True
                elif t == "boolean" and isinstance(val, bool):
                    ok = True
                elif t == "integer" and isinstance(val, int) and not isinstance(val, bool):
                    ok = True
                elif t == "number" and isinstance(val, (int, float)) and not isinstance(val, bool):
                    ok = True
                elif t == "string" and isinstance(val, str):
                    ok = True
                elif t == "array" and isinstance(val, list):
                    ok = True
                elif t == "object" and isinstance(val, dict):
                    ok = True
            testcase.assertTrue(
                ok,
                f"Type mismatch at {path}: expected {allowed}, got {type(val).__name__}",
            )

        if "const" in schema:
            testcase.assertEqual(val, schema["const"], f"Const mismatch at {path}")

        if "enum" in schema and val is not None:
            testcase.assertIn(val, schema["enum"], f"Enum mismatch at {path}")

        if isinstance(val, dict):
            for req in schema.get("required", ()):
                testcase.assertIn(req, val, f"Missing required key {req!r} at {path}")
            props = schema.get("properties", {})
            ap = schema.get("additionalProperties", True)
            for k, v in val.items():
                if k in props:
                    _check(props[k], v, f"{path}.{k}")
                elif ap is False:
                    testcase.fail(f"Unexpected additional property {k!r} at {path}")
                elif isinstance(ap, dict):
                    _check(ap, v, f"{path}.{k}")
        elif isinstance(val, list) and "items" in schema:
            for idx, item in enumerate(val):
                _check(schema["items"], item, f"{path}[{idx}]")

    _check(schemas[schema_name], instance, "$")


class TestHttpServerLimitsAndFactory(unittest.TestCase):
    """Unit tests for HttpServerLimits validation and create_http_server factory errors."""

    def test_default_limits_and_to_dict(self) -> None:
        lim = HttpServerLimits()
        self.assertEqual(lim.max_request_body_bytes, 1_048_576)
        self.assertEqual(lim.max_url_length, 2048)
        self.assertEqual(lim.max_header_count, 64)
        self.assertEqual(lim.max_json_depth, 24)
        self.assertEqual(lim.max_json_keys, 200)
        self.assertEqual(lim.max_json_array_items, 500)
        self.assertEqual(lim.rate_limit_per_minute, 120)
        self.assertEqual(lim.rate_limit_burst, 30)
        self.assertEqual(lim.max_budget_cap, 2_000_000)
        self.assertEqual(lim.request_timeout_sec, 10.0)
        self.assertEqual(lim.max_sse_events, 20)
        as_dict = lim.to_dict()
        self.assertEqual(as_dict["max_json_depth"], 24)
        self.assertEqual(as_dict["max_budget_cap"], 2_000_000)
        self.assertEqual(as_dict["max_sse_events"], 20)

    def test_max_sse_events_limit_validation(self) -> None:
        with self.assertRaises(ValueError):
            HttpServerLimits(max_sse_events=0)
        with self.assertRaises(ValueError):
            HttpServerLimits(max_sse_events=False)  # type: ignore[arg-type]

    def test_unit_etag_and_gzip_negotiation_helpers(self) -> None:
        tag = compute_strong_etag(b"hello ctxpack")
        self.assertRegex(tag, r'^"[0-9a-f]{64}"$')
        self.assertEqual(tag, f'"{hashlib.sha256(b"hello ctxpack").hexdigest()}"')

        self.assertTrue(if_none_match_matches(tag, tag))
        self.assertTrue(if_none_match_matches(f'"deadbeef", W/{tag}', tag))
        self.assertTrue(if_none_match_matches("*", tag))
        self.assertFalse(if_none_match_matches('"0000"', tag))
        self.assertFalse(if_none_match_matches(None, tag))

        self.assertTrue(client_accepts_gzip("gzip"))
        self.assertTrue(client_accepts_gzip("br, deflate, gzip;q=0.7"))
        self.assertTrue(client_accepts_gzip("x-gzip;q=1.0"))
        self.assertTrue(client_accepts_gzip("*;q=0.5"))
        self.assertFalse(client_accepts_gzip("gzip;q=0"))
        self.assertFalse(client_accepts_gzip("gzip;q=0, *;q=1"))
        self.assertFalse(client_accepts_gzip("gzip;q=invalid"))
        self.assertFalse(client_accepts_gzip("br, identity"))
        self.assertFalse(client_accepts_gzip(None))

    def test_invalid_limits_rejected(self) -> None:
        with self.assertRaises(ValueError):
            HttpServerLimits(max_request_body_bytes=0)
        with self.assertRaises(ValueError):
            HttpServerLimits(max_json_depth=-1)
        with self.assertRaises(ValueError):
            HttpServerLimits(rate_limit_per_minute=0)
        with self.assertRaises(ValueError):
            HttpServerLimits(request_timeout_sec=0.0)
        with self.assertRaises(ValueError):
            HttpServerLimits(max_header_count=True)  # type: ignore[arg-type]

    def test_create_http_server_invalid_root_and_docs_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            missing = tmp_path / "does_not_exist"
            with self.assertRaises(FileNotFoundError):
                create_http_server(missing, port=0)

            file_target = tmp_path / "single.txt"
            file_target.write_text("hi", encoding="utf-8")
            with self.assertRaises(ValueError):
                create_http_server(file_target, port=0)

            with self.assertRaises(FileNotFoundError):
                create_http_server(tmp_path, port=0, docs_dir=tmp_path / "no_such_docs")


class TestCtxpackHttpRestAndOpenApi(unittest.TestCase):
    """End-to-end tests for REST routes, OpenAPI 3.1 contract parity, MCP, and Studio hosting."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.workspace = Path(cls._tmp.name) / "demo_repo"
        cls.workspace.mkdir(parents=True, exist_ok=True)
        _write_sample_workspace(cls.workspace, with_docs=True)

        # High burst cap so 40+ rapid tests in this suite never collide with the default 30 burst
        cls.server = create_http_server(
            cls.workspace,
            host="127.0.0.1",
            port=0,
            limits=HttpServerLimits(rate_limit_per_minute=6000, rate_limit_burst=500),
        )
        cls.port = cls.server.server_port
        cls._thread = threading.Thread(
            target=cls.server.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        )
        cls._thread.start()
        cls.openapi_spec = build_openapi_spec(host="127.0.0.1", port=cls.port)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls._thread.join(timeout=5.0)
        cls.server.server_close()
        cls._tmp.cleanup()

    def test_health_endpoint_and_security_headers(self) -> None:
        status, headers, raw = _http_request(self.port, "GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertEqual(headers["referrer-policy"], "no-referrer")
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertIn("ratelimit-limit", headers)
        self.assertIn("ratelimit-remaining", headers)
        self.assertIn("ratelimit-reset", headers)
        self.assertTrue(self.server.base_url.startswith("http://127.0.0.1:"))

        data = json.loads(raw.decode("utf-8"))
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["service"], "ctxpack")
        self.assertEqual(data["version"], __version__)
        self.assertEqual(data["root"], "demo_repo")
        _assert_matches_openapi_schema(self, self.openapi_spec, "HealthResponse", data)

    def test_default_server_health_reports_exact_default_limits(self) -> None:
        srv = create_http_server(self.workspace, port=0)
        with _running_server(srv):
            status, headers, raw = _http_request(srv.server_port, "GET", "/health")
            self.assertEqual(status, 200)
            self.assertEqual(headers["ratelimit-limit"], "30")
            self.assertEqual(headers["ratelimit-remaining"], "29")
            data = json.loads(raw.decode("utf-8"))
            self.assertEqual(data["limits"]["rate_limit_per_minute"], 120)
            self.assertEqual(data["limits"]["rate_limit_burst"], 30)
            self.assertEqual(data["limits"]["max_request_body_bytes"], 1_048_576)

    def test_head_health_returns_empty_body_with_headers(self) -> None:
        status, headers, raw = _http_request(self.port, "HEAD", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(raw, b"")
        self.assertGreater(int(headers["content-length"]), 10)
        self.assertEqual(headers["x-content-type-options"], "nosniff")

    def test_openapi_31_spec_completeness_and_ref_integrity(self) -> None:
        status, _headers, raw = _http_request(self.port, "GET", "/openapi.json")
        self.assertEqual(status, 200)
        spec = json.loads(raw.decode("utf-8"))

        self.assertEqual(spec["openapi"], "3.1.0")
        self.assertEqual(spec["info"]["version"], __version__)
        expected_paths = {
            "/health",
            "/openapi.json",
            "/api/v1/tree",
            "/api/v1/models",
            "/api/v1/graph",
            "/api/v1/audit-secrets",
            "/api/v1/events",
            "/api/v1/bundle",
            "/api/v1/slice",
            "/api/v1/diff",
            "/api/v1/trace",
            "/api/v1/delta",
            "/api/v1/json/compact",
            "/mcp",
            "/api/v1/mcp",
        }
        self.assertTrue(expected_paths.issubset(set(spec["paths"].keys())))

        schemas = spec["components"]["schemas"]
        stack: list[Any] = [spec]
        ref_count = 0
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                if "$ref" in node:
                    ref_str = node["$ref"]
                    self.assertTrue(ref_str.startswith("#/components/schemas/"))
                    target_name = ref_str.split("/")[-1]
                    self.assertIn(target_name, schemas)
                    ref_count += 1
                stack.extend(node.values())
            elif isinstance(node, list):
                stack.extend(node)
        self.assertGreaterEqual(ref_count, 20)

    def test_api_v1_tree_default_and_filtered(self) -> None:
        status, _headers, raw = _http_request(self.port, "GET", "/api/v1/tree?top=3")
        self.assertEqual(status, 200)
        data = json.loads(raw.decode("utf-8"))
        _assert_matches_openapi_schema(self, self.openapi_spec, "TreeResponse", data)
        self.assertGreaterEqual(data["total_files"], 6)
        self.assertLessEqual(len(data["top_files"]), 3)
        self.assertGreaterEqual(len(data["files"]), 6)

        status2, _, raw2 = _http_request(
            self.port,
            "GET",
            "/api/v1/tree?subpath=src&include=*.py&exclude=*helpers*",
        )
        self.assertEqual(status2, 200)
        sub_data = json.loads(raw2.decode("utf-8"))
        self.assertEqual(sub_data["subpath"], "src")
        paths = [f["path"] for f in sub_data["files"]]
        self.assertIn("src/sample/engine.py", paths)
        self.assertNotIn("src/sample/helpers.py", paths)

    def test_api_v1_tree_invalid_params_and_not_found(self) -> None:
        status, _, raw = _http_request(self.port, "GET", "/api/v1/tree?top=0")
        self.assertEqual(status, 400)
        _assert_matches_openapi_schema(
            self,
            self.openapi_spec,
            "ErrorResponse",
            json.loads(raw.decode("utf-8")),
        )

        status_abc, _, _ = _http_request(self.port, "GET", "/api/v1/tree?top=notanint")
        self.assertEqual(status_abc, 400)

        status_nf, _, _ = _http_request(self.port, "GET", "/api/v1/tree?subpath=nonexistent_dir")
        self.assertEqual(status_nf, 404)

    def test_api_v1_models_workspace_and_custom_tokens(self) -> None:
        status, _, raw = _http_request(self.port, "GET", "/api/v1/models")
        self.assertEqual(status, 200)
        data = json.loads(raw.decode("utf-8"))
        _assert_matches_openapi_schema(self, self.openapi_spec, "ModelsResponse", data)
        self.assertGreater(data["repo_tokens"], 0)
        self.assertIsNotNone(data["skeleton_repo_tokens"])
        self.assertGreaterEqual(len(data["models"]), 8)

        status2, _, raw2 = _http_request(self.port, "GET", "/api/v1/models?tokens=95k")
        self.assertEqual(status2, 200)
        data2 = json.loads(raw2.decode("utf-8"))
        self.assertEqual(data2["repo_tokens"], 95_000)
        self.assertIsNone(data2["skeleton_repo_tokens"])
        by_id = {m["id"]: m for m in data2["models"]}
        self.assertFalse(by_id["llama-3-8k"]["fits"])
        self.assertTrue(by_id["gpt-4o"]["fits"])

        status_bad, _, _ = _http_request(self.port, "GET", "/api/v1/models?tokens=-100")
        self.assertEqual(status_bad, 400)

    def test_api_v1_graph_json_mermaid_and_map_formats(self) -> None:
        for fmt, marker in (
            ("json", ""),
            ("mermaid", "flowchart LR"),
            ("map", "## Repository Map"),
        ):
            status, _, raw = _http_request(
                self.port,
                "GET",
                f"/api/v1/graph?max_nodes=10&format={fmt}",
            )
            self.assertEqual(status, 200)
            data = json.loads(raw.decode("utf-8"))
            _assert_matches_openapi_schema(self, self.openapi_spec, "GraphResponse", data)
            self.assertEqual(data["format"], fmt)
            self.assertGreaterEqual(data["node_count"], 3)
            self.assertGreaterEqual(data["edge_count"], 2)
            if marker:
                self.assertIn(marker, data["rendered"])

        bad_status, _, _ = _http_request(self.port, "GET", "/api/v1/graph?format=graphviz")
        self.assertEqual(bad_status, 400)

    def test_api_v1_audit_secrets(self) -> None:
        status, _, raw = _http_request(self.port, "GET", "/api/v1/audit-secrets")
        self.assertEqual(status, 200)
        data = json.loads(raw.decode("utf-8"))
        _assert_matches_openapi_schema(self, self.openapi_spec, "AuditSecretsResponse", data)
        self.assertTrue(data["clean"])
        self.assertEqual(data["secrets_found"], 0)

    def test_post_bundle_markdown_xml_json_and_query_boost(self) -> None:
        status, _, data = _json_post(
            self.port,
            "/api/v1/bundle",
            {
                "budget": "4k",
                "auto_skeleton": True,
                "smart_rank": True,
                "kv_cache": True,
                "repo_map": True,
                "query": "compute_total tax_rate",
                "output_format": "markdown",
            },
        )
        self.assertEqual(status, 200)
        _assert_matches_openapi_schema(self, self.openapi_spec, "BundleResponse", data)
        self.assertEqual(data["metadata"]["budget"], 4000)
        self.assertGreaterEqual(data["metadata"]["files_included"], 3)
        self.assertIn("compute_total", data["rendered"])
        self.assertIn("## Repository Map", data["repo_map"])

        status_xml, _, xml_data = _json_post(
            self.port,
            "/api/v1/bundle",
            {"model": "gpt-4o", "skeleton": True, "output_format": "xml"},
        )
        self.assertEqual(status_xml, 200)
        self.assertIn("<repository_context", xml_data["rendered"])

        status_json, _, json_data = _json_post(
            self.port,
            "/api/v1/bundle",
            {"window": "32k", "output_format": "json"},
        )
        self.assertEqual(status_json, 200)
        parsed_bundle = json.loads(json_data["rendered"])
        self.assertEqual(parsed_bundle["repository"], "demo_repo")

    def test_post_bundle_rejects_conflicting_options_and_budget_cap(self) -> None:
        status_conflict, _, _ = _json_post(
            self.port,
            "/api/v1/bundle",
            {"skeleton": True, "auto_skeleton": True},
        )
        self.assertEqual(status_conflict, 400)

        status_cap, _, err = _json_post(
            self.port,
            "/api/v1/bundle",
            {"budget": 5_000_000},
        )
        self.assertEqual(status_cap, 422)
        self.assertEqual(err["error"]["code"], "budget_cap_exceeded")

    def test_post_bundle_rejects_unknown_fields_and_invalid_types(self) -> None:
        st_unk, _, err_unk = _json_post(
            self.port,
            "/api/v1/bundle",
            {"unexpected_option": True},
        )
        self.assertEqual(st_unk, 400)
        self.assertEqual(err_unk["error"]["code"], "unknown_fields")

        st_type, _, _ = _json_post(
            self.port,
            "/api/v1/bundle",
            {"skeleton": "not-a-bool"},
        )
        self.assertEqual(st_type, 400)

    def test_post_slice_blast_radius(self) -> None:
        status, _, data = _json_post(
            self.port,
            "/api/v1/slice",
            {
                "targets": ["engine.py"],
                "hops": 1,
                "direction": "both",
                "budget": 2000,
                "auto_skeleton": True,
            },
        )
        self.assertEqual(status, 200)
        _assert_matches_openapi_schema(self, self.openapi_spec, "SliceResponse", data)
        sliced_paths = [e["path"] for e in data["slice_entries"]]
        self.assertIn("src/sample/engine.py", sliced_paths)
        self.assertIn("src/sample/helpers.py", sliced_paths)
        self.assertIn("tests/test_engine.py", sliced_paths)

        status_nf, _, _ = _json_post(
            self.port,
            "/api/v1/slice",
            {"targets": ["missing_module_xyz.py"]},
        )
        self.assertEqual(status_nf, 404)

        status_empty, _, _ = _json_post(
            self.port,
            "/api/v1/slice",
            {"targets": []},
        )
        self.assertEqual(status_empty, 400)

    def test_post_diff_surgical_bundle(self) -> None:
        sample_patch = (
            "diff --git a/src/sample/engine.py b/src/sample/engine.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/sample/engine.py\n"
            "+++ b/src/sample/engine.py\n"
            "@@ -1,5 +1,5 @@\n"
            " from sample.helpers import normalize_amount\n"
            " \n"
            "-def compute_total(items: list[float], tax_rate: float = 0.05) -> float:\n"
            "+def compute_total(items: list[float], tax_rate: float = 0.08) -> float:\n"
            "     subtotal = sum(normalize_amount(x) for x in items)\n"
        )
        status, _, data = _json_post(
            self.port,
            "/api/v1/diff",
            {"diff_text": sample_patch, "budget": 1500, "output_format": "markdown"},
        )
        self.assertEqual(status, 200)
        _assert_matches_openapi_schema(self, self.openapi_spec, "DiffResponse", data)
        self.assertEqual(data["metadata"]["files_included"], 1)
        self.assertIn("compute_total", data["rendered"])

        status_rev, _, _ = _json_post(self.port, "/api/v1/diff", {"rev": "--output=/tmp/x"})
        self.assertEqual(status_rev, 400)

    def test_post_trace_crash_bundle(self) -> None:
        traceback_log = (
            "Traceback (most recent call last):\n"
            '  File "src/sample/engine.py", line 4, in compute_total\n'
            "    subtotal = sum(normalize_amount(x) for x in items)\n"
            '  File "src/sample/helpers.py", line 3, in normalize_amount\n'
            '    raise ValueError("negative value")\n'
            "ValueError: negative value\n"
        )
        status, _, data = _json_post(
            self.port,
            "/api/v1/trace",
            {"trace_text": traceback_log, "context_lines": 4, "budget": 2000},
        )
        self.assertEqual(status, 200)
        _assert_matches_openapi_schema(self, self.openapi_spec, "TraceResponse", data)
        self.assertEqual(data["metadata"]["frames_parsed"], 2)
        self.assertEqual(data["metadata"]["matched_files"], 2)
        matched_paths = [m["path"] for m in data["matched_files"]]
        self.assertIn("src/sample/helpers.py", matched_paths)
        self.assertIn("normalize_amount", data["rendered"])

    def test_post_json_compact_vectors_arrays_and_budget(self) -> None:
        bloated = {
            "embedding": [round(i * 0.0013, 6) for i in range(256)],
            "records": [{"id": i, "bio": "x" * 400} for i in range(80)],
            "nested": {"l1": {"l2": {"l3": {"l4": {"l5": [1, 2, 3, 4]}}}}},
        }
        status, _, data = _json_post(
            self.port,
            "/api/v1/json/compact",
            {
                "json_text": json.dumps(bloated),
                "max_depth": 3,
                "max_array_items": 4,
                "max_keys": 10,
                "max_string_chars": 40,
                "collapse_float_vectors": True,
            },
        )
        self.assertEqual(status, 200)
        _assert_matches_openapi_schema(self, self.openapi_spec, "JsonCompactResponse", data)
        self.assertTrue(data["valid_json"])
        self.assertGreater(data["savings_ratio"], 0.80)
        self.assertEqual(data["stats"]["vectors_collapsed"], 1)
        self.assertGreaterEqual(data["stats"]["arrays_truncated"], 1)
        self.assertGreaterEqual(data["stats"]["strings_truncated"], 1)
        self.assertGreaterEqual(data["stats"]["depth_truncations"], 1)
        reparsed = json.loads(data["compacted_json"])
        self.assertIsInstance(reparsed["embedding"], list)

        status2, _, data2 = _json_post(
            self.port,
            "/api/v1/json/compact",
            {
                "data": {"items": [f"entry-{i}-" + ("z" * 80) for i in range(60)]},
                "token_budget": 120,
            },
        )
        self.assertEqual(status2, 200)
        self.assertLessEqual(data2["compacted_tokens"], 120)

    def test_post_json_compact_validation_errors(self) -> None:
        st_missing, _, _ = _json_post(self.port, "/api/v1/json/compact", {})
        self.assertEqual(st_missing, 400)

        st_bad_str, _, _ = _json_post(
            self.port,
            "/api/v1/json/compact",
            {"json_text": "{broken_json"},
        )
        self.assertEqual(st_bad_str, 400)

        st_range, _, _ = _json_post(
            self.port,
            "/api/v1/json/compact",
            {"data": {"a": 1}, "max_depth": 0},
        )
        self.assertEqual(st_range, 422)

    def test_streamable_http_mcp_lifecycle_and_notifications(self) -> None:
        st_init, _, init_resp = _json_post(
            self.port,
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "http-test", "version": "1.0"},
                },
            },
        )
        self.assertEqual(st_init, 200)
        self.assertEqual(init_resp["result"]["protocolVersion"], "2025-03-26")

        st_notif, hdr_notif, notif_body = _json_post(
            self.port,
            "/mcp",
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        self.assertEqual(st_notif, 202)
        self.assertEqual(hdr_notif["content-length"], "0")
        self.assertIsNone(notif_body)

        st_list, _, list_resp = _json_post(
            self.port,
            "/api/v1/mcp",
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        self.assertEqual(st_list, 200)
        tool_names = {t["name"] for t in list_resp["result"]["tools"]}
        self.assertIn("ctxpack_tree", tool_names)
        self.assertIn("ctxpack_bundle", tool_names)

        st_call, _, call_resp = _json_post(
            self.port,
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": "call-1",
                "method": "tools/call",
                "params": {"name": "ctxpack_tree", "arguments": {"top": 5}},
            },
        )
        self.assertEqual(st_call, 200)
        self.assertFalse(call_resp["result"]["isError"])
        tree_json = json.loads(call_resp["result"]["content"][0]["text"])
        self.assertEqual(tree_json["workspace"], "demo_repo")

        st_get_mcp, get_mcp_hdrs, _ = _http_request(self.port, "GET", "/mcp")
        self.assertEqual(st_get_mcp, 405)
        self.assertIn("POST", get_mcp_hdrs["allow"])

        # Malformed JSON on /mcp returns JSON-RPC 2.0 -32700 Parse error frame without crashing
        st_parse_err, _, raw_parse_err = _http_request(
            self.port,
            "POST",
            "/mcp",
            body=b"{malformed_jsonrpc",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_parse_err, 200)
        parsed_err = json.loads(raw_parse_err.decode("utf-8"))
        self.assertEqual(parsed_err["jsonrpc"], "2.0")
        self.assertEqual(parsed_err["error"]["code"], -32700)

    def test_mcp_jsonrpc_batches_and_notification_only_batch(self) -> None:
        # Mixed request + notification batch returns array with only the request response
        st_batch, _, batch_resp = _json_post(
            self.port,
            "/mcp",
            [
                {"jsonrpc": "2.0", "id": 10, "method": "ping"},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
            ],
        )
        self.assertEqual(st_batch, 200)
        self.assertIsInstance(batch_resp, list)
        self.assertEqual(len(batch_resp), 1)
        self.assertEqual(batch_resp[0]["id"], 10)

        # Notification-only batch returns 202 Accepted with empty body
        st_nb, hdr_nb, body_nb = _json_post(
            self.port,
            "/mcp",
            [
                {"jsonrpc": "2.0", "method": "notifications/progress"},
                {"jsonrpc": "2.0", "method": "notifications/cancelled"},
            ],
        )
        self.assertEqual(st_nb, 202)
        self.assertEqual(hdr_nb["content-length"], "0")
        self.assertIsNone(body_nb)

    def test_method_not_allowed_405_and_unknown_routes_404(self) -> None:
        st_post_health, hdr_ph, _ = _json_post(self.port, "/health", {})
        self.assertEqual(st_post_health, 405)
        self.assertIn("GET", hdr_ph["allow"])

        st_get_bundle, hdr_gb, _ = _http_request(self.port, "GET", "/api/v1/bundle")
        self.assertEqual(st_get_bundle, 405)
        self.assertIn("POST", hdr_gb["allow"])

        st_unk_get, _, _ = _http_request(self.port, "GET", "/api/v1/does-not-exist")
        self.assertEqual(st_unk_get, 404)

        st_unk_post, _, _ = _json_post(self.port, "/api/v1/does-not-exist", {})
        self.assertEqual(st_unk_post, 404)

    def test_static_studio_routes_served_with_accurate_mime_types(self) -> None:
        for route, expected_ct, snippet in (
            ("/", "text/html", "Context Window Studio"),
            ("/index.html", "text/html", "studio-root"),
            ("/styles.css", "text/css", "#0f172a"),
            ("/app.js", "application/javascript", "__CTXPACK_STUDIO_LOADED__"),
        ):
            status, headers, raw = _http_request(self.port, "GET", route)
            self.assertEqual(status, 200, f"Expected 200 for {route}")
            self.assertIn(expected_ct, headers["content-type"])
            self.assertEqual(headers["x-content-type-options"], "nosniff")
            self.assertEqual(headers["x-frame-options"], "DENY")
            self.assertIn(snippet, raw.decode("utf-8"))

        st_missing, _, _ = _http_request(self.port, "GET", "/missing-asset.js")
        self.assertEqual(st_missing, 404)


class TestHttpServerSecurityAndHardening(unittest.TestCase):
    """Adversarial security tests for 401/403/413/414/415/422/429/431, CORS, secrets & Studio."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name) / "sec_repo"
        self.workspace.mkdir(parents=True, exist_ok=True)
        _write_sample_workspace(self.workspace, with_docs=False)
        (Path(self._tmp.name) / "outside_secret.txt").write_text("TOP_SECRET", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_studio_fallback_when_docs_dir_absent(self) -> None:
        srv = create_http_server(self.workspace, port=0)
        with _running_server(srv):
            status, headers, raw = _http_request(srv.server_port, "GET", "/")
            self.assertEqual(status, 200)
            self.assertIn("text/html", headers["content-type"])
            self.assertIn("Live Context Server", raw.decode("utf-8"))

            st_404, _, _ = _http_request(srv.server_port, "GET", "/app.js")
            self.assertEqual(st_404, 404)

    def test_explicit_docs_dir_override(self) -> None:
        custom_docs = Path(self._tmp.name) / "custom_studio"
        custom_docs.mkdir(parents=True, exist_ok=True)
        (custom_docs / "index.html").write_text("<h1>Custom Studio</h1>", encoding="utf-8")

        srv = create_http_server(self.workspace, port=0, docs_dir=custom_docs)
        with _running_server(srv):
            st, _, raw = _http_request(srv.server_port, "GET", "/")
            self.assertEqual(st, 200)
            self.assertIn("Custom Studio", raw.decode("utf-8"))

    def test_secret_redaction_across_bundle_diff_trace_and_audit(self) -> None:
        fake_gh_token = "ghp_" + ("A1b2C3d4E5" * 4)
        (self.workspace / "config_creds.py").write_text(
            f'GITHUB_API_TOKEN = "{fake_gh_token}"\n',
            encoding="utf-8",
        )
        srv = create_http_server(self.workspace, port=0)
        with _running_server(srv):
            # 1. Audit endpoint finds and masks secret
            st_aud, _, aud_raw = _http_request(srv.server_port, "GET", "/api/v1/audit-secrets")
            self.assertEqual(st_aud, 200)
            aud_data = json.loads(aud_raw.decode("utf-8"))
            self.assertFalse(aud_data["clean"])
            self.assertGreaterEqual(aud_data["secrets_found"], 1)
            self.assertNotIn(fake_gh_token, aud_raw.decode("utf-8"))

            # 2. Bundle endpoint redacts secret automatically
            st_bun, _, bun_data = _json_post(srv.server_port, "/api/v1/bundle", {})
            self.assertEqual(st_bun, 200)
            self.assertGreaterEqual(bun_data["metadata"]["redactions"], 1)
            self.assertNotIn(fake_gh_token, bun_data["rendered"])
            self.assertIn("[REDACTED:", bun_data["rendered"])

            # 3. Trace endpoint redacts secret in crash logs & focal source
            st_tr, _, tr_data = _json_post(
                srv.server_port,
                "/api/v1/trace",
                {
                    "trace_text": (
                        "Traceback (most recent call last):\n"
                        '  File "config_creds.py", line 1, in <module>\n'
                        f"RuntimeError: failed with token {fake_gh_token}\n"
                    )
                },
            )
            self.assertEqual(st_tr, 200)
            self.assertNotIn(fake_gh_token, tr_data["rendered"])

    def test_413_oversized_content_length_and_chunked_body(self) -> None:
        limits = HttpServerLimits(max_request_body_bytes=512)
        srv = create_http_server(self.workspace, port=0, limits=limits)
        with _running_server(srv):
            big_payload = json.dumps({"subpath": ".", "include": ["a" * 800]}).encode("utf-8")
            status, _, raw = _http_request(
                srv.server_port,
                "POST",
                "/api/v1/bundle",
                body=big_payload,
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(status, 413)
            self.assertEqual(json.loads(raw.decode("utf-8"))["error"]["code"], "payload_too_large")

            small_json = b'{"subpath":"."}'
            valid_chunked = (
                f"{len(small_json):x}\r\n".encode("ascii") + small_json + b"\r\n0\r\n\r\n"
            )
            with closing(HTTPConnection("127.0.0.1", srv.server_port, timeout=5.0)) as conn:
                conn.putrequest("POST", "/api/v1/bundle")
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Transfer-Encoding", "chunked")
                conn.putheader("Connection", "close")
                conn.endheaders()
                conn.send(valid_chunked)
                resp_ok = conn.getresponse()
                resp_ok.read()
                self.assertEqual(resp_ok.status, 200)

            oversized_chunk = b"x" * 700
            bad_chunked = (
                f"{len(oversized_chunk):x}\r\n".encode("ascii")
                + oversized_chunk
                + b"\r\n0\r\n\r\n"
            )
            with closing(HTTPConnection("127.0.0.1", srv.server_port, timeout=5.0)) as conn:
                conn.putrequest("POST", "/api/v1/bundle")
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Transfer-Encoding", "chunked")
                conn.putheader("Connection", "close")
                conn.endheaders()
                conn.send(bad_chunked)
                resp_413 = conn.getresponse()
                body_413 = json.loads(resp_413.read().decode("utf-8"))
                self.assertEqual(resp_413.status, 413)
                self.assertEqual(body_413["error"]["code"], "payload_too_large")

    def test_415_unsupported_media_type_and_400_malformed_json(self) -> None:
        srv = create_http_server(self.workspace, port=0)
        with _running_server(srv):
            st_415, _, raw_415 = _http_request(
                srv.server_port,
                "POST",
                "/api/v1/bundle",
                body=b'{"subpath": "."}',
                headers={"Content-Type": "text/plain"},
            )
            self.assertEqual(st_415, 415)
            self.assertEqual(
                json.loads(raw_415.decode("utf-8"))["error"]["code"],
                "unsupported_media_type",
            )

            st_no_ct, _, _ = _http_request(
                srv.server_port,
                "POST",
                "/mcp",
                body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            )
            self.assertEqual(st_no_ct, 415)

            st_400, _, raw_400 = _http_request(
                srv.server_port,
                "POST",
                "/api/v1/bundle",
                body=b'{"subpath": broken_json}',
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(st_400, 400)
            self.assertEqual(json.loads(raw_400.decode("utf-8"))["error"]["code"], "invalid_json")

            st_empty, _, _ = _http_request(
                srv.server_port,
                "POST",
                "/api/v1/bundle",
                body=b"   ",
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(st_empty, 400)

            st_nan, _, _ = _http_request(
                srv.server_port,
                "POST",
                "/api/v1/bundle",
                body=b'{"fill_target": NaN}',
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(st_nan, 400)

    def test_422_5000_deep_array_json_bombs_without_recursion_crash(self) -> None:
        limits = HttpServerLimits(max_json_depth=16, max_json_keys=25, max_json_array_items=30)
        srv = create_http_server(self.workspace, port=0, limits=limits)
        with _running_server(srv):
            deep_bomb = ("[" * 5000 + "]" * 5000).encode("utf-8")
            for endpoint in ("/api/v1/bundle", "/api/v1/json/compact", "/mcp"):
                st, _, raw = _http_request(
                    srv.server_port,
                    "POST",
                    endpoint,
                    body=deep_bomb,
                    headers={"Content-Type": "application/json"},
                )
                self.assertEqual(st, 422, f"Expected 422 on {endpoint}")
                self.assertEqual(
                    json.loads(raw.decode("utf-8"))["error"]["code"],
                    "json_depth_exceeded",
                )

            st_emb, _, emb_err = _json_post(
                srv.server_port,
                "/api/v1/json/compact",
                {"json_text": "[" * 5000 + "]" * 5000},
            )
            self.assertEqual(st_emb, 422)
            self.assertEqual(emb_err["error"]["code"], "json_depth_exceeded")

    def test_422_500_deep_object_bomb_and_container_caps(self) -> None:
        limits = HttpServerLimits(max_json_depth=24, max_json_keys=20, max_json_array_items=25)
        srv = create_http_server(self.workspace, port=0, limits=limits)
        with _running_server(srv):
            obj_bomb = ('{"a":' * 500 + "1" + "}" * 500).encode("utf-8")
            st_obj, _, raw_obj = _http_request(
                srv.server_port,
                "POST",
                "/api/v1/bundle",
                body=obj_bomb,
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(st_obj, 422)
            self.assertEqual(
                json.loads(raw_obj.decode("utf-8"))["error"]["code"],
                "json_depth_exceeded",
            )

            too_many_keys = {f"k{i}": i for i in range(25)}
            st_keys, _, keys_err = _json_post(srv.server_port, "/api/v1/bundle", too_many_keys)
            self.assertEqual(st_keys, 422)
            self.assertEqual(keys_err["error"]["code"], "json_keys_exceeded")

            st_arr, _, arr_err = _json_post(
                srv.server_port,
                "/api/v1/bundle",
                {"include": [f"*.ext{i}" for i in range(30)]},
            )
            self.assertEqual(st_arr, 422)
            self.assertEqual(arr_err["error"]["code"], "json_array_exceeded")

    def test_414_uri_too_long_and_431_too_many_headers(self) -> None:
        limits = HttpServerLimits(max_url_length=120, max_header_count=8)
        srv = create_http_server(self.workspace, port=0, limits=limits)
        with _running_server(srv):
            long_path = "/api/v1/tree?subpath=" + ("a" * 160)
            st_414, _, raw_414 = _http_request(srv.server_port, "GET", long_path)
            self.assertEqual(st_414, 414)
            self.assertEqual(json.loads(raw_414.decode("utf-8"))["error"]["code"], "uri_too_long")

            many_headers = {f"X-Custom-{i}": "1" for i in range(12)}
            st_431, _, raw_431 = _http_request(
                srv.server_port,
                "GET",
                "/health",
                headers=many_headers,
            )
            self.assertEqual(st_431, 431)
            self.assertEqual(
                json.loads(raw_431.decode("utf-8"))["error"]["code"],
                "too_many_headers",
            )

    def test_403_path_traversal_sandboxing(self) -> None:
        srv = create_http_server(self.workspace, port=0)
        with _running_server(srv):
            st_q, _, _ = _http_request(srv.server_port, "GET", "/api/v1/tree?subpath=../")
            self.assertEqual(st_q, 403)

            st_url, _, _ = _http_request(srv.server_port, "GET", "/%2e%2e/outside_secret.txt")
            self.assertEqual(st_url, 403)

            st_b, _, _ = _json_post(
                srv.server_port,
                "/api/v1/bundle",
                {"subpath": "../outside_secret.txt"},
            )
            self.assertEqual(st_b, 403)

            st_s, _, _ = _json_post(
                srv.server_port,
                "/api/v1/slice",
                {"targets": ["../../outside_secret.txt"]},
            )
            self.assertEqual(st_s, 403)

    def test_401_bearer_auth_enforcement_with_public_health_and_studio(self) -> None:
        secret_tok = "ctx_live_secret_token_998877"
        srv = create_http_server(self.workspace, port=0, auth_token=secret_tok)
        with _running_server(srv):
            st_health, _, _ = _http_request(srv.server_port, "GET", "/health")
            self.assertEqual(st_health, 200)
            st_root, _, _ = _http_request(srv.server_port, "GET", "/")
            self.assertEqual(st_root, 200)

            st_unauth, hdr_unauth, _ = _http_request(srv.server_port, "GET", "/api/v1/tree")
            self.assertEqual(st_unauth, 401)
            self.assertEqual(hdr_unauth["www-authenticate"], "Bearer")

            st_basic, _, _ = _http_request(
                srv.server_port,
                "GET",
                "/api/v1/tree",
                headers={"Authorization": "Basic dXNlcjpwYXNz"},
            )
            self.assertEqual(st_basic, 401)

            st_wrong, _, _ = _http_request(
                srv.server_port,
                "GET",
                "/api/v1/tree",
                headers={"Authorization": "Bearer wrong_token_value"},
            )
            self.assertEqual(st_wrong, 401)

            st_mcp_unauth, _, _ = _json_post(
                srv.server_port,
                "/mcp",
                {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            )
            self.assertEqual(st_mcp_unauth, 401)

            auth_hdr = {"Authorization": f"Bearer {secret_tok}"}
            st_ok, _, _ = _http_request(
                srv.server_port,
                "GET",
                "/api/v1/tree",
                headers=auth_hdr,
            )
            self.assertEqual(st_ok, 200)

            st_mcp_ok, _, mcp_res = _json_post(
                srv.server_port,
                "/mcp",
                {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                headers=auth_hdr,
            )
            self.assertEqual(st_mcp_ok, 200)
            self.assertEqual(mcp_res["result"], {})

    def test_deterministic_token_bucket_rate_limiting_zero_sleep(self) -> None:
        fake_now = [1000.0]
        limits = HttpServerLimits(rate_limit_per_minute=60, rate_limit_burst=3)
        srv = create_http_server(
            self.workspace,
            port=0,
            limits=limits,
            time_fn=lambda: fake_now[0],
        )
        with _running_server(srv):
            for expected_remaining in ("2", "1", "0"):
                st, hdrs, _ = _http_request(srv.server_port, "GET", "/health")
                self.assertEqual(st, 200)
                self.assertEqual(hdrs["ratelimit-limit"], "3")
                self.assertEqual(hdrs["ratelimit-remaining"], expected_remaining)

            st_429, hdr_429, raw_429 = _http_request(srv.server_port, "GET", "/health")
            self.assertEqual(st_429, 429)
            self.assertEqual(hdr_429["ratelimit-limit"], "3")
            self.assertEqual(hdr_429["ratelimit-remaining"], "0")
            self.assertEqual(hdr_429["retry-after"], "1")
            self.assertEqual(
                json.loads(raw_429.decode("utf-8"))["error"]["code"],
                "rate_limit_exceeded",
            )

            fake_now[0] += 2.0
            st_refilled, hdr_refilled, _ = _http_request(srv.server_port, "GET", "/health")
            self.assertEqual(st_refilled, 200)
            self.assertEqual(hdr_refilled["ratelimit-remaining"], "1")

    def test_rate_limiter_caps_burst_when_rpm_is_low(self) -> None:
        fake_now = [500.0]
        limits = HttpServerLimits(rate_limit_per_minute=2)  # default burst=30 capped to 2
        srv = create_http_server(
            self.workspace,
            port=0,
            limits=limits,
            time_fn=lambda: fake_now[0],
        )
        with _running_server(srv):
            self.assertEqual(_http_request(srv.server_port, "GET", "/health")[0], 200)
            self.assertEqual(_http_request(srv.server_port, "GET", "/health")[0], 200)
            st_third, hdr_third, _ = _http_request(srv.server_port, "GET", "/health")
            self.assertEqual(st_third, 429)
            self.assertEqual(hdr_third["ratelimit-limit"], "2")
            self.assertEqual(hdr_third["retry-after"], "30")

    def test_cors_origins_and_options_preflight(self) -> None:
        srv = create_http_server(
            self.workspace,
            port=0,
            cors_origins=("http://localhost:5173",),
        )
        with _running_server(srv):
            st_opt, hdr_opt, body_opt = _http_request(
                srv.server_port,
                "OPTIONS",
                "/api/v1/bundle",
                headers={"Origin": "http://localhost:5173"},
            )
            self.assertEqual(st_opt, 204)
            self.assertEqual(body_opt, b"")
            self.assertEqual(hdr_opt["access-control-allow-origin"], "http://localhost:5173")
            self.assertIn("POST", hdr_opt["access-control-allow-methods"])

            st_other, hdr_other, _ = _http_request(
                srv.server_port,
                "GET",
                "/health",
                headers={"Origin": "https://evil.example"},
            )
            self.assertEqual(st_other, 200)
            self.assertNotIn("access-control-allow-origin", hdr_other)

    def test_wildcard_cors_origin(self) -> None:
        srv = create_http_server(self.workspace, port=0, cors_origins=("*",))
        with _running_server(srv):
            st, hdr, _ = _http_request(
                srv.server_port,
                "GET",
                "/health",
                headers={"Origin": "https://any-client.example"},
            )
            self.assertEqual(st, 200)
            self.assertEqual(hdr["access-control-allow-origin"], "*")

    def test_json_compact_redacts_embedded_secrets(self) -> None:
        fake_key = "ghp_" + ("Z9y8X7w6V5" * 4)
        srv = create_http_server(self.workspace, port=0)
        with _running_server(srv):
            st, _, data = _json_post(
                srv.server_port,
                "/api/v1/json/compact",
                {"data": {"token": fake_key, "items": list(range(20))}, "max_array_items": 3},
            )
            self.assertEqual(st, 200)
            self.assertNotIn(fake_key, data["compacted_json"])
            self.assertIn("[REDACTED:", data["compacted_json"])


def _parse_sse_frames(raw_sse: bytes) -> list[tuple[str, str, dict[str, Any]]]:
    """Parse W3C Server-Sent Events bytes into `(id, event_type, json_data)` tuples."""
    text = raw_sse.decode("utf-8")
    blocks = [blk for blk in text.split("\n\n") if blk.strip()]
    frames: list[tuple[str, str, dict[str, Any]]] = []
    for blk in blocks:
        ev_id = ""
        ev_name = "message"
        data_lines: list[str] = []
        for line in blk.splitlines():
            if line.startswith("id:"):
                ev_id = line[3:].strip()
            elif line.startswith("event:"):
                ev_name = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].strip())
        frames.append((ev_id, ev_name, json.loads("\n".join(data_lines))))
    return frames


class TestHttpServerV15CachingGzipSseAndDelta(unittest.TestCase):
    """v1.5.0 HTTP transport tests: ETag/304, Accept-Encoding: gzip, SSE /api/v1/events, and POST /api/v1/delta."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name) / "v15_repo"
        self.workspace.mkdir(parents=True, exist_ok=True)
        _write_sample_workspace(self.workspace, with_docs=True)
        # Make index.html > 512 bytes so static gzip compression can also be exercised
        big_html = (
            "<!doctype html><html><head><title>Context Window Studio v1.5</title></head><body>"
            + ("<p>Zero-dependency context window engineering studio.</p>\n" * 16)
            + "</body></html>\n"
        )
        (self.workspace / "docs" / "index.html").write_text(big_html, encoding="utf-8")
        self.openapi_spec = build_openapi_spec()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_strong_sha256_etag_emitted_on_get_json_and_static_routes(self) -> None:
        srv = create_http_server(self.workspace, port=0)
        etag_re = re.compile(r'^"[0-9a-f]{64}"$')
        with _running_server(srv):
            for route in (
                "/openapi.json",
                "/api/v1/tree",
                "/api/v1/models",
                "/api/v1/graph",
                "/index.html",
                "/app.js",
            ):
                st, hdrs, raw = _http_request(srv.server_port, "GET", route)
                self.assertEqual(st, 200, f"Expected 200 on {route}")
                self.assertIn("etag", hdrs, f"Missing ETag on {route}")
                self.assertRegex(hdrs["etag"], etag_re)
                expected_tag = f'"{hashlib.sha256(raw).hexdigest()}"'
                self.assertEqual(hdrs["etag"], expected_tag)

    def test_if_none_match_returns_304_not_modified_with_empty_body(self) -> None:
        srv = create_http_server(self.workspace, port=0)
        with _running_server(srv):
            for route in ("/openapi.json", "/api/v1/tree", "/index.html"):
                st1, hdr1, raw1 = _http_request(srv.server_port, "GET", route)
                self.assertEqual(st1, 200)
                self.assertGreater(len(raw1), 50)
                etag = hdr1["etag"]

                st2, hdr2, raw2 = _http_request(
                    srv.server_port,
                    "GET",
                    route,
                    headers={"If-None-Match": etag},
                )
                self.assertEqual(st2, 304)
                self.assertEqual(raw2, b"")
                self.assertEqual(hdr2["etag"], etag)
                self.assertIn("ratelimit-limit", hdr2)
                self.assertIn("ratelimit-remaining", hdr2)
                self.assertEqual(hdr2["x-content-type-options"], "nosniff")

    def test_if_none_match_comma_list_weak_tag_wildcard_and_mismatch(self) -> None:
        srv = create_http_server(self.workspace, port=0)
        with _running_server(srv):
            _, hdr1, _ = _http_request(srv.server_port, "GET", "/api/v1/models?tokens=64k")
            etag = hdr1["etag"]

            # Comma-separated list with weak W/ prefix matches -> 304
            st_list, _, body_list = _http_request(
                srv.server_port,
                "GET",
                "/api/v1/models?tokens=64k",
                headers={"If-None-Match": f'"deadbeef00", W/{etag}, "other"'},
            )
            self.assertEqual(st_list, 304)
            self.assertEqual(body_list, b"")

            # Wildcard * matches -> 304
            st_star, _, body_star = _http_request(
                srv.server_port,
                "GET",
                "/api/v1/models?tokens=64k",
                headers={"If-None-Match": "*"},
            )
            self.assertEqual(st_star, 304)
            self.assertEqual(body_star, b"")

            # Stale ETag returns fresh 200 payload
            st_miss, _, body_miss = _http_request(
                srv.server_port,
                "GET",
                "/api/v1/models?tokens=64k",
                headers={"If-None-Match": '"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"'},
            )
            self.assertEqual(st_miss, 200)
            self.assertGreater(len(body_miss), 100)

    def test_accept_encoding_gzip_compresses_json_and_static_responses(self) -> None:
        srv = create_http_server(self.workspace, port=0)
        with _running_server(srv):
            # Uncompressed baseline
            st_plain, hdr_plain, raw_plain = _http_request(srv.server_port, "GET", "/openapi.json")
            self.assertEqual(st_plain, 200)
            self.assertNotIn("content-encoding", hdr_plain)
            self.assertGreater(len(raw_plain), 2000)

            # Gzipped GET /openapi.json
            st_gz, hdr_gz, raw_gz = _http_request(
                srv.server_port,
                "GET",
                "/openapi.json",
                headers={"Accept-Encoding": "br, gzip;q=0.9, deflate"},
            )
            self.assertEqual(st_gz, 200)
            self.assertEqual(hdr_gz["content-encoding"], "gzip")
            self.assertIn("Accept-Encoding", hdr_gz["vary"])
            self.assertLess(len(raw_gz), len(raw_plain))
            self.assertEqual(hdr_gz["etag"], hdr_plain["etag"])
            decompressed = gzip.decompress(raw_gz)
            self.assertEqual(decompressed, raw_plain)
            self.assertEqual(json.loads(decompressed.decode("utf-8"))["openapi"], "3.1.0")

            # Gzipped static Studio /index.html (> 512 bytes)
            st_html, hdr_html, raw_html_gz = _http_request(
                srv.server_port,
                "GET",
                "/index.html",
                headers={"Accept-Encoding": "gzip"},
            )
            self.assertEqual(st_html, 200)
            self.assertEqual(hdr_html["content-encoding"], "gzip")
            self.assertIn("Context Window Studio v1.5", gzip.decompress(raw_html_gz).decode("utf-8"))

    def test_accept_encoding_gzip_skips_small_payloads_and_q_zero(self) -> None:
        srv = create_http_server(self.workspace, port=0)
        with _running_server(srv):
            # /styles.css is < 512 bytes -> must remain uncompressed
            st_small, hdr_small, raw_small = _http_request(
                srv.server_port,
                "GET",
                "/styles.css",
                headers={"Accept-Encoding": "gzip"},
            )
            self.assertEqual(st_small, 200)
            self.assertLess(len(raw_small), 512)
            self.assertNotIn("content-encoding", hdr_small)

            # gzip;q=0 explicitly forbids gzip even on large /openapi.json
            st_q0, hdr_q0, raw_q0 = _http_request(
                srv.server_port,
                "GET",
                "/openapi.json",
                headers={"Accept-Encoding": "gzip;q=0"},
            )
            self.assertEqual(st_q0, 200)
            self.assertNotIn("content-encoding", hdr_q0)
            self.assertEqual(json.loads(raw_q0.decode("utf-8"))["openapi"], "3.1.0")

    def test_vary_combines_origin_and_accept_encoding(self) -> None:
        srv = create_http_server(
            self.workspace,
            port=0,
            cors_origins=("http://localhost:5173",),
        )
        with _running_server(srv):
            st, hdr, raw_gz = _http_request(
                srv.server_port,
                "GET",
                "/openapi.json",
                headers={
                    "Origin": "http://localhost:5173",
                    "Accept-Encoding": "gzip",
                },
            )
            self.assertEqual(st, 200)
            self.assertEqual(hdr["access-control-allow-origin"], "http://localhost:5173")
            self.assertEqual(hdr["content-encoding"], "gzip")
            self.assertIn("Origin", hdr["vary"])
            self.assertIn("Accept-Encoding", hdr["vary"])
            self.assertEqual(json.loads(gzip.decompress(raw_gz).decode("utf-8"))["openapi"], "3.1.0")

    def test_sse_events_single_snapshot_default(self) -> None:
        srv = create_http_server(self.workspace, port=0)
        with _running_server(srv):
            st, hdrs, raw = _http_request(srv.server_port, "GET", "/api/v1/events")
            self.assertEqual(st, 200)
            self.assertIn("text/event-stream", hdrs["content-type"])
            self.assertEqual(hdrs["cache-control"], "no-cache")
            self.assertEqual(hdrs["x-content-type-options"], "nosniff")
            self.assertIn("ratelimit-remaining", hdrs)

            frames = _parse_sse_frames(raw)
            self.assertEqual(len(frames), 1)
            ev_id, ev_name, payload = frames[0]
            self.assertEqual(ev_id, "1")
            self.assertEqual(ev_name, "workspace_snapshot")
            _assert_matches_openapi_schema(
                self,
                self.openapi_spec,
                "WorkspaceSnapshotEvent",
                payload,
            )
            self.assertEqual(payload["root"], "v15_repo")
            self.assertGreaterEqual(payload["total_files"], 6)
            self.assertGreater(payload["total_tokens"], 0)

    def test_sse_events_multi_frame_and_max_sse_events_clamping(self) -> None:
        limits = HttpServerLimits(max_sse_events=3)
        srv = create_http_server(self.workspace, port=0, limits=limits)
        with _running_server(srv):
            st, _, raw = _http_request(
                srv.server_port,
                "GET",
                "/api/v1/events?max_events=2&interval_ms=5",
            )
            self.assertEqual(st, 200)
            frames = _parse_sse_frames(raw)
            self.assertEqual(len(frames), 2)
            self.assertEqual([f[0] for f in frames], ["1", "2"])
            self.assertEqual([f[2]["sequence"] for f in frames], [1, 2])
            self.assertEqual(frames[1][2]["max_events"], 2)

            # Requesting max_events=50 clamps to limits.max_sse_events (3)
            st_clamp, _, raw_clamp = _http_request(
                srv.server_port,
                "GET",
                "/api/v1/events?max_events=50&interval_ms=0",
            )
            self.assertEqual(st_clamp, 200)
            frames_clamp = _parse_sse_frames(raw_clamp)
            self.assertEqual(len(frames_clamp), 3)
            self.assertEqual(frames_clamp[-1][2]["max_events"], 3)

    def test_sse_events_errors_head_and_method_guards(self) -> None:
        srv = create_http_server(self.workspace, port=0)
        with _running_server(srv):
            self.assertEqual(
                _http_request(srv.server_port, "GET", "/api/v1/events?max_events=0")[0],
                400,
            )
            self.assertEqual(
                _http_request(srv.server_port, "GET", "/api/v1/events?interval_ms=-5")[0],
                400,
            )
            self.assertEqual(
                _http_request(srv.server_port, "GET", "/api/v1/events?subpath=../")[0],
                403,
            )
            st_head, _, body_head = _http_request(srv.server_port, "HEAD", "/api/v1/events")
            self.assertEqual(st_head, 200)
            self.assertEqual(body_head, b"")

            st_post, _, _ = _json_post(srv.server_port, "/api/v1/events", {})
            self.assertEqual(st_post, 405)

    def test_post_delta_zero_changes_achieves_100_percent_savings(self) -> None:
        srv = create_http_server(self.workspace, port=0)
        with _running_server(srv):
            # Turn 1: empty baseline discovers all workspace files and returns current_hashes
            st1, _, turn1 = _json_post(
                srv.server_port,
                "/api/v1/delta",
                {"baseline_hashes": {}},
            )
            self.assertEqual(st1, 200)
            _assert_matches_openapi_schema(self, self.openapi_spec, "DeltaResponse", turn1)
            self.assertGreaterEqual(turn1["metadata"]["added_count"], 6)
            self.assertEqual(turn1["metadata"]["unchanged_count"], 0)

            # Turn 2: unchanged workspace against Turn 1 hashes -> 0 changed, 100% savings
            st2, _, turn2 = _json_post(
                srv.server_port,
                "/api/v1/delta",
                {"baseline_hashes": turn1["current_hashes"]},
            )
            self.assertEqual(st2, 200)
            _assert_matches_openapi_schema(self, self.openapi_spec, "DeltaResponse", turn2)
            self.assertEqual(turn2["metadata"]["added_count"], 0)
            self.assertEqual(turn2["metadata"]["modified_count"], 0)
            self.assertEqual(turn2["metadata"]["deleted_count"], 0)
            self.assertEqual(turn2["metadata"]["impacted_dependent_count"], 0)
            self.assertGreaterEqual(turn2["metadata"]["unchanged_count"], 6)
            self.assertEqual(turn2["metadata"]["savings_ratio"], 1.0)
            self.assertEqual(turn2["entries"], [])

    def test_post_delta_modified_added_deleted_and_impacted_dependents(self) -> None:
        srv = create_http_server(self.workspace, port=0)
        with _running_server(srv):
            _, _, turn1 = _json_post(srv.server_port, "/api/v1/delta", {"baseline_hashes": {}})
            baseline = dict(turn1["current_hashes"])
            baseline["src/sample/obsolete_removed.py"] = "a" * 64

            # Modify helpers.py (imported by engine.py) and add a brand-new module
            (self.workspace / "src" / "sample" / "helpers.py").write_text(
                "def normalize_amount(value: float, precision: int = 2) -> float:\n"
                "    return round(max(0.0, value), precision)\n",
                encoding="utf-8",
            )
            (self.workspace / "src" / "sample" / "audit_log.py").write_text(
                "def record_event(msg: str) -> str:\n    return msg.strip()\n",
                encoding="utf-8",
            )

            st2, _, delta = _json_post(
                srv.server_port,
                "/api/v1/delta",
                {"baseline_hashes": baseline},
            )
            self.assertEqual(st2, 200)
            _assert_matches_openapi_schema(self, self.openapi_spec, "DeltaResponse", delta)
            self.assertEqual(delta["metadata"]["modified_count"], 1)
            self.assertEqual(delta["metadata"]["added_count"], 1)
            self.assertEqual(delta["metadata"]["deleted_count"], 1)
            self.assertGreaterEqual(delta["metadata"]["impacted_dependent_count"], 1)
            self.assertGreater(delta["metadata"]["savings_ratio"], 0.4)

            by_path = {e["path"]: e for e in delta["entries"]}
            self.assertEqual(by_path["src/sample/helpers.py"]["change_kind"], "modified")
            self.assertEqual(by_path["src/sample/audit_log.py"]["change_kind"], "added")
            self.assertEqual(by_path["src/sample/obsolete_removed.py"]["change_kind"], "deleted")
            self.assertEqual(
                by_path["src/sample/obsolete_removed.py"]["presentation"],
                "tombstone",
            )
            self.assertEqual(
                by_path["src/sample/engine.py"]["change_kind"],
                "impacted_dependent",
            )
            self.assertEqual(by_path["src/sample/engine.py"]["presentation"], "skeleton")
            self.assertIn("[DELETED]", delta["rendered"])

    def test_post_delta_xml_json_formats_and_tight_budget_convergence(self) -> None:
        srv = create_http_server(self.workspace, port=0)
        with _running_server(srv):
            st_xml, _, xml_res = _json_post(
                srv.server_port,
                "/api/v1/delta",
                {"baseline_hashes": {}, "output_format": "xml"},
            )
            self.assertEqual(st_xml, 200)
            self.assertIn("<delta_context", xml_res["rendered"])

            st_json, _, json_res = _json_post(
                srv.server_port,
                "/api/v1/delta",
                {"baseline_hashes": {}, "output_format": "json"},
            )
            self.assertEqual(st_json, 200)
            parsed_rendered = json.loads(json_res["rendered"])
            self.assertEqual(parsed_rendered["repository"], "v15_repo")

            st_bud, _, bud_res = _json_post(
                srv.server_port,
                "/api/v1/delta",
                {"baseline_hashes": {}, "budget": 140},
            )
            self.assertEqual(st_bud, 200)
            self.assertLessEqual(bud_res["metadata"]["delta_tokens"], 140)

    def test_post_delta_manifest_input_secret_redaction_and_error_guards(self) -> None:
        fake_pat = "ghp_" + ("K4m5N6p7Q8" * 4)
        (self.workspace / "src" / "sample" / "secret_cfg.py").write_text(
            f'API_TOKEN = "{fake_pat}"\n',
            encoding="utf-8",
        )
        srv = create_http_server(self.workspace, port=0)
        with _running_server(srv):
            st_ok, _, res = _json_post(
                srv.server_port,
                "/api/v1/delta",
                {
                    "manifest": {
                        "version": "1.5.0",
                        "root_name": "v15_repo",
                        "files": {
                            "README.md": {"sha256": "0" * 64, "tokens": 20, "language": "Markdown"}
                        },
                    }
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertNotIn(fake_pat, res["rendered"])
            self.assertIn("[REDACTED:", res["rendered"])
            self.assertGreaterEqual(res["metadata"]["redactions"], 1)

            # Missing baseline_hashes and manifest -> 400
            self.assertEqual(_json_post(srv.server_port, "/api/v1/delta", {})[0], 400)

            # Traversal in baseline_hashes key -> 403
            self.assertEqual(
                _json_post(
                    srv.server_port,
                    "/api/v1/delta",
                    {"baseline_hashes": {"../outside.py": "a" * 64}},
                )[0],
                403,
            )

            # GET /api/v1/delta -> 405
            self.assertEqual(_http_request(srv.server_port, "GET", "/api/v1/delta")[0], 405)


if __name__ == "__main__":
    unittest.main()
