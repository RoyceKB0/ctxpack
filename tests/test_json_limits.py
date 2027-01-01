"""Unit tests for Hard JSON Security Validator and Schema-Preserving JSON/JSONL Compactor."""

from __future__ import annotations

import base64
import json
import math
import unittest
from typing import Any

from ctxpack.json_limits import (
    PRIORITY_OBJECT_KEYS,
    JsonCompactionResult,
    JsonCompactionStats,
    JsonLimitExceededError,
    JsonLimits,
    compact_json_text,
    compact_json_value,
    infer_item_schema,
    parse_json_bounded,
    validate_json_structure,
)


class TestJsonLimitsValidationAndParsing(unittest.TestCase):
    """Security boundary tests for iterative JSON scanning and bounded parsing."""

    def test_defaults_and_to_dict(self) -> None:
        limits = JsonLimits()
        self.assertEqual(limits.max_bytes, 2_097_152)
        self.assertEqual(limits.max_depth, 32)
        self.assertEqual(limits.max_total_nodes, 50_000)
        self.assertEqual(limits.max_keys_per_object, 100)
        self.assertEqual(limits.max_array_items, 10)
        self.assertEqual(limits.max_string_chars, 400)
        self.assertTrue(limits.collapse_numeric_vectors)
        self.assertEqual(limits.vector_min_len, 24)
        self.assertEqual(limits.max_jsonl_records, 20)
        as_dict = limits.to_dict()
        self.assertEqual(as_dict["max_depth"], 32)
        self.assertEqual(as_dict["vector_min_len"], 24)

    def test_5000_nested_array_bomb_rejected_without_recursion_error(self) -> None:
        bomb = ("[" * 5000) + "0" + ("]" * 5000)
        with self.assertRaises(JsonLimitExceededError) as ctx:
            parse_json_bounded(bomb)
        err = ctx.exception
        self.assertEqual(err.limit_kind, "max_depth")
        self.assertEqual(err.limit_value, 32)
        self.assertEqual(err.actual_value, 5000)
        self.assertEqual(err.http_status, 422)

    def test_5000_nested_unclosed_object_bomb_rejected_without_recursion_error(self) -> None:
        bomb = '{"a":' * 5000 + "1"
        with self.assertRaises(JsonLimitExceededError) as ctx:
            validate_json_structure(bomb, max_depth=24)
        err = ctx.exception
        self.assertEqual(err.limit_kind, "max_depth")
        self.assertEqual(err.limit_value, 24)
        self.assertEqual(err.actual_value, 5000)
        self.assertEqual(err.http_status, 422)

    def test_brackets_inside_escaped_strings_do_not_inflate_depth(self) -> None:
        # 5,000 '[' characters inside an escaped string literal have JSON structural depth 1.
        payload = json.dumps({"safe": '\\" ' + ("[" * 5000) + ' \\\\ \\"'})
        depth, nodes = validate_json_structure(payload, max_depth=4)
        self.assertEqual(depth, 1)
        self.assertEqual(nodes, 2)
        parsed = parse_json_bounded(payload, JsonLimits(max_depth=4))
        self.assertIn("[" * 100, parsed["safe"])

    def test_max_bytes_exceeded_str_and_bytes_returns_413(self) -> None:
        raw_bytes = b'{"data":"' + (b"x" * 2048) + b'"}'
        with self.assertRaises(JsonLimitExceededError) as ctx:
            parse_json_bounded(raw_bytes, JsonLimits(max_bytes=1024))
        self.assertEqual(ctx.exception.limit_kind, "max_bytes")
        self.assertEqual(ctx.exception.limit_value, 1024)
        self.assertEqual(ctx.exception.actual_value, len(raw_bytes))
        self.assertEqual(ctx.exception.http_status, 413)

        # Multi-byte UTF-8 characters counted by UTF-8 byte size, not char count.
        multi_utf8 = json.dumps({"emoji": "\U0001f680" * 400}, ensure_ascii=False)
        self.assertLess(len(multi_utf8), 1000)
        self.assertGreater(len(multi_utf8.encode("utf-8")), 1500)
        with self.assertRaises(JsonLimitExceededError) as ctx2:
            validate_json_structure(multi_utf8, max_bytes=1200)
        self.assertEqual(ctx2.exception.limit_kind, "max_bytes")
        self.assertEqual(ctx2.exception.http_status, 413)

    def test_max_total_nodes_exceeded_returns_422(self) -> None:
        arr_text = "[" + ",".join(str(i) for i in range(300)) + "]"
        with self.assertRaises(JsonLimitExceededError) as ctx:
            parse_json_bounded(arr_text, JsonLimits(max_total_nodes=150))
        err = ctx.exception
        self.assertEqual(err.limit_kind, "max_total_nodes")
        self.assertEqual(err.limit_value, 150)
        # 1 root array container + 300 integer values = 301 total nodes.
        self.assertEqual(err.actual_value, 301)
        self.assertEqual(err.http_status, 422)

    def test_exact_node_and_depth_counting_for_nested_objects_and_arrays(self) -> None:
        doc = {"a": 1, "b": {"c": [True, False, "str", None]}}
        raw = json.dumps(doc)
        depth, nodes = validate_json_structure(raw)
        # Depth: root dict (1) -> inner dict (2) -> list (3)
        self.assertEqual(depth, 3)
        # Nodes: outer dict(1) + 1(1) + inner dict(1) + list(1) + 4 scalars(4) = 8
        self.assertEqual(nodes, 8)

    def test_invalid_json_syntax_returns_400(self) -> None:
        for malformed in ('{"a": [1, 2, }', "", "   ", '{"unclosed": "abc', "[1, 2][3, 4]"):
            with self.subTest(malformed=malformed):
                with self.assertRaises(JsonLimitExceededError) as ctx:
                    parse_json_bounded(malformed)
                self.assertEqual(ctx.exception.limit_kind, "invalid_json")
                self.assertEqual(ctx.exception.http_status, 400)

    def test_invalid_utf8_bytes_returns_400(self) -> None:
        with self.assertRaises(JsonLimitExceededError) as ctx:
            parse_json_bounded(b"\xff\xfe\xfd")
        self.assertEqual(ctx.exception.limit_kind, "invalid_json")
        self.assertEqual(ctx.exception.http_status, 400)

    def test_nonstandard_nan_and_infinity_rejected_as_invalid_json_400(self) -> None:
        for nonstandard in ('{"val": NaN}', '{"val": Infinity}', '{"val": -Infinity}'):
            with self.subTest(nonstandard=nonstandard):
                with self.assertRaises(JsonLimitExceededError) as ctx:
                    parse_json_bounded(nonstandard)
                self.assertEqual(ctx.exception.limit_kind, "invalid_json")
                self.assertEqual(ctx.exception.http_status, 400)

    def test_utf8_bom_handled_in_str_and_bytes(self) -> None:
        bom_str = '\ufeff{"hello": "world", "nums": [1, 2, 3]}'
        bom_bytes = bom_str.encode("utf-8")

        d1, n1 = validate_json_structure(bom_str)
        d2, n2 = validate_json_structure(bom_bytes)
        self.assertEqual((d1, n1), (2, 6))
        self.assertEqual((d2, n2), (2, 6))

        parsed_str = parse_json_bounded(bom_str)
        parsed_bytes = parse_json_bounded(bom_bytes)
        self.assertEqual(parsed_str, {"hello": "world", "nums": [1, 2, 3]})
        self.assertEqual(parsed_bytes, parsed_str)

    def test_scalar_root_depth_is_zero(self) -> None:
        for raw, expected in (("42", 42), ('"hello"', "hello"), ("true", True), ("null", None)):
            depth, nodes = validate_json_structure(raw)
            self.assertEqual(depth, 0)
            self.assertEqual(nodes, 1)
            self.assertEqual(parse_json_bounded(raw), expected)


class TestVectorCollapsing(unittest.TestCase):
    """Tests for numeric float/int embedding vector detection and collapsing."""

    def test_1536_dim_float_embedding_vector_collapsed_98_percent_savings(self) -> None:
        embedding = [round(math.sin(i * 0.17) * 0.5, 6) for i in range(1536)]
        payload = {
            "id": "chunk_0042",
            "text": "Context window packing with AST skeletons.",
            "embedding": embedding,
        }
        raw = json.dumps(payload)
        res = compact_json_text(raw)
        self.assertTrue(res.valid_json)
        self.assertEqual(res.stats.vectors_collapsed, 1)
        self.assertEqual(res.stats.arrays_truncated, 0)
        self.assertGreater(res.compression_ratio, 0.98)
        self.assertGreater(res.saved_tokens, 4000)

        parsed = json.loads(res.content)
        vec_meta = parsed["embedding"]
        self.assertEqual(vec_meta["__ctxpack_vector__"], "float[1536]")
        self.assertEqual(vec_meta["min"], min(embedding))
        self.assertEqual(vec_meta["max"], max(embedding))
        self.assertEqual(vec_meta["head"], embedding[:4])

    def test_integer_vector_collapsed_as_int_type(self) -> None:
        token_ids = list(range(100, 164))
        compacted, stats = compact_json_value({"token_ids": token_ids})
        self.assertEqual(stats.vectors_collapsed, 1)
        self.assertEqual(compacted["token_ids"]["__ctxpack_vector__"], "int[64]")
        self.assertEqual(compacted["token_ids"]["min"], 100)
        self.assertEqual(compacted["token_ids"]["max"], 163)
        self.assertEqual(compacted["token_ids"]["head"], [100, 101, 102, 103])

    def test_booleans_and_short_numeric_arrays_are_not_collapsed_as_vectors(self) -> None:
        bool_arr = [True, False] * 20
        short_nums = [0.1, 0.2, 0.3, 0.4]
        compacted, stats = compact_json_value(
            {"flags": bool_arr, "bbox": short_nums},
            JsonLimits(max_array_items=50, vector_min_len=24),
        )
        self.assertEqual(stats.vectors_collapsed, 0)
        self.assertEqual(compacted["flags"], bool_arr)
        self.assertEqual(compacted["bbox"], short_nums)

    def test_disable_collapse_numeric_vectors_falls_back_to_array_truncation(self) -> None:
        vec = [float(i) for i in range(50)]
        compacted, stats = compact_json_value(
            vec,
            JsonLimits(collapse_numeric_vectors=False, max_array_items=5),
        )
        self.assertEqual(stats.vectors_collapsed, 0)
        self.assertEqual(stats.arrays_truncated, 1)
        self.assertIsInstance(compacted, list)
        self.assertEqual(len(compacted), 6)  # 5 retained + 1 sentinel
        self.assertEqual(compacted[-1]["__ctxpack_truncated_items__"], 45)


class TestArraySamplingAndSchemaInference(unittest.TestCase):
    """Tests for homogeneous and heterogeneous long array compaction with item_schema."""

    def test_1000_row_homogeneous_array_truncation_and_schema(self) -> None:
        rows = [
            {"id": i, "name": f"user_{i}", "active": (i % 2 == 0), "score": i * 1.5}
            for i in range(1000)
        ]
        res = compact_json_text(json.dumps({"users": rows}), limits=JsonLimits(max_array_items=10))
        self.assertTrue(res.valid_json)
        self.assertEqual(res.stats.arrays_truncated, 1)

        parsed = json.loads(res.content)
        users = parsed["users"]
        # 10 retained items (9 head + 1 tail) + 1 truncation sentinel = 11 elements.
        self.assertEqual(len(users), 11)
        self.assertEqual(users[0]["id"], 0)
        self.assertEqual(users[8]["id"], 8)
        self.assertEqual(users[9]["id"], 999)

        sentinel = users[10]
        self.assertEqual(sentinel["__ctxpack_truncated_items__"], 990)
        schema = sentinel["item_schema"]
        self.assertEqual(schema["type"], "object")
        self.assertEqual(
            schema["properties"],
            {
                "id": "integer",
                "name": "string",
                "active": "boolean",
                "score": "number",
            },
        )

    def test_1000_row_heterogeneous_array_retains_distinct_shape_representatives(self) -> None:
        events: list[dict[str, Any]] = []
        for i in range(450):
            events.append({"type": "click", "x": i, "y": i * 2})
        for i in range(450, 850):
            events.append({"type": "purchase", "sku": f"SKU-{i}", "amount": 49.99})
        for i in range(850, 1000):
            events.append({"type": "error", "code": 503, "message": "upstream timeout"})

        compacted, stats = compact_json_value(events, JsonLimits(max_array_items=6))
        self.assertEqual(stats.arrays_truncated, 1)
        self.assertEqual(len(compacted), 7)  # 6 representative items + 1 sentinel

        retained_items = compacted[:-1]
        retained_types = {item["type"] for item in retained_items}
        # Must include representatives from all three distinct object shapes!
        self.assertEqual(retained_types, {"click", "purchase", "error"})
        self.assertEqual(retained_items[-1], {"type": "error", "code": 503, "message": "upstream timeout"})

        sentinel = compacted[-1]
        self.assertEqual(sentinel["__ctxpack_truncated_items__"], 994)
        self.assertEqual(sentinel["item_schema"]["type"], "object")
        self.assertGreaterEqual(sentinel["item_schema"]["variants"], 3)
        props = sentinel["item_schema"]["properties"]
        self.assertIn("sku", props)
        self.assertIn("code", props)
        self.assertIn("x", props)

    def test_mixed_primitive_array_item_schema(self) -> None:
        arr: list[Any] = [f"str_{i}" for i in range(15)] + [{"nested": True}, None]
        schema = infer_item_schema(arr)
        self.assertEqual(schema["type"], ["string", "object", "null"])


class TestWideObjectAndOpenApiPriorityKeys(unittest.TestCase):
    """Tests for wide object truncation and OpenAPI / schema priority key retention."""

    def test_openapi_priority_keys_retained_on_wide_object(self) -> None:
        wide_openapi: dict[str, Any] = {}
        # Insert 150 noisy low-priority vendor extension fields FIRST.
        for i in range(150):
            wide_openapi[f"x-vendor-ext-{i:03d}"] = f"meta_{i}"

        # Place core OpenAPI / priority keys AT THE VERY END of the dict.
        wide_openapi["openapi"] = "3.1.0"
        wide_openapi["info"] = {"title": "Orders API", "version": "2.0.0"}
        wide_openapi["paths"] = {"/orders": {"get": {"summary": "List orders"}}}
        wide_openapi["components"] = {"schemas": {"Order": {"type": "object"}}}
        wide_openapi["schema"] = {"$ref": "#/components/schemas/Order"}
        wide_openapi["properties"] = {"id": {"type": "string"}}
        wide_openapi["required"] = ["id"]
        wide_openapi["status"] = "active"
        wide_openapi["id"] = "spec_orders"
        wide_openapi["name"] = "orders"
        wide_openapi["type"] = "service"
        wide_openapi["title"] = "Orders Service"

        compacted, stats = compact_json_value(
            wide_openapi,
            JsonLimits(max_keys_per_object=15),
        )
        self.assertEqual(stats.objects_truncated, 1)
        # 15 retained keys + 1 __ctxpack_truncated_keys__ sentinel
        self.assertEqual(len(compacted), 16)
        self.assertEqual(compacted["__ctxpack_truncated_keys__"], len(wide_openapi) - 15)

        for must_keep in (
            "id",
            "name",
            "type",
            "title",
            "status",
            "schema",
            "paths",
            "components",
            "properties",
            "required",
            "openapi",
            "info",
        ):
            self.assertIn(must_keep, compacted)

        # Verify priority keys appear first in output key order, sentinel last.
        out_keys = list(compacted.keys())
        self.assertEqual(out_keys[0], "id")
        self.assertEqual(out_keys[-1], "__ctxpack_truncated_keys__")
        self.assertIn("id", PRIORITY_OBJECT_KEYS)


class TestStringsBlobsAndSecretRedaction(unittest.TestCase):
    """Tests for data-URI/base64 detection, secret redaction, and string truncation."""

    def test_data_uri_base64_blob_collapsed(self) -> None:
        raw_png = base64.b64encode(bytes(range(256)) * 4).decode("ascii")
        data_uri = f"data:image/png;base64,{raw_png}"
        compacted, stats = compact_json_value({"avatar": data_uri})
        self.assertEqual(stats.strings_truncated, 1)
        self.assertIn("[ctxpack:data-uri image/png;base64", compacted["avatar"])
        self.assertLess(len(compacted["avatar"]), 80)

    def test_raw_base64_binary_blob_collapsed(self) -> None:
        # Mixed bytes produce uppercase, lowercase, digits, and base64 punctuation.
        blob_bytes = bytes((i * 73 + 19) % 256 for i in range(300))
        b64_blob = base64.b64encode(blob_bytes).decode("ascii")
        compacted, stats = compact_json_value({"payload": b64_blob})
        self.assertEqual(stats.strings_truncated, 1)
        self.assertIn("[ctxpack:base64", compacted["payload"])
        self.assertLess(len(compacted["payload"]), 60)

    def test_url_query_param_and_vendor_token_secret_redaction(self) -> None:
        openai_tok = "sk-proj-" + ("A9b8C7d6E5f4" * 3)
        payload = {
            "webhook": (
                "https://api.example.com/v1/sync"
                "?env=prod&api_key=live_key_99887766"
                "&token=tok_abcdef12345"
                "&client_secret=csec_xyz987"
                "&password=super_secret_pw"
            ),
            "db_url": "postgresql://admin:my_db_pass_2027@db.internal:5432/app",
            "llm_header": f"Bearer {openai_tok}",
        }
        res = compact_json_text(json.dumps(payload), redact=True)
        self.assertTrue(res.valid_json)
        self.assertGreaterEqual(res.stats.redaction_count, 6)

        parsed = json.loads(res.content)
        webhook = parsed["webhook"]
        self.assertIn("env=prod", webhook)
        self.assertIn("api_key=[REDACTED:URL_SECRET]", webhook)
        self.assertIn("token=[REDACTED:URL_SECRET]", webhook)
        self.assertIn("client_secret=[REDACTED:URL_SECRET]", webhook)
        self.assertIn("password=[REDACTED:URL_SECRET]", webhook)
        self.assertNotIn("live_key_99887766", res.content)
        self.assertNotIn("super_secret_pw", res.content)
        self.assertNotIn("my_db_pass_2027", res.content)
        self.assertIn("[REDACTED:URL_SECRET]", parsed["db_url"])
        self.assertIn("[REDACTED:OPENAI_KEY]", parsed["llm_header"])

    def test_redact_false_preserves_strings_verbatim_when_within_char_limit(self) -> None:
        url = "https://example.com/cb?api_key=keep_me_for_local_debug"
        compacted, stats = compact_json_value({"url": url}, redact=False)
        self.assertEqual(stats.redaction_count, 0)
        self.assertEqual(compacted["url"], url)

    def test_oversized_prose_string_truncated_cleanly_within_max_string_chars(self) -> None:
        long_prose = ("The quick brown fox jumps over the lazy dog. " * 40).strip()
        compacted, stats = compact_json_value(
            {"description": long_prose},
            JsonLimits(max_string_chars=120),
        )
        self.assertEqual(stats.strings_truncated, 1)
        out_str = compacted["description"]
        self.assertLessEqual(len(out_str), 120)
        self.assertIn("... [+", out_str)
        self.assertTrue(out_str.startswith("The quick brown fox"))

    def test_secret_near_truncation_boundary_never_leaks_prefix(self) -> None:
        secret_key = "sk-proj-" + ("Z1x2C3v4B5n6" * 3)
        padded = ("a" * 94) + " " + secret_key + (" b" * 50)
        compacted, stats = compact_json_value(
            {"note": padded},
            JsonLimits(max_string_chars=110),
            redact=True,
        )
        self.assertEqual(stats.redaction_count, 1)
        self.assertEqual(stats.strings_truncated, 1)
        self.assertNotIn("sk-proj-", compacted["note"])
        self.assertLessEqual(len(compacted["note"]), 110)


class TestDepthPruningIterativeValueCompaction(unittest.TestCase):
    """Tests for depth pruning and non-recursive handling of deeply nested Python values."""

    def test_depth_pruning_replaces_deep_subtrees_with_sentinel(self) -> None:
        nested = {"lvl1": {"lvl2": {"lvl3": {"lvl4": [1, 2, 3]}}}}
        compacted, stats = compact_json_value(nested, JsonLimits(max_depth=2))
        self.assertEqual(stats.observed_depth, 5)
        self.assertEqual(stats.depth_pruned, 1)
        self.assertEqual(
            compacted,
            {"lvl1": {"lvl2": {"__ctxpack_max_depth__": "object(1 keys)"}}},
        )

    def test_compact_json_value_handles_2500_deep_in_memory_structure_without_recursion(self) -> None:
        # Build a 2,500-level nested Python list iteratively (exceeding sys.getrecursionlimit()).
        cur: Any = "leaf"
        for _ in range(2500):
            cur = [cur]

        compacted, stats = compact_json_value(cur, JsonLimits(max_depth=4))
        self.assertEqual(stats.observed_depth, 2500)
        self.assertEqual(stats.depth_pruned, 1)
        self.assertEqual(
            compacted,
            [[[[{"__ctxpack_max_depth__": "array(1 items)"}]]]],
        )


class TestJsonlAndAdaptiveTokenBudget(unittest.TestCase):
    """Tests for `.jsonl` / `.ndjson` compaction and adaptive `token_budget` convergence."""

    def test_jsonl_record_capping_and_every_line_valid_json(self) -> None:
        lines: list[str] = []
        for i in range(60):
            kind = "metric" if i < 30 else "alert"
            rec: dict[str, Any] = {
                "id": i,
                "type": kind,
                "vec": [round(i * 0.01 + j * 0.001, 4) for j in range(32)],
            }
            if kind == "alert":
                rec["severity"] = "high"
            lines.append(json.dumps(rec))

        jsonl_text = "\n".join(lines) + "\n"
        res = compact_json_text(
            jsonl_text,
            limits=JsonLimits(max_jsonl_records=8),
            is_jsonl=True,
        )
        self.assertTrue(res.is_jsonl)
        self.assertTrue(res.valid_json)
        self.assertGreater(res.saved_tokens, 500)
        # 1 JSONL record-level truncation + 8 collapsed vectors in retained records
        self.assertEqual(res.stats.arrays_truncated, 1)
        self.assertEqual(res.stats.vectors_collapsed, 8)

        parsed_lines = [json.loads(ln) for ln in res.content.splitlines() if ln.strip()]
        self.assertEqual(len(parsed_lines), 9)  # 8 retained records + 1 summary record
        self.assertEqual(parsed_lines[-1]["__ctxpack_truncated_jsonl_records__"], 52)
        self.assertEqual(parsed_lines[-1]["record_schema"]["type"], "object")
        # Both 'metric' and 'alert' record shapes must be represented!
        kept_types = {rec["type"] for rec in parsed_lines[:-1]}
        self.assertEqual(kept_types, {"metric", "alert"})

    def test_empty_jsonl_returns_clean_valid_result(self) -> None:
        res = compact_json_text("  \n\n  ", is_jsonl=True)
        self.assertTrue(res.is_jsonl)
        self.assertTrue(res.valid_json)
        self.assertEqual(res.content, "")
        self.assertEqual(res.saved_tokens, 0)
        self.assertEqual(res.compression_ratio, 0.0)

    def test_jsonl_rejects_nested_bomb_on_later_line(self) -> None:
        good_line = json.dumps({"ok": 1})
        bomb_line = ("[" * 200) + "1" + ("]" * 200)
        with self.assertRaises(JsonLimitExceededError) as ctx:
            compact_json_text(f"{good_line}\n{bomb_line}\n", is_jsonl=True)
        self.assertEqual(ctx.exception.limit_kind, "max_depth")
        self.assertEqual(ctx.exception.http_status, 422)

    def test_adaptive_token_budget_convergence_valid_json_at_every_budget(self) -> None:
        bloated = {
            "id": "cat_2027",
            "name": "Enterprise Product Catalog",
            "status": "published",
            "items": [
                {
                    "id": f"prod_{i}",
                    "title": f"Precision Hardware Module #{i}",
                    "description": ("High-throughput low-latency compute blade specification. " * 12),
                    "metadata": {f"attr_{k}": f"value_{i}_{k}" for k in range(35)},
                    "embedding": [round((i + j) * 0.0025, 5) for j in range(48)],
                }
                for i in range(45)
            ],
            **{f"extra_root_key_{k}": f"extra_value_{k}" * 8 for k in range(60)},
        }
        raw_text = json.dumps(bloated, indent=2)

        for budget in (1500, 600, 250, 100, 40, 20):
            with self.subTest(budget=budget):
                res = compact_json_text(raw_text, token_budget=budget)
                self.assertIsInstance(res, JsonCompactionResult)
                self.assertIsInstance(res.stats, JsonCompactionStats)
                self.assertTrue(res.valid_json)
                # Must parse cleanly as 100% valid RFC 8259 JSON at EVERY budget!
                parsed = json.loads(res.content)
                self.assertIsInstance(parsed, dict)
                self.assertLessEqual(res.stats.compacted_tokens, budget)
                self.assertGreater(res.compression_ratio, 0.85)
                self.assertEqual(
                    res.stats.to_dict()["compacted_tokens"],
                    res.stats.compacted_tokens,
                )

    def test_adaptive_token_budget_on_jsonl_converges_with_valid_lines(self) -> None:
        records = [
            {
                "id": i,
                "message": "Log event detail payload " * 20,
                "tags": [f"tag_{t}" for t in range(25)],
                "props": {f"k_{k}": f"v_{k}" for k in range(30)},
            }
            for i in range(40)
        ]
        raw_jsonl = "\n".join(json.dumps(r) for r in records)

        for budget in (400, 150, 60):
            with self.subTest(budget=budget):
                res = compact_json_text(raw_jsonl, token_budget=budget, is_jsonl=True)
                self.assertTrue(res.valid_json)
                self.assertLessEqual(res.stats.compacted_tokens, budget)
                lines = [ln for ln in res.content.splitlines() if ln.strip()]
                self.assertGreaterEqual(len(lines), 1)
                for ln in lines:
                    self.assertIsInstance(json.loads(ln), dict)

    def test_jsonl_cumulative_max_total_nodes_enforced(self) -> None:
        line = json.dumps(list(range(30)))  # 31 nodes per line
        many_lines = "\n".join([line] * 10)  # 310 cumulative nodes
        with self.assertRaises(JsonLimitExceededError) as ctx:
            compact_json_text(
                many_lines,
                limits=JsonLimits(max_total_nodes=120),
                is_jsonl=True,
            )
        self.assertEqual(ctx.exception.limit_kind, "max_total_nodes")
        self.assertEqual(ctx.exception.http_status, 422)

    def test_compact_json_text_enforces_max_bytes_413(self) -> None:
        big = json.dumps({"blob": "z" * 4000})
        with self.assertRaises(JsonLimitExceededError) as ctx:
            compact_json_text(big, limits=JsonLimits(max_bytes=1000))
        self.assertEqual(ctx.exception.limit_kind, "max_bytes")
        self.assertEqual(ctx.exception.http_status, 413)

    def test_compact_json_text_indent_none_and_utf8_bom(self) -> None:
        raw_bom = '\ufeff{"alpha": [1, 2, 3], "beta": "ok"}'
        res = compact_json_text(raw_bom, indent=None)
        self.assertTrue(res.valid_json)
        self.assertNotIn("\n", res.content)
        self.assertEqual(res.content, '{"alpha":[1,2,3],"beta":"ok"}')

    def test_in_memory_non_finite_floats_sanitized_to_valid_json(self) -> None:
        compacted, _stats = compact_json_value(
            {"nan_val": float("nan"), "inf_val": float("inf"), "ok": 1.5}
        )
        encoded = json.dumps(compacted, allow_nan=False)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["nan_val"], "nan")
        self.assertEqual(decoded["inf_val"], "inf")
        self.assertEqual(decoded["ok"], 1.5)

    def test_empty_containers_and_scalar_root_compaction(self) -> None:
        for raw, expected in (
            ("{}", {}),
            ("[]", []),
            ('"plain"', "plain"),
            ("12345", 12345),
        ):
            res = compact_json_text(raw)
            self.assertTrue(res.valid_json)
            self.assertEqual(json.loads(res.content), expected)

    def test_rare_outlier_shape_captured_in_large_array_and_schema(self) -> None:
        # 1 outlier object at index 913 out of 1,200 rows.
        rows: list[dict[str, Any]] = [{"kind": "regular", "v": i} for i in range(1200)]
        rows[913] = {"kind": "anomaly", "trace_id": "tr_913", "fatal": True}
        compacted, stats = compact_json_value(rows, JsonLimits(max_array_items=5))
        self.assertEqual(stats.arrays_truncated, 1)
        kept = compacted[:-1]
        self.assertTrue(any(r.get("kind") == "anomaly" for r in kept))
        sentinel_props = compacted[-1]["item_schema"]["properties"]
        self.assertIn("trace_id", sentinel_props)
        self.assertIn("fatal", sentinel_props)

    def test_non_str_or_bytes_input_raises_type_error(self) -> None:
        with self.assertRaises(TypeError):
            validate_json_structure(12345)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
