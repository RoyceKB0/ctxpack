"""Unit tests for LLM context window profiles, KV-cache prefix ordering, and multi-chunk splitting."""

from __future__ import annotations

import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from ctxpack.chunker import (
    ChunkSplitResult,
    ContextChunk,
    split_files_into_chunks,
    split_repository,
    split_repository_chunks,
)
from ctxpack.models import (
    MODEL_PROFILES,
    ModelWindowProfile,
    WindowFillReport,
    compute_window_budget,
    evaluate_window_fill,
    list_model_profiles,
    order_entries_for_kv_cache,
    parse_token_spec,
    render_models_table,
    resolve_model_profile,
)
from ctxpack.packer import EntryMode, PackedEntry
from ctxpack.scanner import ScannedFile, detect_language
from ctxpack.tokenizer import estimate_tokens


def _make_scanned_file(
    rel_path: str,
    content: str,
    *,
    mtime: float = 1_700_000_000.0,
) -> ScannedFile:
    encoded = content.encode("utf-8")
    lines = content.count("\n") + (0 if not content or content.endswith("\n") else 1)
    return ScannedFile(
        path=Path(rel_path),
        rel_path=rel_path,
        language=detect_language(rel_path),
        content=content,
        size_bytes=len(encoded),
        mtime=mtime,
        line_count=lines,
    )


def _make_packed_entry(
    rel_path: str,
    mode: EntryMode = "full",
    content: str = "x = 1\n",
    tokens: int = 10,
    priority: float = 50.0,
) -> PackedEntry:
    return PackedEntry(
        rel_path=rel_path,
        language=detect_language(rel_path),
        mode=mode,
        content=content,
        tokens=tokens,
        original_tokens=tokens if mode == "full" else tokens * 3,
        priority=priority,
        redaction_count=0,
    )


def _generate_python_service(class_name: str, methods: int = 10) -> str:
    lines: list[str] = [
        f'"""Service module implementing {class_name} domain operations."""',
        "",
        "from __future__ import annotations",
        "",
        f"class {class_name}:",
        f'    """Core stateful handler for {class_name}."""',
        "",
    ]
    for idx in range(methods):
        lines.extend(
            [
                f"    def process_batch_{idx}(self, items: list[int], factor: int = {idx + 3}) -> list[int]:",
                f'        """Transform batch {idx} with deterministic arithmetic normalization."""',
                "        results: list[int] = []",
                "        running_total = 0",
                "        for position, raw_value in enumerate(items):",
                "            adjusted = (raw_value + position) * factor",
                "            if adjusted % 2 == 0:",
                "                running_total += adjusted // 2",
                "            else:",
                "                running_total += adjusted * 3 + 1",
                "            results.append(running_total)",
                "        return results",
                "",
            ]
        )
    return "\n".join(lines)


class TokenSpecAndProfileTests(unittest.TestCase):
    def test_parse_token_spec_integers_and_underscores(self) -> None:
        self.assertEqual(parse_token_spec(32000), 32_000)
        self.assertEqual(parse_token_spec("32000"), 32_000)
        self.assertEqual(parse_token_spec("  32_000  "), 32_000)
        self.assertEqual(parse_token_spec("1_000_000"), 1_000_000)

    def test_parse_token_spec_k_ki_m_mi_shorthands(self) -> None:
        self.assertEqual(parse_token_spec("8k"), 8_000)
        self.assertEqual(parse_token_spec("32k"), 32_000)
        self.assertEqual(parse_token_spec("128K"), 128_000)
        self.assertEqual(parse_token_spec("200k"), 200_000)
        self.assertEqual(parse_token_spec("32ki"), 32_768)
        self.assertEqual(parse_token_spec("64Ki"), 65_536)
        self.assertEqual(parse_token_spec("1m"), 1_000_000)
        self.assertEqual(parse_token_spec("1.5M"), 1_500_000)
        self.assertEqual(parse_token_spec("2M"), 2_000_000)
        self.assertEqual(parse_token_spec("1mi"), 1_048_576)

    def test_parse_token_spec_rejects_zero_negative_and_malformed_inputs(self) -> None:
        invalid_values: list[object] = [
            0,
            -1,
            -32_000,
            "0",
            "0k",
            "-8k",
            "-1.5m",
            "",
            "   ",
            "abc",
            "128x",
            "32_",
            "_32",
            "32__000",
            "12.5",
            True,
            False,
        ]
        for bad in invalid_values:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse_token_spec(bad)  # type: ignore[arg-type]

    def test_model_profiles_registry_covers_8k_through_2m_tiers(self) -> None:
        profiles = list_model_profiles()
        self.assertEqual(profiles, MODEL_PROFILES)
        self.assertGreaterEqual(len(profiles), 10)

        for tier in ("8k", "16k", "32k", "64k", "128k", "200k", "1m", "2m"):
            prof = resolve_model_profile(tier)
            self.assertIsInstance(prof, ModelWindowProfile)
            self.assertGreater(prof.context_window, prof.default_output_reserve)

    def test_resolve_model_profile_case_insensitive_ids_and_aliases(self) -> None:
        gpt = resolve_model_profile("GPT-4O")
        self.assertEqual(gpt.id, "gpt-4o")
        self.assertEqual(gpt.context_window, 128_000)

        claude = resolve_model_profile("  Claude-3.7-Sonnet ")
        self.assertEqual(claude.id, "claude-sonnet-4")
        self.assertEqual(claude.context_window, 200_000)

        o4 = resolve_model_profile("o4_mini")
        self.assertEqual(o4.id, "o3")
        self.assertEqual(o4.context_window, 200_000)

        deepseek = resolve_model_profile("DeepSeek-V3")
        self.assertEqual(deepseek.id, "deepseek-v3")

        qwen = resolve_model_profile("qwen2.5-coder:32b")
        self.assertEqual(qwen.id, "qwen-coder-32k")

        gem_1m = resolve_model_profile("Gemini-2.5-Flash")
        self.assertEqual(gem_1m.id, "gemini-2.5-pro")
        self.assertGreaterEqual(gem_1m.context_window, 1_000_000)

        gem_2m = resolve_model_profile("2M")
        self.assertGreaterEqual(gem_2m.context_window, 2_000_000)

    def test_resolve_model_profile_unknown_or_blank_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            resolve_model_profile("")
        with self.assertRaises(ValueError):
            resolve_model_profile("   ")
        with self.assertRaises(ValueError) as ctx:
            resolve_model_profile("nonexistent-quantum-llm-999k")
        self.assertIn("Valid profiles:", str(ctx.exception))


class WindowBudgetAndFillGaugeTests(unittest.TestCase):
    def test_compute_window_budget_from_model_respects_headroom_and_fill_target(self) -> None:
        prof = resolve_model_profile("gpt-4o")
        budget = compute_window_budget(model="gpt-4o", system_overhead=1200, fill_target=0.95)
        expected = int((prof.context_window - prof.default_output_reserve - 1200) * 0.95)
        self.assertEqual(budget, expected)
        self.assertLessEqual(budget + prof.default_output_reserve + 1200, prof.context_window)

    def test_compute_window_budget_from_shorthand_window_and_custom_reserve(self) -> None:
        budget_exact = compute_window_budget(
            window="64k",
            reserve_output=8_000,
            system_overhead=1_000,
            fill_target=1.0,
        )
        self.assertEqual(budget_exact, 55_000)

        budget_default_reserve = compute_window_budget(window="32k")
        # 32_000 - (32_000 // 8 = 4_000) - 1_200 = 26_800; * 0.95 = 25_460
        self.assertEqual(budget_default_reserve, int((32_000 - 4_000 - 1_200) * 0.95))

    def test_compute_window_budget_model_plus_window_override(self) -> None:
        budget = compute_window_budget(
            model="claude-sonnet-4",
            window="100k",
            system_overhead=1_000,
            fill_target=0.90,
        )
        # claude default reserve is 16_000 <= 100_000 // 4 (25_000)
        self.assertEqual(budget, int((100_000 - 16_000 - 1_000) * 0.90))

    def test_compute_window_budget_validation_errors(self) -> None:
        with self.assertRaises(ValueError):
            compute_window_budget()
        with self.assertRaises(ValueError):
            compute_window_budget(window="32k", fill_target=0.0)
        with self.assertRaises(ValueError):
            compute_window_budget(window="32k", fill_target=1.05)
        with self.assertRaises(ValueError):
            compute_window_budget(window="32k", reserve_output=-10)
        with self.assertRaises(ValueError):
            compute_window_budget(window="32k", system_overhead=-1)
        with self.assertRaises(ValueError):
            # Reserve + overhead exceeds window capacity
            compute_window_budget(window="4k", reserve_output=3_500, system_overhead=1_000)

    def test_evaluate_window_fill_spans_all_four_recommended_modes(self) -> None:
        # With repo_tokens=85_000 and skeleton_repo_tokens=28_000:
        # - 8k/16k: even skeleton (28k) > input_cap -> multi-chunk
        # - 32k (32,768 - 4,096 = 28,672): skel 28,000 <= 28,672 (>80%) -> skeleton
        # - 64k (65,536 - 8,192 = 57,344): skel 28,000 <= 80% of 57,344 -> auto-skeleton
        # - 128k+: full 85,000 <= input_cap -> full
        reports = evaluate_window_fill(85_000, skeleton_repo_tokens=28_000)
        self.assertEqual(len(reports), len(MODEL_PROFILES))
        by_id = {r.model_id: r for r in reports}

        self.assertFalse(by_id["llama-3-8k"].fits)
        self.assertEqual(by_id["llama-3-8k"].recommended_mode, "multi-chunk")
        self.assertEqual(by_id["llama-3-8k"].remaining_input_tokens, 0)

        self.assertFalse(by_id["qwen-coder-32k"].fits)
        self.assertEqual(by_id["qwen-coder-32k"].recommended_mode, "skeleton")

        self.assertFalse(by_id["deepseek-r1-64k"].fits)
        self.assertEqual(by_id["deepseek-r1-64k"].recommended_mode, "auto-skeleton")

        self.assertTrue(by_id["gpt-4o"].fits)
        self.assertEqual(by_id["gpt-4o"].recommended_mode, "full")
        self.assertEqual(
            by_id["gpt-4o"].remaining_input_tokens,
            (128_000 - 16_384) - 85_000,
        )

    def test_evaluate_window_fill_zero_tokens_and_negative_rejection(self) -> None:
        zero_reports = evaluate_window_fill(0)
        for r in zero_reports:
            self.assertTrue(r.fits)
            self.assertEqual(r.fill_ratio, 0.0)
            self.assertEqual(r.recommended_mode, "full")
            self.assertEqual(r.remaining_input_tokens, r.context_window - r.reserved_output)

        with self.assertRaises(ValueError):
            evaluate_window_fill(-5)
        with self.assertRaises(ValueError):
            evaluate_window_fill(100, skeleton_repo_tokens=-1)

    def test_render_models_table_unicode_and_ascii_only(self) -> None:
        reports = evaluate_window_fill(50_000, skeleton_repo_tokens=18_000)

        unicode_table = render_models_table(reports, ascii_only=False)
        self.assertIn("Context Window Fill-Gauge", unicode_table)
        self.assertIn("█", unicode_table)
        self.assertIn("░", unicode_table)
        self.assertIn("gpt-4o", unicode_table)
        self.assertIn("claude-sonnet-4", unicode_table)
        self.assertIn("✓ FITS", unicode_table)
        self.assertIn("✗ OVER", unicode_table)

        ascii_table = render_models_table(reports, ascii_only=True)
        self.assertTrue(ascii_table.isascii())
        self.assertIn("#", ascii_table)
        self.assertIn(".", ascii_table)
        self.assertIn("FITS", ascii_table)
        self.assertIn("OVER", ascii_table)

        empty_table = render_models_table([], ascii_only=True)
        self.assertTrue(empty_table.isascii())
        self.assertIn("no model profiles", empty_table)

    def test_model_window_profile_and_fill_report_are_frozen_slotted_dataclasses(self) -> None:
        prof = resolve_model_profile("gpt-4o")
        self.assertFalse(hasattr(prof, "__dict__"))
        with self.assertRaises(AttributeError):
            prof.context_window = 999  # type: ignore[misc]

        report = evaluate_window_fill(10_000)[0]
        self.assertIsInstance(report, WindowFillReport)
        self.assertFalse(hasattr(report, "__dict__"))
        with self.assertRaises(AttributeError):
            report.fits = False  # type: ignore[misc]

    def test_evaluate_window_fill_default_skeleton_estimation_when_omitted(self) -> None:
        # Without explicit skeleton_repo_tokens, heuristic 35% estimate should still classify modes
        reports = evaluate_window_fill(75_000)
        modes = {r.model_id: r.recommended_mode for r in reports}
        self.assertEqual(modes["llama-3-8k"], "multi-chunk")
        self.assertEqual(modes["deepseek-r1-64k"], "auto-skeleton")
        self.assertEqual(modes["gpt-4o"], "full")

    def test_evaluate_window_fill_custom_profiles_and_extreme_overflow_table(self) -> None:
        tiny_profile = ModelWindowProfile(
            id="micro-2k",
            provider="Test",
            display_name="Micro 2K",
            context_window=2_048,
            default_output_reserve=512,
        )
        reports = evaluate_window_fill(50_000, profiles=(tiny_profile,))
        self.assertEqual(len(reports), 1)
        self.assertFalse(reports[0].fits)
        self.assertGreater(reports[0].fill_ratio, 10.0)
        rendered = render_models_table(reports, ascii_only=True)
        self.assertIn(">999%", rendered)
        self.assertTrue(rendered.isascii())


class KvCachePrefixOrderingTests(unittest.TestCase):
    def test_three_tier_ordering_places_manifests_then_skeletons_then_full_then_volatile(self) -> None:
        entries = [
            _make_packed_entry("src/zeta.py", mode="full"),
            _make_packed_entry("src/active_edit.py", mode="full"),
            _make_packed_entry("tests/test_core.py", mode="skeleton"),
            _make_packed_entry("pyproject.toml", mode="full"),
            _make_packed_entry("src/alpha.py", mode="full"),
            _make_packed_entry("src/models.py", mode="skeleton"),
            _make_packed_entry("README.md", mode="full"),
            _make_packed_entry("docs/ARCHITECTURE.md", mode="full"),
        ]

        ordered = order_entries_for_kv_cache(
            entries,
            volatile_paths=frozenset({"src/active_edit.py"}),
        )
        ordered_paths = [e.rel_path for e in ordered]

        self.assertEqual(
            ordered_paths,
            [
                # Tier 0: Immutable static manifests & top-level architecture docs (alphabetical)
                "README.md",
                "docs/ARCHITECTURE.md",
                "pyproject.toml",
                # Tier 1: Stable structural skeleton files (alphabetical)
                "src/models.py",
                "tests/test_core.py",
                # Tier 2a: Non-volatile full implementation files (alphabetical)
                "src/alpha.py",
                "src/zeta.py",
                # Tier 2b: Volatile focal files placed strictly at the prompt tail
                "src/active_edit.py",
            ],
        )

    def test_kv_cache_prefix_invariance_under_input_shuffles_and_volatile_edits(self) -> None:
        base_entries = [
            _make_packed_entry("package.json", mode="full", content='{"name": "demo"}\n'),
            _make_packed_entry("README.md", mode="full", content="# Demo\n"),
            _make_packed_entry("src/api.ts", mode="skeleton", content="export function run(): void;\n"),
            _make_packed_entry("src/db.ts", mode="skeleton", content="export class Db {}\n"),
            _make_packed_entry("src/router.ts", mode="full", content="export const r = 1;\n"),
            _make_packed_entry("src/handler.ts", mode="full", content="export const v = 1;\n"),
        ]

        # Reversed input order must yield identical deterministic output order
        turn1 = order_entries_for_kv_cache(
            list(reversed(base_entries)),
            volatile_paths=frozenset({"src\\handler.ts"}),  # Windows backslash normalized
        )

        # Simulate Turn 2 where volatile src/handler.ts changes completely
        turn2_input = [
            e
            if e.rel_path != "src/handler.ts"
            else _make_packed_entry(
                "src/handler.ts",
                mode="full",
                content="export const v = 999; // heavily edited in turn 2\n",
            )
            for e in base_entries
        ]
        turn2 = order_entries_for_kv_cache(
            turn2_input,
            volatile_paths=frozenset({"src/handler.ts"}),
        )

        # Every entry before the volatile tail must remain an identical prefix across turns
        self.assertEqual([e.rel_path for e in turn1[:-1]], [e.rel_path for e in turn2[:-1]])
        self.assertEqual([e.content for e in turn1[:-1]], [e.content for e in turn2[:-1]])
        self.assertEqual(turn1[-1].rel_path, "src/handler.ts")
        self.assertEqual(turn2[-1].rel_path, "src/handler.ts")

    def test_volatile_manifest_moves_to_tail_so_editing_it_does_not_bust_prefix(self) -> None:
        entries = [
            _make_packed_entry("README.md", mode="full"),
            _make_packed_entry("pyproject.toml", mode="full"),
            _make_packed_entry("src/lib.py", mode="skeleton"),
        ]
        ordered = order_entries_for_kv_cache(
            entries,
            volatile_paths=frozenset({"./pyproject.toml"}),
        )
        self.assertEqual([e.rel_path for e in ordered], ["README.md", "src/lib.py", "pyproject.toml"])

    def test_kv_cache_ordering_distinguishes_root_manifests_from_nested_files(self) -> None:
        entries = [
            _make_packed_entry("packages/web/package.json", mode="full"),
            _make_packed_entry("src/core.rs", mode="skeleton"),
            _make_packed_entry("Cargo.toml", mode="full"),
            _make_packed_entry("go.mod", mode="full"),
        ]
        ordered = order_entries_for_kv_cache(entries)
        self.assertEqual(
            [e.rel_path for e in ordered],
            [
                "Cargo.toml",
                "go.mod",
                "src/core.rs",
                "packages/web/package.json",
            ],
        )


class MultiChunkSplitterTests(unittest.TestCase):
    def _build_multi_module_files(self) -> list[ScannedFile]:
        return [
            _make_scanned_file("README.md", "# Multi-Module Platform\n\nOverview documentation.\n"),
            _make_scanned_file("pyproject.toml", '[project]\nname = "platform"\nversion = "1.0.0"\n'),
            _make_scanned_file("src/auth/__init__.py", '"""Authentication package."""\n'),
            _make_scanned_file("src/auth/tokens.py", _generate_python_service("TokenIssuer", 5)),
            _make_scanned_file("src/auth/session.py", _generate_python_service("SessionStore", 5)),
            _make_scanned_file("src/billing/__init__.py", '"""Billing package."""\n'),
            _make_scanned_file("src/billing/invoices.py", _generate_python_service("InvoiceEngine", 5)),
            _make_scanned_file("src/billing/ledger.py", _generate_python_service("LedgerBook", 5)),
            _make_scanned_file("tests/test_platform.py", _generate_python_service("PlatformTests", 4)),
        ]

    def test_split_files_into_chunks_preserves_100_percent_files_within_budget(self) -> None:
        files = self._build_multi_module_files()
        res = split_files_into_chunks(
            files,
            root_name="platform",
            chunk_budget=1_400,
            output_format="markdown",
        )

        self.assertIsInstance(res, ChunkSplitResult)
        self.assertGreater(len(res.chunks), 1)
        self.assertEqual(res.chunk_count, len(res.chunks))
        self.assertEqual(res.omitted_oversized, [])
        self.assertEqual(res.total_files, len(files))

        packed_paths: list[str] = []
        for idx, chunk in enumerate(res.chunks, start=1):
            self.assertIsInstance(chunk, ContextChunk)
            self.assertEqual(chunk.index, idx)
            self.assertEqual(chunk.total_chunks, len(res.chunks))
            self.assertEqual(chunk.budget, 1_400)
            self.assertLessEqual(chunk.tokens, 1_400)
            self.assertEqual(chunk.tokens, estimate_tokens(chunk.rendered, is_code=True))
            self.assertLessEqual(chunk.fill_ratio, 1.0)
            self.assertGreater(chunk.fill_ratio, 0.0)
            packed_paths.extend(e.rel_path for e in chunk.entries)

        self.assertEqual(sorted(packed_paths), sorted(f.rel_path for f in files))

    def test_global_repository_map_header_present_across_all_chunks(self) -> None:
        files = self._build_multi_module_files()
        res = split_files_into_chunks(files, root_name="platform", chunk_budget=1_500)
        total = len(res.chunks)
        self.assertGreaterEqual(total, 2)

        for chunk in res.chunks:
            expected_header = f"## Part {chunk.index} of {total} | Global File Index & Directory Map"
            self.assertIn(expected_header, chunk.rendered)
            self.assertIn("src/auth", chunk.rendered)
            self.assertIn("src/billing", chunk.rendered)

    def test_include_global_map_false_omits_map_header(self) -> None:
        files = self._build_multi_module_files()
        res = split_files_into_chunks(
            files,
            root_name="platform",
            chunk_budget=1_500,
            include_global_map=False,
        )
        for chunk in res.chunks:
            self.assertNotIn("Global File Index & Directory Map", chunk.rendered)
            self.assertLessEqual(chunk.tokens, 1_500)

    def test_directory_locality_keeps_sibling_files_coherent(self) -> None:
        # Three distinct small directories that each fit comfortably in one chunk,
        # while all three together require multiple chunks.
        files = [
            _make_scanned_file("src/alpha/a1.py", _generate_python_service("AlphaOne", 2)),
            _make_scanned_file("src/alpha/a2.py", _generate_python_service("AlphaTwo", 2)),
            _make_scanned_file("src/beta/b1.py", _generate_python_service("BetaOne", 2)),
            _make_scanned_file("src/beta/b2.py", _generate_python_service("BetaTwo", 2)),
            _make_scanned_file("src/gamma/g1.py", _generate_python_service("GammaOne", 2)),
            _make_scanned_file("src/gamma/g2.py", _generate_python_service("GammaTwo", 2)),
        ]
        # Each 2-file directory fits intact in one chunk while 2 directories exceed 1_050
        res = split_files_into_chunks(files, root_name="modular", chunk_budget=1_050)
        self.assertEqual(res.total_files, 6)

        part_by_path = {
            e.rel_path: chunk.index
            for chunk in res.chunks
            for e in chunk.entries
        }
        self.assertEqual(part_by_path["src/alpha/a1.py"], part_by_path["src/alpha/a2.py"])
        self.assertEqual(part_by_path["src/beta/b1.py"], part_by_path["src/beta/b2.py"])
        self.assertEqual(part_by_path["src/gamma/g1.py"], part_by_path["src/gamma/g2.py"])

    def test_oversized_single_file_auto_skeleton_fallback(self) -> None:
        # Create one huge Python module whose full representation (~1,900 tokens) exceeds
        # chunk_budget=1_250 while its structural AST skeleton fits inside chunk_budget=1_250!
        giant_py = _generate_python_service("MonolithController", methods=18)
        small_py = "def ping() -> str:\n    return 'pong'\n"

        files = [
            _make_scanned_file("src/small.py", small_py),
            _make_scanned_file("src/monolith.py", giant_py),
        ]
        full_monolith_tokens = estimate_tokens(giant_py, is_code=True)
        self.assertGreater(full_monolith_tokens, 1_250)

        res = split_files_into_chunks(files, root_name="fallback_demo", chunk_budget=1_250)
        self.assertEqual(res.oversized_skeletonized, ["src/monolith.py"])
        self.assertEqual(res.omitted_oversized, [])
        self.assertEqual(res.total_files, 2)

        modes_by_path = {e.rel_path: e.mode for c in res.chunks for e in c.entries}
        self.assertEqual(modes_by_path["src/small.py"], "full")
        self.assertEqual(modes_by_path["src/monolith.py"], "skeleton")
        for chunk in res.chunks:
            self.assertLessEqual(chunk.tokens, 1_250)

    def test_unskeletonizable_giant_file_exceeding_budget_is_recorded_in_omitted_oversized(self) -> None:
        huge_prose = "# Massive Log\n\n" + ("alpha beta gamma delta epsilon zeta eta theta\n" * 400)
        files = [
            _make_scanned_file("README.md", "# Tiny Readme\n"),
            _make_scanned_file("docs/giant.md", huge_prose),
        ]
        res = split_files_into_chunks(files, root_name="omit_demo", chunk_budget=500)
        self.assertEqual(res.omitted_oversized, ["docs/giant.md"])
        self.assertEqual(res.total_files, 1)
        self.assertEqual(len(res.chunks), 1)
        self.assertEqual(res.chunks[0].entries[0].rel_path, "README.md")
        self.assertLessEqual(res.chunks[0].tokens, 500)

    def test_xml_chunk_format_is_valid_xml_and_respects_budget(self) -> None:
        files = self._build_multi_module_files()
        files.append(_make_scanned_file("src/xml_edge.py", 'COND = "x < 10 & y > 2 and ]]> end"\n'))

        res = split_files_into_chunks(
            files,
            root_name="xml_repo",
            chunk_budget=1_500,
            output_format="xml",
        )
        self.assertGreaterEqual(len(res.chunks), 2)
        self.assertEqual(res.total_files, len(files))

        for chunk in res.chunks:
            self.assertLessEqual(chunk.tokens, 1_500)
            root_el = ET.fromstring(chunk.rendered)
            self.assertEqual(root_el.tag, "context_chunk")
            self.assertEqual(int(root_el.attrib["part"]), chunk.index)
            self.assertEqual(int(root_el.attrib["total_parts"]), len(res.chunks))
            gmap = root_el.find("global_map")
            self.assertIsNotNone(gmap)
            assert gmap is not None
            self.assertIn(
                f"Part {chunk.index} of {len(res.chunks)} | Global File Index & Directory Map",
                gmap.attrib["title"],
            )

    def test_json_chunk_format_is_valid_json_and_respects_budget(self) -> None:
        files = self._build_multi_module_files()
        res = split_files_into_chunks(
            files,
            root_name="json_repo",
            chunk_budget=1_600,
            output_format="json",
        )
        self.assertGreaterEqual(len(res.chunks), 2)
        self.assertEqual(res.total_files, len(files))

        for chunk in res.chunks:
            self.assertLessEqual(chunk.tokens, 1_600)
            parsed = json.loads(chunk.rendered)
            self.assertEqual(parsed["part"], chunk.index)
            self.assertEqual(parsed["total_parts"], len(res.chunks))
            self.assertEqual(
                parsed["global_map"]["title"],
                f"Part {chunk.index} of {len(res.chunks)} | Global File Index & Directory Map",
            )
            self.assertEqual(len(parsed["files"]), len(chunk.entries))

    def test_secret_redaction_and_explicit_skeleton_mode_in_chunks(self) -> None:
        secret_tok = "".join(["gh", "p_", "AbCdEf12" * 5])
        files = [
            _make_scanned_file(
                "src/client.py",
                f'TOKEN = "{secret_tok}"\n\n' + _generate_python_service("ApiClient", 4),
            )
        ]
        res = split_files_into_chunks(
            files,
            root_name="sec_repo",
            chunk_budget=2_000,
            skeleton=True,
            redact=True,
        )
        self.assertEqual(len(res.chunks), 1)
        self.assertGreaterEqual(res.redaction_count, 1)
        self.assertEqual(res.chunks[0].entries[0].mode, "skeleton")
        self.assertNotIn(secret_tok, res.chunks[0].rendered)
        self.assertEqual(res.oversized_skeletonized, [])

    def test_split_repository_filesystem_scan_and_alias(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Disk Repo\n", encoding="utf-8")
            (root / "src").mkdir()
            (root / "src" / "service_a.py").write_text(
                _generate_python_service("ServiceA", 6),
                encoding="utf-8",
            )
            (root / "src" / "service_b.py").write_text(
                _generate_python_service("ServiceB", 6),
                encoding="utf-8",
            )

            res = split_repository(root, chunk_budget=900)
            res_alias = split_repository_chunks(root, chunk_budget=900)
            self.assertEqual(res.total_files, 3)
            self.assertEqual(res.chunk_count, res_alias.chunk_count)
            for chunk in res.chunks:
                self.assertLessEqual(chunk.tokens, 900)

    def test_empty_files_and_invalid_chunk_arguments(self) -> None:
        empty_res = split_files_into_chunks([], root_name="empty", chunk_budget=1_000)
        self.assertEqual(empty_res.chunks, [])
        self.assertEqual(empty_res.total_files, 0)
        self.assertEqual(empty_res.total_tokens, 0)
        self.assertGreaterEqual(empty_res.content_tokens, 0)

        with self.assertRaises(ValueError):
            split_files_into_chunks([], chunk_budget=0)
        with self.assertRaises(ValueError):
            split_files_into_chunks([], chunk_budget=-500)
        with self.assertRaises(ValueError):
            split_files_into_chunks([], chunk_budget=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            split_files_into_chunks([], output_format="yaml")  # type: ignore[arg-type]

    def test_convergence_under_very_tight_chunk_budget_with_many_files(self) -> None:
        # Stress-test the exact rendered-token spill & map-compaction convergence loop
        # when 12 files compete inside a very tight 320-token JSON chunk budget!
        files = [
            _make_scanned_file(
                f"src/mod_{i // 3}/f_{i}.py",
                f"def fn_{i}(x: int) -> int:\n    return x + {i}\n",
            )
            for i in range(12)
        ]
        res = split_files_into_chunks(
            files,
            root_name="tight_json",
            chunk_budget=320,
            output_format="json",
            include_global_map=True,
        )
        self.assertEqual(res.total_files, 12)
        self.assertEqual(res.omitted_oversized, [])
        for chunk in res.chunks:
            self.assertLessEqual(chunk.tokens, 320)
            parsed = json.loads(chunk.rendered)
            self.assertIn("global_map", parsed)

    def test_markdown_chunk_dynamic_backtick_fencing_prevents_broken_code_blocks(self) -> None:
        md_with_fences = "# Guide\n\n```python\ndef demo() -> int:\n    return 1\n```\n"
        files = [_make_scanned_file("README.md", md_with_fences)]
        res = split_files_into_chunks(files, root_name="fence_repo", chunk_budget=1_000)
        self.assertEqual(len(res.chunks), 1)
        self.assertIn("````markdown", res.chunks[0].rendered)

    def test_chunk_global_map_part_numbers_match_exact_final_entry_locations(self) -> None:
        files = self._build_multi_module_files()
        res = split_files_into_chunks(
            files,
            root_name="exact_map",
            chunk_budget=1_350,
            output_format="json",
        )
        actual_part_by_path = {
            entry.rel_path: chunk.index
            for chunk in res.chunks
            for entry in chunk.entries
        }
        self.assertEqual(len(actual_part_by_path), len(files))

        for chunk in res.chunks:
            parsed = json.loads(chunk.rendered)
            map_files = parsed["global_map"]["files"]
            self.assertEqual(len(map_files), len(files))
            for item in map_files:
                expected_part = actual_part_by_path[item["path"]]
                self.assertEqual(item["part"], expected_part)
                self.assertEqual(item["in_this_chunk"], expected_part == chunk.index)

    def test_oversized_skeleton_that_still_exceeds_ultra_tiny_budget_is_cleanly_omitted(self) -> None:
        giant_py = _generate_python_service("MegaMonolith", methods=20)
        files = [_make_scanned_file("src/mega.py", giant_py)]
        # Budget of 45 tokens cannot even fit a 20-method AST skeleton + wrapper
        res = split_files_into_chunks(files, root_name="ultra_tiny", chunk_budget=45)
        self.assertEqual(res.chunks, [])
        self.assertEqual(res.total_files, 0)
        self.assertEqual(res.oversized_skeletonized, [])
        self.assertEqual(res.omitted_oversized, ["src/mega.py"])


if __name__ == "__main__":
    unittest.main()
