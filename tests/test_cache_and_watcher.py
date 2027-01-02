"""Comprehensive unit tests for content-addressed PackCache and live ContextWatcher."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import json
import os
from pathlib import Path
import tempfile
import unittest

from ctxpack.cache import (
    CACHE_SCHEMA_VERSION,
    DEFAULT_CACHE_FILENAME,
    CachedFileArtifact,
    CacheStats,
    PackCache,
    compute_content_sha256,
    resolve_cache_path,
)
from ctxpack.json_limits import JsonLimits
from ctxpack.packer import PackOptions
from ctxpack.scanner import ScannedFile, scan_repository
from ctxpack.watcher import (
    ContextWatcher,
    WorkspaceChangeEvent,
    format_watch_event_line,
)


def _make_python_module(class_name: str, methods: int = 5) -> str:
    lines = [
        f'"""Service module for {class_name}."""',
        "",
        "from __future__ import annotations",
        "",
        f"class {class_name}:",
    ]
    for idx in range(methods):
        lines.extend(
            [
                f"    def step_{idx}(self, items: list[int], factor: int = {idx + 2}) -> int:",
                f'        """Compute step {idx} aggregation."""',
                "        total = 0",
                "        for pos, val in enumerate(items):",
                "            cur = (val + pos) * factor",
                "            total += (cur // 2) if (cur % 2 == 0) else (cur * 3 + 1)",
                "        return total",
                "",
            ]
        )
    return "\n".join(lines)


def _synthetic_gh_token() -> str:
    return "".join(["gh", "p_", "mN4pQ6rS" * 5])


def _synthetic_anthropic_key() -> str:
    return "".join(["sk-", "ant-", "api03-", "ZxCvBnM98765" * 3])


def _synthetic_aws_key() -> str:
    return "".join(["AK", "IA", "QWER1234TYUI5678"])


class PackCacheTests(unittest.TestCase):
    def test_cache_stats_hit_ratio_zero_and_fractional(self) -> None:
        stats = CacheStats()
        self.assertEqual(stats.total_lookups, 0)
        self.assertEqual(stats.hit_ratio, 0.0)

        stats.hits = 2
        stats.misses = 1
        stats.evictions = 3
        stats.saved_skeletonizations = 2
        self.assertEqual(stats.total_lookups, 3)
        self.assertAlmostEqual(stats.hit_ratio, 2 / 3)

        payload = stats.to_dict()
        self.assertEqual(payload["hits"], 2)
        self.assertEqual(payload["misses"], 1)
        self.assertEqual(payload["evictions"], 3)
        self.assertEqual(payload["saved_skeletonizations"], 2)
        self.assertAlmostEqual(float(payload["hit_ratio"]), 2 / 3, places=5)

    def test_cached_file_artifact_roundtrip_and_immutability(self) -> None:
        digest = compute_content_sha256("def run() -> int:\n    return 1\n")
        art = CachedFileArtifact(
            rel_path="src/app.py",
            language="Python",
            size_bytes=31,
            mtime=1_700_000_123.456789,
            content_sha256=digest,
            redacted_tokens=10,
            redaction_count=1,
            redactions_by_kind={"GITHUB_TOKEN": 1},
            can_skeletonize=True,
            skeleton_content="def run() -> int:\n    ...\n",
            skeleton_tokens=7,
        )

        with self.assertRaises(FrozenInstanceError):
            art.redacted_tokens = 99  # type: ignore[misc]

        with self.assertRaises((AttributeError, TypeError)):
            art.unexpected_attr = "nope"  # type: ignore[attr-defined]

        restored = CachedFileArtifact.from_dict(art.to_dict())
        self.assertEqual(restored, art)

    def test_cached_file_artifact_from_dict_rejects_malformed_fields(self) -> None:
        valid = {
            "rel_path": "a.py",
            "language": "Python",
            "size_bytes": 12,
            "mtime": 100.0,
            "content_sha256": "a" * 64,
            "redacted_tokens": 4,
            "redaction_count": 0,
            "redactions_by_kind": {},
            "can_skeletonize": False,
            "skeleton_content": None,
            "skeleton_tokens": 4,
        }
        bad_cases = [
            {**valid, "rel_path": ""},
            {**valid, "size_bytes": True},
            {**valid, "size_bytes": -1},
            {**valid, "mtime": False},
            {**valid, "content_sha256": "not-a-sha256"},
            {**valid, "content_sha256": "Z" * 64},
            {**valid, "redacted_tokens": -5},
            {**valid, "redaction_count": True},
            {**valid, "redactions_by_kind": ["bad"]},
            {**valid, "redactions_by_kind": {"AWS_KEY": -1}},
            {**valid, "can_skeletonize": "yes"},
            {**valid, "skeleton_content": 123},
            {**valid, "skeleton_tokens": -1},
        ]
        for bad in bad_cases:
            with self.assertRaises(ValueError):
                CachedFileArtifact.from_dict(bad)

    def test_pack_cache_miss_to_hit_transition_and_saved_skeletonizations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mod_path = root / "engine.py"
            mod_path.write_text(_make_python_module("CoreEngine", methods=5), encoding="utf-8")

            scanned = scan_repository(root)
            self.assertEqual(len(scanned), 1)
            cache = PackCache()

            text1, art1 = cache.get_or_compute(scanned[0], redact=True, compute_skeleton=True)
            self.assertEqual(cache.stats.misses, 1)
            self.assertEqual(cache.stats.hits, 0)
            self.assertEqual(cache.stats.saved_skeletonizations, 0)
            self.assertTrue(art1.can_skeletonize)
            self.assertIsNotNone(art1.skeleton_content)
            self.assertLess(art1.skeleton_tokens, art1.redacted_tokens)

            text2, art2 = cache.get_or_compute(scanned[0], redact=True, compute_skeleton=True)
            self.assertEqual(cache.stats.misses, 1)
            self.assertEqual(cache.stats.hits, 1)
            self.assertEqual(cache.stats.saved_skeletonizations, 1)
            self.assertAlmostEqual(cache.stats.hit_ratio, 0.5)
            self.assertEqual(text1, text2)
            self.assertEqual(art1, art2)

    def test_pack_cache_stage2_sha256_hit_when_mtime_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mod_path = root / "branch_switched.py"
            mod_path.write_text(_make_python_module("BranchService", methods=4), encoding="utf-8")
            os.utime(mod_path, (1_700_000_000, 1_700_000_000))

            cache = PackCache()
            first_scan = scan_repository(root)[0]
            _, art1 = cache.get_or_compute(first_scan)
            self.assertEqual(cache.stats.misses, 1)
            self.assertEqual(cache.stats.hits, 0)

            # Simulate `git checkout` updating mtime while file bytes remain identical
            os.utime(mod_path, (1_705_555_555, 1_705_555_555))
            second_scan = scan_repository(root)[0]
            self.assertNotEqual(first_scan.mtime, second_scan.mtime)

            _, art2 = cache.get_or_compute(second_scan)
            self.assertEqual(cache.stats.misses, 1)
            self.assertEqual(cache.stats.hits, 1)
            self.assertEqual(cache.stats.saved_skeletonizations, 1)
            self.assertEqual(art1.content_sha256, art2.content_sha256)
            self.assertEqual(art2.mtime, round(second_scan.mtime, 6))

            # Third call now hits Stage 1 directly with updated mtime
            _, art3 = cache.get_or_compute(second_scan)
            self.assertEqual(cache.stats.hits, 2)
            self.assertEqual(art2, art3)

    def test_pack_cache_detects_same_mtime_same_size_content_overwrite(self) -> None:
        cache = PackCache()
        dummy_path = Path("virtual.py")
        f_v1 = ScannedFile(
            path=dummy_path,
            rel_path="virtual.py",
            language="Python",
            content="VALUE = 100\n",
            size_bytes=12,
            mtime=1_700_000_000.123456,
            line_count=1,
        )
        f_v2 = ScannedFile(
            path=dummy_path,
            rel_path="virtual.py",
            language="Python",
            content="VALUE = 200\n",
            size_bytes=12,
            mtime=1_700_000_000.123456,
            line_count=1,
        )

        text1, art1 = cache.get_or_compute(f_v1)
        text2, art2 = cache.get_or_compute(f_v2)

        self.assertEqual(cache.stats.misses, 2)
        self.assertEqual(cache.stats.hits, 0)
        self.assertEqual(text1, "VALUE = 100\n")
        self.assertEqual(text2, "VALUE = 200\n")
        self.assertNotEqual(art1.content_sha256, art2.content_sha256)

    def test_pack_cache_lazy_skeleton_upgrade_on_cached_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "worker.py").write_text(
                _make_python_module("LazyWorker", methods=5), encoding="utf-8"
            )
            scanned = scan_repository(root)[0]
            cache = PackCache()

            _, art_no_skel = cache.get_or_compute(scanned, compute_skeleton=False)
            self.assertFalse(art_no_skel.can_skeletonize)
            self.assertIsNone(art_no_skel.skeleton_content)
            self.assertEqual(cache.stats.misses, 1)

            # Requesting skeleton later upgrades the cached record without a miss
            _, art_with_skel = cache.get_or_compute(scanned, compute_skeleton=True)
            self.assertEqual(cache.stats.misses, 1)
            self.assertEqual(cache.stats.hits, 1)
            self.assertEqual(cache.stats.saved_skeletonizations, 0)
            self.assertTrue(art_with_skel.can_skeletonize)
            self.assertIsNotNone(art_with_skel.skeleton_content)

            # Third call now saves skeletonization completely
            _, _ = cache.get_or_compute(scanned, compute_skeleton=True)
            self.assertEqual(cache.stats.hits, 2)
            self.assertEqual(cache.stats.saved_skeletonizations, 1)

    def test_persisted_cache_never_stores_raw_secrets_on_disk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gh_tok = _synthetic_gh_token()
            ant_key = _synthetic_anthropic_key()
            aws_key = _synthetic_aws_key()
            env_pwd = "".join(["Sup3rS3cr3t", "!Pass9988"])

            # Module-level assignment stays visible in Python AST skeleton!
            (root / "auth_client.py").write_text(
                (
                    '"""Auth client with embedded credentials."""\n\n'
                    f'DEFAULT_GH_TOKEN = "{gh_tok}"\n\n'
                    "class AuthClient:\n"
                    "    def headers(self) -> dict[str, str]:\n"
                    f'        api_key = "{ant_key}"\n'
                    f'        aws = "{aws_key}"\n'
                    '        return {"Authorization": api_key, "X-AWS": aws, "X-GH": DEFAULT_GH_TOKEN}\n'
                ),
                encoding="utf-8",
            )
            (root / ".env").write_text(
                f"DB_PASSWORD={env_pwd}\nAWS_ACCESS_KEY={aws_key}\n",
                encoding="utf-8",
            )

            cache_file = root / DEFAULT_CACHE_FILENAME
            cache = PackCache(cache_file)
            for f in scan_repository(root):
                clean_text, art = cache.get_or_compute(f, redact=True, compute_skeleton=True)
                self.assertNotIn(gh_tok, clean_text)
                self.assertNotIn(ant_key, clean_text)
                self.assertNotIn(aws_key, clean_text)
                self.assertNotIn(env_pwd, clean_text)
                if art.skeleton_content is not None:
                    self.assertNotIn(gh_tok, art.skeleton_content)
                    self.assertNotIn(ant_key, art.skeleton_content)
                    self.assertNotIn(aws_key, art.skeleton_content)

            saved_path = cache.save()
            self.assertEqual(saved_path, cache_file.resolve())
            raw_cache_disk = cache_file.read_text(encoding="utf-8")

            # CRITICAL SECURITY INVARIANT: zero raw secrets anywhere in .ctxpack-cache.json
            self.assertNotIn(gh_tok, raw_cache_disk)
            self.assertNotIn(ant_key, raw_cache_disk)
            self.assertNotIn(aws_key, raw_cache_disk)
            self.assertNotIn(env_pwd, raw_cache_disk)
            self.assertIn("[REDACTED:GITHUB_TOKEN]", raw_cache_disk)

    def test_redact_false_entries_stay_in_memory_and_never_persist_to_disk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gh_tok = _synthetic_gh_token()
            (root / "raw.py").write_text(
                f'TOKEN = "{gh_tok}"\n' + _make_python_module("RawSvc", methods=3),
                encoding="utf-8",
            )
            cache_file = root / DEFAULT_CACHE_FILENAME
            cache = PackCache(cache_file)

            scanned = scan_repository(root)[0]
            raw_text, _ = cache.get_or_compute(scanned, redact=False, compute_skeleton=True)
            self.assertIn(gh_tok, raw_text)

            cache.save()
            disk_text = cache_file.read_text(encoding="utf-8")
            self.assertNotIn(gh_tok, disk_text)
            parsed = json.loads(disk_text)
            self.assertEqual(parsed["entries"], [])

    def test_cold_reload_from_disk_reconstructs_redacted_text_and_hits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gh_tok = _synthetic_gh_token()
            (root / "clean.py").write_text(_make_python_module("CleanMod", 4), encoding="utf-8")
            (root / "secret.py").write_text(
                f'TOK = "{gh_tok}"\n' + _make_python_module("SecretMod", 4),
                encoding="utf-8",
            )
            cache_file = root / DEFAULT_CACHE_FILENAME

            files = [f for f in scan_repository(root) if f.rel_path != DEFAULT_CACHE_FILENAME]
            warm = PackCache(cache_file)
            expected_outputs: dict[str, tuple[str, CachedFileArtifact]] = {}
            for f in files:
                expected_outputs[f.rel_path] = warm.get_or_compute(f)
            warm.save()

            cold = PackCache(cache_file)
            self.assertEqual(len(cold), 2)
            for f in files:
                text, art = cold.get_or_compute(f)
                exp_text, exp_art = expected_outputs[f.rel_path]
                self.assertEqual(text, exp_text)
                self.assertEqual(art, exp_art)
                self.assertNotIn(gh_tok, text)

            self.assertEqual(cold.stats.misses, 0)
            self.assertEqual(cold.stats.hits, 2)
            self.assertEqual(cold.stats.saved_skeletonizations, 2)

    def test_from_dict_defense_in_depth_redacts_tampered_skeleton_on_load(self) -> None:
        gh_tok = _synthetic_gh_token()
        tampered_payload = {
            "schema_version": CACHE_SCHEMA_VERSION,
            "entries": [
                {
                    "skeleton_evaluated": True,
                    "limits_sig": "",
                    "artifact": {
                        "rel_path": "tampered.py",
                        "language": "Python",
                        "size_bytes": 64,
                        "mtime": 1700000000.0,
                        "content_sha256": "b" * 64,
                        "redacted_tokens": 12,
                        "redaction_count": 1,
                        "redactions_by_kind": {"GITHUB_TOKEN": 1},
                        "can_skeletonize": True,
                        "skeleton_content": f'LEAKED = "{gh_tok}"\n',
                        "skeleton_tokens": 8,
                    },
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            cache_file = Path(tmp) / DEFAULT_CACHE_FILENAME
            cache_file.write_text(json.dumps(tampered_payload), encoding="utf-8")

            cache = PackCache(cache_file)
            self.assertEqual(len(cache), 1)
            cache.save()
            sanitized_disk = cache_file.read_text(encoding="utf-8")
            self.assertNotIn(gh_tok, sanitized_disk)
            self.assertIn("[REDACTED:GITHUB_TOKEN]", sanitized_disk)

    def test_max_entries_lru_eviction_preserves_recently_accessed_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for idx in range(5):
                (root / f"mod_{idx}.py").write_text(
                    _make_python_module(f"Service{idx}", methods=3),
                    encoding="utf-8",
                )
            files = {f.rel_path: f for f in scan_repository(root)}
            cache = PackCache(max_entries=3)

            cache.get_or_compute(files["mod_0.py"])
            cache.get_or_compute(files["mod_1.py"])
            cache.get_or_compute(files["mod_2.py"])
            self.assertEqual(len(cache), 3)
            self.assertEqual(cache.stats.evictions, 0)

            # Touch mod_0.py so it becomes MRU; mod_1.py and mod_2.py become oldest LRU
            cache.get_or_compute(files["mod_0.py"])
            self.assertEqual(cache.stats.hits, 1)

            # Inserting mod_3 and mod_4 must evict mod_1 and mod_2 while preserving mod_0
            cache.get_or_compute(files["mod_3.py"])
            cache.get_or_compute(files["mod_4.py"])
            self.assertEqual(len(cache), 3)
            self.assertEqual(cache.stats.evictions, 2)

            hits_before = cache.stats.hits
            cache.get_or_compute(files["mod_0.py"])
            self.assertEqual(cache.stats.hits, hits_before + 1)

            misses_before = cache.stats.misses
            cache.get_or_compute(files["mod_1.py"])
            self.assertEqual(cache.stats.misses, misses_before + 1)

    def test_max_cache_bytes_cap_evicts_oldest_entries_on_save(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for idx in range(12):
                (root / f"pkg_{idx:02d}.py").write_text(
                    _make_python_module(f"Component{idx}", methods=4),
                    encoding="utf-8",
                )
            cache_file = root / DEFAULT_CACHE_FILENAME
            byte_cap = 2200
            cache = PackCache(cache_file, max_entries=500, max_cache_bytes=byte_cap)

            for f in scan_repository(root):
                cache.get_or_compute(f)

            cache.save()
            actual_bytes = cache_file.stat().st_size
            self.assertLessEqual(actual_bytes, byte_cap)
            self.assertGreater(cache.stats.evictions, 0)

            reloaded = PackCache(cache_file, max_cache_bytes=byte_cap)
            self.assertGreater(len(reloaded), 0)
            self.assertLess(len(reloaded), 12)

    def test_atomic_save_leaves_no_orphan_tmp_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "hello.py").write_text("def greet() -> str:\n    return 'hi'\n", encoding="utf-8")
            cache_file = root / DEFAULT_CACHE_FILENAME
            cache = PackCache(cache_file)

            for _ in range(3):
                for f in scan_repository(root):
                    if f.rel_path != DEFAULT_CACHE_FILENAME:
                        cache.get_or_compute(f)
                cache.save()

            leftover_tmps = [p.name for p in root.iterdir() if p.name.endswith(".tmp")]
            self.assertEqual(leftover_tmps, [])
            self.assertTrue(cache_file.is_file())

    def test_corrupted_cache_file_truncated_json_graceful_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_file = root / DEFAULT_CACHE_FILENAME
            cache_file.write_text('{"schema_version": 1, "entries": [{"broken":', encoding="utf-8")
            (root / "main.py").write_text(_make_python_module("MainApp", 3), encoding="utf-8")

            cache = PackCache(cache_file)
            self.assertTrue(cache.recovered_from_corruption)
            self.assertEqual(len(cache), 0)

            files = [f for f in scan_repository(root) if f.rel_path != DEFAULT_CACHE_FILENAME]
            cache.get_or_compute(files[0])
            cache.save()

            healed = PackCache(cache_file)
            self.assertFalse(healed.recovered_from_corruption)
            self.assertEqual(len(healed), 1)

    def test_corrupted_cache_file_wrong_schema_and_partial_bad_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_file = root / DEFAULT_CACHE_FILENAME

            # 1. Unsupported schema_version
            cache_file.write_text('{"schema_version": 999, "entries": []}', encoding="utf-8")
            c1 = PackCache(cache_file)
            self.assertTrue(c1.recovered_from_corruption)
            self.assertEqual(len(c1), 0)

            # 2. Invalid binary UTF-8 bytes
            cache_file.write_bytes(b"\xff\xfe\x00\x81corrupt")
            c2 = PackCache(cache_file)
            self.assertTrue(c2.recovered_from_corruption)
            self.assertEqual(len(c2), 0)

            # 3. Root JSON list instead of dict
            cache_file.write_text("[1, 2, 3]", encoding="utf-8")
            c3 = PackCache(cache_file)
            self.assertTrue(c3.recovered_from_corruption)
            self.assertEqual(len(c3), 0)

            # 4. Mixed valid and invalid entry records -> salvages valid record cleanly
            mixed = {
                "schema_version": CACHE_SCHEMA_VERSION,
                "entries": [
                    {"artifact": {"rel_path": "", "bad": True}},
                    {
                        "skeleton_evaluated": False,
                        "limits_sig": "",
                        "artifact": {
                            "rel_path": "ok.py",
                            "language": "Python",
                            "size_bytes": 10,
                            "mtime": 123.0,
                            "content_sha256": "c" * 64,
                            "redacted_tokens": 3,
                            "redaction_count": 0,
                            "redactions_by_kind": {},
                            "can_skeletonize": False,
                            "skeleton_content": None,
                            "skeleton_tokens": 3,
                        },
                    },
                ],
            }
            cache_file.write_text(json.dumps(mixed), encoding="utf-8")
            c4 = PackCache(cache_file)
            self.assertTrue(c4.recovered_from_corruption)
            self.assertEqual(len(c4), 1)

    def test_invalidate_and_clear_operations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("X = 1\n", encoding="utf-8")
            (root / "b.py").write_text("Y = 2\n", encoding="utf-8")
            files = {f.rel_path: f for f in scan_repository(root)}

            cache = PackCache()
            cache.get_or_compute(files["a.py"])
            cache.get_or_compute(files["b.py"])
            self.assertEqual(len(cache), 2)

            removed = cache.invalidate("a.py")
            self.assertEqual(removed, 1)
            self.assertEqual(len(cache), 1)

            cache.clear()
            self.assertEqual(len(cache), 0)

    def test_context_manager_auto_saves_dirty_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "svc.py").write_text(_make_python_module("CtxSvc", 3), encoding="utf-8")
            cache_file = root / DEFAULT_CACHE_FILENAME
            files = scan_repository(root)

            with PackCache(cache_file) as cache:
                cache.get_or_compute(files[0])
                self.assertTrue(cache.dirty)

            self.assertTrue(cache_file.is_file())
            reloaded = PackCache(cache_file)
            self.assertEqual(len(reloaded), 1)

    def test_dotenv_vs_plain_text_identical_content_isolation(self) -> None:
        secret_val = "".join(["MyCustomTok", "99887766xyz"])
        body = f"CUSTOM_TOKEN={secret_val}\n"
        env_file = ScannedFile(
            path=Path(".env"),
            rel_path=".env",
            language="DotEnv",
            content=body,
            size_bytes=len(body),
            mtime=100.0,
            line_count=1,
        )
        txt_file = ScannedFile(
            path=Path("notes.txt"),
            rel_path="notes.txt",
            language="Text",
            content=body,
            size_bytes=len(body),
            mtime=200.0,
            line_count=1,
        )

        cache = PackCache()
        env_clean, env_art = cache.get_or_compute(env_file, redact=True)
        txt_clean, txt_art = cache.get_or_compute(txt_file, redact=True)

        self.assertEqual(env_art.redaction_count, 1)
        self.assertIn("[REDACTED:ENV_SECRET]", env_clean)
        self.assertEqual(txt_art.redaction_count, 0)
        self.assertIn(secret_val, txt_clean)

    def test_json_limits_signature_isolates_distinct_compaction_limits(self) -> None:
        payload = (
            json.dumps(
                {"items": [{"id": idx, "name": f"record_{idx}"} for idx in range(30)]},
                indent=2,
            )
            + "\n"
        )
        jf = ScannedFile(
            path=Path("data.json"),
            rel_path="data.json",
            language="JSON",
            content=payload,
            size_bytes=len(payload),
            mtime=100.0,
            line_count=payload.count("\n"),
        )
        cache = PackCache()
        _, art_tight = cache.get_or_compute(
            jf, compute_skeleton=True, json_limits=JsonLimits(max_array_items=2)
        )
        _, art_wide = cache.get_or_compute(
            jf, compute_skeleton=True, json_limits=JsonLimits(max_array_items=10)
        )
        self.assertEqual(cache.stats.misses, 2)
        self.assertNotEqual(art_tight.skeleton_content, art_wide.skeleton_content)

    def test_resolve_cache_path_and_invalid_constructor_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(
                resolve_cache_path(root),
                (root / DEFAULT_CACHE_FILENAME).resolve(),
            )
            dir_cache = PackCache(root)
            self.assertEqual(dir_cache.cache_path, (root / DEFAULT_CACHE_FILENAME).resolve())

            with self.assertRaises(ValueError):
                PackCache(max_entries=0)
            with self.assertRaises(ValueError):
                PackCache(max_entries=True)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                PackCache(max_cache_bytes=-10)
            with self.assertRaises(ValueError):
                PackCache(max_cache_bytes=False)  # type: ignore[arg-type]


class ContextWatcherTests(unittest.TestCase):
    def test_workspace_change_event_properties_and_to_dict(self) -> None:
        idle_ev = WorkspaceChangeEvent(
            timestamp=1_700_000_000.5,
            added=(),
            modified=(),
            deleted=(),
            total_tokens=120,
            token_delta=0,
            files_included=2,
            fill_ratio=None,
        )
        self.assertFalse(idle_ev.has_changes)

        active_ev = WorkspaceChangeEvent(
            timestamp=1_700_000_010.0,
            added=("src/new.py",),
            modified=("src/app.py",),
            deleted=("src/legacy.py",),
            total_tokens=450,
            token_delta=85,
            files_included=4,
            fill_ratio=0.225,
        )
        self.assertTrue(active_ev.has_changes)
        as_dict = active_ev.to_dict()
        self.assertEqual(as_dict["added"], ["src/new.py"])
        self.assertEqual(as_dict["modified"], ["src/app.py"])
        self.assertEqual(as_dict["deleted"], ["src/legacy.py"])
        self.assertTrue(as_dict["has_changes"])
        self.assertEqual(as_dict["total_tokens"], 450)
        self.assertEqual(as_dict["token_delta"], 85)
        self.assertEqual(as_dict["files_included"], 4)
        self.assertEqual(as_dict["fill_ratio"], 0.225)

    def test_watcher_initial_build_writes_bundle_and_emits_initial_event(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            out_dir = Path(tmp) / "out"
            root.mkdir()
            (root / "README.md").write_text("# Demo\n\nWatcher test repo.\n", encoding="utf-8")
            (root / "app.py").write_text("def main() -> int:\n    return 0\n", encoding="utf-8")

            bundle_out = out_dir / "context.md"
            watcher = ContextWatcher(
                root,
                output_path=bundle_out,
                time_fn=lambda: 1_700_000_100.0,
            )

            ev1, res1 = watcher.step()
            self.assertIsNotNone(ev1)
            self.assertIsNotNone(res1)
            assert ev1 is not None and res1 is not None
            self.assertEqual(ev1.timestamp, 1_700_000_100.0)
            self.assertEqual(ev1.added, ("README.md", "app.py"))
            self.assertEqual(ev1.modified, ())
            self.assertEqual(ev1.deleted, ())
            self.assertTrue(ev1.has_changes)
            self.assertEqual(ev1.files_included, 2)
            self.assertEqual(ev1.total_tokens, res1.total_tokens)
            self.assertEqual(ev1.token_delta, res1.total_tokens)
            self.assertTrue(bundle_out.is_file())
            self.assertIn("## app.py [full]", bundle_out.read_text(encoding="utf-8"))

            out_mtime_after_first = bundle_out.stat().st_mtime
            ev2, res2 = watcher.step()
            self.assertIsNone(ev2)
            self.assertIsNone(res2)
            self.assertEqual(bundle_out.stat().st_mtime, out_mtime_after_first)

    def test_watcher_detects_added_modified_and_deleted_files_accurately(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("VAL = 10\n", encoding="utf-8")
            (root / "b.py").write_text("VAL = 20\n", encoding="utf-8")

            watcher = ContextWatcher(root)
            ev_init, _ = watcher.step()
            assert ev_init is not None
            self.assertEqual(ev_init.added, ("a.py", "b.py"))

            # Add c.py
            (root / "c.py").write_text("VAL = 30\n", encoding="utf-8")
            ev_add, res_add = watcher.step()
            assert ev_add is not None and res_add is not None
            self.assertEqual(ev_add.added, ("c.py",))
            self.assertEqual(ev_add.modified, ())
            self.assertEqual(ev_add.deleted, ())
            self.assertIn("VAL = 30", res_add.rendered)

            # Modify a.py with identical byte length (zero sleep — tests SHA-256 sensitivity)
            (root / "a.py").write_text("VAL = 99\n", encoding="utf-8")
            ev_mod, res_mod = watcher.step()
            assert ev_mod is not None and res_mod is not None
            self.assertEqual(ev_mod.added, ())
            self.assertEqual(ev_mod.modified, ("a.py",))
            self.assertEqual(ev_mod.deleted, ())
            self.assertIn("VAL = 99", res_mod.rendered)

            # Delete b.py
            (root / "b.py").unlink()
            ev_del, res_del = watcher.step()
            assert ev_del is not None and res_del is not None
            self.assertEqual(ev_del.added, ())
            self.assertEqual(ev_del.modified, ())
            self.assertEqual(ev_del.deleted, ("b.py",))
            self.assertNotIn("b.py", [e.rel_path for e in res_del.entries])

            # Subsequent idle step returns (None, None)
            self.assertEqual(watcher.step(), (None, None))

    def test_watcher_excludes_own_output_file_inside_watched_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "service.py").write_text(
                "def ping() -> str:\n    return 'pong'\n", encoding="utf-8"
            )
            in_root_output = root / "context.md"

            watcher = ContextWatcher(root, output_path=in_root_output)
            ev1, res1 = watcher.step()
            assert ev1 is not None and res1 is not None
            self.assertTrue(in_root_output.is_file())
            self.assertEqual(ev1.added, ("service.py",))

            # CRITICAL: context.md written inside root MUST NOT self-trigger Cycle 2!
            ev2, res2 = watcher.step()
            self.assertIsNone(ev2)
            self.assertIsNone(res2)

            # On legitimate source edit, context.md MUST NOT be packed inside itself!
            (root / "service.py").write_text(
                "def ping() -> str:\n    return 'pong-v2'\n", encoding="utf-8"
            )
            ev3, res3 = watcher.step()
            assert ev3 is not None and res3 is not None
            self.assertEqual(ev3.modified, ("service.py",))
            self.assertEqual(ev3.added, ())
            included_paths = [e.rel_path for e in res3.entries]
            self.assertEqual(included_paths, ["service.py"])
            self.assertNotIn("context.md", watcher.snapshot)

    def test_watcher_excludes_nested_output_file_and_persistent_cache_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "core.py").write_text(
                _make_python_module("CoreMod", 4), encoding="utf-8"
            )
            nested_output = root / "artifacts" / "live_bundle.xml"
            cache_file = root / DEFAULT_CACHE_FILENAME

            cache = PackCache(cache_file)
            watcher = ContextWatcher(
                root,
                output_path=nested_output,
                pack_options=PackOptions(output_format="xml", auto_skeleton=True),
                cache=cache,
            )

            ev1, res1 = watcher.step()
            assert ev1 is not None and res1 is not None
            self.assertTrue(nested_output.is_file())
            self.assertTrue(cache_file.is_file())
            self.assertEqual([e.rel_path for e in res1.entries], ["src/core.py"])

            # Neither nested_output nor .ctxpack-cache.json may re-trigger Cycle 2
            self.assertEqual(watcher.step(), (None, None))

    def test_watcher_token_delta_invariant_and_fill_ratio_telemetry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "core.py").write_text("A = 1\n", encoding="utf-8")

            watcher = ContextWatcher(
                root,
                pack_options=PackOptions(budget=2000),
            )
            events: list[WorkspaceChangeEvent] = []

            ev1, _ = watcher.step()
            assert ev1 is not None
            events.append(ev1)
            self.assertIsNotNone(ev1.fill_ratio)
            assert ev1.fill_ratio is not None
            self.assertAlmostEqual(ev1.fill_ratio, round(ev1.total_tokens / 2000, 4))

            # Expand repository -> positive token_delta
            (root / "big.py").write_text(_make_python_module("BigService", 5), encoding="utf-8")
            ev2, _ = watcher.step()
            assert ev2 is not None
            events.append(ev2)
            self.assertGreater(ev2.token_delta, 0)

            # Shrink repository -> negative token_delta
            (root / "big.py").unlink()
            ev3, _ = watcher.step()
            assert ev3 is not None
            events.append(ev3)
            self.assertLess(ev3.token_delta, 0)

            # Exact telescopic sum invariant
            self.assertEqual(sum(e.token_delta for e in events), ev3.total_tokens)

            # Unbounded watcher without window_tokens reports fill_ratio=None
            unbounded_watcher = ContextWatcher(root, pack_options=PackOptions(budget=None))
            ev_unb, _ = unbounded_watcher.step()
            assert ev_unb is not None
            self.assertIsNone(ev_unb.fill_ratio)

            # Explicit window_tokens computes fill_ratio even when budget is None
            win_watcher = ContextWatcher(
                root,
                pack_options=PackOptions(budget=None),
                window_tokens=4000,
            )
            ev_win, _ = win_watcher.step()
            assert ev_win is not None
            self.assertAlmostEqual(
                ev_win.fill_ratio or 0.0,
                round(ev_win.total_tokens / 4000, 4),
            )

    def test_watcher_uses_pack_cache_across_cycles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for idx in range(4):
                (root / f"m{idx}.py").write_text(
                    _make_python_module(f"Mod{idx}", 4), encoding="utf-8"
                )

            cache = PackCache()
            watcher = ContextWatcher(
                root,
                pack_options=PackOptions(auto_skeleton=True),
                cache=cache,
            )
            watcher.step()
            self.assertEqual(cache.stats.misses, 4)
            self.assertEqual(cache.stats.hits, 0)

            # Edit only m0.py -> m1.py, m2.py, m3.py must all hit PackCache!
            (root / "m0.py").write_text(
                _make_python_module("Mod0Updated", 5), encoding="utf-8"
            )
            watcher.step()
            self.assertEqual(cache.stats.misses, 5)
            self.assertEqual(cache.stats.hits, 3)
            self.assertEqual(cache.stats.saved_skeletonizations, 3)

    def test_watcher_mtime_touch_without_content_change_does_not_retrigger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f_path = root / "stable.py"
            f_path.write_text("CONST = 42\n", encoding="utf-8")
            os.utime(f_path, (1_700_000_000, 1_700_000_000))

            watcher = ContextWatcher(root)
            ev1, _ = watcher.step()
            self.assertIsNotNone(ev1)

            # Touch mtime without modifying bytes -> identical SHA-256 -> no spurious rebuild
            os.utime(f_path, (1_705_000_000, 1_705_000_000))
            self.assertEqual(watcher.step(), (None, None))

    def test_watcher_run_zero_sleep_bounded_cycles_with_mutations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("VERSION = 1\n", encoding="utf-8")
            out_file = root / "bundle.md"

            watcher = ContextWatcher(root, output_path=out_file)
            sleep_calls: list[float] = []
            callback_versions: list[int] = []

            def fake_sleep(seconds: float) -> None:
                sleep_calls.append(seconds)
                step_num = len(sleep_calls)
                if step_num == 1:
                    (root / "app.py").write_text("VERSION = 2\n", encoding="utf-8")
                elif step_num == 2:
                    # Leave workspace unchanged between cycle 2 and cycle 3
                    pass
                elif step_num == 3:
                    (root / "helper.py").write_text("EXTRA = True\n", encoding="utf-8")

            def on_change(ev: WorkspaceChangeEvent, res: object) -> None:
                callback_versions.append(ev.files_included)

            emitted = watcher.run(
                poll_interval_sec=0.75,
                max_cycles=4,
                on_event=on_change,
                sleep_fn=fake_sleep,
            )

            self.assertEqual(sleep_calls, [0.75, 0.75, 0.75])
            self.assertEqual(watcher.cycle_count, 4)
            self.assertEqual(len(emitted), 3)
            self.assertEqual(emitted[0].added, ("app.py",))
            self.assertEqual(emitted[1].modified, ("app.py",))
            self.assertEqual(emitted[2].added, ("helper.py",))
            self.assertEqual(callback_versions, [1, 1, 2])
            self.assertIn("EXTRA = True", out_file.read_text(encoding="utf-8"))

    def test_watcher_run_once_mode_does_not_call_sleep(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "index.py").write_text("OK = True\n", encoding="utf-8")

            def fail_if_slept(_sec: float) -> None:
                raise AssertionError("sleep_fn must not be called when max_cycles=1")

            watcher = ContextWatcher(root)
            events = watcher.run(max_cycles=1, sleep_fn=fail_if_slept)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0].added, ("index.py",))

    def test_watcher_run_handles_keyboard_interrupt_cleanly_and_persists_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "main.py").write_text(_make_python_module("InterruptApp", 3), encoding="utf-8")
            cache_file = root / DEFAULT_CACHE_FILENAME
            cache = PackCache(cache_file)
            watcher = ContextWatcher(root, cache=cache)

            calls = 0

            def interrupting_sleep(_sec: float) -> None:
                nonlocal calls
                calls += 1
                if calls == 1:
                    (root / "second.py").write_text("SECOND = 2\n", encoding="utf-8")
                else:
                    raise KeyboardInterrupt

            events = watcher.run(poll_interval_sec=0.25, sleep_fn=interrupting_sleep)
            self.assertEqual(len(events), 2)
            self.assertTrue(cache_file.is_file())
            reloaded = PackCache(cache_file)
            self.assertEqual(len(reloaded), 2)

    def test_watcher_debounce_coalesces_burst_edits_into_single_rebuild(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("A = 1\n", encoding="utf-8")
            (root / "b.py").write_text("B = 1\n", encoding="utf-8")

            debounce_sleeps: list[float] = []

            def burst_debounce_sleep(sec: float) -> None:
                debounce_sleeps.append(sec)
                if len(debounce_sleeps) == 1:
                    # Simulate editor saving second file mid-debounce window
                    (root / "b.py").write_text("B = 2\n", encoding="utf-8")

            watcher = ContextWatcher(
                root,
                debounce_sec=0.05,
                debounce_sleep_fn=burst_debounce_sleep,
            )
            # Initial build runs without debounce sleep
            ev_init, _ = watcher.step()
            self.assertIsNotNone(ev_init)
            self.assertEqual(debounce_sleeps, [])

            # Modify a.py; during debounce window, b.py is also saved!
            (root / "a.py").write_text("A = 2\n", encoding="utf-8")
            ev_burst, res_burst = watcher.step()
            assert ev_burst is not None and res_burst is not None
            self.assertEqual(ev_burst.modified, ("a.py", "b.py"))
            self.assertEqual(len(debounce_sleeps), 2)
            self.assertIn("A = 2", res_burst.rendered)
            self.assertIn("B = 2", res_burst.rendered)

    def test_watcher_extra_ignore_paths_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "code.py").write_text("X = 1\n", encoding="utf-8")
            manifest = root / ".ctxpack-session.json"
            manifest.write_text('{"turn": 1}\n', encoding="utf-8")

            watcher = ContextWatcher(root, extra_ignore_paths=[manifest])
            ev1, res1 = watcher.step()
            assert ev1 is not None and res1 is not None
            self.assertEqual(ev1.added, ("code.py",))
            self.assertEqual([e.rel_path for e in res1.entries], ["code.py"])

            manifest.write_text('{"turn": 2}\n', encoding="utf-8")
            self.assertEqual(watcher.step(), (None, None))

    def test_watcher_single_file_root_and_overwrite_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target_file = root / "single.py"
            target_file.write_text("X = 10\n", encoding="utf-8")
            out_bundle = root / "single.ctx.md"

            with self.assertRaises(ValueError):
                ContextWatcher(target_file, output_path=target_file)

            watcher = ContextWatcher(target_file, output_path=out_bundle)
            ev1, _ = watcher.step()
            assert ev1 is not None
            self.assertEqual(ev1.added, ("single.py",))
            self.assertTrue(out_bundle.is_file())

            target_file.write_text("X = 20\n", encoding="utf-8")
            ev2, res2 = watcher.step()
            assert ev2 is not None and res2 is not None
            self.assertEqual(ev2.modified, ("single.py",))
            self.assertIn("X = 20", res2.rendered)

    def test_watcher_invalid_arguments_raise_value_error_or_file_not_found(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(FileNotFoundError):
                ContextWatcher(root / "does_not_exist")
            with self.assertRaises(ValueError):
                ContextWatcher(root, debounce_sec=-0.1)
            with self.assertRaises(ValueError):
                ContextWatcher(root, debounce_sec=True)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                ContextWatcher(root, window_tokens=0)
            with self.assertRaises(ValueError):
                ContextWatcher(root, window_tokens=True)  # type: ignore[arg-type]

            watcher = ContextWatcher(root)
            with self.assertRaises(ValueError):
                watcher.run(poll_interval_sec=-1.0, max_cycles=1)
            with self.assertRaises(ValueError):
                watcher.run(max_cycles=0)
            with self.assertRaises(ValueError):
                watcher.run(max_cycles=True)  # type: ignore[arg-type]

    def test_format_watch_event_line_human_readable_summary(self) -> None:
        ev_with_fill = WorkspaceChangeEvent(
            timestamp=100.0,
            added=("a.py", "b.py"),
            modified=("c.py",),
            deleted=(),
            total_tokens=1500,
            token_delta=250,
            files_included=5,
            fill_ratio=0.375,
        )
        line1 = format_watch_event_line(ev_with_fill)
        self.assertIn("+2 ~1 -0 files", line1)
        self.assertIn("1,500 tok (+250)", line1)
        self.assertIn("included: 5", line1)
        self.assertIn("fill: 37.5%", line1)

        ev_neg_no_fill = WorkspaceChangeEvent(
            timestamp=101.0,
            added=(),
            modified=(),
            deleted=("old.py",),
            total_tokens=1200,
            token_delta=-300,
            files_included=4,
            fill_ratio=None,
        )
        line2 = format_watch_event_line(ev_neg_no_fill)
        self.assertIn("+0 ~0 -1 files", line2)
        self.assertIn("1,200 tok (-300)", line2)
        self.assertNotIn("fill:", line2)


if __name__ == "__main__":
    unittest.main()
