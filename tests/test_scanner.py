"""Tests for gitignore-aware recursive repository scanning."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ctxpack.scanner import ScanOptions, detect_language, is_binary_bytes, scan_repository


class ScannerTests(unittest.TestCase):
    def test_gitignore_wildcards_anchored_rules_and_negations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitignore").write_text(
                "# Ignore logs except important.log\n"
                "*.log\n"
                "!important.log\n"
                "logs/\n"
                "!logs/keep.txt\n"
                "/root_only.tmp\n",
                encoding="utf-8",
            )
            (root / "app.py").write_text("print('ok')\n", encoding="utf-8")
            (root / "debug.log").write_text("noise\n", encoding="utf-8")
            (root / "important.log").write_text("keep me\n", encoding="utf-8")
            (root / "root_only.tmp").write_text("drop at root\n", encoding="utf-8")

            (root / "sub").mkdir()
            (root / "sub" / "root_only.tmp").write_text("allowed in sub\n", encoding="utf-8")
            (root / "sub" / "important.log").write_text("nested keep\n", encoding="utf-8")

            (root / "logs").mkdir()
            (root / "logs" / "other.txt").write_text("ignored in logs dir\n", encoding="utf-8")
            (root / "logs" / "keep.txt").write_text("negated inside logs dir\n", encoding="utf-8")

            files = scan_repository(root)
            rel_paths = {f.rel_path for f in files}

            self.assertIn("app.py", rel_paths)
            self.assertIn("important.log", rel_paths)
            self.assertIn("sub/important.log", rel_paths)
            self.assertIn("sub/root_only.tmp", rel_paths)
            self.assertIn("logs/keep.txt", rel_paths)

            self.assertNotIn("debug.log", rel_paths)
            self.assertNotIn("root_only.tmp", rel_paths)
            self.assertNotIn("logs/other.txt", rel_paths)

    def test_nested_gitignore_scoping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pkg_a").mkdir()
            (root / "pkg_b").mkdir()

            (root / "pkg_a" / ".gitignore").write_text(
                "*.gen.py\n!schema.gen.py\n",
                encoding="utf-8",
            )
            (root / "pkg_a" / "models.gen.py").write_text("x = 1\n", encoding="utf-8")
            (root / "pkg_a" / "schema.gen.py").write_text("y = 2\n", encoding="utf-8")
            (root / "pkg_b" / "models.gen.py").write_text("z = 3\n", encoding="utf-8")

            rel_paths = {f.rel_path for f in scan_repository(root)}
            self.assertNotIn("pkg_a/models.gen.py", rel_paths)
            self.assertIn("pkg_a/schema.gen.py", rel_paths)
            self.assertIn("pkg_b/models.gen.py", rel_paths)

    def test_binary_nul_byte_and_extension_skipping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "valid.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
            (root / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
            (root / "sneaky_binary.txt").write_bytes(b"header text\x00hidden binary payload")

            self.assertTrue(is_binary_bytes(b"abc\x00def"))
            self.assertFalse(is_binary_bytes(b"plain utf-8 source\n\twith tabs\n"))

            rel_paths = {f.rel_path for f in scan_repository(root)}
            self.assertEqual(rel_paths, {"valid.py"})

    def test_default_noise_and_lockfile_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for noisy_dir in (".git", "node_modules", "__pycache__", ".venv"):
                (root / noisy_dir).mkdir()
                (root / noisy_dir / "junk.py").write_text("x = 1\n", encoding="utf-8")

            for lockfile in ("package-lock.json", "poetry.lock", "Cargo.lock", "yarn.lock"):
                (root / lockfile).write_text("lock-content\n", encoding="utf-8")

            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
            (root / "src").mkdir()
            (root / "src" / "core.py").write_text("VALUE = 42\n", encoding="utf-8")

            rel_paths = {f.rel_path for f in scan_repository(root)}
            self.assertEqual(rel_paths, {".github/workflows/ci.yml", "src/core.py"})

    def test_custom_include_and_exclude_globs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "a.py").write_text("a = 1\n", encoding="utf-8")
            (root / "src" / "b.ts").write_text("export const b = 2;\n", encoding="utf-8")
            (root / "tests" / "test_a.py").write_text("assert True\n", encoding="utf-8")

            opts = ScanOptions(include_globs=("*.py",), exclude_globs=("tests/**",))
            rel_paths = {f.rel_path for f in scan_repository(root, opts)}
            self.assertEqual(rel_paths, {"src/a.py"})

    def test_single_file_scan_and_crlf_normalization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "sample.py"
            target.write_bytes(b"line1 = 1\r\nline2 = 2\r\n")

            files = scan_repository(target)
            self.assertEqual(len(files), 1)
            self.assertEqual(files[0].rel_path, "sample.py")
            self.assertEqual(files[0].content, "line1 = 1\nline2 = 2\n")
            self.assertEqual(files[0].line_count, 2)

    def test_max_file_bytes_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "small.txt").write_text("hello\n", encoding="utf-8")
            (root / "huge.txt").write_text("x" * 500, encoding="utf-8")

            files = scan_repository(root, ScanOptions(max_file_bytes=100))
            self.assertEqual([f.rel_path for f in files], ["small.txt"])

    def test_detect_language_mappings(self) -> None:
        self.assertEqual(detect_language("src/app.py"), "Python")
        self.assertEqual(detect_language("web/client.tsx"), "TypeScript")
        self.assertEqual(detect_language("Core/Limiter.cs"), "C#")
        self.assertEqual(detect_language("cmd/server/main.go"), "Go")
        self.assertEqual(detect_language("crates/engine/lib.rs"), "Rust")
        self.assertEqual(detect_language("Dockerfile"), "Dockerfile")
        self.assertEqual(detect_language(".env.production"), "DotEnv")
        self.assertEqual(detect_language("README.md"), "Markdown")


if __name__ == "__main__":
    unittest.main()
