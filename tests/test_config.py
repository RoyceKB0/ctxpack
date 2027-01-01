"""Unit tests for .ctxpack.toml and pyproject.toml configuration and profile loading."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ctxpack.config import (
    ConfigError,
    CtxpackConfig,
    discover_config_file,
    load_config,
    load_config_from_text,
    parse_toml_text,
)


class ConfigTests(unittest.TestCase):
    def test_load_standalone_ctxpack_toml_defaults_and_profiles(self) -> None:
        toml_src = """
# Project defaults
window = "128k"
auto_skeleton = true
smart_rank = true
kv_cache = true
repo_map = true
fill_target = 0.92
format = "markdown"
include = ["src/**", "tests/**"]
exclude = ["**/*.snap"]

[profiles.pr-review]
window = "64k"
format = "xml"
extend_exclude = ["tests/fixtures/**"]

[profiles.api-surface]
skeleton = true
budget = 12_000
include = ["src/**"]
"""
        base = load_config_from_text(toml_src)
        self.assertEqual(base.window, "128k")
        self.assertTrue(base.auto_skeleton)
        self.assertTrue(base.smart_rank)
        self.assertTrue(base.kv_cache)
        self.assertTrue(base.repo_map)
        self.assertAlmostEqual(base.fill_target or 0.0, 0.92)
        self.assertEqual(base.output_format, "markdown")
        self.assertEqual(base.include, ("src/**", "tests/**"))
        self.assertEqual(base.exclude, ("**/*.snap",))
        self.assertEqual(base.available_profiles, ("api-surface", "pr-review"))

        pr_cfg = load_config_from_text(toml_src, profile="pr-review")
        self.assertEqual(pr_cfg.active_profile, "pr-review")
        self.assertEqual(pr_cfg.window, "64k")
        self.assertEqual(pr_cfg.output_format, "xml")
        self.assertTrue(pr_cfg.auto_skeleton)
        self.assertEqual(pr_cfg.exclude, ("**/*.snap", "tests/fixtures/**"))

        # Profile setting `skeleton = true` cleanly overrides base `auto_skeleton = true`
        api_cfg = load_config_from_text(toml_src, profile="api-surface")
        self.assertTrue(api_cfg.skeleton)
        self.assertFalse(api_cfg.auto_skeleton)
        self.assertEqual(api_cfg.budget, 12000)
        self.assertEqual(api_cfg.include, ("src/**",))

    def test_python310_fallback_toml_parser_parity(self) -> None:
        toml_src = """
# Fallback parser parity check with BOM, multiline arrays, inline tables, and escapes
model = "claude-sonnet"
budget = 64_000
fill_target = 0.95
redact = true
include = [
    "src/**/*.py", # inline comment inside multiline array
    'README.md',
]

[profiles."fast-ci"]
budget = "32k"
skeleton = true
hops = 3
"""
        std_parsed = parse_toml_text("\ufeff" + toml_src, force_fallback=False)
        fb_parsed = parse_toml_text("\ufeff" + toml_src, force_fallback=True)
        self.assertEqual(std_parsed, fb_parsed)

        fb_cfg = load_config_from_text(
            toml_src,
            profile="fast-ci",
            force_fallback_parser=True,
        )
        self.assertEqual(fb_cfg.model, "claude-sonnet")
        self.assertEqual(fb_cfg.budget, "32k")
        self.assertTrue(fb_cfg.skeleton)
        self.assertEqual(fb_cfg.hops, 3)
        self.assertEqual(fb_cfg.include, ("src/**/*.py", "README.md"))

    def test_fallback_parser_inline_table_and_multiline_strings(self) -> None:
        toml_src = '''
[tool.ctxpack]
model = """
gpt-4o"""
profiles = { quick = { budget = "16k", auto_skeleton = true } }
'''
        cfg = load_config_from_text(
            toml_src,
            is_pyproject=True,
            profile="quick",
            force_fallback_parser=True,
        )
        self.assertEqual(cfg.model, "gpt-4o")
        self.assertEqual(cfg.budget, "16k")
        self.assertTrue(cfg.auto_skeleton)

    def test_pyproject_toml_tool_ctxpack_extraction(self) -> None:
        pyproject_src = """
[project]
name = "demo"
version = "0.1.0"

[tool.ctxpack]
budget = "48k"
smart_rank = true
focus = ["src/core.py"]
hops = 2

[tool.ctxpack.profiles.deep]
window = "200k"
reserve_output = "16k"
hops = 4
"""
        cfg = load_config_from_text(pyproject_src, is_pyproject=True, profile="deep")
        self.assertEqual(cfg.budget, "48k")
        self.assertEqual(cfg.window, "200k")
        self.assertEqual(cfg.reserve_output, "16k")
        self.assertTrue(cfg.smart_rank)
        self.assertEqual(cfg.focus, ("src/core.py",))
        self.assertEqual(cfg.hops, 4)

    def test_pyproject_without_tool_ctxpack_returns_empty_defaults(self) -> None:
        plain_pyproject = '[project]\nname = "plain"\nversion = "1.0.0"\n'
        cfg = load_config_from_text(plain_pyproject, is_pyproject=True)
        self.assertEqual(cfg, CtxpackConfig())

        with self.assertRaises(ConfigError):
            load_config_from_text(plain_pyproject, is_pyproject=True, profile="missing")

    def test_discover_config_file_precedence_and_parent_walk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nested = root / "packages" / "service" / "src"
            nested.mkdir(parents=True)

            # Plain pyproject without [tool.ctxpack] should be ignored during discovery
            (root / "pyproject.toml").write_text('[project]\nname = "x"\n', encoding="utf-8")
            self.assertIsNone(discover_config_file(nested))

            # Adding [tool.ctxpack] makes pyproject.toml discoverable from nested subdirs
            (root / "pyproject.toml").write_text(
                '[project]\nname = "x"\n\n[tool.ctxpack]\nbudget = "32k"\n',
                encoding="utf-8",
            )
            found_pyproj = discover_config_file(nested)
            self.assertIsNotNone(found_pyproj)
            self.assertEqual(found_pyproj.resolve(), (root / "pyproject.toml").resolve())  # type: ignore[union-attr]

            # .ctxpack.toml takes precedence over pyproject.toml in the same directory
            dot_cfg = root / ".ctxpack.toml"
            dot_cfg.write_text('budget = "64k"\n', encoding="utf-8")
            found_dot = discover_config_file(nested)
            self.assertEqual(found_dot.resolve(), dot_cfg.resolve())  # type: ignore[union-attr]

            loaded = load_config(nested)
            self.assertEqual(loaded.budget, "64k")
            self.assertEqual(loaded.source_path.resolve(), dot_cfg.resolve())  # type: ignore[union-attr]

    def test_utf8_bom_config_file_on_disk_and_explicit_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_file = Path(tmp) / "custom.toml"
            cfg_file.write_bytes(b'\xef\xbb\xbfwindow = "200k"\nkv_cache = true\n')

            loaded = load_config(config_path=cfg_file)
            self.assertEqual(loaded.window, "200k")
            self.assertTrue(loaded.kv_cache)

    def test_missing_explicit_config_raises_file_not_found(self) -> None:
        with self.assertRaises(FileNotFoundError):
            load_config(config_path="/nonexistent/dir/.ctxpack.toml")

    def test_unknown_profile_lists_available_profiles(self) -> None:
        src = '[profiles.alpha]\nbudget = "16k"\n[profiles.beta]\nbudget = "32k"\n'
        with self.assertRaises(ConfigError) as ctx:
            load_config_from_text(src, profile="gamma")
        self.assertIn("alpha, beta", str(ctx.exception))

    def test_validation_rejects_unknown_keys_and_invalid_values(self) -> None:
        with self.assertRaises(ConfigError):
            load_config_from_text("auto_skelton = true\n")

        with self.assertRaises(ConfigError):
            load_config_from_text("skeleton = true\nauto_skeleton = true\n")

        with self.assertRaises(ConfigError):
            load_config_from_text('format = "yaml"\n')

        with self.assertRaises(ConfigError):
            load_config_from_text("fill_target = 1.25\n")

        with self.assertRaises(ConfigError):
            load_config_from_text("budget = -500\n")

        with self.assertRaises(ConfigError):
            load_config_from_text('smart_rank = "yes"\n')

        with self.assertRaises(ConfigError):
            load_config_from_text("top = 0\n")

    def test_malformed_toml_raises_config_error(self) -> None:
        for use_fb in (False, True):
            with self.assertRaises(ConfigError):
                parse_toml_text("unclosed = [1, 2\n", force_fallback=use_fb)
            with self.assertRaises(ConfigError):
                parse_toml_text("not_an_assignment\n", force_fallback=use_fb)

    def test_json_limits_and_http_tables_and_profile_overrides(self) -> None:
        toml_src = """
window = "128k"

[json_limits]
max_bytes = "4m"
max_depth = 20
max_items = 8
max_keys = 60
max_str = 250
collapse_numeric_vectors = true

[http]
host = "127.0.0.1"
port = 9090
max_body_bytes = "2m"
rate_limit = 180
timeout = 12.5
allow_private_net = false
cors_origins = ["http://localhost:3000"]

[profiles.strict.json_limits]
max_depth = 10
max_items = 4
"""
        base = load_config_from_text(toml_src)
        self.assertIsNotNone(base.json_limits)
        assert base.json_limits is not None
        self.assertEqual(base.json_limits.max_bytes, 4_000_000)
        self.assertEqual(base.json_limits.max_depth, 20)
        self.assertEqual(base.json_limits.max_array_items, 8)
        self.assertEqual(base.json_limits.max_keys_per_object, 60)
        self.assertEqual(base.json_limits.max_string_chars, 250)

        self.assertIsNotNone(base.http)
        assert base.http is not None
        self.assertEqual(base.http.host, "127.0.0.1")
        self.assertEqual(base.http.port, 9090)
        self.assertEqual(base.http.max_request_body_bytes, 2_000_000)
        self.assertEqual(base.http.rate_limit_per_minute, 180)
        self.assertAlmostEqual(base.http.timeout_sec or 0.0, 12.5)
        self.assertFalse(base.http.allow_private_net)
        self.assertEqual(base.http.cors_origins, ("http://localhost:3000",))

        strict = load_config_from_text(toml_src, profile="strict")
        assert strict.json_limits is not None
        self.assertEqual(strict.json_limits.max_depth, 10)
        self.assertEqual(strict.json_limits.max_array_items, 4)
        self.assertEqual(strict.json_limits.max_bytes, 4_000_000)

        with self.assertRaises(ConfigError):
            load_config_from_text("[json_limits]\nunknown_limit = 5\n")
        with self.assertRaises(ConfigError):
            load_config_from_text("[http]\nport = 99999\n")


if __name__ == "__main__":
    unittest.main()
