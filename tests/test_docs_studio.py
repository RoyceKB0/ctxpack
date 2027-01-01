"""Verification tests for the offline interactive GitHub Pages Context Window Studio (`docs/`)."""

from __future__ import annotations

import io
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

from ctxpack.cli import main as cli_main

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCS_DIR = REPO_ROOT / "docs"
INDEX_HTML = DOCS_DIR / "index.html"
STYLES_CSS = DOCS_DIR / "styles.css"
APP_JS = DOCS_DIR / "app.js"


class _StudioHtmlInspector(HTMLParser):
    """Collects element IDs, meta tags, asset references, and input attributes."""

    def __init__(self) -> None:
        super().__init__()
        self.ids: list[str] = []
        self.metas: list[dict[str, str]] = []
        self.scripts: list[str] = []
        self.links: list[dict[str, str]] = []
        self.images: list[str] = []
        self.inputs_by_id: dict[str, dict[str, str]] = {}
        self.data_repos: set[str] = set()
        self.data_models: set[str] = set()
        self.data_strategies: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        elem_id = attr_map.get("id")
        if elem_id:
            self.ids.append(elem_id)
            if tag.lower() == "input":
                self.inputs_by_id[elem_id] = attr_map

        t = tag.lower()
        if t == "meta":
            self.metas.append(attr_map)
        elif t == "script" and "src" in attr_map:
            self.scripts.append(attr_map["src"])
        elif t == "link":
            self.links.append(attr_map)
        elif t in ("img", "iframe") and "src" in attr_map:
            self.images.append(attr_map["src"])

        if "data-repo" in attr_map:
            self.data_repos.add(attr_map["data-repo"])
        if "data-model" in attr_map:
            self.data_models.add(attr_map["data-model"])
        if "data-strategy" in attr_map:
            self.data_strategies.add(attr_map["data-strategy"])


class TestDocsStudioStaticIntegrity(unittest.TestCase):
    """Pure-Python static, security, CSP, and DOM wiring verification for `docs/`."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.html_text = INDEX_HTML.read_text(encoding="utf-8")
        cls.css_text = STYLES_CSS.read_text(encoding="utf-8")
        cls.js_text = APP_JS.read_text(encoding="utf-8")

        cls.inspector = _StudioHtmlInspector()
        cls.inspector.feed(cls.html_text)

    def test_studio_files_exist_and_non_empty(self) -> None:
        for path in (INDEX_HTML, STYLES_CSS, APP_JS):
            self.assertTrue(path.is_file(), f"Missing required studio asset: {path}")
            self.assertGreater(path.stat().st_size, 1000, f"Unexpectedly small studio file: {path}")

    def test_strict_content_security_policy_enforced(self) -> None:
        csp_values = [
            m.get("content", "")
            for m in self.inspector.metas
            if m.get("http-equiv", "").lower() == "content-security-policy"
        ]
        self.assertEqual(len(csp_values), 1, "Expected exactly one Content-Security-Policy meta tag")
        csp = csp_values[0]
        self.assertIn("default-src 'self'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertIn("style-src 'self'", csp)
        self.assertIn("img-src 'self' data:", csp)
        self.assertIn("connect-src 'none'", csp)

    def test_zero_external_cdn_scripts_fonts_or_stylesheets(self) -> None:
        for src in self.inspector.scripts:
            self.assertFalse(
                src.startswith(("http://", "https://", "//")),
                f"External script forbidden under offline CSP: {src}",
            )
        for link in self.inspector.links:
            href = link.get("href", "")
            self.assertFalse(
                href.startswith(("http://", "https://", "//")),
                f"External link asset forbidden under offline CSP: {href}",
            )
        for img_src in self.inspector.images:
            self.assertFalse(
                img_src.startswith(("http://", "https://", "//")),
                f"External image/iframe forbidden under offline CSP: {img_src}",
            )
        self.assertNotRegex(
            self.css_text,
            r"@import\s+url\(|url\(\s*['\"]?https?://",
            "External CSS @import or remote font/image URL is forbidden",
        )

    def test_all_relative_script_and_stylesheet_paths_resolve_in_docs(self) -> None:
        self.assertGreaterEqual(len(self.inspector.scripts), 1)
        for src in self.inspector.scripts:
            clean = src.split("?", 1)[0].split("#", 1)[0]
            resolved = (DOCS_DIR / clean).resolve()
            self.assertTrue(resolved.is_file(), f"Missing referenced script file: {src}")
            self.assertEqual(resolved.parent, DOCS_DIR.resolve())

        stylesheet_count = 0
        for link in self.inspector.links:
            href = link.get("href", "")
            if href.startswith("data:"):
                continue
            stylesheet_count += 1
            clean = href.split("?", 1)[0].split("#", 1)[0]
            resolved = (DOCS_DIR / clean).resolve()
            self.assertTrue(resolved.is_file(), f"Missing referenced link asset: {href}")
        self.assertGreaterEqual(stylesheet_count, 1)

    def test_no_duplicate_dom_ids_in_index_html(self) -> None:
        seen: set[str] = set()
        duplicates: list[str] = []
        for elem_id in self.inspector.ids:
            if elem_id in seen:
                duplicates.append(elem_id)
            seen.add(elem_id)
        self.assertEqual(duplicates, [], f"Duplicate HTML IDs found: {duplicates}")

    def test_every_js_get_element_by_id_exists_in_index_html(self) -> None:
        referenced_ids = set(
            re.findall(r'getElementById\(\s*["\']([^"\']+)["\']\s*\)', self.js_text)
        )
        self.assertGreaterEqual(
            len(referenced_ids),
            40,
            "Expected comprehensive DOM bindings via getElementById in docs/app.js",
        )
        html_ids = set(self.inspector.ids)
        missing = sorted(referenced_ids - html_ids)
        self.assertEqual(
            missing,
            [],
            f"DOM element IDs referenced in app.js but missing from index.html: {missing}",
        )

    def test_every_dom_property_access_matches_dom_registry(self) -> None:
        dom_block_match = re.search(r"const\s+dom\s*=\s*\{([^}]+)\};", self.js_text)
        self.assertIsNotNone(dom_block_match, "Expected `const dom = { ... };` registry in app.js")
        assert dom_block_match is not None
        declared_keys = set(re.findall(r"^\s*([A-Za-z0-9_]+)\s*:", dom_block_match.group(1), re.M))
        used_keys = set(re.findall(r"\bdom\.([A-Za-z0-9_]+)\b", self.js_text))
        undeclared = sorted(used_keys - declared_keys)
        self.assertEqual(
            undeclared,
            [],
            f"Properties accessed on `dom.*` but not declared in `const dom`: {undeclared}",
        )

    def test_context_window_and_reserve_sliders_bounds(self) -> None:
        self.assertIn("window-slider", self.inspector.inputs_by_id)
        win_slider = self.inspector.inputs_by_id["window-slider"]
        self.assertEqual(win_slider.get("type"), "range")
        self.assertEqual(int(win_slider.get("min", "0")), 2000)
        self.assertEqual(int(win_slider.get("max", "0")), 2000000)

        self.assertIn("reserve-slider", self.inspector.inputs_by_id)
        res_slider = self.inspector.inputs_by_id["reserve-slider"]
        self.assertEqual(res_slider.get("type"), "range")
        self.assertGreaterEqual(int(res_slider.get("max", "0")), 64000)

    def test_five_model_presets_and_three_sample_repositories_present(self) -> None:
        expected_models = {"local-32k", "gpt4o-128k", "claude-200k", "gemini-1m", "gemini-2m"}
        self.assertTrue(expected_models.issubset(self.inspector.data_models))

        expected_repos = {"ctxpack", "polyglot", "saas"}
        self.assertTrue(expected_repos.issubset(self.inspector.data_repos))

        expected_strategies = {"auto-skeleton", "full", "skeleton"}
        self.assertEqual(self.inspector.data_strategies, expected_strategies)

    def test_five_context_window_fill_segments_present(self) -> None:
        html_ids = set(self.inspector.ids)
        for seg_id in ("seg-prefix", "seg-full", "seg-skeleton", "seg-reserve", "seg-slack"):
            self.assertIn(seg_id, html_ids)

    def test_default_canonical_cli_command_rendered_in_html(self) -> None:
        self.assertIn(
            "ctxpack bundle . --window 128k --auto-skeleton --kv-cache --smart-rank -o context.md",
            self.html_text,
        )

    def test_required_core_algorithms_exist_in_app_js(self) -> None:
        for fn_name in (
            "function squarifyTreemap(",
            "function buildDependencyGraph(",
            "function sliceAround(",
            "function simulateContextPack(",
            "function parseImportedCtxpackJson(",
            "function buildCliCommand(",
        ):
            self.assertIn(fn_name, self.js_text, f"Expected `{fn_name}` in docs/app.js")

    def test_zero_unfinished_placeholders_across_all_studio_files(self) -> None:
        tags = "|".join(("TO" + "DO", "FIX" + "ME", "XX" + "X", "HA" + "CK"))
        placeholder_re = re.compile(rf"\b({tags})\b")
        for label, content in (
            ("docs/index.html", self.html_text),
            ("docs/styles.css", self.css_text),
            ("docs/app.js", self.js_text),
        ):
            match = placeholder_re.search(content)
            self.assertIsNone(match, f"Found forbidden placeholder in {label}: {match}")

    def test_styles_css_balanced_braces_and_responsive_rules(self) -> None:
        open_braces = self.css_text.count("{")
        close_braces = self.css_text.count("}")
        self.assertGreater(open_braces, 60)
        self.assertEqual(open_braces, close_braces, "Unbalanced CSS braces in docs/styles.css")
        self.assertIn("@media", self.css_text)
        for selector in (".seg-prefix", ".seg-full", ".seg-skeleton", ".seg-reserve", ".seg-slack", ".treemap-svg"):
            self.assertIn(selector, self.css_text)


class TestDocsStudioNodeRuntime(unittest.TestCase):
    """Syntax and behavioral execution checks for `docs/app.js` using Node.js."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.node_bin = shutil.which("node")

    def _require_node(self) -> str:
        if not self.node_bin:
            self.skipTest("node executable not available on PATH")
        return self.node_bin

    def _eval_studio_js(self, script_body: str) -> dict[str, object]:
        node = self._require_node()
        app_path_json = json.dumps(str(APP_JS))
        harness = (
            f"require({app_path_json});\n"
            "const S = globalThis.CtxpackStudio;\n"
            f"{script_body}\n"
        )
        proc = subprocess.run(
            [node, "-e", harness],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"Node evaluation failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}",
        )
        return json.loads(proc.stdout.strip())

    def test_node_syntax_check_passes_cleanly(self) -> None:
        node = self._require_node()
        proc = subprocess.run(
            [node, "--check", str(APP_JS)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"node --check failed: {proc.stderr}")
        self.assertEqual(proc.stderr.strip(), "")

    def test_squarified_treemap_conserves_2d_area_and_bounds(self) -> None:
        res = self._eval_studio_js(
            """
            const items = S.SAMPLE_REPOS.ctxpack.files.map(f => ({ file: f, weight: f.fullTokens }));
            const boxes = S.squarifyTreemap(items, { x: 0, y: 0, width: 960, height: 540 });
            const areaSum = boxes.reduce((acc, b) => acc + b.width * b.height, 0);
            const allValid = boxes.every(b =>
              b.x >= -1e-6 && b.y >= -1e-6 &&
              b.width > 0 && b.height > 0 &&
              b.x + b.width <= 960 + 1e-4 &&
              b.y + b.height <= 540 + 1e-4
            );
            console.log(JSON.stringify({ count: boxes.length, areaSum, expected: 960 * 540, allValid }));
            """
        )
        self.assertEqual(res["count"], 25)
        self.assertTrue(res["allValid"])
        self.assertAlmostEqual(float(res["areaSum"]), float(res["expected"]), places=2)

    def test_dependency_graph_pagerank_and_two_hop_blast_radius_slice(self) -> None:
        res = self._eval_studio_js(
            """
            const repo = S.SAMPLE_REPOS.ctxpack;
            const g = S.buildDependencyGraph(repo.files);
            const prSum = Object.values(g.nodes).reduce((acc, n) => acc + n.pagerank, 0);
            const slice1 = S.sliceAround(g, "src/ctxpack/packer.py", 1, "both");
            const slice2 = S.sliceAround(g, "src/ctxpack/packer.py", 2, "both");
            console.log(JSON.stringify({
              edges: g.edgeCount,
              prSum,
              hops1Count: slice1.size,
              hops2Count: slice2.size,
              seedDist: slice2.get("src/ctxpack/packer.py").distance
            }));
            """
        )
        self.assertGreater(int(res["edges"]), 20)
        self.assertAlmostEqual(float(res["prSum"]), 1.0, places=4)
        self.assertEqual(res["seedDist"], 0)
        self.assertGreater(int(res["hops2Count"]), int(res["hops1Count"]))

    def test_saas_340k_preset_overflows_full_128k_but_fits_100_percent_with_auto_skeleton(self) -> None:
        res = self._eval_studio_js(
            """
            const repo = S.SAMPLE_REPOS.saas;
            const g = S.buildDependencyGraph(repo.files);
            const fullSim = S.simulateContextPack(repo, g, {
              contextWindow: 128000,
              reserveOutput: 16000,
              strategy: "full",
              smartRank: true,
              kvCacheOrder: true
            });
            const autoSim = S.simulateContextPack(repo, g, {
              contextWindow: 128000,
              reserveOutput: 16000,
              strategy: "auto-skeleton",
              smartRank: true,
              kvCacheOrder: true
            });
            console.log(JSON.stringify({
              rawTokens: fullSim.rawRepoTokens,
              fullOmitted: fullSim.budgetOmittedCount,
              autoOmitted: autoSim.budgetOmittedCount,
              autoPacked: autoSim.orderedEntries.length,
              totalFiles: repo.files.length,
              autoFullCount: autoSim.fullCount,
              autoSkelCount: autoSim.skeletonCount,
              autoUsedTotal: autoSim.totalUsedInput + autoSim.reserveOutput
            }));
            """
        )
        self.assertGreaterEqual(int(res["rawTokens"]), 330000)
        self.assertGreater(int(res["fullOmitted"]), 15)
        self.assertEqual(int(res["autoOmitted"]), 0)
        self.assertEqual(int(res["autoPacked"]), int(res["totalFiles"]))
        self.assertGreater(int(res["autoFullCount"]), 0)
        self.assertGreater(int(res["autoSkelCount"]), 15)
        self.assertLessEqual(int(res["autoUsedTotal"]), 128000)

    def test_kv_cache_three_tier_ordering_and_hit_rate_gain(self) -> None:
        res = self._eval_studio_js(
            """
            const repo = S.SAMPLE_REPOS.polyglot;
            const g = S.buildDependencyGraph(repo.files);
            const sim = S.simulateContextPack(repo, g, {
              contextWindow: 128000,
              reserveOutput: 16000,
              strategy: "auto-skeleton",
              smartRank: true,
              kvCacheOrder: true
            });
            const tiers = sim.orderedEntries.map(e => e.tier);
            let monotonic = true;
            for (let i = 1; i < tiers.length; i++) {
              if (tiers[i] < tiers[i - 1]) monotonic = false;
            }
            console.log(JSON.stringify({
              monotonic,
              orderedHit: sim.orderedKvHitPct,
              unorderedHit: sim.unorderedKvHitPct
            }));
            """
        )
        self.assertTrue(res["monotonic"], "KV-cache tiers must be ordered Tier 0 -> Tier 1 -> Tier 2")
        self.assertGreater(float(res["orderedHit"]), float(res["unorderedHit"]) + 25.0)

    def test_cli_command_generator_updates_across_bundle_and_slice_modes(self) -> None:
        res = self._eval_studio_js(
            """
            const defaultCmd = S.buildCliCommand({
              contextWindow: 128000,
              reserveOutput: 16000,
              strategy: "auto-skeleton",
              kvCacheOrder: true,
              smartRank: true,
              includeRepoMap: false,
              focusTarget: null
            });
            const sliceCmd = S.buildCliCommand({
              contextWindow: 200000,
              reserveOutput: 16000,
              strategy: "skeleton",
              kvCacheOrder: true,
              smartRank: true,
              includeRepoMap: true,
              focusTarget: "src/ctxpack/packer.py",
              sliceHops: 2,
              sliceDir: "both"
            });
            console.log(JSON.stringify({ defaultCmd, sliceCmd }));
            """
        )
        self.assertEqual(
            res["defaultCmd"],
            "ctxpack bundle . --window 128k --auto-skeleton --kv-cache --smart-rank -o context.md",
        )
        self.assertEqual(
            res["sliceCmd"],
            "ctxpack slice src/ctxpack/packer.py --hops 2 --window 200k --skeleton --kv-cache --repo-map -o slice.md",
        )

    def test_real_ctxpack_tree_json_and_bundle_json_import_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "sample_pkg"
            (root / "src").mkdir(parents=True)
            (root / "README.md").write_text("# Sample Repo\nArchitecture overview.\n", encoding="utf-8")
            (root / "src" / "helper.py").write_text(
                "def compute_metric(x: int) -> int:\n    return x * 42\n",
                encoding="utf-8",
            )
            (root / "src" / "service.py").write_text(
                "from helper import compute_metric\n\nclass MainService:\n    def run(self) -> int:\n        return compute_metric(3)\n",
                encoding="utf-8",
            )

            tree_buf = io.StringIO()
            rc_tree = cli_main(["tree", str(root), "--json"], stdout=tree_buf, stderr=io.StringIO())
            self.assertEqual(rc_tree, 0)
            tree_json_str = tree_buf.getvalue()

            bundle_buf = io.StringIO()
            rc_bundle = cli_main(
                ["bundle", str(root), "--format", "json", "--auto-skeleton"],
                stdout=bundle_buf,
                stderr=io.StringIO(),
            )
            self.assertEqual(rc_bundle, 0)
            bundle_json_str = bundle_buf.getvalue()

        res = self._eval_studio_js(
            f"""
            const treeRepo = S.parseImportedCtxpackJson({json.dumps(tree_json_str)});
            const bundleRepo = S.parseImportedCtxpackJson({json.dumps(bundle_json_str)});
            const gBundle = S.buildDependencyGraph(bundleRepo.files);
            const sim = S.simulateContextPack(bundleRepo, gBundle, {{
              contextWindow: 32000,
              reserveOutput: 4000,
              strategy: "auto-skeleton",
              kvCacheOrder: true
            }});
            console.log(JSON.stringify({{
              treeFiles: treeRepo.files.length,
              bundleFiles: bundleRepo.files.length,
              bundleEdges: gBundle.edgeCount,
              packedCount: sim.orderedEntries.length
            }}));
            """
        )
        self.assertEqual(res["treeFiles"], 3)
        self.assertEqual(res["bundleFiles"], 3)
        self.assertGreaterEqual(int(res["bundleEdges"]), 1)
        self.assertEqual(res["packedCount"], 3)

    def test_malformed_and_graph_json_import_handling(self) -> None:
        res = self._eval_studio_js(
            """
            let emptyErr = "";
            let badSchemaErr = "";
            try { S.parseImportedCtxpackJson("   "); } catch (e) { emptyErr = e.message; }
            try { S.parseImportedCtxpackJson('{"hello": 123}'); } catch (e) { badSchemaErr = e.message; }
            const graphRepo = S.parseImportedCtxpackJson(JSON.stringify({
              root: "dep-demo",
              nodes: {
                "src/core.py": { language: "Python", imports: [] },
                "src/cli.py": { language: "Python", imports: ["src/core.py"] }
              }
            }));
            const g = S.buildDependencyGraph(graphRepo.files);
            console.log(JSON.stringify({
              hasEmptyErr: emptyErr.length > 0,
              hasBadSchemaErr: badSchemaErr.includes("Unrecognized JSON"),
              graphFiles: graphRepo.files.length,
              graphEdges: g.edgeCount
            }));
            """
        )
        self.assertTrue(res["hasEmptyErr"])
        self.assertTrue(res["hasBadSchemaErr"])
        self.assertEqual(res["graphFiles"], 2)
        self.assertEqual(res["graphEdges"], 1)


if __name__ == "__main__":
    unittest.main()
