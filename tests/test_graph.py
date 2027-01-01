"""Unit tests for ctxpack.graph multi-language dependency analysis, PageRank, slicing, Mermaid, and repo maps."""

from __future__ import annotations

import math
import unittest
from pathlib import Path

from ctxpack.graph import (
    DependencyGraph,
    GraphNode,
    SliceEntry,
    build_dependency_graph,
    render_mermaid_graph,
    render_repo_map,
    slice_around,
)
from ctxpack.scanner import ScannedFile, detect_language, scan_repository


def _make_file(rel_path: str, content: str, *, language: str | None = None) -> ScannedFile:
    lang = language if language is not None else detect_language(rel_path)
    encoded = content.encode("utf-8")
    line_count = content.count("\n") + (1 if content and not content.endswith("\n") else 0)
    return ScannedFile(
        path=Path("/repo") / rel_path,
        rel_path=rel_path,
        language=lang,
        content=content,
        size_bytes=len(encoded),
        mtime=1_700_000_000.0,
        line_count=line_count,
    )


class TestPythonDependencyAnalysis(unittest.TestCase):
    """Verify Python AST & fallback import resolution across src/ and package layouts."""

    def test_python_src_layout_absolute_and_submodule_imports(self) -> None:
        files = [
            _make_file("src/mypkg/__init__.py", "VERSION = '1.0.0'\n"),
            _make_file("src/mypkg/models.py", "class User:\n    pass\n"),
            _make_file(
                "src/mypkg/service.py",
                "from mypkg import models, VERSION\nimport mypkg.models as m\n",
            ),
            _make_file(
                "src/mypkg/cli.py",
                "from mypkg.service import run\nimport os\nimport sys\n",
            ),
        ]
        graph = build_dependency_graph(files)

        self.assertEqual(
            graph.dependencies_of("src/mypkg/service.py"),
            ("src/mypkg/__init__.py", "src/mypkg/models.py"),
        )
        self.assertEqual(
            graph.dependencies_of("src/mypkg/cli.py"),
            ("src/mypkg/service.py",),
        )
        self.assertEqual(
            graph.dependents_of("src/mypkg/models.py"),
            ("src/mypkg/service.py",),
        )

    def test_python_relative_imports_single_and_multi_dot(self) -> None:
        files = [
            _make_file("src/pkg/__init__.py", "from . import core\n"),
            _make_file("src/pkg/core.py", "class Engine:\n    pass\n"),
            _make_file("src/pkg/sub/__init__.py", "from .worker import Worker\n"),
            _make_file(
                "src/pkg/sub/worker.py",
                "from .. import core\nfrom ..core import Engine\nfrom . import helper\n",
            ),
            _make_file("src/pkg/sub/helper.py", "def assist() -> None:\n    pass\n"),
        ]
        graph = build_dependency_graph(files)

        self.assertEqual(
            graph.dependencies_of("src/pkg/__init__.py"),
            ("src/pkg/core.py",),
        )
        self.assertEqual(
            graph.dependencies_of("src/pkg/sub/__init__.py"),
            ("src/pkg/sub/worker.py",),
        )
        self.assertEqual(
            graph.dependencies_of("src/pkg/sub/worker.py"),
            ("src/pkg/core.py", "src/pkg/sub/helper.py"),
        )

    def test_python_syntax_error_regex_fallback(self) -> None:
        broken_source = (
            "from pkg.utils import (\n"
            "    parse_items,\n"
            "    format_output,\n"
            ")\n"
            "from . import sibling\n"
            "import pkg.db as db\n\n"
            "def broken_syntax(:\n"
            "    return ???\n"
        )
        files = [
            _make_file("src/pkg/__init__.py", ""),
            _make_file("src/pkg/utils.py", "def parse_items(): pass\ndef format_output(): pass\n"),
            _make_file("src/pkg/db.py", "class Conn: pass\n"),
            _make_file("src/pkg/sub/sibling.py", "X = 1\n"),
            _make_file("src/pkg/sub/broken.py", broken_source),
        ]
        graph = build_dependency_graph(files)

        self.assertEqual(
            graph.dependencies_of("src/pkg/sub/broken.py"),
            ("src/pkg/db.py", "src/pkg/sub/sibling.py", "src/pkg/utils.py"),
        )

    def test_python_root_package_layout_and_escape_guard(self) -> None:
        files = [
            _make_file("app/__init__.py", ""),
            _make_file("app/config.py", "DEBUG = False\n"),
            _make_file(
                "app/main.py",
                "from ....outside import nope\nfrom app.config import DEBUG\n",
            ),
        ]
        graph = build_dependency_graph(files)
        self.assertEqual(graph.dependencies_of("app/main.py"), ("app/config.py",))
        self.assertEqual(graph.edge_count, 1)

    def test_python_type_checking_and_lazy_function_imports(self) -> None:
        files = [
            _make_file("src/pkg/types_mod.py", "class Payload: pass\n"),
            _make_file("src/pkg/lazy_mod.py", "def compute(): return 42\n"),
            _make_file(
                "src/pkg/runner.py",
                "from typing import TYPE_CHECKING\n"
                "if TYPE_CHECKING:\n"
                "    from pkg.types_mod import Payload\n\n"
                "def execute() -> int:\n"
                "    from .lazy_mod import compute\n"
                "    return compute()\n",
            ),
        ]
        graph = build_dependency_graph(files)
        self.assertEqual(
            graph.dependencies_of("src/pkg/runner.py"),
            ("src/pkg/lazy_mod.py", "src/pkg/types_mod.py"),
        )


class TestTypeScriptAndJavaScriptAnalysis(unittest.TestCase):
    """Verify TS/JS relative imports, ESM .js->.ts mapping, barrel /index.ts, require, and dynamic import."""

    def test_ts_esm_js_to_ts_specifier_mapping(self) -> None:
        files = [
            _make_file("src/math.ts", "export function add(a: number, b: number) { return a + b; }\n"),
            _make_file("src/view.tsx", "export const View = () => null;\n"),
            _make_file("src/stream.mts", "export const STREAM = true;\n"),
            _make_file(
                "src/index.ts",
                "import { add } from './math.js';\n"
                "import { View } from './view.jsx';\n"
                "import { STREAM } from './stream.mjs';\n",
            ),
        ]
        graph = build_dependency_graph(files)
        self.assertEqual(
            graph.dependencies_of("src/index.ts"),
            ("src/math.ts", "src/stream.mts", "src/view.tsx"),
        )

    def test_ts_barrel_index_and_reexports(self) -> None:
        files = [
            _make_file("src/components/Button.tsx", "export function Button() {}\n"),
            _make_file("src/components/Modal.tsx", "export function Modal() {}\n"),
            _make_file(
                "src/components/index.ts",
                "export { Button } from './Button';\nexport * from './Modal';\n",
            ),
            _make_file(
                "src/pages/Home.tsx",
                "import { Button, Modal } from '../components';\n",
            ),
        ]
        graph = build_dependency_graph(files)
        self.assertEqual(
            graph.dependencies_of("src/components/index.ts"),
            ("src/components/Button.tsx", "src/components/Modal.tsx"),
        )
        self.assertEqual(
            graph.dependencies_of("src/pages/Home.tsx"),
            ("src/components/index.ts",),
        )

    def test_js_require_dynamic_import_and_comment_ignoring(self) -> None:
        files = [
            _make_file("lib/logger.js", "module.exports = {};\n"),
            _make_file("lib/lazy.mjs", "export function run() {}\n"),
            _make_file("lib/fake.js", "module.exports = {};\n"),
            _make_file(
                "lib/app.js",
                "// import './fake'\n"
                "/* const x = require('./fake'); */\n"
                "const logger = require('./logger');\n"
                "async function load() { return await import('./lazy.mjs'); }\n",
            ),
        ]
        graph = build_dependency_graph(files)
        self.assertEqual(
            graph.dependencies_of("lib/app.js"),
            ("lib/lazy.mjs", "lib/logger.js"),
        )
        self.assertEqual(graph.dependents_of("lib/fake.js"), ())

    def test_ts_multiline_imports_side_effect_and_at_alias(self) -> None:
        files = [
            _make_file("src/polyfills.ts", "export {};\n"),
            _make_file("src/utils/format.ts", "export function fmt() {}\n"),
            _make_file("src/utils/bogus.ts", "export const x = 1;\n"),
            _make_file(
                "src/features/dashboard.ts",
                "export function helper() { return Array.from('./bogus'); }\n"
                "import '../polyfills';\n"
                "import {\n"
                "  fmt,\n"
                "} from '@/utils/format';\n",
            ),
        ]
        graph = build_dependency_graph(files)
        self.assertEqual(
            graph.dependencies_of("src/features/dashboard.ts"),
            ("src/polyfills.ts", "src/utils/format.ts"),
        )


class TestRustGoCSharpCppAnalysis(unittest.TestCase):
    """Verify Rust, Go, C#, and C/C++ intra-repository edge extraction."""

    def test_rust_mod_and_crate_super_use_resolution(self) -> None:
        files = [
            _make_file("src/lib.rs", "pub mod config;\npub mod engine;\n"),
            _make_file("src/config.rs", "pub struct Settings;\n"),
            _make_file("src/engine/mod.rs", "pub mod worker;\npub struct Dispatcher;\n"),
            _make_file(
                "src/engine/worker.rs",
                "use crate::config::Settings;\nuse super::Dispatcher;\n",
            ),
        ]
        graph = build_dependency_graph(files)

        self.assertEqual(
            graph.dependencies_of("src/lib.rs"),
            ("src/config.rs", "src/engine/mod.rs"),
        )
        self.assertEqual(
            graph.dependencies_of("src/engine/mod.rs"),
            ("src/engine/worker.rs",),
        )
        self.assertEqual(
            graph.dependencies_of("src/engine/worker.rs"),
            ("src/config.rs", "src/engine/mod.rs"),
        )

    def test_rust_2018_submodule_directory_and_grouped_use(self) -> None:
        files = [
            _make_file(
                "src/main.rs",
                "mod net;\nmod util;\nuse crate::{net::Server, util::fmt::format_addr};\n",
            ),
            _make_file("src/net.rs", "pub mod tls;\npub struct Server;\n"),
            _make_file("src/net/tls.rs", "pub struct TlsConfig;\n"),
            _make_file("src/util/mod.rs", "pub mod fmt;\n"),
            _make_file("src/util/fmt.rs", "pub fn format_addr() {}\n"),
        ]
        graph = build_dependency_graph(files)

        self.assertEqual(
            graph.dependencies_of("src/main.rs"),
            ("src/net.rs", "src/util/fmt.rs", "src/util/mod.rs"),
        )
        self.assertEqual(
            graph.dependencies_of("src/net.rs"),
            ("src/net/tls.rs",),
        )

    def test_go_mod_and_subpackage_imports_exclude_test_targets(self) -> None:
        files = [
            _make_file("go.mod", "module github.com/acme/forge\n\ngo 1.22\n"),
            _make_file("internal/store/db.go", "package store\n\ntype DB struct{}\n"),
            _make_file("internal/store/cache.go", "package store\n\ntype Cache struct{}\n"),
            _make_file("internal/store/db_test.go", "package store\n"),
            _make_file(
                "cmd/forge/main.go",
                'package main\n\nimport (\n\t"fmt"\n\tstore "github.com/acme/forge/internal/store"\n)\n',
            ),
        ]
        graph = build_dependency_graph(files)

        self.assertEqual(
            graph.dependencies_of("cmd/forge/main.go"),
            ("internal/store/cache.go", "internal/store/db.go"),
        )
        self.assertEqual(graph.dependents_of("internal/store/db_test.go"), ())

    def test_csharp_namespace_and_using_resolution(self) -> None:
        files = [
            _make_file(
                "src/Domain/Entities.cs",
                "namespace Acme.Billing.Domain;\n\npublic record Invoice(string Id);\n",
            ),
            _make_file(
                "src/Infrastructure/Repo.cs",
                "using Acme.Billing.Domain;\n\nnamespace Acme.Billing.Infrastructure\n{\n    public class InvoiceRepo {}\n}\n",
            ),
            _make_file(
                "src/Api/Program.cs",
                "using System;\nusing Acme.Billing.Domain;\nusing Acme.Billing.Infrastructure;\n\nnamespace Acme.Billing.Api;\npublic class Startup {}\n",
            ),
        ]
        graph = build_dependency_graph(files)

        self.assertEqual(
            graph.dependencies_of("src/Infrastructure/Repo.cs"),
            ("src/Domain/Entities.cs",),
        )
        self.assertEqual(
            graph.dependencies_of("src/Api/Program.cs"),
            ("src/Domain/Entities.cs", "src/Infrastructure/Repo.cs"),
        )

    def test_c_and_cpp_include_resolution(self) -> None:
        files = [
            _make_file("include/engine/math.hpp", "#pragma once\nstruct Vec3 { float x, y, z; };\n"),
            _make_file("src/core/memory.h", "#pragma once\nvoid* alloc_aligned(int sz);\n"),
            _make_file(
                "src/core/renderer.cpp",
                '#include <vector>\n#include <engine/math.hpp>\n#include "memory.h"\n',
            ),
        ]
        graph = build_dependency_graph(files)

        self.assertEqual(
            graph.dependencies_of("src/core/renderer.cpp"),
            ("include/engine/math.hpp", "src/core/memory.h"),
        )

    def test_csharp_static_alias_global_using_and_using_var_ignore(self) -> None:
        files = [
            _make_file(
                "src/Shared/MathHelpers.cs",
                "namespace Acme.Shared;\npublic static class MathHelpers { public static int Add(int a, int b) => a + b; }\n",
            ),
            _make_file(
                "src/Worker/Job.cs",
                "global using static Acme.Shared.MathHelpers;\n"
                "using HelperAlias = Acme.Shared.MathHelpers;\n"
                "namespace Acme.Worker;\n"
                "public class Job {\n"
                "    public void Run() { using var s = new MemoryStream(); }\n"
                "}\n",
            ),
        ]
        graph = build_dependency_graph(files)
        self.assertEqual(
            graph.dependencies_of("src/Worker/Job.cs"),
            ("src/Shared/MathHelpers.cs",),
        )

    def test_go_single_line_import_and_nested_go_mod(self) -> None:
        files = [
            _make_file("services/auth/go.mod", "module example.com/mono/auth\n"),
            _make_file("services/auth/token/jwt.go", "package token\n\nfunc Verify() bool { return true }\n"),
            _make_file(
                "services/auth/cmd/main.go",
                'package main\n\nimport "example.com/mono/auth/token"\n\nfunc main() { token.Verify() }\n',
            ),
        ]
        graph = build_dependency_graph(files)
        self.assertEqual(
            graph.dependencies_of("services/auth/cmd/main.go"),
            ("services/auth/token/jwt.go",),
        )


class TestPageRankAndGraphInvariants(unittest.TestCase):
    """Verify PageRank normalization, foundational hub dominance, cycle stability, and determinism."""

    def test_empty_and_single_node_graphs(self) -> None:
        empty_graph = build_dependency_graph([])
        self.assertEqual(empty_graph.nodes, {})
        self.assertEqual(empty_graph.edge_count, 0)
        self.assertEqual(empty_graph.top_central(), [])

        single = build_dependency_graph([_make_file("main.py", "print('hi')\n")])
        self.assertEqual(len(single.nodes), 1)
        self.assertAlmostEqual(single.nodes["main.py"].pagerank, 1.0, places=12)
        self.assertEqual(single.edge_count, 0)

    def test_foundational_hub_ranks_highest_and_sums_to_one(self) -> None:
        files = [
            _make_file("src/app/core.py", "class Core: pass\n"),
            _make_file("src/app/a.py", "from app.core import Core\n"),
            _make_file("src/app/b.py", "from app.core import Core\n"),
            _make_file("src/app/c.py", "from app.core import Core\n"),
            _make_file("src/app/d.py", "from app.a import something\n"),
        ]
        graph = build_dependency_graph(files)

        total_pr = sum(node.pagerank for node in graph.nodes.values())
        self.assertTrue(math.isclose(total_pr, 1.0, rel_tol=1e-12))

        top = graph.top_central(limit=3)
        self.assertEqual(top[0].rel_path, "src/app/core.py")
        self.assertEqual(top[0].in_degree, 3)
        self.assertEqual(top[0].out_degree, 0)
        # `a.py` is imported by `d.py`, so `a.py` ranks above leaf importers `b.py` and `c.py`
        self.assertEqual(top[1].rel_path, "src/app/a.py")
        self.assertGreater(graph.nodes["src/app/core.py"].pagerank, graph.nodes["src/app/a.py"].pagerank)
        self.assertGreater(graph.nodes["src/app/a.py"].pagerank, graph.nodes["src/app/b.py"].pagerank)

    def test_cycle_stability_no_self_loops_and_order_invariance(self) -> None:
        files = [
            _make_file("src/cycle/x.py", "from . import x, y\n"),
            _make_file("src/cycle/y.py", "from . import z\n"),
            _make_file("src/cycle/z.py", "from . import x\n"),
        ]
        g1 = build_dependency_graph(files)
        g2 = build_dependency_graph(list(reversed(files)))

        # Self-import `from . import x` inside x.py must not create a self-loop
        self.assertNotIn("src/cycle/x.py", g1.dependencies_of("src/cycle/x.py"))
        self.assertEqual(g1.edge_count, 3)
        self.assertTrue(math.isclose(sum(n.pagerank for n in g1.nodes.values()), 1.0, rel_tol=1e-12))

        for path in g1.nodes:
            self.assertEqual(g1.nodes[path].pagerank, g2.nodes[path].pagerank)

    def test_invalid_pagerank_parameters_raise_value_error(self) -> None:
        files = [_make_file("a.py", "")]
        with self.assertRaises(ValueError):
            build_dependency_graph(files, damping=1.5)
        with self.assertRaises(ValueError):
            build_dependency_graph(files, damping=-0.1)
        with self.assertRaises(ValueError):
            build_dependency_graph(files, iterations=-1)

    def test_dataclasses_use_slots_and_unknown_queries_return_empty_tuples(self) -> None:
        graph = build_dependency_graph([_make_file("src/a.py", "X = 1\n")])
        node = graph.nodes["src/a.py"]
        entry = slice_around(graph, ["a.py"], hops=1)[0]

        self.assertFalse(hasattr(graph, "__dict__"))
        self.assertFalse(hasattr(node, "__dict__"))
        self.assertFalse(hasattr(entry, "__dict__"))
        self.assertEqual(graph.dependencies_of("does/not/exist.py"), ())
        self.assertEqual(graph.dependents_of("does/not/exist.py"), ())
        self.assertEqual(graph.top_central(limit=0), [])


class TestBlastRadiusSlicing(unittest.TestCase):
    """Verify slice_around suffix resolution, hop limits, directions, relations, and sorting."""

    def setUp(self) -> None:
        # Graph topology:
        # cli.py -> service.py -> repo.py -> db.py
        # cli.py -> config.py
        # mutual_a.py <-> service.py (both dependency and dependent of service.py)
        self.files = [
            _make_file("src/proj/db.py", "class DB: pass\n"),
            _make_file("src/proj/config.py", "PORT = 8080\n"),
            _make_file("src/proj/repo.py", "from proj.db import DB\n"),
            _make_file(
                "src/proj/service.py",
                "from proj.repo import Repo\nfrom proj.mutual_a import hook\n",
            ),
            _make_file("src/proj/mutual_a.py", "from proj.service import svc\n"),
            _make_file(
                "src/proj/cli.py",
                "from proj.service import svc\nfrom proj.config import PORT\n",
            ),
            _make_file("tests/test_service.py", "from proj.service import svc\n"),
        ]
        self.graph = build_dependency_graph(self.files)

    def test_unique_suffix_matching_and_hop_zero(self) -> None:
        entries = slice_around(self.graph, ["service.py"], hops=0)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].rel_path, "src/proj/service.py")
        self.assertEqual(entries[0].distance, 0)
        self.assertEqual(entries[0].relation, "target")

    def test_ambiguous_suffix_requires_disambiguating_path_segment(self) -> None:
        dup_graph = build_dependency_graph(
            [
                _make_file("src/alpha/util.py", "X = 1\n"),
                _make_file("src/beta/util.py", "Y = 2\n"),
            ]
        )
        # Bare "util.py" matches 2 files -> ambiguous, should not guess arbitrarily
        self.assertEqual(slice_around(dup_graph, ["util.py"], hops=1), [])
        # Disambiguated suffix "alpha/util.py" uniquely resolves
        resolved = slice_around(dup_graph, ["alpha/util.py"], hops=1)
        self.assertEqual([e.rel_path for e in resolved], ["src/alpha/util.py"])

    def test_slice_direction_deps_only(self) -> None:
        entries = slice_around(self.graph, ["service.py"], hops=2, direction="deps")
        by_path = {e.rel_path: e for e in entries}

        self.assertEqual(set(by_path.keys()), {
            "src/proj/service.py",
            "src/proj/repo.py",
            "src/proj/mutual_a.py",
            "src/proj/db.py",
        })
        self.assertEqual(by_path["src/proj/service.py"].relation, "target")
        self.assertEqual(by_path["src/proj/repo.py"].distance, 1)
        self.assertEqual(by_path["src/proj/repo.py"].relation, "dependency")
        self.assertEqual(by_path["src/proj/db.py"].distance, 2)
        self.assertEqual(by_path["src/proj/db.py"].relation, "dependency")
        self.assertNotIn("src/proj/cli.py", by_path)

    def test_slice_direction_dependents_only(self) -> None:
        entries = slice_around(self.graph, ["service.py"], hops=1, direction="dependents")
        by_path = {e.rel_path: e for e in entries}

        self.assertEqual(set(by_path.keys()), {
            "src/proj/service.py",
            "src/proj/cli.py",
            "src/proj/mutual_a.py",
            "tests/test_service.py",
        })
        self.assertEqual(by_path["src/proj/cli.py"].relation, "dependent")
        self.assertEqual(by_path["tests/test_service.py"].relation, "dependent")
        self.assertNotIn("src/proj/repo.py", by_path)

    def test_slice_direction_both_classifies_mutual_and_sorts_properly(self) -> None:
        entries = slice_around(self.graph, ["service.py"], hops=1, direction="both")
        by_path = {e.rel_path: e for e in entries}

        self.assertEqual(by_path["src/proj/service.py"].relation, "target")
        self.assertEqual(by_path["src/proj/mutual_a.py"].relation, "both")
        self.assertEqual(by_path["src/proj/repo.py"].relation, "dependency")
        self.assertEqual(by_path["src/proj/cli.py"].relation, "dependent")

        # Verify sorting invariant: (distance, -score, rel_path)
        expected_order = sorted(entries, key=lambda e: (e.distance, -e.score, e.rel_path))
        self.assertEqual(entries, expected_order)
        self.assertGreater(entries[0].score, entries[1].score)

    def test_slice_invalid_arguments(self) -> None:
        with self.assertRaises(ValueError):
            slice_around(self.graph, ["service.py"], hops=-1)
        with self.assertRaises(ValueError):
            slice_around(self.graph, ["service.py"], direction="sideways")  # type: ignore[arg-type]

    def test_slice_windows_backslashes_multiple_targets_and_unknown_target(self) -> None:
        self.assertEqual(slice_around(self.graph, ["nonexistent_module.py"], hops=2), [])

        entries = slice_around(
            self.graph,
            [r".\src\proj\db.py", "config.py"],
            hops=1,
            direction="dependents",
        )
        by_path = {e.rel_path: e for e in entries}
        self.assertEqual(by_path["src/proj/db.py"].relation, "target")
        self.assertEqual(by_path["src/proj/config.py"].relation, "target")
        self.assertEqual(by_path["src/proj/repo.py"].relation, "dependent")
        self.assertEqual(by_path["src/proj/cli.py"].relation, "dependent")


class TestMermaidAndRepoMapRendering(unittest.TestCase):
    """Verify Mermaid flowchart syntax safety and architectural repo map generation."""

    def test_render_mermaid_graph_quotes_labels_and_emits_edges(self) -> None:
        files = [
            _make_file("src/web/routes/(auth)/[id].ts", "import { verify } from '../../../auth';\n"),
            _make_file("src/auth.ts", "export function verify() {}\n"),
        ]
        graph = build_dependency_graph(files)
        mermaid = render_mermaid_graph(graph, max_nodes=10)

        self.assertTrue(mermaid.startswith("flowchart LR\n"))
        self.assertIn('["src/auth.ts"]', mermaid)
        self.assertIn('["src/web/routes/(auth)/[id].ts"]', mermaid)
        self.assertIn("-->", mermaid)

    def test_render_mermaid_graph_focus_and_empty_handling(self) -> None:
        empty_mermaid = render_mermaid_graph(build_dependency_graph([]))
        self.assertEqual(empty_mermaid, "flowchart LR\n")

        files = [
            _make_file("src/a.py", "import b\n"),
            _make_file("src/b.py", "X = 1\n"),
            _make_file("src/unrelated.py", "Y = 2\n"),
        ]
        graph = build_dependency_graph(files)
        focused = render_mermaid_graph(graph, focus=["a.py"], max_nodes=10)
        self.assertIn('["src/a.py"]', focused)
        self.assertIn('["src/b.py"]', focused)
        self.assertNotIn("unrelated.py", focused)

    def test_render_repo_map_ranks_modules_and_extracts_multi_language_symbols(self) -> None:
        files = [
            _make_file(
                "src/core/engine.py",
                "class QueryPlanner:\n    pass\n\ndef execute_plan() -> None:\n    pass\n\ndef _private() -> None:\n    pass\n",
            ),
            _make_file(
                "src/core/api.py",
                "from core.engine import QueryPlanner, execute_plan\n\nclass ApiServer:\n    pass\n",
            ),
            _make_file(
                "web/client.ts",
                "export interface ClientConfig { url: string; }\nexport async function connectClient() {}\n",
            ),
            _make_file(
                "native/codec.rs",
                "pub struct FrameDecoder;\npub fn decode_frame() {}\nfn internal_helper() {}\n",
            ),
        ]
        repo_map = render_repo_map(files, max_files=3)

        self.assertIn("## Repository Map (top 3 of 4 files by PageRank, 1 internal edge)", repo_map)
        # engine.py is imported by api.py, so engine.py must appear first
        lines = [ln for ln in repo_map.splitlines() if ln.startswith("- `")]
        self.assertTrue(lines[0].startswith("- `src/core/engine.py`"))
        self.assertIn("`QueryPlanner`", repo_map)
        self.assertIn("`execute_plan`", repo_map)
        self.assertNotIn("_private", repo_map)
        self.assertIn("... (+1 more files)", repo_map)

        full_map = render_repo_map(files, max_files=10)
        self.assertIn("`ClientConfig`", full_map)
        self.assertIn("`connectClient`", full_map)
        self.assertIn("`FrameDecoder`", full_map)
        self.assertIn("`decode_frame`", full_map)
        self.assertNotIn("internal_helper", full_map)

    def test_render_repo_map_go_csharp_cpp_and_explicit_dunder_all(self) -> None:
        files = [
            _make_file(
                "pkg/server.go",
                "package pkg\n\ntype Router struct{}\nfunc NewRouter() *Router { return nil }\nfunc hidden() {}\n",
            ),
            _make_file(
                "src/Billing.cs",
                "namespace Acme;\npublic sealed class LedgerService {}\nprivate class Secret {}\n",
            ),
            _make_file(
                "include/vec.hpp",
                "struct Matrix4 {\n    float m[16];\n};\nint invert_matrix(Matrix4* out);\n",
            ),
            _make_file(
                "src/exports.py",
                '__all__ = ["PublicApi", "PUBLIC_CONST"]\nPUBLIC_CONST = 7\nclass PublicApi: pass\nclass UnlistedHelper: pass\n',
            ),
        ]
        rendered = render_repo_map(files, max_files=10)
        self.assertIn("`Router`", rendered)
        self.assertIn("`NewRouter`", rendered)
        self.assertNotIn("`hidden`", rendered)
        self.assertIn("`LedgerService`", rendered)
        self.assertIn("`Matrix4`", rendered)
        self.assertIn("`invert_matrix`", rendered)
        self.assertIn("`PublicApi`", rendered)
        self.assertIn("`PUBLIC_CONST`", rendered)
        self.assertNotIn("`UnlistedHelper`", rendered)
        self.assertEqual(render_repo_map([], max_files=10), "")
        self.assertEqual(render_repo_map(files, max_files=0), "")

    def test_dogfood_live_ctxpack_repository_graph(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        scanned = scan_repository(repo_root)
        graph = build_dependency_graph(scanned)

        self.assertIn("src/ctxpack/scanner.py", graph.nodes)
        self.assertIn("src/ctxpack/packer.py", graph.nodes)
        self.assertIn("src/ctxpack/scanner.py", graph.dependencies_of("src/ctxpack/packer.py"))

        # Foundational modules (scanner.py / tokenizer.py) must rank high in PageRank
        top_paths = [n.rel_path for n in graph.top_central(limit=6)]
        self.assertIn("src/ctxpack/scanner.py", top_paths)

        sliced = slice_around(graph, ["packer.py"], hops=1, direction="deps")
        sliced_paths = {e.rel_path for e in sliced}
        self.assertIn("src/ctxpack/packer.py", sliced_paths)
        self.assertIn("src/ctxpack/scanner.py", sliced_paths)
        self.assertIn("src/ctxpack/skeleton.py", sliced_paths)


if __name__ == "__main__":
    unittest.main()
