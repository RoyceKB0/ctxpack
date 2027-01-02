"""Unit and integration audits for action.yml, SECURITY.md, CONTRIBUTING.md, and GitHub Issue Forms."""

from __future__ import annotations

import ast
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from typing import Any

from ctxpack.redactor import scan_secrets
from ctxpack.scanner import scan_repository
from ctxpack.tokenizer import profile_files

REPO_ROOT = Path(__file__).resolve().parents[1]
ACTION_YML_PATH = REPO_ROOT / "action.yml"
SECURITY_MD_PATH = REPO_ROOT / "SECURITY.md"
CONTRIBUTING_MD_PATH = REPO_ROOT / "CONTRIBUTING.md"
BUG_REPORT_YML_PATH = REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "bug_report.yml"
FEATURE_REQUEST_YML_PATH = REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "feature_request.yml"

VALID_ISSUE_FORM_TYPES = frozenset(
    {"markdown", "textarea", "input", "dropdown", "checkboxes"}
)


# ---------------------------------------------------------------------------
# Zero-Dependency Indentation-Aware YAML Subset Parser (for CI parity)
# ---------------------------------------------------------------------------


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _strip_inline_comment(raw: str) -> str:
    in_sq = False
    in_dq = False
    escape = False
    for idx, ch in enumerate(raw):
        if escape:
            escape = False
            continue
        if in_dq and ch == "\\":
            escape = True
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            continue
        if ch == "#" and not in_sq and not in_dq:
            if idx == 0 or raw[idx - 1].isspace():
                return raw[:idx].rstrip()
    return raw.rstrip()


def _split_mapping_entry(text: str) -> tuple[str, str] | None:
    in_sq = False
    in_dq = False
    escape = False
    for idx, ch in enumerate(text):
        if escape:
            escape = False
            continue
        if in_dq and ch == "\\":
            escape = True
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            continue
        if ch == ":" and not in_sq and not in_dq:
            if idx + 1 == len(text) or text[idx + 1] == " ":
                key = _unquote_scalar(text[:idx].strip())
                rest = text[idx + 1 :].strip()
                return key, rest
    return None


def _unquote_scalar(token: str) -> str:
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        inner = token[1:-1]
        return (
            inner.replace('\\"', '"')
            .replace("\\\\", "\\")
            .replace("\\n", "\n")
            .replace("\\t", "\t")
        )
    if len(token) >= 2 and token[0] == "'" and token[-1] == "'":
        return token[1:-1].replace("''", "'")
    return token


def _parse_flow_list(token: str) -> list[Any]:
    inner = token[1:-1].strip()
    if not inner:
        return []
    items: list[Any] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    escape = False
    for ch in inner:
        if escape:
            buf.append(ch)
            escape = False
            continue
        if in_dq and ch == "\\":
            buf.append(ch)
            escape = True
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
            continue
        if ch == "," and not in_sq and not in_dq:
            items.append(_parse_scalar("".join(buf).strip()))
            buf = []
            continue
        buf.append(ch)
    if buf:
        items.append(_parse_scalar("".join(buf).strip()))
    return items


def _parse_scalar(raw: str) -> Any:
    cleaned = _strip_inline_comment(raw).strip()
    if not cleaned:
        return ""
    if cleaned.startswith("[") and cleaned.endswith("]"):
        return _parse_flow_list(cleaned)
    if (cleaned.startswith('"') and cleaned.endswith('"')) or (
        cleaned.startswith("'") and cleaned.endswith("'")
    ):
        return _unquote_scalar(cleaned)
    low = cleaned.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"[+-]?\d+", cleaned):
        return int(cleaned)
    return cleaned


def _next_active_index(lines: list[str], start: int) -> int:
    idx = start
    while idx < len(lines):
        stripped = lines[idx].strip()
        if stripped and not stripped.startswith("#"):
            return idx
        idx += 1
    return idx


def _read_block_scalar(
    lines: list[str], start: int, parent_indent: int, style: str
) -> tuple[str, int]:
    collected: list[str] = []
    idx = start
    while idx < len(lines):
        raw_line = lines[idx]
        if raw_line.strip() == "":
            collected.append("")
            idx += 1
            continue
        if _indent_of(raw_line) <= parent_indent:
            break
        collected.append(raw_line)
        idx += 1

    non_empty_indents = [_indent_of(ln) for ln in collected if ln.strip() != ""]
    block_indent = min(non_empty_indents) if non_empty_indents else parent_indent + 2
    dedented = [ln[block_indent:] if len(ln) >= block_indent else "" for ln in collected]
    while dedented and dedented[-1] == "":
        dedented.pop()
    folded = style.startswith(">")
    joined = (" ".join(dedented) if folded else "\n".join(dedented))
    if not style.endswith("-") and joined:
        joined += "\n"
    return joined, idx


def _parse_yaml_node(lines: list[str], start: int, min_indent: int) -> tuple[Any, int]:
    idx = _next_active_index(lines, start)
    if idx >= len(lines):
        return {}, idx

    base_indent = _indent_of(lines[idx])
    if base_indent < min_indent:
        return {}, idx

    first_stripped = lines[idx].strip()
    if first_stripped == "-" or first_stripped.startswith("- "):
        seq: list[Any] = []
        while True:
            idx = _next_active_index(lines, idx)
            if idx >= len(lines):
                break
            cur_indent = _indent_of(lines[idx])
            cur_stripped = lines[idx].strip()
            if cur_indent != base_indent or not (
                cur_stripped == "-" or cur_stripped.startswith("- ")
            ):
                break

            after_dash = cur_stripped[1:].strip()
            idx += 1
            if not after_dash:
                child, idx = _parse_yaml_node(lines, idx, base_indent + 1)
                seq.append(child)
                continue

            entry = _split_mapping_entry(after_dash)
            if entry is None:
                seq.append(_parse_scalar(after_dash))
                continue

            item_indent = base_indent + 2
            item_map: dict[str, Any] = {}
            k, v = entry
            if v in ("|", "|-", ">", ">-"):
                block_text, idx = _read_block_scalar(lines, idx, item_indent, v)
                item_map[k] = block_text
            elif v == "":
                child, idx = _parse_yaml_node(lines, idx, item_indent + 1)
                item_map[k] = child
            else:
                item_map[k] = _parse_scalar(v)

            while True:
                nxt = _next_active_index(lines, idx)
                if nxt >= len(lines):
                    idx = nxt
                    break
                nxt_indent = _indent_of(lines[nxt])
                nxt_stripped = lines[nxt].strip()
                if nxt_indent != item_indent or (
                    nxt_stripped == "-" or nxt_stripped.startswith("- ")
                ):
                    idx = nxt
                    break
                sub_entry = _split_mapping_entry(nxt_stripped)
                if sub_entry is None:
                    raise ValueError(f"Expected mapping key at line {nxt + 1}: {lines[nxt]!r}")
                sk, sv = sub_entry
                idx = nxt + 1
                if sv in ("|", "|-", ">", ">-"):
                    block_text, idx = _read_block_scalar(lines, idx, item_indent, sv)
                    item_map[sk] = block_text
                elif sv == "":
                    child, idx = _parse_yaml_node(lines, idx, item_indent + 1)
                    item_map[sk] = child
                else:
                    item_map[sk] = _parse_scalar(sv)

            seq.append(item_map)
        return seq, idx

    mapping: dict[str, Any] = {}
    while True:
        idx = _next_active_index(lines, idx)
        if idx >= len(lines):
            break
        cur_indent = _indent_of(lines[idx])
        cur_stripped = lines[idx].strip()
        if cur_indent != base_indent or (
            cur_stripped == "-" or cur_stripped.startswith("- ")
        ):
            break
        entry = _split_mapping_entry(cur_stripped)
        if entry is None:
            raise ValueError(f"Invalid YAML mapping line {idx + 1}: {lines[idx]!r}")
        k, v = entry
        idx += 1
        if v in ("|", "|-", ">", ">-"):
            block_text, idx = _read_block_scalar(lines, idx, base_indent, v)
            mapping[k] = block_text
        elif v == "":
            child, idx = _parse_yaml_node(lines, idx, base_indent + 1)
            mapping[k] = child
        else:
            mapping[k] = _parse_scalar(v)
    return mapping, idx


def parse_yaml_document(text: str) -> dict[str, Any]:
    """Parse a clean YAML document using stdlib-only parser (with PyYAML parity check if present)."""
    if "\t" in text:
        raise ValueError("YAML files must use spaces for indentation, not tabs")
    parsed, _ = _parse_yaml_node(text.splitlines(), 0, 0)
    if not isinstance(parsed, dict):
        raise ValueError("Expected top-level YAML mapping")
    try:
        import yaml  # type: ignore[import-not-found]
    except ImportError:
        yaml = None
    if yaml is not None:
        official = yaml.safe_load(text)
        if official != parsed:
            raise AssertionError(f"Stdlib YAML parser mismatch against PyYAML: {parsed!r} != {official!r}")
    return parsed


def extract_action_python_script() -> str:
    """Extract the embedded Python heredoc script from action.yml's composite step."""
    doc = parse_yaml_document(ACTION_YML_PATH.read_text(encoding="utf-8"))
    steps = doc["runs"]["steps"]
    for step in steps:
        run_block = step.get("run", "")
        match = re.search(r"<<'PY'\n(?P<code>[\s\S]*?)\nPY\s*$", run_block)
        if match is not None:
            return match.group("code")
    raise AssertionError("Could not locate embedded <<'PY' ... PY script inside action.yml")


def parse_github_output_file(path: Path) -> dict[str, str]:
    """Parse key=value lines written to $GITHUB_OUTPUT."""
    if not path.exists():
        return {}
    result: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            result[k] = v
    return result


class TestGitHubActionDefinition(unittest.TestCase):
    """Static schema and security audits for action.yml."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.raw_text = ACTION_YML_PATH.read_text(encoding="utf-8")
        cls.action = parse_yaml_document(cls.raw_text)

    def test_action_yml_exists_and_has_required_top_level_keys(self) -> None:
        self.assertTrue(ACTION_YML_PATH.is_file())
        for required_key in ("name", "description", "branding", "inputs", "outputs", "runs"):
            self.assertIn(required_key, self.action)

    def test_action_yml_marketplace_metadata_and_branding(self) -> None:
        self.assertEqual(
            self.action["name"],
            "ctxpack — Context Window, PR Diff & Secret Audit",
        )
        self.assertEqual(
            self.action["description"],
            "Zero-dependency codebase token profiler, surgical PR diff context bundler, and pre-merge secret scanner",
        )
        # GitHub Marketplace requires action description <= 125 characters.
        self.assertLessEqual(len(self.action["description"]), 125)
        self.assertEqual(self.action["branding"], {"icon": "package", "color": "blue"})

    def test_action_yml_inputs_contract_and_defaults(self) -> None:
        inputs = self.action["inputs"]
        expected_defaults = {
            "mode": "bundle",
            "path": ".",
            "window": "128k",
            "budget": "",
            "auto-skeleton": "true",
            "audit-secrets": "true",
            "diff-rev": "",
            "output-file": "ctxpack-bundle.md",
            "write-summary": "true",
        }
        self.assertEqual(set(inputs.keys()), set(expected_defaults.keys()))
        for name, default_val in expected_defaults.items():
            spec = inputs[name]
            self.assertIsInstance(spec, dict, f"Input {name} must be a mapping")
            self.assertTrue(spec.get("description", "").strip(), f"Input {name} missing description")
            self.assertIs(spec.get("required"), False, f"Input {name} should have required: false")
            self.assertEqual(spec.get("default"), default_val, f"Unexpected default for {name}")

    def test_action_yml_outputs_contract(self) -> None:
        outputs = self.action["outputs"]
        expected_outputs = {"bundle-path", "total-tokens", "total-files", "secrets-found"}
        self.assertEqual(set(outputs.keys()), expected_outputs)
        step_ids = {step.get("id") for step in self.action["runs"]["steps"] if step.get("id")}
        for out_name in expected_outputs:
            spec = outputs[out_name]
            self.assertTrue(spec.get("description", "").strip())
            value_expr = spec.get("value", "")
            match = re.fullmatch(
                r"\$\{\{\s*steps\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)\s*\}\}",
                value_expr,
            )
            self.assertIsNotNone(match, f"Invalid composite output expression for {out_name}: {value_expr!r}")
            assert match is not None
            self.assertIn(match.group(1), step_ids)
            self.assertEqual(match.group(2), out_name)

    def test_action_yml_composite_runner_zero_pip_install(self) -> None:
        runs = self.action["runs"]
        self.assertEqual(runs.get("using"), "composite")
        steps = runs.get("steps", [])
        self.assertGreaterEqual(len(steps), 1)
        for step in steps:
            self.assertEqual(step.get("shell"), "bash")
            run_script = step.get("run", "")
            self.assertIn("PYTHONPATH", run_script)
            self.assertIn("/src", run_script)
            self.assertNotIn("pip install", run_script)

    def test_action_yml_zero_unsafe_input_shell_interpolation(self) -> None:
        # 1. Inspect every parsed `run:` block: forbid ANY `${{` expression inside shell text.
        steps = self.action["runs"]["steps"]
        bound_input_refs: set[str] = set()
        for idx, step in enumerate(steps):
            run_script = step.get("run", "")
            self.assertNotIn(
                "${{ inputs.",
                run_script,
                f"Step #{idx} contains unsafe inline ${{ inputs.* }} shell interpolation!",
            )
            self.assertNotRegex(
                run_script,
                r"\$\{\{\s*inputs\.",
                f"Step #{idx} contains unsafe inline inputs expression in run block!",
            )
            self.assertNotIn(
                "${{",
                run_script,
                f"Step #{idx} should bind all GitHub expressions via env:, not inline in run:!",
            )

            env_map = step.get("env", {})
            self.assertIsInstance(env_map, dict)
            for env_val in env_map.values():
                for m in re.finditer(r"\$\{\{\s*inputs\.([A-Za-z0-9_-]+)\s*\}\}", str(env_val)):
                    bound_input_refs.add(m.group(1))

        # 2. Confirm every declared input in `inputs:` is bound safely through `env:`.
        self.assertEqual(bound_input_refs, set(self.action["inputs"].keys()))

    def test_action_embedded_python_parses_cleanly(self) -> None:
        script = extract_action_python_script()
        tree = ast.parse(script, filename="action_embedded.py")
        self.assertIsInstance(tree, ast.Module)


class TestGitHubActionExecution(unittest.TestCase):
    """End-to-end execution tests for the Python runner inside action.yml."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.script_code = extract_action_python_script()

    def _run_action_python(
        self,
        cwd: Path,
        env_overrides: dict[str, str],
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, str], str]:
        gh_out = cwd / "_gh_meta" / "github_output.txt"
        gh_sum = cwd / "_gh_meta" / "github_summary.md"

        env = os.environ.copy()
        for key in list(env.keys()):
            if key.startswith("INPUT_") or key in (
                "GITHUB_OUTPUT",
                "GITHUB_STEP_SUMMARY",
                "GITHUB_BASE_REF",
            ):
                env.pop(key, None)

        env["CTXPACK_ACTION_PATH"] = str(REPO_ROOT)
        env["GITHUB_ACTION_PATH"] = str(REPO_ROOT)
        env["PYTHONPATH"] = str(REPO_ROOT / "src")
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        env["GITHUB_OUTPUT"] = str(gh_out)
        env["GITHUB_STEP_SUMMARY"] = str(gh_sum)
        env.update(env_overrides)

        proc = subprocess.run(
            [sys.executable, "-W", "error", "-c", self.script_code],
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        outputs = parse_github_output_file(gh_out)
        summary = gh_sum.read_text(encoding="utf-8") if gh_sum.exists() else ""
        return proc, outputs, summary

    def _populate_sample_workspace(self, workspace: Path) -> None:
        (workspace / ".gitignore").write_text("_gh_meta/\nctxpack-bundle.md\n", encoding="utf-8")
        (workspace / "README.md").write_text(
            "# Demo Service\n\nSample microservice for ctxpack GitHub Action tests.\n",
            encoding="utf-8",
        )
        src_dir = workspace / "src"
        src_dir.mkdir(parents=True, exist_ok=True)
        (src_dir / "calculator.py").write_text(
            '"""Arithmetic engine."""\n\n'
            "def compute_total(items: list[float], tax_rate: float = 0.08) -> float:\n"
            '    """Compute subtotal plus tax across line items."""\n'
            "    subtotal = sum(max(0.0, x) for x in items)\n"
            "    return round(subtotal * (1.0 + tax_rate), 2)\n",
            encoding="utf-8",
        )
        (src_dir / "schema.json").write_text(
            '{"service": "billing", "version": 2, "currencies": ["USD", "EUR", "GBP"]}\n',
            encoding="utf-8",
        )

    def test_bundle_mode_generates_artifact_outputs_and_markdown_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            self._populate_sample_workspace(ws)
            out_bundle = ws / "artifacts" / "review-bundle.md"

            proc, outputs, summary = self._run_action_python(
                ws,
                {
                    "INPUT_MODE": "bundle",
                    "INPUT_PATH": str(ws),
                    "INPUT_WINDOW": "64k",
                    "INPUT_AUTO_SKELETON": "true",
                    "INPUT_AUDIT_SECRETS": "true",
                    "INPUT_OUTPUT_FILE": str(out_bundle),
                    "INPUT_WRITE_SUMMARY": "true",
                },
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(out_bundle.is_file())
            bundle_text = out_bundle.read_text(encoding="utf-8")
            self.assertIn("calculator.py", bundle_text)

            self.assertEqual(outputs["bundle-path"], str(out_bundle))
            self.assertEqual(outputs["total-files"], "4")
            self.assertGreater(int(outputs["total-tokens"]), 20)
            self.assertEqual(outputs["secrets-found"], "0")

            self.assertIn("### Packed Bundle Breakdown", summary)
            self.assertIn("### Token Treemap by Directory", summary)
            self.assertIn("### Token Breakdown by Language", summary)
            self.assertIn("### Context Window Fill Report", summary)
            self.assertIn("PASS (0 findings)", summary)

    def test_tree_mode_matches_exact_profile_tokens_without_writing_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            self._populate_sample_workspace(ws)
            expected_profile = profile_files(scan_repository(ws))

            proc, outputs, summary = self._run_action_python(
                ws,
                {
                    "INPUT_MODE": "tree",
                    "INPUT_PATH": str(ws),
                    "INPUT_WINDOW": "128k",
                    "INPUT_AUDIT_SECRETS": "true",
                    "INPUT_WRITE_SUMMARY": "true",
                },
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(outputs["bundle-path"], "")
            self.assertFalse((ws / "ctxpack-bundle.md").exists())
            self.assertEqual(int(outputs["total-tokens"]), expected_profile.total_tokens)
            self.assertEqual(int(outputs["total-files"]), expected_profile.total_files)
            self.assertEqual(outputs["secrets-found"], "0")
            self.assertIn("| `src` |", summary)
            self.assertIn("| `Python` |", summary)

    def test_diff_mode_packs_surgical_pr_changes_on_git_repository(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            self._populate_sample_workspace(ws)

            def _git(*args: str) -> None:
                subprocess.run(
                    ["git", *args],
                    cwd=str(ws),
                    check=True,
                    capture_output=True,
                    text=True,
                )

            _git("init")
            _git("config", "user.name", "Test Bot")
            _git("config", "user.email", "bot@example.com")
            _git("add", ".")
            _git("commit", "-m", "chore: initial baseline")

            (ws / "src" / "calculator.py").write_text(
                '"""Arithmetic engine."""\n\n'
                "def compute_total(items: list[float], tax_rate: float = 0.08, discount: float = 0.0) -> float:\n"
                '    """Compute discounted subtotal plus tax across line items."""\n'
                "    subtotal = max(0.0, sum(max(0.0, x) for x in items) - discount)\n"
                "    return round(subtotal * (1.0 + tax_rate), 2)\n",
                encoding="utf-8",
            )
            _git("add", "src/calculator.py")
            _git("commit", "-m", "feat: add discount support")

            diff_out = ws / "_gh_meta" / "pr-diff.md"
            proc, outputs, summary = self._run_action_python(
                ws,
                {
                    "INPUT_MODE": "diff",
                    "INPUT_PATH": str(ws),
                    "INPUT_DIFF_REV": "HEAD~1..HEAD",
                    "INPUT_BUDGET": "16k",
                    "INPUT_OUTPUT_FILE": str(diff_out),
                },
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(diff_out.is_file())
            diff_doc = diff_out.read_text(encoding="utf-8")
            self.assertIn("Git Diff Context Bundle", diff_doc)
            self.assertIn("src/calculator.py", diff_doc)
            self.assertIn("discount", diff_doc)

            self.assertEqual(outputs["bundle-path"], str(diff_out))
            self.assertEqual(outputs["total-files"], "1")
            self.assertGreater(int(outputs["total-tokens"]), 15)
            self.assertIn("### Surgical PR Diff Breakdown", summary)
            self.assertIn("HEAD~1..HEAD", summary)

    def test_audit_secrets_mode_passes_on_clean_repository(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            self._populate_sample_workspace(ws)
            proc, outputs, summary = self._run_action_python(
                ws,
                {
                    "INPUT_MODE": "audit-secrets",
                    "INPUT_PATH": str(ws),
                },
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(outputs["bundle-path"], "")
            self.assertEqual(outputs["secrets-found"], "0")
            self.assertIn("PASS (0 findings)", summary)

    def test_secret_audit_gate_fails_and_masks_detected_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            self._populate_sample_workspace(ws)
            # Construct synthetic AWS access key ID dynamically so zero static secrets live in repo.
            synthetic_secret = "AKIA" + "IOSFODNN7EXAMPLE"
            (ws / "src" / "leaked_cfg.py").write_text(
                f'AWS_ID = "{synthetic_secret}"\n',
                encoding="utf-8",
            )
            bundle_out = ws / "_gh_meta" / "bundle.md"

            proc, outputs, summary = self._run_action_python(
                ws,
                {
                    "INPUT_MODE": "bundle",
                    "INPUT_PATH": str(ws),
                    "INPUT_AUDIT_SECRETS": "true",
                    "INPUT_OUTPUT_FILE": str(bundle_out),
                },
            )
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(outputs["secrets-found"], "1")
            self.assertIn("FAIL (1 finding)", summary)
            self.assertIn("AWS_KEY", summary)
            self.assertIn("::error file=src/leaked_cfg.py", proc.stderr)

            # Raw secret must NEVER leak into stdout, stderr, step summary, or bundle file!
            self.assertNotIn(synthetic_secret, proc.stdout)
            self.assertNotIn(synthetic_secret, proc.stderr)
            self.assertNotIn(synthetic_secret, summary)
            self.assertNotIn(synthetic_secret, bundle_out.read_text(encoding="utf-8"))

    def test_secret_audit_gate_disabled_succeeds_while_redacting_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            self._populate_sample_workspace(ws)
            synthetic_secret = "AKIA" + "IOSFODNN7EXAMPLE"
            (ws / "src" / "leaked_cfg.py").write_text(
                f'AWS_ID = "{synthetic_secret}"\n',
                encoding="utf-8",
            )
            bundle_out = ws / "_gh_meta" / "advisory-bundle.md"

            proc, outputs, summary = self._run_action_python(
                ws,
                {
                    "INPUT_MODE": "bundle",
                    "INPUT_PATH": str(ws),
                    "INPUT_AUDIT_SECRETS": "false",
                    "INPUT_OUTPUT_FILE": str(bundle_out),
                },
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(outputs["secrets-found"], "1")
            self.assertIn("ADVISORY", summary)
            rendered = bundle_out.read_text(encoding="utf-8")
            self.assertIn("[REDACTED:AWS_KEY]", rendered)
            self.assertNotIn(synthetic_secret, rendered)

    def test_explicit_budget_override_and_pull_request_base_ref_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            self._populate_sample_workspace(ws)

            # 1. Explicit INPUT_BUDGET overrides INPUT_WINDOW
            out_budget = ws / "_gh_meta" / "budgeted.md"
            proc, outputs, summary = self._run_action_python(
                ws,
                {
                    "INPUT_MODE": "bundle",
                    "INPUT_PATH": str(ws),
                    "INPUT_WINDOW": "128k",
                    "INPUT_BUDGET": "2k",
                    "INPUT_OUTPUT_FILE": str(out_budget),
                },
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertLessEqual(int(outputs["total-tokens"]), 2000)
            self.assertIn("2,000 tokens (explicit budget)", summary)

            # 2. GITHUB_BASE_REF automatic origin/<base>...HEAD diff resolution
            def _git(*args: str) -> None:
                subprocess.run(
                    ["git", *args],
                    cwd=str(ws),
                    check=True,
                    capture_output=True,
                    text=True,
                )

            _git("init", "-b", "main")
            _git("config", "user.name", "Test Bot")
            _git("config", "user.email", "bot@example.com")
            _git("add", ".")
            _git("commit", "-m", "chore: main baseline")
            _git("update-ref", "refs/remotes/origin/main", "HEAD")
            _git("checkout", "-b", "feat/pr-branch")
            (ws / "README.md").write_text(
                "# Demo Service\n\nUpdated in pull request branch.\n",
                encoding="utf-8",
            )
            _git("add", "README.md")
            _git("commit", "-m", "docs: update readme")

            pr_diff_out = ws / "_gh_meta" / "auto-pr-diff.md"
            proc_pr, outputs_pr, summary_pr = self._run_action_python(
                ws,
                {
                    "INPUT_MODE": "diff",
                    "INPUT_PATH": str(ws),
                    "GITHUB_BASE_REF": "main",
                    "INPUT_OUTPUT_FILE": str(pr_diff_out),
                },
            )
            self.assertEqual(proc_pr.returncode, 0, proc_pr.stderr)
            self.assertEqual(outputs_pr["total-files"], "1")
            self.assertIn("origin/main...HEAD", summary_pr)

    def test_model_profile_window_and_write_summary_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            self._populate_sample_workspace(ws)

            proc, outputs, summary = self._run_action_python(
                ws,
                {
                    "INPUT_MODE": "tree",
                    "INPUT_PATH": str(ws),
                    "INPUT_WINDOW": "claude-sonnet-4",
                    "INPUT_WRITE_SUMMARY": "false",
                },
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertGreater(int(outputs["total-tokens"]), 0)
            self.assertEqual(summary, "")

    def test_invalid_inputs_fail_cleanly_with_action_error_annotations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            self._populate_sample_workspace(ws)

            bad_mode, _, _ = self._run_action_python(ws, {"INPUT_MODE": "unknown-mode"})
            self.assertNotEqual(bad_mode.returncode, 0)
            self.assertIn("::error::Unsupported ctxpack mode", bad_mode.stderr)

            bad_bool, _, _ = self._run_action_python(
                ws,
                {"INPUT_MODE": "tree", "INPUT_AUTO_SKELETON": "definitely-not-a-bool"},
            )
            self.assertNotEqual(bad_bool.returncode, 0)
            self.assertIn("::error::Invalid boolean input", bad_bool.stderr)

            bad_path, _, _ = self._run_action_python(
                ws,
                {"INPUT_MODE": "tree", "INPUT_PATH": str(ws / "does_not_exist")},
            )
            self.assertNotEqual(bad_path.returncode, 0)
            self.assertIn("::error::Target workspace path does not exist", bad_path.stderr)

    def test_shell_metacharacters_in_inputs_do_not_execute_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            self._populate_sample_workspace(ws)
            canary = ws / "injected_canary.txt"

            proc, _, _ = self._run_action_python(
                ws,
                {
                    "INPUT_MODE": f"$(echo pwned > {canary.name}); tree",
                    "INPUT_PATH": str(ws),
                },
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(canary.exists())


class TestGovernanceAndIssueTemplates(unittest.TestCase):
    """Audits SECURITY.md, CONTRIBUTING.md, and .github/ISSUE_TEMPLATE/*.yml."""

    def test_security_md_covers_disclosure_and_all_four_defense_pillars(self) -> None:
        self.assertTrue(SECURITY_MD_PATH.is_file())
        text = SECURITY_MD_PATH.read_text(encoding="utf-8")

        # Disclosure policy & supported versions
        self.assertIn("https://github.com/RoyceKB0/ctxpack/security/advisories/new", text)
        self.assertIn("Supported Versions", text)
        self.assertIn("1.5.x", text)

        # Pillar 1: O(N) Non-Recursive JSON Bomb Protection
        self.assertIn("max_bytes", text)
        self.assertIn("max_depth", text)
        self.assertIn("max_total_nodes", text)
        self.assertIn("RecursionError", text)

        # Pillar 2: SSRF & Open-Redirect Defense
        self.assertIn("127.0.0.0/8", text)
        self.assertIn("169.254.169.254", text)
        self.assertIn("RFC 1918", text)
        self.assertIn("IPv4-mapped IPv6", text)
        self.assertIn("Authorization", text)
        self.assertIn("gzip", text.lower())

        # Pillar 3: HTTP & MCP Transport Hardening
        self.assertIn("127.0.0.1", text)
        self.assertIn("hmac.compare_digest", text)
        self.assertIn("../", text)
        self.assertIn("429", text)
        self.assertIn("Token Bucket", text)
        self.assertIn("4 MiB", text)
        self.assertIn("connect-src 'self'", text)

        # Pillar 4: Automatic Credential Redaction & Action Hardening
        self.assertIn("[REDACTED:<KIND>]", text)
        self.assertIn("action.yml", text)

    def test_contributing_md_covers_zero_dep_contract_skeletons_and_verifiers(self) -> None:
        self.assertTrue(CONTRIBUTING_MD_PATH.is_file())
        text = CONTRIBUTING_MD_PATH.read_text(encoding="utf-8")

        self.assertIn("dependencies = []", text)
        self.assertIn("PYTHONPATH=src python -W error -m unittest discover -s tests -v", text)
        self.assertIn("scanner.py", text)
        self.assertIn("skeleton.py", text)
        self.assertIn("mcp-doctor", text)
        self.assertIn("probe --strict", text)
        self.assertIn("apicontract-diff", text)
        self.assertIn("/openapi.json", text)

    def _validate_github_issue_form(self, yml_path: Path) -> dict[str, Any]:
        self.assertTrue(yml_path.is_file(), f"Missing issue form: {yml_path}")
        doc = parse_yaml_document(yml_path.read_text(encoding="utf-8"))

        for key in ("name", "description", "title", "labels", "body"):
            self.assertIn(key, doc, f"{yml_path.name} missing required key {key!r}")
        self.assertTrue(str(doc["name"]).strip())
        self.assertTrue(str(doc["description"]).strip())
        self.assertIsInstance(doc["labels"], list)
        self.assertGreaterEqual(len(doc["labels"]), 1)

        body = doc["body"]
        self.assertIsInstance(body, list)
        self.assertGreaterEqual(len(body), 4)

        seen_ids: set[str] = set()
        for idx, item in enumerate(body):
            self.assertIsInstance(item, dict)
            item_type = item.get("type")
            self.assertIn(
                item_type,
                VALID_ISSUE_FORM_TYPES,
                f"Invalid element type {item_type!r} in {yml_path.name} body[{idx}]",
            )
            attrs = item.get("attributes")
            self.assertIsInstance(attrs, dict)
            if item_type == "markdown":
                self.assertTrue(str(attrs.get("value", "")).strip())
            else:
                field_id = item.get("id")
                self.assertTrue(
                    isinstance(field_id, str) and field_id.strip(),
                    f"Non-markdown field at body[{idx}] in {yml_path.name} must define an id",
                )
                self.assertNotIn(field_id, seen_ids, f"Duplicate field id {field_id!r}")
                seen_ids.add(str(field_id))
                self.assertTrue(str(attrs.get("label", "")).strip())
                if item_type in ("dropdown", "checkboxes"):
                    options = attrs.get("options")
                    self.assertIsInstance(options, list)
                    self.assertGreaterEqual(len(options), 1)
        return doc

    def test_bug_report_issue_form_schema_is_valid(self) -> None:
        doc = self._validate_github_issue_form(BUG_REPORT_YML_PATH)
        self.assertIn("bug", doc["labels"])
        self.assertEqual(doc["name"], "Bug Report")

    def test_feature_request_issue_form_schema_is_valid(self) -> None:
        bug_doc = parse_yaml_document(BUG_REPORT_YML_PATH.read_text(encoding="utf-8"))
        feat_doc = self._validate_github_issue_form(FEATURE_REQUEST_YML_PATH)
        self.assertIn("enhancement", feat_doc["labels"])
        self.assertEqual(feat_doc["name"], "Feature Request")
        self.assertNotEqual(bug_doc["name"], feat_doc["name"])

    def test_owned_governance_and_action_files_have_zero_placeholders_or_secrets(self) -> None:
        owned_files = (
            ACTION_YML_PATH,
            SECURITY_MD_PATH,
            CONTRIBUTING_MD_PATH,
            BUG_REPORT_YML_PATH,
            FEATURE_REQUEST_YML_PATH,
        )
        forbidden_tokens = (
            "TO" + "DO",
            "FIX" + "ME",
            "X" + "XX",
            "TBD",
        )
        placeholder_re = re.compile(
            r"\b(?:" + "|".join(re.escape(tok) for tok in forbidden_tokens) + r")\b",
            re.IGNORECASE,
        )

        for path in owned_files:
            content = path.read_text(encoding="utf-8")
            match = placeholder_re.search(content)
            self.assertIsNone(
                match,
                f"Found placeholder marker {match.group(0) if match else ''} in {path.name}",
            )
            secret_hits = scan_secrets(content, file_path=path.name)
            self.assertEqual(
                secret_hits,
                [],
                f"Unexpected secret match in {path.name}: {secret_hits!r}",
            )


if __name__ == "__main__":
    unittest.main()
