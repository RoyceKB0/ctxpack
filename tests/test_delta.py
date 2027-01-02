"""Unit tests for ctxpack.delta (SessionManifest & Incremental Turn-Delta Packer)."""

from __future__ import annotations

import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from ctxpack.delta import (
    MANIFEST_VERSION,
    DeltaBundleResult,
    DeltaEntry,
    ManifestFileRecord,
    SessionManifest,
    build_manifest_from_files,
    build_manifest_from_hashes,
    build_manifest_from_repository,
    build_surgical_diff,
    compute_session_delta,
    format_delta_bundle,
    load_manifest,
    manifest_from_dict,
    manifest_to_dict,
    pack_delta_repository,
    save_manifest,
)
from ctxpack.packer import PackOptions, pack_files
from ctxpack.scanner import ScannedFile, detect_language, scan_repository
from ctxpack.tokenizer import estimate_tokens


def _make_file(rel_path: str, content: str, language: str | None = None) -> ScannedFile:
    norm = content.replace("\r\n", "\n")
    lang = language or detect_language(rel_path)
    line_cnt = norm.count("\n") + (0 if not norm or norm.endswith("\n") else 1)
    return ScannedFile(
        path=Path(rel_path),
        rel_path=rel_path,
        language=lang,
        content=norm,
        size_bytes=len(norm.encode("utf-8")),
        mtime=1700000000.0,
        line_count=line_cnt,
    )


def _sample_multi_file_repo() -> list[ScannedFile]:
    """Create a realistic ~3,500-token multi-module Python codebase for turn-delta testing."""
    files: list[ScannedFile] = [
        _make_file(
            "src/billing/pricing.py",
            (
                '"""Core pricing engine for tiered SaaS subscriptions."""\n\n'
                "from __future__ import annotations\n\n"
                "TAX_RATES: dict[str, float] = {\n"
                '    "US": 0.0825,\n'
                '    "EU": 0.2000,\n'
                '    "UK": 0.2000,\n'
                '    "CA": 0.1300,\n'
                "}\n\n"
                "def calculate_invoice_total(subtotal_cents: int, region: str) -> int:\n"
                '    """Compute total invoice cents including regional tax."""\n'
                "    if subtotal_cents <= 0:\n"
                "        return 0\n"
                "    rate = TAX_RATES.get(region.upper(), 0.0)\n"
                "    tax_cents = round(subtotal_cents * rate)\n"
                "    return subtotal_cents + tax_cents\n\n"
                "def format_currency(cents: int) -> str:\n"
                '    """Format integer cents into USD display string."""\n'
                "    dollars = cents // 100\n"
                "    rem = abs(cents) % 100\n"
                '    return f"${dollars:,}.{rem:02d}"\n'
            ),
        ),
        _make_file(
            "src/billing/checkout.py",
            (
                '"""Checkout orchestration service calling pricing engine."""\n\n'
                "from __future__ import annotations\n\n"
                "from src.billing.pricing import calculate_invoice_total, format_currency\n\n"
                "class CheckoutService:\n"
                '    """Processes customer carts into finalized receipts."""\n\n'
                "    def __init__(self, default_region: str = 'US') -> None:\n"
                "        self.default_region = default_region\n\n"
                "    def finalize_order(self, item_prices: list[int], region: str | None = None) -> dict[str, object]:\n"
                "        active_region = region or self.default_region\n"
                "        subtotal = sum(max(0, p) for p in item_prices)\n"
                "        grand_total = calculate_invoice_total(subtotal, active_region)\n"
                "        return {\n"
                '            "region": active_region,\n'
                '            "subtotal_cents": subtotal,\n'
                '            "total_cents": grand_total,\n'
                '            "formatted": format_currency(grand_total),\n'
                "        }\n"
            ),
        ),
        _make_file(
            "src/api/routes.py",
            (
                '"""HTTP route layer invoking CheckoutService (2-hop from pricing)."""\n\n'
                "from __future__ import annotations\n\n"
                "from src.billing.checkout import CheckoutService\n\n"
                "def handle_post_checkout(payload: dict[str, object]) -> dict[str, object]:\n"
                "    svc = CheckoutService()\n"
                "    raw_items = payload.get('items', [])\n"
                "    prices = [int(x) for x in raw_items] if isinstance(raw_items, list) else []\n"
                "    region = str(payload.get('region', 'US'))\n"
                "    return svc.finalize_order(prices, region=region)\n"
            ),
        ),
    ]

    # Add 12 unchanged background modules so baseline exceeds ~3,500 tokens
    for idx in range(1, 13):
        body_lines = [
            f'"""Background domain module #{idx} unchanged across coding turns."""\n',
            "from __future__ import annotations\n",
            f"MODULE_INDEX_{idx}: int = {idx}\n",
        ]
        for fn_i in range(1, 6):
            body_lines.append(
                f"def domain_worker_{idx}_{fn_i}(records: list[dict[str, int]], scale: int = {fn_i}) -> list[int]:\n"
                f'    """Transform batch records for stage {idx}.{fn_i}."""\n'
                f"    acc: list[int] = []\n"
                f"    for row in records:\n"
                f"        base_val = row.get('value', 0) * scale + {idx}\n"
                f"        if base_val >= 0:\n"
                f"            acc.append(base_val)\n"
                f"    return acc\n"
            )
        files.append(_make_file(f"src/workers/worker_{idx:02d}.py", "\n".join(body_lines)))

    return files


class TestSessionManifest(unittest.TestCase):
    """Tests for ManifestFileRecord, SessionManifest, save_manifest, and load_manifest."""

    def test_build_manifest_hashes_only_never_stores_raw_content_or_secrets(self) -> None:
        raw_secret = "sk" + "-proj-" + "SuperSecretOpenAiTokenValue1234567890"
        unique_code_marker = "UNIQUE_INTERNAL_ALGORITHM_LITERAL_998877"
        f1 = _make_file(
            "src/secret_cfg.py",
            f'OPENAI_API_KEY = "{raw_secret}"\n'
            f"def run() -> str:\n"
            f'    return "{unique_code_marker}"\n',
        )
        manifest = build_manifest_from_files([f1], root_name="secure-app", created_at=1700001234.5)
        self.assertEqual(manifest.version, MANIFEST_VERSION)
        self.assertEqual(manifest.root_name, "secure-app")
        self.assertEqual(manifest.created_at, 1700001234.5)
        self.assertGreater(manifest.total_baseline_tokens, 0)
        self.assertIn("src/secret_cfg.py", manifest.files)

        rec = manifest.files["src/secret_cfg.py"]
        self.assertIsInstance(rec, ManifestFileRecord)
        self.assertEqual(len(rec.sha256), 64)
        self.assertEqual(len(rec.skeleton_sha256), 64)
        self.assertEqual(rec.mode, "full")
        self.assertEqual(rec.language, "Python")

        with tempfile.TemporaryDirectory() as tmp:
            m_path = Path(tmp) / ".ctxpack" / "manifest.json"
            save_manifest(manifest, m_path)
            raw_json = m_path.read_text(encoding="utf-8")

            # Verify zero raw code or raw secrets appear anywhere in serialized JSON
            self.assertNotIn(raw_secret, raw_json)
            self.assertNotIn(unique_code_marker, raw_json)
            self.assertNotIn("OPENAI_API_KEY", raw_json)

            loaded = load_manifest(m_path)
            self.assertEqual(loaded, manifest)

    def test_build_manifest_with_pack_result_preserves_modes_and_tokens(self) -> None:
        files = _sample_multi_file_repo()
        pack_res = pack_files(
            files,
            root_name="saas-repo",
            options=PackOptions(budget=900, auto_skeleton=True),
        )
        manifest = build_manifest_from_files(files, pack_res)

        self.assertEqual(manifest.root_name, "saas-repo")
        self.assertEqual(manifest.total_baseline_tokens, pack_res.content_tokens)
        self.assertEqual(len(manifest.files), len(files))

        included_map = {e.rel_path: e for e in pack_res.entries}
        for rel_p, rec in manifest.files.items():
            if rel_p in included_map:
                self.assertEqual(rec.mode, included_map[rel_p].mode)
                self.assertEqual(rec.tokens, included_map[rel_p].tokens)
            else:
                self.assertEqual(rec.tokens, 0)

    def test_manifest_determinism_across_input_ordering(self) -> None:
        files = _sample_multi_file_repo()[:5]
        m1 = build_manifest_from_files(files, created_at=100.0)
        m2 = build_manifest_from_files(list(reversed(files)), created_at=100.0)
        self.assertEqual(manifest_to_dict(m1), manifest_to_dict(m2))
        self.assertEqual(list(m1.files.keys()), sorted(m1.files.keys()))

    def test_load_manifest_missing_file_raises_file_not_found(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does_not_exist.json"
            with self.assertRaises(FileNotFoundError):
                load_manifest(missing)

    def test_load_manifest_directory_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                load_manifest(tmp)

    def test_load_manifest_rejects_oversized_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "huge.json"
            p.write_text('{"padding": "' + ("x" * 4096) + '"}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "exceeds maximum allowed"):
                load_manifest(p, max_bytes=1024)

    def test_load_manifest_rejects_excessive_file_count(self) -> None:
        digest = "a" * 64
        payload = {
            "version": "1.0",
            "root_name": "repo",
            "created_at": 1.0,
            "total_baseline_tokens": 10,
            "files": {
                f"f{i}.py": {
                    "rel_path": f"f{i}.py",
                    "sha256": digest,
                    "skeleton_sha256": digest,
                    "mode": "full",
                    "tokens": 1,
                    "language": "Python",
                }
                for i in range(5)
            },
        }
        with self.assertRaisesRegex(ValueError, "exceeds limit"):
            manifest_from_dict(payload, max_files=3)

    def test_load_manifest_rejects_malformed_json_and_bad_schemas(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_json = Path(tmp) / "corrupt.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Invalid manifest JSON"):
                load_manifest(bad_json)

            not_obj = Path(tmp) / "array.json"
            not_obj.write_text("[1, 2, 3]", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "must be a JSON object"):
                load_manifest(not_obj)

        digest = "b" * 64
        valid_base = {
            "version": "1.0",
            "root_name": "repo",
            "created_at": 10.0,
            "total_baseline_tokens": 20,
            "files": {
                "a.py": {
                    "rel_path": "a.py",
                    "sha256": digest,
                    "skeleton_sha256": digest,
                    "mode": "full",
                    "tokens": 20,
                    "language": "Python",
                }
            },
        }

        # Bad version
        bad_ver = dict(valid_base, version="99.0")
        with self.assertRaisesRegex(ValueError, "Unsupported manifest schema version"):
            manifest_from_dict(bad_ver)

        # Unexpected root key (e.g., smuggling raw content)
        smuggled = dict(valid_base, raw_contents="secret")
        with self.assertRaisesRegex(ValueError, "unexpected field"):
            manifest_from_dict(smuggled)

        # Path traversal attempt in file key
        bad_path = dict(
            valid_base,
            files={
                "../etc/passwd": {
                    "rel_path": "../etc/passwd",
                    "sha256": digest,
                    "skeleton_sha256": digest,
                    "mode": "full",
                    "tokens": 1,
                    "language": "Text",
                }
            },
        )
        with self.assertRaisesRegex(ValueError, "Invalid path segment"):
            manifest_from_dict(bad_path)

        # Invalid SHA-256 digest
        bad_sha = dict(
            valid_base,
            files={
                "a.py": {
                    "rel_path": "a.py",
                    "sha256": "not-a-sha256",
                    "skeleton_sha256": digest,
                    "mode": "full",
                    "tokens": 20,
                    "language": "Python",
                }
            },
        )
        with self.assertRaisesRegex(ValueError, "invalid sha256"):
            manifest_from_dict(bad_sha)

        # Boolean masquerading as integer tokens
        bool_tok = dict(valid_base, total_baseline_tokens=True)
        with self.assertRaisesRegex(ValueError, "non-negative integer"):
            manifest_from_dict(bool_tok)

        # Key mismatch with rel_path
        mismatch = dict(
            valid_base,
            files={
                "a.py": {
                    "rel_path": "b.py",
                    "sha256": digest,
                    "skeleton_sha256": digest,
                    "mode": "full",
                    "tokens": 20,
                    "language": "Python",
                }
            },
        )
        with self.assertRaisesRegex(ValueError, "does not match"):
            manifest_from_dict(mismatch)

    def test_build_manifest_from_hashes_helper(self) -> None:
        h = "0123456789abcdef" * 4
        m = build_manifest_from_hashes({"src\\app.py": h.upper()}, root_name="api")
        self.assertIn("src/app.py", m.files)
        self.assertEqual(m.files["src/app.py"].sha256, h)
        with self.assertRaises(ValueError):
            build_manifest_from_hashes({"src/app.py": "short"})


class TestComputeSessionDelta(unittest.TestCase):
    """Tests for incremental turn-delta detection, 1-hop dependents, redaction, and budgets."""

    def test_zero_change_repository_achieves_near_99_percent_savings(self) -> None:
        files = _sample_multi_file_repo()
        baseline = build_manifest_from_files(files, root_name="billing-svc")

        result = compute_session_delta(files, baseline, root_name="billing-svc")
        self.assertIsInstance(result, DeltaBundleResult)
        self.assertEqual(result.entries, [])
        self.assertEqual(result.unchanged_count, len(files))
        self.assertEqual(result.unchanged_saved_tokens, baseline.total_baseline_tokens)
        self.assertGreater(result.baseline_tokens, 2500)
        self.assertLess(result.delta_tokens, 80)
        self.assertGreaterEqual(result.savings_ratio, 0.98)
        self.assertIn("no changes since baseline", result.rendered)
        self.assertIn(f"Unchanged files skipped: {len(files)}", result.rendered)

    def test_body_only_edit_does_not_pull_in_dependents(self) -> None:
        files = _sample_multi_file_repo()
        baseline = build_manifest_from_files(files, root_name="billing-svc")

        # Edit ONLY internal math/body of calculate_invoice_total (signature & docstring intact)
        updated_files: list[ScannedFile] = []
        for f in files:
            if f.rel_path == "src/billing/pricing.py":
                edited = f.content.replace(
                    "tax_cents = round(subtotal_cents * rate)",
                    "clipped_subtotal = max(0, subtotal_cents)\n    tax_cents = int(round(clipped_subtotal * rate))",
                )
                updated_files.append(_make_file(f.rel_path, edited))
            else:
                updated_files.append(f)

        result = compute_session_delta(updated_files, baseline, root_name="billing-svc")
        self.assertEqual(len(result.entries), 1)
        entry = result.entries[0]
        self.assertIsInstance(entry, DeltaEntry)
        self.assertEqual(entry.rel_path, "src/billing/pricing.py")
        self.assertEqual(entry.change_kind, "modified")
        self.assertEqual(entry.presentation, "full")
        # 1-hop dependent checkout.py MUST NOT be needlessly pulled in!
        self.assertEqual(result.unchanged_count, len(files) - 1)
        self.assertGreater(result.savings_ratio, 0.90)

    def test_signature_breaking_edit_pulls_in_1_hop_dependent_skeleton_only(self) -> None:
        files = _sample_multi_file_repo()
        baseline = build_manifest_from_files(files, root_name="billing-svc")

        # Break public signature of calculate_invoice_total by adding required `currency: str` param
        updated_files: list[ScannedFile] = []
        for f in files:
            if f.rel_path == "src/billing/pricing.py":
                edited = f.content.replace(
                    "def calculate_invoice_total(subtotal_cents: int, region: str) -> int:",
                    "def calculate_invoice_total(subtotal_cents: int, region: str, currency: str) -> int:",
                )
                updated_files.append(_make_file(f.rel_path, edited))
            else:
                updated_files.append(f)

        result = compute_session_delta(updated_files, baseline, root_name="billing-svc")
        by_path = {e.rel_path: e for e in result.entries}

        self.assertIn("src/billing/pricing.py", by_path)
        self.assertEqual(by_path["src/billing/pricing.py"].change_kind, "modified")
        self.assertEqual(by_path["src/billing/pricing.py"].presentation, "full")

        # Direct 1-hop importer checkout.py IS pulled in as a compact skeleton!
        self.assertIn("src/billing/checkout.py", by_path)
        dep_entry = by_path["src/billing/checkout.py"]
        self.assertEqual(dep_entry.change_kind, "impacted_dependent")
        self.assertEqual(dep_entry.presentation, "skeleton")
        self.assertIn("class CheckoutService:", dep_entry.content)
        self.assertIn("...", dep_entry.content)

        # 2-hop indirect importer src/api/routes.py MUST NOT be pulled in!
        self.assertNotIn("src/api/routes.py", by_path)

    def test_include_impacted_dependents_false_skips_dependents(self) -> None:
        files = _sample_multi_file_repo()
        baseline = build_manifest_from_files(files, root_name="billing-svc")

        updated_files = [
            _make_file(
                f.rel_path,
                f.content.replace(
                    "def calculate_invoice_total(subtotal_cents: int, region: str) -> int:",
                    "def calculate_invoice_total(subtotal_cents: int, region: str, tax_exempt: bool) -> int:",
                ),
            )
            if f.rel_path == "src/billing/pricing.py"
            else f
            for f in files
        ]

        result = compute_session_delta(
            updated_files,
            baseline,
            include_impacted_dependents=False,
        )
        self.assertEqual([e.rel_path for e in result.entries], ["src/billing/pricing.py"])

    def test_typescript_signature_vs_body_edit_dependent_detection(self) -> None:
        ts_lib = _make_file(
            "src/math.ts",
            (
                "export function computeDiscount(price: number): number {\n"
                "    const factor = 0.9;\n"
                "    return Math.round(price * factor);\n"
                "}\n"
            ),
        )
        ts_caller = _make_file(
            "src/cart.ts",
            (
                'import { computeDiscount } from "./math";\n\n'
                "export function cartTotal(items: number[]): number {\n"
                "    return items.reduce((acc, x) => acc + computeDiscount(x), 0);\n"
                "}\n"
            ),
        )
        baseline = build_manifest_from_files([ts_lib, ts_caller], root_name="ts-shop")

        # 1. Body-only TS edit -> cart.ts NOT pulled in
        ts_lib_body = _make_file(
            "src/math.ts",
            (
                "export function computeDiscount(price: number): number {\n"
                "    const factor = 0.85;\n"
                "    return Math.max(0, Math.round(price * factor));\n"
                "}\n"
            ),
        )
        res_body = compute_session_delta([ts_lib_body, ts_caller], baseline)
        self.assertEqual([e.rel_path for e in res_body.entries], ["src/math.ts"])

        # 2. Signature TS edit -> cart.ts pulled in as impacted_dependent skeleton
        ts_lib_sig = _make_file(
            "src/math.ts",
            (
                "export function computeDiscount(price: number, couponCode: string): number {\n"
                "    const factor = couponCode ? 0.8 : 0.9;\n"
                "    return Math.round(price * factor);\n"
                "}\n"
            ),
        )
        res_sig = compute_session_delta([ts_lib_sig, ts_caller], baseline)
        kinds = {e.rel_path: e.change_kind for e in res_sig.entries}
        self.assertEqual(kinds["src/math.ts"], "modified")
        self.assertEqual(kinds["src/cart.ts"], "impacted_dependent")

    def test_deleted_file_emits_tombstone_and_marks_1_hop_importer_impacted(self) -> None:
        files = _sample_multi_file_repo()
        baseline = build_manifest_from_files(files, root_name="billing-svc")

        # Delete src/billing/pricing.py while src/billing/checkout.py still imports it!
        remaining = [f for f in files if f.rel_path != "src/billing/pricing.py"]
        result = compute_session_delta(remaining, baseline, root_name="billing-svc")
        by_path = {e.rel_path: e for e in result.entries}

        self.assertIn("src/billing/pricing.py", by_path)
        del_entry = by_path["src/billing/pricing.py"]
        self.assertEqual(del_entry.change_kind, "deleted")
        self.assertEqual(del_entry.presentation, "tombstone")
        self.assertIn("[DELETED] src/billing/pricing.py", del_entry.content)
        self.assertIn("[DELETED] src/billing/pricing.py", result.rendered)

        # checkout.py imports deleted pricing.py -> flagged as impacted_dependent!
        self.assertIn("src/billing/checkout.py", by_path)
        self.assertEqual(by_path["src/billing/checkout.py"].change_kind, "impacted_dependent")
        self.assertEqual(by_path["src/billing/checkout.py"].presentation, "skeleton")

    def test_added_new_file_included_in_delta(self) -> None:
        files = _sample_multi_file_repo()
        baseline = build_manifest_from_files(files, root_name="billing-svc")

        new_file = _make_file(
            "src/billing/coupons.py",
            (
                '"""Promo coupon validator."""\n\n'
                "def apply_coupon(cents: int, code: str) -> int:\n"
                "    if code == 'SAVE10':\n"
                "        return int(cents * 0.9)\n"
                "    return cents\n"
            ),
        )
        result = compute_session_delta([*files, new_file], baseline, root_name="billing-svc")
        self.assertEqual(len(result.entries), 1)
        added = result.entries[0]
        self.assertEqual(added.rel_path, "src/billing/coupons.py")
        self.assertEqual(added.change_kind, "added")
        self.assertEqual(added.presentation, "full")
        self.assertEqual(added.baseline_tokens, 0)
        self.assertEqual(result.unchanged_count, len(files))

    def test_secret_redaction_in_added_and_modified_delta_entries(self) -> None:
        f1 = _make_file("src/client.py", "def connect() -> str:\n    return 'ok'\n")
        baseline = build_manifest_from_files([f1], root_name="sec-test")

        aws_key = "AK" + "IA" + "IOSFODNN7EXAMPLE"
        gh_token = "gh" + "p_" + "1234567890abcdefghijklmnopqrstuvwxyzABCD"
        f1_mod = _make_file(
            "src/client.py",
            f'AWS_KEY = "{aws_key}"\ndef connect() -> str:\n    return "v2"\n',
        )
        f2_add = _make_file(
            ".env",
            f"GITHUB_TOKEN={gh_token}\n",
        )

        res = compute_session_delta([f1_mod, f2_add], baseline, redact=True)
        self.assertGreaterEqual(res.redaction_count, 2)
        self.assertNotIn(aws_key, res.rendered)
        self.assertNotIn(gh_token, res.rendered)
        self.assertIn("[REDACTED:AWS_KEY]", res.rendered)
        self.assertIn("[REDACTED:GITHUB_TOKEN]", res.rendered)

        # Verify redact=False preserves raw text when explicitly opted out
        res_unredacted = compute_session_delta([f1_mod], baseline, redact=False)
        self.assertEqual(res_unredacted.redaction_count, 0)
        self.assertIn(aws_key, res_unredacted.rendered)

    def test_surgical_diff_degradation_under_tight_budget_with_previous_contents(self) -> None:
        # Build a large 60-function file where only 1 function changes
        funcs = ['"""Large service module."""\n\nfrom __future__ import annotations\n']
        for i in range(1, 35):
            funcs.append(
                f"def handler_{i:02d}(x: int, y: int) -> int:\n"
                f'    """Compute handler {i}."""\n'
                f"    step_a = (x + {i}) * (y + 1)\n"
                f"    step_b = step_a - (x // 2)\n"
                f"    return step_b + {i * 10}\n"
            )
        old_big = "\n".join(funcs)
        new_big = old_big.replace(
            "return step_b + 150",
            "adjusted = step_b * 2\n    return adjusted + 155",
        )

        f_old = _make_file("src/big_service.py", old_big)
        f_new = _make_file("src/big_service.py", new_big)
        baseline = build_manifest_from_files([f_old], root_name="big-repo")

        # Full delta without budget uses presentation="full"
        full_res = compute_session_delta(
            [f_new],
            baseline,
            previous_contents={"src/big_service.py": old_big},
        )
        self.assertEqual(full_res.entries[0].presentation, "full")
        full_tok = full_res.delta_tokens
        self.assertGreater(full_tok, 700)

        # Moderate budget triggers degradation from full -> surgical_diff
        mid_budget = 340
        surg_res = compute_session_delta(
            [f_new],
            baseline,
            budget=mid_budget,
            previous_contents={"src/big_service.py": old_big},
        )
        self.assertLessEqual(surg_res.delta_tokens, mid_budget)
        self.assertEqual(len(surg_res.entries), 1)
        self.assertEqual(surg_res.entries[0].presentation, "surgical_diff")
        self.assertIn("def handler_15", surg_res.entries[0].content)
        self.assertIn("+    adjusted = step_b * 2", surg_res.entries[0].content)

        # Multi-hunk edit where full > surgical_diff > skeleton degrades to skeleton at tighter budget
        from ctxpack.skeleton import skeletonize

        multi_hunk_new = old_big
        for target_val in (30, 70, 110, 150, 190, 230, 270, 310):
            multi_hunk_new = multi_hunk_new.replace(
                f"return step_b + {target_val}",
                f"adjusted = step_b * 3\n    return adjusted + {target_val + 1}",
            )
        f_multi = _make_file("src/big_service.py", multi_hunk_new)
        skel_only_tok = skeletonize(multi_hunk_new, file_path="src/big_service.py").skeleton_tokens
        skel_budget = skel_only_tok + 110
        skel_res = compute_session_delta(
            [f_multi],
            baseline,
            budget=skel_budget,
            previous_contents={"src/big_service.py": old_big},
        )
        self.assertLessEqual(skel_res.delta_tokens, skel_budget)
        self.assertEqual(len(skel_res.entries), 1)
        self.assertEqual(skel_res.entries[0].presentation, "skeleton")

    def test_strict_budget_convergence_degrades_to_skeleton_and_omits_cleanly(self) -> None:
        files = _sample_multi_file_repo()
        baseline = build_manifest_from_files(files, root_name="billing-svc")

        # Modify pricing signature (pulling in checkout dependent), add 2 large files, delete 1 file
        mutated: list[ScannedFile] = []
        for f in files:
            if f.rel_path == "src/workers/worker_12.py":
                continue  # deleted
            if f.rel_path == "src/billing/pricing.py":
                mutated.append(
                    _make_file(
                        f.rel_path,
                        f.content.replace(
                            "def calculate_invoice_total(subtotal_cents: int, region: str) -> int:",
                            "def calculate_invoice_total(subtotal_cents: int, region: str, v2: bool = True) -> int:",
                        ),
                    )
                )
            else:
                mutated.append(f)

        extra_code = "\n".join(
            f"def added_helper_{i}(a: int, b: int) -> int:\n"
            f"    temp = (a * {i}) + b\n"
            f"    return temp * 2\n"
            for i in range(1, 18)
        )
        mutated.append(_make_file("src/new_feature.py", extra_code))
        mutated.append(_make_file("tests/test_new_feature.py", extra_code))

        for tight_budget in (550, 320, 160, 75, 35):
            for fmt in ("markdown", "xml", "json"):
                if fmt == "json" and tight_budget < 65:
                    continue
                res = compute_session_delta(
                    mutated,
                    baseline,
                    root_name="billing-svc",
                    budget=tight_budget,
                    output_format=fmt,  # type: ignore[arg-type]
                )
                self.assertLessEqual(
                    res.delta_tokens,
                    tight_budget,
                    f"Exceeded budget={tight_budget} for format={fmt}: got {res.delta_tokens}",
                )
                self.assertEqual(
                    estimate_tokens(res.rendered, is_code=True),
                    res.delta_tokens,
                )

    def test_invalid_budget_and_invalid_format_raise_value_error(self) -> None:
        files = _sample_multi_file_repo()[:2]
        baseline = build_manifest_from_files(files)
        with self.assertRaises(ValueError):
            compute_session_delta(files, baseline, budget=0)
        with self.assertRaises(ValueError):
            compute_session_delta(files, baseline, budget=-50)
        with self.assertRaises(ValueError):
            compute_session_delta(files, baseline, output_format="yaml")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            format_delta_bundle("repo", [], output_format="html")  # type: ignore[arg-type]


class TestDeltaRenderingAndRepositoryFlow(unittest.TestCase):
    """Tests for Markdown/XML/JSON bundle rendering and multi-turn pack_delta_repository."""

    def test_markdown_xml_and_json_rendering_validity_and_headers(self) -> None:
        files = _sample_multi_file_repo()
        baseline = build_manifest_from_files(files, root_name="render-app")

        # Break signature on pricing, delete worker_11, add audit.py
        next_files: list[ScannedFile] = []
        for f in files:
            if f.rel_path == "src/workers/worker_11.py":
                continue
            if f.rel_path == "src/billing/pricing.py":
                next_files.append(
                    _make_file(
                        f.rel_path,
                        f.content.replace(
                            "def format_currency(cents: int) -> str:",
                            "def format_currency(cents: int, symbol: str = '$') -> str:",
                        ),
                    )
                )
            else:
                next_files.append(f)
        next_files.append(
            _make_file(
                "src/billing/audit.py",
                "def record_event(msg: str) -> None:\n    '''Log ```markdown``` fence safely.'''\n    print(msg)\n",
            )
        )

        # 1. Markdown
        md_res = compute_session_delta(
            next_files, baseline, root_name="render-app", output_format="markdown"
        )
        self.assertIn("# Turn-Delta Context Bundle: render-app", md_res.rendered)
        self.assertIn("Unchanged files skipped:", md_res.rendered)
        self.assertIn("Tokens saved vs baseline:", md_res.rendered)
        self.assertIn("savings)", md_res.rendered)
        # Embedded triple backticks inside audit.py must cause 4-backtick outer fence
        self.assertIn("````python", md_res.rendered)

        # 2. XML (must parse cleanly with ElementTree even with control chars)
        xml_res = compute_session_delta(
            next_files, baseline, root_name="render-app", output_format="xml"
        )
        root_el = ET.fromstring(xml_res.rendered)
        self.assertEqual(root_el.tag, "turn_delta_context")
        self.assertEqual(root_el.attrib["name"], "render-app")
        self.assertEqual(int(root_el.attrib["entries_included"]), len(xml_res.entries))
        self.assertEqual(
            int(root_el.attrib["unchanged_files_skipped"]), xml_res.unchanged_count
        )
        self.assertIn("tokens_saved_vs_baseline", root_el.attrib)
        self.assertTrue(root_el.attrib["savings_percent"].endswith("%"))

        # 3. JSON (must parse cleanly and report exact metadata counts)
        json_res = compute_session_delta(
            next_files, baseline, root_name="render-app", output_format="json"
        )
        parsed = json.loads(json_res.rendered)
        self.assertEqual(parsed["repository"], "render-app")
        meta = parsed["metadata"]
        self.assertEqual(meta["entries_included"], len(json_res.entries))
        self.assertEqual(meta["unchanged_files_skipped"], json_res.unchanged_count)
        self.assertEqual(meta["tokens_saved_vs_baseline"], json_res.unchanged_saved_tokens)
        self.assertEqual(meta["counts_by_kind"]["modified"], 1)
        self.assertEqual(meta["counts_by_kind"]["added"], 1)
        self.assertEqual(meta["counts_by_kind"]["deleted"], 1)
        self.assertEqual(meta["counts_by_kind"]["impacted_dependent"], 1)

    def test_pack_delta_repository_multi_turn_session_with_update_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "multi_turn_app"
            (repo / "src").mkdir(parents=True)
            (repo / "src" / "core.py").write_text(
                "def compute(val: int) -> int:\n    return val + 1\n",
                encoding="utf-8",
            )
            (repo / "src" / "caller.py").write_text(
                "from src.core import compute\n\ndef run() -> int:\n    return compute(5)\n",
                encoding="utf-8",
            )
            (repo / "src" / "steady.py").write_text(
                "\n".join(
                    f"def steady_fn_{i}(n: int) -> int:\n    return n * {i} + 42\n"
                    for i in range(1, 20)
                ),
                encoding="utf-8",
            )

            manifest_file = Path(tmp) / ".ctxpack-manifest.json"

            # Turn 1: Build and save baseline manifest
            m1 = build_manifest_from_repository(repo)
            save_manifest(m1, manifest_file)

            # Turn 2: Body-only edit to core.py, update_manifest=False first
            (repo / "src" / "core.py").write_text(
                "def compute(val: int) -> int:\n    doubled = val * 2\n    return doubled + 1\n",
                encoding="utf-8",
            )
            turn2_dry = pack_delta_repository(manifest_file, repo, update_manifest=False)
            self.assertEqual([e.rel_path for e in turn2_dry.entries], ["src/core.py"])

            # Because update_manifest=False, running again still sees src/core.py as modified
            turn2_commit = pack_delta_repository(manifest_file, repo, update_manifest=True)
            self.assertEqual([e.rel_path for e in turn2_commit.entries], ["src/core.py"])

            # Turn 3: Zero edits after update_manifest=True -> 0 delta entries!
            turn3_noop = pack_delta_repository(manifest_file, repo, update_manifest=False)
            self.assertEqual(turn3_noop.entries, [])
            self.assertEqual(turn3_noop.unchanged_count, 3)

            # Turn 4: Delete caller.py and add feature.py with update_manifest=True
            (repo / "src" / "caller.py").unlink()
            (repo / "src" / "feature.py").write_text(
                "def greet(name: str) -> str:\n    return f'hi {name}'\n",
                encoding="utf-8",
            )
            turn4 = pack_delta_repository(manifest_file, repo, update_manifest=True)
            kinds4 = {e.rel_path: e.change_kind for e in turn4.entries}
            self.assertEqual(kinds4, {"src/caller.py": "deleted", "src/feature.py": "added"})

            # Turn 5: Reload saved manifest and verify caller.py is gone and feature.py is tracked
            m_after = load_manifest(manifest_file)
            self.assertNotIn("src/caller.py", m_after.files)
            self.assertIn("src/feature.py", m_after.files)
            turn5_noop = pack_delta_repository(manifest_file, repo)
            self.assertEqual(turn5_noop.entries, [])

    def test_build_surgical_diff_identical_content_returns_empty(self) -> None:
        code = "def f(x: int) -> int:\n    return x + 1\n"
        self.assertEqual(build_surgical_diff(code, code, rel_path="a.py", language="Python"), "")

    def test_build_surgical_diff_pure_deletion_extracts_enclosing_anchor(self) -> None:
        old_code = (
            "def process(items: list[int]) -> int:\n"
            "    debug_sum = sum(items)\n"
            "    _unused = debug_sum * 2\n"
            "    return len(items)\n"
        )
        new_code = (
            "def process(items: list[int]) -> int:\n"
            "    return len(items)\n"
        )
        diff_out = build_surgical_diff(
            old_code, new_code, rel_path="src/proc.py", language="Python"
        )
        self.assertIn("--- a/src/proc.py", diff_out)
        self.assertIn("-    debug_sum = sum(items)", diff_out)
        self.assertIn("# Enclosing Context", diff_out)
        self.assertIn("def process(items: list[int]) -> int:", diff_out)

    def test_hash_only_baseline_computes_accurate_delta_and_savings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "a.py").write_text(
                "\n".join(f"def fn_{i}(x: int) -> int:\n    return x + {i}\n" for i in range(25)),
                encoding="utf-8",
            )
            (repo / "b.py").write_text("def other() -> int:\n    return 7\n", encoding="utf-8")
            scanned = scan_repository(repo)
            m_full = build_manifest_from_files(scanned)
            hash_map = {k: v.sha256 for k, v in m_full.files.items()}

            hash_manifest = build_manifest_from_hashes(hash_map, root_name="hash-repo")
            # Modify only b.py
            (repo / "b.py").write_text("def other() -> int:\n    return 99\n", encoding="utf-8")
            scanned_v2 = scan_repository(repo)

            res = compute_session_delta(scanned_v2, hash_manifest, root_name="hash-repo")
            self.assertEqual([e.rel_path for e in res.entries], ["b.py"])
            self.assertEqual(res.unchanged_count, 1)
            self.assertGreater(res.unchanged_saved_tokens, 100)
            self.assertGreater(res.savings_ratio, 0.70)

    def test_secret_removed_from_old_content_is_redacted_in_surgical_diff(self) -> None:
        secret = "sk" + "-ant-api03-" + "SecretAnthropicCredential1234567890abcd"
        old_src = (
            f'API_KEY = "{secret}"\n\n'
            + "\n".join(
                f"def worker_{i}(n: int) -> int:\n    step = n * {i}\n    return step + 1\n"
                for i in range(1, 30)
            )
        )
        new_src = old_src.replace(f'API_KEY = "{secret}"', 'API_KEY = "placeholder"')
        f_old = _make_file("src/svc.py", old_src)
        f_new = _make_file("src/svc.py", new_src)
        baseline = build_manifest_from_files([f_old])

        res = compute_session_delta(
            [f_new],
            baseline,
            budget=250,
            redact=True,
            previous_contents={"src/svc.py": old_src},
        )
        self.assertNotIn(secret, res.rendered)
        self.assertGreaterEqual(res.redaction_count, 1)

    def test_empty_repository_and_empty_baseline_no_division_by_zero(self) -> None:
        empty_manifest = build_manifest_from_files([], root_name="empty-repo")
        self.assertEqual(empty_manifest.total_baseline_tokens, 0)
        self.assertEqual(empty_manifest.files, {})

        res = compute_session_delta([], empty_manifest, root_name="empty-repo")
        self.assertEqual(res.entries, [])
        self.assertEqual(res.unchanged_count, 0)
        self.assertEqual(res.unchanged_saved_tokens, 0)
        self.assertEqual(res.baseline_tokens, 0)
        self.assertEqual(res.savings_ratio, 0.0)

    def test_slots_and_frozen_dataclass_contracts(self) -> None:
        f1 = _make_file("src/a.py", "def a() -> int:\n    return 1\n")
        manifest = build_manifest_from_files([f1])
        rec = manifest.files["src/a.py"]

        self.assertFalse(hasattr(rec, "__dict__"))
        self.assertFalse(hasattr(manifest, "__dict__"))
        with self.assertRaises(AttributeError):
            rec.tokens = 999  # type: ignore[misc]

        f2 = _make_file("src/a.py", "def a() -> int:\n    return 2\n")
        res = compute_session_delta([f2], manifest)
        self.assertFalse(hasattr(res, "__dict__"))
        self.assertFalse(hasattr(res.entries[0], "__dict__"))

    def test_xml_sanitizes_control_characters_cleanly(self) -> None:
        f1 = _make_file("src/ctrl.py", "x = 'clean'\n")
        baseline = build_manifest_from_files([f1])
        f1_dirty = _make_file("src/ctrl.py", "x = 'bad\x01\x07\x1fchars & <tags>'\n")

        xml_res = compute_session_delta([f1_dirty], baseline, output_format="xml")
        parsed_xml = ET.fromstring(xml_res.rendered)
        entries_el = parsed_xml.find("entries")
        self.assertIsNotNone(entries_el)
        assert entries_el is not None
        first_entry = entries_el.find("entry")
        self.assertIsNotNone(first_entry)
        assert first_entry is not None
        self.assertIn("badchars & <tags>", first_entry.text or "")

    def test_modified_dependent_is_not_duplicated_as_impacted_dependent(self) -> None:
        files = _sample_multi_file_repo()
        baseline = build_manifest_from_files(files, root_name="billing-svc")

        # Modify BOTH pricing.py (breaking signature) AND checkout.py (updating call site)
        both_edited: list[ScannedFile] = []
        for f in files:
            if f.rel_path == "src/billing/pricing.py":
                both_edited.append(
                    _make_file(
                        f.rel_path,
                        f.content.replace(
                            "def calculate_invoice_total(subtotal_cents: int, region: str) -> int:",
                            "def calculate_invoice_total(subtotal_cents: int, region: str, tax_free: bool = False) -> int:",
                        ),
                    )
                )
            elif f.rel_path == "src/billing/checkout.py":
                both_edited.append(
                    _make_file(
                        f.rel_path,
                        f.content.replace(
                            "calculate_invoice_total(subtotal, active_region)",
                            "calculate_invoice_total(subtotal, active_region, False)",
                        ),
                    )
                )
            else:
                both_edited.append(f)

        res = compute_session_delta(both_edited, baseline)
        paths = [e.rel_path for e in res.entries]
        self.assertEqual(paths.count("src/billing/checkout.py"), 1)
        by_path = {e.rel_path: e for e in res.entries}
        self.assertEqual(by_path["src/billing/checkout.py"].change_kind, "modified")
        self.assertEqual(by_path["src/billing/checkout.py"].presentation, "full")

    def test_load_manifest_rejects_invalid_utf8_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_utf8 = Path(tmp) / "binary_manifest.json"
            bad_utf8.write_bytes(b"\xff\xfe\xfd\x80\x81")
            with self.assertRaisesRegex(ValueError, "not valid UTF-8"):
                load_manifest(bad_utf8)

    def test_oversized_single_entry_dropped_while_smaller_changes_fit_budget(self) -> None:
        f_small = _make_file("src/small.py", "def ping() -> str:\n    return 'v1'\n")
        f_plain = _make_file("docs/notes.txt", "initial line\n")
        baseline = build_manifest_from_files([f_small, f_plain], root_name="mixed")

        f_small_v2 = _make_file("src/small.py", "def ping() -> str:\n    return 'v2'\n")
        # Huge non-skeletonizable prose file that exceeds budget=120 on its own
        huge_prose = "\n".join(
            f"Paragraph {i}: detailed release engineering notes for subsystem alpha beta gamma."
            for i in range(1, 80)
        )
        f_plain_v2 = _make_file("docs/notes.txt", huge_prose)

        res = compute_session_delta([f_small_v2, f_plain_v2], baseline, budget=145)
        self.assertLessEqual(res.delta_tokens, 145)
        self.assertEqual([e.rel_path for e in res.entries], ["src/small.py"])
        self.assertEqual(res.entries[0].presentation, "full")
        self.assertIn("docs/notes.txt", res.rendered)  # listed as [omitted] in index

    def test_windows_backslash_rel_paths_normalize_deterministically(self) -> None:
        f_posix = _make_file("src/sub/mod.py", "def calc(x: int) -> int:\n    return x + 1\n")
        baseline = build_manifest_from_files([f_posix])

        f_win = _make_file("src\\sub\\mod.py", "def calc(x: int) -> int:\n    return x + 1\n")
        res = compute_session_delta([f_win], baseline)
        self.assertEqual(res.entries, [])
        self.assertEqual(res.unchanged_count, 1)

    def test_rust_signature_breaking_edit_pulls_in_1_hop_dependent(self) -> None:
        rs_lib = _make_file(
            "src/lib.rs",
            "pub mod codec;\npub mod runner;\n",
        )
        rs_codec = _make_file(
            "src/codec.rs",
            (
                "pub fn encode_frame(payload: &[u8]) -> Vec<u8> {\n"
                "    let mut out = Vec::with_capacity(payload.len() + 1);\n"
                "    out.push(1);\n"
                "    out.extend_from_slice(payload);\n"
                "    out\n"
                "}\n"
            ),
        )
        rs_runner = _make_file(
            "src/runner.rs",
            (
                "use crate::codec::encode_frame;\n\n"
                "pub fn transmit(raw: &[u8]) -> usize {\n"
                "    let buf = encode_frame(raw);\n"
                "    buf.len()\n"
                "}\n"
            ),
        )
        baseline = build_manifest_from_files([rs_lib, rs_codec, rs_runner], root_name="rs-net")

        rs_codec_sig = _make_file(
            "src/codec.rs",
            (
                "pub fn encode_frame(payload: &[u8], version: u8) -> Vec<u8> {\n"
                "    let mut out = Vec::with_capacity(payload.len() + 1);\n"
                "    out.push(version);\n"
                "    out.extend_from_slice(payload);\n"
                "    out\n"
                "}\n"
            ),
        )
        res = compute_session_delta([rs_lib, rs_codec_sig, rs_runner], baseline)
        kinds = {e.rel_path: e.change_kind for e in res.entries}
        self.assertEqual(kinds["src/codec.rs"], "modified")
        self.assertEqual(kinds["src/runner.rs"], "impacted_dependent")


if __name__ == "__main__":
    unittest.main()
