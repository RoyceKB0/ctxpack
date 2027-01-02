"""Unit tests for Jupyter (.ipynb), Lean 4 (.lean), Protobuf (.proto), and GraphQL (.graphql/.gql) skeletonizers."""

from __future__ import annotations

import base64
import json
import unittest
from typing import Any

from ctxpack.json_limits import JsonLimitExceededError, JsonLimits
from ctxpack.notebooks import (
    SPECIAL_SKELETON_LANGUAGES,
    SpecialSkeletonResult,
    compact_ipynb,
    detect_special_format,
    skeletonize_graphql,
    skeletonize_lean4,
    skeletonize_protobuf,
    skeletonize_special,
    supports_special_skeleton,
)
from ctxpack.tokenizer import estimate_tokens


def _dyn(*parts: str) -> str:
    """Assemble test credential tokens dynamically so no static secret literals exist in source."""
    return "".join(parts)


def _build_large_python_training_cell() -> list[str]:
    lines = [
        '"""Training pipeline cell with verbose procedural implementation."""\n',
        "\n",
        "class GradientAccumulator:\n",
        '    """Accumulates micro-batch gradients across distributed steps."""\n',
        "\n",
        "    def __init__(self, world_size: int, clip_norm: float = 1.0) -> None:\n",
        "        self.world_size = world_size\n",
        "        self.clip_norm = clip_norm\n",
        "        self.buffers: dict[str, list[float]] = {}\n",
        "        self.steps = 0\n",
        "\n",
    ]
    for idx in range(6):
        lines.extend(
            [
                f"    def run_stage_{idx}(self, values: list[float], lr: float = 0.00{idx + 1}) -> float:\n",
                f'        """Compute optimization stage {idx} over parameter shard."""\n',
                "        total = 0.0\n",
                "        for pos, val in enumerate(values):\n",
                "            scaled = (val + (pos * 0.125)) * lr\n",
                "            if scaled > self.clip_norm:\n",
                "                scaled = self.clip_norm\n",
                "            elif scaled < -self.clip_norm:\n",
                "                scaled = -self.clip_norm\n",
                "            total += scaled * scaled\n",
                "        self.steps += 1\n",
                "        return total / max(1, len(values))\n",
                "\n",
            ]
        )
    return lines


def _build_rich_notebook_json(secret_key: str, png_bytes: int = 102_400) -> str:
    # Build >100 KB deterministic base64 PNG payload
    raw_png = b"\x89PNG\r\n\x1a\n" + bytes((i * 31 + 7) % 251 for i in range(png_bytes))
    b64_png = base64.b64encode(raw_png).decode("ascii")
    html_table = (
        "<div><style>.dataframe tbody tr th { vertical-align: top; }</style>"
        "<table>" + ("<tr><td>0.12345</td><td>0.98765</td></tr>" * 180) + "</table></div>"
    )
    plotly_spec = {
        "data": [{"x": list(range(200)), "y": [i * 0.5 for i in range(200)], "type": "scatter"}],
        "layout": {"title": "Validation Loss Curve"},
    }

    notebook: dict[str, Any] = {
        "nbformat": 4,
        "nbformat_minor": 5,
        "metadata": {
            "kernelspec": {
                "display_name": "Python 3 (ipykernel)",
                "language": "python",
                "name": "python3",
            },
            "language_info": {
                "name": "python",
                "version": "3.12.2",
            },
            "widgets": {
                "application/vnd.jupyter.widget-state+json": {
                    "state": {f"model_{k}": {"value": k} for k in range(50)}
                }
            },
        },
        "cells": [
            {
                "cell_type": "markdown",
                "id": "md-intro",
                "metadata": {"tags": ["overview"]},
                "source": [
                    "# Experiment 04: Spectral Convergence\n",
                    "\n",
                    "Evaluates gradient clipping stability across synthetic shards.\n",
                ],
            },
            {
                "cell_type": "code",
                "id": "code-setup",
                "execution_count": 1,
                "metadata": {"scrolled": True},
                "source": [
                    "import math\n",
                    "import os\n",
                    f'OPENAI_API_KEY = "{secret_key}"\n',
                    "SEED = 42\n",
                ],
                "outputs": [
                    {
                        "output_type": "stream",
                        "name": "stdout",
                        "text": [
                            "Initialized experiment seed=42\n",
                            "Using CPU backend (8 threads)\n",
                            "Warmup epoch 1 complete\n",
                            "Warmup epoch 2 complete\n",
                        ],
                    }
                ],
            },
            {
                "cell_type": "code",
                "id": "code-train",
                "execution_count": 2,
                "metadata": {"execution": {"iopub.status.busy": "2027-01-01T00:00:00Z"}},
                "source": _build_large_python_training_cell(),
                "outputs": [
                    {
                        "output_type": "display_data",
                        "data": {
                            "image/png": b64_png,
                            "text/plain": ["<Figure size 1200x800 with 2 Axes>"],
                        },
                        "metadata": {"needs_background": "light"},
                    },
                    {
                        "output_type": "execute_result",
                        "execution_count": 2,
                        "data": {
                            "text/html": html_table,
                            "application/vnd.plotly.v1+json": plotly_spec,
                            "text/plain": [
                                "   loss_a   loss_b\n",
                                "0  0.12345  0.98765\n",
                                "1  0.11900  0.95400\n",
                            ],
                        },
                        "metadata": {},
                    },
                    {
                        "output_type": "error",
                        "ename": "ValueError",
                        "evalue": "learning rate diverged at step 128 (nan detected)",
                        "traceback": [
                            "\x1b[0;31m---------------------------------------------------------------------------\x1b[0m",
                            "\x1b[0;31mValueError\x1b[0m                                Traceback (most recent call last)",
                            "Cell \x1b[0;32mIn[2], line 42\x1b[0m\n" + ("    frame_detail = 12345\n" * 25),
                            "\x1b[0;31mValueError\x1b[0m: learning rate diverged at step 128 (nan detected)",
                        ],
                    },
                ],
            },
        ],
    }
    return json.dumps(notebook, indent=2)


class JupyterNotebookCompactionTests(unittest.TestCase):
    def test_full_ipynb_100kb_png_streams_errors_secrets_and_gt_90_pct_reduction(self) -> None:
        secret_tok = _dyn("sk", "-proj-", "AbCdEf12" * 4)
        raw_ipynb = _build_rich_notebook_json(secret_tok, png_bytes=102_400)

        res = skeletonize_special(
            raw_ipynb,
            file_path="notebooks/spectral_convergence.ipynb",
            skeleton_code=True,
            redact=True,
        )

        self.assertTrue(res.supported)
        self.assertEqual(res.format_name, "Jupyter")
        self.assertGreater(res.compression_ratio, 0.90)
        self.assertGreater(res.saved_tokens, 25_000)

        out = res.content
        # Structure headers
        self.assertIn("# [notebook: language=python, cells=3]", out)
        self.assertIn("# %% [markdown]", out)
        self.assertIn("# Experiment 04: Spectral Convergence", out)
        self.assertIn("# %% [code] (cell 2)", out)
        self.assertIn("# %% [code] (cell 3)", out)

        # Short setup/import cell kept readable while secret is redacted
        self.assertIn("import math", out)
        self.assertIn("SEED = 42", out)
        self.assertNotIn(secret_tok, out)
        self.assertIn("[REDACTED:OPENAI_KEY]", out)

        # Large class cell skeletonized down to method signatures
        self.assertIn("class GradientAccumulator:", out)
        self.assertIn("def run_stage_0(self, values: list[float], lr: float=0.001) -> float:", out)
        self.assertNotIn("scaled = (val + (pos * 0.125)) * lr", out)

        # Bulky MIME outputs stripped & summarized cleanly
        self.assertIn("# [output: image/png (", out)
        self.assertIn("KB omitted)]", out)
        self.assertIn("# [output: text/html (", out)
        self.assertIn("# [output: application/vnd.plotly.v1+json (", out)
        self.assertNotIn("iVBORw0KGgo", out)
        self.assertNotIn("<Figure size 1200x800", out)

        # Stream & error summaries preserved
        self.assertIn("# [output: stream stdout (4 lines): Initialized experiment seed=42", out)
        self.assertIn(
            "# [output: error ValueError: learning rate diverged at step 128 (nan detected)]",
            out,
        )
        self.assertNotIn("\x1b[0;31m", out)

    def test_compact_ipynb_redact_false_keeps_unredacted_text_when_requested(self) -> None:
        secret_tok = _dyn("gh", "p_", "XyZ123" * 6)
        nb = {
            "nbformat": 4,
            "metadata": {},
            "cells": [
                {
                    "cell_type": "code",
                    "source": [f'TOKEN = "{secret_tok}"\n'],
                    "outputs": [],
                }
            ],
        }
        raw = json.dumps(nb)
        redacted = compact_ipynb(raw, redact=True)
        unredacted = compact_ipynb(raw, redact=False)
        self.assertNotIn(secret_tok, redacted)
        self.assertIn("[REDACTED:GITHUB_TOKEN]", redacted)
        self.assertIn(secret_tok, unredacted)

    def test_compact_ipynb_detects_language_info_typescript_and_skeletonizes(self) -> None:
        ts_code = "\n".join(
            [
                "export class FeatureStore {",
                "  private cache = new Map<string, number>();",
                "  public computeScore(items: number[]): number {",
                "    let acc = 0;",
                "    for (const x of items) {",
                "      acc += x * 2 + 1;",
                "    }",
                "    return acc;",
                "  }",
                "}",
            ]
        )
        nb = {
            "nbformat": 4,
            "metadata": {"language_info": {"name": "typescript"}},
            "cells": [{"cell_type": "code", "source": ts_code, "outputs": []}],
        }
        out = compact_ipynb(json.dumps(nb), skeleton_code=True)
        self.assertIn("# [notebook: language=typescript, cells=1]", out)
        self.assertIn("export class FeatureStore", out)
        self.assertIn("public computeScore(items: number[]): number { ... }", out)
        self.assertNotIn("acc += x * 2 + 1", out)

    def test_compact_ipynb_joins_source_lines_without_trailing_newlines_cleanly(self) -> None:
        nb = {
            "nbformat": 4,
            "metadata": {},
            "cells": [
                {
                    "cell_type": "code",
                    "source": ["import sys", "x = 10", "print(x)"],
                    "outputs": [],
                }
            ],
        }
        out = compact_ipynb(json.dumps(nb))
        self.assertIn("import sys\nx = 10\nprint(x)", out)

    def test_compact_ipynb_preserves_ipython_magics_when_skeletonizing_python(self) -> None:
        src = [
            "%matplotlib inline\n",
            "%load_ext autoreload\n",
            *_build_large_python_training_cell(),
        ]
        nb = {
            "nbformat": 4,
            "metadata": {"kernelspec": {"language": "python"}},
            "cells": [{"cell_type": "code", "source": src, "outputs": []}],
        }
        out = compact_ipynb(json.dumps(nb), skeleton_code=True)
        self.assertIn("%matplotlib inline", out)
        self.assertIn("%load_ext autoreload", out)
        self.assertIn("class GradientAccumulator:", out)
        self.assertNotIn("self.steps += 1", out)

    def test_compact_ipynb_omits_markdown_base64_attachments(self) -> None:
        b64_img = base64.b64encode(b"A" * 4096).decode("ascii")
        nb = {
            "nbformat": 4,
            "metadata": {},
            "cells": [
                {
                    "cell_type": "markdown",
                    "source": ["Architecture diagram:\n"],
                    "attachments": {"arch.png": {"image/png": b64_img}},
                }
            ],
        }
        out = compact_ipynb(json.dumps(nb))
        self.assertIn("# [attachment: arch.png (image/png,", out)
        self.assertNotIn(b64_img[:32], out)

    def test_compact_ipynb_caps_excessive_outputs_per_cell(self) -> None:
        outputs = [
            {"output_type": "stream", "name": "stdout", "text": [f"iter {i}\n"]}
            for i in range(15)
        ]
        nb = {
            "nbformat": 4,
            "metadata": {},
            "cells": [{"cell_type": "code", "source": ["run()"], "outputs": outputs}],
        }
        out = compact_ipynb(json.dumps(nb))
        self.assertIn("# [output: ... (+7 more outputs omitted)]", out)

    def test_compact_ipynb_rejects_malformed_json(self) -> None:
        with self.assertRaises(JsonLimitExceededError) as ctx:
            compact_ipynb('{"nbformat": 4, "cells": [invalid}')
        self.assertEqual(ctx.exception.limit_kind, "invalid_json")

    def test_compact_ipynb_rejects_5000_deep_json_bomb_without_recursion(self) -> None:
        deep_bomb = ("[" * 5000) + "0" + ("]" * 5000)
        with self.assertRaises(JsonLimitExceededError) as ctx:
            compact_ipynb(deep_bomb)
        self.assertEqual(ctx.exception.limit_kind, "max_depth")
        self.assertGreaterEqual(ctx.exception.actual_value, 5000)

    def test_compact_ipynb_rejects_oversized_max_bytes_limit(self) -> None:
        payload = json.dumps(
            {
                "nbformat": 4,
                "metadata": {},
                "cells": [{"cell_type": "markdown", "source": ["x" * 2048]}],
            }
        )
        with self.assertRaises(JsonLimitExceededError) as ctx:
            compact_ipynb(payload, limits=JsonLimits(max_bytes=512))
        self.assertEqual(ctx.exception.limit_kind, "max_bytes")

    def test_compact_ipynb_rejects_non_object_or_missing_cells_schema(self) -> None:
        with self.assertRaises(JsonLimitExceededError) as ctx_arr:
            compact_ipynb("[1, 2, 3]")
        self.assertEqual(ctx_arr.exception.limit_kind, "invalid_json")

        with self.assertRaises(JsonLimitExceededError) as ctx_missing:
            compact_ipynb('{"nbformat": 4, "metadata": {}}')
        self.assertEqual(ctx_missing.exception.limit_kind, "invalid_json")


_SAMPLE_LEAN4_FILE = """/-!
# Witness State Stability & Hodge Projection Theorems

Formal verification of orthogonal witness decompositions in Lean 4.
-/

import Mathlib.Analysis.InnerProductSpace.Basic
import Mathlib.Topology.Compactness.Compact

open scoped RealInnerProductSpace BigOperators

namespace WitnessTheory

universe u v

section OrthogonalDecomposition

variable {α : Type u} [NormedAddCommGroup α] [InnerProductSpace ℝ α]

-- Internal scratch comment that should be stripped in skeleton mode
/- Nested block comment /- theorem fake_inside_comment : False := by trivial -/ end -/

/-- Orthogonal witness projection theorem preserving norm bounds. -/
@[simp]
theorem witness_projection_stable
    (x y : α)
    (h_orth : ⟪x, y⟫_ℝ = 0) :
    ∀ (c : ℝ), ‖x + c • y‖ ^ 2 = ‖x‖ ^ 2 + (c ^ 2) * ‖y‖ ^ 2 := by
  intro c
  have h_expand : ‖x + c • y‖ ^ 2 = ‖x‖ ^ 2 + 2 * ⟪x, c • y⟫_ℝ + ‖c • y‖ ^ 2 := by
    rw [norm_add_sq_real]
  have h_inner : ⟪x, c • y⟫_ℝ = c * ⟪x, y⟫_ℝ := by
    exact inner_smul_right x y c
  have h_zero_term : 2 * ⟪x, c • y⟫_ℝ = 0 := by
    calc
      2 * ⟪x, c • y⟫_ℝ = 2 * (c * ⟪x, y⟫_ℝ) := by rw [h_inner]
      _ = 2 * (c * 0) := by rw [h_orth]
      _ = 2 * 0 := by rw [mul_zero]
      _ = 0 := by rw [mul_zero]
  rw [h_zero_term, add_zero] at h_expand
  have h_smul : ‖c • y‖ ^ 2 = (c ^ 2) * ‖y‖ ^ 2 := by
    calc
      ‖c • y‖ ^ 2 = (‖c‖ * ‖y‖) ^ 2 := by rw [norm_smul]
      _ = (‖c‖ ^ 2) * (‖y‖ ^ 2) := by rw [mul_pow]
      _ = (|c| ^ 2) * (‖y‖ ^ 2) := by rw [Real.norm_eq_abs]
      _ = (c ^ 2) * ‖y‖ ^ 2 := by rw [sq_abs]
  rw [h_smul] at h_expand
  exact h_expand

/-- Uniqueness of harmonic witness representative under zero kernel assumption. -/
lemma harmonic_witness_unique
    {ω₁ ω₂ : α}
    (h_ker : ∀ z : α, ⟪z, z⟫_ℝ = 0 → z = 0)
    (h_diff : ∀ η : α, ⟪ω₁ - ω₂, η⟫_ℝ = 0) :
    ω₁ = ω₂ := by
  have h_self : ⟪ω₁ - ω₂, ω₁ - ω₂⟫_ℝ = 0 := by
    specialize h_diff (ω₁ - ω₂)
    simpa only [sub_self, add_zero] using h_diff
  have h_norm_sq : ‖ω₁ - ω₂‖ ^ 2 = 0 := by
    have h_rel := real_inner_self_eq_norm_sq (ω₁ - ω₂)
    linarith [h_self, h_rel]
  have h_zero : ω₁ - ω₂ = 0 := by
    apply h_ker (ω₁ - ω₂)
    exact h_self
  have h_eq : ω₁ = ω₂ + 0 := by
    calc
      ω₁ = (ω₁ - ω₂) + ω₂ := by abel
      _ = 0 + ω₂ := by rw [h_zero]
      _ = ω₂ + 0 := by abel
  simpa only [add_zero] using h_eq

/-- Constructive energy functional over finite witness chains. -/
noncomputable def chainEnergy (xs : List α) : ℝ :=
  match xs with
  | [] => 0
  | h :: tail =>
    let headNorm := ‖h‖ ^ 2
    let restEnergy := chainEnergy tail
    let damping := (1 : ℝ) / ((tail.length + 1 : ℕ) : ℝ)
    let weighted := damping * headNorm + restEnergy
    if weighted < 0 then 0 else weighted

/-- Convergence rate bound for iterative witness refinement. -/
theorem iterative_refinement_bound (n : ℕ) (ε : ℝ) (hε : 0 < ε) :
    ∃ (N : ℕ), ∀ k ≥ N, (1 : ℝ) / ((k + n + 1 : ℕ) : ℝ) < ε := by
  obtain ⟨N, hN⟩ := exists_nat_one_div_lt hε
  refine ⟨N + 1, ?_⟩
  intro k hk
  have h_pos_nat : 0 < N + 1 := Nat.succ_pos N
  have h_pos : (0 : ℝ) < ((N + 1 : ℕ) : ℝ) := by
    exact_mod_cast h_pos_nat
  have h_step_le : N + 1 ≤ k + 1 := Nat.succ_le_succ hk
  have h_total_le : N + 1 ≤ k + n + 1 := by
    calc
      N + 1 ≤ k + 1 := h_step_le
      _ ≤ (k + 1) + n := Nat.le_add_right (k + 1) n
      _ = k + n + 1 := by omega
  have h_le : ((N + 1 : ℕ) : ℝ) ≤ ((k + n + 1 : ℕ) : ℝ) := by
    exact_mod_cast h_total_le
  have h_div : (1 : ℝ) / ((k + n + 1 : ℕ) : ℝ) ≤ 1 / ((N + 1 : ℕ) : ℝ) := by
    exact one_div_le_one_div_of_le h_pos h_le
  exact lt_of_le_of_lt h_div hN

end OrthogonalDecomposition

end WitnessTheory
"""


class Lean4SkeletonizerTests(unittest.TestCase):
    def test_lean4_collapses_tactic_proofs_preserves_unicode_and_achieves_high_reduction(self) -> None:
        res = skeletonize_special(_SAMPLE_LEAN4_FILE, file_path="WitnessTheory/Basic.lean")

        self.assertTrue(res.supported)
        self.assertEqual(res.format_name, "Lean")
        # Expect 65% to 90% token savings on tactic-heavy proof files
        self.assertGreaterEqual(res.compression_ratio, 0.65)
        self.assertLess(res.skeleton_tokens, res.original_tokens)

        skel = res.content
        # 100% preserved headers, module doc, imports, scopes, variables, docstrings, attributes
        self.assertIn("# Witness State Stability & Hodge Projection Theorems", skel)
        self.assertIn("import Mathlib.Analysis.InnerProductSpace.Basic", skel)
        self.assertIn("import Mathlib.Topology.Compactness.Compact", skel)
        self.assertIn("open scoped RealInnerProductSpace BigOperators", skel)
        self.assertIn("namespace WitnessTheory", skel)
        self.assertIn("universe u v", skel)
        self.assertIn("section OrthogonalDecomposition", skel)
        self.assertIn("variable {α : Type u} [NormedAddCommGroup α] [InnerProductSpace ℝ α]", skel)
        self.assertIn("/-- Orthogonal witness projection theorem preserving norm bounds. -/", skel)
        self.assertIn("@[simp]", skel)

        # Full Unicode signatures preserved & tactic proofs collapsed to `:= by sorry`
        self.assertIn(
            "∀ (c : ℝ), ‖x + c • y‖ ^ 2 = ‖x‖ ^ 2 + (c ^ 2) * ‖y‖ ^ 2 := by sorry",
            skel,
        )
        self.assertIn("ω₁ = ω₂ := by sorry", skel)
        self.assertIn(
            "∃ (N : ℕ), ∀ k ≥ N, (1 : ℝ) / ((k + n + 1 : ℕ) : ℝ) < ε := by sorry",
            skel,
        )
        # Multi-line `def` collapsed to `:= ...`
        self.assertIn("noncomputable def chainEnergy (xs : List α) : ℝ := ...", skel)

        # Proof internals and non-doc comments stripped
        self.assertNotIn("rw [norm_add_sq_real]", skel)
        self.assertNotIn("real_inner_self_eq_norm_sq", skel)
        self.assertNotIn("fake_inside_comment", skel)
        self.assertNotIn("Internal scratch comment", skel)
        self.assertIn("end OrthogonalDecomposition", skel)
        self.assertIn("end WitnessTheory", skel)

    def test_lean4_preserves_structure_class_and_inductive_headers_and_fields(self) -> None:
        src = """/-- Graded differential complex. -/
structure CochainComplex (R : Type u) extends AddCommGroup R where
  /-- Degree map -/
  d : ℕ → R → R
  d_sq_zero : ∀ n x, d (n + 1) (d n x) = 0 := by
    intro n x
    simp
    ring
deriving Nonempty

class HarmonicSpace (X : Type u) where
  laplacian : X → X
  kernel_closed : IsClosed {x : X | laplacian x = x}

/-- Witness transition tree. -/
inductive WitnessStep (α : Type u) : ℕ → Type u where
  | base : α → WitnessStep α 0
  | next {k : ℕ} : WitnessStep α k → WitnessStep α (k + 1)
deriving Repr
"""
        skel = skeletonize_lean4(src)
        self.assertIn("structure CochainComplex (R : Type u) extends AddCommGroup R where", skel)
        self.assertIn("/-- Degree map -/", skel)
        self.assertIn("  d : ℕ → R → R", skel)
        self.assertIn("  d_sq_zero : ∀ n x, d (n + 1) (d n x) = 0 := by sorry", skel)
        self.assertNotIn("ring", skel)
        self.assertIn("deriving Nonempty", skel)

        self.assertIn("class HarmonicSpace (X : Type u) where", skel)
        self.assertIn("  laplacian : X → X", skel)
        self.assertIn("  kernel_closed : IsClosed {x : X | laplacian x = x}", skel)

        self.assertIn("inductive WitnessStep (α : Type u) : ℕ → Type u where", skel)
        self.assertIn("  | base : α → WitnessStep α 0", skel)
        self.assertIn("  | next {k : ℕ} : WitnessStep α k → WitnessStep α (k + 1)", skel)
        self.assertIn("deriving Repr", skel)

    def test_lean4_abbrev_opaque_axiom_and_multiline_term_proof(self) -> None:
        src = """abbrev Predicate (α : Type u) := α → Prop

axiom excluded_middle_witness (P : Prop) : P ∨ ¬P

opaque globalSeed : ℕ :=
  let a := 1024
  let b := 2048
  a * b + 1

theorem and_swap_term {P Q : Prop} (h : P ∧ Q) : Q ∧ P :=
  And.intro
    (And.right h)
    (And.left h)
"""
        skel = skeletonize_lean4(src)
        self.assertIn("abbrev Predicate (α : Type u) := α → Prop", skel)
        self.assertIn("axiom excluded_middle_witness (P : Prop) : P ∨ ¬P", skel)
        self.assertIn("opaque globalSeed : ℕ := ...", skel)
        self.assertIn("theorem and_swap_term {P Q : Prop} (h : P ∧ Q) : Q ∧ P := by sorry", skel)
        self.assertNotIn("And.right h", skel)

    def test_lean4_handles_default_binder_assign_and_let_inside_return_type(self) -> None:
        src = """def shiftBy (x : Nat) (offset : Nat := 1) : Nat := by
  exact x + offset

theorem succ_gt_self (n : ℕ) :
    let m := n + 1
    m > n := by
  dsimp
  omega
"""
        skel = skeletonize_lean4(src)
        self.assertIn("def shiftBy (x : Nat) (offset : Nat := 1) : Nat := by sorry", skel)
        self.assertIn("let m := n + 1\n    m > n := by sorry", skel)
        self.assertNotIn("omega", skel)

    def test_lean4_handles_identifier_primes_and_guillemets(self) -> None:
        src = """lemma mul_comm' {G : Type} [CommGroup G] (a' b' : G) :
    a' * b' = b' * a' := by
  simpa using mul_comm a' b'

theorem «spec.v1.sound» (x' : Nat) : x' = x' := by
  rfl
"""
        skel = skeletonize_lean4(src)
        self.assertIn(
            "lemma mul_comm' {G : Type} [CommGroup G] (a' b' : G) :\n    a' * b' = b' * a' := by sorry",
            skel,
        )
        self.assertIn("theorem «spec.v1.sound» (x' : Nat) : x' = x' := by sorry", skel)

    def test_lean4_handles_equation_arms_and_instance_where_blocks(self) -> None:
        src = """def fibFast : Nat → Nat
  | 0 => 0
  | 1 => 1
  | n + 2 => fibFast (n + 1) + fibFast n

instance instInhabitedNat : Inhabited Nat where
  default :=
    let zero := 0
    zero
"""
        skel = skeletonize_lean4(src)
        self.assertIn("def fibFast : Nat → Nat := ...", skel)
        self.assertNotIn("n + 2 =>", skel)
        self.assertIn("instance instInhabitedNat : Inhabited Nat := by sorry", skel)
        self.assertNotIn("let zero := 0", skel)

    def test_lean4_strips_nested_nondoc_comments_and_keeps_module_and_decl_docs(self) -> None:
        src = """/-! Module header doc. -/
/- outer comment
   /- deeply nested comment := by simp -/
   still comment -/
/-- Kept theorem docstring. -/
theorem unit_eq (u : Unit) : u = () := by
  cases u
  rfl
"""
        skel = skeletonize_lean4(src)
        self.assertIn("/-! Module header doc. -/", skel)
        self.assertIn("/-- Kept theorem docstring. -/", skel)
        self.assertNotIn("deeply nested comment", skel)
        self.assertIn("theorem unit_eq (u : Unit) : u = () := by sorry", skel)

    def test_lean4_indented_declarations_inside_namespace(self) -> None:
        src = """namespace Scoped
  theorem first_claim (n : Nat) : n + 0 = n := by
    induction n with
    | zero => rfl
    | succ k ih => simp [ih]

  theorem second_claim (n : Nat) : 0 + n = n := by
    simp
end Scoped
"""
        skel = skeletonize_lean4(src)
        self.assertIn("  theorem first_claim (n : Nat) : n + 0 = n := by sorry", skel)
        self.assertIn("  theorem second_claim (n : Nat) : 0 + n = n := by sorry", skel)
        self.assertNotIn("induction n with", skel)
        self.assertIn("end Scoped", skel)

    def test_lean4_indented_open_inside_tactic_body_is_collapsed(self) -> None:
        src = """theorem classical_choice_demo (P : Prop) : P ∨ ¬P := by
  open Classical in
  exact em P
"""
        skel = skeletonize_lean4(src)
        self.assertEqual(skel.strip(), "theorem classical_choice_demo (P : Prop) : P ∨ ¬P := by sorry")

    def test_lean4_redaction_option(self) -> None:
        aws_key = _dyn("AK", "IA", "9Z8Y" * 4)
        src = f'def endpointKey : String := "{aws_key}"\n'
        skel = skeletonize_lean4(src, redact=True)
        self.assertNotIn(aws_key, skel)
        self.assertIn("[REDACTED:AWS_KEY]", skel)


class ProtobufSkeletonizerTests(unittest.TestCase):
    def test_protobuf_preserves_syntax_package_import_service_rpc_and_enum(self) -> None:
        proto = """/*
 * Billing API Protocol Buffers definition
 * Verbose multi-line license & prose header that should be stripped.
 */
syntax = "proto3";

package acme.billing.v1;

import "google/protobuf/timestamp.proto";

option go_package = "github.com/acme/api/billing/v1;billingv1";
option (grpc.gateway.protoc_gen_openapiv2.options.openapiv2_swagger) = {
  info: {
    title: "Acme Billing Service"
    version: "1.0"
  }
};

enum InvoiceStatus {
  option allow_alias = true;
  INVOICE_STATUS_UNSPECIFIED = 0;
  INVOICE_STATUS_OPEN = 1 [(acme.audit) = true];
  INVOICE_STATUS_PAID = 2;
}

service BillingService {
  // Creates a new invoice
  rpc CreateInvoice ( CreateInvoiceRequest ) returns ( Invoice ) {
    option (google.api.http) = {
      post: "/v1/invoices"
      body: "*"
    };
  }
  rpc StreamEvents (StreamEventsRequest) returns (stream BillingEvent);
}
"""
        skel = skeletonize_protobuf(proto)
        self.assertIn('syntax = "proto3";', skel)
        self.assertIn("package acme.billing.v1;", skel)
        self.assertIn('import "google/protobuf/timestamp.proto";', skel)
        self.assertNotIn("Verbose multi-line license", skel)
        self.assertNotIn("openapiv2_swagger", skel)

        self.assertIn("enum InvoiceStatus {", skel)
        self.assertIn("  INVOICE_STATUS_OPEN = 1;", skel)
        self.assertNotIn("acme.audit", skel)

        self.assertIn("service BillingService {", skel)
        self.assertIn("  rpc CreateInvoice(CreateInvoiceRequest) returns (Invoice);", skel)
        self.assertIn("  rpc StreamEvents(StreamEventsRequest) returns (stream BillingEvent);", skel)
        self.assertNotIn("google.api.http", skel)

    def test_protobuf_caps_messages_over_12_fields_and_strips_custom_field_options(self) -> None:
        field_lines = [
            f'  string field_{i} = {i} [(validate.rules).string.min_len = 1, json_name = "f{i}"];'
            for i in range(1, 19)
        ]
        proto = "\n".join(
            [
                'syntax = "proto3";',
                "message WideCustomerRecord {",
                '  reserved 100, 101, "legacy_token";',
                *field_lines,
                "}",
            ]
        )
        skel = skeletonize_protobuf(proto)
        self.assertIn("message WideCustomerRecord {", skel)
        self.assertIn("  string field_1 = 1;", skel)
        self.assertIn("  string field_12 = 12;", skel)
        self.assertNotIn("field_13", skel)
        self.assertNotIn("validate.rules", skel)
        self.assertIn("  // ... (+6 more fields)", skel)

    def test_protobuf_nested_messages_enums_oneof_and_map_fields(self) -> None:
        proto = """syntax = "proto3";
message Envelope {
  map<string, string> labels = 1 [(custom.tag) = "meta"];
  oneof payload {
    bytes raw_bytes = 2 [(custom.opt) = true];
    string text_body = 3;
  }
  enum Priority {
    PRIORITY_LOW = 0;
    PRIORITY_HIGH = 1;
  }
  message Header {
    string trace_id = 1;
  }
}
"""
        skel = skeletonize_protobuf(proto)
        self.assertIn("  map<string, string> labels = 1;", skel)
        self.assertIn("  oneof payload { bytes raw_bytes = 2; string text_body = 3; }", skel)
        self.assertIn("  enum Priority {", skel)
        self.assertIn("  message Header {", skel)
        self.assertIn("    string trace_id = 1;", skel)

    def test_protobuf_caps_wide_enums_over_12_values(self) -> None:
        vals = [f"  CODE_{i} = {i};" for i in range(16)]
        proto = "enum ErrorCode {\n" + "\n".join(vals) + "\n}\n"
        skel = skeletonize_protobuf(proto)
        self.assertIn("  CODE_0 = 0;", skel)
        self.assertIn("  CODE_11 = 11;", skel)
        self.assertNotIn("CODE_12", skel)
        self.assertIn("  // ... (+4 more values)", skel)

    def test_protobuf_preserves_double_slash_inside_string_literals(self) -> None:
        proto = 'syntax = "proto3";\nimport "https://schemas.example/v1//core.proto";\n'
        skel = skeletonize_protobuf(proto)
        self.assertIn('import "https://schemas.example/v1//core.proto";', skel)

    def test_protobuf_compression_via_special_dispatcher(self) -> None:
        fields = "\n".join(
            f'  /* Detailed prose doc for attribute {i} in customer profile */\n'
            f'  string attr_{i} = {i} [(google.api.field_behavior) = OPTIONAL];'
            for i in range(1, 25)
        )
        proto = f'syntax = "proto3";\npackage demo;\nmessage Profile {{\n{fields}\n}}\n'
        res = skeletonize_special(proto, file_path="api/profile.proto")
        self.assertTrue(res.supported)
        self.assertEqual(res.format_name, "Protobuf")
        self.assertGreater(res.compression_ratio, 0.65)


class GraphQLSkeletonizerTests(unittest.TestCase):
    def test_graphql_preserves_core_constructs_and_strips_triple_quoted_prose(self) -> None:
        gql = '''"""
Root schema documentation with multi-paragraph architectural notes
explaining pagination cursors, authentication scopes, and rate limits.
"""
scalar DateTime

"""Supported user roles across workspaces."""
enum Role {
  """Workspace administrator"""
  ADMIN
  MEMBER
  VIEWER
}

union SearchHit = User | Repository | Issue

interface Node {
  """Globally unique opaque identifier."""
  id: ID!
}

type Query {
  """Fetch a single node by global ID."""
  node(
    """Base64 global Relay identifier"""
    id: ID!
  ): Node
  search(query: String!, first: Int = 20): [SearchHit!]!
}

type Mutation {
  updateRole(userId: ID!, role: Role = MEMBER): User!
}

type Subscription {
  issueUpdated(repoId: ID!): Issue!
}
'''
        skel = skeletonize_graphql(gql)
        self.assertNotIn('"""', skel)
        self.assertNotIn("multi-paragraph architectural notes", skel)
        self.assertIn("scalar DateTime", skel)
        self.assertIn("enum Role {\n  ADMIN\n  MEMBER\n  VIEWER\n}", skel)
        self.assertIn("union SearchHit = User | Repository | Issue", skel)
        self.assertIn("interface Node {\n  id: ID!\n}", skel)
        self.assertIn("type Query {", skel)
        self.assertIn("  node(id: ID!): Node", skel)
        self.assertIn("  search(query: String!, first: Int = 20): [SearchHit!]!", skel)
        self.assertIn("type Mutation {", skel)
        self.assertIn("type Subscription {", skel)

    def test_graphql_caps_wide_object_and_input_types_over_12_fields(self) -> None:
        obj_fields = "\n".join(
            f'  """Detailed field description for prop_{i}"""\n  prop_{i}: String!'
            for i in range(1, 19)
        )
        inp_fields = "\n".join(f"  input_{i}: Int = {i}" for i in range(1, 16))
        gql = (
            f"type EnterpriseAccount implements Node {{\n{obj_fields}\n}}\n\n"
            f"input EnterpriseFilterInput {{\n{inp_fields}\n}}\n"
        )
        res = skeletonize_special(gql, file_path="schema.graphql")
        self.assertTrue(res.supported)
        self.assertEqual(res.format_name, "GraphQL")
        self.assertGreater(res.compression_ratio, 0.60)

        skel = res.content
        self.assertIn("type EnterpriseAccount implements Node {", skel)
        self.assertIn("  prop_1: String!", skel)
        self.assertIn("  prop_12: String!", skel)
        self.assertNotIn("prop_13", skel)
        self.assertIn("  # ... (+6 more fields)", skel)

        self.assertIn("input EnterpriseFilterInput {", skel)
        self.assertIn("  input_12: Int = 12", skel)
        self.assertNotIn("input_13", skel)
        self.assertIn("  # ... (+3 more fields)", skel)

    def test_graphql_preserves_short_default_string_values_while_stripping_descriptions(self) -> None:
        gql = '''"Legacy single-line type description"
input SearchOptions {
  "Legacy single-line field description"
  sortOrder: String = "DESC"
  channels: [String!] = ["web", "api"]
}
'''
        skel = skeletonize_graphql(gql)
        self.assertNotIn("Legacy single-line", skel)
        self.assertIn('  sortOrder: String = "DESC"', skel)
        self.assertIn('  channels: [String!] = ["web", "api"]', skel)

    def test_graphql_handles_extend_types_and_directive_definitions(self) -> None:
        gql = """directive @auth(requires: Role = ADMIN) on OBJECT | FIELD_DEFINITION

extend type Query {
  viewer: User @auth(requires: MEMBER)
}
"""
        skel = skeletonize_graphql(gql)
        self.assertIn("directive @auth(requires: Role = ADMIN) on OBJECT | FIELD_DEFINITION", skel)
        self.assertIn("extend type Query {\n  viewer: User @auth(requires: MEMBER)\n}", skel)

    def test_graphql_caps_wide_enums_over_12_values(self) -> None:
        values = "\n".join(f"  COUNTRY_{i}" for i in range(17))
        gql = f"enum CountryCode {{\n{values}\n}}\n"
        skel = skeletonize_graphql(gql)
        self.assertIn("  COUNTRY_0", skel)
        self.assertIn("  COUNTRY_11", skel)
        self.assertNotIn("COUNTRY_12", skel)
        self.assertIn("  # ... (+5 more values)", skel)

    def test_graphql_gql_extension_supported(self) -> None:
        self.assertTrue(supports_special_skeleton("api/queries.gql"))
        self.assertEqual(detect_special_format("api/queries.gql"), "GraphQL")


class UnifiedSpecialDispatcherTests(unittest.TestCase):
    def test_supports_special_skeleton_languages_aliases_and_paths(self) -> None:
        self.assertEqual(
            SPECIAL_SKELETON_LANGUAGES,
            frozenset({"Jupyter", "Lean", "Protobuf", "GraphQL"}),
        )
        for valid in (
            "Jupyter",
            "jupyter notebook",
            "ipynb",
            "notebooks/demo.ipynb",
            "Lean",
            "Lean 4",
            "lean4",
            "Mathlib/Algebra/Group.lean",
            "Protobuf",
            "proto3",
            "rpc/service.proto",
            "GraphQL",
            "gql",
            "api/schema.graphql",
            "api/schema.gql",
        ):
            with self.subTest(valid=valid):
                self.assertTrue(supports_special_skeleton(valid))

        for invalid in ("Python", "TypeScript", "Rust", "JSON", "src/main.py", ""):
            with self.subTest(invalid=invalid):
                self.assertFalse(supports_special_skeleton(invalid))

    def test_skeletonize_special_dispatches_all_four_formats_with_metrics(self) -> None:
        secret = _dyn("sk", "-ant-api03-", "PqRsTuVw" * 4)
        cases = [
            ("demo.ipynb", _build_rich_notebook_json(secret, png_bytes=20_480), "Jupyter"),
            ("Theorem.lean", _SAMPLE_LEAN4_FILE, "Lean"),
            (
                "service.proto",
                'syntax = "proto3";\n/* long doc */\n'
                + "message M {\n"
                + "\n".join(f"  int64 f_{i} = {i} [(x) = 1];" for i in range(1, 20))
                + "\n}\n",
                "Protobuf",
            ),
            (
                "schema.graphql",
                '"""Long schema description"""\ntype T {\n'
                + "\n".join(f'  """Field {i} doc"""\n  f_{i}: String' for i in range(1, 20))
                + "\n}\n",
                "GraphQL",
            ),
        ]
        for path, content, expected_fmt in cases:
            with self.subTest(path=path):
                res = skeletonize_special(content, file_path=path, skeleton_code=True)
                self.assertTrue(res.supported)
                self.assertEqual(res.format_name, expected_fmt)
                self.assertGreater(res.original_tokens, res.skeleton_tokens)
                self.assertEqual(res.saved_tokens, res.original_tokens - res.skeleton_tokens)
                self.assertGreater(res.compression_ratio, 0.45)

    def test_skeletonize_special_unsupported_and_empty_inputs(self) -> None:
        unsupported = skeletonize_special("def f():\n    return 1\n", file_path="app.py")
        self.assertFalse(unsupported.supported)
        self.assertEqual(unsupported.saved_tokens, 0)
        self.assertEqual(unsupported.compression_ratio, 0.0)

        empty = skeletonize_special("   \n", file_path="Empty.lean")
        self.assertFalse(empty.supported)
        self.assertEqual(empty.saved_tokens, 0)

    def test_skeletonize_special_safe_vs_strict_mode_on_bomb_and_malformed_ipynb(self) -> None:
        deep_bomb = ("[" * 5000) + "0" + ("]" * 5000)

        # Safe default mode returns a compact 1-line sentinel instead of crashing repo scans
        safe_res = skeletonize_special(deep_bomb, file_path="bomb.ipynb", strict=False)
        self.assertTrue(safe_res.supported)
        self.assertIn("# [notebook omitted: JSON max_depth exceeded", safe_res.content)
        self.assertLess(safe_res.skeleton_tokens, estimate_tokens(deep_bomb))

        # Strict mode propagates JsonLimitExceededError
        with self.assertRaises(JsonLimitExceededError):
            skeletonize_special(deep_bomb, file_path="bomb.ipynb", strict=True)

        # Malformed JSON returns supported=False in safe mode and raises in strict mode
        malformed_res = skeletonize_special("{broken", file_path="broken.ipynb", strict=False)
        self.assertFalse(malformed_res.supported)
        with self.assertRaises(JsonLimitExceededError):
            skeletonize_special("{broken", file_path="broken.ipynb", strict=True)

    def test_special_skeleton_result_zero_token_properties(self) -> None:
        zero_res = SpecialSkeletonResult(
            content="",
            format_name="Lean",
            supported=False,
            original_tokens=0,
            skeleton_tokens=0,
        )
        self.assertEqual(zero_res.saved_tokens, 0)
        self.assertEqual(zero_res.compression_ratio, 0.0)


if __name__ == "__main__":
    unittest.main()
