"""Tests for heuristic BPE token estimation and repository profiling."""

from __future__ import annotations

import unittest
from pathlib import Path

from ctxpack.scanner import ScannedFile
from ctxpack.tokenizer import estimate_file_tokens, estimate_tokens, profile_files


class TokenizerTests(unittest.TestCase):
    def test_empty_and_minimal_inputs(self) -> None:
        self.assertEqual(estimate_tokens(""), 0)
        self.assertEqual(estimate_tokens("", is_code=False), 0)
        self.assertGreaterEqual(estimate_tokens("x"), 1)

    def test_code_vs_prose_calibration(self) -> None:
        prose = (
            "The context packer reads source files across the repository and "
            "allocates space within a strict token budget for language models."
        )
        # Equal byte length dense code string with punctuation, operators, and identifiers
        code = (
            "def fit(xs:list[Entry],cap:int)->dict[str,int]:\n"
            "    return {x.id:(x.cost//2) for x in xs if x.cost<=cap and x.ok!=False}#"
        )
        code = code[: len(prose)]
        prose_trimmed = prose[: len(code)]

        code_tokens = estimate_tokens(code, is_code=True)
        prose_tokens = estimate_tokens(prose_trimmed, is_code=False)
        self.assertGreater(code_tokens, prose_tokens)

    def test_identifier_subword_splitting(self) -> None:
        short_id = estimate_tokens("count = 1", is_code=True)
        compound_snake = estimate_tokens(
            "calculate_optimal_repository_token_budget = 1", is_code=True
        )
        compound_pascal = estimate_tokens(
            "SlidingWindowRateLimiterConfiguration = 1", is_code=True
        )
        self.assertGreater(compound_snake, short_id + 2)
        self.assertGreater(compound_pascal, short_id + 2)

    def test_estimate_file_tokens_dispatches_by_language(self) -> None:
        sample = "alpha beta gamma delta epsilon zeta eta theta iota kappa"
        py_tok = estimate_file_tokens("module.py", sample)
        md_tok = estimate_file_tokens("README.md", sample)
        self.assertGreaterEqual(py_tok, md_tok)

    def test_profile_files_aggregation_and_shares(self) -> None:
        files = [
            ScannedFile(
                path=Path("README.md"),
                rel_path="README.md",
                language="Markdown",
                content="# Overview\n\nSimple documentation block.\n",
                size_bytes=40,
                mtime=100.0,
                line_count=3,
            ),
            ScannedFile(
                path=Path("src/a.py"),
                rel_path="src/a.py",
                language="Python",
                content="def alpha(x: int) -> int:\n    return x * 2\n",
                size_bytes=43,
                mtime=105.0,
                line_count=2,
            ),
            ScannedFile(
                path=Path("src/b.py"),
                rel_path="src/b.py",
                language="Python",
                content="def beta(x: int, y: int) -> int:\n    return (x + y) * 3\n",
                size_bytes=56,
                mtime=110.0,
                line_count=2,
            ),
        ]

        prof = profile_files(files)
        self.assertEqual(prof.total_files, 3)
        self.assertEqual(prof.total_lines, 7)
        self.assertEqual(prof.total_bytes, 139)
        self.assertEqual(prof.total_tokens, sum(f.tokens for f in prof.per_file))

        dir_names = [g.name for g in prof.per_directory]
        self.assertEqual(dir_names[0], "src")
        self.assertIn(".", dir_names)

        lang_map = {g.name: g for g in prof.per_language}
        self.assertEqual(lang_map["Python"].file_count, 2)
        self.assertEqual(lang_map["Markdown"].file_count, 1)

        total_share = sum(g.share for g in prof.per_language)
        self.assertAlmostEqual(total_share, 1.0, places=5)


if __name__ == "__main__":
    unittest.main()
