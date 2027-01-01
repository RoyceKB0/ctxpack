"""Tests for secret scanning and redaction (all test secrets assembled dynamically)."""

from __future__ import annotations

import unittest
from pathlib import Path

from ctxpack.redactor import audit_files_for_secrets, redact_secrets, scan_secrets
from ctxpack.scanner import scan_repository


def _dyn(*parts: str) -> str:
    """Join dynamic token fragments at runtime so no static secret literals exist in source."""
    return "".join(parts)


class RedactorTests(unittest.TestCase):
    def test_aws_access_key_redaction(self) -> None:
        aws_akia = _dyn("AK", "IA", "7X9Q" * 4)
        aws_asia = _dyn("AS", "IA", "3M8K" * 4)
        src = f'aws_id = "{aws_akia}"\ntemp_id = "{aws_asia}"\n'

        res = redact_secrets(src, file_path="config.py")
        self.assertEqual(res.total_count, 2)
        self.assertEqual(res.counts_by_kind, {"AWS_KEY": 2})
        self.assertNotIn(aws_akia, res.text)
        self.assertNotIn(aws_asia, res.text)
        self.assertEqual(res.text.count("[REDACTED:AWS_KEY]"), 2)

    def test_github_classic_and_fine_grained_pat_redaction(self) -> None:
        classic = _dyn("gh", "p_", "aB3dE5" * 6)
        fine_grained = _dyn("github", "_pat_", "Z9y8X7w6" * 4)
        src = f"TOKEN_A={classic}\nTOKEN_B={fine_grained}\n"

        res = redact_secrets(src, file_path=".env")
        self.assertEqual(res.total_count, 2)
        self.assertEqual(res.counts_by_kind, {"GITHUB_TOKEN": 2})
        self.assertNotIn(classic, res.text)
        self.assertNotIn(fine_grained, res.text)
        self.assertIn("TOKEN_A=[REDACTED:GITHUB_TOKEN]", res.text)
        self.assertIn("TOKEN_B=[REDACTED:GITHUB_TOKEN]", res.text)

    def test_openai_anthropic_and_google_api_keys(self) -> None:
        openai_tok = _dyn("sk", "-proj-", "Lm4Np6Qr" * 4)
        anthropic_tok = _dyn("sk", "-ant-api03-", "Vw2Xy4Za" * 4)
        google_tok = _dyn("AI", "za", "9B8c7D6e5F4g3H2i1J0k", "L1m2N3o4P5q6R7s")

        src = (
            f"openai = '{openai_tok}'\n"
            f"claude = '{anthropic_tok}'\n"
            f"gemini = '{google_tok}'\n"
        )
        res = redact_secrets(src, file_path="keys.py")
        self.assertEqual(res.total_count, 3)
        self.assertEqual(res.counts_by_kind.get("OPENAI_KEY"), 1)
        self.assertEqual(res.counts_by_kind.get("ANTHROPIC_KEY"), 1)
        self.assertEqual(res.counts_by_kind.get("GOOGLE_API_KEY"), 1)
        self.assertIn("[REDACTED:OPENAI_KEY]", res.text)
        self.assertIn("[REDACTED:ANTHROPIC_KEY]", res.text)
        self.assertIn("[REDACTED:GOOGLE_API_KEY]", res.text)

    def test_slack_token_and_webhook_redaction(self) -> None:
        slack_bot = _dyn("xox", "b-", "123456789012", "-", "AbCdEf12" * 3)
        slack_hook = _dyn(
            "https://hooks.",
            "slack.com/services/",
            "T123456789/",
            "B987654321/",
            "a1B2c3D4e5F6g7H8i9J0k1L2",
        )
        src = f"BOT={slack_bot}\nHOOK={slack_hook}\n"
        res = redact_secrets(src, file_path="notify.cfg")
        self.assertEqual(res.total_count, 2)
        self.assertEqual(res.counts_by_kind, {"SLACK_TOKEN": 2})
        self.assertEqual(res.text.count("[REDACTED:SLACK_TOKEN]"), 2)

    def test_pem_private_key_multiline_redaction(self) -> None:
        header = _dyn("-----BEGIN ", "RSA PRIVATE KEY-----")
        footer = _dyn("-----END ", "RSA PRIVATE KEY-----")
        body = "\n".join(["MIIEowIBAAKCAQEA7V1x" * 3] * 4)
        pem = f"{header}\n{body}\n{footer}"
        src = f"# Key file\n{pem}\n# End\n"

        res = redact_secrets(src, file_path="cert.pem")
        self.assertEqual(res.total_count, 1)
        self.assertEqual(res.counts_by_kind, {"PRIVATE_KEY": 1})
        self.assertIn("[REDACTED:PRIVATE_KEY]", res.text)
        self.assertNotIn("MIIEowIBAAKCAQEA7V1x", res.text)

    def test_jwt_bearer_token_redaction(self) -> None:
        jwt = ".".join(
            [
                _dyn("eyJ", "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"),
                _dyn("eyJ", "zdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ"),
                _dyn("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV", "_adQssw5c"),
            ]
        )
        src = f'headers = {{"Authorization": "Bearer {jwt}"}}\n'
        res = redact_secrets(src, file_path="client.py")
        self.assertEqual(res.total_count, 1)
        self.assertIn("Bearer [REDACTED:JWT]", res.text)
        self.assertNotIn("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV", res.text)

    def test_dotenv_secret_assignments_preserve_safe_entries(self) -> None:
        db_pw = _dyn("Pr0d!Db#", "99887766_Secure")
        stripe_sec = _dyn("whsec_", "9f8a7b6c5d4e3f2a1b0c9d8e")
        dotenv_src = (
            "PORT=8080\n"
            "DEBUG=false\n"
            f'DATABASE_PASSWORD="{db_pw}"\n'
            f"STRIPE_CLIENT_SECRET={stripe_sec}\n"
            "API_KEY=${RUNTIME_INJECTED_KEY}\n"
            "ADMIN_PASSWORD=changeme\n"
        )

        res = redact_secrets(dotenv_src, file_path=".env")
        self.assertEqual(res.total_count, 2)
        self.assertEqual(res.counts_by_kind, {"ENV_SECRET": 2})
        self.assertIn('DATABASE_PASSWORD="[REDACTED:ENV_SECRET]"', res.text)
        self.assertIn("STRIPE_CLIENT_SECRET=[REDACTED:ENV_SECRET]", res.text)
        self.assertIn("PORT=8080", res.text)
        self.assertIn("API_KEY=${RUNTIME_INJECTED_KEY}", res.text)
        self.assertIn("ADMIN_PASSWORD=changeme", res.text)

    def test_line_and_column_audit_accuracy_and_masked_preview(self) -> None:
        pat = _dyn("gh", "p_", "Xy9Za8Bc" * 5)
        src = f"line_one = 1\nline_two = 2\n   secret = '{pat}'\n"
        matches = scan_secrets(src, file_path="src/auth.py")
        self.assertEqual(len(matches), 1)
        m = matches[0]
        self.assertEqual(m.kind, "GITHUB_TOKEN")
        self.assertEqual(m.file_path, "src/auth.py")
        self.assertEqual(m.line, 3)
        self.assertEqual(m.column, 14)
        self.assertNotIn(pat, m.masked_preview)

    def test_zero_false_positives_on_own_repository(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        files = scan_repository(repo_root)
        findings = audit_files_for_secrets(files)
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
