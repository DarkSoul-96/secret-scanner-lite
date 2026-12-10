"""Tests for secret_scanner_lite.

Fake credentials below are assembled by concatenation on purpose: the test
file itself must not contain literal token-shaped strings, or this very
scanner (and GitHub's secret scanning) would flag the repository.
"""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import secret_scanner_lite as scanner  # noqa: E402

FAKE_AWS_KEY = "AKIA" + "1234567890ABCDEF"
FAKE_GITHUB_TOKEN = "ghp_" + "A1b2C3d4" * 5
FAKE_PASSWORD = "hunter2-" + "correct-horse"
FAKE_GENERIC_VALUE = "s3cr3t-" + "value-123456"


class ScanLineTests(unittest.TestCase):
    def test_detects_aws_access_key(self):
        self.assertIn("aws-access-key-id", scanner.scan_line(f"key = {FAKE_AWS_KEY}"))

    def test_detects_github_token(self):
        self.assertIn("github-token", scanner.scan_line(f"token: {FAKE_GITHUB_TOKEN}"))

    def test_detects_private_key_block(self):
        header = "-----BEGIN " + "PRIVATE KEY-----"
        self.assertIn("private-key-block", scanner.scan_line(header))

    def test_detects_generic_assignment(self):
        line = 'api_key = "' + FAKE_GENERIC_VALUE + '"'
        self.assertIn("generic-secret-assignment", scanner.scan_line(line))

    def test_detects_password_assignment(self):
        line = "password = '" + FAKE_PASSWORD + "'"
        self.assertIn("generic-secret-assignment", scanner.scan_line(line))

    def test_detects_url_with_password(self):
        url = "postgres://dbuser:" + FAKE_PASSWORD + "@db.internal:5432/app"
        self.assertIn("url-with-password", scanner.scan_line(url))

    def test_ignores_placeholder_values(self):
        self.assertEqual(scanner.scan_line('api_key = "your-api-key-here"'), [])
        self.assertEqual(scanner.scan_line('password = "changeme-please"'), [])
        self.assertEqual(scanner.scan_line('secret = "example-secret-value"'), [])

    def test_ignores_environment_lookups(self):
        line = 'api_key = os.environ["API_KEY"]'
        self.assertNotIn("generic-secret-assignment", scanner.scan_line(line))

    def test_ignores_ordinary_code(self):
        self.assertEqual(scanner.scan_line("total = price * quantity"), [])
        self.assertEqual(scanner.scan_line("def greet(name): return name"), [])


class ScanFolderTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, relative, content):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def test_finds_secret_with_file_and_line(self):
        self.write("app/config.py", "DEBUG = True\n" + 'api_key = "' + FAKE_GENERIC_VALUE + '"\n')
        findings = scanner.scan(self.root)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].path, "app/config.py")
        self.assertEqual(findings[0].line, 2)

    def test_clean_folder_has_no_findings(self):
        self.write("main.py", "print('hello world')\n")
        self.assertEqual(scanner.scan(self.root), [])

    def test_skips_git_directory(self):
        self.write(".git/config", FAKE_AWS_KEY + "\n")
        self.assertEqual(scanner.scan(self.root), [])

    def test_skips_binary_files(self):
        path = self.root / "blob.bin"
        path.write_bytes(b"\x00\x01" + FAKE_AWS_KEY.encode() + b"\x00")
        self.assertEqual(scanner.scan(self.root), [])

    def test_exclude_option_skips_named_file(self):
        self.write("fixture.txt", FAKE_AWS_KEY + "\n")
        self.assertEqual(scanner.scan(self.root, extra_excludes=["fixture.txt"]), [])

    def test_scan_is_read_only(self):
        path = self.write("config.py", 'api_key = "' + FAKE_GENERIC_VALUE + '"\n')
        before = path.read_bytes()
        scanner.scan(self.root)
        self.assertEqual(path.read_bytes(), before)


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = scanner.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_exit_1_and_secret_is_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "leak.txt").write_text(FAKE_AWS_KEY + "\n", encoding="utf-8")
            code, out, _ = self.run_cli([tmp])
        self.assertEqual(code, 1)
        self.assertIn("leak.txt:1:", out)
        self.assertIn(scanner.REDACTED, out)
        self.assertNotIn(FAKE_AWS_KEY, out)

    def test_exit_0_when_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "ok.txt").write_text("nothing to see here\n", encoding="utf-8")
            code, out, _ = self.run_cli([tmp])
        self.assertEqual(code, 0)
        self.assertEqual(out, "")

    def test_exit_2_for_missing_path(self):
        code, _, err = self.run_cli(["/definitely/not/a/real/path/xyz"])
        self.assertEqual(code, 2)
        self.assertIn("does not exist", err)

    def test_json_output_is_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "leak.txt").write_text(FAKE_GITHUB_TOKEN + "\n", encoding="utf-8")
            code, out, _ = self.run_cli(["--json", tmp])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data[0]["rule"], "github-token")
        self.assertEqual(data[0]["line"], 1)
        self.assertNotIn(FAKE_GITHUB_TOKEN, out)


if __name__ == "__main__":
    unittest.main()
