#!/usr/bin/env python3
"""Tests for LazySeeker.

All sample secrets in this file are clearly fake placeholders
(e.g. sk_test_FAKE_...) — never real credentials.
"""

import io
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import lazyseeker

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "samples")


def run_cli(args, stdin_data=None):
    """Run the CLI in-process, capturing stdout/stderr and the exit code."""
    old_out, old_err, old_in = sys.stdout, sys.stderr, sys.stdin
    sys.stdout = io.StringIO()
    sys.stderr = io.StringIO()
    if stdin_data is not None:
        sys.stdin = io.StringIO(stdin_data)
    try:
        code = lazyseeker.main(args)
        return code, sys.stdout.getvalue(), sys.stderr.getvalue()
    finally:
        sys.stdout, sys.stderr, sys.stdin = old_out, old_err, old_in


def detector_ids(line):
    return {f["id"] for f in lazyseeker.scan_line(line)}


class DetectorTests(unittest.TestCase):
    # SQL injection
    def test_sqli_true_positive_fstring(self):
        self.assertIn(
            "SQLI",
            detector_ids(
                'cursor.execute(f"SELECT * FROM users WHERE id = \'{user_id}\'")'
            ),
        )

    def test_sqli_true_positive_concat(self):
        self.assertIn(
            "SQLI",
            detector_ids('cursor.execute("SELECT * FROM users WHERE id = \'" + user_id)'),
        )

    def test_sqli_true_negative_parameterised(self):
        self.assertNotIn(
            "SQLI",
            detector_ids('cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))'),
        )

    # XSS
    def test_xss_true_positive_innerhtml(self):
        self.assertIn("XSS", detector_ids("el.innerHTML = user_input"))

    def test_xss_true_positive_fstring_html(self):
        self.assertIn("XSS", detector_ids('return f"<p>Hello {name}</p>"'))

    def test_xss_true_negative_escaped(self):
        self.assertNotIn(
            "XSS", detector_ids('return "<p>Hello " + escape(name) + "</p>"')
        )

    # Hardcoded secrets
    def test_secret_true_positive_api_key(self):
        self.assertIn(
            "SECRET", detector_ids('api_key = "sk_test_FAKE_1234567890abcdef"')
        )

    def test_secret_true_positive_password(self):
        self.assertIn(
            "SECRET", detector_ids('password = "hunter2_FAKE_password"')
        )

    def test_secret_true_negative_env_var(self):
        self.assertNotIn(
            "SECRET", detector_ids('api_key = os.environ.get("API_KEY")')
        )

    # Path traversal
    def test_path_true_positive_concat(self):
        self.assertIn("PATH", detector_ids('open("/data/" + filename)'))

    def test_path_true_positive_dotdot(self):
        self.assertIn("PATH", detector_ids('open("../" + filename)'))

    def test_path_true_negative_fixed_path(self):
        self.assertNotIn("PATH", detector_ids('open("/data/report.txt")'))

    # Insecure deserialization
    def test_deser_true_positive_pickle(self):
        self.assertIn("DESER", detector_ids("pickle.loads(data)"))

    def test_deser_true_positive_yaml_load(self):
        self.assertIn("DESER", detector_ids("yaml.load(data)"))

    def test_deser_true_negative_safe_load(self):
        self.assertNotIn("DESER", detector_ids("yaml.safe_load(data)"))

    def test_deser_true_negative_safe_loader(self):
        self.assertNotIn(
            "DESER", detector_ids("yaml.load(data, Loader=yaml.SafeLoader)")
        )

    # Weak crypto
    def test_crypto_true_positive_md5(self):
        self.assertIn("CRYPTO", detector_ids("hashlib.md5(password.encode())"))

    def test_crypto_true_positive_sha1(self):
        self.assertIn("CRYPTO", detector_ids("hashlib.sha1(data).hexdigest()"))

    def test_crypto_true_negative_sha256(self):
        self.assertNotIn(
            "CRYPTO", detector_ids("hashlib.sha256(password.encode()).hexdigest()")
        )

    # SSRF
    def test_ssrf_true_positive_requests(self):
        self.assertIn("SSRF", detector_ids("requests.get(url).text"))

    def test_ssrf_true_positive_urlopen(self):
        self.assertIn("SSRF", detector_ids("urllib.request.urlopen(url)"))

    def test_ssrf_true_negative_literal_url(self):
        self.assertNotIn(
            "SSRF", detector_ids('requests.get("https://example.com/api")')
        )

    # Command injection
    def test_cmdi_true_positive_os_system(self):
        self.assertIn("CMDI", detector_ids('os.system("ls " + user_input)'))

    def test_cmdi_true_positive_shell_true(self):
        self.assertIn(
            "CMDI", detector_ids("subprocess.run(cmd, shell=True)")
        )

    def test_cmdi_true_negative_list_no_shell(self):
        self.assertNotIn(
            "CMDI", detector_ids('subprocess.run(["ls", filename], shell=False)')
        )

    # Missing auth (structural detector, exercised through review)
    def test_noauth_true_positive(self):
        diff = (
            "diff --git a/app.py b/app.py\n"
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -1,1 +1,4 @@\n"
            " import os\n"
            '+@app.route("/secret")\n'
            "+def secret():\n"
            '+    return "top secret"\n'
        )
        findings = lazyseeker.review_hunks(lazyseeker.parse_diff(diff))
        self.assertTrue(any(f["id"] == "NOAUTH" for f in findings))

    def test_noauth_true_negative_with_decorator(self):
        diff = (
            "diff --git a/app.py b/app.py\n"
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -1,1 +1,5 @@\n"
            " import os\n"
            '+@app.route("/secret")\n'
            "+@login_required\n"
            "+def secret():\n"
            '+    return "top secret"\n'
        )
        findings = lazyseeker.review_hunks(lazyseeker.parse_diff(diff))
        self.assertFalse(any(f["id"] == "NOAUTH" for f in findings))

    def test_finding_has_plain_english_explanation(self):
        findings = lazyseeker.scan_line("pickle.loads(data)")
        self.assertEqual(len(findings), 1)
        self.assertIn("attacker", findings[0]["explanation"].lower())
        self.assertTrue(findings[0]["fix"])


class DiffParsingTests(unittest.TestCase):
    def test_parse_added_and_removed_lines(self):
        diff = (
            "diff --git a/a.py b/a.py\n"
            "--- a/a.py\n"
            "+++ b/a.py\n"
            "@@ -1,2 +1,3 @@\n"
            " keep\n"
            "-old_line()\n"
            "+new_line()\n"
            "+another_line()\n"
        )
        hunks = lazyseeker.parse_diff(diff)
        self.assertEqual(len(hunks), 1)
        self.assertEqual(hunks[0]["file"], "a.py")
        kinds = [k for _, k, _ in hunks[0]["lines"]]
        self.assertEqual(kinds, ["ctx", "del", "add", "add"])
        # Added lines carry correct new-file line numbers.
        added = [(n, t) for n, k, t in hunks[0]["lines"] if k == "add"]
        self.assertEqual(added, [(2, "new_line()"), (3, "another_line()")])

    def test_parse_multiple_files(self):
        diff = (
            "diff --git a/a.py b/a.py\n"
            "--- a/a.py\n"
            "+++ b/a.py\n"
            "@@ -1,1 +1,2 @@\n"
            " x = 1\n"
            "+y = 2\n"
            "diff --git a/b.py b/b.py\n"
            "--- a/b.py\n"
            "+++ b/b.py\n"
            "@@ -1,1 +1,2 @@\n"
            " x = 1\n"
            "+z = 3\n"
        )
        hunks = lazyseeker.parse_diff(diff)
        self.assertEqual([h["file"] for h in hunks], ["a.py", "b.py"])

    def test_review_ignores_removed_lines(self):
        diff = (
            "diff --git a/a.py b/a.py\n"
            "--- a/a.py\n"
            "+++ b/a.py\n"
            "@@ -1,2 +1,1 @@\n"
            '-api_key = "sk_test_FAKE_1234567890abcdef"\n'
            " x = 1\n"
        )
        findings = lazyseeker.review_hunks(lazyseeker.parse_diff(diff))
        self.assertEqual(findings, [])

    def test_review_reports_file_and_line(self):
        diff = (
            "diff --git a/a.py b/a.py\n"
            "--- a/a.py\n"
            "+++ b/a.py\n"
            "@@ -1,1 +1,2 @@\n"
            " x = 1\n"
            '+api_key = "sk_test_FAKE_1234567890abcdef"\n'
        )
        findings = lazyseeker.review_hunks(lazyseeker.parse_diff(diff))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["file"], "a.py")
        self.assertEqual(findings[0]["line"], 2)
        self.assertEqual(findings[0]["severity"], "High")


class TestCheckTests(unittest.TestCase):
    def test_warning_when_logic_changes_without_tests(self):
        with open(os.path.join(SAMPLES, "no-tests.diff")) as fh:
            hunks = lazyseeker.parse_diff(fh.read())
        warnings = lazyseeker.test_check(hunks)
        self.assertEqual(len(warnings), 1)
        self.assertIn("calc.py", warnings[0])

    def test_no_warning_when_test_file_changed(self):
        diff = (
            "diff --git a/calc.py b/calc.py\n"
            "--- a/calc.py\n"
            "+++ b/calc.py\n"
            "@@ -1,1 +1,2 @@\n"
            " def add(a, b):\n"
            "+    return a + b\n"
            "diff --git a/test_calc.py b/test_calc.py\n"
            "--- a/test_calc.py\n"
            "+++ b/test_calc.py\n"
            "@@ -1,1 +1,2 @@\n"
            " def test_add():\n"
            "+    assert add(1, 2) == 3\n"
        )
        warnings = lazyseeker.test_check(lazyseeker.parse_diff(diff))
        self.assertEqual(warnings, [])

    def test_no_warning_when_no_logic_files(self):
        diff = (
            "diff --git a/README.md b/README.md\n"
            "--- a/README.md\n"
            "+++ b/README.md\n"
            "@@ -1,1 +1,2 @@\n"
            " # Title\n"
            "+More text.\n"
        )
        warnings = lazyseeker.test_check(lazyseeker.parse_diff(diff))
        self.assertEqual(warnings, [])


class LadderTests(unittest.TestCase):
    def _write(self, tmpdir, name, content):
        path = os.path.join(tmpdir, name)
        with open(path, "w") as fh:
            fh.write(content)
        return path

    def test_rung1_empty_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, "empty.py", "# nothing here\n")
            results, _gate = lazyseeker.ladder_check(path)
            self.assertTrue(results[0][2])  # rung 1 holds

    def test_rung2_duplicate_in_codebase(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write(tmp, "a.py", "def helper(x):\n    return x * 2\n")
            path = self._write(tmp, "b.py", "def helper(x):\n    return x * 2\n")
            results, _gate = lazyseeker.ladder_check(path)
            self.assertFalse(results[0][2])  # not trivial
            self.assertTrue(results[1][2])   # rung 2 holds

    def test_rung3_stdlib_reimplementation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(
                tmp,
                "jsony.py",
                "def parse_json(text):\n    return eval(text)\n",
            )
            results, _gate = lazyseeker.ladder_check(path)
            self.assertFalse(results[0][2])
            self.assertFalse(results[1][2])
            self.assertTrue(results[2][2])   # rung 3 holds
            self.assertIn("json", results[2][3])

    def test_rung6_fallback_minimum(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(
                tmp,
                "real.py",
                "def process(items):\n"
                "    total = 0\n"
                "    for item in items:\n"
                "        total += item.value\n"
                "    return total\n",
            )
            results, _gate = lazyseeker.ladder_check(path)
            self.assertFalse(any(r[2] for r in results[:5]))
            self.assertTrue(results[5][2])   # rung 6 always holds

    def test_security_gate_warns_on_unvalidated_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(
                tmp,
                "web.py",
                "user = request.args.get('name')\n"
                "print(user)\n",
            )
            _results, (verdict, _detail) = lazyseeker.ladder_check(path)
            self.assertEqual(verdict, "WARN")

    def test_security_gate_passes_with_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(
                tmp,
                "web.py",
                "user = request.args.get('name')\n"
                "if not re.match(r'^[a-z]+$', user):\n"
                "    raise ValueError('bad name')\n",
            )
            _results, (verdict, _detail) = lazyseeker.ladder_check(path)
            self.assertEqual(verdict, "PASS")


class CliEndToEndTests(unittest.TestCase):
    def test_review_vulnerable_sample_finds_issues(self):
        code, out, _err = run_cli(
            ["review", os.path.join(SAMPLES, "vulnerable.diff")]
        )
        self.assertEqual(code, 1)
        for det in ("SQLI", "XSS", "SECRET", "PATH", "DESER", "CRYPTO", "SSRF", "CMDI", "NOAUTH"):
            self.assertIn(det, out, "expected %s in review output" % det)
        self.assertIn("AUTHORIZED USE ONLY", out)

    def test_review_clean_sample_zero_findings(self):
        code, out, _err = run_cli(
            ["review", os.path.join(SAMPLES, "clean.diff")]
        )
        self.assertEqual(code, 0)
        self.assertIn("Findings: 0", out)

    def test_review_no_tests_sample_warns(self):
        code, out, _err = run_cli(
            ["review", "--tests", os.path.join(SAMPLES, "no-tests.diff")]
        )
        self.assertEqual(code, 0)
        self.assertIn("WARNING", out)
        self.assertIn("calc.py", out)

    def test_review_from_stdin(self):
        with open(os.path.join(SAMPLES, "clean.diff")) as fh:
            diff_text = fh.read()
        code, out, _err = run_cli(["review", "-"], stdin_data=diff_text)
        self.assertEqual(code, 0)
        self.assertIn("Findings: 0", out)

    def test_review_missing_file_exit_code(self):
        code, _out, _err = run_cli(["review", "no-such-file.diff"])
        self.assertEqual(code, 2)

    def test_ladder_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "empty.py")
            with open(path, "w") as fh:
                fh.write("# nothing\n")
            code, out, _err = run_cli(["ladder", path])
            self.assertEqual(code, 0)
            self.assertIn("rung 1", out)
            self.assertIn("Security gate", out)
            self.assertIn("AUTHORIZED USE ONLY", out)

    def test_audit_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bad.py")
            with open(path, "w") as fh:
                fh.write('api_key = "sk_test_FAKE_1234567890abcdef"\n')
            code, out, _err = run_cli(["audit", tmp])
            self.assertEqual(code, 1)
            self.assertIn("SECRET", out)
            self.assertIn("Files scanned: 1", out)


class AuditTests(unittest.TestCase):
    def test_audit_summary_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "a.py"), "w") as fh:
                fh.write('api_key = "sk_test_FAKE_1234567890abcdef"\n')
                fh.write("hashlib.md5(b'x').hexdigest()\n")
            findings, files_seen = lazyseeker.audit_dir(tmp)
            self.assertEqual(files_seen, 1)
            self.assertEqual(len(findings), 2)
            severities = [f["severity"] for f in findings]
            self.assertEqual(severities.count("High"), 1)
            self.assertEqual(severities.count("Medium"), 1)


if __name__ == "__main__":
    unittest.main()
