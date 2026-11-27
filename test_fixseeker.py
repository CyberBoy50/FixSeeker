#!/usr/bin/env python3
"""Tests for FixSeeker — stdlib unittest, run: python -m unittest test_fixseeker -v"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fixseeker
from fixseeker import scan_file, scan_target, generate_patches, apply_patches, verify, main

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.join(HERE, "lab_app.py")


def scan_src(src, name="t.py"):
    return scan_file(os.path.join("/tmp", name), src)


class TestRules(unittest.TestCase):
    def test_sqli_ast_concat(self):
        src = 'import sqlite3\nc = sqlite3.connect("x")\n' \
              'u = request.args.get("id")\nc.execute("SELECT * FROM t WHERE id=" + u)\n'
        rules = {f.rule_id for f in scan_src(src)}
        self.assertIn("FS-001", rules)

    def test_sqli_safe_param_query_not_flagged(self):
        src = 'c.execute("SELECT * FROM t WHERE id=?", (u,))\n'
        self.assertNotIn("FS-001", {f.rule_id for f in scan_src(src)})

    def test_sqli_fstring_flagged(self):
        src = 'c.execute(f"SELECT * FROM t WHERE id={u}")\n'
        self.assertIn("FS-001", {f.rule_id for f in scan_src(src)})

    def test_xss_innerhtml(self):
        self.assertIn("FS-002", {f.rule_id for f in scan_src(
            'el.innerHTML = userName;\n', "t.js")})

    def test_hardcoded_secret(self):
        f = scan_src('API_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        self.assertTrue(any(x.rule_id == "FS-003" for x in f))

    def test_command_injection_os_system(self):
        self.assertIn("FS-004", {f.rule_id for f in scan_src('os.system(cmd)\n')})

    def test_shell_true(self):
        self.assertIn("FS-004", {f.rule_id for f in scan_src(
            'subprocess.run("ls", shell=True)\n')})

    def test_path_traversal(self):
        self.assertIn("FS-005", {f.rule_id for f in scan_src(
            'open("/data/" + user_path)\n')})

    def test_weak_crypto_md5(self):
        self.assertIn("FS-006", {f.rule_id for f in scan_src(
            'hashlib.md5(pw.encode())\n')})

    def test_ssrf(self):
        self.assertIn("FS-007", {f.rule_id for f in scan_src(
            'requests.get(url)\n')})

    def test_unsafe_deserialization_pickle(self):
        self.assertIn("FS-008", {f.rule_id for f in scan_src('pickle.loads(data)\n')})

    def test_debug_flag(self):
        self.assertIn("FS-009", {f.rule_id for f in scan_src('app.run(debug=True)\n')})

    def test_tls_verify_false(self):
        self.assertIn("FS-010", {f.rule_id for f in scan_src(
            'requests.get(u, verify=False)\n')})

    def test_clean_code_no_findings(self):
        src = ('import hashlib\n'
               'h = hashlib.sha256(pw.encode()).hexdigest()\n'
               'c.execute("SELECT * FROM t WHERE id=?", (u,))\n'
               'subprocess.run(["ls", "-l"], shell=False)\n')
        self.assertEqual([], scan_src(src))

    def test_lab_app_finds_all_categories(self):
        findings = scan_file(LAB)
        rules = {f.rule_id for f in findings}
        for rid in ("FS-001", "FS-002", "FS-003", "FS-004", "FS-005",
                    "FS-006", "FS-007", "FS-008", "FS-009", "FS-010"):
            self.assertIn(rid, rules, f"lab app missing {rid}")
        self.assertGreaterEqual(len(findings), 10)


class TestValidation(unittest.TestCase):
    def test_known_key_format_confirmed(self):
        f = scan_src('API_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        s = [x for x in f if x.rule_id == "FS-003"][0]
        self.assertTrue(s.validated)

    def test_low_entropy_secret_unconfirmed(self):
        f = scan_src('password = "aaaaaaaa"\n')
        s = [x for x in f if x.rule_id == "FS-003"]
        self.assertTrue(s)
        self.assertFalse(s[0].validated)

    def test_sqli_with_user_input_confirmed(self):
        src = 'u = request.args.get("id")\nc.execute("SELECT * FROM t WHERE id=" + u)\n'
        s = [x for x in scan_src(src) if x.rule_id == "FS-001"][0]
        self.assertTrue(s.validated)

    def test_sqli_without_user_input_unconfirmed(self):
        src = 'c.execute("SELECT * FROM t WHERE id=" + "5")\n'
        s = [x for x in scan_src(src) if x.rule_id == "FS-001"]
        self.assertTrue(s)
        self.assertFalse(s[0].validated)

    def test_weak_crypto_confirmed_by_pattern(self):
        s = [x for x in scan_src('hashlib.md5(pw.encode())\n') if x.rule_id == "FS-006"][0]
        self.assertTrue(s.validated)

    def test_only_validated_filter(self):
        src = ('password = "aaaaaaaa"\n'
               'import hashlib\nhashlib.md5(b"x")\n')
        findings = scan_src(src)
        self.assertGreater(len(findings), 1)
        kept = fixseeker.filter_findings(findings, only_validated=True)
        self.assertTrue(all(f.validated for f in kept))
        self.assertLess(len(kept), len(findings))


class TestPatchAndVerify(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.vuln = os.path.join(self.tmp, "vuln.py")
        with open(self.vuln, "w") as fh:
            fh.write('import hashlib\nimport requests\n'
                     'h = hashlib.md5(pw.encode()).hexdigest()\n'
                     'r = requests.get(u, verify=False)\n'
                     'app.run(debug=True)\n')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_generate_patches_covers_fixable(self):
        findings = scan_file(self.vuln)
        patches = generate_patches(findings)
        self.assertIn(self.vuln, patches)
        self.assertIn("hashlib.sha256(", patches[self.vuln])
        self.assertIn("verify=True", patches[self.vuln])
        self.assertIn("debug=False", patches[self.vuln])

    def test_apply_keeps_bak_and_fixes(self):
        findings = scan_file(self.vuln)
        patches = generate_patches(findings)
        applied = apply_patches(patches)
        self.assertIn(self.vuln, applied)
        self.assertTrue(os.path.exists(self.vuln + ".bak"))
        with open(self.vuln + ".bak") as fh:
            self.assertIn("hashlib.md5", fh.read())
        after = scan_file(self.vuln)
        self.assertNotIn("FS-006", {f.rule_id for f in after})
        self.assertNotIn("FS-009", {f.rule_id for f in after})
        self.assertNotIn("FS-010", {f.rule_id for f in after})

    def test_verify_reports_fixed_vs_open(self):
        findings = scan_file(self.vuln)
        patches = generate_patches(findings)
        apply_patches(patches)
        fixed, still_open = verify(self.tmp, findings)
        self.assertEqual(3, len(fixed))
        # The SSRF finding on the verify=False line stays open: fixing TLS
        # verification does not fix an unvalidated URL — correct behaviour.
        self.assertEqual(1, len(still_open))
        self.assertEqual("FS-007", still_open[0].rule_id)

    def test_unfixable_rule_gets_no_patch(self):
        src = os.path.join(self.tmp, "s.py")
        with open(src, "w") as fh:
            fh.write('import pickle\npickle.loads(data)\n')
        findings = scan_file(src)
        self.assertEqual({}, generate_patches(findings))


class TestOutputAndCLI(unittest.TestCase):
    def test_sarif_structure(self):
        findings = scan_file(LAB)
        doc = fixseeker.sarif_output(findings, LAB)
        self.assertEqual("2.1.0", doc["version"])
        self.assertEqual("FixSeeker", doc["runs"][0]["tool"]["driver"]["name"])
        self.assertEqual(len(findings), len(doc["runs"][0]["results"]))
        self.assertTrue(all("ruleId" in r for r in doc["runs"][0]["results"]))

    def test_json_output_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            clean = os.path.join(d, "clean.py")
            with open(clean, "w") as fh:
                fh.write('x = 1\nprint(x)\n')
            self.assertEqual(0, main(["scan", clean, "--ci"]))
            vuln = os.path.join(d, "v.py")
            with open(vuln, "w") as fh:
                fh.write('import hashlib\nhashlib.md5(b"x")\n')
            self.assertEqual(1, main(["scan", vuln, "--ci"]))
            self.assertEqual(0, main(["scan", vuln, "--ci", "--fail-on", "critical"]))
            self.assertEqual(1, main(["scan", vuln, "--fail-on", "medium"]))

    def test_text_output_lists_findings(self):
        out = fixseeker.text_output(scan_file(LAB), [LAB])
        self.assertIn("FS-001", out)
        self.assertIn("AUTHORIZED USE ONLY", out)

    def test_rules_command(self):
        self.assertEqual(0, main(["rules"]))

    def test_missing_target_exit_2(self):
        self.assertEqual(2, main(["scan", "/nonexistent/path/xyz"]))

    def test_verify_requires_apply(self):
        self.assertEqual(2, main(["scan", LAB, "--verify"]))

    def test_diff_mode_scans_changed_files_only(self):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["git", "init", "-q", d], check=True)
            subprocess.run(["git", "-C", d, "config", "user.email", "t@t.t"], check=True)
            subprocess.run(["git", "-C", d, "config", "user.name", "t"], check=True)
            clean = os.path.join(d, "clean.py")
            with open(clean, "w") as fh:
                fh.write('x = 1\n')
            subprocess.run(["git", "-C", d, "add", "."], check=True)
            subprocess.run(["git", "-C", d, "commit", "-qm", "init"], check=True)
            vuln = os.path.join(d, "vuln.py")
            with open(vuln, "w") as fh:
                fh.write('import hashlib\nhashlib.md5(b"x")\n')
            files, findings = scan_target(d, diff_base="HEAD")
            self.assertEqual([vuln], files)
            self.assertIn("FS-006", {f.rule_id for f in findings})

    def test_exclude_dir(self):
        with tempfile.TemporaryDirectory() as d:
            sub = os.path.join(d, "skipme")
            os.makedirs(sub)
            with open(os.path.join(sub, "v.py"), "w") as fh:
                fh.write('import hashlib\nhashlib.md5(b"x")\n')
            files, findings = scan_target(d, exclude=["skipme"])
            self.assertEqual([], files)
            self.assertEqual([], findings)


if __name__ == "__main__":
    unittest.main()
