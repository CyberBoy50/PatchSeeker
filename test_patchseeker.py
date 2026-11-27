#!/usr/bin/env python3
"""Tests for PatchSeeker — stdlib unittest only.

Run:  python3 -m unittest test_patchseeker -v
      (or: python3 test_patchseeker.py)

The DAST tests start the real lab app on an ephemeral localhost port
and probe it for real — no results are faked.
"""
import base64
import copy
import json
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import lab_app
import patchseeker
from patchseeker import (
    apply_patches,
    dast_scan,
    format_report,
    main,
    scan_file,
    scan_path,
    ssrf_target_allowed,
)

HERE = Path(__file__).resolve().parent
VULN = HERE / "fixtures" / "vulnerable" / "app.py"
CLEAN = HERE / "fixtures" / "clean" / "app.py"

ALL_RULES = {
    "PS-S001", "PS-S002", "PS-S003", "PS-S004", "PS-S005", "PS-S006",
    "PS-S007", "PS-S008", "PS-S009", "PS-S010", "PS-S011", "PS-S012",
    "PS-S013", "PS-S014", "PS-S015",
}


def _rules(findings):
    return {f["rule"] for f in findings}


def _make_jwt(alg):
    header = base64.urlsafe_b64encode(
        json.dumps({"alg": alg, "typ": "JWT"}).encode()
    ).decode().rstrip("=")
    payload = base64.urlsafe_b64encode(b'{"sub":"1"}').decode().rstrip("=")
    return f"{header}.{payload}.signature"


class TestSastRules(unittest.TestCase):
    def test_every_rule_fires_on_vulnerable_fixture(self):
        findings = scan_path(VULN.parent)
        found = _rules(findings)
        missing = ALL_RULES - found
        self.assertEqual(missing, set(), f"rules did not fire: {missing}")

    def test_no_rules_fire_on_clean_fixture(self):
        findings = scan_path(CLEAN.parent)
        self.assertEqual(findings, [], f"false positives: {findings}")

    def test_ssti_rule_details(self):
        findings = [f for f in scan_file(VULN) if f["rule"] == "PS-S001"]
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["cwe"], "CWE-94")
        self.assertEqual(f["severity"], "High")
        self.assertIn("render_template_string", f["code"])
        self.assertTrue(f["fix"])
        self.assertIsNotNone(f["patch"])
        self.assertIn("{{ name }}", f["patch"])

    def test_sqli_rule_details(self):
        findings = [f for f in scan_file(VULN) if f["rule"] == "PS-S002"]
        self.assertEqual(len(findings), 1)
        self.assertIn("%s", findings[0]["patch"])
        self.assertIn("(user_id,)", findings[0]["patch"])

    def test_jwt_rule_details(self):
        findings = [f for f in scan_file(VULN) if f["rule"] == "PS-S007"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "High")

    def test_idor_rule_details(self):
        findings = [f for f in scan_file(VULN) if f["rule"] == "PS-S008"]
        self.assertEqual(len(findings), 1)
        self.assertIn("User.query.get", findings[0]["code"])

    def test_xss_and_mark_safe_rules(self):
        rules = _rules(scan_file(VULN))
        self.assertIn("PS-S011", rules)
        self.assertIn("PS-S015", rules)

    def test_findings_have_required_fields(self):
        for f in scan_file(VULN):
            for key in ("rule", "title", "cwe", "severity", "file", "line",
                        "code", "fix", "patch", "confirmed", "poc"):
                self.assertIn(key, f, f"missing {key} in {f}")
            self.assertIn(f["severity"], ("Critical", "High", "Medium", "Low"))
            self.assertFalse(f["confirmed"])  # static findings are unconfirmed

    def test_scan_missing_file_returns_empty(self):
        self.assertEqual(scan_file(HERE / "no-such-file.py"), [])

    def test_scan_single_file(self):
        self.assertGreater(len(scan_file(VULN)), 0)


class TestPatches(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.copy = self.tmp / "app.py"
        shutil.copy(VULN, self.copy)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_patch_generated_for_auto_fixable_rules(self):
        findings = scan_file(self.copy)
        fixable = {f["rule"] for f in findings if f.get("patch")}
        for rule in ("PS-S001", "PS-S002", "PS-S005", "PS-S006",
                     "PS-S009", "PS-S010", "PS-S013"):
            self.assertIn(rule, fixable, f"{rule} should have a patch")

    def test_patch_is_unified_diff_format(self):
        findings = scan_file(self.copy)
        patch = next(f["patch"] for f in findings if f["rule"] == "PS-S001")
        self.assertTrue(patch.startswith("--- a/"))
        self.assertIn("+++ b/", patch)
        self.assertIn("@@", patch)
        self.assertIn("\n-", patch)
        self.assertIn("\n+", patch)

    def test_apply_reduces_findings(self):
        before = scan_file(self.copy)
        fixable = [f for f in before if f.get("patch")]
        self.assertGreater(len(fixable), 0)
        applied, skipped, _details = apply_patches(fixable)
        self.assertGreater(applied, 0)
        self.assertEqual(skipped, 0)
        after = scan_file(self.copy)
        self.assertLess(len(after), len(before))
        # the auto-fixed rules must be gone
        remaining = _rules(after)
        for rule in ("PS-S001", "PS-S002", "PS-S005", "PS-S006",
                     "PS-S009", "PS-S010", "PS-S013"):
            self.assertNotIn(rule, remaining, f"{rule} still fires after --apply")

    def test_apply_writes_backup(self):
        findings = [f for f in scan_file(self.copy) if f.get("patch")]
        apply_patches(findings)
        backup = self.tmp / "app.py.bak"
        self.assertTrue(backup.exists())
        self.assertIn("hardcoded-dev-secret-123", backup.read_text())
        self.assertNotIn("hardcoded-dev-secret-123", self.copy.read_text())

    def test_apply_is_idempotent_and_safe_on_changed_file(self):
        findings = [f for f in scan_file(self.copy) if f.get("patch")]
        apply_patches(findings)
        # second run on the same (now fixed) findings: lines no longer match
        applied2, skipped2, _ = apply_patches(findings)
        self.assertEqual(applied2, 0)
        self.assertGreater(skipped2, 0)

    def test_manual_rules_have_no_auto_patch(self):
        findings = scan_file(self.copy)
        manual = {f["rule"] for f in findings if not f.get("patch")}
        # SSRF / IDOR / command injection / XSS need human judgement
        self.assertIn("PS-S004", manual)
        self.assertIn("PS-S008", manual)


class TestLabApp(unittest.TestCase):
    def test_template_evaluates_arithmetic(self):
        self.assertEqual(lab_app.render_template("Hello {{7*7}}!"), "Hello 49!")

    def test_template_leaves_unknown_expressions_literal(self):
        self.assertEqual(lab_app.render_template("Hello {{foo}}!"), "Hello {{foo}}!")

    def test_template_rejects_attribute_access(self):
        self.assertEqual(
            lab_app.render_template("{{().__class__.__base__}}"),
            "{{().__class__.__base__}}",
        )


class TestDast(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = lab_app.create_server(0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_ssti_confirmed(self):
        findings, _notes = dast_scan(self.base)
        ssti = [f for f in findings if f["rule"] == "PS-D002"]
        self.assertEqual(len(ssti), 1)
        self.assertTrue(ssti[0]["confirmed"])
        self.assertEqual(ssti[0]["severity"], "High")
        self.assertIn("curl", ssti[0]["poc"])
        self.assertIn("%7B%7B7", ssti[0]["poc"])  # URL-encoded {{7*7}}

    def test_xss_confirmed(self):
        findings, _notes = dast_scan(self.base)
        xss = [f for f in findings if f["rule"] == "PS-D003"]
        self.assertEqual(len(xss), 1)
        self.assertTrue(xss[0]["confirmed"])
        self.assertIn("%3Cscript%3E", xss[0]["poc"])  # URL-encoded <script>

    def test_ssrf_confirmed(self):
        findings, _notes = dast_scan(self.base)
        ssrf = [f for f in findings if f["rule"] == "PS-D004"]
        self.assertEqual(len(ssrf), 1)
        self.assertTrue(ssrf[0]["confirmed"])
        self.assertIn("INTERNAL-SECRET", ssrf[0]["code"])

    def test_missing_security_headers_found(self):
        findings, _notes = dast_scan(self.base)
        headers = [f for f in findings if f["rule"] == "PS-D001"]
        self.assertEqual(len(headers), 4)  # all four required headers missing

    def test_safe_endpoint_not_flagged_as_ssti(self):
        status, _h, body = patchseeker.http_get(
            self.base + "/safe?name=%7B%7B7*7%7D%7D"
        )
        self.assertEqual(status, 200)
        self.assertIn("{{7*7}}", body)
        self.assertNotIn("49", body)

    def test_jwt_none_alg_flagged(self):
        findings, _notes = dast_scan(self.base, jwt_token=_make_jwt("none"))
        jwt_f = [f for f in findings if f["rule"] == "PS-D005"]
        self.assertEqual(len(jwt_f), 1)
        self.assertEqual(jwt_f[0]["severity"], "High")

    def test_jwt_hs256_not_flagged(self):
        findings, notes = dast_scan(self.base, jwt_token=_make_jwt("HS256"))
        self.assertEqual([f for f in findings if f["rule"] == "PS-D005"], [])
        self.assertTrue(any("HS256" in n for n in notes))

    def test_ssrf_allowlist(self):
        self.assertTrue(ssrf_target_allowed("http://127.0.0.1:5000/x"))
        self.assertTrue(ssrf_target_allowed("http://localhost:5000/x"))
        self.assertFalse(ssrf_target_allowed("http://169.254.169.254/latest/meta-data/"))
        self.assertFalse(ssrf_target_allowed("http://example.com/"))
        self.assertFalse(ssrf_target_allowed("http://10.0.0.5/admin"))

    def test_dast_unreachable_target_reports_note(self):
        findings, notes = dast_scan("http://127.0.0.1:1")
        self.assertEqual(findings, [])
        self.assertTrue(any("Could not reach" in n for n in notes))


class TestCliAndReports(unittest.TestCase):
    def test_sast_text_report(self):
        findings = scan_path(VULN.parent)
        report = format_report(findings, str(VULN), "text")
        self.assertIn("PatchSeeker", report)
        self.assertIn("PS-S001", report)
        self.assertIn("DISCLAIMER", report)

    def test_sast_json_report_parses(self):
        findings = scan_path(VULN.parent)
        data = json.loads(format_report(findings, str(VULN), "json"))
        self.assertEqual(data["tool"], "PatchSeeker")
        self.assertEqual(data["total"], len(findings))
        self.assertGreater(data["summary"]["High"], 0)
        self.assertEqual(len(data["findings"]), len(findings))

    def test_ci_exit_code_high_findings(self):
        code = main(["--ci", "sast", str(VULN.parent)])
        self.assertEqual(code, 2)

    def test_ci_exit_code_clean(self):
        code = main(["--ci", "sast", str(CLEAN.parent)])
        self.assertEqual(code, 0)

    def test_sast_without_ci_exits_zero(self):
        code = main(["sast", str(VULN.parent)])
        self.assertEqual(code, 0)

    def test_fix_dry_run_does_not_modify(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            target = tmp / "app.py"
            shutil.copy(VULN, target)
            before = target.read_text()
            code = main(["fix", str(target)])
            self.assertEqual(code, 0)
            self.assertEqual(target.read_text(), before)
            self.assertFalse((tmp / "app.py.bak").exists())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_fix_apply_modifies_file(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            target = tmp / "app.py"
            shutil.copy(VULN, target)
            code = main(["fix", str(target), "--apply"])
            self.assertEqual(code, 0)
            self.assertTrue((tmp / "app.py.bak").exists())
            self.assertLess(len(scan_file(target)), len(scan_file(VULN)))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_fix_from_json_file(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            target = tmp / "app.py"
            shutil.copy(VULN, target)
            findings = scan_file(target)
            jf = tmp / "findings.json"
            jf.write_text(format_report(findings, str(target), "json"))
            code = main(["fix", str(target), "--from", str(jf), "--apply"])
            self.assertEqual(code, 0)
            self.assertLess(len(scan_file(target)), len(scan_file(VULN)))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_disclaimer_present_in_banner(self):
        self.assertIn("AUTHORIZED USE ONLY", patchseeker.DISCLAIMER)
        self.assertIn("PECA 2016", patchseeker.DISCLAIMER)


if __name__ == "__main__":
    unittest.main(verbosity=2)
