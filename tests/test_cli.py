"""Tests for the host scan audit CLI."""

import contextlib
import io
import json
import os
import unittest

from vbs_audit.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "..", "samples")
GOOD = os.path.join(SAMPLES, "scan-config.json")
BROKEN = os.path.join(SAMPLES, "scan-config-broken.json")


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTest(unittest.TestCase):
    def test_a_clean_configuration_exits_zero(self):
        code, output, _ = run([GOOD])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("findings            0", output)
        self.assertIn("coverage            ocid1.compartment.oc1..prod: 3 instances", output)

    def test_a_broken_configuration_exits_one(self):
        code, output, _ = run([BROKEN])
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("SCAN_LEVEL_DISABLED", output)

    def test_json_output_reports_coverage_and_findings(self):
        code, output, _ = run([BROKEN, "--format", "json"])
        self.assertEqual(code, EXIT_FINDINGS)
        payload = json.loads(output)
        self.assertEqual(payload["recipe"], "legacy-host-scan")
        self.assertEqual(payload["targets"], 2)
        self.assertTrue(payload["blocking"])
        self.assertEqual(payload["coverage"]["ocid1.compartment.oc1..prod"], 1)
        self.assertGreaterEqual(len(payload["findings"]), 8)

    def test_a_missing_configuration_exits_with_usage(self):
        code, output, err = run(["/nonexistent/scan.json"])
        self.assertEqual(code, EXIT_USAGE)
        self.assertEqual(output, "")
        self.assertIn("configuration not found", err)


if __name__ == "__main__":
    unittest.main()
