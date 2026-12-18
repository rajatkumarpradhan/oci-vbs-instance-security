"""Tests for the host scan configuration audit."""

import copy
import os
import unittest

from vbs_audit.checks import (
    NO_BENCHMARK_SCAN,
    COMPARTMENT_WIDE_TARGET,
    COVERAGE_BELOW_EXPECTATION,
    DAY_ON_DAILY_SCHEDULE,
    DUPLICATE_TARGET,
    NO_ENDPOINT_PROTECTION,
    EXCLUDED_BUT_TARGETED,
    INVALID_SCHEDULE_TYPE,
    NO_TARGETS,
    NO_PORT_SCAN,
    SCAN_DISABLED,
    TARGET_COMPARTMENT_MISMATCH,
    UNKNOWN_SCAN_LEVEL,
    WEEKLY_WITHOUT_DAY,
    audit,
    coverage_by_compartment,
)
from vbs_audit.model import ConfigError, ScanConfig, load_config

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "..", "samples")

BASE = {
    "recipe": {
        "display_name": "prod-host-scan",
        "agent_settings": {
            "scan_level": "STANDARD",
            "cis_benchmark_scan_level": "STANDARD",
            "endpoint_protection_scan_level": "STANDARD",
            "vendor": "OCI",
        },
        "port_settings": {"scan_level": "STANDARD"},
        "schedule": {"type": "WEEKLY", "day_of_week": "SUNDAY"},
    },
    "targets": [
        {
            "display_name": "prod-app-tier",
            "compartment_id": "c-prod",
            "target_compartment_id": "c-prod",
            "instance_ids": ["i-1", "i-2"],
        }
    ],
    "excluded_instance_ids": [],
}


def config(**overrides):
    raw = copy.deepcopy(BASE)
    raw.update(overrides)
    return ScanConfig.from_dict(raw)


def recipe_config(**recipe_overrides):
    raw = copy.deepcopy(BASE)
    raw["recipe"].update(recipe_overrides)
    return ScanConfig.from_dict(raw)


def codes(report):
    return sorted(report.codes())


class CleanConfigTest(unittest.TestCase):
    def test_a_complete_configuration_is_clean(self):
        self.assertEqual(audit(config()).findings, ())

    def test_the_sample_configuration_is_clean(self):
        report = audit(load_config(os.path.join(SAMPLES, "scan-config.json")))
        self.assertEqual(report.findings, ())
        self.assertFalse(report.blocking)

    def test_the_broken_sample_reports_ten_findings(self):
        report = audit(load_config(os.path.join(SAMPLES, "scan-config-broken.json")))
        self.assertEqual(len(report.findings), 10)
        self.assertEqual(report.severity_counts()["critical"], 1)
        self.assertTrue(report.blocking)


class RecipeRuleTest(unittest.TestCase):
    def test_disabled_agent_scan_is_critical(self):
        report = audit(recipe_config(agent_settings={"scan_level": "NONE"}))
        self.assertIn(SCAN_DISABLED, report.codes())
        severity = {finding.code: finding.severity for finding in report.findings}
        self.assertEqual(severity[SCAN_DISABLED], "critical")

    def test_unknown_agent_scan_level(self):
        report = audit(recipe_config(agent_settings={"scan_level": "MAXIMUM"}))
        self.assertIn(UNKNOWN_SCAN_LEVEL, report.codes())

    def test_disabled_port_scan(self):
        report = audit(recipe_config(port_settings={"scan_level": "NONE"}))
        self.assertEqual(codes(report), [NO_PORT_SCAN])
        self.assertEqual(report.findings[0].severity, "high")

    def test_disabled_benchmarks_are_medium(self):
        report = audit(recipe_config(agent_settings={"scan_level": "STANDARD", "cis_benchmark_scan_level": "NONE", "endpoint_protection_scan_level": "STANDARD"}))
        self.assertEqual(codes(report), [NO_BENCHMARK_SCAN])
        self.assertEqual(report.findings[0].severity, "medium")

    def test_disabled_endpoint_protection_is_medium(self):
        report = audit(recipe_config(agent_settings={"scan_level": "STANDARD", "cis_benchmark_scan_level": "STANDARD", "endpoint_protection_scan_level": "NONE"}))
        self.assertEqual(codes(report), [NO_ENDPOINT_PROTECTION])

    def test_unknown_schedule_type(self):
        report = audit(recipe_config(schedule={"type": "MONTHLY"}))
        self.assertEqual(codes(report), [INVALID_SCHEDULE_TYPE])

    def test_weekly_schedule_without_a_day(self):
        report = audit(recipe_config(schedule={"type": "WEEKLY"}))
        self.assertEqual(codes(report), [WEEKLY_WITHOUT_DAY])

    def test_daily_schedule_with_a_day_is_a_low_finding(self):
        report = audit(recipe_config(schedule={"type": "DAILY", "day_of_week": "SUNDAY"}))
        self.assertEqual(codes(report), [DAY_ON_DAILY_SCHEDULE])

    def test_a_day_name_is_validated(self):
        report = audit(recipe_config(schedule={"type": "WEEKLY", "day_of_week": "FUNDAY"}))
        self.assertEqual(codes(report), [INVALID_SCHEDULE_TYPE])

    def test_daily_schedule_without_a_day_is_fine(self):
        report = audit(recipe_config(schedule={"type": "DAILY"}))
        self.assertEqual(report.findings, ())


class TargetRuleTest(unittest.TestCase):
    def test_no_targets_at_all(self):
        report = audit(config(targets=[]))
        self.assertEqual(codes(report), [NO_TARGETS])

    def test_compartment_wide_target(self):
        report = audit(
            config(targets=[{"display_name": "everything", "compartment_id": "c-prod", "target_compartment_id": "c-prod"}])
        )
        self.assertEqual(codes(report), [COMPARTMENT_WIDE_TARGET])

    def test_target_compartment_mismatch(self):
        report = audit(
            config(
                targets=[
                    {
                        "display_name": "cross",
                        "compartment_id": "c-prod",
                        "target_compartment_id": "c-dev",
                        "instance_ids": ["i-1"],
                    }
                ]
            )
        )
        self.assertEqual(codes(report), [TARGET_COMPARTMENT_MISMATCH])

    def test_duplicate_target_names(self):
        target = {"display_name": "dup", "compartment_id": "c-prod", "target_compartment_id": "c-prod", "instance_ids": ["i-1"]}
        report = audit(config(targets=[target, dict(target)]))
        self.assertEqual(codes(report), [DUPLICATE_TARGET])

    def test_excluded_instance_still_targeted(self):
        report = audit(config(excluded_instance_ids=["i-2"]))
        self.assertEqual(codes(report), [EXCLUDED_BUT_TARGETED])
        self.assertEqual(report.findings[0].severity, "high")

    def test_coverage_below_expectation(self):
        report = audit(config(coverage_expectations={"c-prod": 5}))
        self.assertEqual(codes(report), [COVERAGE_BELOW_EXPECTATION])

    def test_coverage_met_is_clean(self):
        report = audit(config(coverage_expectations={"c-prod": 2}))
        self.assertEqual(report.findings, ())

    def test_coverage_by_compartment_counts_instances(self):
        self.assertEqual(coverage_by_compartment(config()), {"c-prod": 2})


class LoaderTest(unittest.TestCase):
    def test_missing_file(self):
        with self.assertRaises(ConfigError):
            load_config("/nonexistent/scan.json")

    def test_configuration_without_a_recipe(self):
        with self.assertRaises(ConfigError):
            ScanConfig.from_dict({"targets": []})

    def test_target_without_a_compartment(self):
        with self.assertRaises(ConfigError):
            ScanConfig.from_dict(
                {"recipe": {"display_name": "r", "schedule": {"type": "DAILY"}}, "targets": [{"display_name": "x"}]}
            )

    def test_recipe_without_a_name(self):
        with self.assertRaises(ConfigError):
            ScanConfig.from_dict({"recipe": {"schedule": {"type": "DAILY"}}})


if __name__ == "__main__":
    unittest.main()
