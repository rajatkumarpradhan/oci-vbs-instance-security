"""Checks for a Vulnerability Scanning Service host scan configuration."""

from __future__ import annotations

from dataclasses import dataclass

from .model import DAYS, SCAN_LEVELS, SCHEDULE_TYPES, Finding, ScanConfig, Target

SCAN_DISABLED = "SCAN_LEVEL_DISABLED"
UNKNOWN_SCAN_LEVEL = "UNKNOWN_SCAN_LEVEL"
INVALID_SCHEDULE_TYPE = "INVALID_SCHEDULE_TYPE"
WEEKLY_WITHOUT_DAY = "WEEKLY_SCHEDULE_WITHOUT_DAY"
DAY_ON_DAILY_SCHEDULE = "DAY_OF_WEEK_ON_DAILY_SCHEDULE"
NO_PORT_SCAN = "PORT_SCAN_DISABLED"
NO_BENCHMARK_SCAN = "CIS_BENCHMARK_NOT_ENABLED"
NO_ENDPOINT_PROTECTION = "ENDPOINT_PROTECTION_DISABLED"
COMPARTMENT_WIDE_TARGET = "COMPARTMENT_WIDE_TARGET"
TARGET_COMPARTMENT_MISMATCH = "TARGET_COMPARTMENT_MISMATCH"
EXCLUDED_BUT_TARGETED = "EXCLUDED_INSTANCE_STILL_TARGETED"
DUPLICATE_TARGET = "DUPLICATE_TARGET"
COVERAGE_BELOW_EXPECTATION = "COVERAGE_BELOW_EXPECTATION"
NO_TARGETS = "NO_TARGETS"


@dataclass(frozen=True)
class Report:
    findings: tuple[Finding, ...]

    def codes(self) -> list[str]:
        return [finding.code for finding in self.findings]

    def severity_counts(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    @property
    def blocking(self) -> bool:
        counts = self.severity_counts()
        return counts["critical"] > 0 or counts["high"] > 0


def audit(config: ScanConfig) -> Report:
    findings: list[Finding] = []
    recipe = config.recipe

    if recipe.agent_scan_level == "NONE":
        findings.append(
            Finding(
                code=SCAN_DISABLED,
                severity="critical",
                detail="the agent scan level is NONE, so the recipe installs no scanning agent",
                subject=recipe.display_name,
            )
        )
    if recipe.agent_scan_level not in SCAN_LEVELS:
        findings.append(
            Finding(
                code=UNKNOWN_SCAN_LEVEL,
                severity="high",
                detail=f"agent scan level {recipe.agent_scan_level!r} is not one of {', '.join(SCAN_LEVELS)}",
                subject=recipe.display_name,
            )
        )
    if recipe.port_scan_level not in SCAN_LEVELS:
        findings.append(
            Finding(
                code=UNKNOWN_SCAN_LEVEL,
                severity="high",
                detail=f"port scan level {recipe.port_scan_level!r} is not one of {', '.join(SCAN_LEVELS)}",
                subject=recipe.display_name,
            )
        )
    if recipe.port_scan_level == "NONE":
        findings.append(
            Finding(
                code=NO_PORT_SCAN,
                severity="high",
                detail="port scanning is disabled, so open services on the hosts are never reported",
                subject=recipe.display_name,
            )
        )
    if recipe.cis_benchmark_scan_level == "NONE":
        findings.append(
            Finding(
                code=NO_BENCHMARK_SCAN,
                severity="medium",
                detail="CIS benchmark scanning is disabled, so host hardening drift is invisible",
                subject=recipe.display_name,
            )
        )
    if recipe.endpoint_protection_scan_level == "NONE":
        findings.append(
            Finding(
                code=NO_ENDPOINT_PROTECTION,
                severity="medium",
                detail="endpoint protection scanning is disabled, so installed agent health is not checked",
                subject=recipe.display_name,
            )
        )

    if recipe.schedule_type not in SCHEDULE_TYPES:
        findings.append(
            Finding(
                code=INVALID_SCHEDULE_TYPE,
                severity="high",
                detail=f"schedule type {recipe.schedule_type!r} is not one of {', '.join(SCHEDULE_TYPES)}",
                subject=recipe.display_name,
            )
        )
    if recipe.schedule_type == "WEEKLY" and not recipe.day_of_week:
        findings.append(
            Finding(
                code=WEEKLY_WITHOUT_DAY,
                severity="high",
                detail="a WEEKLY schedule needs a day_of_week",
                subject=recipe.display_name,
            )
        )
    if recipe.schedule_type == "DAILY" and recipe.day_of_week:
        findings.append(
            Finding(
                code=DAY_ON_DAILY_SCHEDULE,
                severity="low",
                detail=f"day_of_week {recipe.day_of_week} is ignored by a DAILY schedule",
                subject=recipe.display_name,
            )
        )
    if recipe.schedule_type == "WEEKLY" and recipe.day_of_week and recipe.day_of_week not in DAYS:
        findings.append(
            Finding(
                code=INVALID_SCHEDULE_TYPE,
                severity="high",
                detail=f"day_of_week {recipe.day_of_week!r} is not a day name",
                subject=recipe.display_name,
            )
        )

    if not config.targets:
        findings.append(
            Finding(
                code=NO_TARGETS,
                severity="high",
                detail="no host scan target exists, so the recipe scans nothing",
                subject=recipe.display_name,
            )
        )

    seen: set[str] = set()
    targeted_instances: set[str] = set()
    for target in config.targets:
        if target.display_name in seen:
            findings.append(
                Finding(
                    code=DUPLICATE_TARGET,
                    severity="low",
                    detail=f"target {target.display_name} appears more than once",
                    subject=target.display_name,
                )
            )
        seen.add(target.display_name)
        if not target.instance_ids:
            findings.append(
                Finding(
                    code=COMPARTMENT_WIDE_TARGET,
                    severity="medium",
                    detail=f"target {target.display_name} has no instance list, so it scans the whole target compartment",
                    subject=target.display_name,
                )
            )
        if target.target_compartment_id != target.compartment_id:
            findings.append(
                Finding(
                    code=TARGET_COMPARTMENT_MISMATCH,
                    severity="medium",
                    detail=(
                        f"target {target.display_name} lives in {target.compartment_id} "
                        f"but scans {target.target_compartment_id}"
                    ),
                    subject=target.display_name,
                )
            )
        targeted_instances.update(target.instance_ids)

    excluded = set(config.excluded_instance_ids) & targeted_instances
    for instance_id in sorted(excluded):
        findings.append(
            Finding(
                code=EXCLUDED_BUT_TARGETED,
                severity="high",
                detail=f"instance {instance_id} is on the exclusion list but still appears in a target",
                subject=instance_id,
            )
        )

    for compartment, expected in config.coverage_expectations.items():
        actual = sum(len(target.instance_ids) for target in config.targets if target.target_compartment_id == compartment)
        if actual < int(expected):
            findings.append(
                Finding(
                    code=COVERAGE_BELOW_EXPECTATION,
                    severity="medium",
                    detail=f"compartment {compartment} targets {actual} instances, below the expected {expected}",
                    subject=compartment,
                )
            )

    return Report(findings=tuple(findings))


def coverage_by_compartment(config: ScanConfig) -> dict[str, int]:
    coverage: dict[str, int] = {}
    for target in config.targets:
        coverage[target.target_compartment_id] = coverage.get(target.target_compartment_id, 0) + len(target.instance_ids)
    return coverage
