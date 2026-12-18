"""Command line entry point: ``python -m vbs_audit.cli samples/scan-config.json``."""

from __future__ import annotations

import argparse
import json
import sys

from .checks import audit, coverage_by_compartment
from .model import ConfigError, load_config

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vbs-audit",
        description="Audit an OCI Vulnerability Scanning Service host scan configuration.",
    )
    parser.add_argument("config", help="scan configuration JSON")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument(
        "--require-benchmarks",
        action="store_true",
        help="treat a disabled CIS benchmark scan as blocking",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    report = audit(config)
    counts = report.severity_counts()
    coverage = coverage_by_compartment(config)

    if args.format == "json":
        print(
            json.dumps(
                {
                    "recipe": config.recipe.display_name,
                    "targets": len(config.targets),
                    "coverage": coverage,
                    "findings": [
                        {"code": finding.code, "severity": finding.severity, "subject": finding.subject, "detail": finding.detail}
                        for finding in report.findings
                    ],
                    "severity": counts,
                    "blocking": report.blocking,
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        print(f"recipe              {config.recipe.display_name}")
        print(f"agent scan level    {config.recipe.agent_scan_level}")
        print(f"port scan level     {config.recipe.port_scan_level}")
        print(f"schedule            {config.recipe.schedule_type} {config.recipe.day_of_week}".rstrip())
        print(f"targets             {len(config.targets)}")
        print(
            f"findings            {len(report.findings)} "
            f"(critical {counts['critical']}, high {counts['high']}, medium {counts['medium']}, low {counts['low']})"
        )
        for compartment, count in sorted(coverage.items()):
            print(f"coverage            {compartment}: {count} instances")
        print("")
        for finding in report.findings:
            print(f"[{finding.severity:>8}] {finding.code:<32} {finding.subject:<28} {finding.detail}")

    return EXIT_FINDINGS if report.blocking else EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
