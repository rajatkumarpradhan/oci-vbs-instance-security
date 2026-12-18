"""Read a host scan configuration (recipe plus targets) into typed objects."""

from __future__ import annotations

import json
from collections.abc import Mapping as MappingABC
from dataclasses import dataclass, field
from pathlib import Path

SCAN_LEVELS = ("NONE", "LIGHT", "STANDARD")
SCHEDULE_TYPES = ("DAILY", "WEEKLY")
DAYS = ("SUNDAY", "MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY")


class ConfigError(ValueError):
    """Raised when the configuration cannot be read."""


@dataclass(frozen=True)
class Recipe:
    display_name: str
    agent_scan_level: str = "STANDARD"
    port_scan_level: str = "STANDARD"
    cis_benchmark_scan_level: str = "NONE"
    endpoint_protection_scan_level: str = "NONE"
    schedule_type: str = "WEEKLY"
    day_of_week: str = ""
    vendor: str = "OCI"

    @classmethod
    def from_dict(cls, raw: object) -> "Recipe":
        if not isinstance(raw, MappingABC):
            raise ConfigError("recipe must be an object")
        if not str(raw.get("display_name") or "").strip():
            raise ConfigError("recipe is missing a display_name")
        schedule = raw.get("schedule") or {}
        if not isinstance(schedule, MappingABC):
            raise ConfigError("recipe schedule must be an object")
        agent = raw.get("agent_settings") or {}
        if not isinstance(agent, MappingABC):
            raise ConfigError("agent_settings must be an object")
        return cls(
            display_name=str(raw["display_name"]).strip(),
            agent_scan_level=str(agent.get("scan_level") or "NONE").strip().upper(),
            port_scan_level=str((raw.get("port_settings") or {}).get("scan_level") or "NONE").strip().upper(),
            cis_benchmark_scan_level=str(agent.get("cis_benchmark_scan_level") or "NONE").strip().upper(),
            endpoint_protection_scan_level=str(agent.get("endpoint_protection_scan_level") or "NONE").strip().upper(),
            schedule_type=str(schedule.get("type") or "").strip().upper(),
            day_of_week=str(schedule.get("day_of_week") or "").strip().upper(),
            vendor=str(agent.get("vendor") or "OCI").strip().upper(),
        )


@dataclass(frozen=True)
class Target:
    display_name: str
    compartment_id: str
    target_compartment_id: str
    instance_ids: tuple[str, ...] = ()
    recipe_name: str = ""

    @classmethod
    def from_dict(cls, raw: object) -> "Target":
        if not isinstance(raw, MappingABC):
            raise ConfigError("target must be an object")
        if not raw.get("compartment_id") or not raw.get("target_compartment_id"):
            raise ConfigError("a target needs compartment_id and target_compartment_id")
        return cls(
            display_name=str(raw.get("display_name") or raw["target_compartment_id"]).strip(),
            compartment_id=str(raw["compartment_id"]),
            target_compartment_id=str(raw["target_compartment_id"]),
            instance_ids=tuple(str(value) for value in raw.get("instance_ids") or []),
            recipe_name=str(raw.get("recipe") or "").strip(),
        )


@dataclass(frozen=True)
class ScanConfig:
    recipe: Recipe
    targets: tuple[Target, ...] = ()
    excluded_instance_ids: tuple[str, ...] = ()
    coverage_expectations: Mapping[str, int] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: object) -> "ScanConfig":
        if not isinstance(raw, MappingABC):
            raise ConfigError("the configuration must be a JSON object")
        if "recipe" not in raw:
            raise ConfigError("the configuration needs a recipe block")
        return cls(
            recipe=Recipe.from_dict(raw["recipe"]),
            targets=tuple(Target.from_dict(entry) for entry in raw.get("targets") or []),
            excluded_instance_ids=tuple(str(value) for value in raw.get("excluded_instance_ids") or []),
            coverage_expectations=dict(raw.get("coverage_expectations") or {}),
        )


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    detail: str
    subject: str


def load_config(path: str | Path) -> ScanConfig:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"configuration not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"configuration is not valid JSON: {exc}") from exc
    return ScanConfig.from_dict(raw)
