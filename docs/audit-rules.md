# Audit rules

The audit reads one host scan configuration: a recipe plus its targets, plus an
optional exclusion list and per-compartment coverage expectations. It answers
whether the scanning that is configured would actually tell anyone about a
vulnerable host.

| Code | Severity | What it catches |
| --- | --- | --- |
| `SCAN_LEVEL_DISABLED` | critical | The recipe's agent scan level is `NONE`, so no scanning agent is installed on the hosts. |
| `PORT_SCAN_DISABLED` | high | Port scanning is off, so open services are never reported. |
| `UNKNOWN_SCAN_LEVEL` | high | A scan level outside `NONE`, `LIGHT`, `STANDARD`. |
| `INVALID_SCHEDULE_TYPE` | high | A schedule type outside `DAILY`, `WEEKLY`, or a `day_of_week` that is not a day name. |
| `WEEKLY_SCHEDULE_WITHOUT_DAY` | high | A weekly schedule with no day, which the service cannot resolve. |
| `DAY_OF_WEEK_ON_DAILY_SCHEDULE` | low | A day set on a daily schedule, where it is ignored. |
| `CIS_BENCHMARK_NOT_ENABLED` | medium | CIS benchmark scanning off, so host hardening drift is invisible. |
| `ENDPOINT_PROTECTION_DISABLED` | medium | Endpoint protection scanning off, so installed agent health is unchecked. |
| `NO_TARGETS` | high | A recipe with no target scans nothing. |
| `COMPARTMENT_WIDE_TARGET` | medium | A target with no instance list, which scans every instance in the target compartment including ones nobody meant to include. |
| `TARGET_COMPARTMENT_MISMATCH` | medium | A target that lives in one compartment and scans another. |
| `EXCLUDED_INSTANCE_STILL_TARGETED` | high | An instance on the exclusion list that still appears in a target, so the exclusion is a false comfort. |
| `DUPLICATE_TARGET` | low | Two targets with the same name. |
| `COVERAGE_BELOW_EXPECTATION` | medium | A compartment targets fewer instances than its declared expectation. |

## Configuration shape

```json
{
  "recipe": {
    "display_name": "prod-host-scan",
    "agent_settings": {
      "scan_level": "STANDARD",
      "cis_benchmark_scan_level": "STANDARD",
      "endpoint_protection_scan_level": "STANDARD",
      "vendor": "OCI"
    },
    "port_settings": { "scan_level": "STANDARD" },
    "schedule": { "type": "WEEKLY", "day_of_week": "SUNDAY" }
  },
  "targets": [
    {
      "display_name": "prod-app-tier",
      "compartment_id": "ocid1.compartment.oc1..prod",
      "target_compartment_id": "ocid1.compartment.oc1..prod",
      "instance_ids": ["ocid1.instance.oc1..a1", "ocid1.instance.oc1..a2"],
      "recipe": "prod-host-scan"
    }
  ],
  "excluded_instance_ids": [],
  "coverage_expectations": { "ocid1.compartment.oc1..prod": 2 }
}
```

The same shape is what `terraform/environments/dev` builds from variables, so a
finding maps onto one variable change.

## Exit codes

`0` when nothing critical or high was found, `1` when something was, `2` when
the configuration cannot be read.
