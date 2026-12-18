# OCI Vulnerability Scanning Service audit

Checks a host scan configuration before it is deployed, and provides the
Terraform that creates it: a host scan recipe with the OCI agent, port, CIS
benchmark and endpoint protection settings, plus a target that scopes the scan
to the instances that should be scanned.

The failure this catches is quiet: a recipe whose agent scan level is `NONE`, or
a target scoped to a compartment nobody runs workloads in, produces a green
console and no findings for months.

## What it does

- Reads a recipe, its targets, an exclusion list and per-compartment coverage
  expectations from one JSON file.
- Reports fourteen finding types: disabled scanning (critical), disabled port
  scanning or a weekly schedule with no day (high), a compartment-wide target
  or a coverage shortfall (medium), an ignored day on a daily schedule (low).
- Detects the exclusion that is not really an exclusion: an instance on the
  exclusion list that still appears in a target.
- Reports coverage per compartment so a shortfall is visible before the
  quarterly review.

## Quick start

```bash
python3 -m vbs_audit.cli samples/scan-config.json
python3 -m vbs_audit.cli samples/scan-config-broken.json --format json
```

The clean sample reports `findings 0` and exits `0`. The deliberately broken
sample reports 10 findings (critical 1, high 3, medium 5, low 1) and exits `1`.

## Terraform

`terraform/modules/host_scan` creates:

- `oci_vulnerability_scanning_host_scan_recipe` with the agent configuration
  (vendor OCI, CIS benchmark level, endpoint protection level), port settings
  and a `DAILY` or `WEEKLY` schedule. The day is only sent for weekly schedules.
- `oci_vulnerability_scanning_host_scan_target` when `create_target = true`,
  defaulting the target compartment to the recipe compartment and taking an
  instance list.

The module validates its own contract: scan levels must be `NONE`, `LIGHT` or
`STANDARD`, the schedule type `DAILY` or `WEEKLY`, the day a real day name, and
any instance id an instance OCID.

## Tests

```bash
python3 -m unittest discover -s tests -v     # 29 tests
cd terraform/environments/dev
terraform init -backend=false
terraform test                                # 4 runs, 7 assertions, 2 expected failures
```

The Python suite covers every rule, the loader's error paths, the clean and
broken samples and the CLI's exit codes. The Terraform tests plan against
`mock_provider "oci"` and assert on planned values, including the target
compartment fallback.

## Deployment status

**Not deployed.** No host scan recipe or target has been created in a live
tenancy. The Terraform has been through `terraform fmt -check`, `terraform
validate` and `terraform test` with a mocked provider only. The configurations
in `samples/` are hand-written fixtures with placeholder OCIDs, not exports from
a real tenancy. Running this for real needs a tenancy OCID, a compartment with
compute instances, the Vulnerability Scanning service enabled, and permissions
to create recipes and targets.

## Layout

```
vbs_audit/         configuration model, rules, coverage, CLI
samples/           one clean and one deliberately broken configuration
docs/              rule reference and configuration shape
terraform/modules/ host scan recipe and target
terraform/environments/dev  environment plus mocked tests
tests/             unittest suite
```
