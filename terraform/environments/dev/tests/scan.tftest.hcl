# Unit tests for the host scan module. The provider is mocked, so the tests
# plan the resources and assert on planned values without credentials.
mock_provider "oci" {}

variables {
  tenancy_ocid   = "ocid1.tenancy.oc1..aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  region         = "ap-mumbai-1"
  compartment_id = "ocid1.compartment.oc1..aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}

run "plans_a_weekly_standard_scan" {
  command = plan

  assert {
    condition     = module.host_scan.agent_scan_level == "STANDARD"
    error_message = "the recipe should install a standard scanning agent."
  }

  assert {
    condition     = module.host_scan.port_scan_level == "STANDARD"
    error_message = "port scanning should be enabled."
  }

  assert {
    condition     = module.host_scan.schedule_type == "WEEKLY"
    error_message = "the schedule should default to weekly."
  }

  assert {
    condition     = module.host_scan.recipe_display_name == "prod-host-scan"
    error_message = "the recipe should carry the configured name."
  }

  assert {
    condition     = module.host_scan.target_created == true
    error_message = "a target should be created by default."
  }
}

run "targets_a_specific_instance_list" {
  command = plan

  variables {
    target_instance_ids = ["ocid1.instance.oc1.ap-mumbai-1.aaaaaaaaexample"]
  }

  assert {
    condition     = module.host_scan.target_created == true
    error_message = "a target should still be created."
  }

  assert {
    condition     = module.host_scan.target_compartment_id == "ocid1.compartment.oc1..aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    error_message = "an empty target compartment should fall back to the recipe compartment."
  }
}

run "rejects_a_disabled_agent_scan_level" {
  command = plan

  variables {
    agent_scan_level = "MAXIMUM"
  }

  expect_failures = [var.agent_scan_level]
}

run "rejects_a_monthly_schedule" {
  command = plan

  variables {
    schedule_type = "MONTHLY"
  }

  expect_failures = [var.schedule_type]
}
