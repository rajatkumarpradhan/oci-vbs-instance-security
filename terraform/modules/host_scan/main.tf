locals {
  target_compartment = var.target_compartment_id != "" ? var.target_compartment_id : var.compartment_id
}

resource "oci_vulnerability_scanning_host_scan_recipe" "this" {
  compartment_id = var.compartment_id
  display_name   = var.display_name
  freeform_tags  = var.freeform_tags

  agent_settings {
    scan_level = var.agent_scan_level

    agent_configuration {
      vendor = var.vendor

      cis_benchmark_settings {
        scan_level = var.cis_benchmark_scan_level
      }

      endpoint_protection_settings {
        scan_level = var.endpoint_protection_scan_level
      }
    }
  }

  port_settings {
    scan_level = var.port_scan_level
  }

  schedule {
    type        = var.schedule_type
    day_of_week = var.schedule_type == "WEEKLY" ? var.day_of_week : null
  }
}

resource "oci_vulnerability_scanning_host_scan_target" "this" {
  count = var.create_target ? 1 : 0

  compartment_id        = var.compartment_id
  target_compartment_id = local.target_compartment
  host_scan_recipe_id   = oci_vulnerability_scanning_host_scan_recipe.this.id
  display_name          = var.target_display_name
  instance_ids          = var.target_instance_ids
  freeform_tags         = var.freeform_tags
}
