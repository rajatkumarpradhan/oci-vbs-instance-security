module "host_scan" {
  source = "../../modules/host_scan"

  compartment_id        = var.compartment_id
  display_name          = var.display_name
  agent_scan_level      = var.agent_scan_level
  port_scan_level       = var.port_scan_level
  schedule_type         = var.schedule_type
  day_of_week           = var.day_of_week
  target_compartment_id = var.target_compartment_id
  target_instance_ids   = var.target_instance_ids
}
