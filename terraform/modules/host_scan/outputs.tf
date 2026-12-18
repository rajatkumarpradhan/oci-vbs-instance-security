output "recipe_id" {
  description = "OCID of the host scan recipe."
  value       = oci_vulnerability_scanning_host_scan_recipe.this.id
}

output "recipe_display_name" {
  description = "Name of the host scan recipe."
  value       = oci_vulnerability_scanning_host_scan_recipe.this.display_name
}

output "agent_scan_level" {
  description = "Agent scan level of the recipe."
  value       = var.agent_scan_level
}

output "port_scan_level" {
  description = "Port scan level of the recipe."
  value       = var.port_scan_level
}

output "schedule_type" {
  description = "Schedule type of the recipe."
  value       = var.schedule_type
}

output "target_created" {
  description = "Whether a host scan target was created."
  value       = var.create_target
}

output "target_compartment_id" {
  description = "Compartment the target scans."
  value       = local.target_compartment
}

output "target_id" {
  description = "OCID of the host scan target, when one was created."
  value       = var.create_target ? oci_vulnerability_scanning_host_scan_target.this[0].id : null
}
