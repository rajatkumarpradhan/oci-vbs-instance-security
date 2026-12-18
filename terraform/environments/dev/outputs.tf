output "recipe_id" {
  description = "OCID of the host scan recipe."
  value       = module.host_scan.recipe_id
}

output "recipe_display_name" {
  description = "Name of the host scan recipe."
  value       = module.host_scan.recipe_display_name
}

output "agent_scan_level" {
  description = "Agent scan level of the recipe."
  value       = module.host_scan.agent_scan_level
}

output "target_created" {
  description = "Whether a host scan target was created."
  value       = module.host_scan.target_created
}

output "target_compartment_id" {
  description = "Compartment the target scans."
  value       = module.host_scan.target_compartment_id
}
