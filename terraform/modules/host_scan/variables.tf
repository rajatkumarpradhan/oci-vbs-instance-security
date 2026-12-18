variable "compartment_id" {
  description = "Compartment that owns the host scan recipe and target."
  type        = string

  validation {
    condition     = can(regex("^ocid1\\.compartment\\.", var.compartment_id))
    error_message = "compartment_id must be a compartment OCID."
  }
}

variable "display_name" {
  description = "Recipe name."
  type        = string
  default     = "prod-host-scan"

  validation {
    condition     = length(trimspace(var.display_name)) > 0
    error_message = "display_name must not be empty."
  }
}

variable "agent_scan_level" {
  description = "Agent scan level. NONE installs no agent, which the audit treats as critical."
  type        = string
  default     = "STANDARD"

  validation {
    condition     = contains(["NONE", "LIGHT", "STANDARD"], var.agent_scan_level)
    error_message = "agent_scan_level must be NONE, LIGHT or STANDARD."
  }
}

variable "port_scan_level" {
  description = "Port scan level."
  type        = string
  default     = "STANDARD"

  validation {
    condition     = contains(["NONE", "LIGHT", "STANDARD"], var.port_scan_level)
    error_message = "port_scan_level must be NONE, LIGHT or STANDARD."
  }
}

variable "cis_benchmark_scan_level" {
  description = "CIS benchmark scan level."
  type        = string
  default     = "STANDARD"

  validation {
    condition     = contains(["NONE", "LIGHT", "STANDARD"], var.cis_benchmark_scan_level)
    error_message = "cis_benchmark_scan_level must be NONE, LIGHT or STANDARD."
  }
}

variable "endpoint_protection_scan_level" {
  description = "Endpoint protection scan level."
  type        = string
  default     = "STANDARD"

  validation {
    condition     = contains(["NONE", "LIGHT", "STANDARD"], var.endpoint_protection_scan_level)
    error_message = "endpoint_protection_scan_level must be NONE, LIGHT or STANDARD."
  }
}

variable "vendor" {
  description = "Host scan agent vendor."
  type        = string
  default     = "OCI"

  validation {
    condition     = var.vendor == "OCI"
    error_message = "the module only supports the OCI host scan agent."
  }
}

variable "schedule_type" {
  description = "Scan schedule type."
  type        = string
  default     = "WEEKLY"

  validation {
    condition     = contains(["DAILY", "WEEKLY"], var.schedule_type)
    error_message = "schedule_type must be DAILY or WEEKLY."
  }
}

variable "day_of_week" {
  description = "Day the weekly scan runs. Ignored for DAILY schedules."
  type        = string
  default     = "SUNDAY"

  validation {
    condition = (
      contains(["SUNDAY", "MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY"], var.day_of_week) &&
      (var.schedule_type != "WEEKLY" || var.day_of_week != "")
    )
    error_message = "day_of_week must be a day name, and a WEEKLY schedule needs one."
  }
}

variable "create_target" {
  description = "Create a host scan target for the recipe."
  type        = bool
  default     = true
}

variable "target_display_name" {
  description = "Target name."
  type        = string
  default     = "prod-app-tier"
}

variable "target_compartment_id" {
  description = "Compartment whose instances are scanned."
  type        = string
  default     = ""

  validation {
    condition     = var.target_compartment_id == "" || can(regex("^ocid1\\.compartment\\.", var.target_compartment_id))
    error_message = "target_compartment_id must be empty or a compartment OCID."
  }
}

variable "target_instance_ids" {
  description = "Instances to scan. An empty list scans the whole target compartment."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for instance_id in var.target_instance_ids : can(regex("^ocid1\\.instance\\.", instance_id))])
    error_message = "target_instance_ids must contain instance OCIDs."
  }
}

variable "freeform_tags" {
  description = "Free-form tags applied to every resource."
  type        = map(string)
  default     = {}
}
