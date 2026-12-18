variable "tenancy_ocid" {
  description = "Tenancy OCID used to authenticate the provider."
  type        = string

  validation {
    condition     = can(regex("^ocid1\\.tenancy\\.", var.tenancy_ocid))
    error_message = "tenancy_ocid must be an OCI tenancy OCID."
  }
}

variable "region" {
  description = "Region the scanning service runs in."
  type        = string
  default     = "ap-mumbai-1"
}

variable "compartment_id" {
  description = "Compartment that owns the recipe and target."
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
}

variable "agent_scan_level" {
  description = "Agent scan level."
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
  description = "Day the weekly scan runs."
  type        = string
  default     = "SUNDAY"

  validation {
    condition     = contains(["SUNDAY", "MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY"], var.day_of_week)
    error_message = "day_of_week must be a day name."
  }
}

variable "target_compartment_id" {
  description = "Compartment whose instances are scanned. Empty means the recipe compartment."
  type        = string
  default     = ""
}

variable "target_instance_ids" {
  description = "Instances to scan. Empty scans the whole target compartment."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for instance_id in var.target_instance_ids : can(regex("^ocid1\\.instance\\.", instance_id))])
    error_message = "target_instance_ids must contain instance OCIDs."
  }
}
