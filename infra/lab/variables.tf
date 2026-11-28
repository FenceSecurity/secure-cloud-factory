variable "aws_region" {
  type        = string
  description = "AWS commercial region for the lab."
  default     = "us-east-1"
  validation {
    condition     = can(regex("^[a-z]{2}-[a-z]+-[0-9]+$", var.aws_region))
    error_message = "Supply a valid commercial AWS region name."
  }
}

variable "expected_account_id" {
  type        = string
  description = "Explicit dedicated lab account ID; provider rejects every other account."
  validation {
    condition     = can(regex("^[0-9]{12}$", var.expected_account_id))
    error_message = "Supply the twelve-digit AWS lab account ID."
  }
}

variable "project" {
  type        = string
  description = "Shared name prefix. Keep identical to the bootstrap project value."
  default     = "fence-security"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,19}$", var.project))
    error_message = "Use 3–20 lower-case letters, numbers, or hyphens, starting with a letter."
  }
}

variable "enable_cloudtrail" {
  type        = bool
  description = "Opt in to an additional multi-region management-event trail and log bucket. Review existing trails and cost first."
  default     = false
}

variable "vpc_cidr" {
  type        = string
  description = "Private RFC1918 IPv4 /16 block used only by this isolated lab."
  default     = "10.77.0.0/16"
  validation {
    condition     = can(cidrnetmask(var.vpc_cidr)) && can(regex("^10\\.[0-9]{1,3}\\.0\\.0/16$", var.vpc_cidr))
    error_message = "Use a valid 10.x.0.0/16 private network."
  }
}

