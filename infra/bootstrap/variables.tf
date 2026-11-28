variable "expected_account_id" {
  type        = string
  description = "Dedicated lab account."
  validation {
    condition     = can(regex("^[0-9]{12}$", var.expected_account_id))
    error_message = "Supply a twelve-digit AWS account ID."
  }
}

variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "Region for backend bucket and lab."
}

variable "project" {
  type        = string
  default     = "fence-security"
  description = "Must match the lab project prefix."
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,19}$", var.project))
    error_message = "Use a 3–20 character lower-case name prefix."
  }
}

variable "github_oidc_subject" {
  type        = string
  description = "Exact observed GitHub sub claim for environment aws-plan; no wildcard. New GitHub repos include immutable owner/repo IDs."
  validation {
    condition     = can(regex("^repo:[A-Za-z0-9_.@/-]+:environment:aws-plan$", var.github_oidc_subject)) && !strcontains(var.github_oidc_subject, "*")
    error_message = "Supply the exact repo subject ending :environment:aws-plan, including immutable IDs when present."
  }
}

variable "create_github_oidc_provider" {
  type        = bool
  default     = true
  description = "False when the account already has the GitHub OIDC provider."
}

variable "existing_github_oidc_provider_arn" {
  type        = string
  default     = ""
  description = "Existing provider ARN when create_github_oidc_provider is false."
}

