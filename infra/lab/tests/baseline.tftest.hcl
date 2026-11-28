mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "000000000000" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_availability_zones" {
    defaults = { names = ["us-east-1a", "us-east-1b"] }
  }
}

variables {
  expected_account_id = "000000000000"
}

run "isolated_baseline" {
  command = plan
  assert {
    condition     = length(aws_subnet.private) == 2 && alltrue([for subnet in aws_subnet.private : !subnet.map_public_ip_on_launch])
    error_message = "Both lab subnets must prohibit automatic public addresses."
  }
  assert {
    condition     = length(aws_default_security_group.closed.ingress) == 0 && length(aws_default_security_group.closed.egress) == 0
    error_message = "The default security group must deny all ingress and egress."
  }
  assert {
    condition     = length(aws_cloudtrail.management) == 0
    error_message = "The extra CloudTrail trail must be opt in."
  }
  assert {
    condition     = module.artifacts.name == "fence-security-artifacts-000000000000-us-east-1"
    error_message = "Bucket names must be account and region scoped."
  }
}

run "audited_baseline" {
  command = plan
  variables {
    enable_cloudtrail = true
  }
  assert {
    condition     = aws_cloudtrail.management[0].is_multi_region_trail && aws_cloudtrail.management[0].enable_log_file_validation && aws_cloudtrail.management[0].enable_logging
    error_message = "Enabled audit trail must cover all regions, emit logs, and generate integrity digests."
  }
  assert {
    condition     = module.audit[0].name == "fence-security-audit-000000000000-us-east-1"
    error_message = "The audit trail must have a separate account scoped destination."
  }
}

