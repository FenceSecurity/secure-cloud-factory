mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "000000000000" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

variables {
  expected_account_id               = "000000000000"
  github_oidc_subject               = "repo:FenceSecurity@123456/secure-cloud-factory@789012:environment:aws-plan"
  create_github_oidc_provider       = false
  existing_github_oidc_provider_arn = "arn:aws:iam::000000000000:oidc-provider/token.actions.githubusercontent.com"
}

run "scoped_oidc_role" {
  command = plan
  assert {
    condition     = jsondecode(aws_iam_role.plan.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == var.github_oidc_subject
    error_message = "OIDC subject must exactly match the configured repository and environment."
  }
  assert {
    condition     = jsondecode(aws_iam_role.plan.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:aud"] == "sts.amazonaws.com"
    error_message = "Only STS-audience GitHub tokens may assume the role."
  }
  assert {
    condition     = jsondecode(aws_iam_role_policy.plan.policy).Statement[4].Action == "s3:GetObject"
    error_message = "The plan role must not write Terraform state."
  }
  assert {
    condition     = endswith(jsondecode(aws_iam_role_policy.plan.policy).Statement[5].Resource, ".tflock")
    error_message = "State lock write permission must target only the lock file."
  }
}

run "wildcard_subject_rejected" {
  command = plan
  variables {
    github_oidc_subject = "repo:FenceSecurity/*:environment:aws-plan"
  }
  expect_failures = [var.github_oidc_subject]
}
