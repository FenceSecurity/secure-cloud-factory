output "state_bucket" {
  value = aws_s3_bucket.state.bucket
}

output "github_plan_role_arn" {
  value = aws_iam_role.plan.arn
}

output "backend_configuration" {
  value = {
    bucket       = aws_s3_bucket.state.bucket
    key          = local.lab_key
    region       = var.aws_region
    encrypt      = true
    use_lockfile = true
  }
}

