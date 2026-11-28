output "artifact_bucket" {
  description = "Synthetic lab artifact bucket."
  value       = module.artifacts.name
}

output "vpc_id" {
  value = aws_vpc.lab.id
}

output "private_subnet_ids" {
  value = aws_subnet.private[*].id
}

output "cloudtrail_enabled" {
  value = var.enable_cloudtrail
}

output "audit_bucket" {
  value = var.enable_cloudtrail ? module.audit[0].name : null
}

