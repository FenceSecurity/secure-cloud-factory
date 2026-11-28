data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  suffix     = "${data.aws_caller_identity.current.account_id}-${var.aws_region}"
  audit_name = "${var.project}-audit-${local.suffix}"
  audit_arn  = "arn:${data.aws_partition.current.partition}:s3:::${local.audit_name}"
  trail_name = "${var.project}-management"
  trail_arn  = "arn:${data.aws_partition.current.partition}:cloudtrail:${var.aws_region}:${data.aws_caller_identity.current.account_id}:trail/${local.trail_name}"
}

module "artifacts" {
  source = "../modules/private-bucket"
  name   = "${var.project}-artifacts-${local.suffix}"
}

resource "aws_vpc" "lab" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "${var.project}-isolated" }
}

resource "aws_subnet" "private" {
  count                   = 2
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, count.index)
  availability_zone       = data.aws_availability_zones.available.names[count.index]
  map_public_ip_on_launch = false
  tags                    = { Name = "${var.project}-private-${count.index + 1}" }
}

resource "aws_route_table" "isolated" {
  vpc_id = aws_vpc.lab.id
  route  = []
  tags   = { Name = "${var.project}-local-only" }
  # VPC-local route only. No internet/NAT gateway exists in this project.
}

resource "aws_route_table_association" "private" {
  count          = 2
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.isolated.id
}

resource "aws_default_security_group" "closed" {
  vpc_id  = aws_vpc.lab.id
  ingress = []
  egress  = []
  tags    = { Name = "${var.project}-default-deny" }
}

module "audit" {
  count  = var.enable_cloudtrail ? 1 : 0
  source = "../modules/private-bucket"
  name   = local.audit_name
  additional_statements = [
    {
      Sid       = "CloudTrailBucketCheck"
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "s3:GetBucketAcl"
      Resource  = local.audit_arn
      Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
    },
    {
      Sid       = "CloudTrailAccountPrefixWrite"
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "s3:PutObject"
      Resource  = "${local.audit_arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
      Condition = {
        StringEquals = {
          "s3:x-amz-acl"  = "bucket-owner-full-control"
          "aws:SourceArn" = local.trail_arn
        }
      }
    }
  ]
}

resource "aws_cloudtrail" "management" {
  count                         = var.enable_cloudtrail ? 1 : 0
  name                          = local.trail_name
  s3_bucket_name                = module.audit[0].name
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  enable_logging                = true
  event_selector {
    read_write_type           = "All"
    include_management_events = true
  }
  # Wait for the complete module, including its delivery bucket policy.
  depends_on = [module.audit]
}

