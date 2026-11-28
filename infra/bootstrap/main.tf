data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  prefix     = "arn:${data.aws_partition.current.partition}"
  state_name = "${var.project}-tfstate-${data.aws_caller_identity.current.account_id}-${var.aws_region}"
  state_arn  = "${local.prefix}:s3:::${local.state_name}"
  lab_key    = "secure-cloud-factory/lab.tfstate"
  oidc_arn   = var.create_github_oidc_provider ? aws_iam_openid_connect_provider.github[0].arn : var.existing_github_oidc_provider_arn
  bucket_arns = [
    "${local.prefix}:s3:::${var.project}-artifacts-${data.aws_caller_identity.current.account_id}-${var.aws_region}",
    "${local.prefix}:s3:::${var.project}-audit-${data.aws_caller_identity.current.account_id}-${var.aws_region}"
  ]
}

resource "aws_s3_bucket" "state" {
  bucket        = local.state_name
  force_destroy = false
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket                  = aws_s3_bucket.state.bucket
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "state" {
  bucket = aws_s3_bucket.state.bucket
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.bucket
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.bucket
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_policy" "state" {
  bucket = aws_s3_bucket.state.bucket
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [local.state_arn, "${local.state_arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false", "aws:PrincipalIsAWSService" = "false" } }
    }]
  })
}

resource "aws_iam_openid_connect_provider" "github" {
  count          = var.create_github_oidc_provider ? 1 : 0
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

resource "aws_iam_role" "plan" {
  name                 = "${var.project}-github-plan"
  description          = "Read lab configuration and one state object; only lock objects can be written. No cloud apply permission."
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = local.oidc_arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = var.github_oidc_subject
        }
      }
    }]
  })
  lifecycle {
    precondition {
      condition     = var.create_github_oidc_provider || can(regex("^arn:aws:iam::[0-9]{12}:oidc-provider/token\\.actions\\.githubusercontent\\.com$", var.existing_github_oidc_provider_arn))
      error_message = "Supply the existing GitHub OIDC provider ARN or enable provider creation."
    }
  }
}

resource "aws_iam_role_policy" "plan" {
  name = "read-lab-and-lock-state"
  role = aws_iam_role.plan.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "ReadNetworkMetadata"
        Effect    = "Allow"
        Action    = ["ec2:DescribeVpcs", "ec2:DescribeVpcAttribute", "ec2:DescribeSubnets", "ec2:DescribeRouteTables", "ec2:DescribeSecurityGroups", "ec2:DescribeAvailabilityZones", "ec2:DescribeTags", "ec2:DescribeNetworkAcls"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.aws_region } }
      },
      {
        Sid    = "ReadLabBucketConfiguration"
        Effect = "Allow"
        Action = [
          "s3:GetBucketLocation", "s3:GetBucketTagging", "s3:GetBucketAcl", "s3:GetBucketPolicy",
          "s3:GetBucketPolicyStatus", "s3:GetBucketPublicAccessBlock", "s3:GetBucketVersioning",
          "s3:GetEncryptionConfiguration", "s3:GetBucketOwnershipControls", "s3:GetLifecycleConfiguration",
          "s3:GetBucketLogging", "s3:GetBucketWebsite", "s3:GetBucketCORS", "s3:GetReplicationConfiguration",
          "s3:GetAccelerateConfiguration", "s3:GetBucketRequestPayment", "s3:GetBucketObjectLockConfiguration"
        ]
        Resource = local.bucket_arns
      },
      {
        Sid      = "ReadTrail"
        Effect   = "Allow"
        Action   = ["cloudtrail:GetTrail", "cloudtrail:GetTrailStatus", "cloudtrail:GetEventSelectors", "cloudtrail:ListTags", "cloudtrail:GetInsightSelectors"]
        Resource = "${local.prefix}:cloudtrail:${var.aws_region}:${data.aws_caller_identity.current.account_id}:trail/${var.project}-management"
      },
      {
        Sid       = "ListStatePrefix"
        Effect    = "Allow"
        Action    = "s3:ListBucket"
        Resource  = local.state_arn
        Condition = { StringLike = { "s3:prefix" = [local.lab_key, "${local.lab_key}.tflock"] } }
      },
      {
        Sid      = "ReadState"
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "${local.state_arn}/${local.lab_key}"
      },
      {
        Sid      = "ManageOnlyStateLock"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
        Resource = "${local.state_arn}/${local.lab_key}.tflock"
      }
    ]
  })
}

