terraform {
  required_version = ">= 1.10.0, < 2.0.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 6.69.0"
    }
  }
  backend "s3" {}
}

provider "aws" {
  region              = var.aws_region
  allowed_account_ids = [var.expected_account_id]
  default_tags {
    tags = {
      Project     = var.project
      Environment = "lab"
      ManagedBy   = "Terraform"
      Owner       = "FenceSecurity"
      DataClass   = "synthetic-only"
    }
  }
}

