# Ancillary ACL probe: all public-access blocks explicitly disabled. Static only.
# Static scanner fixture. Never initialize, plan, or apply this directory.
resource "aws_s3_bucket" "subject" {
  bucket = "scf-scanner-comparison-fictional"
}

resource "aws_s3_bucket_acl" "subject" {
  bucket = aws_s3_bucket.subject.id
  acl    = "public-read-write"
}

resource "aws_s3_bucket_versioning" "subject" {
  bucket = aws_s3_bucket.subject.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "subject" {
  bucket = aws_s3_bucket.subject.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "subject" {
  bucket                  = aws_s3_bucket.subject.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}
