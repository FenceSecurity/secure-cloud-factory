# Static scanner fixture. Never initialize, plan, or apply this directory.
resource "aws_cloudtrail" "subject" {
  name                          = "scf-comparison-fictional-trail"
  s3_bucket_name                = "scf-comparison-fictional-logs"
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_logging                = true
  enable_log_file_validation    = false
}
