# Static scanner fixture. No deployable function archive is supplied.
resource "aws_lambda_function" "subject" {
  function_name = "scf-scanner-comparison-fictional"
  role          = "arn:aws:iam::000000000000:role/fictional-scanner-role"
  runtime       = "python3.12"
  handler       = "fixture.handler"
  filename      = "fixture-not-a-deployment.zip"
  tracing_config {
    mode = "PassThrough"
  }
}
