# Static scanner fixture. Never initialize, plan, or apply this directory.
resource "aws_subnet" "subject" {
  vpc_id                  = "vpc-00000000000000000"
  cidr_block              = "10.77.0.0/24"
  map_public_ip_on_launch = false
}
