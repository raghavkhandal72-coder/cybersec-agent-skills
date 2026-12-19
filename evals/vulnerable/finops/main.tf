# Intentionally wasteful sample for finops-killer evals.
resource "aws_nat_gateway" "main" {
  allocation_id = aws_eip.nat.id
  subnet_id     = aws_subnet.public.id
}

resource "aws_eip" "nat" {}

resource "aws_instance" "app" {
  instance_type = "m5.4xlarge"
  ami           = "ami-0123456789abcdef0"

  root_block_device {
    volume_type = "gp2"
    volume_size = 500
  }
}

resource "aws_dynamodb_table" "events" {
  name         = "events"
  billing_mode = "PROVISIONED"
  hash_key     = "id"
}
