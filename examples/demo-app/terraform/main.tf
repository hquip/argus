provider "aws" {
  region     = "us-east-1"
  secret_key = "wJalrDemoOnlyK7MDENGbPxRfiCY"
}

resource "aws_s3_bucket" "reports" {
  bucket = "demo-reports"
  acl    = "public-read"
}

resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "users" {
  engine            = "postgres"
  username          = "admin"
  password          = "SuperSecret-Db-42"
  storage_encrypted = false
}

resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size              = 20
}
