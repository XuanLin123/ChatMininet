# 創建 Security Group 並附加規則
resource "aws_security_group" "mark_sg" {
  name        = "mark-security-group"
  description = "Security group for my application"
  vpc_id      = aws_vpc.mark_vpc.id

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "mark-security-group"
  }
}