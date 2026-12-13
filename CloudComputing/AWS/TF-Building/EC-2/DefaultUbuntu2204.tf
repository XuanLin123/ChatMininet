# 創建 EC2 實例並關聯 VPC 和 Security Group
resource "aws_instance" "terraform_instance" {
  ami               = "ami-005fc0f236362e99f" # 使用合適的 AMI ID (例如 Amazon Linux 2)
  instance_type     = "t2.micro"
  subnet_id         = aws_subnet.mark_subnet.id
  availability_zone = "us-east-1a"   # 保持與子網一致
  key_name          = "markhost" # 替換為你的 SSH 金鑰名稱

  # 關聯 Security Group
  vpc_security_group_ids = [aws_security_group.mark_sg.id]

  tags = {
    Name = "Terraform_Instance"
  }
}