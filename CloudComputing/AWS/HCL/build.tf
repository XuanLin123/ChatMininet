
provider "aws" {
  region = "us-east-1"
}
resource "aws_vpc" "mark_vpc" {
  cidr_block = "10.0.1.0/24"
  tags = {
    Name = "mark-vpc"
  }
}
resource "aws_subnet" "mark_vpc_subnet1" {
  vpc_id            = aws_vpc.mark_vpc.id
  cidr_block        = "10.0.1.0/24"
  availability_zone = "us-east-1a"
  tags = {
    Name = "mark-vpc-subnet1"
  }
}
resource "aws_internet_gateway" "mark_vpc_igw" {
  vpc_id = aws_vpc.mark_vpc.id
  tags = {
    Name = "mark-vpc-igw"
  }
}
resource "aws_route_table" "mark_vpc_rt" {
    vpc_id = aws_vpc.mark_vpc.id

    route {
        cidr_block = "0.0.0.0/0"
        gateway_id = aws_internet_gateway.mark_vpc_igw.id
    }

    tags = {
        Name = "mark-vpc-rt"
    }
}
resource "aws_route_table_association" "mark_vpc_rt_assoc" {
  subnet_id = aws_subnet.mark_vpc_subnet1.id
  route_table_id = aws_route_table.mark_vpc_rt.id
}
resource "aws_security_group" "EC2_1_sg" {
  name        = "EC2-1-sg"
  vpc_id      = aws_vpc.mark_vpc.id
  description = "security for ec2--EC2-1"
  ingress {
    from_port   = 443
    to_port     = 443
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
    Name = "EC2-1-sg"
  }
}
resource "aws_security_group" "EC2_2_sg" {
  name        = "EC2-2-sg"
  vpc_id      = aws_vpc.mark_vpc.id
  description = "security for ec2--EC2-2"
  ingress {
    from_port   = 443
    to_port     = 443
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
    Name = "EC2-2-sg"
  }
}
resource "aws_security_group" "mark_vpc_sg" {
  name        = "mark-vpc-sg"
  vpc_id      = aws_vpc.mark_vpc.id
  description = "security for mark-vpc : Allow HTTP , Allow SSH"
  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "mark-vpc-sg"
  }
}
resource "aws_instance" "EC2_1" {
  ami               = "ami-005fc0f236362e99f"
  instance_type     = "t2.micro"
  subnet_id         = aws_subnet.mark_vpc_subnet1.id
  availability_zone = "us-east-1a"
  key_name          = "markhost"
  private_ip        = "10.0.1.4"
  associate_public_ip_address = true
  iam_instance_profile = "SSMInstanceProfile"

  vpc_security_group_ids = [
      aws_security_group.mark_vpc_sg.id ,
      aws_security_group.EC2_1_sg.id ,
  ]

  tags = {
    Name = "EC2-1"
  }
}
resource "aws_instance" "EC2_2" {
  ami               = "ami-005fc0f236362e99f"
  instance_type     = "t2.micro"
  subnet_id         = aws_subnet.mark_vpc_subnet1.id
  availability_zone = "us-east-1a"
  key_name          = "markhost"
  private_ip        = "10.0.1.5"
  associate_public_ip_address = true
  iam_instance_profile = "SSMInstanceProfile"

  vpc_security_group_ids = [
      aws_security_group.EC2_2_sg.id ,
      aws_security_group.mark_vpc_sg.id ,
  ]

  tags = {
    Name = "EC2-2"
  }
}
