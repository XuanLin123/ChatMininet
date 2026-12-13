# 創建 VPC
resource "aws_vpc" "mark_vpc" {
  cidr_block = "10.0.0.0/16"
  tags = {
    Name = "mark-vpc"
  }
}

# 在 VPC 中創建一個 Subnet
resource "aws_subnet" "mark_subnet" {
  vpc_id            = aws_vpc.mark_vpc.id # 修正名稱錯誤
  cidr_block        = "10.0.1.0/24"
  availability_zone = "us-east-1a" # 可根據需要更換 AZ
  tags = {
    Name = "mark-subnet"
  }
}

# 創建 Internet Gateway 並附加到 VPC
resource "aws_internet_gateway" "mark_igw" {
  vpc_id = aws_vpc.mark_vpc.id
  tags = {
    Name = "mark-internet-gateway"
  }
}

# 建立 Route Table 並關聯 Subnet
resource "aws_route_table" "mark_route_table" {
  vpc_id = aws_vpc.mark_vpc.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.mark_igw.id
  }

  tags = {
    Name = "mark-route-table"
  }
}

# 將 Route Table 與 Subnet 關聯
resource "aws_route_table_association" "mark_route_table_assoc" {
  subnet_id      = aws_subnet.mark_subnet.id
  route_table_id = aws_route_table.mark_route_table.id
}