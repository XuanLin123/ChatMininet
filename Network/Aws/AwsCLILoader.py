import os
import subprocess

from mininet.term import makeTerms



def UpdateCLI(CLI , AwsNetwork) : 
    setattr(CLI , "AwsNetwork" , AwsNetwork)

    Update_do_xterm     (CLI)
    Load_do_listaws     (CLI)
    # Load_do_add_awsec2  (CLI)
    # Load_do_del_awsec2  (CLI)



def Update_do_xterm(CLI) : 
    def do_xterm(self, line, term='xterm'):
        args = line.split()
        if not args:
            error(f'usage: {term} node1 node2 ...\n')
            return

        for arg in args:
            if arg not in self.mn:
                error(f"node '{arg}' not in network\n")
                continue

            node = self.mn[arg]
            vpc_list, ec2_list = (
                getattr(
                    self.mn , f"aws_{class_name}s"
                ) for class_name in ("vpc", "ec2")
            )

            if any(node.name == aws_node_item.name for aws_node_item in vpc_list) : 
                print("VPC has no instance to let you open xterm")
                return

            if any(node.name == aws_node_item.name for aws_node_item in ec2_list) : 
                if not node.enable_ssmagent : 
                    print("EC2<{node.name}> enable-ssmagent={node.enable_ssmagent} -> not allow to connect this ec2!")
                    return
                cmd_getec2id = [
                    "aws", "ec2", "describe-instances",
                    "--filters", f"Name=tag:Name,Values={node}",
                    "--query", "Reservations[*].Instances[*].InstanceId",
                    "--output", "text"
                ]
                print("EC2 needs to use ssm-agent to connect it. (still launching...)")
                try:
                    ec2_id = subprocess.check_output(cmd_getec2id, text=True).strip()
                    subprocess.Popen(['xterm', '-e', f'aws ssm start-session --target {ec2_id}'])
                except subprocess.CalledProcessError:
                    print(f"Failed to retrieve EC2 ID for {node}")
                except Exception as e:
                    print(f"Error opening xterm for {node}: {e}")
                return

            self.mn.terms += makeTerms([node], term=term)

    setattr(CLI , "do_xterm", do_xterm)



def Load_do_listaws(CLI) : 
    def do_awslist(self, line) : 
        args = line.split()

        if args[0] == "ec2":
            os.system("aws ec2 describe-instances --query \"Reservations[*].Instances[*].{InstanceName:(Tags[?Key=='Name'].Value | [0]), State:State.Name}\" --output text")
        elif args[0] == "vpc":
            os.system("aws ec2 describe-vpcs --query \"Vpcs[*].{VpcName:(Tags[?Key=='Name'].Value | [0]), State:State}\" --output text")
        elif args[0] == "subnet":
            os.system("aws ec2 describe-subnets --query \"Subnets[*].{SubnetName:(Tags[?Key=='Name'].Value | [0]), VpcId:VpcId, State:State}\" --output table")
        elif args[0] == "sg":
            os.system("aws ec2 describe-security-groups --query \"SecurityGroups[*].{GroupName:GroupName}\" --output text")
        else:
            print(f"Invalid argument: {args[0]}")
            print("Usage: awslist <ec2|vpc|subnet|sg>")

    setattr(CLI , "do_awslist" , do_awslist)
    


def Load_do_add_awsec2(CLI) : 
    # Enter the command : 'add_awsec2 [EC2-name] [EC2-parameters]'

    # aws ec2 run-instances \
    # --image-id ami-xxxxxxxxxxxxxx    \ # 替換成需要的 AMI ID
    # --count 1                        \ # 要創建的實例數量
    # --instance-type t2.micro         \ # 選擇實例類型
    # --key-name YourKeyPair           \ # 替換為您的密鑰對名稱
    # --subnet-id subnet-xxxxxxxx      \ # 替換為目標子網 ID
    # --security-group-ids sg-xxxxxxxx \ # 替換為目標安全群組 ID
    # --associate-public-ip-address      # 如果需要公有 IP 這行可以保留

    def do_add_awsec2(self, line) : 
        args = line.split()

        # 檢查是否有重複名稱的EC2
        # 讀取每個arg，並用=作為分割線，轉換成key&value的形式
        # 透過臨時的subprocess指令找到name對應的id
        # 如果指令中沒有提到對應的參數，系統自動採用default

        command_params = {"name" : args[0]}
        for arg in args[1:] : 
            print(arg , end=" , ")
            key , value = arg.split('=')
            command_params.update({key : value})

        command_params_map = {
            "os" : {"default" : "ami-005fc0f236362e99f"} , 
            "hd" : {"default" :        "t2.micro"      } , 
        }

        build_command = {}
        for build_component in [
            "os" , "hd" , "vpc" , "subnet" , "sg" , "enable-ssmagent"
        ] : 
            # 如果沒有給subnet，系統會從VPC內部自動分配一個subnet給ec2
            command_params.get(build_component , command_params_map[build_component]["default"])

        print("\nadd awsec2 function not implement yet")

    setattr(CLI , "do_add_awsec2" , do_add_awsec2)



def Load_do_del_awsec2(CLI) : 
    # Enter the command : 'del_awsec2 [EC2-name] [EC2-parameters]'
    def do_del_awsec2(self, line) : 
        print("del awsec2 function not implement yet")

    setattr(CLI , "do_del_awsec2" , do_del_awsec2)