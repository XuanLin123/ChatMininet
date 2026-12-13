import subprocess
import os
import sys
import time
import json
import importlib
import inspect
import ipaddress

from itertools import zip_longest



def LoadAwsNetwork(network , mn_file) : 
    with open(mn_file , 'r') as f : 
        LoadedTopology = json.load(f) 
    aws_topo = LoadedTopology["aws"]
    aws_link = LoadedTopology["links"]
    aws_topo.update({"links" : aws_link})

    aws_network = AwsNetwork(aws_topo)
    setattr(network , "AwsNetwork" , aws_network)
    
    network.AwsNetwork.AddAwsItemsIntoNetwork(network=network)



def Update_do_xterm(CLI) : 
    from mininet.term import makeTerms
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
                getattr(self.mn , f"aws_{class_name}s") for class_name in ("vpc", "ec2")
            )

            if any(node.name == aws_node_item.name for aws_node_item in vpc_list) : 
                print("VPC has no instance to let you open xterm")
                return

            if any(node.name == aws_node_item.name for aws_node_item in ec2_list) : 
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
    # return CLI



class AwsNetwork() : 
    def __init__(self , aws_topo) : 
        # -------------------------------------------------------------------------------------------------------
        self.NetworkTopo = aws_topo

        self.VPCNetwork  = aws_topo["vpc"]
        self.EC2Instance = aws_topo["ec2"]
        self.AwsItems    = self.AwsItemsInitialize()
        
        # Get providers-------------------------------------------------------------------------------------------------------
        self.GetProviders()

        # Get Links-------------------------------------------------------------------------------------------------------
        # print(self.NetworkTopo["links"] , self.AwsItems)
        self.GetLinks()

        # Create VPC-------------------------------------------------------------------------------------------------------
        self.vpc_defaults = {
            "name": None , "region": "us-east-1a", "ip_range": None, "security_groups": None
        }
        self.BuildVPCNetworks(vpc_defaults = self.vpc_defaults)

        # Create EC2-------------------------------------------------------------------------------------------------------
        self.ec2_defaults = {
            "name": None , "ip": None, "operating_system": "ubuntu22.04", "Hardware_requirement": "t2.micro",
            "key_pair": "markhost", "security_groups": ["vpc-rules"] , "enable_ssmagent": True , "all_traffic_in":True , 
            "IamInstanceProfile": "SSMInstanceProfile" 
            # 請注意SSMInstanceProfile是開啟SSM的功能，如果使用者有自己想要安裝的profile，請確認該profile是否具備SSMInstanceProfile的SSM功能
            # 或者開發者自行添加功能
        }
        self.BuildEC2Instances(ec2_defaults = self.ec2_defaults)

        # Create subnet-------------------------------------------------------------------------------------------------------
        self.BuildSubnets()

        # Create igw-------------------------------------------------------------------------------------------------------
        self.BuildInternetGateways()

        # Create route-table-------------------------------------------------------------------------------------------------------
        self.BuildRouteTables()

        # Create sg-------------------------------------------------------------------------------------------------------
        self.rule_map = {
            "allow http"           : {"port" : 80   , "protocol" : "tcp" , "type" : "ingress"} , 
            "allow ssh"            : {"port" : 22   , "protocol" : "tcp" , "type" : "ingress"} , 
            "allow sql"            : {"port" : 3306 , "protocol" : "tcp" , "type" : "ingress"} , 
            "allow https"          : {"port" : 443  , "protocol" : "tcp" , "type" : "ingress"} , 
            "allow all traffic in" : {"port" : 0    , "protocol" : "-1"  , "type" : "egress" }
        }
        self.BuildSecurityGroups(rule_map = self.rule_map)

        # Update ec2-------------------------------------------------------------------------------------------------------
        self.ami_map = {"ubuntu22.04" : "ami-005fc0f236362e99f"}
        self.UpdateEC2Instances(ami_map = self.ami_map)

    # -------------------------------------------------------------------------------------------------------

    def AwsItemsInitialize(self) : 
        return {
            "providers" : [] ,  
            "vpc" : self.VPCNetwork  , 
            "subnet"           : {}  , 
            "internet-gateway" : {}  , 
            "route-table"      : {}  , 
            "security-group"   : {}  , 
            "ec2"   : self.EC2Instance ,
            "links" : []
        }



    def GetProviders(self) : 
        for vpc_network in self.VPCNetwork : 
            if vpc_network.get("region" , None) is None : 
                self.AwsItems["providers"].append("us-east-1")
                return
            self.AwsItems["providers"].append(vpc_network.get("region")[:-1])



    def GetLinks(self) : 
        for link in self.NetworkTopo["links"] : 
            link_status = [False , False]
            for aws_class , items in self.AwsItems.items() : 
                if items == [None] or items == {None} or aws_class == "providers" : 
                    continue
                link_status[0] = link_status[0] or any(link["src"]  == item.get("name",None) for item in items)
                link_status[1] = link_status[1] or any(link["dest"] == item.get("name",None) for item in items)
                if link_status[0] and link_status[1] : 
                    self.AwsItems["links"].append(link)
                    break
        print(self.AwsItems["links"])
        print("=====================================================")

    

    def BuildVPCNetworks(self , vpc_defaults) : 
        for vpc_id, vpc_network in enumerate(self.VPCNetwork):
            vpc_info = {key: vpc_network.get(key , vpc_defaults[key]) for key in vpc_defaults}
            self.CheckAwsNetworkRule(**vpc_info)
            vpc_network.update(**vpc_info)
        print(self.VPCNetwork)
        print("=====================================================")


    
    def BuildEC2Instances(self , ec2_defaults) : 
        for ec2_id, ec2_instance in enumerate(self.EC2Instance):
            ec2_info = {key: ec2_instance.get(key , ec2_defaults[key]) for key in ec2_defaults}
            if ec2_info["enable_ssmagent"] : 
                not any(sg_info.lower()=="allow https" for sg_info in ec2_info["security_groups"]) and ec2_info["security_groups"].append("Allow Https")
            if ec2_info["all_traffic_in"] : 
                not any(sg_info.lower()=="all traffic in" for sg_info in ec2_info["security_groups"]) and ec2_info["security_groups"].append("Allow All Traffic In")
            self.CheckAwsNetworkRule(**ec2_info)
            ec2_instance.update(**ec2_info)
        print(self.EC2Instance)
        print("=====================================================")



    def BuildSubnets(self) : 
        for vpc_network in self.VPCNetwork : 
            network     = ipaddress.IPv4Network(vpc_network.get("ip_range"))
            all_subnets = list(network.subnets(new_prefix=24))
            avaliable_subnets = []

            for ec2_instance in self.EC2Instance : 
                ec2_ip = ipaddress.IPv4Address(ec2_instance["ip"])
                for subnet in all_subnets : 
                    (ec2_ip in subnet and subnet not in avaliable_subnets) and avaliable_subnets.append(subnet)
            
            self.AwsItems["subnet"].update({vpc_network["name"] : []})
            for subnet_id , avaliable_subnet in enumerate(avaliable_subnets) : 
                self.AwsItems["subnet"][vpc_network["name"]].append({
                    "name"          : f"{vpc_network["name"]}-subnet{subnet_id+1}" ,
                    "vpc-id"        : vpc_network["name"] , 
                    "cidr-block"    : str(avaliable_subnet)    , 
                    "avalible-zone" : vpc_network["region"]
                })



    def BuildInternetGateways(self) : 
        for vpc_network in self.VPCNetwork : 
            self.AwsItems["internet-gateway"].update({vpc_network["name"] : []})
            self.AwsItems["internet-gateway"][vpc_network["name"]].append({
                "name"   : f"{vpc_network["name"]}-igw" , 
                "vpc-id" : vpc_network["name"]
            })



    def BuildRouteTables(self) : 
        for vpc_network in self.VPCNetwork : 
            self.AwsItems["route-table"].update({vpc_network["name"] : []})
            self.AwsItems["route-table"][vpc_network["name"]].append({
                "name" : f"{vpc_network["name"]}-rt" , 
                "vpc-id" : vpc_network["name"] , 
                "route" : [{"subnet-id" : subnet.get("name")} for subnet in self.AwsItems["subnet"][vpc_network["name"]]]
            })



    def BuildSecurityGroups(self , rule_map) : 
        # Build sg of vpc
        for vpc_network in self.VPCNetwork : 
            self.AwsItems["security-group"].update({vpc_network["name"] : 
                {
                    "name" : f"{vpc_network["name"]}-sg" , 
                    "vpc-id" : vpc_network["name"] , 
                    "description" : f"security for {vpc_network["name"]} : {' , '.join(rule for rule in vpc_network['security_groups'])}" , 
                    "ingress" : [] , "egress" : []
                }
            })

            for rule in vpc_network["security_groups"] : 
                rule_type , from_port , to_port , protocol , cidr_blocks , cidr_mask = [
                    segment for segment in zip_longest(rule.lower().split('/'), range(6), fillvalue=None)
                ]
                rule_type, from_port, to_port, protocol, cidr_blocks , cidr_mask = [
                    item[0] for item in [rule_type, from_port, to_port, protocol, cidr_blocks, cidr_mask]
                ]
                cidr_blocks = f"{cidr_blocks}/{cidr_mask}" if (cidr_blocks is not None) else None
                ingress = {
                    "from-port"   : rule_map[rule_type]["port"]     if from_port is None else from_port , 
                    "to-port"     : rule_map[rule_type]["port"]     if to_port   is None else to_port   , 
                    "protocol"    : rule_map[rule_type]["protocol"] if protocol  is None else protocol  ,
                    "cidr-blocks" : "0.0.0.0/0"                   if cidr_blocks is None else cidr_blocks
                }
                self.AwsItems["security-group"][vpc_network["name"]]["ingress"].append(ingress)

        # Build sg of ec2
        for ec2_instance in self.EC2Instance : 
            any(sg == "vpc-rules" for sg in ec2_instance["security_groups"]) and self.AwsItems["security-group"].update({ec2_instance["name"] : 
                {
                    "name" : f"{ec2_instance["name"]}-sg" , 
                    "vpc-id" : vpc_network["name"] , # (中文) 這裡的vpc-id需要從awsitems.links確認，不可以直接這樣架設 (未來再改)
                    "description" : f"security for ec2--{ec2_instance['name']}" , 
                    "ingress" : [] , "egress" : []
                }
            })
            for sg in ec2_instance["security_groups"] : 
                if sg == "vpc-rules" : 
                    continue
                ingress_or_egress = {
                    "from-port"   : rule_map.get(sg.lower() , None)["port"]     , 
                    "to-port"     : rule_map.get(sg.lower() , None)["port"]     , 
                    "protocol"    : rule_map.get(sg.lower() , None)["protocol"] , 
                    "cidr-blocks" : "0.0.0.0/0"
                }
                self.AwsItems["security-group"][ec2_instance["name"]][rule_map.get(sg.lower() , None)["type"]].append(ingress_or_egress)
        for name , secg in self.AwsItems["security-group"].items() : 
            print(name , secg)
        print("=================================================")



    def UpdateEC2Instances(self , ami_map) : 
        for ec2_instance in self.EC2Instance : 
            ec2_instance.update({"operating_system" : ami_map[ec2_instance["operating_system"]]})

            target_vpcs = []
            for link in self.AwsItems["links"] : 
                if   ec2_instance["name"] == link["src"]  : 
                    target_vpc = link["dest"] if any(link["dest"] == vpc["name"] for vpc in self.VPCNetwork) else None
                elif ec2_instance["name"] == link["dest"] : 
                    target_vpc = link["src"]  if any(link["src"]  == vpc["name"] for vpc in self.VPCNetwork) else None
                else : 
                    continue

                (target_vpc is not None and target_vpc not in target_vpcs) and target_vpcs.append(target_vpc)
                # print((target_vpc not in target_vpcs) , target_vpcs)

            for target_vpc in target_vpcs : 
                if ec2_instance.get("avaliable_zone" , None) is None : 
                    target_vpc_instance = next((vpc for vpc in self.VPCNetwork if vpc["name"] in target_vpcs) , None)
                    ec2_instance.update({"avaliable_zone" : [target_vpc_instance["region"]]})
                    break

            for subnet in ec2_instance.get("subnet" , ["default-subnet"]) : 
                if subnet == "default-subnet" : 
                    for vpc in target_vpcs : 
                        for vpc_subnet in self.AwsItems["subnet"][vpc] : 
                            if (ipaddress.IPv4Address(ec2_instance["ip"]) in ipaddress.IPv4Network(vpc_subnet["cidr-block"], strict=False)) : 
                                (ec2_instance.get("subnet" , None) is not None) and ec2_instance["subnet"].append(   vpc_subnet["name"]  )
                                (ec2_instance.get("subnet" , None) is     None) and ec2_instance.update({"subnet" : [vpc_subnet["name"]]})
                else : 
                    for vpc in self.AwsItems["subnet"] : 
                        if vpc in target_vpcs : 
                                (not any(subnet == vpc_subnet for vpc_subnet in vpc)) and print(f"Error subnet : {subnet}")
                        else : 
                            continue
                
            for sg_id , sg in enumerate(ec2_instance["security_groups"]) : 
                if sg.lower() == "vpc-rules" : 
                    for target_vpc in target_vpcs : 
                        ec2_instance["security_groups"][sg_id] = self.AwsItems["security-group"][target_vpc]["name"]
                else : 
                    if any(ec2_instance["security_groups"][sg_id].lower() == sg_name for sg_name in [the_sg for the_sg in self.AwsItems["security-group"]]) : 
                        print(f"Error Instance Security : {ec2_instance["security_groups"]}")
                        # ec2_instance["security_group"] = None
                    else : 
                        ec2_instance["security_groups"][sg_id] = self.AwsItems["security-group"][ec2_instance["name"]]["name"]
            ec2_instance["security_groups"] = list(set(ec2_instance["security_groups"]))

            ec2_instance.update({"associate_public_ip_address" : ec2_instance["enable_ssmagent"]})

    # -------------------------------------------------------------------------------------------------------

    def CheckAwsNetworkRule(self , **kwargs) : 
        # this function is to check vpc-settings or ec2-settings are valid or not
        # the invaild is not only the None value , but also some unsafe operations
        # CheckAwsNetworkRule could be extended after project is finished
        for var_name , value in kwargs.items() : 
            (value is None) and print(f"{var_name} cannot be {value}")
            # print(f"{var_name} : {value}")



    def UpdateAwsItems(self , aws_topo) : 
        # this function will be used when system bind with iam-user and want to get its network-topo
        self.NetworkTopo = aws_topo
        self.VPCNetwork  = self.NetworkTopo  ["vpc"]
        self.EC2Instance = self.NetworkTopo  ["ec2"]
        self.AwsItems    = self.AwsItemsInitialize()
        self.GetProviders         ()
        self.GetLinks             ()
        self.BuildVPCNetworks     (vpc_defaults = self.vpc_defaults)
        self.BuildEC2Instances    (ec2_defaults = self.ec2_defaults)
        self.BuildSubnets         ()
        self.BuildInternetGateways()
        self.BuildRouteTables     ()
        self.BuildSecurityGroups  ()
        self.UpdateEC2Instances   (ami_map = self.ami_map)



    def GenerateHCL(
        self , tf_generatecode = "CloudComputing/AWS/HCL/hcl.go" , 
        hcl_file       = "CloudComputing/AWS/HCL/AwsInfo.json"   , 
        tmeplate_file  = "CloudComputing/AWS/HCL/terraform_template.tmpl" , 
        terraform_file = "CloudComputing/AWS/HCL/build.tf"
    ) : 
        with open(hcl_file , 'w') as json_file : 
            json.dump(self.AwsItems , json_file, indent=4)

        result = subprocess.run(
            ["go", "run", tf_generatecode , hcl_file , tmeplate_file , terraform_file],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )

        if result.returncode != 0:
            print(f"Go error : {result.stderr}" , file=sys.stderr)
            sys.exit(1)



    def ApplyAwsNetwork(self , tf_folder="CloudComputing/AWS/HCL") : 
        try : 
            # Initialize Terraform
            print("\nterraform init...", end=" ")
            subprocess.run(["terraform", f"-chdir={tf_folder}" , "init"] , stdout=subprocess.DEVNULL , check=True)
            print("-> init successfully")

            # Plan Terraform
            print("\nterraform plan...", end=" ")
            subprocess.run(["terraform", f"-chdir={tf_folder}" , "plan"] , stdout=subprocess.DEVNULL , check=True)
            print("-> plan successfully")

            # Apply Terraform
            print("\nterraform apply...", end=" ")
            subprocess.run(["terraform", f"-chdir={tf_folder}" , "apply", "--auto-approve"] , stdout=subprocess.DEVNULL , check=True)
            print("-> apply successfully\n\n")

            # (中文) 這裡我不考量有些過舊的AMI(過舊的AMI並沒有session-agent在內部，需要手動安裝/添加user-data)

        except Exception as e : 
            print(f"Error Network/Aws/AwsNetworkLoader.py ApplyNetwork() : {e}")



    def DestroyAwsNetwork(self , tf_folder="CloudComputing/AWS/HCL") : 
        try : 
            destroy_cmd = [
                "terraform" , f"-chdir={tf_folder}"  , "destroy" , "--auto-approve"
            ]
            subprocess.run(destroy_cmd)

            print("-> destroy successfully")
        except Exception as e : 
            print("Error Network/Aws/AwsNetworkLoader.py DestroyAwsNetwork() : {e}")



    def AddAwsItemsIntoNetwork(self , network) : 
        # for class_name in ([the_class[name] for the_class , value in self.AwsItems.items()])
        for class_name in (["vpc" , "ec2"]) : 
            (not getattr(network.ContainerNet , "aws_classlist" , None)) and setattr(network.ContainerNet , "aws_classlist" , [])
            setattr(network.ContainerNet , f"aws_{class_name}s" , [])
            network.ContainerNet.aws_classlist.append(getattr(network.ContainerNet , f"aws_{class_name}s"))

            for item in self.AwsItems[class_name] : 
                Instance_to_call = getattr(
                    importlib.import_module("Network.Aws.AwsNode") , f"AwsNode_{class_name}"
                )
                signatures = inspect.signature(Instance_to_call)
                args = item
                param_values = {}

                for param_name , param in signatures.parameters.items() : 
                    param_values[param_name] = args[param_name] if param_name in args else param.default
                    
                Instance = Instance_to_call(**param_values)
                itemlist = getattr(network.ContainerNet , f"aws_{class_name}s")
                itemlist.append(Instance)

                network.ContainerNet.nameToNode.update({item["name"] : Instance})

                from itertools import chain
                def __iter__(self) : 
                    for node in chain(self.hosts , self.switches , self.controllers , *self.aws_classlist) : 
                        yield node.name
                setattr(type(network.ContainerNet) , "__iter__" , __iter__) 



    def DeleteAwsItemsIntoNetwork(self , network) : 
        pass



    def CleanAwsItemsIntoNetwork(self , network) : 
        pass



if __name__ == "__main__" : 
    with open("../../Platform-Data/topo3.mn" , 'r') as f : 
        LoadedTopology = json.load(f) 
    aws_topo = LoadedTopology["aws"]
    aws_link = LoadedTopology["links"]
    aws_topo.update({"links" : aws_link})

    aws = AwsNetwork(aws_topo)
    aws.GenerateHCL(
        tf_generatecode = "../../CloudComputing/AWS/HCL/hcl.go" , 
        hcl_file        = "../../CloudComputing/AWS/HCL/AwsInfo.json" , 
        tmeplate_file   = "../../CloudComputing/AWS/HCL/terraform_template.tmpl" , 
        terraform_file  = "../../CloudComputing/AWS/HCL/build.tf"
    )
    aws.ApplyAwsNetwork(tf_folder="../../CloudComputing/AWS/HCL")

    input("Press [ENTER] to destroy")
    aws.DestroyAwsNetwork(tf_folder="../../CloudComputing/AWS/HCL")
