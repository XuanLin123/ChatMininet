from mininet.node import Node



class AwsNode_vpc(Node) : 
    def __init__(self, 
        name , ip_range  , security_groups , region , 
        inNamespace=True , params={}
    ) : 
        super().__init__(name=name , inNamespace=inNamespace , params=params)
        # modify xterm command + ifconfig command
        self.ip_range        = ip_range
        self.security_groups = security_groups
        self.region          = region



class AwsNode_ec2(Node) : 
    def __init__(self, 
        name , ip , security_groups     , operating_system , 
        Hardware_requirement , key_pair , enable_ssmagent  , 
        avaliable_zone   , subnet , associate_public_ip_address , 
        inNamespace=True , params={}
    ) : 
        super().__init__(name=name , inNamespace=inNamespace , params=params)
        self.ip = ip
        self.security_groups      = security_groups
        self.operating_system     = operating_system
        self.Hardware_requirement = Hardware_requirement
        self.key_pair             = key_pair
        self.enable_ssmagent      = enable_ssmagent
        self.avaliable_zone       = avaliable_zone
        self.subnet               = subnet
        self.associate_public_ip_address = associate_public_ip_address