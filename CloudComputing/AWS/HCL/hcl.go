package main

import (
	"encoding/json"
	"fmt"
	"io/ioutil"
	"log"
	"os"
	"strings"
	"text/template"
)

// 假設的 Config 結構
type Config struct {
	Providers       []string                           `json:"providers"`
	VPC             []VPCConfig                        `json:"vpc"`
	Subnet          map[string][]SubnetConfig          `json:"subnet"`
	InternetGateway map[string][]InternetGatewayConfig `json:"internet-gateway"`
	RouteTable      map[string][]RouteTableConfig      `json:"route-table"`
	SecurityGroup   map[string]SecurityGroupConfig     `json:"security-group"`
	EC2             []EC2Config                        `json:"ec2"`
	Links           []LinkConfig                       `json:"links"`
}

type VPCConfig struct {
	Name           string   `json:"name"`
	IPRange        string   `json:"ip_range"`
	SecurityGroups []string `json:"security_groups"`
	Region         string   `json:"region"`
}

type SubnetConfig struct {
	Name             string `json:"name"`
	VPCID            string `json:"vpc-id"`
	CIDRBlock        string `json:"cidr-block"`
	AvailabilityZone string `json:"avalible-zone"`
}

type InternetGatewayConfig struct {
	Name  string `json:"name"`
	VPCID string `json:"vpc-id"`
}

type RouteTableConfig struct {
	Name  string        `json:"name"`
	VPCID string        `json:"vpc-id"`
	Route []RouteConfig `json:"route"`
}

type RouteConfig struct {
	SubnetID string `json:"subnet-id"`
}

type SecurityGroupConfig struct {
	Name        string          `json:"name"`
	VPCID       string          `json:"vpc-id"`
	Description string          `json:"description"`
	Ingress     []IngressConfig `json:"ingress"`
	Egress      []EgressConfig  `json:"egress"`
}

type IngressConfig struct {
	FromPort   int    `json:"from-port"`
	ToPort     int    `json:"to-port"`
	Protocol   string `json:"protocol"`
	CidrBlocks string `json:"cidr-blocks"`
}

type EgressConfig struct {
	FromPort   int    `json:"from-port"`
	ToPort     int    `json:"to-port"`
	Protocol   string `json:"protocol"`
	CidrBlocks string `json:"cidr-blocks"`
}

type EC2Config struct {
	Name                string   `json:"name"`
	IP                  string   `json:"ip"`
	Subnet              []string `json:"subnet"`
	AvailabilityZone    []string `json:"avaliable_zone"`
	SecurityGroups      []string `json:"security_groups"`
	OperatingSystem     string   `json:"operating_system"`
	HardwareRequirement string   `json:"Hardware_requirement"`
	KeyPair             string   `json:"key_pair"`
	AssociatePublicIp   bool     `json:"associate_public_ip_address"`
	IamInstanceProfile  string   `json:"IamInstanceProfile"`
}

type LinkConfig struct {
	Src  string                 `json:"src"`
	Dest string                 `json:"dest"`
	Opts map[string]interface{} `json:"opts"`
}

func main() {
	if len(os.Args) < 4 {
		log.Fatal("需要三個檔案作為參數")
	}

	AwsInfo := os.Args[1]
	TemplateFile := os.Args[2]
	TFBuildScript := os.Args[3]

	file, err := os.Open(AwsInfo)
	if err != nil {
		log.Fatalf("無法開啟 JSON 檔案: %v", err)
	}
	defer file.Close()

	var config Config
	err = json.NewDecoder(file).Decode(&config)
	if err != nil {
		log.Fatalf("無法解析 JSON: %v", err)
	}
	fmt.Printf("Config: %+v\n", config)

	funcMap := template.FuncMap{
		"replace": func(s string, old string, new string) string {
			return strings.ReplaceAll(s, old, new)
		},
	}

	templateContent, err := ioutil.ReadFile(TemplateFile)
	if err != nil {
		log.Fatalf("無法讀取模板文件: %v", err)
	}

	tmpl, err := template.New("terraform").Funcs(funcMap).Parse(string(templateContent))
	if err != nil {
		log.Fatalf("無法解析模板: %v", err)
	}

	outputFile, err := os.Create(TFBuildScript)
	if err != nil {
		log.Fatalf("無法建立 HCL 檔案: %v", err)
	}
	defer outputFile.Close()

	err = tmpl.Execute(outputFile, config)
	if err != nil {
		log.Fatalf("無法執行模板: %v", err)
	}

	fmt.Printf("成功生成 Terraform HCL 檔案: %+v", TFBuildScript)
}
