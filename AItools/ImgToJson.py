import json
import re


def ImgConvertTopo(
    company_name , model_name , api_key , img_path="Platform-Data/topo.jpg" , output_path="Platform-Data/topo.json" , 
    mnfile="Platform-Data/topo.mn" , default_mnfile="Platform-Data/default_mn.json" , aws_identify=False
) : 
    converters = {
        "openrouter": lambda: openrouter_ConvertToTopo(model_name, api_key, img_path, aws_identify),
        "openai" : lambda : print(f"Not implemented : {company_name}") ,
        "gemini" : lambda : gemini_ConvertToTopo(model_name , api_key , img_path , aws_identify) ,
        "claud3" : lambda : print(f"Not implemented : {company_name}") ,
        "huggin" : lambda : print(f"Not implemented : {company_name}")
    }

    result = converters.get(company_name, lambda: print(f"Unknown company : {company_name}"))()

    if not result : 
        return
    try:
        raw_text = result.text if hasattr(result, 'text') else result
        markdown_tag = "`" * 3
        pattern = rf"{markdown_tag}(?:json)?\n?|{markdown_tag}"
        clean_text = re.sub(pattern, "", raw_text).strip().lstrip('\ufeff')

        with open(output_path, 'w', encoding='utf-8') as file:
            json.dump(
                json.loads(clean_text), file, ensure_ascii=False, indent=2
            )
    except Exception as e:
        print(e)

    JsonConvertToMNFile(jsonfile=output_path , mnfile=mnfile , default_mnfile=default_mnfile , aws_identify=aws_identify)

# --------------------------------------------------------------------------------------------------------------

'''Convert json topo into mn topo'''

def openrouter_ConvertToTopo(model_name, key, img_path, aws_identify):
    import base64
    from openai import OpenAI

    prompt = "This is a network topology diagram. Identify all nodes (hosts, routers, switches) and links, and describe them in json format."
    prompt += "The final JSON should have four top-level keys: 'routers', 'hosts', 'switches', and 'links'."
    # --- Routers ---
    prompt += "In the 'routers' list, show the id, name, ip_addresses (as a list of strings) and x, y location of all routers. The value of 'id' and 'name' must be exactly the same for each router."
    # --- Hosts ---
    prompt += "In the 'hosts' list, show the id, name, ip_address (as a single string) and x, y location of all hosts (like h1, h2, HTTP, etc.). The value of 'id' and 'name' must be exactly the same for each host."
    # --- Switches (Combined L2/L3 logic) ---
    prompt += "In the 'switches' list, show the id, name, and x, y location of all devices depicted as switches (like s1, s2, s3). The value of 'id' and 'name' must be exactly the same for each switch."
    prompt += "For each switch, determine its type: "
    prompt += "If it has IP addresses assigned (e.g., 'eth0: 192.168.0.253/30'), add a 'type' field with the value 'L3_switch' and include an 'ip_addresses' list."
    prompt += "If it has no IP addresses, add a 'type' field with the value 'L2_switch'."
    # --- Links (Updated with jitter and max_queue_size) ---
    prompt += "In the 'links' list, show the id and endpoints for all links, where the format of endpoints is [nodeA_name, nodeB_name]. Crucially, the endpoints must use the 'name' property of the corresponding node (Router, Host, or Switch)."
    prompt += "For each link, also look for nearby text annotations specifying parameters like 'bw', 'delay', 'loss', 'jitter', or 'max_queue_size'."
    prompt += "If found, add a 'params' object to the link's entry. "
    prompt += "Inside 'params', store 'bw', 'loss', and 'max_queue_size' as numbers. "
    prompt += "Store 'delay' and 'jitter' as strings, including their units (e.g., '20ms', '1ms')."
    prompt += "If no parameters are found, omit the 'params' object."
    if aws_identify : 
        prompt += "Show the name , ip range and security groups of all aws vpc networks. "
        prompt += "Show the name , ip , operating system , hardware requirement , key pair and security rule of all aws ec2-instances , "
        prompt += "if the information does not show on picture just set 'default' , if no security rules set the rules lick ['vpc-ruls' : the name of vpc network which this instance connnected]"


    client = OpenAI(
        base_url = "https://openrouter.ai/api/v1",
        api_key = key,
    )

    with open(img_path, "rb") as image_file:
        base64_image = base64.b64encode(image_file.read()).decode('utf-8')

    response = client.chat.completions.create(
        model = model_name,
        messages=[
            {
                "role": "user",
                "content": [
                    {
                        "type": "text",
                        "text": prompt
                    },
                    {
                        "type": "image_url",
                        "image_url": {
                            "url": f"data:image/jpeg;base64,{base64_image}"
                        }}]}],
        response_format={ "type": "json_object" }
    )
    result_text = response.choices[0].message.content
    return result_text

def gemini_ConvertToTopo(model_name , key , img_path , aws_identify) : 
    import google.generativeai as genai
    import PIL.Image

    genai.configure(api_key=key)
    model = genai.GenerativeModel(model_name)
    
    prompt = "This is a network topology diagram. Identify all nodes (hosts, routers, switches) and links, and describe them in json format."
    prompt += "The final JSON should have four top-level keys: 'routers', 'hosts', 'switches', and 'links'."

    # --- Routers ---
    prompt += "In the 'routers' list, show the id, name, ip_addresses (as a list of strings) and x, y location of all routers. The value of 'id' and 'name' must be exactly the same for each router."
    # --- Hosts ---
    prompt += "In the 'hosts' list, show the id, name, ip_address (as a single string) and x, y location of all hosts (like h1, h2, HTTP, etc.). The value of 'id' and 'name' must be exactly the same for each host."
    # --- Switches (Combined L2/L3 logic) ---
    prompt += "In the 'switches' list, show the id, name, and x, y location of all devices depicted as switches (like s1, s2, s3). The value of 'id' and 'name' must be exactly the same for each switch."
    prompt += "For each switch, determine its type: "
    prompt += "If it has IP addresses assigned (e.g., 'eth0: 192.168.0.253/30'), add a 'type' field with the value 'L3_switch' and include an 'ip_addresses' list."
    prompt += "If it has no IP addresses, add a 'type' field with the value 'L2_switch'."
    # --- Links (Updated with jitter and max_queue_size) ---
    prompt += "In the 'links' list, show the id and endpoints for all links, where the format of endpoints is [nodeA_name, nodeB_name]. Crucially, the endpoints must use the 'name' property of the corresponding node (Router, Host, or Switch)."
    prompt += "For each link, also look for nearby text annotations specifying parameters like 'bw', 'delay', 'loss', 'jitter', or 'max_queue_size'."
    prompt += "If found, add a 'params' object to the link's entry. "
    prompt += "Inside 'params', store 'bw', 'loss', and 'max_queue_size' as numbers. "
    prompt += "Store 'delay' and 'jitter' as strings, including their units (e.g., '20ms', '1ms')."
    prompt += "If no parameters are found, omit the 'params' object."
    if aws_identify : 
        prompt += "Show the name , ip range and security groups of all aws vpc networks. "
        prompt += "Show the name , ip , operating system , hardware requirement , key pair and security rule of all aws ec2-instances , "
        prompt += "if the information does not show on picture just set 'default' , if no security rules set the rules lick ['vpc-ruls' : the name of vpc network which this instance connnected]"

    return model.generate_content([prompt , PIL.Image.open(img_path)])



def JsonConvertToMNFile(jsonfile="Platform-Data/topo.json", mnfile="Platform-Data/topo.mn" , default_mnfile="Platform-Data/default_mn.json" , aws_identify=False):
    with open(jsonfile , 'r') as file : 
        JsonFileInfo = json.load(file)

    with open(default_mnfile , 'r') as file : 
        Default_MNinfo = json.load(file)


    JsonFileInfo["application"] = JsonFileInfo.get("application", Default_MNinfo["application"])
    keys = ["dpctl", "ipBase", "netflow", "openFlowVersions", "sflow", "startCLI", "switchType", "terminalType"]
    for key in keys:
        JsonFileInfo["application"][key] = JsonFileInfo["application"].get(key, Default_MNinfo["application"][key])



    # Add routers from JSON (routers are implemented as hosts with routing rules)
    for index , router in enumerate(JsonFileInfo.get("routers", []) , start=1) : 
        # Extract IP addresses from router
        ip_addresses = router.get("ip_addresses", [])
        
        # Parse primary IP address - handle both "interface: ip/mask" and "ip" formats
        primary_ip = "127.0.0.1"
        if ip_addresses:
            first_ip = ip_addresses[0]
            if ":" in first_ip:
                # Format: "eth0: 10.0.0.254/24"
                primary_ip = first_ip.split(":")[1].strip().split("/")[0]
            else:
                # Format: "10.0.0.1"
                primary_ip = first_ip.split("/")[0]
        
        Default_MNinfo["hosts"].append(
            {
                "number" : str(len(Default_MNinfo["hosts"]) + 1) ,
                "opts"   : 
                {
                    "hostname" : router["name"] ,
                    "nodeNum"  : len(Default_MNinfo["hosts"]) + 1 ,
                    "ip"       : primary_ip , 
                    "nodeType" : "Router"   ,
                    "sched"    : "host"     ,
                    "isRouter" : True       ,
                    "ip" : ip_addresses  # Store all IP addresses for routing setup
                } ,
                "x" : router.get("x" , str(55  + index * 200)),
                "y" : router.get("y" , str(224 + index * 0  ))
            }
        )



    # Add hosts from JSON
    for index , host in enumerate(JsonFileInfo.get("hosts", []) , start=1) : 
        Default_MNinfo["hosts"].append(
            {
                "number" : str(index) ,
                "opts"   : 
                {
                    "hostname" : host["name"] ,
                    "nodeNum"  :  index       ,
                    "ip"       : host.get("ip_address" , "127.0.0.1") , 
                    "nodeType" : "Host"       ,
                    "sched"    : "host"
                } ,
                "x" : host.get("x" , str(55  + index * 200)),
                "y" : host.get("y" , str(224 + index * 0  ))
            }
        )



    # Add switches from JSON - handle L3 switches as routers
    for index , switch in enumerate(JsonFileInfo.get("switches" , []) , start=1) : 
        if str(switch.get("type", "")).upper() in ("L3", "L3_SWITCH"):
            ip_addresses = switch.get("ip_addresses", [])
            primary_ip = ip_addresses[0].split("/")[0] if ip_addresses else "127.0.0.1"
            
            Default_MNinfo["switches"].append(
                {
                    "number" : str(len(Default_MNinfo["switches"]) + 1) ,
                    "opts"   : 
                    {
                        "hostname" : switch["name"] ,
                        "nodeNum"  : len(Default_MNinfo["switches"]) + 1 ,
                        "ip"       : primary_ip , 
                        "nodeType" : "L3Switch"   ,
                        "isRouter" : True       ,
                        "isL3Switch": True      ,
                        "ip_addresses" : ip_addresses
                    } ,
                    "x" : switch.get("x" , str(55  + index * 200)),
                    "y" : switch.get("y" , str(224 + index * 0  ))
                }
            )
        else:
            Default_MNinfo["switches"].append(
                {
                    "number" : str(index) , 
                    "opts" : 
                    {
                        "controllers" :     []  ,
                        "hostname"    : switch["name"],
                        "netflow"     :    "0"  ,
                        "nodeNum"     :   index ,
                        "sflow"       :    "0"  ,
                        "switchIP"    :    ""   ,
                        "switchType"  : "default"
                    } ,
                    "x" : switch.get("x" , str(192 + index * 200)),
                    "y" : switch.get("y" , str(334 + index * 0  ))
                }
            )

    # Create ID to name mapping
    id_to_name = {}
    
    # Map router IDs to names
    for router in JsonFileInfo.get("routers", []):
        id_to_name[router["id"]] = router["name"]
    
    # Map host IDs to names  
    for host in JsonFileInfo.get("hosts", []):
        id_to_name[host["id"]] = host["name"]
    
    # Map switch IDs to names
    for switch in JsonFileInfo.get("switches", []):
        id_to_name[switch["id"]] = switch["name"]

    # Add links from JSON
    for link in JsonFileInfo.get("links", []):
        src_id = link["endpoints"][0]
        dest_id = link["endpoints"][1]
        
        src_name = id_to_name.get(src_id, src_id)
        dest_name = id_to_name.get(dest_id, dest_id)

        link_opts = {}
        if "params" in link:
            link_opts.update(link["params"])

        Default_MNinfo["links"].append(
            {
                "src": src_name,
                "dest": dest_name,
                "opts": link_opts
            }
        )

    if aws_identify:
        Default_MNinfo["aws"] = {
            "vpc": [
                {k: vpc[k] for k in ["name", "region", "ip_range", "security_groups"] if k in vpc}
                for vpc in JsonFileInfo.get("aws_vpc", [])
            ] ,
            "ec2": [
                {k: ec2[k] for k in ["name", "ip", "operating_system", "hardware_requirement", "key_pair", "security_groups"] if k in ec2}
                for ec2 in JsonFileInfo.get("ec2_instances", [])
            ]
        }
    
    # Write to the MN file
    with open(mnfile , 'w') as file : 
        json.dump(Default_MNinfo, file, indent=4)

    print(f"MN topology file '{mnfile}' generated successfully!")



if __name__ == "__main__" : 
    with open('../Platform-Data/platform-params.json' , 'r') as file : 
        PlatformParams = json.load(file)
