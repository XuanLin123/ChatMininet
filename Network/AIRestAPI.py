import os,sys,subprocess
import signal
import threading
import time
import inspect
import ctypes
import yaml
import json
import traceback
import multiprocessing
import requests
import logging
import ipaddress
import re
import base64

from bottle import request, response

from mininet.net                     import Containernet
from mininet.node                    import Controller, Node, RemoteController, Switch
from mininet.cli                     import CLI
from mininet.link import TCLink


(__name__ == "__main__") and sys.path.append("../")
from Network.OriginalRestAPI         import MininetRest
from Network.Visualization.M2Editor  import MimicEditor

class LinuxRouter(Node):
    """Linux Router 節點，支持路由表管理和網路配置"""
    
    def config(self, **params):
        super(LinuxRouter, self).config(**params)
        # 啟用 IP 轉發
        self.cmd('sysctl -w net.ipv4.ip_forward=1')
        # 啟用 ICMP 重定向
        self.cmd('sysctl -w net.ipv4.conf.all.send_redirects=1')
        # 設置預設路由策略
        self.cmd('sysctl -w net.ipv4.conf.all.accept_redirects=0')
    
    def add_route(self, network, gateway=None, interface=None):
        """添加路由規則"""
        if gateway:
            cmd = f"ip route add {network} via {gateway}"
        elif interface:
            cmd = f"ip route add {network} dev {interface}"
        else:
            cmd = f"ip route add {network}"
        
        result = self.cmd(cmd)
        print(f"Added route on {self.name}: {cmd}")
        return result
    
    def del_route(self, network):
        """刪除路由規則"""
        cmd = f"ip route del {network}"
        result = self.cmd(cmd)
        print(f"Deleted route on {self.name}: {cmd}")
        return result
    
    def show_routes(self):
        """顯示路由表"""
        result = self.cmd('ip route show')
        print(f"Routes on {self.name}:")
        print(result)
        return result
    
    def add_static_route(self, dest_network, next_hop, interface=None):
        """添加靜態路由"""
        if interface:
            cmd = f"ip route add {dest_network} via {next_hop} dev {interface}"
        else:
            cmd = f"ip route add {dest_network} via {next_hop}"
        return self.cmd(cmd)
    
    def configure_nat(self, internal_network, external_interface):
        """配置 NAT"""
        # 啟用 NAT
        self.cmd(f'iptables -t nat -A POSTROUTING -s {internal_network} -o {external_interface} -j MASQUERADE')
        # 允許轉發
        self.cmd(f'iptables -A FORWARD -i {external_interface} -o {external_interface} -s {internal_network} -j ACCEPT')
        self.cmd(f'iptables -A FORWARD -i {external_interface} -o {external_interface} -d {internal_network} -j ACCEPT')
        print(f"NAT configured on {self.name} for {internal_network} via {external_interface}")
    
    def set_interface_ip(self, interface, ip_address, netmask="24"):
        """設置接口 IP 地址"""
        cmd = f"ip addr add {ip_address}/{netmask} dev {interface}"
        result = self.cmd(cmd)
        self.cmd(f"ip link set {interface} up")
        print(f"Set {interface} IP to {ip_address}/{netmask} on {self.name}")
        return result
    
    def enable_ospf(self, router_id, networks):
        """啟用 OSPF 路由協議（需要安裝 quagga）"""
        # 這裡需要預先安裝 quagga 或 frr
        for network in networks:
            self.cmd(f"vtysh -c 'configure terminal' -c 'router ospf' -c 'network {network} area 0'")
        print(f"OSPF enabled on {self.name} with router-id {router_id}")
    
    def terminate(self):
        # 清理 iptables 規則
        self.cmd('iptables -F')
        self.cmd('iptables -t nat -F')
        super(LinuxRouter, self).terminate()
        print(f"LinuxRouter {self.name} terminated")


class AI_MininetRest(MininetRest):
    # ---------------------------------------------------------------------------------------------------

    '''self initialization and StartUp'''

    def __init__(
        self , topo_jsonpath="Platform-Data/topo.json" , topo_mnpath="Platform-Data/topo.mn" , server_url="http://127.0.0.1:8080" , 
        aws_binding=False , loginfo=False , 
        tf_generatecode = "CloudComputing/AWS/HCL/hcl.go" , 
        hcl_file        = "CloudComputing/AWS/HCL/AwsInfo.json"   , 
        tmeplate_file   = "CloudComputing/AWS/HCL/terraform_template.tmpl" , 
        terraform_file  = "CloudComputing/AWS/HCL/build.tf"
    ) :
        self.ContainerNet = Containernet(controller=Controller)

        super().__init__(self.ContainerNet)
        self.BuildContainernet(topofile = topo_jsonpath)

        self.MNFile          = topo_mnpath
        self.server_url      = server_url
        self.AwsBinding      = aws_binding
        self.LogInfo         = loginfo

        self.ThreadofRestAPI = threading.Thread(target = self.run)

        if self.AwsBinding : 
            from Network.Aws.AwsNetworkLoader import LoadAwsNetwork
            LoadAwsNetwork(self , self.MNFile)
            self.AwsNetwork.GenerateHCL(
                tf_generatecode = tf_generatecode , 
                hcl_file        = hcl_file        , 
                tmeplate_file   = tmeplate_file   , 
                terraform_file  = terraform_file
            )

        self.route('/hosts/<host_name>/add'        ,                callback=self.add_host    )
        self.route('/docker/<node_name>/add'       , method='POST', callback=self.add_docker  )
        self.route('/links/<link_name>/add'        , method='GET' , callback=self.add_link    )
        
        self.route('/hosts/<host_name>/del'        ,                callback=self.del_host    )
        self.route('/docker/<node_name>/del'       , method='POST', callback=self.del_docker  )
        self.route('/links/<link_name>/del'        , method='GET' , callback=self.del_link    )
        
        self.route('/nodes/<node_name>/<new_ip>/<new_netmask>'    , callback=self.ChangeHostIP)

        self.route('/HttpServer/<node_name>/<port>' , callback=self.BuildHttpServer)
        self.route('/SQLServer/add', method='POST', callback=self.BuildSQLServer)
        self.route('/WebServer/add', method='POST', callback=self.BuildWebServer)
        self.route('/configure_app_link', method='POST', callback=self.ConfigureAppConnection)

        

        self.route('/router/<router_name>/add_route'     , method='POST', callback=self.add_router_route)
        self.route('/router/<router_name>/del_route'     , method='POST', callback=self.del_router_route)
        self.route('/router/<router_name>/show_routes'   , callback=self.show_router_routes)
        self.route('/router/<router_name>/configure_nat' , method='POST', callback=self.configure_router_nat)
        self.route('/router/<router_name>/set_ip'        , method='POST', callback=self.set_router_interface_ip)
        self.route('/router/<router_name>/cmd'           , method='POST', callback=self.execute_router_cmd)



    def BuildContainernet(self , topofile=None) : 
        topo = {}
        with open(topofile , 'r') as file:
            topo = json.load(file)

        Routers  = {}
        Hosts    = {}
        Dockers  = {}
        Switches = {}
        Links    = {}

        RoutersInTopo  = topo.get( "routers" , [])
        HostsInTopo    = topo.get(  "hosts"  , [])
        DockersInTopo  = topo.get( "dockers" , [])
        SwitchesInTopo = topo.get("switches" , [])
        LinksInTopo    = topo.get(  "links"  , [])

        # Add Routers
        self.router_configs = []        
        for router_info in RoutersInTopo:
            router_id   = router_info.get("id", None)
            router_name = router_info.get("name", None)
            ip_list     = router_info.get("ip_addresses", [])
            if router_id and router_name:
                Routers[router_id] = self.ContainerNet.addHost(router_name, cls=LinuxRouter, ip=None)
                        
            if router_id and router_name and ip_list:
                self.router_configs.append({
                    'name': router_name,
                    'ip_list': ip_list,
                    'routes': router_info.get("routes", [])   # [{"dst":..,"via":..}, ...]
                })

        # Add Hosts
        for host_info in HostsInTopo:
            host_id   = host_info.get("id", None)
            host_name = host_info.get("name", None)
            host_ip   = host_info.get("ip_address", "127.0.0.1")

            if host_id and host_name:
                if host_ip != "127.0.0.1":
                    if "/" not in host_ip:
                        host_ip_cidr = host_ip + "/24"
                    else:
                        host_ip_cidr = host_ip

                    # 自動推算 default gateway (ex: 192.168.10.X -> 192.168.10.1)
                    ip_base = host_ip.split(".")
                    gateway = f"{ip_base[0]}.{ip_base[1]}.{ip_base[2]}.1"

                    Hosts[host_id] = self.ContainerNet.addHost(
                        host_name,
                        ip=host_ip_cidr,
                        defaultRoute=f"via {gateway}"
                    )
                else:
                    Hosts[host_id] = self.ContainerNet.addHost(host_name, ip=host_ip)


        # Add Dockers
        for docker_info in DockersInTopo:
            docker_id   = docker_info.get( "id"  ,      None      )
            docker_name = docker_info.get("name" ,      None      )
            docker_ip   = docker_info.get( "ip"  ,   "127.0.0.1"  )
            docker_img  = docker_info.get( "img" , "ubuntu:trusty")
            if docker_id and docker_name :
                Dockers[docker_id] = self.ContainerNet.addDocker(docker_name, ip=docker_ip, dimage=docker_img)

        # Add Switches
        FAUCET_IP = "127.0.0.1"
        FAUCET_PORT = 6653
        FAUCET_YAML_PATH = "/tmp/faucet.yaml"

        self.sw_l3_configs = []
        self.l2_switch_names = []
        self.controllers = {}
        Switches = {}

        # 每個節點的 IP（供 L3 switch 判斷各 port 屬於哪個子網）
        node_ips = {}
        for r in RoutersInTopo:
            node_ips[r.get("name")] = r.get("ip_addresses", [])
        for h in HostsInTopo:
            node_ips[h.get("name")] = [h.get("ip_address", "")]
        for d in DockersInTopo:
            node_ips[d.get("name")] = [d.get("ip", "")]

        ctrl_name = "ctrl_faucet"
        self.controllers[ctrl_name] = self.ContainerNet.addController(
            ctrl_name,
            controller=RemoteController,
            ip=FAUCET_IP,
            port=FAUCET_PORT
        )
        print(f"[Controller] Faucet Controller 綁定於 {FAUCET_IP}:{FAUCET_PORT}")

        for sw_info in SwitchesInTopo:
            sw_id   = sw_info.get("id")
            sw_name = sw_info.get("name")
            sw_type = sw_info.get("type", "L2")
            sw_ips  = sw_info.get("ip_addresses", [])

            if sw_id and sw_name:
                # 接受 "L3" 與 ImgToJson prompt 產生的 "L3_switch"
                if sw_type.upper() in ("L3", "L3_SWITCH"):
                    self.sw_l3_configs.append({
                        'name': sw_name,
                        'ip_list': sw_ips,
                        'routes': sw_info.get("routes", []),   # [{"dst":..,"via":..}, ...]
                    })

                    sw = self.ContainerNet.addSwitch(
                        sw_name,
                        failMode='secure',
                        protocols='OpenFlow13',
                        controllers=[self.controllers[ctrl_name]]
                    )
                else:
                    sw = self.ContainerNet.addSwitch(
                        sw_name,
                        failMode='standalone',
                        protocols='OpenFlow13',
                        controller=None
                    )
                    self.l2_switch_names.append(sw_name)

                Switches[sw_id] = sw


        # Add Links
        for link_info in LinksInTopo:
            link_id   = link_info.get(    "id"    , None)
            endpoints = link_info.get("endpoints" ,  [] )

            params_dict = link_info.get("params", {})
            bw             = params_dict.get("bw", None)
            delay          = params_dict.get("delay", None)
            loss           = params_dict.get("loss", 0)
            jitter         = params_dict.get("jitter", None)
            max_queue_size = params_dict.get("max_queue_size", None)
            
            
            if len(endpoints) == 2:
                link_node1id , link_node2id = endpoints[:2]
                link_node1 = Hosts.get(link_node1id) or Switches.get(link_node1id) or Dockers.get(link_node1id) or Routers.get(link_node1id) or None
                link_node2 = Hosts.get(link_node2id) or Switches.get(link_node2id) or Dockers.get(link_node2id) or Routers.get(link_node2id) or None

                if link_node1 and link_node2:
                    Links[link_id] = self.ContainerNet.addLink(
                        link_node1, 
                        link_node2, 
                        cls=TCLink, 
                        bw=bw, 
                        delay=delay, 
                        loss=loss, 
                        jitter=jitter,
                        max_queue_size=max_queue_size
                        )

        # 所有 link 建立後才知道各 port 接到哪裡 → 此時產生 Faucet 設定並啟動
        if self.sw_l3_configs:
            try:
                cfg = self._build_faucet_config(Switches, node_ips)
                self._start_faucet(cfg, FAUCET_YAML_PATH, FAUCET_PORT)
            except Exception as e:
                print(f"[Faucet][Error] 啟動 Faucet Controller 失敗: {e}")
                traceback.print_exc()

    # ---------------------------------------------------------------------------------------------------

    '''Faucet (L3 switch) 設定'''

    FAUCET_CONTAINER = "faucet_controller"
    FAUCET_IMAGE     = "faucet/faucet:latest"

    @staticmethod
    def _to_interface(ip_str, default_prefix=24):
        """'eth0: 10.0.0.1/24' / '10.0.0.1' → ipaddress.IPv4Interface，無效時回傳 None"""
        if not ip_str:
            return None
        ip_str = str(ip_str).split(":")[-1].strip()
        if "/" not in ip_str:
            ip_str = f"{ip_str}/{default_prefix}"
        try:
            return ipaddress.ip_interface(ip_str)
        except ValueError:
            return None

    def _nodes_behind_port(self, l3_sw, intf, switches_by_name):
        """從 L3 switch 的某個 port 出發，穿過 L2 switch，收集後方所有非 switch 節點名稱"""
        link = intf.link
        if link is None:
            return []
        peer = link.intf2.node if link.intf1 is intf else link.intf1.node

        found, visited, stack = [], {l3_sw.name}, [peer]
        while stack:
            node = stack.pop()
            if node.name in visited:
                continue
            visited.add(node.name)
            if node.name in switches_by_name:
                if node.name not in self.l2_switch_names:
                    continue  # 另一台 L3 switch，不穿越
                for i in node.intfList():
                    if i.link is None:
                        continue
                    nxt = i.link.intf2.node if i.link.intf1 is i else i.link.intf1.node
                    stack.append(nxt)
            else:
                found.append(node.name)
        return found

    def _build_faucet_config(self, Switches, node_ips):
        """依實際 link 連線產生 Faucet 設定：每個 VIP 一個 VLAN，port 依後方節點子網對應 VLAN"""
        switches_by_name = {sw.name: sw for sw in Switches.values()}
        cfg = {'vlans': {}, 'routers': {}, 'dps': {}}
        next_vid = 10

        for l3 in self.sw_l3_configs:
            sw = switches_by_name[l3['name']]

            vlans = []  # [(vlan_name, IPv4Interface)]
            for ip_str in l3['ip_list']:
                vip = self._to_interface(ip_str)
                if vip is None:
                    print(f"[Faucet][Warn] {sw.name} 的 IP '{ip_str}' 無法解析，略過")
                    continue
                vlan_name = f"vlan_{next_vid}"
                cfg['vlans'][vlan_name] = {'vid': next_vid, 'faucet_vips': [str(vip)]}
                vlans.append((vlan_name, vip))
                next_vid += 1

            interfaces = {}
            for intf in sw.intfList():
                port = sw.ports.get(intf)
                if not port or intf.name == 'lo':
                    continue
                behind = self._nodes_behind_port(sw, intf, switches_by_name)
                ips = [self._to_interface(ip) for n in behind for ip in node_ips.get(n, [])]
                match = next((v for v, vip in vlans
                              if any(ip is not None and ip.ip in vip.network for ip in ips)), None)
                if match:
                    interfaces[port] = {'name': intf.name, 'native_vlan': match}
                    print(f"[Faucet] {sw.name} port {port} ({intf.name}) → {match}  (後方節點: {behind})")
                else:
                    print(f"[Faucet][Warn] {sw.name} port {port} ({intf.name}) 找不到對應子網，未加入設定 (後方節點: {behind})")

            cfg['dps'][sw.name] = {
                'dp_id': int(sw.dpid, 16),
                'hardware': 'Open vSwitch',
                'interfaces': interfaces,
            }
            if len(vlans) > 1:
                cfg['routers'][f"router_{sw.name}"] = {'vlans': [v for v, _ in vlans]}

            # 套用 topo.json 宣告的靜態路由：每條 route 放到「gateway 所在子網」對應的 VLAN 下，
            # 讓 Faucet 能把封包轉往 VLAN 外的網段（例如經 Border 回到 10.0.x / 外部）。
            for rt in l3.get('routes', []):
                gw = self._to_interface(rt.get('via'))
                if gw is None or not rt.get('dst'):
                    continue
                vlan_name = next((v for v, vip in vlans if gw.ip in vip.network), None)
                if vlan_name is None:
                    print(f"[Faucet][Warn] route {rt['dst']} via {rt['via']} 找不到對應 VLAN，略過")
                    continue
                cfg['vlans'][vlan_name].setdefault('routes', []).append(
                    {'route': {'ip_dst': rt['dst'], 'ip_gw': str(gw.ip)}})
                print(f"[Faucet] route {rt['dst']} via {rt['via']} → {vlan_name}")

        if not cfg['routers']:
            del cfg['routers']
        return cfg

    def _start_faucet(self, cfg, yaml_path, port):
        with open(yaml_path, 'w') as f:
            yaml.safe_dump(cfg, f, sort_keys=False)
        print(f"[Faucet] 產生設定檔: {yaml_path}")

        subprocess.run(["docker", "rm", "-f", self.FAUCET_CONTAINER],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run([
            "docker", "run", "-d", "--name", self.FAUCET_CONTAINER,
            "-v", f"{yaml_path}:/etc/faucet/faucet.yaml:ro",
            "-e", "FAUCET_CONFIG=/etc/faucet/faucet.yaml",
            "-p", f"{port}:6653",
            "-p", "9302:9302",
            self.FAUCET_IMAGE,
        ], check=True, stdout=subprocess.DEVNULL)
        print(f"[Faucet] Controller 容器已啟動 ({self.FAUCET_CONTAINER}, port {port})")

    def _detach_l2_switches_from_controller(self):
        """Mininet 啟動時會把 controller 設給所有 switch；L2 switch 必須移除，
        否則連上 Faucet 後（Faucet 不認得它）就不會再以 standalone 模式自行轉送。"""
        for name in getattr(self, 'l2_switch_names', []):
            try:
                self.ContainerNet[name].vsctl('del-controller', name)
            except Exception as e:
                print(f"[Faucet][Warn] 無法移除 {name} 的 controller: {e}")

    def _configure_routers(self):
        """配置路由器的 IP 地址和基本設置"""
        if not hasattr(self, 'router_configs'):
            return
            
        for router_config in self.router_configs:
            router_name = router_config['name']
            ip_list = router_config['ip_list']
            
            try:
                eth_count = 0
                router = self.ContainerNet[router_name]
                for ip_entry in ip_list:
                    ip_entry = ip_entry.strip()
                    if "/" in ip_entry:
                        ip_with_cidr = ip_entry
                    else:
                        ip_with_cidr = f"{ip_entry}/24"
                    router.cmd(f"ip addr add {ip_with_cidr} dev {router_name}-eth{eth_count}")
                    eth_count += 1
                router.cmd("ip link set up")
                router.cmd("sysctl -w net.ipv4.ip_forward=1")

                # 套用 topo.json 宣告的靜態路由（補多層拓樸的跨網段轉送）
                for rt in router_config.get("routes", []):
                    dst, via = rt.get("dst"), rt.get("via")
                    if not dst or not via:
                        continue
                    if dst == "default":
                        router.cmd(f"ip route replace default via {via}")
                    else:
                        router.cmd(f"ip route replace {dst} via {via}")
                    print(f"[Route] {router_name}: {dst} via {via}")
            except Exception as e:
                print(f"Error configuring router {router_name}: {e}")


    def StartUp(self , term_enable=False , visualize_enable=False , IAMuser_binding=False , tf_folder="CloudComputing/AWS/HCL") : 
        self.AwsBinding and self.AwsNetwork.ApplyAwsNetwork(tf_folder=tf_folder)
        self.ContainerNet.start()
        self._detach_l2_switches_from_controller()

        self._configure_routers()

        self.ThreadofRestAPI.start()

        if term_enable : 
            self.ThreadofXterm = subprocess.Popen(["qterminal"] , stderr=subprocess.DEVNULL)
        else : 
            self.ThreadofXterm = None
    
        if visualize_enable :
            self.NetworkVisualizer = MimicEditor(
                mn_file      = self.MNFile       ,
                containernet = self.ContainerNet ,
                aws_binding  = self.AwsBinding
            )
            # Tkinter 的 mainloop() 是阻塞的 C 呼叫，期間 Ctrl+C(SIGINT) 會被延後到 GUI 有事件才觸發
            # → 終端機看起來「卡住」。以下讓 Ctrl+C 能即時結束：
            #   1) SIGINT 時呼叫 quit() 跳出 mainloop
            #   2) 用 after() 每 200ms 回到 Python 直譯器，讓 signal 能被遞送
            canvas = self.NetworkVisualizer.canvas
            def _on_sigint(*_):
                try: canvas.quit()
                except Exception: pass
            signal.signal(signal.SIGINT, _on_sigint)
            def _keepalive():
                canvas.after(200, _keepalive)
            canvas.after(200, _keepalive)
            canvas.mainloop()
        else : 
            if self.AwsBinding : 
                from Network.Aws.AwsCLILoader import UpdateCLI
                UpdateCLI(CLI=CLI , AwsNetwork=self.AwsNetwork)

            CLI(self.ContainerNet)


    def ShutDown(self , exctype=SystemExit , tf_folder="CloudComputing/AWS/HCL") : 
        if self.ThreadofRestAPI != None : 
            tid = ctypes.c_long(self.ThreadofRestAPI.ident)
            if not inspect.isclass(exctype) : 
                exctype = type(exctype)
            res = ctypes.pythonapi.PyThreadState_SetAsyncExc(tid, ctypes.py_object(exctype))
            if res == 0:
                raise ValueError("invalid thread id")
            elif res != 1:
                ctypes.pythonapi.PyThreadState_SetAsyncExc(tid, None)
                raise SystemError("PyThreadState_SetAsyncExc failed")

        if self.ThreadofXterm is not None :
            self.ThreadofXterm.terminate()
            try :
                self.ThreadofXterm.wait(timeout=5)
            except subprocess.TimeoutExpired :
                self.ThreadofXterm.kill()

        if hasattr(self , "NetworkVisualizer") : 
            del self.NetworkVisualizer

        self.AwsBinding and self.AwsNetwork.DestroyAwsNetwork(tf_folder = tf_folder)

        if getattr(self, 'sw_l3_configs', None) :
            subprocess.run(["docker", "rm", "-f", self.FAUCET_CONTAINER],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        cmd = 'sudo mn -c'
        os.system(cmd)
        
    # ---------------------------------------------------------------------------------------------------

    '''functions from self.route (basic operations : add/del operation)'''

    def add_host(self , host_name) :
        self.LogInfo and print(f"Now in add_host() , host_name={host_name}")

        if any(str(host_name) == str(host.name) for host in self.net.hosts) : 
            print("Host is already in the network")
            return
        
        if self.net.addHost(name=host_name) : 
            getattr(self, "NetworkVisualizer", None) and self.NetworkVisualizer.AddHost(host_name=host_name , location_x=1055 , location_y=224)
            print(f"{host_name} is added into the network")


    
    def add_docker(self , node_name) : 
        self.LogInfo and print("Now in add_host(), host_name=" ,       node_name         )
        self.LogInfo and print(   "request.json['params']="    , request.json['params']  )
        self.ContainerNet.addDocker    (       name=node_name           , **request.json['params'])



    def add_link(self , link_name) : 
        self.LogInfo and print("Now in add_link(), link_name=" , link_name)
        nodes = link_name.split("-")
        node1 , node2 = nodes  [ :2]

        if self.ContainerNet.addLink(node1=node1 , node2=node2) : 
            print(f"Add Link node1<{node1}>----node<{node2}> successfully")



    def del_host(self, host_name) : 
        self.LogInfo and print("Now in del_host() , host_name=", host_name)
        for host in self.net.hosts:
            if str(host_name) == str(host.name) : 
                self.net.removeHost(name = host_name) and print(host_name, "is deleted from the network")
                getattr(self, "NetworkVisualizer", None) and self.NetworkVisualizer.DelHost(host_name)
                return 
        print(host_name,"is not in the network")



    def del_docker(self, node_name):
        print("in del_docker(), host_name=", node_name)
        node = self.net[node_name]
        try:
            self.net.delNode(node)
            subprocess.run(['docker', 'rm', '-f', node_name])
            return {'status' : 'success', 'node' : node_name}
        except Exception as e:
            return {'status': 'error', 'message': str(e)}



    def del_link(self, link_name) : 
        self.LogInfo and print("Now in del_link()" , "node1=", node1, "node2=", node2)
        nodes=link_name.split("-")
        node1 , node2 = nodes[ :2]

        print("in del_link()" , "node1=" , node1 , "node2=", node2)
        self.net.removeLink(node1=node1 , node2=node2)
        print("in del_link()" , "node1=" , node2 , "node2=", node1)  
        self.net.removeLink(node1=node2 , node2=node1)

    # ---------------------------------------------------------------------------------------------------

    '''LinuxRouter 管理方法'''

    def add_router_route(self, router_name):
        """添加路由規則到 LinuxRouter"""
        try:
            data = request.json
            network = data.get('network')
            gateway = data.get('gateway')
            interface = data.get('interface')
            
            router = self.net[router_name.lower()]
            if hasattr(router, 'add_route'):
                result = router.add_route(network, gateway, interface)
                return {'status': 'success', 'router': router_name, 'result': result}
            else:
                if gateway:
                    cmd = f"ip route add {network} via {gateway}"
                elif interface:
                    cmd = f"ip route add {network} dev {interface}"
                else:
                    cmd = f"ip route add {network}"
                result = router.cmd(cmd)
                return {'status': 'success', 'router': router_name, 'command': cmd, 'result': result}
        except Exception as e:
            return {'status': 'error', 'message': str(e)}

    def del_router_route(self, router_name):
        """從 LinuxRouter 刪除路由規則"""
        try:
            data = request.json
            network = data.get('network')
            
            router = self.net[router_name.lower()]
            if hasattr(router, 'del_route'):
                result = router.del_route(network)
                return {'status': 'success', 'router': router_name, 'result': result}
            else:
                cmd = f"ip route del {network}"
                result = router.cmd(cmd)
                return {'status': 'success', 'router': router_name, 'command': cmd, 'result': result}
        except Exception as e:
            return {'status': 'error', 'message': str(e)}

    def show_router_routes(self, router_name):
        """顯示 LinuxRouter 的路由表"""
        try:
            router = self.net[router_name.lower()]
            if hasattr(router, 'show_routes'):
                result = router.show_routes()
                return {'status': 'success', 'router': router_name, 'routes': result}
            else:
                result = router.cmd('ip route show')
                return {'status': 'success', 'router': router_name, 'routes': result}
        except Exception as e:
            return {'status': 'error', 'message': str(e)}

    def configure_router_nat(self, router_name):
        """配置 LinuxRouter 的 NAT"""
        try:
            data = request.json
            internal_network = data.get('internal_network')
            external_interface = data.get('external_interface')
            
            router = self.net[router_name.lower()]
            if hasattr(router, 'configure_nat'):
                router.configure_nat(internal_network, external_interface)
                return {'status': 'success', 'router': router_name, 'nat_configured': True}
            else:
                # 基本 NAT 配置
                router.cmd(f'iptables -t nat -A POSTROUTING -s {internal_network} -o {external_interface} -j MASQUERADE')
                router.cmd(f'iptables -A FORWARD -i {external_interface} -o {external_interface} -s {internal_network} -j ACCEPT')
                return {'status': 'success', 'router': router_name, 'nat_configured': True}
        except Exception as e:
            return {'status': 'error', 'message': str(e)}

    def set_router_interface_ip(self, router_name):
        """設置 LinuxRouter 接口 IP 地址"""
        try:
            data = request.json
            interface = data.get('interface')
            ip_address = data.get('ip_address')
            netmask = data.get('netmask', '24')
            
            router = self.net[router_name.lower()]
            if hasattr(router, 'set_interface_ip'):
                result = router.set_interface_ip(interface, ip_address, netmask)
                return {'status': 'success', 'router': router_name, 'result': result}
            else:
                cmd = f"ip addr add {ip_address}/{netmask} dev {interface}"
                result = router.cmd(cmd)
                router.cmd(f"ip link set {interface} up")
                return {'status': 'success', 'router': router_name, 'command': cmd, 'result': result}
        except Exception as e:
            return {'status': 'error', 'message': str(e)}

    def execute_router_cmd(self, router_name):
        """在 LinuxRouter 上執行自定義命令"""
        try:
            data = request.json
            command = data.get('command')
            
            router = self.net[router_name.lower()]
            result = router.cmd(command)
            return {'status': 'success', 'router': router_name, 'command': command, 'result': result}
        except Exception as e:
            return {'status': 'error', 'message': str(e)}

    # ---------------------------------------------------------------------------------------------------

    '''functions from self.route (advance operations : build server automatically)'''

    def BuildHttpServer(self , node_name , port=8000) : 
        print(f"Build Http-Server on {node_name}")
        node = self.net[node_name]
        try : 
            node.cmd(f"python3 -m http.server {port} &")
            print(f"Build Http-Server on {node_name}:{port} successfully\n\n")
            return {'status': 'success', 'node': node_name}
        except Exception as e : 
            print("<Error Network/AIRestAPI AI.MininetRest.BuildHttpServer> : " , e , "\n\n")
            return {'status': 'error', 'message': str(e)}
    
    # ---------------------------------------------------------------------------------------------------


    def is_ip_in_subnet(self, target_ip: str, subnet_cidr: str) -> bool:
        """ 檢查目標 IP (str) 是否在指定的子網 (CIDR 格式) 內。 """
        try:
            target = ipaddress.ip_address(target_ip)
            network = ipaddress.ip_network(subnet_cidr, strict=False) 
            return target in network
        except ValueError:
            return False

    # ----------------------------------------------------------------------
    def find_connecting_switch(self, target_ip: str) -> str | None:
        """ 掃描網路中的所有 Host/Router 介面，找到匹配目標 IP 的網段，並回傳對應的交換器名稱。"""
        for node_name, node in self.net.items():
            if isinstance(node, Switch):
                continue

            for intf in node.intfList():
                if intf.ip and intf.prefixLen:
                    subnet_cidr = f"{intf.ip}/{intf.prefixLen}"
                    
                    if self.is_ip_in_subnet(target_ip, subnet_cidr):
                        link = intf.link
                        other_intf = link.intf1 if link.intf2 is intf else link.intf2
                        peer_node = other_intf.node
                        
                        if isinstance(peer_node, Switch):
                            print(f"Match successful: {target_ip} belong {subnet_cidr}，The connection should be made to {peer_node.name}")
                            return peer_node.name 
        return None

    def _determine_gateway(self, node_name, ip, gateway_ip, full_ip):
        """Centralized processing Gateway decision logic"""
        if not gateway_ip:
            ip_parts = ip.split('.')
            ip_parts[-1] = '1'
            calculated_gateway = '.'.join(ip_parts)
            if calculated_gateway != ip:
                gateway_ip = calculated_gateway
                print(f"[{node_name}] Default Gateway: {gateway_ip}", flush=True)
        
        if not gateway_ip:
            print(f"[{node_name}] Try searching from the topology Gateway...", flush=True)
            gateway_ip = self._find_gateway_from_topology(full_ip)
            if gateway_ip:
                print(f"[{node_name}] Topology search results: {gateway_ip}", flush=True)
        
        if not gateway_ip:
            ip_parts = ip.split('.')
            ip_parts[-1] = '254'
            gateway_ip = '.'.join(ip_parts)
            print(f"[{node_name}] Warning: Unable to determine Gateway, use fallback.: {gateway_ip}", flush=True)
            
        return gateway_ip

    def _find_gateway_from_topology(self, target_subnet_cidr):
        try:
            target_net = ipaddress.ip_network(target_subnet_cidr, strict=False)
            for node in self.net.values():
                # if isinstance(node, Switch): continue 
                for intf in node.intfList():
                    if intf.ip:
                        try:
                            ip_obj = ipaddress.ip_address(intf.ip)
                            if ip_obj in target_net:
                                last_octet = int(intf.ip.split('.')[-1])
                                if last_octet == 1 or last_octet == 254:
                                    return intf.ip
                        except ValueError:
                            continue
        except ValueError as e:
            print(f"Gateway Discovery Error: {e}")
        return None

    def _manual_configure_network_as_root(self, node, full_ip, gateway_ip, service_cmd, process_name, log_file):
        """
        通用版手動配置函式。
        參數化了啟動指令、Process 名稱和 Log 檔案位置
        """
        container_name = getattr(node, 'dname', f"mn.{node.name}")
        print(f"[{node.name}] Start configuring the network (Target: {container_name})...", flush=True)

        def run_host_cmd(cmd_str):
            full_cmd = f"docker exec -u root {container_name} {cmd_str}"
            print(f"Host Exec: {full_cmd}", flush=True)
            try:
                output = subprocess.check_output(full_cmd, shell=True, stderr=subprocess.STDOUT)
                return output.decode('utf-8').strip()
            except subprocess.CalledProcessError as e:
                raise Exception(f"Command failed: {cmd_str}\nERROR: {e.output.decode('utf-8')}")

        current_user = run_host_cmd("whoami")
        if current_user != 'root':
            raise Exception(f"Insufficient permissions! Expected to be root, actually is {current_user}.")

        cmd_find = "sh -c 'ls /sys/class/net/ | grep -v lo | head -n 1'"
        target_iface = run_host_cmd(cmd_find)
        
        if not target_iface:
             debug_info = run_host_cmd("ip a")
             raise Exception(f"No usable interface found within the container. ip a outputs...:\n{debug_info}")

        print(f"[{node.name}] Lock Interface: {target_iface}", flush=True)

        run_host_cmd(f"ip link set dev {target_iface} up")
        run_host_cmd(f"ip addr flush dev {target_iface}")
        run_host_cmd(f"ip addr add {full_ip} dev {target_iface}")
        run_host_cmd(f"ip route add default via {gateway_ip}")

        ip_check = run_host_cmd(f"ip a show dev {target_iface}")
        ip_addr_only = full_ip.split('/')[0]
        if ip_addr_only not in ip_check:
             raise Exception(f"IP configuration failed, interface status: {ip_check}")
        
        print(f"[{node.name}] Network configuration complete.", flush=True)
        print(f"[{node.name}] Start the service: {service_cmd}...", flush=True)
        
        start_cmd = f"{service_cmd} > {log_file} 2>&1"
        subprocess.run(f"docker exec -d -u root {container_name} sh -c '{start_cmd}'", shell=True, check=True)

    def BuildSQLServer(self) -> dict:
        IMAGE_TAG = 'mariadb:lts-ubi9'
        DB_NAME = 'sqli_test_db'
        DEFAULT_NETMASK = '24'
        
        response.content_type = 'application/json'
        try:
            request_data = request.json
            if not request_data:
                response.status = 400
                return json.dumps({"status": "error", "message": "Missing JSON body"})

            node_name = request_data.get('node_name')
            ip = request_data.get('ip')
            port = request_data.get('port', 3306)
            root_passwd = request_data.get('root_passwd')
            client_user = request_data.get('client_user')
            client_passwd = request_data.get('client_passwd')
            netmask = request_data.get('netmask', DEFAULT_NETMASK)
            gateway_ip = request_data.get('gateway')
            
            if not all([node_name, ip, root_passwd, client_user, client_passwd]):
                response.status = 400
                return json.dumps({"status": "error", "message": "Missing required params."})
            
            try:
                port_int = int(port)
            except ValueError:
                response.status = 400
                return json.dumps({"status": "error", "message": "Invalid port."})

            full_ip = f"{ip}/{netmask}"
            
            # 自動 Gateway 邏輯
            gateway_ip = self._determine_gateway(node_name, ip, gateway_ip, full_ip)

            env_vars = {
                "MARIADB_ROOT_PASSWORD": root_passwd, 
                "MARIADB_DATABASE": DB_NAME,
                "MARIADB_USER": client_user,
                "MARIADB_PASSWORD": client_passwd
            }

            # 1. 建立 Container (隔離模式)
            print(f"Dynamic addition Docker DB (Manual Mode): {node_name}", flush=True)
            
            db_node = self.ContainerNet.addDocker(node_name,
                                                 dimage=IMAGE_TAG,
                                                 environment=env_vars,
                                                 ip=None, 
                                                 privileged=True,        
                                                 network_mode='none',
                                                 user='root',
                                                 command="tail -f /dev/null")
            
            # 2. 建立實體連線
            connecting_switch_name = self.find_connecting_switch(ip)
            is_connected = False
            
            if connecting_switch_name:
                connecting_switch = self.net[connecting_switch_name]
                link = self.net.addLink(db_node, connecting_switch)
                is_connected = True
                
                switch_intf = link.intf2 if link.intf2.node == connecting_switch else link.intf1
                connecting_switch.attach(switch_intf)
                print(f"Connection established: {node_name} <-> {connecting_switch_name}", flush=True)
            else:
                print(f"Warning: No switch found matching subnet.", flush=True)

            db_node.start()

            # 2.5 放入 seed SQL：讓 mariadb entrypoint 於「首次初始化」時原子性建立 vulnerable_users，
            #     避免事後另跑 SQL 與服務啟動競爭（race 會導致表建不出來）。必須在啟動 entrypoint 前放好。
            self._seed_db_initfile(db_node, DB_NAME)

            # 3. 手動配置網路與啟動服務
            db_start_cmd = "/usr/local/bin/docker-entrypoint.sh mariadbd"
            
            try:
                self._manual_configure_network_as_root(
                    db_node, full_ip, gateway_ip, 
                    service_cmd=db_start_cmd, 
                    process_name="mariadbd",
                    log_file="/var/log/mariadb_start.log"
                )
                print(f"[{node_name}] Network configuration and services started successfully.", flush=True)
                
                db_node.params['ip'] = full_ip
                intf = db_node.defaultIntf()
                if intf:
                    intf.ip = ip
                    intf.prefixLen = int(netmask)

            except Exception as e:
                import traceback
                traceback.print_exc()
                response.status = 500
                return json.dumps({"status": "error", "message": f"Manual Config Failed: {e}"})

            # 4. 等待 DB 最終服務就緒（seed 已由 initdb.d 於首次初始化時建立）
            time.sleep(5)
            self.initialize_db_content(db_node, root_passwd, DB_NAME, client_user, client_passwd)

            response.status = 201
            return json.dumps({
                "status": "success",
                "message": "SQL Server Built (Manual Mode)",
                "node_ip": full_ip,
                "gateway": gateway_ip,
                "connection_status": "Connected" if is_connected else "Isolated"
            })

        except Exception as e:
            import traceback
            traceback.print_exc()
            response.status = 500
            return json.dumps({"status": "error", "message": f"Server Error: {e}"})
        
    # ----------------------------------------------------------------------
    SEED_SQL = (
        "CREATE TABLE IF NOT EXISTS vulnerable_users ("
        "id INT AUTO_INCREMENT PRIMARY KEY,"
        "username VARCHAR(100) NOT NULL UNIQUE,"
        "password_hash VARCHAR(255) NOT NULL,"
        "user_role VARCHAR(50));"
        "INSERT IGNORE INTO vulnerable_users (username,password_hash,user_role) VALUES"
        "('admin','a1b2c3d4e5f6','administrator'),('tester','t9e8s7t6','user');"
    )

    def _seed_db_initfile(self, node, db_name):
        """把 seed SQL 放入 mariadb entrypoint 的 /docker-entrypoint-initdb.d/，
        首次初始化時會原子性執行（在建好 DB/user 之後、服務上線之前），避免 race。
        必須在啟動 docker-entrypoint.sh mariadbd 之前呼叫。"""
        container = getattr(node, 'dname', f"mn.{node.name}")
        sql = f"USE `{db_name}`;\n{self.SEED_SQL}\n"
        subprocess.run(
            ["docker", "exec", "-u", "root", container, "sh", "-c",
             "mkdir -p /docker-entrypoint-initdb.d && cat > /docker-entrypoint-initdb.d/10-seed.sql"],
            input=sql.encode(), check=True)
        print(f"[{node.name}] seed SQL 已放入 /docker-entrypoint-initdb.d/10-seed.sql", flush=True)

    def initialize_db_content(self, node, root_passwd, db_name, client_user, client_passwd):
        """等待 MariaDB「最終服務」就緒（seed table 已由 initdb.d 於首次初始化時建立）。

        用 TCP (-h 127.0.0.1) 檢查：entrypoint 初始化階段會先跑一個 --skip-networking 的暫時
        socket server，只有最終服務才聽 TCP/3306，故 TCP 連得上才代表真正就緒，避免誤判。
        """
        max_retries, sleep_interval = 24, 5   # 最長約 120 秒，容納首次初始化
        print(f"Waiting for MariaDB final server via TCP (up to {max_retries * sleep_interval}s)...", flush=True)
        for i in range(max_retries):
            output = node.cmd(f"mariadb -h 127.0.0.1 -u root -p'{root_passwd}' -e 'SELECT 1;' 2>&1")
            if "ERROR" not in output.upper():
                print(f"MariaDB is ready in ~{i * sleep_interval}s.", flush=True)
                return
            time.sleep(sleep_interval)
        raise Exception("The MariaDB final server did not become ready within the scheduled time.")


    def BuildWebServer(self) -> dict:
        IMAGE_TAG = 'php-web-base:8.2'
        DEFAULT_NETMASK = '24'
        DEFAULT_PORT = 80
        
        response.content_type = 'application/json'
        try:
            request_data = request.json
            if not request_data:
                response.status = 400
                return json.dumps({"status": "error", "message": "Missing JSON body"})

            node_name = request_data.get('node_name')
            ip = request_data.get('ip')
            port = request_data.get('web_port', DEFAULT_PORT)
            netmask = request_data.get('netmask', DEFAULT_NETMASK)
            
            # 1. Gateway 處理
            gateway_ip = request_data.get('gateway')

            if not all([node_name, ip]):
                response.status = 400
                return json.dumps({"status": "error", "message": "Missing required params (node_name, ip)."})
            
            try:
                port_int = int(port)
            except ValueError:
                response.status = 400
                return json.dumps({"status": "error", "message": "Invalid port."})

            full_ip = f"{ip}/{netmask}"
            
            gateway_ip = self._determine_gateway(node_name, ip, gateway_ip, full_ip)

            env_vars = {}
            
            # -----------------------------------------------------------
            # 1. 建立 Container (隔離模式 + 特權 + Root)
            # -----------------------------------------------------------
            print(f"Dynamic addition Docker Web (Manual Mode): {node_name}", flush=True)
            
            web_node = self.ContainerNet.addDocker(node_name,
                                                 dimage=IMAGE_TAG,
                                                 environment=env_vars,
                                                 ip=None,
                                                 privileged=True,
                                                 network_mode='none',
                                                 user='root',
                                                 command="tail -f /dev/null")
            
            # -----------------------------------------------------------
            # 2. 建立實體連線
            # -----------------------------------------------------------
            connecting_switch_name = self.find_connecting_switch(ip)
            is_connected = False
            
            if connecting_switch_name:
                connecting_switch = self.net[connecting_switch_name]
                link = self.net.addLink(web_node, connecting_switch)
                is_connected = True
                
                switch_intf = link.intf2 if link.intf2.node == connecting_switch else link.intf1
                connecting_switch.attach(switch_intf)
                print(f"Connection established: {node_name} <-> {connecting_switch_name}", flush=True)
            else:
                print(f"Warning: No switch found matching subnet.", flush=True)

            if not web_node._is_container_running():
                 web_node.start()

            # -----------------------------------------------------------
            # 3. 手動配置網路與啟動服務
            # -----------------------------------------------------------
            # 定義 Apache 啟動指令
            web_start_cmd = "apache2-foreground"
            
            try:
                self._manual_configure_network_as_root(
                    web_node, full_ip, gateway_ip,
                    service_cmd=web_start_cmd,
                    process_name="apache2",
                    log_file="/var/log/apache_start.log"
                )
                print(f"[{node_name}] Network configuration and services started successfully.", flush=True)
                
                web_node.params['ip'] = full_ip
                intf = web_node.defaultIntf()
                if intf:
                    intf.ip = ip
                    intf.prefixLen = int(netmask)

            except Exception as e:
                import traceback
                traceback.print_exc()
                response.status = 500
                return json.dumps({"status": "error", "message": f"Manual Config Failed: {e}"})

            # 4. 健康檢查           
            response.status = 201
            return json.dumps({
                "status": "success",
                "message": "Web Server Built (Manual Mode)",
                "node_ip": full_ip,
                "gateway": gateway_ip,
                "web_port": port_int,
                "connection_status": "Connected" if is_connected else "Isolated"
            })

        except Exception as e:
            import traceback
            traceback.print_exc()
            response.status = 500
            return json.dumps({"status": "error", "message": f"Server Error: {e}"})
        
    # ---------------------------------------------------------------------------------------------------

    def ConfigureAppConnection(self) -> dict:
        """
        配置 Web Server 與 SQL Server 的應用層連線。
        改用 Base64 寫入所有 PHP 檔案以避免 Shell 變數展開問題。
        """   
        response.content_type = 'application/json'        
        try:
            data = request.json
            if not data:
                return json.dumps({"status": "error", "message": "Missing JSON body"})

            web_node_name = data.get('web_node_name')
            db_node_name = data.get('db_node_name')
            db_user = data.get('db_user', 'client_user')
            db_pass = data.get('db_password', 'client_passwd')
            db_name = data.get('db_name', 'sqli_test_db')

            if not web_node_name or not db_node_name:
                return json.dumps({"status": "error", "message": "Must be specified web_node_name 和 db_node_name"})

            if web_node_name not in self.net or db_node_name not in self.net:
                return json.dumps({"status": "error", "message": "The specified node does not exist in the topology."})

            web_node = self.net[web_node_name]
            db_node = self.net[db_node_name]
            raw_ip_str = db_node.params.get('ip')
            if not raw_ip_str:
                raise Exception(f"node {db_node_name} no static IP parameters are configured.")

            db_ip_addr = raw_ip_str.split('/')[0]
            
            print(f"Obtain from configuration parameters IP: {db_ip_addr} (Original value: {raw_ip_str})")
            print(f"Configuring {web_node_name} connect to {db_node_name}...")

            php_config_content = f"""<?php
$db_host = '{db_ip_addr}';
$db_user = '{db_user}';
$db_pass = '{db_pass}';
$db_name = '{db_name}';
?>"""

            vulnerable_login_php = f"""<?php
include 'db_config.php';
$message = "";
if ($_SERVER['REQUEST_METHOD'] === 'POST') {{
    $conn = new mysqli($db_host, $db_user, $db_pass, $db_name);
    if ($conn->connect_error) {{
        $message = "Connection failed: " . $conn->connect_error;
    }} else {{
        $username = $_POST['username'];
        $password = $_POST['password'];
        $sql = "SELECT username, user_role FROM vulnerable_users WHERE username = '$username' AND password_hash = '$password'";
        $result = $conn->query($sql);
        if ($result && $result->num_rows > 0) {{
            $row = $result->fetch_assoc();
            $message = "Login Successful! Welcome, " . $row['username'];
        }} else {{
            $message = "Login Failed";
        }}
        $conn->close();
    }}
}}
?>
<!DOCTYPE html>
<html><body>
    <h2>Login (Vulnerable)</h2>
    <p>Target DB: {db_ip_addr}</p>
    <form method="POST">
        User: <input type="text" name="username"><br>
        Pass: <input type="password" name="password"><br>
        <button type="submit">Login</button>
    </form>
    <h3 style="color:red"><?php echo $message; ?></h3>
</body></html>
"""
           
            # A. 寫入配置檔 (修正部分)
            config_b64 = base64.b64encode(php_config_content.encode('utf-8')).decode('utf-8')
            web_node.cmd(f"echo {config_b64} | base64 -d > /var/www/html/db_config.php")
            
            # B. 寫入登入頁面
            login_b64 = base64.b64encode(vulnerable_login_php.encode('utf-8')).decode('utf-8')
            web_node.cmd(f"echo {login_b64} | base64 -d > /var/www/html/login.php")
            
            # C. 設定權限
            web_node.cmd('chown www-data:www-data /var/www/html/*.php')

            # 7. 驗證連線
            ping_result = web_node.cmd(f'ping -c 2 {db_ip_addr}')
            is_pingable = ("0% packet loss" in ping_result) and ("100% packet loss" not in ping_result)
            
            port_check_cmd = f"nc -z -v -w 2 {db_ip_addr} 3306"
            port_check_result = web_node.cmd(port_check_cmd)
            is_port_open = "succeeded" in port_check_result or "open" in port_check_result

            check_status = "Unreachable"
            if is_pingable:
                check_status = "Ping Success"
                if is_port_open:
                    check_status = "Fully Connected"
                else:
                    check_status = "Ping Success, but DB Port Closed"

            return json.dumps({
                "status": "success",
                "message": f"Web Server {web_node_name} connection has been configured and tested. {db_node_name}",
                "config": {
                    "db_host": db_ip_addr,
                    "target_file": "/var/www/html/login.php"
                },
                "network_check": {
                    "status": check_status,
                    "ping": "Pass" if is_pingable else "Fail",
                    "port_3306": "Open" if is_port_open else "Closed/Filtered"
                }
            })

        except Exception as e:
            import traceback
            traceback.print_exc()
            response.status = 500
            return json.dumps({"status": "error", "message": str(e)})

    # ---------------------------------------------------------------------------------------------------


    def _get(self, url):
        print("in _get(), url=", url)
        try:
            res = requests.get(f'{self.server_url}{url}', verify=False)
            logging.debug(res.text)
            return res.json()
        except Exception as e:
            logging.error(f'GET PROBLEM <{self.server_url}{url}> : {e}')
            return None


    def _post(self, url, json_text):
        print("in _post(), url=", url, "json_text=", json_text)
        try:
            res = requests.post(
                f'{self.server_url}{url}',
                json=json.loads(json_text),
                verify=False)
            try:
                logging.info(res.text)
                return res.json()
            except:
                return res.text
        except Exception as e:
            logging.error(
                f'POST PROBLEM <{self.server_url}{url}> <{json_text}>: {e}')
            return None


    def list_nodes(self):        
        myurl = f"/nodes"
        return self._get(url=myurl)  
     

    def list_switches(self):
        myurl = f"/switches"
        return self._get(url=myurl)      
    

    def list_hosts(self):
        myurl = f"/hosts"
        return self._get(url=myurl)    
     

    def host_down(self, node_name):  
        json_text = '''
        {
          "status":"down"
        }
        '''
        myif=node_name+str("-eth0")
        myurl = f"/nodes" + "/" + node_name + "/" + myif
        return self._post(url=myurl, json_text=json_text)   
     
     
    def host_up(self, node_name):  
        json_text = '''
        {
          "status":"up"
        }
        '''
        myif=node_name+str("-eth0")
        myurl = f"/nodes" + "/" + node_name + "/" + myif
        return self._post(url=myurl, json_text=json_text)       


    def ChangeHostIP(self , node_name , new_ip , new_netmask='24'):
        node = self.net[node_name]

        node.setIP(new_ip , prefixLen=int(new_netmask))
        node.params['ip'] = new_ip

        print(f"{node_name} 's IP change to {new_ip}/{new_netmask}")

    # ---------------------------------------------------------------------------------------------------



if __name__ == "__main__" : 
    Network = AI_MininetRest(
        topo_jsonpath   = "../Platform-Data/topo3.json" , 
        topo_mnpath     = "../Platform-Data/topo3.mn"   , 
        aws_binding     = True , 
        tf_generatecode = "../CloudComputing/AWS/HCL/hcl.go"         , 
        hcl_file        = "../CloudComputing/AWS/HCL/AwsInfo.json"   , 
        tmeplate_file   = "../CloudComputing/AWS/HCL/terraform_template.tmpl" , 
        terraform_file  = "../CloudComputing/AWS/HCL/build.tf"
    )

    try : 
        Network.StartUp(
            term_enable=False , 
            visualize_enable=False , 
            tf_folder="../CloudComputing/AWS/HCL"
        )
    finally : 
        Network.ShutDown(tf_folder="../CloudComputing/AWS/HCL")