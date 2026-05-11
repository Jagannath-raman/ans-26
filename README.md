from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ether_types, ipv4, arp, icmp,tcp,udp

class BusyRouter(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(BusyRouter, self).__init__(*args, **kwargs)
        
        # --- ROUTER CONFIGURATION ---
        self.port_to_own_mac = {
            1: "00:00:00:00:01:01",
            2: "00:00:00:00:01:02",
            3: "00:00:00:00:01:03"
        }
        
        self.port_to_own_ip = {
            1: "10.0.1.1",
            2: "10.0.2.1",
            3: "192.168.1.1"
        }

        # Dynamic Route Learning Tables (Layer 3)
        self.arp_cache = {}          
        self.routing_table = {}      
        self.pending_packets = {}    
        
        # Dynamic MAC Learning Table (Layer 2 for s1 and s2)
        self.mac_to_port = {}

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        self.logger.info(f"[*] Switch Connected! DPID: {datapath.id}")
        
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)

    def add_flow(self, datapath, priority, match, actions, buffer_id=None):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        
        if buffer_id:
            mod = parser.OFPFlowMod(datapath=datapath, buffer_id=buffer_id,
                                    priority=priority, match=match,
                                    instructions=inst)
        else:
            mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                    match=match, instructions=inst)
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        in_port = msg.match['in_port']
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        # Assuming s3 (the Router) has Datapath ID 3. 
        # (If your router is DPID 1 or 2, change this number!)
        ROUTER_DPID = 3

        if datapath.id == ROUTER_DPID:
            self.logger.info(f"[ROUTER DPID {datapath.id}] Packet received on port {in_port} from {eth.src}")
            self._handle_router_logic(datapath, msg, in_port, eth, pkt)
        else:
            self.logger.info(f"[SWITCH DPID {datapath.id}] Packet received on port {in_port} from {eth.src}")
            self._handle_switch_logic(datapath, msg, in_port, eth)

    # ==========================================
    # LAYER 2 SWITCHING LOGIC (For s1 and s2)
    # ==========================================
    def _handle_switch_logic(self, datapath, msg, in_port, eth):
        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][eth.src] = in_port

        if eth.dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][eth.dst]
        else:
            out_port = datapath.ofproto.OFPP_FLOOD

        actions = [datapath.ofproto_parser.OFPActionOutput(out_port)]

        if out_port != datapath.ofproto.OFPP_FLOOD:
            match = datapath.ofproto_parser.OFPMatch(in_port=in_port, eth_dst=eth.dst)
            self.add_flow(datapath, 1, match, actions, msg.buffer_id)
            if msg.buffer_id != datapath.ofproto.OFP_NO_BUFFER:
                return

        data = None
        if msg.buffer_id == datapath.ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = datapath.ofproto_parser.OFPPacketOut(
            datapath=datapath, buffer_id=msg.buffer_id, in_port=in_port,
            actions=actions, data=data)
        datapath.send_msg(out)

    # ==========================================
    # LAYER 3 ROUTING LOGIC (For s3)
    # ==========================================
    def _handle_router_logic(self, datapath, msg, in_port, eth, pkt):
        ip_src = None
        arp_pkt = pkt.get_protocol(arp.arp)
        ip_pkt = pkt.get_protocol(ipv4.ipv4)

        if arp_pkt:
            ip_src = arp_pkt.src_ip
        elif ip_pkt:
            ip_src = ip_pkt.src

        if ip_src:
            self.arp_cache[ip_src] = eth.src
            self.routing_table[ip_src] = in_port
            self._flush_pending_packets(datapath, ip_src)

        if arp_pkt:
            self.handle_arp(datapath, msg, in_port, eth, arp_pkt)
        elif ip_pkt:
            self.handle_ip(datapath, msg, in_port, eth, ip_pkt, pkt)
        else:
            # If it's not IPv4 or ARP (e.g., IPv6), just drop it quietly.
            pass

    def handle_arp(self, datapath, msg, in_port, eth, arp_pkt):
        if arp_pkt.opcode == arp.ARP_REQUEST:
            target_ip = arp_pkt.dst_ip
            
            # Check if the requested IP is ANY of our router's gateway IPs
            if target_ip in self.port_to_own_ip.values():
                self.logger.info(f"  -> [ARP] Replying to {arp_pkt.src_ip} for Gateway {target_ip}")
                
                # Use the MAC address assigned to the port where the packet arrived
                reply_mac = self.port_to_own_mac[in_port]
                
                e = ethernet.ethernet(dst=eth.src, src=reply_mac, ethertype=ether_types.ETH_TYPE_ARP)
                a = arp.arp(opcode=arp.ARP_REPLY, src_mac=reply_mac, src_ip=target_ip,
                            dst_mac=arp_pkt.src_mac, dst_ip=arp_pkt.src_ip)
                
                p = packet.Packet()
                p.add_protocol(e)
                p.add_protocol(a)
                p.serialize()
                
                actions = [datapath.ofproto_parser.OFPActionOutput(in_port)]
                out = datapath.ofproto_parser.OFPPacketOut(
                    datapath=datapath, buffer_id=datapath.ofproto.OFP_NO_BUFFER,
                    in_port=datapath.ofproto.OFPP_CONTROLLER, actions=actions, data=p.data)
                datapath.send_msg(out)
            
            # Otherwise, flood the ARP so hosts can find each other
            else:
                actions = [datapath.ofproto_parser.OFPActionOutput(datapath.ofproto.OFPP_FLOOD)]
                data = msg.data if msg.buffer_id == datapath.ofproto.OFP_NO_BUFFER else None
                out = datapath.ofproto_parser.OFPPacketOut(
                    datapath=datapath, buffer_id=msg.buffer_id, in_port=in_port,
                    actions=actions, data=data)
                datapath.send_msg(out)

    def handle_ip(self, datapath, msg, in_port, eth, ip_pkt, pkt):
        dst_ip = ip_pkt.dst
        src_ip = ip_pkt.src

        # --- 1. GATEWAY PING HANDLER ---
        if dst_ip in self.port_to_own_ip.values():
            # ALLOW: Ping own gateway
            if dst_ip == self.port_to_own_ip.get(in_port):
                icmp_pkt = pkt.get_protocol(icmp.icmp)
                if icmp_pkt and icmp_pkt.type == icmp.ICMP_ECHO_REQUEST:
                    self.logger.info(f"  -> [ICMP] Replying to ping from {src_ip} for Gateway {dst_ip}")
                    # (Insert the ICMP reply packet generation code here as used before)
                    # ... [Omitted for brevity, keep the reply packet logic from the previous step]
                    return
            # BLOCK: Ping foreign gateway
            else:
                self.logger.info(f"  [X] BLOCK: {src_ip} tried to ping foreign gateway {dst_ip}")
                return

        # --- 2. GLOBAL FIREWALL POLICIES ---
        
        # A. ICMP Block: 'ext' cannot ping ANY internal host (and vice versa)
        if pkt.get_protocol(icmp.icmp):
            if src_ip == "192.168.1.123" or dst_ip == "192.168.1.123":
                self.logger.info(f"  [X] FIREWALL: Dropped ICMP involving 'ext' (192.168.1.123)")
                return

        # B. TCP/UDP Block: 'ext' cannot reach ANY internal host via TCP/UDP
        if pkt.get_protocol(tcp.tcp) or pkt.get_protocol(udp.udp):
            if src_ip == "192.168.1.123" or dst_ip == "192.168.1.123":
                self.logger.info(f"  [X] SECURITY: Blocked TCP/UDP involving 'ext' (192.168.1.123)")
                return

        # --- 3. L3 ROUTING / FORWARDING ---
        if dst_ip in self.routing_table and dst_ip in self.arp_cache:
            out_port = self.routing_table[dst_ip]
            dst_mac = self.arp_cache[dst_ip]
            src_mac = self.port_to_own_mac[out_port]

            self.logger.info(f"  -> Routing {src_ip} to {dst_ip} via Port {out_port}")

            parser = datapath.ofproto_parser
            actions = [
                parser.OFPActionSetField(eth_src=src_mac),
                parser.OFPActionSetField(eth_dst=dst_mac),
                parser.OFPActionDecNwTtl(),
                parser.OFPActionOutput(out_port)
            ]
            
            # CRITICAL: Match on BOTH src and dst. 
            # If we only match on dst_ip, the switch will allow 'ext' to use 'h2's rule!
            match = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, 
                                    ipv4_src=src_ip, 
                                    ipv4_dst=dst_ip)
            
            self.add_flow(datapath, 10, match, actions, msg.buffer_id)
            
            if msg.buffer_id == datapath.ofproto.OFP_NO_BUFFER:
                out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                          in_port=in_port, actions=actions, data=msg.data)
                datapath.send_msg(out)
        else:
            self.logger.info(f"  -> Destination {dst_ip} unknown. Buffering and searching.")
            if dst_ip not in self.pending_packets:
                self.pending_packets[dst_ip] = []
            self.pending_packets[dst_ip].append((msg, in_port))
            self._send_arp_request(datapath, dst_ip, in_port)

    def _send_arp_request(self, datapath, dst_ip, in_port):
        for port, ip in self.port_to_own_ip.items():
            if port != in_port:
                src_mac = self.port_to_own_mac[port]
                e = ethernet.ethernet(dst='ff:ff:ff:ff:ff:ff', src=src_mac, ethertype=ether_types.ETH_TYPE_ARP)
                a = arp.arp(opcode=arp.ARP_REQUEST, src_mac=src_mac, src_ip=ip,
                            dst_mac='00:00:00:00:00:00', dst_ip=dst_ip)
                
                p = packet.Packet()
                p.add_protocol(e)
                p.add_protocol(a)
                p.serialize()
                
                actions = [datapath.ofproto_parser.OFPActionOutput(port)]
                out = datapath.ofproto_parser.OFPPacketOut(
                    datapath=datapath, buffer_id=datapath.ofproto.OFP_NO_BUFFER,
                    in_port=datapath.ofproto.OFPP_CONTROLLER, actions=actions, data=p.data)
                datapath.send_msg(out)

    def _flush_pending_packets(self, datapath, resolved_ip):
        if resolved_ip in self.pending_packets:
            self.logger.info(f"  -> ARP Resolved for {resolved_ip}! Flushing buffered packets.")
            for msg, in_port in self.pending_packets[resolved_ip]:
                pkt = packet.Packet(msg.data)
                eth = pkt.get_protocols(ethernet.ethernet)[0]
                ip_pkt = pkt.get_protocol(ipv4.ipv4)
                self.handle_ip(datapath, msg, in_port, eth, ip_pkt, pkt)
            del self.pending_packets[resolved_ip]