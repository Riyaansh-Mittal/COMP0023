import hashlib, ipaddress
from packet import Packet,PacketTypes

class ForwardingTable:
    LOOPBACK = "local"

    def __init__(self):
        self._table = {}
        self._num_writes = 0

    def set_entry(self,destination,outifaces):
        if not type(outifaces) is list:
            raise Exception("Incorrect format of FIB entry: outgoing interfaces {} are not a list".format(outifaces))
        dest_network = ipaddress.ip_network(destination)
        self._table[dest_network] = outifaces
        self._num_writes += 1

    def set_entry_local(self,destination):
        self.set_entry(ipaddress.ip_network(destination),[self.LOOPBACK])

    def remove_entry(self,destination):
        self._table.pop(ipaddress.ip_network(destination),None)

    def get_entry(self,destination):
        if destination not in self._table:
            return []   
        return sorted(self._table[destination])

    def get_next_hops(self,destination):
        nhs = []
        curr_match = None
        dest_ip = ipaddress.ip_address(destination)
        for k in self._table:
            if dest_ip not in k:   
                continue
            if not curr_match or k.subnet_of(curr_match):
                curr_match = k
        if curr_match:
            nhs = self._table[curr_match]
        return sorted(nhs)

    def get_total_writes(self):
        return self._num_writes

    def __str__(self):
        desc = ""
        alldests = list(self._table.keys())
        if len(alldests) == 0:
            return "<empty>\n"
        for d in sorted(alldests):
            if self._table[d] == ["local"]:
                desc += "{} directly connected\n".format(d)
            else:
                desc += "{} via {}\n".format(d,", ".join(self._table[d]))
        return desc

    def get_description(self,routerid):
        return "FIB router {}\n{}".format(routerid,self)

class Router:
    _SENT = 0
    _RECV = 1
    _DROP = 2
    _FORW = 3
    
    def __init__(self, router_id, router_ip):
        self._id = router_id
        self._ip = router_ip
        self._links = {}
        self._link_counters = {}     # interface -> [packets sent on it, packets received from it]
        self._fib = ForwardingTable()

        self._counter = [0,0,0,0,0]
        self._counter[self._SENT] = 0
        self._counter[self._RECV] = 0
        self._counter[self._DROP] = 0
        self._counter[self._FORW] = 0
        self._num_sent_routing_packets = 0       # sent control-plane packets
        self._originated_icmp_packets = {}      # interface receiving expired packets -> number of received expired packets

        self._ralg = None
        self._current_time = 0
        self._update_interval = 1
        self._updates_buffer = []

        self._verbose = False
        print("Created router {}".format(self.get_id()))

    def add_link(self, l):
        i0 = l.get_interface(0)
        r0 = l.get_node(0)
        i1 = l.get_interface(1)
        r1 = l.get_node(1)
        print("Adding link {} to {}".format(l,self._id))
        if (r0 == self._id):
            self._links[i0] = l
            self._link_counters[i0] = [0,0]
        elif (r1 == self._id):
            self._links[i1] = l
            self._link_counters[i1] = [0,0]

    def set_time_step(self, time):
        self._current_time = int(time)

    def set_update_interval(self, value):
        self._update_interval = int(value)

    def set_routing_daemon(self, ra):
        self._ralg = ra
        self._ralg.bind_to_router(self._id,self._ip,self._fib)

    def set_verbose(self, value):
        self._verbose = value
        self._ralg.set_verbose(value)

    def get_id(self):
       return self._id;

    def get_ip(self):
        return self._ip

    def get_links(self):
       return self._links

    def get_forwarding_table(self):
       return self._fib

    def get_current_routes(self):
        return self._ralg.get_current_routes()

    def get_received_routes(self,neighbour_ip):
        return self._ralg.get_received_routes(neighbour_ip)

    def get_received_updates(self,time):
        return self._ralg.get_received_updates(time)

    def get_offered_routes(self):
        return self._ralg.get_offered_routes()

    def show_as_graph(self):
        return self._ralg.show_as_graph()

    def get_current_time(self):
        return int(self._current_time)

    def get_number_sent_routing_packets(self):
        return self._num_sent_routing_packets

    def get_num_interfaces(self):
        return len(self._links)

    def is_interface_up(self, iface):
        if (iface == self._fib.LOOPBACK):
            return True
        else:
            return self._links[iface].is_up()

    def get_interface_revenues(self, iface):
        link_props = self._links[iface].get_properties()
        if 'revenues' not in link_props:
            return 0
        return link_props['revenues']

    def get_state_all_interfaces(self):
        links2state = {}
        for i in self._links:
            links2state[i] = {}
            if self.is_interface_up(i):
                links2state[i]['state'] = "up"
            else:
                links2state[i]['state'] = "down"
            links2state[i]['revenues'] = self.get_interface_revenues(i)
        return links2state

    def get_sent_traffic_packets(self):
        return self._counter[self._SENT]

    def get_received_traffic_packets(self):
        return self._counter[self._RECV]

    def get_dropped_traffic_packets(self):
        return self._counter[self._DROP]

    def get_num_expired_packets_per_interface(self):
        return self._originated_icmp_packets

    def get_all_traffic_stats(self):
        s = "Data-plane traffic stats for {}: ".format(self._id)
        s += " sent {}".format(self._counter[self._SENT])
        s += " rcvd {}".format(self._counter[self._RECV])
        s += " fwd {}".format(self._counter[self._FORW])
        s += " drop {}".format(self._counter[self._DROP]) 
        return s
        
    def __str__(self):
        s = "Router {} has {} interfaces".format(self._id,self.get_num_interfaces())
        if self._ralg:
            s += ", routing algorithm {}".format(self._ralg)
        return s

    def dump_forwarding_table(self):
        print("{}".format(self._fib.get_description(self._id)))

    def dump_traffic_stats(self,skip_per_link=False):  
        s = self.get_all_traffic_stats()
        if not skip_per_link:
            for link_id in self._links:
                s += "{} sent {} rcvd {}\n".format(self._links[link_id],self._link_counters[link_id][self._SENT],self._link_counters[link_id][self._RECV])
        print(s, end="")

    def send(self, p, out_iface=None, in_iface=None):
        outlog = []
        if p == None:
            return outlog
        is_data_packet = (p.get_type() == PacketTypes.DATA.value)
        outgoing_iface = out_iface
        if outgoing_iface == None:
            ifaces = self._fib.get_next_hops(p.get_destination())
            if (len(ifaces) == 0):
                if is_data_packet: outlog.append("Router {}: No outgoing interfaces, DROP packet {}".format(self._id,p))
                self._counter[self._DROP] += 1
                return outlog
            outgoing_iface = self._get_outgoing_iface(ifaces,p)
        if outgoing_iface == self._fib.LOOPBACK:
            outlog.append("Router {}: Consumed packet {}".format(self._id,p))
            self._counter[self._RECV] += 1
        elif not self.is_interface_up(outgoing_iface):
            if is_data_packet: outlog.append("Router {}: Outgoing interface {} is down, DROP packet {}".format(self._id,outgoing_iface,p))
            self._counter[self._DROP] += 1
        elif p.get_ttl() < 1:
            if is_data_packet: outlog.append("Router {}: Expired TTL, DROP packet ".format(self._id,p))
            self._counter[self._DROP] += 1
            newp = self._generate_icmp_packet(p,in_iface)
            outlog += self.send(newp)
        else:
            p.decrement_ttl()
            if is_data_packet:
                if len(p.get_payload().get_data()) == 0:
                    self._counter[self._SENT] += 1
                    outlog.append("Router {}: Sent NEW packet {} over outgoing interface {}".format(self._id,p,outgoing_iface))
                else:
                    self._counter[self._FORW] += 1
                    outlog.append("Router {}: Forwarded packet {} over outgoing interface {}".format(self._id,p,outgoing_iface))
            if outgoing_iface != self._fib.LOOPBACK or p.get_type() != PacketTypes.ICMP.value:
                if self._links[outgoing_iface].enqueue_packets(self._id, p):
                    self._link_counters[outgoing_iface][self._SENT] += 1
        return outlog

    def go(self):
       self._ralg.update(self.get_state_all_interfaces(),self.get_current_time())
       datalog = self._process_packets()
       self._send_routing_messages()
       routinglog = self._finalize_iteration()
       return (datalog,routinglog)

    def _process_packets(self):
        outlog = []
        data_pkts = []
        for iface in self._links:
            while True:
                p = self._recv(iface)
                if p is None:
                    break
                if (p.get_destination() == PacketTypes.BROADCAST.value):
                    self._updates_buffer.append((p, iface))
                else:
                    data_pkts.append((p,iface))
        if (self._current_time % self._update_interval) == 0:
            for (buffpkt, buffiface) in self._updates_buffer:
                self._ralg.process_routing_packet(buffpkt, buffiface)
            self._updates_buffer = []
        for (p,iface) in data_pkts:
            send_outcome = self.send(p, in_iface=iface)
            outlog += send_outcome
        return outlog

    def _recv(self, iface):
        p = self._links[iface].dequeue_packets(self._id)
        if p is not None:
            self._link_counters[iface][self._RECV] += 1
        return p

    def _send_routing_messages(self):
        p = None
        for iface in self._links:
            p = self._ralg.generate_routing_packet(iface)
            if p is not None:
                self.send(p, out_iface=iface)
                self._num_sent_routing_packets += 1

    def _get_outgoing_iface(self,ifaces,packet):
        string2hash = "{}{}{}{}{}".format(self._id,packet.get_source_port(),packet.get_destination_port(),packet.get_source(),packet.get_destination())
        h = hashlib.new('sha256')
        h.update(string2hash.encode())
        hashnum = int(h.hexdigest(),16) % len(ifaces)
        return ifaces[hashnum]

    def _generate_icmp_packet(self, expired_packet, incoming_iface):
        self._increment_originated_icmps(incoming_iface)
        newp = Packet(self.get_id(),expired_packet.get_source())
        newp.set_type(PacketTypes.ICMP.value)
        newp.set_destination_port(expired_packet.get_source_port())
        newp.set_sequence_number(expired_packet.get_sequence_number())
        return newp

    def _increment_originated_icmps(self, expired_packet_iface):
        if expired_packet_iface not in self._originated_icmp_packets:
            self._originated_icmp_packets[expired_packet_iface] = 0
        self._originated_icmp_packets[expired_packet_iface] += 1

    def _finalize_iteration(self):
        log = self._ralg.get_outlog()
        self._ralg.finalize_iteration()
        return log

    def add_own_route(self, subnets, aspath, advertised=True, preferred=None):
        self._ralg.set_own_route(subnets, aspath, advertised=advertised, preferred=preferred)

    def announce_unused_destinations(self, subnets, aspath):
        self._ralg.announce_unused_path(subnets, aspath)

