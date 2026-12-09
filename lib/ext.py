from collections import namedtuple
from routing_abstractions import AbstractRoutingDaemon
from packet import RoutingPacket,Payload

OwnRoute = namedtuple('OwnRoute', ['aspath', 'advertised', 'preferred'])

class EXT(AbstractRoutingDaemon):

    def __init__(self):
        super().__init__()
        self._id = None
        self._ip = None
        self._asn = None
        self._last_interface_state = None
        self._own_routes = {}                   # dest -> OwnRoute set by configuration events
        self._current_routes = {}               # dest -> current aspath
        self._received_routes = {}              # neighbour -> { dest -> selected aspath }
        self._dests_offered_routes = set({})    # set of destinations for which we offer a path externally
        self._dests_with_new_route = set([])    # set of destinations for which we have a new path in this iteration
        self._current_time = 0
        self._received_updates = []             # list of (time, speaker, dest, aspath) for every update received
        self._unused_announcements = {}         # dest -> aspath to announce in the next routing packet, without using it

    def set_parameters(self, parameters):
        self._asn = parameters['AS-ID']

    def bind_to_router(self, router_id, router_ip, fwd_table):
        self._id = router_id
        self._ip = router_ip
        self._fib = fwd_table

    def __str__(self):
        return "EXT object {}".format(hash(self))

    def update(self, interfaces2state, current_time):
        self._current_time = current_time
        if len(interfaces2state) > 1:
            raise Exception("[EXT] Cannot be configured with more than one physical interface")
        i = next(iter(interfaces2state))
        if self._last_interface_state != None and interfaces2state[i]['state'] != self._last_interface_state:
            if interfaces2state[i]['state'] == 'down':
                for d in self._current_routes:
                    self._fib.remove_entry(d)
                self._received_routes = {}
                self._current_routes = {}
                for d in self._own_routes:
                    self._current_routes[d] = self._own_routes[d].aspath
                    self._fib.set_entry_local(d)
            else:
                for known_dest in self._own_routes:
                    if self._own_routes[known_dest].advertised:
                        self._dests_with_new_route.add(known_dest)
        self._last_interface_state = interfaces2state[i]['state']

    def process_routing_packet(self, packet, iface):
        self._log_if_verbose("[EXT] Router {}: I have just received a routing packet with payload {} on interface {}".format(self._id,packet.get_payload().get_data(),iface))
        speaker = None
        processed_dests = set([])
        for data in packet.get_payload().get_data():
            if data.startswith('speaker'):
                speaker = data.split()[1]
            elif data.startswith('EGP-update'):
                dest = data.split()[2]
                if dest in processed_dests:
                    raise Exception("[EXT] multiple updates or withdrawals in the same packet for the same destination {}".format(dest))
                processed_dests.add(dest)
                aspath = " ".join(data.split()[4:])
                self._received_updates.append((self._current_time, speaker, dest, aspath))
                if speaker not in self._received_routes:
                    self._received_routes[speaker] = dict()
                self._received_routes[speaker][dest] = "{} {}".format(self.get_asn(),aspath)
                if dest not in self._own_routes or self._own_routes[dest].preferred != 'always':
                    if (dest in self._current_routes) and (dest in self._own_routes) and (self._current_routes[dest] == self._own_routes[dest].aspath):
                        self._dests_with_new_route.add(dest)
                    self._current_routes[dest] = "{} {}".format(self.get_asn(),aspath)
                    self._fib.set_entry(dest,[iface])
                else:
                    self._fib.set_entry(dest,[self._fib.LOOPBACK])
                    self._current_routes[dest] = self._own_routes[dest].aspath
            elif data.startswith("EGP-withdrawal"):
                dest = data.split()[2]
                if speaker not in self._received_routes:
                    continue
                if dest in self._received_routes[speaker]:
                    if dest in processed_dests:
                        raise Exception("[EXT] multiple updates or withdrawals in the same packet for the same destination {}".format(dest))
                    processed_dests.add(dest)
                    if self._received_routes[speaker][dest] == self._current_routes[dest]:
                        if dest in self._own_routes:
                            self._current_routes[dest] = self._own_routes[dest].aspath
                            self._fib.set_entry_local(dest)
                            self._dests_with_new_route.add(dest)
                        else:
                            self._current_routes.pop(dest)
                            self._fib.remove_entry(dest)
                    self._received_routes[speaker].pop(dest)
                self._log_if_verbose("[EXT] Router {}: routes recorded for EGP neighbour after processing withdrawal {} are {}".format(self._id,data,self._received_routes[speaker]))
            else:
                print("[EXT] Router {} has received malformed EGP packet {}\n".format(self._id,packet))

    def generate_routing_packet(self, iface):
        to_announce = []
        to_withdraw = []
        for d in sorted(self._dests_with_new_route):
            own_path = self._own_routes[d].aspath
            if self._current_routes[d] == own_path and self._own_routes[d].advertised:
                self._log_if_verbose("[EXT] Router {} to announce for destination {}: current route {}; own route {}".format(self._id,d,self._current_routes[d],own_path))
                to_announce.append(d)
                self._dests_offered_routes.add(d)
            elif self._current_routes[d] == own_path and not self._own_routes[d].advertised and d in self._dests_offered_routes:
                self._log_if_verbose("[EXT] Router {} to withdraw for destination {}: current non-advertised route {}; own route {}".format(self._id,d,self._current_routes[d],own_path))
                to_withdraw.append(d)
                if d in self._dests_offered_routes:
                    self._dests_offered_routes.remove(d)
            elif self._current_routes[d] != own_path and d in self._dests_offered_routes:
                self._log_if_verbose("[EXT] Router {} to withdraw for destination {}: current neighbour-offered route {}; own route {}".format(self._id,d,self._current_routes[d],own_path))
                to_withdraw.append(d)
                if d in self._dests_offered_routes:
                    self._dests_offered_routes.remove(d)
        self._dests_with_new_route = set([])
        pkt = self._build_packet(to_announce,to_withdraw,self._unused_announcements)
        self._unused_announcements = {}
        if pkt:
            self._log_if_verbose("[EXT] Router {} sending message on {}: {}".format(self._id,iface,pkt.get_payload()))
        return pkt

    def _build_packet(self,dests_to_announce,dests_to_withdraw,unused_announcements):
        if len(dests_to_announce) + len(dests_to_withdraw) + len(unused_announcements) == 0:
            return None
        pkt = RoutingPacket(self._ip)
        payload = Payload()
        payload.add_entry("speaker: {}".format(self._ip))
        for d in dests_to_announce:
            if d not in unused_announcements:
                payload.add_entry("EGP-update prefix: {} AS-path: {}".format(d,self._current_routes[d]))
        for d in sorted(unused_announcements):
            payload.add_entry("EGP-update prefix: {} AS-path: {}".format(d,unused_announcements[d]))
        for d in dests_to_withdraw:
            if d not in unused_announcements:
                payload.add_entry("EGP-withdrawal prefix: {}".format(d))
        pkt.set_payload(payload)
        return pkt

    def set_own_route(self, subnets, aspath, advertised=True, preferred=None):
        if set(aspath.split()) == {self.get_asn()}:
            preferred = 'always'
        elif preferred is None:
            preferred = 'now'
        for subnet in subnets.split():
            self._own_routes[subnet] = OwnRoute(aspath, advertised, preferred)
            self._current_routes[subnet] = aspath
            self._fib.set_entry_local(subnet)
            self._dests_with_new_route.add(subnet)

    def announce_unused_path(self, subnets, aspath):
        for subnet in subnets.split():
            self._unused_announcements[subnet] = aspath

    def get_asn(self):
        return self._asn

    def get_received_routes(self, neighbour_ip):
        return dict(self._received_routes.get(neighbour_ip, {}))

    def get_received_updates(self, time):
        return [(s,d,p) for (t,s,d,p) in self._received_updates if t == time]

    def get_current_routes(self):
        return dict(self._current_routes)

    def get_offered_routes(self):
        return set(self._dests_offered_routes)

