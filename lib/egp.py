from routing_abstractions import AbstractRoutingDaemon
from packet import RoutingPacket,Payload

class EGP(AbstractRoutingDaemon):

    def __init__(self):
        super().__init__()
        self._id = None
        self._sent_per_interface = {}

    def set_parameters(self, parameters):
        print("[EGP] Received parameters: {}".format(parameters))

    def bind_to_router(self, router_id, router_ip, fwd_table):
        self._id = router_id
        self._ip = router_ip
        print("[EGP] Current forwarding table of {}\n{}".format(router_id,fwd_table.get_description(router_id)))

    def update(self, interfaces2state, current_time):
        pass

    def process_routing_packet(self, packet, iface):
        print("[EGP] Router {}: I have just received a routing packet with payload {} on interface {}".format(self._id,packet.get_payload().get_data(),iface))

    def generate_routing_packet(self, iface):
        pkt = None
        if iface not in self._sent_per_interface:
            self._sent_per_interface[iface] = True
            pkt = RoutingPacket(self._id)
            payload = Payload()
            payload.add_entry("Hello world, here is router {} speaking".format(self._id))
            pkt.set_payload(payload)
        return pkt

    def __str__(self):
        s = "EGP object {}".format(hash(self))
        return s

