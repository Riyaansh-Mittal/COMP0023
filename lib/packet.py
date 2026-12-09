from enum import Enum

class PacketTypes(Enum):    
    UNKNOWN = "unknown"            # unknown packet, used before a packet is classified.
    DATA = "data"                  # data packet
    ROUTING = "routing"            # control-plane packet, supposed to be exchanged between routing daemons
    ICMP = "icmp"                  # error packet
    BROADCAST = "BCAST"            # packet sent in broadcast
    UNKNOWNADDR = "UNKNOWN_ADDR"   # unknown address

class Payload:
    def __init__(self):
        self._data = list()
    
    def add_entry(self, o):
        self._data.append(str(o))

    def get_data(self):
        return self._data
  
    def __str__(self):
        return str(self._data)

class Packet:
    def __init__(self, s, d):
        self._src = s
        self._dst = d
        self._srcport = 50000
        self._dstport = 8080
        self._type = PacketTypes.UNKNOWN.value
        self._data = Payload()
        self._seq = 0
        self._ttl = 255

    def __str__(self):
        s = "type {} src {}:{} dst {}:{} ttl {} seq {}".format(self._type, self._src, self._srcport, self._dst, self._dstport, self._ttl, self._seq)
        if self._type == PacketTypes.DATA.value:
            if len(self._data.get_data()) > 0:
                s += " path"
                d = self._data.get_data()
                for i in d:
                    s += " ({})".format(i)
        else:
            s += " payload {}".format(self._data)
        return "<{}>".format(s)

    def __repr__(self):
        return str(self)

    def get_source(self):
        return self._src

    def get_destination(self):
        return self._dst

    def get_source_port(self):
        return self._srcport

    def get_destination_port(self):
        return self._dstport

    def get_type(self):
        return self._type;

    def get_sequence_number(self):
        return self._seq

    def get_payload(self):
        return self._data

    def get_ttl(self):
        return self._ttl

    def set_source(self, source_ip):
        self._src = source_ip

    def set_source_port(self, val):
        self._srcport = val

    def set_destination(self, dest_ip):
        self._dst = dest_ip

    def set_destination_port(self, val):
        self._dstport = val

    def set_sequence_number(self, s):
        self._seq = s

    def set_type(self, t):
        self._type = t

    def set_payload(self, d):
        if type(d) != Payload:
            raise Exception("ERROR: cannot set the payload of a packet to a type {}, different from {}".format(type(d),Payload))
        self._data = d

    def decrement_ttl(self):
        self._ttl -= 1

    def set_ttl(self,value):
        self._ttl = int(value)

class RoutingPacket(Packet):
    def __init__(self, src):
        super().__init__(src,None)
        self._src = src
        self._dst = PacketTypes.BROADCAST.value
        self._type = PacketTypes.ROUTING.value
        self._srcport = 2300
        self._dstport = 2300
