from abc import ABC, abstractmethod

class AbstractRoutingDaemon(ABC):

    def __init__(self):
        self._verbose = False
        self._outlog = []
    
    @abstractmethod
    def set_parameters(self, parameters):
        pass

    @abstractmethod
    def bind_to_router(self, router_id, router_ip, fwd_table):
        pass

    @abstractmethod
    def update(self, interfaces2state, current_time):
        pass

    @abstractmethod
    def process_routing_packet(self, packet, iface):
        pass

    @abstractmethod
    def generate_routing_packet(self, iface):
        pass

    def finalize_iteration(self):
        self._outlog = []

    def show_as_graph(self):
        return "<method not implemented>"

    def get_current_routes(self):
        return "<method not implemented>"

    def get_outlog(self):
        return self._outlog

    def set_verbose(self,value):
        self._verbose = value

    def _log_if_verbose(self,string=""):
        if self._verbose:
            self._outlog.append(string)

    def _print_if_verbose(self,string=""):
        if self._verbose:
            print(string)

