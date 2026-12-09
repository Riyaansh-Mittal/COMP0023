import os, sys, argparse
dirpath = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(dirpath,'lib'))

from config import ConfigParser
from packet import Packet, PacketTypes

class Simulator:
    def __init__(self, config_file):
        self._config_file = config_file
        self._stop_time = 1
        self._routers = []
        self._events = []
        self._links = []
        self._packet_counter = 0
        self._checkers = []
        self._quiet = False
        self._as_graphs = []        # list of (time, router ID, AS graph) shown by showasgraph events, for the final report
        print("\n** Configuration Loading **\n")
        config = ConfigParser(self._config_file, self)
  
    def __str__(self):
        return "COMP0023 Routing Simulator";

    def set_stop_time(self, t):
        self._stop_time = t

    def set_checkers(self, checkers_list):
        self._checkers = checkers_list

    def set_verbose(self, value):
        for checker in self._checkers:
            checker.set_verbose(value)

    def set_info(self, value):
        for robj in self._routers.values():
            robj.set_verbose(value)

    def set_quiet(self, value):
        self._quiet = value

    def add_routers(self, r):
        self._routers = {}
        count = 0
        for tr in r:
            self._routers[tr.get_id()] = tr

    def add_events(self, e):
        self._events = []
        for eobj in e:
            print("Adding {}".format(eobj))
            self._events.append(eobj)

    def add_links(self, links2add):
        self._links = []
        for l in links2add:
            self._links.append(l)
        for i in range(len(self._links)):
            self._routers[self._links[i].get_node(0)].add_link(self._links[i]) 
            self._routers[self._links[i].get_node(1)].add_link(self._links[i])

    def main_loop(self):
        now = 1
        print("\n\n** Simulation **")
        while(now < self._stop_time):
            print("\n= Time {} =".format(now))
            self.process_events(now)
            (datalog,routinglog) = self.process_routers(now)
            self.process_packets()
            if len(datalog) > 0:
                print("\n".join(datalog) + "\n")
            if len(routinglog) > 0:
                print("\n".join(routinglog) + "\n")
            self.check_iteration(now)
            now += 1
        self.check_completed()
        self.print_report()

    def process_events(self, now):
        event = None
        packet = None
        add_empty_line = False

        print()
        for count in range(len(self._events)):
            event = self._events[count]

            if ((event.get_time() <= now) and (event.get_state() != True)):
                if not self._quiet: add_empty_line = True
                if (event.get_operation() == "send"):
                    src_router_id = event.get_argument(0)
                    packet_src = self._routers[src_router_id].get_ip()
                    packet_dest = event.get_argument(1)
                    packet = Packet(packet_src,packet_dest)
                    packet.set_type(PacketTypes.DATA.value)
                    if event.get_number_of_arguments() > 2:
                        packet.set_ttl(event.get_argument(2))
                    self._packet_counter += 1
                    packet.set_sequence_number(self._packet_counter)
                    packet.set_source_port(5000+self._packet_counter)
                    if not self._quiet: print("Event: Sending one data packet from {} to {}".format(packet.get_source(),packet.get_destination()))
                    outlog = self._routers[src_router_id].send(packet)
                    if outlog and len(outlog) > 0:
                        print("\n".join(outlog))
                        add_empty_line = True

                elif event.get_operation() == "uplink":
                    for i in range(len(self._links)):
                       if (self._links[i].get_interface(0) == event.get_argument(0) and (self._links[i].get_interface(1) == event.get_argument(1))):
                            if not self._quiet: print("Setting link {} UP".format(self._links[i]))
                            self._links[i].set_state(True)
                            break

                elif event.get_operation() == "downlink":
                    for i in range(len(self._links)):
                        if (self._links[i].get_interface(0) == event.get_argument(0) and (self._links[i].get_interface(1) == event.get_argument(1))):
                            if not self._quiet: print("Setting link {} DOWN".format(self._links[i]))
                            self._links[i].set_state(False)
                            break

                elif event.get_operation() == "newlinkproperties":
                    for i in range(len(self._links)):
                        if self._links[i].get_id() == event.get_argument(0):
                            self._links[i].get_properties().update(event.get_argument(1))
                            if not self._quiet: print("Changed properties on link {} to {}".format(self._links[i],self._links[i].get_properties()))
                            break
  
                elif event.get_operation() == "dumpfib":
                    if(event.get_argument(0) == "all"):
                        for router_id in self._routers:
                            self._routers[router_id].dump_forwarding_table()
                    else:
                        self._routers[event.get_argument(0)].dump_forwarding_table()
                    add_empty_line = False

                elif event.get_operation() == "dumpstats":
                    if not self._quiet: print("{}".format(event))
                    if (event.get_argument(0) == "all"):
                        for router_id in self._routers:
                            self._routers[router_id].dump_traffic_stats()
                    else:
                        self._routers[event.get_argument(0)].dump_traffic_stats()
                    add_empty_line = True

                elif event.get_operation() == "showasgraph":
                    router_id = event.get_argument(0)
                    as_graph = self._routers[router_id].show_as_graph()
                    self._as_graphs.append((now, router_id, as_graph))
                    self.print_as_graph(router_id, as_graph)
                    add_empty_line = True

                elif event.get_operation() == "addroute":
                    if not self._quiet: print("{}".format(event))
                    router_id = event.get_argument(0)
                    self._routers[router_id].add_own_route(event.get_argument(1),event.get_argument(2),advertised=event.get_argument(3),preferred=event.get_argument(4))

                elif event.get_operation() == "unsaferoute":
                    if not self._quiet: print("{}".format(event))
                    router_id = event.get_argument(0)
                    if event.get_argument(3):
                        self._routers[router_id].add_own_route(event.get_argument(1),event.get_argument(2))
                    else:
                        self._routers[router_id].announce_unused_destinations(event.get_argument(1),event.get_argument(2))

                else:
                    print("\n+++ ERROR: Simulator received event {} which is unable to handle: aborting +++\n".format(event))
                    sys.exit(1)

                self._events[count].set_done()

        if add_empty_line:
            print()

    def process_routers(self, now):
        dlog = []
        rlog = []
        for router_id in self._routers:
            self._routers[router_id].set_time_step(now)
            (dlist,rlist) = self._routers[router_id].go()
            dlog += dlist
            rlog += rlist
        return (dlog,rlog)
        
    def process_packets(self):
        for i in range(len(self._links)):
            self._links[i].move_packets()

    def check_iteration(self, time):
        for checker in self._checkers:
            checker.check(time)

    def check_completed(self):
        unused_events = 0
        for i in range(len(self._events)):
            if (self._events[i].get_state() != True):
                unused_events += 1
        if (unused_events > 0):
            print("\n+++ WARNING: stopping now but {} events not simulated! +++".format(unused_events))
    
    def print_report(self):
        print("\n\n** Simulation Report **\n")
        self.print_as_graphs()
        for checker in self._checkers:
            checker.print_report()
            print()
        print()

    def print_as_graph(self, router_id, as_graph, time=None):
        when = "" if time is None else " at time {}".format(time)
        print("AS graph inferred by {}{}:\n{}".format(router_id,when,as_graph))

    def print_as_graphs(self):
        for (time, router_id, as_graph) in self._as_graphs:
            self.print_as_graph(router_id, as_graph, time)
            print()

def main():
    parser = argparse.ArgumentParser(description='Routing Simulator for COMP0023.')
    parser.add_argument("-c", "--config_file", type=str, required=True,
                        help='Sets the configuration file for the simulation')
    parser.add_argument("-v", "--verbose", action='store_true', default=False, 
                        help='Runs the simulator in verbose mode', required=False)
    parser.add_argument("-i", "--info", action='store_true', default=False, 
                        help='Runs the simulator in info mode', required=False)
    parser.add_argument("-q", "--quiet", action='store_true', default=False,
                        help='Runs the simulator without printing events', required=False)
    args = parser.parse_args()

    sim = Simulator(args.config_file)
    sim.set_verbose(args.verbose)
    sim.set_info(args.info)
    sim.set_quiet(args.quiet)
    sim.main_loop()

if __name__=="__main__":
    main()
