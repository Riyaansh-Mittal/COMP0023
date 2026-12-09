import json
import networkx as nx

from router import Router, ForwardingTable
from link import Link
from event import Event
from checkers import EGPChecker, LinkUtils
from config_schema import get_config_violations, apply_defaults
from routing_abstractions import AbstractRoutingDaemon
from ext import EXT
from egp import EGP

class RoutingDaemonsFactory:
    def __init__(self):
        self._available_daemons = {"ext": EXT(), "EGP": EGP()}

    def get_routing_daemon(self, daemon_id):
        daemon = self._available_daemons[daemon_id]
        assert issubclass(daemon.__class__, AbstractRoutingDaemon)
        return daemon

class ConfigParser:
    def __init__(self, filename, s):
        self._routers = []
        self._events = []
        self._links = []
        self._sim = s
        print(f"Reading file {filename}")
        with open(filename, 'rt') as f:
            config_data = json.load(f)
            violations = get_config_violations(config_data)
            if len(violations) > 0:
                print("\n+++ ERROR: invalid configuration file {}: +++".format(filename))
                for violation in violations:
                    print("- {}".format(violation))
                exit(1)
            self.process(apply_defaults(config_data))
        self._sim.add_routers(self._routers)
        self._sim.add_links(self._links)
        self._sim.add_events(self._events)

    def process(self, config_data):
        routing_graph = nx.DiGraph()
        external_dests = set([])
        ext_dict = {}
        unsafe_routes = []
        egp_dict = {}

        if 'routers' in config_data:
            for router in config_data['routers']:
                r = Router(
                    router_id=router['rId'],
                    router_ip=router['ipAddress']
                )
                if 'updateInterval' in router and router['updateInterval'] > 1:
                    r.set_update_interval(router['updateInterval'])
                proto = router['routingProtocol']
                ra = RoutingDaemonsFactory().get_routing_daemon(proto)
                params = {}
                if 'routingProtocols' in config_data and proto in config_data['routingProtocols']:
                    if 'all-routers' in config_data['routingProtocols'][proto]:
                        params.update(config_data['routingProtocols'][proto]['all-routers'])
                    if router['rId'] in config_data['routingProtocols'][proto]:
                        params.update(config_data['routingProtocols'][proto][router['rId']])
                ra.set_parameters(params)
                r.set_routing_daemon(ra)
                self._routers.append(r)
                if proto == "ext":
                    ext_dict[router['rId']] = (config_data['routingProtocols'][proto][router['rId']]["AS-ID"],config_data['routingProtocols'][proto][router['rId']]["relation"])
                elif proto == "EGP":
                    egp_dict[router['rId']] = config_data['routingProtocols'][proto][router['rId']]["AS-ID"]

        if 'links' in config_data:
            for link in config_data['links']:
                r0, i0 = link['interfaces'][0].split('-')
                r1, i1 = link['interfaces'][1].split('-')
                conf_props = {}
                if 'properties' in link:
                    conf_props = link['properties']
                l = Link(
                    n0=r0,
                    i0=link['interfaces'][0],
                    n1=r1,
                    i1=link['interfaces'][1],
                    link_id=link['id'],
                    prop=conf_props,
                )
                if link['status'] == "up":
                    l.set_state(True)
                elif link['status'] == "down":
                    l.set_state(False)
                else:
                    print(f"Unknown link state {link['status']}")
                self._links.append(l)
                (money_fwd, money_back) = LinkUtils.get_link_revenues(link['properties'])
                routing_graph.add_edge(r0, r1, linkid=link['id'], interface=link['interfaces'][0], weight=1, revenue=money_fwd)
                routing_graph.add_edge(r1, r0, linkid=link['id'], interface=link['interfaces'][1], weight=1, revenue=money_back)

        for event in config_data['events']:
            if event['type'] == "send":
                args = [event['src'], event['dest']]
                if 'ttl' in event:
                    args += [event['ttl']]
                e = Event(event['type'], int(event['time']), args)
                self._events.append(e)

            elif event['type'] == "uplink" or event['type'] == "downlink":
                e = Event(event['type'], int(event['time']), event['link'])
                self._events.append(e)

            elif event['type'] == "newlinkproperties":
                args = [event['link'],event['properties']]
                e = Event(event['type'], int(event['time']), args)
                self._events.append(e)

            elif event['type'] == "stop":
                self._sim.set_stop_time(int(event['time']))

            elif event['type'] == "dumpfib":
                args = []
                args.append(event['args'])
                e = Event(event['type'], int(event['time']), args)
                self._events.append(e)

            elif event['type'] == "dumpstats":
                args = []
                args.append(event['args'])
                e = Event(event['type'], int(event['time']), args)
                self._events.append(e)

            elif event['type'] == "showasgraph":
                args = [event['router']]
                e = Event(event['type'], int(event['time']), args)
                self._events.append(e)

            elif event['type'] == "addroute":
                args = [event['router'], event['prefix'], event['AS-path'], event['advert'], event.get('preferred')]
                e = Event(event['type'], int(event['time']), args)
                self._events.append(e)
                for p in event['prefix'].split():
                    routing_graph.add_edge(event['router'], p, weight=1, interface=ForwardingTable.LOOPBACK)
                    external_dests.add(p)

            elif event['type'] == "unsaferoute":
                args = [event['router'], event['prefix'], event['AS-path'], event['used']]
                e = Event(event['type'], int(event['time']), args)
                self._events.append(e)
                unsafe_routes.append((event['router'], event['prefix'].split(), event['AS-path'], int(event['time'])))

            else:
                print(f"Unrecognized event: {event}")
                exit(1)

        egpchecker = EGPChecker(self._routers, self._links, routing_graph, list(external_dests), extrouters2data=ext_dict, egprouters2ases=egp_dict, unsaferoutes=unsafe_routes)
        simcheckers = [egpchecker]
        self._sim.set_checkers(simcheckers)
