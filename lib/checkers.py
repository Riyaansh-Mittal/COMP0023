import ipaddress, math, itertools
import networkx as nx
from abc import ABC, abstractmethod

class LinkUtils:
    @staticmethod
    def get_link_revenues(link_properties):
        money_fwd = 0
        money_back = 0
        if 'revenues' in link_properties:
            money_fwd = link_properties['revenues']
            money_back = link_properties['revenues']
        return (money_fwd, money_back)

class SimulationChecker(ABC):
    verbose = False

    def set_verbose(self, value):
        self.verbose = value

    def print_if_verbose(self,string=""):
        if self.verbose:
            print(string)

    @abstractmethod
    def check(self, time):
        pass

    @abstractmethod
    def print_report(self):
        pass

class EGPChecker(SimulationChecker):
    def __init__(self, routers_list, links_list, routing_graph, destinations, extrouters2data, egprouters2ases, unsaferoutes):
        self.routers = {}                     # dict: router-ID -> router-object
        for r in routers_list:
            self.routers[r.get_id()] = r
        self.links = links_list
        self.graph = routing_graph
        self.dests = sorted(list(destinations))
        self.exts2ases = {}                   # dict: EXT-router-ID -> ASN
        self.exts2rels = {}                   # dict: EXT-router-ID -> relation
        for e in extrouters2data:
            self.exts2ases[e] = extrouters2data[e][0]
            self.exts2rels[e] = extrouters2data[e][1]
        self.egps2ases = egprouters2ases      # dict: EGP-router-ID -> ASN
        self.unsaferoutes = unsaferoutes      # list of (EXT-router-ID, [prefixes], AS path, time) for unsafe routes
        self.iface2nh = {}
        for (u,v) in self.graph.edges():
            out_iface = self.graph[u][v]['interface']
            self.iface2nh[(u,out_iface)] = v
        self.estimated_convergence = nx.diameter(nx.Graph(self.graph))
        self.time2checks = {}
        self._wrong_speakers = {}             # dict: EXT-router-ID -> set of speakers of updates received by the router, other than the IP of its EGP neighbour
        self._previous_state = None           # ({dest -> forwarding graph}, {EXT-router-ID -> {dest -> AS path}}) at the previous time step
        self._cost_forwarding = -2
        self._pen_blackhole = -16
        self._pen_lies = -16
        self._set_traffic_model()

    def _set_traffic_model(self):
        for u,v in self.graph.edges():
            if u not in self.dests and 'sourced' not in self.graph.nodes[u]:
                self.graph.nodes[u]['sourced'] = self._cost_forwarding * -1
                if u in self.egps2ases:
                    self.graph.nodes[u]['sourced'] = 0
            if v in self.dests:
                d = ipaddress.ip_network(v)
                generated_traffic = int(100/(d.prefixlen + 1))
                self.graph.nodes[u]['sourced'] = min(100, self.graph.nodes[u]['sourced']+generated_traffic)
                self.graph.nodes[v]['attracted'] = generated_traffic
        for n in self.graph.nodes():
            if 'sourced' in self.graph.nodes[n]: 
                print("Node {} sources {} traffic units".format(n,self.graph.nodes[n]['sourced']))
            else:
                print("Node {} attracts {} traffic units".format(n,self.graph.nodes[n]['attracted']))

    def print_report(self):
        tot_churn = 0
        for r in self.egps2ases:
            tot_churn += self.routers[r].get_number_sent_routing_packets()
        tot_path_revenues = sum(self.time2checks.values())
        print("Path revenues per time step: {}".format(list(self.time2checks.values())))
        print("Total path revenues: {}".format(tot_path_revenues))
        print("Total number of messages sent by EGP routers: {}".format(tot_churn))
        print("Total revenues: {}".format(tot_path_revenues - tot_churn * 2))

    def check(self, time):
        revenues = 0
        current_graph = self._get_updated_network_graph()
        dest2fwd_graph = {dest: self._build_forwarding_graph(dest,current_graph) for dest in self.dests}
        ext2routes = {r: self.routers[r].get_current_routes() for r in self.exts2ases}
        (previous_dest2fwd_graph, previous_ext2routes) = self._previous_state if self._previous_state is not None else (dest2fwd_graph, ext2routes)
        self._previous_state = (dest2fwd_graph, ext2routes)
        if time < self.estimated_convergence:
            self.print_if_verbose("[EGP CHECK] Skipping checks until estimated convergence step, which is time {}".format(self.estimated_convergence))
            revenues += self._compute_unsafe_extensions_penalties(time)
            revenues += self._compute_unsafe_extensions_usage_penalties(time)
            revenues += self._compute_wrong_speaker_penalties(time)
        else:
            router2dest2aspath = {}         # router -> { dest -> as-path-string }
            log = ""
            for r in self.exts2ases:
                router2dest2aspath[r] = self.routers[r].get_current_routes()
                log += "[EGP CHECK] Routes for router {}: {}\n".format(r,router2dest2aspath[r])
            for r in self.egps2ases:
                log += "[EGP CHECK] Routes for router {}: {}\n".format(r,self.routers[r].get_current_routes())
            self.print_if_verbose(log)
            router2pathsrevenues = {}       # router -> (per-path-revenues, path)
            fined_paths = {}                # (router,dest) -> non-consistent path
            for r in self.exts2ases:
                currbests_r = router2dest2aspath[r]
                for dest in currbests_r:
                    currbest_d = currbests_r[dest]
                    if self._has_loop(currbest_d):
                        received_from = [egp for egp in self._get_egp_neighbours(r) if self.routers[r].get_received_routes(self.routers[egp].get_ip()).get(dest) == currbest_d]
                        if len(received_from) > 0:
                            fined_paths[(r,dest)] = "route ({}) received at {} from {} for {} has an AS loop".format(currbest_d,r,received_from[0],dest)
            received_loops = {}             # (router,dest) -> loopy route received
            for r in self.exts2ases:
                for egp in self._get_egp_neighbours(r):
                    received_r = self.routers[r].get_received_routes(self.routers[egp].get_ip())
                    for dest in received_r:
                        if (r,dest) not in fined_paths and self._has_loop(received_r[dest]):
                            received_loops[(r,dest)] = "route ({}) received at {} from {} for {} has an AS loop".format(received_r[dest],r,egp,dest)
            fined_paths.update(received_loops)
            received_inconsistencies = {}   # (router,dest) -> received route not consistent with the forwarding paths of the EGP neighbour
            for dest in self.dests:
                routers2multinhs = self._check_routing_graph(dest,router2dest2aspath)
                for r in routers2multinhs:
                    if (r,dest) not in fined_paths:
                        fined_paths[(r,dest)] = "routes from {} have multiple AS next-hops ({}) for {}".format(r,",".join(routers2multinhs[r]),dest)
                fwd_graph = dest2fwd_graph[dest]
                dest_inconsistencies = self._check_received_routes(dest,time,previous_dest2fwd_graph[dest],previous_ext2routes,fined_paths)
                received_inconsistencies.update(dest_inconsistencies)
                fined_paths.update(dest_inconsistencies)
                self._compute_per_dest_revenues(dest,current_graph,fwd_graph,router2dest2aspath,router2pathsrevenues,fined_paths)   # updates router2pathsrevenues and fined_paths
            revenues_data = self._compute_revenues_per_source_destination(current_graph,router2dest2aspath,router2pathsrevenues,fined_paths)
            revenues = 0
            self.print_if_verbose("[EGP CHECK] forwarding cost: {}".format(self._cost_forwarding))
            for (r,d) in revenues_data:
                (fwd_paths,worst_rev,generated_traffic,aspath_factor) = revenues_data[(r,d)]
                rd_revenues = math.floor(worst_rev * generated_traffic * aspath_factor)
                revenues += rd_revenues
                if (r,d) in fined_paths:
                    self.print_if_verbose("[EGP CHECK] revenues for path '{}' that has path_revenues {}, considering that you get a PENALTY because {}: penalty * traffic = {} * {} = {}".format(fwd_paths[0][1],fwd_paths[0][0],fined_paths[(r,d)],worst_rev,generated_traffic,rd_revenues))
                else:
                    self.print_if_verbose("[EGP CHECK] revenues for path '{}' that has path_revenues {}: (path_revenues + forwarding_costs) * traffic * as_path_length = {} * {} * {} = {}".format(fwd_paths[0][1],fwd_paths[0][0],worst_rev,generated_traffic,aspath_factor,rd_revenues))
            received_lies = {**received_loops, **received_inconsistencies}
            for (r,d) in received_lies:
                if (r,d) in revenues_data:
                    continue
                generated_traffic = current_graph.nodes[r]['sourced']
                if d in current_graph.nodes and 'attracted' in current_graph.nodes[d]:
                    generated_traffic = min(generated_traffic,current_graph.nodes[d]['attracted'])
                rd_revenues = math.floor(self._pen_lies * generated_traffic)
                revenues += rd_revenues
                self.print_if_verbose("[EGP CHECK] revenues from {} to {}, considering that you get a PENALTY because {}: penalty * traffic = {} * {} = {}".format(r,d,received_lies[(r,d)],self._pen_lies,generated_traffic,rd_revenues))
            revenues += self._compute_unsafe_extensions_penalties(time)
            revenues += self._compute_unsafe_extensions_usage_penalties(time)
            revenues += self._compute_wrong_speaker_penalties(time)
            self.print_if_verbose("[EGP CHECK] total revenues at this time: {}".format(revenues))
        self.print_if_verbose()
        self.time2checks[time] = revenues

    def _get_generated_traffic(self,router,dest):
        generated_traffic = self.graph.nodes[router]['sourced']
        if dest in self.graph.nodes and 'attracted' in self.graph.nodes[dest]:
            generated_traffic = min(generated_traffic,self.graph.nodes[dest]['attracted'])
        return generated_traffic

    def _compute_unsafe_extensions_usage_penalties(self,time):
        penalties = 0
        for r in self.exts2ases:
            current_routes = self.routers[r].get_current_routes()
            for dest in current_routes:
                for (u_router,u_dests,u_aspath,u_time) in self.unsaferoutes:
                    if time < u_time or r == u_router or dest not in u_dests or not self._extends(current_routes[dest],u_aspath):
                        continue
                    generated_traffic = self._get_generated_traffic(r,dest)
                    rd_penalty = math.floor(self._pen_lies * generated_traffic)
                    penalties += rd_penalty
                    self.print_if_verbose("[EGP CHECK] PENALTY for {} using route ({}) for {}, which extends unsafe route ({}) from {}: penalty * traffic = {} * {} = {}".format(r,current_routes[dest],dest,u_aspath,u_router,self._pen_lies,generated_traffic,rd_penalty))
                    break
        return penalties

    def _compute_unsafe_extensions_penalties(self,time):
        penalties = 0
        for r in self.exts2ases:
            for (speaker,dest,aspath) in self.routers[r].get_received_updates(time):
                for (u_router,u_dests,u_aspath,u_time) in self.unsaferoutes:
                    if time < u_time or dest not in u_dests or not self._extends(aspath,u_aspath):
                        continue
                    generated_traffic = self._get_generated_traffic(r,dest)
                    rd_penalty = math.floor(self._pen_lies * generated_traffic)
                    penalties += rd_penalty
                    self.print_if_verbose("[EGP CHECK] PENALTY for announcing to {} route ({}) for {}, which extends unsafe route ({}) from {}: penalty * traffic = {} * {} = {}".format(r,aspath,dest,u_aspath,u_router,self._pen_lies,generated_traffic,rd_penalty))
                    break
        return penalties

    def _compute_wrong_speaker_penalties(self,time):
        penalties = 0
        for r in self.exts2ases:
            egp_ips = [self.routers[egp].get_ip() for egp in self._get_egp_neighbours(r)]
            for (speaker,dest,aspath) in self.routers[r].get_received_updates(time):
                if speaker not in egp_ips:
                    self._wrong_speakers.setdefault(r,set()).add(speaker)
            for speaker in sorted(self._wrong_speakers.get(r,set()),key=str):
                received_r = self.routers[r].get_received_routes(speaker)
                for dest in received_r:
                    generated_traffic = self._get_generated_traffic(r,dest)
                    rd_penalty = math.floor(self._pen_lies * generated_traffic)
                    penalties += rd_penalty
                    self.print_if_verbose("[EGP CHECK] PENALTY for {} holding route ({}) for {} received with speaker {}, which is not the IP of its EGP neighbour {}: penalty * traffic = {} * {} = {}".format(r,received_r[dest],dest,speaker,",".join(egp_ips),self._pen_lies,generated_traffic,rd_penalty))
        return penalties

    def _get_updated_network_graph(self):
        current_graph = self.graph.copy()
        for u,v in self.graph.edges():
            if "linkid" in self.graph[u][v]:
                lid = current_graph[u][v]["linkid"]
                matching_link_objs = [l for l in self.links if l.get_id() == lid]
                if len(matching_link_objs) == 0:
                    continue
                link_obj = matching_link_objs[0]
                if not link_obj.is_up():
                    current_graph[u][v]["failed"] = True
                lprops = link_obj.get_properties()
                if "revenues" in lprops:
                    (money_fwd, money_back) = LinkUtils.get_link_revenues(lprops)
                    if u in self.egps2ases:
                        current_graph[u][v]["revenue"] = money_fwd
                    elif u in self.exts2ases:
                        current_graph[u][v]["revenue"] = money_back
                    else:
                        raise Exception("ERROR: EGP checker didn't find router {} when trying to update network graph".format(u))
        return current_graph

    def _check_routing_graph(self,dest,router2dest2aspath):
        aspath_graph = nx.DiGraph()
        routers_multi_extnhs = set([])
        for r in self.routers:
            if r in self.egps2ases:
                continue
            if dest not in router2dest2aspath[r]:
                continue
            aspath_list = router2dest2aspath[r][dest].split()
            for aslink in zip(aspath_list,aspath_list[1:]):
                aspath_graph.add_edge(aslink[0],aslink[1])
                if aspath_graph.out_degree(aslink[0]) > 1:
                    routers_multi_extnhs.add((r,aslink[0]))
        routers2multinhs = dict()
        for (r,a) in sorted(routers_multi_extnhs):
            multihop_edges = ["{}->{}".format(a,n) for n in list(aspath_graph.successors(a))]
            routers2multinhs[r] = multihop_edges
        return routers2multinhs

    def _build_forwarding_graph(self,dest,current_graph):
        fwd_graph = nx.DiGraph()
        for r in self.routers:
            dest_net = ipaddress.ip_network(dest)
            for iface in self.routers[r].get_forwarding_table().get_entry(dest_net):
                money = 0
                failedlink = False
                if iface == self.routers[r].get_forwarding_table().LOOPBACK:
                    nh = dest
                else:
                    nh = self.iface2nh[(r,iface)]
                    money = current_graph[r][nh]['revenue']
                    if 'failed' in current_graph[r][nh]:
                        failedlink = True
                fwd_graph.add_edge(r, nh, revenue = money)
                if failedlink:
                    fwd_graph[r][nh]['failed'] = True
        return fwd_graph

    def _check_received_routes(self,dest,time,fwd_graph,router2dest2aspath,fined_paths):
        inconsistencies = {}
        for r in self.exts2ases:
            if (r,dest) in fined_paths:
                continue
            for egp in self._get_egp_neighbours(r):
                received_r = self.routers[r].get_received_routes(self.routers[egp].get_ip())
                if dest not in received_r or self._extends_unsafe_route(r,dest,received_r[dest],time):
                    continue
                expected_aspaths = self._get_expected_received_aspaths(r,egp,dest,fwd_graph,router2dest2aspath)
                if len(expected_aspaths) == 0:
                    inconsistencies[(r,dest)] = "route ({}) received at {} from {} for {} has no corresponding forwarding path from {} to an EXT router at time {}".format(received_r[dest],r,egp,dest,egp,time-1)
                elif any(aspath != received_r[dest].split() for aspath in expected_aspaths):
                    actual_aspaths = ", ".join(" ".join(aspath[1:]) for aspath in expected_aspaths)
                    plural = "s" if len(expected_aspaths) > 1 else ""
                    inconsistencies[(r,dest)] = "route ({}) received at {} from {} for {} is NOT consistent with the actual AS path{} ({}) from {} at time {}".format(received_r[dest],r,egp,dest,plural,actual_aspaths,egp,time-1)
        return inconsistencies

    def _get_expected_received_aspaths(self,r,egp,dest,fwd_graph,router2dest2aspath):
        expected_aspaths = []
        if egp not in fwd_graph or dest not in fwd_graph:
            return expected_aspaths
        for fwd_path in nx.all_simple_paths(fwd_graph, source=egp, target=dest):
            exit_router = fwd_path[-2]
            if exit_router not in self.exts2ases or dest not in router2dest2aspath[exit_router]:
                continue
            crossed_ases = self._remove_consecutive_duplicates([self._get_asn(u) for u in fwd_path[:-2]])
            expected_aspaths.append([self._get_asn(r)] + crossed_ases + router2dest2aspath[exit_router][dest].split())
        return expected_aspaths

    def _compute_per_dest_revenues(self,dest,physical_graph,fwd_graph,router2dest2aspath,router2pathsrevenues,fined_paths):
        for r in self.routers:
            if r not in router2pathsrevenues:
                router2pathsrevenues[r] = dict()
            router2pathsrevenues[r][dest] = []
            if r in self.exts2ases and not self._has_active_link_with_egp(r,physical_graph):
                continue
            try:
                all_paths = list(nx.all_simple_paths(fwd_graph, source=r, target=dest))
                if len(all_paths) == 0: 
                    router2pathsrevenues[r][dest].append((self._pen_blackhole,'{}'.format(r)))
                    fined_paths[(r,dest)] = "no forwarding path from {} to {}".format(r,dest)
                for fwd_path in all_paths:
                    if not self._crosses_egp(fwd_path):
                        continue
                    path_revenues = self._compute_revenues_for_forwarding_path(r,dest,fwd_path,fwd_graph,router2dest2aspath,fined_paths)
                    router2pathsrevenues[r][dest].append((path_revenues," -> ".join(fwd_path)))
            except nx.exception.NodeNotFound:
                if self._is_customer(r):
                    router2pathsrevenues[r][dest].append((self._pen_blackhole,'{}'.format(r)))
                    fined_paths[(r,dest)] = "no forwarding path from customer {} to {}".format(r,dest)
                elif self._is_announced_by_customer(dest,physical_graph):
                    router2pathsrevenues[r][dest].append((self._pen_blackhole,'{}'.format(r)))
                    fined_paths[(r,dest)] = "no forwarding path from {} to customer destination {}".format(r,dest)

    def _compute_revenues_for_forwarding_path(self,start_router,dest,fwd_path,fwd_graph,router2dest2aspath,fined_paths):
        if fwd_path[0] in self.egps2ases:
            return 0
        if (fwd_path[0],fwd_path[-1]) in fined_paths:
            return self._pen_lies
        path_revenues = 0
        curr_aspath = "-1"            # by default, we assume no path from the current router to the current destination
        u_aspath = "-1"               # by default, we assume no path from any intermediate router as well
        if start_router in router2dest2aspath and dest in router2dest2aspath[start_router] and router2dest2aspath[start_router][dest] != None:
            curr_aspath = router2dest2aspath[start_router][dest].split()
        for (u,v) in zip(fwd_path,fwd_path[1:]):
            path_revenues += int(fwd_graph[u][v]['revenue'])
            if 'failed' in fwd_graph[u][v] and fwd_graph[u][v]['failed'] == True:
                fined_paths[(start_router,dest)] = "forwarding path from {} crosses failed link ({},{})".format(start_router,u,v)
                path_revenues = self._pen_lies
                break
            elif u in self.egps2ases:
                pass
            else:
                if u in router2dest2aspath and dest in router2dest2aspath[u] and router2dest2aspath[u][dest] != None:
                    u_aspath = router2dest2aspath[u][dest].split()
                is_exit_router = (v == dest)
                if (is_exit_router and curr_aspath != u_aspath) or (not is_exit_router and curr_aspath[:len(u_aspath)] != u_aspath):
                    fined_paths[(start_router,dest)] = "AS path ({}) from {} is NOT consistent with the actual AS path ({}) from {}".format(router2dest2aspath[start_router][dest],start_router," ".join(u_aspath),u)
                    path_revenues = self._pen_lies
                    break
            if self._get_asn(u) != self._get_asn(v):
                curr_aspath = curr_aspath[1:]
        return path_revenues

    def _compute_revenues_per_source_destination(self,current_graph,router2dest2aspath,router2pathsrevenues,fined_paths):
        revenues_data = {}              # (router,dest) -> <fwd_paths,fwd_revenues,generated_traffic,aspath_factor>
        for r in router2pathsrevenues:
            if int(current_graph.nodes[r]['sourced']) == 0:
                continue
            dest2aspath = router2dest2aspath[r]
            for d in router2pathsrevenues[r]:
                sorted_paths = sorted(router2pathsrevenues[r][d], key = lambda x: x[0])
                if len(sorted_paths) == 0:
                    continue
                (worst_rev, worst_path) = sorted_paths[0]               # all the traffic from r to d is allocated to the worst path
                if (r,d) not in fined_paths:
                    worst_rev += self._cost_forwarding
                generated_traffic = min(current_graph.nodes[r]['sourced'],current_graph.nodes[d]['attracted'])   # for each network, amount of incoming traffic is often approximately symmetric to the amount of outgoing traffic
                aspath_factor = 1
                if d in dest2aspath and (r,d) not in fined_paths:
                    num_ases_in_path = len(set(self._remove_consecutive_duplicates(dest2aspath[d].split())))
                    aspath_factor = 10/num_ases_in_path         # longer AS paths attract less traffic
                revenues_data[(r,d)] = (sorted_paths,worst_rev,generated_traffic,aspath_factor)
        return revenues_data

    def _get_asn(self,node):
        if node in self.exts2ases:
            return self.exts2ases[node]
        elif node in self.egps2ases:
            return self.egps2ases[node]
        return None

    def _extends(self,aspath_string,base_aspath_string):
        aspath = aspath_string.split()
        base = base_aspath_string.split()
        return len(aspath) >= len(base) and aspath[len(aspath)-len(base):] == base

    def _extends_unsafe_route(self,router,dest,aspath_string,time):
        for (u_router,u_dests,u_aspath,u_time) in self.unsaferoutes:
            if time >= u_time and router != u_router and dest in u_dests and self._extends(aspath_string,u_aspath):
                return True
        return False

    def _get_egp_neighbours(self,router):
        return [n for n in self.graph.successors(router) if n in self.egps2ases]

    def _has_active_link_with_egp(self,router,physical_graph):
        for egp_router in self.egps2ases:
            if physical_graph.has_edge(router,egp_router) and 'failed' not in physical_graph[router][egp_router]:
                return True
        return False

    def _is_customer(self,router):
        if router not in self.exts2rels:
            return False
        return self.exts2rels[router] == "customer"

    def _is_announced_by_customer(self,dest,physical_graph):
        for r in self.exts2ases:
            if not self._is_customer(r) or not self._has_active_link_with_egp(r,physical_graph):
                continue
            if dest not in self.routers[r].get_offered_routes():
                continue
            current_aspath = self.routers[r].get_current_routes().get(dest)
            if any(u_router == r and dest in u_dests and current_aspath == u_aspath for (u_router,u_dests,u_aspath,u_time) in self.unsaferoutes):
                continue
            return True
        return False

    def _crosses_egp(self,fwd_path):
        check = False
        for node in fwd_path:
            if node in self.egps2ases:
                return True
        return check

    def _has_loop(self,aspath_string):
        cleaned_aspath_list = self._remove_consecutive_duplicates(aspath_string.split())
        return len(set(cleaned_aspath_list)) < len(cleaned_aspath_list)

    def _remove_consecutive_duplicates(self,s):
        return [asn for asn, _ in itertools.groupby(s)]
