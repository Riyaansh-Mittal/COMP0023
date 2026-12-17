"""EGP routing daemon for COMP0023 coursework 2.

Pipeline for every announcement:
  1. safety check  - is the route compatible with everything accepted so far?
  2. selection     - customers first, then the highest expected revenue
  3. forwarding    - one next hop per prefix, only over an offer that is still valid
  4. export        - customer routes to everyone, other routes to customers only

An unsafe message is discarded as if it had never been sent.

Neighbours that relay another AS's prefix adopt any route we send them and withdraw
their own. So what they offer depends on what we advertise. We therefore choose among
every route a neighbour has, offered or not (its "dormant" route), and when the best one
is dormant we stop advertising to that neighbour, wait for its fresh offer, then switch.
The choice never depends on our own advertisements, which is what keeps it stable.
"""
import functools
import ipaddress
import math

from routing_abstractions import AbstractRoutingDaemon
from packet import RoutingPacket, Payload

# Constants of the revenue model (see EGPChecker in checkers.py)
FORWARDING_COST = 2
BLACKHOLE_PENALTY = 16
# Time steps for a message to reach a neighbour and for its reaction to come back
ROUND_TRIP = 2
# How long we wait for a neighbour to restore a dormant offer after we stop advertising
# the prefix to it. If it does not, it no longer has the route.
SOLICIT_LIMIT = 6
# False: never carry traffic between two non-customers (lecture 17 policy).
# True: do so when the two links together earn more than forwarding costs.
# The brief does not forbid it, but ask the lecturer before switching it on.
TRANSIT_FOR_PROFIT = False

RELATION_RANK = {"customer": 2, "peer": 1, "provider": 0}


def collapse(path):
    """Remove consecutive repeats (AS prepending): A A B -> A B."""
    return tuple(a for i, a in enumerate(path) if i == 0 or a != path[i - 1])


@functools.lru_cache(maxsize=None)
def prefix_length(prefix):
    return ipaddress.ip_network(prefix).prefixlen


def link_text(a, b, relation):
    """One line of the AS graph: "peer", or "customer" for a customer of b.
    Like the coursework baseline, the line starts with the alphabetically larger AS."""
    if relation == "peer":
        return "{} <-> {}".format(max(a, b), min(a, b))
    return "{} --> {}".format(a, b) if a > b else "{} <-- {}".format(b, a)


def traffic_of(prefix):
    """Traffic attracted by a prefix: larger blocks attract more."""
    return 100 // (prefix_length(prefix) + 1)


class RelationshipModel:
    """Customer / provider / peer knowledge derived from safe AS paths.

    Facts are pairs (c, p) meaning "c is a customer of p". Two kinds of knowledge:
      * links to our neighbours, whose relationship is configured;
      * valley-free clauses: if AS m passed a route from b on to a, then
        a or b must be a customer of m.
    We also require that no AS is directly or indirectly its own provider.
    """

    def __init__(self):
        self.links = {}          # sorted pair -> (AS nearer to us, AS farther away)
        self.direct = {}         # sorted pair -> True, for links to our neighbours
        self.required = set()    # facts known to be true
        self.forbidden = set()   # facts known to be false
        self.clauses = {}        # (m, a, b) -> True
        self.paths = set()       # (relation, path) already included

    def copy(self):
        other = RelationshipModel()
        other.links, other.direct = dict(self.links), dict(self.direct)
        other.required, other.forbidden = set(self.required), set(self.forbidden)
        other.clauses, other.paths = dict(self.clauses), set(self.paths)
        return other

    def add_path(self, own, relation, path):
        """Include a loop-free, prepend-free path heard from a neighbour."""
        self.paths.add((relation, path))
        full = (own,) + path
        for near, far in zip(full, full[1:]):
            self.links.setdefault(tuple(sorted((near, far))), (near, far))
        neighbour = path[0]
        key = tuple(sorted((own, neighbour)))
        if key not in self.direct:
            self.direct[key] = True
            if relation == "provider":
                self.required.add((own, neighbour))
                self.forbidden.add((neighbour, own))
            elif relation == "customer":
                self.required.add((neighbour, own))
                self.forbidden.add((own, neighbour))
            else:
                self.forbidden.update([(own, neighbour), (neighbour, own)])
        for a, middle, b in zip(full, full[1:], full[2:]):
            self.clauses[(middle, a, b)] = True

    def satisfiable(self, required=frozenset(), forbidden=frozenset()):
        """Is there an assignment of relationships that obeys everything?

        We try to line the ASes up from the bottom of the hierarchy. An AS can be
        placed once all its known customers are placed and, for every clause it
        owns, one of the two possible customers is placed. Placing an AS never
        blocks another one, so this greedy order succeeds exactly when a
        solution exists, in linear time.
        """
        required = self.required | required
        forbidden = self.forbidden | forbidden
        if required & forbidden:
            return False
        waiting = {asn: 0 for link in self.links for asn in link}
        unlocks = {asn: [] for asn in waiting}
        for customer, provider in required:
            waiting[provider] += 1
            unlocks[customer].append((provider, None))
        for index, (middle, a, b) in enumerate(self.clauses):
            waiting[middle] += 1
            for customer in (a, b):
                if (customer, middle) not in forbidden:
                    unlocks[customer].append((middle, index))
        ready = [asn for asn, count in waiting.items() if count == 0]
        placed, met = 0, set()
        while ready:
            asn = ready.pop()
            placed += 1
            for provider, index in unlocks[asn]:
                if index is not None:
                    if index in met:
                        continue
                    met.add(index)
                waiting[provider] -= 1
                if waiting[provider] == 0:
                    ready.append(provider)
        return placed == len(waiting)

    def render(self):
        """One consistent graph; (*) marks links with more than one possibility."""
        lines = []
        required, forbidden = set(), set()      # choices made so far
        order = sorted(self.links, key=lambda key: key not in self.direct)
        for key in order:
            near, far = self.links[key]
            options = [   # (text, facts made true, facts made false); peer preferred
                (link_text(near, far, "peer"), set(), {(near, far), (far, near)}),
                (link_text(near, far, "customer"), {(near, far)}, set()),
                (link_text(far, near, "customer"), {(far, near)}, set()),
            ]
            possible = [o for o in options if self.satisfiable(o[1], o[2])]
            for text, true, false in possible:
                if self.satisfiable(required | true, forbidden | false):
                    required |= true
                    forbidden |= false
                    lines.append(text + (" (*)" if len(possible) > 1 else ""))
                    break
        return "\n".join(lines)


class EGP(AbstractRoutingDaemon):

    def __init__(self):
        super().__init__()
        self._id = None
        self._ip = None
        self._asn = None
        self._fwd_table = None

        # Configuration: interface -> neighbour IP / relationship
        self._neighbours = {}
        self._relations = {}

        # Link information: interface -> "up"/"down" and revenue per traffic unit
        self._interfaces_state = {}
        self._interface_revenues = {}

        # Usable routes:  prefix -> {interface: {"as_path": string}}
        self._received_routes = {}
        # Safe routes that currently disagree with another neighbour's route
        self._on_hold = {}              # (prefix, interface) -> as-path string
        self._selected_routes = {}      # prefix -> {"iface", "as_path"}
        self._advertised_routes = {}    # interface -> {prefix: as-path string}
        self._now = 0
        # Offers that depend on what we advertise (see _known, _usable)
        self._advertised_at = {}        # (prefix, interface) -> step we last sent it an update
        self._withdrawn_at = {}         # (prefix, interface) -> step we last withdrew from it
        self._dormant = {}              # (prefix, interface) -> path it gave up because of us
        self._soliciting = {}           # (prefix, interface) -> step we stopped advertising to win it back
        self._given_up = set()          # (prefix, interface) dormant offers that never came back

        # Knowledge accumulated from safe announcements (never forgotten)
        self._model = RelationshipModel()
        self._neighbour_asn = {}        # interface -> AS number of the neighbour
        self._origin = {}               # prefix -> AS that owns it
        self._offered_prefixes = {}     # interface -> prefixes it has announced
        self._unsafe = {}               # prefix -> set of unsafe AS paths

    # ------------------------------------------------------------ interface

    def set_parameters(self, parameters):
        self._asn = parameters["AS-ID"]
        self._neighbours = dict(parameters.get("neighbours", {}))
        self._relations = dict(parameters.get("relations", {}))

    def bind_to_router(self, router_id, router_ip, fwd_table):
        self._id = router_id
        self._ip = router_ip
        self._fwd_table = fwd_table

    def __str__(self):
        return "EGP object {}".format(hash(self))

    def update(self, interfaces2state, current_time):
        self._now = current_time
        changed = any(current_time - start > SOLICIT_LIMIT for start in self._soliciting.values())
        for iface, info in interfaces2state.items():
            state = info.get("state", "down")
            revenue = int(info.get("revenues", 0))
            if (self._interfaces_state.get(iface), self._interface_revenues.get(iface)) != (state, revenue):
                changed = True
            self._interfaces_state[iface] = state
            self._interface_revenues[iface] = revenue
            if state == "down":
                for prefix in list(self._received_routes):
                    self._forget(prefix, iface)
                for table in (self._on_hold, self._dormant, self._soliciting):
                    for key in [k for k in table if k[1] == iface]:
                        del table[key]
                # The neighbour forgets our routes too, so send them again later
                self._advertised_routes.pop(iface, None)
        if changed:
            self._release_held_routes()
            self._select_and_install_routes()

    def process_routing_packet(self, packet, iface):
        # A packet buffered before the link failed must not bring routes back
        if self._interfaces_state.get(iface, "up") != "up":
            return
        entries = [str(entry).split() for entry in packet.get_payload().get_data()]
        speaker = next((e[1] for e in entries if len(e) > 1 and e[0] == "speaker:"), None)
        expected = self._neighbours.get(iface)
        if expected is not None and speaker != expected:
            self._log_if_verbose("[EGP] ignoring packet with unexpected speaker {}".format(speaker))
            return

        for words in entries:
            if len(words) < 3 or words[1] != "prefix:":
                continue
            prefix = words[2]
            try:
                ipaddress.ip_network(prefix)
            except ValueError:
                continue
            if words[0] == "EGP-update" and len(words) > 4 and words[3] == "AS-path:":
                self._handle_announcement(iface, prefix, tuple(words[4:]))
            elif words[0] == "EGP-withdrawal":
                offer = self._received_routes.get(prefix, {}).get(iface)
                if offer and self._caused_by_us(prefix, iface):
                    self._dormant[(prefix, iface)] = offer["as_path"]
                self._forget(prefix, iface)
                self._on_hold.pop((prefix, iface), None)

        self._release_held_routes()
        self._select_and_install_routes()

    def generate_routing_packet(self, iface):
        if self._interfaces_state.get(iface) != "up":
            return None

        wanted = {}
        neighbour_asn = self._neighbour_asn.get(iface)
        for prefix, route in self._selected_routes.items():
            source = route["iface"]
            if source == iface or not self._may_export(source, iface) or (prefix, iface) in self._soliciting:
                continue
            # The neighbour would see its own AS in the path: a loop
            if neighbour_asn is not None and neighbour_asn in route["as_path"].split():
                continue
            wanted[prefix] = "{} {}".format(self._asn, route["as_path"])

        previous = self._advertised_routes.get(iface, {})
        entries = ["EGP-update prefix: {} AS-path: {}".format(prefix, path)
                   for prefix, path in wanted.items() if previous.get(prefix) != path]
        entries += ["EGP-withdrawal prefix: {}".format(prefix)
                    for prefix in previous if prefix not in wanted]
        if not entries:
            return None
        for prefix, path in wanted.items():
            if previous.get(prefix) != path:
                self._advertised_at[(prefix, iface)] = self._now
        for prefix in previous:
            if prefix not in wanted:
                self._withdrawn_at[(prefix, iface)] = self._now

        self._advertised_routes[iface] = wanted
        payload = Payload()
        payload.add_entry("speaker: {}".format(self._ip))
        for entry in entries:
            payload.add_entry(entry)
        packet = RoutingPacket(self._ip)
        packet.set_payload(payload)
        return packet

    def get_current_routes(self):
        return {prefix: "{} {}".format(self._asn, route["as_path"])
                for prefix, route in self._selected_routes.items()}

    def show_as_graph(self):
        return self._model.render()

    # ------------------------------------------------------------ safety

    def _handle_announcement(self, iface, prefix, raw_path):
        path = collapse(raw_path)
        reason, model = self._check_safety(iface, prefix, raw_path, path)
        if reason:
            # Discard it. An earlier safe route from this neighbour stays in use.
            # A path sent by the wrong AS says nothing about that path itself, so
            # it must not stop the real owner of the path from using it.
            if path[0] == self._neighbour_asn.get(iface, path[0]):
                self._unsafe.setdefault(prefix, set()).add(raw_path)
            self._log_if_verbose("[EGP] unsafe route for {} ({}): {}".format(prefix, " ".join(raw_path), reason))
            return

        self._model = model
        self._neighbour_asn[iface] = path[0]
        self._offered_prefixes.setdefault(iface, set()).add(prefix)
        self._origin.setdefault(prefix, path[-1])

        key = (prefix, iface)
        self._dormant.pop(key, None)
        self._given_up.discard(key)

        # A new announcement replaces the neighbour's previous one
        self._forget(prefix, iface)
        self._on_hold.pop((prefix, iface), None)
        if self._disagrees(prefix, iface, path):
            self._on_hold[(prefix, iface)] = " ".join(raw_path)
        else:
            self._received_routes.setdefault(prefix, {})[iface] = {"as_path": " ".join(raw_path)}

    def _check_safety(self, iface, prefix, raw_path, path):
        """Return (reason, None) for an unsafe route, otherwise (None, updated model)."""
        if self._asn in path:
            return "contains our own AS", None
        if len(set(path)) != len(path):
            return "AS loop", None
        known = self._neighbour_asn.get(iface)
        if known is not None and path[0] != known:
            return "does not start with the neighbour's AS", None
        # Anything built on top of an unsafe path is unsafe as well
        if any(raw_path[-len(bad):] == bad for bad in self._unsafe.get(prefix, ())):
            return "extends an unsafe route", None
        # Each prefix, the default route included, has one legitimate origin
        owner = self._origin.get(prefix)
        if owner is not None and path[-1] != owner:
            return "prefix belongs to AS {}".format(owner), None
        relation = self._relations.get(iface, "peer")
        if (relation, path) in self._model.paths:
            return None, self._model
        model = self._model.copy()
        model.add_path(self._asn, relation, path)
        if not model.satisfiable():
            return "breaks inter-domain export policies", None
        return None, model

    def _disagrees(self, prefix, iface, path):
        """Each AS uses one best route, so two routes that share an AS must agree after it."""
        if prefix_length(prefix) == 0:
            return False
        for other_iface, route in self._received_routes.get(prefix, {}).items():
            if other_iface == iface:
                continue
            other = collapse(route["as_path"].split())
            position = {asn: i for i, asn in enumerate(other)}
            if any(asn in position and path[i:] != other[position[asn]:] for i, asn in enumerate(path)):
                return True
        return False

    def _release_held_routes(self):
        for (prefix, iface), as_path in list(self._on_hold.items()):
            if not self._disagrees(prefix, iface, collapse(as_path.split())):
                del self._on_hold[(prefix, iface)]
                self._received_routes.setdefault(prefix, {})[iface] = {"as_path": as_path}

    def _forget(self, prefix, iface):
        candidates = self._received_routes.get(prefix)
        if candidates is not None:
            candidates.pop(iface, None)
            if not candidates:
                del self._received_routes[prefix]

    # ------------------------------------------------------------ selection

    def _may_export(self, source, target):
        if "customer" in (self._relations.get(source), self._relations.get(target)):
            return True
        return TRANSIT_FOR_PROFIT and (self._interface_revenues.get(source, 0)
                                       + self._interface_revenues.get(target, 0) > FORWARDING_COST)

    def _revenue_per_neighbour(self, prefix, out_iface, sourced):
        """{neighbour: (revenue per step, traffic)} if `prefix` leaves through `out_iface`.

        Mirrors the checker: for each neighbour that would send traffic through us,
        (revenue of its link + revenue of the exit link - forwarding cost)
        * traffic * 10 / number of ASes on its path.
        """
        candidates = self._known(prefix)
        path = set(candidates[out_iface]["as_path"].split())
        attracted = traffic_of(prefix)
        values = {}
        for iface, state in self._interfaces_state.items():
            if iface == out_iface or state != "up" or not self._may_export(out_iface, iface):
                continue
            asn = self._neighbour_asn.get(iface)
            own_offer = candidates.get(iface)
            if own_offer and set(own_offer["as_path"].split()) == {asn}:
                continue        # it owns the prefix, so it sends nothing through us
            volume = min(sourced[iface], attracted)
            if asn in path:     # we could not advertise to it without a loop
                if own_offer is None:       # it would have no route at all
                    values[iface] = (-BLACKHOLE_PENALTY * volume, volume)
                continue
            length = len(path | {self._asn, asn if asn is not None else iface})
            margin = (self._interface_revenues[iface] + self._interface_revenues[out_iface]
                      - FORWARDING_COST)
            values[iface] = (math.floor(margin * volume * (10 / length)), volume)
        return values

    def _expected_revenue(self, prefix, out_iface, sourced):
        return sum(value for value, _ in self._revenue_per_neighbour(prefix, out_iface, sourced).values())

    # ------------------------------------------------------------ dependent offers

    def _caused_by_us(self, prefix, iface):
        """Did the neighbour drop its offer because it adopted our route?"""
        if prefix in self._advertised_routes.get(iface, {}):
            return True
        withdrawn = self._withdrawn_at.get((prefix, iface))
        return withdrawn is not None and self._now - withdrawn <= ROUND_TRIP

    def _known(self, prefix):
        """Every route a neighbour has, whether or not it currently offers it to us.
        It does not depend on what we advertise, so neither does our choice."""
        known = {i: r for i, r in self._received_routes.get(prefix, {}).items()
                 if self._interfaces_state.get(i) == "up"}
        for (p, i), path in self._dormant.items():
            if p == prefix and i not in known and self._interfaces_state.get(i) == "up":
                known[i] = {"as_path": path}
        return {i: r for i, r in known.items() if (prefix, i) not in self._given_up}

    def _usable(self, prefix, iface):
        """Can we forward to it now? A neighbour that adopts our route withdraws its own
        within a round trip of our update; if it still offers after that, it kept its own."""
        if iface not in self._received_routes.get(prefix, {}):
            return False
        sent = self._advertised_at.get((prefix, iface))
        return sent is None or self._now >= sent + ROUND_TRIP

    def _select_and_install_routes(self):
        # How much traffic each neighbour is likely to send
        sourced = {
            iface: min(100, FORWARDING_COST + sum(traffic_of(p) for p in self._offered_prefixes.get(iface, ())))
            for iface in self._interfaces_state
        }
        for key, start in list(self._soliciting.items()):
            if self._now - start > SOLICIT_LIMIT:
                del self._soliciting[key]
                if not self._usable(*key):
                    self._dormant.pop(key, None)
                    self._given_up.add(key)
        selected = {}
        prefixes = set(self._received_routes) | {p for p, _ in self._dormant}
        for key in [k for k in self._soliciting if k[0] not in prefixes]:
            del self._soliciting[key]
        for prefix in prefixes:
            known = self._known(prefix)
            if not known:
                continue
            current = self._selected_routes.get(prefix, {}).get("iface")

            def preference(iface):
                return (RELATION_RANK.get(self._relations.get(iface), 1) == 2,   # customers first
                        self._expected_revenue(prefix, iface, sourced),
                        RELATION_RANK.get(self._relations.get(iface), 1),
                        self._interface_revenues[iface],
                        -len(set(known[iface]["as_path"].split())),
                        iface == current,
                        iface)

            target = max(known, key=preference)
            usable = [i for i in known if self._usable(prefix, i)]
            # Only the current target is ever being won back
            for key in [k for k in self._soliciting if k[0] == prefix and k[1] != target]:
                del self._soliciting[key]
            if target in usable:
                hop = target
                self._soliciting.pop((prefix, target), None)
            else:
                # Stop advertising to it so that it restores its offer; meanwhile use the
                # best route we can forward on now. Never advertise one we cannot.
                self._soliciting.setdefault((prefix, target), self._now)
                if not usable:
                    continue
                hop = max(usable, key=preference)
            selected[prefix] = {"iface": hop, "as_path": known[hop]["as_path"]}

        for prefix in self._selected_routes:
            if prefix not in selected:
                self._fwd_table.remove_entry(prefix)
        for prefix, route in selected.items():
            if self._selected_routes.get(prefix, {}).get("iface") != route["iface"]:
                self._fwd_table.set_entry(prefix, [route["iface"]])
        self._selected_routes = selected
