
from routing_abstractions import AbstractRoutingDaemon
from packet import RoutingPacket, Payload
import ipaddress

class EGP(AbstractRoutingDaemon):

    def __init__(self):
        super().__init__()

        # Identity of this router and its Autonomous System
        self._id = None
        self._ip = None
        self._asn = None

        # Information about directly connected neighbours
        # Format: interface -> neighbour IP
        self._neighbours = {}

        # Format: interface -> relationship
        self._relations = {}

        # Reference to this router's forwarding table
        self._fwd_table = None

        # Track interface states
        self._interfaces_state = {}
        self._interface_revenues = {}

        # Routing state (we will implement this next)
        self._received_routes = {}
        self._selected_routes = {}
        self._advertised_routes = {}

        # Track what has been sent to each interface
        self._sent_per_interface = {}

    def set_parameters(self, parameters):
        self._asn = parameters["AS-ID"]

        self._neighbours = dict(parameters["neighbours"])
        self._relations = dict(parameters["relations"])

        print("[EGP] Router configuration:")
        print("  AS number:", self._asn)
        print("  Neighbours:", self._neighbours)
        print("  Relationships:", self._relations)

    def bind_to_router(self, router_id, router_ip, fwd_table):
        self._id = router_id
        self._ip = router_ip
        self._fwd_table = fwd_table

        print(
            "[EGP] Current forwarding table of {}\n{}".format(
                router_id,
                fwd_table.get_description(router_id)
            )
        )

    def update(self, interfaces2state, current_time):

        for iface, info in interfaces2state.items():

            # Remember whether the interface is operational.
            state = info.get("state", "down")
            self._interfaces_state[iface] = state

            # Remember the revenue associated with this interface.
            revenue = info.get("revenues", 0)
            self._interface_revenues[iface] = revenue

            # If an interface is down, routes learned through it
            # are no longer usable.
            if state == "down":

                for destination in list(self._received_routes):

                    self._received_routes[destination].pop(iface, None)

                    # Remove destinations for which no candidates remain.
                    if not self._received_routes[destination]:
                        del self._received_routes[destination]
                self._advertised_routes.pop(iface, None)
        print("[EGP] Interface states:", self._interfaces_state)
        print("[EGP] Interface revenues:", self._interface_revenues)
        self._select_and_install_routes()

    
    def process_routing_packet(self, packet, iface):
        payload = packet.get_payload().get_data()

        # Identify the neighbour that sent this packet.
        speaker = None

        for entry in payload:
            entry = str(entry).strip()

            if entry.startswith("speaker:"):
                speaker = entry.split(":", 1)[1].strip()
                break

        # Ignore packets from an unexpected neighbour.
        if speaker != self._neighbours.get(iface):
            print("[EGP] Ignoring packet from unexpected neighbour:", speaker)
            return

        # Process route updates and withdrawals.
        for entry in payload:
            entry = str(entry).strip()

            # Ignore the speaker entry.
            if entry.startswith("speaker:"):
                continue

            # Process an update.
            if "prefix:" in entry and "AS-path:" in entry:
                try:
                    prefix_part, path_part = entry.split("AS-path:", 1)
                    destination = prefix_part.split("prefix:", 1)[1].strip()
                    as_path = path_part.strip()

                    # Reject routes that already contain our AS number.
                    if str(self._asn) in as_path.split():
                        print("[EGP] Rejected route containing our AS:", destination)

                        # Remove any older route for this destination from this neighbour.
                        if destination in self._received_routes:
                            self._received_routes[destination].pop(iface, None)

                            if not self._received_routes[destination]:
                                del self._received_routes[destination]

                        continue

                    if not destination or not as_path:
                        continue

                    self._received_routes.setdefault(destination, {})

                    self._received_routes[destination][iface] = {
                        "speaker": speaker,
                        "as_path": as_path
                    }

                    print(
                        "[EGP] Stored route:",
                        destination,
                        "via", iface,
                        "AS path:", as_path
                    )

                except (ValueError, IndexError):
                    print("[EGP] Could not parse update:", entry)

            # Process a withdrawal.
            elif entry.startswith("EGP-withdrawal"):
                try:
                    destination = entry.split("prefix:", 1)[1].strip()

                    if destination in self._received_routes:
                        self._received_routes[destination].pop(iface, None)

                        if not self._received_routes[destination]:
                            del self._received_routes[destination]

                    print(
                        "[EGP] Removed route:",
                        destination,
                        "from", iface
                    )

                except (ValueError, IndexError):
                    print("[EGP] Could not parse withdrawal:", entry)
        self._select_and_install_routes()


    def generate_routing_packet(self, iface):

        # Do not send routing messages over a failed interface.
        if self._interfaces_state.get(iface) != "up":
            return None

        neighbour_relation = self._relations.get(iface)

        updates = {}
        withdrawals = []

        # Determine which selected routes can be advertised.
        for destination, route in self._selected_routes.items():

            learned_from = route["iface"]

            # Never advertise a route back to its source neighbour.
            if learned_from == iface:
                continue

            learned_relation = self._relations.get(learned_from)

            # Customer routes can be advertised to everyone.
            if learned_relation == "customer":
                allowed = True

            # Provider and peer routes can be advertised to customers only.
            else:
                allowed = neighbour_relation == "customer"

            if not allowed:
                continue

            if not self._is_route_installed(destination, route["iface"]):
                continue

            # Prepend our own AS number to the received AS path.
            advertised_path = (
                str(self._asn) + " " + route["as_path"]
            )

            updates[destination] = advertised_path

        # Compare against routes previously advertised on this interface.
        previous = self._advertised_routes.get(iface, {})

        for destination in previous:
            if destination not in updates:
                withdrawals.append(destination)

        # Only send a packet if something has changed.
        changed_updates = {
            destination: path
            for destination, path in updates.items()
            if previous.get(destination) != path
        }

        if not changed_updates and not withdrawals:
            return None

        pkt = RoutingPacket(self._id)
        payload = Payload()

        payload.add_entry("speaker: " + str(self._ip))

        for destination, path in changed_updates.items():
            payload.add_entry(
                "EGP-update prefix: {} AS-path: {}".format(
                    destination, path
                )
            )

        for destination in withdrawals:
            payload.add_entry(
                "EGP-withdrawal prefix: " + destination
            )

        pkt.set_payload(payload)

        # Remember exactly what we advertised to this neighbour.
        self._advertised_routes[iface] = updates.copy()

        return pkt

    def _select_and_install_routes(self):
        new_selected_routes = {}

        for destination, candidates in self._received_routes.items():
            best_iface = None
            best_route = None
            best_score = None

            for iface, route in candidates.items():

                # Ignore routes learned through down interfaces.
                if self._interfaces_state.get(iface) != "up":
                    continue

                # Get the revenue of this interface.
                revenue = int(self._interface_revenues.get(iface, 0))

                # Count AS numbers in the path.
                as_path = route["as_path"].split()
                path_length = len(as_path)

                # Higher revenue is better; shorter path breaks ties.
                score = (revenue, -path_length)

                if best_score is None or score > best_score:
                    best_score = score
                    best_iface = iface
                    best_route = route

            if best_iface is not None:
                new_selected_routes[destination] = {
                    "iface": best_iface,
                    "speaker": best_route["speaker"],
                    "as_path": best_route["as_path"]
                }

        # Remove FIB entries for destinations that no longer have routes.
        for destination in list(self._selected_routes):
            if destination not in new_selected_routes:
                self._fwd_table.remove_entry(destination)

        # Install the newly selected routes.
        for destination, route in new_selected_routes.items():
            self._fwd_table.set_entry(destination, [route["iface"]])

        self._selected_routes = new_selected_routes

    def _is_route_installed(self, destination, iface):
        next_hops = self._fwd_table.get_entry(
            ipaddress.ip_network(destination)
        )
        return iface in next_hops

    def get_current_routes(self):
        current_routes = {}

        for destination, route in self._selected_routes.items():
            current_routes[destination] = (
                str(self._asn) + " " + route["as_path"]
            )

        return current_routes

    def __str__(self):
        return "EGP object {}".format(hash(self))
