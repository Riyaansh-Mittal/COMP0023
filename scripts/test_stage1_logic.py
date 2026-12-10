#!/usr/bin/env python3
"""Focused unit tests for Stage 1 EGP route management.

Run from the coursework root:
    python3 scripts/test_stage1_logic.py
These tests exercise the EGP interface without modifying simulator internals.
"""
import ipaddress
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from egp import EGP
from packet import Payload, RoutingPacket


class FakeForwardingTable:
    LOOPBACK = "LOOPBACK"

    def __init__(self):
        self.entries = {}

    def set_entry(self, destination, outifaces):
        self.entries[ipaddress.ip_network(destination)] = list(outifaces)

    def remove_entry(self, destination):
        self.entries.pop(ipaddress.ip_network(destination), None)

    def get_entry(self, destination):
        return sorted(self.entries.get(ipaddress.ip_network(destination), []))

    def get_description(self, router_id):
        return repr(self.entries)


def make_egp():
    egp = EGP()
    fib = FakeForwardingTable()
    egp.set_parameters({
        "AS-ID": "O",
        "neighbours": {"if-customer": "10.0.0.2",
                       "if-peer": "10.0.1.2",
                       "if-provider": "10.0.2.2"},
        "relations": {"if-customer": "customer",
                      "if-peer": "peer",
                      "if-provider": "provider"},
    })
    egp.bind_to_router("r0", "10.0.0.1", fib)
    egp._interfaces_state = {
        "if-customer": "up", "if-peer": "up", "if-provider": "up"
    }
    egp._interface_revenues = {
        "if-customer": 4, "if-peer": 0, "if-provider": -1
    }
    return egp, fib


def routing_message(speaker, *entries):
    packet = RoutingPacket(speaker)
    payload = Payload()
    payload.add_entry("speaker: " + speaker)
    for entry in entries:
        payload.add_entry(entry)
    packet.set_payload(payload)
    return packet


class Stage1RouteTests(unittest.TestCase):
    def test_revenue_is_weighted_by_distinct_as_path_length(self):
        egp, fib = make_egp()
        destination = "192.0.2.0/24"
        # Customer route: +4 * 10/2 = 20.
        # Peer route: +0 * 10/4 = 0.
        egp._received_routes[destination] = {
            "if-customer": {"speaker": "10.0.0.2", "as_path": "C"},
            "if-peer": {"speaker": "10.0.1.2", "as_path": "X Y Z"},
        }
        egp._select_and_install_routes()
        self.assertEqual(egp._selected_routes[destination]["iface"],
                         "if-customer")
        self.assertEqual(fib.get_entry(ipaddress.ip_network(destination)),
                         ["if-customer"])

    def test_failed_interface_is_not_selected(self):
        egp, fib = make_egp()
        destination = "198.51.100.0/24"
        egp._interfaces_state["if-customer"] = "down"
        egp._received_routes[destination] = {
            "if-customer": {"speaker": "10.0.0.2", "as_path": "C"},
            "if-peer": {"speaker": "10.0.1.2", "as_path": "X"},
        }
        egp._select_and_install_routes()
        self.assertEqual(egp._selected_routes[destination]["iface"], "if-peer")

    def test_withdrawal_removes_route_and_forwarding_entry(self):
        egp, fib = make_egp()
        destination = "203.0.113.0/24"
        update = routing_message(
            "10.0.0.2",
            f"EGP-update prefix: {destination} AS-path: C"
        )
        egp.process_routing_packet(update, "if-customer")
        self.assertIn(destination, egp._selected_routes)

        withdrawal = routing_message(
            "10.0.0.2",
            f"EGP-withdrawal prefix: {destination}"
        )
        egp.process_routing_packet(withdrawal, "if-customer")
        self.assertNotIn(destination, egp._selected_routes)
        self.assertEqual(fib.get_entry(ipaddress.ip_network(destination)), [])

    def test_route_replacement_updates_selected_next_hop(self):
        egp, fib = make_egp()
        destination = "100.64.0.0/16"
        first = routing_message(
            "10.0.1.2",
            f"EGP-update prefix: {destination} AS-path: X Y"
        )
        egp.process_routing_packet(first, "if-peer")
        self.assertEqual(egp._selected_routes[destination]["iface"], "if-peer")

        better = routing_message(
            "10.0.0.2",
            f"EGP-update prefix: {destination} AS-path: C"
        )
        egp.process_routing_packet(better, "if-customer")
        self.assertEqual(egp._selected_routes[destination]["iface"],
                         "if-customer")
        self.assertEqual(fib.get_entry(ipaddress.ip_network(destination)),
                         ["if-customer"])

    def test_update_from_wrong_neighbour_is_ignored(self):
        egp, fib = make_egp()
        destination = "192.0.2.0/24"
        packet = routing_message(
            "203.0.113.9",
            f"EGP-update prefix: {destination} AS-path: BAD"
        )
        egp.process_routing_packet(packet, "if-customer")
        self.assertNotIn(destination, egp._received_routes)
        self.assertNotIn(destination, egp._selected_routes)

    def test_route_containing_our_as_is_rejected(self):
        egp, fib = make_egp()
        destination = "192.0.2.0/24"
        packet = routing_message(
            "10.0.0.2",
            f"EGP-update prefix: {destination} AS-path: C O A"
        )
        egp.process_routing_packet(packet, "if-customer")
        self.assertNotIn(destination, egp._received_routes)
        self.assertNotIn(destination, egp._selected_routes)


if __name__ == "__main__":
    unittest.main(verbosity=2)
