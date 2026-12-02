from __future__ import annotations

import unittest

from nf.core import FirewallProcessor
from tests.helpers import packet


class FirewallTests(unittest.TestCase):
    def setUp(self) -> None:
        self.firewall = FirewallProcessor(
            next_route="nf2_a",
            ttl_ns=100,
            denied_sources=frozenset({"192.0.2.66"}),
            denied_ports=frozenset({23}),
        )

    def test_default_allow_and_cached_decision(self) -> None:
        first = self.firewall.process(packet(), 10)
        second = self.firewall.process(packet(flow_seq=1, packet_id=2), 20)
        self.assertTrue(first.forward)
        self.assertTrue(second.forward)
        self.assertEqual(second.details["decision"], "ALLOW")
        self.assertFalse(second.details["state_created"])
        self.assertEqual(second.packet.route_target, "nf2_a")

    def test_destination_and_source_denies_with_precedence(self) -> None:
        destination = self.firewall.process(packet(flow_id="port", dst_port=23), 10)
        source = self.firewall.process(
            packet(flow_id="source", src_ip="192.0.2.66", dst_port=23), 10
        )
        self.assertFalse(destination.forward)
        self.assertEqual(destination.details["matched_rule"], "deny_dst_port")
        self.assertFalse(source.forward)
        self.assertEqual(source.details["matched_rule"], "deny_src_ip")

    def test_identity_mismatch_is_dropped(self) -> None:
        self.firewall.process(packet(), 10)
        result = self.firewall.process(packet(src_port=54321), 20)
        self.assertFalse(result.forward)
        self.assertEqual(result.reason, "flow_identity_mismatch")

    def test_expiry_resets_decision(self) -> None:
        self.assertTrue(self.firewall.process(packet(), 10).forward)
        after_expiry = self.firewall.process(packet(dst_port=23), 110)
        self.assertFalse(after_expiry.forward)
        self.assertTrue(after_expiry.details["state_expired"])

    def test_periodic_expiry_does_not_remove_pending_flow(self) -> None:
        self.firewall.process(packet(), 10)
        self.assertEqual(self.firewall.expire(200, frozenset({"flow-1"})), 0)
        self.assertEqual(self.firewall.expire(200, frozenset()), 1)


if __name__ == "__main__":
    unittest.main()
