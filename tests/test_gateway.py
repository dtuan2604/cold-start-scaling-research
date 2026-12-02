from __future__ import annotations

import unittest

from link.gateway import GatewayCore, GatewayError, Route
from tests.helpers import packet


class GatewayCoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.core = GatewayCore(
            {
                "nf2_b": Route("nf2_b", 9000, "B"),
                "nf3_a": Route("nf3_a", 9000, "A"),
            }
        )

    def test_cross_side_routes_are_resolved(self) -> None:
        self.assertEqual(self.core.resolve("A", packet(route_target="nf2_b")).side, "B")
        self.assertEqual(self.core.resolve("B", packet(route_target="nf3_a")).side, "A")

    def test_unknown_and_same_side_routes_are_rejected(self) -> None:
        with self.assertRaisesRegex(GatewayError, "unknown"):
            self.core.resolve("A", packet(route_target="missing"))
        with self.assertRaisesRegex(GatewayError, "unknown"):
            self.core.resolve("A", packet(route_target="receiver"))
        with self.assertRaisesRegex(GatewayError, "same_side"):
            self.core.resolve("A", packet(route_target="nf3_a"))


if __name__ == "__main__":
    unittest.main()
