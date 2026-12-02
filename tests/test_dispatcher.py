from __future__ import annotations

import unittest

from steering.dispatcher import DispatcherCore, PolicyError
from tests.helpers import packet


class Clock:
    def __init__(self, now: int = 1_000) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


class DispatcherCoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = Clock()
        self.core = DispatcherCore(
            role="ingress",
            a_destination="nf1_a",
            b_destination="nf1_b",
            ttl_ns=100,
            clock=self.clock,
        )

    def policy(self, **changes: object) -> dict[str, object]:
        request: dict[str, object] = {
            "request_id": "request-1",
            "mode": "S2",
            "enabled": True,
            "offload_fraction": 0.5,
            "assignment_seed": 17,
        }
        request.update(changes)
        return request

    def test_policy_is_idempotent_and_conflicts_are_rejected(self) -> None:
        first = self.core.apply_policy(self.policy())
        self.clock.now = 2_000
        second = self.core.apply_policy(self.policy())
        self.assertEqual(first, second)
        with self.assertRaises(PolicyError):
            self.core.apply_policy(self.policy(mode="S1"))

    def test_rejects_full_offload(self) -> None:
        with self.assertRaises(PolicyError):
            self.core.apply_policy(self.policy(offload_fraction=1.0))

    def test_old_and_delayed_flows_stay_on_a(self) -> None:
        self.core.apply_policy(self.policy())
        old = self.core.process(packet(flow_birth_ns=999), 1_100)
        self.assertEqual(old.path, "A")
        later = self.core.process(packet(packet_id=2, flow_seq=1, flow_birth_ns=999), 1_150)
        self.assertEqual(later.path, "A")
        self.assertFalse(later.state_created)

    def test_new_flow_hash_is_identical_across_roles(self) -> None:
        ingress = self.core
        ids = DispatcherCore(
            role="ids",
            a_destination="nf2_a",
            b_destination="nf2_b",
            ttl_ns=100,
            clock=self.clock,
        )
        ingress.apply_policy(self.policy())
        ids.apply_policy(self.policy(request_id="ids", mode="S1"))
        for index in range(50):
            flow_id = f"eligible-{index}"
            candidate = packet(flow_id=flow_id, packet_id=index, flow_birth_ns=1_001)
            self.assertEqual(ingress.process(candidate, 1_010).path, ids.process(candidate, 1_010).path)

    def test_identity_mismatch_and_expiry(self) -> None:
        self.core.process(packet(), 10)
        mismatch = self.core.process(packet(src_port=54321), 20)
        self.assertFalse(mismatch.forward)
        self.assertEqual(self.core.expire(110), 1)

    def test_mode_change_with_mappings_is_rejected(self) -> None:
        self.core.process(packet(), 10)
        with self.assertRaises(PolicyError):
            self.core.apply_policy(self.policy(mode="S2"))


if __name__ == "__main__":
    unittest.main()
