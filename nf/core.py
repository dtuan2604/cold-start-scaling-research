"""Pure stateful packet processors shared by the NF runtimes and unit tests."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from common.protocol import Packet


@dataclass(slots=True)
class ProcessOutcome:
    forward: bool
    packet: Packet | None
    reason: str
    details: dict[str, Any]


class Processor(Protocol):
    def process(self, packet: Packet, arrival_ns: int) -> ProcessOutcome: ...

    def expire(self, now_ns: int, pending_flows: frozenset[str]) -> int: ...


@dataclass(slots=True)
class FirewallFlowState:
    identity: tuple[str, str, int, int, str]
    action: str
    matched_rule: str | None
    first_seen_ns: int
    last_seen_ns: int


class FirewallProcessor:
    def __init__(
        self,
        *,
        next_route: str,
        ttl_ns: int,
        denied_sources: frozenset[str] = frozenset(),
        denied_ports: frozenset[int] = frozenset({23}),
    ) -> None:
        self.next_route = next_route
        self.ttl_ns = ttl_ns
        self.denied_sources = denied_sources
        self.denied_ports = denied_ports
        self.states: dict[str, FirewallFlowState] = {}

    def _decision(self, packet: Packet) -> tuple[str, str | None]:
        if packet.src_ip in self.denied_sources:
            return "BLOCK", "deny_src_ip"
        if packet.dst_port in self.denied_ports:
            return "BLOCK", "deny_dst_port"
        return "ALLOW", None

    def process(self, packet: Packet, arrival_ns: int) -> ProcessOutcome:
        state = self.states.get(packet.flow_id)
        expired = state is not None and arrival_ns - state.last_seen_ns >= self.ttl_ns
        if expired:
            del self.states[packet.flow_id]
            state = None
        if state is not None and state.identity != packet.flow_identity:
            return ProcessOutcome(
                False,
                None,
                "flow_identity_mismatch",
                {"state_created": False, "state_expired": False},
            )
        created = state is None
        if created:
            action, rule = self._decision(packet)
            state = FirewallFlowState(
                identity=packet.flow_identity,
                action=action,
                matched_rule=rule,
                first_seen_ns=arrival_ns,
                last_seen_ns=arrival_ns,
            )
            self.states[packet.flow_id] = state
        else:
            state.last_seen_ns = arrival_ns
        details = {
            "decision": state.action,
            "matched_rule": state.matched_rule,
            "state_created": created,
            "state_expired": expired,
            "first_seen_ns": state.first_seen_ns,
            "last_seen_ns": state.last_seen_ns,
        }
        if state.action == "BLOCK":
            return ProcessOutcome(False, None, "policy_block", details)
        return ProcessOutcome(True, packet.with_route(self.next_route), "allowed", details)

    def expire(self, now_ns: int, pending_flows: frozenset[str]) -> int:
        expired = [
            flow_id
            for flow_id, state in self.states.items()
            if flow_id not in pending_flows and now_ns - state.last_seen_ns >= self.ttl_ns
        ]
        for flow_id in expired:
            del self.states[flow_id]
        return len(expired)


@dataclass(slots=True)
class IdsFlowState:
    identity: tuple[str, str, int, int, str]
    packet_count: int
    byte_count: int
    signature_match_count: int
    alert_triggered: bool
    first_seen_ns: int
    last_seen_ns: int


class IdsProcessor:
    def __init__(
        self,
        *,
        next_route: str,
        ttl_ns: int,
        signatures: tuple[bytes, ...] = (b"MALWARE_TEST",),
        alert_threshold: int = 5,
        work_patterns: tuple[bytes, ...] = (),
    ) -> None:
        if not signatures or any(not signature for signature in signatures):
            raise ValueError("at least one non-empty signature is required")
        if alert_threshold < 1:
            raise ValueError("alert_threshold must be positive")
        self.next_route = next_route
        self.ttl_ns = ttl_ns
        self.signatures = signatures
        self.alert_threshold = alert_threshold
        self.work_patterns = work_patterns
        self.states: dict[str, IdsFlowState] = {}

    def process(self, packet: Packet, arrival_ns: int) -> ProcessOutcome:
        state = self.states.get(packet.flow_id)
        expired = state is not None and arrival_ns - state.last_seen_ns >= self.ttl_ns
        if expired:
            del self.states[packet.flow_id]
            state = None
        if state is not None and state.identity != packet.flow_identity:
            return ProcessOutcome(
                False,
                None,
                "flow_identity_mismatch",
                {"state_created": False, "state_expired": False},
            )
        created = state is None
        if created:
            state = IdsFlowState(
                identity=packet.flow_identity,
                packet_count=0,
                byte_count=0,
                signature_match_count=0,
                alert_triggered=False,
                first_seen_ns=arrival_ns,
                last_seen_ns=arrival_ns,
            )
            self.states[packet.flow_id] = state
        # Do not short-circuit either loop. Calibration depends on every category
        # performing the configured amount of real byte-pattern work.
        signature_match = False
        for signature in self.signatures:
            signature_match = (signature in packet.payload) or signature_match
        for pattern in self.work_patterns:
            pattern in packet.payload
        state.packet_count += 1
        state.byte_count += len(packet.payload)
        state.last_seen_ns = arrival_ns
        if signature_match:
            state.signature_match_count += 1
        alert_emitted = (
            signature_match
            and not state.alert_triggered
            and state.signature_match_count >= self.alert_threshold
        )
        if alert_emitted:
            state.alert_triggered = True
        details = {
            "state_created": created,
            "state_expired": expired,
            "packet_count": state.packet_count,
            "byte_count": state.byte_count,
            "signature_match": signature_match,
            "signature_match_count": state.signature_match_count,
            "alert_triggered": state.alert_triggered,
            "alert_emitted": alert_emitted,
            "work_rule_count": len(self.work_patterns),
            "first_seen_ns": state.first_seen_ns,
            "last_seen_ns": state.last_seen_ns,
        }
        return ProcessOutcome(True, packet.with_route(self.next_route), "inspected", details)

    def expire(self, now_ns: int, pending_flows: frozenset[str]) -> int:
        expired = [
            flow_id
            for flow_id, state in self.states.items()
            if flow_id not in pending_flows and now_ns - state.last_seen_ns >= self.ttl_ns
        ]
        for flow_id in expired:
            del self.states[flow_id]
        return len(expired)


@dataclass(slots=True)
class MonitorFlowState:
    identity: tuple[str, str, int, int, str]
    packet_count: int
    byte_count: int
    first_seen_ns: int
    last_seen_ns: int


class MonitorProcessor:
    def __init__(self, *, next_route: str, ttl_ns: int) -> None:
        self.next_route = next_route
        self.ttl_ns = ttl_ns
        self.states: dict[str, MonitorFlowState] = {}

    def process(self, packet: Packet, arrival_ns: int) -> ProcessOutcome:
        state = self.states.get(packet.flow_id)
        expired = state is not None and arrival_ns - state.last_seen_ns >= self.ttl_ns
        if expired:
            del self.states[packet.flow_id]
            state = None
        if state is not None and state.identity != packet.flow_identity:
            return ProcessOutcome(
                False,
                None,
                "flow_identity_mismatch",
                {"state_created": False, "state_expired": False},
            )
        created = state is None
        if created:
            state = MonitorFlowState(
                identity=packet.flow_identity,
                packet_count=0,
                byte_count=0,
                first_seen_ns=arrival_ns,
                last_seen_ns=arrival_ns,
            )
            self.states[packet.flow_id] = state
        state.packet_count += 1
        state.byte_count += len(packet.payload)
        state.last_seen_ns = arrival_ns
        details = {
            "state_created": created,
            "state_expired": expired,
            "packet_count": state.packet_count,
            "byte_count": state.byte_count,
            "first_seen_ns": state.first_seen_ns,
            "last_seen_ns": state.last_seen_ns,
        }
        return ProcessOutcome(True, packet.with_route(self.next_route), "counted", details)

    def expire(self, now_ns: int, pending_flows: frozenset[str]) -> int:
        expired = [
            flow_id
            for flow_id, state in self.states.items()
            if flow_id not in pending_flows and now_ns - state.last_seen_ns >= self.ttl_ns
        ]
        for flow_id in expired:
            del self.states[flow_id]
        return len(expired)
