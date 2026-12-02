"""Deterministic Phase 3 traffic schedules and manifests."""

from __future__ import annotations

from base64 import b64decode, b64encode
from collections import Counter
from dataclasses import asdict, dataclass
import hashlib
import json
import math
from pathlib import Path
import random
from typing import Any, Iterable

from common.protocol import ALLOWED_CATEGORIES, DATAGRAM_SIZE, MAX_PAYLOAD_BYTES, Packet, SCHEMA_VERSION, encode_packet


TRACE_SCHEMA_VERSION = 1
MANIFEST_SCHEMA_VERSION = 1
GENERATOR_REVISION = 2
ALLOWED_SOURCE_HOSTS = tuple(host for host in range(2, 202) if host != 66)
TRACE_FIELDS = frozenset(
    {
        "trace_version",
        "packet_id",
        "flow_id",
        "flow_seq",
        "scheduled_offset_ns",
        "flow_birth_offset_ns",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "category",
        "birth_phase",
        "send_phase",
        "payload_b64",
    }
)


@dataclass(frozen=True, slots=True)
class TraceConfig:
    seed: int
    normal_rate: float
    overload_rate: float
    burst_duration_s: float
    normal_duration_s: float = 20.0
    recovery_duration_s: float = 20.0
    packets_per_flow: int = 20
    packet_interval_ms: float = 100.0
    normal_fraction: float = 0.85
    suspicious_fraction: float = 0.10
    blocked_fraction: float = 0.05

    def validate(self) -> None:
        if self.seed < 0:
            raise ValueError("seed must be nonnegative")
        if any(not math.isfinite(rate) or rate <= 0
               for rate in (self.normal_rate, self.overload_rate)):
            raise ValueError("flow rates must be positive")
        if any(not math.isfinite(duration) or duration < 0 for duration in
               (self.normal_duration_s, self.burst_duration_s, self.recovery_duration_s)):
            raise ValueError("phase durations must be nonnegative")
        if self.packets_per_flow < 1:
            raise ValueError("packets_per_flow must be positive")
        if not math.isfinite(self.packet_interval_ms) or self.packet_interval_ms < 0.000001:
            raise ValueError("packet_interval_ms must be positive")
        fractions = (self.normal_fraction, self.suspicious_fraction, self.blocked_fraction)
        if any(not math.isfinite(value) or value < 0 for value in fractions) or abs(
            sum(fractions) - 1.0
        ) > 1e-9:
            raise ValueError("traffic fractions must be nonnegative and sum to one")


@dataclass(frozen=True, slots=True)
class TracePacket:
    trace_version: int
    packet_id: int
    flow_id: str
    flow_seq: int
    scheduled_offset_ns: int
    flow_birth_offset_ns: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    category: str
    birth_phase: str
    send_phase: str
    payload_b64: str

    @property
    def payload(self) -> bytes:
        return b64decode(self.payload_b64, validate=True)

    def packet(self, *, run_id: str, anchor_ns: int, send_ns: int) -> Packet:
        return Packet(
            v=SCHEMA_VERSION,
            run_id=run_id,
            packet_id=self.packet_id,
            flow_id=self.flow_id,
            flow_seq=self.flow_seq,
            flow_birth_ns=anchor_ns + self.flow_birth_offset_ns,
            send_ns=send_ns,
            src_ip=self.src_ip,
            dst_ip=self.dst_ip,
            src_port=self.src_port,
            dst_port=self.dst_port,
            protocol=self.protocol,
            category=self.category,
            route_target="ingress_dispatcher",
            payload=self.payload,
        )


def _payload(seed: int, flow_id: str, category: str) -> bytes:
    digest = hashlib.sha256(f"{seed}:{flow_id}:{category}".encode()).digest()
    filler = (digest * ((MAX_PAYLOAD_BYTES // len(digest)) + 1))[:MAX_PAYLOAD_BYTES]
    if category == "SUSPICIOUS":
        marker = b"MALWARE_TEST"
        return marker + filler[: MAX_PAYLOAD_BYTES - len(marker)]
    if b"MALWARE_TEST" in filler:
        filler = filler.replace(b"MALWARE_TEST", b"NORMAL_BYTES")
    return filler


def _phase_for_offset(offset_ns: int, config: TraceConfig) -> str:
    burst_ns = int(config.normal_duration_s * 1_000_000_000)
    recovery_ns = burst_ns + int(config.burst_duration_s * 1_000_000_000)
    if offset_ns < burst_ns:
        return "normal"
    if offset_ns < recovery_ns:
        return "overload"
    return "recovery"


def _births(rng: random.Random, start_s: float, duration_s: float, rate: float) -> Iterable[float]:
    position = start_s
    end = start_s + duration_s
    while duration_s > 0:
        position += rng.expovariate(rate)
        if position >= end:
            return
        yield position


def generate_trace(config: TraceConfig) -> tuple[list[TracePacket], dict[str, Any]]:
    config.validate()
    rng = random.Random(config.seed)
    phases = (
        ("normal", 0.0, config.normal_duration_s, config.normal_rate),
        ("overload", config.normal_duration_s, config.burst_duration_s, config.overload_rate),
        (
            "recovery",
            config.normal_duration_s + config.burst_duration_s,
            config.recovery_duration_s,
            config.normal_rate,
        ),
    )
    rows: list[dict[str, Any]] = []
    flow_categories: Counter[str] = Counter()
    interval_ns = int(config.packet_interval_ms * 1_000_000)
    flow_index = 0
    for birth_phase, start_s, duration_s, rate in phases:
        for birth_s in _births(rng, start_s, duration_s, rate):
            flow_index += 1
            flow_id = f"f{flow_index:08x}"
            choice = rng.random()
            if choice < config.blocked_fraction:
                category = "BLOCKED"
            elif choice < config.blocked_fraction + config.suspicious_fraction:
                category = "SUSPICIOUS"
            else:
                category = "NORMAL"
            flow_categories[category] += 1
            birth_ns = int(birth_s * 1_000_000_000)
            # 192.0.2.66 is the configured source-deny smoke rule. Category is the
            # reference outcome, so non-BLOCKED flows must never hit it accidentally.
            src_host = ALLOWED_SOURCE_HOSTS[flow_index % len(ALLOWED_SOURCE_HOSTS)]
            src_port = 10000 + (flow_index % 50000)
            payload_b64 = b64encode(_payload(config.seed, flow_id, category)).decode("ascii")
            for flow_seq in range(config.packets_per_flow):
                scheduled_ns = birth_ns + flow_seq * interval_ns
                rows.append(
                    {
                        "trace_version": TRACE_SCHEMA_VERSION,
                        "packet_id": 0,
                        "flow_id": flow_id,
                        "flow_seq": flow_seq,
                        "scheduled_offset_ns": scheduled_ns,
                        "flow_birth_offset_ns": birth_ns,
                        "src_ip": f"192.0.2.{src_host}",
                        "dst_ip": "198.51.100.20",
                        "src_port": src_port,
                        "dst_port": 23 if category == "BLOCKED" else 80,
                        "protocol": "UDP",
                        "category": category,
                        "birth_phase": birth_phase,
                        "send_phase": _phase_for_offset(scheduled_ns, config),
                        "payload_b64": payload_b64,
                    }
                )
    rows.sort(key=lambda item: (item["scheduled_offset_ns"], item["flow_id"], item["flow_seq"]))
    packets = [TracePacket(**{**row, "packet_id": index}) for index, row in enumerate(rows, 1)]
    packet_categories = Counter(packet.category for packet in packets)
    allowed = packet_categories["NORMAL"] + packet_categories["SUSPICIOUS"]
    manifest: dict[str, Any] = {
        "manifest_version": MANIFEST_SCHEMA_VERSION,
        "generator_revision": GENERATOR_REVISION,
        "trace_version": TRACE_SCHEMA_VERSION,
        "seed": config.seed,
        "config": asdict(config),
        "phase_boundaries_ns": {
            "normal_start": 0,
            "burst_start": int(config.normal_duration_s * 1_000_000_000),
            "recovery_start": int((config.normal_duration_s + config.burst_duration_s) * 1_000_000_000),
            "recovery_end": int(
                (config.normal_duration_s + config.burst_duration_s + config.recovery_duration_s)
                * 1_000_000_000
            ),
        },
        "flow_counts": dict(sorted(flow_categories.items())),
        "packet_counts": dict(sorted(packet_categories.items())),
        "flow_count": sum(flow_categories.values()),
        "packet_count": len(packets),
        "last_scheduled_offset_ns": packets[-1].scheduled_offset_ns if packets else 0,
        "payload_bytes": MAX_PAYLOAD_BYTES,
        "datagram_bytes": DATAGRAM_SIZE,
        "expected": {
            "firewall_blocks": packet_categories["BLOCKED"],
            "ids_inspections": allowed,
            "ids_signature_matches": packet_categories["SUSPICIOUS"],
            "ids_alerts": flow_categories["SUSPICIOUS"] if config.packets_per_flow >= 5 else 0,
            "monitor_forwards": allowed,
            "receiver_deliveries": allowed,
        },
        "trace_sha256": None,
    }
    return packets, manifest


def _line(packet: TracePacket) -> bytes:
    return (json.dumps(asdict(packet), separators=(",", ":"), sort_keys=True) + "\n").encode()


def write_trace(
    trace_path: Path, manifest_path: Path, packets: list[TracePacket], manifest: dict[str, Any]
) -> dict[str, Any]:
    trace_path.parent.mkdir(parents=True, exist_ok=True)
    payload = b"".join(_line(packet) for packet in packets)
    trace_path.write_bytes(payload)
    result = dict(manifest)
    result["trace_sha256"] = hashlib.sha256(payload).hexdigest()
    result["trace_file"] = trace_path.name
    manifest_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def load_trace(trace_path: Path, manifest_path: Path) -> tuple[list[TracePacket], dict[str, Any]]:
    payload = trace_path.read_bytes()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("manifest_version") != MANIFEST_SCHEMA_VERSION:
        raise ValueError("unsupported manifest version")
    digest = hashlib.sha256(payload).hexdigest()
    if manifest.get("trace_sha256") != digest:
        raise ValueError("trace SHA-256 does not match manifest")
    packets: list[TracePacket] = []
    previous_offset = -1
    seen_ids: set[int] = set()
    for number, raw_line in enumerate(payload.splitlines(), 1):
        try:
            value = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"trace line {number} is invalid JSON") from exc
        if not isinstance(value, dict) or frozenset(value) != TRACE_FIELDS:
            raise ValueError(f"trace line {number} fields do not match schema")
        packet = TracePacket(**value)
        if packet.trace_version != TRACE_SCHEMA_VERSION:
            raise ValueError(f"trace line {number} has unsupported version")
        if packet.packet_id in seen_ids or packet.packet_id < 1:
            raise ValueError(f"trace line {number} has invalid or duplicate packet_id")
        if packet.scheduled_offset_ns < previous_offset or packet.flow_birth_offset_ns < 0:
            raise ValueError(f"trace line {number} is not in schedule order")
        if packet.flow_seq < 0 or packet.category not in ALLOWED_CATEGORIES:
            raise ValueError(f"trace line {number} has invalid packet metadata")
        if packet.protocol != "UDP" or packet.birth_phase not in {"normal", "overload", "recovery"}:
            raise ValueError(f"trace line {number} has invalid phase or protocol")
        if packet.send_phase not in {"normal", "overload", "recovery"}:
            raise ValueError(f"trace line {number} has invalid send phase")
        if len(packet.payload) != MAX_PAYLOAD_BYTES:
            raise ValueError(f"trace line {number} payload must be {MAX_PAYLOAD_BYTES} bytes")
        # Exercise the frozen codec, including header-size constraints.
        encode_packet(packet.packet(run_id="trace-validation", anchor_ns=0, send_ns=0))
        packets.append(packet)
        seen_ids.add(packet.packet_id)
        previous_offset = packet.scheduled_offset_ns
    if len(packets) != manifest.get("packet_count"):
        raise ValueError("trace packet count does not match manifest")
    return packets, manifest
