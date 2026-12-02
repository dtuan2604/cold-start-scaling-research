"""Versioned fixed-size UDP framing used by every Phase 1 service."""

from __future__ import annotations

from dataclasses import dataclass, replace
import ipaddress
import json
import struct
from typing import Any


SCHEMA_VERSION = 1
DATAGRAM_SIZE = 512
HEADER_PREFIX_SIZE = 2
MAX_HEADER_BYTES = 382
MAX_PAYLOAD_BYTES = 128
ALLOWED_CATEGORIES = frozenset({"NORMAL", "SUSPICIOUS", "BLOCKED"})
HEADER_FIELDS = frozenset(
    {
        "v",
        "run_id",
        "packet_id",
        "flow_id",
        "flow_seq",
        "flow_birth_ns",
        "send_ns",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "category",
        "payload_size",
        "route_target",
    }
)


class ProtocolError(ValueError):
    """A datagram violated the protocol contract."""

    def __init__(self, message: str, *, packet_id: int | None = None) -> None:
        super().__init__(message)
        self.packet_id = packet_id


@dataclass(frozen=True, slots=True)
class Packet:
    v: int
    run_id: str
    packet_id: int
    flow_id: str
    flow_seq: int
    flow_birth_ns: int
    send_ns: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    category: str
    route_target: str
    payload: bytes

    @property
    def payload_size(self) -> int:
        return len(self.payload)

    @property
    def flow_identity(self) -> tuple[str, str, int, int, str]:
        return (
            self.src_ip,
            self.dst_ip,
            self.src_port,
            self.dst_port,
            self.protocol,
        )

    def with_route(self, route_target: str) -> "Packet":
        return replace(self, route_target=route_target)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError(f"duplicate header field: {key}")
        result[key] = value
    return result


def _require_exact_int(header: dict[str, Any], name: str, minimum: int = 0) -> int:
    value = header[name]
    if type(value) is not int or value < minimum:
        raise ProtocolError(f"{name} must be an integer >= {minimum}", packet_id=_packet_id(header))
    return value


def _require_string(
    header: dict[str, Any], name: str, *, maximum: int, allowed: frozenset[str] | None = None
) -> str:
    value = header[name]
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise ProtocolError(
            f"{name} must be a non-empty string of at most {maximum} characters",
            packet_id=_packet_id(header),
        )
    if allowed is not None and value not in allowed:
        raise ProtocolError(f"unsupported {name}: {value}", packet_id=_packet_id(header))
    return value


def _packet_id(header: dict[str, Any]) -> int | None:
    value = header.get("packet_id")
    return value if type(value) is int and value >= 0 else None


def _validated_header(header: dict[str, Any], payload: bytes) -> dict[str, Any]:
    fields = frozenset(header)
    if fields != HEADER_FIELDS:
        missing = sorted(HEADER_FIELDS - fields)
        unknown = sorted(fields - HEADER_FIELDS)
        raise ProtocolError(
            f"header fields mismatch; missing={missing}, unknown={unknown}",
            packet_id=_packet_id(header),
        )

    if _require_exact_int(header, "v") != SCHEMA_VERSION:
        raise ProtocolError(f"unsupported schema version: {header['v']}", packet_id=_packet_id(header))
    _require_string(header, "run_id", maximum=64)
    _require_exact_int(header, "packet_id")
    _require_string(header, "flow_id", maximum=64)
    _require_exact_int(header, "flow_seq")
    _require_exact_int(header, "flow_birth_ns")
    _require_exact_int(header, "send_ns")
    src_ip = _require_string(header, "src_ip", maximum=45)
    dst_ip = _require_string(header, "dst_ip", maximum=45)
    try:
        ipaddress.ip_address(src_ip)
        ipaddress.ip_address(dst_ip)
    except ValueError as exc:
        raise ProtocolError("src_ip and dst_ip must be valid IP addresses", packet_id=_packet_id(header)) from exc
    for name in ("src_port", "dst_port"):
        port = _require_exact_int(header, name, 1)
        if port > 65535:
            raise ProtocolError(f"{name} must be <= 65535", packet_id=_packet_id(header))
    _require_string(header, "protocol", maximum=3, allowed=frozenset({"UDP"}))
    _require_string(header, "category", maximum=16, allowed=ALLOWED_CATEGORIES)
    _require_string(header, "route_target", maximum=128)
    payload_size = _require_exact_int(header, "payload_size")
    if payload_size > MAX_PAYLOAD_BYTES:
        raise ProtocolError(
            f"payload_size exceeds {MAX_PAYLOAD_BYTES}", packet_id=_packet_id(header)
        )
    if payload_size != len(payload):
        raise ProtocolError("payload_size does not match payload", packet_id=_packet_id(header))
    return header


def _header_for(packet: Packet) -> dict[str, Any]:
    return {
        "v": packet.v,
        "run_id": packet.run_id,
        "packet_id": packet.packet_id,
        "flow_id": packet.flow_id,
        "flow_seq": packet.flow_seq,
        "flow_birth_ns": packet.flow_birth_ns,
        "send_ns": packet.send_ns,
        "src_ip": packet.src_ip,
        "dst_ip": packet.dst_ip,
        "src_port": packet.src_port,
        "dst_port": packet.dst_port,
        "protocol": packet.protocol,
        "category": packet.category,
        "payload_size": len(packet.payload),
        "route_target": packet.route_target,
    }


def encode_packet(packet: Packet) -> bytes:
    """Encode and validate a packet as one exactly 512-byte datagram."""

    header = _validated_header(_header_for(packet), packet.payload)
    header_bytes = json.dumps(
        header, separators=(",", ":"), sort_keys=True, ensure_ascii=True
    ).encode("utf-8")
    if len(header_bytes) > MAX_HEADER_BYTES:
        raise ProtocolError(
            f"encoded header exceeds {MAX_HEADER_BYTES} bytes", packet_id=packet.packet_id
        )
    used = HEADER_PREFIX_SIZE + len(header_bytes) + len(packet.payload)
    if used > DATAGRAM_SIZE:
        raise ProtocolError("header and payload exceed datagram size", packet_id=packet.packet_id)
    return (
        struct.pack("!H", len(header_bytes))
        + header_bytes
        + packet.payload
        + bytes(DATAGRAM_SIZE - used)
    )


def decode_packet(datagram: bytes) -> Packet:
    """Decode and strictly validate one fixed-size datagram."""

    if len(datagram) != DATAGRAM_SIZE:
        raise ProtocolError(f"datagram must be exactly {DATAGRAM_SIZE} bytes")
    (header_length,) = struct.unpack("!H", datagram[:HEADER_PREFIX_SIZE])
    if header_length < 2 or header_length > MAX_HEADER_BYTES:
        raise ProtocolError(f"header length must be between 2 and {MAX_HEADER_BYTES}")
    header_end = HEADER_PREFIX_SIZE + header_length
    try:
        header = json.loads(
            datagram[HEADER_PREFIX_SIZE:header_end].decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except ProtocolError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("header is not valid UTF-8 JSON") from exc
    if not isinstance(header, dict):
        raise ProtocolError("header must be a JSON object")
    payload_size = header.get("payload_size")
    if type(payload_size) is not int or payload_size < 0 or payload_size > MAX_PAYLOAD_BYTES:
        raise ProtocolError("payload_size is invalid", packet_id=_packet_id(header))
    payload_end = header_end + payload_size
    if payload_end > DATAGRAM_SIZE:
        raise ProtocolError("payload extends beyond datagram", packet_id=_packet_id(header))
    payload = datagram[header_end:payload_end]
    if any(datagram[payload_end:]):
        raise ProtocolError("padding must contain only zero bytes", packet_id=_packet_id(header))
    _validated_header(header, payload)
    return Packet(
        v=header["v"],
        run_id=header["run_id"],
        packet_id=header["packet_id"],
        flow_id=header["flow_id"],
        flow_seq=header["flow_seq"],
        flow_birth_ns=header["flow_birth_ns"],
        send_ns=header["send_ns"],
        src_ip=header["src_ip"],
        dst_ip=header["dst_ip"],
        src_port=header["src_port"],
        dst_port=header["dst_port"],
        protocol=header["protocol"],
        category=header["category"],
        route_target=header["route_target"],
        payload=payload,
    )
