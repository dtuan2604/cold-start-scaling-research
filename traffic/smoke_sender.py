"""Deterministic packet construction and sending for the Phase 1 smoke test."""

from __future__ import annotations

import socket
import time
import zlib

from common.protocol import Packet, SCHEMA_VERSION, encode_packet


def make_packet(
    *,
    packet_id: int,
    flow_id: str,
    flow_seq: int,
    category: str,
    payload: bytes,
    dst_port: int = 80,
    src_ip: str = "192.0.2.10",
    flow_birth_ns: int | None = None,
    run_id: str = "phase1-smoke",
) -> Packet:
    now = time.monotonic_ns()
    return Packet(
        v=SCHEMA_VERSION,
        run_id=run_id,
        packet_id=packet_id,
        flow_id=flow_id,
        flow_seq=flow_seq,
        flow_birth_ns=now if flow_birth_ns is None else flow_birth_ns,
        send_ns=now,
        src_ip=src_ip,
        dst_ip="198.51.100.20",
        src_port=10000 + (zlib.crc32(flow_id.encode("utf-8")) % 1000),
        dst_port=dst_port,
        protocol="UDP",
        category=category,
        route_target="nf1_a",
        payload=payload,
    )


def send_packets(packets: list[Packet], host: str = "127.0.0.1", port: int = 19000) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for packet in packets:
            sock.sendto(encode_packet(packet), (host, port))
