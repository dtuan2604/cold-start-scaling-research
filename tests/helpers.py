from __future__ import annotations

from dataclasses import replace

from common.protocol import Packet, SCHEMA_VERSION


def packet(**changes: object) -> Packet:
    base = Packet(
        v=SCHEMA_VERSION,
        run_id="test-run",
        packet_id=1,
        flow_id="flow-1",
        flow_seq=0,
        flow_birth_ns=1_000,
        send_ns=1_100,
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        src_port=12345,
        dst_port=80,
        protocol="UDP",
        category="NORMAL",
        route_target="nf1_a",
        payload=b"normal payload",
    )
    return replace(base, **changes)
