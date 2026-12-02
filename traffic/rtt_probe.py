"""Measure a round trip over both shaped gateway egress paths."""

from dataclasses import replace
import json
import os
import socket
import sys
import time

from common.protocol import DATAGRAM_SIZE, Packet, SCHEMA_VERSION, decode_packet, encode_packet


def echo() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", 19000))
        sock.settimeout(30)
        gateway = (socket.gethostbyname("link_gateway"), 9001)
        with open("/tmp/sfc-rtt-ready", "x"):
            pass
        for _ in range(21):
            wire, _source = sock.recvfrom(DATAGRAM_SIZE)
            packet = decode_packet(wire)
            if packet.route_target != "rtt_echo":
                raise RuntimeError("probe reached the wrong endpoint")
            sock.sendto(encode_packet(packet.with_route("rtt_source")), gateway)


def measure() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", 19000))
        sock.settimeout(2)
        gateway = (socket.gethostbyname("link_gateway"), 9000)
        base = Packet(
            SCHEMA_VERSION, os.environ["RUN_ID"], 9_500_000, "__rtt__", 0,
            0, 0, "192.0.2.2", "198.51.100.20", 19000, 19000, "UDP",
            "NORMAL", "rtt_echo", b"rtt-probe",
        )
        samples = []
        for index in range(21):
            packet = replace(base, packet_id=base.packet_id + index, flow_seq=index)
            wire = encode_packet(packet)
            started = time.monotonic_ns()
            sock.sendto(wire, gateway)
            reply, _source = sock.recvfrom(DATAGRAM_SIZE)
            finished = time.monotonic_ns()
            if decode_packet(reply) != packet.with_route("rtt_source"):
                raise RuntimeError("probe reply does not match request")
            if index:
                samples.append(finished - started)
            time.sleep(0.025)
    print(json.dumps(samples))


if __name__ == "__main__":
    {"echo": echo, "measure": measure}[sys.argv[1]]()
