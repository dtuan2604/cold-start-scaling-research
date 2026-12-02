from __future__ import annotations

import json
import struct
import unittest

from common.protocol import (
    DATAGRAM_SIZE,
    MAX_HEADER_BYTES,
    Packet,
    ProtocolError,
    decode_packet,
    encode_packet,
)
from tests.helpers import packet


class ProtocolTests(unittest.TestCase):
    def test_round_trip_preserves_packet_and_binary_payload(self) -> None:
        original = packet(payload=b"\x00MALWARE_TEST\xff")
        encoded = encode_packet(original)
        self.assertEqual(len(encoded), DATAGRAM_SIZE)
        self.assertEqual(decode_packet(encoded), original)

    def test_route_change_is_the_only_intended_mutation(self) -> None:
        original = packet()
        changed = original.with_route("nf2_a")
        self.assertEqual(changed.route_target, "nf2_a")
        self.assertEqual(changed.payload, original.payload)
        self.assertEqual(changed.flow_identity, original.flow_identity)
        self.assertEqual(changed.packet_id, original.packet_id)

    def test_rejects_wrong_datagram_size(self) -> None:
        with self.assertRaisesRegex(ProtocolError, "exactly 512"):
            decode_packet(b"bad")

    def test_rejects_invalid_padding(self) -> None:
        encoded = bytearray(encode_packet(packet()))
        encoded[-1] = 1
        with self.assertRaisesRegex(ProtocolError, "padding"):
            decode_packet(bytes(encoded))

    def test_rejects_unknown_field(self) -> None:
        encoded = encode_packet(packet())
        header_len = struct.unpack("!H", encoded[:2])[0]
        header = json.loads(encoded[2 : 2 + header_len])
        header["unexpected"] = True
        header_bytes = json.dumps(header, separators=(",", ":"), sort_keys=True).encode()
        rebuilt = struct.pack("!H", len(header_bytes)) + header_bytes
        rebuilt += bytes(DATAGRAM_SIZE - len(rebuilt))
        with self.assertRaisesRegex(ProtocolError, "fields mismatch"):
            decode_packet(rebuilt)

    def test_rejects_invalid_values_and_oversized_content(self) -> None:
        invalid: list[Packet] = [
            packet(protocol="TCP"),
            packet(category="UNKNOWN"),
            packet(src_ip="not-an-ip"),
            packet(dst_port=0),
            packet(payload=b"x" * 129),
        ]
        for candidate in invalid:
            with self.subTest(candidate=candidate):
                with self.assertRaises(ProtocolError):
                    encode_packet(candidate)
        with self.assertRaises(ProtocolError):
            encode_packet(packet(run_id="r" * (MAX_HEADER_BYTES + 1)))


if __name__ == "__main__":
    unittest.main()
