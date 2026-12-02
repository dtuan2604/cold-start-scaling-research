"""Validate that Phase 1 containers share the Docker VM monotonic clock domain."""

from __future__ import annotations

import json
import time
from urllib.request import urlopen


SERVICES = ("nf1_a", "nf2_a", "nf3_a")


def main() -> None:
    for service in SERVICES:
        start_ns = time.monotonic_ns()
        with urlopen(f"http://{service}:8081/healthz", timeout=2) as response:
            payload = json.load(response)
        end_ns = time.monotonic_ns()
        service_ns = payload["mono_ns"]
        if not start_ns <= service_ns <= end_ns:
            raise RuntimeError(
                f"{service} monotonic timestamp {service_ns} is outside probe window "
                f"[{start_ns}, {end_ns}]"
            )
        print(
            json.dumps(
                {
                    "service": service,
                    "probe_start_ns": start_ns,
                    "service_ns": service_ns,
                    "probe_end_ns": end_ns,
                    "round_trip_ns": end_ns - start_ns,
                },
                sort_keys=True,
            )
        )


if __name__ == "__main__":
    main()
