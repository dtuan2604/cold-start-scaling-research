"""CLI for deterministic Phase 3 trace generation."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from traffic.trace import TraceConfig, generate_trace, write_trace


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True, type=Path, help="JSONL trace path")
    parser.add_argument("--manifest", type=Path, help="defaults beside the trace")
    parser.add_argument("--seed", required=True, type=int)
    parser.add_argument("--normal-rate", required=True, type=float, help="new flows/s")
    parser.add_argument("--overload-rate", required=True, type=float, help="new flows/s")
    parser.add_argument("--burst-duration", required=True, type=float)
    parser.add_argument("--normal-duration", type=float, default=20.0)
    parser.add_argument("--recovery-duration", type=float, default=20.0)
    parser.add_argument("--packets-per-flow", type=int, default=20)
    parser.add_argument("--packet-interval-ms", type=float, default=100.0)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    manifest_path = args.manifest or args.output.with_suffix(".manifest.json")
    config = TraceConfig(
        seed=args.seed,
        normal_rate=args.normal_rate,
        overload_rate=args.overload_rate,
        burst_duration_s=args.burst_duration,
        normal_duration_s=args.normal_duration,
        recovery_duration_s=args.recovery_duration,
        packets_per_flow=args.packets_per_flow,
        packet_interval_ms=args.packet_interval_ms,
    )
    packets, manifest = generate_trace(config)
    result = write_trace(args.output, manifest_path, packets, manifest)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
