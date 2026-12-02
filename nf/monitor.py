"""NF3 stateful traffic-monitor entry point."""

from __future__ import annotations

import os

from nf.core import MonitorProcessor
from nf.runtime import NFServiceRuntime, config_from_env


def build_processor() -> MonitorProcessor:
    next_route = os.environ.get(
        "NEXT_SERVICE_NAME", os.environ["NEXT_SERVICE"].rpartition(":")[0]
    )
    ttl_ns = int(float(os.environ.get("FLOW_IDLE_TTL_SEC", "15")) * 1_000_000_000)
    if ttl_ns <= 0:
        raise ValueError("FLOW_IDLE_TTL_SEC must be positive")
    return MonitorProcessor(next_route=next_route, ttl_ns=ttl_ns)


def main() -> None:
    NFServiceRuntime(config_from_env("monitor"), build_processor()).serve()


if __name__ == "__main__":
    main()
