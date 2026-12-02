"""NF1 stateful UDP firewall entry point."""

from __future__ import annotations

import os

from nf.core import FirewallProcessor
from nf.runtime import NFServiceRuntime, config_from_env


def build_processor() -> FirewallProcessor:
    next_route = os.environ.get(
        "NEXT_SERVICE_NAME", os.environ["NEXT_SERVICE"].rpartition(":")[0]
    )
    ttl_ns = int(float(os.environ.get("FLOW_IDLE_TTL_SEC", "15")) * 1_000_000_000)
    if ttl_ns <= 0:
        raise ValueError("FLOW_IDLE_TTL_SEC must be positive")
    denied_sources = frozenset(
        item.strip() for item in os.environ.get("DENY_SOURCE_IPS", "").split(",") if item.strip()
    )
    denied_ports = frozenset(
        int(item.strip())
        for item in os.environ.get("DENY_DST_PORTS", "23").split(",")
        if item.strip()
    )
    if any(port < 1 or port > 65535 for port in denied_ports):
        raise ValueError("DENY_DST_PORTS values must be between 1 and 65535")
    return FirewallProcessor(
        next_route=next_route,
        ttl_ns=ttl_ns,
        denied_sources=denied_sources,
        denied_ports=denied_ports,
    )


def main() -> None:
    NFServiceRuntime(config_from_env("firewall"), build_processor()).serve()


if __name__ == "__main__":
    main()
