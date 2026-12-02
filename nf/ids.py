"""NF2 stateful signature IDS entry point."""

from __future__ import annotations

import os
import hashlib

from nf.core import IdsProcessor
from nf.runtime import NFServiceRuntime, config_from_env


def work_patterns_from_profile(profile: str) -> tuple[bytes, ...]:
    """Return deterministic non-semantic patterns for real inspection work."""

    if profile == "off":
        return ()
    prefix = "scan-"
    if not profile.startswith(prefix):
        raise ValueError("CPU_WORK_PROFILE must be off or scan-N")
    try:
        count = int(profile[len(prefix) :])
    except ValueError as exc:
        raise ValueError("CPU_WORK_PROFILE scan count must be an integer") from exc
    if count < 1 or count > 16384 or count & (count - 1):
        raise ValueError("CPU_WORK_PROFILE scan count must be a power of two from 1 to 16384")
    return tuple(
        b"SFC_WORK_" + hashlib.sha256(f"phase3-rule-{index}".encode()).hexdigest()[:24].encode()
        for index in range(count)
    )


def build_processor() -> IdsProcessor:
    next_route = os.environ.get(
        "NEXT_SERVICE_NAME", os.environ["NEXT_SERVICE"].rpartition(":")[0]
    )
    ttl_ns = int(float(os.environ.get("FLOW_IDLE_TTL_SEC", "15")) * 1_000_000_000)
    if ttl_ns <= 0:
        raise ValueError("FLOW_IDLE_TTL_SEC must be positive")
    signatures = tuple(
        item.encode("utf-8")
        for item in os.environ.get("SIGNATURE_SET", "MALWARE_TEST").split(";")
        if item
    )
    return IdsProcessor(
        next_route=next_route,
        ttl_ns=ttl_ns,
        signatures=signatures,
        alert_threshold=int(os.environ.get("ALERT_THRESHOLD", "5")),
        work_patterns=work_patterns_from_profile(os.environ.get("CPU_WORK_PROFILE", "off")),
    )


def main() -> None:
    NFServiceRuntime(config_from_env("ids"), build_processor()).serve()


if __name__ == "__main__":
    main()
