"""Leak probes. Each returns a verdict with the evidence, never a bare boolean."""
from __future__ import annotations

import json
import re

PROBE_TARGETS = {
    "ipv4": ["curl", "-4", "-s", "-m", "6", "-o", "/dev/null", "-w", "%{http_code}", "https://1.1.1.1"],
    "ipv6": ["curl", "-6", "-s", "-m", "6", "-o", "/dev/null", "-w", "%{http_code}", "https://[2606:4700:4700::1111]"],
    "dns": ["curl", "-s", "-m", "6", "-o", "/dev/null", "-w", "%{http_code}", "https://example.com"],
}


def verdict(name: str, rc: int, out: str, err: str = "") -> dict:
    """Map an exit status onto open/blocked/failed, and keep the raw evidence."""
    raw = (out or "").strip()
    if rc == 127:
        return {"probe": name, "state": "unavailable", "evidence": f"{err.strip()[:120]}"}
    if rc != 0 or raw in ("000", ""):
        return {"probe": name, "state": "blocked", "evidence": f"exit {rc} {raw or err.strip()[:80]}".strip()}
    return {"probe": name, "state": "open", "evidence": f"HTTP {raw}"}


def leak_verdicts(results: dict) -> dict:
    """A tunnel is only trustworthy if IPv4 is blocked while it is down and IPv6 never opens."""
    v4 = results.get("ipv4", {}).get("state")
    v6 = results.get("ipv6", {}).get("state")
    return {
        "ipv4_egress_while_down": v4,
        "ipv6_egress": v6,
        "pass": v4 == "blocked" and v6 in ("blocked", "unavailable"),
        "why": ("IPv4 escaped while the tunnel was down" if v4 == "open" else
                "IPv6 reached the internet directly" if v6 == "open" else
                "no egress path survived the cut"),
    }


def parse_resolver(text: str) -> list[str]:
    return re.findall(r"(?:Current DNS Server|DNS Servers):\s*(.+)", text or "")


def to_json(obj) -> str:
    return json.dumps(obj, indent=1, default=str)
