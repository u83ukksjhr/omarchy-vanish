"""DNS is the cheapest thing to leak, so it gets its own module and its own verification."""
from __future__ import annotations

import pathlib

DROPIN = pathlib.Path("/etc/systemd/resolved.conf.d/90-vanish.conf")
DROPIN_BODY = """# written by omarchy-vanish
[Resolve]
# LLMNR and mDNS answer queries for your hostname on the local link, in the clear, to anyone listening.
LLMNR=no
MulticastDNS=no
DNSSEC=allow-downgrade
DNSOverTLS=opportunistic
Cache=yes
"""


def pin_plan(cfg: dict) -> list[list[str]]:
    """Commands that point the resolver at the tunnel and make it the default route."""
    if not cfg.get("dns"):
        return []
    iface = cfg["interface"]
    cmds = [["resolvectl", "dns", iface] + list(cfg["dns"]),
            ["resolvectl", "domain", iface, "~."],
            ["resolvectl", "default-route", iface, "yes"],
            ["resolvectl", "flush-caches"]]
    return cmds


def hardening_plan(apply: bool) -> dict:
    """Turn off link-local name resolution, which leaks your hostname and query patterns to the LAN."""
    return {"path": str(DROPIN), "body": DROPIN_BODY, "apply": apply,
            "reason": "LLMNR and mDNS broadcast your hostname and lookups to every device on the link"}


def current(resolvectl_output: str) -> dict:
    """Read the resolver's own report rather than /etc/resolv.conf, which systemd-resolved rewrites."""
    out = {"global_dns": [], "link_dns": [], "llmnr": None, "mdns": None, "dns_over_tls": None}
    for line in resolvectl_output.splitlines():
        s = line.strip()
        if s.startswith("Current DNS Server:") or s.startswith("DNS Servers:"):
            out["global_dns"] += s.split(":", 1)[1].split()
        elif s.startswith("LLMNR setting:"):
            out["llmnr"] = s.split(":", 1)[1].strip()
        elif s.startswith("MulticastDNS setting:"):
            out["mdns"] = s.split(":", 1)[1].strip()
        elif s.startswith("DNSOverTLS setting:"):
            out["dns_over_tls"] = s.split(":", 1)[1].strip()
    return out
