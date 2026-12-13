"""Engines: what actually carries the traffic. WireGuard is a tunnel you supply; Tor is one we can run locally.

The kill switch is written per engine because the allowances are different in kind: a WireGuard peer needs its endpoint
reachable, while Tor needs only the local daemon's ports — nothing else on the machine may talk to the network at all.
"""
from __future__ import annotations

from . import rules

TOR_SOCKS = 9050
TOR_TRANS = 9040          # TransPort, for the transparent redirect
TOR_DNS = 5353            # DNSPort
TOR_CONTROL = 9051


class Engine:
    name = "base"

    def ruleset(self, cfg: dict | None, **opts) -> str:      # pragma: no cover - interface
        raise NotImplementedError

    def start_cmds(self, cfg: dict | None) -> list[list[str]]:
        return []

    def stop_cmds(self, cfg: dict | None) -> list[list[str]]:
        return []

    def verify_cmds(self, cfg: dict | None) -> list[list[str]]:
        return []


class WireGuard(Engine):
    """A tunnel you already have. Their endpoint must stay reachable, or the handshake never leaves."""
    name = "wireguard"

    def ruleset(self, cfg, **opts) -> str:
        return rules.generate(cfg, block_ipv6=not opts.get("allow_ipv6", False),
                              allow_lan=opts.get("allow_lan", False),
                              allow_dhcp=opts.get("allow_dhcp", False),
                              allow_ntp=opts.get("allow_ntp", False),
                              log_drops=not opts.get("no_log", False))

    def start_cmds(self, cfg):
        return [["wg-quick", "up", cfg["path"]]] if cfg else []

    def stop_cmds(self, cfg):
        return [["wg-quick", "down", cfg["path"]]] if cfg else []

    def verify_cmds(self, cfg):
        return [["wg", "show", cfg["interface"]]] if cfg else []


class Tor(Engine):
    """The Tor daemon on this machine. No relay of your own, no exit you control — just socks, trans and DNS ports."""
    name = "tor"

    def ruleset(self, cfg=None, **opts) -> str:
        return rules.generate_tor(
            transparent=opts.get("transparent", True),
            allow_lan=opts.get("allow_lan", False),
            log_drops=not opts.get("no_log", False),
            socks=TOR_SOCKS, trans=TOR_TRANS, dns=TOR_DNS, control=TOR_CONTROL)

    def start_cmds(self, cfg):
        return [["systemctl", "start", "tor"]]

    def stop_cmds(self, cfg):
        return [["systemctl", "stop", "tor"]]

    def verify_cmds(self, cfg):
        return [["systemctl", "is-active", "tor"]]


ENGINES = {"wireguard": WireGuard, "tor": Tor}


def get(name: str) -> Engine:
    try:
        return ENGINES[name]()
    except KeyError:
        raise SystemExit(f"unknown engine '{name}' — choose one of: {', '.join(ENGINES)}")
