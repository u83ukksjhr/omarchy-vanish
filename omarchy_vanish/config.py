"""Parse a wg-quick config into the facts the kill switch actually needs."""
from __future__ import annotations

import ipaddress
import pathlib


class ConfigError(ValueError):
    pass


def _split(v: str) -> list[str]:
    return [x.strip() for x in v.split(",") if x.strip()]


def parse(path: pathlib.Path) -> dict:
    path = pathlib.Path(path).expanduser()
    if not path.is_file():
        raise ConfigError(f"{path} does not exist")
    text = path.read_text()
    cfg = {"path": str(path), "interface": path.stem, "address": [], "dns": [], "allowed_ips": [],
           "endpoints": [], "listen_port": None, "mtu": None, "fwmark": None, "table": None,
           "private_key_present": False, "preshared_present": False}
    section = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line.strip("[]").lower()
            continue
        if "=" not in line:
            continue
        k, v = [x.strip() for x in line.split("=", 1)]
        kl = k.lower()
        if section == "interface":
            if kl == "address":
                cfg["address"] += _split(v)
            elif kl == "dns":
                cfg["dns"] += _split(v)
            elif kl == "listenport":
                cfg["listen_port"] = int(v)
            elif kl == "mtu":
                cfg["mtu"] = int(v)
            elif kl == "fwmark":
                cfg["fwmark"] = v
            elif kl == "table":
                cfg["table"] = v
            elif kl == "privatekey":
                cfg["private_key_present"] = bool(v)
        elif section == "peer":
            if kl == "allowedips":
                cfg["allowed_ips"] += _split(v)
            elif kl == "endpoint":
                cfg["endpoints"].append(v)
            elif kl == "presharedkey":
                cfg["preshared_present"] = bool(v)

    if not cfg["private_key_present"]:
        raise ConfigError("no PrivateKey in [Interface] — wg-quick cannot bring this up")
    for a in cfg["address"]:
        try:
            ipaddress.ip_interface(a)
        except ValueError as exc:
            raise ConfigError(f"bad Address {a!r}: {exc}") from exc
    return cfg


def has_ipv6(cfg: dict) -> bool:
    return any(":" in a for a in cfg["address"])
