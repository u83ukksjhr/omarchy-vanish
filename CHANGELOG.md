# Changelog

## 2.0.0 — 2026-12-13

A rewrite that answers "how do you know it works?" rather than only "does it block traffic?".

**Added**
- `check` — cuts the tunnel and proves whether egress actually stops, per address family, with a verdict and evidence.
- `doctor` — dependency, resolver and state checks, including whether LLMNR/mDNS are still leaking your hostname.
- `systemd-unit [--write]` — boot persistence as an explicit choice, since the kill switch lives in the kernel.
- `--harden-dns` — writes a `resolved.conf.d` drop-in disabling LLMNR and mDNS.
- `--allow-dhcp` and `--allow-ntp` — both blocked by default, both commented as trades in the ruleset.
- IPv6 endpoint rules, MTU/fwmark/table parsing, PresharedKey detection.
- THREAT-MODEL.md (leak classes, mechanisms, verification) and DESIGN.md (ordering guarantees, determinism).
- 29 tests, still no root required.

**Changed**
- Ruleset is a single `inet` table with three default-deny chains and rate-limited drop logging; every accept carries a
  comment explaining why it exists.
- `up` takes an exclusive lock, snapshots before changing anything, and rolls back on ruleset or tunnel failure.
- A failed DNS pin is reported but no longer tears down a working tunnel.
- Packaged as `omarchy_vanish/` with a launcher, instead of one 400-line file.

## 1.0.0 — 2026-12-13
- First release: generated nftables kill switch, DNS pinning, IPv6 and LAN flags, `rules`/`up`/`down`/`status`.
- 14 tests.
