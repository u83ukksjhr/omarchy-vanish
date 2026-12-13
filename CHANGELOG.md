# Changelog

## 1.0.0 — 2026-12-13
- First release: nftables kill switch generated from a WireGuard config, DNS pinning, IPv6 and LAN flags.
- `rules` prints the ruleset without root; `up` applies it and brings the tunnel up; `down` restores a snapshot.
- `status` degrades gracefully when `wg`/`nft` are missing instead of crashing.
- `check` cuts the tunnel and proves whether egress actually stops.
- 14 tests, no root required.
