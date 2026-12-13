#!/usr/bin/env bash
# Install omarchy-vanish to /usr/local/bin. Nothing else is touched.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run with sudo: sudo ./install.sh" >&2; exit 1; }
SRC="$(cd "$(dirname "$0")" && pwd)/omarchy_vanish.py"
[ -f "$SRC" ] || { echo "omarchy_vanish.py not found next to install.sh" >&2; exit 1; }
install -Dm755 "$SRC" /usr/local/bin/omarchy-vanish
echo "installed: /usr/local/bin/omarchy-vanish"
for bin in wg-quick nft resolvectl; do
  command -v "$bin" >/dev/null || echo "warning: $bin not found — install wireguard-tools / nftables first" >&2
done
echo "try: omarchy-vanish rules --config ~/wg0.conf"
