#!/usr/bin/env bash
# Install omarchy-vanish: package to /usr/local/lib, launcher to /usr/local/bin. Nothing else is touched.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run with sudo: sudo ./install.sh" >&2; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
[ -d "$HERE/omarchy_vanish" ] || { echo "omarchy_vanish/ not found next to install.sh" >&2; exit 1; }

LIB=/usr/local/lib/omarchy-vanish
rm -rf "$LIB"; install -d -m 755 "$LIB"
cp -r "$HERE/omarchy_vanish" "$LIB/"
chmod -R a+rX "$LIB"

install -Dm755 /dev/stdin /usr/local/bin/omarchy-vanish <<'LAUNCHER'
#!/usr/bin/env python3
import sys
sys.path.insert(0, "/usr/local/lib/omarchy-vanish")
from omarchy_vanish.cli import main
sys.exit(main())
LAUNCHER

echo "installed: /usr/local/bin/omarchy-vanish"
for bin in wg-quick wg nft resolvectl; do
  command -v "$bin" >/dev/null || echo "warning: $bin not found — install wireguard-tools / nftables first" >&2
done
echo "verify first, then apply:"
echo "  omarchy-vanish doctor"
echo "  omarchy-vanish rules --config ~/wg0.conf"
