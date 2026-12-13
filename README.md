# omarchy-vanish

A kill-switch tunnel for Omarchy (Arch + Hyprland). One command installs a default-deny nftables ruleset **and** brings a
WireGuard interface up, so while the tunnel is up nothing leaves the machine except through it. Then it tries to prove
that this is true.

**Site:** https://theatre-of-sloth.tech/omarchy/vanish/ · **Threat model:** [THREAT-MODEL.md](THREAT-MODEL.md) ·
**Design notes:** [DESIGN.md](DESIGN.md) · MIT

```sh
git clone https://github.com/u83ukksjhr/omarchy-vanish && cd omarchy-vanish && sudo ./install.sh
omarchy-vanish doctor                        # tools, resolver, state
omarchy-vanish rules --config ~/wg0.conf     # read the ruleset before you trust it
sudo omarchy-vanish up --config ~/wg0.conf --harden-dns
sudo omarchy-vanish check  --config ~/wg0.conf   # cut the tunnel, prove nothing escapes
```

## The problem it solves

`wg-quick up` gives you an interface. It does not stop the rest of the machine using the old route when the tunnel drops,
does not stop IPv6 taking a different path, does not stop `systemd-resolved` sending queries to a link-scoped server, and
never tells you whether any of that is working. The kill switch is the part that protects you and the part almost nobody
installs — and the part nobody tests afterwards.

## What it protects against

| Leak | Default behaviour |
|---|---|
| IPv4 fallback when the tunnel drops | Output chain `policy drop`; only the tunnel interface and loopback get out |
| IPv6 taking the direct path | All IPv6 dropped (`--allow-ipv6` to tunnel it instead) |
| DNS to your ISP | Plain DNS dropped on UDP **and** TCP 53; resolver pinned to the tunnel |
| Hostname/query leakage on the LAN | `--harden-dns` disables LLMNR and mDNS via a resolved drop-in |
| DHCP hostname announcement | Port 68 blocked (`--allow-dhcp` is a documented trade) |
| NTP timing correlation | Port 123 blocked (`--allow-ntp` is a documented trade) |
| Silent failure | `up` rolls back and exits non-zero; `status` reports a missing kill switch; `check` proves or disproves egress |

Full reasoning, mechanisms and verification steps for each row: [THREAT-MODEL.md](THREAT-MODEL.md).

## Commands

| Command | What it does | Root |
|---|---|---|
| `rules --config X [--json]` | Print the ruleset and the DNS plan. No side effects. | no |
| `up --config X [--harden-dns]` | Lock, snapshot, apply ruleset, bring tunnel up, pin DNS. Rolls back on failure. | yes |
| `down` | Tunnel down, restore the snapshot, clear state. | yes |
| `status [--json]` | Interface, handshake, DNS, and whether the kill switch is actually installed. Exit 1 if it is not. | no |
| `check [--config X] [--json]` | Cut the tunnel, probe IPv4/IPv6/DNS, report a verdict, restore. | yes |
| `doctor [--json]` | Tools present, resolver settings, LLMNR/mDNS state. | no |
| `systemd-unit --config X [--write]` | Render (or install) a boot-persistent unit. | write: yes |

Flags that change the trade: `--allow-lan` (printers/NAS), `--allow-ipv6`, `--allow-dhcp`, `--allow-ntp`, `--no-log`.

## How it decides

`up` never applies anything it has not shown you first, and it never applies anything it cannot undo:

1. exclusive lock → 2. snapshot the live ruleset → 3. apply the generated ruleset → 4. bring the tunnel up → 5. pin DNS.

Failure at 3 or 4 restores the snapshot and exits non-zero. Failure at 5 is reported while the tunnel stays up, because
losing DNS is a degraded state and exposing traffic is not a fix for it. The ordering is asserted by tests.

## Verification

```sh
python3 test/test_vanish.py     # 29 tests, no root, no tunnel
```

Covered: config parsing and validation; default deny on all three chains; tunnel-only egress; endpoint rules from the
config (and a refusal to guess at hostnames); IPv6/LAN/DHCP/NTP flag behaviour; DNS dropped on both transports; a comment
on every accept; determinism and digest stability; the DNS pinning plan; snapshot-before-change ordering; rollback on
ruleset failure; rollback on tunnel failure; DNS failure surfaced without teardown; state cleared on `down`; probe verdict
mapping; leak-verdict logic; CLI exit codes and JSON shape.

**Not covered, and stated rather than implied:** applying rules to a live kernel, and the tunnel carrying real traffic.
Both need root and a provider.


## Tor instead of WireGuard

```sh
omarchy-vanish --engine tor rules          # read the redirect + kill-switch ruleset
sudo omarchy-vanish --engine tor up        # transparent: web and DNS go into Tor with no app configuration
sudo omarchy-vanish --engine tor up --socks-only   # nothing redirected; apps must speak SOCKS
```

The Tor engine installs a different ruleset because the allowances are different in kind: no peer endpoint to reach, just
loopback, with TCP 80/443 redirected into Tor's `TransPort` (9040) and DNS into its `DNSPort` (5353). Everything else is
dropped, IPv6 included, and non-DNS UDP is dropped outright because Tor carries TCP and DNS — UDP has no path but the
clear net.

Requirements: `tor` installed and running (`systemctl status tor`), with `TransPort 9040`, `DNSPort 5353` and
`SocksPort 9050` in `/etc/tor/torrc`. `doctor` tells you whether the daemon answers.

## proxychains

For programs that can be told about a proxy but not redesigned for one:

```sh
omarchy-vanish proxychains --write ~/.proxychains/vanish.conf   # strict chain through 127.0.0.1:9050
omarchy-vanish proxychains --exec curl -s https://check.torproject.org/
```

The generated config uses `strict_chain` (a failing hop is fatal — no silent fallback to a direct connection) and
`proxy_dns`, so name resolution goes through the proxy rather than telling your resolver which domains you visit.

What proxychains cannot do, stated because the failure modes are silent: it only covers dynamically linked programs (a
statically linked binary bypasses it completely), and it carries no UDP, so QUIC and anything UDP-based either fails or
leaks unless it is disabled in the application.

## What it is not

- Not a VPN: you supply the provider and the config. This makes your tunnel not leak; it does not make you anonymous.
- Not persistent across reboot by default — `systemd-unit` exists so that choice is explicit.
- Not a browser control: WebRTC can still reveal addresses to a page through the tunnel. That is a browser policy problem.

## Licence

MIT. Built by [Theatre of Sloth](https://theatre-of-sloth.tech); more tools at
[theatre-of-sloth.tech/omarchy/](https://theatre-of-sloth.tech/omarchy/).
