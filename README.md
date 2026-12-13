# omarchy-vanish

A kill-switch tunnel for Omarchy (Arch + Hyprland): one command puts a WireGuard interface up **and** installs an
nftables kill switch, so while the tunnel is up nothing leaves the machine except through it — no IPv4 fallback when the
tunnel drops, no IPv6 leak, no plain DNS to your ISP.

`wg-quick up` gives you an interface. It does not stop the rest of the machine using the old route, does not stop IPv6,
does not stop systemd-resolved leaking queries to a link-scoped server, and never tells you whether any of that worked.
The kill switch is the part that protects you, and it is the part almost nobody installs.

Site: **https://theatre-of-sloth.tech/omarchy/vanish/**

## Install

```sh
git clone https://github.com/u83ukksjhr/omarchy-vanish
cd omarchy-vanish
sudo ./install.sh          # copies to /usr/local/bin/omarchy-vanish
```

Requirements: `wireguard-tools`, `nftables`, `systemd-resolved` (all standard on Omarchy). No Python packages — standard
library only, so it survives a `pacman -Syu` without a virtualenv.

## Use

```sh
omarchy-vanish rules  --config ~/wg0.conf     # print the kill switch, read it before you trust it
sudo omarchy-vanish up --config ~/wg0.conf    # install the kill switch, bring the tunnel up, pin DNS
omarchy-vanish status                         # interface, handshake, DNS, is the kill switch there
sudo omarchy-vanish check --config ~/wg0.conf  # cut the tunnel and prove nothing escapes, then restore
sudo omarchy-vanish down                      # remove the kill switch, restore the previous ruleset
```

Flags that matter:

- `--allow-lan` keeps your local network reachable (printers, NAS). Off by default: a LAN is a place where traffic
  becomes visible again.
- `--allow-ipv6` lets IPv6 through the tunnel instead of dropping it. Only correct if your provider actually carries IPv6
  inside the tunnel; otherwise you have a leak with a friendly name.

## What the ruleset does

Generated from your config, printed before it is applied, and deterministic — the same config always produces the same
text, so a diff means a real change:

- `policy drop` on **output, input and forward** — default deny, three chains.
- Accepts only: loopback, the tunnel interface, replies to traffic that already left through the tunnel, and the
  handshake to your peer's endpoint (IP and port parsed from `Endpoint =`).
- Drops all IPv6 by default, with the comment naming why: an IPv6 default route is the classic leak when only IPv4 is
  tunnelled.
- Drops UDP **and TCP** port 53, so nothing can quietly resolve DNS outside the tunnel.
- Every `accept` carries a comment saying why it exists. A rule you cannot justify is a rule you should not have.

`up` also runs `resolvectl` to pin the tunnel's resolver and set the default route, because a pinned tunnel with a leaking
resolver is a tunnel with a hole in it.

## What it does not do

- **It is not a VPN.** You supply the WireGuard config and the provider. This wraps your tunnel in a kill switch; it does
  not create anonymity by itself.
- **It cannot test a tunnel it did not bring up.** `check` cuts the interface and probes `1.1.1.1`; if your network has any
  other path out that the rules do not cover, `check` will report the failure rather than hide it — which is the point.
- **IPv6 is dropped, not tunnelled, unless you say otherwise.** That is deliberate: a broken IPv6 path is worse than none.
- **It will not survive a reboot by itself.** The kill switch lives in the running kernel. If you want it at boot, wire
  `omarchy-vanish up` into a systemd unit; leaving it out means a reboot gives you a normal network, which is a decision
  worth making explicitly.

## Testing

14 tests, no root and no tunnel required — the ruleset is generated as text and asserted on:

```sh
python3 test/test_vanish.py
```

They cover: default-deny on all three chains, tunnel-only egress, handshake allowance parsed from the endpoint, plain DNS
dropped on both transports, IPv6 and LAN behaviour under their flags, comment coverage on every accept, determinism, the
DNS pinning plan, refusal when the config has no `PrivateKey`, and a status command that degrades instead of crashing when
`wg` or `nft` are missing.

What is **not** covered by tests, and is stated plainly: applying the rules to a live kernel, and the tunnel actually
carrying traffic. Those need a real provider and root; the repository claims nothing about them.

## Licence

MIT. See LICENSE.

---

Built and maintained by [Theatre of Sloth](https://theatre-of-sloth.tech) — a small studio that publishes what it learns.
Other tools: [theatre-of-sloth.tech/omarchy/](https://theatre-of-sloth.tech/omarchy/).
