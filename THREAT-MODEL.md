# Threat model

Who this is for: someone on an Omarchy desktop who uses a WireGuard tunnel because they do not want their ISP — or a
network they do not control — to see where they connect, and who has noticed that "the tunnel is up" is not the same as
"nothing leaks".

This document states what is in scope, what is not, and what `omarchy-vanish` does about each leak class. It is written to
be falsifiable: every row names the mechanism and how the tool closes it, so you can check the claim in `nft list ruleset`.

## Adversaries in scope

1. **The access network.** Your ISP, a hotel, a conference, a landlord's shared line. Sees destination IPs, DNS queries,
   packet sizes and timing. Cannot break TLS.
2. **A passive observer on the local link.** Sees ARP, DHCP, mDNS/LLMNR broadcasts, NTP requests, and your hostname.
3. **A correlation observer.** Does not break crypto; joins timestamps and traffic shapes from two points. Defeated by
   removing *all* out-of-tunnel paths, not by encrypting one of them.

## Adversaries out of scope

- An adversary who controls the machine (root malware), the kernel, or the browser's own WebRTC stack.
- A global active attacker who blocks or interferes with WireGuard itself.
- Anyone who can compel your VPN provider to log. `omarchy-vanish` says nothing about your provider's logging policy —
  that is a purchasing decision, not a configuration one.

## Leak classes, and what this does about each

| Leak | Mechanism | What `omarchy-vanish` does | How to verify |
|---|---|---|---|
| **IPv4 fallback** | Tunnel drops or reconnects; the default route returns to the physical interface and traffic resumes in the clear. | `policy drop` on the output chain; only `oifname <tunnel>` and loopback are accepted. | `nft list chain inet vanish output` — the policy line is `drop`, not `accept`. |
| **IPv6 leak** | Only IPv4 is routed into the tunnel; the host keeps a global IPv6 address and takes the direct path. Classic on dual-stack ISPs and on hosts where the tunnel config carries no IPv6 address. | All IPv6 is dropped by default (`meta nfproto ipv6 drop`), with the reason in a comment. `--allow-ipv6` is opt-in for providers that genuinely carry v6 inside the tunnel. | `curl -6 https://[2606:4700:4700::1111]` must fail. `check` does this automatically. |
| **DNS leak** | Resolver stays pinned to the physical link, or `systemd-resolved` keeps a link-scoped server, so queries go to the ISP even though traffic does not. | Plain DNS dropped on **both** UDP and TCP 53; `resolvectl dns/domain/default-route` pins the tunnel resolver and flushes the cache. | `resolvectl status` shows the tunnel interface's DNS as default route; `dig` via the physical link fails. |
| **Link-local name resolution** | LLMNR and mDNS answer and broadcast your hostname and query patterns to every device on the link — no tunnel involved. | `--harden-dns` writes a `resolved.conf.d` drop-in with `LLMNR=no` and `MulticastDNS=no`. | `resolvectl status` shows `LLMNR setting: no` and `MulticastDNS setting: no`. `doctor` asserts both. |
| **DHCP hostname announcement** | A DHCP renewal hands your hostname to the local network, and the renewal itself is an out-of-tunnel packet. | DHCP is **blocked** by default (port 68). `--allow-dhcp` exists, and the comment on the rule says why it is a trade. | Absence of a `udp dport 68 accept` line in the ruleset. |
| **NTP timing correlation** | NTP requests leave outside the tunnel and give an observer a stable timing fingerprint to correlate against tunnel traffic. | NTP blocked by default (port 123). `--allow-ntp` is available, commented as a trade. | Absence of a `udp dport 123 accept` line. |
| **Pre-tunnel handshake** | The WireGuard handshake itself must leave before the tunnel exists, so a naive default-deny ruleset breaks the VPN. | The peer `Endpoint` from your config is allowed by exact IP and port — and only that. | The generated `ip daddr <endpoint> udp dport <port> accept` line, derived from your config. |
| **Silent failure** | You believe you are protected; a rule failed to apply; nothing tells you. | `up` rolls back and exits non-zero if the ruleset or the tunnel fails. `status` reports whether the kill switch is actually installed. `check` cuts the tunnel and proves egress stops. | `omarchy-vanish status` (exit 1 when the kill switch is missing) and `omarchy-vanish check`. |


## Tor engine: what changes

Running `--engine tor` swaps the transport, not the guarantee. The kill switch still defaults to deny, but the allowed set
is different: loopback only, with web and DNS redirected into the local daemon.

| Question | Answer |
|---|---|
| Who sees my destinations? | Your exit relay sees the plaintext of unencrypted traffic and the destination; your ISP sees only that you speak to a Tor guard. |
| Who logs? | Tor has no account and no provider to subpoena for your identity, but guard and exit relays keep varying amounts of data, and traffic correlation by a global observer remains a real attack on Tor specifically. |
| What does the kill switch add over Tor alone? | Tor alone does not stop an application making a direct connection when it fails to find a proxy, and does not stop UDP. The ruleset removes both paths. |
| What leaks in transparent mode? | Nothing TCP or DNS leaves the machine un-redirected, but the redirect happens at the packet level — a program using raw sockets or a statically linked binary that ignores the redirect still cannot leave, because only loopback is accepted. |
| What about proxychains? | It is a library preload, not a firewall. A statically linked binary bypasses it entirely, it carries no UDP, and it inherits the application's own resolver behaviour unless `proxy_dns` is set. The generated config sets it. |

Tor is not a substitute for the WireGuard mode when you need a specific exit location, and WireGuard is not a substitute
for Tor when the threat is the provider rather than the network. Pick the one that matches your adversary — the tool will
enforce either without leaking.

## Known limits, stated rather than implied

- **WebRTC can reveal local and public addresses to a web page** regardless of tunnel or firewall, because it is the
  browser opening sockets on your behalf through the tunnel. That is a browser-policy problem; blocking UDP in the browser
  is the fix, not a firewall rule.
- **A hostname in `Endpoint =` cannot be turned into an nftables rule.** The generator says so in a comment and refuses to
  guess; pin the IP in the config.
- **The kill switch lives in the kernel.** A reboot clears it. `systemd-unit --write` exists so you can make that a
  deliberate choice rather than a surprise.
- **No test here applies rules to a live kernel.** The suite asserts generated text, command ordering, rollback and
  detection logic. Applying to a real kernel and carrying real traffic requires root and a provider; this repository
  claims nothing about that.

## Sources used when writing this

- VPN Labs, *IPv6 and WebRTC: the overlooked VPN leak paths* — https://vpn.com.de/research/ipv6-and-webrtc-leak-paths
- VPN Labs, *VPN Leak Testing Methodology* (definition of a leak as any packet leaving the physical interface) —
  https://vpn.com.de/methodology/leak-testing
- Capyrate, *VPN kill switch: how it works, where it fails, how to test* — https://capyrate.com/wiki/kill-switch
- freedesktop.org, *resolved.conf* (LLMNR/MulticastDNS/DNSOverTLS semantics) —
  https://www.freedesktop.org/software/systemd/man/latest/resolved.conf.html
- Arch Wiki, *systemd-resolved* (mDNS/LLMNR responder behaviour) — https://wiki.archlinux.org/title/Systemd-resolved
- PulseVPN, *WireGuard kill switch, iptables and nftables* — https://pulsevpn.dev/blog/wireguard-kill-switch
