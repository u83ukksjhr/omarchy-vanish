"""Command line for omarchy-vanish 2.0 — read-only by default, explicit about every side effect."""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

from . import __version__, dns, probe, rules, state
from .config import ConfigError, parse


def _print_rules(args) -> int:
    cfg = parse(pathlib.Path(args.config))
    rs = rules.generate(cfg, block_ipv6=not args.allow_ipv6, allow_lan=args.allow_lan,
                        allow_dhcp=args.allow_dhcp, allow_ntp=args.allow_ntp, log_drops=not args.no_log)
    if args.json:
        print(json.dumps({"config": cfg, "ruleset": rs, "digest": rules.digest(rs),
                          "dns_plan": [" ".join(c) for c in dns.pin_plan(cfg)],
                          "hardening": dns.hardening_plan(apply=False)}, indent=1))
    else:
        print(rs)
        print("# dns plan")
        for c in dns.pin_plan(cfg) or [["#", "no DNS= line: queries will keep using the old link"]]:
            print("#   " + " ".join(c))
    return 0


def _up(args) -> int:
    run = state.Runner()
    cfg = parse(pathlib.Path(args.config))
    with state.Lock():
        st = state.read_state()
        rs = rules.generate(cfg, block_ipv6=not args.allow_ipv6, allow_lan=args.allow_lan,
                            allow_dhcp=args.allow_dhcp, allow_ntp=args.allow_ntp, log_drops=not args.no_log)
        if st.get("active") and st.get("interface") == cfg["interface"]:
            print(f"already up on {cfg['interface']} — nothing to do (down first to reconfigure)")
            return 0
        res = state.apply(rs, cfg, run, dns_cmds=dns.pin_plan(cfg))
        if not res["ok"]:
            print(f"FAILED at {res['stage']}: {res['error']}", file=sys.stderr)
            if res.get("rollback"):
                print(f"rollback: {res['rollback']}", file=sys.stderr)
            return 1
        if args.harden_dns:
            h = dns.hardening_plan(apply=True)
            pathlib.Path(h["path"]).parent.mkdir(parents=True, exist_ok=True)
            pathlib.Path(h["path"]).write_text(h["body"])
            run(["systemctl", "restart", "systemd-resolved"])
            print(f"link-local name resolution disabled: {h['path']}")
        print(f"tunnel {cfg['interface']} up · kill switch installed · digest {rules.digest(rs)}")
        for e in res["dns_errors"]:
            print(f"  dns warning: {e}", file=sys.stderr)
        return 0


def _down(args) -> int:
    run = state.Runner()
    with state.Lock():
        res = state.teardown(run, args.interface)
    print(f"interface {res['interface'] or '(unknown)'}: {'down' if res['wg_down_ok'] else 'was not up'}")
    print(res["restore"])
    return 0


def _status(args) -> int:
    run = state.Runner()
    st = state.read_state()
    iface = args.interface or st.get("interface") or "wg0"
    out = {"version": __version__, "interface": iface, "active": bool(st.get("active")),
           "killswitch": False, "handshake": None, "dns": {}, "link": False}
    link = run(["ip", "-j", "link", "show", iface])
    out["link"] = link.returncode == 0 and iface in (link.stdout or "")
    wg = run(["wg", "show", iface])
    if wg.returncode == 0:
        for line in wg.stdout.splitlines():
            if "latest handshake" in line:
                out["handshake"] = line.split(":", 1)[1].strip()
    tbl = run(["nft", "-j", "list", "table", "inet", "vanish"])
    out["killswitch"] = tbl.returncode == 0 and "drop" in (tbl.stdout or "")
    res = run(["resolvectl", "status"])
    out["dns"] = dns.current(res.stdout or "")
    if args.json:
        print(json.dumps(out, indent=1))
    else:
        print(f"interface : {iface} ({'up' if out['link'] else 'down'})")
        print(f"handshake : {out['handshake'] or 'n/a'}")
        print(f"killswitch: {'installed' if out['killswitch'] else 'NOT INSTALLED — traffic is unprotected'}")
        d = out["dns"]
        print(f"dns       : {', '.join(d.get('global_dns') or []) or 'unknown'}"
              f" | llmnr {d.get('llmnr')} | mdns {d.get('mdns')}")
    return 0 if out["killswitch"] else 1


def _check(args) -> int:
    run = state.Runner()
    st = state.read_state()
    iface = args.interface or st.get("interface") or "wg0"
    cfg_path = args.config or st.get("config")
    before = {k: probe.verdict(k, run(cmd).returncode, run(cmd).stdout) for k, cmd in probe.PROBE_TARGETS.items()}
    if args.dry_run:
        print(json.dumps({"dry_run": True, "before": before}, indent=1))
        return 0
    run(["wg-quick", "down", iface])
    after = {k: probe.verdict(k, run(cmd).returncode, run(cmd).stdout) for k, cmd in probe.PROBE_TARGETS.items()}
    if cfg_path and pathlib.Path(cfg_path).expanduser().exists():
        run(["wg-quick", "up", str(pathlib.Path(cfg_path).expanduser())])
    v = probe.leak_verdicts(after)
    result = {"interface": iface, "before": before, "after_cut": after, "verdict": v}
    print(json.dumps(result, indent=1) if args.json else
          f"before: {before['ipv4']['state']}/{before['ipv6']['state']}  "
          f"after cut: {after['ipv4']['state']}/{after['ipv6']['state']}\n"
          f"{'PASS' if v['pass'] else 'FAIL'}: {v['why']}")
    return 0 if v["pass"] else 1


def _doctor(args) -> int:
    run = state.Runner()
    checks = []
    for tool in ("nft", "wg-quick", "wg", "resolvectl"):
        r = run([tool, "--version"])
        checks.append({"check": f"{tool} present", "ok": r.returncode != 127,
                       "detail": (r.stdout or r.stderr or "").splitlines()[0][:80] if (r.stdout or r.stderr) else ""})
    st = state.read_state()
    checks.append({"check": "state file", "ok": bool(st), "detail": json.dumps(st)[:120]})
    res = run(["resolvectl", "status"])
    d = dns.current(res.stdout or "")
    checks.append({"check": "LLMNR disabled", "ok": (d.get("llmnr") or "").lower().startswith("no"),
                   "detail": str(d.get("llmnr"))})
    checks.append({"check": "mDNS disabled", "ok": (d.get("mdns") or "").lower().startswith("no"),
                   "detail": str(d.get("mdns"))})
    bad = [c for c in checks if not c["ok"]]
    if args.json:
        print(json.dumps(checks, indent=1))
    else:
        for c in checks:
            print(f"  [{'ok' if c['ok'] else '!!'}] {c['check']}: {c['detail']}")
        print(f"\n{len(bad)} problem(s)" if bad else "\nno problems found")
    return 1 if bad else 0


def _unit(args) -> int:
    cfg = pathlib.Path(args.config).expanduser()
    unit = f"""[Unit]
Description=omarchy-vanish kill-switch tunnel ({cfg.stem})
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/omarchy-vanish up --config {cfg}
ExecStop=/usr/local/bin/omarchy-vanish down
TimeoutStartSec=120

[Install]
WantedBy=multi-user.target
"""
    if args.write:
        p = pathlib.Path(f"/etc/systemd/system/omarchy-vanish-{cfg.stem}.service")
        p.write_text(unit)
        print(f"written {p}\nnow: systemctl daemon-reload && systemctl enable --now {p.name}")
    else:
        print(unit)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="omarchy-vanish", description="kill-switch tunnel for Omarchy/Hyprland")
    ap.add_argument("--version", action="version", version=f"omarchy-vanish {__version__}")
    ap.add_argument("--interface", help="tunnel interface (default: from state, else wg0)")
    sub = ap.add_subparsers(dest="cmd")

    r = sub.add_parser("rules", help="print the ruleset (no root, no side effects)")
    r.add_argument("--config", required=True)
    for flag in ("--allow-ipv6", "--allow-lan", "--allow-dhcp", "--allow-ntp", "--no-log", "--json"):
        r.add_argument(flag, action="store_true")
    r.set_defaults(func=_print_rules)

    u = sub.add_parser("up", help="install the kill switch and bring the tunnel up")
    u.add_argument("--config", required=True)
    for flag in ("--allow-ipv6", "--allow-lan", "--allow-dhcp", "--allow-ntp", "--no-log"):
        u.add_argument(flag, action="store_true")
    u.add_argument("--harden-dns", action="store_true", help="also disable LLMNR/mDNS via a resolved drop-in")
    u.set_defaults(func=_up)

    d = sub.add_parser("down", help="bring the tunnel down and restore the previous ruleset")
    d.set_defaults(func=_down)

    s = sub.add_parser("status", help="state, handshake, DNS and kill-switch presence")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=_status)

    c = sub.add_parser("check", help="cut the tunnel and prove nothing escapes")
    c.add_argument("--config")
    c.add_argument("--json", action="store_true")
    c.add_argument("--dry-run", action="store_true")
    c.set_defaults(func=_check)

    doc = sub.add_parser("doctor", help="dependency, resolver and state checks")
    doc.add_argument("--json", action="store_true")
    doc.set_defaults(func=_doctor)

    unit = sub.add_parser("systemd-unit", help="print (or write) a boot-persistent unit")
    unit.add_argument("--config", required=True)
    unit.add_argument("--write", action="store_true")
    unit.set_defaults(func=_unit)

    args = ap.parse_args(argv)
    if not getattr(args, "func", None):
        ap.print_help()
        return 2
    try:
        return args.func(args)
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2
