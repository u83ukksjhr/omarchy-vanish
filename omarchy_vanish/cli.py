"""Command line for omarchy-vanish — read-only by default, explicit about every side effect.

Two engines: `wireguard` (a tunnel you supply) and `tor` (the local daemon, with optional transparent redirection).
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

from . import __version__, dns, engines, probe, proxychains, rules, state
from .config import ConfigError, parse


def _opts(args) -> dict:
    return {"allow_ipv6": getattr(args, "allow_ipv6", False), "allow_lan": getattr(args, "allow_lan", False),
            "allow_dhcp": getattr(args, "allow_dhcp", False), "allow_ntp": getattr(args, "allow_ntp", False),
            "no_log": getattr(args, "no_log", False), "transparent": not getattr(args, "socks_only", False)}


def _ruleset(args):
    engine = engines.get(args.engine)
    cfg = None
    if args.engine == "wireguard":
        if not getattr(args, "config", None):
            raise SystemExit("--config is required for the wireguard engine")
        cfg = parse(pathlib.Path(args.config))
    return engine.ruleset(cfg, **_opts(args)), cfg


def _print_rules(args) -> int:
    rs, cfg = _ruleset(args)
    plan = dns.pin_plan(cfg) if cfg else []
    if args.json:
        print(json.dumps({"engine": args.engine, "config": cfg, "ruleset": rs, "digest": rules.digest(rs),
                          "dns_plan": [" ".join(c) for c in plan],
                          "hardening": dns.hardening_plan(apply=False)}, indent=1))
    else:
        print(rs)
        print("# dns plan")
        if args.engine == "tor":
            print("#   tor resolves through its own DNSPort; the redirect chain above sends DNS there")
        for c in plan or ([["#", "no DNS= line in the config"]] if cfg else []):
            print("#   " + " ".join(c))
    return 0


def _up(args) -> int:
    run = state.Runner()
    engine = engines.get(args.engine)
    rs, cfg = _ruleset(args)
    name = cfg["interface"] if cfg else "tor"
    with state.Lock():
        st = state.read_state()
        if st.get("active") and st.get("engine") == args.engine and st.get("interface") == name:
            print(f"already up ({args.engine} on {name}) — nothing to do (down first to reconfigure)")
            return 0
        res = state.apply(rs, cfg, run, dns_cmds=dns.pin_plan(cfg) if cfg else [],
                          start_cmds=engine.start_cmds(cfg))
        if not res["ok"]:
            print(f"FAILED at {res['stage']}: {res['error']}", file=sys.stderr)
            if res.get("rollback"):
                print(f"rollback: {res['rollback']}", file=sys.stderr)
            return 1
        s = state.read_state()
        s["engine"] = args.engine
        state.write_state(s)
        if args.harden_dns:
            h = dns.hardening_plan(apply=True)
            pathlib.Path(h["path"]).parent.mkdir(parents=True, exist_ok=True)
            pathlib.Path(h["path"]).write_text(h["body"])
            run(["systemctl", "restart", "systemd-resolved"])
            print(f"link-local name resolution disabled: {h['path']}")
        print(f"{args.engine} up on {name} · kill switch installed · digest {rules.digest(rs)}")
        for e in res["dns_errors"]:
            print(f"  dns warning: {e}", file=sys.stderr)
        if args.engine == "tor":
            if args.socks_only:
                print("socks mode: point apps at 127.0.0.1:9050, or run `omarchy-vanish proxychains --exec <cmd>`")
            else:
                print("transparent mode: TCP 80/443 and DNS are redirected into tor without app configuration")
        return 0


def _down(args) -> int:
    run = state.Runner()
    st = state.read_state()
    engine = engines.get(st.get("engine") or args.engine)
    cfg = {"path": st["config"], "interface": st.get("interface")} if st.get("config") else None
    with state.Lock():
        for cmd in engine.stop_cmds(cfg):
            run(cmd)
        res = state.teardown(run, st.get("interface") if engine.name == "wireguard" else None)
    print(f"{engine.name} stopped · {res['restore']}")
    return 0


def _status(args) -> int:
    run = state.Runner()
    st = state.read_state()
    engine_name = st.get("engine") or args.engine
    iface = st.get("interface") or "wg0"
    out = {"version": __version__, "engine": engine_name, "interface": iface, "active": bool(st.get("active")),
           "killswitch": False, "handshake": None, "tor": None, "dns": {}}
    if engine_name == "wireguard":
        link = run(["ip", "-j", "link", "show", iface])
        out["link"] = link.returncode == 0 and iface in (link.stdout or "")
        wg = run(["wg", "show", iface])
        if wg.returncode == 0:
            for line in wg.stdout.splitlines():
                if "latest handshake" in line:
                    out["handshake"] = line.split(":", 1)[1].strip()
    else:
        out["tor"] = (run(["systemctl", "is-active", "tor"]).stdout or "").strip()
    tbl = run(["nft", "-j", "list", "table", "inet", "vanish"])
    out["killswitch"] = tbl.returncode == 0 and "drop" in (tbl.stdout or "")
    out["dns"] = dns.current(run(["resolvectl", "status"]).stdout or "")
    if args.json:
        print(json.dumps(out, indent=1))
    else:
        print(f"engine    : {engine_name}" + (f" ({iface})" if engine_name == "wireguard" else ""))
        print(f"state     : {'active' if out['active'] else 'not active'}"
              + (f" · tor {out['tor']}" if out["tor"] else "")
              + (f" · handshake {out['handshake']}" if out["handshake"] else ""))
        print(f"killswitch: {'installed' if out['killswitch'] else 'NOT INSTALLED — traffic is unprotected'}")
        d = out["dns"]
        print(f"dns       : {', '.join(d.get('global_dns') or []) or 'unknown'}"
              f" | llmnr {d.get('llmnr')} | mdns {d.get('mdns')}")
    return 0 if out["killswitch"] else 1


def _targets(engine_name: str) -> dict:
    if engine_name == "tor":
        return {"tor_socks": ["curl", "-s", "-m", "8", "--socks5-hostname", "127.0.0.1:9050", "-o", "/dev/null",
                              "-w", "%{http_code}", "https://check.torproject.org/"],
                "ipv4": ["curl", "-4", "-s", "-m", "6", "-o", "/dev/null", "-w", "%{http_code}", "https://1.1.1.1"],
                "ipv6": ["curl", "-6", "-s", "-m", "6", "-o", "/dev/null", "-w", "%{http_code}",
                         "https://[2606:4700:4700::1111]"]}
    return probe.PROBE_TARGETS


def _check(args) -> int:
    run = state.Runner()
    st = state.read_state()
    engine_name = st.get("engine") or args.engine
    engine = engines.get(engine_name)
    cfg = {"path": st["config"], "interface": st.get("interface")} if st.get("config") else None
    targets = _targets(engine_name)
    before = {k: probe.verdict(k, run(cmd).returncode, run(cmd).stdout) for k, cmd in targets.items()}
    if args.dry_run:
        print(json.dumps({"dry_run": True, "engine": engine_name, "before": before}, indent=1))
        return 0
    for cmd in engine.stop_cmds(cfg):
        run(cmd)
    after = {k: probe.verdict(k, run(cmd).returncode, run(cmd).stdout) for k, cmd in targets.items()}
    for cmd in engine.start_cmds(cfg):
        run(cmd)
    v = probe.leak_verdicts(after)
    if args.json:
        print(json.dumps({"engine": engine_name, "before": before, "after_cut": after, "verdict": v}, indent=1))
    else:
        print(f"before: {before.get('ipv4', {}).get('state')}/{before.get('ipv6', {}).get('state')}  "
              f"after cut: {after.get('ipv4', {}).get('state')}/{after.get('ipv6', {}).get('state')}\n"
              f"{'PASS' if v['pass'] else 'FAIL'}: {v['why']}")
    return 0 if v["pass"] else 1


def _doctor(args) -> int:
    run = state.Runner()
    st = state.read_state()
    engine_name = st.get("engine") or args.engine
    tools = ("nft", "resolvectl") + (("wg", "wg-quick") if engine_name == "wireguard" else ("tor", "systemctl"))
    checks = []
    for tool in tools:
        r = run([tool, "--version"])
        if r.returncode == 127 and tool == "tor":
            r = run(["systemctl", "is-active", "tor"])
        checks.append({"check": f"{tool} present", "ok": r.returncode != 127,
                       "detail": ((r.stdout or r.stderr or "").splitlines() or [""])[0][:80]})
    which = proxychains.check_available()
    checks.append({"check": "proxychains installed", "ok": which is not None,
                   "detail": which or "pacman -S proxychains-ng"})
    d = dns.current(run(["resolvectl", "status"]).stdout or "")
    checks.append({"check": "LLMNR disabled", "ok": (d.get("llmnr") or "").lower().startswith("no"),
                   "detail": str(d.get("llmnr"))})
    checks.append({"check": "mDNS disabled", "ok": (d.get("mdns") or "").lower().startswith("no"),
                   "detail": str(d.get("mdns"))})
    checks.append({"check": "state file", "ok": bool(st), "detail": json.dumps(st)[:120]})
    bad = [c for c in checks if not c["ok"]]
    if args.json:
        print(json.dumps(checks, indent=1))
    else:
        for c in checks:
            print(f"  [{'ok' if c['ok'] else '!!'}] {c['check']}: {c['detail']}")
        print(f"\n{len(bad)} problem(s)" if bad else "\nno problems found")
    return 1 if bad else 0


def _proxychains(args) -> int:
    if args.exec:
        conf = pathlib.Path(args.conf).expanduser()
        if not conf.exists():
            conf = proxychains.write(conf, host=args.host, port=args.port)
            print(f"wrote {conf}", file=sys.stderr)
        return proxychains.exec_command(conf, args.exec)
    if args.write:
        p = proxychains.write(pathlib.Path(args.write), host=args.host, port=args.port)
        print(f"written {p} (mode 600)")
    print(proxychains.config_text(host=args.host, port=args.port))
    return 0


def _unit(args) -> int:
    cmd = (f"up --config {pathlib.Path(args.config).expanduser()}" if args.engine == "wireguard" else "up --engine tor")
    unit = f"""[Unit]
Description=omarchy-vanish ({args.engine})
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/omarchy-vanish {cmd}
ExecStop=/usr/local/bin/omarchy-vanish down
TimeoutStartSec=120

[Install]
WantedBy=multi-user.target
"""
    if args.write:
        p = pathlib.Path(f"/etc/systemd/system/omarchy-vanish-{args.engine}.service")
        p.write_text(unit)
        print(f"written {p}\nnow: systemctl daemon-reload && systemctl enable --now {p.name}")
    else:
        print(unit)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="omarchy-vanish", description="kill-switch tunnel for Omarchy/Hyprland")
    ap.add_argument("--version", action="version", version=f"omarchy-vanish {__version__}")
    ap.add_argument("--engine", choices=sorted(engines.ENGINES), default="wireguard",
                    help="wireguard (default) or tor")
    sub = ap.add_subparsers(dest="cmd")

    def common(p, required=False):
        p.add_argument("--config", required=required)
        for flag in ("--allow-ipv6", "--allow-lan", "--allow-dhcp", "--allow-ntp", "--no-log"):
            p.add_argument(flag, action="store_true")

    r = sub.add_parser("rules", help="print the ruleset (no root, no side effects)")
    common(r)
    r.add_argument("--socks-only", action="store_true", help="tor: no transparent redirect")
    r.add_argument("--json", action="store_true")
    r.set_defaults(func=_print_rules)

    u = sub.add_parser("up", help="install the kill switch and start the engine")
    common(u)
    u.add_argument("--socks-only", action="store_true")
    u.add_argument("--harden-dns", action="store_true")
    u.set_defaults(func=_up)

    d = sub.add_parser("down", help="stop the engine and restore the previous ruleset")
    d.set_defaults(func=_down)

    s = sub.add_parser("status", help="state, handshake/tor, DNS and kill-switch presence")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=_status)

    c = sub.add_parser("check", help="stop the engine and prove nothing escapes")
    c.add_argument("--json", action="store_true")
    c.add_argument("--dry-run", action="store_true")
    c.set_defaults(func=_check)

    doc = sub.add_parser("doctor", help="dependency, resolver and state checks")
    doc.add_argument("--json", action="store_true")
    doc.set_defaults(func=_doctor)

    pc = sub.add_parser("proxychains", help="print, write, or run a command through a proxychains chain")
    pc.add_argument("--write", help="write the config to this path (mode 600)")
    pc.add_argument("--exec", nargs=argparse.REMAINDER, help="run this command under proxychains")
    pc.add_argument("--conf", default="/root/.proxychains/vanish.conf")
    pc.add_argument("--host", default=proxychains.DEFAULT_HOST)
    pc.add_argument("--port", type=int, default=proxychains.DEFAULT_PORT)
    pc.set_defaults(func=_proxychains)

    unit = sub.add_parser("systemd-unit", help="print (or write) a boot-persistent unit")
    unit.add_argument("--config")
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
