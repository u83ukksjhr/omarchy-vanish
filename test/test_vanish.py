#!/usr/bin/env python3
"""Tests for omarchy-vanish 2.0. No root, no kernel, no tunnel: commands go through a fake runner."""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from omarchy_vanish import dns, probe, rules, state  # noqa: E402
from omarchy_vanish.config import ConfigError, has_ipv6, parse  # noqa: E402

WG = """[Interface]
PrivateKey = AAAA=
Address = 10.66.0.2/32, fd00::2/128
DNS = 10.66.0.1, 1.1.1.1
MTU = 1420

[Peer]
PublicKey = BBBB=
PresharedKey = CCCC=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 203.0.113.9:51820
"""


class FakeRunner:
    """Returns canned results per command and records the sequence in order."""

    def __init__(self, fail=None, ruleset_now: str = "table inet filter { }"):
        self.calls: list[list[str]] = []
        self.fail = fail or set()
        self.ruleset_now = ruleset_now

    def __call__(self, cmd, **kw):
        self.calls.append(list(cmd))
        key = tuple(cmd[:2])
        code = 1 if key in self.fail else 0
        out = self.ruleset_now if cmd[:2] == ["nft", "list"] else ""
        return subprocess.CompletedProcess(cmd, code, out, "boom" if code else "")

    def names(self) -> list[str]:
        return [" ".join(c[:2]) for c in self.calls]


def wg(tmp: pathlib.Path, body: str = WG, name: str = "wg0.conf") -> pathlib.Path:
    p = tmp / name
    p.write_text(body)
    return p


class ConfigTests(unittest.TestCase):
    def test_parses_full_config(self):
        with tempfile.TemporaryDirectory() as t:
            cfg = parse(wg(pathlib.Path(t)))
            self.assertEqual(cfg["interface"], "wg0")
            self.assertEqual(cfg["mtu"], 1420)
            self.assertTrue(has_ipv6(cfg))
            self.assertTrue(cfg["preshared_present"])
            self.assertEqual(cfg["endpoints"], ["203.0.113.9:51820"])

    def test_missing_private_key_raises(self):
        with tempfile.TemporaryDirectory() as t:
            body = "\n".join(l for l in WG.splitlines() if not l.startswith("PrivateKey"))
            with self.assertRaises(ConfigError):
                parse(wg(pathlib.Path(t), body))

    def test_bad_address_raises(self):
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaises(ConfigError):
                parse(wg(pathlib.Path(t), WG.replace("10.66.0.2/32", "not-an-ip")))

    def test_missing_file_raises(self):
        with self.assertRaises(ConfigError):
            parse(pathlib.Path("/nonexistent/wg0.conf"))


class RulesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = parse(wg(pathlib.Path(self.tmp.name)))

    def tearDown(self):
        self.tmp.cleanup()

    def test_three_chains_default_drop(self):
        self.assertEqual(rules.generate(self.cfg).count("policy drop;"), 3)

    def test_only_tunnel_and_loopback_accept_egress_by_default(self):
        out = rules.generate(self.cfg)
        self.assertIn('oifname "lo" accept', out)
        self.assertIn('oifname "wg0" accept', out)
        self.assertNotIn("192.168.0.0/16", out)
        self.assertNotIn("udp dport 68 accept", out)
        self.assertNotIn("udp dport 123 accept", out)

    def test_ip_endpoint_gets_a_rule_and_hostname_is_flagged(self):
        cfg = dict(self.cfg, endpoints=["203.0.113.9:51820", "vpn.example.com:51820"])
        out = rules.generate(cfg)
        self.assertIn("ip daddr 203.0.113.9 udp dport 51820 accept", out)
        self.assertIn("# endpoint vpn.example.com:51820 is a hostname", out)

    def test_ipv6_dropped_by_default_and_tunnelled_when_allowed(self):
        self.assertIn("meta nfproto ipv6 drop", rules.generate(self.cfg))
        self.assertNotIn("meta nfproto ipv6 drop", rules.generate(self.cfg, block_ipv6=False))

    def test_lan_dhcp_ntp_flags_each_add_a_rule(self):
        self.assertIn("192.168.0.0/16", rules.generate(self.cfg, allow_lan=True))
        self.assertIn("udp dport 68 accept", rules.generate(self.cfg, allow_dhcp=True))
        self.assertIn("udp dport 123 accept", rules.generate(self.cfg, allow_ntp=True))

    def test_plain_dns_dropped_both_transports(self):
        out = rules.generate(self.cfg)
        self.assertIn("udp dport 53 drop", out)
        self.assertIn("tcp dport 53 drop", out)

    def test_every_accept_is_justified_in_a_comment(self):
        out = rules.generate(self.cfg, allow_lan=True, allow_dhcp=True, allow_ntp=True)
        for line in out.splitlines():
            if "accept" in line and not line.strip().startswith("#"):
                self.assertIn("comment", line, f"unjustified allow: {line}")

    def test_deterministic_and_digest_changes_with_flags(self):
        a = rules.generate(self.cfg)
        self.assertEqual(a, rules.generate(self.cfg))
        self.assertNotEqual(rules.digest(a), rules.digest(rules.generate(self.cfg, allow_lan=True)))

    def test_logging_can_be_disabled(self):
        self.assertIn("vanish-drop", rules.generate(self.cfg))
        self.assertNotIn("vanish-drop", rules.generate(self.cfg, log_drops=False))


class DnsTests(unittest.TestCase):
    def test_pin_plan_targets_the_interface(self):
        cmds = dns.pin_plan({"interface": "wg0", "dns": ["10.66.0.1"]})
        self.assertEqual(cmds[0], ["resolvectl", "dns", "wg0", "10.66.0.1"])
        self.assertIn(["resolvectl", "domain", "wg0", "~."], cmds)
        self.assertEqual(dns.pin_plan({"interface": "wg0", "dns": []}), [])

    def test_hardening_disables_llmnr_and_mdns(self):
        body = dns.hardening_plan(apply=False)["body"]
        self.assertIn("LLMNR=no", body)
        self.assertIn("MulticastDNS=no", body)

    def test_current_parses_settings(self):
        d = dns.current("LLMNR setting: no\nMulticastDNS setting: no\n  DNS Servers: 10.66.0.1\n")
        self.assertEqual(d["llmnr"], "no")
        self.assertEqual(d["mdns"], "no")
        self.assertEqual(d["global_dns"], ["10.66.0.1"])


class StateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = parse(wg(pathlib.Path(self.tmp.name)))
        state.RUN_DIR = pathlib.Path(self.tmp.name) / "run"
        state.RUN_DIR.mkdir()

    def tearDown(self):
        state.clear_state()
        self.tmp.cleanup()

    def test_order_is_snapshot_then_ruleset_then_tunnel(self):
        run = FakeRunner()
        res = state.apply(rules.generate(self.cfg), self.cfg, run, dns_cmds=[["resolvectl", "dns", "wg0", "10.66.0.1"]])
        self.assertTrue(res["ok"], res)
        seq = run.names()
        self.assertLess(seq.index("nft list"), seq.index("nft -f"))
        self.assertLess(seq.index("nft -f"), seq.index("wg-quick up"))
        self.assertTrue(state.read_state()["active"])

    def test_ruleset_failure_leaves_no_active_state(self):
        run = FakeRunner(fail={("nft", "-f")})
        res = state.apply(rules.generate(self.cfg), self.cfg, run, dns_cmds=[])
        self.assertFalse(res["ok"])
        self.assertEqual(res["stage"], "ruleset")
        self.assertFalse(state.read_state().get("active"))

    def test_tunnel_failure_restores_the_snapshot(self):
        run = FakeRunner(fail={("wg-quick", "up")})
        res = state.apply(rules.generate(self.cfg), self.cfg, run, dns_cmds=[])
        self.assertFalse(res["ok"])
        self.assertEqual(res["stage"], "tunnel")
        self.assertIn("restore", res["rollback"])
        self.assertFalse(state.read_state().get("active"))

    def test_dns_failure_is_surfaced_without_tearing_down_the_tunnel(self):
        run = FakeRunner(fail={("resolvectl", "dns")})
        res = state.apply(rules.generate(self.cfg), self.cfg, run, dns_cmds=dns.pin_plan(self.cfg))
        self.assertTrue(res["ok"])
        self.assertTrue(res["dns_errors"], "a failed DNS pin must be reported")

    def test_teardown_restores_and_clears_state(self):
        run = FakeRunner()
        state.apply(rules.generate(self.cfg), self.cfg, run, dns_cmds=[])
        res = state.teardown(run, None)
        self.assertEqual(res["interface"], "wg0")
        self.assertIn("restore", res["restore"])
        self.assertFalse(state.read_state())

    def test_snapshot_file_exists_after_apply(self):
        state.apply(rules.generate(self.cfg), self.cfg, FakeRunner(), dns_cmds=[])
        self.assertTrue((state.RUN_DIR / "nft.before").exists())


class ProbeTests(unittest.TestCase):
    def test_verdict_mapping(self):
        self.assertEqual(probe.verdict("ipv4", 0, "204")["state"], "open")
        self.assertEqual(probe.verdict("ipv4", 7, "")["state"], "blocked")
        self.assertEqual(probe.verdict("ipv4", 127, "", "curl: not installed")["state"], "unavailable")

    def test_leak_verdict_requires_both_families_closed(self):
        closed = {"ipv4": {"state": "blocked"}, "ipv6": {"state": "blocked"}}
        open_v6 = {"ipv4": {"state": "blocked"}, "ipv6": {"state": "open"}}
        self.assertTrue(probe.leak_verdicts(closed)["pass"])
        self.assertFalse(probe.leak_verdicts(open_v6)["pass"])
        self.assertIn("IPv6", probe.leak_verdicts(open_v6)["why"])


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "omarchy-vanish")] + list(args),
                              capture_output=True, text=True)

    def test_rules_json_is_machine_readable(self):
        with tempfile.TemporaryDirectory() as t:
            r = self.run_cli("rules", "--config", str(wg(pathlib.Path(t))), "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            data = json.loads(r.stdout)
            self.assertIn("digest", data)
            self.assertEqual(data["config"]["interface"], "wg0")

    def test_rules_prints_plan_with_dns_steps(self):
        with tempfile.TemporaryDirectory() as t:
            r = self.run_cli("rules", "--config", str(wg(pathlib.Path(t))))
            self.assertIn("policy drop", r.stdout)
            self.assertIn("# dns plan", r.stdout)

    def test_bad_config_exits_two(self):
        with tempfile.TemporaryDirectory() as t:
            body = "\n".join(l for l in WG.splitlines() if not l.startswith("PrivateKey"))
            r = self.run_cli("rules", "--config", str(wg(pathlib.Path(t), body)))
            self.assertEqual(r.returncode, 2)
            self.assertIn("config error", r.stderr)

    def test_doctor_json_runs(self):
        r = self.run_cli("doctor", "--json")
        self.assertIn(r.returncode, (0, 1))
        checks = json.loads(r.stdout)
        self.assertTrue(any("nft present" in c["check"] for c in checks))

    def test_systemd_unit_renders(self):
        r = self.run_cli("systemd-unit", "--config", "/etc/wireguard/wg0.conf")
        self.assertEqual(r.returncode, 0)
        self.assertIn("ExecStart=/usr/local/bin/omarchy-vanish up --config /etc/wireguard/wg0.conf", r.stdout)
        self.assertIn("RemainAfterExit=yes", r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
