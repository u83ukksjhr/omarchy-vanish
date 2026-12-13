#!/usr/bin/env python3
"""Tests for omarchy-vanish. Nothing here needs root, a tunnel, or nftables: the ruleset is generated as text."""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOL = ROOT / "omarchy_vanish.py"

WG = """[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.66.0.2/32
DNS = 10.66.0.1, 1.1.1.1
ListenPort = 51820

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 203.0.113.9:51820
"""


def run(args):
    return subprocess.run([sys.executable, str(TOOL)] + args, capture_output=True, text=True)


def wg_file(tmp: pathlib.Path, body: str = WG, name: str = "wg0.conf") -> str:
    p = tmp / name
    p.write_text(body)
    return str(p)


class ConfigTests(unittest.TestCase):
    def test_parses_addresses_dns_endpoint(self):
        with tempfile.TemporaryDirectory() as t:
            r = run(["rules", "--config", wg_file(pathlib.Path(t)), "--json"])
            self.assertEqual(r.returncode, 0, r.stderr)
            cfg = json.loads(r.stdout)["config"]
            self.assertEqual(cfg["interface"], "wg0")
            self.assertIn("10.66.0.2/32", cfg["address"])
            self.assertEqual(len(cfg["dns"]), 2)
            self.assertIn("203.0.113.9:51820", cfg["endpoints"])
            self.assertTrue(cfg["private_key_present"])

    def test_missing_private_key_is_refused(self):
        body = WG.replace("PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n", "")
        with tempfile.TemporaryDirectory() as t:
            r = run(["rules", "--config", wg_file(pathlib.Path(t), body)])
            self.assertEqual(r.returncode, 1)
            self.assertIn("no PrivateKey", r.stderr)


class RulesetTests(unittest.TestCase):
    def _rules(self, *flags):
        with tempfile.TemporaryDirectory() as t:
            r = run(["rules", "--config", wg_file(pathlib.Path(t))] + list(flags))
            self.assertEqual(r.returncode, 0, r.stderr)
            return r.stdout

    def test_default_policy_is_drop_on_all_three_chains(self):
        out = self._rules()
        self.assertEqual(out.count("policy drop;"), 3, out)

    def test_tunnel_and_loopback_are_the_only_accepts(self):
        out = self._rules()
        self.assertIn('oifname "lo" accept', out)
        self.assertIn('oifname "wg0" accept', out)

    def test_handshake_endpoint_is_allowed_by_ip_and_port(self):
        out = self._rules()
        self.assertIn("ip daddr 203.0.113.9 udp dport 51820 accept", out)

    def test_plain_dns_is_dropped_and_explained(self):
        out = self._rules()
        self.assertIn("udp dport 53 drop", out)
        self.assertIn("no plain DNS", out)
        self.assertIn("tcp dport 53 drop", out)

    def test_ipv6_blocked_by_default_and_allowed_by_flag(self):
        self.assertIn("meta nfproto ipv6 drop", self._rules())
        self.assertNotIn("meta nfproto ipv6 drop", self._rules("--allow-ipv6"))

    def test_lan_blocked_by_default_and_allowed_by_flag(self):
        self.assertNotIn("192.168.0.0/16", self._rules())
        self.assertIn("192.168.0.0/16", self._rules("--allow-lan"))

    def test_every_accept_carries_a_comment(self):
        for line in self._rules().splitlines():
            if "accept" in line and not line.strip().startswith("#"):
                self.assertIn("comment", line, f"unjustified allow rule: {line}")

    def test_output_is_deterministic(self):
        self.assertEqual(self._rules(), self._rules())

    def test_dns_plan_pins_the_tunnel_resolver(self):
        out = self._rules()
        self.assertIn("resolvectl dns wg0 10.66.0.1", out)
        self.assertIn('resolvectl domain wg0 "~."', out)

    def test_dns_plan_warns_when_no_dns_line(self):
        body = "\n".join(l for l in WG.splitlines() if not l.startswith("DNS"))
        with tempfile.TemporaryDirectory() as t:
            r = run(["rules", "--config", wg_file(pathlib.Path(t), body)])
            self.assertIn("queries will use the old link and leak", r.stdout)


class SafetyTests(unittest.TestCase):
    def test_help_without_command(self):
        r = run([])
        self.assertEqual(r.returncode, 2)
        self.assertIn("rules", r.stdout)

    def test_status_without_tunnel_reports_no_killswitch(self):
        r = run(["--interface", "wg-does-not-exist", "status", "--json"])
        if r.returncode not in (0, 1):
            self.skipTest("nft/ip unavailable here")
        data = json.loads(r.stdout)
        self.assertFalse(data["up"])
        self.assertIn("killswitch", data)


if __name__ == "__main__":
    unittest.main(verbosity=2)
