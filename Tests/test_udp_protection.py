"""Routing regressions, including Mihomo's documented unsupported-UDP skip.

This bounded simulation is not a device/kernel execution test.
"""
import ipaddress
import re
import unittest
from unittest.mock import patch

from Scripts import build as base
from Scripts import build_android as android
from Scripts import udp_protection as udp


def selector_matches(selector, **packet):
    line = selector.replace("NETWORK,udp", "PROTOCOL,UDP").replace("NETWORK,tcp", "PROTOCOL,TCP")
    line = line.replace("IP-CIDR6,", "IP-CIDR,")
    policy = "REJECT-NO-DROP" if line.startswith("AND,") and "PROTOCOL,UDP" in line else "PROXY"
    fields = line.split(",")
    if line.startswith("AND,"):
        line += "," + policy
    else:
        fields.insert(2, policy)
        line = ",".join(fields)
    rule = base.parse_rule(line)
    return base.route([rule, ("FINAL", "", None)], **packet) is not None


def route_android(rules, providers, *, udp_supported, cn=False, **packet):
    for line in rules:
        guard = re.fullmatch(r"AND,\(\(NETWORK,udp\),\(RULE-SET,([^,)]+)\)\),REJECT", line)
        if guard:
            matches = packet.get("protocol") == "UDP" and any(
                selector_matches(x, **packet) for x in providers[guard[1]])
            policy = "REJECT"
        else:
            fields = line.split(",")
            policy = fields[1] if fields[0] == "MATCH" else fields[2]
            if fields[0] == "RULE-SET":
                matches = any(selector_matches(x, **packet) for x in providers[fields[1]])
            elif fields[0] == "GEOIP":
                matches = cn
            elif fields[0] == "MATCH":
                matches = True
            else:
                matches = selector_matches(",".join(fields[:2] + fields[3:]), **packet)
        if matches:
            if policy == "PROXY" and packet.get("protocol") == "UDP" and not udp_supported:
                continue
            return policy
    return "DIRECT"  # Mihomo's rule-mode default when every candidate is skipped.


class UDPProtectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lines, cls.info = udp.load()
        cls.rules = [base.parse_rule(line) for line in cls.lines]
        cls.profile = android.profile({"url": "https://example.invalid/subscription"})
        cls.providers = {}
        custom = base.active((base.ROOT / "Rules/Overrides.list").read_text().splitlines())
        extra = base.active((base.ROOT / "Rules/Android-extra.list").read_text().splitlines())
        cls.providers["Priority-reject"] = [android.selector(x) for x in cls.lines + custom + extra
                                            if base.parse_rule(x)[2] == "REJECT-NO-DROP"]
        cls.providers["Priority-proxy"] = [android.selector(x) for x in custom + extra
                                           if base.parse_rule(x)[2] == "PROXY"]
        for name in ("Services", "Direct"):
            text = (base.ROOT / f"Rules/Android-{name.lower()}.list").read_text()
            cls.providers[name] = [android.selector(x) for x in base.active(text.splitlines())]
        cls.providers["Ads"] = []  # No matching ad is needed to reproduce the fallback bug.

    def test_exact_endpoints_block_udp_at_any_port_and_preserve_tcp(self):
        targets = [{"host": host} for host in udp.HOSTS]
        targets += [{"ip": str(ipaddress.ip_network(x).network_address)} for x in udp.ADDRESSES]
        for target in targets:
            for port in (53, 443, 3478, 5349, 19302, 65535):
                for protocol in ("TCP", "UDP"):
                    policy = base.route(self.rules + [("FINAL", "", "DIRECT")],
                                        **target, port=port, protocol=protocol)
                    self.assertEqual(policy, "REJECT-NO-DROP" if protocol == "UDP" else "DIRECT")

    def test_scope_does_not_expand_to_neighbor_addresses_or_hostnames(self):
        targets = [{"ip": x} for x in ("162.159.207.1", "2606:4700:49::1", "141.101.90.2", "2a06:98c1:3200::2")]
        targets += [{"host": x} for x in ("sub.stun.cloudflare.com", "notstun.cloudflare.com", "cloudflare-cn.com")]
        for target in targets:
            self.assertEqual(base.route(self.rules + [("FINAL", "", "PROXY")],
                                        **target, protocol="UDP", port=3478), "PROXY")

    def test_review_guard_rejects_scope_changes(self):
        text = "\n".join(self.lines).replace("162.159.207.0/32", "162.159.207.0/24")
        with patch("pathlib.Path.read_text", return_value=text), self.assertRaises(base.BuildError):
            udp.load()
        for line in (self.lines[0].replace("DOMAIN,", "DOMAIN-SUFFIX,"),
                     self.lines[2].replace(",no-resolve", "")):
            with self.assertRaises(base.BuildError):
                base.parse_rule(line)

    def test_android_unsupported_udp_cannot_fall_through_to_cn_or_default_direct(self):
        rules = self.profile["rules"]
        legacy = [x for x in rules if not x.startswith("AND,") and x != "MATCH,REJECT"]
        cases = [("api.anthropic.com", True), ("www.google.com", True), ("unlisted.example", False)]
        for host, cn in cases:
            packet = {"host": host, "protocol": "UDP", "port": 3478}
            self.assertEqual(route_android(legacy, self.providers, udp_supported=False, cn=cn, **packet), "DIRECT")
            self.assertEqual(route_android(rules, self.providers, udp_supported=False, cn=cn, **packet), "REJECT")
            self.assertEqual(route_android(rules, self.providers, udp_supported=True, cn=cn, **packet), "PROXY")
            packet["protocol"] = "TCP"
            self.assertEqual(route_android(rules, self.providers, udp_supported=False, cn=cn, **packet), "PROXY")

    def test_android_stun_rejects_and_intentional_direct_routes_remain(self):
        for supported in (True, False):
            for host in udp.HOSTS:
                self.assertEqual(route_android(self.profile["rules"], self.providers,
                                               host=host, protocol="UDP", port=3478,
                                               udp_supported=supported), "REJECT")
            for host, cn in (("teamviewer.com", False), ("unlisted-cn.example", True)):
                self.assertEqual(route_android(self.profile["rules"], self.providers,
                                               host=host, protocol="UDP", port=3478,
                                               udp_supported=supported, cn=cn), "DIRECT")


if __name__ == "__main__":
    unittest.main()
