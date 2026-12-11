import base64
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from Travel import build as travel
from Scripts import build as base


class TravelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = {name: (travel.TRAVEL / "Upstream" / name).read_bytes()
                    for name in travel.SOURCES}
        cls.meta = json.loads((travel.TRAVEL / "Upstream/Sources.json").read_text())
        cls.inputs = travel.load_inputs()
        cls.output, cls.info = travel.build(cls.data, cls.meta, cls.inputs)
        sections = base.sections(cls.output.decode(), ["General", "Proxy Group", "Rule"])
        cls.lines = base.active(sections["Rule"])
        cls.rules = [travel.parse_rule(line) for line in cls.lines]

    def test_service_precedes_cn_geoip_and_gfw_google_direct_exceptions(self):
        hosts = ("api.anthropic.com", "claude.ai", "claude.app", "chatgpt.com",
                 "api.openai.com", "sora.com", "gemini.google.com", "antigravity.google",
                 "google.de", "google.co.in", "maps.google.com", "dl.google.com",
                 "fonts.gstatic.com", "clientservices.googleapis.com", "youtube.com",
                 "foo.web.app", "foo.blogspot.co.uk", "cloudflare-cn.com",
                 "featuregates.org", "api.stripe.com")
        for host in hosts:
            with self.subTest(host=host):
                self.assertEqual(travel.route(self.rules, host=host, country="CN"), "Service")
                self.assertEqual(travel.route(self.rules, host=host.upper() + "."), "Service")

    def test_other_services_and_gfw_precede_cn_geoip(self):
        for host in ("dropbox.com", "api.dropboxapi.com", "cfl.dropboxstatic.com",
                     "dropbox-dns.com", "paper-attachments.s3.amazonaws.com",
                     "whatsapp.com", "mmg.whatsapp.net", "wa.me", "wa-api.facebook.com",
                     "finance.yahoo.com", "yahoo.co.jp", "wikipedia.org", "facebook.com"):
            with self.subTest(host=host):
                self.assertEqual(travel.route(self.rules, host=host, country="CN"), "Overseas")

    def test_suffix_boundaries_do_not_capture_lookalikes(self):
        for host in ("notclaude.ai", "claude.ai.example", "notdropbox.com",
                     "dropbox.com.example", "notgoogle.com", "notweb.app"):
            self.assertEqual(travel.route(self.rules, host=host, country="CN"), "DIRECT")

    def test_direct_and_default_routes(self):
        for host in ("wind.com.cn", "teamviewer.com", "ima.qq.com", "www.gov.tw"):
            self.assertEqual(travel.route(self.rules, host=host, country="US"), "DIRECT")
        for address in ("192.168.1.2", "10.0.0.1", "127.0.0.1", "::1", "fd00::123"):
            self.assertEqual(travel.route(self.rules, ip=address), "DIRECT")
        self.assertEqual(travel.route(self.rules, host="new.example", country="CN"), "DIRECT")
        self.assertEqual(travel.route(self.rules, host="new.example", country="SG"), "Overseas")
        self.assertEqual(travel.route(self.rules, host="new.example"), "Overseas")
        self.assertEqual(travel.route(self.rules, ip="203.0.113.42"), "Overseas")
        self.assertEqual(self.lines[-2:], ["GEOIP,CN,DIRECT", "FINAL,Overseas"])
        base.validate_final(self.rules)

    def test_service_network_boundaries(self):
        for address in ("160.79.104.0", "160.79.105.255", "153.61.224.0",
                        "153.61.227.255", "2607:6bc0::1", "1.1.1.1"):
            self.assertEqual(travel.route(self.rules, ip=address), "Service")
            self.assertEqual(travel.route(self.rules, ip=address, protocol="UDP"), "REJECT-NO-DROP")
            self.assertEqual(travel.route(self.rules, ip=address, protocol="UDP", port=3478), "Service")
        for address in ("153.61.223.255", "153.61.228.0", "160.79.106.0"):
            self.assertEqual(travel.route(self.rules, ip=address), "Overseas")

    def test_targeted_udp_does_not_block_whatsapp_calls_or_all_quic(self):
        self.assertEqual(travel.route(self.rules, host="claude.ai", protocol="UDP"), "REJECT-NO-DROP")
        for port in (443, 3478, 5349):
            self.assertEqual(travel.route(self.rules, host="stun.cloudflare.com", protocol="UDP", port=port),
                             "REJECT-NO-DROP")
            self.assertEqual(travel.route(self.rules, host="whatsapp.net", protocol="UDP", port=port), "Overseas")
        self.assertEqual(travel.route(self.rules, host="google.com", protocol="UDP"), "Service")
        self.assertNotIn("AND,((PROTOCOL,UDP),(DST-PORT,443)),REJECT-NO-DROP", self.lines)

    def test_groups_are_independent_manual_selections_without_credentials(self):
        text = self.output.decode()
        self.assertIn("Service = select,policy-regex-filter=.*,policy-select-name=TW3 台湾", text)
        self.assertIn("Overseas = select,policy-regex-filter=.*,policy-select-name=自建新加坡-iPhone", text)
        for forbidden in ("[Proxy]\n", "password=", "private-key", "uuid=", "getconf.oss",
                          "vless://", "PROCESS-", "include-all-proxies="):
            self.assertNotIn(forbidden, text)
        self.assertIn("udp-policy-not-supported-behaviour = REJECT", text)

    def test_rebuild_is_deterministic_and_manifest_matches(self):
        output, info = travel.build(self.data, self.meta, self.inputs, self.info)
        self.assertEqual((output, info), (self.output, self.info))
        self.assertEqual(info["output"]["sha256"], base.sha256(output))
        self.assertEqual(info["rule_count"], len(self.lines))

    def test_gfw_conversion_accounts_for_every_source_line(self):
        decoded = base64.b64decode(self.data["gfwlist.txt"]).decode("utf-8-sig")
        fixtures = ["@@||direct-test.example", "||google", "cdn*.test.example",
                    "|https://path-test.example/blocked", travel.BLOGSPOT_REGEX,
                    travel.SKIPPED_EXCEPTION]
        decoded += "\n" + "\n".join(fixtures)
        allow, proxy, report = travel.convert_gfw(base64.b64encode(decoded.encode()))
        active = [line for line in decoded.splitlines()
                  if line.strip() and not line.startswith(("!", "["))]
        self.assertEqual(report["source_rules"], len(active))
        self.assertEqual(report["direct_rules"], len(allow))
        self.assertEqual(report["proxy_rules"], len(proxy))
        self.assertIn(travel.SKIPPED_EXCEPTION, report["omitted_complex_direct_exceptions"])
        self.assertIn("|https://path-test.example/blocked", report["host_scope_expansions"])
        self.assertIn("DOMAIN-SUFFIX,direct-test.example,DIRECT", allow)
        self.assertIn("DOMAIN-SUFFIX,path-test.example,Overseas", proxy)
        self.assertIn("DOMAIN-SUFFIX,google,Overseas", proxy)
        self.assertIn("DOMAIN-WILDCARD,cdn*.test.example,Overseas", proxy)
        self.assertIn("DOMAIN-WILDCARD,*.blogspot.*,Overseas", proxy)
        for line in allow + proxy:
            travel.parse_rule(line)

    def test_malformed_sources_and_new_syntax_fail(self):
        with self.assertRaises(base.BuildError):
            travel.convert_gfw(b"not base64")
        for extra in ("\n||bad.example$script", "\n||bad.example^$script",
                      "\n@@||bad.example^$script", "\n@@|https://example.com/private"):
            changed = base64.b64encode(base64.b64decode(self.data["gfwlist.txt"]) + extra.encode())
            with self.assertRaises(base.BuildError):
                travel.convert_gfw(changed)
        changed = dict(self.data)
        changed["gfwlist.txt"] += b"tampered"
        with self.assertRaises(base.BuildError):
            travel.build(changed, self.meta, self.inputs)
        with self.assertRaises(base.BuildError):
            travel.google_rules(b".google.com\n")

    def test_source_count_drift_requires_review(self):
        old = copy.deepcopy(self.info)
        old["gfwlist_conversion"]["source_rules"] = 3000
        with self.assertRaises(base.BuildError):
            travel.build(self.data, self.meta, self.inputs, old)

    def test_refresh_failure_leaves_previous_files_intact(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            folder = root / "Travel"
            folder.mkdir()
            (root / travel.OUTPUT).write_bytes(self.output)
            (folder / "Build-info.json").write_text(json.dumps(self.info))
            before = {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
            with patch.object(travel, "ROOT", root), patch.object(travel, "TRAVEL", folder), \
                    patch.object(travel, "refresh", side_effect=OSError("simulated offline")):
                self.assertEqual(travel.main(["--refresh"]), 1)
            after = {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
            self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
