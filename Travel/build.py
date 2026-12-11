"""Build the independent mobile travel profile from reviewed, pinned inputs."""

import argparse
import base64
import binascii
import fnmatch
import ipaddress
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from Scripts import build as base
from Scripts import udp_protection as udp

TRAVEL = ROOT / "Travel"
OUTPUT = "sr_ios_travel.conf"
SOURCES = ("gfwlist.txt", "google-domains.txt")
INPUTS = ("Local.list", "Transport.list", "Service.list", "Overseas.list",
          "Direct.list", "Settings.conf", "Review.json")
POLICIES = {"Service", "Overseas", "DIRECT", "REJECT-NO-DROP"}
DOMAIN_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD"}
BLOGSPOT_REGEX = r"/^https?:\/\/[^\/]+blogspot\.(.*)/"
# This URL-regex exception cannot safely become a whole-domain DIRECT rule.
SKIPPED_EXCEPTION = r"@@/^https?:\/\/(?=.*?(2x3|ni5|j5o))[a-z0-9.-]+\.xn--ngstr-lra8j\.com$"


def parse_rule(line):
    if line.startswith("AND,"):
        return base.parse_rule(line)
    fields = line.split(",")
    if fields == ["FINAL", "Overseas"]:
        return "FINAL", "", "Overseas"
    if fields == ["GEOIP", "CN", "DIRECT"]:
        return "GEOIP", "CN", "DIRECT"
    if len(fields) not in (3, 4) or fields[2] not in POLICIES:
        raise base.BuildError("Invalid travel rule policy")
    kind, target, policy = fields[:3]
    if kind in DOMAIN_TYPES:
        if len(fields) != 3 or not re.fullmatch(r"[a-z0-9_.*-]+", target):
            raise base.BuildError("Invalid travel domain selector")
    elif kind == "IP-CIDR":
        ipaddress.ip_network(target)
        if fields[3:] != ["no-resolve"]:
            raise base.BuildError("Travel IP rules require no-resolve")
    else:
        raise base.BuildError("Unsupported travel rule: " + kind)
    return kind, target, policy


def route(rules, host="", ip=None, protocol="TCP", port=443, country=None):
    """Bounded first-match evaluator; country is supplied, never looked up."""
    host = host.lower().rstrip(".")
    address = ipaddress.ip_address(ip) if ip else None
    for kind, target, policy in rules:
        if kind in ("AND", "AND-UDP"):
            result = base.route([(kind, target, policy), ("FINAL", "", "NO-MATCH")],
                                host=host, ip=ip, protocol=protocol, port=port)
            if result != "NO-MATCH":
                return result
        elif kind in DOMAIN_TYPES and host:
            matched = (fnmatch.fnmatchcase(host, target) if kind == "DOMAIN-WILDCARD"
                       else base.domain_matches(kind, target, host))
            if matched:
                return policy
        elif kind == "IP-CIDR" and address is not None:
            if address in ipaddress.ip_network(target):
                return policy
        elif kind == "GEOIP" and country == target:
            return policy
        elif kind == "FINAL":
            return policy
    raise base.BuildError("No final route")


def convert_gfw(data):
    try:
        decoded = base64.b64decode(b"".join(data.split()), validate=True).decode("utf-8-sig")
    except (ValueError, UnicodeError, binascii.Error) as exc:
        raise base.BuildError("Invalid GFWList encoding") from exc
    if not decoded.startswith("[AutoProxy "):
        raise base.BuildError("Missing GFWList header")
    lines = [x.strip() for x in decoded.splitlines()
             if x.strip() and not x.startswith(("!", "["))]
    if not 3000 <= len(lines) <= 12000:
        raise base.BuildError("GFWList count outside reviewed range")
    allow, proxy, broadened, skipped = [], [], [], []
    for line in lines:
        if line == SKIPPED_EXCEPTION:
            skipped.append(line)
            continue
        if line == BLOGSPOT_REGEX:
            proxy += ["DOMAIN-WILDCARD,*.blogspot.*,Overseas",
                      "DOMAIN-WILDCARD,blogspot.*,Overseas"]
            continue
        if "$" in line or "^" in line:
            raise base.BuildError("Unreviewed GFWList filter syntax")
        exception = line.startswith("@@")
        pattern = line.removeprefix("@@").lstrip("|").rstrip("|").lstrip(".")
        if "://" in pattern:
            parsed = urlsplit(pattern)
            if parsed.scheme not in ("http", "https"):
                raise base.BuildError("Unknown GFWList URL scheme")
            host = parsed.hostname or ""
            has_path = parsed.path not in ("", "/") or bool(parsed.query or parsed.fragment)
        else:
            host = re.split(r"[/^?#]", pattern, maxsplit=1)[0]
            has_path = "/" in pattern or "?" in pattern or "#" in pattern
        if (not re.fullmatch(r"[a-zA-Z0-9_*.-]+", host)
                or ("." not in host and host not in ("google", "goog", "gle"))):
            raise base.BuildError("Unreviewed GFWList selector")
        if exception and has_path:
            raise base.BuildError("Do not broaden path exceptions into DIRECT domains")
        host = host.lower().rstrip(".")
        policy = "DIRECT" if exception else "Overseas"
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            kind = "DOMAIN-WILDCARD" if "*" in host else "DOMAIN-SUFFIX"
            rule = f"{kind},{host},{policy}"
        else:
            rule = f"IP-CIDR,{address}/{address.max_prefixlen},{policy},no-resolve"
        parse_rule(rule)
        (allow if exception else proxy).append(rule)
        if has_path:
            broadened.append(line)
    allow, proxy = list(dict.fromkeys(allow)), list(dict.fromkeys(proxy))
    return allow, proxy, {"source_rules": len(lines), "direct_rules": len(allow),
                          "proxy_rules": len(proxy), "host_scope_expansions": broadened,
                          "omitted_complex_direct_exceptions": skipped}


def google_rules(data):
    domains = data.decode("ascii").splitlines()
    if not 150 <= len(domains) <= 250 or len(set(domains)) != len(domains):
        raise base.BuildError("Unexpected Google domain count")
    if any(not re.fullmatch(r"\.google\.[a-z.]+", x) for x in domains):
        raise base.BuildError("Invalid Google country domain")
    return [f"DOMAIN-SUFFIX,{host[1:]},Service" for host in domains]


def load_inputs(folder=TRAVEL):
    return {name: (folder / name).read_text(encoding="utf-8") for name in INPUTS}


def verify_sources(meta, data):
    gfw = meta["gfwlist"]
    sha = gfw["commit"]
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise base.BuildError("Invalid pinned GFWList revision")
    expected = f"https://raw.githubusercontent.com/gfwlist/gfwlist/{sha}/gfwlist.txt"
    if gfw["repository"] != "gfwlist/gfwlist" or gfw["url"] != expected:
        raise base.BuildError("Unexpected GFWList source")
    if meta["google_domains"]["url"] != "https://www.google.com/supported_domains":
        raise base.BuildError("Unexpected Google domain source")
    for key, filename in (("gfwlist", "gfwlist.txt"), ("google_domains", "google-domains.txt")):
        if base.sha256(data[filename]) != meta[key]["sha256"]:
            raise base.BuildError("Source checksum mismatch: " + filename)


def build(data, meta, inputs, previous=None):
    verify_sources(meta, data)
    direct_gfw, proxy_gfw, conversion = convert_gfw(data["gfwlist.txt"])
    if previous:
        old = previous["gfwlist_conversion"]["source_rules"]
        if abs(conversion["source_rules"] / old - 1) > .15:
            raise base.BuildError("GFWList count changed by more than 15%; review required")
    google = google_rules(data["google-domains.txt"])
    settings = inputs["Settings.conf"].strip()
    sections = base.sections(settings, ["General", "Proxy Group"])
    groups = base.active(sections["Proxy Group"])
    if len(groups) != 2 or any(not re.fullmatch(
            r"(Service|Overseas) = select,policy-regex-filter=\.\*,policy-select-name=[^,\r\n]+", g)
            for g in groups):
        raise base.BuildError("Unexpected manual proxy groups")
    if {g.split(" =", 1)[0] for g in groups} != {"Service", "Overseas"}:
        raise base.BuildError("Both manual groups are required")
    if "udp-policy-not-supported-behaviour = REJECT" not in sections["General"]:
        raise base.BuildError("Unsupported UDP must be rejected")
    protection, protection_info = udp.load()
    blocks = [
        ("Local networks", base.active(inputs["Local.list"].splitlines())),
        ("Reviewed UDP endpoints", protection),
        ("Service transport rules", base.active(inputs["Transport.list"].splitlines())),
        ("Primary service group", base.active(inputs["Service.list"].splitlines()) + google),
        ("Other explicit services", base.active(inputs["Overseas.list"].splitlines())),
        ("Reviewed direct routes", base.active(inputs["Direct.list"].splitlines())),
        ("GFWList domain exceptions", direct_gfw),
        ("GFWList domain routes", proxy_gfw),
        ("Default routes", ["GEOIP,CN,DIRECT", "FINAL,Overseas"]),
    ]
    lines, seen, rendered = [], set(), []
    for title, block in blocks:
        retained = [line for line in dict.fromkeys(block) if line not in seen]
        seen.update(retained)
        lines += retained
        rendered.append("# " + title + "\n" + "\n".join(retained))
    rules = [parse_rule(line) for line in lines]
    base.validate_final(rules)
    for host in ("claude.ai", "api.anthropic.com", "chatgpt.com", "sora.com",
                 "gemini.google.com", "google.de", "dl.google.com", "fonts.gstatic.com",
                 "youtube.com", "cloudflare-cn.com", "stripe.com", "sub.web.app"):
        if route(rules, host=host, country="CN") != "Service":
            raise base.BuildError("Service group lost priority: " + host)
    for host in ("dropboxstatic.com", "dropbox.com", "wa.me", "whatsapp.net",
                 "yahoo.com", "facebook.com", "wikipedia.org"):
        if route(rules, host=host, country="CN") != "Overseas":
            raise base.BuildError("Overseas group lost priority: " + host)
    if route(rules, host="unlisted.example", country="CN") != "DIRECT":
        raise base.BuildError("China fallback changed")
    if route(rules, host="unlisted.example", country="US") != "Overseas":
        raise base.BuildError("Overseas fallback changed")
    output = ("# Independent iOS travel routing profile. Use Config mode.\n"
              "# Nodes remain in Shadowrocket; verify both selected groups after import.\n"
              "# GFWList-derived rules: LGPL-2.1; see Travel/Upstream/GFWList-LICENSE.txt.\n\n"
              + settings + "\n\n[Rule]\n" + "\n\n".join(rendered) + "\n").encode("utf-8")
    info = {"schema_version": 1, "sources": meta,
            "inputs": {name: base.sha256(text.encode()) for name, text in inputs.items()},
            "udp_protection": protection_info, "gfwlist_conversion": conversion,
            "google_country_rules": len(google), "rule_count": len(lines),
            "output": {"filename": OUTPUT, "sha256": base.sha256(output), "bytes": len(output)},
            "validation": "bounded static checks; native iOS import and device routing not verified"}
    return output, info


def refresh():
    commit = json.loads(base.fetch("https://api.github.com/repos/gfwlist/gfwlist/commits/master"))
    sha = commit["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise base.BuildError("Invalid upstream commit")
    url = f"https://raw.githubusercontent.com/gfwlist/gfwlist/{sha}/gfwlist.txt"
    gfw = base.fetch(url)
    license_url = f"https://raw.githubusercontent.com/gfwlist/gfwlist/{sha}/COPYING.txt"
    if base.fetch(license_url) != (TRAVEL / "Upstream/GFWList-LICENSE.txt").read_bytes():
        raise base.BuildError("GFWList license changed; review required")
    google_url = "https://www.google.com/supported_domains"
    google = base.fetch(google_url)
    meta = {"gfwlist": {"repository": "gfwlist/gfwlist", "commit": sha,
                       "committed_at": commit["commit"]["committer"]["date"], "url": url,
                       "sha256": base.sha256(gfw), "license": "LGPL-2.1"},
            "google_domains": {"url": google_url, "sha256": base.sha256(google)}}
    return {"gfwlist.txt": gfw, "google-domains.txt": google}, meta


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh", action="store_true")
    args = parser.parse_args(argv)
    try:
        manifest = TRAVEL / "Build-info.json"
        previous = json.loads(manifest.read_text()) if manifest.exists() else None
        if args.refresh:
            data, meta = refresh()
        else:
            data = {name: (TRAVEL / "Upstream" / name).read_bytes() for name in SOURCES}
            meta = json.loads((TRAVEL / "Upstream/Sources.json").read_text())
        output, info = build(data, meta, load_inputs(), previous)
        payloads = {OUTPUT: output, "Travel/Build-info.json": (json.dumps(info, indent=2) + "\n").encode()}
        if args.refresh:
            payloads.update({"Travel/Upstream/" + name: value for name, value in data.items()})
            payloads["Travel/Upstream/Sources.json"] = (json.dumps(meta, indent=2) + "\n").encode()
        base.publish_files(ROOT, payloads)
    except (base.BuildError, OSError, ValueError, KeyError) as exc:
        print(f"Travel build failed; previous files retained: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"rules": info["rule_count"], "sha256": info["output"]["sha256"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
