"""Validate the small, reviewed UDP endpoint list shared by mobile profiles."""

if __package__:
    from . import build as base
else:
    import build as base

SOURCE = "Rules/UDP-protection.list"
HOSTS = ("stun.cloudflare.com", "turn.cloudflare.com")
ADDRESSES = ("162.159.207.0/32", "2606:4700:49::/128",
             "141.101.90.1/32", "2a06:98c1:3200::1/128")
EXPECTED = [f"AND,((PROTOCOL,UDP),(DOMAIN,{host})),REJECT-NO-DROP" for host in HOSTS]
EXPECTED += [f"AND,((PROTOCOL,UDP),(IP-CIDR,{address},no-resolve)),REJECT-NO-DROP"
             for address in ADDRESSES]


def load():
    text = (base.ROOT / SOURCE).read_text(encoding="utf-8")
    lines = base.active(text.splitlines())
    if lines != EXPECTED:
        raise base.BuildError("UDP protection differs from the reviewed endpoint scope")
    return lines, {"source": SOURCE, "sha256": base.sha256(text.encode()),
                   "rules": len(lines), "reviewed_on": "2026-11-23"}
