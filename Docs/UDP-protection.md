# Mobile UDP protection, v21

Reviewed on 2026-11-23 (UTC+8). This update preserves the existing routing modes,
manual node selection, DNS settings and ordinary direct-routing exceptions.

## Endpoint scope

`Rules/UDP-protection.list` rejects UDP to two exact hostnames and four single
IP addresses. It is shared by daily iOS, mainland iOS and Android. No Cloudflare
network range, wildcard hostname, general UDP port or device-wide UDP ban is added.
TCP keeps its prior policy; the mainland profile's earlier destination denies
still take precedence.

| Host | A | AAAA |
|---|---|---|
| stun.cloudflare.com | 162.159.207.0 | 2606:4700:49:: |
| turn.cloudflare.com | 141.101.90.1 | 2a06:98c1:3200::1 |

Both Cloudflare DoH (`https://1.1.1.1/dns-query`) and Google DoH
(`https://dns.google.com/resolve`) returned the same A/AAAA records with DNS status
0 and authenticated-data true during this review. The host's synthetic DNS
addresses were not used. These are reviewed DNS snapshots, not a promise that
the service will never change addresses. Weekly builds validate the curated list;
they do not silently add new DNS answers.

[Cloudflare's service documentation](https://developers.cloudflare.com/realtime/turn/)
lists STUN UDP/3478 and TURN UDP/3478 and UDP/443, alongside TCP/TLS alternatives.
The endpoint rules cover UDP at any port to avoid relying on port 443 alone.
Other STUN providers, peer addresses and future endpoints are outside this list.

## Android fallback handling

In rule mode, Mihomo skips a matched proxy that does not support UDP. Without a
following rejection, even `MATCH,PROXY` can be skipped and the core can select
DIRECT. See the [routing implementation](https://github.com/MetaCubeX/mihomo/blob/v1.19.33/tunnel/tunnel.go#L615).

The new profile follows both the Priority-proxy and Services proxy rules with an
UDP rejection for the same rule set. This catches skipped requests before later
direct rules. A final `MATCH,REJECT` catches an unsupported final proxy as well.
Supported UDP, TCP, LAN and intentional ordinary direct destinations retain their
previous policies. Rule caches for the priority sets use `-v21.yaml` paths.

Update the complete Android profile, not only its downloaded rule providers:
the fallback guards live in the profile's `rules` array. Global remains the
default and still uses GLOBAL -> PROXY. Global mode does not execute these rules;
use rule mode to activate the endpoint blocks and fallback guards. App exclusions
in the Android VPN client require separate device verification.

## iOS and device verification

Both iOS profiles retain `udp-policy-not-supported-behaviour = REJECT`. The daily
profile retains `FINAL,DIRECT`; unrelated or unknown destinations can still go
direct. Mainland retains `FINAL,PROXY`, and `cloudflare-cn.com` still uses the
selected Home node. An unknown mainland destination can reach Home rather than
being rejected. Neither list implements an app-specific network permission.

Use Shadowrocket Global Routing -> Config for these rules. The earlier global
Proxy-mode blocking experiment did not pass on the user's device; this update
does not claim cross-mode blocking. After updating, stop and restart the client
connection, and inspect new connection logs for the matched rule and actual
policy. Static tests and Mihomo syntax checks do not validate an iPhone runtime.

Blocking these shared endpoints may affect other apps' voice/video calls or P2P
connections. They may use a relay/TCP alternative, become slower or fail. This
update does not enable a device-wide STUN toggle, change VPN capture settings,
or guarantee that every WebRTC connection is blocked.
