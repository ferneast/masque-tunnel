# masque-tunnel

A high-performance MASQUE tunnel — **CONNECT-UDP** ([RFC 9298](https://datatracker.ietf.org/doc/html/rfc9298)) and **CONNECT-IP** ([RFC 9484](https://datatracker.ietf.org/doc/html/rfc9484)) — with client and server in a single binary.

Tunnels traffic through HTTP/3 (QUIC) DATAGRAM frames on port 443, making it indistinguishable from normal HTTPS traffic. CONNECT-UDP forwards a single UDP flow (ideal for wrapping WireGuard); CONNECT-IP is a full-tunnel VPN that carries arbitrary IP packets over a TUN device. Built on [quinn](https://github.com/quinn-rs/quinn) + [h3](https://github.com/hyperium/h3) with rustls/aws-lc-rs.

## Background

`masque-tunnel` was extracted from [Xlarva](https://xlarva.app/), a multi-platform WireGuard client for iOS, macOS, and tvOS. While building Xlarva's obfuscation features, we needed an RFC-compliant way to wrap WireGuard's UDP traffic inside an encrypted, indistinguishable-from-HTTPS transport. The popular [`wstunnel`](https://github.com/erebe/wstunnel) project covers TCP-style encapsulation over WebSockets, but it doesn't preserve UDP semantics — turning a UDP-only protocol like WireGuard into a TCP-over-TCP nightmare on lossy networks.

MASQUE solves exactly this: CONNECT-UDP ([RFC 9298](https://datatracker.ietf.org/doc/html/rfc9298)) carries UDP datagrams natively over HTTP/3 / QUIC, and CONNECT-IP ([RFC 9484](https://datatracker.ietf.org/doc/html/rfc9484)) carries whole IP packets — the same protocol family used by Apple iCloud Private Relay and Cloudflare WARP. We built this so any Xlarva user — or anyone who wants a self-hosted, RFC-standard alternative to closed proxy services — can stand up their own relay in minutes.

## Features

- **CONNECT-UDP ([RFC 9298](https://datatracker.ietf.org/doc/html/rfc9298))** — tunnel a single UDP flow over HTTP/3 QUIC DATAGRAM frames (e.g. WireGuard obfuscation)
- **CONNECT-IP ([RFC 9484](https://datatracker.ietf.org/doc/html/rfc9484))** — full-tunnel VPN over a TUN device, dual-stack (IPv4 + IPv6), with declarative address assignment and route advertisement capsules ([RFC 9297](https://datatracker.ietf.org/doc/html/rfc9297))
- **Client + Server** — single binary with `client` / `client-ip` / `server` subcommands
- **Obfuscation** — traffic appears as standard HTTPS/QUIC on port 443
- **Decoy site** — anything that is not an authenticated tunnel session is answered as an ordinary web server would, so an active probe sees a website rather than a proxy ([details](#decoy-site---masquerade-dir----masquerade-url))
- **Handshake that outgrows the first datagram** — the PQ key share pushes the ClientHello past one QUIC Initial, so the SNI is not in the first datagram that on-path SNI filters typically inspect ([details](#sni-placement-in-the-handshake))
- **Authentication** — optional Bearer token for client verification, compared in constant time
- **Full-tunnel client extras** — `--redirect-gateway` to take over the default route, `--dns` to set system resolvers (both reverted on exit)
- **Happy Eyeballs ([RFC 8305](https://datatracker.ietf.org/doc/html/rfc8305))** — dual-stack clients race IPv4/IPv6 handshakes so a dead family never wedges connect
- **RFC-correct hop handling** — ICMP Packet Too Big on oversized packets and hop-count decrement on encapsulation ([RFC 9484 §7.1](https://datatracker.ietf.org/doc/html/rfc9484#section-7.1))
- **Reconnects that keep the tunnel IP** — the client asks for the address it already holds, and the server hands it back even if another session picked it up after a restart ([details](#address-stability-across-reconnects))
- **Auto-reconnect** — exponential backoff by default; embedders can instead drive each retry themselves ([details](#reconnect-control))
- **Static binaries** — musl-linked, runs on any Linux (including RouterOS containers); iOS/tvOS static library for `NEPacketTunnelProvider`

## Quick Start

### CONNECT-UDP (single UDP flow, e.g. WireGuard)

Server:

```bash
masque-tunnel server \
  --listen [::]:443 \
  --cert cert.pem --key key.pem \
  --auth-token your-secret-token
```

Client — exposes a local UDP endpoint that tunnels to `10.0.0.1:51820` through the proxy:

```bash
masque-tunnel client \
  --listen 127.0.0.1:51820 \
  --proxy-url https://your-server.com \
  --target 10.0.0.1:51820 \
  --auth-token your-secret-token
```

### CONNECT-IP (full-tunnel VPN)

Server — hand out addresses from a pool and forward via the kernel (see [CONNECT-IP server setup](#connect-ip-server-setup) for forwarding + NAT):

```bash
masque-tunnel server \
  --listen [::]:443 \
  --cert cert.pem --key key.pem \
  --auth-token your-secret-token \
  --ip-pool 10.99.0.0/24 \
  --ip6-pool fd00:99::/64
```

Client — creates a TUN device with a proxy-assigned address and routes all traffic through it (needs root):

```bash
sudo masque-tunnel client-ip \
  --proxy-url https://your-server.com \
  --auth-token your-secret-token \
  --redirect-gateway
```

## Usage

```
MASQUE tunnel: CONNECT-UDP (RFC 9298) and CONNECT-IP (RFC 9484)

Usage: masque-tunnel <COMMAND>

Commands:
  client     Run as MASQUE CONNECT-UDP client
  client-ip  Run as MASQUE CONNECT-IP client: a full-tunnel VPN over a local TUN device (requires root to create the TUN)
  server     Run as MASQUE proxy server (CONNECT-UDP always; CONNECT-IP with --ip-pool)
```

### `client` options (CONNECT-UDP)

| Flag | Short | Description | Required |
|------|-------|-------------|----------|
| `--listen` | `-l` | Local UDP listen address | yes |
| `--proxy-url` | `-p` | MASQUE proxy server URL | yes |
| `--target` | `-t` | Target UDP endpoint (host:port) | yes |
| `--sni` | | TLS SNI override for domain fronting | no |
| `--auth-token` | | Bearer token for authentication | no |
| `--ca` | | CA certificate PEM to verify the server (default: system roots) | no |
| `--insecure` | | Skip server certificate verification | no |

### `client-ip` options (CONNECT-IP full tunnel)

| Flag | Short | Description | Default |
|------|-------|-------------|---------|
| `--proxy-url` | `-p` | MASQUE proxy server URL | required |
| `--sni` | | TLS SNI override | none |
| `--auth-token` | | Bearer token for authentication | none |
| `--header` | | Extra `Name: Value` header on the CONNECT-IP request, repeatable; the first of a name replaces the built-in header of that name (`--auth-token`'s included), repeats are appended | none |
| `--ca` | | CA certificate PEM to verify the server | system roots |
| `--insecure` | | Skip server certificate verification | off |
| `--mtu` | | TUN device MTU (must fit a QUIC DATAGRAM) | `1280` |
| `--tun-name` | | TUN device name (Linux: any; macOS: `utunN`) | auto |
| `--redirect-gateway` | | Take over the host default route when the proxy advertises a full tunnel; reverted on exit | off |
| `--dns` | | System resolver(s) to install while up, restored on exit (repeatable) | none |
| `--preferred-address` | | Tunnel address to request on a cold start, before any is assigned (repeatable, one per family) | no preference |

Both clients resolve trust the same way: server verification defaults to the OS verifier (Security.framework on macOS/iOS/tvOS, CryptoAPI on Windows, the distro CA bundle on Linux), so a public ACME (Let's Encrypt) certificate is trusted out of the box with no flags at all, and a CA distrust shipped by the OS vendor applies without rebuilding the client. A Linux host with no CA bundle at all (a `FROM scratch` container, RouterOS) falls back to the Mozilla list compiled into the binary and logs a warning; that list only changes when the binary is rebuilt, so mount a CA bundle (and point `SSL_CERT_FILE` at it) where you can. Use `--ca` for a private CA or `--insecure` for self-signed testing.

### `server` options

| Flag | Short | Description | Default |
|------|-------|-------------|---------|
| `--listen` | `-l` | Listen address | `[::]:443` |
| `--cert` | | TLS certificate PEM file | required |
| `--key` | | TLS private key PEM file | required |
| `--auth-token` | | Required Bearer token | none |
| `--ip-pool` | | Enable CONNECT-IP with this IPv4 pool (CIDR) | off |
| `--ip6-pool` | | Enable CONNECT-IP with this IPv6 pool (CIDR) | off |
| `--ip-mtu` | | MTU of the CONNECT-IP TUN device | `1280` |
| `--ip-tun-name` | | Name for the CONNECT-IP TUN device | auto |
| `--ip-routes-file` | | File of routes to advertise (one CIDR per line) — split tunnel | full tunnel |
| `--dns-assign` | | DNS resolver(s) to advertise to clients (repeatable) | none |
| `--ip-allow-private` | | Let clients reach private ranges (RFC 1918/CGN/ULA) behind the server | blocked |
| `--masquerade-dir` | | Serve this directory to non-tunnel requests | built-in page |
| `--masquerade-url` | | Redirect (302) non-tunnel requests here instead | off |
| `--server-header` | | Value for the `Server` response header, e.g. `nginx` | none sent |

CONNECT-UDP is always served. CONNECT-IP is enabled only when `--ip-pool` and/or `--ip6-pool` is given; without a pool, `connect-ip` requests are rejected.

### Decoy site (`--masquerade-dir` / `--masquerade-url`)

Every request that does not become an authenticated tunnel session is answered as an ordinary web server would. This matters because a proxy that replies `405 Method Not Allowed` to a plain `GET /`, or `407 Proxy Authentication Required` to a wrong token, has identified itself to anyone who asks — and an IP blocklisting, unlike SNI-based filtering, does not expire. The same reasoning drives Trojan's nginx fallback, Hysteria 2's `masquerade:` block, and VLESS+REALITY.

Three modes:

- **`--masquerade-dir <path>`** — serve files from a directory, `index.html` for directory paths. Path traversal is refused in every encoding, and files over 8 MB are treated as absent.
- **`--masquerade-url <url>`** — answer everything with a `302` to an absolute URL.
- **neither** — a built-in placeholder page at `/` and a `404` elsewhere.

Two properties are load-bearing and covered by `tests/masquerade.rs`: a rejected tunnel request and a plain fetch of the same path produce **byte-identical** responses, and no response names this product. Set `--server-header` to whatever the decoy content should look like it is being served by; it is applied to tunnel responses too, so the two cannot be told apart by it.

The tradeoff for operators: a wrong `--auth-token` no longer produces a distinct error. The client reports the status it got and lists the possible causes, but the server cannot say "bad token" without also saying it to a prober. Server logs still record `Auth failed, serving decoy`.

### SNI placement in the handshake

A QUIC Initial packet is encrypted with keys derived from the destination connection ID and a fixed, published salt, so any observer on the path can decrypt it and read the SNI. On-path middleboxes are known to filter QUIC connections this way; a match typically drops every packet of the `(src IP, dst IP, dst port)` triple for some minutes, which presents as "the tunnel died and came back a few minutes later".

Such filters commonly inspect only the **first datagram** of a flow and do not reassemble a ClientHello spread across several. This build enables rustls's `prefer-post-quantum`, which offers `X25519MLKEM768` first; its ~1216-byte key share pushes the ClientHello over the ~1200-byte Initial budget, so the handshake occupies two datagrams and the SNI is not in the one being read. `tests/initial_flight.rs` asserts the spill, and fails if a dependency change quietly shrinks the ClientHello again.

Two caveats worth being clear about. This exploits an implementation shortcut, not a protocol property — it holds until the filter learns to reassemble. And SNI filtering of this kind is usually *blocklist*-based: a domain that was never listed was never being filtered on SNI, so this is insurance against your domain being added, not necessarily a fix for a connection failing today. It also costs ~1.2 KB per handshake, and does nothing about an IP-level block.

### DNS assignment (`--dns-assign`)

RFC 9484 assigns addresses and routes but no resolver, so a CONNECT-IP client otherwise needs `--dns` to know what DNS to use. `--dns-assign <addr>` (repeatable, IPv4/IPv6) makes the server advertise resolvers in a **DNS_ASSIGN capsule** ([draft-ietf-masque-connect-ip-dns-07](https://datatracker.ietf.org/doc/draft-ietf-masque-connect-ip-dns/07/)); a client that wasn't given its own `--dns` adopts them automatically. This is a minimal profile (plain Do53 addresses — no encrypted-DNS/SVCB or search domains yet). The server advertises its resolvers as serving every name (the DNS root as internal domain). A capsule may carry several DNS configurations; the client adopts the resolvers of those serving every name and ignores, with a warning, those scoped to specific internal domains, since split DNS is not supported.

An explicit `--dns` on the client is permanent and always wins. An adopted set is treated as proxy state instead: a later `DNS_ASSIGN` naming different resolvers replaces it in place, so a client reconnecting to a reconfigured proxy follows the change rather than holding a resolver that has moved. An empty `DNS_ASSIGN` — the draft's withdrawal signal — drops the adopted set and restores the system's original resolver; so does one carrying only resolvers this minimal profile can't use (encrypted DNS without plain addresses), since each `DNS_ASSIGN` supersedes the last.

The draft has no IANA-assigned capsule type yet, so both ends use the **provisional codepoint `0x1ACE_79EC`** that the draft itself specifies (`CAPSULE_DNS_ASSIGN` in `src/capsule.rs`). Other implementations of the draft use the same value; it **must** be changed once the draft is published as an RFC, when IANA assigns a smaller one.

### Split tunnel (`--ip-routes-file`)

By default the server advertises a full tunnel (`0.0.0.0/0` and/or `::/0`). To route only specific prefixes through the tunnel, pass `--ip-routes-file` with one CIDR per line (`#` comments and blank lines ignored, IPv4/IPv6 mixed):

```
# only these go through the tunnel
10.8.0.0/16
172.16.0.0/12
2001:db8:abcd::/48
```

The server sends these as the RFC 9484 ROUTE_ADVERTISEMENT (each advertisement is the complete set, per §4.7.3). The client installs exactly these prefixes as direct routes via the TUN and leaves the host's default route untouched — so a split tunnel needs no `--redirect-gateway`. The file is read once at startup; a route with no matching assigned address family is skipped.

### Address stability across reconnects

A tunnel that renumbers on every reconnect breaks every connection running over it, so the client asks to keep the address it already has. On reconnect it puts its currently held address in the `ADDRESS_REQUEST` (RFC 9484 §4.7.2); on a cold start it asks for `--preferred-address` if given, else the all-zero "no preference". The server grants any request that names a valid host address of its pool, including one still held by a session whose QUIC connection has not been reaped yet — which is exactly the reconnecting client's own previous session.

That reclaim also covers a case a proxy restart creates: the lease table is lost, so another client may have been handed the address in the meantime. The proxy hands it back to the client that asks for it by name and tells the current holder, which drops the address, takes a replacement from the pool — usually the requester's freed one, making it a swap — and receives an unsolicited `ADDRESS_ASSIGN` with its new set. Without that notification the loser's downstream would point at the new owner while its own connection stayed up: a silent blackhole with no reason to reconnect.

The client is correspondingly careful about its own reconnects. It caches the whole address set the last established tunnel resolved — not just the one that carried it — and dials that set if DNS is slow or failing, because with `--redirect-gateway` the tunnel's routes (and any `--dns` takeover, or the proxy-pushed resolver on iOS) intentionally stay installed while it is down, so the resolver may be unreachable exactly when it is needed. Keeping the full set matters when the path changes at the same time: a reconnect onto a Wi-Fi with no IPv6 can still reach the A record with the resolver down. A fresh answer, when one arrives, leads the order — `getaddrinfo` filters and ranks by the families the current path actually carries (RFC 6724), so it, not the cache, is the side that knows an address has stopped being reachable. For the same reason the client pins *every* candidate proxy address to the real gateway, not just the connected one, so a reconnect that lands on a different DNS answer or address family still escapes the split default.

Happy Eyeballs stays honest across all of this: a candidate wins the race only once its handshake completes, never on the connection object that 0-RTT resumption hands back before any packet has been acknowledged. Each attempt is also bounded at 10 seconds, so a candidate with no route on the current path — every send failing locally with `EHOSTUNREACH` — cannot hold up a reconnect that has no other candidate to fall back to.

### Destination filtering

Besides source validation (a packet whose source is not the session's assigned address is dropped — RFC 9484 §11 / BCP 38), the server filters upstream packets by destination before they reach the TUN:

- **Always dropped**: loopback, link-local (`169.254.0.0/16` incl. the cloud metadata service `169.254.169.254`, `fe80::/10`), the Alibaba Cloud metadata address `100.100.100.200`, multicast, broadcast, unspecified, `0.0.0.0/8`, and IPv4-mapped IPv6.
- **Dropped by default, opt-in via `--ip-allow-private`**: private ranges behind the server — RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), CGN `100.64.0.0/10`, and IPv6 ULA `fc00::/7`. This keeps tunneled clients out of the server's VPC/LAN through NAT unless LAN access is intended.
- **Always reachable**: the tunnel's own address pools (server gateway, other clients) and any `--dns-assign` resolvers, even when they sit in private space.

### TLS Certificate

```bash
# Self-signed (testing — pair with the client's --insecure)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout key.pem -out cert.pem -days 365 -nodes -subj '/CN=masque-proxy'

# Let's Encrypt (production)
sudo certbot certonly --standalone -d your-domain.com
```

### Firewall

```bash
# QUIC uses UDP, not TCP
sudo ufw allow 443/udp
```

### CONNECT-IP server setup

A CONNECT-IP server routes client traffic to the internet through the kernel, so it needs IP forwarding and NAT for the pools. The kernel's forwarding also performs the [RFC 9484 §7.1](https://datatracker.ietf.org/doc/html/rfc9484#section-7.1) hop-count decrement for transited packets.

```bash
# Forwarding (both families)
sudo sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

# NAT the pools out your uplink (replace eth0)
sudo iptables  -t nat -A POSTROUTING -s 10.99.0.0/24 -o eth0 -j MASQUERADE
sudo ip6tables -t nat -A POSTROUTING -s fd00:99::/64  -o eth0 -j MASQUERADE
```

### Tuning for High Throughput

The kernel UDP socket buffer defaults (`net.core.rmem_max` ≈ 208 KB on most Linux distros) are too small for sustained QUIC traffic and become the first bottleneck above ~100 Mbps. Raise them on **both** endpoints:

```bash
sudo sysctl -w net.core.rmem_max=67108864 net.core.rmem_default=16777216
sudo sysctl -w net.core.wmem_max=67108864 net.core.wmem_default=16777216
# Persist across reboots: drop the same lines into /etc/sysctl.d/999-masque.conf
```

Two things make that persistence easy to get wrong. Files in `/etc/sysctl.d/` are applied in filename order, so a `99-masque.conf` loses to the `99-sysctl.conf` most distros ship — use a `999-` prefix. And `/etc/sysctl.conf` is applied *last* of all, overriding everything in `/etc/sysctl.d/`; several cloud images (Alibaba, Tencent, AWS Debian) set `net.core.wmem_max=4194304` there, which silently undoes the tuning. Comment those lines out, run `sudo sysctl --system`, and verify the runtime values with `sudo sysctl net.core.rmem_max net.core.wmem_max` rather than trusting the file.

To confirm it reached the socket, check the receive buffer of the running server: `sudo ss -ulnpm | grep -A1 :443` should show `rb16777216` and `d0` (no drops), not the default `rb212992`.

QUIC starts with an optimistic 1352-byte MTU and adapts via path MTU discovery. Set the tunneled interface (WireGuard MTU, or the CONNECT-IP `--mtu`) to **1280** so packets fit inside a QUIC DATAGRAM on typical paths; a packet too large for one datagram is answered with an ICMP Packet Too Big rather than dropped silently, but sizing it down avoids the round trip.

### systemd Service

CONNECT-UDP only:

```ini
# /etc/systemd/system/masque-tunnel.service
[Unit]
Description=MASQUE tunnel
After=network.target

[Service]
ExecStart=/usr/local/bin/masque-tunnel server \
  --listen [::]:443 \
  --cert /etc/letsencrypt/live/your-domain.com/fullchain.pem \
  --key /etc/letsencrypt/live/your-domain.com/privkey.pem \
  --auth-token your-secret-token
Restart=always
User=root
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

For CONNECT-IP, add the pool flags to `ExecStart`, grant `CAP_NET_ADMIN` (for the TUN), and set up forwarding + NAT via `ExecStartPre`/`ExecStartPost`:

```ini
ExecStartPre=/sbin/sysctl -qw net.ipv4.ip_forward=1
ExecStartPre=/sbin/sysctl -qw net.ipv6.conf.all.forwarding=1
ExecStart=/usr/local/bin/masque-tunnel server \
  --listen [::]:443 --cert … --key … --auth-token … \
  --ip-pool 10.99.0.0/24 --ip6-pool fd00:99::/64
ExecStartPost=-/bin/sh -c 'iptables -t nat -C POSTROUTING -s 10.99.0.0/24 -o eth0 -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 10.99.0.0/24 -o eth0 -j MASQUERADE'
ExecStartPost=-/bin/sh -c 'ip6tables -t nat -C POSTROUTING -s fd00:99::/64 -o eth0 -j MASQUERADE 2>/dev/null || ip6tables -t nat -A POSTROUTING -s fd00:99::/64 -o eth0 -j MASQUERADE'
# …
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
```

## Apple Platform Integration

**CONNECT-UDP** — on Apple platforms you can route a UDP flow through the proxy natively with `NWConnection` + `ProxyConfiguration`, no client binary needed:

```swift
import Network

let proxyUrl = URL(string: "https://your-server.com")!
let parameters = NWParameters.udp

let relayHop = ProxyConfiguration.RelayHop(
    http3RelayEndpoint: .url(proxyUrl),
    additionalHTTPHeaderFields: ["proxy-authorization": "Bearer your-secret-token"]
)
let proxyConfig = ProxyConfiguration(relayHops: [relayHop])
let privacyContext = NWParameters.PrivacyContext(description: "MASQUE proxy")
privacyContext.proxyConfigurations = [proxyConfig]
parameters.setPrivacyContext(privacyContext)

let connection = NWConnection(host: "10.0.0.1", port: 51820, using: parameters)
connection.start(queue: .global(qos: .userInitiated))
```

**CONNECT-IP** — the full-tunnel client is exposed as a C ABI (`src/ffi.rs`, header in `include/masque_ffi.h`) for use inside a `NEPacketTunnelProvider`. The host hands the Rust core a `dup` of the provider's utun file descriptor via `masque_client_ip_start`, and programs `NEIPv4Settings` / routes / DNS from the `on_addresses`, `on_routes`, and `on_dns` callbacks; `masque_client_ip_stop` tears it down. Two calls handle the platform's habit of changing things underneath a live tunnel: `masque_client_ip_update_tun_fd` swaps in a replacement fd after a settings apply rebuilds the interface, without dropping the QUIC connection, and `masque_client_ip_reconnect` forces an immediate redial when the provider sees a path change. A provider that resolves the proxy's name itself — with `includeAllNetworks` the system can refuse the queries behind `getaddrinfo` — passes the addresses to `masque_client_ip_start`, and to `masque_client_ip_set_proxy_addresses` before each reconnect. Build the static library for the Apple targets (`crate-type = ["staticlib"]`) and wrap it in an xcframework (`build_xcframework.sh`).

#### Reconnect control

`masque_client_ip_start` takes an `auto_reconnect` flag. With it set the client retries dropped tunnels itself with exponential backoff, which is what the CLI does and what a simple embedder wants.

An iOS provider usually wants the opposite. It may need to set `reasserting`, or rebuild platform state, before a redial can succeed — and the Rust core cannot do that on its own. With `auto_reconnect` false, each drop instead fires the `on_retry` callback and the client holds, keeping its QUIC configuration, TUN binding, and assigned addresses, until the host calls `masque_client_ip_reconnect`. The host owns the retry decision, and the same call doubles as the release.

Nothing throttles that loop on the Rust side: if a retry fails, `on_retry` fires again as soon as the attempt does, which for an immediately-refused path (no network, bad token) can be milliseconds. A host driving retries itself should apply its own backoff and give up after a bounded number of attempts rather than reconnecting unconditionally.

## Build from Source

```bash
cargo build --release
```

That builds for the host with fat LTO. For a portable Linux server binary, build against musl so the result is fully static and runs on any distro regardless of its glibc version:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

Cross-compiling to that target from macOS works with [`cargo-zigbuild`](https://github.com/rust-cross/cargo-zigbuild) (`brew install zig && cargo install cargo-zigbuild`, then `cargo zigbuild` in place of `cargo build`). Verify the result with `file` — it should say `statically linked`. The crate also builds a `staticlib` for the iOS/tvOS FFI.

> **Note:** the `h3` crate (0.0.8) is vendored under `vendor/h3` (via `[patch.crates-io]`) with `connect-ip` added to its closed `:protocol` pseudo-header enum — upstream only accepts `webtransport`/`connect-udp` and rejects `connect-ip` with `H3_MESSAGE_ERROR` before the request reaches the handler.

## Architecture

```
src/
├── main.rs          # CLI entry point (client / client-ip / server)
├── lib.rs           # Library root; gates the server modules off non-desktop targets
├── client.rs        # CONNECT-UDP client: local UDP ↔ QUIC DATAGRAM
├── ip_client.rs     # CONNECT-IP client: TUN ↔ QUIC DATAGRAM + capsules (full-tunnel VPN)
├── server.rs        # Server: auth + CONNECT-UDP forwarding + CONNECT-IP dispatch
├── ip_server.rs     # CONNECT-IP server: TUN, address pools, downstream routing
├── masquerade.rs    # Decoy site served to everything that is not a tunnel session
├── capsule.rs       # RFC 9297 capsule framing + RFC 9484 ADDRESS/ROUTE capsules
├── icmp.rs          # ICMP Packet Too Big generation (RFC 9484 §7.1)
├── route.rs         # Host route management (client full-tunnel redirect)
├── dns.rs           # System DNS takeover (client)
├── tun_platform.rs  # TUN backend (desktop: create; iOS/tvOS: adopt host fd)
├── ffi.rs           # C ABI for iOS/tvOS NEPacketTunnelProvider
└── common.rs        # varint/datagram codec, hop-limit decrement, path parsing
vendor/h3/           # h3 0.0.8 patched to accept the connect-ip :protocol
```

### CONNECT-UDP flow

```
WireGuard ──UDP──▶ client ──QUIC/H3──▶ server ──UDP──▶ target
           (local)          (port 443)          (e.g. WireGuard peer)
```

1. Client binds a local UDP socket and sends an HTTP/3 extended CONNECT (`:protocol = connect-udp`) with path `/.well-known/masque/udp/{host}/{port}/`.
2. Server replies `200`, opens a UDP socket to the target, and forwards bidirectionally over QUIC DATAGRAM frames (RFC 9297 quarter-stream-id + context-id).

### CONNECT-IP flow

```
apps ──▶ TUN ──▶ client ──QUIC/H3──▶ server ──▶ TUN ──▶ kernel forward + NAT ──▶ internet
             (IP packets)  (port 443)      (assigned pool)
```

1. Client sends an extended CONNECT (`:protocol = connect-ip`) with path `/.well-known/masque/ip/%2A/%2A/` (the `*` wildcards percent-encoded, per [RFC 9484 Errata 8444](https://www.rfc-editor.org/errata/eid8444)).
2. Server replies `200`; the client then sends an `ADDRESS_REQUEST` on the request stream, one entry per family — asking for the address it already holds (on a reconnect), else `--preferred-address`, else the all-zero "no preference".
3. Server answers with an `ADDRESS_ASSIGN` (a /32 and/or /128 from its pool, echoing the Request IDs), a `ROUTE_ADVERTISEMENT` (the default route, or the `--ip-routes-file` set), and a `DNS_ASSIGN` if `--dns-assign` is configured.
4. Client brings up a TUN with the assigned address; IP packets travel as QUIC DATAGRAMs (context-id 0), while capsules travel on the request stream.
5. The server writes upstream packets to a shared TUN (source-validated against the assigned address, destination-filtered per the policy above) and routes downstream packets by destination; the kernel handles forwarding, NAT, and the hop-count decrement.

Both address and route capsules are **declarative**: each one carries the complete current set, and either side reconciles to match rather than accumulating. A later `ADDRESS_ASSIGN` renumbers the live TUN in place (keeping the device and its routes), and an empty one withdraws everything.

## Standards conformance

The CONNECT-IP implementation targets the full-tunnel VPN case. It implements
extended CONNECT with `:protocol = connect-ip`, the Capsule Protocol
([RFC 9297](https://datatracker.ietf.org/doc/html/rfc9297)) with unknown-type
skipping, the `ADDRESS_ASSIGN` / `ADDRESS_REQUEST` / `ROUTE_ADVERTISEMENT`
capsules ([RFC 9484 §4.7](https://datatracker.ietf.org/doc/html/rfc9484#section-4.7)),
IP packets in HTTP Datagrams (context ID 0), dual-stack addressing,
source-address validation of upstream packets
([§8.1](https://datatracker.ietf.org/doc/html/rfc9484#section-8.1)), and the ICMP
Packet Too Big / hop-limit handling of
[§7.1](https://datatracker.ietf.org/doc/html/rfc9484#section-7.1).

Relative to RFC 9484, the following is **not** implemented:

- **Scoped requests.** Only the full-tunnel wildcard request
  (`/.well-known/masque/ip/%2A/%2A/`, target and IP protocol both `*`; a literal
  `*` from a pre-errata client is accepted too) is served. A
  request naming a specific target IP or IP protocol is rejected with `400`
  ([§4.1](https://datatracker.ietf.org/doc/html/rfc9484#section-4.1) permits a
  proxy to refuse these). There is no per-flow or per-protocol packet filtering.
- **Prefix assignment.** Only single host addresses are handed out (`/32` and/or
  `/128`), one per family. The prefix length in an `ADDRESS_REQUEST` is ignored
  rather than honored or refused — a request is matched on its address alone,
  and the answer always carries the host prefix length. Assigning a shorter
  prefix to route a subnet behind the client is not supported. (Requesting a
  *specific* address is — see
  [Address stability](#address-stability-across-reconnects).) A request naming
  an address outside the pool is refused with an all-zero `AssignedAddress`, as
  [§4.7.1](https://datatracker.ietf.org/doc/html/rfc9484#section-4.7.1) allows.
- **Per-protocol routes.** `ROUTE_ADVERTISEMENT` always uses IP Protocol `0`
  (all protocols); the per-protocol scoping the capsule allows is not produced.
- **Bidirectional / client-as-router.** The client only consumes
  `ADDRESS_ASSIGN` and `ROUTE_ADVERTISEMENT`; it never advertises routes to the
  server and ignores an inbound `ADDRESS_REQUEST`. The symmetric site-to-site
  model (either endpoint routing on the other's behalf) is not implemented.
- **ECN.** ECN bits are not mapped between the inner IP packet and the outer
  QUIC datagram ([RFC 6040](https://datatracker.ietf.org/doc/html/rfc6040)).

**DNS assignment** is a separate, non-RFC extension via
[draft-ietf-masque-connect-ip-dns-07](https://datatracker.ietf.org/doc/draft-ietf-masque-connect-ip-dns/07/)
using the draft's provisional capsule codepoint — see
[DNS assignment](#dns-assignment---dns-assign) above.

## License

BSD-2-Clause
