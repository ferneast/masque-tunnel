//! CONNECT-IP client (RFC 9484) on the quinn / h3 stack.
//!
//! Tunnels IP packets between a local TUN device and a MASQUE proxy. The TUN
//! device is created only after the proxy sends ADDRESS_ASSIGN, so the
//! interface always carries the proxy-assigned address(es). Across reconnects
//! the device is kept if the assignment is unchanged, preserving any routes the
//! operator added on top of it. Capsules arrive on the CONNECT-IP request
//! stream body (h3 DATA frames); IP packets travel on raw QUIC DATAGRAMs with
//! the RFC 9297 quarter-stream-id prefix and a context ID of 0.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use futures_util::stream::FuturesUnordered;
use futures_util::StreamExt;
use tun_rs::AsyncDevice;

use crate::capsule::*;
use crate::common::*;

/// Proxy addresses a host resolved, for the next attempt to dial instead of
/// looking the name up; an attempt that finds none here does its own lookup.
/// For a host whose own resolver works where `getaddrinfo` does not (an Apple
/// tunnel provider with `includeAllNetworks`). The host may replace them at any
/// time, typically right before it asks for a reconnect.
#[derive(Default)]
pub struct HostAddresses(std::sync::Mutex<Vec<IpAddr>>);

impl HostAddresses {
    pub fn new(addrs: Vec<IpAddr>) -> Self {
        Self(std::sync::Mutex::new(addrs))
    }

    pub fn set(&self, addrs: Vec<IpAddr>) {
        *self.0.lock().unwrap() = addrs;
    }

    fn take(&self) -> Vec<IpAddr> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

/// CONNECT-IP client configuration parsed from CLI arguments.
pub struct IpClientConfig {
    pub proxy_url: String,
    /// Proxy addresses the host resolved itself (see `HostAddresses`). Left
    /// empty, every attempt looks the name up here.
    pub proxy_addresses: std::sync::Arc<HostAddresses>,
    pub sni: Option<String>,
    pub auth_token: Option<String>,
    /// Extra HTTP headers to put on the CONNECT-IP request, in operator order.
    /// A self-hosted proxy — or a reverse proxy, CDN, or WAF in front of one —
    /// may gate access on something other than the Bearer token this client
    /// derives from `auth_token`. Applied after the built-in headers, so the
    /// first entry of a given name replaces what the client would otherwise
    /// send under that name (`proxy-authorization` included) and later entries
    /// of the same name are appended, which is how HTTP expresses a
    /// multi-valued field. Syntactically invalid names or values are dropped
    /// with a warning instead of failing the connect.
    pub extra_headers: Vec<(String, String)>,
    pub insecure: bool,
    pub ca: Option<String>,
    /// MTU for the TUN device. Must not exceed what a QUIC DATAGRAM on the
    /// proxy path can carry (~1300 bytes with the default transport tuning).
    pub mtu: u16,
    pub tun_name: Option<String>,
    /// Take over the host default route when the proxy advertises a full tunnel.
    pub redirect_gateway: bool,
    /// System DNS resolver(s) to install while the tunnel is up (empty = off).
    pub dns: Vec<std::net::IpAddr>,
    /// Adopt the host-provided TUN fd in this slot (from
    /// `NEPacketTunnelProvider` on iOS/tvOS/macOS) instead of creating a device
    /// with tun-rs. When set, the device is host-managed: the host also
    /// programs its addresses, so the client never runs tun-rs address
    /// operations on it. The host may push a replacement fd into the slot at
    /// any time (see `TunFdSlot`).
    pub tun_fd: Option<std::sync::Arc<TunFdSlot>>,
    /// Host callbacks that program the platform config the Rust core does not
    /// do itself (iOS/tvOS: `NEIPv4Settings` / routes / DNS). `None` on desktop,
    /// where the client configures the TUN, routes, and DNS directly.
    pub events: Option<std::sync::Arc<dyn ClientEvents>>,
    /// Cumulative tunneled-byte counters the host may poll (FFI statistics).
    pub stats: Option<std::sync::Arc<TunnelStats>>,
    /// Host signal to drop the current connection and reconnect immediately
    /// (e.g. the iOS provider detected a network interface change), bypassing
    /// the QUIC idle-timeout wait. `None` on desktop.
    pub reconnect: Option<std::sync::Arc<tokio::sync::Notify>>,
    /// Host signal to shut the client down gracefully: the active QUIC
    /// connection is closed (sending CONNECTION_CLOSE) so the proxy releases the
    /// assigned address immediately instead of waiting out its idle timeout,
    /// then `run` returns. `None` on desktop, where SIGINT/SIGTERM stops it.
    pub shutdown: Option<std::sync::Arc<tokio::sync::Notify>>,
    /// Operator-preferred tunnel addresses for the interactive ADDRESS_REQUEST
    /// (RFC 9484 §4.7.2), used only while this client holds no address yet — the
    /// cold start before any ADDRESS_ASSIGN, where there is nothing to prefer.
    /// Empty (the default) keeps requesting the all-zero "no preference" address
    /// on a fresh tunnel. Otherwise the first entry of each IP family (one IPv4,
    /// one IPv6) seeds that family's request, so a proxy that honors preferences
    /// can hand back a stable IP from the very first connect. Once an address is
    /// assigned it is held on the TUN binding and always takes precedence.
    pub preferred_addresses: Vec<IpAddr>,
    /// Reconnect automatically (with backoff) when the tunnel drops. When
    /// false, a drop instead fires `ClientEvents::reconnect_needed` and the
    /// client waits for the host's `reconnect` signal — an iOS provider must
    /// move the tunnel to reasserting before a reconnect can succeed, so the
    /// host owns the retry decision there. Requires `reconnect` to be wired;
    /// with neither, a dropped tunnel waits until shutdown. Desktop uses true.
    pub auto_reconnect: bool,
}

/// Cumulative tunneled traffic since start: `tx` counts IP bytes sent to the
/// proxy, `rx` counts IP bytes delivered to the TUN. Survives reconnects.
#[derive(Default)]
pub struct TunnelStats {
    pub tx: std::sync::atomic::AtomicU64,
    pub rx: std::sync::atomic::AtomicU64,
}

/// Host-updatable TUN fd for host-managed devices. On macOS, applying the real
/// tunnel settings can rebuild the utun and re-point the packet flow at a new
/// interface, invalidating the fd handed to start — the host then pushes a
/// replacement fd here and the forwarding loop swaps its device in place
/// without dropping the QUIC connection.
pub struct TunFdSlot {
    fd: std::sync::atomic::AtomicI32,
    changed: tokio::sync::Notify,
}

impl TunFdSlot {
    pub fn new(fd: std::os::fd::RawFd) -> Self {
        Self {
            fd: std::sync::atomic::AtomicI32::new(fd),
            changed: tokio::sync::Notify::new(),
        }
    }

    /// Replace the fd (ownership transfers to the tunnel) and wake the
    /// forwarding loop so it adopts the new device.
    pub fn replace(&self, fd: std::os::fd::RawFd) {
        self.fd.store(fd, std::sync::atomic::Ordering::Release);
        self.changed.notify_one();
    }

    fn current(&self) -> std::os::fd::RawFd {
        self.fd.load(std::sync::atomic::Ordering::Acquire)
    }

    async fn changed(&self) {
        self.changed.notified().await
    }
}

/// Await a host fd replacement, or pend forever for self-managed devices.
async fn wait_tun_fd_change(slot: Option<&Arc<TunFdSlot>>) {
    match slot {
        Some(s) => s.changed().await,
        None => std::future::pending().await,
    }
}

/// Host-side configuration callbacks. On iOS/tvOS the `NEPacketTunnelProvider`
/// uses these to program addresses and routes/DNS from the proxy's capsules; on
/// desktop they are unset and the client programs everything itself.
pub trait ClientEvents: Send + Sync {
    /// The complete assigned address set (RFC 9484 ADDRESS_ASSIGN).
    fn addresses_assigned(&self, addrs: &[(IpAddr, u8)]);
    /// The advertised route set (RFC 9484 ROUTE_ADVERTISEMENT).
    fn routes_advertised(&self, ranges: &[crate::capsule::IpAddressRange]);
    /// Server-assigned DNS resolvers (draft-ietf-masque-connect-ip-dns), the
    /// complete current set; empty when the proxy withdraws its resolvers.
    /// Default: ignore — a host that does not program DNS from capsules (e.g.
    /// one relying on the platform default) can leave this unimplemented.
    fn dns_assigned(&self, _servers: &[IpAddr]) {}
    /// The tunnel dropped and `auto_reconnect` is off: the client is now
    /// waiting for the host's `reconnect` signal. The host prepares the
    /// platform (iOS: `NEPacketTunnelProvider.reasserting = true`) and then
    /// triggers the reconnect. Default: ignore (auto-reconnect hosts).
    fn reconnect_needed(&self, _detail: &str) {}
}

/// The active TUN device plus the assignment it was configured with. `fd` is
/// the adopted host fd (`None` for self-managed tun-rs devices), used to skip
/// re-adopting a fd the device already owns.
struct TunBinding {
    dev: Arc<AsyncDevice>,
    addrs: Vec<(IpAddr, u8)>,
    fd: Option<std::os::fd::RawFd>,
}

/// Await the host's immediate-reconnect signal, or pend forever when none is
/// wired (desktop CLI), so the `select!` arm simply never fires there.
async fn wait_reconnect(notify: Option<&std::sync::Arc<tokio::sync::Notify>>) {
    match notify {
        Some(n) => n.notified().await,
        None => std::future::pending().await,
    }
}

/// Await the host's rebind signal, or pend forever when none is wired.
async fn wait_rebind(notify: Option<&std::sync::Arc<tokio::sync::Notify>>) {
    match notify {
        Some(n) => n.notified().await,
        None => std::future::pending().await,
    }
}

/// Await the host's graceful-shutdown signal, or pend forever when none is
/// wired (desktop CLI, which stops on SIGINT/SIGTERM instead). Only one waiter
/// observes this at a time (the active `run_tunnel`, else the reconnect
/// backoff), so a single `notify_one` from the host is never missed.
async fn wait_shutdown(notify: Option<&std::sync::Arc<tokio::sync::Notify>>) {
    match notify {
        Some(n) => n.notified().await,
        None => std::future::pending().await,
    }
}

/// Why `run_tunnel` returned. Any error means the tunnel dropped and should be
/// retried; `Ok(Shutdown)` means the host asked to stop and the connection has
/// already been closed gracefully, so the reconnect loop must exit.
enum TunnelExit {
    Shutdown,
}

/// Run the MASQUE CONNECT-IP client. Reconnects automatically with backoff,
/// or — with `auto_reconnect` off — surfaces each drop to the host via
/// `ClientEvents::reconnect_needed` and waits for its `reconnect` signal.
pub async fn run(config: IpClientConfig) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    run_with_rebind(config, None).await
}

/// `run`, plus a signal that moves the live connection onto a fresh UDP socket
/// without tearing it down (QUIC connection migration, RFC 9000 §9): the
/// connection, its CONNECT-IP session, and the assigned addresses all survive,
/// and only the client's local address changes.
///
/// This is what a host with a network-path callback should fire on a path
/// change — it costs one round trip of path validation, where a reconnect costs
/// a handshake, a CONNECT, and an ADDRESS_REQUEST. It is a separate entry point
/// rather than an `IpClientConfig` field because only such a host can drive it;
/// the CLI has nothing to fire it from.
///
/// Migration cannot change the proxy address, so a path that cannot reach the
/// one already in use — no route, or a family the new network does not have —
/// makes the client give up and reconnect, which re-resolves DNS and races both
/// families.
pub async fn run_with_rebind(
    config: IpClientConfig,
    rebind: Option<std::sync::Arc<tokio::sync::Notify>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let url = url::Url::parse(&config.proxy_url)?;
    let proxy_host = url.host_str().ok_or("missing host in proxy URL")?.to_string();
    let proxy_port = url.port().unwrap_or(443);
    let sni = config
        .sni
        .clone()
        .unwrap_or_else(|| unbracket_host(&proxy_host).to_string());

    log::info!(
        "[client] CONNECT-IP mode, proxy={proxy_host}:{proxy_port} mtu={}",
        config.mtu
    );

    // The quinn client config (TLS + transport) is stable across reconnects.
    let client_config = build_client_config(&config)?;

    let mut tun: Option<TunBinding> = None;
    let mut routes = crate::route::RouteSet::new();
    let mut dns = crate::dns::DnsGuard::new(config.dns.clone());
    // Proxy addresses remembered from the last established tunnel: the whole
    // answer that attempt resolved, with the address that actually carried the
    // tunnel first. Reconnects fall back to these when DNS is slow or fails —
    // while the tunnel is down its routes (and any system-DNS takeover, on iOS
    // the proxy-pushed resolver) stay installed, so the resolver itself may be
    // blackholed behind the dead TUN. Remembering the whole answer rather than
    // just the winner is what lets a reconnect onto a network without IPv6 fall
    // back to the A record while the resolver is unreachable.
    let mut cached: Vec<SocketAddr> = Vec::new();

    enum Step {
        /// Wait this long, then reconnect.
        Reconnect(Duration),
        /// Wait for the host's reconnect signal (host-driven retry).
        AwaitSignal,
        Signaled,
        Shutdown,
    }
    let reconnect = async {
        let mut backoff = Backoff::new();
        loop {
            // Set by run_tunnel once CONNECT-IP is established, so a drop after a
            // healthy session restarts backoff from the floor instead of
            // inheriting the growth from an earlier outage.
            let mut established = false;
            // Race the tunnel against an external immediate-reconnect signal.
            // The host (iOS provider) fires it the instant the network path
            // changes, so a Wi-Fi→cellular switch reconnects at once instead of
            // waiting out the ~30s QUIC idle timeout on the dead socket.
            // run_tunnel itself observes the shutdown signal (to close the
            // connection gracefully), so it is not raced here.
            let step = tokio::select! {
                res = run_tunnel(
                    &config, rebind.as_ref(), &client_config, &proxy_host, proxy_port, &sni,
                    &mut tun, &mut routes, &mut dns, &mut established, &mut cached,
                ) => {
                    match res {
                        Ok(TunnelExit::Shutdown) => Step::Shutdown,
                        Err(e) if config.auto_reconnect => {
                            let wait = backoff.next(established);
                            log::warn!(
                                "[client] connection lost: {e}, reconnecting in {}ms",
                                wait.as_millis()
                            );
                            Step::Reconnect(wait)
                        }
                        Err(e) => {
                            // Host-driven retry: surface the drop and hold until
                            // the host has prepared the platform (iOS sets the
                            // tunnel reasserting) and signals the reconnect.
                            log::warn!("[client] connection lost: {e}, waiting for host reconnect");
                            if let Some(events) = &config.events {
                                events.reconnect_needed(&e.to_string());
                            }
                            Step::AwaitSignal
                        }
                    }
                }
                _ = wait_reconnect(config.reconnect.as_ref()) => {
                    log::info!("[client] immediate reconnect requested (network change)");
                    Step::Signaled
                }
            };
            let wait = match step {
                // Graceful shutdown: the connection is already closed; stop.
                Step::Shutdown => break,
                Step::Signaled => {
                    // New path is up — reconnect right away with no backoff,
                    // binding a fresh socket on the new default interface. The
                    // previous failure says nothing about this path, so the
                    // climb starts over rather than resuming.
                    backoff.reset();
                    continue;
                }
                Step::AwaitSignal => {
                    tokio::select! {
                        _ = wait_reconnect(config.reconnect.as_ref()) => {
                            log::info!("[client] host requested reconnect");
                            backoff.reset();
                            continue;
                        }
                        _ = wait_shutdown(config.shutdown.as_ref()) => break,
                    }
                }
                Step::Reconnect(wait) => wait,
            };
            // Interruptible backoff: a shutdown during the wait must return
            // promptly instead of blocking the host's stop for up to the backoff.
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = wait_shutdown(config.shutdown.as_ref()) => break,
            }
        }
    };

    // Run until a shutdown signal so route cleanup runs on Ctrl-C, instead of
    // leaving the host with a default route pointing at a torn-down TUN.
    tokio::select! {
        _ = reconnect => {}
        _ = shutdown_signal() => log::info!("[client] shutdown signal received, restoring routes"),
    }
    Ok(())
}

/// Resolve when the process is asked to terminate (SIGINT/SIGTERM on Unix,
/// Ctrl-C elsewhere), so route and TUN cleanup run on the way out.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match (
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
        ) {
            (Ok(mut term), Ok(mut intr)) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = intr.recv() => {}
                }
            }
            _ => std::future::pending::<()>().await,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Build the quinn client config: TLS trust (system roots by default, custom CA
/// with `--ca`, or no verification with `--insecure`) plus transport tuning
/// (optimistic initial MTU, large datagram buffers, BBR, 30s idle).
fn build_client_config(
    config: &IpClientConfig,
) -> Result<quinn::ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    let crypto = build_client_tls_config(&config.ca, config.insecure)?;

    let mut transport = quinn::TransportConfig::default();
    transport.initial_mtu(QUIC_INITIAL_MTU);
    transport.datagram_receive_buffer_size(Some(8_000_000));
    transport.datagram_send_buffer_size(8_000_000);
    // Must match the server's advertised value: the effective idle timeout is the
    // minimum of the two, so a shorter one here would keep reaping tunnels the
    // server is willing to hold. See the note in server.rs — the host process is
    // throttled while the device is idle, so the keep-alive below does not
    // actually fire on its nominal interval and the timeout has to cover the gap.
    transport.max_idle_timeout(Some(Duration::from_secs(120).try_into()?));
    // quinn PING frames keep an idle tunnel under max_idle_timeout, replacing the
    // app-level keepalive datagram the forwarding loop used to send.
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));

    let mut client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?,
    ));
    client_config.transport_config(Arc::new(transport));
    Ok(client_config)
}

/// How long a reconnect waits for DNS before falling back to the cached proxy
/// address. Waiting out the full system-resolver timeout (~30s when the
/// resolver is blackholed behind the dead TUN) would stall every reconnect.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);

/// The addresses one attempt races: those the host handed over since the last
/// attempt, with the `cached` ones behind them, or else a DNS lookup's. Handed
/// addresses serve one attempt; from then on they are part of `cached`.
async fn next_candidates(
    host_resolved: &HostAddresses,
    proxy_host: &str,
    proxy_port: u16,
    cached: &mut Vec<SocketAddr>,
) -> Result<Vec<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
    let handed = host_resolved.take();
    if handed.is_empty() {
        return resolve_candidates(proxy_host, proxy_port, cached).await;
    }
    log::info!("[client] dialing {} address(es) the host resolved", handed.len());
    let handed = handed.into_iter().map(|ip| SocketAddr::new(ip, proxy_port)).collect();
    *cached = merge_candidates(handed, cached);
    Ok(cached.clone())
}

/// Resolve the proxy's candidate addresses. With nothing `cached` this is a
/// plain DNS lookup and failure fails the attempt. Otherwise (`cached` holds
/// the addresses an earlier attempt had) the lookup is bounded by
/// `RESOLVE_TIMEOUT`, and a timeout, error, or empty answer falls back to the
/// cached set — so a blackholed or flapping resolver can never strand a
/// reconnect. A fresh answer keeps its own order and the cached addresses trail
/// it (see `merge_candidates`).
async fn resolve_candidates(
    proxy_host: &str,
    proxy_port: u16,
    cached: &[SocketAddr],
) -> Result<Vec<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
    let lookup = tokio::net::lookup_host((unbracket_host(proxy_host), proxy_port));
    if cached.is_empty() {
        let addrs: Vec<SocketAddr> = lookup.await?.collect();
        if addrs.is_empty() {
            return Err(format!("DNS resolution failed for {proxy_host}:{proxy_port}").into());
        }
        return Ok(addrs);
    }
    let resolved = match tokio::time::timeout(RESOLVE_TIMEOUT, lookup).await {
        Ok(Ok(addrs)) => addrs.collect(),
        Ok(Err(e)) => {
            log::warn!(
                "[client] DNS failed for {proxy_host} ({e}); dialing {} cached address(es)",
                cached.len()
            );
            Vec::new()
        }
        Err(_) => {
            log::warn!(
                "[client] DNS for {proxy_host} timed out after {}s (resolver may be \
                 tunneled); dialing {} cached address(es)",
                RESOLVE_TIMEOUT.as_secs(),
                cached.len()
            );
            Vec::new()
        }
    };
    Ok(merge_candidates(resolved, cached))
}

/// The fresh answers in the resolver's own order, then any cached address not
/// already among them, deduplicated.
///
/// The cache trails rather than leads: `getaddrinfo` ranks and filters by the
/// families the current path actually carries (RFC 6724), so right after a
/// network change it — not the cache — is the side that knows the IPv6 address
/// which carried the last session has no route on this Wi-Fi. Leading with the
/// cache there would put a dead address at the head of the Happy Eyeballs order
/// on every attempt. When the answer is empty (a resolver blackholed behind the
/// still-installed tunnel routes) the cache is all there is, and its own order
/// — last winner first — decides who is tried first.
fn merge_candidates(resolved: Vec<SocketAddr>, cached: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(resolved.len() + cached.len());
    for a in resolved.into_iter().chain(cached.iter().copied()) {
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

/// The addresses an attempt raced, reordered with its winner first, to seed the
/// next reconnect's fallback set.
fn promote_winner(mut addrs: Vec<SocketAddr>, winner: SocketAddr) -> Vec<SocketAddr> {
    addrs.retain(|a| *a != winner);
    addrs.insert(0, winner);
    addrs
}

/// Bind a quinn endpoint for one address family, with the shared client config.
fn make_endpoint(
    bind: &str,
    client_config: &quinn::ClientConfig,
) -> Result<quinn::Endpoint, Box<dyn std::error::Error + Send + Sync>> {
    let mut ep = quinn::Endpoint::client(bind.parse()?)?;
    ep.set_default_client_config(client_config.clone());
    Ok(ep)
}

/// Swap the endpoint onto a freshly bound socket of the same family, keeping
/// every connection on it alive (RFC 9000 §9 migration). The port is left to
/// the system: a QUIC connection is identified by its connection ID, not by the
/// four-tuple, and any NAT mapping the old port had is gone with the old path.
///
/// Migration cannot change the proxy address, so the new path has to reach the
/// one this connection already uses. It often cannot: a tunnel that came up over
/// cellular IPv6 and then moves to a v4-only Wi-Fi has no route to it at all.
/// `connect` on a UDP socket resolves the route without sending anything, so a
/// throwaway socket answers that question up front — an error here means "give up
/// and reconnect", which re-resolves DNS and races both families, instead of
/// discovering the same thing when the connection eventually times out.
///
/// quinn keeps the old socket if the rebind itself fails, so a failure is a no-op.
fn rebind_endpoint(ep: &quinn::Endpoint, remote: SocketAddr) -> std::io::Result<()> {
    let bind = if remote.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    {
        let probe = std::net::UdpSocket::bind(bind)?;
        probe.connect(remote)?;
    }
    let socket = std::net::UdpSocket::bind(bind)?;
    ep.rebind(socket)
}

/// Bound one candidate's handshake. quinn has no handshake timeout of its own,
/// so a candidate whose address has no route on the current path — a stale IPv6
/// address after a switch to a v4-only Wi-Fi, where every send fails locally
/// with `EHOSTUNREACH` — would otherwise sit there until the 30s idle timeout.
/// With another candidate in the race that only wastes a socket, but when the
/// resolver is down and the cached address is the only candidate, it is the
/// whole reconnect.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Bound everything between a completed QUIC handshake and a usable CONNECT-IP
/// session: the h3 setup, the CONNECT request/response, and the ADDRESS_REQUEST.
/// None of those awaits carries a timeout of its own, so a peer that completes
/// the handshake and then goes quiet strands the reconnect until the QUIC idle
/// timeout — and only if it goes quiet at the QUIC layer too, which it need not.
/// A host whose process is throttled mid-setup produces exactly that: the
/// handshake lands, the CONNECT never leaves, and on iOS the tunnel sits in
/// `reasserting` with its default routes still installed, black-holing every app
/// on the device. Failing fast reconnects instead.
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);

/// One Happy Eyeballs attempt: hand back the connection only once its handshake
/// completes, which takes hearing from the server and so proves the path works.
///
/// `into_0rtt` hands back a usable connection before a single packet has been
/// acknowledged. Declaring that the winner would make whichever candidate is
/// tried first win unconditionally and turn the race into a no-op — the failure
/// that strands a reconnect on a cached IPv6 address after a switch to a
/// network with no IPv6 route, then reports it 30 seconds later as a spurious
/// "0-RTT rejected". Session resumption still applies; only the early-data
/// window is given up, and on this stack the CONNECT-IP response lands in the
/// same round trip either way.
async fn dial(
    ep: quinn::Endpoint,
    addr: SocketAddr,
    sni: String,
) -> Result<(quinn::Connection, SocketAddr), Box<dyn std::error::Error + Send + Sync>> {
    let timed_out = || {
        format!(
            "{addr}: handshake timed out after {}s",
            HANDSHAKE_TIMEOUT.as_secs()
        )
    };
    let conn = match ep.connect(addr, &sni)?.into_0rtt() {
        Ok((conn, accepted)) => {
            log::debug!("[client] resuming with 0-RTT to {addr}");
            match tokio::time::timeout(HANDSHAKE_TIMEOUT, accepted).await {
                Ok(true) => log::info!("[client] 0-RTT accepted by {addr}"),
                // `accepted` also resolves false when the connection dies before
                // completing, so only a connection still live here means the
                // server genuinely declined the ticket and fell back to 1-RTT.
                Ok(false) => match conn.close_reason() {
                    Some(reason) => return Err(format!("{addr}: {reason}").into()),
                    None => log::info!("[client] 0-RTT declined by {addr}, using 1-RTT"),
                },
                Err(_) => {
                    conn.close(0u32.into(), b"handshake timeout");
                    return Err(timed_out().into());
                }
            }
            conn
        }
        Err(connecting) => tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting)
            .await
            .map_err(|_| timed_out())??,
    };
    Ok((conn, addr))
}

/// Happy Eyeballs (RFC 8305): interleave address families and start a handshake
/// every 250ms without waiting for the previous to fail, returning the first
/// connection that completes with its winning address. `ep_v4`/`ep_v6` are the
/// long-lived per-family endpoints (kept alive by the caller).
async fn establish_connection(
    addrs: Vec<SocketAddr>,
    sni: &str,
    ep_v4: Option<&quinn::Endpoint>,
    ep_v6: Option<&quinn::Endpoint>,
) -> Result<(quinn::Connection, SocketAddr), Box<dyn std::error::Error + Send + Sync>> {
    const ATTEMPT_DELAY: Duration = Duration::from_millis(250);
    let mut pending = interleave_families(addrs).into_iter();
    let mut running = FuturesUnordered::new();
    let mut pending_done = false;
    let mut last_err: Option<Box<dyn std::error::Error + Send + Sync>> = None;
    let mut next_at = tokio::time::Instant::now();

    loop {
        tokio::select! {
            biased;
            Some(res) = running.next() => match res {
                Ok(win) => return Ok(win),
                Err(e) => last_err = Some(e),
            },
            _ = tokio::time::sleep_until(next_at), if !pending_done => match pending.next() {
                Some(addr) => {
                    let ep = if addr.is_ipv4() { ep_v4 } else { ep_v6 };
                    if let Some(ep) = ep {
                        running.push(dial(ep.clone(), addr, sni.to_string()));
                    }
                    next_at = tokio::time::Instant::now() + ATTEMPT_DELAY;
                }
                None => pending_done = true,
            },
        }
        if pending_done && running.is_empty() {
            return Err(last_err.unwrap_or_else(|| "no proxy addresses to connect to".into()));
        }
    }
}

/// Order addresses for Happy Eyeballs: keep each family's system (RFC 6724)
/// order, but alternate families starting with whichever the system preferred.
fn interleave_families(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let v6_first = addrs.first().map(|a| a.is_ipv6()).unwrap_or(false);
    let v6: VecDeque<SocketAddr> = addrs.iter().copied().filter(|a| a.is_ipv6()).collect();
    let v4: VecDeque<SocketAddr> = addrs.iter().copied().filter(|a| a.is_ipv4()).collect();
    let mut out = Vec::with_capacity(addrs.len());
    let (mut first, mut second) = if v6_first { (v6, v4) } else { (v4, v6) };
    while !first.is_empty() || !second.is_empty() {
        if let Some(a) = first.pop_front() {
            out.push(a);
        }
        std::mem::swap(&mut first, &mut second);
    }
    out
}

/// The address to request for one family in the interactive ADDRESS_REQUEST
/// (RFC 9484 §4.7.2). Prefer the address already `held` on the TUN binding —
/// present on reconnects, keeping the tunnel IP stable. When nothing is held
/// yet (cold start), use the operator-configured `preferred` address if it
/// belongs to this family, else the all-zero `unspecified` "no preference"
/// sentinel (whose family also selects which family this call is resolving).
fn request_address(held: Option<IpAddr>, preferred: Option<IpAddr>, unspecified: IpAddr) -> IpAddr {
    if let Some(addr) = held {
        return addr;
    }
    match preferred {
        Some(p) if p.is_ipv4() == unspecified.is_ipv4() => p,
        _ => unspecified,
    }
}

/// One event handled by the forwarding loop, collected as an owned value so the
/// borrows taken inside `select!` end before we touch `tun`.
enum Event {
    /// A DATA-frame chunk of capsule bytes, or `None` when the stream closes.
    Capsule(Option<Bytes>),
    CapsuleErr(String),
    /// A downstream QUIC DATAGRAM, or `None` when the connection closes.
    Datagram(Option<Bytes>),
    Tun(std::io::Result<usize>),
    /// The host pushed a replacement TUN fd into the slot.
    TunFdChanged,
    AssignTimeout,
    /// The host asked to stop; close the connection gracefully and exit.
    Shutdown,
    /// The host asked to move onto a fresh socket, keeping the connection.
    Rebind,
}

#[allow(clippy::too_many_arguments)]
async fn run_tunnel(
    config: &IpClientConfig,
    rebind: Option<&std::sync::Arc<tokio::sync::Notify>>,
    client_config: &quinn::ClientConfig,
    proxy_host: &str,
    proxy_port: u16,
    sni: &str,
    tun: &mut Option<TunBinding>,
    routes: &mut crate::route::RouteSet,
    dns: &mut crate::dns::DnsGuard,
    established: &mut bool,
    cached: &mut Vec<SocketAddr>,
) -> Result<TunnelExit, Box<dyn std::error::Error + Send + Sync>> {
    let addrs = tokio::select! {
        r = next_candidates(&config.proxy_addresses, proxy_host, proxy_port, cached) => r?,
        _ = wait_shutdown(config.shutdown.as_ref()) => return Ok(TunnelExit::Shutdown),
    };

    // Escort every candidate past any split default still installed from the
    // previous session: an unpinned handshake packet would be routed into the
    // dead TUN and lost.
    routes.set_candidates(&addrs.iter().map(|a| a.ip()).collect::<Vec<_>>());

    // Per-family endpoints, kept alive for the whole tunnel so the winning
    // connection's socket outlives the Happy Eyeballs race.
    let ep_v4 = if addrs.iter().any(|a| a.is_ipv4()) {
        Some(make_endpoint("0.0.0.0:0", client_config)?)
    } else {
        None
    };
    let ep_v6 = if addrs.iter().any(|a| a.is_ipv6()) {
        Some(make_endpoint("[::]:0", client_config)?)
    } else {
        None
    };

    // A shutdown during the handshake needs no graceful close (no address is
    // assigned yet); just stop, dropping the in-flight connect attempts.
    let (conn, winning) = tokio::select! {
        r = establish_connection(addrs.clone(), sni, ep_v4.as_ref(), ep_v6.as_ref()) => r?,
        _ = wait_shutdown(config.shutdown.as_ref()) => return Ok(TunnelExit::Shutdown),
    };
    let proxy_ip = winning.ip();
    *cached = promote_winner(addrs, winning);
    log::info!("[client] QUIC connected to {winning}");

    // IP packets ride raw QUIC DATAGRAMs; the h3 layer carries only the
    // CONNECT-IP request/response stream (and its capsule body).
    let dgram_conn = conn.clone();
    let h3_conn = h3_quinn::Connection::new(conn.clone());

    // Everything up to the ADDRESS_REQUEST runs under SETUP_TIMEOUT; see the
    // constant for why an unbounded setup is what turns a stalled reconnect into
    // a device-wide outage.
    let setup = async {
        let (mut driver, mut send_request) = h3::client::builder()
            .enable_extended_connect(true)
            .enable_datagram(true)
            .build::<h3_quinn::Connection, h3_quinn::OpenStreams, Bytes>(h3_conn)
            .await?;
        tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });

        // Full-tunnel CONNECT-IP request: target and ipproto are both the wildcard,
        // which RFC 9484 Errata ID 8444 requires be percent-encoded as `%2A` (not a
        // literal `*`) in the URI template expansion.
        let path = format!("{CONNECT_IP_PATH}/%2A/%2A/");
        let uri: http::Uri = format!("https://{proxy_host}{path}").parse()?;
        let protocol: h3::ext::Protocol = "connect-ip".parse().map_err(|_| "invalid protocol")?;
        let mut req_builder = http::Request::builder()
            .method("CONNECT")
            .uri(uri)
            .header("capsule-protocol", "?1");
        if let Some(token) = &config.auth_token {
            req_builder = req_builder.header("proxy-authorization", format!("Bearer {token}"));
        }
        req_builder = apply_extra_headers(req_builder, &config.extra_headers);
        let req = req_builder.extension(protocol).body(())?;

        let mut stream = send_request.send_request(req).await?;
        let resp = stream.recv_response().await?;
        if resp.status() != http::StatusCode::OK {
            // The proxy answers every unauthenticated request from its decoy site,
            // so a rejected session looks like an ordinary web response and cannot
            // name the reason — that indistinguishability is the point. Spell out
            // the candidates, or a 404 here reads as a wrong path and nothing else.
            return Err(format!(
                "CONNECT-IP rejected: status {} (check --auth-token and --proxy-url, \
                 and that the server runs with --ip-pool; the proxy serves its decoy \
                 site to any request it does not accept)",
                resp.status()
            )
            .into());
        }
        if let Some(server) = resp.headers().get("server").and_then(|v| v.to_str().ok()) {
            log::info!("[client] proxy server: {server}");
        }

        // The raw QUIC stream ID feeds the DATAGRAM quarter-stream-id (id/4).
        let quic_stream_id = stream.id().index() * 4;
        log::info!("[client] CONNECT-IP established (stream_id={quic_stream_id})");
        // The server accepted CONNECT-IP: this attempt genuinely connected, so the
        // reconnect loop resets its backoff floor.
        *established = true;

        // Interactive assignment (RFC 9484 §4.7.2): request one address per family.
        // The address currently held on the TUN binding is requested so the proxy
        // keeps this client's tunnel IP stable across reconnects — avoiding a TUN
        // renumber and keeping both views in sync even if an ADDRESS_ASSIGN is lost.
        // On the cold start, before any assignment, nothing is held: fall back to the
        // operator-configured preferred address (if any, and of the right family) so
        // a fresh tunnel can still request a stable IP; otherwise send the all-zero
        // "no preference" sentinel, which an older proxy simply answers with its own
        // choice at Request ID 0. A held address always wins over the configured hint.
        let held_v4 = tun
            .as_ref()
            .and_then(|b| b.addrs.iter().find(|(a, _)| a.is_ipv4()).map(|(a, _)| *a));
        let held_v6 = tun
            .as_ref()
            .and_then(|b| b.addrs.iter().find(|(a, _)| a.is_ipv6()).map(|(a, _)| *a));
        // The configured list may carry both families; each request slot takes the
        // first entry of its own family (extra same-family entries are ignored — the
        // request has one slot per family).
        let pref_v4 = config.preferred_addresses.iter().copied().find(|a| a.is_ipv4());
        let pref_v6 = config.preferred_addresses.iter().copied().find(|a| a.is_ipv6());
        let req_v4 = request_address(held_v4, pref_v4, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let req_v6 = request_address(held_v6, pref_v6, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        stream
            .send_data(encode_address_request(&[
                RequestedAddress {
                    request_id: 1,
                    addr: req_v4,
                    prefix_len: 32,
                },
                RequestedAddress {
                    request_id: 2,
                    addr: req_v6,
                    prefix_len: 128,
                },
            ]))
            .await?;
        log::debug!("[client] sent ADDRESS_REQUEST (v4={req_v4}, v6={req_v6})");
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((stream, quic_stream_id, send_request))
    };
    // `send_request` must outlive the session, not the setup: dropping the last
    // SendRequest closes the connection with H3_NO_ERROR "Connection closed by
    // client", so letting it die with the block above would tear the tunnel down
    // the instant it came up.
    let (mut stream, quic_stream_id, _send_request) =
        match tokio::time::timeout(SETUP_TIMEOUT, setup).await {
            Ok(r) => r?,
            Err(_) => {
                return Err(format!(
                    "CONNECT-IP setup stalled for {}s after the QUIC handshake",
                    SETUP_TIMEOUT.as_secs()
                )
                .into())
            }
        };

    let mut parser = CapsuleParser::default();
    let mut pkt_buf = vec![0u8; config.mtu.max(1280) as usize + 64];
    // The proxy must assign an address promptly; reconnect if none arrives. This
    // tracks whether *this* connection has seen an ADDRESS_ASSIGN — seeding it
    // from `tun.is_some()` disabled the deadline on every reconnect (the binding
    // outlives the connection), which is exactly when a half-open session needs
    // it. A withdraw-all (empty ADDRESS_ASSIGN, RFC 9484 §4.7.1) still counts as
    // an assignment and must not trip the deadline, so this keys off the capsule
    // arriving rather than off any address surviving it.
    let mut ever_assigned = false;
    let assign_deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    loop {
        let event = tokio::select! {
            d = stream.recv_data() => match d {
                Ok(Some(mut b)) => Event::Capsule(Some(b.copy_to_bytes(b.remaining()))),
                Ok(None) => Event::Capsule(None),
                Err(e) => Event::CapsuleErr(e.to_string()),
            },
            dg = dgram_conn.read_datagram() => match dg {
                Ok(b) => Event::Datagram(Some(b)),
                Err(_) => Event::Datagram(None),
            },
            r = async {
                match tun.as_ref() {
                    Some(b) => b.dev.recv(&mut pkt_buf).await,
                    None => std::future::pending().await,
                }
            } => Event::Tun(r),
            _ = wait_tun_fd_change(config.tun_fd.as_ref()) => Event::TunFdChanged,
            _ = tokio::time::sleep_until(assign_deadline), if !ever_assigned => Event::AssignTimeout,
            _ = wait_shutdown(config.shutdown.as_ref()) => Event::Shutdown,
            _ = wait_rebind(rebind) => Event::Rebind,
        };

        match event {
            Event::Capsule(Some(buf)) => {
                parser.push(&buf[..]);
                loop {
                    match parser.next_capsule() {
                        Ok(Some(capsule)) => {
                            ever_assigned |=
                                handle_capsule(capsule, tun, config, routes, proxy_ip, dns)?
                        }
                        Ok(None) => break,
                        Err(e) => return Err(format!("malformed capsule: {e}").into()),
                    }
                }
            }
            Event::Capsule(None) => return Err("session closed by proxy".into()),
            Event::CapsuleErr(e) => return Err(format!("capsule stream error: {e}").into()),
            Event::Datagram(Some(buf)) => {
                if let Some((_, 0, payload)) = decode_datagram_ctx(&buf) {
                    if let Some(b) = tun.as_ref() {
                        // try_send: drop instead of blocking if the TUN is full.
                        if b.dev.try_send(payload).is_ok() {
                            if let Some(s) = config.stats.as_ref() {
                                s.rx.fetch_add(payload.len() as u64, std::sync::atomic::Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
            Event::Datagram(None) => return Err("datagram flow closed by proxy".into()),
            Event::Tun(Err(e)) => {
                // The device is likely gone; drop it so the next connection
                // creates a fresh one.
                *tun = None;
                return Err(format!("TUN recv error: {e}").into());
            }
            Event::Tun(Ok(n)) => {
                // Oversized for one datagram: reply ICMP Packet Too Big so the
                // local source lowers its MTU, instead of dropping it silently
                // (RFC 9484 §7.1).
                if n as u32 > TUNNEL_IP_MTU {
                    if let Some(icmp) = crate::icmp::packet_too_big(&pkt_buf[..n], TUNNEL_IP_MTU) {
                        if let Some(b) = tun.as_ref() {
                            let _ = b.dev.try_send(&icmp);
                        }
                    }
                    continue;
                }
                // RFC 9484 §7.1: decrement the hop count right before the packet
                // is transmitted in an HTTP Datagram. Drop it if exhausted.
                if !decrement_hop_limit(&mut pkt_buf[..n]) {
                    log::trace!("[client] dropping hop-limit-exhausted packet");
                    continue;
                }
                match dgram_conn.send_datagram(encode_datagram(quic_stream_id, &pkt_buf[..n])) {
                    Ok(()) => {
                        if let Some(s) = config.stats.as_ref() {
                            s.tx.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    Err(quinn::SendDatagramError::TooLarge) => {
                        log::trace!("[client] drop oversized datagram: {n} bytes")
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            Event::TunFdChanged => {
                // Swap the forwarding device onto the replacement fd, keeping
                // the QUIC connection and the assigned address set. If no
                // device exists yet, the slot value is simply picked up by the
                // next create_device.
                if let (Some(slot), Some(binding)) = (config.tun_fd.as_ref(), tun.as_mut()) {
                    let fd = slot.current();
                    if fd >= 0 && binding.fd != Some(fd) {
                        match crate::tun_platform::adopt_device(fd) {
                            Ok(dev) => {
                                binding.dev = Arc::new(dev);
                                binding.fd = Some(fd);
                                log::info!("[client] adopted replacement TUN fd from host");
                            }
                            Err(e) => {
                                return Err(format!("adopting replacement TUN fd failed: {e}").into())
                            }
                        }
                    }
                }
            }
            Event::AssignTimeout => {
                return Err("proxy did not assign an address within 10s".into())
            }
            Event::Rebind => {
                // Move onto a fresh socket on the endpoint that carries this
                // connection. The proxy address is part of the connection and
                // cannot change, so the family is fixed: only a socket of the
                // same family can reach it.
                let ep = if winning.is_ipv4() { ep_v4.as_ref() } else { ep_v6.as_ref() };
                let Some(ep) = ep else {
                    log::warn!("[client] rebind requested but no endpoint for the proxy's family");
                    continue;
                };
                let before = ep.local_addr().ok();
                match rebind_endpoint(ep, winning) {
                    Ok(()) => {
                        let after = ep.local_addr().ok();
                        log::info!(
                            "[client] rebound socket {} -> {}",
                            before.map(|a| a.to_string()).unwrap_or_else(|| "?".into()),
                            after.map(|a| a.to_string()).unwrap_or_else(|| "?".into()),
                        );
                        // Nudge the connection so path validation starts now
                        // rather than at the next keepalive: any ack-eliciting
                        // packet from the new address will do. A non-zero
                        // context ID is the empty keepalive the proxy drops
                        // instead of forwarding (see encode_datagram_ctx).
                        let _ = dgram_conn
                            .send_datagram(encode_datagram_ctx(quic_stream_id, 1, &[]));
                    }
                    // The new path cannot carry this connection — most often it
                    // has no route to the proxy's address family. Reconnecting is
                    // the only way forward and it can pick a different address, so
                    // fail out now rather than waiting for the idle timeout to
                    // notice that every send is going nowhere.
                    Err(e) => return Err(format!("rebind failed: {e}").into()),
                }
            }
            Event::Shutdown => {
                // Close the QUIC connection so the proxy sees an explicit
                // CONNECTION_CLOSE and releases our assigned address at once,
                // instead of holding it until its ~30s idle timeout. Drain the
                // endpoints briefly so the close frame is actually transmitted
                // before the runtime is torn down; bounded so stop never hangs.
                conn.close(0u32.into(), b"client stopping");
                let drain = async {
                    if let Some(ep) = &ep_v4 {
                        ep.wait_idle().await;
                    }
                    if let Some(ep) = &ep_v6 {
                        ep.wait_idle().await;
                    }
                };
                let _ = tokio::time::timeout(Duration::from_millis(500), drain).await;
                log::info!("[client] shutdown: closed connection, releasing address");
                return Ok(TunnelExit::Shutdown);
            }
        }
    }
}

/// Returns whether this capsule was an ADDRESS_ASSIGN, which is what the caller
/// uses to satisfy its assignment deadline — including a withdraw-all, which
/// assigns nothing but still proves the proxy is answering.
#[allow(clippy::too_many_arguments)]
fn handle_capsule(
    capsule: Capsule,
    tun: &mut Option<TunBinding>,
    config: &IpClientConfig,
    routes: &mut crate::route::RouteSet,
    proxy_ip: IpAddr,
    dns: &mut crate::dns::DnsGuard,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let is_address_assign = capsule.capsule_type == CAPSULE_ADDRESS_ASSIGN;
    match capsule.capsule_type {
        CAPSULE_ADDRESS_ASSIGN => {
            let Some(addrs) = parse_address_assign(&capsule.payload) else {
                return Err("malformed ADDRESS_ASSIGN".into());
            };
            // RFC 9484 §4.7.1 is declarative: this carries the complete current
            // address set (all-zero entries are refusals, not assignments; an
            // empty set withdraws all addresses). Reconcile the device to match.
            let mut new_addrs: Vec<(IpAddr, u8)> = addrs
                .iter()
                .filter(|a| !a.addr.is_unspecified())
                .map(|a| (a.addr, a.prefix_len))
                .collect();
            new_addrs.sort();
            new_addrs.dedup();
            apply_address_assign(tun, routes, &new_addrs, config)?;
            // iOS/tvOS: the host programs NEIPv4/6Settings from the assigned
            // set. On desktop `events` is None and the TUN already carries them.
            if let Some(events) = &config.events {
                events.addresses_assigned(&new_addrs);
            }
        }
        CAPSULE_ROUTE_ADVERTISEMENT => {
            let Some(ranges) = parse_route_advertisement(&capsule.payload) else {
                return Err("malformed ROUTE_ADVERTISEMENT".into());
            };
            // Routes point into the TUN, which the preceding ADDRESS_ASSIGN
            // creates; without it there is nothing to route toward.
            let Some(binding) = tun.as_ref() else {
                log::warn!("[client] ROUTE_ADVERTISEMENT before an address was assigned; ignoring");
                return Ok(false);
            };
            for r in &ranges {
                let proto = if r.ip_proto == 0 {
                    "any".to_string()
                } else {
                    r.ip_proto.to_string()
                };
                log::info!(
                    "[client] Proxy advertises route: {} - {} proto={proto}",
                    r.start,
                    r.end
                );
            }
            // iOS/tvOS: the host programs routes + DNS (NEIPv4Route /
            // NEDNSSettings) from the advertisement; desktop installs them here.
            if let Some(events) = &config.events {
                events.routes_advertised(&ranges);
                return Ok(false);
            }
            let tun_name = crate::tun_platform::device_name(&binding.dev);
            for r in &ranges {
                // Full tunnel is only taken over on opt-in (RFC 9484 §4.7.3
                // leaves this to local policy); hint if the operator hasn't.
                if crate::route::is_default_range(r.start, r.end) && !config.redirect_gateway {
                    log::info!(
                        "[client] full tunnel offered; pass --redirect-gateway to route all \
                         traffic through it (leaving the default route untouched)"
                    );
                }
            }
            // Declarative reconcile: install newly advertised ranges and
            // withdraw any that this advertisement no longer contains.
            if let Err(e) = routes.reconcile(&ranges, config.redirect_gateway, proxy_ip, &tun_name) {
                log::error!("[client] failed to apply advertised routes: {e}");
            }
            // Routes are now current; take over DNS if requested (idempotent).
            if dns.is_enabled() {
                if let Err(e) = dns.ensure_applied(routes) {
                    log::error!("[client] failed to set DNS: {e}");
                }
            }
        }
        CAPSULE_DNS_ASSIGN => {
            let Some(configs) = parse_dns_assign(&capsule.payload) else {
                log::warn!("[client] malformed DNS_ASSIGN");
                return Ok(false);
            };
            for c in configs.iter().filter(|c| !c.is_global()) {
                log::warn!(
                    "[client] DNS_ASSIGN: ignoring resolvers {:?} scoped to {:?} \
                     (split DNS is not supported)",
                    c.servers,
                    c.internal_domains
                );
            }
            let servers = global_resolvers(&configs);
            // Each DNS_ASSIGN supersedes the last, so one naming no resolver
            // this profile can use — the empty withdrawal capsule, or only
            // encrypted-DNS or domain-scoped ones — withdraws the adopted one.
            if servers.is_empty() {
                log::info!("[client] DNS_ASSIGN received: no resolvers (withdrawal)");
            } else {
                log::info!("[client] DNS_ASSIGN received: {servers:?}");
            }
            // iOS/tvOS: the host programs NEDNSSettings. On desktop, adopt the
            // pushed resolvers unless the operator set --dns explicitly.
            if let Some(events) = &config.events {
                events.dns_assigned(&servers);
            } else {
                match dns.adopt_pushed(servers, routes) {
                    Ok(true) => {}
                    Ok(false) => {
                        log::info!("[client] DNS_ASSIGN ignored (--dns override in effect)")
                    }
                    Err(e) => log::error!("[client] failed to apply DNS_ASSIGN: {e}"),
                }
            }
        }
        CAPSULE_ADDRESS_REQUEST => {
            log::debug!("[client] Ignoring ADDRESS_REQUEST from proxy");
        }
        // Unknown capsule types must be ignored (RFC 9297 §3.2).
        other => log::trace!("[client] Ignoring unknown capsule type {other:#x}"),
    }
    Ok(is_address_assign)
}

/// Apply a declarative ADDRESS_ASSIGN (RFC 9484 §4.7.1): reconcile the TUN's
/// addresses with the complete set `new_addrs`. The device is created on the
/// first assignment, updated in place when the set changes (keeping its name
/// and any installed routes), and torn down when the set becomes empty.
fn apply_address_assign(
    tun: &mut Option<TunBinding>,
    routes: &mut crate::route::RouteSet,
    new_addrs: &[(IpAddr, u8)],
    config: &IpClientConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    match tun.as_mut() {
        None => {
            if new_addrs.is_empty() {
                return Ok(()); // no device and no addresses — nothing to do
            }
            let host_fd = config.tun_fd.as_ref().map(|slot| slot.current());
            let dev = crate::tun_platform::create_device(
                new_addrs,
                config.mtu,
                config.tun_name.as_deref(),
                host_fd,
            )?;
            let name = crate::tun_platform::device_name(&dev);
            log::info!(
                "[client] TUN {name} up: {} mtu={}",
                fmt_addrs(new_addrs),
                config.mtu
            );
            *tun = Some(TunBinding {
                dev: Arc::new(dev),
                addrs: new_addrs.to_vec(),
                fd: host_fd,
            });
        }
        Some(binding) => {
            if binding.addrs.as_slice() == new_addrs {
                return Ok(()); // unchanged
            }
            // Empty set withdraws all addresses: tear the device (and the
            // routes that point at it) down.
            if new_addrs.is_empty() {
                routes.revert();
                *tun = None;
                log::info!("[client] all addresses withdrawn; TUN removed");
                return Ok(());
            }
            // Incremental diff: add new addresses, remove withdrawn ones,
            // keeping the device (its name and installed routes) intact.
            // Host-managed devices (adopted fd) are skipped: the host programs
            // addresses from the `addresses_assigned` callback, and tun-rs
            // ioctls on the adopted utun are denied in the NE sandbox anyway.
            if config.tun_fd.is_none() {
                let cur: std::collections::HashSet<(IpAddr, u8)> =
                    binding.addrs.iter().copied().collect();
                let want: std::collections::HashSet<(IpAddr, u8)> =
                    new_addrs.iter().copied().collect();
                for (addr, prefix) in new_addrs.iter().filter(|a| !cur.contains(a)) {
                    crate::tun_platform::add_address(&binding.dev, *addr, *prefix)?;
                }
                for (addr, _prefix) in binding.addrs.iter().filter(|a| !want.contains(a)) {
                    crate::tun_platform::remove_address(&binding.dev, *addr)?;
                }
            }
            binding.addrs = new_addrs.to_vec();
            log::info!("[client] address set updated: {}", fmt_addrs(new_addrs));
        }
    }
    Ok(())
}

/// Parse operator-supplied request headers written one per line as
/// `Name: Value` (the wire form). The split is on the *first* colon, so a
/// value may contain colons (`Host: example.com:8443`); surrounding optional
/// whitespace is stripped per RFC 9110 §5.5. Blank lines are ignored and a
/// line without a colon is dropped with a warning — a malformed entry must not
/// take the tunnel down. Names/values are validated later, where they are
/// applied, so both the CLI and the FFI share one rule set.
pub fn parse_extra_headers(raw: &str) -> Vec<(String, String)> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter_map(|line| match line.split_once(':') {
            Some((name, value)) => Some((name.trim().to_string(), value.trim().to_string())),
            None => {
                log::warn!("[client] ignoring header without a colon: {line}");
                None
            }
        })
        .collect()
}

/// Put `headers` on `builder`, letting the operator override what the client
/// already set. `Builder::header` appends, so a custom `proxy-authorization`
/// would otherwise ride along *next to* the token-derived one; insert the
/// first occurrence of each name (replacing any built-in value) and append
/// only the repeats, which preserves a deliberately multi-valued field.
fn apply_extra_headers(
    mut builder: http::request::Builder,
    headers: &[(String, String)],
) -> http::request::Builder {
    if headers.is_empty() {
        return builder;
    }
    // None once the builder is already in an error state; nothing to add to.
    let Some(map) = builder.headers_mut() else {
        return builder;
    };
    let mut seen: std::collections::HashSet<http::header::HeaderName> =
        std::collections::HashSet::new();
    for (name, value) in headers {
        let Ok(name) = http::header::HeaderName::from_bytes(name.as_bytes()) else {
            log::warn!("[client] ignoring header with an invalid name: {name}");
            continue;
        };
        let Ok(value) = http::header::HeaderValue::from_str(value) else {
            log::warn!("[client] ignoring invalid value for header {name}");
            continue;
        };
        if seen.insert(name.clone()) {
            map.insert(name, value);
        } else {
            map.append(name, value);
        }
    }
    builder
}

/// Render an assignment set like `10.99.0.2/32, 2001:db8:1::2/128`.
fn fmt_addrs(addrs: &[(IpAddr, u8)]) -> String {
    addrs
        .iter()
        .map(|(a, p)| format!("{a}/{p}"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn merge_candidates_keeps_resolver_order_and_dedups() {
        let resolved = vec![sa("10.0.0.1:443"), sa("10.0.0.2:443"), sa("10.0.0.1:443")];
        assert_eq!(
            merge_candidates(resolved, &[sa("10.0.0.2:443")]),
            vec![sa("10.0.0.1:443"), sa("10.0.0.2:443")]
        );
    }

    #[test]
    fn merge_candidates_appends_cached_as_last_resort() {
        // The resolver dropped the AAAA record because this path has no IPv6:
        // the address that carried the last session must not lead the order.
        assert_eq!(
            merge_candidates(vec![sa("10.0.0.1:443")], &[sa("[2001:db8::1]:443")]),
            vec![sa("10.0.0.1:443"), sa("[2001:db8::1]:443")]
        );
    }

    #[test]
    fn merge_candidates_empty_answer_keeps_whole_cached_set() {
        // A blackholed resolver leaves only the cache — which must still carry
        // the other family, or a reconnect onto a v4-only path has nothing to
        // fall back to.
        let cached = [sa("[2001:db8::1]:443"), sa("10.0.0.9:443")];
        assert_eq!(merge_candidates(Vec::new(), &cached), cached.to_vec());
    }

    #[tokio::test]
    async fn host_resolved_addresses_serve_one_attempt_without_a_lookup() {
        // RFC 6761 reserves .invalid: a lookup of it can only fail.
        let host = "proxy.invalid";
        let handed = HostAddresses::new(vec![
            "2001:db8::1".parse().unwrap(),
            "10.0.0.9".parse().unwrap(),
        ]);
        let expected = vec![sa("[2001:db8::1]:8443"), sa("10.0.0.9:8443")];
        let mut cached = Vec::new();

        let first = next_candidates(&handed, host, 8443, &mut cached).await.unwrap();
        assert_eq!(first, expected);
        assert!(handed.take().is_empty());
        // The next attempt asks again, and only falls back to them.
        let second = next_candidates(&handed, host, 8443, &mut cached).await.unwrap();
        assert_eq!(second, expected);
    }

    #[tokio::test]
    async fn addresses_handed_over_for_a_reconnect_lead_the_cached_ones() {
        let handed = HostAddresses::default();
        let mut cached = vec![sa("203.0.113.9:443")];
        handed.set(vec!["198.51.100.7".parse().unwrap()]);
        let next = next_candidates(&handed, "proxy.invalid", 443, &mut cached).await.unwrap();
        assert_eq!(next, vec![sa("198.51.100.7:443"), sa("203.0.113.9:443")]);
    }

    #[tokio::test]
    async fn without_host_resolved_addresses_an_attempt_follows_dns() {
        let handed = HostAddresses::default();
        let mut cached = vec![sa("203.0.113.9:443")];
        let next = next_candidates(&handed, "localhost", 443, &mut cached).await.unwrap();
        assert!(next[0].ip().is_loopback(), "{next:?}");
        assert_eq!(next.last(), Some(&sa("203.0.113.9:443")));
        assert!(next_candidates(&handed, "proxy.invalid", 443, &mut Vec::new()).await.is_err());
    }

    #[test]
    fn promote_winner_moves_the_winner_to_the_front() {
        let addrs = vec![sa("10.0.0.1:443"), sa("[2001:db8::1]:443"), sa("10.0.0.2:443")];
        assert_eq!(
            promote_winner(addrs, sa("10.0.0.2:443")),
            vec![sa("10.0.0.2:443"), sa("10.0.0.1:443"), sa("[2001:db8::1]:443")]
        );
    }

    #[test]
    fn promote_winner_adds_a_winner_absent_from_the_list() {
        assert_eq!(
            promote_winner(vec![sa("10.0.0.1:443")], sa("10.0.0.2:443")),
            vec![sa("10.0.0.2:443"), sa("10.0.0.1:443")]
        );
    }

    #[test]
    fn interleave_alternates_starting_with_system_preference() {
        let addrs = vec![
            sa("[2001:db8::1]:443"),
            sa("[2001:db8::2]:443"),
            sa("10.0.0.1:443"),
        ];
        assert_eq!(
            interleave_families(addrs),
            vec![
                sa("[2001:db8::1]:443"),
                sa("10.0.0.1:443"),
                sa("[2001:db8::2]:443"),
            ]
        );
    }

    #[test]
    fn interleave_v4_first_when_system_prefers_v4() {
        let addrs = vec![sa("10.0.0.1:443"), sa("[2001:db8::1]:443")];
        assert_eq!(
            interleave_families(addrs),
            vec![sa("10.0.0.1:443"), sa("[2001:db8::1]:443")]
        );
    }

    #[test]
    fn interleave_single_family_is_unchanged() {
        let addrs = vec![sa("10.0.0.1:443"), sa("10.0.0.2:443")];
        assert_eq!(interleave_families(addrs.clone()), addrs);
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn request_prefers_held_over_configured() {
        // A held address (reconnect) must win, so the tunnel IP stays stable.
        assert_eq!(
            request_address(Some(ip("10.0.0.5")), Some(ip("10.0.0.9")), IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            ip("10.0.0.5")
        );
    }

    #[test]
    fn request_uses_configured_when_nothing_held() {
        // Cold start: no held address, so the configured preference is requested.
        assert_eq!(
            request_address(None, Some(ip("10.0.0.9")), IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            ip("10.0.0.9")
        );
    }

    #[test]
    fn request_ignores_preference_of_other_family() {
        // A preference only fills its own family's slot.
        assert_eq!(
            request_address(None, Some(ip("2001:db8::2")), IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        );
        assert_eq!(
            request_address(None, Some(ip("10.0.0.9")), IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        );
    }

    #[test]
    fn request_defaults_to_unspecified_without_preference() {
        // Empty config keeps the previous all-zero "no preference" request.
        assert_eq!(
            request_address(None, None, IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        );
    }

    #[test]
    fn extra_headers_parse_one_per_line_splitting_on_the_first_colon() {
        let parsed = parse_extra_headers(
            "X-Auth-Key: abc123\n  X-Client-Id:iphone-01  \n\nHost: example.com:8443\n",
        );
        assert_eq!(
            parsed,
            vec![
                ("X-Auth-Key".to_string(), "abc123".to_string()),
                ("X-Client-Id".to_string(), "iphone-01".to_string()),
                ("Host".to_string(), "example.com:8443".to_string()),
            ]
        );
    }

    #[test]
    fn extra_headers_drop_lines_without_a_colon() {
        assert_eq!(
            parse_extra_headers("not-a-header\nX-Ok: 1"),
            vec![("X-Ok".to_string(), "1".to_string())]
        );
        assert!(parse_extra_headers("").is_empty());
    }

    fn header_values(builder: &http::request::Builder, name: &str) -> Vec<String> {
        builder
            .headers_ref()
            .unwrap()
            .get_all(name)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn first_custom_header_replaces_the_built_in_one() {
        // The operator's proxy-authorization must be the only one on the wire:
        // sending both the token-derived value and the override is what the
        // plain `Builder::header` append would do, and proxies reject that.
        let builder = http::Request::builder()
            .method("CONNECT")
            .header("capsule-protocol", "?1")
            .header("proxy-authorization", "Bearer from-token");
        let builder = apply_extra_headers(
            builder,
            &[("proxy-authorization".into(), "Custom scheme=1".into())],
        );
        assert_eq!(
            header_values(&builder, "proxy-authorization"),
            vec!["Custom scheme=1".to_string()]
        );
        assert_eq!(header_values(&builder, "capsule-protocol"), vec!["?1"]);
    }

    #[test]
    fn repeated_custom_names_accumulate() {
        let builder = apply_extra_headers(
            http::Request::builder().method("CONNECT"),
            &[
                ("x-tag".into(), "a".into()),
                ("x-tag".into(), "b".into()),
                ("x-other".into(), "c".into()),
            ],
        );
        assert_eq!(header_values(&builder, "x-tag"), vec!["a", "b"]);
        assert_eq!(header_values(&builder, "x-other"), vec!["c"]);
    }

    #[test]
    fn malformed_headers_are_skipped_not_fatal() {
        // A bad entry must not poison the builder: `Builder::header` records
        // the error and every later call is a no-op, so the whole connect
        // would fail on one typo.
        let builder = apply_extra_headers(
            http::Request::builder().method("CONNECT"),
            &[
                ("bad name".into(), "v".into()),
                ("x-bad-value".into(), "line\nbreak".into()),
                ("x-good".into(), "v".into()),
            ],
        );
        assert!(builder.headers_ref().unwrap().get("bad name").is_none());
        assert!(builder.headers_ref().unwrap().get("x-bad-value").is_none());
        assert_eq!(header_values(&builder, "x-good"), vec!["v"]);
    }

    fn bare_config() -> IpClientConfig {
        IpClientConfig {
            proxy_url: "https://proxy.example.com:443".into(),
            proxy_addresses: Default::default(),
            sni: None,
            auth_token: None,
            extra_headers: Vec::new(),
            insecure: false,
            ca: None,
            mtu: 1280,
            tun_name: None,
            redirect_gateway: false,
            dns: Vec::new(),
            tun_fd: None,
            events: None,
            stats: None,
            reconnect: None,
            shutdown: None,
            preferred_addresses: Vec::new(),
            auto_reconnect: false,
        }
    }

    /// Drive one capsule through `handle_capsule` with no device bound, which
    /// keeps every branch off the system (no TUN, no routes, no resolver).
    fn assign_flag_for(capsule: Capsule) -> bool {
        let config = bare_config();
        let mut tun = None;
        let mut routes = crate::route::RouteSet::new();
        let mut dns = crate::dns::DnsGuard::new(Vec::new());
        handle_capsule(
            capsule,
            &mut tun,
            &config,
            &mut routes,
            "192.0.2.1".parse().unwrap(),
            &mut dns,
        )
        .unwrap()
    }

    /// Round-trip encoded bytes back through the parser the client actually uses.
    fn capsule(bytes: Bytes) -> Capsule {
        let mut parser = CapsuleParser::default();
        parser.push(&bytes);
        parser.next_capsule().unwrap().expect("one whole capsule")
    }

    #[test]
    fn withdraw_all_still_counts_as_an_assignment() {
        // An empty ADDRESS_ASSIGN is a legal withdraw-all (RFC 9484 §4.7.1). It
        // assigns nothing, but it proves the proxy answered, so it must satisfy
        // the caller's assignment deadline — otherwise the deadline fires on a
        // session that is working exactly as specified.
        assert!(assign_flag_for(capsule(encode_address_assign(&[]))));
    }

    // The non-empty assignment path is not covered here: it creates the TUN,
    // which needs privileges and touches the host's interfaces. The withdraw-all
    // case above shares its match arm and is the one with the subtle contract.

    #[test]
    fn other_capsules_do_not_count_as_an_assignment() {
        // The deadline exists to catch a session that never gets an address, so
        // unrelated capsule traffic must not satisfy it.
        assert!(!assign_flag_for(capsule(encode_address_request(&[
            RequestedAddress {
                request_id: 1,
                addr: "10.99.0.2".parse().unwrap(),
                prefix_len: 32,
            }
        ]))));
        assert!(!assign_flag_for(Capsule {
            capsule_type: 0xdead_beef,
            payload: Bytes::new(),
        }));
    }
}
