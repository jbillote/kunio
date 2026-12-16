//! User-space TCP/IP stack that runs over a tunnel.
//! Only connections opened through this stack travel through the tunnel, without
//! needing to change Windows network settings.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};

use kunio_http as http;

pub trait IpTunnel: Send {
    fn address(&self) -> TunnelAddr;
    /// Encrypt and send an IP packet
    fn send_ip(&mut self, ip: &[u8]) -> Result<(), String>;
    /// Wait up to `wait` seconds to process received packets
    fn pump(&mut self, wait: Duration) -> Result<(), String>;
    /// Retrieve a decrypted IP packet
    fn take_inbound(&mut self) -> Option<Vec<u8>>;
}

/// Addresses used inside the tunnel
#[derive(Clone, Debug)]
pub struct TunnelAddr {
    pub local_ip: [u8; 4],
    pub prefix_len: u8,
    pub gateway: Option<[u8; 4]>,
    /// Maximum packet size in the tunnel. Set to a lower value to prevent TCP segments from being truncated.
    pub mtu: usize,
    /// DNS servers provided by the tunnel.
    pub dns: Vec<[u8; 4]>,
}

struct QueueDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

struct RxTok(Vec<u8>);
struct TxTok<'a>(&'a mut VecDeque<Vec<u8>>);

impl phy::RxToken for RxTok {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.0)
    }
}

impl<'a> phy::TxToken for TxTok<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut b = vec![0u8; len];
        let r = f(&mut b);
        self.0.push_back(b);
        r
    }
}

impl Device for QueueDevice {
    type RxToken<'a>
        = RxTok
    where
        Self: 'a;
    type TxToken<'a>
        = TxTok<'a>
    where
        Self: 'a;

    fn receive(&mut self, _t: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let p = self.rx.pop_front()?;
        Some((RxTok(p), TxTok(&mut self.tx)))
    }

    fn transmit(&mut self, _t: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TxTok(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = self.mtu;
        c
    }
}

pub struct TunnelStack {
    tunnel: Box<dyn IpTunnel>,
    device: QueueDevice,
    interface: Interface,
    sockets: SocketSet<'static>,
    epoch: Instant,
    /// Address seen from the receiving end of the tunnel (ie the Japanese side)
    hosts: HashMap<String, Ipv4Addr>,
    dns: Vec<[u8; 4]>,
}

/// DNS-over-TCP query (2-byte length + DNS message, A record)
fn dns_query(host: &str, id: [u8; 2]) -> Vec<u8> {
    let mut m: Vec<u8> = vec![id[0], id[1], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in host.trim_end_matches('.').split('.') {
        m.push(label.len() as u8);
        m.extend_from_slice(label.as_bytes());
    }
    m.extend_from_slice(&[0, 0, 1, 0, 1]);

    [(m.len() as u16).to_be_bytes().to_vec(), m].concat()
}

fn dns_tcp_complete(r: &[u8]) -> bool {
    r.len() >= 2 && r.len() >= 2 + u16::from_be_bytes([r[0], r[1]]) as usize
}

/// Skip DNS response names
fn dns_skip_name(m: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let len = *m.get(offset)? as usize;

        if len == 0 {
            return Some(offset + 1);
        }

        if len & 0xC0 == 0xC0 {
            return Some(offset + 2);
        }

        offset += 1 + len;
    }
}

/// First A record in a DNS-over-TCP response
fn dns_answer(raw: &[u8], id: [u8; 2]) -> Result<Ipv4Addr, String> {
    let m = raw.get(2..).ok_or("Short DNS response")?;

    if m.len() < 12 || m[0..2] != id {
        return Err("Bad DNS response".into());
    }

    if m[3] & 0x0F != 0 {
        return Err(format!("DNS error code {}", m[3] & 0x0F));
    }

    let qd = u16::from_be_bytes([m[4], m[5]]);
    let an = u16::from_be_bytes([m[6], m[7]]);
    let mut offset = 12;

    for _ in 0..qd {
        offset = dns_skip_name(m, offset).ok_or("Bad DNS response")? + 4;
    }

    for _ in 0..an {
        offset = dns_skip_name(m, offset).ok_or("Bad DNS response")?;
        let h = m.get(offset..offset + 10).ok_or("Bad DNS response")?;
        let (rtype, rdlen) = (
            u16::from_be_bytes([h[0], h[1]]),
            u16::from_be_bytes([h[8], h[9]]) as usize,
        );
        offset += 10;

        if rtype == 1 && rdlen == 4 {
            let a = m.get(offset..offset + 4).ok_or("Bad DNS response")?;
            return Ok(Ipv4Addr::new(a[0], a[1], a[2], a[3]));
        }

        offset += rdlen;
    }

    Err("No A record".into())
}

/// Tunnel DNS-over-HTTP settings (address, TLS name, path).
/// Connect via IP to bypass system DNS.
const DOH_SERVERS: &[([u8; 4], &str, &str)] = &[
    ([8, 8, 8, 8], "dns.google", "/resolve"),
    ([1, 1, 1, 1], "cloudflare-dns.com", "/dns-query"),
];

pub fn resolve_v4(host: &str) -> Result<Ipv4Addr, String> {
    (host, 0)
        .to_socket_addrs()
        .map_err(|e| format!("DNS {host}: {e}"))?
        .find_map(|a| match a.ip() {
            std::net::IpAddr::V4(v4) => Some(v4),
            _ => None,
        })
        .ok_or(format!("No IPv4 address for {host}"))
}

impl TunnelStack {
    pub fn new<T: IpTunnel + 'static>(tunnel: T) -> Result<Self, String> {
        let push = tunnel.address();
        let ip = push.local_ip;
        let mut device = QueueDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu: push.mtu,
        };
        let mut config = Config::new(HardwareAddress::Ip);
        let mut seed = [0u8; 8];
        getrandom::getrandom(&mut seed).map_err(|e| e.to_string())?;
        config.random_seed = u64::from_le_bytes(seed);
        let mut interface = Interface::new(config, &mut device, SmolInstant::from_millis(0));
        interface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::v4(ip[0], ip[1], ip[2], ip[3]),
                push.prefix_len,
            ));
        });
        // Tunnels without a gateway (ie Wireguard) use ".1" within the same subnet, though it is not used since it is an IP device
        let gateway = push
            .gateway
            .unwrap_or([ip[0], ip[1], ip[2], if ip[3] == 1 { 2 } else { 1 }]);
        interface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(
                gateway[0], gateway[1], gateway[2], gateway[3],
            ))
            .map_err(|e| format!("Route: {e:?}"))?;

        Ok(Self {
            tunnel: Box::new(tunnel),
            device,
            interface,
            sockets: SocketSet::new(Vec::new()),
            epoch: Instant::now(),
            hosts: HashMap::new(),
            dns: push.dns.clone(),
        })
    }

    /// Look up the `host` address within the tunnel and use it for subsequent requests.
    /// CDN directs to different servers depending on the requester's location.
    pub fn resolve_in_tunnel(&mut self, host: &str) -> Result<Ipv4Addr, String> {
        let mut errors = Vec::new();

        for &(ip, name, path) in DOH_SERVERS {
            let request = format!(
                "GET {path}?name={host}&type=A HTTP/1.1\r\nHost: {name}\r\n\
                 Accept: application/dns-json\r\nConnection: close\r\n\r\n"
            );
            let answer = self
                .request_ip(
                    Ipv4Addr::from(ip),
                    name,
                    443,
                    Some(http::dmm_tls_config()),
                    request.as_bytes(),
                    Duration::from_secs(6),
                )
                .and_then(|raw| http::parse_response(&raw))
                .and_then(|(_, body)| {
                    let value: serde_json::Value =
                        serde_json::from_slice(&body).map_err(|e| e.to_string())?;
                    value["Answer"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|a| a["type"] == 1)
                        .find_map(|a| a["data"].as_str()?.parse::<Ipv4Addr>().ok())
                        .ok_or_else(|| "No A record".to_string())
                });
            match answer {
                Ok(addr) => {
                    self.hosts.insert(host.to_string(), addr);
                    return Ok(addr);
                }
                Err(e) => errors.push(format!("{name}: {e}")),
            }
        }

        // Since some VPNs block DNS-over-HTTPS, query the DNS provided by the tunnel and public DNS directly via TCP
        let mut servers = self.dns.clone();
        for s in [[8, 8, 8, 8], [1, 1, 1, 1]] {
            if !servers.contains(&s) {
                servers.push(s);
            }
        }
        for s in servers {
            let server = Ipv4Addr::from(s);
            let id: [u8; 2] = {
                let mut b = [0u8; 2];
                getrandom::getrandom(&mut b).map_err(|e| e.to_string())?;
                b
            };
            let query = dns_query(host, id);
            let answer = self
                .request_ip_until(
                    server,
                    "",
                    53,
                    None,
                    &query,
                    Duration::from_secs(6),
                    dns_tcp_complete,
                )
                .and_then(|raw| dns_answer(&raw, id));
            match answer {
                Ok(addr) => {
                    self.hosts.insert(host.to_string(), addr);
                    return Ok(addr);
                }
                Err(e) => errors.push(format!("DNS {server}: {e}")),
            }
        }
        Err(errors.join(" / "))
    }

    fn now(&self) -> SmolInstant {
        SmolInstant::from_millis(self.epoch.elapsed().as_millis() as i64)
    }

    /// Run the TCP/IP stack once
    /// Send packets through the tunnel and route packets coming from the tunnel through the stack
    fn step(&mut self) -> Result<(), String> {
        let now = self.now();
        self.interface
            .poll(now, &mut self.device, &mut self.sockets);
        while let Some(p) = self.device.tx.pop_front() {
            self.tunnel.send_ip(&p)?;
        }
        let delay = self
            .interface
            .poll_delay(now, &self.sockets)
            .map(|d| Duration::from_millis(d.total_millis()))
            .unwrap_or(Duration::from_millis(20));
        self.tunnel
            .pump(delay.clamp(Duration::from_millis(1), Duration::from_millis(20)))?;
        while let Some(p) = self.tunnel.take_inbound() {
            self.device.rx.push_back(p);
        }

        Ok(())
    }

    /// Send an HTTP(S) request through the tunnel and return the response.
    /// If `tls` is None, use plaintext HTTP.
    pub fn request(
        &mut self,
        host: &str,
        port: u16,
        tls: Option<Arc<ClientConfig>>,
        request: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        let ip = match self.hosts.get(host) {
            Some(ip) => *ip,
            None => resolve_v4(host)?,
        };
        self.request_ip(ip, host, port, tls, request, timeout)
    }

    /// Make an HTTP(S) request to `host` using `ip`
    fn request_ip(
        &mut self,
        ip: Ipv4Addr,
        host: &str,
        port: u16,
        tls: Option<Arc<ClientConfig>>,
        request: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        self.request_ip_until(ip, host, port, tls, request, timeout, http::is_complete)
    }

    /// Connect using `ip` to send a request and listen for a response until `complete` is true or the connection is closed
    #[allow(clippy::too_many_arguments)]
    fn request_ip_until(
        &mut self,
        ip: Ipv4Addr,
        host: &str,
        port: u16,
        tls: Option<Arc<ClientConfig>>,
        request: &[u8],
        timeout: Duration,
        complete: fn(&[u8]) -> bool,
    ) -> Result<Vec<u8>, String> {
        let ip = ip.octets();
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 65535]),
            tcp::SocketBuffer::new(vec![0u8; 65535]),
        );
        let mut r: [u8; 2] = [0u8; 2];
        getrandom::getrandom(&mut r).map_err(|e| e.to_string())?;
        let local_port = 49152 + (u16::from_le_bytes(r) % 16000);

        socket
            .connect(
                self.interface.context(),
                (IpAddress::v4(ip[0], ip[1], ip[2], ip[3]), port),
                local_port,
            )
            .map_err(|e| format!("TCP connect: {e:?}"))?;
        let h = self.sockets.add(socket);
        let result = self.exchange(h, host, tls, request, timeout, complete);
        self.sockets.get_mut::<tcp::Socket>(h).abort();
        let _ = self.step();
        self.sockets.remove(h);

        result
    }

    fn exchange(
        &mut self,
        h: SocketHandle,
        host: &str,
        tls: Option<Arc<ClientConfig>>,
        request: &[u8],
        timeout: Duration,
        complete: fn(&[u8]) -> bool,
    ) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + timeout;
        let mut conn = match tls {
            Some(config) => {
                let name = ServerName::try_from(host.to_string())
                    .map_err(|e| format!("Server name: {e}"))?;
                let mut c =
                    ClientConnection::new(config, name).map_err(|e| format!("TLS init: {e}"))?;
                c.writer()
                    .write_all(request)
                    .map_err(|e| format!("TLS write: {e}"))?;
                Some(c)
            }
            None => None,
        };
        let mut out_pending: Vec<u8> = if conn.is_none() {
            request.to_vec()
        } else {
            Vec::new()
        };
        let mut response = Vec::new();
        let mut buffer = vec![0u8; 16384];
        let mut connected = false;

        loop {
            if Instant::now() >= deadline {
                return Err(if connected {
                    "Response timed out"
                } else {
                    "TCP connect timed out"
                }
                .into());
            }

            self.step()?;
            let socket = self.sockets.get_mut::<tcp::Socket>(h);
            if socket.state() == tcp::State::Established {
                connected = true;
            }

            if let Some(c) = conn.as_mut() {
                while c.wants_write() {
                    c.write_tls(&mut out_pending)
                        .map_err(|e| format!("TLS write: {e}"))?;
                }
            }

            if socket.can_send() && !out_pending.is_empty() {
                let n = socket
                    .send_slice(&out_pending)
                    .map_err(|e| format!("TCP send: {e:?}"))?;
                out_pending.drain(..n);
            }

            let mut tls_closed = false;

            while socket.can_recv() {
                let n = socket
                    .recv_slice(&mut buffer)
                    .map_err(|e| format!("TCP recv: {e:?}"))?;
                if n == 0 {
                    break;
                }

                match conn.as_mut() {
                    Some(c) => {
                        let mut rd: &[u8] = &buffer[..n];
                        while !rd.is_empty() {
                            c.read_tls(&mut rd).map_err(|e| format!("TLS read: {e}"))?;
                            c.process_new_packets().map_err(|e| format!("TLS: {e}"))?;
                        }

                        let mut plaintext_buffer = [0u8; 16384];
                        loop {
                            match c.reader().read(&mut plaintext_buffer) {
                                Ok(0) => {
                                    tls_closed = true;
                                    break;
                                }
                                Ok(k) => response.extend_from_slice(&plaintext_buffer[..k]),
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(e) => return Err(format!("TLS plaintext: {e}")),
                            }
                        }
                    }
                    None => response.extend_from_slice(&buffer[..n]),
                }
            }

            if complete(&response) || tls_closed {
                return Ok(response);
            }

            let remote_closed = matches!(
                socket.state(),
                tcp::State::CloseWait
                    | tcp::State::LastAck
                    | tcp::State::Closing
                    | tcp::State::TimeWait
                    | tcp::State::Closed
            );

            if remote_closed && !socket.can_recv() {
                if !response.is_empty() {
                    return Ok(response);
                }

                return Err(if connected {
                    "Connection closed without a response"
                } else {
                    "Connection refused"
                }
                .into());
            }
        }
    }
}
