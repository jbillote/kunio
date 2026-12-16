//! OpenVPN tunnel state and public API

mod channel;
mod data;
mod handshake;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

use rustls::ClientConnection;

use kunio_netstack::{IpTunnel, TunnelAddr};

use crate::config::{Compress, Remote};
use crate::control::Control;
use crate::crypto::DataCipher;
use crate::link::Link;
use crate::wrap::Wrap;

pub use data::PING_MAGIC;

/// Tunnel address information provided by the server
#[derive(Clone, Debug)]
pub struct PushInfo {
    pub local_ip: [u8; 4],
    pub prefix_len: u8,
    pub gateway: Option<[u8; 4]>,
    pub topology: String,
    pub cipher: String,
    pub peer_id: Option<u32>,
    pub dns: Vec<[u8; 4]>,
    pub compress: Compress,
}

struct Pending {
    opcode: u8,
    body: Vec<u8>,
    pid: u32,
    sent: Instant,
    tries: u32,
}

pub struct ConnectOptions<'a> {
    pub remote: &'a Remote,
    /// TLS Server Name (VPN Gate: host.opengw.net)
    pub tls_name: &'a str,
    /// If true, the connection will be established only if the server certificate is verified by the CA in the configuration file
    pub strict_verify: bool,
    pub credentials: Option<(&'a str, &'a str)>,
}

pub struct Tunnel {
    link: Link,
    wrap: Wrap,
    replay_pid: u32,
    local_sid: [u8; 8],
    remote_sid: Option<[u8; 8]>,
    next_pid: u32,
    next_remote_pid: u32,
    unacked: Vec<Pending>,
    reorder: BTreeMap<u32, Control>,
    tls: ClientConnection,
    plain: Vec<u8>,
    key_material: Option<Vec<u8>>,
    data: Option<DataCipher>,
    data_pid: u32,
    compress: Compress,
    fragment: bool,
    frags: HashMap<u8, BTreeMap<u8, Vec<u8>>>,
    inbox: VecDeque<Vec<u8>>,
    mtu: usize,
    pub push: Option<PushInfo>,
    /// VPN server certificate validation results. Communication with DMM is re-validated via a separate TLS connection within the tunnel.
    pub server_cert_status: String,
    pub server_options: String,
    /// Number of data packets received, including keepalives, or the number of decryption failures
    pub data_rx: u32,
    pub data_rx_errors: u32,
}

impl Tunnel {
    /// Wait up to wait seconds to process packets received from the server
    pub fn pump(&mut self, wait: Duration) -> Result<(), String> {
        let mut deadline = Instant::now() + wait;

        for _ in 0..256 {
            match self.link.recv_until(deadline)? {
                Some(p) => {
                    // Once a connection is established, a single corrupted data packet
                    // does not cause the entire connection to be terminated
                    if let Err(e) = self.handle_packet(p) {
                        if !e.contains("authentication") && !e.contains("padding") {
                            return Err(e);
                        }
                    }
                }
                None => break,
            }

            deadline = Instant::now() + Duration::from_millis(1);
        }

        Ok(())
    }

    /// Retrieve a single decrypted IP packet
    pub fn take_inbound(&mut self) -> Option<Vec<u8>> {
        self.inbox.pop_front()
    }
}

impl IpTunnel for Tunnel {
    fn address(&self) -> TunnelAddr {
        let p = self.push.as_ref().expect("Connected tunnel");

        TunnelAddr {
            local_ip: p.local_ip,
            prefix_len: p.prefix_len,
            gateway: p.gateway,
            mtu: self.mtu,
            dns: p.dns.clone(),
        }
    }

    fn send_ip(&mut self, ip: &[u8]) -> Result<(), String> {
        Tunnel::send_ip(self, ip)
    }

    fn pump(&mut self, wait: Duration) -> Result<(), String> {
        Tunnel::pump(self, wait)
    }

    fn take_inbound(&mut self) -> Option<Vec<u8>> {
        Tunnel::take_inbound(self)
    }
}
