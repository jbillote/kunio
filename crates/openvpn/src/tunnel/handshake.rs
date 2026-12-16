//! Session setup: reset, TLS handshake, key-method 2 exchange, and PUSH_REPLY

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Write;
use std::net::ToSocketAddrs;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::ClientConnection;
use rustls::pki_types::ServerName;

use super::{ConnectOptions, PushInfo, Tunnel};
use crate::config::{Compress, OvpnConfig};
use crate::control::OP_HARD_RESET_CLIENT_V2;
use crate::crypto::{DataCipher, prf};
use crate::link::Link;
use crate::tls::build_tls_config;
use crate::util::{parse_v4, rand_bytes, write_string};
use crate::wrap::Wrap;

/// Available data channel ciphers
/// Provided during server negotiation, in order of preference
const SUPPORTED_CIPHERS: &[&str] = &[
    "AES-256-GCM",
    "AES-128-GCM",
    "CHACHA20-POLY1305",
    "AES-256-CBC",
    "AES-192-CBC",
    "AES-128-CBC",
];

/// Default maximum IP packet size. Lower value prevents TCP segments from being truncated.
const DEFAULT_MTU: usize = 1350;

/// Two random numbers (random1, random2) from the server's key-method 2 response
type ServerRandoms = ([u8; 32], [u8; 32]);

fn options_string(config: &OvpnConfig, udp: bool) -> String {
    let cipher = config
        .cipher
        .clone()
        .unwrap_or_else(|| "AES-256-GCM".into());
    let keysize = match cipher.as_str() {
        c if c.starts_with("AES-128") => 128,
        c if c.starts_with("AES-192") => 192,
        _ => 256,
    };
    let mut s = format!(
        "V4,dev-type tun,link-mtu 1559,tun-mtu 1500, proto {}",
        if udp { "UDPv4" } else { "TCPv4_CLIENT" }
    );
    if config.compress == Compress::Lzo {
        s.push_str(",comp-lzo");
    }
    s.push_str(&format!(
        ",cipher {cipher},auth {},keysize {keysize}",
        config.auth
    ));
    if config.tls_auth.is_some() {
        s.push_str(",tls-auth");
    }
    s.push_str(",key-method 2, tls-client");

    s
}

fn peer_info(config: &OvpnConfig) -> String {
    // First, in the configuration file, set data-ciphers to only those that this client can use
    let mut ciphers: Vec<&str> = config
        .data_ciphers
        .iter()
        .map(String::as_str)
        .chain(config.cipher.as_deref())
        .filter(|c| SUPPORTED_CIPHERS.contains(c))
        .collect();
    for c in SUPPORTED_CIPHERS {
        if !ciphers.contains(c) {
            ciphers.push(c);
        }
    }

    format!(
        "IV_VER=2.6.12\nIV_PLAT=win\nIV_PROTO=2\nIV_NCP=2\nIV_CIPHERS={}\nIV_LZO_STUB=1\nIV_COMP_STUB=1\nIV_COMP_STUBv2=1\nIV_TCPNL=1\n",
        ciphers.join(":"),
    )
}

impl Tunnel {
    /// Connect to the VPN Gate server (First remote connection. Only the results of the certificate verification are recorded)
    pub fn connect(
        config: &OvpnConfig,
        tls_name: &str,
        log: &mut dyn FnMut(String),
    ) -> Result<Tunnel, String> {
        let remote = config.remotes.first().ok_or("Remote missing")?;

        Self::connect_with(
            config,
            &ConnectOptions {
                remote,
                tls_name,
                strict_verify: false,
                credentials: None,
            },
            log,
        )
    }

    /// Continue until you connect to the VPN server and receive the tunnel address
    pub(super) fn connect_with(
        config: &OvpnConfig,
        options: &ConnectOptions,
        log: &mut dyn FnMut(String),
    ) -> Result<Tunnel, String> {
        if config.auth_user_pass && options.credentials.is_none() {
            return Err("VPN username and password are required".into());
        }
        let addr = (options.remote.host.as_str(), options.remote.port)
            .to_socket_addrs()
            .map_err(|e| {
                format!(
                    "{}: The address could not be found {e}",
                    options.remote.host
                )
            })?
            .min_by_key(|a| !a.is_ipv4())
            .ok_or_else(|| format!("{}: The address could not be found", options.remote.host))?;
        let link = Link::open(addr, options.remote.udp)?;
        log(format!(
            "{} connected to {addr}",
            if options.remote.udp { "UDP" } else { "TCP" }
        ));

        let status = Arc::new(Mutex::new(String::from("Not checked")));
        let tls_config = build_tls_config(config, status.clone(), options.strict_verify)?;
        let name = ServerName::try_from(options.tls_name.to_string())
            .map_err(|e| format!("Server name: {e}"))?;
        let tls = ClientConnection::new(Arc::new(tls_config), name)
            .map_err(|e| format!("TLS init {e}"))?;
        let mtu = match config.fragment {
            Some(f) => DEFAULT_MTU.min(f.saturating_sub(100).max(756)),
            None => DEFAULT_MTU,
        };

        let mut tunnel = Tunnel {
            link,
            wrap: Wrap::new(config)?,
            replay_pid: 1,
            local_sid: rand_bytes(),
            remote_sid: None,
            next_pid: 0,
            next_remote_pid: 0,
            unacked: Vec::new(),
            reorder: BTreeMap::new(),
            tls,
            plain: Vec::new(),
            key_material: None,
            data: None,
            data_pid: 1,
            compress: config.compress,
            fragment: config.fragment.is_some(),
            frags: HashMap::new(),
            inbox: VecDeque::new(),
            mtu,
            push: None,
            server_cert_status: String::new(),
            server_options: String::new(),
            data_rx: 0,
            data_rx_errors: 0,
        };

        // Start session
        tunnel.send_control(OP_HARD_RESET_CLIENT_V2, &[])?;
        tunnel.wait_for(Duration::from_secs(10), "No reply to session reset", |t| {
            Ok(t.remote_sid.is_some())
        })?;
        log("Session reset acknowledged".to_string());

        // Control channel TLS
        tunnel.flush_tls()?;
        tunnel.wait_for(Duration::from_secs(20), "TLS handshake timed out", |t| {
            t.flush_tls()?;
            Ok(!t.tls.is_handshaking())
        })?;
        tunnel.server_cert_status = status.lock().unwrap().clone();
        log(format!(
            "TLS handshake done ({:?}); VPN server certificate {}",
            tunnel
                .tls
                .protocol_version()
                .map(|v| format!("{v:?}"))
                .unwrap_or_default(),
            tunnel.server_cert_status
        ));

        // key-method 2 key exchange
        // Username and password are also sent here
        let pre_master: [u8; 48] = rand_bytes();
        let r1: [u8; 32] = rand_bytes();
        let r2: [u8; 32] = rand_bytes();
        let mut m = vec![0u8, 0, 0, 0, 2];
        m.extend_from_slice(&pre_master);
        m.extend_from_slice(&r1);
        m.extend_from_slice(&r2);
        write_string(&mut m, &options_string(config, options.remote.udp));

        match options.credentials {
            Some((u, p)) => {
                write_string(&mut m, u);
                write_string(&mut m, p);
            }
            None => m.extend_from_slice(&[0, 0, 0, 0]),
        }

        write_string(&mut m, &peer_info(config));
        tunnel
            .tls
            .writer()
            .write_all(&m)
            .map_err(|e| format!("TLS write: {e}"))?;
        tunnel.flush_tls()?;

        let mut randoms = None;
        tunnel.wait_for(Duration::from_secs(15), "No key exchange reply", |t| {
            randoms = t.take_server_key_method()?;
            Ok(randoms.is_some())
        })?;
        let (sr1, sr2) = randoms.unwrap();
        tunnel.key_material = Some(tunnel.derive_key_material(&pre_master, &r1, &r2, &sr1, &sr2));
        log(format!(
            "Key exchange done; server options: {}",
            tunnel.server_options
        ));

        // Receive tunnel address and data channel settings
        // If the message is long, it will be split into multiple push-continuation messages
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut next_request = Instant::now();
        let mut options: Vec<String> = Vec::new();

        loop {
            let mut done = false;

            while let Some(r) = tunnel.take_control_message("PUSH_REPLY")? {
                let body = r.trim_start_matches("PUSH_REPLY").trim_start_matches(',');
                let mut more = false;

                for o in body.split(',') {
                    if o.trim() == "push-continuation 2" {
                        more = true;
                    } else if !o.trim().starts_with("push-continuation") {
                        options.push(o.trim().to_string());
                    }
                }

                done = !more;
            }

            if done {
                break;
            }

            let now = Instant::now();
            if now >= deadline {
                return Err("No PUSH_REPLY from server".into());
            }
            if now >= next_request && options.is_empty() {
                tunnel
                    .tls
                    .writer()
                    .write_all(b"PUSH_REQUEST\0")
                    .map_err(|e| format!("TLS write: {e}"))?;
                tunnel.flush_tls()?;
                next_request = now + Duration::from_secs(3);
            }
            tunnel.retransmit()?;

            if let Some(p) = tunnel
                .link
                .recv_until((now + Duration::from_millis(300)).min(deadline))?
            {
                tunnel.handle_packet(p)?;
            }
        }

        tunnel.apply_push(config, &options)?;
        let push = tunnel.push.clone().unwrap();
        log(format!(
            "Tunnel address {}/{} (gateway {:?}, cipher {}, peer-id {:?}, compress {:?}",
            std::net::Ipv4Addr::from(push.local_ip),
            push.prefix_len,
            push.gateway.map(std::net::Ipv4Addr::from),
            push.cipher,
            push.peer_id,
            push.compress
        ));

        Ok(tunnel)
    }

    /// Wait while receiving packets until the conditions are met.
    /// Retransmit if using UDP.
    pub(super) fn wait_for(
        &mut self,
        limit: Duration,
        timeout_msg: &str,
        mut done: impl FnMut(&mut Tunnel) -> Result<bool, String>,
    ) -> Result<(), String> {
        let deadline = Instant::now() + limit;

        loop {
            if done(self)? {
                return Ok(());
            }

            let now = Instant::now();
            if now >= deadline {
                return Err(timeout_msg.to_string());
            }
            self.retransmit()?;

            if let Some(p) = self
                .link
                .recv_until((now + Duration::from_millis(300)).min(deadline))?
            {
                self.handle_packet(p)?;
            }
        }
    }

    /// Extract two random numbers from the server's key-method 2 response
    pub(super) fn take_server_key_method(&mut self) -> Result<Option<ServerRandoms>, String> {
        let p = &self.plain;
        if p.len() < 71 {
            if let Some(pos) = p.iter().position(|&b| b == 0) {
                if p.starts_with(b"AUTH_FAILED") {
                    let msg = String::from_utf8_lossy(&p[..pos]).into_owned();
                    return Err(format!("Server refused: {msg}"));
                }
            }

            return Ok(None);
        }

        if p[0..4] != [0, 0, 0, 0] || p[4] != 2 {
            if p.starts_with(b"AUTH_FAILED") {
                let end = p.iter().position(|&b| b == 0).unwrap_or(p.len());
                return Err(format!(
                    "Server refused: {}",
                    String::from_utf8_lossy(&p[..end])
                ));
            }

            return Err(format!(
                "Unexpected key exchange message (starts {:02x?})",
                &p[..5]
            ));
        }

        let olen = u16::from_be_bytes([p[69], p[70]]) as usize;

        if p.len() < 71 + olen {
            return Ok(None);
        }

        let mut r1 = [0u8; 32];
        r1.copy_from_slice(&p[5..37]);
        let mut r2 = [0u8; 32];
        r2.copy_from_slice(&p[37..69]);
        self.server_options = String::from_utf8_lossy(&p[71..71 + olen])
            .trim_end_matches('\0')
            .to_string();
        // Skip ID, password, and peer-info fields sent by the server
        let mut offset = 71 + olen;

        for _ in 0..3 {
            if p.len() >= offset + 2 {
                let n = u16::from_be_bytes([p[offset], p[offset + 1]]) as usize;

                if p.len() >= offset + 2 + n && (n == 0 || p[offset + 1 + n] == 0) {
                    offset += 2 + n;
                    continue;
                }
            }

            break;
        }

        self.plain.drain(..offset);

        Ok(Some((r1, r2)))
    }

    /// Extract messages from the control channel. Messages are NUL-terminated strings that begin with prefix.
    pub(super) fn take_control_message(&mut self, prefix: &str) -> Result<Option<String>, String> {
        while let Some(pos) = self.plain.iter().position(|&b| b == 0) {
            let message = String::from_utf8_lossy(&self.plain[..pos]).into_owned();
            self.plain.drain(..=pos);

            if message.starts_with("AUTH_FAILED") {
                return Err(format!("Server refused: {message}"));
            }

            if message.starts_with(prefix) {
                return Ok(Some(message));
            }
        }

        Ok(None)
    }

    pub(super) fn derive_key_material(
        &self,
        pre: &[u8; 48],
        cr1: &[u8; 32],
        cr2: &[u8; 32],
        sr1: &[u8; 32],
        sr2: &[u8; 32],
    ) -> Vec<u8> {
        let mut seed = b"OpenVPN master secret".to_vec();
        seed.extend_from_slice(cr1);
        seed.extend_from_slice(sr1);
        let master = prf(pre, &seed, 48);
        let mut seed = b"OpenVPN key expansion".to_vec();
        seed.extend_from_slice(cr2);
        seed.extend_from_slice(sr2);
        seed.extend_from_slice(&self.local_sid);
        seed.extend_from_slice(&self.remote_sid.unwrap_or_default());

        prf(&master, &seed, 256)
    }

    pub(super) fn apply_push(
        &mut self,
        config: &OvpnConfig,
        options: &[String],
    ) -> Result<(), String> {
        let mut ip = None;
        let mut second = None;
        let mut gw = None;
        let mut topology = String::from("net30");
        let mut cipher = config.cipher.clone();
        let mut auth = config.auth.clone();
        let mut peer_id = None;
        let mut dns = Vec::new();

        for option in options {
            let parts: Vec<&str> = option.split_whitespace().collect();

            match parts.first().copied() {
                Some("ifconfig") => {
                    ip = parts.get(1).and_then(|s| parse_v4(s));
                    second = parts.get(2).and_then(|s| parse_v4(s));
                }
                Some("route-gateway") => gw = parts.get(1).and_then(|s| parse_v4(s)),
                Some("topology") => topology = parts.get(1).copied().unwrap_or("").to_string(),
                Some("comp-lzo") => self.compress = Compress::Lzo,
                Some("compress") => {
                    self.compress = if parts.get(1) == Some(&"stub-v2") {
                        Compress::StubV2
                    } else {
                        Compress::Stub
                    }
                }
                Some("cipher") => cipher = parts.get(1).map(|c| c.to_ascii_uppercase()),
                Some("auth") => {
                    if let Some(a) = parts.get(1) {
                        auth = a.to_ascii_uppercase();
                    }
                }
                Some("peer-id") => peer_id = parts.get(1).and_then(|n| n.parse().ok()),
                Some("dhcp-option") if parts.get(1) == Some(&"DNS") => {
                    if let Some(a) = parts.get(2).and_then(|s| parse_v4(s)) {
                        dns.push(a);
                    }
                }
                Some("key-derivation") => {
                    return Err("Server requires key-derivation tls-ekm (not supported)".into());
                }
                _ => {}
            }
        }

        let cipher =
            cipher.ok_or("No data cipher specified (BF-CBC is not supported)".to_string())?;
        let key_material = self.key_material.as_ref().ok_or("No key material")?;
        self.data = Some(DataCipher::new(&cipher, &auth, key_material)?);
        let ip = ip.ok_or("No ifconfig in PUSH_REPLY")?;
        let (prefix_len, gateway) = match second {
            Some(mask) if mask[0] == 255 => {
                let bits = u32::from_be_bytes(mask).count_ones() as u8;
                let net = u32::from_be_bytes(ip) & u32::from_be_bytes(mask);
                (bits, gw.or(Some((net + 1).to_be_bytes())))
            }
            Some(peer) => (32, gw.or(Some(peer))),
            None => (32, gw),
        };

        self.push = Some(PushInfo {
            local_ip: ip,
            prefix_len,
            gateway,
            topology,
            cipher,
            peer_id,
            dns,
            compress: self.compress,
        });

        Ok(())
    }
}
