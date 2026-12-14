//! User-space OpenVPN Client
//! 
//! Supports: TCP/UDP, tls-client key-method 2, tls-auth/tls-crypt, username/password login
//! Data channel AES-128/192/256-CBC + HMAC(SHA1/256/384/512), AES-128/256-GCM, CHACHA20-POLY1305,
//! cipher negotiation (NCP), P_DATA_V2, comp-lzo/compress stub (no compression), fragment
//! 
//! Does Not Support: tls-crypt-v2, actual compression, renegotiation, dev tap
//! 
//! Does not modify virtual network devices or routing tables. Decrypted IP packets are passed
//! to the user-space TCP/IP stack via `take_inbound` and IP packets to be sent are passed to
//! `send_ip`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes::{Aes128, Aes192, Aes256};
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use ctr::cipher::StreamCipher;
use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};
use md5::Md5;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hmac as rhmac;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
use sha1::Sha1;

use kunio_netstack::{IpTunnel, TunnelAddr};

const OP_CONTROL_SOFT_RESET_V1: u8 = 3;
const OP_CONTROL_V1: u8 = 4;
const OP_ACK_V1: u8 = 5;
const OP_DATA_V1: u8 = 6;
const OP_HARD_RESET_CLIENT_V2: u8 = 7;
const OP_HARD_RESET_SERVER_V2: u8 = 8;
const OP_DATA_V2: u8 = 9;

/// OpenVPN keepalive packets
pub const PING_MAGIC: [u8; 16] = [
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
];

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

/// Number of TLS bytes in a single control channel packet
const CONTROL_CHUNK: usize = 1000;

/// Interval to resend control packets when there is no UDP ack
const RETRANSMIT_AFTER: Duration = Duration::from_millis(1500);

/// Default maximum IP packet size. Lower value prevents TCP segments from being truncated.
const DEFAULT_MTU: usize = 1350;

/// Two random numbers (random1, random2) from the server's key-method 2 response
type ServerRandoms = ([u8; 32], [u8; 32]);
type HmacSha1 = Hmac<Sha1>;
type HmacMd5 = Hmac<Md5>;
type Aes256Ctr = ctr::Ctr128BE<Aes256>;

/// Compression template
/// Does not actually perform compression. This only adjusts the number of bytes displayed as expected by the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compress {
    None,
    /// comp-lzo: Preceded by 0xFA
    Lzo,
    /// compress v1: Replaces the first byte with 0xFB and appends the original first byte to the end
    Stub,
    /// compress stub-v2: Display only when the first byte is 0x50
    StubV2,
}

#[derive(Clone, Debug)]
pub struct Remote {
    pub host: String,
    pub port: u16,
    pub udp: bool,
}

/// OpenVPN static key (tls-auth/tls-crypt). 256 bytes = 2 keys x (64-bit cipher + 64-bit HMAC)
#[derive(Clone)]
pub struct StaticKey([u8; 256]);

impl std::fmt::Debug for StaticKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StaticKey(..)")
    }
}

impl StaticKey {
    fn parse(text: &str) -> Result<Self, String> {
        let hex: String = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("-----"))
            .collect();
        if hex.len() != 512 {
            return Err("Static key must be 2048 bits".into());
        }

        let mut key = [0u8; 256];
        for (i, b) in key.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| "Bad static key")?;
        }

        Ok(Self(key))
    }

    fn cipher(&self, i: usize) -> &[u8] {
        &self.0[i * 128..i * 128 + 64]
    }

    fn hmac(&self, i: usize) -> &[u8] {
        &self.0[i * 128 + 64..i * 128 + 128]
    }
}

#[derive(Clone, Debug)]
pub struct OvpnConfig {
    pub remotes: Vec<Remote>,
    pub remote_random: bool,
    /// Fixed password for servers that do not negotiate
    pub cipher: Option<String>,
    pub data_ciphers: Vec<String>,
    pub auth: String,
    pub ca_pem: String,
    pub cert_pem: Option<String>,
    pub key_pem: Option<String>,
    /// tls-auth and key-direction
    pub tls_auth: Option<(StaticKey, Option<u8>)>,
    pub tls_crypt: Option<StaticKey>,
    pub auth_user_pass: bool,
    pub compress: Compress,
    pub fragment: Option<usize>,
}

fn inline_block(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)? + open.len();
    let end = text[start..].find(&close)? + start;

    Some(text[start..end].trim().to_string())
}

/// Directive line, excluding comments and inline block context
fn directive_lines(text: &str) -> Vec<Vec<&str>> {
    let mut output = Vec::new();
    let mut in_block = false;

    for line in text.lines() {
        let l = line.trim();

        if l.starts_with("</") {
            in_block = false;
            continue;
        }

        if l.starts_with('<') {
            in_block = !l.contains("</");
            continue;
        }

        if in_block || l.is_empty() || l.starts_with('#') || l.starts_with(';') {
            continue;
        }

        output.push(l.split_whitespace().collect());
    }

    output
}

impl OvpnConfig {
    /// Parse .ovpn text. Directives that reference external files must be pre-configured using `inline_external_files`
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut udp = true;
        let mut port: u16 = 1194;
        let mut raw_remotes: Vec<(String, Option<u16>, Option<bool>)> = Vec::new();
        let mut config = OvpnConfig {
            remotes: Vec::new(),
            remote_random: false,
            cipher: None,
            data_ciphers: Vec::new(),
            auth: "SHA1".into(),
            ca_pem: String::new(),
            cert_pem: None,
            key_pem: None,
            tls_auth: None,
            tls_crypt: None,
            auth_user_pass: false,
            compress: Compress::None,
            fragment: None,
        };
        let mut key_direction: Option<u8> = None;
        let mut tls_auth_inline = false;

        for d in directive_lines(text) {
            let arg = d.get(1).copied();
            
            match d[0] {
                "proto" => udp = !arg.unwrap_or("udp").starts_with("tcp"),
                "port" | "rport" => {
                    port = arg.and_then(|p| p.parse().ok()).ok_or("Bad port")?;
                }
                "remote" => {
                    let host = arg.ok_or("Remote without host")?.to_string();
                    let p = d.get(2).and_then(|p| p.parse().ok());
                    let u = d.get(3).map(|p| !p.starts_with("tcp"));
                    raw_remotes.push((host, p, u));
                }
                "remote-random" => config.remote_random = true,
                "cipher" => config.cipher = arg.map(|s| s.to_ascii_uppercase()),
                "data-ciphers" | "ncp-ciphers" => {
                    config.data_ciphers = arg
                        .unwrap_or("")
                        .split(':')
                        .map(|s| s.to_ascii_uppercase())
                        .collect()
                }
                "auth" => config.auth = arg.unwrap_or("SHA1").to_ascii_uppercase(),
                "auth-user-pass" => {
                    if arg.is_some() {
                        return Err("auth-user-pass file must be read during import".into())
                    }
                    config.auth_user_pass = true
                }
                "comp-lzo" => config.compress = Compress::Lzo,
                "compress" => {
                    config.compress = if arg == Some("stub-v2") {
                        Compress::StubV2
                    } else {
                        Compress::Stub
                    }
                }
                "fragment" => config.fragment = arg.and_then(|n| n.parse().ok()),
                "key-direction" => key_direction = arg.and_then(|n| n.parse().ok()),
                "dev" if arg.is_some_and(|a| a.starts_with("tap")) => {
                    return Err("dev tap is not supported, only dev tun".into())
                }
                "tls-crypt-v2" => return Err("tls-crypt-v2 is not supported".into()),
                "pkcs12" => return Err("PKCS 12 certificates are not supported".into()),
                "ca" | "cert" | "key" | "tls-crypt" if arg.is_some_and(|a| a != "[inline]") => {
                    return Err(format!("{} points to another file. Use an .ovpn file with the certificate embedded", d[0]))
                }
                "tls-auth" => {
                    match arg {
                        Some("[inline]") | None => tls_auth_inline = true,
                        Some(_) => {
                            return Err("tls-auth points to another file. Use an .ovpn file with the key embedded".into())
                        }
                    }

                    if let Some(dir) = d.get(2).and_then(|n| n.parse().ok()) {
                        key_direction = Some(dir)
                    }
                }
                _ => {}
            }
        }

        config.ca_pem = inline_block(text, "ca").ok_or("Missing <ca> certificate")?;
        config.cert_pem = inline_block(text, "cert");
        config.key_pem = inline_block(text, "key");
        if let Some(k) = inline_block(text, "tls-auth") {
            config.tls_auth = Some((StaticKey::parse(&k)?, key_direction));
        } else if tls_auth_inline {
            return Err("Missing <tls-auth> key".into())
        }
        if let Some(k) = inline_block(text, "tls-crypt") {
            config.tls_crypt = Some(StaticKey::parse(&k)?);
        }
        if text.contains("<tls-crypt-v2>") {
            return Err("tls-crypt-v2 is not supported".into());
        }
        config.remotes = raw_remotes
            .into_iter()
            .map(|(host, p, u)| Remote {
                host,
                port: p.unwrap_or(port),
                udp: u.unwrap_or(udp),
            })
            .collect();
        if config.remotes.is_empty() {
            return Err("No remote server address".into())
        }

        Ok(config)
    }

    /// Order of servers to connect to. If `remote_random` is set, order is shuffled. Each address is only visited once.
    pub fn remote_order(&self) -> Vec<Remote> {
        let mut seen = std::collections::HashSet::new();
        let mut v: Vec<Remote> = self
            .remotes
            .iter()
            .filter(|r| seen.insert((r.host.clone(), r.port, r.udp)))
            .cloned()
            .collect();
        if self.remote_random {
            for i in (1..v.len()).rev() {
                let r: [u8; 4] = rand_bytes();
                v.swap(i, u32::from_le_bytes(r) as usize % (i + 1));
            }
        }

        v
    }
}

fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("OS random number generator");
    b
}

fn write_string(m: &mut Vec<u8>, s: &str) {
    m.extend_from_slice(&((s.len() + 1) as u16).to_be_bytes());
    m.extend_from_slice(s.as_bytes());
    m.push(0);
}

fn parse_v4(s: &str) -> Option<[u8; 4]> {
    s.parse::<std::net::Ipv4Addr>().ok().map(|a| a.octets())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn unix_time() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

#[derive(Clone, Copy, Debug)]
enum Digest {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Digest {
    fn parse(name: &str) -> Result<Self, String> {
        match name.to_ascii_uppercase().replace('-', "").as_str() {
            "SHA1" => Ok(Digest::Sha1),
            "SHA256" => Ok(Digest::Sha256),
            "SHA384" => Ok(Digest::Sha384),
            "SHA512" => Ok(Digest::Sha512),
            other => Err(format!("Auth {other} is not supported")),
        }
    }

    fn algorithm(self) -> rhmac::Algorithm {
        match self {
            Digest::Sha1 => rhmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Digest::Sha256 => rhmac::HMAC_SHA256,
            Digest::Sha384 => rhmac::HMAC_SHA384,
            Digest::Sha512 => rhmac::HMAC_SHA512,
        }
    }

    fn len(self) -> usize {
        match self {
            Digest::Sha1 => 20,
            Digest::Sha256 => 32,
            Digest::Sha384 => 48,
            Digest::Sha512 => 64,
        }
    }

    fn key(self, material: &[u8]) -> rhmac::Key {
        rhmac::Key::new(self.algorithm(), &material[..self.len()])
    }
}

fn hmac_parts(key: &rhmac::Key, parts: &[&[u8]]) -> Vec<u8> {
    let mut c = rhmac::Context::with_key(key);
    for p in parts {
        c.update(p);
    }

    c.sign().as_ref().to_vec()
}

// OpenVPN Key-Method-2 Key Generation
fn p_hash<M: Mac + KeyInit>(secret: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let mac = |parts: &[&[u8]]| -> Vec<u8> {
        let mut m = <M as Mac>::new_from_slice(secret).expect("HMAC Key");
        for p in parts {
            m.update(p);
        }
        m.finalize().into_bytes().to_vec()
    };
    let mut out = Vec::with_capacity(len + 32);
    let mut a = mac(&[seed]);
    
    while out.len() < len {
        out.extend(mac(&[&a[..], seed]));
        a = mac(&[&a[..]]);
    }

    out.truncate(len);
    out
}

/// TLS 1.0 PRF; OpenVPN uses the same PRF
fn prf(secret: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let half = secret.len().div_ceil(2);
    let a = p_hash::<HmacMd5>(&secret[..half], seed, len);
    let b = p_hash::<HmacSha1>(&secret[secret.len() - half ..], seed, len);

    a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect()
}

#[derive(Debug)]
struct OvpnVerifier {
    inner: Arc<WebPkiServerVerifier>,
    status: Arc<Mutex<String>>,
    /// true: Reject connection if it is not verified by a CA listed in the configuration file. Ignores the server name, just like OpenVPN default behavior.
    /// false: Log result and continue (VPN Gate)
    strict: bool,
}

impl ServerCertVerifier for OvpnVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error>
    {
        let result = self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now);
        let result = match result {
            // OpenVPN does not verify hostname in the certificate, only the CA
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) if self.strict => Ok(ServerCertVerified::assertion()),
            r => r,
        };

        *self.status.lock().unwrap() = match &result {
            Ok(_) => "verified".to_string(),
            Err(e) => format!("Not verified ({e})"),
        };

        if self.strict {
            result
        } else {
            Ok(ServerCertVerified::assertion())
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error>
    {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error>
    {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// The VPN Gate public client certificate is the outdate X.509 v1 format, so the
/// rustls default path, with_client_auth_cert, rejects it. Pass it directly so
/// it is sent as is without validation.
#[derive(Debug)]
struct FixedClientCert(Arc<rustls::sign::CertifiedKey>);

impl rustls::client::ResolvesClientCert for FixedClientCert {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>>
    {
        Some(self.0.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

fn build_tls_config(config: &OvpnConfig, status: Arc<Mutex<String>>, strict: bool) -> Result<ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut config.ca_pem.as_bytes()) {
        let c = c.map_err(|e| format!("CA certificate: {e}"))?;
        roots.add(c).map_err(|e| format!("CA certificate: {e}"))?;
    }
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| format!("Verifier: {e}"))?;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(OvpnVerifier {
            inner,
            status,
            strict,
        }));
    
    match (&config.cert_pem, &config.key_pem) {
        (Some(cert), Some(key)) => {
            let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert.as_bytes())
                .collect::<Result<_, _>>()
                .map_err(|e| format!("Client certificate: {e}"))?;
            let key = rustls_pemfile::private_key(&mut key.as_bytes())
                .map_err(|e| format!("Client key: {e}"))?
                .ok_or("Client key missing")?;
            let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
                .map_err(|e| format!("Client key: {e}"))?;

            Ok(
                builder.with_client_cert_resolver(Arc::new(FixedClientCert(Arc::new(
                    rustls::sign::CertifiedKey::new(certs, signing_key),
                )))),
            )
        }
        _ => Ok(builder.with_no_client_auth()),
    }
}

enum Link {
    Tcp { s: TcpStream, rbuf: Vec<u8> },
    Udp(UdpSocket),
}

impl Link {
    fn open(addr: SocketAddr, udp: bool) -> Result<Link, String> {
        if udp {
            let bind: SocketAddr = if addr.is_ipv4() {
                "0.0.0.0".parse().unwrap()
            } else {
                "[..]:0".parse().unwrap()
            };

            let s = UdpSocket::bind(bind).map_err(|e| format!("UDP: {e}"))?;
            s.connect(addr).map_err(|e| format!("UDP: {e}"))?;
            
            Ok(Link::Udp(s))
        } else {
            let s = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
                .map_err(|e| format!("TCP connect: {e}"))?;
            s.set_nodelay(true).ok();
            s.set_write_timeout(Some(Duration::from_secs(10))).ok();

            Ok(Link::Tcp {
                s,
                rbuf: Vec::new(),
            })
        }
    }

    fn is_udp(&self) -> bool {
        matches!(self, Link::Udp(_))
    }

    fn send(&mut self, pkt: &[u8]) -> Result<(), String> {
        match self {
            Link::Tcp { s, .. } => {
                let mut f = Vec::with_capacity(pkt.len() + 2);
                f.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
                f.extend_from_slice(pkt);
                
                s.write_all(&f).map_err(|e| format!("VPN send{e}"))
            }
            Link::Udp(s) => s
                .send(pkt)
                .map(|_| ())
                .map_err(|e| format!("VPN send: {e}")),
        }
    }

    fn recv_until(&mut self, deadline: Instant) -> Result<Option<Vec<u8>>, String> {
        let timed_out = |e: &io::Error| {
            e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut
        };

        match self {
            Link::Tcp { s, rbuf } => loop {
                if rbuf.len() >= 2 {
                    let n = u16::from_be_bytes([rbuf[0], rbuf[1]]) as usize;
                    
                    if rbuf.len() >= 2 + n {
                        let pkt=  rbuf[2..2 + n].to_vec();
                        rbuf.drain(..2 + n);

                        return Ok(Some(pkt));
                    }
                }

                let now = Instant::now();
                if now >= deadline {
                    return Ok(None)
                }

                s.set_read_timeout(Some((deadline - now).max(Duration::from_millis(1))))
                    .map_err(|e| e.to_string())?;
                let mut tmp = [0u8; 16384];

                match s.read(&mut tmp) {
                    Ok(0) => return Err("VPN server closed the connection".into()),
                    Ok(n) => rbuf.extend_from_slice(&tmp[..n]),
                    Err(e) if timed_out(&e) => return Ok(None),
                    Err(e) => return Err(format!("VPN connection: {e}")),
                }
            },
            Link::Udp(s) => {
                let now = Instant::now();
                if now >= deadline {
                    return Ok(None);
                }

                s.set_read_timeout(Some((deadline - now).max(Duration::from_millis(1))))
                    .map_err(|e| e.to_string())?;
                let mut tmp = vec![0u8; 65536];

                match s.recv(&mut tmp) {
                    Ok(n) => {
                        tmp.truncate(n);
                        Ok(Some(tmp))
                    }
                    Err(e) if timed_out(&e) => Ok(None),
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                        Err("VPN server is not responding (UDP port closed)".into())
                    }
                    Err(e) => Err(format!("VPN connection: {e}")),
                }
            }
        }
    }
}

enum Wrap {
    None,
    Auth {
        digest: Digest,
        send: rhmac::Key,
        recv: rhmac::Key,
    },
    Crypt {
        enc: [u8; 32],
        send: rhmac::Key,
        dec: [u8; 32],
        recv: rhmac::Key,
    }
}

impl Wrap {
    fn new(config: &OvpnConfig) -> Result<Wrap, String> {
        if let Some(k) = &config.tls_crypt {
            // Client sends using key 1 and receives using key 0
            let mut enc = [0u8; 32];
            enc.copy_from_slice(&k.cipher(1)[..32]);
            let mut dec = [0u8; 32];
            dec.copy_from_slice(&k.cipher(0)[..32]);

            return Ok(Wrap::Crypt {
                enc,
                send: rhmac::Key::new(rhmac::HMAC_SHA256, &k.hmac(1)[..32]),
                dec,
                recv: rhmac::Key::new(rhmac::HMAC_SHA256, &k.hmac(0)[..32]),
            });
        }

        if let Some((key, direction)) = &config.tls_auth {
            let digest = Digest::parse(&config.auth)?;
            // key-direction 1:    Send with key 1 and receive with key 0
            //               0:    Send with key 0 and receive with key 1
            //               None: Send and receive with key 0
            let (out, inn) = match direction {
                Some(1) => (1, 0),
                Some(0) => (0, 1),
                _ => (0, 0),
            };

            return Ok(Wrap::Auth {
                digest,
                send: digest.key(key.hmac(out)),
                recv: digest.key(key.hmac(inn)),
            });
        }

        Ok(Wrap::None)
    }

    /// Encrypt the control packet to be sent. Transmit in the format (opcode + session ID + body)
    fn wrap(&self, op: u8, sid: &[u8; 8], body: &[u8], replay: &mut u32) -> Vec<u8> {
        let mut head = vec![op];
        head.extend_from_slice(sid);

        match self {
            Wrap::None => [head, body.to_vec()].concat(),
            Wrap::Auth { send, .. } => {
                let mut pt = replay.to_be_bytes().to_vec();
                *replay += 1;
                pt.extend_from_slice(&unix_time().to_be_bytes());
                let tag = hmac_parts(send, &[&pt, &head, body]);

                [head, tag, pt, body.to_vec()].concat()
            }
            Wrap::Crypt { enc, send, .. } => {
                head.extend_from_slice(&replay.to_be_bytes());
                *replay += 1;
                head.extend_from_slice(&unix_time().to_be_bytes());
                let tag = hmac_parts(send, &[&head, body]);
                let mut ct = body.to_vec();
                Aes256Ctr::new(enc.into(), tag[..16].into()).apply_keystream(&mut ct);

                [head, tag, ct].concat()
            }
        }
    }

    /// Check the received control packet and return it as (opcode + session ID + body)
    fn unwrap(&self, p: &[u8]) -> Result<Vec<u8>, String> {
        if p.len() < 9 {
            return Err("Short control packet".into());
        }

        match self {
            Wrap::None => Ok(p.to_vec()),
            Wrap::Auth { digest, recv, .. } => {
                let h = digest.len();
                if p.len() < 9 + h + 8 {
                    return Err("Short tls-auth packet".into());
                }

                let (head, rest) = p.split_at(9);
                let (tag, rest) = rest.split_at(h);
                let (pt, body) = rest.split_at(8);

                if !ct_eq(&hmac_parts(recv, &[pt, head, body]), tag) {
                    return Err("tls-auth failed (key or key-direction mismatch)".into());
                }

                Ok([head, body].concat())
            }
            Wrap::Crypt { dec, recv, .. } => {
                if p.len() < 17 + 32 {
                    return Err("Short tls-crypt packet".into());
                }

                let (head, rest) = p.split_at(17);
                let (tag, ct) = rest.split_at(32);
                let mut body = ct.to_vec();
                Aes256Ctr::new(dec.into(), tag[..16].into()).apply_keystream(&mut body);
                
                if !ct_eq(&hmac_parts(recv, &[head, &body]), tag) {
                    return Err("tls-crypt failed (key mismatch)".into());
                }

                Ok([&head[..9], &body].concat())
            }
        }
    }
}

struct Control {
    opcode: u8,
    sid: [u8; 8],
    acks: Vec<u32>,
    pid: Option<u32>,
    payload: Vec<u8>,
}

fn parse_control(p: &[u8]) -> Option<Control> {
    if p.len() < 10 {
        return None;
    }

    let opcode = p[0] >> 3;
    let mut sid = [0u8; 8];
    sid.copy_from_slice(&p[1..9]);
    let ack_len = p[9] as usize;
    let mut off = 10;
    let mut acks = Vec::with_capacity(ack_len);

    for _ in 0..ack_len {
        let b = p.get(off..off + 4)?;
        acks.push(u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
        off += 4;
    }

    if ack_len > 0 {
        off += 8;
    }

    let pid = if opcode != OP_ACK_V1 {
        let b = p.get(off..off + 4)?;
        off += 4;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    } else {
        None
    };

    Some(Control {
        opcode,
        sid,
        acks,
        pid,
        payload: p.get(off..)?.to_vec(),
    })
}

// Only one is created per tunnel, so the difference in AEAD key sizes isn't a problem.
#[allow(clippy::large_enum_variant)]
enum DataCipher {
    Cbc {
        bits: usize,
        enc: Vec<u8>,
        dec: Vec<u8>,
        digest: Digest,
        enc_mac: rhmac::Key,
        dec_mac: rhmac::Key,
    },
    Aead {
        enc: LessSafeKey,
        dec: LessSafeKey,
        enc_iv: [u8; 8],
        dec_iv: [u8; 8],
    },
}

impl DataCipher {
    /// Generate a data channel key from the key material (256 bytes) created using key-method 2
    /// Key 0 = Client -> Server
    ///     1 = Server -> Client
    /// Each key consists of 64 bytes of ciphertext and 64 bytes of HMAC.
    fn new(name: &str, auth: &str, km: &[u8]) -> Result<DataCipher, String> {
        let (enc_c, enc_h, dec_c, dec_h) = (&km[0..64], &km[64..128], &km[128..192], &km[192..256]);
        let aead_alg: Option<&'static aead::Algorithm> = match name {
            "AES-128-GCM" => Some(&aead::AES_128_GCM),
            "AES-256-GCM" => Some(&aead::AES_256_GCM),
            "CHACHA20-POLY1305" => Some(&aead::CHACHA20_POLY1305),
            _ => None,
        };

        if let Some(alg) = aead_alg {
            let n = alg.key_len();
            let key = |k: &[u8]| -> Result<LessSafeKey, String> {
                Ok(LessSafeKey::new(UnboundKey::new(alg, &k[..n]).map_err(|_| "AEAD key")?))
            };
            let mut enc_iv = [0u8; 8];
            enc_iv.copy_from_slice(&enc_h[..8]);
            let mut dec_iv = [0u8; 8];
            dec_iv.copy_from_slice(&dec_h[..8]);

            return Ok(DataCipher::Aead {
                enc: key(enc_c)?,
                dec: key(dec_c)?,
                enc_iv,
                dec_iv,
            });
        }

        let bits = match name {
            "AES-128-CBC" => 128,
            "AES-192-CBC" => 192,
            "AES-256-CBC" => 256,
            other => return Err(format!("Data cipher {other} is not supported")),
        };
        let digest = Digest::parse(auth)?;

        Ok(DataCipher::Cbc {
            bits,
            enc: enc_c[..bits / 8].to_vec(),
            dec: dec_c[..bits / 8].to_vec(),
            digest,
            enc_mac: digest.key(enc_h),
            dec_mac: digest.key(dec_h),
        })
    }
}

fn cbc_encrypt(bits: usize, key: &[u8], iv: &[u8; 16], pt: &[u8]) -> Vec<u8> {
    match bits {
        128 => cbc::Encryptor::<Aes128>::new_from_slices(key, iv)
            .expect("key")
            .encrypt_padded_vec_mut::<Pkcs7>(pt),
        192 => cbc::Encryptor::<Aes192>::new_from_slices(key, iv)
            .expect("key")
            .encrypt_padded_vec_mut::<Pkcs7>(pt),
        _ => cbc::Encryptor::<Aes256>::new_from_slices(key, iv)
            .expect("key")
            .encrypt_padded_vec_mut::<Pkcs7>(pt),
    }
}

fn cbc_decrypt(bits: usize, key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    let r = match bits {
        128 => cbc::Decryptor::<Aes128>::new_from_slices(key, iv)
            .map_err(|e| format!("{e:?}"))?
            .decrypt_padded_vec_mut::<Pkcs7>(ct),
        192 => cbc::Decryptor::<Aes192>::new_from_slices(key, iv)
            .map_err(|e| format!("{e:?}"))?
            .decrypt_padded_vec_mut::<Pkcs7>(ct),
        _ => cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
            .map_err(|e| format!("{e:?}"))?
            .decrypt_padded_vec_mut::<Pkcs7>(ct),
    };

    r.map_err(|_| "Bad padding in data packet".to_string())
}

// Fragment header (32-bit): Type 2-bit | Sequence 8-bit | Fragment Number 5-bit | Size
const FRAG_WHOLE: u32 = 0;
const FRAG_YES_NOT_LAST: u32 = 1;
const FRAG_YES_LAST: u32 = 2;