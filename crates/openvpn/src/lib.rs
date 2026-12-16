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

/// If the .ovpn file references other files in this folder, such as ca.cert, ta.key,
/// or username/password files, combine their contents into a single file.
/// If a username/password file exists, return the (username, password) pair separately.
pub fn inline_external_files(text: &str, dir: &Path) -> Result<(String, Option<(String, String)>), String> {
    let mut out = String::new();
    let mut creds = None;
    let mut in_block = false;

    for line in text.lines() {
        let l = line.trim();

        if l.starts_with("</") {
            in_block = false;
        } else if l.starts_with('<') {
            in_block = !l.contains("</");
        }

        let parts: Vec<&str> = l.split_whitespace().collect();
        let file_arg = parts.get(1).filter(|a| **a != "[inline]");

        match (in_block, parts.first().copied(), file_arg) {
            (false, Some(tag @ ("ca" | "cert" | "key" | "tls-auth" | "tls-crypt")), Some(f)) => {
                let content = std::fs::read_to_string(dir.join(f))
                    .map_err(|e| format!("Unable to read {f}: {e}"))?;
                out.push_str(&format!("<{tag}>\n{}\n</{tag}>\n", content.trim()));

                if tag == "tls-auth" {
                    if let Some(kd) = parts.get(2) {
                        out.push_str(&format!("key-direction {kd}\n"));
                    }
                }
            }
            (false, Some("auth-user-pass"), Some(f)) => {
                let content = std::fs::read_to_string(dir.join(f))
                    .map_err(|e| format!("Unable to read {f}: {e}"))?;
                let mut it = content.lines();
                
                if let (Some(u), Some(p)) = (it.next(), it.next()) {
                    creds = Some((u.trim().to_string(), p.trim_end().to_string()));
                }

                out.push_str("auth-user-pass\n");
            }
            _ => {
                out.push_str(line);
                out.push('\n');
            }
        }
    }

    Ok((out, creds))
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
        _hints: &[&[u8]],
        _schemes: &[SignatureScheme],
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

fn options_string(config: &OvpnConfig, udp: bool) -> String {
    let cipher = config.cipher.clone().unwrap_or_else(|| "AES-256-GCM".into());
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
    pub fn connect(config: &OvpnConfig, tls_name: &str, log: &mut dyn FnMut(String)) -> Result<Tunnel, String> {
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
    fn connect_with(config: &OvpnConfig, options: &ConnectOptions, log: &mut dyn FnMut(String)) -> Result<Tunnel, String>  {
        if config.auth_user_pass && options.credentials.is_none() {
            return Err("VPN username and password are required".into());
        }
        let addr = (options.remote.host.as_str(), options.remote.port)
            .to_socket_addrs()
            .map_err(|e| format!("{}: The address could not be found {e}", options.remote.host))?
            .min_by_key(|a| !a.is_ipv4())
            .ok_or_else(|| format!("{}: The address could not be found", options.remote.host))?;
        let link = Link::open(addr, options.remote.udp)?;
        log(format!("{} connected to {addr}", if options.remote.udp { "UDP" } else { "TCP" }));

        let status = Arc::new(Mutex::new(String::from("Not checked")));
        let tls_config = build_tls_config(config, status.clone(), options.strict_verify)?;
        let name = ServerName::try_from(options.tls_name.to_string())
            .map_err(|e| format!("Server name: {e}"))?;
        let tls = ClientConnection::new(Arc::new(tls_config), name).map_err(|e| format!("TLS init {e}"))?;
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
            tunnel.tls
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
        tunnel.tls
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
        log(format!("Key exchange done; server options: {}", tunnel.server_options));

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
                tunnel.tls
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
    fn wait_for(&mut self, limit: Duration, timeout_msg: &str, mut done: impl FnMut(&mut Tunnel) -> Result<bool, String>) -> Result<(), String> {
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

    fn send_raw(&mut self, opcode: u8, body: &[u8]) -> Result<(), String> {
        let packet = self
            .wrap
            .wrap(opcode << 3, &self.local_sid, body, &mut self.replay_pid);
        self.link.send(&packet)
    }

    /// Send a control packet that requires ack
    fn send_control(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let pid = self.next_pid;
        self.next_pid += 1;
        let mut body = Vec::with_capacity(5 + payload.len());
        // ack is sent separately as P_ACK_V1
        body.push(0);
        body.extend_from_slice(&pid.to_be_bytes());
        body.extend_from_slice(payload);
        self.send_raw(opcode, &body)?;

        if self.link.is_udp() {
            self.unacked.push(Pending {
                opcode,
                body,
                pid,
                sent: Instant::now(),
                tries: 1,
            });
        }

        Ok(())
    }

    fn send_ack(&mut self, pid: u32) -> Result<(), String> {
        let Some(remote) = self.remote_sid else {
            return Ok(());
        };
        let mut body = Vec::with_capacity(13);
        body.push(1);
        body.extend_from_slice(&pid.to_be_bytes());
        body.extend_from_slice(&remote);
        
        self.send_raw(OP_ACK_V1, &body)
    }

    /// Resend control packets without ack in UDP
    fn retransmit(&mut self) -> Result<(), String> {
        let now = Instant::now();
        let mut due = Vec::new();

        for p in &mut self.unacked {
            if now.duration_since(p.sent) >= RETRANSMIT_AFTER {
                if p.tries >= 12 {
                    return Err("VPN server not responding".into());
                }

                p.sent = now;
                p.tries += 1;
                due.push((p.opcode, p.body.clone()));
            }
        }

        for (op, body) in due {
            self.send_raw(op, &body)?;
        }

        Ok(())
    }

    fn flush_tls(&mut self) -> Result<(), String> {
        while self.tls.wants_write() {
            let mut out = Vec::new();
            self.tls
                .write_tls(&mut out)
                .map_err(|e| format!("TLS write: {e}"))?;
            
            for chunk in out.chunks(CONTROL_CHUNK) {
                self.send_control(OP_CONTROL_V1, chunk)?;
            }
        }

        Ok(())
    }

    fn handle_packet(&mut self, p: Vec<u8>) -> Result<(), String> {
        if p.is_empty() {
            return Ok(());
        }

        let opcode = p[0] >> 3;
        if opcode == OP_DATA_V1 || opcode == OP_DATA_V2 {
            let r = self.decrypt_data(&p);

            match &r {
                Ok(Some(_)) => self.data_rx += 1,
                Err(_) => self.data_rx_errors += 1,
                _ => {}
            }

            if let Some(ip) = r? {
                if ip.as_slice() != PING_MAGIC {
                    self.inbox.push_back(ip);
                }
            }

            return Ok(());
        }

        if p[0] & 7 != 0 {
            // Other key numbers are not used
            return Ok(());
        }

        let raw = match self.wrap.unwrap(&p) {
            Ok(r) => r,
            Err(e) if self.remote_sid.is_none() => return Err(e),
            // Broken packets received after the connection is established are discarded
            Err(_) => return Ok(()),
        };
        let c = parse_control(&raw).ok_or("Malformed control packet")?;
        
        if !c.acks.is_empty() {
            self.unacked.retain(|u| !c.acks.contains(&u.pid));
        }

        let Some(pid) = c.pid else {
            // P_ACK_V1
            return Ok(());
        };

        if self.remote_sid.is_none() {
            if c.opcode != OP_HARD_RESET_SERVER_V2 {
                return Ok(());
            }

            self.remote_sid = Some(c.sid);
        }

        self.send_ack(pid)?;

        if pid < self.next_remote_pid {
            // Re-transmitted duplicate packets
            return Ok(());
        }

        self.reorder.insert(pid, c);

        while let Some(c) = self.reorder.remove(&self.next_remote_pid) {
            self.next_remote_pid += 1;

            if c.opcode == OP_CONTROL_V1 {
                let mut rd: &[u8] = &c.payload;

                while !rd.is_empty() {
                    self.tls
                        .read_tls(&mut rd)
                        .map_err(|e| format!("TLS read: {e}"))?;
                    self.tls
                        .process_new_packets()
                        .map_err(|e| format!("TLS: {e}"))?;
                }

                let mut buf = [0u8; 4096];

                loop {
                    match self.tls.reader().read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => self.plain.extend_from_slice(&buf[..n]),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => return Err(format!("TLS plaintext: {e}")),
                    }
                }
            } else if c.opcode == OP_CONTROL_SOFT_RESET_V1 {
                // Ignore request for renegotiation
            }
        }

        Ok(())
    }

    /// Extract two random numbers from the server's key-method 2 response
    fn take_server_key_method(&mut self) -> Result<Option<ServerRandoms>, String> {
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
                return Err(format!("Server refused: {}", String::from_utf8_lossy(&p[..end])));
            }

            return Err(format!("Unexpected key exchange message (starts {:02x?})", &p[..5]));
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
    fn take_control_message(&mut self, prefix: &str) -> Result<Option<String>, String> {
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

    fn derive_key_material(&self, pre: &[u8; 48], cr1: &[u8; 32], cr2: &[u8; 32], sr1: &[u8; 32], sr2: &[u8; 32]) -> Vec<u8> {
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

    fn apply_push(&mut self, config: &OvpnConfig, options: &[String]) -> Result<(), String> {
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
                    return Err("Server requires key-derivation tls-ekm (not supported)".into())
                }
                _ => {}
            }
        }

        let cipher = cipher
            .ok_or("No data cipher specified (BF-CBC is not supported)".to_string())?;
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

    fn data_header(&self) -> Vec<u8> {
        match self.push.as_ref().and_then(|p| p.peer_id) {
            Some(id) => {
                let b = id.to_be_bytes();
                vec![OP_DATA_V2 << 3, b[1], b[2], b[3]]
            }
            None => vec![OP_DATA_V1 << 3],
        }
    }

    fn decrypt_data(&mut self, p: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let Some(data) = self.data.as_ref() else {
            return Ok(None);
        };
        let v2 = p[0] >> 3 == OP_DATA_V2;
        let offset = if v2 { 4 } else { 1 };
        let inner = match data {
            DataCipher::Cbc {
                bits,
                dec,
                digest,
                dec_mac,
                ..
            } => {
                let h = digest.len();
                
                if p.len() < offset + h + 16 + 16 {
                    return Err("Short data packet".into());
                }

                let (tag, rest) = p[offset..].split_at(h);
                
                if !ct_eq(&hmac_parts(dec_mac, &[rest]), tag) {
                    return Err("Data packet failed authentication (key mismatch)".into());
                }

                let (iv, ct) = rest.split_at(16);
                let plain = cbc_decrypt(*bits, dec, iv, ct)?;

                if plain.len() < 4 {
                    return Err("Short data plaintext".into());
                }

                plain[4..].to_vec()
            }
            DataCipher::Aead { dec, dec_iv, .. } => {
                if p.len() < offset + 4 + 16 {
                    return Err("Short data packet".into());
                }

                let pid = &p[offset..offset + 4];
                let tag = &p[offset + 4..offset + 20];
                let mut buffer = [&p[offset + 20..], tag].concat();
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(pid);
                nonce[4..].copy_from_slice(dec_iv);
                let aad = if v2 {
                    [&p[..4], pid].concat()
                } else {
                    pid.to_vec()
                };
                let plain = dec
                    .open_in_place(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::from(aad),
                        &mut buffer,
                    )
                    .map_err(|_| "Data packet failed authentication (key mismatch)")?;

                plain.to_vec()
            }
        };
        let Some(inner) = self.defragment(inner)? else {
            return Ok(None);
        };

        self.decompress(inner).map(Some)
    }

    fn defragment(&mut self, mut buffer: Vec<u8>) -> Result<Option<Vec<u8>>, String> {
        if !self.fragment {
            return Ok(Some(buffer));
        }

        if buffer.len() < 4 {
            return Err("Short fragment".into());
        }

        let header = u32::from_be_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]);
        buffer.drain(..4);
        let kind = header & 3;
        let seq = ((header >> 2) & 0xFF) as u8;
        let id = ((header >> 10) & 0x1F) as u8;

        match kind {
            FRAG_WHOLE => Ok(Some(buffer)),
            FRAG_YES_NOT_LAST => {
                if self.frags.len() > 16 {
                    self.frags.clear();
                }

                self.frags.entry(seq).or_default().insert(id, buffer);

                Ok(None)
            }
            FRAG_YES_LAST => {
                let mut parts = self.frags.remove(&seq).unwrap_or_default();
                parts.insert(id, buffer);

                if parts.len() != id as usize + 1 {
                    // Data loss - discarded (TCP resends)
                    return Ok(None);
                }

                Ok(Some(parts.into_values().flatten().collect()))
            }
            // FRAG_TEST
            _ => Ok(None),
        }
    }

    fn decompress(&self, buffer: Vec<u8>) -> Result<Vec<u8>, String> {
        if self.compress == Compress::None || buffer.is_empty() {
            return Ok(buffer);
        }

        match buffer[0] {
            0xFA => Ok(buffer[1..].to_vec()),
            0xFB if buffer.len() >= 2 => {
                let mut v = buffer;
                let last = v.pop().unwrap();
                v[0] = last;

                Ok(v)
            }
            0x50 if self.compress == Compress::StubV2 && buffer.len() >= 2 => {
                if buffer[1] != 0 {
                    return Err("Compressed data packet (not supported)".into());
                }

                Ok(buffer[2..].to_vec())
            }
            x if self.compress == Compress::StubV2 || x >> 4 == 4 => Ok(buffer),
            x => Err(format!("Compressed data packet (0x{x:02x}) not supported")),
        }
    }

    fn frame_inner(&self, ip: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(ip.len() + 8);

        if self.fragment {
            v.extend_from_slice(&FRAG_WHOLE.to_be_bytes());
        }

        match self.compress {
            Compress::None => v.extend_from_slice(ip),
            Compress::Lzo => {
                v.push(0xFA);
                v.extend_from_slice(ip);
            }
            Compress::Stub => {
                if let Some((first, rest)) = ip.split_first() {
                    v.push(0xFB);
                    v.extend_from_slice(rest);
                    v.push(*first);
                }
            }
            Compress::StubV2 => {
                if ip.first() == Some(&0x50) {
                    v.extend_from_slice(&[0x50, 0x00]);
                }

                v.extend_from_slice(ip);
            }
        }

        v
    }

    /// Encrypt an IP packet and send it to the server
    pub fn send_ip(&mut self, ip: &[u8]) -> Result<(), String> {
        let pid = self.data_pid;
        self.data_pid = self.data_pid.wrapping_add(1);
        let inner = self.frame_inner(ip);
        let header = self.data_header();
        let data = self.data.as_ref().ok_or("Data channel not ready")?;
        let packet = match data {
            DataCipher::Cbc { bits, enc, enc_mac, .. } => {
                let mut plain = Vec::with_capacity(inner.len() + 4);
                plain.extend_from_slice(&pid.to_be_bytes());
                plain.extend_from_slice(&inner);
                let iv: [u8; 16] = rand_bytes();
                let ct = cbc_encrypt(*bits, enc, &iv, &plain);
                let tag = hmac_parts(enc_mac, &[&iv, &ct]);

                [header, tag, iv.to_vec(), ct].concat()
            }
            DataCipher::Aead { enc, enc_iv, .. } => {
                let pidb = pid.to_be_bytes();
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(&pidb);
                nonce[4..].copy_from_slice(enc_iv);
                let aad = if header.len() == 4 {
                    [&header[..], &pidb].concat()
                } else {
                    pidb.to_vec()
                };
                let mut buffer = inner;
                let tag = enc
                    .seal_in_place_separate_tag(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::from(aad),
                        &mut buffer,
                    )
                    .map_err(|_| "Encrypt failed")?;

                [header, pidb.to_vec(), tag.as_ref().to_vec(), buffer].concat()
            }
        };

        self.link.send(&packet)
    }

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