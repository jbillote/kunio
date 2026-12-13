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
    pub udb: bool,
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