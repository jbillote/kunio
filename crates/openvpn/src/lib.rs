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

mod config;
mod control;
mod crypto;
mod link;
mod tls;
mod tunnel;
mod util;
mod wrap;

pub use config::{Compress, OvpnConfig, Remote, StaticKey, inline_external_files};
pub use tunnel::{ConnectOptions, PING_MAGIC, PushInfo, Tunnel};
