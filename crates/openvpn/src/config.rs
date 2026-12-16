//! `.ovpn` configuration parsing

use std::path::Path;

use crate::util::rand_bytes;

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

    pub(crate) fn cipher(&self, i: usize) -> &[u8] {
        &self.0[i * 128..i * 128 + 64]
    }

    pub(crate) fn hmac(&self, i: usize) -> &[u8] {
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
                        return Err("auth-user-pass file must be read during import".into());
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
                    return Err("dev tap is not supported, only dev tun".into());
                }
                "tls-crypt-v2" => return Err("tls-crypt-v2 is not supported".into()),
                "pkcs12" => return Err("PKCS 12 certificates are not supported".into()),
                "ca" | "cert" | "key" | "tls-crypt" if arg.is_some_and(|a| a != "[inline]") => {
                    return Err(format!(
                        "{} points to another file. Use an .ovpn file with the certificate embedded",
                        d[0]
                    ));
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
            return Err("Missing <tls-auth> key".into());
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
            return Err("No remote server address".into());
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
pub fn inline_external_files(
    text: &str,
    dir: &Path,
) -> Result<(String, Option<(String, String)>), String> {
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
