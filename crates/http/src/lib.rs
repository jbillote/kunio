//! HTTP Client and DMM API request formats

use std::sync::Arc;

use rustls::ClientConfig;

pub const DMM_HOST: &str = "apidgp-gameplayer.games.dmm.com";
pub const CLIENT_VERSION: &str = "5.5.22";

/// TLS configuration for DMM server certificate verification using a standard web root certificate 
pub fn dmm_tls_config() -> Arc<ClientConfig> {
    static CFG: std::sync::OnceLock<Arc<ClientConfig>> = std::sync::OnceLock::new();
    CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("TLS versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    })
    .clone()
}

/// DMM Player POST request format
pub fn dmm_post(path: &str, body: &str, token: &Option<&str>) -> Vec<u8> {
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: {DMM_HOST}\r\nUser-Agent: DMMGamePlayer5-Win/{CLIENT_VERSION} Electron/34.3.0\r\n\
         Client-App: DMMGamePlayer5\r\nClient-version: {CLIENT_VERSION}\r\nAccept-Language: ja\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );

    if let Some(t) = token {
        request.push_str("actauth: ");
        request.push_str(t);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    request.push_str(body);
    request.into_bytes()
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

/// Whether or not the entire response has been received, based on Content-Length or the end of chunk indicator
pub fn is_complete(resp: &[u8]) -> bool {
    let Some(header_end) = find(resp, b"\r\n\r\n") else {
        return false;
    };

    let head = String::from_utf8_lossy(&resp[..header_end]).to_ascii_lowercase();
    let body = &resp[header_end + 4..];

    if head.contains("transfer-encoding: chunked") {
        return dechunk(body).is_some();
    }

    for line in head.lines() {
        if let Some(value) = line.strip_prefix("content-length:") {
            if let Ok(expected_len) = value.trim().parse::<usize>() {
                return body.len() >= expected_len;
            }
        }
    }

    false
}

/// Parse HTTP response. Returns (Status code, Body)
pub fn parse_response(resp: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let header_end = find(resp, b"\r\n\r\n").ok_or("Incomplete HTTP repsonse")?;
    let head = String::from_utf8_lossy(&resp[..header_end]);
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("Bad HTTP status line")?;
    let body = &resp[header_end + 4..];
    let body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        dechunk(body).ok_or("Incomplete chunked body")?
    } else {
        body.to_vec()
    };
    
    Ok((status, body))
}

fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    loop {
        let line_end = find(b, b"\r\n")?;
        let size_str = std::str::from_utf8(&b[..line_end])
            .ok()?
            .split(';')
            .next()?
            .trim();
        let size = usize::from_str_radix(size_str, 16).ok()?;
        b = &b[line_end + 2..];
        
        if size == 0 {
            return Some(output);
        }

        if b.len() < size + 2 {
            return None;
        }

        output.extend_from_slice(&b[..size]);
        b = &b[size + 2..];
    }
}