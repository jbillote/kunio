use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use crate::server::{Server, parse_server_list};

const MAX_LIST_BYTES: u64 = 32 * 1024 * 1024;

/// Fetch and parse VPN Gate CSV server list.
pub fn fetch_server_list() -> Result<Vec<Server>, String> {
    Ok(parse_server_list(&fetch_server_list_raw()?))
}

/// Raw CSV server list.
/// Tries HTTPS first before falling back to HTTP.
pub fn fetch_server_list_raw() -> Result<String, String> {
    let https_err = match fetch_https() {
        Ok(body) => return Ok(body),
        Err(e) => e,
    };

    fetch_http().map_err(|e| format!("HTTPS: {https_err} / HTTP: {e}"))
}

/// www.vpngate.net only offers TLS 1.2 CBC cipher suites that rustls does not
/// support, so HTTPS uses native_tls
fn fetch_https() -> Result<String, String> {
    let tls = native_tls::TlsConnector::new().map_err(|e| format!("TLS: {e}"))?;

    fetch_list_url(
        "https://www.vpngate.net/api/iphone",
        Some(tls),
        Duration::from_secs(8),
        Duration::from_secs(20),
    )
}

fn fetch_http() -> Result<String, String> {
    fetch_list_url(
        "http://www.vpngate.net/api/iphone/",
        None,
        Duration::from_secs(5),
        Duration::from_secs(20),
    )
}

fn fetch_list_url(
    url: &str,
    tls: Option<native_tls::TlsConnector>,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<String, String> {
    let mut builder = ureq::AgentBuilder::new()
        .timeout_connect(connect_timeout)
        .timeout_read(read_timeout);

    if let Some(tls) = tls {
        builder = builder.tls_connector(Arc::new(tls));
    }

    let resp = builder
        .build()
        .get(url)
        .set("User-Agent", "Mozilla/5.0")
        .call()
        .map_err(|e| match e {
            ureq::Error::Status(code, _) => format!("HTTP {code}"),
            ureq::Error::Transport(t) => t.to_string(),
        })?;
    let mut body = String::new();
    resp.into_reader()
        .take(MAX_LIST_BYTES)
        .read_to_string(&mut body)
        .map_err(|e| format!("Receive: {e}"))?;

    check_list(body)
}

fn check_list(body: String) -> Result<String, String> {
    if !body.contains("*vpn_servers") && !body.contains("#HostName") {
        return Err("Unexpected server list response".into());
    }

    Ok(body)
}
