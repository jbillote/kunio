//! VPN Gate (University of Tsukuba Academic Experiment Project): List of Public Servers and Open VPN settings

use std::io::Read;
use std::net::{Ipv4Addr, ToSocketAddrs};
use std::time::Duration;

use base64::Engine;

use kunio_openvpn::OvpnConfig;

const MAX_LIST_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct Server {
    pub host_name: String,
    pub ip: String,
    pub score: u64,
    pub ping_ms: Option<u32>,
    pub speed_bps: u64,
    pub sessions: u32,
    pub uptime_ms: u64,
    pub country: String,
    pub config_text: String,
}

impl Server {
    /// University of Tsukuba official server (starts with "public-vpn-").
    pub fn is_official(&self) -> bool {
        self.host_name.starts_with("public-vpn-")
    }

    /// TLS server name. VPN Gate servers use "*.opengw.net" certificates.
    pub fn tls_name(&self) -> String {
        format!("{}.opengw.net", self.host_name)
    }

    /// IPv4 /24 prefix. Used to diversify candidates across subnets.
    pub fn subnet24(&self) -> Option<String> {
        subnet24_of(&self.ip)
    }

    /// Heuristic quality score combining VPN Gate's score, throughput, ping, uptime, and load.
    /// Higher score is better.
    pub fn quality_score(&self, effective_sessions: u32) -> u64 {
        // Scale VPN Gate score
        let mut quality: u64 = (self.score / 10_000).min(1_500);

        let mbps = self.speed_bps / 1_000_000;
        quality += (mbps * 2).min(500);

        match self.ping_ms {
            Some(ping) if ping <= 25 => quality += 300,
            Some(ping) if ping <= 60 => quality += 200,
            Some(ping) if ping <= 120 => quality += 100,
            Some(ping) if ping > 250 => quality = quality.saturating_sub(250),
            _ => {}
        }

        let uptime_mins = self.uptime_ms / 60_000;
        if uptime_mins >= 60 {
            quality += 150;
        } else if uptime_mins > 0 && uptime_mins < 10 {
            quality = quality.saturating_sub(200);
        }

        let load_penalty: u64 = if effective_sessions <= 40 {
            0
        } else if effective_sessions <= 80 {
            (effective_sessions - 40) as u64 * 3
        } else if effective_sessions <= 140 {
            120 + (effective_sessions - 80) as u64 * 5
        } else {
            (420 + (effective_sessions - 140) as u64 * 6).min(750)
        };
        quality = quality.saturating_sub(load_penalty);

        if self.is_official() {
            quality += 150;
        }

        quality
    }
}

pub fn subnet24_of(ip: &str) -> Option<String> {
    let addr: Ipv4Addr = ip.trim().parse().ok()?;
    let [a, b, c, _] = addr.octets();
    Some(format!("{a}.{b}.{c}"))
}

/// Whether or not the config's primary remote uses TCP.
pub fn is_tcp(config: &OvpnConfig) -> bool {
    config.remotes.first().is_some_and(|r| !r.udp)
}

/// Replace the prmiary remote host/IP in an OpenVPN config.
pub fn set_remote_ip(config: &mut OvpnConfig, ip: &str) {
    if let Some(r) = config.remotes.first_mut() {
        r.host = ip.to_string();
    }
}

/// Primary remote host/IP of an OpenVPN config.
pub fn remote_ip(config: &OvpnConfig) -> &str {
    config.remotes.first().map_or("", |r| r.host.as_str())
}

/// Fetch and parse VPN Gate CSV server list.
pub fn fetch_server_list() -> Result<Vec<Server>, String> {
    Ok(parse_server_list(&fetch_server_list_raw()?))
}

/// Japanese VPN Gate candidates (TCP and UDP), ranked by quality score with a
/// slight preference for TCP since it is more likely to traverse restrictive
/// firewalls.
/// Session load is aggregated per IP, so multi-instance hosts sharing one IP are
/// scored by their combined load.
pub fn japan_candidates(body: &str) -> Vec<(Server, OvpnConfig)> {
    let mut v: Vec<(Server, OvpnConfig)> = parse_server_list(body)
        .into_iter()
        .filter(|s| s.country == "JP")
        .filter_map(|s| parse_config(&s.config_text).ok().map(|c| (s, c)))
        .collect();
    let mut sessions_by_ip: std::collections::HashMap<String, u32> =
        std::collections::HashMap::new();

    for (s, _) in &v {
        *sessions_by_ip.entry(s.ip.clone()).or_insert(0) += s.sessions;
    }

    v.sort_by(|a, b| {
        let sa = sessions_by_ip.get(&a.0.ip).copied().unwrap_or(a.0.sessions);
        let sb = sessions_by_ip.get(&b.0.ip).copied().unwrap_or(b.0.sessions);
        let qa = a.0.quality_score(sa) + if is_tcp(&a.1) { 50 } else { 0 };
        let qb = b.0.quality_score(sb) + if is_tcp(&b.1) { 50 } else { 0 };
        qb.cmp(&qa).then(b.0.score.cmp(&a.0.score))
    });

    v
}

/// Japanese TCP-only VPN Gate candidates, ranked by quality score.
pub fn japan_tcp_candidates(body: &str) -> Vec<(Server, OvpnConfig)> {
    japan_candidates(body)
        .into_iter()
        .filter(|(_, c)| is_tcp(c))
        .collect()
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

fn check_list(body: String) -> Result<String, String> {
    if !body.contains("*vpn_servers") && !body.contains("#HostName") {
        return Err("Unexpected server list response".into());
    }

    Ok(body)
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
        builder = builder.tls_connector(std::sync::Arc::new(tls));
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

/// Built-in University of Tsukuba servers (hostname, last known IP)
/// Used only when the server list cannot be fetched. IPs are refreshed via DNS
/// before dialing.
const BUILTIN_OFFICIAL: &[(&str, &str)] = &[
    ("public-vpn-162", "219.100.37.125"),
    ("public-vpn-42", "219.100.37.6"),
    ("public-vpn-127", "219.100.37.63"),
    ("public-vpn-150", "219.100.37.108"),
    ("public-vpn-214", "219.100.37.204"),
    ("public-vpn-210", "219.100.37.198"),
    ("public-vpn-61", "219.100.37.51"),
    ("public-vpn-81", "219.100.37.28"),
    ("public-vpn-142", "219.100.37.114"),
];

/// Shared VPN Gate client profile (CA, client cert, client key). Only the remote
/// address varies.
const BUILTIN_PROFILE: &str = include_str!("vpngate_builtin.ovpn");

/// Built-in Tsukuba servers usable even if the CSV list cannot be downloaded.
pub fn builtin_official_servers() -> Vec<(Server, OvpnConfig)> {
    let Ok(base) = parse_config(BUILTIN_PROFILE) else {
        return Vec::new();
    };

    BUILTIN_OFFICIAL
        .iter()
        .map(|&(host, known_ip)| {
            let server = Server {
                host_name: host.to_string(),
                ip: known_ip.to_string(),
                score: 0,
                ping_ms: None,
                speed_bps: 0,
                sessions: 0,
                uptime_ms: 0,
                country: "JP".into(),
                config_text: String::new(),
            };
            let mut config = base.clone();
            set_remote_ip(&mut config, known_ip);

            (server, config)
        })
        .collect()
}

/// Refresh a built-in server's current IP via DNS (`<host>.opengw.net`).
pub fn refresh_builtin_ip(server: &Server, config: &mut OvpnConfig) {
    if let Ok(mut addrs) = (server.tls_name().as_str(), 433).to_socket_addrs() {
        if let Some(a) = addrs.find(|a| a.is_ipv4()) {
            set_remote_ip(config, &a.ip().to_string());
        }
    }
}

fn fetch_http() -> Result<String, String> {
    fetch_list_url(
        "http://www.vpngate.net/api/iphone/",
        None,
        Duration::from_secs(5),
        Duration::from_secs(20),
    )
}

pub fn parse_server_list(body: &str) -> Vec<Server> {
    let mut out = Vec::new();

    for line in body.lines() {
        let line = line.trim();

        if line.is_empty() || line.starts_with('*') || line.starts_with('#') {
            continue;
        }

        let cols: Vec<&str> = line.split(',').collect();

        if cols.len() < 15 {
            continue;
        }

        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(cols[cols.len() - 1].trim())
        else {
            continue;
        };

        out.push(Server {
            host_name: cols[0].to_string(),
            ip: cols[1].to_string(),
            score: cols[2].parse().unwrap_or(0),
            ping_ms: cols[3].parse().ok(),
            speed_bps: cols[4].parse().unwrap_or(0),
            sessions: cols[7].parse().unwrap_or(0),
            uptime_ms: cols[8].parse().unwrap_or(0),
            country: cols[6].to_string(),
            config_text: String::from_utf8_lossy(&raw).into_owned(),
        });
    }

    out
}

/// Parse an OpenVPN configuration file.
pub fn parse_config(text: &str) -> Result<OvpnConfig, String> {
    OvpnConfig::parse(text)
}
