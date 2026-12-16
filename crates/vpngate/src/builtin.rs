use std::net::ToSocketAddrs;

use kunio_openvpn::OvpnConfig;

use crate::config::{parse_config, set_remote_ip};
use crate::server::Server;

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
    if let Ok(mut addrs) = (server.tls_name().as_str(), 443).to_socket_addrs() {
        if let Some(a) = addrs.find(|a| a.is_ipv4()) {
            set_remote_ip(config, &a.ip().to_string());
        }
    }
}
