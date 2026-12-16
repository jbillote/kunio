use kunio_openvpn::OvpnConfig;

/// Whether or not the config's primary remote uses TCP.
pub fn is_tcp(config: &OvpnConfig) -> bool {
    config.remotes.first().is_some_and(|r| !r.udp)
}

/// Replace the primary remote host/IP in an OpenVPN config.
pub fn set_remote_ip(config: &mut OvpnConfig, ip: &str) {
    if let Some(r) = config.remotes.first_mut() {
        r.host = ip.to_string();
    }
}

/// Primary remote host/IP of an OpenVPN config.
pub fn remote_ip(config: &OvpnConfig) -> &str {
    config.remotes.first().map_or("", |r| r.host.as_str())
}

/// Parse an OpenVPN configuration file.
pub fn parse_config(text: &str) -> Result<OvpnConfig, String> {
    OvpnConfig::parse(text)
}
