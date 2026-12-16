use std::net::Ipv4Addr;

use base64::Engine;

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
