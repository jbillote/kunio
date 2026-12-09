use std::io::Read;
use std::net::{Ipv4Addr, ToSocketAddrs};
use std::time::Duration;

use base64::Engine;

const MAX_LIST_BYES: u64 = 32 * 1024 * 1024;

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
    pub fn is_official(&self) -> bool {
        self.host_name.starts_with("public-vpn-")
    }

    pub fn tls_name(&self) -> String {
        format!("{}.opengw.net", self.host_name)
    }

    pub fn subnet24(&self) -> Option<String> {
        subnet24_of(&self.ip)
    }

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
        } else if uptime_mins > 0  && uptime_mins < 10 {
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