//! Small helpers shared across modules

use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("OS random number generator");
    b
}

pub(crate) fn write_string(m: &mut Vec<u8>, s: &str) {
    m.extend_from_slice(&((s.len() + 1) as u16).to_be_bytes());
    m.extend_from_slice(s.as_bytes());
    m.push(0);
}

pub(crate) fn parse_v4(s: &str) -> Option<[u8; 4]> {
    s.parse::<std::net::Ipv4Addr>().ok().map(|a| a.octets())
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub(crate) fn unix_time() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}
