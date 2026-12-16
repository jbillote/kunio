use std::collections::HashMap;

use kunio_openvpn::OvpnConfig;

use crate::config::{is_tcp, parse_config};
use crate::server::{Server, parse_server_list};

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
    let mut sessions_by_ip: HashMap<String, u32> = HashMap::new();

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
