//! VPN Gate (University of Tsukuba Academic Experiment Project): List of Public Servers and Open VPN settings

mod builtin;
mod candidates;
mod config;
mod fetch;
mod server;

pub use builtin::{builtin_official_servers, refresh_builtin_ip};
pub use candidates::{japan_candidates, japan_tcp_candidates};
pub use config::{is_tcp, parse_config, remote_ip, set_remote_ip};
pub use fetch::{fetch_server_list, fetch_server_list_raw};
pub use server::{Server, parse_server_list, subnet24_of};
