//! Transport link to the VPN server (TCP or UDP)

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

pub(crate) enum Link {
    Tcp { s: TcpStream, rbuf: Vec<u8> },
    Udp(UdpSocket),
}

impl Link {
    pub(crate) fn open(addr: SocketAddr, udp: bool) -> Result<Link, String> {
        if udp {
            let bind: SocketAddr = if addr.is_ipv4() {
                "0.0.0.0".parse().unwrap()
            } else {
                "[..]:0".parse().unwrap()
            };

            let s = UdpSocket::bind(bind).map_err(|e| format!("UDP: {e}"))?;
            s.connect(addr).map_err(|e| format!("UDP: {e}"))?;

            Ok(Link::Udp(s))
        } else {
            let s = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
                .map_err(|e| format!("TCP connect: {e}"))?;
            s.set_nodelay(true).ok();
            s.set_write_timeout(Some(Duration::from_secs(10))).ok();

            Ok(Link::Tcp {
                s,
                rbuf: Vec::new(),
            })
        }
    }

    pub(crate) fn is_udp(&self) -> bool {
        matches!(self, Link::Udp(_))
    }

    pub(crate) fn send(&mut self, pkt: &[u8]) -> Result<(), String> {
        match self {
            Link::Tcp { s, .. } => {
                let mut f = Vec::with_capacity(pkt.len() + 2);
                f.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
                f.extend_from_slice(pkt);

                s.write_all(&f).map_err(|e| format!("VPN send{e}"))
            }
            Link::Udp(s) => s
                .send(pkt)
                .map(|_| ())
                .map_err(|e| format!("VPN send: {e}")),
        }
    }

    pub(crate) fn recv_until(&mut self, deadline: Instant) -> Result<Option<Vec<u8>>, String> {
        let timed_out = |e: &io::Error| {
            e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut
        };

        match self {
            Link::Tcp { s, rbuf } => loop {
                if rbuf.len() >= 2 {
                    let n = u16::from_be_bytes([rbuf[0], rbuf[1]]) as usize;

                    if rbuf.len() >= 2 + n {
                        let pkt = rbuf[2..2 + n].to_vec();
                        rbuf.drain(..2 + n);

                        return Ok(Some(pkt));
                    }
                }

                let now = Instant::now();
                if now >= deadline {
                    return Ok(None);
                }

                s.set_read_timeout(Some((deadline - now).max(Duration::from_millis(1))))
                    .map_err(|e| e.to_string())?;
                let mut tmp = [0u8; 16384];

                match s.read(&mut tmp) {
                    Ok(0) => return Err("VPN server closed the connection".into()),
                    Ok(n) => rbuf.extend_from_slice(&tmp[..n]),
                    Err(e) if timed_out(&e) => return Ok(None),
                    Err(e) => return Err(format!("VPN connection: {e}")),
                }
            },
            Link::Udp(s) => {
                let now = Instant::now();
                if now >= deadline {
                    return Ok(None);
                }

                s.set_read_timeout(Some((deadline - now).max(Duration::from_millis(1))))
                    .map_err(|e| e.to_string())?;
                let mut tmp = vec![0u8; 65536];

                match s.recv(&mut tmp) {
                    Ok(n) => {
                        tmp.truncate(n);
                        Ok(Some(tmp))
                    }
                    Err(e) if timed_out(&e) => Ok(None),
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                        Err("VPN server is not responding (UDP port closed)".into())
                    }
                    Err(e) => Err(format!("VPN connection: {e}")),
                }
            }
        }
    }
}
