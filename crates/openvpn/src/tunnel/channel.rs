//! Reliable control channel: acks, retransmission, and TLS record transport

use std::io::{self, Read};
use std::time::{Duration, Instant};

use super::{Pending, Tunnel};
use crate::PING_MAGIC;
use crate::control::{
    OP_ACK_V1, OP_CONTROL_SOFT_RESET_V1, OP_CONTROL_V1, OP_DATA_V1, OP_DATA_V2,
    OP_HARD_RESET_SERVER_V2, parse_control,
};

/// Number of TLS bytes in a single control channel packet
const CONTROL_CHUNK: usize = 1000;

/// Interval to resend control packets when there is no UDP ack
const RETRANSMIT_AFTER: Duration = Duration::from_millis(1500);

impl Tunnel {
    pub(super) fn send_raw(&mut self, opcode: u8, body: &[u8]) -> Result<(), String> {
        let packet = self
            .wrap
            .wrap(opcode << 3, &self.local_sid, body, &mut self.replay_pid);
        self.link.send(&packet)
    }

    /// Send a control packet that requires ack
    pub(super) fn send_control(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let pid = self.next_pid;
        self.next_pid += 1;
        let mut body = Vec::with_capacity(5 + payload.len());
        // ack is sent separately as P_ACK_V1
        body.push(0);
        body.extend_from_slice(&pid.to_be_bytes());
        body.extend_from_slice(payload);
        self.send_raw(opcode, &body)?;

        if self.link.is_udp() {
            self.unacked.push(Pending {
                opcode,
                body,
                pid,
                sent: Instant::now(),
                tries: 1,
            });
        }

        Ok(())
    }

    pub(super) fn send_ack(&mut self, pid: u32) -> Result<(), String> {
        let Some(remote) = self.remote_sid else {
            return Ok(());
        };
        let mut body = Vec::with_capacity(13);
        body.push(1);
        body.extend_from_slice(&pid.to_be_bytes());
        body.extend_from_slice(&remote);

        self.send_raw(OP_ACK_V1, &body)
    }

    /// Resend control packets without ack in UDP
    pub(super) fn retransmit(&mut self) -> Result<(), String> {
        let now = Instant::now();
        let mut due = Vec::new();

        for p in &mut self.unacked {
            if now.duration_since(p.sent) >= RETRANSMIT_AFTER {
                if p.tries >= 12 {
                    return Err("VPN server not responding".into());
                }

                p.sent = now;
                p.tries += 1;
                due.push((p.opcode, p.body.clone()));
            }
        }

        for (op, body) in due {
            self.send_raw(op, &body)?;
        }

        Ok(())
    }

    pub(super) fn flush_tls(&mut self) -> Result<(), String> {
        while self.tls.wants_write() {
            let mut out = Vec::new();
            self.tls
                .write_tls(&mut out)
                .map_err(|e| format!("TLS write: {e}"))?;

            for chunk in out.chunks(CONTROL_CHUNK) {
                self.send_control(OP_CONTROL_V1, chunk)?;
            }
        }

        Ok(())
    }

    pub(super) fn handle_packet(&mut self, p: Vec<u8>) -> Result<(), String> {
        if p.is_empty() {
            return Ok(());
        }

        let opcode = p[0] >> 3;
        if opcode == OP_DATA_V1 || opcode == OP_DATA_V2 {
            let r = self.decrypt_data(&p);

            match &r {
                Ok(Some(_)) => self.data_rx += 1,
                Err(_) => self.data_rx_errors += 1,
                _ => {}
            }

            if let Some(ip) = r? {
                if ip.as_slice() != PING_MAGIC {
                    self.inbox.push_back(ip);
                }
            }

            return Ok(());
        }

        if p[0] & 7 != 0 {
            // Other key numbers are not used
            return Ok(());
        }

        let raw = match self.wrap.unwrap(&p) {
            Ok(r) => r,
            Err(e) if self.remote_sid.is_none() => return Err(e),
            // Broken packets received after the connection is established are discarded
            Err(_) => return Ok(()),
        };
        let c = parse_control(&raw).ok_or("Malformed control packet")?;

        if !c.acks.is_empty() {
            self.unacked.retain(|u| !c.acks.contains(&u.pid));
        }

        let Some(pid) = c.pid else {
            // P_ACK_V1
            return Ok(());
        };

        if self.remote_sid.is_none() {
            if c.opcode != OP_HARD_RESET_SERVER_V2 {
                return Ok(());
            }

            self.remote_sid = Some(c.sid);
        }

        self.send_ack(pid)?;

        if pid < self.next_remote_pid {
            // Re-transmitted duplicate packets
            return Ok(());
        }

        self.reorder.insert(pid, c);

        while let Some(c) = self.reorder.remove(&self.next_remote_pid) {
            self.next_remote_pid += 1;

            if c.opcode == OP_CONTROL_V1 {
                let mut rd: &[u8] = &c.payload;

                while !rd.is_empty() {
                    self.tls
                        .read_tls(&mut rd)
                        .map_err(|e| format!("TLS read: {e}"))?;
                    self.tls
                        .process_new_packets()
                        .map_err(|e| format!("TLS: {e}"))?;
                }

                let mut buf = [0u8; 4096];

                loop {
                    match self.tls.reader().read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => self.plain.extend_from_slice(&buf[..n]),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => return Err(format!("TLS plaintext: {e}")),
                    }
                }
            } else if c.opcode == OP_CONTROL_SOFT_RESET_V1 {
                // Ignore request for renegotiation
            }
        }

        Ok(())
    }
}
