//! Data channel: encryption, fragmentation, and compression framing

use ring::aead::{Aad, Nonce};

use super::Tunnel;
use crate::config::Compress;
use crate::control::{OP_DATA_V1, OP_DATA_V2};
use crate::crypto::{DataCipher, cbc_decrypt, cbc_encrypt, hmac_parts};
use crate::util::{ct_eq, rand_bytes};

/// OpenVPN keepalive packets
pub const PING_MAGIC: [u8; 16] = [
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
];

// Fragment header (32-bit): Type 2-bit | Sequence 8-bit | Fragment Number 5-bit | Size
const FRAG_WHOLE: u32 = 0;
const FRAG_YES_NOT_LAST: u32 = 1;
const FRAG_YES_LAST: u32 = 2;

impl Tunnel {
    pub(super) fn data_header(&self) -> Vec<u8> {
        match self.push.as_ref().and_then(|p| p.peer_id) {
            Some(id) => {
                let b = id.to_be_bytes();
                vec![OP_DATA_V2 << 3, b[1], b[2], b[3]]
            }
            None => vec![OP_DATA_V1 << 3],
        }
    }

    pub(super) fn decrypt_data(&mut self, p: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let Some(data) = self.data.as_ref() else {
            return Ok(None);
        };
        let v2 = p[0] >> 3 == OP_DATA_V2;
        let offset = if v2 { 4 } else { 1 };
        let inner = match data {
            DataCipher::Cbc {
                bits,
                dec,
                digest,
                dec_mac,
                ..
            } => {
                let h = digest.len();

                if p.len() < offset + h + 16 + 16 {
                    return Err("Short data packet".into());
                }

                let (tag, rest) = p[offset..].split_at(h);

                if !ct_eq(&hmac_parts(dec_mac, &[rest]), tag) {
                    return Err("Data packet failed authentication (key mismatch)".into());
                }

                let (iv, ct) = rest.split_at(16);
                let plain = cbc_decrypt(*bits, dec, iv, ct)?;

                if plain.len() < 4 {
                    return Err("Short data plaintext".into());
                }

                plain[4..].to_vec()
            }
            DataCipher::Aead { dec, dec_iv, .. } => {
                if p.len() < offset + 4 + 16 {
                    return Err("Short data packet".into());
                }

                let pid = &p[offset..offset + 4];
                let tag = &p[offset + 4..offset + 20];
                let mut buffer = [&p[offset + 20..], tag].concat();
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(pid);
                nonce[4..].copy_from_slice(dec_iv);
                let aad = if v2 {
                    [&p[..4], pid].concat()
                } else {
                    pid.to_vec()
                };
                let plain = dec
                    .open_in_place(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::from(aad),
                        &mut buffer,
                    )
                    .map_err(|_| "Data packet failed authentication (key mismatch)")?;

                plain.to_vec()
            }
        };
        let Some(inner) = self.defragment(inner)? else {
            return Ok(None);
        };

        self.decompress(inner).map(Some)
    }

    pub(super) fn defragment(&mut self, mut buffer: Vec<u8>) -> Result<Option<Vec<u8>>, String> {
        if !self.fragment {
            return Ok(Some(buffer));
        }

        if buffer.len() < 4 {
            return Err("Short fragment".into());
        }

        let header = u32::from_be_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]);
        buffer.drain(..4);
        let kind = header & 3;
        let seq = ((header >> 2) & 0xFF) as u8;
        let id = ((header >> 10) & 0x1F) as u8;

        match kind {
            FRAG_WHOLE => Ok(Some(buffer)),
            FRAG_YES_NOT_LAST => {
                if self.frags.len() > 16 {
                    self.frags.clear();
                }

                self.frags.entry(seq).or_default().insert(id, buffer);

                Ok(None)
            }
            FRAG_YES_LAST => {
                let mut parts = self.frags.remove(&seq).unwrap_or_default();
                parts.insert(id, buffer);

                if parts.len() != id as usize + 1 {
                    // Data loss - discarded (TCP resends)
                    return Ok(None);
                }

                Ok(Some(parts.into_values().flatten().collect()))
            }
            // FRAG_TEST
            _ => Ok(None),
        }
    }

    pub(super) fn decompress(&self, buffer: Vec<u8>) -> Result<Vec<u8>, String> {
        if self.compress == Compress::None || buffer.is_empty() {
            return Ok(buffer);
        }

        match buffer[0] {
            0xFA => Ok(buffer[1..].to_vec()),
            0xFB if buffer.len() >= 2 => {
                let mut v = buffer;
                let last = v.pop().unwrap();
                v[0] = last;

                Ok(v)
            }
            0x50 if self.compress == Compress::StubV2 && buffer.len() >= 2 => {
                if buffer[1] != 0 {
                    return Err("Compressed data packet (not supported)".into());
                }

                Ok(buffer[2..].to_vec())
            }
            x if self.compress == Compress::StubV2 || x >> 4 == 4 => Ok(buffer),
            x => Err(format!("Compressed data packet (0x{x:02x}) not supported")),
        }
    }

    pub(super) fn frame_inner(&self, ip: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(ip.len() + 8);

        if self.fragment {
            v.extend_from_slice(&FRAG_WHOLE.to_be_bytes());
        }

        match self.compress {
            Compress::None => v.extend_from_slice(ip),
            Compress::Lzo => {
                v.push(0xFA);
                v.extend_from_slice(ip);
            }
            Compress::Stub => {
                if let Some((first, rest)) = ip.split_first() {
                    v.push(0xFB);
                    v.extend_from_slice(rest);
                    v.push(*first);
                }
            }
            Compress::StubV2 => {
                if ip.first() == Some(&0x50) {
                    v.extend_from_slice(&[0x50, 0x00]);
                }

                v.extend_from_slice(ip);
            }
        }

        v
    }

    /// Encrypt an IP packet and send it to the server
    pub fn send_ip(&mut self, ip: &[u8]) -> Result<(), String> {
        let pid = self.data_pid;
        self.data_pid = self.data_pid.wrapping_add(1);
        let inner = self.frame_inner(ip);
        let header = self.data_header();
        let data = self.data.as_ref().ok_or("Data channel not ready")?;
        let packet = match data {
            DataCipher::Cbc {
                bits, enc, enc_mac, ..
            } => {
                let mut plain = Vec::with_capacity(inner.len() + 4);
                plain.extend_from_slice(&pid.to_be_bytes());
                plain.extend_from_slice(&inner);
                let iv: [u8; 16] = rand_bytes();
                let ct = cbc_encrypt(*bits, enc, &iv, &plain);
                let tag = hmac_parts(enc_mac, &[&iv, &ct]);

                [header, tag, iv.to_vec(), ct].concat()
            }
            DataCipher::Aead { enc, enc_iv, .. } => {
                let pidb = pid.to_be_bytes();
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(&pidb);
                nonce[4..].copy_from_slice(enc_iv);
                let aad = if header.len() == 4 {
                    [&header[..], &pidb].concat()
                } else {
                    pidb.to_vec()
                };
                let mut buffer = inner;
                let tag = enc
                    .seal_in_place_separate_tag(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::from(aad),
                        &mut buffer,
                    )
                    .map_err(|_| "Encrypt failed")?;

                [header, pidb.to_vec(), tag.as_ref().to_vec(), buffer].concat()
            }
        };

        self.link.send(&packet)
    }
}
