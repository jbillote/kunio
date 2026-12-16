//! Control channel packet wrapping (tls-auth / tls-crypt)

use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use ring::hmac as rhmac;

use crate::config::OvpnConfig;
use crate::crypto::{Digest, hmac_parts};
use crate::util::{ct_eq, unix_time};

type Aes256Ctr = ctr::Ctr128BE<Aes256>;

pub(crate) enum Wrap {
    None,
    Auth {
        digest: Digest,
        send: rhmac::Key,
        recv: rhmac::Key,
    },
    Crypt {
        enc: [u8; 32],
        send: rhmac::Key,
        dec: [u8; 32],
        recv: rhmac::Key,
    },
}

impl Wrap {
    pub(crate) fn new(config: &OvpnConfig) -> Result<Wrap, String> {
        if let Some(k) = &config.tls_crypt {
            // Client sends using key 1 and receives using key 0
            let mut enc = [0u8; 32];
            enc.copy_from_slice(&k.cipher(1)[..32]);
            let mut dec = [0u8; 32];
            dec.copy_from_slice(&k.cipher(0)[..32]);

            return Ok(Wrap::Crypt {
                enc,
                send: rhmac::Key::new(rhmac::HMAC_SHA256, &k.hmac(1)[..32]),
                dec,
                recv: rhmac::Key::new(rhmac::HMAC_SHA256, &k.hmac(0)[..32]),
            });
        }

        if let Some((key, direction)) = &config.tls_auth {
            let digest = Digest::parse(&config.auth)?;
            // key-direction 1:    Send with key 1 and receive with key 0
            //               0:    Send with key 0 and receive with key 1
            //               None: Send and receive with key 0
            let (out, inn) = match direction {
                Some(1) => (1, 0),
                Some(0) => (0, 1),
                _ => (0, 0),
            };

            return Ok(Wrap::Auth {
                digest,
                send: digest.key(key.hmac(out)),
                recv: digest.key(key.hmac(inn)),
            });
        }

        Ok(Wrap::None)
    }

    /// Encrypt the control packet to be sent. Transmit in the format (opcode + session ID + body)
    pub(crate) fn wrap(&self, op: u8, sid: &[u8; 8], body: &[u8], replay: &mut u32) -> Vec<u8> {
        let mut head = vec![op];
        head.extend_from_slice(sid);

        match self {
            Wrap::None => [head, body.to_vec()].concat(),
            Wrap::Auth { send, .. } => {
                let mut pt = replay.to_be_bytes().to_vec();
                *replay += 1;
                pt.extend_from_slice(&unix_time().to_be_bytes());
                let tag = hmac_parts(send, &[&pt, &head, body]);

                [head, tag, pt, body.to_vec()].concat()
            }
            Wrap::Crypt { enc, send, .. } => {
                head.extend_from_slice(&replay.to_be_bytes());
                *replay += 1;
                head.extend_from_slice(&unix_time().to_be_bytes());
                let tag = hmac_parts(send, &[&head, body]);
                let mut ct = body.to_vec();
                Aes256Ctr::new(enc.into(), tag[..16].into()).apply_keystream(&mut ct);

                [head, tag, ct].concat()
            }
        }
    }

    /// Check the received control packet and return it as (opcode + session ID + body)
    pub(crate) fn unwrap(&self, p: &[u8]) -> Result<Vec<u8>, String> {
        if p.len() < 9 {
            return Err("Short control packet".into());
        }

        match self {
            Wrap::None => Ok(p.to_vec()),
            Wrap::Auth { digest, recv, .. } => {
                let h = digest.len();
                if p.len() < 9 + h + 8 {
                    return Err("Short tls-auth packet".into());
                }

                let (head, rest) = p.split_at(9);
                let (tag, rest) = rest.split_at(h);
                let (pt, body) = rest.split_at(8);

                if !ct_eq(&hmac_parts(recv, &[pt, head, body]), tag) {
                    return Err("tls-auth failed (key or key-direction mismatch)".into());
                }

                Ok([head, body].concat())
            }
            Wrap::Crypt { dec, recv, .. } => {
                if p.len() < 17 + 32 {
                    return Err("Short tls-crypt packet".into());
                }

                let (head, rest) = p.split_at(17);
                let (tag, ct) = rest.split_at(32);
                let mut body = ct.to_vec();
                Aes256Ctr::new(dec.into(), tag[..16].into()).apply_keystream(&mut body);

                if !ct_eq(&hmac_parts(recv, &[head, &body]), tag) {
                    return Err("tls-crypt failed (key mismatch)".into());
                }

                Ok([&head[..9], &body].concat())
            }
        }
    }
}
