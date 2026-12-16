//! Digests, key derivation (PRF), and data channel ciphers

use aes::{Aes128, Aes192, Aes256};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};
use md5::Md5;
use ring::aead::{self, LessSafeKey, UnboundKey};
use ring::hmac as rhmac;
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;
type HmacMd5 = Hmac<Md5>;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Digest {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Digest {
    pub(crate) fn parse(name: &str) -> Result<Self, String> {
        match name.to_ascii_uppercase().replace('-', "").as_str() {
            "SHA1" => Ok(Digest::Sha1),
            "SHA256" => Ok(Digest::Sha256),
            "SHA384" => Ok(Digest::Sha384),
            "SHA512" => Ok(Digest::Sha512),
            other => Err(format!("Auth {other} is not supported")),
        }
    }

    fn algorithm(self) -> rhmac::Algorithm {
        match self {
            Digest::Sha1 => rhmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Digest::Sha256 => rhmac::HMAC_SHA256,
            Digest::Sha384 => rhmac::HMAC_SHA384,
            Digest::Sha512 => rhmac::HMAC_SHA512,
        }
    }

    pub(crate) fn len(self) -> usize {
        match self {
            Digest::Sha1 => 20,
            Digest::Sha256 => 32,
            Digest::Sha384 => 48,
            Digest::Sha512 => 64,
        }
    }

    pub(crate) fn key(self, material: &[u8]) -> rhmac::Key {
        rhmac::Key::new(self.algorithm(), &material[..self.len()])
    }
}

pub(crate) fn hmac_parts(key: &rhmac::Key, parts: &[&[u8]]) -> Vec<u8> {
    let mut c = rhmac::Context::with_key(key);
    for p in parts {
        c.update(p);
    }

    c.sign().as_ref().to_vec()
}

// OpenVPN Key-Method-2 Key Generation
fn p_hash<M: Mac + KeyInit>(secret: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let mac = |parts: &[&[u8]]| -> Vec<u8> {
        let mut m = <M as Mac>::new_from_slice(secret).expect("HMAC Key");
        for p in parts {
            m.update(p);
        }
        m.finalize().into_bytes().to_vec()
    };
    let mut out = Vec::with_capacity(len + 32);
    let mut a = mac(&[seed]);

    while out.len() < len {
        out.extend(mac(&[&a[..], seed]));
        a = mac(&[&a[..]]);
    }

    out.truncate(len);
    out
}

/// TLS 1.0 PRF; OpenVPN uses the same PRF
pub(crate) fn prf(secret: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let half = secret.len().div_ceil(2);
    let a = p_hash::<HmacMd5>(&secret[..half], seed, len);
    let b = p_hash::<HmacSha1>(&secret[secret.len() - half..], seed, len);

    a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect()
}

// Only one is created per tunnel, so the difference in AEAD key sizes isn't a problem.
#[allow(clippy::large_enum_variant)]
pub(crate) enum DataCipher {
    Cbc {
        bits: usize,
        enc: Vec<u8>,
        dec: Vec<u8>,
        digest: Digest,
        enc_mac: rhmac::Key,
        dec_mac: rhmac::Key,
    },
    Aead {
        enc: LessSafeKey,
        dec: LessSafeKey,
        enc_iv: [u8; 8],
        dec_iv: [u8; 8],
    },
}

impl DataCipher {
    /// Generate a data channel key from the key material (256 bytes) created using key-method 2
    /// Key 0 = Client -> Server
    ///     1 = Server -> Client
    /// Each key consists of 64 bytes of ciphertext and 64 bytes of HMAC.
    pub(crate) fn new(name: &str, auth: &str, km: &[u8]) -> Result<DataCipher, String> {
        let (enc_c, enc_h, dec_c, dec_h) = (&km[0..64], &km[64..128], &km[128..192], &km[192..256]);
        let aead_alg: Option<&'static aead::Algorithm> = match name {
            "AES-128-GCM" => Some(&aead::AES_128_GCM),
            "AES-256-GCM" => Some(&aead::AES_256_GCM),
            "CHACHA20-POLY1305" => Some(&aead::CHACHA20_POLY1305),
            _ => None,
        };

        if let Some(alg) = aead_alg {
            let n = alg.key_len();
            let key = |k: &[u8]| -> Result<LessSafeKey, String> {
                Ok(LessSafeKey::new(
                    UnboundKey::new(alg, &k[..n]).map_err(|_| "AEAD key")?,
                ))
            };
            let mut enc_iv = [0u8; 8];
            enc_iv.copy_from_slice(&enc_h[..8]);
            let mut dec_iv = [0u8; 8];
            dec_iv.copy_from_slice(&dec_h[..8]);

            return Ok(DataCipher::Aead {
                enc: key(enc_c)?,
                dec: key(dec_c)?,
                enc_iv,
                dec_iv,
            });
        }

        let bits = match name {
            "AES-128-CBC" => 128,
            "AES-192-CBC" => 192,
            "AES-256-CBC" => 256,
            other => return Err(format!("Data cipher {other} is not supported")),
        };
        let digest = Digest::parse(auth)?;

        Ok(DataCipher::Cbc {
            bits,
            enc: enc_c[..bits / 8].to_vec(),
            dec: dec_c[..bits / 8].to_vec(),
            digest,
            enc_mac: digest.key(enc_h),
            dec_mac: digest.key(dec_h),
        })
    }
}

pub(crate) fn cbc_encrypt(bits: usize, key: &[u8], iv: &[u8; 16], pt: &[u8]) -> Vec<u8> {
    match bits {
        128 => cbc::Encryptor::<Aes128>::new_from_slices(key, iv)
            .expect("key")
            .encrypt_padded_vec_mut::<Pkcs7>(pt),
        192 => cbc::Encryptor::<Aes192>::new_from_slices(key, iv)
            .expect("key")
            .encrypt_padded_vec_mut::<Pkcs7>(pt),
        _ => cbc::Encryptor::<Aes256>::new_from_slices(key, iv)
            .expect("key")
            .encrypt_padded_vec_mut::<Pkcs7>(pt),
    }
}

pub(crate) fn cbc_decrypt(
    bits: usize,
    key: &[u8],
    iv: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, String> {
    let r = match bits {
        128 => cbc::Decryptor::<Aes128>::new_from_slices(key, iv)
            .map_err(|e| format!("{e:?}"))?
            .decrypt_padded_vec_mut::<Pkcs7>(ct),
        192 => cbc::Decryptor::<Aes192>::new_from_slices(key, iv)
            .map_err(|e| format!("{e:?}"))?
            .decrypt_padded_vec_mut::<Pkcs7>(ct),
        _ => cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
            .map_err(|e| format!("{e:?}"))?
            .decrypt_padded_vec_mut::<Pkcs7>(ct),
    };

    r.map_err(|_| "Bad padding in data packet".to_string())
}
