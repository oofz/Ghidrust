//! GRNQ01 quarantine container: magic | version | nonce | metadata | ciphertext | hmac.

use crate::aead::{aes128_cbc_decrypt, aes128_cbc_encrypt, hmac_sha256, sha256_hex};
use serde::{Deserialize, Serialize};

pub const MAGIC: &[u8; 6] = b"GRNQ01";
pub const VERSION: u8 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrnqMeta {
    pub path: String,
    pub hash: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_id: Option<String>,
    pub ts: u64,
}

pub fn wrap(plain: &[u8], meta: &GrnqMeta, key: &[u8; 32], nonce: &[u8; 16]) -> Vec<u8> {
    let mut aes_key = [0u8; 16];
    aes_key.copy_from_slice(&key[..16]);
    let meta_bytes = serde_json::to_vec(meta).unwrap_or_default();
    let ct = aes128_cbc_encrypt(plain, &aes_key, nonce);
    let mut body = Vec::new();
    body.extend_from_slice(MAGIC);
    body.push(VERSION);
    body.extend_from_slice(nonce);
    body.extend_from_slice(&(meta_bytes.len() as u32).to_le_bytes());
    body.extend_from_slice(&meta_bytes);
    body.extend_from_slice(&(ct.len() as u32).to_le_bytes());
    body.extend_from_slice(&ct);
    let mac = hmac_sha256(key, &body);
    body.extend_from_slice(&mac);
    body
}

pub fn unwrap(blob: &[u8], key: &[u8; 32]) -> Result<(GrnqMeta, Vec<u8>), String> {
    if blob.len() < 6 + 1 + 16 + 4 + 4 + 32 {
        return Err("grnq too short".into());
    }
    if &blob[..6] != MAGIC {
        return Err("not GRNQ01".into());
    }
    if blob[6] != VERSION {
        return Err(format!("unsupported grnq version {}", blob[6]));
    }
    let (body, mac) = blob.split_at(blob.len() - 32);
    let expect = hmac_sha256(key, body);
    if expect != mac {
        return Err("hmac mismatch".into());
    }
    let nonce: [u8; 16] = body[7..23].try_into().unwrap();
    let meta_len = u32::from_le_bytes(body[23..27].try_into().unwrap()) as usize;
    let meta_start: usize = 27;
    let meta_end = meta_start.checked_add(meta_len).ok_or("meta overflow")?;
    if meta_end + 4 > body.len() {
        return Err("truncated meta".into());
    }
    let meta: GrnqMeta = serde_json::from_slice(&body[meta_start..meta_end])
        .map_err(|e| format!("meta json: {e}"))?;
    let ct_len = u32::from_le_bytes(body[meta_end..meta_end + 4].try_into().unwrap()) as usize;
    let ct_start = meta_end + 4;
    let ct_end = ct_start.checked_add(ct_len).ok_or("ct overflow")?;
    if ct_end != body.len() {
        return Err("ciphertext length mismatch".into());
    }
    let mut aes_key = [0u8; 16];
    aes_key.copy_from_slice(&key[..16]);
    let plain = aes128_cbc_decrypt(&body[ct_start..ct_end], &aes_key, &nonce)?;
    let got = sha256_hex(&plain);
    if got != meta.hash {
        return Err("plaintext hash mismatch".into());
    }
    if plain.len() as u64 != meta.size {
        return Err("plaintext size mismatch".into());
    }
    Ok((meta, plain))
}

pub fn looks_like_mz(b: &[u8]) -> bool {
    b.len() >= 2 && b[0] == b'M' && b[1] == b'Z'
}

pub fn looks_like_elf(b: &[u8]) -> bool {
    b.len() >= 4 && b[0] == 0x7f && &b[1..4] == b"ELF"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> [u8; 32] {
        [0x11; 32]
    }

    #[test]
    fn wrap_unwrap_roundtrip_not_mz() {
        let mut pe = vec![b'M', b'Z', 0x90, 0x00];
        pe.extend_from_slice(b"this-is-a-fake-pe-body!!!!!!!!!!!!!!");
        let meta = GrnqMeta {
            path: "C:\\tmp\\sample.exe".into(),
            hash: sha256_hex(&pe),
            size: pe.len() as u64,
            created: Some(1),
            modified: Some(2),
            acl: Some("admin".into()),
            sid: Some(2000002),
            alert_id: Some("a1".into()),
            ts: 9,
        };
        let blob = wrap(&pe, &meta, &key(), &[0x22; 16]);
        assert_eq!(&blob[..6], MAGIC);
        assert!(!looks_like_mz(&blob));
        assert!(!looks_like_elf(&blob));
        assert_ne!(&blob[..2], b"MZ");
        let (m2, plain) = unwrap(&blob, &key()).unwrap();
        assert_eq!(plain, pe);
        assert_eq!(m2.path, meta.path);
        assert_eq!(m2.hash, meta.hash);
    }

    #[test]
    fn wrong_key_fails_closed() {
        let pe = b"MZ-payload-xxxxxxxxxxxxxxxx";
        let meta = GrnqMeta {
            path: "x".into(),
            hash: sha256_hex(pe),
            size: pe.len() as u64,
            created: None,
            modified: None,
            acl: None,
            sid: None,
            alert_id: None,
            ts: 0,
        };
        let blob = wrap(pe, &meta, &key(), &[1; 16]);
        let mut bad = [0x33; 32];
        bad[0] = 0x99;
        assert!(unwrap(&blob, &bad).is_err());
    }

    #[test]
    fn tamper_fails_closed() {
        let pe = b"MZ-payload-xxxxxxxxxxxxxxxx";
        let meta = GrnqMeta {
            path: "x".into(),
            hash: sha256_hex(pe),
            size: pe.len() as u64,
            created: None,
            modified: None,
            acl: None,
            sid: None,
            alert_id: None,
            ts: 0,
        };
        let mut blob = wrap(pe, &meta, &key(), &[1; 16]);
        let n = blob.len();
        blob[n / 2] ^= 0xff;
        assert!(unwrap(&blob, &key()).is_err());
    }
}
