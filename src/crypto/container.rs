use crate::{Error, Result, bytes::*, check};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use rand::{RngCore, rngs::OsRng};

pub const PATH: &str = "assets/chrysalis_bodies.bin";
const HEADER: usize = 24;
const ROW: usize = 24;
#[derive(Debug, PartialEq, Eq)]
pub struct Body {
    pub dex: u32,
    pub method: u32,
    pub bytes: Vec<u8>,
}
pub fn key() -> [u8; 32] {
    let mut key = [0; 32];
    OsRng.fill_bytes(&mut key);
    key
}
pub fn parse_key(hex: &str) -> Result<[u8; 32]> {
    check(
        hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected 64 hexadecimal digits",
    )?;
    let mut k = [0; 32];
    for (i, v) in k.iter_mut().enumerate() {
        *v = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| Error::Invalid("bad hex key"))?;
    }
    Ok(k)
}
pub fn seal(bodies: &[Body], key: &[u8; 32]) -> Result<Vec<u8>> {
    let mut aad = b"CHRY\x01\0\x18\0".to_vec();
    put(&mut aad, size(bodies.len())?);
    let mut nonce = [0; 12];
    OsRng.fill_bytes(&mut nonce);
    aad.extend(nonce);
    let mut plain = zeroize::Zeroizing::new(Vec::<u8>::new());
    let mut seen = std::collections::BTreeSet::new();
    for body in bodies {
        check(
            body.bytes.len() >= 16 && seen.insert((body.dex, body.method)),
            "short or duplicate CHRY body",
        )?;
        for v in [
            body.dex,
            body.method,
            size(plain.len())?,
            size(body.bytes.len())?,
        ] {
            put(&mut aad, v);
        }
        aad.extend(part(&body.bytes, 0, 8)?);
        plain.extend(&body.bytes);
    }
    let cipher = Aes256Gcm::new(key.into());
    let encrypted = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Authentication)?;
    aad.extend(encrypted);
    Ok(aad)
}
pub fn open(b: &[u8], key: &[u8; 32]) -> Result<Vec<Body>> {
    check(part(b, 0, 8)? == b"CHRY\x01\0\x18\0", "bad CHRY v1 header")?;
    let count = off(b, 8)?;
    check(
        b.len() >= HEADER + 16 && count <= (b.len() - HEADER - 16) / (ROW + 16),
        "invalid CHRY count",
    )?;
    let aad = part(b, 0, HEADER + count * ROW)?;
    let nonce = Nonce::from_slice(&aad[12..24]);
    let plain = zeroize::Zeroizing::new(
        Aes256Gcm::new(key.into())
            .decrypt(
                nonce,
                Payload {
                    msg: &b[aad.len()..],
                    aad,
                },
            )
            .map_err(|_| Error::Authentication)?,
    );
    let mut bodies = vec![];
    let mut cursor = 0;
    let mut seen = std::collections::BTreeSet::new();
    for row in aad[HEADER..].as_chunks::<ROW>().0 {
        let dex = int(row, 0)?;
        let method = int(row, 4)?;
        let bytes = part(&plain, off(row, 8)?, off(row, 12)?)?;
        check(
            seen.insert((dex, method))
                && cursor == off(row, 8)?
                && bytes.len() >= 16
                && bytes[..8] == row[16..],
            "inconsistent CHRY index",
        )?;
        cursor += bytes.len();
        bodies.push(Body {
            dex,
            method,
            bytes: bytes.to_vec(),
        });
    }
    check(cursor == plain.len(), "trailing CHRY payload")?;
    Ok(bodies)
}
