use crate::{Error, Result, check};

pub fn part(b: &[u8], p: usize, n: usize) -> Result<&[u8]> {
    b.get(p..)
        .and_then(|x| x.get(..n))
        .ok_or(Error::Invalid("truncated or invalid offset"))
}
pub fn word(b: &[u8], p: usize) -> Result<u16> {
    let b = part(b, p, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}
pub fn int(b: &[u8], p: usize) -> Result<u32> {
    let b = part(b, p, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
pub fn off(b: &[u8], p: usize) -> Result<usize> {
    Ok(int(b, p)? as usize)
}
pub fn long(b: &[u8], p: usize) -> Result<u64> {
    Ok(int(b, p)? as u64 | ((int(b, p + 4)? as u64) << 32))
}
pub fn put16(b: &mut Vec<u8>, v: u16) {
    b.extend(v.to_le_bytes())
}
pub fn put(b: &mut Vec<u8>, v: u32) {
    b.extend(v.to_le_bytes())
}
pub fn patch(b: &mut [u8], p: usize, v: u32) {
    b[p..p + 4].copy_from_slice(&v.to_le_bytes())
}
pub fn size(n: usize) -> Result<u32> {
    n.try_into()
        .map_err(|_| Error::Invalid("32-bit size exceeded"))
}
pub fn align(b: &mut Vec<u8>) {
    b.resize(b.len().next_multiple_of(4), 0)
}

/// JNI and DEX encode NUL with two bytes and encode each UTF-16 surrogate separately.
pub(crate) fn modified_utf8(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.len());
    for c in text.encode_utf16() {
        if (1..128).contains(&c) {
            bytes.push(c as u8);
        } else {
            if c < 2048 {
                bytes.push(192 | (c >> 6) as u8);
            } else {
                bytes.push(224 | (c >> 12) as u8);
                bytes.push(128 | ((c >> 6) & 63) as u8);
            }
            bytes.push(128 | (c & 63) as u8);
        }
    }
    bytes
}

/// Decode exactly n modified UTF-8 code units, leaving terminator checks to the container.
pub(crate) fn decode_mutf8(b: &[u8], mut p: usize, n: usize) -> Result<(String, usize)> {
    part(b, p, n)?;
    let mut units = vec![];
    for _ in 0..n {
        let c = part(b, p, 1)?[0];
        p += 1;
        let (mut v, more) = match c {
            1..=127 => (c as u16, 0),
            192..=223 => ((c & 31) as u16, 1),
            224..=239 => ((c & 15) as u16, 2),
            _ => return Err(Error::Invalid("bad MUTF-8 lead")),
        };
        for &next in part(b, p, more)? {
            check(next & 192 == 128, "bad MUTF-8 continuation")?;
            v = (v << 6) | u16::from(next & 63);
        }
        p += more;
        check(
            more == 0 || (more == 1 && (v == 0 || v >= 128)) || (more == 2 && v >= 2048),
            "overlong MUTF-8",
        )?;
        units.push(v);
    }
    let value =
        String::from_utf16(&units).map_err(|_| Error::Invalid("unpaired MUTF-8 surrogate"))?;
    Ok((value, p))
}
