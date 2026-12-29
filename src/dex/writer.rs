use super::parser::{Dex, NATIVE, Section};
use crate::{Error, Result, bytes::*, check};
use sha1::{Digest, Sha1};
use std::collections::BTreeMap;

pub enum Change {
    Native,
    Wall(Vec<u16>),
}
pub type Changes = BTreeMap<usize, Change>;

pub(super) fn leb(b: &mut Vec<u8>, mut v: u32) {
    while v >= 128 {
        b.push((v as u8) | 128);
        v >>= 7;
    }
    b.push(v as u8);
}

pub fn seal(b: &mut [u8]) -> Result<()> {
    let n = size(b.len())?;
    part(b, 0, 112)?;
    patch(b, 32, n);
    if int(b, 36)? == 120 {
        part(b, 0, 120)?;
        patch(b, 112, n);
    } else {
        let start = int(b, 108)?;
        patch(
            b,
            104,
            n.checked_sub(start).ok_or(Error::Invalid("bad data_off"))?,
        );
    }
    let hash = Sha1::digest(&b[32..]);
    b[12..32].copy_from_slice(&hash);
    let checksum = adler2::adler32_slice(&b[12..]);
    patch(b, 8, checksum);
    Ok(())
}

/// Relocate the three variable-length sections together. Other absolute offsets survive.
pub fn rewrite(d: &Dex<'_>, changes: &Changes) -> Result<Vec<u8>> {
    check(
        d.base == 0 && d.file_size == d.bytes.len(),
        "cannot rewrite shared DEX 041 sections",
    )?;
    if changes.is_empty() {
        return Ok(d.bytes.to_vec());
    }
    let mut b = d.bytes.to_vec();
    let mut map = vec![];
    for &s in &d.map {
        match s.kind {
            0x1000 => b
                .get_mut(s.offset..)
                .and_then(|bytes| bytes.get_mut(..4 + 12 * d.map.len()))
                .ok_or(Error::Invalid("invalid DEX map extent"))?
                .fill(0),
            0x2000 | 0x2001 => {}
            _ => map.push(s),
        }
    }
    for code in d.codes.values() {
        b.get_mut(code.range.clone())
            .ok_or(Error::Invalid("invalid code extent"))?
            .fill(0);
    }
    for class in &d.classes {
        b.get_mut(class.data.clone())
            .ok_or(Error::Invalid("invalid class data extent"))?
            .fill(0);
    }
    align(&mut b);
    let code_start = b.len();
    let mut offsets = BTreeMap::new();
    let mut items = 0;
    // R8 may share an unchanged code_item among many methods.
    let mut shared = BTreeMap::new();
    let mut applied = 0;
    for m in d.classes.iter().flat_map(|c| &c.methods) {
        if m.code_off == 0 {
            continue;
        }
        let change = changes.get(&m.idx);
        applied += usize::from(change.is_some());
        if matches!(change, Some(Change::Native)) {
            continue;
        }
        let code = d
            .codes
            .get(&m.code_off)
            .ok_or(Error::Invalid("missing method body"))?;
        if change.is_none()
            && let Some(&new) = shared.get(&m.code_off)
        {
            offsets.insert(m.idx, new);
            continue;
        }
        align(&mut b);
        offsets.insert(m.idx, size(b.len())?);
        items += 1;
        if let Some(Change::Wall(words)) = change {
            check(!words.is_empty(), "empty method wall")?;
            for v in [code.registers, code.ins, code.outs, 0] {
                put16(&mut b, v);
            }
            put(&mut b, 0);
            put(&mut b, size(words.len())?);
            for &w in words {
                put16(&mut b, w);
            }
        } else {
            shared.insert(m.code_off, size(b.len())?);
            b.extend(&d.bytes[code.range.clone()]);
        }
    }
    check(applied == changes.len(), "unknown method selected")?;
    if !offsets.is_empty() {
        map.push(Section {
            kind: 0x2001,
            count: items,
            offset: code_start,
        });
    }
    let data_start = b.len();
    let mut count = 0;
    for class in &d.classes {
        if class.data.is_empty() {
            continue;
        }
        count += 1;
        let start = size(b.len())?;
        patch(&mut b, class.offset + 24, start);
        b.extend(
            d.bytes
                .get(class.prefix.clone())
                .ok_or(Error::Invalid("invalid class data prefix"))?,
        );
        for m in &class.methods {
            leb(&mut b, m.delta);
            let flags = if matches!(changes.get(&m.idx), Some(Change::Native)) {
                // ACC_SYNCHRONIZED is meaningful to ART only on native methods.
                m.flags | NATIVE | if m.flags & 0x20000 != 0 { 0x20 } else { 0 }
            } else {
                m.flags
            };
            leb(&mut b, flags);
            leb(&mut b, offsets.get(&m.idx).copied().unwrap_or_default());
        }
    }
    map.push(Section {
        kind: 0x2000,
        count,
        offset: data_start,
    });
    align(&mut b);
    let offset = b.len();
    patch(&mut b, 52, size(offset)?);
    map.push(Section {
        kind: 0x1000,
        count: 1,
        offset,
    });
    put(&mut b, size(map.len())?);
    for s in map {
        put16(&mut b, s.kind);
        put16(&mut b, 0);
        put(&mut b, size(s.count)?);
        put(&mut b, size(s.offset)?);
    }
    seal(&mut b)?;
    Dex::parse(&b)?;
    Ok(b)
}
