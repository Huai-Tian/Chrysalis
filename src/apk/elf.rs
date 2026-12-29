//! Android shared objects. Do not depend on section tables, which may be stripped.
use crate::{Error, Result, bytes::*, check};
use std::ops::Range;

pub const ABIS: [&str; 4] = ["arm64-v8a", "armeabi-v7a", "x86", "x86_64"];

pub fn abi(so: &[u8]) -> Result<&'static str> {
    check(
        part(so, 0, 20)?[..4] == *b"\x7fELF" && so[5] == 1 && word(so, 16)? == 3,
        "expected little-endian ELF shared library",
    )?;
    match (so[4], word(so, 18)?) {
        (2, 183) => Ok("arm64-v8a"),
        (1, 40) => Ok("armeabi-v7a"),
        (2, 62) => Ok("x86_64"),
        (1, 3) => Ok("x86"),
        _ => Err(Error::Invalid("unsupported Android ELF ABI")),
    }
}

/// Check all file-backed LOADs, and optionally require a complete readable data record.
pub fn validate(so: &[u8], record: Option<Range<usize>>) -> Result<&'static str> {
    let abi = abi(so)?;
    let wide = so[4] == 2;
    if let Some(range) = &record {
        check(
            range.start < range.end && range.end <= so.len(),
            "invalid ELF record range",
        )?;
    }
    let (ph, stride, count) = if wide {
        (
            usize::try_from(long(so, 32)?).map_err(|_| Error::Invalid("ELF header offset"))?,
            word(so, 54)?,
            word(so, 56)?,
        )
    } else {
        (off(so, 28)?, word(so, 42)?, word(so, 44)?)
    };
    check(
        stride as usize >= if wide { 56 } else { 32 },
        "bad ELF program header size",
    )?;
    let table = part(so, ph, usize::from(count) * usize::from(stride))?;
    let mut loaded = false;
    let mut mapped = record.is_none();
    for segment in table.chunks_exact(stride as usize) {
        if int(segment, 0)? != 1 {
            continue;
        }
        let (offset, address, len, mem, flags, align) = if wide {
            (
                long(segment, 8)?,
                long(segment, 16)?,
                long(segment, 32)?,
                long(segment, 40)?,
                int(segment, 4)?,
                long(segment, 48)?,
            )
        } else {
            (
                u64::from(int(segment, 4)?),
                u64::from(int(segment, 8)?),
                u64::from(int(segment, 16)?),
                u64::from(int(segment, 20)?),
                int(segment, 24)?,
                u64::from(int(segment, 28)?),
            )
        };
        let end = offset
            .checked_add(len)
            .ok_or(Error::Invalid("ELF segment overflow"))?;
        check(
            end <= so.len() as u64
                && len <= mem
                && address
                    .checked_add(mem)
                    .is_some_and(|limit| wide || limit <= 1_u64 << 32),
            "invalid ELF LOAD extent",
        )?;
        check(
            align.is_power_of_two() && align >= 16384 && offset % align == address % align,
            "ELF LOAD requires 16 KiB alignment, relink the shared library",
        )?;
        loaded |= len > 0;
        if let Some(range) = &record {
            mapped |= flags & 4 != 0 && offset <= range.start as u64 && end >= range.end as u64;
        }
    }
    check(loaded, "missing ELF LOAD segments")?;
    check(
        mapped,
        "integrity anchor is outside readable ELF LOAD segments",
    )?;
    Ok(abi)
}
