use crate::{Error, Result, bytes::*, check};
use flate2::{Compression, Decompress, FlushDecompress, Status, write::DeflateEncoder};
use std::{collections::BTreeMap, io::Write};

const LOCAL: u32 = 0x04034b50;
const CENTRAL: u32 = 0x02014b50;
const END: u32 = 0x06054b50;
const LIMIT: usize = 512 * 1024 * 1024;

#[derive(Debug)]
pub struct Entry {
    pub data: Vec<u8>,
    pub stored: bool,
    pub offset: usize,
}
impl Entry {
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            stored: true,
            offset: 0,
        }
    }
}
pub type Archive = BTreeMap<String, Entry>;

pub(crate) fn directory(b: &[u8]) -> Result<(usize, usize)> {
    size(b.len())?;
    let end = b.len().checked_sub(22).ok_or(Error::Invalid("short ZIP"))?;
    for p in (end.saturating_sub(65535)..=end).rev() {
        if int(b, p)? == END && word(b, p + 20)? as usize == end - p {
            let cd = off(b, p + 16)?;
            check(
                int(b, p + 4)? == 0
                    && word(b, p + 8)? == word(b, p + 10)?
                    && word(b, p + 10)? != u16::MAX
                    && cd.checked_add(off(b, p + 12)?) == Some(p),
                "invalid ZIP directory or multi-disk archive",
            )?;
            return Ok((cd, p));
        }
    }
    Err(Error::Invalid("missing ZIP end record"))
}
/// Locate the two CRCs and the stored data range after ZIP validation.
pub(super) fn stored_layout(
    b: &[u8],
    name: &str,
) -> Result<(usize, usize, std::ops::Range<usize>)> {
    let (mut p, end) = directory(b)?;
    while p < end {
        let len = word(b, p + 28)? as usize;
        if part(b, p + 46, len)? == name.as_bytes() {
            check(word(b, p + 10)? == 0, "integrity library must be STORED")?;
            let l = off(b, p + 42)?;
            part(b, l, 30)?;
            let start = l + 30 + len + word(b, l + 28)? as usize;
            let n = off(b, p + 24)?;
            part(b, start, n)?;
            return Ok((l + 14, p + 16, start..start + n));
        }
        p += 46 + len + word(b, p + 30)? as usize + word(b, p + 32)? as usize;
    }
    Err(Error::Invalid("missing integrity library"))
}
pub(crate) fn valid(name: &str) -> Result<()> {
    check(
        !name.is_empty()
            && !name.starts_with('/')
            && !name.contains(['\\', ':'])
            && !name.contains(char::is_control)
            && name
                .strip_suffix('/')
                .unwrap_or(name)
                .split('/')
                .all(|s| !s.trim_end_matches([' ', '.']).is_empty()),
        "unsafe ZIP entry name",
    )
}
struct Member<'a> {
    name: &'a str,
    stored: bool,
    offset: usize,
    src: &'a [u8],
    raw: usize,
    crc: u32,
}

// Validate all ranges before expanding anything. In a signed APK no member
// (including its descriptor) may live inside the excluded signing block.
fn members(b: &[u8], cd: usize, end: usize, limit: usize) -> Result<Vec<Member<'_>>> {
    let body = part(b, 0, limit)?;
    let central = part(b, cd, end - cd)?;
    let mut p = 0;
    let mut spans = vec![];
    let mut total = 0usize;
    let mut entries = vec![];
    let mut names = std::collections::BTreeSet::new();
    for _ in 0..word(b, end + 10)? {
        let hdr = part(central, p, 46)?;
        check(int(hdr, 0)? == CENTRAL, "bad ZIP central header")?;
        let flags = word(hdr, 8)?;
        let method = word(hdr, 10)?;
        check(
            flags & !0x80e == 0 && matches!(method, 0 | 8) && word(hdr, 34)? == 0,
            "unsupported ZIP encoding",
        )?;
        let n = off(hdr, 20)?;
        let raw = off(hdr, 24)?;
        check(raw <= LIMIT - total, "APK expanded size exceeds 512 MiB")?;
        total += raw;
        let name_len = word(hdr, 28)? as usize;
        let bytes = part(central, p + 46, name_len)?;
        let name = std::str::from_utf8(bytes).map_err(|_| Error::Invalid("non-UTF-8 ZIP name"))?;
        valid(name)?;
        check(names.insert(name), "duplicate ZIP entry")?;
        check(!name.ends_with('/') || raw == 0, "nonempty ZIP directory")?;
        if matches!(hdr[5], 3 | 19) {
            check(
                matches!(word(hdr, 40)? & 0xf000, 0 | 0x4000 | 0x8000),
                "unsupported ZIP special file",
            )?;
        }
        let l = off(hdr, 42)?;
        let local = part(body, l, 30)?;
        check(
            int(local, 0)? == LOCAL
                && word(local, 6)? == flags
                && word(local, 8)? == method
                && word(local, 26)? as usize == name_len
                && part(body, l + 30, name_len)? == bytes,
            "ZIP local header mismatch",
        )?;
        let expected = &hdr[16..28];
        let sizes = &local[14..26];
        let offset = l + 30 + name_len + word(local, 28)? as usize;
        let src = part(body, offset, n)?;
        let mut stop = offset + n;
        if flags & 8 == 0 {
            check(sizes == expected, "ZIP local sizes or CRC mismatch")?;
        } else {
            // Streaming ZIP writers use a descriptor with an optional marker.
            // A CRC can itself equal the marker, so compare complete records.
            check(
                sizes
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(expected.as_chunks::<4>().0)
                    .all(|(field, reference)| *field == [0; 4] || field == reference),
                "inconsistent streaming ZIP sizes",
            )?;
            let tail = &body[stop..];
            if tail.starts_with(&0x08074b50u32.to_le_bytes()) && tail[4..].starts_with(expected) {
                stop += 16;
            } else {
                check(
                    tail.starts_with(expected),
                    "missing or invalid ZIP descriptor",
                )?;
                stop += 12;
            }
        }
        check(method != 0 || n == raw, "invalid STORED size")?;
        spans.push((l, stop));
        entries.push(Member {
            name,
            stored: method == 0,
            offset,
            src,
            raw,
            crc: int(hdr, 16)?,
        });
        p += 46 + name_len + word(hdr, 30)? as usize + word(hdr, 32)? as usize;
    }
    spans.sort_unstable();
    check(
        p == central.len() && spans.windows(2).all(|w| w[0].1 <= w[1].0),
        "overlapping ZIP entries or inconsistent directory",
    )?;
    Ok(entries)
}

pub(super) fn check_layout(b: &[u8], cd: usize, end: usize, limit: usize) -> Result<()> {
    members(b, cd, end, limit).map(|_| ())
}

fn inflate(src: &[u8], raw: usize) -> Result<Vec<u8>> {
    // Read::read_to_end alone can report EOF for a truncated final block.
    let mut decoder = Decompress::new(false);
    let mut out = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        let used = decoder.total_in() as usize;
        let room = buf.len().min(raw - out.len() + 1);
        let status = decoder
            .decompress(&src[used..], &mut buf[..room], FlushDecompress::None)
            .map_err(|_| Error::Invalid("invalid DEFLATE stream"))?;
        let produced = decoder.total_out() as usize;
        check(produced <= raw, "excess DEFLATE output")?;
        let count = produced - out.len();
        out.extend_from_slice(&buf[..count]);
        if status == Status::StreamEnd {
            check(
                produced == raw && decoder.total_in() == src.len() as u64,
                "invalid DEFLATE length",
            )?;
            return Ok(out);
        }
        check(
            count > 0 || decoder.total_in() > used as u64,
            "incomplete DEFLATE stream",
        )?;
    }
}

pub fn read(b: &[u8]) -> Result<Archive> {
    let (cd, end) = directory(b)?;
    let mut files = Archive::new();
    for Member {
        name,
        stored,
        offset,
        src,
        raw,
        crc,
    } in members(b, cd, end, cd)?
    {
        let data = if stored {
            src.to_vec()
        } else {
            inflate(src, raw)?
        };
        check(crc32fast::hash(&data) == crc, "ZIP CRC mismatch")?;
        files.insert(
            name.into(),
            Entry {
                data,
                stored,
                offset,
            },
        );
    }
    Ok(files)
}

fn stored_alignment(name: &str) -> usize {
    if name.ends_with(".so") { 16384 } else { 4 }
}
pub fn verify_alignment(files: &Archive) -> Result<()> {
    for (name, e) in files {
        check(
            name != "resources.arsc" || e.stored,
            "resources.arsc must be STORED",
        )?;
        check(
            !e.stored || e.offset.is_multiple_of(stored_alignment(name)),
            "misaligned APK entry",
        )?;
    }
    Ok(())
}

pub fn write(files: &Archive) -> Result<Vec<u8>> {
    check(files.len() < 65535, "ZIP64 not supported")?;
    let mut out = vec![];
    let mut cd = vec![];
    let mut total = 0;
    for (name, e) in files {
        valid(name)?;
        check(
            e.data.len() <= LIMIT - total,
            "APK expanded size exceeds 512 MiB",
        )?;
        total += e.data.len();
        check(
            !name.ends_with('/') || e.data.is_empty(),
            "nonempty ZIP directory",
        )?;
        check(name.len() <= 65535, "ZIP name too long")?;
        let stored = e.stored
            || name == "resources.arsc"
            || (name.starts_with("lib/") && name.ends_with(".so"));
        let a = if stored { stored_alignment(name) } else { 1 };
        let compressed;
        let data = if stored {
            &e.data
        } else {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&e.data)?;
            compressed = enc.finish()?;
            &compressed
        };
        let local = size(out.len())?;
        let start = out.len() + 30 + name.len();
        let mut pad = start.next_multiple_of(a) - start;
        if (1..4).contains(&pad) {
            pad += a;
        }
        put(&mut out, LOCAL);
        put(&mut cd, CENTRAL);
        put16(&mut cd, 20);
        let crc = crc32fast::hash(&e.data);
        for dst in [&mut out, &mut cd] {
            for x in [20, 0x800, if stored { 0 } else { 8 }, 0, 33] {
                put16(dst, x);
            }
            for x in [crc, size(data.len())?, size(e.data.len())?] {
                put(dst, x);
            }
            put16(dst, name.len() as u16);
        }
        put16(&mut out, pad as u16);
        out.extend(name.as_bytes());
        if pad > 0 {
            put16(&mut out, 0xcafe);
            put16(&mut out, (pad - 4) as u16);
            out.resize(start + pad, 0);
        }
        out.extend(data);
        cd.extend([0; 12]);
        put(&mut cd, local);
        cd.extend(name.as_bytes());
    }
    let pos = size(out.len())?;
    out.extend(&cd);
    put(&mut out, END);
    put(&mut out, 0);
    for _ in 0..2 {
        put16(&mut out, files.len() as u16);
    }
    put(&mut out, size(cd.len())?);
    put(&mut out, pos);
    put16(&mut out, 0);
    size(out.len())?;
    Ok(out)
}
