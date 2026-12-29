use crate::{Error, Result, bytes::*, check};
use sha1::{Digest, Sha1};
use std::{collections::BTreeMap, ops::Range};

pub const NATIVE: u32 = 0x100;
pub const ABSTRACT: u32 = 0x400;
pub const STATIC: u32 = 8;

#[derive(Debug)]
pub struct Proto {
    pub ret: String,
    pub params: Vec<String>,
}
impl Proto {
    pub fn descriptor(&self) -> String {
        format!("({}){}", self.params.concat(), self.ret)
    }
    pub fn words(&self) -> usize {
        self.params.iter().map(|t| width(t)).sum()
    }
}
pub fn width(t: &str) -> usize {
    if matches!(t, "J" | "D") { 2 } else { 1 }
}

#[derive(Debug)]
pub struct Field {
    pub class: String,
    pub name: String,
    pub ty: String,
}
#[derive(Debug)]
pub struct Method {
    pub class: String,
    pub name: String,
    pub proto: usize,
}
#[derive(Clone, Debug)]
pub struct Catch {
    pub ty: Option<usize>,
    pub target: usize,
}

#[derive(Clone, Debug)]
pub struct TryBlock {
    pub range: Range<usize>,
    pub handlers: std::sync::Arc<[Catch]>,
}

#[derive(Clone, Debug)]
pub struct Code {
    pub registers: u16,
    pub ins: u16,
    pub outs: u16,
    pub tries: u16,
    pub blocks: Vec<TryBlock>,
    pub debug: u32,
    pub range: Range<usize>,
    pub words: Vec<u16>,
}
#[derive(Debug)]
pub struct EncodedMethod {
    pub idx: usize,
    /// Fully qualified Chrysalis marker descriptors from this method's annotation set.
    pub annotations: Vec<String>,
    pub flags: u32,
    pub code_off: usize,
    pub direct: bool,
    pub(crate) delta: u32,
}
#[derive(Debug)]
pub struct EncodedField {
    pub idx: usize,
    pub flags: u32,
    pub is_static: bool,
}
#[derive(Debug)]
pub struct Class {
    pub descriptor: String,
    pub flags: u32,
    pub superclass: Option<String>,
    pub interfaces: Vec<String>,
    pub source_file: Option<String>,
    pub annotations_off: usize,
    pub static_values_off: usize,
    pub fields: Vec<EncodedField>,
    pub methods: Vec<EncodedMethod>,
    pub(crate) offset: usize,
    pub(crate) data: Range<usize>,
    pub(crate) prefix: Range<usize>,
}
#[derive(Debug, Clone, Copy)]
pub struct Section {
    pub kind: u16,
    pub count: usize,
    pub offset: usize,
}
pub struct Dex<'a> {
    pub bytes: &'a [u8],
    pub version: u32,
    pub base: usize,
    pub file_size: usize,
    pub strings: Vec<String>,
    pub types: Vec<String>,
    pub protos: Vec<Proto>,
    pub fields: Vec<Field>,
    pub methods: Vec<Method>,
    pub classes: Vec<Class>,
    pub codes: BTreeMap<usize, Code>,
    pub map: Vec<Section>,
}

fn leb(b: &[u8], p: &mut usize, signed: bool) -> Result<u32> {
    let mut x = 0;
    for shift in (0..35).step_by(7) {
        let byte = part(b, *p, 1)?[0];
        *p += 1;
        if shift == 28 {
            check(
                if signed {
                    byte < 8 || (120..128).contains(&byte)
                } else {
                    byte < 16
                },
                "LEB128 overflow",
            )?;
        }
        x |= u32::from(byte & 127) << shift;
        if byte < 128 {
            if signed && shift < 28 && byte & 64 != 0 {
                x |= u32::MAX << (shift + 7);
            }
            return Ok(x);
        }
    }
    Err(Error::Invalid("bad LEB128"))
}
pub(super) fn uleb(b: &[u8], p: &mut usize) -> Result<u32> {
    leb(b, p, false)
}

// Bound expansion of shared DEX 041 sections, repeated type lists and names.
// The input length alone does not bound the memory occupied by owned strings.
pub(super) struct Budget(usize);
impl Budget {
    fn new() -> Self {
        Self(512 * 1024 * 1024)
    }
    pub(super) fn charge(&mut self, count: usize, size: usize) -> Result<()> {
        let n = count
            .checked_mul(size)
            .ok_or(Error::Invalid("DEX size overflow"))?;
        self.0 = self
            .0
            .checked_sub(n)
            .ok_or(Error::Invalid("DEX expansion limit exceeded"))?;
        Ok(())
    }
    fn copy(&mut self, value: &str) -> Result<String> {
        self.charge(1, value.len() + size_of::<String>())?;
        Ok(value.to_owned())
    }
}

// Keep absolute offsets, but never allow an item to run into a different section.
pub(super) struct Sections(BTreeMap<u16, (usize, Range<usize>)>);
impl Sections {
    pub(super) fn new(map: &[Section], end: usize) -> Self {
        Self(
            map.iter()
                .enumerate()
                .map(|(i, s)| {
                    let stop = map.get(i + 1).map_or(end, |next| next.offset);
                    (s.kind, (s.count, s.offset..stop))
                })
                .collect(),
        )
    }
    pub(super) fn count(&self, kind: u16) -> usize {
        self.0.get(&kind).map_or(0, |(n, _)| *n)
    }
    pub(super) fn at<'a>(&self, b: &'a [u8], kind: u16, p: usize) -> Result<&'a [u8]> {
        let (_, range) = self
            .0
            .get(&kind)
            .ok_or(Error::Invalid("missing DEX section"))?;
        check(range.contains(&p), "DEX offset outside expected section")?;
        part(b, 0, range.end)
    }
}

fn mutf8(b: &[u8], mut p: usize, budget: &mut Budget) -> Result<(String, usize)> {
    let n = uleb(b, &mut p)? as usize;
    budget.charge(n, 3)?;
    let (value, end) = decode_mutf8(b, p, n)?;
    check(part(b, end, 1)? == [0], "incorrect DEX string length")?;
    Ok((value, end + 1))
}

fn get<T>(v: &[T], i: usize) -> Result<&T> {
    v.get(i).ok_or(Error::Invalid("DEX index out of range"))
}
fn table(b: &[u8], p: usize, width: usize) -> Result<impl Iterator<Item = usize>> {
    let count = off(b, p)?;
    let offset = off(b, p + 4)?;
    check(
        (count == 0) == (offset == 0) && offset.is_multiple_of(4),
        "bad DEX table offset",
    )?;
    check(
        count <= b.len().saturating_sub(offset) / width,
        "truncated DEX table",
    )?;
    Ok((0..count).map(move |i| offset + i * width))
}
fn type_list(
    b: &[u8],
    p: usize,
    types: &[String],
    sections: &Sections,
    budget: &mut Budget,
) -> Result<Vec<String>> {
    if p == 0 {
        return Ok(vec![]);
    }
    let b = sections.at(b, 0x1001, p)?;
    let n = off(b, p)?;
    check(p.is_multiple_of(4) && n <= 65535, "invalid DEX type list")?;
    let bytes = part(b, p + 4, 2 * n)?;
    let mut values = Vec::new();
    for item in bytes.as_chunks::<2>().0 {
        let t = get(types, word(item, 0)? as usize)?;
        values.push(budget.copy(t)?);
    }
    Ok(values)
}
fn read_code(
    b: &[u8],
    start: usize,
    types: &[String],
    sections: &Sections,
    budget: &mut Budget,
) -> Result<Code> {
    check(start.is_multiple_of(4), "misaligned code_item")?;
    let registers = word(b, start)?;
    let ins = word(b, start + 2)?;
    let outs = word(b, start + 4)?;
    let tries = word(b, start + 6)?;
    let debug = int(b, start + 8)?;
    let n = off(b, start + 12)?;
    if debug != 0 {
        sections.at(b, 0x2003, debug as usize)?;
    }
    let b = sections.at(b, 0x2001, start)?;
    check(
        registers >= ins && n != 0 && n <= b.len().saturating_sub(start + 16) / 2,
        "invalid code_item",
    )?;
    budget.charge(n, 2)?;
    budget.charge(tries as usize, size_of::<TryBlock>())?;
    let words = part(b, start + 16, 2 * n)?
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect();
    let mut p = start + 16 + 2 * n;
    let mut blocks = Vec::new();
    if tries > 0 {
        if n % 2 != 0 {
            check(word(b, p)? == 0, "invalid try padding")?;
            p += 2;
        }
        let list = p;
        part(b, p, 8 * tries as usize)?;
        p += 8 * tries as usize;
        let handlers = p;
        let count = uleb(b, &mut p)?;
        check(
            count > 0 && count <= u16::MAX as u32,
            "invalid handler list size",
        )?;
        let mut offsets = BTreeMap::new();
        for _ in 0..count {
            let offset = p - handlers;
            let mut catches = vec![];
            let size = leb(b, &mut p, true)? as i32;
            check(
                size.unsigned_abs() as usize <= types.len(),
                "too many typed catches",
            )?;
            budget.charge(
                size.unsigned_abs() as usize + usize::from(size <= 0),
                size_of::<Catch>(),
            )?;
            for _ in 0..size.unsigned_abs() {
                let ty = uleb(b, &mut p)? as usize;
                let target = uleb(b, &mut p)? as usize;
                check(
                    get(types, ty)?.starts_with('L') && target < n,
                    "bad catch handler",
                )?;
                catches.push(Catch {
                    ty: Some(ty),
                    target,
                });
            }
            if size <= 0 {
                let target = uleb(b, &mut p)? as usize;
                check(target < n, "bad catch-all")?;
                catches.push(Catch { ty: None, target });
            }
            offsets.insert(offset, std::sync::Arc::<[Catch]>::from(catches));
        }
        let mut last = 0;
        for i in 0..tries as usize {
            let t = list + 8 * i;
            let start = off(b, t)?;
            let end = start
                .checked_add(word(b, t + 4)? as usize)
                .ok_or(Error::Invalid("try range overflow"))?;
            check(start >= last && start < end && end <= n, "bad try_item")?;
            let handlers = offsets
                .get(&(word(b, t + 6)? as usize))
                .ok_or(Error::Invalid("unknown catch offset"))?
                .clone();
            blocks.push(TryBlock {
                range: start..end,
                handlers,
            });
            last = end;
        }
    }
    Ok(Code {
        registers,
        ins,
        outs,
        tries,
        blocks,
        debug,
        range: start..p,
        words,
    })
}
fn index(b: &[u8], p: &mut usize, i: &mut u32, first: bool) -> Result<u32> {
    let delta = uleb(b, p)?;
    check(first || delta > 0, "duplicate member")?;
    *i = i
        .checked_add(delta)
        .ok_or(Error::Invalid("DEX index overflow"))?;
    Ok(delta)
}

impl<'a> Dex<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        let dex = Self::at(bytes, 0, &mut Budget::new())?;
        check(
            dex.file_size == bytes.len(),
            "multiple DEX 041 headers, use parse_all",
        )?;
        Ok(dex)
    }
    pub fn parse_all(bytes: &'a [u8]) -> Result<Vec<Self>> {
        let mut base = 0;
        let mut budget = Budget::new();
        let mut out = vec![];
        loop {
            let dex = Self::at(bytes, base, &mut budget)?;
            base += dex.file_size;
            out.push(dex);
            if base == bytes.len() {
                return Ok(out);
            }
        }
    }
    fn at(b: &'a [u8], base: usize, budget: &mut Budget) -> Result<Self> {
        budget.charge(1, size_of::<Self>())?;
        size(b.len())?;
        let h = part(b, base, 112)?;
        check(
            &h[..4] == b"dex\n" && h[7] == 0 && h[4..7].iter().all(u8::is_ascii_digit),
            "invalid DEX magic",
        )?;
        let version = h[4..7].iter().fold(0, |n, c| n * 10 + u32::from(c - b'0'));
        check(
            (35..=41).contains(&version) && int(h, 40)? == 0x12345678,
            "unsupported DEX version or endianness",
        )?;
        let file_size = off(h, 32)?;
        let header = if version == 41 { 120 } else { 112 };
        check(
            off(h, 36)? == header && file_size >= header,
            "invalid DEX header size",
        )?;
        let file = part(b, base, file_size)?;
        if version == 41 {
            check(
                off(b, base + 112)? == b.len() && off(b, base + 116)? == base,
                "bad DEX container",
            )?;
        } else {
            check(
                base == 0
                    && file_size == b.len()
                    && off(h, 104)?.checked_add(off(h, 108)?) == Some(file_size)
                    && off(h, 108)? >= 112,
                "bad DEX data section",
            )?;
        }
        check(
            int(h, 8)? == adler2::adler32_slice(&file[12..])
                && h[12..32] == Sha1::digest(&file[32..])[..],
            "DEX checksum/signature mismatch",
        )?;
        let link = off(h, 48)?;
        let link_len = off(h, 44)?;
        check((link == 0) == (link_len == 0), "invalid DEX link section")?;
        part(b, link, link_len)?;
        let mp = off(h, 52)?;
        let mut map = vec![];
        let mut kinds = std::collections::BTreeSet::new();
        let mut end = base;
        let map_count = off(b, mp)?;
        check(map_count <= 65536, "oversized DEX map")?;
        part(b, mp + 4, 12 * map_count)?;
        budget.charge(map_count, size_of::<Section>())?;
        for i in 0..map_count {
            let p = mp + 4 + 12 * i;
            let s = Section {
                kind: word(b, p)?,
                count: off(b, p + 4)?,
                offset: off(b, p + 8)?,
            };
            check(
                word(b, p + 2)? == 0
                    && kinds.insert(s.kind)
                    && s.count > 0
                    && s.offset >= end
                    && s.offset < b.len(),
                "invalid DEX map order",
            )?;
            let width = match s.kind {
                0 => header,
                1 | 2 | 7 => 4,
                3 => 12,
                4 | 5 | 8 => 8,
                6 => 32,
                0x1000 => 4 + 12 * map_count,
                _ => 1,
            };
            check(
                s.count <= (b.len() - s.offset) / width,
                "DEX map extent out of bounds",
            )?;
            if matches!(s.kind, 2..=8) {
                check(s.count <= 65536, "oversized DEX ID table")?;
            }
            if matches!(s.kind, 0..=8 | 0x1000..=0x1003 | 0x2001 | 0x2006) {
                check(s.offset.is_multiple_of(4), "misaligned DEX section")?;
            }
            end = s.offset + width * s.count;
            map.push(s);
        }
        let sections = Sections::new(&map, b.len());
        let section = |kind| {
            map.iter()
                .find(|s| s.kind == kind)
                .map(|s| (s.count, s.offset))
                .unwrap_or_default()
        };
        check(
            section(0) == (1, base) && section(0x1000) == (1, mp) && mp.is_multiple_of(4),
            "bad DEX map header",
        )?;
        for k in 1..=6 {
            let p = 48 + k as usize * 8;
            check(
                section(k) == (off(h, p)?, off(h, p + 4)?),
                "DEX header/map disagreement",
            )?;
        }
        budget.charge(
            sections.count(1),
            size_of::<String>() + 2 * size_of::<usize>(),
        )?;
        budget.charge(sections.count(6), size_of::<Class>())?;
        budget.charge(sections.count(0x2001), size_of::<Code>())?;
        let mut strings = vec![];
        let mut ranges = Vec::new();
        for p in table(b, base + 56, 4)? {
            let offset = off(b, p)?;
            let (s, end) = mutf8(sections.at(b, 0x2002, offset)?, offset, budget)?;
            strings.push(s);
            ranges.push((offset, end));
        }
        ranges.sort_unstable();
        check(
            ranges.windows(2).all(|w| w[0].1 <= w[1].0),
            "overlapping DEX strings",
        )?;
        drop(ranges);
        let mut types = vec![];
        for p in table(b, base + 64, 4)? {
            let t = get(&strings, off(b, p)?)?;
            let element = t.trim_start_matches('[');
            let class = element.strip_prefix('L').and_then(|s| s.strip_suffix(';'));
            check(
                t.len() <= 65535
                    && t.len() - element.len() <= 255
                    && (matches!(element, "Z" | "B" | "C" | "S" | "I" | "J" | "F" | "D")
                        || t == "V"
                        || class.is_some_and(|s| {
                            s.split('/').all(|piece| {
                                !piece.is_empty()
                                    && !piece.contains(['.', '[', ';'])
                                    && !piece.contains(char::is_control)
                            })
                        })),
                "bad type descriptor",
            )?;
            types.push(budget.copy(t)?);
        }
        let ty = |p| get(&types, word(b, p)? as usize);
        let name = |p| -> Result<&str> {
            let value = get(&strings, off(b, p)?)?;
            check(
                !value.is_empty()
                    && value.len() <= 65535
                    && !value.contains(['.', '/', '[', ';'])
                    && !value.contains(char::is_control),
                "invalid DEX member name",
            )?;
            Ok(value)
        };
        let mut protos = vec![];
        for p in table(b, base + 72, 12)? {
            let ret = budget.copy(get(&types, off(b, p + 4)?)?)?;
            let params = type_list(b, off(b, p + 8)?, &types, &sections, budget)?;
            let shorty: String = std::iter::once(&ret)
                .chain(&params)
                .map(|s| match s.as_bytes()[0] {
                    b'[' => 'L',
                    c => c as char,
                })
                .collect();
            check(
                &shorty == get(&strings, off(b, p)?)? && params.iter().all(|s| s != "V"),
                "bad proto shorty",
            )?;
            let proto = Proto { ret, params };
            check(
                proto.words() <= 255
                    && proto.params.iter().map(String::len).sum::<usize>() + proto.ret.len()
                        <= 65533,
                "DEX prototype too large",
            )?;
            protos.push(proto);
        }
        let mut fields = vec![];
        for p in table(b, base + 80, 8)? {
            check(
                ty(p)?.starts_with('L') && ty(p + 2)? != "V",
                "invalid field type or owner",
            )?;
            fields.push(Field {
                class: budget.copy(ty(p)?)?,
                ty: budget.copy(ty(p + 2)?)?,
                name: budget.copy(name(p + 4)?)?,
            });
        }
        let mut methods = vec![];
        for p in table(b, base + 88, 8)? {
            let proto = word(b, p + 2)? as usize;
            get(&protos, proto)?;
            check(ty(p)?.starts_with(['L', '[']), "invalid method owner")?;
            methods.push(Method {
                class: budget.copy(ty(p)?)?,
                name: budget.copy(name(p + 4)?)?,
                proto,
            });
        }
        let (n, mut pos) = section(0x2001);
        let mut codes = BTreeMap::new();
        for _ in 0..n {
            pos = pos.next_multiple_of(4);
            let code = read_code(b, pos, &types, &sections, budget)?;
            let next = code.range.end;
            codes.insert(pos, code);
            pos = next;
        }
        let mut classes = vec![];
        let mut seen = std::collections::BTreeSet::new();
        let mut owners = std::collections::BTreeSet::new();
        let mut defined_fields = std::collections::BTreeSet::new();
        let mut annotation_reader = super::annotations::Reader::new(b, &sections, &types);
        for offset in table(b, base + 96, 32)? {
            let owner = off(b, offset)?;
            let descriptor = budget.copy(get(&types, owner)?)?;
            check(
                descriptor.starts_with('L') && owners.insert(owner),
                "bad or duplicate class definition",
            )?;
            let superclass = match int(b, offset + 8)? {
                u32::MAX => None,
                i => {
                    let t = get(&types, i as usize)?;
                    check(
                        t.starts_with('L') && i as usize != owner,
                        "invalid DEX superclass",
                    )?;
                    Some(budget.copy(t)?)
                }
            };
            let interfaces = type_list(b, off(b, offset + 12)?, &types, &sections, budget)?;
            check(
                interfaces
                    .iter()
                    .all(|t| t.starts_with('L') && t != &descriptor),
                "invalid DEX interface",
            )?;
            let source_file = match int(b, offset + 16)? {
                u32::MAX => None,
                i => Some(budget.copy(get(&strings, i as usize)?)?),
            };
            let annotations_off = off(b, offset + 20)?;
            let static_values_off = off(b, offset + 28)?;
            let start = off(b, offset + 24)?;
            let mut c = Class {
                descriptor,
                flags: int(b, offset + 4)?,
                superclass,
                interfaces,
                source_file,
                annotations_off,
                static_values_off,
                fields: vec![],
                methods: vec![],
                offset,
                data: 0..0,
                prefix: 0..0,
            };
            if start != 0 {
                let b = sections.at(b, 0x2000, start)?;
                let mut p = start;
                let counts = [
                    uleb(b, &mut p)?,
                    uleb(b, &mut p)?,
                    uleb(b, &mut p)?,
                    uleb(b, &mut p)?,
                ];
                check(
                    u64::from(counts[0]) + u64::from(counts[1]) <= fields.len() as u64
                        && u64::from(counts[2]) + u64::from(counts[3]) <= methods.len() as u64,
                    "class member count exceeds ID tables",
                )?;
                for (group, n) in counts[..2].iter().enumerate() {
                    let mut i = 0;
                    for j in 0..*n {
                        index(b, &mut p, &mut i, j == 0)?;
                        check(
                            get(&fields, i as usize)?.class == c.descriptor
                                && defined_fields.insert(i),
                            "wrong field owner",
                        )?;
                        let flags = uleb(b, &mut p)?;
                        check((flags & STATIC != 0) == (group == 0), "wrong field list")?;
                        c.fields.push(EncodedField {
                            idx: i as usize,
                            flags,
                            is_static: group == 0,
                        });
                    }
                }
                c.prefix = start..p;
                for (group, n) in counts[2..].iter().enumerate() {
                    let mut i = 0;
                    for j in 0..*n {
                        let delta = index(b, &mut p, &mut i, j == 0)?;
                        let idx = i as usize;
                        let method = get(&methods, idx)?;
                        check(
                            method.class == c.descriptor && seen.insert(idx),
                            "duplicate or misplaced method",
                        )?;
                        let flags = uleb(b, &mut p)?;
                        let code_off = uleb(b, &mut p)? as usize;
                        check(
                            (flags & (ABSTRACT | NATIVE) != 0) == (code_off == 0),
                            "method flags/code_off mismatch",
                        )?;
                        if code_off != 0 {
                            let code = codes
                                .get(&code_off)
                                .ok_or(Error::Invalid("unmapped code_item"))?;
                            check(
                                code.ins as usize
                                    == protos[method.proto].words()
                                        + usize::from(flags & STATIC == 0),
                                "incorrect incoming register count",
                            )?;
                        }
                        c.methods.push(EncodedMethod {
                            idx,
                            annotations: vec![],
                            flags,
                            code_off,
                            direct: group == 0,
                            delta,
                        });
                    }
                }
                c.data = start..p;
            }
            annotation_reader.attach(&mut c)?;
            classes.push(c);
        }
        let (n, start) = section(0x2000);
        let mut ranges: Vec<_> = classes
            .iter()
            .filter(|c| !c.data.is_empty())
            .map(|c| c.data.clone())
            .collect();
        ranges.sort_by_key(|r| r.start);
        check(
            n == ranges.len()
                && ranges.first().is_none_or(|r| r.start == start)
                && ranges.windows(2).all(|w| w[0].end == w[1].start),
            "inconsistent class_data section",
        )?;
        for w in map.windows(2) {
            let end = match w[0].kind {
                0x2001 => pos,
                0x2000 => ranges.last().map_or(0, |r| r.end),
                _ => continue,
            };
            check(end <= w[1].offset, "DEX sections overlap")?;
        }
        Ok(Self {
            bytes: b,
            base,
            file_size,
            version,
            strings,
            types,
            protos,
            fields,
            methods,
            classes,
            codes,
            map,
        })
    }
}
