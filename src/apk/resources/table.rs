//! Checked views of ResTable, ResTable_package and ResTable_type chunks.
use super::pool::Pool;
use crate::{Error, Result, bytes::*, check};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Chunk<'a> {
    pub kind: u16,
    pub header: usize,
    pub pos: usize,
    pub data: &'a [u8],
}

impl<'a> Chunk<'a> {
    pub(super) fn read(b: &'a [u8], pos: usize) -> Result<Self> {
        let kind = word(b, 0)?;
        let header = word(b, 2)? as usize;
        let len = off(b, 4)?;
        check(
            header >= 8 && header.is_multiple_of(4) && len >= header && len.is_multiple_of(4),
            "invalid resources.arsc chunk",
        )?;
        Ok(Self {
            kind,
            header,
            pos,
            data: part(b, 0, len)?,
        })
    }
    fn children(&self) -> Result<Vec<Self>> {
        let mut chunks = vec![];
        let mut p = self.header;
        while p < self.data.len() {
            let child = Self::read(&self.data[p..], self.pos + p)?;
            p += child.data.len();
            check(chunks.len() < 1_000_000, "too many resource chunks")?;
            chunks.push(child);
        }
        Ok(chunks)
    }
}

// String offsets and resource entries may alias. Bound cumulative work across
// the global pool and every package, including configurations with empty bags.
pub(super) struct Budget {
    bytes: usize,
    values: usize,
}

impl Budget {
    pub(super) fn new() -> Self {
        Self {
            bytes: 512 * 1024 * 1024,
            values: 8_000_000,
        }
    }

    pub(super) fn charge(&mut self, bytes: usize) -> Result<()> {
        self.bytes = self
            .bytes
            .checked_sub(bytes)
            .ok_or(Error::Invalid("resource table expansion limit exceeded"))?;
        Ok(())
    }
}

pub(super) struct Table {
    pub global: Pool,
    pub packages: Vec<Package>,
    pub literals: BTreeSet<usize>,
}
pub(super) struct Package {
    pub name: String,
    pub types: Pool,
    pub keys: Pool,
    pub entries: BTreeMap<u32, Resource>,
    pub protected: bool,
}

pub(super) struct Resource {
    pub kind: usize,
    pub key: usize,
    pub public: bool,
    pub paths: BTreeSet<usize>,
}

// A literal string such as "res/layout/a.xml" must never be inferred to be a file
// solely by its spelling. Only these simple resource types carry file references.
fn file_kind(name: &str) -> bool {
    matches!(
        name,
        "anim"
            | "animator"
            | "color"
            | "drawable"
            | "font"
            | "interpolator"
            | "layout"
            | "menu"
            | "mipmap"
            | "navigation"
            | "raw"
            | "transition"
            | "xml"
    )
}

impl Table {
    pub fn parse(b: &[u8]) -> Result<Self> {
        let root = Chunk::read(b, 0)?;
        check(
            root.kind == 2 && root.header >= 12 && root.data.len() == b.len(),
            "invalid resources.arsc header",
        )?;
        let mut children = root.children()?.into_iter();
        let mut budget = Budget::new();
        let global = Pool::parse(
            &children
                .next()
                .ok_or(Error::Invalid("missing resource value pool"))?,
            &mut budget,
        )?;
        let mut packages = vec![];
        let mut literals = BTreeSet::new();
        for c in children {
            check(
                c.kind == 0x200 && packages.len() < 256,
                "invalid resource package chunk",
            )?;
            packages.push(Package::parse(c, &global, &mut literals, &mut budget)?);
        }
        check(
            packages.len() == off(b, 8)?,
            "resource package count mismatch",
        )?;
        Ok(Self {
            global,
            packages,
            literals,
        })
    }
}

fn type_id(c: &Chunk<'_>, base: usize) -> Result<usize> {
    check(c.header >= 16, "short resource type header")?;
    let id = c.data[8] as usize;
    check(id != 0 && id + base <= 255, "invalid resource type ID")?;
    Ok(id)
}

impl Package {
    fn parse(
        c: Chunk<'_>,
        global: &Pool,
        literals: &mut BTreeSet<usize>,
        budget: &mut Budget,
    ) -> Result<Self> {
        let b = c.data;
        check(
            c.header == 284 || c.header >= 288,
            "short resource package header",
        )?;
        let id = int(b, 8)?;
        let name = String::from_utf16(
            &b[12..268]
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_le_bytes)
                .take_while(|n| *n != 0)
                .collect::<Vec<_>>(),
        )
        .map_err(|_| Error::Invalid("invalid resource package name"))?;
        let base = if c.header >= 288 { off(b, 284)? } else { 0 };
        check(
            id <= 255 && base < 255 && !name.contains(char::is_control),
            "invalid resource package",
        )?;
        let children = c.children()?;
        let mut pool = |p| -> Result<Pool> {
            let pos = off(b, p)?;
            let chunk = children
                .iter()
                .find(|ch| ch.pos - c.pos == pos)
                .ok_or(Error::Invalid("missing package string pool"))?;
            Pool::parse(chunk, budget)
        };
        let types = pool(268)?;
        let keys = pool(276)?;
        check(
            int(b, 268)? != int(b, 276)?,
            "overlapping resource type and key pools",
        )?;
        let mut specs = BTreeMap::new();
        let mut protected = id != 0x7f || base != 0;
        for child in &children {
            match child.kind {
                1 => check(
                    [off(b, 268)?, off(b, 276)?].contains(&(child.pos - c.pos)),
                    "unexpected resource package pool",
                )?,
                0x201 => {}
                0x202 => {
                    let t = type_id(child, base)?;
                    types.get(t - 1)?;
                    let count = off(child.data, 12)?;
                    check(
                        count <= 65536 && child.header + 4 * count <= child.data.len(),
                        "invalid resource type spec",
                    )?;
                    check(
                        specs
                            .insert(t, &child.data[child.header..child.header + 4 * count])
                            .is_none(),
                        "duplicate resource type spec",
                    )?;
                }
                // Shared libraries, overlay contracts and staged aliases are externally visible.
                0x203 => {
                    check(
                        child.header >= 12
                            && off(child.data, 8)? <= (child.data.len() - child.header) / 260,
                        "invalid resource library chunk",
                    )?;
                    protected = true;
                }
                0x204 => {
                    check(child.header >= 1032, "invalid resource overlay header")?;
                    for policy in child.children()? {
                        check(
                            policy.kind == 0x205
                                && policy.header >= 16
                                && off(policy.data, 12)? <= (policy.data.len() - policy.header) / 4,
                            "invalid resource overlay policy",
                        )?;
                    }
                    protected = true;
                }
                0x206 => {
                    check(
                        child.header >= 12
                            && off(child.data, 8)? <= (child.data.len() - child.header) / 8,
                        "invalid staged resource aliases",
                    )?;
                    protected = true;
                }
                _ => return Err(Error::Invalid("unknown resource package chunk")),
            }
        }
        let mut entries = BTreeMap::new();
        for child in children.iter().filter(|ch| ch.kind == 0x201) {
            let t = type_id(child, base)?;
            let kind = types.get(t - 1)?;
            let spec = specs
                .get(&t)
                .ok_or(Error::Invalid("missing resource type spec"))?;
            let prefix = (id << 24) | (((t + base) as u32) << 16);
            for (idx, offset, limit) in offsets(child, spec.len() / 4)? {
                let raw = &child.data[offset..limit];
                let flags = word(raw, 2)?;
                let compact = flags & 8 != 0;
                let complex = flags & 1 != 0;
                check(
                    !(complex && compact) && flags & 0xf0 == 0 && (compact || flags < 256),
                    "invalid resource entry flags",
                )?;
                let key = if compact {
                    word(raw, 0)? as usize
                } else {
                    off(raw, 4)?
                };
                let key_name = keys.get(key)?;
                check(
                    key_name.len() <= 4096
                        && kind.len() <= 256
                        && !key_name.contains(char::is_control)
                        && !kind.contains(char::is_control),
                    "invalid resource name",
                )?;
                budget.charge(size_of::<Resource>() + key_name.len() + kind.len())?;
                let entry = entries
                    .entry(prefix | idx as u32)
                    .or_insert_with(|| Resource {
                        kind: t - 1,
                        key,
                        public: false,
                        paths: BTreeSet::new(),
                    });
                check(
                    entry.key == key,
                    "inconsistent resource keys across configurations",
                )?;
                entry.public |= flags & 6 != 0 || int(spec, idx * 4)? & 0x60000000 != 0;
                let mut value = |ty: u8, data: usize| -> Result<()> {
                    // Many offsets can alias one large bag. Bound work across configurations.
                    budget.values = budget
                        .values
                        .checked_sub(1)
                        .ok_or(Error::Invalid("too many resource values"))?;
                    check(
                        matches!(ty,0..=8|0x10..=0x1f),
                        "invalid resource value type",
                    )?;
                    if ty == 3 {
                        let text = global.get(data)?;
                        if !complex && file_kind(kind) {
                            check(
                                !text.is_empty()
                                    && text.len() <= 4096
                                    && !text.ends_with('/')
                                    && !text.contains(char::is_control),
                                "invalid resource file path",
                            )?;
                            budget.charge(text.len() + size_of::<usize>())?;
                            entry.paths.insert(data);
                        } else {
                            literals.insert(data);
                        }
                    }
                    Ok(())
                };
                if compact {
                    value((flags >> 8) as u8, off(raw, 4)?)?;
                } else {
                    let size = word(raw, 0)? as usize;
                    check(
                        size.is_multiple_of(4) && size >= if complex { 16 } else { 8 },
                        "invalid resource entry size",
                    )?;
                    let (count, stride) = if complex { (off(raw, 12)?, 12) } else { (1, 8) };
                    check(
                        size <= raw.len() && count <= (raw.len() - size) / stride,
                        "truncated resource values",
                    )?;
                    for item in raw[size..size + count * stride].chunks_exact(stride) {
                        let v = &item[stride - 8..];
                        check(word(v, 0)? == 8 && v[2] == 0, "invalid resource value")?;
                        value(v[3], off(v, 4)?)?;
                    }
                }
            }
        }
        Ok(Self {
            name,
            types,
            keys,
            entries,
            protected,
        })
    }
}

/// Bound each entry by the next distinct offset. The index array can be sparse,
/// dense with halfword offsets, or dense with byte offsets. Offsets may alias.
fn offsets(c: &Chunk<'_>, spec_count: usize) -> Result<Vec<(usize, usize, usize)>> {
    let b = c.data;
    let flags = b[9];
    let count = off(b, 12)?;
    let start = off(b, 16)?;
    let width = if flags == 2 { 2 } else { 4 };
    check(
        c.header >= 24
            && (4..=c.header - 20).contains(&off(b, 20)?)
            && flags <= 2
            && count <= spec_count
            && c.header + count * width <= start
            && start <= b.len()
            && start.is_multiple_of(4),
        "invalid resource configuration or entry offsets",
    )?;
    let mut items = vec![];
    let mut previous = None;
    for i in 0..count {
        let p = c.header + i * width;
        let (idx, offset) = match flags {
            1 => {
                let idx = word(b, p)? as usize;
                check(
                    idx < spec_count && previous.is_none_or(|old| idx > old),
                    "invalid sparse resource index",
                )?;
                previous = Some(idx);
                (idx, 4 * word(b, p + 2)? as usize)
            }
            2 => {
                let v = word(b, p)?;
                if v == u16::MAX {
                    continue;
                }
                (i, 4 * v as usize)
            }
            _ => {
                let v = int(b, p)?;
                if v == u32::MAX {
                    continue;
                }
                (i, v as usize)
            }
        };
        check(
            offset.is_multiple_of(4) && offset < b.len() - start,
            "invalid resource entry offset",
        )?;
        items.push((idx, start + offset, b.len()));
    }
    items.sort_unstable_by_key(|item| item.1);
    let mut next = b.len();
    let mut limit = next;
    for (_, pos, end) in items.iter_mut().rev() {
        if *pos != next {
            limit = next;
            next = *pos;
        }
        *end = limit;
    }
    Ok(items)
}

#[test]
fn aliased_strings_across_pools_share_the_table_budget() -> Result<()> {
    // Two UTF-8 slots point to a single "a". Sharing is legal, but the
    // decompressed characters must count for every slot in every pool.
    let data: Vec<_> = [0x001c0001u32, 40, 2, 0, 256, 36, 0, 0, 0, 0x00610101]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let chunk = Chunk::read(&data, 0)?;
    let mut budget = Budget::new();
    let start = budget.bytes;
    let pool = Pool::parse(&chunk, &mut budget)?;
    assert!(pool.locked(0) && pool.locked(1));
    let used = start - budget.bytes;
    budget.bytes = 2 * used - 1;
    Pool::parse(&chunk, &mut budget)?;
    assert!(matches!(
        Pool::parse(&chunk, &mut budget),
        Err(Error::Invalid("resource table expansion limit exceeded"))
    ));
    Ok(())
}
