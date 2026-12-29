//! In-place string pool edits. Keeping all offsets stable also keeps style spans,
//! compact keys, type IDs and package-relative offsets valid.
use super::table::{Budget, Chunk};
use crate::{Error, Result, apk::axml::length, bytes::*, check};
use std::ops::Range;

struct Slot {
    range: Range<usize>,
    locked: bool,
    text: String,
}

pub(super) struct Pool {
    flags_at: usize,
    utf8: bool,
    slots: Vec<Slot>,
}

impl Pool {
    pub fn manifest(chunk: &Chunk<'_>) -> Result<Vec<String>> {
        let pool = Self::parse_limited(chunk, 16 * 1024 * 1024, &mut Budget::new())?;
        Ok(pool.slots.into_iter().map(|s| s.text).collect())
    }

    pub fn parse(chunk: &Chunk<'_>, budget: &mut Budget) -> Result<Self> {
        Self::parse_limited(chunk, 32 * 1024 * 1024, budget)
    }

    fn parse_limited(chunk: &Chunk<'_>, units_limit: usize, budget: &mut Budget) -> Result<Self> {
        let b = chunk.data;
        let n = off(b, 8)?;
        let styles = off(b, 12)?;
        let flags = int(b, 16)?;
        let utf8 = flags & 0x100 != 0;
        let start = off(b, 20)?;
        let style_pos = off(b, 24)?;
        let end = if style_pos != 0 { style_pos } else { b.len() };
        check(
            chunk.kind == 1
                && chunk.header >= 28
                && flags & !0x101 == 0
                && n <= 1_000_000
                && styles <= n
                && (styles == 0) == (style_pos == 0)
                && chunk.header + (n + styles) * 4 <= start
                && start <= end
                && end <= b.len()
                && start.is_multiple_of(4)
                && end.is_multiple_of(4),
            "invalid resources.arsc string pool",
        )?;
        let strings = &b[..end];
        budget.charge(n * (size_of::<Slot>() + size_of::<usize>()))?;
        let mut slots = Vec::with_capacity(n);
        let mut total = 0;
        for i in 0..n {
            let offset = off(b, chunk.header + 4 * i)?;
            check(offset < end - start, "resource string offset out of bounds")?;
            let pos = start + offset;
            check(
                utf8 || pos.is_multiple_of(2),
                "misaligned resource UTF-16 string",
            )?;
            let mut p = pos;
            let units = length(strings, &mut p, utf8)?;
            total += units;
            check(total <= units_limit, "resource string pool too large")?;
            // A UTF-16 code unit expands to at most three UTF-8 bytes.
            budget.charge(units * 3)?;
            let text = if utf8 {
                let bytes = length(strings, &mut p, true)?;
                let raw = part(strings, p, bytes)?;
                p += bytes;
                check(part(strings, p, 1)? == [0], "unterminated resource UTF-8")?;
                p += 1;
                match std::str::from_utf8(raw) {
                    Ok(s) => s.to_owned(),
                    Err(_) => {
                        let (s, used) = decode_mutf8(raw, 0, units)?;
                        check(used == bytes, "invalid resource MUTF-8 length")?;
                        s
                    }
                }
            } else {
                let raw = part(strings, p, units * 2)?;
                p += units * 2;
                check(word(strings, p)? == 0, "unterminated resource UTF-16")?;
                p += 2;
                String::from_utf16(
                    &raw.as_chunks::<2>()
                        .0
                        .iter()
                        .copied()
                        .map(u16::from_le_bytes)
                        .collect::<Vec<_>>(),
                )
                .map_err(|_| Error::Invalid("invalid resource UTF-16"))?
            };
            check(
                text.encode_utf16().count() == units,
                "resource string length mismatch",
            )?;
            slots.push(Slot {
                range: chunk.pos + pos..chunk.pos + p,
                locked: false,
                text,
            });
        }
        // Two indexes can share a string. Never modify one through the other.
        let mut order = (0..n).collect::<Vec<_>>();
        order.sort_unstable_by_key(|&i| slots[i].range.start);
        for pair in order.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            if slots[a].range.end > slots[b].range.start {
                check(
                    slots[a].range == slots[b].range,
                    "overlapping resource strings",
                )?;
                slots[a].locked = true;
                slots[b].locked = true;
            }
        }
        let mut spans = 0;
        for i in 0..styles {
            let offset = int(b, chunk.header + 4 * (n + i))?;
            if offset == u32::MAX {
                continue;
            }
            check(
                offset.is_multiple_of(4) && (offset as usize) < b.len() - style_pos,
                "invalid resource style offset",
            )?;
            let mut p = style_pos + offset as usize;
            slots[i].locked = true;
            let len = slots[i].text.encode_utf16().count();
            while int(b, p)? != u32::MAX {
                let name = off(b, p)?;
                let first = off(b, p + 4)?;
                let last = off(b, p + 8)?;
                spans += 1;
                budget.charge(12)?;
                check(
                    spans <= 1_000_000 && name < n && first <= last && last < len,
                    "invalid resource style span",
                )?;
                slots[name].locked = true;
                p += 12;
            }
        }
        if styles > 0 {
            check(
                b.len() - end >= 12 && b.ends_with(&[255; 12]),
                "unterminated resource styles",
            )?;
        }
        Ok(Self {
            flags_at: chunk.pos + 16,
            utf8,
            slots,
        })
    }
    pub fn get(&self, i: usize) -> Result<&str> {
        self.slots
            .get(i)
            .map(|slot| slot.text.as_str())
            .ok_or(Error::Invalid("invalid resource string index"))
    }
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.slots.iter().map(|slot| slot.text.as_str())
    }
    pub fn locked(&self, i: usize) -> bool {
        self.slots[i].locked
    }

    /// Replacements are short ASCII names. Refuse to grow into adjacent strings.
    pub fn fits(&self, i: usize, s: &str) -> bool {
        let size = if self.utf8 {
            s.len() + 3
        } else {
            2 * s.len() + 4
        };
        !self.locked(i) && s.is_ascii() && s.len() < 128 && size <= self.slots[i].range.len()
    }
    pub fn write(&self, b: &mut [u8], i: usize, s: &str) -> Result<()> {
        check(self.fits(i, s), "replacement exceeds resource string slot")?;
        let flags = int(b, self.flags_at)?;
        patch(b, self.flags_at, flags & !1); // new names may change sort order
        let out = &mut b[self.slots[i].range.clone()];
        out.fill(0);
        if self.utf8 {
            out[..2].fill(s.len() as u8);
            out[2..2 + s.len()].copy_from_slice(s.as_bytes());
        } else {
            out[0] = s.len() as u8;
            for (dest, byte) in out[2..].as_chunks_mut::<2>().0.iter_mut().zip(s.bytes()) {
                dest[0] = byte;
            }
        }
        Ok(())
    }
}
