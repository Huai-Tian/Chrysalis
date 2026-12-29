//! Method annotations are attached by method_id, independently of class_data order.
//! Validate nested encoded values without materializing them. Only exact markers affect policy.
use super::parser::{Class, Sections, uleb};
use crate::{Error, Result, bytes::*, check};
use std::collections::BTreeMap;

pub const NATIVE: &str = "Lorg/chrysalis/annotations/ChrysalisNative;";
pub const VMP: &str = "Lorg/chrysalis/annotations/ChrysalisVmp;";
pub const SKIP: &str = "Lorg/chrysalis/annotations/ChrysalisSkip;";

const MAX_DEPTH: usize = 48;

pub(super) struct Reader<'a> {
    bytes: &'a [u8],
    sections: &'a Sections,
    types: &'a [String],
    remaining: usize,
}
impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8], sections: &'a Sections, types: &'a [String]) -> Self {
        Self {
            bytes,
            sections,
            types,
            remaining: 8_000_000,
        }
    }

    fn step(&mut self) -> Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or(Error::Invalid("DEX annotation expansion limit"))?;
        Ok(())
    }

    fn value(&mut self, b: &[u8], p: &mut usize, depth: usize) -> Result<()> {
        self.step()?;
        check(depth < MAX_DEPTH, "DEX encoded value nesting limit")?;
        let tag = part(b, *p, 1)?[0];
        *p += 1;
        let arg = tag >> 5;
        let kind = tag & 31;
        let width = match kind {
            0 => 1,
            2 | 3 => 2,
            4 | 16 | 21..=27 => 4,
            6 | 17 => 8,
            28 if arg == 0 => {
                self.array(b, p, depth + 1, usize::MAX)?;
                return Ok(());
            }
            29 if arg == 0 => {
                self.annotation(b, p, depth + 1)?;
                return Ok(());
            }
            30 if arg == 0 => return Ok(()),
            31 if arg <= 1 => return Ok(()),
            _ => return Err(Error::Invalid("invalid DEX encoded value")),
        };
        check(arg < width, "invalid DEX encoded value width")?;
        let raw = part(b, *p, usize::from(arg) + 1)?;
        *p += raw.len();
        if let Some(&section) = kind
            .checked_sub(21)
            .and_then(|i| [3, 8, 1, 2, 4, 5, 4].get(i as usize))
        {
            let index = raw
                .iter()
                .rev()
                .fold(0usize, |value, &byte| value << 8 | usize::from(byte));
            check(
                index < self.sections.count(section),
                "bad encoded value index",
            )?;
        }
        Ok(())
    }

    fn array(&mut self, b: &[u8], p: &mut usize, depth: usize, limit: usize) -> Result<()> {
        let count = uleb(b, p)? as usize;
        check(
            count <= limit && count <= b.len() - *p,
            "invalid encoded array size",
        )?;
        for _ in 0..count {
            self.value(b, p, depth)?;
        }
        Ok(())
    }

    fn annotation(&mut self, b: &[u8], p: &mut usize, depth: usize) -> Result<(usize, usize)> {
        let ty = uleb(b, p)? as usize;
        check(
            self.types.get(ty).is_some_and(|name| name.starts_with('L')),
            "invalid annotation descriptor",
        )?;
        let count = uleb(b, p)? as usize;
        check(count <= (b.len() - *p) / 2, "truncated annotation elements")?;
        let mut last = None;
        for _ in 0..count {
            let name = uleb(b, p)? as usize;
            check(
                name < self.sections.count(1) && last.is_none_or(|prev| prev < name),
                "invalid annotation element name",
            )?;
            last = Some(name);
            self.value(b, p, depth)?;
        }
        Ok((ty, count))
    }

    fn set(&mut self, pos: usize) -> Result<Vec<String>> {
        let b = self.sections.at(self.bytes, 0x1003, pos)?;
        check(pos.is_multiple_of(4), "bad annotation set offset")?;
        let n = off(b, pos)?;
        check(n <= self.types.len(), "oversize annotation set")?;
        let mut markers = vec![];
        let mut last = None;
        for row in part(b, pos + 4, n * 4)?.as_chunks::<4>().0 {
            self.step()?;
            let item = off(row, 0)?;
            let data = self.sections.at(self.bytes, 0x2004, item)?;
            check(data[item] <= 2, "bad annotation visibility")?;
            let (ty, count) = self.annotation(data, &mut (item + 1), 0)?;
            check(
                last.is_none_or(|prev| prev < ty),
                "invalid annotation order",
            )?;
            let name = &self.types[ty];
            if matches!(name.as_str(), NATIVE | VMP | SKIP) {
                check(count == 0, "unexpected elements on Chrysalis marker")?;
                markers.push(name.clone());
            }
            last = Some(ty);
        }
        Ok(markers)
    }

    fn parameters(&mut self, pos: usize) -> Result<()> {
        let b = self.sections.at(self.bytes, 0x1002, pos)?;
        let count = off(b, pos)?;
        check(
            pos.is_multiple_of(4) && count <= 255,
            "invalid parameter annotations",
        )?;
        for row in part(b, pos + 4, 4 * count)?.as_chunks::<4>().0 {
            self.step()?;
            let set = off(row, 0)?;
            if set != 0 {
                self.set(set)?;
            }
        }
        Ok(())
    }

    pub fn attach(&mut self, class: &mut Class) -> Result<()> {
        let mut start = class.static_values_off;
        if start != 0 {
            let b = self.sections.at(self.bytes, 0x2005, start)?;
            self.array(
                b,
                &mut start,
                0,
                class.fields.iter().filter(|f| f.is_static).count(),
            )?;
        }
        let dir = class.annotations_off;
        if dir == 0 {
            return Ok(());
        }
        let b = self.sections.at(self.bytes, 0x2006, dir)?;
        check(dir.is_multiple_of(4), "misaligned annotations directory")?;
        let header = part(b, dir, 16)?;
        let own = off(header, 0)?;
        if own != 0 {
            self.set(own)?;
        }
        let counts = [off(header, 4)?, off(header, 8)?, off(header, 12)?];
        check(
            counts[0] <= class.fields.len()
                && counts[1] <= class.methods.len()
                && counts[2] <= class.methods.len(),
            "too many annotated members",
        )?;
        let mut p = dir + 16;
        let fields: std::collections::BTreeSet<_> = class.fields.iter().map(|f| f.idx).collect();
        let methods: BTreeMap<_, _> = class
            .methods
            .iter()
            .enumerate()
            .map(|(i, m)| (m.idx, i))
            .collect();
        for (kind, count) in counts.into_iter().enumerate() {
            let mut last = None;
            for row in part(b, p, 8 * count)?.as_chunks::<8>().0 {
                let id = off(row, 0)?;
                check(
                    last.is_none_or(|prev| prev < id),
                    "unsorted annotation directory",
                )?;
                last = Some(id);
                let pos = off(row, 4)?;
                if kind == 0 {
                    check(fields.contains(&id), "annotation field is outside class")?;
                    self.set(pos)?;
                } else {
                    let &i = methods
                        .get(&id)
                        .ok_or(Error::Invalid("annotation method is outside class"))?;
                    if kind == 1 {
                        class.methods[i].annotations = self.set(pos)?;
                    } else {
                        self.parameters(pos)?;
                    }
                }
            }
            p += 8 * count;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(bytes: &[u8], offset: usize, types: &[String]) -> Result<Vec<String>> {
        use super::super::parser::Section;
        let map = [
            Section {
                kind: 0x1003,
                offset: 4,
                count: 1,
            },
            Section {
                kind: 0x2004,
                offset: 20,
                count: 3,
            },
        ];
        let sections = Sections::new(&map, bytes.len());
        Reader::new(bytes, &sections, types).set(offset)
    }

    #[test]
    fn nested_values_stop_at_their_section_and_recursion_limit() {
        let types = ["Ldemo/A;".to_owned()];
        let mut bytes = vec![0; 20];
        patch(&mut bytes, 4, 1);
        patch(&mut bytes, 8, 20);
        bytes.extend([1, 0, 1, 0]);
        let mut arrays = [28, 1].repeat(MAX_DEPTH);
        arrays.push(30);
        let sections = Sections::new(&[], 0);
        for data in [&[0x1c, 1][..], &[0x24, 1], &[0x17, 0], &arrays, &[0xfe]] {
            assert!(
                Reader::new(&bytes, &sections, &types)
                    .value(data, &mut 0, 0)
                    .is_err()
            );
        }
        assert!(
            Reader::new(&bytes, &sections, &types)
                .value(&[0x1c, 2, 0x1e, 0x3f], &mut 0, 0)
                .is_ok()
        );
    }

    #[test]
    fn only_exact_markers_select_methods() -> Result<()> {
        let types = [
            NATIVE.to_owned(),
            "Lother/ChrysalisSkip;".to_owned(),
            VMP.to_owned(),
        ];
        let mut bytes = vec![0; 20];
        for (i, v) in [3, 20, 23, 26].into_iter().enumerate() {
            patch(&mut bytes, 4 + 4 * i, v);
        }
        bytes.extend([0, 0, 0, 1, 1, 0, 1, 2, 0]);
        assert_eq!(set(&bytes, 4, &types)?, [NATIVE, VMP]);
        for n in 0..bytes.len() {
            assert!(set(&bytes[..n], 4, &types).is_err());
        }
        for (index, value) in [(20, 3), (21, 3), (22, 1), (24, 0), (27, 1), (8, 0)] {
            let mut invalid = bytes.clone();
            invalid[index] = value;
            assert!(set(&invalid, 4, &types).is_err());
        }
        assert!(set(&bytes, 5, &types).is_err());
        Ok(())
    }
}
