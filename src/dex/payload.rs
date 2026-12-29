use super::disasm::target;
use crate::{Error, Result, check};

pub(super) struct Payload<'a> {
    words: &'a [u16],
    count: usize,
    width: usize,
}
fn pair(b: &[u16], p: usize) -> i32 {
    i32::from(b[p]) | (i32::from(b[p + 1]) << 16)
}
impl<'a> Payload<'a> {
    pub fn at(code: &'a [u16], p: usize, ident: u16) -> Result<Self> {
        let b = code
            .get(p..)
            .ok_or(Error::Invalid("payload out of bounds"))?;
        check(
            p.is_multiple_of(2) && b.len() >= 2 && b[0] == ident,
            "invalid payload kind or alignment",
        )?;
        let n = b[1] as usize;
        let (count, width, len) = match ident {
            0x100 => (n, 0, 4 + 2 * n),
            0x200 => (n, 0, 2 + 4 * n),
            0x300 => {
                check(
                    b.len() >= 4 && matches!(n, 1 | 2 | 4 | 8),
                    "bad array data width",
                )?;
                let count = pair(b, 2) as u32 as usize;
                check(
                    count <= (b.len() - 4).saturating_mul(2) / n,
                    "oversize array payload",
                )?;
                (count, n, 4 + (count * n).div_ceil(2))
            }
            _ => return Err(Error::Invalid("unknown payload")),
        };
        let words = b.get(..len).ok_or(Error::Invalid("truncated payload"))?;
        Ok(Self {
            words,
            count,
            width,
        })
    }
    pub fn len(&self) -> usize {
        self.words.len()
    }
    pub fn data(&self) -> (usize, Vec<u8>) {
        (
            self.width,
            self.words[4..]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .take(self.width * self.count)
                .collect(),
        )
    }
    pub fn cases(&self, pc: usize) -> Result<Vec<(i32, usize)>> {
        let packed = self.words[0] == 0x100;
        let start = if packed { 4 } else { 2 + 2 * self.count };
        let mut cases = Vec::new();
        let mut previous = None;
        for i in 0..self.count {
            let key = if packed {
                pair(self.words, 2)
                    .checked_add(i as i32)
                    .ok_or(Error::Invalid("packed key overflow"))?
            } else {
                pair(self.words, 2 + 2 * i)
            };
            check(previous.is_none_or(|k| k < key), "unsorted switch keys")?;
            previous = Some(key);
            cases.push((key, target(pc, pair(self.words, start + 2 * i))?));
        }
        Ok(cases)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keys_and_targets_are_signed_and_switch_relative() -> Result<()> {
        let packed = [0x100, 2, 0xffff, 0xffff, 0xfffd, 0xffff, 6, 0];
        assert_eq!(
            Payload::at(&packed, 0, 0x100)?.cases(5)?,
            [(-1, 2), (0, 11)]
        );
        let sparse = [0x200, 2, 0, 0x8000, 0xffff, 0x7fff, 0, 0, 3, 0];
        assert_eq!(
            Payload::at(&sparse, 0, 0x200)?.cases(7)?,
            [(i32::MIN, 7), (i32::MAX, 10)]
        );
        let bytes = [0x300, 1, 3, 0, 0x3210, 0xff54];
        assert_eq!(
            Payload::at(&bytes, 0, 0x300)?.data(),
            (1, vec![0x10, 0x32, 0x54])
        );
        Ok(())
    }
    #[test]
    fn reject_malformed_payloads() -> Result<()> {
        let unsorted = [0x200, 2, 50, 0, 2, 0, 1, 0, 1, 0];
        assert!(Payload::at(&unsorted, 0, 0x200)?.cases(2).is_err());
        let overflow = [0x100, 2, 0xffff, 0x7fff, 2, 0, 3, 0];
        assert!(Payload::at(&overflow, 0, 0x100)?.cases(0).is_err());
        assert!(Payload::at(&[0, 0x100, 0, 0, 0], 1, 0x100).is_err());
        assert!(Payload::at(&[0x200, 0xffff], 0, 0x200).is_err());
        assert!(Payload::at(&[0x300, 3, 0, 0], 0, 0x300).is_err());
        assert!(Payload::at(&[0x300, 8, 2, 0, 1], 0, 0x300).is_err());
        Ok(())
    }
}
