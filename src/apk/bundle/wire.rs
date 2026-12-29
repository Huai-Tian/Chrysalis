//! Bounded protobuf wire reader for AAPT2 and bundletool messages.
//! Retain each field's original bytes so an edit never drops unknown metadata.
use crate::{Error, Result, check};

const INVALID: Error = Error::Invalid("malformed bundle protobuf");

fn read_varint(data: &mut &[u8]) -> Result<u64> {
    let mut n = 0;
    for shift in (0..64).step_by(7) {
        let (&b, rest) = data.split_first().ok_or(INVALID)?;
        *data = rest;
        if shift == 63 && b > 1 {
            return Err(INVALID);
        }
        n |= u64::from(b & 127) << shift;
        if b < 128 {
            return Ok(n);
        }
    }
    Err(INVALID)
}

fn take<'a>(data: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (value, rest) = data.split_at_checked(len).ok_or(INVALID)?;
    *data = rest;
    Ok(value)
}

pub(super) struct Field<'a> {
    pub id: u32,
    pub raw: &'a [u8],
    payload: &'a [u8],
    kind: u8,
}
impl<'a> Field<'a> {
    pub fn data(&self) -> Result<&'a [u8]> {
        check(self.kind == 2, "expected length-delimited protobuf field")?;
        Ok(self.payload)
    }
}

pub(super) struct Message<'a>(pub Vec<Field<'a>>);
impl<'a> Message<'a> {
    pub fn parse(mut input: &'a [u8]) -> Result<Self> {
        let mut fields = Vec::new();
        while !input.is_empty() {
            check(fields.len() < 131072, "too many protobuf fields")?;
            let before = input;
            let tag = u32::try_from(read_varint(&mut input)?).map_err(|_| INVALID)?;
            let id = tag >> 3;
            let kind = (tag & 7) as u8;
            if id == 0 {
                return Err(INVALID);
            }
            let payload = match kind {
                0 => {
                    let start = input;
                    read_varint(&mut input)?;
                    &start[..start.len() - input.len()]
                }
                1 => take(&mut input, 8)?,
                2 => {
                    let n = usize::try_from(read_varint(&mut input)?).map_err(|_| INVALID)?;
                    take(&mut input, n)?
                }
                5 => take(&mut input, 4)?,
                _ => return Err(INVALID),
            };
            fields.push(Field {
                id,
                raw: &before[..before.len() - input.len()],
                payload,
                kind,
            });
        }
        Ok(Self(fields))
    }

    pub fn all(&self, id: u32) -> impl Iterator<Item = &Field<'a>> {
        self.0.iter().filter(move |f| f.id == id)
    }

    fn single(&self, id: u32) -> Result<Option<&Field<'a>>> {
        let mut found = self.all(id);
        let value = found.next();
        check(found.next().is_none(), "duplicate singular protobuf field")?;
        Ok(value)
    }

    pub fn get(&self, id: u32) -> Result<Option<&'a [u8]>> {
        self.single(id)?.map(Field::data).transpose()
    }

    pub fn required(&self, id: u32) -> Result<&'a [u8]> {
        self.get(id)?
            .ok_or(Error::Invalid("missing required bundle protobuf field"))
    }

    pub fn text(&self, id: u32) -> Result<&'a str> {
        std::str::from_utf8(self.get(id)?.unwrap_or_default())
            .map_err(|_| Error::Invalid("non-UTF-8 protobuf string"))
    }

    pub fn uint(&self, id: u32) -> Result<Option<u64>> {
        self.single(id)?
            .map(|f| {
                check(f.kind == 0, "expected protobuf varint")?;
                let mut bytes = f.payload;
                read_varint(&mut bytes)
            })
            .transpose()
    }

    pub fn replace(&self, id: u32, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for field in &self.0 {
            if field.id == id {
                out.extend(bytes(id, value));
            } else {
                out.extend(field.raw);
            }
        }
        out
    }
}

fn varint(mut n: u64) -> Vec<u8> {
    let mut out = vec![];
    while n > 127 {
        out.push(n as u8 | 128);
        n >>= 7;
    }
    out.push(n as u8);
    out
}

pub(super) fn bytes(id: u32, value: impl AsRef<[u8]>) -> Vec<u8> {
    let value = value.as_ref();
    let mut out = varint(u64::from(id) << 3 | 2);
    out.extend(varint(value.len() as u64));
    out.extend(value);
    out
}

pub(super) fn number(id: u32, value: u64) -> Vec<u8> {
    let mut out = varint(u64::from(id) << 3);
    out.extend(varint(value));
    out
}

#[test]
fn reject_bad_wire_data_and_preserve_unknown_fields() -> Result<()> {
    for input in [
        &[0, 0][..],
        &[10, 4, 0],
        &[8, 128],
        &[8, 255, 255, 255, 255, 255, 255, 255, 255, 255, 2],
        &[13, 0, 0],
        &[11],
        &[255; 20],
    ] {
        assert!(Message::parse(input).is_err());
    }
    let data = [
        number(1, u64::MAX),
        bytes(2, "x"),
        bytes(3, "a"),
        bytes(3, "b"),
    ]
    .concat();
    let msg = Message::parse(&data)?;
    assert_eq!(msg.uint(1)?, Some(u64::MAX));
    assert!(msg.get(3).is_err());
    assert!(msg.get(1).is_err());
    assert_eq!(
        msg.replace(2, b"y"),
        [
            number(1, u64::MAX),
            bytes(2, "y"),
            bytes(3, "a"),
            bytes(3, "b")
        ]
        .concat()
    );
    Ok(())
}
