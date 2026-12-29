use super::{
    parser::{Code, Dex, Proto, width},
    payload::Payload,
};
use crate::{Error, Result, check};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

#[derive(Clone, Debug)]
pub enum Bridge {
    String(usize),
    Class(usize),
    New(usize),
    Cast(usize),
    InstanceOf(usize),
    NewArray(usize),
    FilledArray {
        ty: usize,
        args: Vec<u8>,
    },
    Fill {
        width: usize,
        data: Vec<u8>,
    },
    Throw,
    Length,
    Field {
        field: usize,
        put: bool,
        is_static: bool,
    },
    Invoke {
        kind: u8,
        method: usize,
        args: Vec<u8>,
    },
    Array {
        kind: u8,
        put: bool,
    },
}

#[derive(Clone, Debug)]
pub enum DalvikInsn {
    Nop,
    Move(u8, u8),
    Result(u8),
    MoveException(u8),
    Monitor {
        enter: bool,
        reg: u8,
    },
    Switch {
        reg: u8,
        packed: bool,
        cases: Vec<(i32, usize)>,
    },
    Const(u8, u64),
    Return(Option<u8>),
    Goto(usize),
    If {
        cond: u8,
        x: u8,
        y: Option<u8>,
        target: usize,
    },
    Compare(u8, u8, u8, u8),
    Unary(u8, u8, u8),
    Binary {
        op: u8,
        dst: u8,
        x: u8,
        rhs: Operand,
    },
    Jni {
        op: Bridge,
        a: u8,
        b: u8,
        c: u8,
    },
}
pub struct Handler {
    pub range: Range<usize>,
    pub catches: Vec<(Option<String>, usize)>,
}
pub struct MethodIr {
    pub instructions: Vec<DalvikInsn>,
    pub handlers: Vec<Handler>,
}
impl DalvikInsn {
    fn terminates_block(&self) -> bool {
        matches!(
            self,
            Self::Return(_)
                | Self::Goto(_)
                | Self::Jni {
                    op: Bridge::Throw,
                    ..
                }
        )
    }
}
#[derive(Clone, Copy, Debug)]
pub enum Operand {
    Reg(u8),
    Literal(i16),
}

struct Cursor<'a> {
    words: &'a [u16],
    pos: usize,
    registers: u16,
}
impl Cursor<'_> {
    fn next(&mut self) -> Result<u16> {
        let n = *self
            .words
            .get(self.pos)
            .ok_or(Error::Invalid("truncated instruction"))?;
        self.pos += 1;
        Ok(n)
    }
    fn pair(&mut self) -> Result<u32> {
        Ok(self.next()? as u32 | (self.next()? as u32) << 16)
    }
    fn reg(&self, n: u16) -> Result<u8> {
        check(n < self.registers, "invalid register")?;
        Ok(n as u8)
    }
    fn slot(&self, n: u16, wide: bool) -> Result<u8> {
        if wide {
            check(
                n < self.registers.saturating_sub(1),
                "incomplete wide register pair",
            )?;
        }
        self.reg(n)
    }
    // 35c and 3rc share the same argument encodings for invoke and filled-new-array.
    fn arguments(&mut self, hi: u16, range: bool) -> Result<Vec<u8>> {
        let regs = self.next()?;
        if range {
            let end = regs
                .checked_add(hi)
                .ok_or(Error::Invalid("argument range overflow"))?;
            (regs..end).map(|v| self.reg(v)).collect()
        } else {
            let count = hi >> 4;
            check(count <= 5, "too many 35c arguments")?;
            [
                regs & 15,
                (regs >> 4) & 15,
                (regs >> 8) & 15,
                regs >> 12,
                hi & 15,
            ]
            .into_iter()
            .take(count as usize)
            .map(|v| self.reg(v))
            .collect()
        }
    }
    fn two(&mut self) -> Result<(u8, u8)> {
        let w = self.next()?;
        Ok((self.reg(w & 255)?, self.reg(w >> 8)?))
    }
}
pub(super) fn target(pc: usize, offset: i32) -> Result<usize> {
    pc.checked_add_signed(offset as isize)
        .ok_or(Error::Invalid("bad branch displacement"))
}
fn category(t: &str) -> u8 {
    match t {
        "V" => 0x0e,
        "J" | "D" => 0x10,
        "I" | "F" | "Z" | "S" | "B" | "C" => 0x0f,
        _ => 0x11,
    }
}

/// All branches are resolved to IR indices. No back end ever sees a raw DEX offset.
pub fn decode(d: &Dex<'_>, code: &Code, proto: &Proto) -> Result<MethodIr> {
    use DalvikInsn::*;
    check(
        code.ins <= code.registers && code.registers <= 256 && code.words.len() <= 65535,
        "method exceeds compiler limits",
    )?;
    let mut cur = Cursor {
        words: &code.words,
        pos: 0,
        registers: code.registers,
    };
    let mut labels = BTreeMap::new();
    let mut boundaries = BTreeMap::new();
    let mut payloads = BTreeSet::new();
    let mut references = BTreeSet::new();
    let mut expanded = 0;
    let mut ir = Vec::<DalvikInsn>::new();
    let mut result = 0;
    while cur.pos < cur.words.len() {
        let pc = cur.pos;
        boundaries.insert(pc, ir.len());
        let w = cur.next()?;
        let is_payload = |w: u16| matches!(w, 0x100 | 0x200 | 0x300);
        let padding =
            w == 0 && pc % 2 == 1 && code.words.get(pc + 1).is_some_and(|w| is_payload(*w));
        if is_payload(w) || padding {
            check(
                ir.last().is_some_and(DalvikInsn::terminates_block),
                "fallthrough into payload",
            )?;
            if !padding {
                cur.pos = pc + Payload::at(cur.words, pc, w)?.len();
                payloads.insert(pc);
            }
            result = 0;
            continue;
        }
        labels.insert(pc, ir.len());
        let op = w as u8;
        let hi = w >> 8;
        let a = hi & 15;
        let b = hi >> 4;
        let previous = std::mem::take(&mut result);
        let ins = match op {
            0 if hi == 0 => Nop,
            1..=9 => {
                let (x, y) = match op % 3 {
                    1 => (a, b),
                    2 => (hi, cur.next()?),
                    _ => {
                        check(hi == 0, "nonzero reserved move bits")?;
                        (cur.next()?, cur.next()?)
                    }
                };
                let wide = (4..=6).contains(&op);
                Move(cur.slot(x, wide)?, cur.slot(y, wide)?)
            }
            0x0a..=0x0c => {
                check(previous == op, "invalid move-result")?;
                Result(cur.slot(hi, op == 0x0b)?)
            }
            0x0d => {
                check(
                    ir.last().is_some_and(DalvikInsn::terminates_block),
                    "normal entry into move-exception",
                )?;
                MoveException(cur.reg(hi)?)
            }
            0x0e..=0x11 => {
                check(
                    op == category(&proto.ret) && (op != 0x0e || hi == 0),
                    "wrong return type or reserved bits",
                )?;
                Return(if op == 0x0e {
                    None
                } else {
                    Some(cur.slot(hi, op == 0x10)?)
                })
            }
            0x12 => Const(cur.reg(a)?, ((b as i16) << 12 >> 12) as i64 as u64),
            0x13..=0x19 => {
                let v = match op {
                    0x13 | 0x16 => cur.next()? as i16 as i64 as u64,
                    0x14 | 0x17 => cur.pair()? as i32 as i64 as u64,
                    0x15 => (cur.next()? as u64) << 16,
                    0x18 => cur.pair()? as u64 | (cur.pair()? as u64) << 32,
                    _ => (cur.next()? as u64) << 48,
                };
                Const(cur.slot(hi, op >= 0x16)?, v)
            }
            0x1a..=0x1c | 0x1f | 0x22 => {
                let index = if op == 0x1b {
                    cur.pair()? as usize
                } else {
                    cur.next()? as usize
                };
                check(
                    if op <= 0x1b {
                        index < d.strings.len()
                    } else {
                        index < d.types.len()
                    },
                    "bad constant index",
                )?;
                if op >= 0x1c {
                    check(
                        d.types[index].starts_with(['L', '[']),
                        "primitive class reference",
                    )?;
                }
                let op = match op {
                    0x1a | 0x1b => Bridge::String(index),
                    0x1c => Bridge::Class(index),
                    0x1f => Bridge::Cast(index),
                    _ => {
                        check(
                            d.types[index].starts_with('L'),
                            "new-instance requires a class",
                        )?;
                        Bridge::New(index)
                    }
                };
                Jni {
                    op,
                    a: cur.reg(hi)?,
                    b: 0,
                    c: 0,
                }
            }
            0x1d | 0x1e => Monitor {
                enter: op == 0x1d,
                reg: cur.reg(hi)?,
            },
            0x24 | 0x25 => {
                let ty = cur.next()? as usize;
                let element = d
                    .types
                    .get(ty)
                    .and_then(|v| v.strip_prefix('['))
                    .ok_or(Error::Invalid("filled-new-array requires an array type"))?;
                check(
                    matches!(element, "I" | "F" | "B" | "S" | "C" | "Z")
                        || element.starts_with(['L', '[']),
                    "filled-new-array needs single-word elements",
                )?;
                let args = cur.arguments(hi, op == 0x25)?;
                result = 0x0c;
                Jni {
                    op: Bridge::FilledArray { ty, args },
                    a: 0,
                    b: 0,
                    c: 0,
                }
            }
            0x20 | 0x23 => {
                let ty = cur.next()? as usize;
                let t = d
                    .types
                    .get(ty)
                    .ok_or(Error::Invalid("bad reference type"))?;
                let op = if op == 0x20 {
                    check(
                        t.starts_with(['L', '[']),
                        "instance-of needs a reference type",
                    )?;
                    Bridge::InstanceOf(ty)
                } else {
                    check(t.starts_with('['), "new-array needs an array type")?;
                    Bridge::NewArray(ty)
                };
                Jni {
                    op,
                    a: cur.reg(a)?,
                    b: cur.reg(b)?,
                    c: 0,
                }
            }
            0x21 => Jni {
                op: Bridge::Length,
                a: cur.reg(a)?,
                b: cur.reg(b)?,
                c: 0,
            },
            0x26 | 0x2b | 0x2c => {
                let offset = target(pc, cur.pair()? as i32)?;
                let ident = match op {
                    0x26 => 0x300,
                    0x2b => 0x100,
                    _ => 0x200,
                };
                let payload = Payload::at(cur.words, offset, ident)?;
                expanded += payload.len();
                check(expanded <= 262144, "too many expanded payload words")?;
                references.insert(offset);
                let reg = cur.reg(hi)?;
                if op == 0x26 {
                    let (width, data) = payload.data();
                    Jni {
                        op: Bridge::Fill { width, data },
                        a: reg,
                        b: 0,
                        c: 0,
                    }
                } else {
                    Switch {
                        reg,
                        packed: op == 0x2b,
                        cases: payload.cases(pc)?,
                    }
                }
            }
            0x27 => Jni {
                op: Bridge::Throw,
                a: cur.reg(hi)?,
                b: 0,
                c: 0,
            },
            0x28..=0x2a => {
                let delta = match op {
                    0x28 => hi as i8 as i32,
                    0x29 => cur.next()? as i16 as i32,
                    _ => cur.pair()? as i32,
                };
                check(
                    (op == 0x28 || hi == 0) && (op == 0x2a || delta != 0),
                    "invalid goto encoding",
                )?;
                Goto(target(pc, delta)?)
            }
            0x2d..=0x31 => {
                let (x, y) = cur.two()?;
                if op >= 0x2f {
                    cur.slot(x.into(), true)?;
                    cur.slot(y.into(), true)?;
                }
                Compare(op - 0x2d, cur.reg(hi)?, x, y)
            }
            0x32..=0x3d => {
                let (x, y) = if op < 0x38 {
                    (a, Some(cur.reg(b)?))
                } else {
                    (hi, None)
                };
                let delta = cur.next()? as i16;
                check(delta != 0, "zero conditional branch displacement")?;
                If {
                    cond: (op - 0x32) % 6,
                    x: cur.reg(x)?,
                    y,
                    target: target(pc, i32::from(delta))?,
                }
            }
            0x44..=0x51 => {
                let (b, c) = cur.two()?;
                Jni {
                    op: Bridge::Array {
                        kind: (op - 0x44) % 7,
                        put: op >= 0x4b,
                    },
                    a: cur.slot(hi, (op - 0x44) % 7 == 1)?,
                    b,
                    c,
                }
            }
            0x52..=0x6d => {
                let field = cur.next()? as usize;
                check(
                    field < d.fields.len() && d.fields[field].ty != "V",
                    "bad field index",
                )?;
                let field_kind = match d.fields[field].ty.as_str() {
                    "I" | "F" => 0,
                    "J" | "D" => 1,
                    "Z" => 3,
                    "B" => 4,
                    "C" => 5,
                    "S" => 6,
                    _ => 2,
                };
                check(
                    (op - 0x52) % 7 == field_kind,
                    "field opcode and type disagree",
                )?;
                let is_static = op >= 0x60;
                Jni {
                    op: Bridge::Field {
                        field,
                        put: (op - 0x52) % 14 >= 7,
                        is_static,
                    },
                    a: cur.slot(
                        if is_static { hi } else { a },
                        width(&d.fields[field].ty) == 2,
                    )?,
                    b: if is_static { 0 } else { cur.reg(b)? },
                    c: 0,
                }
            }
            0x6e..=0x72 | 0x74..=0x78 => {
                let method = cur.next()? as usize;
                let m = d
                    .methods
                    .get(method)
                    .ok_or(Error::Invalid("bad invoke target"))?;
                let proto = d
                    .protos
                    .get(m.proto)
                    .ok_or(Error::Invalid("bad invoke prototype"))?;
                let kind = (op - 0x6e) % 6;
                let args = cur.arguments(hi, op >= 0x74)?;
                let mut i = usize::from(kind != 3);
                check(
                    args.len() == i + proto.words() && args.len() <= code.outs as usize,
                    "bad invoke arity",
                )?;
                for param in &proto.params {
                    if width(param) == 2 {
                        check(
                            args[i].checked_add(1) == Some(args[i + 1]),
                            "split wide argument",
                        )?;
                    }
                    i += width(param);
                }
                result = category(&proto.ret) - 5;
                Jni {
                    op: Bridge::Invoke { kind, method, args },
                    a: 0,
                    b: 0,
                    c: 0,
                }
            }
            0x7b..=0x8f => {
                let wide_dst = matches!(
                    op,
                    0x7d | 0x7e | 0x80 | 0x81 | 0x83 | 0x86 | 0x88 | 0x89 | 0x8b
                );
                let wide_src = matches!(op,0x7d|0x7e|0x80|0x84..=0x86|0x8a..=0x8c);
                Unary(op - 0x7b, cur.slot(a, wide_dst)?, cur.slot(b, wide_src)?)
            }
            0x90..=0xcf => {
                let (dst, x, y) = if op < 0xb0 {
                    let (x, y) = cur.two()?;
                    (cur.reg(hi)?, x, y)
                } else {
                    (cur.reg(a)?, cur.reg(a)?, cur.reg(b)?)
                };
                let kind = (op - 0x90) % 32;
                if matches!(kind,11..=21|27..=31) {
                    cur.slot(dst.into(), true)?;
                    cur.slot(x.into(), true)?;
                    cur.slot(y.into(), !(19..=21).contains(&kind))?;
                }
                Binary {
                    op: kind,
                    dst,
                    x,
                    rhs: Operand::Reg(y),
                }
            }
            0xd0..=0xe2 => {
                let (dst, x, lit, kind) = if op < 0xd8 {
                    (a, b, cur.next()? as i16, op - 0xd0)
                } else {
                    let v = cur.next()?;
                    (hi, v & 255, (v >> 8) as i8 as i16, op - 0xd8)
                };
                Binary {
                    op: if kind == 1 { 32 } else { kind },
                    dst: cur.reg(dst)?,
                    x: cur.reg(x)?,
                    rhs: Operand::Literal(lit),
                }
            }
            _ => return Err(Error::Opcode { opcode: op, pc }),
        };
        ir.push(ins);
    }
    check(
        references.is_subset(&payloads),
        "payload overlaps an instruction",
    )?;
    boundaries.insert(code.words.len(), ir.len());
    let resolve = |pc: &usize| {
        labels
            .get(pc)
            .copied()
            .ok_or(Error::Invalid("branch into non-instruction"))
    };
    let mut handlers = vec![];
    let mut catch_targets = BTreeSet::new();
    let mut total = 0;
    let mut names = 0;
    for block in &code.blocks {
        let start = resolve(&block.range.start)?;
        let end = *boundaries
            .get(&block.range.end)
            .ok_or(Error::Invalid("try ends inside instruction"))?;
        check(
            start < end && !block.handlers.is_empty(),
            "empty try or catch block",
        )?;
        let mut catches = vec![];
        total += block.handlers.len();
        check(total <= 65535, "too many catch edges")?;
        for h in block.handlers.iter() {
            let t = resolve(&h.target)?;
            check(!matches!(ir[t], Result(_)), "handler enters move-result")?;
            let ty =
                h.ty.map(|i| {
                    d.types
                        .get(i)
                        .filter(|s| s.starts_with('L'))
                        .cloned()
                        .ok_or(Error::Invalid("bad catch type"))
                })
                .transpose()?;
            names += ty.as_ref().map_or(0, String::len);
            check(names <= 4 * 1024 * 1024, "catch descriptors too large")?;
            catches.push((ty, t));
            catch_targets.insert(t);
        }
        handlers.push(Handler {
            range: start..end,
            catches,
        });
    }
    let mut special = BTreeSet::new();
    for (i, ins) in ir.iter().enumerate() {
        if matches!(ins, MoveException(_)) {
            check(catch_targets.contains(&i), "move-exception outside handler")?;
            special.insert(i);
        }
        if matches!(ins, Result(_)) {
            special.insert(i);
        }
    }
    let branch = |pc: &mut usize| -> crate::Result<()> {
        *pc = resolve(pc)?;
        check(
            !special.contains(pc),
            "branch into result or exception entry",
        )
    };
    for ins in &mut ir {
        match ins {
            Goto(t) | If { target: t, .. } => branch(t)?,
            Switch { cases, .. } => {
                for (_, t) in cases {
                    branch(t)?;
                }
            }
            _ => {}
        }
    }
    check(
        ir.last().is_some_and(DalvikInsn::terminates_block),
        "fallthrough past method end",
    )?;
    Ok(MethodIr {
        instructions: ir,
        handlers,
    })
}
