use super::jni::{Program, catch_code};
use super::native;
use crate::{
    bytes::{patch, put, put16, size},
    dex::disasm::{DalvikInsn::*, Operand},
};
use rand::{RngCore, SeedableRng, rngs::StdRng, seq::SliceRandom};
use std::fmt::Write as _;

/// Encoding maps exist only in the Rust compiler. Each code space has an
/// independent permutation. The generated C carries executable arms directly.
struct Alphabet([u8; 256]);
impl Alphabet {
    fn draw(rng: &mut StdRng) -> Self {
        let mut ids = std::array::from_fn(|i| i as u8);
        ids.shuffle(rng);
        Self(ids)
    }
    fn id(&self, i: u8) -> u8 {
        self.0[i as usize]
    }
    fn emit(&self, rng: &mut StdRng, selector: &str, arms: Vec<String>) -> String {
        let mut items: Vec<_> = arms.into_iter().enumerate().collect();
        items.shuffle(rng);
        let mut s = format!("switch ({selector}) {{\n");
        for (i, code) in items {
            let _ = writeln!(s, "      case 0x{:02x}: {{ {code} }} break;", self.0[i]);
        }
        s + "      default: goto invalid;\n    }\n"
    }
}
struct Isa {
    main: Alphabet,
    branch: Alphabet,
    cmp: Alphabet,
    unary: Alphabet,
    binary: Alphabet,
}
impl Isa {
    fn new(rng: &mut StdRng) -> Self {
        Self {
            main: Alphabet::draw(rng),
            branch: Alphabet::draw(rng),
            cmp: Alphabet::draw(rng),
            unary: Alphabet::draw(rng),
            binary: Alphabet::draw(rng),
        }
    }
    fn interpreter(
        &self,
        rng: &mut StdRng,
        handlers: &str,
        obfuscate: bool,
        split: bool,
    ) -> String {
        let branch = self.branch.emit(
            rng,
            "condition",
            (0..12)
                .map(|n| {
                    let y = if n < 6 { "r[y]" } else { "bits(0)" };
                    format!("if (branch(e,{},r[x],{y})) pc=target;", n % 6)
                })
                .collect(),
        );
        let cmp = self.cmp.emit(
            rng,
            "comparison",
            (0..5)
                .map(|n| format!("r[a]=compare({n},r[x],r[y]);"))
                .collect(),
        );
        let unary = self.unary.emit(
            rng,
            "unary_op",
            (0..21).map(|n| format!("r[a]=unary({n},r[x]);")).collect(),
        );
        let binary_arms = (0..33)
            .map(|n| {
                let check = if matches!(n, 3 | 4 | 14 | 15) {
                    " if ((*e)->ExceptionCheck(e)) goto failed;"
                } else {
                    ""
                };
                let expr =
                    native::binary(n, "value", "r[x]", "rhs", obfuscate.then_some(&mut *rng));
                format!("{expr}{check}")
            })
            .collect();
        let binary = self.binary.emit(rng, "binary_op", binary_arms);
        // Fetch shares in separate statements so each PC update is sequenced.
        // Sign extension of a literal is expressed entirely in unsigned C.
        let constant = if obfuscate {
            "CHRY_REG(a); uint64_t part=operand(code,pc,8); pc+=8; r[a]=bits(part+operand(code,pc,8)); pc+=8;"
        } else {
            "CHRY_REG(a); r[a]=bits(operand(code,pc,8)); pc+=8;"
        };
        let decode = if obfuscate {
            "lit^=fetch(code,&pc,2);"
        } else {
            ""
        };
        let bridge = if split { "call_site" } else { "bridge" };
        let arms=vec![
            ";".into(),
            "CHRY_REG(a); CHRY_REG(x); r[a]=r[x];".into(),
            "CHRY_REG(a); r[a]=result;".into(),
            constant.into(),
            "return bits(0);".into(),
            "CHRY_REG(a); return r[a];".into(),
            "pc=(uint32_t)operand(code,pc,4);".into(),
            format!("unsigned condition=fetch(code,&pc,1); CHRY_REG(x); CHRY_REG(y); uint32_t target=fetch(code,&pc,4);\n    {branch}"),
            format!("unsigned comparison=fetch(code,&pc,1); CHRY_REG(a); CHRY_REG(x); CHRY_REG(y);\n    {cmp}"),
            format!("unsigned unary_op=fetch(code,&pc,1); CHRY_REG(a); CHRY_REG(x);\n    {unary}"),
            "binary_op=fetch(code,&pc,1); CHRY_REG(a); CHRY_REG(x); CHRY_REG(y); rhs=r[y]; goto arithmetic;".into(),
            format!("binary_op=fetch(code,&pc,1); CHRY_REG(a); CHRY_REG(x); uint32_t lit=fetch(code,&pc,2); {decode} rhs=bits(lit>=32768u ? lit|UINT32_C(0xffff0000) : lit); goto arithmetic;"),
            format!("uint32_t site=fetch(code,&pc,4); if (site<first_site || site-first_site>=sites) goto invalid; {bridge}(e,r,&result,site); if ((*e)->ExceptionCheck(e)) goto failed;"),
            "CHRY_REG(a); r[a]=caught; caught=bits(0);".into(),
            "CHRY_REG(x); pc=select_pc(code,pc,r[x].i,1);".into(),
            "CHRY_REG(x); pc=select_pc(code,pc,r[x].i,0);".into(),
            "CHRY_REG(x); if (!locks) goto invalid; chry_enter(e,locks,r[x].l); if ((*e)->ExceptionCheck(e)) goto failed;".into(),
            "CHRY_REG(x); if (!locks) goto invalid; origin=pc; chry_exit(e,locks,r[x].l); if ((*e)->ExceptionCheck(e)) goto failed;".into(),
        ];
        // These widths cover the operands following each primary opcode.
        // Variable switch tables have a second check in select_pc.
        let widths = [
            0,
            2,
            1,
            if obfuscate { 17 } else { 9 },
            0,
            1,
            4,
            7,
            4,
            3,
            4,
            if obfuscate { 7 } else { 5 },
            4,
            1,
            7,
            3,
            1,
            1,
        ];
        let checked = arms
            .into_iter()
            .zip(widths)
            .map(|(s, n)| {
                if n == 0 {
                    s
                } else {
                    format!("if (!chry_has(code,pc,{n})) goto invalid; {s}")
                }
            })
            .collect();
        let body = self.main.emit(rng, "raw_op", checked);
        let signature = exec_signature(split);
        format!(
            r#"
#define CHRY_REG(v) do {{ (v)=fetch(code,&pc,1); if ((v)>=regs) goto invalid; }} while (0)
{signature} {{
    const size_t methods=sizeof(cvm_entry)/sizeof(cvm_entry[0]);
    if (!e || !*e) return bits(0);
    if (!r || !mask || method_vm_id>=methods || regs>256) goto invalid;
    uint32_t pc=cvm_entry[method_vm_id];
    uint32_t end=method_vm_id+1<methods ? cvm_entry[method_vm_id+1] : (uint32_t)sizeof(cvm_stream);
    ChryCode code={{mask,method_vm_id%32u,pc,end}};
    R result=bits(0), caught=bits(0);
    for (;;) {{
        if (!chry_has(code,pc,1)) goto invalid;
        uint32_t origin=pc;
        unsigned raw_op=fetch(code,&pc,1), a,x,y,binary_op;
        R value,rhs;
        {body}
        continue;
arithmetic:
        {binary}
        r[a]=value;
        continue;
failed:
        (void)origin;
        {handlers}
        return bits(0);
    }}
invalid:
    raise_java(e,"java/lang/VerifyError","invalid CVM operand");
    return bits(0);
}}
#undef CHRY_REG
"#
        )
    }
}

// The bytecode, method table and interpreter have one owner. A split wrapper
// passes its own bounded JNI dispatcher, with global site IDs unchanged.
fn exec_signature(split: bool) -> String {
    let storage = if split { "" } else { "static " };
    let callback = if split {
        ", void (*call_site)(JNIEnv *,R *,R *,unsigned)"
    } else {
        ""
    };
    format!(
        "{storage}R cvm_exec(JNIEnv *e, R *r, unsigned method_vm_id, ChryLocks *locks,\n                   const volatile uint8_t *mask, unsigned regs, uint32_t first_site, uint32_t sites{callback})"
    )
}

pub(super) struct Cvm {
    split: bool,
    mask: [u8; 32],
    pub method_masks: Vec<[u8; 32]>,
    stream: Vec<u8>,
    entries: Vec<u32>,
    interpreter: String,
}
fn address(stream: &mut Vec<u8>, fixups: &mut Vec<(usize, usize)>, target: usize) {
    fixups.push((stream.len(), target));
    put(stream, 0);
}
impl Cvm {
    pub fn build(program: &Program, seed: Option<u64>, split: bool) -> crate::Result<Self> {
        let mut rng = seed.map_or_else(StdRng::from_entropy, StdRng::seed_from_u64);
        let isa = Isa::new(&mut rng);
        let op = |i| isa.main.id(i);
        let mut mask = [0; 32];
        rng.fill_bytes(&mut mask);
        let mut stream = vec![];
        let mut entries = vec![];
        let mut handlers = String::new();
        for f in program.funcs.iter().filter(|f| f.vm_id.is_some()) {
            entries.push(size(stream.len())?);
            let mut addresses = vec![];
            let mut fixups = vec![];
            for (pc, ins) in f.instructions.iter().enumerate() {
                addresses.push(size(stream.len())?);
                match *ins {
                    Nop => stream.push(op(0)),
                    Move(a, b) => stream.extend([op(1), a, b]),
                    Result(a) => stream.extend([op(2), a]),
                    Const(a, v) => {
                        stream.extend([op(3), a]);
                        let mut rest = v;
                        if program.key.is_some() {
                            let share = rng.next_u64();
                            stream.extend(share.to_le_bytes());
                            rest = v.wrapping_sub(share);
                        }
                        stream.extend(rest.to_le_bytes());
                    }
                    Return(None) => stream.push(op(4)),
                    Return(Some(a)) => stream.extend([op(5), a]),
                    Goto(t) => {
                        stream.push(op(6));
                        address(&mut stream, &mut fixups, t);
                    }
                    If { cond, x, y, target } => {
                        stream.extend([
                            op(7),
                            isa.branch.id(cond + if y.is_none() { 6 } else { 0 }),
                            x,
                            y.unwrap_or_default(),
                        ]);
                        address(&mut stream, &mut fixups, target);
                    }
                    Compare(sub, a, x, y) => stream.extend([op(8), isa.cmp.id(sub), a, x, y]),
                    Unary(sub, a, x) => stream.extend([op(9), isa.unary.id(sub), a, x]),
                    Binary {
                        op: sub,
                        dst,
                        x,
                        rhs: Operand::Reg(y),
                    } => stream.extend([op(10), isa.binary.id(sub), dst, x, y]),
                    Binary {
                        op: sub,
                        dst,
                        x,
                        rhs: Operand::Literal(v),
                    } => {
                        stream.extend([op(11), isa.binary.id(sub), dst, x]);
                        let mut rest = v as u16;
                        if program.key.is_some() {
                            let share = rng.next_u32() as u16;
                            put16(&mut stream, share);
                            rest ^= share;
                        }
                        put16(&mut stream, rest);
                    }
                    Jni { .. } => {
                        stream.push(op(12));
                        put(&mut stream, size(f.bridges[&pc])?);
                    }
                    MoveException(a) => stream.extend([op(13), a]),
                    Monitor { enter, reg } => stream.extend([op(if enter { 16 } else { 17 }), reg]),
                    Switch {
                        reg,
                        packed,
                        ref cases,
                    } => {
                        stream.extend([op(if packed { 14 } else { 15 }), reg]);
                        put16(&mut stream, cases.len() as u16);
                        if packed {
                            put(&mut stream, cases.first().map_or(0, |v| v.0 as u32));
                        }
                        for &(key, t) in cases {
                            if !packed {
                                put(&mut stream, key as u32);
                            }
                            address(&mut stream, &mut fixups, t);
                        }
                    }
                }
            }
            addresses.push(size(stream.len())?);
            for (offset, t) in fixups {
                patch(&mut stream, offset, addresses[t]);
            }
            for h in &f.handlers {
                let lo = addresses[h.range.start];
                let hi = addresses[h.range.end];
                let guard = if lo == 0 {
                    format!("origin<{hi}")
                } else {
                    format!("origin>={lo} && origin<{hi}")
                };
                let catch = catch_code(
                    h,
                    |t| format!("pc={}; continue;", addresses[t]),
                    "return bits(0);",
                );
                let _ = writeln!(handlers, "if ({guard}) {catch}");
            }
        }
        let mut method_masks = vec![];
        if let Some(key) = &program.key {
            let mut keys = native::generator(key, b"Chrysalis CVM methods v6");
            for (id, &start) in entries.iter().enumerate() {
                let mut local = [0u8; 32];
                keys.fill_bytes(&mut local);
                let end = entries.get(id + 1).map_or(stream.len(), |n| *n as usize);
                for (i, b) in stream[start as usize..end].iter_mut().enumerate() {
                    let lane = (i + start as usize) % 32;
                    *b ^= local[lane] ^ key[(lane + id) % 32];
                }
                method_masks.push(local);
            }
        } else {
            for (i, b) in stream.iter_mut().enumerate() {
                *b ^= mask[i % 32];
            }
        }
        Ok(Self {
            split,
            mask,
            method_masks,
            stream,
            entries,
            interpreter: isa.interpreter(&mut rng, &handlers, program.key.is_some(), split),
        })
    }
    pub fn declarations(&self) -> String {
        let mask = if self.method_masks.is_empty() {
            "extern const uint8_t cvm_mask[32];\n"
        } else {
            ""
        };
        format!("{mask}{};\n", exec_signature(true))
    }
    pub fn source(&self) -> String {
        fn array<T: std::fmt::Display>(name: &str, ty: &str, v: &[T], shared: bool) -> String {
            let storage = if shared { "" } else { "static " };
            let mut s = format!("{storage}const {ty} {name}[]={{\n");
            for chunk in v.chunks(24) {
                s += "  ";
                for n in chunk {
                    let _ = write!(s, "{n},");
                }
                s += "\n";
            }
            s + "};\n"
        }
        if self.entries.is_empty() {
            return String::new();
        }
        let mask = if self.method_masks.is_empty() {
            array("cvm_mask", "uint8_t", &self.mask, self.split)
        } else {
            String::new()
        };
        mask + &array("cvm_stream", "uint8_t", &self.stream, false)
            + &array("cvm_entry", "uint32_t", &self.entries, false)
            + include_str!("../../runtime/common/cvm.c")
            + &self.interpreter
    }
}
