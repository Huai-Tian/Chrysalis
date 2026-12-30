use super::native;
use crate::dex::{
    disasm::{Bridge, DalvikInsn, Handler, MethodIr},
    parser::{Dex, EncodedMethod, STATIC, width},
};
use crate::{bytes::modified_utf8, check};
use rand::{RngCore, SeedableRng, rngs::StdRng};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::ops::Range;

pub(super) const MAX_UNITS: usize = 1024;

pub struct Function {
    pub vm_id: Option<usize>,
    pub class: String,
    pub name: String,
    pub signature: String,
    pub params: Vec<String>,
    pub ret: String,
    pub first: usize,
    pub registers: u16,
    pub is_static: bool,
    pub instructions: Vec<DalvikInsn>,
    pub handlers: Vec<Handler>,
    pub bridges: BTreeMap<usize, usize>,
}
impl Function {
    fn declaration(&self, index: usize) -> String {
        let ty = ctype(&self.ret);
        let receiver = if self.is_static { "jclass" } else { "jobject" };
        let mut out = format!("{ty} JNICALL native_{index}(JNIEnv *e, {receiver} self");
        for (j, t) in self.params.iter().enumerate() {
            let _ = write!(out, ", {} a{j}", ctype(t));
        }
        out + ")"
    }
}
#[derive(Default)]
pub struct Program {
    pub funcs: Vec<Function>,
    pub bridges: Vec<String>,
    pub vm_count: usize,
    pub encrypted_strings: usize,
    literal_size: usize,
    generated_bytes: usize,
    pub key: Option<native::Key>,
    masks: Option<StdRng>,
}

// JNI names, descriptors and NewStringUTF require modified UTF-8. Octal escapes
// always consume exactly three digits, including before another ASCII digit.
fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in modified_utf8(s) {
        if (32..127).contains(&c) && !matches!(c, 34 | 63 | 92) {
            out.push(c as char);
        } else {
            let _ = write!(out, "\\{c:03o}");
        }
    }
    out.push('"');
    out
}
fn class_name(t: &str) -> String {
    quote(
        t.strip_prefix('L')
            .and_then(|s| s.strip_suffix(';'))
            .unwrap_or(t),
    )
}
fn kind(t: &str) -> &'static str {
    match t {
        "V" => "Void",
        "Z" => "Boolean",
        "B" => "Byte",
        "C" => "Char",
        "S" => "Short",
        "I" => "Int",
        "J" => "Long",
        "F" => "Float",
        "D" => "Double",
        _ => "Object",
    }
}
fn ctype(t: &str) -> String {
    if t == "V" {
        "void".into()
    } else {
        format!("j{}", kind(t).to_lowercase())
    }
}
fn member(t: &str) -> &'static str {
    match t {
        "J" => "j",
        "F" => "f",
        "D" => "d",
        _ if kind(t) == "Object" => "l",
        _ => "i",
    }
}
fn box_value(t: &str, expr: &str) -> String {
    match member(t) {
        "l" => format!("ref({expr})"),
        "f" => format!("real32({expr})"),
        "d" => format!("real64({expr})"),
        _ => format!("bits((uint64_t)({expr}))"),
    }
}
fn read(t: &str, reg: usize) -> String {
    format!("({})r[{reg}].{}", ctype(t), member(t))
}
fn find(t: &str) -> String {
    format!(
        "jclass k=(*e)->FindClass(e,{});\n    if (!k) return;\n    ",
        class_name(t)
    )
}
const DROP: &str = "\n    (*e)->DeleteLocalRef(e,k);";

pub(super) fn catch_code(h: &Handler, jump: impl Fn(usize) -> String, miss: &str) -> String {
    let mut out = String::from("{\n    static const char *const types[]={");
    for (t, _) in &h.catches {
        out += &t.as_deref().map_or_else(|| "NULL".into(), class_name);
        out.push(',');
    }
    out += &format!(
        "}};\n    switch (match_exception(e,&caught,types,{})) {{\n",
        h.catches.len()
    );
    for (n, (_, target)) in h.catches.iter().enumerate() {
        out += &format!("      case {n}: {}\n", jump(*target));
    }
    out + &format!("      default: {miss}\n    }}\n  }}\n")
}

fn new_array(t: &str, a: u8, b: u8) -> String {
    let mut code = format!(
        "if (r[{b}].i<0) {{ raise_java(e,\"java/lang/NegativeArraySizeException\",\"new-array\"); return; }}\n    "
    );
    if t.starts_with(['L', '[']) {
        code += &find(t);
        code += &format!("r[{a}]=ref((*e)->NewObjectArray(e,r[{b}].i,k,NULL));{DROP}");
    } else {
        code += &format!("r[{a}]=ref((*e)->New{}Array(e,r[{b}].i));", kind(t));
    }
    code
}

fn filled_array(t: &str, args: &[u8]) -> String {
    let n = args.len();
    let mut code = if t.starts_with(['L', '[']) {
        format!(
            "{}jobjectArray array=(*e)->NewObjectArray(e,{n},k,NULL);{DROP}",
            find(t)
        )
    } else {
        format!("{}Array array=(*e)->New{}Array(e,{n});", ctype(t), kind(t))
    };
    code += "\n    if (!array) return;\n    ";
    if n > 0 {
        let regs = args.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
        let _ = write!(code, "static const uint8_t args[]={{{regs}}};\n    ");
        if kind(t) == "Object" {
            let _ = write!(
                code,
                "for (int i=0;i<{n};++i) {{ (*e)->SetObjectArrayElement(e,array,i,r[args[i]].l); if ((*e)->ExceptionCheck(e)) {{ (*e)->DeleteLocalRef(e,array); return; }} }}\n    "
            );
        } else {
            let ty = ctype(t);
            let _ = write!(
                code,
                "{ty} values[{n}];\n    for (int i=0;i<{n};++i) values[i]=({ty})r[args[i]].{};\n    (*e)->Set{}ArrayRegion(e,array,0,{n},values);\n    if ((*e)->ExceptionCheck(e)) {{ (*e)->DeleteLocalRef(e,array); return; }}\n    ",
                member(t),
                kind(t)
            );
        }
    }
    code + "*result=ref(array);"
}

fn fill_array(a: u8, width: usize, data: &[u8]) -> String {
    let mut code =
        format!("jarray array=(jarray)r[{a}].l;\n    if (missing(e,array)) return;\n    ");
    let (t, u) = match width {
        1 => ("B", "Z"),
        2 => ("S", "C"),
        4 => ("I", "F"),
        _ => ("J", "D"),
    };
    let length_guard = format!(
        "if ((*e)->GetArrayLength(e,array)<{}) {{ raise_java(e,\"java/lang/ArrayIndexOutOfBoundsException\",\"fill-array-data\"); return; }}\n    ",
        data.len() / width
    );
    code += "int valid=0;\n    ";
    for desc in [t, u] {
        code += &format!(
            "if (!valid) {{ {}valid=(*e)->IsInstanceOf(e,array,k);{DROP} }}\n    ",
            find(&format!("[{desc}"))
        );
    }
    code += "if (!valid) { raise_java(e,\"java/lang/ArrayStoreException\",\"fill-array-data\"); return; }\n    ";
    if data.is_empty() {
        return code;
    }
    code += &length_guard;
    code += "static const uint8_t bytes[]={\n";
    for chunk in data.chunks(24) {
        code += "      ";
        for b in chunk {
            let _ = write!(code, "{b},");
        }
        code.push('\n');
    }
    code + "    };\n    void *ptr=(*e)->GetPrimitiveArrayCritical(e,array,NULL);\n    if (ptr) { memcpy(ptr,bytes,sizeof(bytes)); (*e)->ReleasePrimitiveArrayCritical(e,array,ptr,0); }"
}

fn array(t: &str, put: bool, a: u8, b: u8, c: u8) -> String {
    let k = kind(t);
    let args = format!("e,({}Array)r[{b}].l,r[{c}].i", ctype(t));
    if t == "L" {
        if put {
            format!("(*e)->SetObjectArrayElement({args},r[{a}].l);")
        } else {
            format!("r[{a}]=ref((*e)->GetObjectArrayElement({args}));")
        }
    } else if put {
        format!(
            "{} v={}; (*e)->Set{k}ArrayRegion({args},1,&v);",
            ctype(t),
            read(t, a as usize)
        )
    } else {
        format!(
            "{} v=0; (*e)->Get{k}ArrayRegion({args},1,&v); r[{a}]={};",
            ctype(t),
            box_value(t, "v")
        )
    }
}

fn receiver_check(obj: &str) -> String {
    format!(
        "if (!(*e)->IsInstanceOf(e,{obj},k)) {{ {DROP} raise_java(e,\"java/lang/ClassCastException\",\"invalid receiver\"); return; }}\n    "
    )
}

// JNI requires assignable reference arguments and field values. A malformed
// register flow must not reach Call*MethodA or Set*ObjectField with a wrong class.
fn check_reference(t: &str, reg: u8) -> String {
    if kind(t) != "Object" || t == "Ljava/lang/Object;" {
        return String::new();
    }
    format!(
        "if (r[{reg}].l && !chry_require(e,r[{reg}].l,{})) {{ {DROP} return; }}\n    ",
        class_name(t)
    )
}

fn bridge(d: &Dex<'_>, op: &Bridge, a: u8, b: u8, c: u8) -> String {
    match op {
        Bridge::InstanceOf(i) => format!(
            "{}r[{a}]=bits(r[{b}].l && (*e)->IsInstanceOf(e,r[{b}].l,k));{DROP}",
            find(&d.types[*i])
        ),
        Bridge::NewArray(i) => new_array(&d.types[*i][1..], a, b),
        Bridge::FilledArray { ty, args } => filled_array(&d.types[*ty][1..], args),
        Bridge::Fill { width, data } => fill_array(a, *width, data),
        Bridge::Throw => format!(
            "if (chry_require(e,r[{a}].l,\"java/lang/Throwable\")) (*e)->Throw(e,(jthrowable)r[{a}].l);"
        ),
        Bridge::String(i) => format!("r[{a}]=literal(e,{});", quote(&d.strings[*i])),
        Bridge::Class(i) => format!(
            "r[{a}]=ref((*e)->FindClass(e,{}));",
            class_name(&d.types[*i])
        ),
        Bridge::New(i) => format!(
            "{}r[{a}]=ref((*e)->AllocObject(e,k));{DROP}",
            find(&d.types[*i])
        ),
        Bridge::Cast(i) => format!(
            "{}if (r[{a}].l && !(*e)->IsInstanceOf(e,r[{a}].l,k)) raise_java(e,\"java/lang/ClassCastException\",\"check-cast\");{DROP}",
            find(&d.types[*i])
        ),
        Bridge::Length => format!("r[{a}]=chry_length(e,r[{b}].l);"),
        Bridge::Array { kind, put } => {
            let t = ["I", "J", "L", "Z", "B", "C", "S"][*kind as usize];
            let mut code = format!("if (missing(e,r[{b}].l)) return;\n    ");
            let descriptor = if t == "L" {
                "[Ljava/lang/Object;".to_owned()
            } else {
                format!("[{t}")
            };
            let guard = format!("chry_require(e,r[{b}].l,\"{descriptor}\")");
            if *kind < 2 {
                let alt = if t == "I" { "F" } else { "D" };
                code += &find(&format!("[{alt}"));
                code += &format!(
                    "if ((*e)->IsInstanceOf(e,r[{b}].l,k)) {{ {} }} else if ({guard}) {{ {} }}{DROP}",
                    array(alt, *put, a, b, c),
                    array(t, *put, a, b, c)
                );
            } else {
                code += &format!("if ({guard}) {{ {} }}", array(t, *put, a, b, c));
            }
            code
        }
        Bridge::Field {
            field,
            put,
            is_static,
        } => {
            let f = &d.fields[*field];
            let t = &f.ty;
            let k = kind(t);
            let mut code = String::new();
            let (prefix, obj) = if *is_static {
                ("Static", "k".to_string())
            } else {
                code += &format!("if (missing(e,r[{b}].l)) return;\n    ");
                ("", format!("r[{b}].l"))
            };
            code += &find(&f.class);
            if !is_static {
                code += &receiver_check(&obj);
            }
            if *put {
                code += &check_reference(t, a);
            }
            code += &format!(
                "jfieldID id=(*e)->Get{prefix}FieldID(e,k,{},{});\n    if (id) ",
                quote(&f.name),
                quote(t)
            );
            if *put {
                code += &format!(
                    "(*e)->Set{prefix}{k}Field(e,{obj},id,{});",
                    read(t, a as usize)
                );
            } else {
                let get = format!("(*e)->Get{prefix}{k}Field(e,{obj},id)");
                code += &format!("r[{a}]={};", box_value(t, &get));
            }
            code + DROP
        }
        Bridge::Invoke {
            kind: dispatch,
            method,
            args,
        } => {
            let m = &d.methods[*method];
            let proto = &d.protos[m.proto];
            let mut code = String::new();
            let mut i = usize::from(*dispatch != 3);
            let (lookup, prefix, receiver) = if *dispatch == 3 {
                ("Static", "Static", "k".into())
            } else {
                let obj = format!("r[{}].l", args[0]);
                code += &format!("if (missing(e,{obj})) return;\n    ");
                if matches!(dispatch, 1 | 2) {
                    ("", "Nonvirtual", format!("{obj},k"))
                } else {
                    ("", "", obj)
                }
            };
            code += &find(&m.class);
            if *dispatch != 3 {
                code += &receiver_check(&format!("r[{}].l", args[0]));
            }
            code += &format!(
                "jmethodID id=(*e)->Get{lookup}MethodID(e,k,{},{});\n    if (id) {{\n",
                quote(&m.name),
                quote(&proto.descriptor())
            );
            let argv = if proto.params.is_empty() {
                "NULL"
            } else {
                code += &format!("      jvalue argv[{}]={{0}};\n", proto.params.len());
                for (n, t) in proto.params.iter().enumerate() {
                    code += &check_reference(t, args[i]);
                    let field = if kind(t) == "Object" {
                        "l".into()
                    } else {
                        t.to_lowercase()
                    };
                    code += &format!("      argv[{n}].{field}={};\n", read(t, args[i] as usize));
                    i += width(t);
                }
                "argv"
            };
            let call = format!(
                "(*e)->Call{prefix}{}MethodA(e,{receiver},id,{argv})",
                kind(&proto.ret)
            );
            if proto.ret == "V" {
                code += &format!("      {call};\n");
            } else {
                code += &format!("      *result={};\n", box_value(&proto.ret, &call));
            }
            code + "    }" + DROP
        }
    }
}
impl Program {
    pub fn new(encrypt_strings: bool, obfuscate: bool, seed: Option<u64>) -> Self {
        let masks = encrypt_strings.then(|| {
            seed.map_or_else(StdRng::from_entropy, |n| {
                use sha2::{Digest, Sha256};
                let key = Sha256::new()
                    .chain_update(b"Chrysalis literals v1")
                    .chain_update(n.to_le_bytes())
                    .finalize();
                StdRng::from_seed(key.into())
            })
        });
        Self {
            masks,
            key: obfuscate.then(|| native::key(seed)),
            ..Self::default()
        }
    }
    fn masked(
        rng: &mut StdRng,
        reg: u8,
        mut bytes: Vec<u8>,
        key: Option<&native::Key>,
        site: usize,
    ) -> String {
        let length = bytes.len();
        bytes.resize(length.max(1), 0);
        let mut mask = vec![0; bytes.len()];
        rng.fill_bytes(&mut mask);
        let lane = site % 32;
        for (i, (b, m)) in bytes.iter_mut().zip(&mask).enumerate() {
            *b ^= *m ^ key.map_or(0, |k| k[(lane + i) % 32]);
        }
        let mut code = String::new();
        for (name, values) in [("cipher", bytes), ("mask", mask)] {
            let _ = writeln!(code, "static const volatile uint8_t {name}[]={{");
            for chunk in values.chunks(24) {
                code += "      ";
                for b in chunk {
                    let _ = write!(code, "{b},");
                }
                code.push('\n');
            }
            code += "    };\n    ";
        }
        code + &format!("r[{reg}]=masked_literal(e,cipher,mask,{length},{lane});")
    }
    // Repeated references to one large literal or code_item can amplify even
    // a very small input. Stop before allocating the final translation unit.
    fn charge(&mut self, amount: usize) -> crate::Result<()> {
        self.generated_bytes = self.generated_bytes.saturating_add(amount);
        if self.generated_bytes > 256 * 1024 * 1024 {
            return Err(crate::Error::Build(
                "native source expansion limit exceeded".into(),
            ));
        }
        Ok(())
    }

    pub fn add(
        &mut self,
        d: &Dex<'_>,
        m: &EncodedMethod,
        ir: MethodIr,
        vm: bool,
    ) -> crate::Result<()> {
        let MethodIr {
            instructions,
            handlers,
        } = ir;
        {
            // Reject before emitting any part of the method or consuming mask bytes.
            for ins in &instructions {
                if let DalvikInsn::Jni {
                    op: Bridge::String(i),
                    ..
                } = ins
                {
                    check(
                        d.strings[*i].len() <= 1024 * 1024,
                        "literal exceeds compiler limits",
                    )?;
                    check(
                        self.masks.is_none()
                            || (d.strings[*i].len() < 16384
                                && modified_utf8(&d.strings[*i]).len() < 16384),
                        "masked literal exceeds 16 KiB stack limit",
                    )?;
                }
            }
        }
        self.charge(1024 + instructions.len() * 192)?;
        for block in &handlers {
            for (name, _) in &block.catches {
                self.charge(96 + name.as_ref().map_or(0, String::len) * 6)?;
            }
        }
        let mut bridges = BTreeMap::new();
        for (i, ins) in instructions.iter().enumerate() {
            if let DalvikInsn::Switch { cases, .. } = ins {
                self.charge(cases.len() * 64)?;
            }
            if let DalvikInsn::Jni { op, a, b, c } = ins {
                bridges.insert(i, self.bridges.len());
                let mut body = if let (Some(rng), Bridge::String(index)) = (&mut self.masks, op) {
                    let bytes = modified_utf8(&d.strings[*index]);
                    self.literal_size = self.literal_size.max(bytes.len() + 1);
                    self.encrypted_strings += 1;
                    Self::masked(rng, *a, bytes, self.key.as_ref(), self.bridges.len())
                } else {
                    bridge(d, op, *a, *b, *c)
                };
                if !handlers.is_empty()
                    && !matches!(
                        op,
                        Bridge::Invoke { .. }
                            | Bridge::FilledArray { .. }
                            | Bridge::Throw
                            | Bridge::Fill { .. }
                            | Bridge::Array { put: true, .. }
                            | Bridge::Field { put: true, .. }
                    )
                {
                    body = format!(
                        "R saved=r[{a}];\n    {body}\n    if ((*e)->ExceptionCheck(e)) r[{a}]=saved;"
                    );
                }
                self.charge(body.len())?;
                self.bridges.push(body);
            }
        }
        let id = &d.methods[m.idx];
        let p = &d.protos[id.proto];
        let code = &d.codes[&m.code_off];
        let descriptor = p.descriptor();
        self.charge((id.class.len() + id.name.len() + descriptor.len()) * 6)?;
        self.funcs.push(Function {
            vm_id: vm.then(|| {
                let id = self.vm_count;
                self.vm_count += 1;
                id
            }),
            class: class_name(&id.class),
            name: quote(&id.name),
            signature: quote(&descriptor),
            params: p.params.clone(),
            ret: p.ret.clone(),
            first: (code.registers - code.ins) as usize,
            registers: code.registers,
            is_static: m.flags & STATIC != 0,
            instructions,
            handlers,
            bridges,
        });
        Ok(())
    }
    // Keep global method/site order independent of the number of compiler jobs.
    // The cost of optimizing a large JNI switch dominates many real builds.
    pub fn ranges(&self, requested: Option<usize>) -> Vec<Range<usize>> {
        let methods = self.funcs.len();
        let insns = self
            .funcs
            .iter()
            .map(|f| f.instructions.len())
            .sum::<usize>();
        let auto = methods
            .div_ceil(48)
            .max(self.bridges.len().div_ceil(128))
            .max(insns.div_ceil(4096));
        let count = requested.unwrap_or(auto).min(methods).clamp(1, MAX_UNITS);
        let mut ranges = Vec::with_capacity(count);
        let mut start = 0;
        let mut remaining = 8 * methods + insns + 8 * self.bridges.len();
        for left in (2..=count).rev() {
            let target = remaining.div_ceil(left);
            let mut cost = 0;
            let mut end = start;
            while end < methods - (left - 1) && cost < target {
                let method = &self.funcs[end];
                cost += 8 + method.instructions.len() + 8 * method.bridges.len();
                end += 1;
            }
            ranges.push(start..end);
            remaining -= cost;
            start = end;
        }
        ranges.push(start..methods);
        ranges
    }

    fn unit_prelude(
        &self,
        range: Range<usize>,
        primary: bool,
        vm: Option<&super::dex_vmp::Cvm>,
    ) -> String {
        let mut out = String::new();
        if self.literal_size != 0 {
            let _ = writeln!(out, "#define CHRYSALIS_LITERAL_SIZE {}", self.literal_size);
        }
        out += "#include \"chrysalis_jni_rt.h\"\n";
        if primary {
            out += "#ifdef CHRYSALIS_INTEGRITY\n#include \"chrysalis_integrity.h\"\n#endif\n#ifdef CHRYSALIS_ASSETS\n#include \"chrysalis_assets.h\"\n#endif\n";
        }
        let functions = &self.funcs[range];
        let needs_vm = functions.iter().any(|f| f.vm_id.is_some());
        if primary || needs_vm || functions.iter().any(|f| !f.bridges.is_empty()) {
            out += "\nstatic void bridge(JNIEnv *e, R *r, R *result, unsigned site) {\n  (void)e; (void)r; (void)result;\n  switch (site) {\n";
            for &i in functions.iter().flat_map(|f| f.bridges.values()) {
                let _ = writeln!(
                    out,
                    "  case {i}: {{\n    {}\n    break;\n  }}",
                    self.bridges[i]
                );
            }
            out += "  default: break;\n  }\n}\n\n";
        }
        if let Some(vm) = vm {
            if primary {
                out += &vm.source();
            } else if needs_vm {
                out += &vm.declarations();
            }
        }
        out
    }

    pub fn render(
        &self,
        vm: Option<super::dex_vmp::Cvm>,
        ranges: Vec<Range<usize>>,
    ) -> (String, Vec<String>) {
        let mut main = String::new();
        let mut units = Vec::new();
        let callback = if ranges.len() > 1 { ",bridge" } else { "" };
        let mut direct_rng = self
            .key
            .as_ref()
            .map(|key| native::generator(key, b"Chrysalis expressions v6"));
        let mut classes = BTreeMap::<&str, Vec<String>>::new();
        for (index, range) in ranges.into_iter().enumerate() {
            let mut out = self.unit_prelude(range.clone(), index == 0, vm.as_ref());
            for i in range {
                let f = &self.funcs[i];
                let ty = ctype(&f.ret);
                let declaration = f.declaration(i);
                if index == 0 {
                    out += "static ";
                } else {
                    let _ = writeln!(main, "extern {declaration};");
                }
                out += &declaration;
                out += &format!(" {{\n  R r[{}]={{0}};\n  (void)self;\n", f.registers.max(1));
                let failure = if f.ret == "V" { "return;" } else { "return 0;" };
                out += &format!("  if (!e || !*e) {failure}\n");
                let mut dst = f.first;
                if !f.is_static {
                    out += &format!("  r[{dst}]=ref(self);\n");
                    dst += 1;
                }
                for (j, t) in f.params.iter().enumerate() {
                    out += &format!("  r[{dst}]={};\n", box_value(t, &format!("a{j}")));
                    dst += width(t);
                }
                let monitors = f
                    .instructions
                    .iter()
                    .any(|ins| matches!(ins, DalvikInsn::Monitor { .. }));
                if monitors {
                    out += "  ChryLocks locks={0};\n";
                }
                if let Some(vm_id) = f.vm_id {
                    let guard = if monitors { "&locks" } else { "NULL" };
                    let first = f.bridges.values().next().copied().unwrap_or_default();
                    let bounds = format!("{},{first},{}{callback}", f.registers, f.bridges.len());
                    if let Some(mask) = vm.as_ref().and_then(|v| v.method_masks.get(vm_id)) {
                        let init = mask.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
                        out += &format!(
                            "  static const volatile uint8_t method_mask[32]={{{init}}};\n  R ret=cvm_exec(e,r,{vm_id},{guard},method_mask,{bounds});\n"
                        );
                    } else {
                        out +=
                            &format!("  R ret=cvm_exec(e,r,{vm_id},{guard},cvm_mask,{bounds});\n");
                    }
                } else {
                    out += &super::dex2c::translate(f, self.key.as_ref().zip(direct_rng.as_mut()));
                }
                if monitors {
                    out += "  chry_unlock_all(e,&locks);\n";
                }
                if f.ret == "V" {
                    out += "  (void)ret;\n  return;\n";
                } else {
                    if kind(&f.ret) == "Object" && f.ret != "Ljava/lang/Object;" {
                        out += &format!(
                            "  if (ret.l && ((*e)->ExceptionCheck(e) || !chry_require(e,ret.l,{}))) return NULL;\n",
                            class_name(&f.ret)
                        );
                    }
                    out += &format!("  return ({ty})ret.{};\n", member(&f.ret));
                }
                out += "}\n\n";
                classes.entry(&f.class).or_default().push(format!(
                    "      {{{},{},(void *)native_{i}}},\n",
                    f.name, f.signature
                ));
            }
            if index == 0 {
                main = out;
            } else {
                units.push(out);
            }
        }
        (registration(main, classes), units)
    }
}

fn registration(mut out: String, classes: BTreeMap<&str, Vec<String>>) -> String {
    // Keep JNI_OnLoad constant in size even for thousands of classes.
    let mut table = String::new();
    for (i, (class, methods)) in classes.iter().enumerate() {
        let _ = writeln!(
            out,
            "static const JNINativeMethod chry_methods_{i}[]={{\n{}}};",
            methods.concat()
        );
        let _ = writeln!(table, "    {{{class},chry_methods_{i},{}}},", methods.len());
    }
    out += "JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {\n  void *env=NULL;\n  (void)reserved;\n  (void)bridge;\n  if (!vm || !*vm || !(*vm)->GetEnv || (*vm)->GetEnv(vm,&env,JNI_VERSION_1_6)!=JNI_OK || !env) return JNI_ERR;\n  JNIEnv *e=(JNIEnv *)env;\n  if (!*e) return JNI_ERR;\n";
    out += "#ifdef CHRYSALIS_INTEGRITY\n  if (!chry_verify_integrity(e)) return JNI_ERR;\n#endif\n";
    if !classes.is_empty() {
        out += "  static const struct { const char *name; const JNINativeMethod *methods; jint count; } classes[]={\n";
        out += &table;
        out += "  };\n  for (size_t i=0; i<sizeof(classes)/sizeof(classes[0]); ++i) {\n    jclass k=(*e)->FindClass(e,classes[i].name);\n    if (!k) return JNI_ERR;\n    jint status=(*e)->RegisterNatives(e,k,classes[i].methods,classes[i].count);\n    (*e)->DeleteLocalRef(e,k);\n    if (status!=JNI_OK) return JNI_ERR;\n  }\n";
    }
    out + "#ifdef CHRYSALIS_ASSETS\n  chry_publish_assets();\n#endif\n  return JNI_VERSION_1_6;\n}\n"
}
