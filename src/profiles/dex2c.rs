use super::jni::{Function, catch_code};
use super::native;
use crate::dex::disasm::{Bridge, DalvikInsn::*, Operand};
use rand::rngs::StdRng;
use std::collections::BTreeSet;

pub(super) fn translate(
    f: &Function,
    mut transform: Option<(&native::Key, &mut StdRng)>,
) -> String {
    let mut out = String::from(
        "  R result=bits(0), ret=bits(0), caught=bits(0), temp=bits(0);\n  (void)e; (void)r; (void)result; (void)caught; (void)temp;\n",
    );
    let mut targets = BTreeSet::new();
    for ins in &f.instructions {
        match ins {
            Goto(t) | If { target: t, .. } => {
                targets.insert(*t);
            }
            Switch { cases, .. } => targets.extend(cases.iter().map(|(_, t)| *t)),
            _ => {}
        }
    }
    for h in &f.handlers {
        targets.extend(h.catches.iter().map(|(_, t)| *t));
    }
    let mut used = BTreeSet::new();
    for (pc, ins) in f.instructions.iter().enumerate() {
        if targets.contains(&pc) {
            out += &format!("L{pc}:\n");
        }
        let line = match ins {
            Nop => ";".into(),
            Move(a, b) => format!("r[{a}]=r[{b}];"),
            Result(a) => format!("r[{a}]=result;"),
            MoveException(a) => format!("r[{a}]=caught; caught=bits(0);"),
            Monitor { enter, reg } => {
                let action = if *enter { "chry_enter" } else { "chry_exit" };
                format!("{action}(e,&locks,r[{reg}].l);")
            }
            Const(a, v) => {
                let expr = if let Some((key, rng)) = &mut transform {
                    native::constant(*v, key, rng)
                } else {
                    format!("bits(UINT64_C({v}))")
                };
                format!("r[{a}]={expr};")
            }
            Return(None) => "goto done;".into(),
            Return(Some(a)) => format!("ret=r[{a}]; goto done;"),
            Goto(t) => format!("goto L{t};"),
            If { cond, x, y, target } => {
                let val = y.map_or_else(|| "bits(0)".into(), |r| format!("r[{r}]"));
                format!("if (branch(e,{cond},r[{x}],{val})) goto L{target};")
            }
            Switch { reg, cases, .. } => {
                let mut s = format!("switch (r[{reg}].i) {{\n");
                for (key, t) in cases {
                    s += &format!("    case {key}: goto L{t};\n");
                }
                s + "    default: break;\n  }"
            }
            Compare(op, a, x, y) => format!("r[{a}]=compare({op},r[{x}],r[{y}]);"),
            Unary(op, a, x) => format!("r[{a}]=unary({op},r[{x}]);"),
            Binary { op, x, rhs, .. } => {
                let val = match rhs {
                    Operand::Reg(y) => format!("r[{y}]"),
                    Operand::Literal(lit) => {
                        if let Some((key, rng)) = &mut transform {
                            native::constant(u64::from(*lit as u32), key, rng)
                        } else {
                            format!("bits((uint32_t)({lit}))")
                        }
                    }
                };
                native::binary(
                    *op,
                    "temp",
                    &format!("r[{x}]"),
                    &val,
                    transform.as_mut().map(|(_, rng)| &mut **rng),
                )
            }
            Jni { .. } => format!("bridge(e,r,&result,{});", f.bridges[&pc]),
        };
        out += &format!("  {line}\n");
        if matches!(
            ins,
            Jni { .. }
                | Monitor { .. }
                | Binary {
                    op: 3 | 4 | 14 | 15,
                    ..
                }
        ) {
            // Dalvik attributes monitor-exit exceptions to the following PC.
            let pc = pc + usize::from(matches!(ins, Monitor { enter: false, .. }));
            let idx = f.handlers.partition_point(|h| h.range.end <= pc);
            let on_error = if f.handlers.get(idx).is_some_and(|h| h.range.contains(&pc)) {
                used.insert(idx);
                format!("catch_{idx}")
            } else {
                "done".into()
            };
            out += &format!("  if ((*e)->ExceptionCheck(e)) goto {on_error};\n");
        }
        if let Binary { dst, .. } = ins {
            out += &format!("  r[{dst}]=temp;\n");
        }
        if matches!(
            ins,
            Jni {
                op: Bridge::Throw,
                ..
            }
        ) {
            out += "  goto done;\n";
        }
    }
    for idx in used {
        out += &format!("catch_{idx}:\n  ");
        out += &catch_code(&f.handlers[idx], |t| format!("goto L{t};"), "goto done;");
    }
    out + "done:\n  (void)ret;\n"
}
