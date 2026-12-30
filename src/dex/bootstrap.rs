//! Minimal DEX producer for the bootstrap classes. No compiler,
//! templates with binary offsets, or prebuilt DEX assets are needed at pack time.
use super::{
    parser::Dex,
    writer::{leb, seal},
};
use crate::{Result, bytes::*, check};
use std::collections::{BTreeMap, BTreeSet};

mod signature;
pub use signature::PROVIDER;
pub(crate) use signature::pin;

pub const APP: &str = "Lorg/chrysalis/bootstrap/ChrysalisBootstrapApp;";
pub const FACTORY: &str = "Lorg/chrysalis/bootstrap/ChrysalisBootstrapFactory;";
const BASE: &str = "Landroid/app/AppComponentFactory;";
const APPLICATION: &str = "Landroid/app/Application;";
const SYSTEM: &str = "Ljava/lang/System;";
const STRING: &str = "Ljava/lang/String;";
const LOADER: &str = "Ljava/lang/ClassLoader;";
const INTENT: &str = "Landroid/content/Intent;";
const LIB: &str = "chrysalis_native";
type Proto = (&'static str, &'static [&'static str]);
type Method<'a> = (&'a str, &'static str, Proto);
type Field = (&'static str, &'static str, &'static str);
const DELEGATE: Field = (FACTORY, "delegate", BASE);
const VOID: Proto = ("V", &[]);
const LOAD: Method = (SYSTEM, "loadLibrary", ("V", &[STRING]));
const OVERRIDES: &[(&str, Proto)] = &[
    (
        "instantiateClassLoader",
        (LOADER, &[LOADER, "Landroid/content/pm/ApplicationInfo;"]),
    ),
    ("instantiateApplication", (APPLICATION, &[LOADER, STRING])),
    (
        "instantiateActivity",
        ("Landroid/app/Activity;", &[LOADER, STRING, INTENT]),
    ),
    (
        "instantiateService",
        ("Landroid/app/Service;", &[LOADER, STRING, INTENT]),
    ),
    (
        "instantiateReceiver",
        (
            "Landroid/content/BroadcastReceiver;",
            &[LOADER, STRING, INTENT],
        ),
    ),
    (
        "instantiateProvider",
        ("Landroid/content/ContentProvider;", &[LOADER, STRING]),
    ),
];

fn shorty((ret, args): Proto) -> String {
    std::iter::once(&ret)
        .chain(args)
        .map(|s| {
            if s.starts_with('[') {
                'L'
            } else {
                s.as_bytes()[0] as char
            }
        })
        .collect()
}
fn string_data(b: &mut Vec<u8>, s: &str) -> Result<()> {
    leb(b, size(s.encode_utf16().count())?);
    b.extend(modified_utf8(s));
    b.push(0);
    Ok(())
}

pub(crate) fn generate(
    original: Option<&str>,
    default_app: bool,
    auto: bool,
    pin: Option<&[u8; 32]>,
) -> Result<Vec<u8>> {
    check(
        !matches!(original, Some(FACTORY | APP | PROVIDER)),
        "recursive bootstrap",
    )?;
    check(
        auto || (pin.is_some() && original.is_none() && !default_app),
        "empty bootstrap",
    )?;
    let mut defs = BTreeMap::new();
    let mut methods = BTreeSet::new();
    let mut fields = BTreeSet::new();
    let mut strings = BTreeSet::new();
    if auto {
        defs.insert(FACTORY, BASE);
        if default_app {
            defs.insert(APP, APPLICATION);
        }
        methods.extend([LOAD, (FACTORY, "<clinit>", VOID)]);
        strings.insert(LIB.to_owned());
    }
    if pin.is_some() {
        defs.insert(PROVIDER, signature::PARENT);
        methods.extend(signature::METHODS.iter().copied());
        fields.extend(signature::FIELDS.iter().copied());
        strings.insert("SHA-256".to_owned());
    }
    for (&owner, &parent) in &defs {
        methods.insert((owner, "<init>", VOID));
        methods.insert((parent, "<init>", VOID));
    }
    if let Some(delegate) = original {
        fields.insert(DELEGATE);
        methods.insert((delegate, "<init>", VOID));
        for &(name, sig) in OVERRIDES {
            methods.insert((FACTORY, name, sig));
            methods.insert((BASE, name, sig));
        }
    }
    let ids: BTreeMap<_, _> = methods
        .into_iter()
        .enumerate()
        .map(|(i, m)| (m, i as u16))
        .collect();
    let mut types = BTreeSet::new();
    let fields: BTreeMap<_, _> = fields
        .into_iter()
        .enumerate()
        .map(|(i, f)| (f, i as u16))
        .collect();
    let mut protos = BTreeSet::new();
    for &(class, name, sig) in ids.keys() {
        types.extend([class, sig.0]);
        types.extend(sig.1.iter().copied());
        strings.extend([name.to_owned(), shorty(sig)]);
        protos.insert(sig);
    }
    for &(owner, name, ty) in fields.keys() {
        types.extend([owner, ty]);
        strings.insert(name.to_owned());
    }
    strings.extend(types.iter().map(|s| s.to_string()));
    let mut strings: Vec<_> = strings.into_iter().collect();
    strings.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    let si: BTreeMap<_, _> = strings
        .iter()
        .enumerate()
        .map(|(i, s)| (s.as_str(), i as u16))
        .collect();
    let mut types: Vec<_> = types.into_iter().collect();
    types.sort_by_key(|t| si[t]);
    let ti: BTreeMap<_, _> = types
        .iter()
        .enumerate()
        .map(|(i, t)| (*t, i as u16))
        .collect();
    let pi: BTreeMap<_, _> = protos
        .iter()
        .enumerate()
        .map(|(i, sig)| (*sig, i as u16))
        .collect();
    let mut b = vec![0u8; 112];
    b[..8].copy_from_slice(if auto { b"dex\n039\0" } else { b"dex\n035\0" });
    patch(&mut b, 36, 112);
    patch(&mut b, 40, 0x12345678);
    let mut sections = vec![(0u16, 1usize, 0usize)];
    let mut table = [0usize; 7];
    for (kind, n, stride) in [
        (1, strings.len(), 4),
        (2, types.len(), 4),
        (3, protos.len(), 12),
        (4, fields.len(), 8),
        (5, ids.len(), 8),
        (6, defs.len(), 32),
    ] {
        if n == 0 {
            continue;
        }
        let p = b.len();
        table[kind] = p;
        sections.push((kind as u16, n, p));
        patch(&mut b, 48 + 8 * kind, size(n)?);
        patch(&mut b, 52 + 8 * kind, size(p)?);
        b.resize(p + n * stride, 0);
    }
    let data = b.len();
    patch(&mut b, 108, size(data)?);
    sections.push((0x2002, strings.len(), data));
    for (i, s) in strings.iter().enumerate() {
        let offset = size(b.len())?;
        patch(&mut b, table[1] + i * 4, offset);
        string_data(&mut b, s)?;
    }
    for (i, &t) in types.iter().enumerate() {
        patch(&mut b, table[2] + i * 4, u32::from(si[t]));
    }
    align(&mut b);
    let start = b.len();
    let mut lists = BTreeMap::new();
    for (i, &sig) in protos.iter().enumerate() {
        let p = table[3] + 12 * i;
        patch(&mut b, p, u32::from(si[shorty(sig).as_str()]));
        patch(&mut b, p + 4, u32::from(ti[sig.0]));
        if !sig.1.is_empty() {
            let pos = *lists.entry(sig.1).or_insert_with(|| {
                let pos = b.len();
                put(&mut b, sig.1.len() as u32);
                for &arg in sig.1 {
                    put16(&mut b, ti[arg]);
                }
                align(&mut b);
                pos
            });
            patch(&mut b, p + 8, size(pos)?);
        }
    }
    sections.push((0x1001, lists.len(), start));
    for (&(owner, name, ty), &id) in &fields {
        let p = table[4] + 8 * usize::from(id);
        patch(&mut b, p, u32::from(ti[owner]) | (u32::from(ti[ty]) << 16));
        patch(&mut b, p + 4, u32::from(si[name]));
    }
    let start = b.len();
    let mut bodies = BTreeMap::new();
    for (&(owner, name, sig), &id) in &ids {
        let p = table[5] + id as usize * 8;
        patch(
            &mut b,
            p,
            u32::from(ti[owner]) | (u32::from(pi[&sig]) << 16),
        );
        patch(&mut b, p + 4, u32::from(si[name]));
        let Some(&parent) = defs.get(owner) else {
            continue;
        };
        let (regs, ins, outs, flags, code) = match name {
            // The factory initializes before the framework constructs components.
            "<clinit>" => (
                1,
                0,
                1,
                0x10008,
                vec![0x1a, si[LIB], 0x1071, ids[&LOAD], 0, 0x0e],
            ),
            "<init>" => {
                let super_id = ids[&(parent, "<init>", VOID)];
                if owner == FACTORY
                    && let Some(t) = original
                {
                    (
                        2,
                        1,
                        1,
                        0x10001,
                        vec![
                            0x1070,
                            super_id,
                            1,
                            0x22,
                            ti[t],
                            0x1070,
                            ids[&(t, "<init>", VOID)],
                            0,
                            0x105b,
                            fields[&DELEGATE],
                            0x0e,
                        ],
                    )
                } else {
                    (1, 1, 1, 0x10001, vec![0x1070, super_id, 0, 0x0e])
                }
            }
            "onCreate" if owner == PROVIDER => {
                let cert = pin.ok_or(crate::Error::Invalid("missing DEX certificate"))?;
                (
                    6,
                    1,
                    3,
                    1,
                    signature::on_create(cert, &ids, &fields, &ti, si["SHA-256"]),
                )
            }
            _ if owner == PROVIDER => {
                // This non-exported provider exposes no data or operations.
                let n = sig.1.len() as u16 + 1;
                let ret = if sig.0 == "I" { 0x0f } else { 0x11 };
                (n + 1, n, 0, 1, vec![0x12, ret])
            }
            _ => {
                // Replace p0 with the original factory and forward the whole
                // register range. This also works for final factory classes.
                let n = sig.1.len() as u16 + 1;
                (
                    n,
                    n,
                    n,
                    1,
                    vec![
                        0x54,
                        fields[&DELEGATE],
                        0x74 | (n << 8),
                        ids[&(BASE, name, sig)],
                        0,
                        0x0c,
                        0x11,
                    ],
                )
            }
        };
        align(&mut b);
        bodies.insert(id, (flags, size(b.len())?));
        for v in [regs, ins, outs, 0] {
            put16(&mut b, v);
        }
        put(&mut b, 0);
        put(&mut b, size(code.len())?);
        for w in code {
            put16(&mut b, w);
        }
    }
    sections.push((0x2001, bodies.len(), start));
    sections.push((0x2000, defs.len(), b.len()));
    for (i, (&owner, &parent)) in defs.iter().enumerate() {
        let p = table[6] + 32 * i;
        let offset = size(b.len())?;
        for (j, value) in [
            u32::from(ti[owner]),
            0x11,
            u32::from(ti[parent]),
            0,
            u32::MAX,
            0,
            offset,
            0,
        ]
        .into_iter()
        .enumerate()
        {
            patch(&mut b, p + j * 4, value);
        }
        let field = owner == FACTORY && original.is_some();
        let members: Vec<_> = ids
            .iter()
            .filter(|((t, _, _), _)| *t == owner)
            .map(|((_, n, _), id)| (n.starts_with('<'), *id))
            .collect();
        let direct = members.iter().filter(|m| m.0).count();
        b.extend([
            0,
            u8::from(field),
            direct as u8,
            (members.len() - direct) as u8,
        ]);
        if field {
            leb(&mut b, u32::from(fields[&DELEGATE]));
            b.push(0x12);
        }
        for group in [true, false] {
            let mut prev = 0;
            for &(is_direct, id) in &members {
                if is_direct != group {
                    continue;
                }
                let (flags, code) = bodies[&id];
                leb(&mut b, u32::from(id - prev));
                prev = id;
                leb(&mut b, flags);
                leb(&mut b, code);
            }
        }
    }
    align(&mut b);
    let map = b.len();
    patch(&mut b, 52, size(map)?);
    sections.push((0x1000, 1, map));
    put(&mut b, size(sections.len())?);
    for (kind, n, offset) in sections {
        put(&mut b, u32::from(kind));
        put(&mut b, size(n)?);
        put(&mut b, size(offset)?);
    }
    seal(&mut b)?;
    Dex::parse(&b)?;
    Ok(b)
}
