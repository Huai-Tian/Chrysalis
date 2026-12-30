#![allow(dead_code)]
pub mod bundle;
pub mod host;
pub mod integrity;
use chrysalis::{
    apk::{
        axml,
        zip::{self, Archive, Entry},
    },
    dex::{parser::Dex, writer},
    engine,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    process::{Command, Output},
};

fn put(b: &mut Vec<u8>, x: usize) {
    b.extend((x as u32).to_le_bytes());
}
fn word(b: &mut Vec<u8>, x: u16) {
    b.extend(x.to_le_bytes());
}
fn patch(b: &mut [u8], p: usize, x: usize) {
    b[p..p + 4].copy_from_slice(&(x as u32).to_le_bytes());
}
fn align(b: &mut Vec<u8>) {
    b.resize(b.len().next_multiple_of(4), 0);
}
fn leb(b: &mut Vec<u8>, mut x: usize) {
    while x >= 128 {
        b.push(x as u8 | 128);
        x >>= 7;
    }
    b.push(x as u8);
}

pub fn manifest(utf8: bool) -> Vec<u8> {
    let mut b = vec![];
    for x in [
        0x80003,
        0,
        0x1c0001,
        0,
        4,
        0,
        if utf8 { 256 } else { 0 },
        44,
        0,
    ] {
        put(&mut b, x);
    }
    let mut pool = vec![];
    for text in ["manifest", "application", "package", "demo.fixture"] {
        put(&mut b, pool.len());
        if utf8 {
            pool.extend([text.len() as u8; 2]);
            pool.extend(text.as_bytes());
            pool.push(0);
        } else {
            word(&mut pool, text.len() as u16);
            for w in text.encode_utf16().chain([0]) {
                word(&mut pool, w);
            }
        }
    }
    b.extend(pool);
    align(&mut b);
    let n = b.len();
    patch(&mut b, 12, n - 8);
    let none = u32::MAX as usize;
    for (start, id) in [(true, 0), (true, 1), (false, 1), (false, 0)] {
        let count = usize::from(id == 0);
        for x in [
            if start { 0x100102 } else { 0x100103 },
            if start { 36 + count * 20 } else { 24 },
            1,
            none,
            none,
            id,
        ] {
            put(&mut b, x);
        }
        if start {
            for x in [0x140014, count, 0] {
                put(&mut b, x);
            }
            if count > 0 {
                for x in [none, 2, 3, 0x3000008, 3] {
                    put(&mut b, x);
                }
            }
        }
    }
    let n = b.len();
    patch(&mut b, 4, n);
    b
}

const C: &str = "Ldemo/Calc;";
const O: &str = "Ljava/lang/Object;";
const S: &str = "Ljava/lang/String;";
const M: &str = "Ljava/lang/Math;";
const ARITH: &str = "Ljava/lang/ArithmeticException;";
const THROWABLE: &str = "Ljava/lang/Throwable;";
type Sig = (&'static str, &'static [&'static str]);
struct Method {
    name: &'static str,
    sig: Sig,
    flags: usize,
    regs: u16,
    words: Vec<u16>,
}

pub fn dex(version: usize) -> Vec<u8> {
    let mut defs = vec![];
    let mut add = |name, sig: Sig, flags, regs, w: &[u16]| {
        defs.push(Method {
            name,
            sig,
            flags,
            regs,
            words: w.to_vec(),
        })
    };
    add("<clinit>", ("V", &[]), 0x10008, 0, &[0x0e]);
    add("<init>", ("V", &[]), 0x10001, 1, &[0x1070, 0, 0, 0x0e]);
    add("abstractValue", ("I", &[]), 0x401, 0, &[]);
    add("alreadyNative", ("I", &[]), 0x109, 0, &[]);
    add(
        "array",
        ("I", &["[I"]),
        9,
        4,
        &[0x12, 0x0144, 0x0003, 0x3221, 0x21b0, 0x014b, 0x0003, 0x010f],
    );
    add(
        "bridge",
        ("I", &["I"]),
        9,
        3,
        &[0x1071, 0, 2, 0x0a, 0x160, 0, 0x10b0, 0x67, 0, 0x0f],
    );
    add(
        "catcher",
        ("I", &["I", "I"]),
        9,
        3,
        &[0x93, 0x0201, 0x0f, 0x0d, 0x12, 0x0f],
    );
    add("clear", ("V", &[]), 9, 1, &[0x12, 0x67, 0, 0x0e]);
    add("compare", ("I", &["D", "D"]), 9, 5, &[0x30, 0x0301, 0x0f]);
    add("distance", ("D", &["D", "D"]), 9, 4, &[0x20cc, 0x10]);
    add("divide", ("I", &["I", "I"]), 9, 2, &[0x10b3, 0x0f]);
    add("floatAdd", ("F", &["F", "F"]), 9, 2, &[0xa6, 0x0100, 0x0f]);
    add(
        "loop",
        ("I", &["I"]),
        9,
        2,
        &[0x12, 0x013d, 6, 0x10b0, 0x1d8, 0xff01, 0xfb28, 0x0f],
    );
    add(
        "make",
        (O, &[]),
        9,
        1,
        &[0x22, 0, 0x1070, 0, 0, 0x1f, 0, 0x11],
    );
    add("range", ("I", &["I"]), 9, 1, &[0x177, 0, 0, 0xa, 0xf]);
    add("reverse", ("I", &["I"]), 9, 1, &[0xd1, 123, 0x0f]);
    add("text", (S, &[]), 9, 1, &[0x1a, 0, 0x11]);
    add("unsupported", ("V", &[]), 9, 1, &[0x1c, 0, 0x0e]);
    add(
        "locked",
        ("I", &[O, "I", "I"]),
        9,
        4,
        &[0x11d, 0x93, 0x0302, 0x11e, 0xf, 0xd, 0x11e, 0x27],
    );
    // Synthetic exit edges exercise the wrapper guard even without a compiler-emitted finally.
    add(
        "unwind",
        ("V", &[O]),
        9,
        1,
        &[0x1d, 0x1d, 0x1d, 0x1d, 0x1d, 0xe],
    );
    add("throwLocked", ("V", &[O, THROWABLE]), 9, 2, &[0x1d, 0x127]);
    add(
        "filled",
        ("[I", &["I", "I", "I"]),
        9,
        3,
        &[0x3024, 0, 0x102, 0xc, 0x11],
    );
    add(
        "filledRange",
        ("[I", &["I", "I", "I", "I", "I", "I"]),
        9,
        6,
        &[0x625, 0, 0, 0xc, 0x11],
    );
    add(
        "packed",
        ("I", &["I"]),
        9,
        1,
        &[
            0x2b, 10, 0, 0xf012, 0xf, 0x3012, 0xf, 0x7012, 0xf, 0, 0x100, 2, 0xffff, 0xffff, 5, 0,
            7, 0,
        ],
    );
    add(
        "sparse",
        ("I", &["I"]),
        9,
        1,
        &[
            0x2c, 10, 0, 0xf012, 0xf, 0x3012, 0xf, 0x7012, 0xf, 0, 0x200, 2, 0xff9c, 0xffff, 999,
            0, 5, 0, 7, 0,
        ],
    );
    add(
        "initArray",
        ("I", &["I"]),
        9,
        3,
        &[
            0x2023, 0, 0x26, 8, 0, 0x1112, 0x44, 0x0100, 0xf, 0, 0x300, 4, 3, 0, 3, 0, 0xfffe,
            0xffff, 17, 0,
        ],
    );
    add("isCalc", ("I", &[O]), 9, 1, &[0x20, 0, 0xf]);
    add(
        "throwIt",
        ("I", &[THROWABLE]),
        9,
        2,
        &[0x127, 0x0d, 0x20, 0, 0x0f],
    );
    add(
        "update",
        ("I", &["I"]),
        1,
        3,
        &[0x1052, 1, 0x20b0, 0x1059, 1, 0x0f],
    );
    add("wide", ("J", &["J"]), 9, 4, &[0x16, 0xfffe, 0x9d, 2, 0x10]);

    let types: Vec<_> =
        BTreeSet::from([C, O, S, M, ARITH, THROWABLE, "I", "D", "F", "J", "V", "[I"])
            .into_iter()
            .collect();
    let ti = |t: &str| types.iter().position(|v| *v == t).unwrap();
    let protos: Vec<_> = defs
        .iter()
        .map(|m| m.sig)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let shorty = |(ret, params): Sig| {
        std::iter::once(&ret)
            .chain(params)
            .map(|t| {
                if t.starts_with('[') {
                    'L'
                } else {
                    t.as_bytes()[0] as char
                }
            })
            .collect::<String>()
    };
    let names: Vec<_> = types
        .iter()
        .copied()
        .chain(defs.iter().map(|m| m.name))
        .chain(["hello", "abs", "bias", "value"])
        .map(str::to_owned)
        .chain(protos.iter().copied().map(shorty))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let si = |s: &str| names.iter().position(|v| v == s).unwrap();
    defs.sort_by_key(|m| m.name);
    let abs = defs.len();
    let init = abs + 1;
    for m in &mut defs {
        match m.name {
            "<init>" => m.words[1] = init as u16,
            "make" => {
                m.words[1] = ti(O) as u16;
                m.words[3] = init as u16;
                m.words[6] = ti(O) as u16;
            }
            "bridge" | "range" => m.words[1] = abs as u16,
            "text" => m.words[1] = si("hello") as u16,
            "initArray" | "filled" | "filledRange" => m.words[1] = ti("[I") as u16,
            "unsupported" => m.words[1] = ti("I") as u16,
            "isCalc" => m.words[1] = ti(C) as u16,
            "throwIt" => m.words[3] = ti(ARITH) as u16,
            _ => {}
        }
    }
    let header = if version == 41 { 120 } else { 112 };
    let mut b = vec![0; header];
    b[..8].copy_from_slice(format!("dex\n{version:03}\0").as_bytes());
    patch(&mut b, 36, header);
    patch(&mut b, 40, 0x12345678);
    let mut map = vec![(0, 1, 0)];
    for (k, n, width) in [
        (1, names.len(), 4),
        (2, types.len(), 4),
        (3, protos.len(), 12),
        (4, 2, 8),
        (5, defs.len() + 2, 8),
        (6, 1, 32),
    ] {
        let p = b.len();
        map.push((k, n, p));
        patch(&mut b, 48 + 8 * k, n);
        patch(&mut b, 52 + 8 * k, p);
        b.resize(p + n * width, 0);
    }
    let data = b.len();
    if version < 41 {
        patch(&mut b, 108, data);
    }
    map.push((0x2002, names.len(), data));
    for (i, s) in names.iter().enumerate() {
        let p = b.len();
        patch(&mut b, header + 4 * i, p);
        leb(&mut b, s.len());
        b.extend(s.as_bytes());
        b.push(0);
    }
    for (i, t) in types.iter().enumerate() {
        patch(&mut b, map[2].2 + 4 * i, si(t));
    }
    align(&mut b);
    let start = b.len();
    let mut lists = BTreeMap::new();
    for (i, &sig) in protos.iter().enumerate() {
        let p = map[3].2 + i * 12;
        patch(&mut b, p, si(&shorty(sig)));
        patch(&mut b, p + 4, ti(sig.0));
        if !sig.1.is_empty() {
            let ptr = *lists.entry(sig.1).or_insert_with(|| {
                let pos = b.len();
                put(&mut b, sig.1.len());
                for t in sig.1 {
                    word(&mut b, ti(t) as u16);
                }
                align(&mut b);
                pos
            });
            patch(&mut b, p + 8, ptr);
        }
    }
    map.push((0x1001, lists.len(), start));
    for (i, n) in ["bias", "value"].iter().enumerate() {
        let p = map[4].2 + i * 8;
        patch(&mut b, p, ti(C) | (ti("I") << 16));
        patch(&mut b, p + 4, si(n));
    }
    let ids = defs
        .iter()
        .map(|m| (C, m.name, m.sig))
        .chain([(M, "abs", ("I", &["I"][..])), (O, "<init>", ("V", &[][..]))]);
    for (i, (owner, name, sig)) in ids.enumerate() {
        let p = map[5].2 + 8 * i;
        let idx = protos.iter().position(|s| s == &sig).unwrap();
        patch(&mut b, p, ti(owner) | (idx << 16));
        patch(&mut b, p + 4, si(name));
    }
    let class = map[6].2;
    for (i, x) in [ti(C), 0x401, ti(O), 0, u32::MAX as usize]
        .into_iter()
        .enumerate()
    {
        patch(&mut b, class + i * 4, x);
    }
    let mut offsets = vec![];
    map.push((
        0x2001,
        defs.iter().filter(|m| !m.words.is_empty()).count(),
        b.len(),
    ));
    for m in &defs {
        if m.words.is_empty() {
            offsets.push(0);
            continue;
        }
        align(&mut b);
        offsets.push(b.len());
        let ins = m
            .sig
            .1
            .iter()
            .map(|s| if matches!(*s, "J" | "D") { 2 } else { 1 })
            .sum::<u16>()
            + u16::from(m.flags & 8 == 0);
        let tries = matches!(m.name, "catcher" | "throwIt" | "locked");
        let outs = u16::from(matches!(m.name, "<init>" | "make" | "range" | "bridge"));
        for x in [m.regs, ins, outs, u16::from(tries)] {
            word(&mut b, x);
        }
        put(&mut b, 0);
        put(&mut b, m.words.len());
        for &w in &m.words {
            word(&mut b, w);
        }
        if tries {
            align(&mut b);
            put(&mut b, usize::from(m.name == "locked"));
            word(
                &mut b,
                match m.name {
                    "throwIt" => 1,
                    "locked" => 3,
                    _ => 2,
                },
            );
            word(&mut b, 1);
            if m.name == "throwIt" {
                b.extend([1, 1, ti(ARITH) as u8, 1]);
            } else if m.name == "locked" {
                b.extend([1, 0, 5]);
            } else {
                b.extend([1, 0, 3]);
            }
        }
    }
    let data = b.len();
    map.push((0x2000, 1, data));
    patch(&mut b, class + 24, data);
    b.extend([1, 1, (defs.len() - 2) as u8, 2, 0, 9, 1, 1]);
    for direct in [true, false] {
        let mut prev = 0;
        for (i, m) in defs.iter().enumerate() {
            if (m.flags & 0x10008 != 0) != direct {
                continue;
            }
            leb(&mut b, i - prev);
            prev = i;
            leb(&mut b, m.flags);
            leb(&mut b, offsets[i]);
        }
    }
    align(&mut b);
    let pos = b.len();
    map.push((0x1000, 1, pos));
    patch(&mut b, 52, pos);
    put(&mut b, map.len());
    for (kind, n, p) in map {
        put(&mut b, kind);
        put(&mut b, n);
        put(&mut b, p);
    }
    writer::seal(&mut b).unwrap();
    b
}

pub fn apk() -> Vec<u8> {
    let mut files = Archive::new();
    let manifest = axml::edit(&manifest(true), Some("demo.App"), Some("demo.Factory")).unwrap();
    for (name, data) in [
        ("classes.dex", dex(39)),
        ("AndroidManifest.xml", manifest),
        // A table with no packages and an empty global UTF-8 string pool.
        (
            "resources.arsc",
            [0x000c0002u32, 40, 0, 0x001c0001, 28, 0, 0, 256, 28, 0]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect(),
        ),
        ("lib/arm64-v8a/libfixture.so", integrity::envelope(&[])),
        ("META-INF/OLD.SF", vec![1]),
        ("META-INF/services/demo", vec![2]),
    ] {
        files.insert(name.into(), Entry::new(data));
    }
    files.get_mut("classes.dex").unwrap().stored = false;
    zip::write(&files).unwrap()
}

// Keep seeded fixtures independent of the developer's persistent signer.
pub fn source_build(
    input: &[u8],
    compiler: Box<dyn chrysalis::profiles::ProtectionProfile>,
    filter: Option<&str>,
) -> engine::Packed {
    let id = chrysalis::apk::sign_v2::Identity::development().unwrap();
    engine::pack_with_options(
        input,
        compiler,
        engine::PackOptions {
            filter,
            identity: Some(&id),
            ..Default::default()
        },
    )
    .unwrap()
}

pub fn cli(args: &[&str]) -> Output {
    let local = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_chrysalis"))
        .env("LOCALAPPDATA", local.path())
        .env("XDG_DATA_HOME", local.path())
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}
pub fn build(dir: &Path, profile: &str, extra: &[&str]) -> (Vec<u8>, serde_json::Value) {
    fs::create_dir_all(dir).unwrap();
    let input = dir.join("input.apk");
    let output = dir.join("output.apk");
    fs::write(&input, apk()).unwrap();
    let mut args = vec![
        "pack",
        input.to_str().unwrap(),
        "-o",
        output.to_str().unwrap(),
        "--profile",
        profile,
        "--emit-c",
        dir.to_str().unwrap(),
        "--filter",
        "demo.",
    ];
    args.extend(extra);
    let report = cli(&args);
    let verify = cli(&["verify", output.to_str().unwrap(), "--json"]);
    let info: serde_json::Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(info["aligned"], true);
    assert_eq!(info["certificate_sha256"].as_str().unwrap().len(), 64);
    let bytes = fs::read(output).unwrap();
    let files = zip::read(&bytes).unwrap();
    assert!(!files.contains_key("META-INF/OLD.SF"));
    assert!(files.contains_key("META-INF/services/demo"));
    let arsc = &files["resources.arsc"];
    assert!(arsc.stored && arsc.offset.is_multiple_of(4));
    assert_eq!(files["lib/arm64-v8a/libfixture.so"].offset % 16384, 0);
    (bytes, serde_json::from_slice(&report.stdout).unwrap())
}

pub fn native(bytes: &[u8], report: &serde_json::Value) {
    let files = zip::read(bytes).unwrap();
    let d = Dex::parse(&files["classes.dex"].data).unwrap();
    assert_eq!(report["selected"], 25);
    assert_eq!(report["skipped"], 5);
    assert!(
        report["methods"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["skip_reason"] == "primitive class reference")
    );
    for m in &d.classes[0].methods {
        let name = &*d.methods[m.idx].name;
        if matches!(name, "<init>" | "<clinit>" | "unsupported") {
            assert_ne!(m.code_off, 0);
        } else if name != "abstractValue" {
            assert_eq!(m.flags & 0x100, 0x100);
            assert_eq!(m.code_off, 0);
        }
    }
    assert_eq!(d.codes.len(), 3);
    let loop_bytes = [
        0x12, 0, 0x3d, 1, 6, 0, 0xb0, 0x10, 0xd8, 1, 1, 0xff, 0x28, 0xfb, 0xf, 0,
    ];
    assert!(!d.bytes.windows(loop_bytes.len()).any(|x| x == loop_bytes));
    engine::verify(bytes, None).unwrap();
}
