mod common;
use chrysalis::{
    apk::{axml, sign_v2, zip},
    crypto::container,
    dex::{
        disasm,
        parser::Dex,
        writer::{self, Change, Changes},
    },
    engine,
    profiles::{self, Profile},
};
use std::{fs, process::Command};

#[test]
fn logical_headers_use_absolute_offsets() {
    use sha1::{Digest, Sha1};
    // Two empty logical files. Each has its own header and two-entry map.
    const SPAN: usize = 148;
    let mut container = [0u8; SPAN * 2];
    for base in [0, SPAN] {
        let b = &mut container[base..base + SPAN];
        b[..8].copy_from_slice(b"dex\n041\0");
        for (p, value) in [
            (32, SPAN),
            (36, 120),
            (40, 0x12345678),
            (52, base + 120),
            (112, SPAN * 2),
            (116, base),
            (120, 2),
            (128, 1),
            (132, base),
            (136, 0x1000),
            (140, 1),
            (144, base + 120),
        ] {
            b[p..p + 4].copy_from_slice(&(value as u32).to_le_bytes());
        }
        let digest = Sha1::digest(&b[32..]);
        b[12..32].copy_from_slice(&digest);
        let check = adler2::adler32_slice(&b[12..]);
        b[8..12].copy_from_slice(&check.to_le_bytes());
    }
    let files = Dex::parse_all(&container).unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files[1].map[1].offset, SPAN + 120);
    assert!(Dex::parse(&container).is_err());
    assert!(writer::rewrite(&files[0], &Changes::new()).is_err());
    container[SPAN + 116] ^= 1;
    assert!(Dex::parse_all(&container).is_err());
}

#[test]
fn stored_entries_follow_zipalign_without_expanding_compressed_assets() {
    let mut input = zip::Archive::new();
    for name in [
        "assets/one",
        "assets/image.webp",
        "classes2.dex",
        "lib/arm64-v8a/libtest.so",
        "resources.arsc",
    ] {
        input.insert(name.into(), zip::Entry::new(vec![1, 2, 3]));
    }
    for name in ["resources.arsc", "lib/arm64-v8a/libtest.so", "assets/one"] {
        input.get_mut(name).unwrap().stored = false;
    }
    let mut files = zip::read(&zip::write(&input).unwrap()).unwrap();
    zip::verify_alignment(&files).unwrap();
    assert!(!files["assets/one"].stored);
    for (name, file) in &files {
        if name != "assets/one" {
            assert!(file.stored);
            let alignment = if name.ends_with(".so") { 16384 } else { 4 };
            assert_eq!(file.offset % alignment, 0);
        }
    }
    files.get_mut("classes2.dex").unwrap().offset += 1;
    assert!(zip::verify_alignment(&files).is_err());
}

#[test]
fn supplied_library_abi_alignment_and_collisions() {
    let elf = common::integrity::envelope(&[]);
    let tmp = tempfile::tempdir().unwrap();
    let lib = tmp.path().join("prebuilt.so");
    fs::write(&lib, &elf).unwrap();
    let (apk, _) = common::build(tmp.path(), "dex2c", &["--so", lib.to_str().unwrap()]);
    let files = zip::read(&apk).unwrap();
    let linked = &files["lib/arm64-v8a/libchrysalis_native.so"];
    assert!(linked.stored && linked.offset.is_multiple_of(16384));
    assert_eq!(linked.data, elf);
    for bytes in [&elf[..], &elf[..10]] {
        let p = profiles::create(Profile::Dex2c, None, None).unwrap();
        assert!(engine::pack(&apk, p, None, Some(bytes)).is_err());
    }
}

#[test]
fn dex_versions_and_relocation() {
    for version in 35..=41 {
        let src = common::dex(version);
        let d = Dex::parse(&src).unwrap();
        assert_eq!(d.version, version as u32);
        assert_eq!(d.classes[0].flags, 0x401);
        assert!(d.classes[0].fields[0].is_static);
        assert!(!d.classes[0].fields[1].is_static);
        let mut changes = Changes::new();
        let m = d.methods.iter().position(|m| m.name == "loop").unwrap();
        changes.insert(m, Change::Native);
        let output = writer::rewrite(&d, &changes).unwrap();
        let rewritten = Dex::parse(&output).unwrap();
        assert_eq!(rewritten.codes.len() + 1, d.codes.len());
        assert!(rewritten.map.windows(2).all(|w| w[0].offset < w[1].offset));
        for n in &d.classes[0].methods {
            if n.code_off == 0 || n.idx == m {
                continue;
            }
            let after = rewritten.classes[0]
                .methods
                .iter()
                .find(|p| p.idx == n.idx)
                .unwrap();
            assert_eq!(
                src[d.codes[&n.code_off].range.clone()],
                output[rewritten.codes[&after.code_off].range.clone()]
            );
        }
    }
}

#[test]
fn axml_injection_and_original_values() {
    for utf8 in [true, false] {
        let m = common::manifest(utf8);
        assert!(axml::parse(&m).unwrap().application.is_none());
        let a = axml::edit(&m, Some("demo.原应用"), Some("demo.Factory")).unwrap();
        let b = axml::edit(&a, Some("demo.Wrapper"), Some("demo.Next")).unwrap();
        let c = axml::edit(&b, Some("demo.Last"), None).unwrap();
        let info = axml::parse(&c).unwrap();
        assert_eq!(info.application.as_deref(), Some("demo.Last"));
        assert_eq!(info.factory.as_deref(), Some("demo.Next"));
        assert_eq!(
            info.metadata["chrysalis.originalApplication"],
            "demo.原应用"
        );
        assert_eq!(info.metadata["chrysalis.originalFactory"], "demo.Factory");
        assert_eq!(info.metadata.len(), 2);
    }
}
#[test]
fn malformed_inputs_are_errors() {
    let dex = common::dex(39);
    for i in 0..dex.len() {
        assert!(Dex::parse(&dex[..i]).is_err());
    }
    let xml = common::manifest(true);
    for i in 0..xml.len() {
        assert!(axml::parse(&xml[..i]).is_err());
    }
    let apk = common::apk();
    for i in [0, 1, 100, apk.len() - 1] {
        assert!(zip::read(&apk[..i]).is_err());
    }
    for i in [52, 60, 68, 76, 84, 92, 100, 108, 112] {
        let mut invalid = dex.clone();
        invalid[i..i + 4].fill(255);
        if i != 108 {
            writer::seal(&mut invalid).unwrap();
        }
        assert!(Dex::parse(&invalid).is_err());
    }
    let d = Dex::parse(&dex).unwrap();
    let m = d.classes[0]
        .methods
        .iter()
        .find(|m| d.methods[m.idx].name == "loop")
        .unwrap();
    let mut code = d.codes[&m.code_off].clone();
    for words in [
        vec![0x29, 1, 0xf],
        vec![0x13],
        vec![0x7f0f],
        vec![0x001a, 65535, 15],
    ] {
        code.words = words;
        assert!(disasm::decode(&d, &code, &d.protos[d.methods[m.idx].proto]).is_err());
    }
}
#[test]
fn exceptional_entries_are_separate_from_normal_control_flow() {
    let source = common::dex(39);
    let d = Dex::parse(&source).unwrap();
    let method = |name: &str| {
        d.classes[0]
            .methods
            .iter()
            .find(|m| d.methods[m.idx].name == name)
            .unwrap()
    };
    let catcher = method("catcher");
    let proto = &d.protos[d.methods[catcher.idx].proto];
    let code = &d.codes[&catcher.code_off];
    let ir = disasm::decode(&d, code, proto).unwrap();
    assert_eq!(ir.handlers[0].range, 0..1);
    assert_eq!(ir.handlers[0].catches, [(None, 2)]);
    for op in [0, 0x0128] {
        // Fall through or jump into the handler's move-exception.
        let mut bad = code.clone();
        bad.words[2] = op;
        assert!(disasm::decode(&d, &bad, proto).is_err());
    }
    let mut bad = code.clone();
    bad.blocks[0].range.end = 1;
    assert!(disasm::decode(&d, &bad, proto).is_err());

    let bridge = method("bridge");
    let mut invoke = d.codes[&bridge.code_off].clone();
    invoke.tries = 1;
    invoke.blocks = code.blocks.clone();
    invoke.blocks[0].range.end = 3;
    let proto = &d.protos[d.methods[bridge.idx].proto];
    assert!(disasm::decode(&d, &invoke, proto).is_err());
}

#[test]
fn monitor_and_filled_array_operands_are_bounded() {
    let source = common::dex(39);
    let mut dex = Dex::parse(&source).unwrap();
    let method = dex.classes[0]
        .methods
        .iter()
        .find(|m| dex.methods[m.idx].name == "filled")
        .unwrap();
    let mut code = dex.codes[&method.code_off].clone();
    let proto = &dex.protos[dex.methods[method.idx].proto];
    let ty = code.words[1];
    for word in [0x24, 0x25] {
        code.words = vec![word, ty, 0, 0x0c, 0x11];
        assert!(disasm::decode(&dex, &code, proto).is_ok());
    }
    for words in [
        vec![0x6024, ty, 0, 0x0c, 0x11],       // 35c can encode at most five
        vec![0x1024, ty, 3, 0x0c, 0x11],       // out of frame
        vec![0x325, ty, 1, 0x0c, 0x11],        // range exceeds frame
        vec![0x225, ty, u16::MAX, 0x0c, 0x11], // range overflows
        vec![0x24, ty, 0, 0x0a, 0x11],         // move-result must be object
        vec![0x24, u16::MAX, 0, 0x0c, 0x11],
        vec![0x31d, 0x11],
        vec![0x31e, 0x11],
    ] {
        code.words = words;
        assert!(
            disasm::decode(&dex, &code, proto).is_err(),
            "{:?}",
            code.words
        );
    }
    code.words = vec![0x3024, ty, 0x102, 0x0c, 0x11];
    for element in ["I", "[J", "[D", "[V"] {
        dex.types[ty as usize] = element.into();
        assert!(disasm::decode(&dex, &code, proto).is_err());
    }
}

#[test]
fn signed_multichunk_tamper_and_external_verification() {
    let mut files = zip::read(&common::apk()).unwrap();
    files.insert("assets/large".into(), zip::Entry::new(vec![1; 1_100_000]));
    let raw = zip::write(&files).unwrap();
    assert_eq!(raw, zip::write(&files).unwrap());
    assert!(engine::verify(&raw, None).is_err());
    let packed = engine::pack(
        &raw,
        profiles::create(Profile::Dex2c, None, None).unwrap(),
        Some("other."),
        None,
    )
    .unwrap();
    assert_eq!(packed.coverage.selected, 0);
    let apk = packed.apk;
    let cd = u32::from_le_bytes(apk[apk.len() - 6..apk.len() - 2].try_into().unwrap()) as usize;
    for i in [30, 1_050_000, cd - 100, cd - 24, cd + 8, apk.len() - 6] {
        let mut bad = apk.clone();
        bad[i] ^= 1;
        assert!(sign_v2::verify(&bad).is_err(), "tamper at {i}");
    }
    if let Some(jar) = std::env::var_os("APKSIG_JAR") {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("external.apk");
        fs::write(&path, &apk).unwrap();
        let status = Command::new("java")
            .arg("-cp")
            .arg(jar)
            .arg("tests/common/CheckApk.java")
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success());
    }
}
#[test]
fn multidex_default_key_and_inspection() {
    let mut files = zip::read(&common::apk()).unwrap();
    files.insert("classes2.dex".into(), zip::Entry::new(common::dex(40)));
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("original.apk");
    let output = tmp.path().join("sealed.apk");
    fs::write(&input, zip::write(&files).unwrap()).unwrap();
    let i = input.to_str().unwrap();
    let o = output.to_str().unwrap();
    let info = common::cli(&["inspect", i, "--json"]);
    let info: serde_json::Value = serde_json::from_slice(&info.stdout).unwrap();
    assert_eq!(info["dex"].as_array().unwrap().len(), 2);
    let packed = common::cli(&["pack", i, "-o", o, "--profile", "method-extract"]);
    let secret = fs::read_to_string(output.with_added_extension("key")).unwrap();
    assert!(!String::from_utf8(packed.stdout).unwrap().contains(&secret));
    let apk = fs::read(&output).unwrap();
    let key = container::parse_key(&secret).unwrap();
    let files = zip::read(&apk).unwrap();
    let blob = &files[container::PATH].data;
    let bodies = container::open(blob, &key).unwrap();
    assert_ne!(*blob, container::seal(&bodies, &key).unwrap());
    assert_eq!(bodies.iter().filter(|b| b.dex == 2).count(), 26);
    let checked = common::cli(&["verify", o, "--key-hex", &secret, "--json"]);
    let result: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(result["verified_bodies"], 52);
}
