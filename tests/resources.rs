mod common;

use chrysalis::{
    apk::{
        sign_v2::Identity,
        zip::{self, Archive, Entry},
    },
    engine::{self, PackOptions},
    profiles::{self, Profile},
};
use std::{fs, path::Path, process::Command};

fn words(data: &[u32]) -> Vec<u8> {
    data.iter().flat_map(|v| v.to_le_bytes()).collect()
}
fn put(b: &mut [u8], p: usize, v: u32) {
    b[p..p + 4].copy_from_slice(&v.to_le_bytes());
}
fn finish(mut b: Vec<u8>) -> Vec<u8> {
    b.resize(b.len().next_multiple_of(4), 0);
    let n = b.len();
    put(&mut b, 4, n as u32);
    b
}
fn pool(items: &[&str], utf8: bool) -> Vec<u8> {
    let start = 28 + 4 * items.len();
    let mut b = words(&[
        0x1c0001,
        0,
        items.len() as u32,
        0,
        if utf8 { 256 } else { 0 },
        start as u32,
        0,
    ]);
    b.resize(start, 0);
    for (i, s) in items.iter().enumerate() {
        let offset = b.len() - start;
        put(&mut b, 28 + i * 4, offset as u32);
        if utf8 {
            b.extend([s.encode_utf16().count() as u8, s.len() as u8]);
            b.extend(s.as_bytes());
            b.push(0);
        } else {
            b.extend((s.encode_utf16().count() as u16).to_le_bytes());
            b.extend(s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        }
    }
    finish(b)
}
fn spec(ty: u32, flags: &[u32]) -> Vec<u8> {
    let mut b = words(&[0x100202, 0, ty, flags.len() as u32]);
    b.extend(words(flags));
    finish(b)
}
// idx 1 is a hole. Emit the same two values using all three offset formats.
fn config(flags: u8, compact: bool) -> Vec<u8> {
    let stride = if compact { 8 } else { 16 };
    let (count, offsets) = match flags {
        1 => (2, vec![0, 2 | ((stride / 4) << 16)]),
        2 => (3, vec![0xffff0000, (stride / 4) | 0xffff0000]),
        _ => (3, vec![0, u32::MAX, stride]),
    };
    let start = 48 + offsets.len() * 4;
    let mut b = words(&[
        0x300201,
        0,
        1 | ((flags as u32) << 8),
        count,
        start as u32,
        28,
    ]);
    b.resize(48, 0);
    b.extend(words(&offsets));
    for idx in 0..2 {
        if compact {
            b.extend(words(&[0x03080000 | idx, idx]));
        } else {
            b.extend(words(&[8, idx, 0x03000008, idx]));
        }
    }
    finish(b)
}
const FILE: &str = "res/drawable-night/banner_image.9.png";
const KEPT: &str = "res/drawable/ic_contract.xml";
fn fixture(flags: u8, compact: bool, utf8: bool) -> Archive {
    let mut files = zip::read(&common::apk()).unwrap();
    let types = pool(&["drawable", "string", "array"], !utf8);
    let keys = pool(
        &[
            "banner_image",
            "ic_contract",
            "title_text",
            "external",
            "hello",
            "group_name",
        ],
        utf8,
    );
    let mut p = words(&[0x01200200, 0, 0x7f]);
    p.extend("demo".encode_utf16().flat_map(u16::to_le_bytes));
    p.resize(288, 0);
    put(&mut p, 268, 288);
    put(&mut p, 276, 288 + types.len() as u32);
    p.extend(types);
    p.extend(keys);
    p.extend(spec(1, &[0, 0, 0x40000000]));
    p.extend(config(flags, compact));
    p.extend(spec(2, &[0, 0, 0]));
    let mut strings = words(&[0x300201, 0, 2, 3, 60, 28]);
    strings.resize(48, 0);
    strings.extend(words(&[0, 16, 32]));
    for key in [2, 3, 4] {
        strings.extend(words(&[8, key, 0x03000008, 2]));
    }
    p.extend(finish(strings));
    p.extend(spec(3, &[0]));
    let mut array = words(&[0x300201, 0, 3, 1, 52, 28]);
    array.resize(48, 0);
    // A bag of string literals. Its value resembles a path but is not a ZIP reference.
    array.extend(words(&[0, 0x10010, 5, 0, 1, 0x01000000, 0x03000008, 3]));
    p.extend(finish(array));
    let mut table = words(&[0xc0002, 0, 1]);
    table.extend(pool(&[FILE, KEPT, "界🦋", "res/no-such-file.xml"], utf8));
    table.extend(finish(p));
    files.get_mut("resources.arsc").unwrap().data = finish(table);
    for (name, data) in [
        (FILE, "nine-patch"),
        (KEPT, "xml"),
        ("r/a.9.png", "already here"),
    ] {
        files.insert(name.into(), Entry::new(data.as_bytes().to_vec()));
    }
    files.get_mut(FILE).unwrap().stored = false;
    files
}
fn protect(input: &[u8], keep: &[String]) -> chrysalis::Result<engine::Packed> {
    engine::pack_with_options(
        input,
        profiles::create(Profile::Dex2c, None, None)?,
        PackOptions {
            obfuscate_resources: true,
            keep_res: keep,
            ..Default::default()
        },
    )
}

#[test]
fn seeded_native_apks_reproduce_resource_maps_assets_and_signatures_without_an_sdk() {
    use chrysalis::{apk::sign_v2::Scheme, profiles::NativeOptions};
    let signer = Identity::development().unwrap();
    let mut files = fixture(1, true, false);
    const ASSET: &str = "assets/offline/page";
    files.insert(ASSET.into(), Entry::new(b"same bytes".to_vec()));
    files.insert(
        "assets/offline/other".into(),
        Entry::new(b"same bytes".to_vec()),
    );
    let input = zip::write(&files).unwrap();
    let patterns = ["offline/".into()];
    let build = |profile, seed, input: &[u8]| {
        let mut opts = NativeOptions {
            split_units: Some(3),
            encrypt_strings: true,
            obfuscate_native: true,
            verify_integrity: true,
            ..Default::default()
        };
        if profile == Profile::Hybrid {
            opts.dex2c_filters.push("demo.".into());
            opts.vmp_filters.push("demo.Calc->text".into());
        }
        let pack = |so: Vec<&[u8]>| {
            engine::pack_with_options(
                input,
                profiles::create_with_options(profile, seed, None, opts.clone()).unwrap(),
                PackOptions {
                    auto_load_lib: !so.is_empty(),
                    so,
                    identity: Some(&signer),
                    sign_scheme: Some(Scheme::V2V3),
                    encrypt_assets: &patterns,
                    obfuscate_resources: true,
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let first = pack(vec![]);
        let raw: Vec<u8> = first
            .source
            .as_ref()
            .unwrap()
            .split_once("chry_anchor[320]={")
            .unwrap()
            .1
            .split_once("};")
            .unwrap()
            .0
            .split(',')
            .map(|n| n.parse().unwrap())
            .collect();
        let arm = common::integrity::envelope(&raw);
        let mut x86 = arm.clone();
        x86[18] = 62;
        pack(vec![&arm, &x86])
    };
    for profile in [Profile::Dex2c, Profile::DexVmp, Profile::Hybrid] {
        let a = build(profile, Some(91), &input);
        let b = build(profile, Some(91), &input);
        assert_eq!(a.source, b.source);
        assert_eq!(a.units, b.units);
        assert_eq!(a.resource_mapping, b.resource_mapping);
        assert!(
            a.resource_mapping
                .as_ref()
                .unwrap()
                .contains("-> r/b.9.png")
        );
        assert!(a.apk == b.apk, "seeded {profile:?} changed");
        let info = engine::verify(&a.apk, None).unwrap();
        assert_eq!(info.verified_abis, ["arm64-v8a", "x86_64"]);
        assert_eq!(info.verified_assets, 2);
        let fa = zip::read(&a.apk).unwrap();
        let nonce = &fa[ASSET].data[8..20];
        assert_ne!(nonce, &fa["assets/offline/other"].data[8..20]);
        let other = build(profile, Some(92), &input);
        assert_ne!(a.source, other.source);
        assert_ne!(nonce, &zip::read(&other.apk).unwrap()[ASSET].data[8..20]);
        if profile == Profile::Hybrid {
            files.get_mut(ASSET).unwrap().data[0] ^= 1;
            let changed = build(profile, Some(91), &zip::write(&files).unwrap());
            assert_ne!(nonce, &zip::read(&changed.apk).unwrap()[ASSET].data[8..20]);
            let random = || {
                zip::read(&build(profile, None, &input).apk).unwrap()[ASSET]
                    .data
                    .clone()
            };
            assert_ne!(random(), random());
        }
    }
}

#[test]
fn resource_ids_survive_all_three_index_encodings_and_both_string_formats() {
    for (flags, compact, utf8) in [
        (0, false, true),
        (1, true, false),
        (2, true, true),
        (2, false, false),
    ] {
        let input = zip::write(&fixture(flags, compact, utf8)).unwrap();
        let output = protect(&input, &["demo:string/ext*".into()]).unwrap();
        let info = engine::verify(&output.apk, None)
            .unwrap()
            .resources
            .unwrap();
        assert!(info.stored && info.aligned);
        assert_eq!((info.entries, info.files, info.short_paths), (6, 2, 1));
        let report = output.resource_mapping.unwrap();
        for line in [
            "KEY  0x7f010000 demo:drawable/banner_image -> demo:drawable/a",
            "KEEP 0x7f010002 demo:drawable/ic_contract [public-or-external]",
            "KEY  0x7f020000 demo:string/title_text",
            "demo:string/external [keep-res]",
            "demo:string/hello [dex-literal]",
            "KEY  0x7f030000 demo:array/group_name",
            "FILE res/drawable-night/banner_image.9.png -> r/b.9.png",
        ] {
            assert!(report.contains(line), "{report}");
        }
        let files = zip::read(&output.apk).unwrap();
        assert_eq!(files[KEPT].data, b"xml");
        assert_eq!(files["r/a.9.png"].data, b"already here");
        assert_eq!(files["r/b.9.png"].data, b"nine-patch");
        assert!(!files["r/b.9.png"].stored);
        assert!(!files.contains_key(FILE) && !files.contains_key("res_mapping.txt"));
        let table = &files["resources.arsc"].data;
        let encoded = |name: &str| -> Vec<u8> {
            if utf8 {
                name.as_bytes().to_vec()
            } else {
                name.encode_utf16().flat_map(u16::to_le_bytes).collect()
            }
        };
        let present = |name: &str| {
            let needle = encoded(name);
            table.windows(needle.len()).any(|s| s == needle)
        };
        assert!(!present("banner_image") && !present("title_text"));
        assert!(
            present("r/b.9.png")
                && present("external")
                && present("界🦋")
                && present("res/no-such-file.xml")
        );
    }
}

#[test]
fn a_public_reference_or_string_literal_keeps_a_shared_file() {
    for public in [true, false] {
        let mut files = fixture(1, true, true);
        let b = &mut files.get_mut("resources.arsc").unwrap().data;
        let pos = if public {
            let config = b
                .windows(12)
                .position(|s| s == words(&[0x300201, 72, 0x101]))
                .unwrap();
            config + 56 + 8 + 4
        } else {
            let bag = b
                .windows(20)
                .position(|s| s == words(&[0x10010, 5, 0, 1, 0x01000000]))
                .unwrap();
            bag + 24
        };
        put(b, pos, 0);
        let out = protect(&zip::write(&files).unwrap(), &[]).unwrap();
        assert!(
            out.resource_mapping
                .unwrap()
                .contains(&format!("KEEP {FILE} "))
        );
        assert_eq!(zip::read(&out.apk).unwrap()[FILE].data, b"nine-patch");
        assert_eq!(out.coverage.resources.unwrap().renamed_files, 0);
    }
}

#[test]
fn malformed_or_dangling_resource_entries_fail_even_after_valid_signing() {
    let id = Identity::development().unwrap();
    let mut files = fixture(1, true, true);
    let original = files["resources.arsc"].data.clone();
    let index = |needle: &[u8]| {
        original
            .windows(needle.len())
            .position(|v| v == needle)
            .unwrap()
    };
    let spec = index(&words(&[0x100202, 28, 1]));
    let config = index(&words(&[0x300201, 72, 0x101]));
    let entry = config + 56;
    let pkg = index(&0x01200200u32.to_le_bytes());
    let bag = index(&words(&[0x10010, 5, 0, 1, 0x01000000]));
    let check = |files: &Archive| {
        let zip = zip::write(files).unwrap();
        assert!(engine::inspect(&zip).is_err());
        assert!(protect(&zip, &[]).is_err());
        assert!(engine::verify(&id.sign(&zip).unwrap(), None).is_err());
    };
    for (pos, bad) in [
        (4, 8),
        (8, 3),
        (12 + 20, 4),
        (12 + 28, u32::MAX),
        (pkg + 276, 0),
        (spec + 12, 1),
        (config + 16, 0),
        (config + 52, 0),
        (entry, 0x0308ffff),
        (entry, 0xff080000),
        (entry + 4, u32::MAX),
        (bag + 12, u32::MAX),
    ] {
        let mut b = original.clone();
        put(&mut b, pos, bad);
        files.get_mut("resources.arsc").unwrap().data = b;
        check(&files);
    }
    files.get_mut("resources.arsc").unwrap().data = original;
    files.remove(FILE);
    check(&files);
}

#[test]
fn selectors_sidecar_and_bundle_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let input = zip::write(&fixture(0, false, true)).unwrap();
    let run = |from: &str, to: &str, extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_chrysalis"))
            .current_dir(dir.path())
            .args([
                "pack",
                from,
                "-o",
                to,
                "--profile",
                "dex2c",
                "--emit-c",
                "src",
            ])
            .args(extra)
            .output()
            .unwrap()
    };
    let mapping = dir.path().join("res_mapping.txt");
    fs::write(dir.path().join("in.apk"), &input).unwrap();
    fs::write(dir.path().join("in.aab"), common::bundle::input(false)).unwrap();
    let flags = [
        "--obfuscate-resources",
        "--keep-res",
        "res/**/banner_*.9.png",
        "--keep-res",
        "title_text",
    ];
    let out = run("in.apk", "out.apk", &flags);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = fs::read_to_string(&mapping).unwrap();
    assert!(
        text.contains("KEEP res/drawable-night/banner_image.9.png [keep-res]")
            && text.contains("string/title_text [keep-res]")
    );
    let old = fs::read(dir.path().join("out.apk")).unwrap();
    use sha2::{Digest, Sha256};
    assert!(text.ends_with(&format!("# APK SHA-256 {:x}\n", Sha256::digest(&old))));
    for (name, args) in [
        ("in.aab", &flags[..]),
        ("in.apk", &["--keep-res", "x"]),
        (
            "in.apk",
            &["--obfuscate-resources", "--keep-res", "../unsafe"],
        ),
    ] {
        let out = run(name, "out.apk", args);
        assert!(!out.status.success());
        if name == "in.aab" {
            assert!(String::from_utf8_lossy(&out.stderr).contains("resources.pb"));
        }
        assert_eq!(fs::read(dir.path().join("out.apk")).unwrap(), old);
        assert_eq!(fs::read_to_string(&mapping).unwrap(), text);
    }
    assert!(!run("in.apk", "res_mapping.txt", &flags).status.success());
    fs::write(&mapping, &input).unwrap();
    assert!(!run("res_mapping.txt", "out.apk", &flags).status.success());
    assert_eq!(fs::read(&mapping).unwrap(), input);
}

#[test]
fn aapt2_reads_the_same_ids_and_styled_resources_after_renaming() {
    let Some(aapt) = std::env::var_os("AAPT2") else {
        eprintln!("AAPT2 not set, skipping resource tool interoperability");
        return;
    };
    let jar = std::env::var_os("ANDROID_JAR").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let run = |cmd: &mut Command| {
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{cmd:?}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let root = tmp.path();
    let flat = root.join("compiled.zip");
    let apk = root.join("resources.apk");
    run(Command::new(&aapt)
        .args(["compile", "--dir", "tests/device/res", "-o"])
        .arg(&flat));
    run(Command::new(&aapt)
        .args(["link", "-I"])
        .arg(jar)
        .args(["--manifest", "tests/device/AndroidManifest.xml", "-o"])
        .arg(&apk)
        .arg(&flat));
    let mut files = zip::read(&fs::read(&apk).unwrap()).unwrap();
    files.insert("classes.dex".into(), Entry::new(common::dex(39)));
    let output = protect(
        &zip::write(&files).unwrap(),
        &["string/external_*".to_owned()],
    )
    .unwrap();
    let mapping = output.resource_mapping.unwrap();
    assert!(
        mapping.contains("string/app_name [manifest]")
            && mapping.contains("string/external_badge [keep-res]")
    );
    assert!(mapping.contains("FILE res/layout/result_screen.xml -> r/"));
    let dest = root.join("out.apk");
    fs::write(&dest, &output.apk).unwrap();
    let dump = |path: &Path| run(Command::new(&aapt).args(["dump", "resources"]).arg(path));
    let ids = |text: &str| {
        text.lines()
            .filter_map(|s| {
                s.trim()
                    .strip_prefix("resource ")?
                    .split_once('/')
                    .map(|(a, _)| a.to_owned())
            })
            .collect::<Vec<_>>()
    };
    let before = dump(&apk);
    let after = dump(&dest);
    assert_eq!(ids(&before), ids(&after));
    assert!(ids(&after).len() >= 13 && after.contains("r/a.xml") && after.contains("r/b.xml"));
    assert!(after.contains("15 native methods") && after.contains("Chrysalis v1.0.0"));
    assert!(!after.contains("result_screen"));
    for path in ["r/a.xml", "r/b.xml"] {
        let xml = run(Command::new(&aapt)
            .args(["dump", "xmltree", "--file", path])
            .arg(&dest));
        assert!(xml.contains("E: "));
    }
    let info = engine::inspect(&output.apk).unwrap().resources.unwrap();
    assert_eq!(info.short_paths, 2);
    eprintln!(
        "AAPT2 read {} resource IDs, styled values and both renamed XML files",
        info.entries
    );
}
