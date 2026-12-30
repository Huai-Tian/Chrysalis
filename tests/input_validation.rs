//! Independent boundary fixtures for public archive and manifest readers.
mod common;

use chrysalis::{
    apk::{axml, sign_v2, zip},
    engine,
};
use std::fs;
use std::process::Command;

fn patch(b: &mut [u8], p: usize, n: usize) {
    b[p..p + 4].copy_from_slice(&u32::try_from(n).unwrap().to_le_bytes());
}

fn read(b: &[u8], p: usize) -> usize {
    u32::from_le_bytes(b[p..p + 4].try_into().unwrap()) as usize
}

fn one(name: &str, data: &[u8], stored: bool) -> Vec<u8> {
    let mut entry = zip::Entry::new(data.to_vec());
    entry.stored = stored;
    zip::write(&zip::Archive::from([(name.to_owned(), entry)])).unwrap()
}

#[test]
fn zip_rejects_unsafe_local_and_central_names_and_special_files() {
    for path in [
        "",
        "/",
        "/abs",
        "a//b",
        "a/./b",
        "../b",
        "a/..",
        r"a\..\b",
        "a/.. /b",
        "C:/bad",
        "a/b:stream",
        "a/\0b",
        "a/\nb",
    ] {
        let entry = zip::Entry::new(vec![]);
        assert!(
            zip::write(&zip::Archive::from([(path.into(), entry)])).is_err(),
            "{path:?}"
        );
        if !path.is_empty() {
            let mut b = one(&"a".repeat(path.len()), &[], true);
            let cd = read(&b, b.len() - 6);
            for off in [30, cd + 46] {
                b[off..off + path.len()].copy_from_slice(path.as_bytes());
            }
            assert!(zip::read(&b).is_err(), "{path:?}");
        }
    }
    assert!(zip::read(&one("assets/", &[], false)).is_ok());
    let mut b = one("assets/a", b"text", true);
    let cd = read(&b, b.len() - 6);
    b[cd + 5] = 3;
    b[cd + 41] = 0xa0;
    assert!(zip::read(&b).is_err());
}

#[test]
fn streaming_descriptors_must_belong_to_their_member() {
    for marker in [true, false] {
        let mut b = one("assets/file", b"content", false);
        let cd = read(&b, b.len() - 6);
        let mut record = Vec::new();
        if marker {
            record.extend(0x08074b50u32.to_le_bytes());
        }
        record.extend(&b[14..26]);
        b[14..26].fill(0);
        b[6] |= 8;
        b[cd + 8] |= 8;
        assert!(zip::read(&b).is_err());
        let next = cd + record.len();
        b.splice(cd..cd, record);
        let end = b.len() - 6;
        patch(&mut b, end, next);
        assert_eq!(zip::read(&b).unwrap()["assets/file"].data, b"content");
        b[next - 1] ^= 1;
        assert!(zip::read(&b).is_err());
    }
}

#[test]
fn decompression_requires_a_final_block_and_exact_lengths() {
    // A non-final STORED deflate block. All expected data and its CRC are present.
    let mut b = one("a", b"hi", false);
    let cd = read(&b, b.len() - 6);
    b.splice(31..cd, [0, 2, 0, 253, 255, b'h', b'i']);
    let cd = 38;
    let end = b.len() - 6;
    patch(&mut b, end, cd);
    patch(&mut b, 18, 7);
    patch(&mut b, cd + 20, 7);
    assert!(zip::read(&b).is_err());
    b[31] = 1;
    assert_eq!(zip::read(&b).unwrap()["a"].data, b"hi");
    for len in [0, 1, 3, u32::MAX as usize] {
        patch(&mut b, 22, len);
        patch(&mut b, cd + 24, len);
        assert!(zip::read(&b).is_err());
    }
    let data = vec![3; 65536];
    assert_eq!(zip::read(&one("a", &data, false)).unwrap()["a"].data, data);
}

#[test]
fn invalid_zip_and_signature_extents_are_errors() {
    let mut b = one("test", b"test", true);
    let cd = read(&b, b.len() - 6);
    for p in [cd + 42, cd + 24, cd + 20, b.len() - 10, b.len() - 6] {
        let mut invalid = b.clone();
        patch(&mut invalid, p, u32::MAX as usize);
        assert!(zip::read(&invalid).is_err());
    }
    let signer = sign_v2::Identity::development().unwrap();
    let signed = signer.sign(&b).unwrap();
    let signed_cd = read(&signed, signed.len() - 6);
    for p in [cd, cd + 8, signed_cd - 24] {
        let mut invalid = signed.clone();
        invalid[p..p + 8].fill(255);
        assert!(sign_v2::verify(&invalid).is_err());
    }
    patch(&mut b, cd + 42, cd);
    assert!(signer.sign(&b).is_err());
}

#[test]
fn axml_rejects_ambiguous_pools_attributes_and_namespaces() {
    let xml = common::manifest(true);
    let root = 8 + read(&xml, 12);
    for (p, v) in [
        (16, u32::MAX as usize),
        (20, 1),
        (32, 48),
        (36, 1),
        (root + 12, 99),
        (root + 16, 99),
        (root + 36, 99),
        (root + 44, 99),
        (root + 48, 0x03000004),
        (root + 52, 99),
    ] {
        let mut bad = xml.clone();
        patch(&mut bad, p, v);
        assert!(axml::parse(&bad).is_err(), "at {p}");
    }
    let mut bad = xml.clone();
    let a = root + 36;
    bad.splice(a..a, xml[a..a + 20].iter().copied());
    patch(&mut bad, root + 4, 76);
    patch(&mut bad, root + 28, 2);
    patch(&mut bad, 4, xml.len() + 20);
    assert!(axml::parse(&bad).is_err());
    // Insert a CDATA node inside the manifest. Validate the embedded Res_value,
    // including its reserved byte and its string index, just like an attribute.
    let at = root + 56;
    let mut text = xml.clone();
    let node = [0x00100104u32, 28, 1, u32::MAX, 3, 0x03000008, 3];
    text.splice(at..at, node.into_iter().flat_map(u32::to_le_bytes));
    patch(&mut text, 4, xml.len() + 28);
    axml::parse(&text).unwrap();
    for (p, v) in [
        (at + 16, 999),
        (at + 20, 0x03010008),
        (at + 20, 0xff000008),
        (at + 24, 999),
    ] {
        let mut bad = text.clone();
        patch(&mut bad, p, v);
        assert!(axml::parse(&bad).is_err(), "text field {p}");
    }
    let mut edited = axml::edit(&xml, Some("demo.App"), None).unwrap();
    let n = edited.len();
    patch(&mut edited, n - 4, 0);
    assert!(axml::parse(&edited).is_err());
}

#[test]
fn bundle_rejects_invalid_directory_records_and_ambiguous_values() {
    let mut files = common::bundle::files(false);
    let entry = files.get_mut("base/assets.pb").unwrap();
    let offset = entry.data.windows(6).position(|a| a == b"assets").unwrap();
    entry.data[offset + 7] = b':';
    assert!(engine::inspect(&zip::write(&files).unwrap()).is_err());

    let mut files = common::bundle::files(false);
    let xml = &mut files.get_mut(common::bundle::XML).unwrap().data;
    // The package attribute has two conflicting oneof alternatives in compiled_item.
    let pos = xml.windows(4).position(|p| p == b"demo").unwrap();
    assert_eq!(xml[pos - 2], 0x1a);
    xml[pos - 2..pos + 4].copy_from_slice(&[0x32, 4, 0x12, 0, 0x1a, 0]);
    assert!(engine::inspect(&zip::write(&files).unwrap()).is_err());
}

#[test]
fn emitted_files_never_truncate_inputs_or_link_targets() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let input = common::apk();
    let run = |name: &str, output: &str| {
        Command::new(env!("CARGO_BIN_EXE_chrysalis"))
            .current_dir(dir)
            .args([
                "pack",
                name,
                "--profile",
                "dex2c",
                "--emit-c",
                ".",
                "--split-units",
                "4",
                "-o",
                output,
            ])
            .output()
            .unwrap()
    };
    fs::write(dir.join("input.apk"), &input).unwrap();
    for name in [
        "coverage.json",
        "chrysalis_native.c",
        "chrysalis_unit_0003.c",
        "CMakeLists.txt",
    ] {
        fs::write(dir.join(name), &input).unwrap();
        assert!(!run(name, "out.apk").status.success());
        assert!(!run("input.apk", name).status.success());
        assert_eq!(fs::read(dir.join(name)).unwrap(), input);
    }
    assert!(!run("input.apk", "missing/../input.apk").status.success());
    assert!(
        !run("input.apk", "missing/../coverage.json")
            .status
            .success()
    );
    assert_eq!(fs::read(dir.join("input.apk")).unwrap(), input);
    assert!(!dir.join("missing").exists());
    let clash = Command::new(env!("CARGO_BIN_EXE_chrysalis"))
        .current_dir(dir)
        .args([
            "pack",
            "input.apk",
            "--profile",
            "dex2c",
            "--emit-c",
            "both",
            "-o",
            "both",
        ])
        .output()
        .unwrap();
    assert!(!clash.status.success());
    assert!(!dir.join("both").exists());
    fs::hard_link(dir.join("input.apk"), dir.join("chrysalis_jni_rt.h")).unwrap();
    let result = run("input.apk", "out.apk");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(dir.join("input.apk")).unwrap(), input);
}

#[test]
fn existing_extraction_key_blocks_all_outputs() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    fs::write(dir.join("input.apk"), common::apk()).unwrap();
    fs::write(dir.join("saved.apk.key"), b"keep").unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_chrysalis"))
        .current_dir(dir)
        .args([
            "pack",
            "input.apk",
            "--profile",
            "method-extract",
            "--emit-c",
            "report",
            "-o",
            "saved.apk",
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert_eq!(fs::read(dir.join("saved.apk.key")).unwrap(), b"keep");
    assert!(!dir.join("saved.apk").exists());
    assert!(!dir.join("report").exists());
}

#[test]
fn dex_sections_are_enforced_after_recomputing_both_checksums() {
    use chrysalis::dex::{parser::Dex, writer};
    let bytes = common::dex(39);
    let dex = Dex::parse(&bytes).unwrap();
    let code = *dex.codes.keys().next().unwrap();
    let strings = read(&bytes, 60);
    let protos = read(&bytes, 76);
    let class = read(&bytes, 100);
    let map = read(&bytes, 52);
    let name = read(&bytes, strings);
    let no_args = (0..dex.protos.len())
        .map(|i| protos + i * 12 + 8)
        .find(|&p| read(&bytes, p) == 0)
        .unwrap();
    for (p, value) in [
        (strings, code),
        (strings + 4, name),
        (no_args, code),
        (code + 8, strings),
        (code + 12, u32::MAX as usize),
        (class + 12, map),
        (class + 20, code),
        (class + 24, name),
        (class + 28, code),
        (map, u32::MAX as usize),
        (map + 4, 0x10000),
        (44, 20),
        (48, code),
    ] {
        let mut changed = bytes.clone();
        patch(&mut changed, p, value);
        writer::seal(&mut changed).unwrap();
        assert!(Dex::parse(&changed).is_err(), "field {p} -> {value}");
    }
}

#[test]
fn dex_bad_operands_never_reach_either_backend() {
    use chrysalis::dex::{disasm, parser::Dex, writer};
    let bytes = common::dex(39);
    let mut dex = Dex::parse(&bytes).unwrap();
    let m = dex.classes[0]
        .methods
        .iter()
        .find(|m| dex.methods[m.idx].name == "loop")
        .unwrap();
    let proto = &dex.protos[dex.methods[m.idx].proto];
    let array = dex.types.iter().position(|t| t == "[I").unwrap() as u16;
    let mut code = dex.codes[&m.code_off].clone();
    for words in [
        vec![0x22, array, 0x0f],
        vec![0x61, 0, 0x0f],
        vec![0x38, 0, 0x0f],
        vec![0x28, 0x0f],
        vec![0x29, 0, 0x0f],
        vec![0x103, 0, 0, 0x0f],
    ] {
        code.words = words;
        assert!(disasm::decode(&dex, &code, proto).is_err());
    }
    let changes = writer::Changes::from([(m.idx, writer::Change::Native)]);
    dex.codes.get_mut(&m.code_off).unwrap().range = 0..usize::MAX;
    assert!(writer::rewrite(&dex, &changes).is_err());
}

#[test]
fn native_library_rejects_virtual_address_wrap() {
    use chrysalis::profiles::{self, Profile};
    let mut elf = common::integrity::envelope(&[]);
    elf[80..88].copy_from_slice(&(u64::MAX - 16383).to_le_bytes());
    elf[104..112].copy_from_slice(&16384u64.to_le_bytes());
    let profile = profiles::create(Profile::Dex2c, None, None).unwrap();
    let err = engine::pack(&common::apk(), profile, None, Some(&elf))
        .err()
        .unwrap();
    assert!(err.to_string().contains("LOAD extent"));
}
