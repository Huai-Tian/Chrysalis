mod common;

use chrysalis::{
    apk::zip,
    dex::writer,
    engine,
    profiles::{self, Profile},
};
use std::fs;

#[test]
fn split_count_does_not_renumber_vm_entries_or_shuffle_the_stream() {
    let build = |n| {
        let options = profiles::NativeOptions {
            split_units: Some(n),
            encrypt_strings: true,
            obfuscate_native: true,
            ..Default::default()
        };
        let compiler =
            profiles::create_with_options(Profile::DexVmp, Some(18), None, options).unwrap();
        common::source_build(&common::apk(), compiler, None)
    };
    let sources = |packed: engine::Packed| packed.source.unwrap() + &packed.units.concat();
    let one = sources(build(1));
    let many = sources(build(8));
    for label in [
        "cvm_entry[]=",
        "cvm_stream[]=",
        "method_mask[32]=",
        "uint8_t cipher[]=",
        "uint8_t mask[]=",
    ] {
        fn array_sites<'a>(source: &'a str, label: &str) -> Vec<&'a str> {
            source
                .split(label)
                .skip(1)
                .map(|v| v.split_once("};").unwrap().0)
                .collect()
        }
        let first = array_sites(&one, label);
        assert!(!first.is_empty(), "{label}");
        assert_eq!(first, array_sites(&many, label), "{label}");
    }
}

#[test]
fn auto_splits_across_dex_files_and_registers_each_class_once() {
    let mut files = zip::read(&common::apk()).unwrap();
    let mut other = common::dex(39);
    let pos = other.windows(11).position(|s| s == b"Ldemo/Calc;").unwrap();
    other[pos + 9] = b'z';
    writer::seal(&mut other).unwrap();
    files.insert("classes2.dex".into(), zip::Entry::new(other));
    let out = common::source_build(
        &zip::write(&files).unwrap(),
        profiles::create(Profile::DexVmp, Some(42), None).unwrap(),
        None,
    );
    assert_eq!(out.coverage.selected, 50);
    assert_eq!(out.coverage.native_units, 2);
    assert_eq!(out.units.len(), 1);
    let main = out.source.as_ref().unwrap();
    assert_eq!(
        main.matches("static const JNINativeMethod chry_methods_")
            .count(),
        2
    );
    assert!(main.contains("JNI_OnLoad") && main.contains("cvm_stream[]"));
    assert!(!out.units[0].contains("JNI_OnLoad") && !out.units[0].contains("cvm_stream[]"));
    assert_eq!(main.matches("case 0: {").count(), 1);
    assert!(!out.units[0].contains("case 0: {"));
}

#[test]
fn explicit_split_links_and_executes_every_backend() {
    let dir = tempfile::tempdir().unwrap();
    for profile in ["dex2c", "dex-vmp", "hybrid"] {
        let path = dir.path().join(profile);
        let mut args = vec!["--encrypt-strings", "--split-units", "4", "--seed", "812"];
        if profile != "dex-vmp" {
            args.push("--obfuscate-native");
        }
        if profile == "hybrid" {
            args.extend([
                "--dex2c-filter",
                "demo.",
                "--vmp-filter",
                "demo.Calc->text,demo.Calc->catcher,demo.Calc->sparse",
            ]);
        }
        let (apk, report) = common::build(&path, profile, &args);
        common::native(&apk, &report);
        assert_eq!(report["native_units"], 4);
        let cmake = fs::read_to_string(path.join("CMakeLists.txt")).unwrap();
        let mut all = fs::read_to_string(path.join("chrysalis_native.c")).unwrap();
        for name in common::host::extra_sources(&path) {
            assert_eq!(cmake.matches(&name).count(), 1);
            let unit = fs::read_to_string(path.join(name)).unwrap();
            assert!(unit.contains("JNICALL native_"));
            all += &unit;
        }
        assert_eq!(all.matches("JNICALL JNI_OnLoad(").count(), 1);
        assert_eq!(all.matches("->RegisterNatives(").count(), 1);
        assert_eq!(
            all.matches("switch (raw_op)").count(),
            usize::from(profile != "dex2c")
        );
        assert!(!all.contains("hello"));
        common::host::run(&path);
        common::host::assert_masked_object(&path, b"hello");
        // A second export must never pick up stale methods in the build graph.
        let (_, single) = common::build(&path, "dex2c", &["--split-units", "1"]);
        assert_eq!(single["native_units"], 1);
        let cmake = fs::read_to_string(path.join("CMakeLists.txt")).unwrap();
        assert!(!cmake.contains("chrysalis_unit_") && !cmake.contains("GLOB"));
    }
}

#[test]
fn requested_units_are_capped_at_the_number_of_selected_methods() {
    let dir = tempfile::tempdir().unwrap();
    let (_, report) = common::build(dir.path(), "dex2c", &["--split-units", "1024"]);
    assert_eq!(report["native_units"], report["selected"]);
    assert_eq!(common::host::extra_sources(dir.path()).len(), 24);
    for file in common::host::extra_sources(dir.path()) {
        let source = fs::read_to_string(dir.path().join(file)).unwrap();
        assert_eq!(source.matches("JNICALL native_").count(), 1);
    }
    let (_, empty) = common::build(dir.path(), "hybrid", &["--split-units", "1024"]);
    assert_eq!(empty["selected"], 0);
    assert_eq!(empty["native_units"], 1);
}
