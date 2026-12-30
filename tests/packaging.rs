mod common;

use chrysalis::{
    apk::{sign_v2::Identity, zip},
    engine,
};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn run(dir: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_chrysalis"))
        .current_dir(dir)
        .args([
            "pack",
            "in.apk",
            "-o",
            "out.apk",
            "--profile",
            "hybrid",
            "--dex2c-filter",
            "demo.",
            "--vmp-filter",
            "demo.Calc->text",
            "--encrypt-strings",
        ])
        .args(extra)
        .output()
        .unwrap()
}

fn input(dir: &Path) {
    let mut files = zip::read(&common::apk()).unwrap();
    for name in ["assets/p/a.bin", "assets/p/b.jpg", "assets/w/x.bin"] {
        files.insert(name.into(), zip::Entry::new(b"same plaintext".to_vec()));
    }
    fs::write(dir.join("in.apk"), zip::write(&files).unwrap()).unwrap();
}

fn success(output: Output) -> serde_json::Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn precalculated_libraries_have_unique_targets_and_one_shared_record() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    input(dir);
    let flags = [
        "--encrypt-assets",
        "assets/p/*.bin",
        "--encrypt-assets",
        "w/",
        "--verify-integrity",
    ];
    success(run(dir, &[&flags[..], &["--emit-c", "src"]].concat()));
    let source = fs::read_to_string(dir.join("src/chrysalis_native.c")).unwrap();
    let mut template: Vec<u8> = source
        .split_once("chry_anchor[288]={")
        .unwrap()
        .1
        .split_once("};")
        .unwrap()
        .0
        .split(',')
        .map(|b| b.parse().unwrap())
        .collect();
    assert_eq!(template.len(), 48);
    template.resize(288, 0);
    let arm = common::integrity::envelope(&template);
    let mut x64 = arm.clone();
    x64[18] = 62;
    fs::write(dir.join("one.so"), &arm).unwrap();
    fs::write(dir.join("two.so"), &x64).unwrap();
    let report = success(run(
        dir,
        &[
            &flags[..],
            &["--so", "two.so", "--so", "one.so", "--auto-load-lib"],
        ]
        .concat(),
    ));
    assert_eq!(
        report["native_abis"],
        serde_json::json!(["arm64-v8a", "x86_64"])
    );
    assert_eq!(
        report["encrypted_assets"],
        serde_json::json!(["assets/p/a.bin", "assets/w/x.bin"])
    );
    assert_eq!(fs::read(dir.join("one.so")).unwrap(), arm);
    assert_eq!(fs::read(dir.join("two.so")).unwrap(), x64);
    let apk = fs::read(dir.join("out.apk")).unwrap();
    let info = engine::verify(&apk, None).unwrap();
    assert!(info.auto_load_lib && info.integrity_verified);
    assert_eq!(info.verified_abis, ["arm64-v8a", "x86_64"]);
    assert_eq!(info.verified_assets, 2);
    assert!(info.native_library_offsets.values().all(|n| n % 16384 == 0));
    let files = zip::read(&apk).unwrap();
    let a = "lib/arm64-v8a/libchrysalis_native.so";
    let b = "lib/x86_64/libchrysalis_native.so";
    assert_eq!(files[a].data[120..], files[b].data[120..]);
    assert_eq!(files["assets/p/b.jpg"].data, b"same plaintext");
    assert_ne!(files["assets/p/a.bin"].data, files["assets/w/x.bin"].data);
    assert!(files["assets/p/a.bin"].data.starts_with(b"CHRA"));
    let mut bad = x64.clone();
    bad[112..120].copy_from_slice(&4096_u64.to_le_bytes());
    fs::write(dir.join("unaligned.so"), bad).unwrap();
    for (names, reason) in [
        (["one.so", "one.so"], "duplicate native library"),
        (["one.so", "unaligned.so"], "16 KiB"),
    ] {
        let output = run(
            dir,
            &[&flags[..], &["--so", names[0], "--so", names[1]]].concat(),
        );
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(reason));
        assert_eq!(fs::read(dir.join("out.apk")).unwrap(), apk);
    }
}

#[test]
fn invalid_options_do_not_overwrite_output() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    input(dir);
    fs::write(dir.join("out.apk"), "preserve").unwrap();
    fs::write(dir.join("not-a-directory"), "file").unwrap();
    for args in [
        vec!["--emit-c", "not-a-directory"],
        vec!["--emit-c", "source", "--split-units", "0"],
        vec!["--emit-c", "source", "--split-units", "1025"],
        vec!["--emit-c", "source", "--allow-missing-abi"],
        vec!["--ndk", "missing"],
        vec!["--abi", "arm64-v8a"],
        vec!["--ndk", "missing", "--abi", "arm64-v8a"],
        vec!["--ndk", "missing", "--abi", "arm64-v8a,arm64-v8a"],
        vec!["--ndk", "missing", "--abi", "../arm64-v8a"],
        vec!["--ndk", "missing", "--abi", "x86", "--so", "test.so"],
        vec!["--so", "in.apk", "--so", "out.apk"],
        vec!["--emit-c", "source", "--encrypt-assets", "assets/missing"],
        vec![
            "--emit-c",
            "source",
            "--encrypt-assets",
            "assets/../classes.dex",
        ],
    ] {
        let entries = fs::read_dir(dir).unwrap().count();
        let output = run(dir, &args);
        assert!(!output.status.success(), "{args:?}");
        assert_eq!(fs::read(dir.join("out.apk")).unwrap(), b"preserve");
        assert_eq!(
            fs::read_dir(dir).unwrap().count(),
            entries,
            "leaked a temporary artifact"
        );
    }
}

/// Set CHRYSALIS_TEST_NDK to exercise the real four-target toolchain in addition to the fixtures.
#[test]
fn ndk_single_command_and_inactive_abi_tampering() {
    let Ok(ndk) = std::env::var("CHRYSALIS_TEST_NDK") else {
        eprintln!("CHRYSALIS_TEST_NDK not set, skipping NDK cross-compilation");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    input(dir);
    let report = success(run(
        dir,
        &[
            "--ndk",
            &ndk,
            "--abi",
            "x86_64,arm64-v8a,armeabi-v7a,x86",
            "--split-units",
            "4",
            "--obfuscate-native",
            "--obfuscate-resources",
            "--sign-scheme",
            "v2+v3",
            "--auto-load-lib",
            "--encrypt-assets",
            "p/",
            "--encrypt-assets",
            "w/",
        ],
    ));
    assert_eq!(report["verify_integrity"], true);
    assert_eq!(report["native_units"], 4);
    assert_eq!(
        report["native_abis"],
        serde_json::json!(["arm64-v8a", "armeabi-v7a", "x86", "x86_64"])
    );
    let apk = fs::read(dir.join("out.apk")).unwrap();
    let meta = engine::verify(&apk, None).unwrap();
    assert_eq!(report["obfuscate_native"], true);
    assert_eq!(meta.verified_abis.len(), 4);
    eprintln!("four ABI NDK native obfuscation, v2+v3 and assets verified");
    assert_eq!(meta.verified_assets, 3);
    assert!(dir.join("res_mapping.txt").is_file());
    assert_eq!(fs::read_dir(dir).unwrap().count(), 3);
    let mut files = zip::read(&apk).unwrap();
    let signer = Identity::development().unwrap();
    // Missing one ABI must be detected before trusting any other library.
    files.remove("lib/x86/libchrysalis_native.so");
    let signed = signer.sign(&zip::write(&files).unwrap()).unwrap();
    assert!(
        engine::verify(&signed, None)
            .unwrap_err()
            .to_string()
            .contains("positions")
    );
}

#[test]
fn app_libraries_keep_their_bytes_and_expose_abi_and_load_warnings() {
    use chrysalis::profiles::{self, Profile};
    let mut files = zip::read(&common::apk()).unwrap();
    let name = "lib/x86_64/libfixture.so";
    let mut external = common::integrity::envelope(&[]);
    external[18] = 62;
    external[112..120].copy_from_slice(&4096_u64.to_le_bytes());
    files.insert(name.into(), zip::Entry::new(external.clone()));
    let input = zip::write(&files).unwrap();
    let arm = common::integrity::envelope(&[]);
    let rejected = engine::pack(
        &input,
        profiles::create(Profile::Dex2c, None, None).unwrap(),
        None,
        Some(&arm),
    )
    .err()
    .unwrap()
    .to_string();
    assert!(rejected.contains("x86_64") && rejected.contains("--allow-missing-abi"));
    let packed = engine::pack_with_options(
        &input,
        profiles::create(Profile::Dex2c, None, None).unwrap(),
        engine::PackOptions {
            so: vec![&arm],
            allow_missing_abi: true,
            ..Default::default()
        },
    )
    .unwrap();
    let report = engine::verify(&packed.apk, None).unwrap();
    assert!(report.aligned);
    assert_eq!(packed.coverage.native_warnings, report.native_warnings);
    assert!(
        report
            .native_warnings
            .iter()
            .any(|s| s.contains(name) && s.contains("16 KiB"))
    );
    assert!(
        report
            .native_warnings
            .iter()
            .any(|s| s.contains("x86_64") && s.contains("no libchrysalis_native.so"))
    );
    let result = zip::read(&packed.apk).unwrap();
    assert_eq!(result[name].data, external);
    assert_eq!(result[name].offset % 16384, 0);
}

#[test]
fn abi_preflight_covers_ndk_and_prebuilt_but_allows_source_only_or_empty_selection() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let mut files = zip::read(&common::apk()).unwrap();
    let arm = common::integrity::envelope(&[]);
    let mut x86 = arm.clone();
    x86[18] = 62;
    files.insert("lib/x86_64/libapp.so".into(), zip::Entry::new(x86.clone()));
    files.insert(
        "assets/lib/other/ignored.so".into(),
        zip::Entry::new(vec![]),
    );
    fs::write(dir.join("in.apk"), zip::write(&files).unwrap()).unwrap();
    fs::write(dir.join("arm.so"), arm).unwrap();
    fs::write(dir.join("x86_64.so"), x86).unwrap();
    for args in [
        vec!["--ndk", "absent", "--abi", "arm64-v8a"],
        vec!["--so", "arm.so"],
    ] {
        let result = run(dir, &args);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(!result.status.success() && !dir.join("out.apk").exists());
        assert!(
            stderr.contains("x86_64") && stderr.contains("--allow-missing-abi"),
            "{stderr}"
        );
    }
    let override_report = success(run(dir, &["--so", "arm.so", "--allow-missing-abi"]));
    assert_eq!(
        override_report["native_warnings"].as_array().unwrap().len(),
        1
    );
    let covered = success(run(dir, &["--so", "arm.so", "--so", "x86_64.so"]));
    assert!(covered.get("native_warnings").is_none());
    let empty = success(run(dir, &["--so", "arm.so", "--filter", "Lnone/"]));
    assert_eq!(empty["selected"], 0);
    success(run(dir, &["--emit-c", "src"]));
}
