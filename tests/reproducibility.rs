mod common;
use chrysalis::{apk::zip, engine};
use std::{fs, path::Path, process::Command};

fn build(root: &Path, run: &str, profile: &str, aab: bool, ndk: Option<&str>) -> Vec<u8> {
    let dir = root.join(run);
    fs::create_dir_all(&dir).unwrap();
    let input = if aab {
        common::bundle::input(true)
    } else {
        let mut files = zip::read(&common::apk()).unwrap();
        files.insert(
            "assets/asset-check/page.bin".into(),
            zip::Entry::new(vec![3; 300]),
        );
        zip::write(&files).unwrap()
    };
    fs::write(dir.join("input"), input).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_chrysalis"));
    cmd.current_dir(&dir)
        .env("LOCALAPPDATA", root)
        .env("XDG_DATA_HOME", root)
        .args([
            "pack",
            "input",
            "-o",
            "output",
            "--profile",
            profile,
            "--seed",
            "2026",
            "--split-units",
            "4",
            "--encrypt-strings",
            "--obfuscate-native",
            "--emit-c",
            "src",
        ]);
    if profile == "hybrid" {
        cmd.args([
            "--dex2c-filter",
            "demo.",
            "--vmp-filter",
            "demo.Calc->text,demo.Calc->sparse",
        ]);
    }
    if !aab {
        cmd.args([
            "--obfuscate-resources",
            "--sign-scheme",
            "v2+v3",
            "--verify-integrity",
        ]);
    }
    if let Some(ndk) = ndk {
        cmd.args([
            "--ndk",
            ndk,
            "--abi",
            "arm64-v8a",
            "--auto-load-lib",
            "--encrypt-assets",
            "asset-check/",
        ]);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = fs::read(dir.join("output")).unwrap();
    let checked = engine::verify(&bytes, None).unwrap();
    assert_eq!(checked.dex_signature_check, !aab && ndk.is_some());
    if ndk.is_some() {
        assert_eq!(checked.verified_abis, ["arm64-v8a"]);
        assert_eq!(checked.integrity_verified, !aab);
        assert!(checked.verified_assets > 0 && checked.auto_load_lib);
    }
    bytes
}

fn compare(profile: &str, aab: bool, ndk: Option<&str>) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let a = build(root, "short", profile, aab, ndk);
    let b = build(root, "different length", profile, aab, ndk);
    let names = |path| {
        fs::read_dir(root.join(path))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let files = names("short/src");
    assert_eq!(files, names("different length/src"));
    for name in files {
        assert!(
            fs::read(root.join("short/src").join(&name)).unwrap()
                == fs::read(root.join("different length/src").join(&name)).unwrap(),
            "generated file differs: {name:?}"
        );
    }
    if aab {
        assert!(!root.join("Chrysalis/seeded-dev.pk8").exists());
    } else {
        assert_eq!(
            fs::read(root.join("short/res_mapping.txt")).unwrap(),
            fs::read(root.join("different length/res_mapping.txt")).unwrap()
        );
    }
    let files = zip::read(&a).unwrap();
    let again = zip::read(&b).unwrap();
    for (name, entry) in &files {
        assert!(entry.data == again[name].data, "{profile} changed {name}");
    }
    assert!(a == b, "different final bytes for {profile}, AAB={aab}");
}

#[test]
fn separate_cli_processes_share_a_local_development_signer() {
    compare("dex2c", false, None);
}

#[test]
fn parallel_first_use_agrees_on_one_private_identity_and_never_overwrites_it() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let key = root.join("Chrysalis/seeded-dev.pk8");
    fs::write(root.join("input"), common::apk()).unwrap();
    let attempt = |output: &Path| {
        Command::new(env!("CARGO_BIN_EXE_chrysalis"))
            .current_dir(root)
            .env("LOCALAPPDATA", root)
            .env("XDG_DATA_HOME", root)
            .args([
                "pack",
                "input",
                "--profile",
                "dex2c",
                "--seed",
                "7",
                "--emit-c",
                "src",
                "-o",
            ])
            .arg(output)
            .output()
            .unwrap()
    };
    assert!(!attempt(&key).status.success());
    assert!(!key.exists());
    std::thread::scope(|scope| {
        let first = scope.spawn(|| build(root, "first", "dex2c", false, None));
        let second = scope.spawn(|| build(root, "second", "dex2c", false, None));
        assert!(first.join().unwrap() == second.join().unwrap());
    });
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&key).unwrap().permissions().mode() & 0o077, 0);
    }
    let before = fs::read(&key).unwrap();
    assert!(!attempt(&key).status.success());
    assert!(before == fs::read(&key).unwrap());
    fs::write(&key, b"invalid-development-key").unwrap();
    assert!(!attempt(Path::new("broken.apk")).status.success());
    assert_eq!(fs::read(&key).unwrap(), b"invalid-development-key");
    assert!(!root.join("broken.apk").exists());
}

#[test]
fn independent_ndk_workspaces_produce_identical_signed_apks_and_unsigned_bundles() {
    let Ok(ndk) = std::env::var("CHRYSALIS_TEST_NDK") else {
        return;
    };
    for (profile, aab) in [
        ("dex2c", false),
        ("dex-vmp", false),
        ("hybrid", false),
        ("dex2c", true),
        ("dex-vmp", true),
        ("hybrid", true),
    ] {
        eprintln!("checking two independent NDK builds of {profile}, AAB={aab}");
        compare(profile, aab, Some(&ndk));
    }
}
