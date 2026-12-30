mod common;

use chrysalis::{
    apk::{
        sign_v2::{self, Scheme},
        zip::{self, Entry},
    },
    dex::writer,
    engine::{self, PackOptions},
    profiles::{self, NativeOptions, Profile},
};
use common::{bundle::*, integrity::envelope};
use std::{fs, process::Command};

fn pack(
    input: &[u8],
    profile: Profile,
    libs: Vec<&[u8]>,
    assets: bool,
    auto: bool,
) -> chrysalis::Result<engine::Packed> {
    let mut options = NativeOptions {
        encrypt_strings: true,
        ..Default::default()
    };
    if profile == Profile::Hybrid {
        options.dex2c_filters.push("demo.".into());
        options.vmp_filters.push("demo.Calc->text".into());
    }
    let patterns = ["base/assets/asset-check/*.bin".into()];
    engine::pack_with_options(
        input,
        profiles::create_with_options(
            profile,
            (profile != Profile::Dex2c).then_some(5505),
            None,
            options,
        )?,
        PackOptions {
            so: libs,
            auto_load_lib: auto,
            encrypt_assets: if assets { &patterns } else { &[] },
            ..Default::default()
        },
    )
}

fn template(input: &[u8], profile: Profile) -> Vec<u8> {
    let source_only = pack(input, profile, vec![], true, false).unwrap();
    let info = engine::verify(&source_only.apk, None).unwrap();
    assert!(info.encrypted_assets.is_empty() && info.bundle_digest_verified);
    let c = source_only.source.unwrap();
    assert!(!c.contains("#define CHRYSALIS_INTEGRITY"));
    assert!(c.contains("#define CHRYSALIS_BUNDLE"));
    assert!(!c.contains("hello"));
    let mut slot: Vec<u8> = c
        .split_once("chry_anchor[112]={")
        .unwrap()
        .1
        .split_once("};")
        .unwrap()
        .0
        .split(',')
        .map(|s| s.parse().unwrap())
        .collect();
    assert_eq!(slot.len(), 48);
    slot.resize(112, 0);
    envelope(&slot)
}

#[test]
fn abi_contract_includes_base_and_feature_splits_but_not_bundle_metadata() {
    let arm = envelope(&[]);
    let mut x86 = arm.clone();
    x86[18] = 62;
    let mut conflict = files(true);
    conflict.insert(
        "feature/lib/arm64-v8a/libchrysalis_native.so".into(),
        Entry::new(arm.clone()),
    );
    let error = pack(
        &zip::write(&conflict).unwrap(),
        Profile::Dex2c,
        vec![&arm],
        false,
        false,
    )
    .err()
    .unwrap();
    assert!(error.to_string().contains("existing native library"));
    for module in ["base", "feature"] {
        let mut files = zip::read(&input(true)).unwrap();
        files.insert(
            format!("{module}/lib/x86_64/libapp.so"),
            Entry::new(x86.clone()),
        );
        files.insert(
            "BUNDLE-METADATA/lib/other/libmeta.so".into(),
            Entry::new(vec![]),
        );
        let input = zip::write(&files).unwrap();
        let result = pack(&input, Profile::DexVmp, vec![&arm], false, false);
        let error = result.err().unwrap().to_string();
        assert!(
            error.contains("x86_64") && error.contains("--allow-missing-abi"),
            "{error}"
        );
        let covered = pack(&input, Profile::DexVmp, vec![&arm, &x86], false, false).unwrap();
        assert!(covered.coverage.native_warnings.is_empty());
        let limited = engine::pack_with_options(
            &input,
            profiles::create(Profile::Dex2c, None, None).unwrap(),
            PackOptions {
                so: vec![&arm],
                allow_missing_abi: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            limited
                .coverage
                .native_warnings
                .iter()
                .any(|s| s.contains("x86_64"))
        );
    }
}

#[test]
fn native_profiles_preserve_other_modules_and_protobuf() {
    let original = input(true);
    let before = zip::read(&original).unwrap();
    let inspected = engine::inspect(&original).unwrap();
    assert_eq!(inspected.format, "aab");
    assert_eq!(inspected.manifest.factory.as_deref(), Some(".MyFactory"));
    assert_eq!(inspected.dex.len(), 1);
    assert!(
        !engine::verify(&original, None)
            .unwrap()
            .bundle_digest_verified
    );
    for p in [Profile::Dex2c, Profile::DexVmp, Profile::Hybrid] {
        let arm = template(&original, p);
        let mut x86 = arm.clone();
        x86[18] = 62;
        let output = pack(&original, p, vec![&arm, &x86], true, false).unwrap();
        let r = output.coverage;
        assert_eq!(r.selected, 25);
        assert_eq!(r.encrypted_strings, 1);
        assert_eq!(r.format, "aab");
        assert!(r.methods.iter().all(|m| m.dex == "base/dex/classes.dex"));
        assert_eq!(r.native_abis, ["arm64-v8a", "x86_64"]);
        if p == Profile::Hybrid {
            assert_eq!(r.by_backend["dex-vmp"], 1);
        }
        let b = zip::read(&output.apk).unwrap();
        for path in [
            XML,
            "BundleConfig.pb",
            "base/resources.pb",
            "feature/dex/classes.dex",
            "feature/assets/image",
            "base/assets/asset-check/plain.txt",
            "BUNDLE-METADATA/com.example/build.txt",
        ] {
            assert_eq!(b[path].data, before[path].data);
        }
        assert!(!b.contains_key("META-INF/OLD.RSA"));
        assert!(!b.contains_key("META-INF/MANIFEST.MF"));
        assert!(b.contains_key("base/native.pb"));
        assert!(b[ASSET].data.starts_with(b"CHRA"));
        assert_ne!(b[ASSET].data, before[ASSET].data);
        assert_eq!(b[ARM].offset % 16384, 0);
        assert_eq!(b[X86].offset % 16384, 0);
        assert_eq!(&b[ARM].data[120..], &b[X86].data[120..]);
        assert!(sign_v2::verify(&output.apk).is_err());
        let info = engine::verify(&output.apk, None).unwrap();
        assert!(!info.dex_signature_check && info.dex_certificate_sha256.is_none());
        assert!(
            info.aligned
                && info.bundle_digest_verified
                && !info.integrity_verified
                && !info.has_integrity
        );
        assert_eq!(info.certificate_sha256, None);
        assert_eq!(info.sign_scheme, None);
        assert_eq!(info.verified_abis, ["arm64-v8a", "x86_64"]);
        assert_eq!(info.verified_assets, 2);
        assert_eq!(info.encrypted_assets, r.encrypted_assets);
        assert_eq!(info.libraries, [ARM, X86]);
        assert_eq!(info.dex[0].native_methods, 26);
    }
}

#[test]
fn bootstrap_adds_one_base_dex_and_preserves_component_delegation() {
    for custom in [false, true] {
        let mut src = files(custom);
        let mut second = common::dex(39);
        let at = second
            .windows(11)
            .position(|s| s == b"Ldemo/Calc;")
            .unwrap();
        second[at + 9] = b'z';
        writer::seal(&mut second).unwrap();
        src.insert("base/dex/classes2.dex".into(), Entry::new(second));
        let original = zip::write(&src).unwrap();
        let lib = envelope(b"module");
        let out = pack(&original, Profile::Dex2c, vec![&lib], false, true).unwrap();
        assert_eq!(out.coverage.selected, 50);
        let info = engine::verify(&out.apk, None).unwrap();
        assert_eq!(info.dex.len(), 3);
        assert_eq!(info.dex[2].file, "base/dex/classes3.dex");
        assert!(info.auto_load_lib);
        assert!(!info.dex_signature_check && !out.coverage.dex_signature_check);
        let m = info.manifest;
        assert_eq!(
            m.factory.as_deref(),
            Some("org.chrysalis.bootstrap.ChrysalisBootstrapFactory")
        );
        if custom {
            assert_eq!(m.application.as_deref(), Some("demo.App"));
            assert_eq!(m.metadata["chrysalis.originalApplication"], "demo.App");
            assert_eq!(m.metadata["chrysalis.originalFactory"], ".MyFactory");
        } else {
            assert_eq!(
                m.application.as_deref(),
                Some("org.chrysalis.bootstrap.ChrysalisBootstrapApp")
            );
            assert!(m.metadata.is_empty());
        }
        let b = zip::read(&out.apk).unwrap();
        assert!(b[XML].data.windows(16).any(|s| s == b"unknown-app-data"));
    }
}

#[test]
fn content_checks_are_distinct_from_apk_signatures() {
    let original = input(false);
    let profile = Profile::Hybrid;
    let arm = template(&original, profile);
    let mut x86 = arm.clone();
    x86[18] = 62;
    let run = || {
        pack(&original, profile, vec![&arm, &x86], true, true)
            .unwrap()
            .apk
    };
    let packed = run();
    let mut b = zip::read(&packed).unwrap();
    assert_eq!(
        packed,
        run(),
        "seeded encrypted bundles must match byte-for-byte"
    );
    for (path, offset, reason) in [
        (ASSET, 25, "authentication failed"),
        (X86, 120 + 48, "inconsistent bundle asset keys"),
        ("feature/assets/image", 1, "checksum mismatch"),
        ("base/resources.pb", 5, "checksum mismatch"),
    ] {
        b.get_mut(path).unwrap().data[offset] ^= 1;
        let bad = zip::write(&b).unwrap();
        let err = engine::verify(&bad, None).unwrap_err().to_string();
        assert!(err.contains(reason), "{err}");
        b.get_mut(path).unwrap().data[offset] ^= 1;
    }
    assert!(pack(&original, profile, vec![&b[ARM].data], true, true).is_err());
    assert!(pack(&original, profile, vec![&arm], false, true).is_err());
    assert!(pack(&original, Profile::DexVmp, vec![&arm], true, true).is_err());
    assert!(pack(&packed, profile, vec![], false, false).is_err());
    // Upload signing may add JAR entries and change ZIP compression.
    b.insert("META-INF/UPLOAD.SF".into(), Entry::new(vec![4]));
    b.get_mut(ASSET).unwrap().stored = false;
    assert!(
        engine::verify(&zip::write(&b).unwrap(), None)
            .unwrap()
            .bundle_digest_verified
    );
    b.remove("BUNDLE-METADATA/org.chrysalis/contents.v1");
    assert!(engine::verify(&zip::write(&b).unwrap(), None).is_err());
}

#[test]
fn malformed_or_ambiguous_inputs_and_unsupported_signing_options_fail() {
    for (path, data) in [
        ("AndroidManifest.xml", vec![]),
        ("classes.dex", vec![]),
        ("base/dex/classes3.dex", vec![]),
        ("base/dex/classes1.dex", vec![]),
        ("base/dex/odd.dex", vec![]),
        (XML, vec![10, 255, 128]),
        ("BundleConfig.pb", vec![0]),
        ("base/native.pb", vec![10, 1, 0]),
        ("base/assets.pb", vec![255]),
    ] {
        let mut b = files(false);
        b.insert(path.into(), Entry::new(data));
        assert!(engine::inspect(&zip::write(&b).unwrap()).is_err(), "{path}");
    }
    for path in ["BundleConfig.pb", XML, "base/dex/classes.dex"] {
        let mut b = files(false);
        b.remove(path);
        assert!(
            engine::verify(&zip::write(&b).unwrap(), None).is_err(),
            "{path}"
        );
    }
    let original = input(false);
    let id = sign_v2::Identity::development().unwrap();
    for options in [
        PackOptions {
            identity: Some(&id),
            ..Default::default()
        },
        PackOptions {
            sign_scheme: Some(Scheme::V2),
            ..Default::default()
        },
        PackOptions {
            sign_scheme: Some(Scheme::V2V3),
            ..Default::default()
        },
    ] {
        assert!(
            engine::pack_with_options(
                &original,
                profiles::create(Profile::Dex2c, None, None).unwrap(),
                options
            )
            .is_err()
        );
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("in.data"), &original).unwrap();
    let cli = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_chrysalis"))
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };
    for flag in [
        "--verify-integrity",
        "--sign-scheme=v2",
        "--sign-scheme=v2+v3",
    ] {
        let output = cli(&[
            "pack",
            "in.data",
            "--profile",
            "dex2c",
            "--emit-c",
            "src",
            "-o",
            "out.aab",
            flag,
        ]);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("AAB"));
        assert!(!dir.join("out.aab").exists());
    }
    assert!(
        cli(&[
            "pack",
            "in.data",
            "--profile",
            "dex-vmp",
            "--emit-c",
            "src",
            "-o",
            "out.aab"
        ])
        .status
        .success()
    );
    for action in ["inspect", "verify"] {
        let out = cli(&[action, "out.aab", "--json"]);
        assert!(out.status.success());
        let info: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(info["format"], "aab");
        assert_eq!(info["bundle_digest_verified"], action == "verify");
    }
}
