mod common;
#[path = "common/signature_probe.rs"]
mod signature_probe;
use chrysalis::{
    apk::zip,
    dex::{
        disasm::{self, Bridge, DalvikInsn},
        parser::Dex,
    },
    engine,
    profiles::{self, NativeOptions, Profile},
};
use std::{fs, path::Path, process::Command};

fn execute(cmd: &mut Command) {
    let output = cmd.output().unwrap();
    eprint!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "{cmd:?}");
    for stream in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(stream);
        assert!(
            !text.contains("WARNING in native method") && !text.contains("WARNING: JNI"),
            "{cmd:?}: {text}"
        );
    }
}

fn d8(jar: &Path, input: &Path, dest: &Path) {
    fs::create_dir_all(dest).unwrap();
    execute(
        Command::new("java")
            .arg("-cp")
            .arg(jar)
            .args([
                "com.android.tools.r8.D8",
                "--release",
                "--min-api",
                "34",
                "--output",
            ])
            .arg(dest)
            .arg(input),
    );
}

#[cfg(windows)]
fn link(dir: &Path) -> std::path::PathBuf {
    use std::os::windows::process::CommandExt;
    let setup = common::host::vcvars().expect("MSVC x64 setup");
    common::host::response_file(dir);
    execute(Command::new("cmd.exe").current_dir(dir).env("TEST_VCVARS",setup)
        .args(["/d","/c"])
        .raw_arg(r#"call "%TEST_VCVARS%" >nul && cl.exe /nologo /std:c11 /O2 /WX /TC /LD /D_CRT_SECURE_NO_WARNINGS /I"%JAVA_HOME%\include" /I"%JAVA_HOME%\include\win32" chrysalis_native.c @units.rsp /Fe:probe.dll"#));
    dir.join("probe.dll")
}
#[cfg(not(windows))]
fn link(dir: &Path) -> std::path::PathBuf {
    let home = std::env::var_os("JAVA_HOME").expect("JDK root");
    let include = Path::new(&home).join("include");
    execute(
        Command::new("cc")
            .current_dir(dir)
            .args([
                "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-I",
            ])
            .arg(&include)
            .arg("-I")
            .arg(include.join(if cfg!(target_os = "macos") {
                "darwin"
            } else {
                "linux"
            }))
            .args(common::host::extra_sources(dir))
            .args(["chrysalis_native.c", "-lm", "-o", "probe.so"]),
    );
    dir.join("probe.so")
}

// Extra interoperability check, opt in with D8_JAR and JAVA_HOME.
#[test]
fn android_d8_and_real_jni() {
    let Some(jar) = std::env::var_os("D8_JAR") else {
        eprintln!("D8_JAR not set, Android interoperability check disabled");
        return;
    };
    let jar = Path::new(&jar);
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    for file in ["MathBox", "JniProbe"] {
        let mut compiler = Command::new("javac");
        compiler.args(["--release", "11", "-d"]).arg(dir.join(file));
        if file == "MathBox" {
            for marker in ["Native", "Vmp", "Skip"] {
                compiler.arg(format!("runtime/annotations/Chrysalis{marker}.java"));
            }
        }
        execute(compiler.arg(format!("tests/common/{file}.java")));
    }
    d8(
        jar,
        &dir.join("MathBox/demo/MathBox.class"),
        &dir.join("dex"),
    );
    let mut files = zip::read(&common::apk()).unwrap();
    files.insert(
        "assets/multiple-chunks".into(),
        zip::Entry::new(vec![42; 1_100_000]),
    );
    files.get_mut("classes.dex").unwrap().data = fs::read(dir.join("dex/classes.dex")).unwrap();
    // Do not silently lose instruction coverage if the SDK changes D8 lowering.
    let dex = Dex::parse(&files["classes.dex"].data).unwrap();
    for name in ["locked", "nested", "filled", "filledRange"] {
        let m = dex
            .classes
            .iter()
            .flat_map(|c| &c.methods)
            .find(|m| dex.methods[m.idx].name == name)
            .unwrap();
        let code = &dex.codes[&m.code_off];
        let ir = disasm::decode(&dex, code, &dex.protos[dex.methods[m.idx].proto]).unwrap();
        if name.starts_with("filled") {
            let (opcode, length) = if name == "filled" {
                (0x24, 3)
            } else {
                (0x25, 6)
            };
            assert_eq!(code.words[0] & 255, opcode);
            assert!(
                matches!(&ir.instructions[0], DalvikInsn::Jni { op: Bridge::FilledArray { args, .. }, .. } if args.len() == length)
            );
        } else {
            assert!(!ir.handlers.is_empty());
            for direction in [true, false] {
                assert!(
                    ir.instructions.iter().any(
                        |i| matches!(i, DalvikInsn::Monitor {enter, ..} if *enter == direction)
                    )
                );
            }
        }
    }
    let input = zip::write(&files).unwrap();
    for (profile, seed) in [
        (Profile::Dex2c, None),
        (Profile::DexVmp, None),
        (Profile::Hybrid, None),
        (Profile::MethodExtract, None),
        (Profile::Dex2c, Some(7)),
        (Profile::Dex2c, Some(42)),
        (Profile::DexVmp, Some(7)),
        (Profile::DexVmp, Some(42)),
        (Profile::Hybrid, Some(7)),
        (Profile::Hybrid, Some(42)),
    ] {
        let path = dir.join(format!("{profile:?}-{seed:?}"));
        eprintln!("D8 + JVM {profile:?}, obfuscation seed {seed:?}");
        let key = (profile == Profile::MethodExtract).then_some([9; 32]);
        let mut options = NativeOptions {
            split_units: (seed == Some(42)).then_some(4),
            obfuscate_native: seed.is_some(),
            encrypt_strings: profile != Profile::MethodExtract,
            ..Default::default()
        };
        if profile == Profile::Hybrid {
            options.verify_integrity = true;
            options.dex2c_filters.push("demo.".into());
            options.vmp_filters.push("Ldemo/MathBox;->advance".into());
            options.vmp_filters.push("demo.MathBox->nested".into());
            options.vmp_filters.push("demo.MathBox->edges64".into());
            options.vmp_filters.push("demo.MathBox->filledRange".into());
        }
        let build = common::source_build(
            &input,
            profiles::create_with_options(profile, seed, key, options.clone()).unwrap(),
            Some("Ldemo/"),
        );
        assert_eq!(build.coverage.selected, 17, "{:?}", build.coverage);
        assert!(
            build
                .coverage
                .methods
                .iter()
                .any(|m| m.signature.contains("->skip(")
                    && m.skip_reason.as_deref() == Some("@ChrysalisSkip"))
        );
        if profile == Profile::Hybrid {
            assert_eq!(build.coverage.by_backend["dex2c"], 12);
            assert_eq!(build.coverage.by_backend["dex-vmp"], 5);
            assert_eq!(
                build
                    .coverage
                    .methods
                    .iter()
                    .filter(|m| m.selected_by == Some("annotation"))
                    .count(),
                4
            );
        }
        build.emit(&path).unwrap();
        let out = zip::read(&build.apk).unwrap();
        let rewritten = path.join("classes.dex");
        fs::write(&rewritten, &out["classes.dex"].data).unwrap();
        d8(jar, &rewritten, &path.join("roundtrip"));
        if let Some(c) = &build.source {
            let c = std::iter::once(c)
                .chain(&build.units)
                .map(String::as_str)
                .collect::<String>();
            assert_eq!(build.coverage.encrypted_strings, 2);
            assert!(!c.contains("Chrysalis_Literal_"));
            let ciphertexts: Vec<_> = c
                .split("uint8_t cipher[]=")
                .skip(1)
                .map(|s| s.split_once("};").unwrap().0)
                .collect();
            assert_eq!(ciphertexts.len(), 2);
            assert_ne!(ciphertexts[0], ciphertexts[1]);
            let lib = link(&path);
            let bytes = fs::read(&lib).unwrap();
            let text = b"Chrysalis_Literal_";
            assert!(!bytes.windows(text.len()).any(|w| w == text));
            let run = |reason: Option<&str>| {
                let mut java = Command::new("java");
                java.current_dir(&path)
                    .args(["-ea", "-Xcheck:jni", "-cp"])
                    .arg(dir.join("JniProbe"))
                    .arg("demo.JniProbe")
                    .arg(&lib);
                if let Some(reason) = reason {
                    java.arg(reason);
                }
                execute(&mut java);
            };
            if profile == Profile::Hybrid {
                let cases = common::integrity::fixtures(&input, &bytes, options);
                let apk = path.join("base.apk");
                fs::write(&lib, &cases.bound_library).unwrap();
                fs::write(&apk, &cases.valid).unwrap();
                run(None);
                for (reason, bad) in cases.invalid {
                    fs::write(&apk, bad).unwrap();
                    run(Some(reason));
                }
                if let Some((apk_bytes, image)) = cases.invalid_binding {
                    fs::write(&apk, apk_bytes).unwrap();
                    fs::write(&lib, image).unwrap();
                    run(Some(
                        "invalid native root with matching package and signer pins",
                    ));
                }
            } else {
                run(None);
            }
        }
    }
}

#[test]
fn jvm_bundle_assets_use_delivered_paths_without_an_apk_pin() {
    if std::env::var_os("JAVA_HOME").is_none() {
        eprintln!("JAVA_HOME not set, JVM bundle asset test disabled");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    compile_asset_probe(root);
    let input = common::bundle::input(false);
    let patterns = ["base/assets/asset-check/*.bin".to_string()];
    let build = |so: Vec<&[u8]>| {
        engine::pack_with_options(
            &input,
            profiles::create(Profile::Hybrid, None, None).unwrap(),
            engine::PackOptions {
                so,
                encrypt_assets: &patterns,
                ..Default::default()
            },
        )
        .unwrap()
    };
    let source = build(vec![]);
    assert!(!source.coverage.verify_integrity);
    source.emit(root).unwrap();
    let lib = link(root);
    let envelope = common::integrity::envelope(&fs::read(&lib).unwrap());
    let bundle = build(vec![&envelope]);
    let mut files = zip::read(&bundle.apk).unwrap();
    let image = files.remove(common::bundle::ARM).unwrap().data;
    fs::write(&lib, &image[120..]).unwrap();
    let delivered = files
        .into_iter()
        .filter_map(|(path, entry)| {
            path.strip_prefix("base/assets/")
                .map(|name| (format!("assets/{name}"), entry))
        })
        .collect();
    fs::write(root.join("base.apk"), zip::write(&delivered).unwrap()).unwrap();
    execute(
        Command::new("java")
            .current_dir(root)
            .args(["-Xcheck:jni", "-cp", ".", "AssetProbe"])
            .arg(lib),
    );
}

#[test]
fn offline_webview_example_compiles_against_android() {
    let Some(platform) = std::env::var_os("ANDROID_JAR") else {
        eprintln!("ANDROID_JAR not set, WebView compilation test disabled");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    execute(
        Command::new("javac")
            .args(["--release", "11", "-encoding", "UTF-8", "-classpath"])
            .arg(platform)
            .arg("-d")
            .arg(dir.path())
            .args([
                "runtime/assets_rt/ChrysalisAssets.java",
                "runtime/assets_rt/ChrysalisWebViewClient.java",
                "tests/device/WebAssetsProbe.java",
            ]),
    );
}

fn compile_asset_probe(root: &Path) {
    execute(
        Command::new("javac")
            .args(["--release", "11", "-d"])
            .arg(root)
            .args([
                "runtime/assets_rt/ChrysalisAssets.java",
                "tests/common/AssetChecks.java",
                "tests/common/AssetProbe.java",
            ]),
    );
}

/// Exercises the actual C verification gate, JNI key initialization and JCA reader.
/// Uses host libraries wrapped in ELF test headers, without requiring the Android SDK.
#[test]
fn jvm_authenticated_assets_check_all_library_records() {
    if std::env::var_os("JAVA_HOME").is_none() {
        eprintln!("JAVA_HOME not set, JVM asset test disabled");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    compile_asset_probe(root);
    let mut files = zip::read(&common::apk()).unwrap();
    let data: Vec<u8> = (0..65809).map(|i| (i * 31 + (i >> 8)) as u8).collect();
    files.insert(
        "assets/asset-check/payload.bin".into(),
        zip::Entry::new(data),
    );
    files.insert(
        "assets/asset-check/empty.bin".into(),
        zip::Entry::new(vec![]),
    );
    files.insert(
        "assets/plain.txt".into(),
        zip::Entry::new(b"unselected".to_vec()),
    );
    let input = zip::write(&files).unwrap();
    let signer = chrysalis::apk::sign_v2::Identity::development().unwrap();
    let patterns = [
        "assets/asset-check/*.bin".to_string(),
        "asset-check/empty".into(),
    ];
    let build = |libs: Vec<&[u8]>| {
        engine::pack_with_options(
            &input,
            profiles::create(Profile::Hybrid, None, None).unwrap(),
            engine::PackOptions {
                auto_load_lib: !libs.is_empty(),
                so: libs,
                encrypt_assets: &patterns,
                identity: Some(&signer),
                ..Default::default()
            },
        )
        .unwrap()
    };
    let template = build(vec![]);
    assert!(template.coverage.verify_integrity);
    template.emit(root).unwrap();
    let lib = link(root);
    let image = fs::read(&lib).unwrap();
    let arm = common::integrity::envelope(&image);
    let mut x86 = arm.clone();
    x86[18] = 62;
    // Deliberately put the second slot across a 1 MiB boundary.
    let offset = x86
        .windows(16)
        .position(|w| w == b"CHRY-INTEGRITY04")
        .unwrap();
    let preliminary = build(vec![&arm, &x86]);
    let b = "lib/x86_64/libchrysalis_native.so";
    let start = zip::read(&preliminary.apk).unwrap()[b].offset;
    let chunk = 1 << 20;
    let mut filler = vec![0; (chunk - ((start + offset + 48 + 80) % chunk)) % chunk];
    filler.extend_from_slice(&image);
    x86 = common::integrity::envelope(&filler);
    x86[18] = 62;
    let apk = build(vec![&x86, &arm]).apk;
    let meta = engine::verify(&apk, None).unwrap();
    assert_eq!(meta.verified_abis, ["arm64-v8a", "x86_64"]);
    assert_eq!(meta.verified_assets, 2);
    let mut entries = zip::read(&apk).unwrap();
    let a = "lib/arm64-v8a/libchrysalis_native.so";
    let path = "assets/asset-check/payload.bin";
    assert_eq!(entries["assets/plain.txt"].data, b"unselected");
    let bound = &entries[a].data[120..];
    let other_image = entries[b].data.len() - image.len();
    assert_eq!(bound, &entries[b].data[other_image..]);
    fs::write(&lib, bound).unwrap();
    let run = |bytes: &[u8], reject: bool| {
        fs::write(root.join("base.apk"), bytes).unwrap();
        let mut java = Command::new("java");
        java.current_dir(root)
            .args(["-Xcheck:jni", "-cp", ".", "AssetProbe"])
            .arg(&lib);
        if reject {
            java.arg("reject");
        }
        execute(&mut java);
    };
    run(&apk, false);
    // Even the same signing identity and unbound template produce a fresh asset key.
    let next = zip::read(&build(vec![&arm, &x86]).apk).unwrap();
    assert_ne!(entries[path].data, next[path].data);
    let key = |data: &[u8]| -> Vec<u8> {
        let p = data
            .windows(16)
            .position(|w| w == b"CHRY-INTEGRITY04")
            .unwrap()
            + 224;
        (0..32).map(|i| data[p + i] ^ data[p + 32 + i]).collect()
    };
    let first = key(&entries[a].data);
    assert_ne!(first, key(&next[a].data));
    assert!(!entries[a].data.windows(32).any(|w| w == first));
    // Change only the masked record of the inactive ABI and sign with the original key.
    let p = entries[b]
        .data
        .windows(16)
        .position(|w| w == b"CHRY-INTEGRITY04")
        .unwrap()
        + 48
        + 48;
    assert_eq!((entries[b].offset + p + 32) % chunk, 0);
    entries.get_mut(b).unwrap().data[p] ^= 1;
    let modified = signer.sign(&zip::write(&entries).unwrap()).unwrap();
    assert!(engine::verify(&modified, None).is_err());
    run(&modified, true);
    entries.get_mut(b).unwrap().data[p] ^= 1;
    entries.get_mut(path).unwrap().data[32] ^= 1;
    let damaged = signer.sign(&zip::write(&entries).unwrap()).unwrap();
    assert!(engine::verify(&damaged, None).is_err());
    run(&damaged, true);
}
