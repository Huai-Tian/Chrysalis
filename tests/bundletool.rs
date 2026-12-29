//! SDK integration. The ordinary synthetic bundle suite needs no Android SDK.
use chrysalis::{
    apk::zip::{self, Entry},
    engine,
};
use std::{env, fs, path::Path, process::Command};

fn run(cmd: &mut Command) {
    let out = cmd.output().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    assert!(
        out.status.success(),
        "{cmd:?}\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn module(dir: &Path) {
    let android = env::var_os("ANDROID_JAR").expect("ANDROID_JAR for aapt2 and D8");
    let aapt = env::var_os("AAPT2").expect("AAPT2 binary");
    let d8 = env::var_os("D8_JAR").expect("D8_JAR");
    fs::write(
        dir.join("AndroidManifest.xml"),
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android"
        package="demo.example" android:versionCode="5">
        <uses-sdk android:minSdkVersion="34" android:targetSdkVersion="36"/>
        <application android:name="android.app.Application"
            android:appComponentFactory="android.app.AppComponentFactory"
            android:extractNativeLibs="false" android:label="Chrysalis Bundle"/>
        </manifest>"#,
    )
    .unwrap();
    run(Command::new(aapt)
        .current_dir(dir)
        .args(["link", "--proto-format", "-I"])
        .arg(&android)
        .args(["--manifest", "AndroidManifest.xml", "-o", "resources.zip"]));
    run(Command::new("javac")
        .args(["--release", "11", "-d"])
        .arg(dir)
        .args([
            "runtime/annotations/ChrysalisNative.java",
            "runtime/annotations/ChrysalisSkip.java",
            "runtime/annotations/ChrysalisVmp.java",
            "tests/common/MathBox.java",
        ]));
    run(Command::new("java")
        .current_dir(dir)
        .arg("-cp")
        .arg(d8)
        .args([
            "com.android.tools.r8.D8",
            "--release",
            "--min-api",
            "34",
            "--lib",
        ])
        .arg(&android)
        .args(["--output", ".", "demo/MathBox.class"]));
    let mut module = zip::read(&fs::read(dir.join("resources.zip")).unwrap()).unwrap();
    let manifest = module.remove("AndroidManifest.xml").unwrap();
    module.insert("manifest/AndroidManifest.xml".into(), manifest);
    module.insert(
        "dex/classes.dex".into(),
        Entry::new(fs::read(dir.join("classes.dex")).unwrap()),
    );
    module.insert(
        "assets/test/payload".into(),
        Entry::new(b"Hello, bundle!".to_vec()),
    );
    fs::write(dir.join("base.zip"), zip::write(&module).unwrap()).unwrap();
}

#[test]
fn sdk_aab_upload_signing_universal_and_device_splits() {
    let Some(jar) = env::var_os("BUNDLETOOL_JAR") else {
        eprintln!("BUNDLETOOL_JAR not set, skipping official AAB interoperability");
        return;
    };
    let jar = fs::canonicalize(jar).unwrap();
    let ndk = env::var_os("CHRYSALIS_TEST_NDK").expect("NDK for bundle test");
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    module(dir);
    let bundletool = |args: &[&str]| {
        run(Command::new("java")
            .current_dir(dir)
            .arg("-jar")
            .arg(&jar)
            .args(args))
    };
    let read = |name: &str| fs::read(dir.join(name)).unwrap();
    bundletool(&[
        "build-bundle",
        "--modules=base.zip",
        "--output=original.aab",
    ]);
    let original = engine::verify(&read("original.aab"), None).unwrap();
    assert_eq!(original.manifest.package.as_deref(), Some("demo.example"));
    run(Command::new(env!("CARGO_BIN_EXE_chrysalis"))
        .current_dir(dir)
        .args([
            "pack",
            "original.aab",
            "-o",
            "protected.aab",
            "--profile",
            "hybrid",
            "--dex2c-filter",
            "demo.",
            "--vmp-filter",
            "demo.MathBox->nested",
            "--obfuscate-native",
            "--encrypt-strings",
            "--encrypt-assets",
            "assets/test/",
            "--auto-load-lib",
            "--ndk",
        ])
        .arg(ndk)
        .args(["--abi", "arm64-v8a,armeabi-v7a,x86,x86_64"]));
    let info = engine::verify(&read("protected.aab"), None).unwrap();
    assert!(info.resources.is_none() && !dir.join("res_mapping.txt").exists());
    assert!(info.bundle_digest_verified && info.auto_load_lib && !info.integrity_verified);
    assert_eq!(info.verified_assets, 1);
    assert_eq!(
        info.verified_abis,
        ["arm64-v8a", "armeabi-v7a", "x86", "x86_64"]
    );
    assert!(
        info.native_library_offsets
            .values()
            .all(|off| off % 16384 == 0)
    );
    assert_eq!(
        info.manifest.metadata["chrysalis.originalFactory"],
        "android.app.AppComponentFactory"
    );
    assert_eq!(
        info.manifest.metadata["chrysalis.originalApplication"],
        "android.app.Application"
    );
    bundletool(&["validate", "--bundle=protected.aab"]);
    // Only an ephemeral directory and test key, independent of ~/.android.
    run(Command::new("keytool").current_dir(dir).args([
        "-genkeypair",
        "-keyalg",
        "RSA",
        "-keysize",
        "2048",
        "-alias",
        "test",
        "-dname",
        "CN=Chrysalis Test",
        "-storetype",
        "PKCS12",
        "-keystore",
        "test.p12",
        "-storepass",
        "chrysalis",
        "-keypass",
        "chrysalis",
        "-validity",
        "30",
        "-noprompt",
    ]));
    run(Command::new("jarsigner").current_dir(dir).args([
        "-keystore",
        "test.p12",
        "-storepass",
        "chrysalis",
        "-signedjar",
        "upload.aab",
        "protected.aab",
        "test",
    ]));
    run(Command::new("jarsigner")
        .current_dir(dir)
        .args(["-verify", "upload.aab"]));
    let checked = engine::verify(&read("upload.aab"), None).unwrap();
    assert!(checked.bundle_digest_verified && checked.sign_scheme.is_none());
    let build = |mode: &str, output: &str| {
        bundletool(&[
            "build-apks",
            "--bundle=upload.aab",
            mode,
            output,
            "--ks=test.p12",
            "--ks-key-alias=test",
            "--ks-pass=pass:chrysalis",
            "--key-pass=pass:chrysalis",
        ])
    };
    build("--mode=universal", "--output=universal.apks");
    let set = zip::read(&read("universal.apks")).unwrap();
    let delivered = &set["universal.apk"].data;
    let apk = engine::verify(delivered, None).unwrap();
    assert!(apk.sign_scheme.is_some() && apk.certificate_sha256.is_some());
    assert!(!apk.integrity_verified && !apk.bundle_digest_verified);
    assert_eq!(apk.verified_assets, 1);
    assert_eq!(apk.verified_abis, info.verified_abis);
    assert_eq!(apk.format, "apk");
    assert!(apk.auto_load_lib);
    assert_eq!(apk.dex.len(), 2);
    assert_eq!(apk.libraries.len(), 4);
    assert_eq!(apk.encrypted_assets, ["assets/test/payload"]);
    let base = zip::read(&read("protected.aab")).unwrap();
    let universal = zip::read(delivered).unwrap();
    for name in apk.libraries.iter().chain(apk.encrypted_assets.iter()) {
        assert_eq!(universal[name].data, base[&format!("base/{name}")].data);
    }
    fs::write(dir.join("device.json"),r#"{"supportedAbis":["arm64-v8a"],"supportedLocales":["en"],"screenDensity":420,"sdkVersion":35}"#).unwrap();
    build("--device-spec=device.json", "--output=device.apks");
    let mut native = vec![];
    for (path, entry) in zip::read(&read("device.apks")).unwrap() {
        if path.ends_with(".apk") {
            native.extend(
                zip::read(&entry.data)
                    .unwrap()
                    .into_keys()
                    .filter(|s| s.ends_with(".so")),
            );
        }
    }
    assert_eq!(native, ["lib/arm64-v8a/libchrysalis_native.so"]);
    eprintln!(
        "bundletool validated four ABIs, upload-signed bundle, universal APK and arm64 device splits"
    );
}
