//! Execute the actual generated onCreate instructions through our desktop
//! DEX-to-C test path. Only the Android framework boundary is stubbed. The
//! shipped provider stays ordinary DEX, with no native calls or native pin.
use super::{common, d8, execute, link};
use chrysalis::{
    apk::{sign_v2, zip},
    dex::parser::Dex,
    engine,
    profiles::{self, NativeOptions, Profile},
};
use std::{env, fs, path::Path, process::Command};

#[test]
fn d8_and_jvm_execute_the_generated_signer_check_against_real_certificates() {
    let (Some(d8_jar), Some(apksig)) = (env::var_os("D8_JAR"), env::var_os("APKSIG_JAR")) else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let input = common::apk();
    let options = NativeOptions {
        dex2c_filters: vec!["demo.".into()],
        verify_integrity: true,
        ..Default::default()
    };
    let source = engine::pack(
        &input,
        profiles::create_with_options(Profile::Hybrid, None, None, options.clone()).unwrap(),
        Some("Ldemo/"),
        None,
    )
    .unwrap()
    .source
    .unwrap();
    let mut record: Vec<u8> = source
        .split_once("chry_anchor[288]={")
        .unwrap()
        .1
        .split_once("};")
        .unwrap()
        .0
        .split(',')
        .map(|s| s.parse().unwrap())
        .collect();
    record.resize(288, 0);
    let cases = common::integrity::fixtures(&input, &record, options);
    let valid = &cases.valid;
    let other = &cases
        .invalid
        .iter()
        .find(|(name, _)| *name == "different certificate")
        .unwrap()
        .1;
    assert_ne!(
        sign_v2::verify(valid).unwrap(),
        sign_v2::verify(other).unwrap()
    );
    fs::write(dir.join("valid.apk"), valid).unwrap();
    fs::write(dir.join("other.apk"), other).unwrap();
    let mut files = zip::read(valid).unwrap();
    files.retain(|name, _| !name.ends_with(".so"));
    let stripped = sign_v2::Identity::development()
        .unwrap()
        .sign_with_scheme(&zip::write(&files).unwrap(), sign_v2::Scheme::V2V3)
        .unwrap();
    fs::write(dir.join("stripped.apk"), &stripped).unwrap();
    assert_ne!(
        sign_v2::verify(valid).unwrap(),
        sign_v2::verify(&stripped).unwrap()
    );
    assert!(engine::verify(&stripped, None).is_err());
    // Run the exact provider from the APK with no native libraries left.
    let stripped_files = zip::read(&stripped).unwrap();
    assert!(!stripped_files.keys().any(|name| name.ends_with(".so")));
    let raw = &stripped_files["classes2.dex"].data;
    assert!(raw == &files["classes2.dex"].data);
    fs::write(dir.join("classes.dex"), raw).unwrap();
    d8(
        Path::new(&d8_jar),
        &dir.join("classes.dex"),
        &dir.join("roundtrip"),
    );
    let dex = Dex::parse(raw).unwrap();
    let provider = dex
        .classes
        .iter()
        .find(|c| c.descriptor == "Lorg/chrysalis/bootstrap/ChrysalisSignatureProvider;")
        .unwrap();
    let entry = provider
        .methods
        .iter()
        .find(|m| dex.methods[m.idx].name == "onCreate")
        .unwrap();
    assert_eq!(entry.flags, 1);
    let mut compiler = profiles::create(Profile::Dex2c, None, None).unwrap();
    compiler.transform(2, &dex, entry).unwrap();
    let source = compiler.finish().unwrap().source.unwrap();
    fs::write(dir.join("chrysalis_native.c"), source).unwrap();
    fs::copy(
        "runtime/common/chrysalis_jni_rt.h",
        dir.join("chrysalis_jni_rt.h"),
    )
    .unwrap();
    let lib = link(dir);
    let src = Path::new("tests/common/signature");
    let mut javac = Command::new("javac");
    javac
        .args(["--release", "11", "-cp"])
        .arg(&apksig)
        .arg("-d")
        .arg(dir);
    for file in fs::read_dir(src).unwrap() {
        javac.arg(file.unwrap().path());
    }
    execute(&mut javac);
    let cp = env::join_paths([dir, Path::new(&apksig)]).unwrap();
    execute(
        Command::new("java")
            .current_dir(dir)
            .args(["-Xcheck:jni", "-ea", "-cp"])
            .arg(cp)
            .arg("org.chrysalis.bootstrap.SignatureProbe")
            .arg(lib),
    );
}
