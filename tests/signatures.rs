mod common;
use chrysalis::{
    apk::{
        sign_v2::{self, Identity, Scheme},
        zip,
    },
    engine,
};
use std::{fs, ops::Range, process::Command};

const V2: u32 = 0x7109871a;
const V3: u32 = 0xf05368c0;

fn word(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

fn pair(bytes: &[u8], id: u32) -> Range<usize> {
    let cd = word(bytes, bytes.len() - 6);
    let start = cd - 8 - word(bytes, cd - 24);
    let mut at = start + 8;
    while at < cd - 24 {
        let end = at + 8 + word(bytes, at);
        if word(bytes, at + 8) == id as usize {
            return at..end;
        }
        at = end;
    }
    panic!("missing pair {id:x}");
}

// Keep all signed ZIP sections unchanged while changing only the signing block.
fn replace_v3(apk: &[u8], replacement: &[u8]) -> Vec<u8> {
    let mut out = apk.to_vec();
    let cd = word(apk, apk.len() - 6);
    let start = cd - 8 - word(apk, cd - 24);
    let range = pair(apk, V3);
    let next = cd - range.len() + replacement.len();
    out.splice(range, replacement.iter().copied());
    for at in [start, next - 24] {
        out[at..at + 8].copy_from_slice(&((next - start - 8) as u64).to_le_bytes());
    }
    let end = out.len() - 6;
    out[end..end + 4].copy_from_slice(&(next as u32).to_le_bytes());
    out
}

#[test]
fn dual_signature_binds_both_signers_and_sdk_ranges() {
    let identity = Identity::development().unwrap();
    let unsigned = common::apk();
    let legacy = identity.sign(&unsigned).unwrap();
    assert_eq!(
        legacy,
        identity
            .sign_with_scheme(&unsigned, Scheme::default())
            .unwrap()
    );
    let (cert, scheme) = sign_v2::verify_schemes(&legacy).unwrap();
    assert_eq!(scheme, Scheme::V2);
    let dual = identity.sign_with_scheme(&unsigned, Scheme::V2V3).unwrap();
    assert_eq!(
        sign_v2::verify_schemes(&dual).unwrap(),
        (cert, Scheme::V2V3)
    );
    assert_eq!(
        engine::verify(&dual, None).unwrap().sign_scheme,
        Some(Scheme::V2V3)
    );
    let v3 = pair(&dual, V3);
    let mut bad = dual.clone();
    // Locate the unsigned SDK range immediately after the signed data.
    let signed_size = v3.start + 12 + 4 + 4;
    let sdk = signed_size + 4 + word(&dual, signed_size);
    assert_eq!(
        (word(&dual, sdk), word(&dual, sdk + 4)),
        (28, i32::MAX as usize)
    );
    for offset in [sdk, sdk + 4, signed_size + 16, v3.start + 16] {
        bad[offset] ^= 1;
        assert!(sign_v2::verify(&bad).is_err());
        bad[offset] ^= 1;
    }
    let other = Identity::development()
        .unwrap()
        .sign_with_scheme(&unsigned, Scheme::V2V3)
        .unwrap();
    let mixed = replace_v3(&dual, &other[pair(&other, V3)]);
    assert!(
        sign_v2::verify(&mixed)
            .unwrap_err()
            .to_string()
            .contains("certificates differ")
    );
    let duplicate = replace_v3(&dual, &dual[v3.clone()].repeat(2));
    assert!(sign_v2::verify(&duplicate).is_err());
    let stripped = replace_v3(&dual, &[]);
    assert!(sign_v2::verify(&stripped).is_err());
    let mut wrong_v3 = dual.clone();
    let mut wrong_v2 = dual.clone();
    // Each pair ends in the LP-encoded RSA-2048 SPKI. Change a signature byte before it.
    wrong_v2[pair(&dual, V2).end - 4 - 294 - 1] ^= 1;
    wrong_v3[v3.end - 4 - 294 - 1] ^= 1;
    let mut changed = dual.clone();
    changed[zip::read(&dual).unwrap()["resources.arsc"].offset] ^= 1;
    for negative in [&wrong_v2, &wrong_v3, &changed] {
        assert!(sign_v2::verify(negative).is_err());
    }
    if let Some(jar) = std::env::var_os("APKSIG_JAR") {
        let dir = tempfile::tempdir().unwrap();
        let mut run = Command::new("java");
        run.arg("-cp").arg(jar).arg("tests/common/CheckV3.java");
        for (name, bytes) in [
            ("dual", dual),
            ("altered", changed),
            ("signature", wrong_v3),
            ("stripped", stripped),
        ] {
            let path = dir.path().join(format!("{name}.apk"));
            fs::write(&path, bytes).unwrap();
            run.arg(path);
        }
        assert!(run.status().unwrap().success());
    }
}

#[test]
fn independently_verify_apksigner_output_with_app_minimum() {
    let Some(jar) = std::env::var_os("APKSIG_JAR") else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    // More than 128 pages to force a second level of Verity hashes.
    let mut files = zip::read(&common::apk()).unwrap();
    files.insert("assets/large".into(), zip::Entry::new(vec![91; 1_100_000]));
    fs::write(dir.join("input.apk"), zip::write(&files).unwrap()).unwrap();
    let keytool = Command::new("keytool")
        .current_dir(dir)
        .args([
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
        ])
        .output()
        .unwrap();
    assert!(keytool.status.success(), "{keytool:?}");
    let sign = Command::new("java")
        .current_dir(dir)
        .arg("-jar")
        .arg(fs::canonicalize(jar).unwrap())
        .args([
            "sign",
            "--ks",
            "test.p12",
            "--ks-key-alias",
            "test",
            "--ks-pass",
            "pass:chrysalis",
            "--min-sdk-version",
            "24",
            "--v1-signing-enabled",
            "false",
            "--v2-signing-enabled",
            "true",
            "--v3-signing-enabled",
            "true",
            "--v4-signing-enabled",
            "false",
            "--verity-enabled",
            "true",
            "--out",
            "official.apk",
            "input.apk",
        ])
        .output()
        .unwrap();
    assert!(sign.status.success(), "{sign:?}");
    let bytes = fs::read(dir.join("official.apk")).unwrap();
    assert_eq!(sign_v2::verify_schemes(&bytes).unwrap().1, Scheme::V2V3);
    let mut rejected = bytes.clone();
    let field = pair(&bytes, V3).start + 20;
    let sdk = field + 4 + word(&bytes, field);
    rejected[sdk] ^= 1;
    assert!(sign_v2::verify_schemes(&rejected).is_err());
    for id in [V2, V3] {
        let start = pair(&bytes, id).start + 20;
        let sequence = start + 4 + word(&bytes, start) + if id == V3 { 8 } else { 0 };
        let first = sequence + 4;
        let second = first + 4 + word(&bytes, first);
        assert_eq!(word(&bytes, first + 4), 0x0103);
        assert_eq!(word(&bytes, second + 4), 0x0421);
        // Change only the secondary signature, leaving the normal signature
        // and both signed content digests untouched.
        let mut bad = bytes.clone();
        bad[second + 12] ^= 1;
        assert!(sign_v2::verify_schemes(&bad).is_err());
    }
}
