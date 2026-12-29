//! Build known-negative fixtures only for the bundled Android self-test.
//! The original APK's v2+v3 signature must be valid before any variant is generated.
use chrysalis::{
    Error, Result,
    apk::{
        sign_v2::{self, Identity, Scheme},
        zip,
    },
    engine,
};
use std::{fs, path::Path};

fn main() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("out/device-v1");
    let control = fs::read(root.join("Probe-control/signed.apk"))?;
    let checked = engine::verify(&control, None)?;
    if checked.manifest.package.as_deref() != Some("org.chrysalis.selftest")
        || checked.auto_load_lib
        || !checked.integrity_verified
    {
        return Err(Error::Invalid(
            "expected the manually loaded self-test control",
        ));
    }
    let mut files = zip::read(&control)?;
    let original = Identity::from_bytes(
        &fs::read(root.join("test.pk8"))?,
        &fs::read(root.join("test-cert.der"))?,
    )?;
    let unsigned = zip::write(&files)?;
    if original.sign_with_scheme(&unsigned, Scheme::V2V3)? != control {
        return Err(Error::Invalid(
            "self-test control does not match the test identity or layout",
        ));
    }
    let changed_signer = Identity::development()?.sign_with_scheme(&unsigned, Scheme::V2V3)?;
    // A matched change to both halves leaves the signer and body pins intact.
    // Mutate every ABI equally so only the native key commitment can reject it.
    let mut bad_key = zip::read(&control)?;
    for (name, entry) in &mut bad_key {
        if !name.ends_with("/libchrysalis_native.so") {
            continue;
        }
        let slot = entry
            .data
            .windows(16)
            .position(|v| v == b"CHRY-INTEGRITY06")
            .ok_or(Error::Invalid("missing native binding in test fixture"))?
            + 48;
        entry.data[slot + 48] ^= 1;
        entry.data[slot + 112] ^= 1;
    }
    let changed_binding = original.sign_with_scheme(&zip::write(&bad_key)?, Scheme::V2V3)?;
    let asset = files
        .get_mut("assets/asset-check/payload.bin")
        .ok_or(Error::Invalid("missing test asset"))?;
    if !asset.stored || !asset.data.starts_with(b"CHRA") || asset.data.len() != 65809 + 36 {
        return Err(Error::Invalid("unexpected test asset"));
    }
    asset.data[33] ^= 1;
    let changed_body = original.sign_with_scheme(&zip::write(&files)?, Scheme::V2V3)?;
    for (name, bytes, reason) in [
        ("resigned", changed_signer, "integrity signer mismatch"),
        ("modified", changed_body, "integrity package mismatch"),
        ("binding", changed_binding, "native key binding mismatch"),
    ] {
        sign_v2::verify(&bytes)?;
        if !matches!(engine::verify(&bytes,None),Err(Error::Invalid(s)) if s==reason) {
            return Err(Error::Invalid(
                "negative fixture did not fail for the expected reason",
            ));
        }
        let dir = root.join(format!("Probe-{name}"));
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("signed.apk"), bytes)?;
        fs::write(dir.join("expected.txt"), reason)?;
        println!("{name} passed APK v2+v3 verification and failed the expected binding check");
    }
    Ok(())
}
