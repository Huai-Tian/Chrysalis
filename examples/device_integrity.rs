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

fn validated_control(path: &Path, original: &Identity, auto: bool) -> Result<zip::Archive> {
    let control = fs::read(path)?;
    let checked = engine::verify(&control, None)?;
    if checked.manifest.package.as_deref() != Some("org.chrysalis.selftest")
        || checked.auto_load_lib != auto
        || !checked.dex_signature_check
        || !checked.integrity_verified
    {
        return Err(Error::Invalid("expected the protected self-test control"));
    }
    let files = zip::read(&control)?;
    if original.sign_with_scheme(&zip::write(&files)?, Scheme::V2V3)? != control {
        return Err(Error::Invalid(
            "self-test control does not match the test identity or layout",
        ));
    }
    Ok(files)
}

fn main() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("out/device-v11/smoke");
    let original = Identity::from_bytes(
        &fs::read(root.join("test.pk8"))?,
        &fs::read(root.join("test-cert.der"))?,
    )?;
    let mut files = validated_control(&root.join("Probe-control/signed.apk"), &original, false)?;
    let auto = validated_control(&root.join("Self-hybrid/signed.apk"), &original, true)?;
    let other = Identity::development()?;
    let resign = |entries| other.sign_with_scheme(&zip::write(entries)?, Scheme::V2V3);
    let auto_resigned = resign(&auto)?;
    let changed_signer = resign(&files)?;
    // Keep the manifest and all DEX bytes intact. The framework must reject the
    // signer in the provider before the manual loader could notice a missing SO.
    let mut stripped = zip::read(&changed_signer)?;
    for abi in ["arm64-v8a", "armeabi-v7a"] {
        stripped
            .remove(&format!("lib/{abi}/{}", engine::LIB))
            .ok_or(Error::Invalid("missing self-test library"))?;
    }
    if stripped.keys().any(|name| name.ends_with(".so")) {
        return Err(Error::Invalid("unexpected extra self-test library"));
    }
    let stripped = resign(&stripped)?;
    // A matched change to both halves leaves the signer and body pins intact.
    // Mutate every ABI equally so only the native key commitment can reject it.
    let mut bad_key = zip::read(&changed_signer)?;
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
        ("auto-resigned", auto_resigned, "integrity signer mismatch"),
        ("resigned", changed_signer, "integrity signer mismatch"),
        ("stripped", stripped, "wrong number of integrity libraries"),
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
