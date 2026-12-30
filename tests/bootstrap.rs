mod common;

use chrysalis::{
    apk::{axml, sign_v2, zip},
    dex::{parser::Dex, writer},
    engine::{self, PackOptions},
    profiles::{self, Profile},
};
fn fixture(app: Option<&str>, factory: Option<&str>) -> zip::Archive {
    let mut files = zip::read(&common::apk()).unwrap();
    let manifest = axml::edit(&common::manifest(true), app, factory).unwrap();
    files.insert("AndroidManifest.xml".into(), zip::Entry::new(manifest));
    files
}
fn with_bootstrap(
    files: &zip::Archive,
    id: &sign_v2::Identity,
) -> chrysalis::Result<engine::Packed> {
    let elf = common::integrity::envelope(&[]);
    engine::pack_with_options(
        &zip::write(files)?,
        profiles::create(Profile::Dex2c, None, None)?,
        PackOptions {
            so: vec![&elf],
            filter: Some("Ldemo/"),
            auto_load_lib: true,
            identity: Some(id),
            ..Default::default()
        },
    )
}
#[test]
fn preserve_application_and_delegate_to_original_factory() {
    let signer = sign_v2::Identity::development().unwrap();
    for (application, factory) in [
        (None, None),
        (None, Some(".FinalFactory")),
        (Some(".OriginalApp"), None),
        (Some(".OriginalApp"), Some(".FinalFactory")),
    ] {
        let input = fixture(application, factory);
        let packed = with_bootstrap(&input, &signer).unwrap();
        let checked = engine::verify(&packed.apk, None).unwrap();
        assert!(checked.auto_load_lib);
        assert!(!checked.dex_signature_check && checked.dex_certificate_sha256.is_none());
        assert_eq!(
            checked.manifest.factory.as_deref(),
            Some("org.chrysalis.bootstrap.ChrysalisBootstrapFactory")
        );
        let expected = application.unwrap_or("org.chrysalis.bootstrap.ChrysalisBootstrapApp");
        assert_eq!(checked.manifest.application.as_deref(), Some(expected));
        let metadata = checked.manifest.metadata;
        assert_eq!(
            metadata
                .get("chrysalis.originalApplication")
                .map(String::as_str),
            application
        );
        assert_eq!(
            metadata
                .get("chrysalis.originalFactory")
                .map(String::as_str),
            factory
        );
        let files = zip::read(&packed.apk).unwrap();
        let stub = Dex::parse(&files["classes2.dex"].data).unwrap();
        assert_eq!(stub.classes.len(), 1 + usize::from(application.is_none()));
        let f = stub
            .classes
            .iter()
            .find(|c| c.descriptor.ends_with("ChrysalisBootstrapFactory;"))
            .unwrap();
        assert_eq!(
            f.methods.iter().filter(|m| !m.direct).count(),
            if factory.is_some() { 6 } else { 0 }
        );
        assert!(stub.strings.iter().any(|s| s == "chrysalis_native"));
        if factory.is_some() {
            assert!(
                stub.types
                    .iter()
                    .any(|s| s == "Ldemo/fixture/FinalFactory;")
            );
        }
        assert!(with_bootstrap(&files, &signer).is_err());
    }
}
#[test]
fn verify_rejects_resigned_but_incomplete_bootstraps() {
    let id = sign_v2::Identity::development().unwrap();
    let build = with_bootstrap(&fixture(None, Some("demo.Factory")), &id).unwrap();
    let rejects = |files: zip::Archive| {
        let apk = id.sign(&zip::write(&files).unwrap()).unwrap();
        sign_v2::verify(&apk).unwrap();
        assert!(engine::verify(&apk, None).is_err());
    };
    for entry in ["classes2.dex", "lib/arm64-v8a/libchrysalis_native.so"] {
        let mut files = zip::read(&build.apk).unwrap();
        files.remove(entry);
        rejects(files);
    }
    let mut files = zip::read(&build.apk).unwrap();
    let bytes = &mut files.get_mut("classes2.dex").unwrap().data;
    let start = bytes
        .windows(16)
        .position(|s| s == b"chrysalis_native")
        .unwrap();
    bytes[start] = b'X';
    writer::seal(bytes).unwrap();
    Dex::parse(bytes).unwrap();
    rejects(files);
    let mut files = zip::read(&build.apk).unwrap();
    let xml = &mut files.get_mut("AndroidManifest.xml").unwrap().data;
    let name: Vec<_> = "demo.Factory"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let start = xml.windows(name.len()).position(|b| b == name).unwrap();
    xml[start] = b'X';
    rejects(files);
}
#[test]
fn command_requires_complete_identity_and_library() {
    for args in [
        vec!["--sign-cert", "identity.pem"],
        vec!["--sign-key", "key.pk8"],
        vec!["--auto-load-lib"],
    ] {
        let result = std::process::Command::new(env!("CARGO_BIN_EXE_chrysalis"))
            .args(["pack", "in.apk", "-o", "output.apk", "--profile", "dex2c"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
    }
}

#[test]
fn output_cannot_replace_signing_material_or_library() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["input.apk", "key.pk8", "cert.pem", "library.so"] {
        std::fs::write(dir.path().join(name), b"preserve").unwrap();
    }
    for output in ["./key.pk8", "./cert.pem", "./library.so"] {
        let result = std::process::Command::new(env!("CARGO_BIN_EXE_chrysalis"))
            .current_dir(dir.path())
            .args([
                "pack",
                "input.apk",
                "-o",
                output,
                "--profile",
                "dex2c",
                "--so",
                "library.so",
                "--sign-key",
                "key.pk8",
                "--sign-cert",
                "cert.pem",
            ])
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("output must differ"));
        assert_eq!(std::fs::read(dir.path().join(output)).unwrap(), b"preserve");
    }
}
