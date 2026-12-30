mod common;
use chrysalis::{
    apk::{
        sign_v2::{self, Identity},
        zip,
    },
    dex::{parser::Dex, writer},
    engine,
    profiles::{self, NativeOptions, Profile},
};
use common::integrity::{envelope, final_pack, fixtures};

fn options() -> NativeOptions {
    NativeOptions {
        split_units: None,
        obfuscate_native: false,
        dex2c_filters: vec!["demo.".into()],
        vmp_filters: vec!["demo.Calc->text".into()],
        encrypt_strings: true,
        verify_integrity: true,
    }
}

fn template(input: &[u8]) -> Vec<u8> {
    let packed = engine::pack(
        input,
        profiles::create_with_options(Profile::Hybrid, None, None, options()).unwrap(),
        Some("Ldemo/"),
        None,
    )
    .unwrap();
    assert!(!packed.coverage.dex_signature_check);
    assert!(!engine::inspect(&packed.apk).unwrap().dex_signature_check);
    let source = packed.source.unwrap();
    let start = source.split_once("chry_anchor[288]={").unwrap().1;
    let mut image: Vec<u8> = start
        .split_once("};")
        .unwrap()
        .0
        .split(',')
        .map(|b| b.parse().unwrap())
        .collect();
    assert_eq!(image.len(), 48);
    image.resize(288, 0);
    image
}

#[test]
fn valid_and_resigned_packages() {
    let input = common::apk();
    let cases = fixtures(&input, &template(&input), options());
    let info = engine::verify(&cases.valid, None).unwrap();
    assert!(info.dex_signature_check && info.manifest.signature_provider);
    assert_eq!(info.dex_certificate_sha256, info.certificate_sha256);
    let resigned = &cases.invalid[0].1;
    let pin = engine::inspect(resigned).unwrap().dex_certificate_sha256;
    assert_eq!(pin, info.dex_certificate_sha256);
    assert_ne!(
        pin.unwrap(),
        sign_v2::verify(resigned)
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    for (_, bad) in cases.invalid {
        assert!(engine::verify(&bad, None).is_err());
    }
}

#[test]
fn preserve_manual_loader_and_reject_orphaned_or_changed_dex_guards() {
    let input = common::apk();
    let id = Identity::development().unwrap();
    let elf = envelope(&template(&input));
    let packed = engine::pack_with_options(
        &input,
        profiles::create_with_options(Profile::Hybrid, None, None, options()).unwrap(),
        engine::PackOptions {
            so: vec![&elf],
            identity: Some(&id),
            filter: Some("Ldemo/"),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(packed.coverage.dex_signature_check);
    let info = engine::verify(&packed.apk, None).unwrap();
    assert!(info.dex_signature_check && !info.auto_load_lib);
    assert_eq!(info.manifest.application.as_deref(), Some("demo.App"));
    assert_eq!(info.manifest.factory.as_deref(), Some("demo.Factory"));
    let read = || zip::read(&packed.apk).unwrap();
    let mut exposed = read();
    let manifest = &mut exposed.get_mut("AndroidManifest.xml").unwrap().data;
    let pos = manifest
        .windows(8)
        .position(|v| v == [8, 0, 0, 0x12, 0, 0, 0, 0])
        .unwrap();
    manifest[pos + 4..pos + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(engine::inspect(&zip::write(&exposed).unwrap()).is_err());
    let mut missing = read();
    missing.remove("classes2.dex");
    assert!(engine::inspect(&zip::write(&missing).unwrap()).is_err());
    let mut missing = read();
    missing.insert(
        "AndroidManifest.xml".into(),
        zip::read(&input)
            .unwrap()
            .remove("AndroidManifest.xml")
            .unwrap(),
    );
    assert!(engine::inspect(&zip::write(&missing).unwrap()).is_err());
    let raw = &read()["classes2.dex"].data;
    let dex = Dex::parse(raw).unwrap();
    assert_eq!((dex.version, dex.classes.len()), (35, 1));
    assert!(!dex.strings.iter().any(|s| s == "loadLibrary"));
    let method = dex.classes[0]
        .methods
        .iter()
        .find(|m| dex.methods[m.idx].name == "onCreate")
        .unwrap();
    let code = &dex.codes[&method.code_off];
    let mut changed = read();
    let bytes = &mut changed.get_mut("classes2.dex").unwrap().data;
    let at = code.range.start + 16;
    bytes[at] ^= 1;
    writer::seal(bytes).unwrap();
    assert!(engine::inspect(&zip::write(&changed).unwrap()).is_err());
    let mut changed = read();
    let bytes = &mut changed.get_mut("classes2.dex").unwrap().data;
    bytes[at + code.words.len() * 2 - 1] ^= 1;
    writer::seal(bytes).unwrap();
    let modified = id.sign(&zip::write(&changed).unwrap()).unwrap();
    assert_ne!(
        engine::inspect(&modified).unwrap().dex_certificate_sha256,
        info.certificate_sha256
    );
    assert!(engine::verify(&modified, None).is_err());

    if let Some(aapt) = std::env::var_os("AAPT2") {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("signed.apk");
        std::fs::write(&path, &packed.apk).unwrap();
        let out = std::process::Command::new(aapt)
            .args(["dump", "xmltree", "--file", "AndroidManifest.xml"])
            .arg(path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        for expected in [
            "ChrysalisSignatureProvider",
            "demo.fixture.chrysalis.signature",
            "exported(0x01010010)=false",
            "initOrder(0x0101001a)",
        ] {
            assert!(text.contains(expected), "{text}");
        }
    }
}

#[test]
fn ephemeral_identity_is_bound_only_when_the_library_is_bundled() {
    let input = common::apk();
    let elf = envelope(&template(&input));
    let run = || {
        let compiler =
            profiles::create_with_options(Profile::Hybrid, None, None, options()).unwrap();
        let apk = engine::pack(&input, compiler, Some("Ldemo/"), Some(&elf))
            .unwrap()
            .apk;
        let info = engine::verify(&apk, None).unwrap();
        assert!(info.integrity_verified && !info.auto_load_lib);
        info.certificate_sha256.unwrap()
    };
    assert_ne!(run(), run());
}

#[test]
fn reject_wrong_or_unmapped_library_template() {
    let input = common::apk();
    let id = Identity::development().unwrap();
    let image = template(&input);
    let mut wrong = image.clone();
    wrong[23] ^= 1;
    let mut outside = envelope(&image);
    outside[96..104].copy_from_slice(&64u64.to_le_bytes());
    for candidate in [
        envelope(&wrong),
        envelope(&image[..47]),
        envelope(&[image.clone(), image.clone()].concat()),
        outside,
        envelope(&[]),
    ] {
        assert!(final_pack(&input, &candidate, options(), &id).is_err());
    }
    let mut opts = options();
    opts.vmp_filters.clear();
    assert!(final_pack(&input, &envelope(&image), opts, &id).is_err());
    let mut opts = options();
    opts.verify_integrity = false;
    assert!(final_pack(&input, &envelope(&image), opts, &id).is_err());
}

#[test]
fn native_binding_requires_one_generation_for_every_abi() {
    let input = common::apk();
    let opts = NativeOptions {
        obfuscate_native: true,
        ..options()
    };
    let compiler =
        |seed| profiles::create_with_options(Profile::Hybrid, seed, None, opts.clone()).unwrap();
    let image = |seed| {
        let c = common::source_build(&input, compiler(Some(seed)), Some("Ldemo/"))
            .source
            .unwrap();
        let init = c
            .split_once("chry_anchor[320]={")
            .unwrap()
            .1
            .split_once("};")
            .unwrap()
            .0;
        let raw = init
            .split(',')
            .map(|s| s.parse::<u8>().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(raw.len(), 320);
        assert!(raw.starts_with(b"CHRY-INTEGRITY06"));
        envelope(&raw)
    };
    let arm = image(7);
    let mut x64 = arm.clone();
    x64[18] = 62;
    let mut other = image(42);
    other[18] = 62;
    let mut bad = x64.clone();
    *bad.last_mut().unwrap() ^= 1;
    let id = Identity::development().unwrap();
    let run = |second: &[u8]| {
        engine::pack_with_options(
            &input,
            compiler(None),
            engine::PackOptions {
                filter: Some("Ldemo/"),
                so: vec![&arm, second],
                identity: Some(&id),
                ..Default::default()
            },
        )
    };
    let good = run(&x64).unwrap();
    assert_eq!(
        engine::verify(&good.apk, None).unwrap().verified_abis,
        ["arm64-v8a", "x86_64"]
    );
    assert!(matches!(
        run(&other),
        Err(chrysalis::Error::Invalid(
            "different native builds across ABIs"
        ))
    ));
    assert!(matches!(
        run(&bad),
        Err(chrysalis::Error::Invalid(
            "native template key commitment mismatch"
        ))
    ));
    assert!(
        profiles::create_with_options(
            Profile::MethodExtract,
            None,
            Some([11; 32]),
            NativeOptions {
                obfuscate_native: true,
                ..Default::default()
            }
        )
        .is_err()
    );
}
