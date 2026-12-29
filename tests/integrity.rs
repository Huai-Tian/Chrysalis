mod common;
use chrysalis::{
    apk::sign_v2::Identity,
    engine,
    profiles::{self, NativeOptions, Profile},
};
use common::integrity::{envelope, final_pack, fixtures};

fn options() -> NativeOptions {
    NativeOptions {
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
    for (_, bad) in cases.invalid {
        assert!(engine::verify(&bad, None).is_err());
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
        let c = engine::pack(&input, compiler(Some(seed)), Some("Ldemo/"), None)
            .unwrap()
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
