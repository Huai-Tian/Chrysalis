use chrysalis::{
    apk::{
        sign_v2::{self, Identity},
        zip,
    },
    engine::{self, PackOptions},
    profiles::{self, NativeOptions, Profile},
};
use sha2::{Digest, Sha256};

pub struct Fixtures {
    pub valid: Vec<u8>,
    pub bound_library: Vec<u8>,
    pub invalid: Vec<(&'static str, Vec<u8>)>,
    pub invalid_binding: Option<(Vec<u8>, Vec<u8>)>,
}

/// Windows and macOS JVMs need their own dynamic-library formats. Wrap the
/// actual translation unit in an ELF test envelope for the Android packer and
/// extract the identical bound image for the desktop loader.
pub fn envelope(image: &[u8]) -> Vec<u8> {
    let mut elf = vec![0; 120];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[16] = 3;
    elf[18] = 183;
    elf[32] = 64;
    elf[52] = 64;
    elf[54] = 56;
    elf[56] = 1;
    elf[64] = 1;
    elf[68] = 4;
    let len = (elf.len() + image.len()) as u64;
    elf[96..104].copy_from_slice(&len.to_le_bytes());
    elf[104..112].copy_from_slice(&len.to_le_bytes());
    elf[112..120].copy_from_slice(&16384_u64.to_le_bytes());
    elf.extend(image);
    elf
}

pub fn final_pack(
    input: &[u8],
    elf: &[u8],
    options: NativeOptions,
    id: &Identity,
) -> chrysalis::Result<engine::Packed> {
    engine::pack_with_options(
        input,
        profiles::create_with_options(Profile::Hybrid, None, None, options)?,
        PackOptions {
            filter: Some("Ldemo/"),
            so: vec![elf],
            identity: Some(id),
            sign_scheme: Some(sign_v2::Scheme::V2V3),
            auto_load_lib: true,
            ..Default::default()
        },
    )
}

pub fn fixtures(input: &[u8], image: &[u8], options: NativeOptions) -> Fixtures {
    let id = Identity::development().unwrap();
    let bound = options.obfuscate_native;
    let original = envelope(image);
    let valid = final_pack(input, &original, options.clone(), &id)
        .unwrap()
        .apk;
    let checked = engine::verify(&valid, None).unwrap();
    assert_eq!(checked.sign_scheme, Some(sign_v2::Scheme::V2V3));
    assert!(checked.integrity_verified && checked.auto_load_lib && checked.has_integrity);
    assert!(!engine::inspect(&valid).unwrap().integrity_verified);
    let mut entries = zip::read(&valid).unwrap();
    let file = &entries["lib/arm64-v8a/libchrysalis_native.so"].data;
    let bound_library = file[120..].to_vec();
    assert_ne!(image, bound_library);
    assert_eq!(image.len(), bound_library.len());
    assert!(final_pack(input, file, options, &id).is_err());
    let cert = sign_v2::verify(&valid).unwrap();
    assert!(!file.windows(32).any(|b| b == cert));
    let anchor = file
        .windows(16)
        .position(|b| {
            b == if bound {
                b"CHRY-INTEGRITY06"
            } else {
                b"CHRY-INTEGRITY04"
            }
        })
        .unwrap();
    let record = &file[anchor + 48..anchor + 224];
    let mut normalized = zip::write(&entries).unwrap();
    assert!(record[12..48].iter().all(|b| *b == 0));
    for (field, size) in [(0, 4), (4, 176), (8, 4)] {
        let p = u32::from_le_bytes(record[field..field + 4].try_into().unwrap()) as usize;
        normalized[p..p + size].fill(0);
    }
    let digest: [u8; 32] = Sha256::digest(normalized).into();
    assert!(!file.windows(32).any(|b| b == digest));
    for (i, expected) in cert.into_iter().chain(digest).enumerate() {
        assert_eq!(record[48 + i] ^ record[112 + i], expected);
    }

    // Change both halves of one masked pin identically. This keeps the measured
    // pins, normalized digest AND RSA signature valid, isolating the key check.
    let invalid_binding = bound.then(|| {
        let mut changed = zip::read(&valid).unwrap();
        let lib = &mut changed
            .get_mut("lib/arm64-v8a/libchrysalis_native.so")
            .unwrap()
            .data;
        let root = &original[anchor + 48..anchor + 80];
        assert!(!lib.windows(32).any(|s| s == root));
        lib[anchor + 48 + 48] ^= 1;
        lib[anchor + 48 + 112] ^= 1;
        let image = lib[120..].to_vec();
        let apk = id
            .sign_with_scheme(&zip::write(&changed).unwrap(), sign_v2::Scheme::V2V3)
            .unwrap();
        assert_eq!(sign_v2::verify(&apk).unwrap(), cert);
        assert!(
            engine::verify(&apk, None)
                .unwrap_err()
                .to_string()
                .contains("native key binding mismatch")
        );
        (apk, image)
    });
    let other = Identity::development().unwrap();
    let resigned = other
        .sign_with_scheme(&zip::write(&entries).unwrap(), sign_v2::Scheme::V2V3)
        .unwrap();
    assert_ne!(sign_v2::verify(&resigned).unwrap(), cert);
    assert!(
        engine::verify(&resigned, None)
            .unwrap_err()
            .to_string()
            .contains("integrity signer mismatch")
    );

    entries.get_mut("resources.arsc").unwrap().data[0] ^= 1;
    let modified = id
        .sign_with_scheme(&zip::write(&entries).unwrap(), sign_v2::Scheme::V2V3)
        .unwrap();
    assert_eq!(sign_v2::verify(&modified).unwrap(), cert);
    assert!(
        engine::verify(&modified, None)
            .unwrap_err()
            .to_string()
            .contains("integrity package mismatch")
    );

    let mut signature = valid.clone();
    let cd = u32::from_le_bytes(
        signature[signature.len() - 6..signature.len() - 2]
            .try_into()
            .unwrap(),
    ) as usize;
    // For the emitted RSA-2048 key the SPKI occupies 294 bytes after the signature.
    signature[cd - 24 - 4 - 294 - 128] ^= 1;
    assert!(sign_v2::verify(&signature).is_err());
    let mut changed = valid.clone();
    changed[40] ^= 1;
    assert!(sign_v2::verify(&changed).is_err());
    Fixtures {
        invalid_binding,
        valid,
        bound_library,
        invalid: vec![
            ("different certificate", resigned),
            (
                "modified resources signed by the original identity",
                modified,
            ),
            ("corrupt RSA signature", signature),
            ("changed ZIP byte", changed),
            ("truncated APK", vec![0; 64]),
        ],
    }
}
