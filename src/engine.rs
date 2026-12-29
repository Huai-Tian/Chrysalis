use crate::{
    Error, Result,
    apk::{
        axml, bootstrap, bundle, elf, integrity, resources, sign_v2,
        zip::{self, Archive, Entry},
    },
    check,
    crypto::{assets, container},
    dex::parser::Dex,
    ndk,
    profiles::{Coverage, ProtectionProfile},
};
use serde::Serialize;
use std::{fs, io::Write, path::Path};

pub(crate) const MANIFEST: &str = "AndroidManifest.xml";
pub const LIB: &str = "libchrysalis_native.so";
pub(crate) fn dex_number(name: &str) -> Option<u32> {
    let suffix = name.strip_prefix("classes")?.strip_suffix(".dex")?;
    if suffix.is_empty() {
        return Some(1);
    }
    if suffix.starts_with('0') || !suffix.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    suffix.parse::<u32>().ok().filter(|n| *n > 1)
}
pub(crate) use elf::abi;
pub(crate) fn stale(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    n == "META-INF/MANIFEST.MF"
        || n.strip_prefix("META-INF/").is_some_and(|v| {
            !v.contains('/')
                && (v.starts_with("SIG-")
                    || [".SF", ".RSA", ".DSA", ".EC"]
                        .iter()
                        .any(|s| v.ends_with(s)))
        })
}

pub struct Packed {
    /// The final archive, either an APK or an unsigned AAB matching the input format.
    pub apk: Vec<u8>,
    pub coverage: Coverage,
    pub source: Option<String>,
    pub resource_mapping: Option<String>,
}
// Replace the directory entry, never truncate a pre-existing symlink or hard link target.
fn emit_file(path: &Path, name: &str, data: &[u8]) -> Result<()> {
    let mut pending = tempfile::NamedTempFile::new_in(path)?;
    pending.write_all(data)?;
    pending.persist(path.join(name)).map_err(|e| e.error)?;
    Ok(())
}
pub(crate) fn emit_sources(path: &Path, source: &str, coverage: &Coverage) -> Result<()> {
    fs::create_dir_all(path)?;
    if coverage.verify_integrity {
        emit_file(
            path,
            "chrysalis_integrity.h",
            include_bytes!("../runtime/common/chrysalis_integrity.h"),
        )?;
    }
    if !coverage.encrypted_assets.is_empty() {
        emit_file(
            path,
            "chrysalis_assets.h",
            include_bytes!("../runtime/assets_rt/chrysalis_assets.h"),
        )?;
    }
    for (name, text) in [
        ("chrysalis_native.c", source),
        (
            "chrysalis_jni_rt.h",
            include_str!("../runtime/common/chrysalis_jni_rt.h"),
        ),
        (
            "CMakeLists.txt",
            include_str!("../runtime/common/CMakeLists.txt"),
        ),
    ] {
        emit_file(path, name, text.as_bytes())?;
    }
    Ok(())
}

impl Packed {
    pub fn emit(&self, path: &Path) -> Result<()> {
        fs::create_dir_all(path)?;
        if let Some(source) = &self.source {
            emit_sources(path, source, &self.coverage)?;
        }
        emit_file(
            path,
            "coverage.json",
            &serde_json::to_vec_pretty(&self.coverage)?,
        )?;
        Ok(())
    }
}
pub fn pack(
    input: &[u8],
    profile: Box<dyn ProtectionProfile>,
    filter: Option<&str>,
    so: Option<&[u8]>,
) -> Result<Packed> {
    pack_with_options(
        input,
        profile,
        PackOptions {
            filter,
            so: so.into_iter().collect(),
            ..Default::default()
        },
    )
}

#[derive(Default)]
pub struct PackOptions<'a> {
    pub filter: Option<&'a str>,
    pub so: Vec<&'a [u8]>,
    pub ndk: Option<ndk::Build<'a>>,
    pub encrypt_assets: &'a [String],
    pub obfuscate_resources: bool,
    pub keep_res: &'a [String],
    pub identity: Option<&'a sign_v2::Identity>,
    pub sign_scheme: Option<sign_v2::Scheme>,
    pub auto_load_lib: bool,
}
pub fn pack_with_options(
    input: &[u8],
    mut profile: Box<dyn ProtectionProfile>,
    options: PackOptions<'_>,
) -> Result<Packed> {
    let PackOptions {
        filter,
        so,
        ndk,
        encrypt_assets,
        obfuscate_resources,
        keep_res,
        identity,
        sign_scheme,
        auto_load_lib,
    } = options;
    check(ndk.is_none() || so.is_empty(), "--ndk conflicts with --so")?;
    let bundling = !so.is_empty() || ndk.is_some();
    check(
        !auto_load_lib || bundling,
        "--auto-load-lib requires --so or --ndk",
    )?;
    let (mut files, bundle) = bundle::open(zip::read(input)?)?;
    let aab = bundle.is_some();
    check(
        keep_res.is_empty() || obfuscate_resources,
        "--keep-res requires --obfuscate-resources",
    )?;
    if aab {
        check(
            !obfuscate_resources,
            "--obfuscate-resources supports APK resources.arsc only, not AAB resources.pb",
        )?;
        check(
            identity.is_none() && sign_scheme.is_none(),
            "APK signing options do not apply to AAB. Sign the protected bundle with your upload key afterwards",
        )?;
        check(
            profile.name() != "method-extract",
            "AAB requires dex2c, dex-vmp or hybrid",
        )?;
    }
    let original = bundle::read_manifest(&files, aab)?;
    check(files.contains_key("classes.dex"), "no primary DEX")?;
    check(
        !files.contains_key(container::PATH),
        "refusing to replace existing CHRY container",
    )?;
    check(
        !files.contains_key(integrity::PATH),
        "refusing to replace an integrity descriptor",
    )?;
    check(
        !files.contains_key(assets::INDEX),
        "refusing to replace an encrypted asset index",
    )?;
    check(
        !files
            .keys()
            .any(|name| name.starts_with("lib/") && name.ends_with(&format!("/{LIB}"))),
        "refusing to replace an existing native library",
    )?;
    files.retain(|name, _| !stale(name));
    let mut coverage = Coverage::new(profile.name());
    let mut resource_mapping = if obfuscate_resources {
        let (mapping, changes) = resources::rewrite(&mut files, keep_res)?;
        coverage.resources = Some(changes);
        Some(mapping)
    } else {
        None
    };
    let asset_names = if let Some(b) = &bundle {
        coverage.format = "aab";
        let selectors = encrypt_assets
            .iter()
            .map(|p| match p.strip_prefix("base/assets/") {
                Some(s) => format!("assets/{s}"),
                None => p.to_owned(),
            })
            .collect::<Vec<_>>();
        let names = assets::select(&files, &selectors)?;
        b.prepare(&names)?;
        coverage.encrypted_assets = names.iter().map(|name| bundle::path(name)).collect();
        names
    } else {
        let names = assets::select(&files, encrypt_assets)?;
        coverage.encrypted_assets = names.clone();
        names
    };
    let protect_assets = !asset_names.is_empty();
    for (name, entry) in &mut files {
        if let Some(index) = dex_number(name) {
            let file = if aab {
                bundle::path(name)
            } else {
                name.clone()
            };
            entry.data = coverage.process(profile.as_mut(), index, &file, &entry.data, filter)?;
        }
    }
    let mut artifacts = profile.finish()?;
    coverage.obfuscate_native = artifacts.native_key.is_some();
    coverage.encrypt_strings = artifacts.encrypt_strings;
    coverage.encrypted_strings = artifacts.encrypted_strings;
    check(
        !aab || !artifacts.verify_integrity,
        "--verify-integrity requires a final signed APK. AAB delivery changes APK contents and signing identity",
    )?;
    coverage.verify_integrity = artifacts.verify_integrity || (protect_assets && !aab);
    let plan = if coverage.verify_integrity || protect_assets {
        check(
            coverage.selected > 0 || protect_assets,
            "integrity requires selected native methods or assets",
        )?;
        let header = integrity::plan(input, &coverage, aab)?;
        let source = artifacts
            .source
            .as_mut()
            .ok_or(Error::Invalid("integrity requires a native profile"))?;
        source.insert_str(
            0,
            &integrity::declaration(&header, protect_assets, artifacts.native_key.as_deref()),
        );
        Some(header)
    } else {
        None
    };
    if let (Some(root), Some(source)) = (artifacts.native_key.as_deref(), artifacts.source.as_mut())
    {
        source.insert_str(
            0,
            &integrity::native_declaration(root, coverage.verify_integrity),
        );
    }
    if let Some(blob) = artifacts.container {
        files.insert(container::PATH.into(), Entry::new(blob));
    }
    let mut names = Vec::new();
    let mut asset_key = None;
    if bundling {
        let source = artifacts
            .source
            .as_deref()
            .ok_or(Error::Invalid("--so and --ndk require a native profile"))?;
        let compiled = ndk
            .map(|build| build.compile(source, &coverage))
            .transpose()?
            .unwrap_or_default();
        for data in compiled
            .into_iter()
            .chain(so.into_iter().map(<[u8]>::to_vec))
        {
            let abi = elf::validate(&data, None)?;
            let path = format!("lib/{abi}/{LIB}");
            if files.contains_key(&path) {
                return Err(Error::Build(format!(
                    "duplicate native library for ABI {abi}"
                )));
            }
            if plan.is_none() {
                check(
                    !integrity::has_anchor(&data),
                    "unexpected integrity or asset template in library",
                )?;
            }
            coverage.native_abis.push(abi.into());
            names.push(path.clone());
            files.insert(path, Entry::new(data));
        }
        coverage.native_abis.sort();
        if let Some(header) = plan.filter(|_| !aab) {
            files.insert(integrity::PATH.into(), Entry::new(header.to_vec()));
        }
        if protect_assets {
            asset_key = Some(assets::seal(&mut files, &asset_names)?);
        }
    }
    if auto_load_lib {
        check(
            coverage.selected > 0 || protect_assets,
            "no native methods or assets selected for bootstrap",
        )?;
        bootstrap::inject(&mut files, &original, aab)?;
    }
    let apk = if let Some(bundle) = bundle {
        let header = match (plan.as_ref(), asset_key) {
            (Some(header), Some(key)) => {
                integrity::bind_bundle(&mut files, &names, header, key)?;
                header.as_slice()
            }
            _ => &[][..],
        };
        bundle.write(files, header)?
    } else {
        let mut unsigned = zip::write(&files)?;
        let ephemeral;
        let signer = match identity {
            Some(id) => id,
            None => {
                ephemeral = sign_v2::Identity::development()?;
                &ephemeral
            }
        };
        if let Some(header) = plan.filter(|_| bundling) {
            integrity::bind(
                &mut unsigned,
                &names,
                &header,
                signer.fingerprint(),
                asset_key,
            )?;
        }
        signer.sign_with_scheme(&unsigned, sign_scheme.unwrap_or_default())?
    };
    coverage.native_warnings = verify(&apk, None)?.native_warnings;
    if let Some(report) = &mut resource_mapping {
        use sha2::{Digest, Sha256};
        report.push_str(&format!("# APK SHA-256 {:x}\n", Sha256::digest(&apk)));
    }
    Ok(Packed {
        apk,
        coverage,
        source: artifacts.source,
        resource_mapping,
    })
}

#[derive(Serialize, Debug)]
pub struct DexInfo {
    pub file: String,
    pub version: u32,
    pub header_offset: usize,
    pub classes: usize,
    pub method_ids: usize,
    pub code_items: usize,
    pub native_methods: usize,
}
#[derive(Serialize, Debug)]
pub struct Inspection {
    pub format: &'static str,
    pub bundle_digest_verified: bool,
    pub entries: usize,
    pub manifest: axml::Manifest,
    pub dex: Vec<DexInfo>,
    pub aligned: bool,
    pub resources: Option<resources::Info>,
    pub auto_load_lib: bool,
    pub has_integrity: bool,
    pub integrity_verified: bool,
    pub verified_abis: Vec<String>,
    pub encrypted_assets: Vec<String>,
    pub verified_assets: usize,
    pub libraries: Vec<String>,
    pub native_warnings: Vec<String>,
    pub native_library_offsets: std::collections::BTreeMap<String, usize>,
    pub has_container: bool,
    pub verified_bodies: Option<usize>,
    pub certificate_sha256: Option<String>,
    pub sign_scheme: Option<sign_v2::Scheme>,
}
fn inspect_files(files: Archive, bundle: Option<&bundle::Bundle>) -> Result<Inspection> {
    use crate::dex::bootstrap::{APP, FACTORY};
    let aab = bundle.is_some();
    let manifest = bundle::read_manifest(&files, aab)?;
    let display = |name: &str| {
        if aab {
            bundle::path(name)
        } else {
            name.to_owned()
        }
    };
    let mut bootstrap_classes = 0;
    let mut dex = vec![];
    let mut libraries = vec![];
    let mut native_warnings = vec![];
    let mut other_abis = std::collections::BTreeSet::new();
    let mut native_library_offsets = std::collections::BTreeMap::new();
    for (name, e) in &files {
        if dex_number(name).is_some() {
            for d in Dex::parse_all(&e.data)? {
                bootstrap_classes += d
                    .classes
                    .iter()
                    .filter(|c| matches!(c.descriptor.as_str(), FACTORY | APP))
                    .count();
                dex.push(DexInfo {
                    file: display(name),
                    version: d.version,
                    header_offset: d.base,
                    classes: d.classes.len(),
                    method_ids: d.methods.len(),
                    code_items: d.codes.len(),
                    native_methods: d
                        .classes
                        .iter()
                        .flat_map(|c| &c.methods)
                        .filter(|m| m.flags & 0x100 != 0)
                        .count(),
                });
            }
        }
        if name.starts_with("lib/") && name.ends_with(".so") {
            libraries.push(display(name));
            if e.stored && name.ends_with(&format!("/{LIB}")) {
                native_library_offsets.insert(display(name), e.offset);
            } else if let Some(dir) = name.split('/').nth(1) {
                other_abis.insert(dir);
                // Preserve application binaries. ZIP padding cannot repair a third-party ELF.
                match elf::validate(&e.data, None) {
                    Err(error) => native_warnings.push(format!("{name}: {error}")),
                    Ok(actual) if actual != dir => {
                        native_warnings.push(format!("{name}: ELF declares {actual}"))
                    }
                    _ => {}
                }
            }
        }
    }
    if !native_library_offsets.is_empty() {
        for abi in other_abis {
            if !native_library_offsets.contains_key(&display(&format!("lib/{abi}/{LIB}"))) {
                native_warnings.push(format!(
                    "Package has {abi} libraries but no {LIB} for {abi}"
                ));
            }
        }
    }
    Ok(Inspection {
        format: if aab { "aab" } else { "apk" },
        bundle_digest_verified: false,
        entries: files.len() + bundle.map_or(0, bundle::Bundle::extras),
        auto_load_lib: bootstrap::verify(&files, &manifest, bootstrap_classes)?,
        has_integrity: files.contains_key(integrity::PATH),
        integrity_verified: false,
        verified_abis: vec![],
        encrypted_assets: assets::index(&files)?
            .iter()
            .map(|name| display(name))
            .collect(),
        verified_assets: 0,
        manifest,
        dex,
        libraries,
        native_warnings,
        native_library_offsets,
        aligned: zip::verify_alignment(&files).is_ok(),
        resources: if aab {
            None
        } else {
            resources::inspect(&files)?
        },
        has_container: files.contains_key(container::PATH),
        verified_bodies: None,
        certificate_sha256: None,
        sign_scheme: None,
    })
}
pub fn inspect(b: &[u8]) -> Result<Inspection> {
    let (files, bundle) = bundle::open(zip::read(b)?)?;
    inspect_files(files, bundle.as_ref())
}

pub fn verify(b: &[u8], key: Option<&[u8; 32]>) -> Result<Inspection> {
    let (files, bundle) = bundle::open(zip::read(b)?)?;
    if let Some(bundle) = bundle {
        check(key.is_none(), "--key-hex is unavailable for AAB")?;
        let (digest, abis) = bundle.verify(&files)?;
        let mut info = inspect_files(files, Some(&bundle))?;
        info.bundle_digest_verified = digest;
        info.verified_abis = abis;
        info.verified_assets = info.encrypted_assets.len();
        return Ok(info);
    }
    let (fingerprint, scheme) = sign_v2::verify_schemes(b)?;
    zip::verify_alignment(&files)?;
    check(files.contains_key("classes.dex"), "no primary DEX")?;
    let count = if let Some(k) = key {
        let entry = files
            .get(container::PATH)
            .ok_or(Error::Invalid("no CHRY container"))?;
        Some(container::open(&entry.data, k)?.len())
    } else {
        None
    };
    let verified = integrity::verify(b, &files, fingerprint)?;
    let mut info = inspect_files(files, None)?;
    info.integrity_verified = info.has_integrity && !verified.is_empty();
    info.verified_abis = verified;
    info.sign_scheme = Some(scheme);
    info.verified_assets = info.encrypted_assets.len();
    info.certificate_sha256 = Some(fingerprint.iter().map(|x| format!("{x:02x}")).collect());
    info.verified_bodies = count;
    Ok(info)
}
