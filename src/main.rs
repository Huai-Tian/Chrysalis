use chrysalis::{
    Error, Result,
    apk::sign_v2::{Identity, Scheme},
    crypto::container,
    engine, ndk,
    profiles::{self, Profile},
};
use clap::{Parser, Subcommand};
use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
use zeroize::Zeroizing;

const MIB: usize = 1024 * 1024;
const ARCHIVE_LIMIT: usize = 1024 * MIB;

// Check before allocating and also while reading, in case the input grows.
fn read_input(path: &Path, limit: usize) -> Result<Vec<u8>> {
    // Opening a FIFO for reading can block even before the first read.
    let meta = fs::metadata(path)?;
    if !meta.is_file() || meta.len() > limit as u64 {
        return Err(Error::Invalid(
            "input is not a regular file within the size limit",
        ));
    }
    let file = fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Error::Invalid("input must be a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(Error::Invalid("input exceeded the size limit"));
    }
    Ok(bytes)
}

// Resolve existing ancestors before comparing paths. Missing directories
// can be followed by ".." and lead back to an existing file when created.
fn output_location(path: &Path) -> Result<PathBuf> {
    use std::path::Component;
    let absolute = std::path::absolute(path)?;
    let prefix = absolute
        .ancestors()
        .find(|p| p.is_dir())
        .ok_or(Error::Invalid("missing output root"))?;
    let mut resolved = prefix.canonicalize()?;
    let rest = absolute
        .strip_prefix(prefix)
        .map_err(|_| Error::Invalid("invalid output path"))?;
    for item in rest.components() {
        match item {
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(name) => {
                resolved.push(name);
                if resolved.try_exists()? {
                    resolved = resolved.canonicalize()?;
                }
            }
            Component::CurDir => {}
            _ => return Err(Error::Invalid("invalid output path")),
        }
    }
    if resolved.is_dir() {
        return Err(Error::Invalid("output must be a file"));
    }
    Ok(resolved)
}

fn path_key(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    let path = PathBuf::from(path.to_string_lossy().to_lowercase());
    path
}

struct OutputGuard {
    inputs: BTreeSet<PathBuf>,
    outputs: BTreeSet<PathBuf>,
}
impl OutputGuard {
    fn include(&mut self, paths: impl IntoIterator<Item = PathBuf>) -> Result<()> {
        for path in paths {
            let resolved = path_key(output_location(&path)?);
            if self.inputs.contains(&resolved) {
                return Err(Error::Invalid("output must differ from all input files"));
            }
            if !self.outputs.insert(resolved) {
                return Err(Error::Invalid("conflicting output and sidecar paths"));
            }
        }
        if self.outputs.iter().any(|path| {
            path.ancestors()
                .skip(1)
                .any(|dir| self.outputs.contains(dir))
        }) {
            return Err(Error::Invalid(
                "output file conflicts with an output directory",
            ));
        }
        Ok(())
    }
}

fn guard_outputs(args: &PackArgs, output: &Path, mapping: &Path) -> Result<OutputGuard> {
    let mut destinations = vec![output.to_owned()];
    if args.profile == Profile::MethodExtract && args.key_hex.is_none() {
        let key = output.with_added_extension("key");
        if key.try_exists()? {
            return Err(Error::Invalid(
                "refusing to overwrite an existing extraction key",
            ));
        }
        destinations.push(key);
    }
    if args.obfuscate_resources {
        destinations.push(mapping.to_owned());
    }
    if let Some(dir) = &args.emit_c {
        let mut names = vec!["coverage.json"];
        if args.profile != Profile::MethodExtract {
            names.extend([
                "chrysalis_integrity.h",
                "chrysalis_assets.h",
                "chrysalis_native.c",
                "chrysalis_jni_rt.h",
                "CMakeLists.txt",
            ]);
        }
        for name in names {
            destinations.push(dir.join(name));
        }
    }
    let mut inputs = std::iter::once(&args.input)
        .chain(args.sign_key.iter())
        .chain(args.sign_cert.iter())
        .chain(&args.so)
        .map(|p| fs::canonicalize(p).map(path_key))
        .collect::<std::io::Result<BTreeSet<_>>>()?;
    if let Ok(key) = Identity::development_key_path()
        && let Ok(path) = output_location(&key)
    {
        inputs.insert(path_key(path));
    }
    let mut guard = OutputGuard {
        inputs,
        outputs: BTreeSet::new(),
    };
    guard.include(destinations)?;
    Ok(guard)
}

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Inspect an APK or the base module of an Android App Bundle.
    Inspect {
        #[arg(value_name = "INPUT")]
        apk: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Verify APK v2/v3 signatures or check AAB structure, DEX and protected contents.
    Verify {
        #[arg(value_name = "INPUT")]
        apk: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        key_hex: Option<String>,
    },
    /// Compile selected methods and emit a signed APK or unsigned AAB.
    Pack(Box<PackArgs>),
}
#[derive(clap::Args)]
struct PackArgs {
    input: PathBuf,
    #[arg(short = 'o', long)]
    output: PathBuf,
    #[arg(long, value_enum)]
    profile: Profile,
    #[arg(long)]
    filter: Option<String>,
    /// Hybrid class or class->method prefix for direct compilation. Repeat or comma-separate.
    #[arg(long = "dex2c-filter", value_delimiter = ',')]
    dex2c_filters: Vec<String>,
    /// Hybrid class or class->method prefix for CVM. The longest matching prefix wins.
    #[arg(long = "vmp-filter", value_delimiter = ',')]
    vmp_filters: Vec<String>,
    /// Mask const-string operands separately at each native call site.
    #[arg(long)]
    encrypt_strings: bool,
    /// Split native integer constants, mix integer operations and separate CVM method masks.
    #[arg(long)]
    obfuscate_native: bool,
    /// Bind native code to the package and check the current signing certificate in DEX (APK only).
    #[arg(long)]
    verify_integrity: bool,
    #[arg(long)]
    emit_c: Option<PathBuf>,
    /// Number of C translation units (1..1024, capped at method count). Default balances methods and JNI sites.
    #[arg(long, value_name = "N")]
    split_units: Option<usize>,
    /// Reproduce native builds for tests. Seeded APKs reuse a local development key unless given a signer.
    #[arg(long)]
    seed: Option<u64>,
    /// Prebuilt native library. Repeat for each ABI, identified from ELF.
    #[arg(long, group = "library")]
    so: Vec<PathBuf>,
    /// Compile C11 with this Android NDK and CMake in a temporary directory.
    #[arg(long, group = "library", requires = "abi")]
    ndk: Option<PathBuf>,
    /// Comma-separated NDK targets. Cover all native ABIs in the input APK or AAB when translating methods.
    #[arg(long, value_delimiter = ',', requires = "ndk", value_parser = ["arm64-v8a","armeabi-v7a","x86","x86_64"])]
    abi: Vec<String>,
    /// Permit missing --abi or --so targets for restricted distribution. Keeps original libraries and warnings.
    #[arg(long, requires = "library")]
    allow_missing_abi: bool,
    /// Encrypt assets by prefix or glob. Repeatable. Also pins the package on APK builds.
    #[arg(long = "encrypt-assets", value_name = "PATTERN")]
    encrypt_assets: Vec<String>,
    /// Shorten APK resource keys and paths. Writes res_mapping.txt next to the APK.
    #[arg(long)]
    obfuscate_resources: bool,
    /// Keep a resource by name, type/name, package:type/name or ZIP path. Repeatable.
    #[arg(
        long = "keep-res",
        value_name = "PATTERN",
        requires = "obfuscate_resources"
    )]
    keep_res: Vec<String>,
    /// Add the component factory that loads libchrysalis_native.so.
    #[arg(long, requires = "library")]
    auto_load_lib: bool,
    /// APK signature scheme. The default for APKs is v2. AABs are unsigned.
    #[arg(long, value_enum)]
    sign_scheme: Option<Scheme>,
    /// RSA-2048 PKCS#8 private key, PEM or DER.
    #[arg(long, requires = "sign_cert")]
    sign_key: Option<PathBuf>,
    /// Matching X.509 certificate, PEM or DER.
    #[arg(long, requires = "sign_key")]
    sign_cert: Option<PathBuf>,
    #[arg(long)]
    key_hex: Option<String>,
}
fn show(info: engine::Inspection, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(&info)?);
    } else {
        for warning in &info.native_warnings {
            eprintln!("warning: {warning}");
        }
        println!(
            "{} with {} entries, {} DEX headers, {} libraries, aligned={}",
            info.format.to_ascii_uppercase(),
            info.entries,
            info.dex.len(),
            info.libraries.len(),
            info.aligned
        );
        println!(
            "application={:?}, factory={:?}",
            info.manifest.application, info.manifest.factory
        );
        for d in info.dex {
            println!(
                "{} DEX {:03}, {} classes, {} method IDs, {} native",
                d.file, d.version, d.classes, d.method_ids, d.native_methods
            );
        }
        if let Some(hash) = info.certificate_sha256 {
            let name = if info.sign_scheme == Some(Scheme::V2V3) {
                "v2+v3"
            } else {
                "v2"
            };
            println!("Verified APK {name}, certificate SHA-256 {hash}");
        }
        if let Some(r) = info.resources {
            println!(
                "Checked resources.arsc, {} entries, {} files, {} under r/, stored={}, aligned={}",
                r.entries, r.files, r.short_paths, r.stored, r.aligned
            );
        }
        if info.format == "aab" {
            println!(
                "AAB base module. Upload signatures and final APK identity are outside this check."
            );
            if info.bundle_digest_verified {
                println!("Verified Chrysalis bundle contents checksum");
            }
        }
        if info.auto_load_lib {
            println!("Verified Chrysalis native bootstrap");
        }
        if let Some(pin) = info.dex_certificate_sha256 {
            println!("DEX startup certificate SHA-256 {pin}");
        }
        if info.integrity_verified {
            println!(
                "Verified native signing identity and package digest for {}",
                info.verified_abis.join(", ")
            );
        }
        if info.verified_assets != 0 {
            println!("Authenticated {} encrypted assets", info.verified_assets);
        }
        if info.has_container {
            match info.verified_bodies {
                Some(n) => println!("Authenticated {n} CHRY bodies"),
                None => println!("CHRY present, use --key-hex to authenticate bodies"),
            }
        }
    }
    Ok(())
}
fn run(cmd: Command) -> Result<()> {
    match cmd {
        Command::Inspect { apk, json } => {
            show(engine::inspect(&read_input(&apk, ARCHIVE_LIMIT)?)?, json)
        }
        Command::Verify { apk, json, key_hex } => {
            let key = key_hex.as_deref().map(container::parse_key).transpose()?;
            show(
                engine::verify(&read_input(&apk, ARCHIVE_LIMIT)?, key.as_ref())?,
                json,
            )
        }
        Command::Pack(args) => {
            let output = std::path::absolute(&args.output)?;
            let mapping = output.with_file_name("res_mapping.txt");
            let mut guard = guard_outputs(&args, &output, &mapping)?;
            let PackArgs {
                input,
                output: _,
                profile,
                filter,
                dex2c_filters,
                vmp_filters,
                encrypt_strings,
                obfuscate_native,
                verify_integrity,
                emit_c,
                split_units,
                seed,
                so,
                ndk,
                abi,
                allow_missing_abi,
                encrypt_assets,
                obfuscate_resources,
                keep_res,
                auto_load_lib,
                sign_scheme,
                sign_key,
                sign_cert,
                key_hex,
            } = *args;
            let bundling = !so.is_empty() || ndk.is_some();
            if profile != Profile::MethodExtract && emit_c.is_none() && !bundling {
                return Err(Error::Invalid(
                    "native profiles require --emit-c, --so or --ndk",
                ));
            }
            if profile == Profile::MethodExtract && (bundling || !encrypt_assets.is_empty()) {
                return Err(Error::Invalid(
                    "--encrypt-assets, --so and --ndk require a native profile",
                ));
            }
            let identity = match (sign_key, sign_cert) {
                (Some(key), Some(cert)) => {
                    let private = Zeroizing::new(read_input(&key, MIB)?);
                    Some(Identity::from_bytes(&private, &read_input(&cert, MIB)?)?)
                }
                (None, None) => None,
                _ => {
                    return Err(Error::Invalid(
                        "both --sign-key and --sign-cert are required",
                    ));
                }
            };
            let key = key_hex
                .as_deref()
                .map(container::parse_key)
                .transpose()?
                .or_else(|| (profile == Profile::MethodExtract).then(container::key));
            let compiler = profiles::create_with_options(
                profile,
                seed,
                key,
                profiles::NativeOptions {
                    split_units,
                    obfuscate_native,
                    dex2c_filters,
                    vmp_filters,
                    encrypt_strings,
                    verify_integrity,
                },
            )?;
            let mut libs = Vec::new();
            let mut room = 512 * MIB;
            for path in &so {
                let data = read_input(path, room)?;
                room -= data.len();
                libs.push(data);
            }
            let build = engine::pack_with_options(
                &read_input(&input, ARCHIVE_LIMIT)?,
                compiler,
                engine::PackOptions {
                    filter: filter.as_deref(),
                    so: libs.iter().map(Vec::as_slice).collect(),
                    ndk: ndk.as_deref().map(|root| ndk::Build { root, abis: &abi }),
                    allow_missing_abi,
                    encrypt_assets: &encrypt_assets,
                    obfuscate_resources,
                    keep_res: &keep_res,
                    identity: identity.as_ref(),
                    sign_scheme,
                    auto_load_lib,
                },
            )?;
            if let Some(dir) = &emit_c
                && !build.units.is_empty()
            {
                guard.include((1..=build.units.len()).map(|i| dir.join(engine::unit_name(i))))?;
            }
            // Keep the old archive intact if writing, syncing or emitting a report fails.
            // A temporary file in the destination directory stays on the same filesystem.
            let parent = output
                .parent()
                .ok_or(Error::Invalid("missing output directory"))?;
            fs::create_dir_all(parent)?;
            let mut pending = tempfile::NamedTempFile::new_in(parent)?;
            pending.write_all(&build.apk)?;
            pending.as_file().sync_all()?;
            if let Some(path) = emit_c {
                build.emit(&path)?;
            }
            if let Some(k) = key {
                engine::verify(&build.apk, Some(&k))?;
                if key_hex.is_none() {
                    let path = output.with_added_extension("key");
                    let mut opts = fs::OpenOptions::new();
                    opts.create_new(true).write(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600);
                    }
                    let mut file = opts.open(&path)?;
                    for byte in k {
                        write!(file, "{byte:02x}")?;
                    }
                    eprintln!("Store the generated key separately at {}", path.display());
                }
                eprintln!("Extraction is an offline archive. Return walls remain active.");
            } else if !bundling
                && (build.coverage.verify_integrity || !build.coverage.encrypted_assets.is_empty())
            {
                eprintln!(
                    "Source-only build. Assets stay unchanged until the final pass. Compile each ABI and repack the original input with --so and the same protection options."
                );
            } else if !bundling {
                eprintln!(
                    "Source-only build. Compile and load libchrysalis_native.so before calling native methods."
                );
            }
            if build.coverage.format == "aab" {
                eprintln!(
                    "Unsigned AAB. Sign it with your upload key after protection. APK integrity pinning does not apply."
                );
            }
            if let Some(report) = &build.resource_mapping {
                let mut sidecar = tempfile::NamedTempFile::new_in(parent)?;
                sidecar.write_all(report.as_bytes())?;
                sidecar.as_file().sync_all()?;
                sidecar.persist(&mapping).map_err(|err| err.error)?;
                eprintln!("Resource mapping written to {}", mapping.display());
            }
            pending.persist(&output).map_err(|err| err.error)?;
            for warning in &build.coverage.native_warnings {
                eprintln!("warning: {warning}");
            }
            println!("{}", serde_json::to_string_pretty(&build.coverage)?);
            Ok(())
        }
    }
}
fn main() -> ExitCode {
    let command = Cli::parse().command;
    let json = matches!(
        command,
        Command::Inspect { json: true, .. } | Command::Verify { json: true, .. }
    );
    match run(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if json {
                println!("{}", serde_json::json!({"error":e.to_string()}));
            } else {
                eprintln!("chrysalis: {e}");
            }
            ExitCode::FAILURE
        }
    }
}
