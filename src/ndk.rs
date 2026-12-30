//! Build one generated C11 project for each requested Android target.
use crate::{
    Error, Result,
    apk::elf,
    check,
    engine::{LIB, emit_sources},
    profiles::Coverage,
};
use std::{
    collections::BTreeSet,
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

pub struct Build<'a> {
    pub root: &'a Path,
    pub abis: &'a [String],
}

fn tools(root: &Path) -> (PathBuf, PathBuf) {
    let executable = |name: &str| format!("{name}{}", env::consts::EXE_SUFFIX);
    let mut candidates = vec![];
    // A side-by-side NDK is normally at <sdk>/ndk/<revision>.
    if let Some(sdk) = root
        .parent()
        .filter(|p| p.ends_with("ndk"))
        .and_then(Path::parent)
    {
        candidates.push(sdk.to_path_buf());
    }
    candidates.extend(
        ["ANDROID_HOME", "ANDROID_SDK_ROOT"]
            .into_iter()
            .filter_map(env::var_os)
            .map(PathBuf::from),
    );
    for sdk in candidates {
        let Ok(versions) = fs::read_dir(sdk.join("cmake")) else {
            continue;
        };
        let best = versions
            .flatten()
            .filter_map(|v| {
                let version = v
                    .file_name()
                    .to_str()?
                    .split('.')
                    .map(str::parse::<u32>)
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .ok()?;
                let bin = v.path().join("bin");
                let cmake = bin.join(executable("cmake"));
                let ninja = bin.join(executable("ninja"));
                (cmake.is_file() && ninja.is_file()).then_some((version, cmake, ninja))
            })
            .max();
        if let Some((_, cmake, ninja)) = best {
            return (cmake, ninja);
        }
    }
    (executable("cmake").into(), executable("ninja").into())
}

fn run(cmd: &mut Command, abi: &str, stage: &str) -> Result<()> {
    let output = cmd.output().map_err(|err| Error::Build(format!(
        "{abi} {stage} could not run {} ({err}). Install CMake and Ninja via the SDK manager or PATH",
        Path::new(cmd.get_program()).display())))?;
    if !output.status.success() {
        return Err(Error::Build(format!(
            "{abi} {stage} failed ({})\n{}{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(())
}

impl Build<'_> {
    pub(crate) fn compile(
        &self,
        source: &str,
        units: &[String],
        coverage: &Coverage,
    ) -> Result<Vec<Vec<u8>>> {
        check(!self.abis.is_empty(), "--ndk requires at least one --abi")?;
        let mut seen = BTreeSet::new();
        for target in self.abis {
            check(
                elf::ABIS.contains(&target.as_str()),
                "unsupported Android ABI",
            )?;
            check(seen.insert(target), "duplicate --abi target")?;
        }
        let toolchain = self.root.join("build/cmake/android.toolchain.cmake");
        if !toolchain.is_file() {
            return Err(Error::Build(format!(
                "missing NDK toolchain {}",
                toolchain.display()
            )));
        }
        // Avoid verbatim Windows prefixes from canonicalize() in CMake arguments.
        let root = std::path::absolute(self.root)?;
        let (cmake, ninja) = tools(&root);
        let workspace = tempfile::Builder::new().prefix("chrysalis-").tempdir()?;
        let src = workspace.path().join("src");
        emit_sources(&src, source, units, coverage)?;
        let workers = env::var("CMAKE_BUILD_PARALLEL_LEVEL")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map_or(1, usize::from)
                    .min(8)
            })
            .min(units.len() + 1);
        let mut images = Vec::with_capacity(self.abis.len());
        for target in self.abis {
            let build = workspace.path().join(target);
            let mut configure = Command::new(&cmake);
            configure
                .arg("-S")
                .arg(&src)
                .arg("-B")
                .arg(&build)
                .args(["-G", "Ninja"]);
            if ninja.is_absolute() {
                configure.arg(format!("-DCMAKE_MAKE_PROGRAM={}", ninja.display()));
            }
            configure
                .arg(format!(
                    "-DCMAKE_TOOLCHAIN_FILE={}",
                    root.join("build/cmake/android.toolchain.cmake").display()
                ))
                .arg(format!("-DANDROID_ABI={target}"))
                .args([
                    "-DANDROID_PLATFORM=android-21",
                    "-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON",
                    "-DCMAKE_BUILD_TYPE=Release",
                ]);
            run(&mut configure, target, "CMake configure")?;
            run(
                Command::new(&cmake)
                    .arg("--build")
                    .arg(&build)
                    .arg("--parallel")
                    .arg(workers.to_string())
                    .args(["--target", "chrysalis_native"]),
                target,
                "CMake build",
            )?;
            let image = fs::read(build.join(LIB))
                .map_err(|e| Error::Build(format!("{target} missing {LIB} ({e})")))?;
            check(
                elf::validate(&image, None)? == target,
                "NDK produced the wrong ELF ABI",
            )?;
            images.push(image);
        }
        workspace.close()?;
        Ok(images)
    }
}
