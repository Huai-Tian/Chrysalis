use std::{fs, path::Path, process::Command};

#[cfg(windows)]
fn msvc() -> Option<Command> {
    use std::os::windows::process::CommandExt;
    if Command::new("cl.exe").output().is_ok() {
        let mut cmd = Command::new("cl.exe");
        cmd.args([
            "/nologo",
            "/std:c11",
            "/O2",
            "/TC",
            "/I.",
            "source.c",
            "harness.c",
            "/Fe:run.exe",
        ]);
        return Some(cmd);
    }
    let setup = vcvars()?;
    let mut cmd = Command::new("cmd.exe");
    cmd.env("TEST_VCVARS",setup).args(["/d","/c"]).raw_arg(r#"call "%TEST_VCVARS%" >nul && cl.exe /nologo /std:c11 /O2 /TC /I. source.c harness.c /Fe:run.exe"#);
    Some(cmd)
}
#[cfg(windows)]
pub fn vcvars() -> Option<std::path::PathBuf> {
    let root = std::env::var_os("ProgramFiles(x86)")?;
    let vswhere = Path::new(&root).join(r"Microsoft Visual Studio\Installer\vswhere.exe");
    let found = Command::new(vswhere)
        .args([
            "-latest",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
            "-utf8",
        ])
        .output()
        .ok()?;
    let dir = String::from_utf8(found.stdout).ok()?;
    let setup = Path::new(dir.trim()).join(r"VC\Auxiliary\Build\vcvars64.bat");
    setup.is_file().then_some(setup)
}
#[cfg(not(windows))]
fn msvc() -> Option<Command> {
    None
}

pub fn run(dir: &Path) {
    fs::copy(dir.join("chrysalis_native.c"), dir.join("source.c")).unwrap();
    fs::write(dir.join("harness.c"), include_str!("mock.c")).unwrap();
    fs::write(dir.join("jni.h"), include_str!("jni.h")).unwrap();
    compile(dir)
}

/// Only the generated translation unit is inspected. The harness contains the expected literal.
pub fn assert_masked_object(dir: &Path, plaintext: &[u8]) {
    if !dir.join("run.exe").exists() {
        return;
    }
    let object = dir.join("source.obj");
    if !object.exists() {
        let cc = ["cc", "gcc", "clang"]
            .into_iter()
            .find(|c| Command::new(c).arg("--version").output().is_ok())
            .unwrap();
        let status = Command::new(cc)
            .current_dir(dir)
            .args([
                "-std=c11",
                "-O2",
                "-I.",
                "-c",
                "source.c",
                "-o",
                "source.obj",
            ])
            .status()
            .unwrap();
        assert!(status.success());
    }
    let data = fs::read(object).unwrap();
    assert!(!data.windows(plaintext.len()).any(|v| v == plaintext));
}

pub fn reader(dir: &Path, blob: &[u8], id: u32, item: &[u8]) {
    fs::copy("runtime/extract_rt/chry.c", dir.join("source.c")).unwrap();
    fs::copy("runtime/extract_rt/chry.h", dir.join("chry.h")).unwrap();
    fs::write(dir.join("harness.c"), include_str!("reader.c")).unwrap();
    compile(dir);
    if Command::new("javac").arg("-version").output().is_ok() {
        fs::write(dir.join("bodies.bin"), blob).unwrap();
        fs::write(dir.join("item.bin"), item).unwrap();
        assert!(
            Command::new("javac")
                .arg("-d")
                .arg(dir)
                .args([
                    "runtime/extract_rt/ChryArchive.java",
                    "tests/common/ReadChry.java"
                ])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("java")
                .current_dir(dir)
                .args(["-cp", ".", "ReadChry"])
                .arg(id.to_string())
                .status()
                .unwrap()
                .success()
        );
    }
}

pub fn runtime_limits(dir: &Path) {
    let mut source = fs::read_to_string(dir.join("chrysalis_native.c")).unwrap();
    source.push_str(include_str!("runtime_limits.c"));
    fs::write(dir.join("source.c"), source).unwrap();
    fs::write(
        dir.join("harness.c"),
        "void test_limits(void); int main(void) { test_limits(); return 0; }\n",
    )
    .unwrap();
    fs::write(dir.join("jni.h"), include_str!("jni.h")).unwrap();
    compile(dir);
}

fn compile(dir: &Path) {
    let compiler = ["cc", "gcc", "clang"]
        .into_iter()
        .find(|c| Command::new(c).arg("--version").output().is_ok());
    let mut cmd = if let Some(cmd) = msvc() {
        eprintln!("Compiling C11 fixture with MSVC /std:c11 /O2");
        cmd
    } else if let Some(cc) = compiler {
        let mut cmd = Command::new(cc);
        cmd.args([
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I.",
            "source.c",
            "harness.c",
            "-o",
            "run.exe",
            "-lm",
        ]);
        cmd
    } else {
        assert!(
            std::env::var_os("CHRYSALIS_REQUIRE_C11").is_none(),
            "C11 compiler required"
        );
        eprintln!("C11 not available, skipping native execution");
        return;
    };
    let built = cmd.current_dir(dir).output().unwrap();
    assert!(
        built.status.success(),
        "C11 build failed: {}\n{}",
        String::from_utf8_lossy(&built.stdout),
        String::from_utf8_lossy(&built.stderr)
    );
    let run = Command::new(dir.join("run.exe"))
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "mock JNI failed {:?}: {}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
    let out = String::from_utf8(run.stdout).unwrap();
    assert!(out.contains("equivalence OK"));
    eprintln!("{out}");
}
