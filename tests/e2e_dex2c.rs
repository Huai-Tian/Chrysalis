mod common;
use common::host;
#[test]
fn compile_register_and_run() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let (apk, coverage) = common::build(path, "dex2c", &[]);
    common::native(&apk, &coverage);
    let c = std::fs::read_to_string(path.join("chrysalis_native.c")).unwrap();
    assert!(c.contains("RegisterNatives") && !c.contains("Java_") && !c.contains("cvm_exec"));
    assert!(
        std::fs::read_to_string(path.join("CMakeLists.txt"))
            .unwrap()
            .contains("-Wl,-z,max-page-size=16384")
    );
    host::run(path);
}
