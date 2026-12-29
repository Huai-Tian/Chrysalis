mod common;
use common::host;

#[test]
fn hybrid_uses_one_registration_and_independent_vm_indices() {
    let tmp = tempfile::tempdir().unwrap();
    let args = [
        "--dex2c-filter",
        "demo.",
        "--vmp-filter",
        "Ldemo/Calc;->text,demo.Calc->catcher",
        "--vmp-filter",
        "Ldemo/Calc;->sparse",
        "--encrypt-strings",
        "--seed",
        "123",
    ];
    let (apk, report) = common::build(tmp.path(), "hybrid", &args);
    common::native(&apk, &report);
    assert_eq!(report["by_backend"]["dex2c"], 22);
    assert_eq!(report["by_backend"]["dex-vmp"], 3);
    assert_eq!(report["encrypted_strings"], 1);
    let c = std::fs::read_to_string(tmp.path().join("chrysalis_native.c")).unwrap();
    assert_eq!(c.matches("JNICALL JNI_OnLoad(").count(), 1);
    assert_eq!(c.matches("->RegisterNatives(").count(), 1);
    assert_eq!(c.matches("R ret=cvm_exec(").count(), 3);
    assert!(!c.contains("hello"));
    host::run(tmp.path());
    host::assert_masked_object(tmp.path(), b"hello");
    let next = tmp.path().join("second");
    common::build(&next, "hybrid", &args);
    assert_eq!(
        c,
        std::fs::read_to_string(next.join("chrysalis_native.c")).unwrap()
    );
}

#[test]
fn hybrid_does_not_implicitly_rewrite_unmatched_or_ambiguous_methods() {
    let tmp = tempfile::tempdir().unwrap();
    let (_, report) = common::build(
        tmp.path(),
        "hybrid",
        &[
            "--dex2c-filter",
            "demo.Calc->text",
            "--vmp-filter",
            "Ldemo/Calc;->text",
        ],
    );
    assert_eq!(report["selected"], 0);
    let methods = report["methods"].as_array().unwrap();
    assert!(
        methods
            .iter()
            .any(|m| m["skip_reason"] == "conflicting backend filters")
    );
    assert!(
        methods
            .iter()
            .any(|m| m["skip_reason"] == "no hybrid selector")
    );
    assert_eq!(report["by_backend"]["dex2c"], 0);
    assert_eq!(report["by_backend"]["dex-vmp"], 0);
}
