mod common;
use common::host;
use std::{collections::BTreeSet, fs};

#[test]
fn both_backends_and_hybrid_reproduce_each_seed_and_execute_equivalently() {
    let dir = tempfile::tempdir().unwrap();
    for profile in ["dex2c", "dex-vmp", "hybrid"] {
        let mut outputs = vec![];
        for (i, seed) in ["7", "42", "7"].into_iter().enumerate() {
            let path = dir.path().join(format!("{profile}-{i}"));
            let mut args = vec!["--encrypt-strings", "--obfuscate-native", "--seed", seed];
            if profile == "hybrid" {
                args.extend([
                    "--dex2c-filter",
                    "demo.",
                    "--vmp-filter",
                    "demo.Calc->text,demo.Calc->loop,demo.Calc->packed",
                ]);
            }
            let (apk, coverage) = common::build(&path, profile, &args);
            common::native(&apk, &coverage);
            assert_eq!(coverage["obfuscate_native"], true);
            assert_eq!(coverage["encrypted_strings"], 1);
            let c = fs::read_to_string(path.join("chrysalis_native.c")).unwrap();
            assert!(c.contains("volatile uint64_t t="));
            assert!(!c.contains("hello") && !c.contains("cvm_mask[]"));
            if profile != "dex-vmp" {
                assert!(c.contains("chry_share(UINT64_C("));
            }
            if profile != "dex2c" {
                assert!(c.contains("part+operand(") && c.contains("lit^=fetch("));
                let masks = c
                    .lines()
                    .filter(|l| l.contains("uint8_t method_mask[32]"))
                    .collect::<BTreeSet<_>>();
                assert_eq!(
                    masks.len(),
                    coverage["by_backend"]["dex-vmp"].as_u64().unwrap() as usize
                );
            }
            if i < 2 {
                eprintln!("C11 mock {profile}, obfuscation seed {seed}");
                host::run(&path);
                host::assert_masked_object(&path, b"hello");
            }
            outputs.push(c);
        }
        assert_eq!(outputs[0], outputs[2]);
        assert_ne!(outputs[0], outputs[1]);
        let shape = |c: &String| {
            c.lines()
                .filter_map(|line| {
                    line.split_once("volatile uint64_t t=")
                        .map(|(_, body)| body.split(';').next().unwrap().to_string())
                })
                .collect::<Vec<_>>()
        };
        assert_ne!(shape(&outputs[0]), shape(&outputs[1]));
    }
}
