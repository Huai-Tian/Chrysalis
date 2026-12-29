mod common;
use common::host;
fn table<'a>(text: &'a str, name: &str) -> &'a str {
    text.split_once(name).unwrap().1.split_once("};").unwrap().0
}
fn cases(text: &str, name: &str) -> Vec<u8> {
    let (_, body) = text.split_once(&format!("switch ({name}) {{")).unwrap();
    let mut depth = 1;
    let mut labels = vec![];
    for line in body.lines() {
        if depth == 1
            && let Some(hex) = line.trim().strip_prefix("case 0x")
        {
            labels.push(u8::from_str_radix(&hex[..2], 16).unwrap());
        }
        depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;
        if depth <= 0 {
            break;
        }
    }
    labels
}
#[test]
fn permutations_and_execution() {
    let dir = tempfile::tempdir().unwrap();
    let mut sources = vec![];
    for (i, seed) in ["7", "42", "7"].into_iter().enumerate() {
        let here = dir.path().join(i.to_string());
        let (apk, coverage) = common::build(&here, "dex-vmp", &["--seed", seed]);
        common::native(&apk, &coverage);
        sources.push(std::fs::read_to_string(here.join("chrysalis_native.c")).unwrap());
        if i < 2 {
            host::run(&here);
        }
    }
    assert!(sources.iter().all(|s| !s.contains("cvm_dispatch")));
    for symbol in ["cvm_stream[]", "cvm_mask[]"] {
        assert_ne!(table(&sources[0], symbol), table(&sources[1], symbol));
    }
    for (name, n) in [
        ("raw_op", 18),
        ("condition", 12),
        ("comparison", 5),
        ("unary_op", 21),
        ("binary_op", 33),
    ] {
        let mut a = cases(&sources[0], name);
        let mut b = cases(&sources[1], name);
        assert_eq!(a.len(), n);
        a.sort_unstable();
        a.dedup();
        b.sort_unstable();
        b.dedup();
        assert_eq!(a.len(), n);
        assert_eq!(b.len(), n);
        assert_ne!(a, b);
    }
    assert_eq!(sources[0], sources[2]);
}

#[test]
fn runtime_rejects_invalid_reads_and_matches_java_numeric_edges() {
    let dir = tempfile::tempdir().unwrap();
    common::build(dir.path(), "dex-vmp", &["--seed", "7"]);
    host::runtime_limits(dir.path());
}
