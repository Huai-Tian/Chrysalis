mod common;
use chrysalis::{Error, apk::zip, crypto::container, dex::parser::Dex, engine};
#[test]
fn legal_walls_exact_bodies_and_aead() {
    let dir = tempfile::tempdir().unwrap();
    let key = [0x42; 32];
    let (bytes, coverage) = common::build(
        dir.path(),
        "method-extract",
        &["--key-hex", &"42".repeat(32)],
    );
    assert_eq!(coverage["selected"], 26);
    assert_eq!(
        engine::verify(&bytes, Some(&key)).unwrap().verified_bodies,
        Some(26)
    );
    let files = zip::read(&bytes).unwrap();
    let blob = &files[container::PATH].data;
    let bodies = container::open(blob, &key).unwrap();
    common::host::reader(dir.path(), blob, bodies[0].method, &bodies[0].bytes);
    let src = common::dex(39);
    let before = Dex::parse(&src).unwrap();
    let after = Dex::parse(&files["classes.dex"].data).unwrap();
    for (m, n) in before.classes[0]
        .methods
        .iter()
        .zip(&after.classes[0].methods)
    {
        assert_eq!((m.flags, m.idx), (n.flags, n.idx));
        if m.code_off == 0 {
            assert_eq!(n.code_off, 0);
            continue;
        }
        let id = &before.methods[m.idx];
        let a = &before.codes[&m.code_off];
        let b = &after.codes[&n.code_off];
        let original = &src[a.range.clone()];
        if id.name.starts_with('<') {
            assert_eq!(original, &after.bytes[b.range.clone()]);
            assert!(bodies.iter().all(|x| x.method != m.idx as u32));
            continue;
        }
        let saved = bodies
            .iter()
            .find(|v| v.method as usize == m.idx && v.dex == 1)
            .unwrap();
        assert_eq!(original, saved.bytes);
        assert_eq!(
            (a.registers, a.ins, a.outs, 0),
            (b.registers, b.ins, b.outs, b.tries)
        );
        let expected: &[u16] = match before.protos[id.proto].ret.as_str() {
            "J" | "D" => &[0x16, 0, 0x10],
            "V" => &[0xe],
            "I" | "F" => &[0x12, 0xf],
            _ => &[0x12, 0x11],
        };
        assert_eq!(b.words, expected);
    }
    for i in [12, 24, 43, blob.len() - 17, blob.len() - 1] {
        let mut corrupt = blob.clone();
        corrupt[i] ^= 1;
        assert!(matches!(
            container::open(&corrupt, &key),
            Err(Error::Authentication)
        ));
    }
    assert!(matches!(
        container::open(blob, &[1; 32]),
        Err(Error::Authentication)
    ));
}
