use chrysalis::apk::zip::{self, Archive, Entry};

pub const XML: &str = "base/manifest/AndroidManifest.xml";
pub const ASSET: &str = "base/assets/asset-check/payload.bin";
pub const ARM: &str = "base/lib/arm64-v8a/libchrysalis_native.so";
pub const X86: &str = "base/lib/x86_64/libchrysalis_native.so";

// Minimal independent wire fixture. Includes an unknown field to detect
// accidental reserialization of data the compiler does not understand.
fn field(tag: u8, data: impl AsRef<[u8]>) -> Vec<u8> {
    let bytes = data.as_ref();
    assert!(bytes.len() < 16384);
    let key = tag * 8 + 2;
    let mut out = vec![key];
    if key >= 128 {
        out.push(1);
    }
    if bytes.len() > 127 {
        out.push(bytes.len() as u8 | 128);
        out.push((bytes.len() >> 7) as u8);
    } else {
        out.push(bytes.len() as u8);
    }
    out.extend(bytes);
    out
}

fn fixture_xml(custom: bool) -> Vec<u8> {
    let mut app = field(3, "application");
    if custom {
        for (key, value) in [("name", "demo.App"), ("appComponentFactory", ".MyFactory")] {
            app.extend(field(
                4,
                [
                    field(1, "http://schemas.android.com/apk/res/android"),
                    field(2, key),
                    field(3, value),
                    field(6, field(2, field(1, value))),
                ]
                .concat(),
            ));
        }
    }
    app.extend(field(25, "unknown-app-data"));
    let root = [
        field(3, "manifest"),
        field(4, [field(2, "package"), field(3, "demo")].concat()),
        field(5, field(1, app)),
    ]
    .concat();
    field(1, root)
}

pub fn files(custom: bool) -> Archive {
    let mut files = Archive::new();
    let assets = field(1, [field(1, "assets/asset-check"), field(2, "")].concat());
    let payload: Vec<u8> = (0..65809).map(|i| (i * 31 + (i >> 8)) as u8).collect();
    for (path, bytes) in [
        ("BundleConfig.pb", field(1, field(2, "1.18.3"))),
        (XML, fixture_xml(custom)),
        ("base/dex/classes.dex", super::dex(39)),
        ("base/assets.pb", assets),
        ("base/assets/asset-check/empty.bin", vec![]),
        (ASSET, payload),
        ("base/assets/asset-check/plain.txt", b"public".to_vec()),
        (
            "base/resources.pb",
            field(22, "opaque base resource metadata"),
        ),
        ("feature/manifest/AndroidManifest.xml", fixture_xml(false)),
        ("feature/dex/classes.dex", super::dex(39)),
        ("feature/assets/image", b"opaque".to_vec()),
        (
            "BUNDLE-METADATA/com.example/build.txt",
            b"preserve".to_vec(),
        ),
        ("META-INF/MANIFEST.MF", b"old signature".to_vec()),
        ("META-INF/OLD.RSA", vec![5]),
    ] {
        files.insert(path.to_owned(), Entry::new(bytes));
    }
    files
}

pub fn input(custom: bool) -> Vec<u8> {
    zip::write(&files(custom)).unwrap()
}
