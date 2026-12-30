//! Public Android APIs only. The Application and its factory need no changes
//! for this check. A private provider is attached to a Context before onCreate.
use super::{Field, Method, STRING, VOID};
use crate::{Error, Result, dex::parser::Dex};
use std::collections::BTreeMap;

pub const PROVIDER: &str = "Lorg/chrysalis/bootstrap/ChrysalisSignatureProvider;";
pub(super) const PARENT: &str = "Landroid/content/ContentProvider;";
const CONTEXT: &str = "Landroid/content/Context;";
const PM: &str = "Landroid/content/pm/PackageManager;";
const INFO: &str = "Landroid/content/pm/PackageInfo;";
const SIGNING: &str = "Landroid/content/pm/SigningInfo;";
const SIGNATURE: &str = "Landroid/content/pm/Signature;";
const SIGNATURES: &str = "[Landroid/content/pm/Signature;";
const DIGEST: &str = "Ljava/security/MessageDigest;";
const SECURITY: &str = "Ljava/lang/SecurityException;";
const URI: &str = "Landroid/net/Uri;";
const VALUES: &str = "Landroid/content/ContentValues;";
const STRINGS: &str = "[Ljava/lang/String;";
const SDK: Field = ("Landroid/os/Build$VERSION;", "SDK_INT", "I");
const CURRENT: Field = (INFO, "signingInfo", SIGNING);
const LEGACY: Field = (INFO, "signatures", SIGNATURES);
pub(super) const FIELDS: &[Field] = &[SDK, CURRENT, LEGACY];
const CTX: Method = (PARENT, "getContext", (CONTEXT, &[]));
const MANAGER: Method = (CONTEXT, "getPackageManager", (PM, &[]));
const PACKAGE: Method = (CONTEXT, "getPackageName", (STRING, &[]));
const LOOKUP: Method = (PM, "getPackageInfo", (INFO, &[STRING, "I"]));
const SIGNERS: Method = (SIGNING, "getApkContentsSigners", (SIGNATURES, &[]));
const DER: Method = (SIGNATURE, "toByteArray", ("[B", &[]));
const INSTANCE: Method = (DIGEST, "getInstance", (DIGEST, &[STRING]));
const HASH: Method = (DIGEST, "digest", ("[B", &["[B"]));
const EQUAL: Method = (DIGEST, "isEqual", ("Z", &["[B", "[B"]));
const REJECT: Method = (SECURITY, "<init>", VOID);
pub(super) const METHODS: &[Method] = &[
    CTX,
    MANAGER,
    PACKAGE,
    LOOKUP,
    SIGNERS,
    DER,
    INSTANCE,
    HASH,
    EQUAL,
    REJECT,
    (PROVIDER, "onCreate", ("Z", &[])),
    (
        PROVIDER,
        "query",
        (
            "Landroid/database/Cursor;",
            &[URI, STRINGS, STRING, STRINGS, STRING],
        ),
    ),
    (PROVIDER, "getType", (STRING, &[URI])),
    (PROVIDER, "insert", (URI, &[URI, VALUES])),
    (PROVIDER, "delete", ("I", &[URI, STRING, STRINGS])),
    (PROVIDER, "update", ("I", &[URI, VALUES, STRING, STRINGS])),
];

pub(super) fn on_create(
    cert: &[u8; 32],
    ids: &BTreeMap<Method<'_>, u16>,
    fields: &BTreeMap<Field, u16>,
    types: &BTreeMap<&str, u16>,
    sha: u16,
) -> Vec<u16> {
    // v5 = this. v1 = PackageManager, v2 = package name, v3 = flags.
    let mut c = vec![
        0x106e,
        ids[&CTX],
        5,
        0x000c,
        0x106e,
        ids[&MANAGER],
        0,
        0x010c,
        0x106e,
        ids[&PACKAGE],
        0,
        0x020c,
        0x0360,
        fields[&SDK],
        0x0413,
        28,
    ];
    let legacy = c.len();
    c.extend([
        0x4334,
        0, // if-lt v3,v4,legacy
        0x0315,
        0x0800, // GET_SIGNING_CERTIFICATES
        0x306e,
        ids[&LOOKUP],
        0x0321,
        0x000c,
        0x0054,
        fields[&CURRENT],
    ]);
    let missing_info = c.len();
    c.extend([0x0038, 0, 0x106e, ids[&SIGNERS], 0, 0x000c]);
    let joined = c.len();
    c.extend([0x0029, 0]);
    c[legacy + 1] = (c.len() - legacy) as u16;
    c.extend([
        0x0313,
        64, // GET_SIGNATURES on Android 21–27
        0x306e,
        ids[&LOOKUP],
        0x0321,
        0x000c,
        0x0054,
        fields[&LEGACY],
    ]);
    c[joined + 1] = (c.len() - joined) as u16;
    // Accept exactly one current signer. No rotation history or stringified DN.
    let missing = c.len();
    c.extend([0x0038, 0, 0x0121, 0x1212]); // if-eqz, array-length, const/4 1
    let count = c.len();
    c.extend([0x2133, 0, 0x0112, 0x0046, 0x0100]); // if-ne, const/4 0, aget-object
    let empty = c.len();
    c.extend([
        0x0038,
        0,
        0x106e,
        ids[&DER],
        0,
        0x000c,
        0x011a,
        sha,
        0x1071,
        ids[&INSTANCE],
        1,
        0x010c,
        0x206e,
        ids[&HASH],
        1,
        0x000c,
        0x0113,
        32,
        0x1123,
        types["[B"],
    ]);
    let fill = c.len();
    c.extend([0x0126, 0, 0, 0x2071, ids[&EQUAL], 0x0010, 0x000a]);
    let mismatch = c.len();
    c.extend([0x0038, 0, 0x1012, 0x000f]); // if-eqz, return true
    for branch in [missing_info, missing, count, empty, mismatch] {
        c[branch + 1] = (c.len() - branch) as u16;
    }
    c.extend([0x0022, types[SECURITY], 0x1070, ids[&REJECT], 0, 0x0027]);
    if !c.len().is_multiple_of(2) {
        c.push(0);
    }
    c[fill + 1] = (c.len() - fill) as u16;
    c.extend([0x0300, 1, 32, 0]);
    c.extend(
        cert.as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes),
    );
    c
}

/// Only a candidate. The caller must regenerate and compare the whole DEX.
pub(crate) fn pin(dex: &Dex<'_>) -> Result<[u8; 32]> {
    let words = dex
        .classes
        .iter()
        .find(|c| c.descriptor == PROVIDER)
        .and_then(|c| {
            c.methods
                .iter()
                .find(|m| dex.methods[m.idx].name == "onCreate")
        })
        .and_then(|m| dex.codes.get(&m.code_off))
        .and_then(|c| c.words.last_chunk::<16>())
        .ok_or(Error::Invalid("missing DEX signature payload"))?;
    let mut out = [0; 32];
    for (dst, w) in out.as_chunks_mut::<2>().0.iter_mut().zip(words) {
        *dst = w.to_le_bytes();
    }
    Ok(out)
}
