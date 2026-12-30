//! AAB base module view. Only DEX, native libraries, assets and the protobuf
//! manifest enter the shared compiler. Other modules and metadata stay opaque.
pub(super) mod manifest;
mod targeting;
mod wire;

use super::{
    axml, integrity,
    zip::{self, Archive, Entry},
};
use crate::{
    Error, Result, check,
    engine::{LIB, MANIFEST, dex_number, stale},
};
use sha2::{Digest, Sha256};
use wire::Message;

const CONFIG: &str = "BundleConfig.pb";
const XML: &str = "base/manifest/AndroidManifest.xml";
const INDEX: &str = "BUNDLE-METADATA/org.chrysalis/contents.v1";

pub(crate) struct Bundle {
    extra: Archive,
}

/// Return a flat base-module view. Reject mixed containers so a signed APK
/// cannot opt out of signature verification by appending a bundle marker.
pub(crate) fn open(input: Archive) -> Result<(Archive, Option<Bundle>)> {
    if !input.contains_key(CONFIG) && !input.contains_key(XML) {
        return Ok((input, None));
    }
    check(
        !input.contains_key(MANIFEST) && !input.keys().any(|n| dex_number(n).is_some()),
        "ambiguous APK and AAB structure",
    )?;
    let config = input
        .get(CONFIG)
        .ok_or(Error::Invalid("missing BundleConfig.pb"))?;
    let bundletool = Message::parse(&config.data)?;
    let version = Message::parse(bundletool.required(1)?)?.text(2)?;
    check(
        !version.is_empty(),
        "missing BundleConfig bundletool version",
    )?;
    let mut base = Archive::new();
    let mut extra = Archive::new();
    let mut dex = vec![];
    for (path, entry) in input {
        check(!path.contains("//"), "empty bundle path component")?;
        let name = if path == XML {
            MANIFEST
        } else if let Some(name) = path.strip_prefix("base/dex/").filter(|s| !s.is_empty()) {
            dex.push(dex_number(name).ok_or(Error::Invalid("invalid base module DEX path"))?);
            name
        } else if path.starts_with("base/lib/") || path.starts_with("base/assets/") {
            &path["base/".len()..]
        } else {
            extra.insert(path, entry);
            continue;
        };
        check(
            base.insert(name.to_owned(), entry).is_none(),
            "conflicting base module paths",
        )?;
    }
    dex.sort_unstable();
    check(
        !dex.is_empty() && dex.iter().copied().eq(1..=dex.len() as u32),
        "AAB requires contiguous base/dex/classes*.dex",
    )?;
    check(
        base.contains_key(MANIFEST),
        "missing base/manifest/AndroidManifest.xml",
    )?;
    targeting::check_directories(&extra, &base, false)?;
    Ok((base, Some(Bundle { extra })))
}

pub(crate) fn path(name: &str) -> String {
    if name == MANIFEST {
        XML.to_owned()
    } else if dex_number(name).is_some() {
        format!("base/dex/{name}")
    } else {
        format!("base/{name}")
    }
}

pub(crate) fn read_manifest(files: &Archive, bundle: bool) -> Result<axml::Manifest> {
    let raw = &files
        .get(MANIFEST)
        .ok_or(Error::Invalid("missing AndroidManifest.xml"))?
        .data;
    if bundle {
        manifest::parse(raw)
    } else {
        axml::parse(raw)
    }
}

// A reproducible content checksum, deliberately independent of ZIP order,
// compression and upload JAR signatures. It does not authenticate a publisher.
fn digest<'a>(entries: impl Iterator<Item = (String, &'a Entry)>, header: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"Chrysalis bundle contents v1\0");
    hash.update((header.len() as u32).to_le_bytes());
    hash.update(header);
    let ordered: std::collections::BTreeMap<_, _> = entries.collect();
    for (path, entry) in ordered {
        if path == INDEX || stale(&path) || path.ends_with('/') {
            continue;
        }
        hash.update((path.len() as u32).to_le_bytes());
        hash.update(path.as_bytes());
        hash.update((entry.data.len() as u64).to_le_bytes());
        hash.update(&entry.data);
    }
    hash.finalize().into()
}

impl Bundle {
    pub fn extras(&self) -> usize {
        self.extra.len()
    }

    /// Feature splits can affect the ABIs chosen for the whole application.
    /// Do not interpret paths in the bundle's metadata as installable files.
    pub fn feature_libs(&self) -> impl Iterator<Item = &str> {
        self.extra.keys().filter_map(|path| {
            let (module, name) = path.split_once('/')?;
            (module != "BUNDLE-METADATA" && module != "META-INF" && name.starts_with("lib/"))
                .then_some(name)
        })
    }

    pub fn prepare(&self, names: &[String]) -> Result<()> {
        check(
            !self.extra.contains_key(INDEX),
            "refusing to repack a protected AAB",
        )?;
        targeting::check_assets(&self.extra, names)
    }

    pub fn write(mut self, files: Archive, header: &[u8]) -> Result<Vec<u8>> {
        self.extra.retain(|name, _| !stale(name));
        targeting::update(&mut self.extra, &files)?;
        for (name, entry) in files {
            check(
                self.extra.insert(path(&name), entry).is_none(),
                "AAB output path conflict",
            )?;
        }
        let hash = digest(self.extra.iter().map(|(k, v)| (k.clone(), v)), header);
        self.extra
            .insert(INDEX.into(), Entry::new([hash.as_slice(), header].concat()));
        zip::write(&self.extra)
    }

    pub fn verify(&self, files: &Archive) -> Result<(bool, Vec<String>)> {
        targeting::check_directories(&self.extra, files, true)?;
        let index = self.extra.get(INDEX);
        let header = match index {
            Some(e) if e.data.len() == 32 => None,
            Some(e) if e.data.len() == 80 => Some(&e.data[32..]),
            Some(_) => return Err(Error::Invalid("invalid AAB contents descriptor")),
            None => {
                check(
                    !files
                        .keys()
                        .any(|n| n.starts_with("lib/") && n.ends_with(&format!("/{LIB}"))),
                    "missing Chrysalis AAB contents descriptor",
                )?;
                None
            }
        };
        let abis = integrity::verify_bundle(files, header)?;
        if let Some(e) = index {
            let contents = self
                .extra
                .iter()
                .map(|(k, v)| (k.clone(), v))
                .chain(files.iter().map(|(k, v)| (path(k), v)));
            check(
                digest(contents, header.unwrap_or_default()) == e.data[..32],
                "AAB contents checksum mismatch",
            )?;
        }
        Ok((index.is_some(), abis))
    }
}
