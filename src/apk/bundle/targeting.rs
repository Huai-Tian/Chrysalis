//! Preserve bundletool's files.proto directory records, including unknown
//! targeting fields. Add records only for newly introduced directories.
use super::wire::{Message, bytes, number};
use crate::{
    Error, Result,
    apk::zip::{Archive, Entry},
    check,
};
use std::collections::{BTreeMap, BTreeSet};

const NATIVE: &str = "base/native.pb";
const ASSETS: &str = "base/assets.pb";

fn abi(path: &str) -> Option<u64> {
    let name = path.strip_prefix("lib/")?;
    let name = name.strip_suffix("-hwasan").unwrap_or(name);
    Some(match name {
        "armeabi" => 1,
        "armeabi-v7a" => 2,
        "arm64-v8a" => 3,
        "x86" => 4,
        "x86_64" => 5,
        "mips" => 6,
        "mips64" => 7,
        "riscv64" => 8,
        _ => return None,
    })
}

fn records(extra: &Archive, native: bool) -> Result<BTreeMap<String, bool>> {
    let mut out = BTreeMap::new();
    let file = if native { NATIVE } else { ASSETS };
    if let Some(entry) = extra.get(file) {
        for directory in Message::parse(&entry.data)?.all(1) {
            let dir = Message::parse(directory.data()?)?;
            let path = dir.text(1)?;
            crate::apk::zip::valid(path)?;
            let target = dir.get(2)?.unwrap_or_default();
            let targeting = Message::parse(target)?;
            if native {
                let alias = Message::parse(targeting.required(1)?)?.uint(1)?;
                check(
                    alias.is_some() && abi(path) == alias,
                    "bundle native directory ABI mismatch",
                )?;
            } else {
                check(
                    path == "assets" || path.starts_with("assets/"),
                    "invalid bundle assets directory",
                )?;
            }
            check(
                !path.ends_with('/') && out.insert(path.to_owned(), !target.is_empty()).is_none(),
                "invalid or duplicate bundle directory",
            )?;
        }
    }
    Ok(out)
}

fn directories(files: &Archive, native: bool) -> Result<BTreeSet<&str>> {
    let prefix = if native { "lib/" } else { "assets/" };
    let mut result = BTreeSet::new();
    for name in files
        .keys()
        .filter(|s| s.starts_with(prefix) && !s.ends_with('/'))
    {
        let dir = name
            .rsplit_once('/')
            .ok_or(Error::Invalid("invalid module path"))?
            .0;
        if native {
            check(abi(dir).is_some(), "unsupported bundle native directory")?;
        }
        result.insert(dir);
    }
    Ok(result)
}

pub(super) fn check_directories(extra: &Archive, files: &Archive, complete: bool) -> Result<()> {
    for native in [false, true] {
        let existing = records(extra, native)?;
        let dirs = directories(files, native)?;
        if complete {
            check(
                dirs.iter().all(|d| existing.contains_key(*d)),
                "missing bundle directory targeting",
            )?;
        }
    }
    Ok(())
}

pub(super) fn check_assets(extra: &Archive, names: &[String]) -> Result<()> {
    let dirs = records(extra, false)?;
    for path in names {
        // Delivery may remove a targeting suffix (e.g. #tcf_...) or change
        // the path. GCM AAD must match exactly what AssetManager will see.
        let dir = path
            .rsplit_once('/')
            .ok_or(Error::Invalid("invalid asset path"))?
            .0;
        check(
            !dir.contains('#') && !dirs.get(dir).copied().unwrap_or_default(),
            "cannot encrypt targeted AAB assets that may be renamed at delivery",
        )?;
    }
    Ok(())
}

pub(super) fn update(extra: &mut Archive, files: &Archive) -> Result<()> {
    for native in [false, true] {
        let existing = records(extra, native)?;
        let file = if native { NATIVE } else { ASSETS };
        for dir in directories(files, native)? {
            if existing.contains_key(dir) {
                continue;
            }
            let target = if native {
                let alias = abi(dir).ok_or(Error::Invalid("unknown native ABI in bundle"))?;
                bytes(1, number(1, alias))
            } else {
                check(
                    !dir.contains('#'),
                    "missing targeting for qualified assets directory",
                )?;
                vec![]
            };
            let record = bytes(1, [bytes(1, dir), bytes(2, target)].concat());
            extra
                .entry(file.into())
                .or_insert_with(|| Entry::new(Vec::new()))
                .data
                .extend(record);
        }
    }
    Ok(())
}
