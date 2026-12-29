use super::{
    axml::{self, Manifest},
    zip::{Archive, Entry},
};
use crate::{
    Error, Result, check,
    dex::{bootstrap as stub, parser::Dex},
    engine::{LIB, MANIFEST, abi, dex_number},
};
const FACTORY: &str = "org.chrysalis.bootstrap.ChrysalisBootstrapFactory";
const APP: &str = "org.chrysalis.bootstrap.ChrysalisBootstrapApp";
pub(super) const ORIGINAL_FACTORY: &str = "chrysalis.originalFactory";
pub(super) const ORIGINAL_APP: &str = "chrysalis.originalApplication";

fn descriptor(m: &Manifest, name: &str) -> Result<String> {
    let pkg = m.package.as_deref().unwrap_or_default();
    let full = if name.starts_with('.') {
        format!("{pkg}{name}")
    } else if !name.contains('.') {
        format!("{pkg}.{name}")
    } else {
        name.to_owned()
    };
    check(
        !full.is_empty()
            && full.len() < 4096
            && full.split('.').all(|p| {
                !p.is_empty()
                    && p.chars()
                        .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$'))
            }),
        "invalid bootstrap component name",
    )?;
    Ok(format!("L{};", full.replace('.', "/")))
}

fn next(files: &Archive) -> Result<u32> {
    let mut ids = files
        .keys()
        .filter_map(|n| dex_number(n))
        .collect::<Vec<_>>();
    ids.sort_unstable();
    check(
        ids.iter().copied().eq(1..=ids.len() as u32),
        "bootstrap requires contiguous DEX numbering",
    )?;
    Ok(ids.len() as u32 + 1)
}

pub fn inject(files: &mut Archive, m: &Manifest, bundle: bool) -> Result<()> {
    check(
        !m.metadata.contains_key(ORIGINAL_FACTORY) && !m.metadata.contains_key(ORIGINAL_APP),
        "bootstrap metadata collision",
    )?;
    check(
        m.factory.as_deref() != Some(FACTORY) && m.application.as_deref() != Some(APP),
        "bootstrap already installed",
    )?;
    for (name, entry) in files.iter() {
        if dex_number(name).is_some() {
            let dex = Dex::parse(&entry.data)?;
            check(
                !dex.classes
                    .iter()
                    .any(|c| matches!(c.descriptor.as_str(), stub::FACTORY | stub::APP)),
                "bootstrap class collision",
            )?;
        }
    }
    let name = format!("classes{}.dex", next(files)?);
    let original = m.factory.as_deref().map(|t| descriptor(m, t)).transpose()?;
    let dex = stub::generate(original.as_deref(), m.application.is_none())?;
    let entry = files
        .get_mut(MANIFEST)
        .ok_or(Error::Invalid("missing manifest"))?;
    let application = m.application.as_deref().unwrap_or(APP);
    entry.data = if bundle {
        super::bundle::manifest::bootstrap(&entry.data, m, application, FACTORY)?
    } else {
        axml::bootstrap(&entry.data, application, FACTORY)?
    };
    files.insert(name, Entry::new(dex));
    Ok(())
}

pub fn verify(files: &Archive, m: &Manifest, classes: usize) -> Result<bool> {
    if m.factory.as_deref() != Some(FACTORY) {
        check(
            classes == 0 && m.application.as_deref() != Some(APP),
            "orphaned bootstrap",
        )?;
        return Ok(false);
    }
    let default_app = m.application.as_deref() == Some(APP);
    check(
        classes == 1 + usize::from(default_app),
        "missing or duplicate bootstrap classes",
    )?;
    check(
        if default_app {
            !m.metadata.contains_key(ORIGINAL_APP)
        } else {
            m.application.is_some() && m.application.as_ref() == m.metadata.get(ORIGINAL_APP)
        },
        "original application mismatch",
    )?;
    let original = m
        .metadata
        .get(ORIGINAL_FACTORY)
        .map(|t| descriptor(m, t))
        .transpose()?;
    let expected = stub::generate(original.as_deref(), default_app)?;
    let name = format!("classes{}.dex", next(files)? - 1);
    check(
        files.get(&name).is_some_and(|e| e.data == expected),
        "invalid bootstrap DEX or delegate",
    )?;
    let mut found = false;
    for (name, entry) in files {
        if name.starts_with("lib/") && name.ends_with(&format!("/{LIB}")) {
            check(
                entry.stored && name == &format!("lib/{}/{LIB}", abi(&entry.data)?),
                "misplaced bootstrap library",
            )?;
            found = true;
        }
    }
    check(found, "bootstrap library missing")?;
    Ok(true)
}
