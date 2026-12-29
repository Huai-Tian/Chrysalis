//! AAPT2 Resources.proto XmlNode. Keep source positions, namespaces, compiled
//! resources and unrelated children byte-for-byte when installing a bootstrap.
use super::wire::{Message, bytes, number};
use crate::{
    Error, Result,
    apk::{
        axml::{ANDROID, FACTORY, Manifest, NAME, VALUE},
        bootstrap::{ORIGINAL_APP, ORIGINAL_FACTORY},
    },
    check,
};
use std::collections::BTreeMap;

fn element(node: &[u8]) -> Result<Option<Message<'_>>> {
    let msg = Message::parse(node)?;
    match (msg.get(1)?, msg.get(2)?) {
        (Some(data), None) => {
            let el = Message::parse(data)?;
            check(
                !el.text(3)?.is_empty() && !el.text(3)?.contains(char::is_control),
                "unnamed element in bundle manifest",
            )?;
            el.text(2)?;
            for declaration in el.all(1) {
                let ns = Message::parse(declaration.data()?)?;
                ns.text(1)?;
                check(!ns.text(2)?.is_empty(), "missing namespace URI")?;
            }
            Ok(Some(el))
        }
        (None, Some(_)) => {
            msg.text(2)?;
            Ok(None)
        }
        _ => Err(Error::Invalid("invalid XmlNode in bundle manifest")),
    }
}

fn named(el: &Message<'_>, name: &str) -> Result<bool> {
    Ok(el.text(2)?.is_empty() && el.text(3)? == name)
}

fn attributes<'a>(el: &Message<'a>) -> Result<BTreeMap<(&'a str, &'a str), &'a str>> {
    let mut out = BTreeMap::new();
    for field in el.all(4) {
        let attr = Message::parse(field.data()?)?;
        let namespace = attr.text(1)?;
        let name = attr.text(2)?;
        let mut value = attr.text(3)?;
        check(
            attr.uint(5)?.is_none_or(|id| u32::try_from(id).is_ok()),
            "invalid bundle attribute resource ID",
        )?;
        if let Some(compiled) = attr.get(6)? {
            let item = Message::parse(compiled)?;
            check(
                item.0.iter().filter(|f| (1..=7).contains(&f.id)).count() <= 1,
                "ambiguous compiled bundle value",
            )?;
            if let Some(s) = item.get(2)?.or(item.get(3)?) {
                let string = Message::parse(s)?.text(1)?;
                if namespace == ANDROID && matches!(name, "name" | "appComponentFactory") {
                    check(
                        value.is_empty() || value == string,
                        "ambiguous component name",
                    )?;
                }
                value = string;
            }
        }
        check(
            !name.is_empty() && out.insert((namespace, name), value).is_none(),
            "missing or duplicate bundle manifest attribute",
        )?;
    }
    Ok(out)
}

fn visit(el: &Message<'_>, depth: u32, application: bool, m: &mut Manifest) -> Result<()> {
    check(depth <= 96, "bundle manifest too deeply nested")?;
    let attrs = attributes(el)?;
    if depth == 0 {
        check(named(el, "manifest")?, "invalid bundle manifest root")?;
        let package = attrs.get(&("", "package")).copied().unwrap_or_default();
        check(
            !package.is_empty()
                && package.len() <= 4096
                && !package.contains(['/', '\\'])
                && !package.contains(char::is_control),
            "missing or invalid bundle package",
        )?;
        check(
            !attrs.contains_key(&("", "split")),
            "base manifest cannot declare a split",
        )?;
        m.package = Some(package.to_owned());
    }
    let app = depth == 1 && named(el, "application")?;
    if app {
        m.application = attrs.get(&(ANDROID, "name")).map(|s| (*s).to_owned());
        m.factory = attrs
            .get(&(ANDROID, "appComponentFactory"))
            .map(|s| (*s).to_owned());
    } else if application
        && named(el, "meta-data")?
        && let Some(&key) = attrs.get(&(ANDROID, "name"))
    {
        let value = attrs.get(&(ANDROID, "value")).copied().unwrap_or_default();
        let old = m.metadata.insert(key.to_owned(), value.to_owned());
        check(
            old.is_none() || !matches!(key, ORIGINAL_APP | ORIGINAL_FACTORY),
            "duplicate bootstrap metadata",
        )?;
    }
    let mut apps = 0;
    for child in el.all(5) {
        if let Some(node) = element(child.data()?)? {
            if depth == 0 && named(&node, "application")? {
                apps += 1;
            }
            visit(&node, depth + 1, app, m)?;
        }
    }
    check(depth != 0 || apps == 1, "expected one base application")?;
    Ok(())
}

pub(super) fn parse(data: &[u8]) -> Result<Manifest> {
    check(data.len() <= 16 * 1024 * 1024, "bundle manifest too large")?;
    let root = element(data)?.ok_or(Error::Invalid("missing bundle manifest root"))?;
    let mut m = Manifest::default();
    visit(&root, 0, false, &mut m)?;
    Ok(m)
}

fn string_attr(name: &str, id: u32, value: &str) -> Vec<u8> {
    let compiled = bytes(2, bytes(1, value));
    bytes(
        4,
        [
            bytes(1, ANDROID),
            bytes(2, name),
            bytes(3, value),
            number(5, u64::from(id)),
            bytes(6, compiled),
        ]
        .concat(),
    )
}

fn metadata(name: &str, value: &str) -> Vec<u8> {
    let meta = [
        bytes(3, "meta-data"),
        string_attr("name", NAME, name),
        string_attr("value", VALUE, value),
    ]
    .concat();
    bytes(5, bytes(1, meta))
}

fn edit_application(
    app: &Message<'_>,
    m: &Manifest,
    application: &str,
    factory: &str,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for field in &app.0 {
        if field.id == 4 {
            let attr = Message::parse(field.data()?)?;
            if attr.text(1)? == ANDROID && attr.text(2)? == "appComponentFactory" {
                continue;
            }
        }
        if field.id != 5 {
            out.extend(field.raw);
        }
    }
    if m.application.is_none() {
        out.extend(string_attr("name", NAME, application));
    }
    out.extend(string_attr("appComponentFactory", FACTORY, factory));
    for child in app.all(5) {
        out.extend(child.raw);
    }
    if let Some(name) = &m.application {
        out.extend(metadata(ORIGINAL_APP, name));
    }
    if let Some(name) = &m.factory {
        out.extend(metadata(ORIGINAL_FACTORY, name));
    }
    Ok(out)
}

pub(crate) fn bootstrap(
    data: &[u8],
    m: &Manifest,
    application: &str,
    factory: &str,
) -> Result<Vec<u8>> {
    // parse() already established that there is precisely one application.
    let root = Message::parse(data)?;
    let el = Message::parse(root.required(1)?)?;
    let mut changed = Vec::new();
    let mut has_android = false;
    for ns in el.all(1) {
        let ns = Message::parse(ns.data()?)?;
        has_android |= ns.text(2)? == ANDROID;
    }
    if !has_android {
        changed.extend(bytes(1, [bytes(1, "android"), bytes(2, ANDROID)].concat()));
    }
    for field in &el.0 {
        if field.id == 5
            && let Some(app) = element(field.data()?)?
            && named(&app, "application")?
        {
            let node = Message::parse(field.data()?)?;
            let edited = edit_application(&app, m, application, factory)?;
            changed.extend(bytes(5, node.replace(1, &edited)));
        } else {
            changed.extend(field.raw);
        }
    }
    Ok(root.replace(1, &changed))
}
