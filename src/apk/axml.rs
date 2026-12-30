use crate::{Error, Result, bytes::*, check};

pub(super) const ANDROID: &str = "http://schemas.android.com/apk/res/android";
const NONE: u32 = u32::MAX;
pub(super) const NAME: u32 = 0x01010003;
pub(super) const VALUE: u32 = 0x01010024;
pub(super) const FACTORY: u32 = 0x0101057a;
const EXPORTED: u32 = 0x01010010;
const AUTHORITIES: u32 = 0x01010018;
const INIT_ORDER: u32 = 0x0101001a;
const SIGNATURE_PROVIDER: &str = "org.chrysalis.bootstrap.ChrysalisSignatureProvider";
const START: u16 = 0x102;
const END: u16 = 0x103;
const MAP: u16 = 0x180;

#[derive(Default, Debug, serde::Serialize)]
pub struct Manifest {
    pub package: Option<String>,
    pub application: Option<String>,
    pub factory: Option<String>,
    pub metadata: std::collections::BTreeMap<String, String>,
    #[serde(skip)]
    pub signature_provider: bool,
}
pub(super) fn length(b: &[u8], p: &mut usize, utf8: bool) -> Result<usize> {
    let mut unit = || -> Result<usize> {
        if utf8 {
            *p += 1;
            Ok(part(b, *p - 1, 1)?[0] as usize)
        } else {
            *p += 2;
            Ok(word(b, *p - 2)? as usize)
        }
    };
    let n = unit()?;
    let mask = if utf8 { 128 } else { 32768 };
    Ok(if n < mask {
        n
    } else {
        (n - mask) * mask * 2 + unit()?
    })
}
fn finish(mut b: Vec<u8>) -> Result<Vec<u8>> {
    let n = size(b.len())?;
    patch(&mut b, 4, n);
    Ok(b)
}
fn encode(strings: &[String]) -> Result<Vec<u8>> {
    let mut out = vec![];
    let mut data = vec![];
    for n in [
        0x1c0001,
        0,
        size(strings.len())?,
        0,
        0,
        size(28 + 4 * strings.len())?,
        0,
    ] {
        put(&mut out, n);
    }
    for s in strings {
        put(&mut out, size(data.len())?);
        let n = s.encode_utf16().count();
        if n >= 32768 {
            put16(&mut data, 0x8000 | (n >> 16) as u16);
        }
        put16(&mut data, n as u16);
        for c in s.encode_utf16().chain([0]) {
            put16(&mut data, c);
        }
    }
    out.extend(data);
    align(&mut out);
    finish(out)
}

enum Element {
    Manifest,
    Application,
    Metadata,
    Provider,
    Other,
}

fn lookup(strings: &[String], index: u32) -> Result<&str> {
    strings
        .get(index as usize)
        .map(String::as_str)
        .ok_or(Error::Invalid("bad AXML string index"))
}

// Res_value occurs both in attributes and text nodes.
fn typed_value<'a>(
    bytes: &[u8],
    strings: &'a [String],
    references: &mut std::collections::BTreeSet<u32>,
) -> Result<Option<&'a str>> {
    let data = int(bytes, 4)?;
    check(
        word(bytes, 0)? == 8 && bytes[2] == 0,
        "invalid AXML typed value",
    )?;
    match bytes[3] {
        3 => return lookup(strings, data).map(Some),
        1 | 2 | 7 | 8 => {
            references.insert(data);
        }
        0 | 4..=6 | 0x10..=0x1f => {}
        _ => return Err(Error::Invalid("unknown AXML type")),
    }
    Ok(None)
}

struct Document {
    strings: Vec<String>,
    references: std::collections::BTreeSet<u32>,
    ids: Vec<u32>,
    nodes: Vec<Vec<u8>>,
    app: Option<usize>,
    signature_authority_taken: bool,
    styled: bool,
    manifest: Manifest,
}
impl Document {
    fn string(&self, i: u32) -> Result<&str> {
        lookup(&self.strings, i)
    }

    fn attributes(&mut self, c: &[u8], element: Element, budget: &mut usize) -> Result<()> {
        let start = 16 + word(c, 24)? as usize;
        let width = word(c, 26)? as usize;
        let count = word(c, 28)? as usize;
        check(
            start >= 36
                && width >= 20
                && start <= c.len()
                && count <= (c.len() - start) / width
                && word(c, 30)? as usize <= count
                && word(c, 32)? as usize <= count
                && word(c, 34)? as usize <= count,
            "invalid attributes",
        )?;
        let mut seen = std::collections::BTreeSet::new();
        let (mut key, mut value) = (None, None);
        let (mut private, mut ordered, mut named, mut authority) = (false, false, false, false);
        let mut uses_authority = false;
        for attr in c[start..].chunks_exact(width).take(count) {
            let uri = int(attr, 0)?;
            let namespace = if uri == NONE {
                ""
            } else {
                lookup(&self.strings, uri)?
            };
            let name = lookup(&self.strings, int(attr, 4)?)?;
            check(
                !name.is_empty()
                    && name.len() <= 4096
                    && namespace.len() <= 4096
                    && !name.contains(char::is_control)
                    && seen.insert((namespace, name)),
                "invalid or duplicate AXML attribute",
            )?;
            let raw = int(attr, 8)?;
            if raw != NONE {
                lookup(&self.strings, raw)?;
            }
            let text = typed_value(&attr[12..], &self.strings, &mut self.references)?;
            if matches!(element, Element::Provider) && namespace == ANDROID {
                let id = self.ids.get(off(attr, 4)?).copied().unwrap_or_default();
                match name {
                    "name" if text == Some(SIGNATURE_PROVIDER) => {
                        check(id == NAME, "invalid signature provider name")?;
                        named = true;
                    }
                    "authorities" => {
                        if let (Some(package), Some(names)) = (&self.manifest.package, text) {
                            let expected = format!("{package}.chrysalis.signature");
                            authority = id == AUTHORITIES && names == expected;
                            uses_authority = names.split(';').any(|v| v == expected);
                        }
                    }
                    "exported" => {
                        private = id == EXPORTED && attr[15] == 0x12 && int(attr, 16)? == 0
                    }
                    "initOrder" => {
                        ordered = id == INIT_ORDER
                            && attr[15] == 0x10
                            && int(attr, 16)? == i32::MAX as u32
                    }
                    _ => {}
                }
            }
            let cost = name.len() + namespace.len() + text.map_or(0, str::len);
            *budget = budget
                .checked_sub(cost)
                .ok_or(Error::Invalid("manifest attribute text too large"))?;
            let Some(val) = text else { continue };
            match (&element, namespace, name) {
                (Element::Manifest, "", "package") if uri == NONE => {
                    check(
                        !val.is_empty()
                            && val.len() <= 4096
                            && !val.contains(['/', '\\'])
                            && !val.contains(char::is_control),
                        "invalid package name",
                    )?;
                    self.manifest.package = Some(val.to_owned());
                }
                (Element::Application, ANDROID, "name") => {
                    self.manifest.application = Some(val.to_owned())
                }
                (Element::Application, ANDROID, "appComponentFactory") => {
                    self.manifest.factory = Some(val.to_owned())
                }
                (Element::Metadata, ANDROID, "name") => key = Some(val),
                (Element::Metadata, ANDROID, "value") => value = Some(val),
                _ => {}
            }
        }
        if named {
            check(
                !self.manifest.signature_provider
                    && !self.signature_authority_taken
                    && count == 4
                    && private
                    && ordered
                    && authority,
                "invalid or duplicate signature provider",
            )?;
            self.manifest.signature_provider = true;
        } else if uses_authority {
            check(
                !self.manifest.signature_provider,
                "signature provider authority collision",
            )?;
        }
        self.signature_authority_taken |= uses_authority;
        if let Some(k) = key {
            let previous = self
                .manifest
                .metadata
                .insert(k.to_owned(), value.unwrap_or_default().to_owned());
            check(
                previous.is_none()
                    || !matches!(
                        k,
                        super::bootstrap::ORIGINAL_APP | super::bootstrap::ORIGINAL_FACTORY
                    ),
                "duplicate bootstrap metadata",
            )?;
        }
        Ok(())
    }

    fn parse(b: &[u8]) -> Result<Self> {
        check(
            b.len() <= 16 * 1024 * 1024 && int(b, 0)? == 0x80003 && off(b, 4)? == b.len(),
            "invalid binary manifest",
        )?;
        let mut p = 8;
        let mut chunks = vec![];
        while p < b.len() {
            let n = off(b, p + 4)?;
            let h = word(b, p + 2)? as usize;
            check(
                h >= 8 && n >= h && n.is_multiple_of(4),
                "invalid manifest chunk",
            )?;
            chunks.push(part(b, p, n)?);
            p += n;
        }
        let mut it = chunks.into_iter().peekable();
        let first = it.next().ok_or(Error::Invalid("no AXML pool"))?;
        let strings = super::resources::manifest_pool(first)?;
        let mut ids = vec![];
        if let Some(map) = it.next_if(|c| matches!(word(c, 0), Ok(MAP))) {
            check(
                word(map, 2)? == 8 && map.len() <= 8 + strings.len() * 4,
                "bad resource map",
            )?;
            for j in (8..map.len()).step_by(4) {
                ids.push(int(map, j)?);
            }
        }
        let mut doc = Self {
            strings,
            references: Default::default(),
            ids,
            nodes: vec![],
            app: None,
            signature_authority_taken: false,
            styled: off(first, 12)? != 0,
            manifest: Manifest::default(),
        };
        let mut stack = vec![];
        let mut namespaces = vec![];
        let mut root = false;
        let mut text_budget = 32usize * 1024 * 1024;
        for c in it {
            let tag = word(c, 0)?;
            check(word(c, 2)? == 16 && c.len() >= 24, "bad XML node header")?;
            let comment = int(c, 12)?;
            if comment != NONE {
                doc.string(comment)?;
            }
            let ns = int(c, 16)?;
            if ns != NONE {
                doc.string(ns)?;
            }
            if tag == 0x104 {
                check(!stack.is_empty() && ns != NONE, "invalid AXML text")?;
                typed_value(&c[20..], &doc.strings, &mut doc.references)?;
            } else {
                let name = int(c, 20)?;
                let kind = doc.string(name)?;
                check(
                    !kind.is_empty() && kind.len() <= 4096 && !kind.contains(char::is_control),
                    "invalid XML name",
                )?;
                match tag {
                    0x100 => namespaces.push((ns, name, stack.len())),
                    0x101 => check(
                        namespaces.pop() == Some((ns, name, stack.len())),
                        "mismatched AXML namespace",
                    )?,
                    END => check(stack.pop() == Some((ns, name)), "mismatched AXML element")?,
                    START => {
                        let element = match (stack.len(), ns, kind) {
                            (0, _, _) => {
                                check(
                                    !root && ns == NONE && kind == "manifest",
                                    "expected manifest root",
                                )?;
                                root = true;
                                Element::Manifest
                            }
                            (1, NONE, "application") => {
                                check(
                                    doc.app.replace(doc.nodes.len()).is_none(),
                                    "duplicate application tag",
                                )?;
                                Element::Application
                            }
                            (2, NONE, "meta-data")
                                if stack[1].0 == NONE
                                    && doc.string(stack[1].1)? == "application" =>
                            {
                                Element::Metadata
                            }
                            (2, NONE, "provider")
                                if stack[1].0 == NONE
                                    && doc.string(stack[1].1)? == "application" =>
                            {
                                Element::Provider
                            }
                            _ => Element::Other,
                        };
                        doc.attributes(c, element, &mut text_budget)?;
                        check(stack.len() < 96, "manifest too deeply nested")?;
                        stack.push((ns, name));
                    }
                    _ => return Err(Error::Invalid("unknown AXML node")),
                }
            }
            doc.nodes.push(c.to_vec());
        }
        check(
            root && stack.is_empty() && namespaces.is_empty(),
            "incomplete binary manifest",
        )?;
        Ok(doc)
    }
    fn intern(&mut self, s: &str, id: u32) -> u32 {
        if let Some(i) = self
            .strings
            .iter()
            .enumerate()
            .position(|(i, t)| t == s && (id == 0 || self.ids.get(i) == Some(&id)))
        {
            return i as u32;
        }
        let i = self.strings.len();
        self.strings.push(s.to_owned());
        if id != 0 {
            self.ids.resize(i + 1, 0);
            self.ids[i] = id;
        }
        i as u32
    }
}

pub fn parse(b: &[u8]) -> Result<Manifest> {
    Ok(Document::parse(b)?.manifest)
}

pub(super) fn resource_references(b: &[u8]) -> Result<std::collections::BTreeSet<u32>> {
    Ok(Document::parse(b)?.references)
}

fn node(tag: u16, ns: u32, name: u32, attrs: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut out = vec![];
    for v in [0x100000 + tag as u32, 0, 1, NONE, ns, name] {
        put(&mut out, v);
    }
    if tag == START {
        put(&mut out, 0x140014);
        put(&mut out, attrs.len() as u32);
        put(&mut out, 0);
        for a in attrs {
            out.extend(a);
        }
    }
    finish(out)
}
fn attr(ns: u32, name: u32, val: u32) -> Vec<u8> {
    [ns, name, val, 0x03000008, val]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect()
}
fn numeric(ns: u32, name: u32, ty: u32, value: u32) -> Vec<u8> {
    [ns, name, NONE, (ty << 24) | 8, value]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect()
}

/// Change only requested application attributes. Retain original pool indices.
pub fn edit(b: &[u8], application: Option<&str>, factory: Option<&str>) -> Result<Vec<u8>> {
    edit_inner(b, application, factory, false, false)
}

pub(crate) fn bootstrap(
    b: &[u8],
    components: Option<(&str, &str)>,
    signature: bool,
) -> Result<Vec<u8>> {
    let (application, factory) = components.unzip();
    edit_inner(b, application, factory, components.is_some(), signature)
}

fn edit_inner(
    b: &[u8],
    application: Option<&str>,
    factory: Option<&str>,
    archive_original: bool,
    signature: bool,
) -> Result<Vec<u8>> {
    let mut d = Document::parse(b)?;
    check(!d.styled, "editing styled AXML pools is unsupported")?;
    let app = d.app.ok_or(Error::Invalid("application tag required"))?;
    let mut c = d.nodes[app].clone();
    check(
        word(&c, 24)? == 20
            && word(&c, 26)? == 20
            && c[30..36] == [0; 6]
            && c.len() == 36 + 20 * word(&c, 28)? as usize,
        "unsupported special application attributes",
    )?;
    let mut attrs: Vec<_> = c[36..]
        .as_chunks::<20>()
        .0
        .iter()
        .map(|a| a.to_vec())
        .collect();
    let ns = d.intern(ANDROID, 0);
    let name = d.intern("name", NAME);
    let value = d.intern("value", VALUE);
    let meta = d.intern("meta-data", 0);
    let mut added = vec![];
    if signature {
        check(
            !d.signature_authority_taken,
            "signature provider authority collision",
        )?;
        let package = d
            .manifest
            .package
            .as_deref()
            .ok_or(Error::Invalid("signature provider requires a package name"))?;
        check(
            package.split('.').all(|p| {
                !p.is_empty() && p.bytes().all(|v| v.is_ascii_alphanumeric() || v == b'_')
            }),
            "invalid package for signature provider",
        )?;
        let authority = format!("{package}.chrysalis.signature");
        let tag = d.intern("provider", 0);
        let attributes = [
            attr(ns, name, d.intern(SIGNATURE_PROVIDER, 0)),
            numeric(ns, d.intern("exported", EXPORTED), 0x12, 0),
            attr(
                ns,
                d.intern("authorities", AUTHORITIES),
                d.intern(&authority, 0),
            ),
            numeric(ns, d.intern("initOrder", INIT_ORDER), 0x10, i32::MAX as u32),
        ];
        added.push(node(START, NONE, tag, &attributes)?);
        added.push(node(END, NONE, tag, &[])?);
    }
    for (new, label, id, key) in [
        (application, "name", NAME, "chrysalis.originalApplication"),
        (
            factory,
            "appComponentFactory",
            FACTORY,
            "chrysalis.originalFactory",
        ),
    ] {
        let Some(new) = new else { continue };
        let mut existing = None;
        for (i, a) in attrs.iter().enumerate() {
            let uri = int(a, 0)?;
            if uri != NONE && d.string(uri)? == ANDROID && d.string(int(a, 4)?)? == label {
                check(
                    existing.replace(i).is_none() && a[15] == 3,
                    "duplicate or nonliteral application attribute",
                )?;
            }
        }
        if let Some(i) = existing {
            let old = int(&attrs.remove(i), 16)?;
            if archive_original {
                check(
                    !d.manifest.metadata.contains_key(key),
                    "reserved bootstrap metadata already present",
                )?;
            }
            if !d.manifest.metadata.contains_key(key) && (archive_original || d.string(old)? != new)
            {
                let k = d.intern(key, 0);
                added.push(node(
                    START,
                    NONE,
                    meta,
                    &[attr(ns, name, k), attr(ns, value, old)],
                )?);
                added.push(node(END, NONE, meta, &[])?);
            }
        }
        attrs.push(attr(ns, d.intern(label, id), d.intern(new, 0)));
    }
    attrs.sort_by_key(|a| {
        d.ids
            .get(u32::from_le_bytes([a[4], a[5], a[6], a[7]]) as usize)
            .copied()
            .unwrap_or_default()
    });
    check(attrs.len() <= 65535, "too many attributes")?;
    c.truncate(36);
    patch(&mut c, 28, attrs.len() as u32);
    c.extend(attrs.concat());
    d.nodes[app] = finish(c)?;
    d.nodes.splice(app + 1..app + 1, added);
    if !d
        .nodes
        .iter()
        .any(|c| matches!(word(c, 0), Ok(0x100)) && matches!(int(c,20),Ok(i) if i==ns))
    {
        let prefix = d.intern("android", 0);
        d.nodes.insert(0, node(0x100, prefix, ns, &[])?);
        d.nodes.push(node(0x101, prefix, ns, &[])?);
    }
    let mut out = b[..8].to_vec();
    out.extend(encode(&d.strings)?);
    put(&mut out, 0x80180);
    put(&mut out, size(8 + d.ids.len() * 4)?);
    for id in d.ids {
        put(&mut out, id);
    }
    out.extend(d.nodes.concat());
    let out = finish(out)?;
    parse(&out)?;
    Ok(out)
}
