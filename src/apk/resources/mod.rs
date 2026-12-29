//! Android APK resource validation and conservative, index-preserving renaming.
mod pool;
mod table;
use super::{axml, zip::Archive};
use crate::{
    Error, Result, check,
    crypto::assets,
    dex::parser::Dex,
    engine::{MANIFEST, dex_number},
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use table::{Package, Resource, Table};

const ARSC: &str = "resources.arsc";

/// Binary XML and resource tables use the same ResStringPool format.
pub(super) fn manifest_pool(data: &[u8]) -> Result<Vec<String>> {
    pool::Pool::manifest(&table::Chunk::read(data, 0)?)
}

#[derive(Debug, Serialize)]
pub struct Info {
    pub packages: usize,
    pub entries: usize,
    pub files: usize,
    pub short_paths: usize,
    pub stored: bool,
    pub aligned: bool,
}
#[derive(Debug, Serialize, Default)]
pub struct Changes {
    pub renamed_keys: usize,
    pub renamed_files: usize,
    pub kept_keys: usize,
}

fn paths(table: &Table, files: &Archive) -> Result<BTreeMap<String, BTreeSet<usize>>> {
    let mut paths = BTreeMap::<String, BTreeSet<usize>>::new();
    for item in table.packages.iter().flat_map(|p| p.entries.values()) {
        for &index in &item.paths {
            let path = table.global.get(index)?;
            check(
                files.contains_key(path),
                "resources.arsc references a missing ZIP file",
            )?;
            paths.entry(path.to_owned()).or_default().insert(index);
        }
    }
    Ok(paths)
}
pub(crate) fn inspect(files: &Archive) -> Result<Option<Info>> {
    let Some(entry) = files.get(ARSC) else {
        return Ok(None);
    };
    let table = Table::parse(&entry.data)?;
    let files = paths(&table, files)?;
    Ok(Some(Info {
        packages: table.packages.len(),
        entries: table.packages.iter().map(|p| p.entries.len()).sum(),
        files: files.len(),
        short_paths: files.keys().filter(|name| name.starts_with("r/")).count(),
        stored: entry.stored,
        aligned: entry.offset.is_multiple_of(4),
    }))
}

// Conservatively scan even methods the compiler cannot lift. A code unit that
// resembles a const-string operand can only cause an extra keep, never a rename.
fn dex_literals(files: &Archive) -> Result<BTreeSet<String>> {
    let mut result = BTreeSet::new();
    for (_, entry) in files.iter().filter(|(name, _)| dex_number(name).is_some()) {
        for d in Dex::parse_all(&entry.data)? {
            let mut refs = BTreeSet::new();
            for code in d.codes.values() {
                for (i, pair) in code.words.windows(2).enumerate() {
                    match pair[0] as u8 {
                        0x1a => {
                            refs.insert(pair[1] as usize);
                        }
                        0x1b => {
                            if let Some(high) = code.words.get(i + 2) {
                                refs.insert(pair[1] as usize | ((*high as usize) << 16));
                            }
                        }
                        _ => {}
                    }
                }
            }
            for index in refs {
                if let Some(s) = d.strings.get(index) {
                    result.insert(s.trim_start_matches('@').to_owned());
                }
            }
        }
    }
    Ok(result)
}

struct Rules<'a> {
    keep: &'a [String],
    ids: BTreeSet<u32>,
    strings: BTreeSet<String>,
}
impl Rules<'_> {
    fn matches(&self, term: &str) -> bool {
        self.keep.iter().any(|s| {
            if s.contains(['*', '?']) || s.ends_with('/') {
                assets::matches(s, term)
            } else {
                s == term
            }
        })
    }
    fn reason(
        &self,
        table: &Table,
        p: &Package,
        id: u32,
        entry: &Resource,
    ) -> Result<Option<&'static str>> {
        let kind = p.types.get(entry.kind)?;
        let key = p.keys.get(entry.key)?;
        let name = format!("{kind}/{key}");
        let full = format!("{}:{name}", p.name);
        for term in [key, &name, &full] {
            if self.matches(term) {
                return Ok(Some("keep-res"));
            }
            if self.strings.contains(term) {
                return Ok(Some("dex-literal"));
            }
        }
        for &idx in &entry.paths {
            let path = table.global.get(idx)?;
            if self.matches(path) {
                return Ok(Some("keep-res"));
            }
            if self.strings.contains(path) {
                return Ok(Some("dex-literal"));
            }
        }
        Ok(if p.protected || entry.public {
            Some("public-or-external")
        } else if self.ids.contains(&id) {
            Some("manifest")
        } else if matches!(
            kind,
            "attr"
                | "id"
                | "mipmap"
                | "style"
                | "styleable"
                | "raw"
                | "xml"
                | "font"
                | "navigation"
        ) || matches!(
            key,
            "app_name"
                | "ic_launcher"
                | "ic_launcher_round"
                | "androidx_startup"
                | "default_web_client_id"
                | "gcm_defaultSenderId"
        ) || ["google_", "firebase_", "com_crashlytics_"]
            .iter()
            .any(|prefix| key.starts_with(prefix))
        {
            Some("sensitive")
        } else if p.keys.locked(entry.key) || key.is_empty() {
            Some("shared-or-styled")
        } else {
            None
        })
    }
}

#[derive(Default)]
struct Names(usize);
impl Names {
    fn next(&mut self) -> String {
        let mut n = self.0;
        self.0 += 1;
        let mut s = String::new();
        loop {
            s.insert(0, (b'a' + (n % 26) as u8) as char);
            if n < 26 {
                return s;
            }
            n = n / 26 - 1;
        }
    }
}
fn suffix(path: &str) -> &str {
    let file = path.rsplit('/').next().unwrap_or_default();
    if file.ends_with(".9.png") {
        ".9.png"
    } else {
        file.rfind('.').map_or("", |i| &file[i..])
    }
}

struct Rewrite {
    bytes: Vec<u8>,
    report: String,
    changes: Changes,
    keep_paths: BTreeMap<String, &'static str>,
}
impl Rewrite {
    fn record(&mut self, line: String) -> Result<()> {
        check(
            self.report.len() + line.len() <= 64 * 1024 * 1024,
            "resource mapping too large",
        )?;
        self.report.push_str(&line);
        Ok(())
    }

    fn package(&mut self, table: &Table, p: &Package, rules: &Rules<'_>) -> Result<()> {
        let mut reasons = BTreeMap::new();
        for (&id, e) in &p.entries {
            if let Some(reason) = rules.reason(table, p, id, e)? {
                reasons.entry(e.key).or_insert(reason);
            }
        }
        // Keys shared by several types remain shared. Any keep applies to all uses.
        let mut names = Names::default();
        let reserved = p.keys.names().collect::<BTreeSet<_>>();
        let mut renamed = BTreeMap::<usize, String>::new();
        for e in p.entries.values() {
            if reasons.contains_key(&e.key) || renamed.contains_key(&e.key) {
                continue;
            }
            let candidate = loop {
                let s = names.next();
                if !reserved.contains(s.as_str()) {
                    break s;
                }
            };
            if p.keys.fits(e.key, &candidate) {
                p.keys.write(&mut self.bytes, e.key, &candidate)?;
                renamed.insert(e.key, candidate);
            } else {
                reasons.insert(e.key, "short-key");
            }
        }
        for (&id, e) in &p.entries {
            let key = p.keys.get(e.key)?;
            let kind = p.types.get(e.kind)?;
            let full = format!("{}:{kind}", p.name);
            if let Some(reason) = reasons.get(&e.key) {
                self.record(format!("KEEP {id:#010x} {full}/{key} [{reason}]\n"))?;
                for &index in &e.paths {
                    self.keep_paths
                        .insert(table.global.get(index)?.to_owned(), reason);
                }
                self.changes.kept_keys += 1;
            } else {
                self.record(format!(
                    "KEY  {id:#010x} {full}/{key} -> {full}/{}\n",
                    renamed[&e.key]
                ))?;
                self.changes.renamed_keys += 1;
            }
        }
        Ok(())
    }
}
pub(crate) fn rewrite(files: &mut Archive, keep: &[String]) -> Result<(String, Changes)> {
    for pattern in keep {
        check(
            !pattern.is_empty()
                && !pattern.starts_with('/')
                && !pattern.contains('\\')
                && !pattern.contains(char::is_control)
                && !pattern.contains("//")
                && !pattern.split('/').any(|c| matches!(c, "." | "..")),
            "invalid --keep-res selector",
        )?;
    }
    let input = files.get(ARSC).ok_or(Error::Invalid(
        "--obfuscate-resources requires resources.arsc",
    ))?;
    let table = Table::parse(&input.data)?;
    let paths = paths(&table, files)?;
    let rules = Rules {
        keep,
        ids: axml::resource_references(&files[MANIFEST].data)?,
        strings: dex_literals(files)?,
    };
    let mut edit = Rewrite {
        bytes: input.data.clone(),
        report: "# Chrysalis APK resource mapping v1\n".into(),
        changes: Changes::default(),
        keep_paths: BTreeMap::new(),
    };
    for p in &table.packages {
        edit.package(&table, p, &rules)?;
    }
    let mut names = Names::default();
    let mut moves = vec![];
    for (old, indices) in paths {
        let mut reason = edit.keep_paths.get(&old).copied();
        if !old.starts_with("res/") {
            reason = Some("external-path")
        }
        if indices
            .iter()
            .any(|i| table.literals.contains(i) || table.global.locked(*i))
        {
            reason = Some("shared-or-styled");
        }
        if reason.is_none() {
            let new = loop {
                let candidate = format!("r/{}{}", names.next(), suffix(&old));
                if !files.contains_key(&candidate) {
                    break candidate;
                }
            };
            if indices.iter().all(|&i| table.global.fits(i, &new)) {
                for i in indices {
                    table.global.write(&mut edit.bytes, i, &new)?;
                }
                edit.record(format!("FILE {old} -> {new}\n"))?;
                moves.push((old, new));
                continue;
            }
            reason = Some("short-path");
        }
        if let Some(reason) = reason {
            edit.record(format!("KEEP {old} [{reason}]\n"))?;
        }
    }
    edit.changes.renamed_files = moves.len();
    files
        .get_mut(ARSC)
        .ok_or(Error::Invalid("missing resources.arsc"))?
        .data = edit.bytes;
    for (old, new) in moves {
        let entry = files
            .remove(&old)
            .ok_or(Error::Invalid("missing resource file"))?;
        check(
            files.insert(new, entry).is_none(),
            "resource path collision",
        )?;
    }
    // Re-read the exact rewritten bytes and ZIP names before signing.
    inspect(files)?;
    Ok((edit.report, edit.changes))
}
