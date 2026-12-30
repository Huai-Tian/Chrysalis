mod dex2c;
mod dex_vmp;
mod jni;
mod method_extract;
mod native;

use crate::{
    Error, Result, check,
    dex::{
        annotations,
        disasm::decode,
        parser::{ABSTRACT, Dex, EncodedMethod, NATIVE},
        writer::{self, Change, Changes},
    },
};
use clap::ValueEnum;
use serde::Serialize;

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    Dex2c,
    DexVmp,
    Hybrid,
    MethodExtract,
}

#[derive(Clone, Default)]
pub struct NativeOptions {
    pub split_units: Option<usize>,
    pub obfuscate_native: bool,
    pub dex2c_filters: Vec<String>,
    pub vmp_filters: Vec<String>,
    pub encrypt_strings: bool,
    pub verify_integrity: bool,
}

#[derive(Default)]
pub struct Artifacts {
    pub native_key: Option<zeroize::Zeroizing<[u8; 32]>>,
    pub source: Option<String>,
    pub units: Vec<String>,
    pub seed: Option<u64>,
    pub container: Option<Vec<u8>>,
    pub encrypt_strings: bool,
    pub encrypted_strings: usize,
    pub verify_integrity: bool,
}

pub struct Transformation {
    pub change: Change,
    pub backend: &'static str,
    pub selected_by: &'static str,
}

pub trait ProtectionProfile {
    fn name(&self) -> &'static str;
    fn transform(
        &mut self,
        dex_id: u32,
        d: &Dex<'_>,
        method: &EncodedMethod,
    ) -> Result<Transformation>;
    fn finish(self: Box<Self>) -> Result<Artifacts>;
}

struct Compiler {
    program: jni::Program,
    profile: Profile,
    options: NativeOptions,
    seed: Option<u64>,
}
fn longest(filters: &[String], signature: &str) -> usize {
    filters
        .iter()
        .filter(|s| signature.starts_with(s.as_str()))
        .map(String::len)
        .max()
        .unwrap_or_default()
}

fn normalize(s: &str) -> Result<String> {
    let s = s.trim().replace('.', "/");
    check(!s.is_empty(), "empty backend filter")?;
    let (class, method) = s
        .split_once("->")
        .map_or((s.as_str(), None), |(c, m)| (c, Some(m)));
    check(!class.is_empty(), "empty class filter")?;
    let owner = if class.starts_with('L') {
        class.to_owned()
    } else {
        format!("L{class}")
    };
    if let Some(method) = method {
        check(!method.is_empty(), "empty method filter")?;
        Ok(format!("{};->{method}", owner.trim_end_matches(';')))
    } else {
        Ok(owner)
    }
}
impl Compiler {
    fn route(&self, d: &Dex<'_>, m: &EncodedMethod) -> Result<(bool, &'static str)> {
        if self.profile != Profile::Hybrid {
            return Ok((self.profile == Profile::DexVmp, "profile"));
        }
        let has = |name| m.annotations.iter().any(|s| s == name);
        match (has(annotations::NATIVE), has(annotations::VMP)) {
            (true, true) => return Err(Error::Invalid("conflicting Chrysalis annotations")),
            (true, false) => return Ok((false, "annotation")),
            (false, true) => return Ok((true, "annotation")),
            _ => {}
        }
        let id = &d.methods[m.idx];
        let signature = format!(
            "{}->{}{}",
            id.class,
            id.name,
            d.protos[id.proto].descriptor()
        );
        let direct = longest(&self.options.dex2c_filters, &signature);
        let vm = longest(&self.options.vmp_filters, &signature);
        check(direct > 0 || vm > 0, "no hybrid selector")?;
        check(direct != vm, "conflicting backend filters")?;
        Ok((vm > direct, "filter"))
    }
}

impl ProtectionProfile for Compiler {
    fn name(&self) -> &'static str {
        match self.profile {
            Profile::DexVmp => "dex-vmp",
            Profile::Hybrid => "hybrid",
            _ => "dex2c",
        }
    }
    fn transform(&mut self, _: u32, d: &Dex<'_>, m: &EncodedMethod) -> Result<Transformation> {
        let (vm, selected_by) = self.route(d, m)?;
        let code = d
            .codes
            .get(&m.code_off)
            .ok_or(Error::Invalid("no code item"))?;
        let ir = decode(d, code, &d.protos[d.methods[m.idx].proto])?;
        self.program.add(d, m, ir, vm)?;
        Ok(Transformation {
            change: Change::Native,
            backend: if vm { "dex-vmp" } else { "dex2c" },
            selected_by,
        })
    }
    fn finish(self: Box<Self>) -> Result<Artifacts> {
        let ranges = self.program.ranges(self.options.split_units);
        let cvm = if self.program.vm_count > 0 {
            Some(dex_vmp::Cvm::build(
                &self.program,
                self.seed,
                ranges.len() > 1,
            )?)
        } else {
            None
        };
        let (main, units) = self.program.render(cvm, ranges);
        Ok(Artifacts {
            source: Some(main),
            units,
            seed: self.seed,
            native_key: self.program.key,
            container: None,
            encrypt_strings: self.options.encrypt_strings,
            encrypted_strings: self.program.encrypted_strings,
            verify_integrity: self.options.verify_integrity,
        })
    }
}
pub fn create(
    profile: Profile,
    seed: Option<u64>,
    key: Option<[u8; 32]>,
) -> Result<Box<dyn ProtectionProfile>> {
    create_with_options(profile, seed, key, NativeOptions::default())
}
pub fn create_with_options(
    profile: Profile,
    seed: Option<u64>,
    key: Option<[u8; 32]>,
    mut options: NativeOptions,
) -> Result<Box<dyn ProtectionProfile>> {
    check(
        seed.is_none() || profile != Profile::MethodExtract,
        "--seed requires a native profile",
    )?;
    check(
        options
            .split_units
            .is_none_or(|n| profile != Profile::MethodExtract && (1..=jni::MAX_UNITS).contains(&n)),
        "--split-units requires a native profile and a count from 1 to 1024",
    )?;
    check(
        profile == Profile::Hybrid
            || (options.vmp_filters.is_empty() && options.dex2c_filters.is_empty()),
        "backend filters require hybrid",
    )?;
    for selector in options
        .dex2c_filters
        .iter_mut()
        .chain(&mut options.vmp_filters)
    {
        *selector = normalize(selector)?;
    }
    if profile == Profile::MethodExtract {
        check(
            !options.encrypt_strings && !options.verify_integrity && !options.obfuscate_native,
            "string, native obfuscation and integrity options require a native profile",
        )?;
        Ok(Box::new(method_extract::Extract {
            bodies: vec![],
            key: key.ok_or(Error::Invalid("missing CHRY key"))?,
        }))
    } else {
        check(key.is_none(), "--key-hex requires method-extract")?;
        Ok(Box::new(Compiler {
            program: jni::Program::new(options.encrypt_strings, options.obfuscate_native, seed),
            profile,
            options,
            seed,
        }))
    }
}

#[derive(Serialize, Debug)]
pub struct Coverage {
    // Shared across all DEX files in this pack. Charge every reference even
    // when several R8 methods reuse the same code_item or prototype.
    #[serde(skip)]
    remaining: usize,
    pub obfuscate_native: bool,
    pub format: &'static str,
    pub profile: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resources: Option<crate::apk::resources::Changes>,
    pub selected: usize,
    pub skipped: usize,
    pub by_backend: std::collections::BTreeMap<&'static str, usize>,
    pub native_abis: Vec<String>,
    pub native_units: usize,
    pub dex_signature_check: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub native_warnings: Vec<String>,
    pub encrypted_assets: Vec<String>,
    pub encrypt_strings: bool,
    pub encrypted_strings: usize,
    pub verify_integrity: bool,
    pub methods: Vec<Outcome>,
}
#[derive(Serialize, Debug)]
pub struct Outcome {
    pub dex: String,
    pub method_id: usize,
    pub signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_by: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
}
impl Coverage {
    pub fn new(profile: &'static str) -> Self {
        Self {
            remaining: 512 * 1024 * 1024,
            profile,
            format: "apk",
            obfuscate_native: false,
            resources: None,
            selected: 0,
            skipped: 0,
            native_abis: vec![],
            native_units: 0,
            dex_signature_check: false,
            native_warnings: vec![],
            encrypted_assets: vec![],
            by_backend: if profile == "hybrid" {
                std::collections::BTreeMap::from([("dex2c", 0), ("dex-vmp", 0)])
            } else {
                std::collections::BTreeMap::from([(profile, 0)])
            },
            encrypt_strings: false,
            encrypted_strings: 0,
            verify_integrity: false,
            methods: vec![],
        }
    }
    fn account_method(&mut self, file: &str, signature: &str, bytes: usize) -> Result<()> {
        let report = size_of::<Outcome>() + file.len() + signature.len();
        self.remaining = self
            .remaining
            .checked_sub(report)
            .and_then(|n| n.checked_sub(bytes))
            .ok_or(Error::Invalid("method expansion limit exceeded"))?;
        Ok(())
    }

    pub fn process(
        &mut self,
        p: &mut dyn ProtectionProfile,
        index: u32,
        name: &str,
        b: &[u8],
        filter: Option<&str>,
    ) -> Result<Vec<u8>> {
        let d = Dex::parse(b)?;
        let mut changes = Changes::new();
        let prefix = filter.map(|s| s.replace('.', "/"));
        for class in &d.classes {
            for m in &class.methods {
                let id = &d.methods[m.idx];
                let signature = format!(
                    "{}->{}{}",
                    id.class,
                    id.name,
                    d.protos[id.proto].descriptor()
                );
                let size = d.codes.get(&m.code_off).map_or(0, |c| c.range.len());
                self.account_method(name, &signature, size)?;
                let skip = if matches!(
                    id.class.as_str(),
                    "Lorg/chrysalis/assets/ChrysalisAssets;"
                        | "Lorg/chrysalis/assets/ChrysalisAssets$Source;"
                ) {
                    Some("Chrysalis asset reader")
                } else if m.annotations.iter().any(|s| s == annotations::SKIP) {
                    Some("@ChrysalisSkip")
                } else if prefix.as_ref().is_some_and(|s| {
                    !id.class.starts_with(s)
                        && !id
                            .class
                            .strip_prefix('L')
                            .is_some_and(|name| name.starts_with(s))
                }) {
                    Some("class filter")
                } else if matches!(id.name.as_str(), "<init>" | "<clinit>")
                    || m.flags & 0x10000 != 0
                {
                    Some("initializer")
                } else if m.flags & NATIVE != 0 {
                    Some("already native")
                } else if m.flags & ABSTRACT != 0 {
                    Some("abstract")
                } else {
                    None
                };
                let mut backend = None;
                let mut selected_by = None;
                let skip_reason = if let Some(why) = skip {
                    Some(why.to_owned())
                } else {
                    match p.transform(index, &d, m) {
                        Ok(action) => {
                            changes.insert(m.idx, action.change);
                            backend = Some(action.backend);
                            selected_by = Some(action.selected_by);
                            *self.by_backend.entry(action.backend).or_default() += 1;
                            None
                        }
                        Err(Error::Invalid(reason)) => Some(reason.to_owned()),
                        Err(e @ Error::Opcode { .. }) => Some(e.to_string()),
                        Err(e) => return Err(e),
                    }
                };
                if skip_reason.is_some() {
                    self.skipped += 1;
                } else {
                    self.selected += 1;
                }
                self.methods.push(Outcome {
                    dex: name.to_owned(),
                    method_id: m.idx,
                    signature,
                    backend,
                    selected_by,
                    skip_reason,
                });
            }
        }
        writer::rewrite(&d, &changes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_method_references_share_one_expansion_limit() -> Result<()> {
        let mut report = Coverage::new("method-extract");
        let signature = "Lexample/T;->run()V";
        let body = 256 * 1024 * 1024;
        report.account_method("classes.dex", signature, body)?;
        assert!(
            report
                .account_method("classes2.dex", signature, body)
                .is_err()
        );
        assert!(
            report
                .account_method("classes2.dex", signature, usize::MAX)
                .is_err()
        );
        Ok(())
    }
}
