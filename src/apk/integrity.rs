//! A single normalized unsigned ZIP digest covers every library and masked asset key.
//! All ABIs store the same position table and masked pins, including for unselected ABIs.
use super::{elf, sign_v2, zip};
use crate::crypto::BuildRandom;
use crate::{Error, Result, bytes::*, check, crypto::assets, engine::LIB, profiles::Coverage};
use sha2::{Digest, Sha256};
use std::ops::Range;
use zeroize::Zeroizing;

pub(crate) const PATH: &str = "assets/chrysalis/integrity.v1";
const BOUND: &[u8; 16] = b"CHRY-INTEGRITY06";
const MAGIC: &[u8; 16] = b"CHRY-INTEGRITY04";
// A bundle becomes a new set of APKs at delivery. Never put an APK pin or an
// APK integrity descriptor into an AAB. Only its path-bound asset key travels.
const BUNDLE: &[u8; 16] = b"CHRY-AAB-ASSET05";
const BUNDLE_SIZE: usize = HEADER + 64;
const LEGACY: &[u8; 16] = b"CHRY-INTEGRITY03";
const HEADER: usize = 48;
const POSITIONS: usize = 12 * elf::ABIS.len();
const RECORD: usize = POSITIONS + 128;
const TOTAL: usize = HEADER + RECORD + 64;
const LEGACY_RECORD: usize = 12 + 128;

pub fn plan(input: &[u8], coverage: &Coverage, bundle: bool) -> Result<[u8; HEADER]> {
    let mut h = Sha256::new();
    h.update(env!("CARGO_PKG_VERSION"));
    h.update(Sha256::digest(input));
    h.update(serde_json::to_vec(coverage)?);
    let mut out = [0; HEADER];
    out[..16].copy_from_slice(if bundle {
        BUNDLE
    } else if coverage.obfuscate_native {
        BOUND
    } else {
        MAGIC
    });
    out[16..].copy_from_slice(&h.finalize());
    Ok(out)
}

/// The final package digest is only known after linking and ZIP layout. The
/// provisional root travels in the excluded record, then becomes a wrapped
/// value. A commitment *outside* that record covers all ABIs and the plan.
fn commitment(header: &[u8], root: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update([6, 2])
        .chain_update(header)
        .chain_update(root)
        .finalize()
        .into()
}
fn native_pad(header: &[u8], cert: &[u8], digest: &[u8], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(
        Sha256::new()
            .chain_update([6, 1])
            .chain_update(header)
            .chain_update(cert)
            .chain_update(digest)
            .chain_update(salt)
            .finalize()
            .into(),
    )
}
pub fn native_declaration(root: &[u8; 32], bound: bool, split: bool) -> String {
    let mut s = String::from("#define CHRYSALIS_OBFUSCATE 1\n#include <stdint.h>\n");
    let storage = if split { "" } else { "static " };
    if bound {
        s += &format!(
            "#define CHRYSALIS_BOUND_NATIVE 1\n{storage}volatile uint8_t chry_native_key[32];\n"
        );
    } else {
        let init = root.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
        s += &format!("{storage}const volatile uint8_t chry_native_key[32]={{{init}}};\n");
    }
    s
}

pub fn native_reference(bound: bool) -> String {
    let qualifier = if bound { "" } else { "const " };
    format!(
        "#define CHRYSALIS_OBFUSCATE 1\n#include <stdint.h>\nextern {qualifier}volatile uint8_t chry_native_key[32];\n"
    )
}

pub fn declaration(header: &[u8; HEADER], assets: bool, root: Option<&[u8; 32]>) -> String {
    let mut initial = header.to_vec();
    let total = if header.starts_with(BOUND) {
        if let Some(key) = root {
            initial.extend(key);
            initial.resize(TOTAL, 0);
            initial.extend(commitment(header, key));
        }
        TOTAL + 32
    } else {
        TOTAL
    };
    let init = initial
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let reader = if assets {
        "#define CHRYSALIS_ASSETS 1\n"
    } else {
        ""
    };
    if header.starts_with(BUNDLE) {
        return format!(
            "{reader}#define CHRYSALIS_BUNDLE 1\n#include <stdint.h>\nstatic const volatile uint8_t chry_anchor[{BUNDLE_SIZE}]={{{init}}};\n"
        );
    }
    format!(
        "{reader}#define CHRYSALIS_INTEGRITY 1\n#include <stdint.h>\nstatic const volatile uint8_t chry_anchor[{total}]={{{init}}};\n"
    )
}

pub fn has_anchor(so: &[u8]) -> bool {
    so.windows(MAGIC.len()).any(is_marker)
}

fn is_marker(bytes: &[u8]) -> bool {
    bytes == MAGIC || bytes == BOUND || bytes == LEGACY || bytes == BUNDLE
}

fn find(so: &[u8], header: &[u8], len: usize) -> Result<usize> {
    let mut matches = so
        .windows(MAGIC.len())
        .enumerate()
        .filter(|(_, s)| is_marker(s));
    let (p, _) = matches
        .next()
        .ok_or(Error::Invalid("missing integrity template in --so"))?;
    check(matches.next().is_none(), "duplicate integrity template")?;
    check(
        part(so, p, HEADER)? == header,
        "integrity template does not match input, options or coverage",
    )?;
    part(so, p, len)?;
    elf::validate(so, Some(p..p + len))?;
    Ok(p + HEADER)
}

struct Library {
    local: usize,
    record: usize,
    central: usize,
    data: Range<usize>,
}
struct Layout {
    libs: Vec<Library>,
    cd: usize,
    start: usize,
    end: usize,
    size: usize,
}
impl Layout {
    fn read(apk: &[u8], names: &[String], header: &[u8], signed: bool) -> Result<Self> {
        let legacy = header.starts_with(LEGACY);
        let (size, total) = if legacy {
            (LEGACY_RECORD, HEADER + LEGACY_RECORD)
        } else {
            (
                RECORD,
                if header.starts_with(BOUND) {
                    TOTAL + 32
                } else {
                    TOTAL
                },
            )
        };
        check(
            !names.is_empty() && names.len() <= (size - 128) / 12,
            "wrong number of integrity libraries",
        )?;
        let (cd, end) = zip::directory(apk)?;
        let start = if signed {
            let block = sign_v2::block(apk, cd)?;
            check(
                !block.other_pairs && cd - block.start <= 1_048_576,
                "integrity requires v2 or v2+v3 in a signing block up to 1 MiB",
            )?;
            block.start
        } else {
            cd
        };
        let mut libs = vec![];
        for name in names {
            let (local, central, data) = zip::stored_layout(apk, name)?;
            let record = data.start + find(&apk[data.clone()], header, total)?;
            check(
                local + 4 <= record
                    && record + size <= data.end
                    && data.end <= start
                    && cd <= central
                    && central + 4 <= end
                    && end + 22 == apk.len(),
                "invalid integrity offsets",
            )?;
            libs.push(Library {
                local,
                record,
                central,
                data,
            });
        }
        libs.sort_by_key(|lib| lib.local);
        check(
            libs.windows(2)
                .all(|w| w[0].data.end <= w[1].local && w[0].central + 4 <= w[1].central),
            "unexpected integrity library order",
        )?;
        Ok(Self {
            libs,
            cd,
            start,
            end,
            size,
        })
    }

    fn positions(&self) -> Result<Vec<u8>> {
        let mut out = vec![0; self.size - 128];
        for (row, lib) in out.as_chunks_mut::<12>().0.iter_mut().zip(&self.libs) {
            patch(row, 0, size(lib.local)?);
            patch(row, 4, size(lib.record)?);
            patch(row, 8, size(lib.central - self.cd + self.start)?);
        }
        Ok(out)
    }

    fn digest(&self, b: &[u8]) -> Result<[u8; 32]> {
        let mut h = Sha256::new();
        let mut p = 0;
        for lib in &self.libs {
            h.update(&b[p..lib.local]);
            h.update([0; 4]);
            h.update(&b[lib.local + 4..lib.record]);
            h.update(&[0; RECORD][..self.size]);
            p = lib.record + self.size;
        }
        h.update(&b[p..self.start]);
        p = self.cd;
        for lib in &self.libs {
            h.update(&b[p..lib.central]);
            h.update([0; 4]);
            p = lib.central + 4;
        }
        h.update(&b[p..self.end + 16]);
        h.update(size(self.start)?.to_le_bytes());
        h.update(&b[self.end + 20..]);
        Ok(h.finalize().into())
    }
}

fn mask(dst: &mut [u8], bytes: impl IntoIterator<Item = u8>, random: &BuildRandom, domain: &[u8]) {
    let (pad, masked) = dst.split_at_mut(dst.len() / 2);
    random.fill(domain, &[], pad);
    for ((v, m), plain) in masked.iter_mut().zip(pad).zip(bytes) {
        *v = plain ^ *m;
    }
}

pub fn bind_bundle(
    files: &mut zip::Archive,
    names: &[String],
    header: &[u8],
    key: assets::Key,
    random: &BuildRandom,
) -> Result<()> {
    let mut masked = [0; 64];
    mask(&mut masked, key.iter().copied(), random, b"aab-asset-mask");
    for name in names {
        let lib = &mut files
            .get_mut(name)
            .ok_or(Error::Invalid("missing AAB library"))?
            .data;
        let offset = find(lib, header, BUNDLE_SIZE)?;
        let slot = &mut lib[offset..offset + 64];
        check(
            slot.iter().all(|v| *v == 0),
            "library already bound to bundle assets",
        )?;
        slot.copy_from_slice(&masked);
    }
    Ok(())
}

pub fn verify_bundle(files: &zip::Archive, header: Option<&[u8]>) -> Result<Vec<String>> {
    check(!files.contains_key(PATH), "APK integrity descriptor in AAB")?;
    if let Some(h) = header {
        check(
            h.len() == HEADER && h.starts_with(BUNDLE),
            "invalid bundle asset descriptor",
        )?;
    }
    let mut shared = None;
    let mut abis = vec![];
    let suffix = format!("/{LIB}");
    for (name, entry) in files {
        if !name.starts_with("lib/") || !name.ends_with(&suffix) {
            continue;
        }
        let abi = elf::validate(&entry.data, None)?;
        check(
            name == &format!("lib/{abi}/{LIB}"),
            "misplaced bundle native library",
        )?;
        if let Some(h) = header {
            let offset = find(&entry.data, h, BUNDLE_SIZE)?;
            let slot = part(&entry.data, offset, 64)?;
            check(slot.iter().any(|v| *v != 0), "unbound bundle asset key")?;
            if let Some(first) = shared {
                check(slot == first, "inconsistent bundle asset keys across ABIs")?;
            } else {
                shared = Some(slot);
            }
        } else {
            check(
                !has_anchor(&entry.data),
                "unexpected native anchor in bundle",
            )?;
        }
        abis.push(abi.to_owned());
    }
    check(
        header.is_some() == shared.is_some(),
        "missing bundle asset reader",
    )?;
    let key = shared.map(|slot| {
        let mut plain = Zeroizing::new([0; 32]);
        for (i, v) in plain.iter_mut().enumerate() {
            *v = slot[i] ^ slot[32 + i];
        }
        plain
    });
    assets::verify(files, key)?;
    Ok(abis)
}

pub fn bind(
    zip: &mut [u8],
    names: &[String],
    header: &[u8; HEADER],
    cert: [u8; 32],
    key: Option<assets::Key>,
    random: &BuildRandom,
) -> Result<()> {
    check(
        header.starts_with(MAGIC) || header.starts_with(BOUND),
        "bad APK binding template",
    )?;
    let layout = Layout::read(zip, names, header, false)?;
    let mut payload = [0; TOTAL - HEADER];
    payload[..POSITIONS].copy_from_slice(&layout.positions()?);
    if let Some(key) = key {
        mask(
            &mut payload[RECORD..],
            key.iter().copied(),
            random,
            b"apk-asset-mask",
        );
    }
    let mut build_key = None;
    for lib in &layout.libs {
        let slot = &mut zip[lib.record..lib.record + payload.len()];
        if header.starts_with(BOUND) {
            check(
                slot[32..].iter().all(|v| *v == 0),
                "native template already bound to an APK",
            )?;
            let mut root = Zeroizing::new([0; 32]);
            root.copy_from_slice(&slot[..32]);
            if let Some(previous) = &build_key {
                check(previous == &root, "different native builds across ABIs")?;
            }
            build_key = Some(root);
        } else {
            check(
                slot.iter().all(|v| *v == 0),
                "library already bound to an APK",
            )?;
        }
        // The asset key and root commitment lie outside the circular digest slot.
        slot[RECORD..].copy_from_slice(&payload[RECORD..]);
        if let Some(root) = &build_key {
            check(
                part(zip, lib.record + payload.len(), 32)? == commitment(header, &root[..]),
                "native template key commitment mismatch",
            )?;
        }
    }
    let digest = layout.digest(zip)?;
    let pins = &mut payload[POSITIONS..RECORD];
    if let Some(root) = build_key {
        let (pad, masked) = pins.split_at_mut(64);
        random.fill(b"native-salt", &digest, &mut pad[32..]);
        let wrapping = native_pad(header, &cert, &digest, &pad[32..]);
        for i in 0..32 {
            pad[i] = root[i] ^ wrapping[i];
        }
        for ((v, m), plain) in masked
            .iter_mut()
            .zip(pad)
            .zip(cert.into_iter().chain(digest))
        {
            *v = plain ^ *m;
        }
    } else {
        mask(pins, cert.into_iter().chain(digest), random, b"apk-pins");
    }
    for lib in layout.libs {
        zip[lib.record..lib.record + RECORD].copy_from_slice(&payload[..RECORD]);
        let crc = crc32fast::hash(&zip[lib.data]);
        patch(zip, lib.local, crc);
        patch(zip, lib.central, crc);
    }
    Ok(())
}

pub fn verify(b: &[u8], files: &zip::Archive, cert: [u8; 32]) -> Result<Vec<String>> {
    let header = files.get(PATH).map(|e| e.data.as_slice());
    let suffix = format!("/{LIB}");
    // A universal APK has a new, independently verified signature and no
    // BUNDLE-METADATA. Recover the bundle-specific plan from one ELF, then
    // check every other ABI against that exact header and authenticate GCM.
    // Direct APK anchors can never take this branch instead of pin verification.
    if header.is_none() && files.contains_key(assets::INDEX) {
        let (_, first) = files
            .iter()
            .find(|(name, _)| name.starts_with("lib/") && name.ends_with(&suffix))
            .ok_or(Error::Invalid("missing asset reader library"))?;
        let start = first
            .data
            .windows(BUNDLE.len())
            .position(|s| s == BUNDLE)
            .ok_or(Error::Invalid(
                "missing integrity descriptor or bundle asset template",
            ))?;
        return verify_bundle(files, Some(part(&first.data, start, HEADER)?));
    }
    let mut names = vec![];
    let mut abis = vec![];
    for (name, entry) in files {
        if !name.starts_with("lib/") || !name.ends_with(&suffix) {
            continue;
        }
        let abi = elf::validate(&entry.data, None)?;
        check(
            entry.stored && name == &format!("lib/{abi}/{LIB}"),
            "misplaced native library",
        )?;
        check(
            header.is_some() == has_anchor(&entry.data),
            "missing integrity descriptor or library anchor",
        )?;
        names.push(name.clone());
        abis.push(abi.to_owned());
    }
    let Some(header) = header else {
        assets::verify(files, None)?;
        return Ok(vec![]);
    };
    check(
        header.len() == HEADER
            && (header.starts_with(MAGIC)
                || header.starts_with(BOUND)
                || header.starts_with(LEGACY)),
        "bad integrity descriptor",
    )?;
    let layout = Layout::read(b, &names, header, true)?;
    let positions = layout.positions()?;
    let digest = layout.digest(b)?;
    let mut shared = None;
    let mut key = None;
    for lib in &layout.libs {
        let len = if layout.size == RECORD {
            RECORD + 64
        } else {
            LEGACY_RECORD
        };
        let payload = part(b, lib.record, len)?;
        check(
            payload.starts_with(&positions),
            "integrity positions differ",
        )?;
        let masked = &payload[positions.len()..layout.size];
        let mut pins = [0; 64];
        for (i, v) in pins.iter_mut().enumerate() {
            *v = masked[i] ^ masked[64 + i];
        }
        check(pins[..32] == cert, "integrity signer mismatch")?;
        check(pins[32..] == digest, "integrity package mismatch")?;
        if header.starts_with(BOUND) {
            let mut root = native_pad(header, &cert, &digest, &masked[32..64]);
            for (v, pad) in root.iter_mut().zip(masked) {
                *v ^= *pad;
            }
            check(
                part(b, lib.record + len, 32)? == commitment(header, &root[..]),
                "native key binding mismatch",
            )?;
        }
        if let Some(first) = shared {
            check(
                payload == first,
                "inconsistent integrity records across ABIs",
            )?;
        } else {
            shared = Some(payload);
            let k = &payload[layout.size..];
            if k.iter().any(|b| *b != 0) {
                let mut plain = Zeroizing::new([0; 32]);
                for (i, v) in plain.iter_mut().enumerate() {
                    *v = k[i] ^ k[32 + i];
                }
                key = Some(plain);
            }
        }
    }
    assets::verify(files, key)?;
    Ok(abis)
}
