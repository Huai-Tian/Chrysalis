//! Keep each asset at its original APK path. Bind the UTF-8 path as GCM AAD.
use super::BuildRandom;
use crate::{
    Error, Result,
    apk::zip::{Archive, Entry},
    check,
};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use serde::de::{Deserializer, Error as _, SeqAccess, Visitor};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use zeroize::{Zeroize, Zeroizing};

pub const INDEX: &str = "assets/chrysalis/assets.v1";
const INDEX_LIMIT: usize = 16 * 1024 * 1024;
const MAGIC: &[u8; 8] = b"CHRA\x01\0\0\0";
pub type Key = Zeroizing<[u8; 32]>;

// Each star consumes any number of items. Retry at the last star, without recursion.
fn glob<T: PartialEq>(pattern: &[T], name: &[T], star: T, eq: impl Fn(&T, &T) -> bool) -> bool {
    let (mut i, mut j, mut retry) = (0, 0, None);
    while j < name.len() {
        if pattern.get(i) == Some(&star) {
            i += 1;
            retry = Some((i, j));
        } else if pattern.get(i).is_some_and(|v| eq(v, &name[j])) {
            i += 1;
            j += 1;
        } else if let Some((next, used)) = retry {
            i = next;
            j = used + 1;
            retry = Some((i, j));
        } else {
            return false;
        }
    }
    pattern[i..].iter().all(|v| *v == star)
}

pub(crate) fn matches(pattern: &str, path: &str) -> bool {
    if !pattern.contains(['*', '?']) {
        return path.starts_with(pattern);
    }
    glob(
        &pattern.split('/').collect::<Vec<_>>(),
        &path.split('/').collect::<Vec<_>>(),
        "**",
        |p, n| {
            glob(
                &p.chars().collect::<Vec<_>>(),
                &n.chars().collect::<Vec<_>>(),
                '*',
                |a, b| *a == '?' || a == b,
            )
        },
    )
}

fn eligible(path: &str) -> bool {
    path.starts_with("assets/")
        && !path.ends_with('/')
        && !path.contains("//")
        && !matches!(
            path,
            INDEX | super::container::PATH | crate::apk::integrity::PATH
        )
}

pub fn select(files: &Archive, patterns: &[String]) -> Result<Vec<String>> {
    let mut selected = BTreeSet::new();
    for pattern in patterns {
        let p = pattern.strip_prefix("assets/").unwrap_or(pattern);
        if pattern.is_empty()
            || p.starts_with('/')
            || p.contains(['\\', ':', '\0'])
            || p.contains("//")
            || p.split('/').any(|s| matches!(s, "." | ".."))
        {
            return Err(Error::Asset(format!("unsafe asset selector {pattern:?}")));
        }
        let mut found = false;
        for name in files.keys().filter(|s| eligible(s)) {
            if matches(p, &name["assets/".len()..]) {
                selected.insert(name.clone());
                found = true;
            }
        }
        if !found {
            return Err(Error::Asset(format!("no asset matches {pattern:?}")));
        }
    }
    Ok(selected.into_iter().collect())
}

fn aad(path: &str) -> Vec<u8> {
    [MAGIC.as_slice(), path.as_bytes()].concat()
}

pub fn seal(files: &mut Archive, names: &[String], random: &BuildRandom) -> Result<Key> {
    // Bound the allocation before serializing. ZIP names cannot contain controls
    // or backslashes, so only a literal quote needs JSON escaping.
    let mut remaining = INDEX_LIMIT - 1;
    let mut manifest = Sha256::new();
    for path in names {
        crate::apk::zip::valid(path)?;
        let encoded = path.len() + 3 + path.matches('"').count();
        remaining = remaining
            .checked_sub(encoded)
            .ok_or(Error::Invalid("asset index too large"))?;
        // Bind every path and byte before drawing the first nonce. Adding,
        // moving or changing any asset changes the entire seeded key space.
        let entry = files.get(path).ok_or(Error::Invalid("missing asset"))?;
        manifest.update((path.len() as u64).to_le_bytes());
        manifest.update(path.as_bytes());
        manifest.update(Sha256::digest(&entry.data));
    }
    let context = manifest.finalize();
    let mut key = Zeroizing::new([0; 32]);
    random.fill(b"asset-key", &context, &mut *key);
    let cipher = Aes256Gcm::new((&*key).into());
    let mut nonce = [0u8; 12];
    random.fill(b"asset-nonce", &context, &mut nonce[..8]);
    for (i, path) in names.iter().enumerate() {
        let file = files.get_mut(path).ok_or(Error::Invalid("missing asset"))?;
        // ZIP32 has fewer than 65535 entries. Each path gets a unique counter.
        nonce[8..].copy_from_slice(&(i as u32).to_be_bytes());
        let encrypted = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &file.data,
                    aad: &aad(path),
                },
            )
            .map_err(|_| Error::Asset(format!("encryption failed for {path}")))?;
        file.data.zeroize();
        *file = Entry::new([MAGIC.as_slice(), &nonce, &encrypted].concat());
    }
    files.insert(INDEX.into(), Entry::new(serde_json::to_vec(names)?));
    Ok(key)
}

// Reject the first unknown or repeated entry. Deserializing to an unchecked
// Vec<String> first would let a tiny array element consume a whole String slot.
struct AssetIndex<'a>(&'a Archive);

impl<'de> Visitor<'de> for AssetIndex<'_> {
    type Value = Vec<String>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a sorted list of distinct asset paths")
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut paths = Vec::new();
        while let Some(path) = seq.next_element::<String>()? {
            if !eligible(&path)
                || !self.0.contains_key(&path)
                || paths.last().is_some_and(|prev| prev >= &path)
            {
                return Err(A::Error::custom("invalid encrypted asset index"));
            }
            paths.push(path);
        }
        Ok(paths)
    }
}

pub fn index(files: &Archive) -> Result<Vec<String>> {
    let Some(entry) = files.get(INDEX) else {
        return Ok(vec![]);
    };
    check(entry.data.len() <= INDEX_LIMIT, "asset index too large")?;
    let mut reader = serde_json::Deserializer::from_slice(&entry.data);
    let paths = reader.deserialize_seq(AssetIndex(files))?;
    reader.end()?;
    check(!paths.is_empty(), "empty encrypted asset index")?;
    Ok(paths)
}

pub fn verify(files: &Archive, key: Option<Key>) -> Result<()> {
    let names = index(files)?;
    check(
        names.is_empty() == key.is_none(),
        "asset index and native key disagree",
    )?;
    let Some(key) = key else { return Ok(()) };
    let cipher = Aes256Gcm::new((&*key).into());
    let mut seen = BTreeSet::new();
    for path in &names {
        let bytes = &files[path].data;
        if bytes.len() < 36 || !bytes.starts_with(MAGIC) || !seen.insert(&bytes[8..20]) {
            return Err(Error::Asset(format!(
                "bad header or duplicate nonce in {path}"
            )));
        }
        let mut plaintext = cipher
            .decrypt(
                Nonce::from_slice(&bytes[8..20]),
                Payload {
                    msg: &bytes[20..],
                    aad: &aad(path),
                },
            )
            .map_err(|_| Error::Asset(format!("authentication failed for {path}")))?;
        plaintext.zeroize();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deterministic_key_and_nonce_bind_every_plaintext_and_path() -> Result<()> {
        let encrypt = |seed, other: &str, byte| -> Result<(Key, Vec<u8>)> {
            let mut files = Archive::from([
                ("assets/a".into(), Entry::new(vec![1, 2])),
                (other.into(), Entry::new(vec![byte])),
            ]);
            let names = files.keys().cloned().collect::<Vec<_>>();
            // Keep the outer plan constant to exercise the asset context itself.
            let key = seal(
                &mut files,
                &names,
                &BuildRandom::new(Some(seed), b"fixed-plan"),
            )?;
            verify(&files, Some(key.clone()))?;
            Ok((key, files["assets/a"].data.clone()))
        };
        let (key, data) = encrypt(0, "assets/b", 0)?;
        let (again, same) = encrypt(0, "assets/b", 0)?;
        assert!(key == again && data == same);
        for (other, changed) in [
            encrypt(u64::MAX, "assets/b", 0)?,
            encrypt(0, "assets/c", 0)?,
            encrypt(0, "assets/b", 1)?,
        ] {
            assert!(key != other);
            assert_ne!(data[8..20], changed[8..20]);
        }
        Ok(())
    }

    #[test]
    fn reject_invalid_index_before_reading_the_tail() -> Result<()> {
        let mut files = Archive::from([("assets/a".into(), Entry::new(vec![]))]);
        for invalid in [
            r#"[]"#,
            r#"["assets/a"] {}"#,
            r#"["assets/a","assets/a"]"#,
            r#"["assets/b"]"#,
        ] {
            files.insert(INDEX.into(), Entry::new(invalid.as_bytes().to_vec()));
            assert!(index(&files).is_err());
        }
        files.insert(
            INDEX.into(),
            Entry::new(br#"["assets/a","assets/a","#.to_vec()),
        );
        assert!(
            index(&files).is_err_and(|e| e.to_string().contains("invalid encrypted asset index"))
        );
        files.insert(INDEX.into(), Entry::new(vec![b' '; INDEX_LIMIT + 1]));
        assert!(matches!(
            index(&files),
            Err(Error::Invalid("asset index too large"))
        ));
        Ok(())
    }

    #[test]
    fn glob_is_scoped_and_authentication_binds_path_and_every_byte() -> Result<()> {
        let mut files = Archive::new();
        for name in [
            "assets/a/茧.bin",
            "assets/a/b/c/x.bin",
            "assets/a/yz.bin",
            "assets/a/note",
            "res/a/x.bin",
        ] {
            files.insert(name.into(), Entry::new(vec![0, 1, 2, 255]));
        }
        let names = select(&files, &["assets/a/**/?.bin".into(), "a/b/".into()])?;
        assert_eq!(names, ["assets/a/b/c/x.bin", "assets/a/茧.bin"]);
        assert_eq!(select(&files, &["a/*.bin".into()])?.len(), 2);
        for bad in ["", "/a", "../res", "assets/../a", "a\\b", "assets/no-match"] {
            assert!(select(&files, &[bad.into()]).is_err());
        }
        let key = seal(&mut files, &names, &BuildRandom::new(None, &[]))?;
        verify(&files, Some(key.clone()))?;
        assert!(verify(&files, None).is_err());
        let path = &names[0];
        let other = &names[1];
        let left = files[path].data.clone();
        for offset in 0..left.len() {
            let mut changed = left.clone();
            changed[offset] ^= 1;
            files.insert(path.clone(), Entry::new(changed));
            assert!(verify(&files, Some(key.clone())).is_err());
        }
        files.insert(path.clone(), Entry::new(files[other].data.clone()));
        files.insert(other.clone(), Entry::new(left));
        assert!(verify(&files, Some(key)).is_err());
        Ok(())
    }
}
