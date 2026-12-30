//! Reuse a private, local development signer only for seeded APKs without
//! an explicit identity. A small, frequently public seed is never an RSA key.
use super::{Identity, err};
use crate::{Error, Result, check};
use rand::rngs::OsRng;
use rsa::{
    RsaPrivateKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
    traits::PublicKeyParts,
};
use std::{
    env, fs,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, UNIX_EPOCH},
};
use x509_cert::time::{Time, Validity};
use zeroize::Zeroizing;

fn local_data() -> Result<PathBuf> {
    #[cfg(windows)]
    let root = env::var_os("LOCALAPPDATA").map(PathBuf::from);
    #[cfg(not(windows))]
    let root = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| env::home_dir().map(|home| home.join(".local/share")));
    root.filter(|dir| dir.is_absolute()).ok_or(Error::Invalid(
        "missing private data directory, supply --sign-key and --sign-cert",
    ))
}

fn read_key(path: &Path) -> Result<RsaPrivateKey> {
    let meta = fs::symlink_metadata(path)?;
    check(
        meta.is_file() && meta.len() <= 4096,
        "invalid development key file",
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        check(
            meta.permissions().mode() & 0o077 == 0,
            "development key must be private",
        )?;
    }
    let mut der = Zeroizing::new(Vec::with_capacity(4097));
    fs::File::open(path)?.take(4097).read_to_end(&mut der)?;
    let key = RsaPrivateKey::from_pkcs8_der(&der).map_err(err)?;
    check(
        key.n().bits() == 2048,
        "invalid development signing key size",
    )?;
    key.validate().map_err(err)?;
    Ok(key)
}

fn load_or_create(path: &Path) -> Result<RsaPrivateKey> {
    if path.try_exists()? {
        return read_key(path);
    }
    let dir = path
        .parent()
        .ok_or(Error::Invalid("missing development key directory"))?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(dir)?;
    let key = RsaPrivateKey::new(&mut OsRng, 2048).map_err(err)?;
    let mut pending = tempfile::NamedTempFile::new_in(dir)?;
    pending.write_all(key.to_pkcs8_der().map_err(err)?.as_bytes())?;
    pending.as_file().sync_all()?;
    // Concurrent processes must agree on the winning identity. Never replace
    // an existing key, even if it is malformed or cannot be read.
    match pending.persist_noclobber(path) {
        Ok(_) => Ok(key),
        Err(e) if e.error.kind() == ErrorKind::AlreadyExists => read_key(path),
        Err(e) => Err(e.error.into()),
    }
}

impl Identity {
    /// Reserved by the CLI even before the first seeded development build.
    pub fn development_key_path() -> Result<PathBuf> {
        Ok(local_data()?.join("Chrysalis/seeded-dev.pk8"))
    }

    pub(crate) fn seeded_development() -> Result<Self> {
        let key = load_or_create(&Self::development_key_path()?).map_err(|e| {
            err(format!(
                "local development identity: {e}. Supply --sign-key and --sign-cert"
            ))
        })?;
        // 2020-01-01 to 2050-01-01 UTC. No build timestamp enters the DER.
        let at = |seconds| Time::try_from(UNIX_EPOCH + Duration::from_secs(seconds)).map_err(err);
        Self::local(
            key,
            Validity {
                not_before: at(1_577_836_800)?,
                not_after: at(2_524_608_000)?,
            },
        )
    }
}
