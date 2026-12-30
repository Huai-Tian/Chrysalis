use super::zip::{check_layout, directory};
use crate::{Error, Result, bytes::*, check};
use rand::rngs::OsRng;
use rsa::{
    RsaPrivateKey, RsaPublicKey,
    pkcs1v15::{Signature, SigningKey, VerifyingKey},
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey},
    signature::{RandomizedSigner, SignatureEncoding, Verifier},
    traits::PublicKeyParts,
};
use sha2::{Digest, Sha256};
use std::time::Duration;
use x509_cert::{
    Certificate,
    builder::{Builder, CertificateBuilder, Profile},
    der::{Decode, DecodePem, Encode},
    time::Validity,
};

mod development;

const MAGIC: &[u8] = b"APK Sig Block 42";
const ID: u32 = 0x7109871a;
const V3: u32 = 0xf05368c0;
const STRIPPING: u32 = 0xbeeff00d;
const SDK_MIN: u32 = 28;
const SDK_MAX: u32 = i32::MAX as u32;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, clap::ValueEnum, serde::Serialize)]
pub enum Scheme {
    #[default]
    #[serde(rename = "v2")]
    V2,
    #[value(name = "v2+v3")]
    #[serde(rename = "v2+v3")]
    V2V3,
}

const ALG: u32 = 0x0103;
const VERITY_RSA_SHA256: u32 = 0x0421;
const CHUNK: usize = 1024 * 1024;
fn err(e: impl std::fmt::Display) -> Error {
    Error::Signature(e.to_string())
}

fn digest(prefix: &[u8], cd: &[u8], end: &[u8]) -> [u8; 32] {
    let mut end = end.to_vec();
    patch(&mut end, 16, prefix.len() as u32);
    let sections = [prefix, cd, &end];
    let count: usize = sections.iter().map(|s| s.len().div_ceil(CHUNK)).sum();
    let mut hash = Sha256::new();
    hash.update([0x5a]);
    hash.update((count as u32).to_le_bytes());
    for section in sections {
        for chunk in section.chunks(CHUNK) {
            hash.update(
                Sha256::new()
                    .chain_update([0xa5])
                    .chain_update((chunk.len() as u32).to_le_bytes())
                    .chain_update(chunk)
                    .finalize(),
            );
        }
    }
    hash.finalize().into()
}

fn lp(bytes: &[u8]) -> Vec<u8> {
    let mut v = (bytes.len() as u32).to_le_bytes().to_vec();
    v.extend(bytes);
    v
}
fn records(bytes: &[u8]) -> Vec<u8> {
    lp(&lp(&[ALG.to_le_bytes().to_vec(), lp(bytes)].concat()))
}

/// An APK signer. Never serialize private key material in an APK or report.
pub struct Identity {
    signer: SigningKey<Sha256>,
    certificate: Vec<u8>,
    spki: Vec<u8>,
}
impl Identity {
    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        Sha256::digest(&self.certificate).into()
    }
    pub fn from_bytes(private_key: &[u8], certificate: &[u8]) -> Result<Self> {
        let key = if private_key.starts_with(b"-----BEGIN") {
            let pem = std::str::from_utf8(private_key)
                .map_err(|_| Error::Invalid("invalid PKCS#8 text"))?;
            RsaPrivateKey::from_pkcs8_pem(pem).map_err(err)?
        } else {
            RsaPrivateKey::from_pkcs8_der(private_key).map_err(err)?
        };
        check(key.n().bits() == 2048, "expected RSA-2048 private key")?;
        key.validate().map_err(err)?;
        let cert = if certificate.starts_with(b"-----BEGIN") {
            Certificate::from_pem(certificate).map_err(err)?
        } else {
            Certificate::from_der(certificate).map_err(err)?
        };
        let spki = key
            .to_public_key()
            .to_public_key_der()
            .map_err(err)?
            .as_bytes()
            .to_vec();
        check(
            cert.tbs_certificate
                .subject_public_key_info
                .to_der()
                .map_err(err)?
                == spki,
            "signing key and certificate do not match",
        )?;
        Ok(Self {
            signer: SigningKey::new(key),
            certificate: cert.to_der().map_err(err)?,
            spki,
        })
    }

    pub fn development() -> Result<Self> {
        let key = RsaPrivateKey::new(&mut OsRng, 2048).map_err(err)?;
        Self::local(
            key,
            Validity::from_now(Duration::from_secs(315360000)).map_err(err)?,
        )
    }

    fn local(key: RsaPrivateKey, validity: Validity) -> Result<Self> {
        let public = key.to_public_key().to_public_key_der().map_err(err)?;
        let signer = SigningKey::<Sha256>::new(key);
        let cert = CertificateBuilder::new(
            Profile::Root,
            1u32.into(),
            validity,
            "CN=Chrysalis local build".parse().map_err(err)?,
            public.as_bytes().try_into().map_err(err)?,
            &signer,
        )
        .map_err(err)?
        .build::<Signature>()
        .map_err(err)?
        .to_der()
        .map_err(err)?;
        Ok(Self {
            signer,
            certificate: cert,
            spki: public.as_bytes().to_vec(),
        })
    }
    pub fn sign(&self, zip: &[u8]) -> Result<Vec<u8>> {
        self.sign_with_scheme(zip, Scheme::V2)
    }

    fn pair(&self, hash: &[u8; 32], v3: bool, dual: bool) -> Result<Vec<u8>> {
        let mut signed = records(hash);
        signed.extend(lp(&lp(&self.certificate)));
        let mut sdk = vec![];
        if v3 {
            put(&mut sdk, SDK_MIN);
            put(&mut sdk, SDK_MAX);
            signed.extend(&sdk);
        }
        let mut attributes = vec![];
        if dual && !v3 {
            let mut value = vec![];
            put(&mut value, STRIPPING);
            put(&mut value, 3);
            attributes = lp(&value);
        }
        signed.extend(lp(&attributes));
        let sig = self
            .signer
            .try_sign_with_rng(&mut OsRng, &signed)
            .map_err(err)?;
        let block = lp(&lp(&[
            lp(&signed),
            sdk,
            records(&sig.to_vec()),
            lp(&self.spki),
        ]
        .concat()));
        let mut pair = (block.len() as u64 + 4).to_le_bytes().to_vec();
        put(&mut pair, if v3 { V3 } else { ID });
        pair.extend(block);
        Ok(pair)
    }

    pub fn sign_with_scheme(&self, zip: &[u8], scheme: Scheme) -> Result<Vec<u8>> {
        let (cd, end) = directory(zip)?;
        check_layout(zip, cd, end, cd)?;
        let hash = digest(&zip[..cd], &zip[cd..end], &zip[end..]);
        let dual = scheme == Scheme::V2V3;
        let mut pairs = self.pair(&hash, false, dual)?;
        if dual {
            pairs.extend(self.pair(&hash, true, true)?);
        }
        let n = pairs.len() as u64 + 24;
        let mut out = zip[..cd].to_vec();
        out.extend(n.to_le_bytes());
        out.extend(pairs);
        out.extend(n.to_le_bytes());
        out.extend(MAGIC);
        let new_cd = size(out.len())?;
        out.extend(&zip[cd..]);
        size(out.len())?;
        patch(&mut out, end + (new_cd as usize - cd) + 16, new_cd);
        Ok(out)
    }
}
pub fn sign(zip: &[u8]) -> Result<Vec<u8>> {
    Identity::development()?.sign(zip)
}

fn take<'a>(s: &mut &'a [u8]) -> Result<&'a [u8]> {
    let n = off(s, 0)?;
    let item = part(s, 4, n)?;
    *s = &s[4 + n..];
    Ok(item)
}
fn one(mut data: &[u8]) -> Result<&[u8]> {
    let item = take(&mut data)?;
    check(data.is_empty(), "expected one signature record")?;
    Ok(item)
}
fn record<'a>(sequence: &mut &'a [u8], expected: u32) -> Result<&'a [u8]> {
    let item = take(sequence)?;
    check(
        int(item, 0)? == expected,
        "unsupported or mismatched APK signature algorithm",
    )?;
    one(&item[4..])
}
pub(super) struct Block<'a> {
    pub start: usize,
    v2: &'a [u8],
    v3: Option<&'a [u8]>,
    pub other_pairs: bool,
}
pub(super) fn block(b: &[u8], cd: usize) -> Result<Block<'_>> {
    check(
        cd >= 32 && cd <= b.len() && &b[cd - 16..cd] == MAGIC,
        "missing APK signing block",
    )?;
    let n = long(b, cd - 24)?;
    check((24..=cd as u64 - 8).contains(&n), "invalid v2 size")?;
    let start = cd - 8 - n as usize;
    check(long(b, start)? == n, "v2 length mismatch")?;
    let mut pairs = &b[start + 8..cd - 24];
    let mut found = None;
    let mut v3 = None;
    let mut other_pairs = false;
    while !pairs.is_empty() {
        let len = long(pairs, 0)?;
        check(
            len >= 4 && len <= pairs.len() as u64 - 8,
            "invalid signing block pair",
        )?;
        let end = len as usize + 8;
        let value = &pairs[12..end];
        match int(pairs, 8)? {
            ID => check(found.replace(value).is_none(), "duplicate v2 signer block")?,
            V3 => check(v3.replace(value).is_none(), "duplicate v3 signer block")?,
            0x1b93ad61 => return Err(Error::Invalid("v3.1 signing is unsupported")),
            _ => other_pairs = true,
        }
        pairs = &pairs[end..];
    }
    Ok(Block {
        start,
        v2: found.ok_or(Error::Invalid("no v2 signature"))?,
        v3,
        other_pairs,
    })
}

struct VerifiedPair {
    cert: [u8; 32],
    verity: Option<[u8; 40]>,
}

fn verify_pair(raw: &[u8], expected: &[u8; 32], v3: bool, dual: bool) -> Result<VerifiedPair> {
    let mut signer = one(one(raw)?)?;
    let signed = take(&mut signer)?;
    let mut range = &[][..];
    if v3 {
        range = part(signer, 0, 8)?;
        // apksigner can carry the app's minimum (even pre-P) in both
        // fields. The signed copy must match this exact range below.
        let (min, max) = (int(range, 0)?, int(range, 4)?);
        check(
            min > 0 && min <= max && (SDK_MIN..=SDK_MAX).contains(&max),
            "invalid v3 SDK range",
        )?;
        signer = &signer[8..];
    }
    let mut signatures = take(&mut signer)?;
    let key = one(signer)?;
    check(key.len() <= 1024, "oversized RSA public key")?;
    let public = RsaPublicKey::from_public_key_der(key).map_err(err)?;
    check(public.n().bits() == 2048, "expected RSA-2048")?;
    let verifier = VerifyingKey::<Sha256>::new(public);
    let verify = |bytes: &[u8]| -> Result<()> {
        check(bytes.len() == 256, "invalid RSA-2048 signature length")?;
        let signature = Signature::try_from(bytes).map_err(err)?;
        verifier.verify(signed, &signature).map_err(err)
    };
    verify(record(&mut signatures, ALG)?)?;
    let mut data = signed;
    let mut digests = take(&mut data)?;
    let hash = record(&mut digests, ALG)?;
    check(hash == expected, "APK content digest mismatch")?;
    let verity = if signatures.is_empty() {
        None
    } else {
        // apksig uses the same RSA/SHA-256 signature over the entire signed
        // data for the optional Verity record. Check both lists in lockstep.
        verify(record(&mut signatures, VERITY_RSA_SHA256)?)?;
        Some(
            record(&mut digests, VERITY_RSA_SHA256)?
                .try_into()
                .map_err(|_| Error::Invalid("invalid APK Verity digest length"))?,
        )
    };
    check(
        signatures.is_empty() && digests.is_empty(),
        "extra APK signature or digest record",
    )?;
    let der = one(take(&mut data)?)?;
    check(der.len() <= 1024 * 1024, "oversized signing certificate")?;
    let cert = Certificate::from_der(der).map_err(err)?;
    check(
        cert.tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(err)?
            == key,
        "APK certificate mismatch",
    )?;
    if v3 {
        check(
            part(data, 0, 8)? == range,
            "v3 signed and unsigned SDK ranges differ",
        )?;
        data = &data[8..];
    }
    let attrs = take(&mut data)?;
    check(
        data.is_empty() || (!v3 && data == [0; 4]),
        "unexpected signed data suffix",
    )?;
    if dual && !v3 {
        let attr = one(attrs)?;
        check(
            attr.len() == 8 && int(attr, 0)? == STRIPPING && int(attr, 4)? == 3,
            "missing v3 stripping protection",
        )?;
    } else {
        check(
            attrs.is_empty(),
            "unexpected signature attributes or stripped v3 block",
        )?;
    }
    Ok(VerifiedPair {
        cert: Sha256::digest(der).into(),
        verity,
    })
}

/// Both signatures must authenticate the same content and signing certificate.
pub fn verify_schemes(b: &[u8]) -> Result<([u8; 32], Scheme)> {
    let (cd, end) = directory(b)?;
    let pairs = block(b, cd)?;
    check_layout(b, cd, end, pairs.start)?;
    let hash = digest(&b[..pairs.start], &b[cd..end], &b[end..]);
    let signer = verify_pair(pairs.v2, &hash, false, pairs.v3.is_some())?;
    let scheme = if let Some(raw) = pairs.v3 {
        let peer = verify_pair(raw, &hash, true, true)?;
        check(peer.cert == signer.cert, "v2 and v3 certificates differ")?;
        check(
            peer.verity == signer.verity,
            "v2 and v3 Verity digests differ",
        )?;
        Scheme::V2V3
    } else {
        Scheme::V2
    };
    if let Some(verity) = &signer.verity {
        super::verity::verify(
            &b[..pairs.start],
            &b[cd..end],
            &b[end..],
            cd - pairs.start,
            verity,
        )?;
    }
    Ok((signer.cert, scheme))
}

pub fn verify(b: &[u8]) -> Result<[u8; 32]> {
    Ok(verify_schemes(b)?.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    use x509_cert::der::EncodePem;

    #[test]
    fn persistent_rsa_pem_der_and_mismatches() -> Result<()> {
        let original = Identity::development()?;
        let raw: &RsaPrivateKey = original.signer.as_ref();
        let key = raw.to_pkcs8_der().map_err(err)?;
        let pem_key = raw.to_pkcs8_pem(LineEnding::LF).map_err(err)?;
        let pem_cert = Certificate::from_der(&original.certificate)
            .map_err(err)?
            .to_pem(LineEnding::CRLF)
            .map_err(err)?;
        let zip = crate::apk::zip::write(&Default::default())?;
        let signed = original.sign(&zip)?;
        for private in [key.as_bytes(), pem_key.as_bytes()] {
            for certificate in [original.certificate.as_slice(), pem_cert.as_bytes()] {
                let imported = Identity::from_bytes(private, certificate)?;
                let second = imported.sign(&zip)?;
                assert_eq!(verify(&signed)?, verify(&second)?);
                assert_eq!(signed, second);
            }
        }
        let other = Identity::development()?;
        assert!(Identity::from_bytes(key.as_bytes(), &other.certificate).is_err());
        assert!(Identity::from_bytes(&[], &original.certificate).is_err());
        assert!(Identity::from_bytes(key.as_bytes(), b"bad cert").is_err());
        Ok(())
    }
}
