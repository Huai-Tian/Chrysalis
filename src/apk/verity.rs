//! APK Verity content digest used alongside the standard chunk digest by
//! bundletool. Only the host verifier needs this additional apksig record.
use crate::{Result, bytes::patch, check};
use sha2::{Digest, Sha256};

const PAGE: usize = 4096;

// The APK Verity salt is eight zero bytes. Each page, including the final
// hash page, is zero-padded to 4096 bytes before it is hashed.
fn level(parts: &[&[u8]]) -> Vec<u8> {
    let mut hashes = Vec::new();
    let mut page = [0u8; PAGE];
    let mut used = 0;
    let mut emit = |page: &[u8]| {
        hashes.extend_from_slice(
            &Sha256::new()
                .chain_update([0; 8])
                .chain_update(page)
                .finalize(),
        );
    };
    for mut input in parts.iter().copied() {
        while !input.is_empty() {
            let n = input.len().min(PAGE - used);
            page[used..used + n].copy_from_slice(&input[..n]);
            input = &input[n..];
            used += n;
            if used == PAGE {
                emit(&page);
                used = 0;
            }
        }
    }
    if used > 0 {
        page[used..].fill(0);
        emit(&page);
    }
    hashes
}

pub(super) fn verify(
    prefix: &[u8],
    directory: &[u8],
    eocd: &[u8],
    block_size: usize,
    expected: &[u8; 40],
) -> Result<()> {
    check(
        prefix.len().is_multiple_of(PAGE) && block_size.is_multiple_of(PAGE),
        "unaligned APK Verity signing block",
    )?;
    let size = (prefix.len() + directory.len() + eocd.len()) as u64;
    check(
        expected[32..] == size.to_le_bytes(),
        "APK Verity length mismatch",
    )?;
    let mut end = eocd.to_vec();
    patch(&mut end, 16, prefix.len() as u32);
    // The three sections form a single logical stream. A page can straddle
    // the central directory and EOCD even when the signing block is aligned.
    let mut hashes = level(&[prefix, directory, &end]);
    while hashes.len() > PAGE {
        hashes = level(&[&hashes]);
    }
    let root = level(&[&hashes]);
    check(root == expected[..32], "APK Verity digest mismatch")
}
