//! Optional unsigned C11 expressions for integer Dalvik operations.
//! Generate from typed operands, without rewriting arbitrary C source.
use rand::{
    RngCore, SeedableRng,
    rngs::{OsRng, StdRng},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub(crate) type Key = Zeroizing<[u8; 32]>;

pub(super) fn key(seed: Option<u64>) -> Key {
    let mut key = Zeroizing::new([0; 32]);
    if let Some(n) = seed {
        key.copy_from_slice(
            &Sha256::new()
                .chain_update(b"Chrysalis native v6")
                .chain_update(n.to_le_bytes())
                .finalize(),
        );
    } else {
        OsRng.fill_bytes(&mut *key);
    }
    key
}

pub(super) fn generator(key: &Key, domain: &[u8]) -> StdRng {
    StdRng::from_seed(
        Sha256::new()
            .chain_update(domain)
            .chain_update(&key[..])
            .finalize()
            .into(),
    )
}

/// Split constants modulo 2^64. chry_share reads one byte of the build key
/// through a volatile access so the compiler cannot fold the entire expression.
pub(super) fn constant(v: u64, key: &Key, rng: &mut StdRng) -> String {
    let x = rng.next_u64();
    let lane = (rng.next_u32() % 32) as usize;
    let (op, y) = match rng.next_u32() % 3 {
        0 => ("^", v ^ x),
        1 => ("+", v.wrapping_sub(x)),
        _ => ("-", x.wrapping_sub(v)),
    };
    let encoded = x ^ u64::from(key[lane]);
    format!("bits(chry_share(UINT64_C({encoded}),{lane}) {op} UINT64_C({y}))")
}

/// Evaluate the operands once. All intermediate arithmetic, including carry
/// and borrow, is unsigned. Only the final result narrows for 32-bit opcodes.
pub(super) fn binary(
    op: u8,
    dest: &str,
    left: &str,
    right: &str,
    rng: Option<&mut StdRng>,
) -> String {
    let plain = || format!("{dest}=binary(e,{op},{left},{right});");
    let Some(rng) = rng else { return plain() };
    if op >= 22 && op != 32 {
        return plain();
    }
    let wide = (11..22).contains(&op);
    let (x, y, kind) = if op == 32 {
        (right, left, 1)
    } else {
        (left, right, op % 11)
    };
    let (part, expression) = match (kind, rng.next_u32() & 1) {
        (0, 0) => ("x0^y0", "t+((x0&y0)<<1)"),
        (0, _) => ("x0|y0", "t+(x0&y0)"),
        (1, 0) => ("x0^y0", "t-(((~x0)&y0)<<1)"),
        (1, _) => ("x0&(~y0)", "(t<<1)-(x0^y0)"),
        (5, 0) => ("x0|y0", "t-(x0^y0)"),
        (5, _) => ("x0+y0", "t-(x0|y0)"),
        (6, 0) => ("x0^y0", "t+(x0&y0)"),
        (6, _) => ("x0+y0", "t-(x0&y0)"),
        (7, 0) => ("x0|y0", "t-(x0&y0)"),
        (7, _) => ("x0+y0", "t-((x0&y0)<<1)"),
        _ => return plain(),
    };
    let field = if wide { "bits" } else { "u" };
    let ty = if wide { "uint64_t" } else { "uint32_t" };
    format!(
        "{{ uint64_t x0=({x}).{field}, y0=({y}).{field}; volatile uint64_t t={part}; {dest}=bits(({ty})({expression})); }}"
    )
}
