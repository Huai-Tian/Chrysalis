pub(crate) mod assets;
pub mod container;

use rand::{
    RngCore, SeedableRng,
    rngs::{OsRng, StdRng},
};
use sha2::{Digest, Sha256};

/// Independent streams for reproducible native builds only. A seed is never
/// signing key material. The plan commits to the complete input and selectors.
pub(crate) struct BuildRandom(Option<[u8; 32]>);

impl BuildRandom {
    pub fn new(seed: Option<u64>, plan: &[u8]) -> Self {
        Self(seed.map(|n| {
            Sha256::new()
                .chain_update(b"Chrysalis seeded package v1")
                .chain_update(n.to_le_bytes())
                .chain_update(plan)
                .finalize()
                .into()
        }))
    }

    pub fn fill(&self, domain: &[u8], context: &[u8], out: &mut [u8]) {
        if let Some(root) = self.0 {
            let seed = Sha256::new()
                .chain_update(root)
                .chain_update((domain.len() as u64).to_le_bytes())
                .chain_update(domain)
                .chain_update(context)
                .finalize();
            StdRng::from_seed(seed.into()).fill_bytes(out);
        } else {
            OsRng.fill_bytes(out);
        }
    }
}
