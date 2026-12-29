#![forbid(unsafe_code)]
pub mod apk;
mod bytes;
pub mod crypto;
pub mod dex;
pub mod engine;
pub mod ndk;
pub mod profiles;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("unsupported Dalvik opcode {opcode:#04x} at code unit {pc}")]
    Opcode { opcode: u8, pc: usize },
    #[error("{0}")]
    Invalid(&'static str),
    #[error("signature: {0}")]
    Signature(String),
    #[error("CHRY authentication failed")]
    Authentication,
    #[error("asset: {0}")]
    Asset(String),
    #[error("native build: {0}")]
    Build(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
pub type Result<T> = std::result::Result<T, Error>;

fn check(ok: bool, reason: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(reason))
    }
}
