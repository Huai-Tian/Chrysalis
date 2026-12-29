use super::{Artifacts, ProtectionProfile, Transformation};
use crate::{
    Result, check,
    crypto::container::{self, Body},
    dex::{
        parser::{Dex, EncodedMethod},
        writer::Change,
    },
};

pub(super) struct Extract {
    pub bodies: Vec<Body>,
    pub key: [u8; 32],
}
impl ProtectionProfile for Extract {
    fn name(&self) -> &'static str {
        "method-extract"
    }
    fn transform(&mut self, dex: u32, d: &Dex<'_>, m: &EncodedMethod) -> Result<Transformation> {
        let code = d
            .codes
            .get(&m.code_off)
            .ok_or(crate::Error::Invalid("no code item"))?;
        let ret = &d.protos[d.methods[m.idx].proto].ret;
        let (minimum, wall) = match ret.as_str() {
            "V" => (0, vec![0x0e]),
            "J" | "D" => (2, vec![0x16, 0, 0x10]),
            _ if ret.starts_with(['[', 'L']) => (1, vec![0x12, 0x11]),
            _ => (1, vec![0x12, 0x0f]),
        };
        check(code.registers >= minimum, "insufficient return registers")?;
        self.bodies.push(Body {
            dex,
            method: m.idx as u32,
            bytes: d.bytes[code.range.clone()].to_vec(),
        });
        Ok(Transformation {
            change: Change::Wall(wall),
            backend: "method-extract",
            selected_by: "profile",
        })
    }
    fn finish(self: Box<Self>) -> Result<Artifacts> {
        Ok(Artifacts {
            source: None,
            container: Some(container::seal(&self.bodies, &self.key)?),
            ..Default::default()
        })
    }
}
