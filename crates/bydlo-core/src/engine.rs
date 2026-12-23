//! Proxy engines BYDLO generates configurations for. The single table of their identifiers.
use std::str::FromStr;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Engine {
    SingBox,
    Xray,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("unknown engine")]
pub struct UnknownEngine;

impl Engine {
    pub const ALL: [Self; 2] = [Self::SingBox, Self::Xray];

    /// Identifier in the components catalog, on command lines and in data paths.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SingBox => "sing-box",
            Self::Xray => "xray",
        }
    }

    /// The exact upstream release the generators target. A catalog update must review the
    /// generator first; a test keeps this equal to the `schema` field of the lock file.
    pub fn schema(self) -> &'static str {
        match self {
            Self::SingBox => "1.14.9",
            Self::Xray => "26.11.9",
        }
    }
}

impl FromStr for Engine {
    type Err = UnknownEngine;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|engine| engine.as_str() == s)
            .ok_or(UnknownEngine)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_round_trip() {
        for engine in Engine::ALL {
            assert_eq!(engine.as_str().parse(), Ok(engine));
        }
        assert_eq!("Sing-Box".parse::<Engine>(), Err(UnknownEngine));
    }

    #[test]
    fn generator_schema_matches_the_components_lock() {
        let lock: serde_json::Value =
            serde_json::from_str(include_str!("../../../components/components.lock.json")).unwrap();
        for engine in Engine::ALL {
            assert_eq!(
                lock[engine.as_str()]["schema"],
                engine.schema(),
                "{engine:?}"
            );
        }
    }
}
