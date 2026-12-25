//! Verifier execution-axis classification (pure, I/O-free).

use serde::{Deserialize, Serialize};

/// Server-owned execution-axis classification aligned with `proofmesh/verifier_contract.py`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExecutionClass {
    LeanDiag,
    ResourceLimit,
    EnvFault,
    Transport,
}

impl ExecutionClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LeanDiag => "LEAN_DIAG",
            Self::ResourceLimit => "RESOURCE_LIMIT",
            Self::EnvFault => "ENV_FAULT",
            Self::Transport => "TRANSPORT",
        }
    }
}
