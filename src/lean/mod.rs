//! Shared data-only lane contract. A capability is never an admission grant.
//! BUILD_L1 and BUILD_L2 share the v1 capability but not a signed environment.

mod comments;
#[cfg(test)]
mod tests;
mod tokens;

pub use comments::{mask_comments, mask_comments_with_line_depths};
pub use tokens::strict_lean_tokens;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeanLane {
    L1,
    L1Glue,
    L1Draft,
    Axioms,
    L2,
    BuildL1,
    BuildL2,
    Certificate,
    Closure,
}

impl LeanLane {
    pub const ALL: [Self; 8] = [
        Self::L1,
        Self::L1Glue,
        Self::L1Draft,
        Self::Axioms,
        Self::L2,
        Self::BuildL1,
        Self::BuildL2,
        Self::Certificate,
    ];

    pub fn from_scope(capability: &str, environment: &str) -> Option<Self> {
        match capability {
            "lean4:l1" => Some(Self::L1),
            "lean4:l1-glue" => Some(Self::L1Glue),
            "lean4:l1-draft" => Some(Self::L1Draft),
            "lean4:axioms" => Some(Self::Axioms),
            "lean4:l2" => Some(Self::L2),
            "lean4:certificate" => Some(Self::Certificate),
            "lean4:closure-v1" => Some(Self::Closure),
            "lean4:module-build" => match environment.rsplit_once(':') {
                Some((base, "build-l1")) if !base.is_empty() => Some(Self::BuildL1),
                Some((base, "build-l2")) if !base.is_empty() => Some(Self::BuildL2),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::L1 => "L1",
            Self::L1Glue => "L1_GLUE",
            Self::L1Draft => "L1_MATHLIB",
            Self::Axioms => "AXIOMS",
            Self::L2 => "L2",
            Self::BuildL1 => "BUILD_L1",
            Self::BuildL2 => "BUILD_L2",
            Self::Certificate => "CERTIFICATE",
            Self::Closure => "CLOSURE_V1",
        }
    }

    pub fn capacity_lane(self) -> &'static str {
        match self {
            Self::L1 | Self::L1Glue => "L1",
            Self::L1Draft => "L1_MATHLIB",
            Self::Axioms => "AXIOMS",
            Self::L2 => "L2",
            Self::BuildL1 => "BUILD_L1",
            Self::BuildL2 => "BUILD_L2",
            Self::Certificate => "CERTIFICATE",
            Self::Closure => "CLOSURE_V1",
        }
    }

    pub fn capabilities(self) -> &'static [&'static str] {
        match self {
            Self::L1 => &["lean4:l1"],
            Self::L1Glue => &["lean4:l1-glue"],
            Self::L1Draft => &["lean4:l1-draft"],
            Self::Axioms => &["lean4:axioms"],
            Self::L2 => &["lean4:l2"],
            Self::BuildL1 | Self::BuildL2 => &["lean4:module-build"],
            Self::Certificate => &["lean4:certificate"],
            Self::Closure => &["lean4:closure-v1"],
        }
    }

    pub fn is_l1_family(self) -> bool {
        matches!(self, Self::L1 | Self::L1Glue | Self::L1Draft)
    }

    pub fn is_draft(self) -> bool {
        self == Self::L1Draft
    }

    pub fn is_build(self) -> bool {
        matches!(self, Self::BuildL1 | Self::BuildL2)
    }

    /// A build only references a deployed module. Proof targets come from
    /// the frozen signature and never from a command or executable argument.
    pub fn valid_target(self, target: Option<&str>, signatures: &[String]) -> bool {
        if self.is_l1_family() {
            return !signatures.is_empty() && target.is_none_or(valid_module_name);
        }
        if self == Self::Closure {
            return target.is_none() && signatures.len() == 1;
        }
        let Some(name) = target.filter(|name| valid_module_name(name)) else {
            return false;
        };
        if self.is_build() {
            return signatures.is_empty();
        }
        let [signature] = signatures else {
            return false;
        };
        if signature
            .strip_prefix("theorem ")
            .and_then(|s| s.split_whitespace().next())
            != Some(name)
            || !signature.contains(':')
        {
            return false;
        }
        if self == Self::Axioms {
            return true;
        }
        // Match the independently admitted executor's preflight namespace.
        let mut parts = name.split('.');
        let canonical = parts.next() == Some("Conjectures")
            && (0..2).all(|_| {
                parts.next().is_some_and(|part| {
                    part.starts_with(|c: char| c.is_ascii_uppercase())
                        && part.bytes().all(|b| b.is_ascii_alphanumeric())
                })
            })
            && parts.next().is_none();
        canonical
            && (self != Self::Certificate
                || signature
                    .strip_prefix(&format!("theorem {name} : "))
                    .is_some_and(|prop| !prop.trim().is_empty()))
    }
}

/// Size policy shared by data-only enqueue and local execution. A standalone
/// L1 glue theorem binds every child proposition and the parent in one
/// signature. Keep the old 128 × 16 KiB bound for multi-declaration jobs.
pub fn valid_signature_sizes(signatures: &[impl AsRef<str>], standalone_l1: bool) -> bool {
    let max_bytes = if standalone_l1 && signatures.len() == 1 {
        64 * 1024
    } else {
        16 * 1024
    };
    signatures.len() <= 128 && signatures.iter().all(|s| s.as_ref().len() <= max_bytes)
}

pub fn valid_module_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name.split('.').all(|part| {
            let mut bytes = part.bytes();
            bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
                && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

/// Bounds the exact comma-separated module declaration shared by the L1 scheduler.
pub fn valid_required_modules(modules: &std::collections::BTreeSet<String>) -> bool {
    modules.len() <= 128
        && modules.iter().map(String::len).sum::<usize>() + modules.len().saturating_sub(1) <= 8192
        && modules.iter().all(|m| valid_module_name(m))
}
