//! Shared data-only lane contract. A capability is never an admission grant.
//! BUILD_L1 and BUILD_L2 share the v1 capability but not a signed environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeanLane {
    L1,
    L1Draft,
    Axioms,
    L2,
    BuildL1,
    BuildL2,
    Certificate,
    Closure,
}

impl LeanLane {
    pub fn from_scope(capability: &str, environment: &str) -> Option<Self> {
        match capability {
            "lean4:l1" | "lean4:l1-glue" => Some(Self::L1),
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
            Self::L1Draft => "L1_MATHLIB",
            Self::Axioms => "AXIOMS",
            Self::L2 => "L2",
            Self::BuildL1 => "BUILD_L1",
            Self::BuildL2 => "BUILD_L2",
            Self::Certificate => "CERTIFICATE",
            Self::Closure => "CLOSURE_V1",
        }
    }

    pub fn is_l1_family(self) -> bool {
        matches!(self, Self::L1 | Self::L1Draft)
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

#[cfg(test)]
mod tests {
    use super::LeanLane::*;

    #[test]
    fn builds_have_disjoint_environments_and_no_theorem_claims() {
        let lane = |e| super::LeanLane::from_scope("lean4:module-build", e);
        assert_eq!(lane("lean436:build-l1"), Some(BuildL1));
        assert_eq!(lane("lean436:build-l2"), Some(BuildL2));
        for bad in ["lean436", ":build-l2", "prod:build-l1-extra"] {
            assert_eq!(lane(bad), None);
        }
        assert!(BuildL1.valid_target(Some("Example.Module"), &[]));
        assert!(!BuildL2.valid_target(Some("../Example"), &[]));
        assert!(!BuildL1.valid_target(Some("Example"), &["theorem Example : True".into()]));
    }

    #[test]
    fn heavy_proof_targets_are_frozen_and_specific() {
        let target = Some("Conjectures.Demo.Test");
        let signature = ["theorem Conjectures.Demo.Test : True".into()];
        for lane in [Axioms, L2, Certificate] {
            assert!(lane.valid_target(target, &signature));
            assert!(!lane.valid_target(None, &signature));
            assert!(!lane.valid_target(Some("Conjectures.Demo.Other"), &signature));
            assert!(!lane.valid_target(target, &[]));
        }
        assert!(Axioms.valid_target(Some("goal"), &["theorem goal : True".into()]));
        assert!(!L2.valid_target(Some("goal"), &["theorem goal : True".into()]));
        assert!(!Certificate.valid_target(
            target,
            &["theorem Conjectures.Demo.Test (h : True) : True".into()]
        ));
        assert!(L1Draft.is_l1_family() && L1Draft.is_draft());
        assert_eq!(
            super::LeanLane::from_scope("lean4:l1-draft", "lean436"),
            Some(L1Draft)
        );
        assert!(L1Draft.valid_target(None, &["theorem goal : True".into()]));
        assert!(!L1Draft.valid_target(None, &[]));
    }

    #[test]
    fn closure_is_an_explicit_non_draft_lane() {
        assert_eq!(
            super::LeanLane::from_scope("lean4:closure-v1", "lean436"),
            Some(Closure)
        );
        assert!(!Closure.is_l1_family());
        assert!(!Closure.is_draft());
        assert!(Closure.valid_target(None, &["theorem exported : True".into()]));
        assert!(!Closure.valid_target(
            Some("PmClosure.Consumer"),
            &["theorem exported : True".into()]
        ));
        assert!(!Closure.valid_target(None, &[]));
        assert_eq!(
            super::LeanLane::from_scope("lean4:closure-v1-extra", "lean436"),
            None
        );
    }
}
