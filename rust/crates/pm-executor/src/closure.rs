//! Data-only closure plans. The signed request commits to the entire source string.
use crate::{
    guard, overlay,
    verification::{Module, Verdict, Verifier},
};
use pm_verifier_domain::lean_guard::strict_lean_tokens;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::atomic::AtomicBool,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    policy: String,
    toolchain: String,
    manifest: String,
    revision: String,
    snapshot: String,
    allowed_imports: BTreeSet<String>,
    modules: Vec<Node>,
    consumer: String,
    signature: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Node {
    name: String,
    source: String,
    dependencies: Vec<String>,
}

fn digest(bytes: &str) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn imports(source: &str, allowed: &BTreeSet<String>) -> Result<BTreeSet<String>, String> {
    let header =
        guard::check_import_header(source, Some(allowed), None, guard::MAX_COMMUNITY_IMPORTS)?;
    if !header.errors.is_empty()
        || source.contains("@[simp]")
        || !strict_lean_tokens(source).is_empty()
    {
        return Err("invalid closure source".into());
    }
    Ok(header
        .imports
        .into_iter()
        .filter(|s| s.starts_with("PmClosure"))
        .collect())
}

#[derive(Debug)]
pub struct ClosureCheck {
    pub verdict: Verdict,
    pub artifacts_sha256: String,
    pub compiled: usize,
}

/// Cache is provisioned by the operator and never received over the wire.
pub fn verify(
    v: &Verifier<'_>,
    envelope: &Module<'_>,
    cache: &Path,
    stop: &AtomicBool,
) -> Result<ClosureCheck, String> {
    let plan: Plan =
        serde_json::from_str(envelope.source).map_err(|_| "invalid closure document")?;
    if plan.policy != "closure-v1"
        || plan.toolchain != v.baseline.lean_toolchain
        || plan.manifest != v.baseline.lake_manifest_sha256
        || plan.revision != v.baseline.project_revision
        || plan.snapshot.len() != 64
        || !plan.snapshot.bytes().all(|b| b.is_ascii_hexdigit())
        || plan.modules.is_empty()
        || plan.modules.len() > 256
        || envelope.target_module.is_some()
        || envelope.signatures != [plan.signature.as_str()]
        || envelope.allowed_imports != &plan.allowed_imports
        || plan
            .allowed_imports
            .iter()
            .any(|s| s.starts_with("PmClosure"))
    {
        return Err("closure policy or baseline mismatch".into());
    }
    let mut ancestors = BTreeMap::<String, BTreeSet<String>>::new();
    let mut refs = BTreeMap::<String, String>::new();
    let mut docs = Vec::new();
    for node in &plan.modules {
        let name = &node.name;
        let direct: BTreeSet<_> = node.dependencies.iter().cloned().collect();
        let mut allowed = plan.allowed_imports.clone();
        allowed.extend(direct.clone());
        if !name.starts_with("PmClosure")
            || name.contains('.')
            || refs.contains_key(name)
            || direct.len() != node.dependencies.len()
            || imports(&node.source, &allowed)? != direct
        {
            return Err("invalid closure edges".into());
        }
        // Lean loads the imported modules of every import recursively. All ancestors
        // need search paths even though the header only names direct dependencies.
        let mut reachable = direct.clone();
        for dep in &direct {
            reachable.extend(
                ancestors
                    .get(dep)
                    .ok_or("missing or out of order dependency")?
                    .iter()
                    .cloned(),
            );
        }
        let deps: Vec<_> = reachable.iter().map(|d| &refs[d]).collect();
        let content = digest(&node.source);
        let version = digest(&json!([name, content, plan.toolchain, null, deps, []]).to_string());
        let reference = format!("{name}@{version}");
        let doc = json!({"module_name":name,"source":node.source,"content_sha256":content,
        "toolchain":plan.toolchain,"mathlib_rev":null,"dependencies":deps,"static_imports":[]});
        docs.push((reference.clone(), doc));
        refs.insert(name.clone(), reference);
        ancestors.insert(name.clone(), reachable);
    }
    let root = &plan.modules.last().unwrap().name;
    let mut allowed = plan.allowed_imports;
    allowed.insert(root.clone());
    if ancestors[root].len() + 1 != docs.len()
        || imports(&plan.consumer, &allowed)? != BTreeSet::from([root.clone()])
    {
        return Err("unreachable closure or wrong consumer".into());
    }
    let ordered: Vec<_> = docs.iter().map(|(r, d)| (r.as_str(), d)).collect();
    let empty = BTreeSet::new();
    let inventory = overlay::Inventory {
        mathlib_rev: None,
        required_builds: &empty,
        measured_builds: &empty,
    };
    let prepared = overlay::prepare(v, cache, &ordered, &inventory, stop)
        .map_err(|_| "closure preparation failed")?;
    let module = Module {
        source: &plan.consumer,
        signatures: envelope.signatures,
        allowed_imports: &allowed,
        target_module: None,
    };
    Ok(ClosureCheck {
        verdict: v.verify_with_overlays(&module, &prepared, stop),
        artifacts_sha256: prepared.evidence(),
        compiled: prepared.compiled,
    })
}
