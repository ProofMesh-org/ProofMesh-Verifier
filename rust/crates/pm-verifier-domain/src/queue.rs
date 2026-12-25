use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CertificateArtifact {
    pub source_sha256: String,
    pub sha256: String,
    pub bytes: Vec<u8>,
    pub dependencies: Vec<CertificateDependency>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateDependency {
    pub module: String,
    pub sha256: String,
}
