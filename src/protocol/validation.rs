use super::{
    is_valid_identifier, is_valid_lease_id, is_valid_sha256_hex, ExecutionLease, ProtocolError,
    Request, SCHEMA_VERSION,
};

impl Request {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ProtocolError::new(format!(
                "unsupported schema_version {}",
                self.schema_version
            )));
        }
        if self.work_version == 0 {
            return Err(ProtocolError::new("work_version must be >= 1"));
        }
        for (name, value) in [
            ("request_id", self.request_id.as_str()),
            ("project_id", self.project_id.as_str()),
            ("bench_id", self.bench_id.as_str()),
            ("manifest_version", self.manifest_version.as_str()),
            ("work_id", self.work_id.as_str()),
            ("delivery_id", self.delivery_id.as_str()),
            ("capability", self.capability.as_str()),
            ("environment_id", self.environment_id.as_str()),
        ] {
            if !is_valid_identifier(value) {
                return Err(ProtocolError::new(format!("invalid {name}")));
            }
        }
        if !is_valid_sha256_hex(&self.content_sha256) {
            return Err(ProtocolError::new(
                "content_sha256 must be 64 lowercase hex characters",
            ));
        }
        Ok(())
    }
}

impl ExecutionLease {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if !is_valid_lease_id(&self.lease_id) {
            return Err(ProtocolError::new("invalid opaque lease_id"));
        }
        if !is_valid_identifier(&self.request_id) {
            return Err(ProtocolError::new("invalid lease request_id"));
        }
        if !is_valid_identifier(&self.worker_id) {
            return Err(ProtocolError::new("invalid lease worker_id"));
        }
        if self.epoch == 0 {
            return Err(ProtocolError::new("lease epoch must be >= 1"));
        }
        if self.attempt == 0 {
            return Err(ProtocolError::new("lease attempt must be >= 1"));
        }
        if self.expires_at <= self.acquired_at {
            return Err(ProtocolError::new(
                "lease expires_at must be strictly greater than acquired_at",
            ));
        }
        Ok(())
    }
}
