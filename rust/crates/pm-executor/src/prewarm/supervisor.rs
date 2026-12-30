//! Process lifecycle and session management for the isolated single-threaded
//! Lean 4 prewarm supervisor (`ProofMesh-Verifier#57` Plan C).

#[cfg(target_os = "linux")]
mod linux_proc;
mod pool;

use super::protocol::{BaselinePin, ReadyBanner, VerifyRequest, VerifyResponse};
pub(crate) use pool::PoolRuntime;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionKey {
    pub directory: PathBuf,
    pub lean_toolchain: String,
    pub lake_manifest_sha256: String,
    pub project_revision: String,
    pub lean_path_sha256: String,
    pub prewarm_imports: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnSpec<'a> {
    pub supervisor_bin: &'a Path,
    pub directory: &'a Path,
    pub lean_path: Option<&'a OsStr>,
    pub pin: &'a BaselinePin,
    pub startup_timeout: Duration,
}

#[derive(Debug)]
pub enum SessionError {
    Cancelled,
    TimedOut,
    Broken(String),
}

pub trait PrewarmSession: Send {
    fn ready_banner(&self) -> &ReadyBanner;
    fn execute(
        &mut self,
        req: &VerifyRequest,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Result<VerifyResponse, SessionError>;
    fn terminate(&mut self);
}

pub trait SessionFactory: Send + Sync {
    fn spawn(
        &self,
        spec: &SpawnSpec<'_>,
        cancelled: &AtomicBool,
    ) -> Result<Box<dyn PrewarmSession>, SessionError>;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PrewarmStats {
    pub requests_served: u64,
    pub cold_fallbacks: u64,
    pub parent_restarts: u64,
    pub parent_pid: Option<u32>,
}

pub(crate) enum DispatchResult {
    Response(VerifyResponse),
    Cancelled,
    TimedOut,
    FallbackToCold(String),
}

pub(crate) struct ProcessSessionFactory;

impl SessionFactory for ProcessSessionFactory {
    #[cfg(target_os = "linux")]
    fn spawn(
        &self,
        spec: &SpawnSpec<'_>,
        cancelled: &AtomicBool,
    ) -> Result<Box<dyn PrewarmSession>, SessionError> {
        linux_proc::LinuxProcessSession::spawn(spec, cancelled)
            .map(|s| Box::new(s) as Box<dyn PrewarmSession>)
    }

    #[cfg(not(target_os = "linux"))]
    fn spawn(
        &self,
        _spec: &SpawnSpec<'_>,
        _cancelled: &AtomicBool,
    ) -> Result<Box<dyn PrewarmSession>, SessionError> {
        Err(SessionError::Broken(
            "prewarm fork supervisor requires Linux".into(),
        ))
    }
}
