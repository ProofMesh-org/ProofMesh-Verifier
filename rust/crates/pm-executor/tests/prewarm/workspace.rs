struct WorkspaceFixture {
    dir: PathBuf,
    manifest_sha: String,
    revision: String,
    lock_path: PathBuf,
    lean_bin: PathBuf,
}

impl WorkspaceFixture {
    fn create(tag: &str) -> Self {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "pm-prewarm-test-{tag}-{}-{seq}",
            std::process::id(),
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let manifest_bytes = b"{\"version\":7,\"packages\":[]}\n";
        let manifest_sha = format!("{:x}", Sha256::digest(manifest_bytes));
        let revision = "a".repeat(40);
        fs::write(base.join("lean-toolchain"), "leanprover/lean4:v4.36.0\n").unwrap();
        fs::write(base.join("lake-manifest.json"), manifest_bytes).unwrap();
        fs::write(base.join(".proofmesh-revision"), format!("{revision}\n")).unwrap();
        let lock_path = base.join(".workspace.lock");
        let lean_bin = base.join("fake-lean");
        Self {
            dir: base,
            manifest_sha,
            revision,
            lock_path,
            lean_bin,
        }
    }

    fn verifier(&self) -> Verifier<'_> {
        Verifier {
            lean: &self.lean_bin,
            lake: None,
            directory: &self.dir,
            baseline: TrustedBaseline {
                lean_toolchain: "leanprover/lean4:v4.36.0",
                lake_manifest_sha256: &self.manifest_sha,
                project_revision: &self.revision,
            },
            memory_mb: 8192,
            threads: 1,
            limits: Limits {
                timeout: Duration::from_secs(30),
                output_bytes: 65_536,
                address_space_bytes: UNLIMITED_ADDRESS_SPACE,
            },
            workspace_lock: &self.lock_path,
            sandbox: SandboxPolicy::Direct {
                readonly_stdin: true,
            },
        }
    }

    fn ready_banner(&self, parent_pid: u32, parent_threads: u32) -> ReadyBanner {
        ReadyBanner {
            lean_version: "4.36.0".into(),
            lean_toolchain: "leanprover/lean4:v4.36.0".into(),
            lake_manifest_sha256: self.manifest_sha.clone(),
            project_revision: self.revision.clone(),
            prewarm_imports: vec!["Mathlib".into()],
            parent_pid,
            parent_threads,
        }
    }
}

impl Drop for WorkspaceFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
