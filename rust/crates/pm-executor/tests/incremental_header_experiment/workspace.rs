const LEAN_TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const MATHLIB_REVISION: &str = "fc4f59e577feb1a4956671bc04ac18aaaf8cd842";
const MATHLIB_MANIFEST_SHA256: &str =
    "11887e45895bc6c521059db7957e78e9fd7aec1884e8c931db4a42be6c1af9b5";
const IMPORTS: &[&str] = &["Mathlib"];

fn required_path(name: &str) -> PathBuf {
    let value = env::var_os(name).unwrap_or_else(|| panic!("set {name} to an absolute path"));
    let path = PathBuf::from(value);
    assert!(path.is_absolute(), "{name} must be absolute");
    path
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn shell_quote(path: &Path) -> String {
    let path = path.to_string_lossy();
    format!("'{}'", path.replace('\'', "'\\''"))
}

fn hash_file(path: &Path) -> String {
    sha256(&fs::read(path).unwrap())
}

fn make_verifier<'a>(
    lean: &'a Path,
    lake: &'a Path,
    workspace: &'a Path,
    baseline: TrustedBaseline<'a>,
    workspace_lock: &'a Path,
) -> Verifier<'a> {
    Verifier {
        lean,
        lake: Some(lake),
        directory: workspace,
        baseline,
        memory_mb: 8192,
        threads: 1,
        limits: Limits {
            timeout: Duration::from_secs(90),
            output_bytes: 65_536,
            address_space_bytes: UNLIMITED_ADDRESS_SPACE,
        },
        workspace_lock,
        sandbox: SandboxPolicy::Direct {
            readonly_stdin: true,
        },
    }
}
