//! Linux personal node entry point. No credentials in argv, output or the journal.
use pm_executor::{verification::Verifier, Limits, TrustedBaseline};
use pm_worker::{
    personal::{Outcome, Personal},
    transport::Host,
    Error,
};
use std::{
    env,
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Release);
}
fn required(key: &str) -> Result<String, Error> {
    env::var(key)
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or(Error::Configuration)
}
fn directory(key: &str) -> Result<PathBuf, Error> {
    let p = PathBuf::from(required(key)?);
    if !p.is_absolute() || p.canonicalize().as_ref().ok() != Some(&p) || !p.is_dir() {
        return Err(Error::Configuration);
    }
    Ok(p)
}
fn credential(path: String) -> Result<String, Error> {
    let p = PathBuf::from(path);
    if !p.is_absolute() {
        return Err(Error::Configuration);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
        .map_err(|_| Error::Configuration)?;
    let meta = file.metadata().map_err(|_| Error::Configuration)?;
    if !meta.is_file() || meta.mode() & 0o077 != 0 {
        return Err(Error::Configuration);
    }
    let mut token = String::new();
    file.take(4097)
        .read_to_string(&mut token)
        .map_err(|_| Error::Configuration)?;
    if token.len() > 4096 {
        return Err(Error::Configuration);
    }
    Ok(token.trim_end_matches(['\n', '\r']).to_owned())
}
#[derive(Default)]
pub struct Options {
    once: bool,
    url: Option<String>,
    token: Option<String>,
    worker: Option<String>,
}
impl Options {
    pub fn parse(mut args: impl Iterator<Item = String>) -> Option<Self> {
        let mut options = Self::default();
        let mut seen = std::collections::BTreeSet::new();
        while let Some(flag) = args.next() {
            if !seen.insert(flag.clone()) {
                return None;
            }
            if flag == "--once" {
                options.once = true;
                continue;
            }
            let value = args
                .next()
                .filter(|s| !s.is_empty() && !s.starts_with('-'))?;
            match flag.as_str() {
                "--url" => options.url = Some(value),
                "--worker-id" => options.worker = Some(value),
                "--token-file" => options.token = Some(value),
                "--backend" if value == "lean" => {}
                "--tier" if value == "basic" => {}
                _ => return None,
            }
        }
        Some(options)
    }
}
pub fn bundle() -> std::io::Result<serde_json::Value> {
    use sha2::{Digest, Sha256};
    let mut file = fs::File::open("/proc/self/exe")?;
    let mut digest = Sha256::new();
    let size = std::io::copy(&mut file, &mut digest)?;
    Ok(
        serde_json::json!({"schema":2,"worker_version":env!("CARGO_PKG_VERSION"),"protocol":{"min":1,"max":1},"artifact":"pm-worker","platform":env::consts::OS,"architecture":env::consts::ARCH,"runtime":{"backend":"lean","tier":"basic","only_own":true,"kinds":["L1"],"classes":["SHORT"]},"argv":["{artifact}","--personal","--url","{host}","--token-file","{token_file}","--backend","lean","--tier","basic"],"files":{"pm-worker":{"sha256":format!("{:x}",digest.finalize()),"size":size}}}),
    )
}
pub fn run(options: Options, shared: bool) -> Result<(), Error> {
    if required("PROOFMESH_WORKER_MODE")?
        != if shared {
            "isolated-shared-drafts"
        } else {
            "isolated-personal"
        }
    {
        return Err(Error::Configuration);
    }
    // SAFETY: the handlers only set a static lock-free atomic flag. Install
    // before the blocking HTTP client starts any threads.
    unsafe {
        for sig in [libc::SIGTERM, libc::SIGINT] {
            if libc::signal(sig, stop as *const () as libc::sighandler_t) == libc::SIG_ERR {
                return Err(Error::Configuration);
            }
        }
    }
    let state = directory("PROOFMESH_WORKER_STATE")?;
    let project = directory("PROOFMESH_LEAN_PROJECT")?;
    let bin = directory("PROOFMESH_LEAN_BIN")?;
    let meta = state.metadata().map_err(|_| Error::Configuration)?;
    // SAFETY: getuid takes no arguments and reads the invoking user ID.
    if meta.mode() & 0o077 != 0
        || meta.uid() != unsafe { libc::getuid() }
        || state.starts_with(&project)
        || project.starts_with(&state)
    {
        return Err(Error::Configuration);
    }
    let owner = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(state.join("worker.lock"))
        .map_err(|_| Error::Journal)?;
    use std::os::fd::AsRawFd;
    // SAFETY: owner stays open until shutdown, including the final completion.
    if !owner.metadata().is_ok_and(|m| m.is_file())
        || unsafe { libc::flock(owner.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
    {
        return Err(Error::Journal);
    }
    let pin = required("PROOFMESH_LEAN_TOOLCHAIN")?;
    let manifest = required("PROOFMESH_LAKE_MANIFEST_SHA256")?;
    let revision = required("PROOFMESH_PROJECT_REVISION")?;
    if fs::read_to_string(project.join(".proofmesh-revision"))
        .map_err(|_| Error::Configuration)?
        .trim()
        != revision
    {
        return Err(Error::Configuration);
    }
    let budget = if shared {
        if required("PROOFMESH_SHARED_SLOT_MEMORY")? != "16g" {
            return Err(Error::Configuration);
        }
        "16g"
    } else {
        "8g"
    };
    let (memory_mb, threads) = pm_executor::settings::Options::default()
        .with_preset("node")
        .and_then(|options| options.slot(budget, 1, None))
        .ok_or(Error::Configuration)?;
    let lake = bin.join("lake");
    let verifier = Verifier {
        lean: &bin.join("lean"),
        lake: Some(&lake),
        directory: &project,
        workspace_lock: &state.join("workspace.lock"),
        baseline: TrustedBaseline {
            lean_toolchain: &pin,
            lake_manifest_sha256: &manifest,
            project_revision: &revision,
        },
        threads,
        memory_mb,
        limits: Limits {
            timeout: Duration::from_secs(180),
            address_space_bytes: pm_executor::UNLIMITED_ADDRESS_SPACE,
            output_bytes: 1024 * 1024,
        },
        sandbox: pm_executor::SandboxPolicy::default(),
    };
    let host = Host::new(
        &options.url.map_or_else(|| required("PROOFMESH_URL"), Ok)?,
        &credential(
            options
                .token
                .map_or_else(|| required("PROOFMESH_TOKEN_FILE"), Ok)?,
        )?,
        Duration::from_secs(20),
    )?
    .with_completion_journal(&state.join("completions.sqlite"))?;
    let create = if shared {
        Personal::shared_drafts
    } else {
        Personal::new
    };
    let mut node = create(
        host,
        options
            .worker
            .map_or_else(|| required("PROOFMESH_WORKER_ID"), Ok)?,
        verifier,
    )?;
    let mut delay = 1;
    while !STOP.load(Ordering::Acquire) {
        let result = node.tick(&STOP);
        if STOP.load(Ordering::Acquire) {
            break;
        }
        let seconds = match result {
            Ok(outcome) => {
                println!(
                    "{}",
                    match outcome {
                        Outcome::Confirmed => "confirmed",
                        Outcome::Duplicate => "already_confirmed",
                        Outcome::Paused => "paused",
                        Outcome::Idle => "idle",
                    }
                );
                delay = 1;
                if options.once {
                    break;
                }
                if outcome == Outcome::Confirmed {
                    1
                } else {
                    10
                }
            }
            Err(Error::Transport | Error::Status(429 | 500..=599) | Error::NotReady)
                if !options.once =>
            {
                let wait = delay;
                delay = (delay * 2).min(60);
                wait
            }
            Err(e) => return Err(e),
        };
        for _ in 0..seconds * 10 {
            if STOP.load(Ordering::Acquire) {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
    Ok(())
}
