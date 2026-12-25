use std::{
    env,
    ffi::OsString,
    fs,
    path::{Component, Path, PathBuf},
    process::ExitCode,
    time::{Duration, SystemTime},
};
#[cfg(target_os = "linux")]
mod node_cli;
#[cfg(target_os = "linux")]
mod service;

const DEFAULT_HEARTBEAT_FILE: &str = "/tmp/proofmesh-heartbeat";
const DEFAULT_HEALTHCHECK_MAX_AGE_SECS: u64 = 120;

const USAGE: &str = concat!(
    "Usage: pm-worker --version\n",
    "       pm-worker --healthcheck [--max-age SECS]\n",
    "       pm-worker (--service | --service-once) [--url URL] [--plans DIR] [--worker-id ID] [--display-name NAME] ",
    "[--capability CAP] [--environment ENV] [--poll-ms MS] [--renew-secs SECS] [--drain-timeout-secs SECS] (Linux only)\n",
    "       pm-worker (--personal | --shared-drafts) [--once] [--url URL] [--worker-id ID] ",
    "[--token-file PATH] [--backend lean] [--tier basic] (Linux only)\n",
    "       pm-worker --bundle-info\n",
    "       pm-worker --probe-host --url URL --worker-id ID\n",
    "PAT workers derive their worker_id (draft-<12hex>) from the token; leave --worker-id / PM_VERIFY_WORKER_ID unset (if set, it must match the derived ID) and use --display-name / PM_VERIFY_DISPLAY_NAME for labels.\n",
    "Probe requires a literal loopback Host and PROOFMESH_TOKEN; a returned job is left to expire."
);

pub(crate) fn resolve_heartbeat_path() -> PathBuf {
    resolve_heartbeat_path_from(
        env::var_os("PM_VERIFY_HEARTBEAT_FILE"),
        env::var_os("PROOFMESH_HEARTBEAT_FILE"),
    )
}

fn resolve_heartbeat_path_from(primary: Option<OsString>, fallback: Option<OsString>) -> PathBuf {
    primary
        .filter(|v| !v.is_empty())
        .or_else(|| fallback.filter(|v| !v.is_empty()))
        .map_or_else(|| PathBuf::from(DEFAULT_HEARTBEAT_FILE), PathBuf::from)
}

fn is_safe_abs_heartbeat_path(path: &Path) -> bool {
    path.is_absolute() && !path.components().any(|c| matches!(c, Component::ParentDir))
}

fn parse_healthcheck_max_age(
    mut args: impl Iterator<Item = String>,
) -> Result<Duration, &'static str> {
    let mut max_age_secs: Option<u64> = None;
    while let Some(flag) = args.next() {
        if flag != "--max-age" {
            return Err("unknown healthcheck flag");
        }
        if max_age_secs.is_some() {
            return Err("duplicate --max-age flag");
        }
        let Some(raw) = args.next().filter(|s| !s.is_empty() && !s.starts_with('-')) else {
            return Err("missing or invalid --max-age value");
        };
        let secs = raw
            .parse::<u64>()
            .ok()
            .filter(|&v| v > 0)
            .ok_or("invalid --max-age value")?;
        max_age_secs = Some(secs);
    }
    Ok(Duration::from_secs(
        max_age_secs.unwrap_or(DEFAULT_HEALTHCHECK_MAX_AGE_SECS),
    ))
}

fn check_heartbeat(path: &Path, max_age: Duration, now: SystemTime) -> bool {
    if !is_safe_abs_heartbeat_path(path) {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    let Ok(modified) = meta.modified() else {
        return false;
    };
    match now.duration_since(modified) {
        Ok(age) => age <= max_age,
        Err(err) => err.duration() <= Duration::from_secs(5),
    }
}

fn healthcheck_exit_code(args: impl Iterator<Item = String>, path: &Path, now: SystemTime) -> u8 {
    let max_age = match parse_healthcheck_max_age(args) {
        Ok(age) => age,
        Err(err) => {
            eprintln!("healthcheck argument error: {err}");
            return 2;
        }
    };
    if check_heartbeat(path, max_age, now) {
        0
    } else {
        1
    }
}

fn main() -> ExitCode {
    if env::args().nth(1).as_deref() == Some("--healthcheck") {
        let path = resolve_heartbeat_path();
        return ExitCode::from(healthcheck_exit_code(
            env::args().skip(2),
            &path,
            SystemTime::now(),
        ));
    }
    #[cfg(target_os = "linux")]
    if matches!(
        env::args().nth(1).as_deref(),
        Some("--service" | "--service-once")
    ) {
        let mut service_args = env::args().skip(1);
        let continuous = service_args.next().as_deref() == Some("--service");
        let rest: Vec<String> = service_args.collect();
        if rest.len() == 1 && matches!(rest[0].as_str(), "-h" | "--help") {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        let options = match service::Options::parse(rest.into_iter()) {
            Ok(opts) => opts,
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(2);
            }
        };
        return match service::run(options, continuous) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("{err}");
                if matches!(err, service::ServiceError::Config(_)) {
                    ExitCode::from(2)
                } else if matches!(err, service::ServiceError::Unavailable(_)) {
                    ExitCode::from(75)
                } else {
                    ExitCode::FAILURE
                }
            }
        };
    }
    let mut args = env::args().skip(1);
    #[cfg(target_os = "linux")]
    if matches!(
        env::args().nth(1).as_deref(),
        Some("--personal" | "--shared-drafts")
    ) {
        let shared = args.next().as_deref() == Some("--shared-drafts");
        let Some(options) = node_cli::Options::parse(args) else {
            return usage();
        };
        return match node_cli::run(options, shared) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        };
    }
    let mut probe = false;
    let mut url = None;
    let mut worker = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            #[cfg(target_os = "linux")]
            "--bundle-info"
                if !probe && url.is_none() && worker.is_none() && args.next().is_none() =>
            {
                return match node_cli::bundle() {
                    Ok(doc) => {
                        println!("{doc}");
                        ExitCode::SUCCESS
                    }
                    Err(_) => ExitCode::FAILURE,
                };
            }
            "--version" => {
                println!("{}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "--probe-host" => probe = true,
            "--url" | "--worker-id" => {
                let Some(v) = args.next().filter(|s| !s.starts_with('-')) else {
                    return usage();
                };
                if arg == "--url" {
                    url = Some(v);
                } else {
                    worker = Some(v);
                }
            }
            _ => return usage(),
        }
    }
    let (true, Some(url), Some(worker), Ok(token)) =
        (probe, url, worker, env::var("PROOFMESH_TOKEN"))
    else {
        return usage();
    };
    match pm_worker::transport::probe_loopback(&url, &worker, &token) {
        Ok(report) => {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            if report["ok"] == true {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(_) => usage(),
    }
}
fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use super::{healthcheck_exit_code, resolve_heartbeat_path_from, DEFAULT_HEARTBEAT_FILE};
    use std::{
        ffi::OsString,
        fs::{self, File},
        path::PathBuf,
        time::{Duration, SystemTime},
    };

    fn args(items: &[&str]) -> std::vec::IntoIter<String> {
        items
            .iter()
            .copied()
            .map(str::to_owned)
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[test]
    fn healthcheck_returns_zero_for_fresh_file_and_one_for_stale_or_missing() {
        let dir = tempfile::tempdir().unwrap();
        let hb = dir.path().join("heartbeat");
        let now = SystemTime::now();

        assert_eq!(healthcheck_exit_code(args(&[]), &hb, now), 1);

        fs::write(&hb, b"12345\n").unwrap();
        let fresh_now = SystemTime::now();
        assert_eq!(healthcheck_exit_code(args(&[]), &hb, fresh_now), 0);
        assert_eq!(
            healthcheck_exit_code(args(&["--max-age", "30"]), &hb, fresh_now),
            0
        );

        let stale_mtime = fresh_now - Duration::from_secs(125);
        File::options()
            .write(true)
            .open(&hb)
            .unwrap()
            .set_modified(stale_mtime)
            .unwrap();
        assert_eq!(healthcheck_exit_code(args(&[]), &hb, fresh_now), 1);
        assert_eq!(
            healthcheck_exit_code(args(&["--max-age", "60"]), &hb, fresh_now),
            1
        );
        assert_eq!(
            healthcheck_exit_code(args(&["--max-age", "180"]), &hb, fresh_now),
            0
        );

        assert_eq!(healthcheck_exit_code(args(&[]), dir.path(), fresh_now), 1);

        #[cfg(unix)]
        {
            let link = dir.path().join("heartbeat-link");
            std::os::unix::fs::symlink(&hb, &link).unwrap();
            assert_eq!(
                healthcheck_exit_code(args(&["--max-age", "180"]), &link, fresh_now),
                1
            );
        }
    }

    #[test]
    fn healthcheck_returns_two_on_invalid_max_age_or_flags() {
        let dir = tempfile::tempdir().unwrap();
        let hb = dir.path().join("heartbeat");
        fs::write(&hb, b"1\n").unwrap();
        let now = SystemTime::now();

        for bad in [
            &["--max-age"][..],
            &["--max-age", "0"][..],
            &["--max-age", "-5"][..],
            &["--max-age", "abc"][..],
            &["--max-age", "60", "--max-age", "30"][..],
            &["--unknown"][..],
        ] {
            assert_eq!(healthcheck_exit_code(args(bad), &hb, now), 2, "{bad:?}");
        }
    }

    #[test]
    fn resolve_heartbeat_path_prefers_pm_verify_then_proofmesh_then_default() {
        assert_eq!(
            resolve_heartbeat_path_from(
                Some(OsString::from("/tmp/primary")),
                Some(OsString::from("/tmp/fallback")),
            ),
            PathBuf::from("/tmp/primary")
        );
        assert_eq!(
            resolve_heartbeat_path_from(
                Some(OsString::from("")),
                Some(OsString::from("/tmp/fallback")),
            ),
            PathBuf::from("/tmp/fallback")
        );
        assert_eq!(
            resolve_heartbeat_path_from(None, Some(OsString::from("/tmp/fallback"))),
            PathBuf::from("/tmp/fallback")
        );
        assert_eq!(
            resolve_heartbeat_path_from(None, Some(OsString::from(""))),
            PathBuf::from(DEFAULT_HEARTBEAT_FILE)
        );
        assert_eq!(
            resolve_heartbeat_path_from(None, None),
            PathBuf::from(DEFAULT_HEARTBEAT_FILE)
        );
    }
}
