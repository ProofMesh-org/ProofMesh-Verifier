use pm_worker::run_once;
use std::{env, path::PathBuf, process::ExitCode};
fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let mut url = "http://127.0.0.1:8787".into();
    let mut worker_token = None;
    let mut receipt_token = None;
    let mut worker = "worker-1".into();
    let mut lean = PathBuf::from("lean");
    let mut workdir = std::env::current_dir().unwrap();
    let mut trusted = false;
    let mut secret = None;
    let mut once = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--url" => url = args.next().unwrap_or_default(),
            "--token" => {
                let value = args.next();
                worker_token = value.clone();
                receipt_token = value;
            }
            "--worker-token" => worker_token = args.next(),
            "--executor-token" => receipt_token = args.next(),
            "--worker-id" => worker = args.next().unwrap_or_default(),
            "--lean" => lean = PathBuf::from(args.next().unwrap_or_default()),
            "--workdir" => workdir = PathBuf::from(args.next().unwrap_or_default()),
            "--trusted-executor" => trusted = true,
            "--hmac-secret" => secret = args.next(),
            "--once" => once = true,
            "--help" | "-h" => {
                println!("pm-worker --url URL --worker-token TOKEN --executor-token TOKEN --worker-id ID --lean PATH --workdir DIR [--trusted-executor --hmac-secret SECRET] [--once]");
                return ExitCode::SUCCESS;
            }
            _ => {
                eprintln!("unknown argument {a}");
                return ExitCode::from(2);
            }
        }
    }
    let Some(worker_token) = worker_token.or_else(|| env::var("PM_VERIFIER_WORKER_TOKEN").ok())
    else {
        eprintln!("missing --token");
        return ExitCode::from(2);
    };
    let receipt_token = receipt_token
        .or_else(|| env::var("PM_VERIFIER_EXECUTOR_TOKEN").ok())
        .unwrap_or_else(|| worker_token.clone());
    let key = secret.map(String::into_bytes);
    loop {
        match run_once(
            &url,
            &worker_token,
            &receipt_token,
            &worker,
            &lean,
            &workdir,
            trusted,
            key.as_deref(),
        ) {
            Ok(found) => {
                if !found || once {
                    return ExitCode::SUCCESS;
                }
            }
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}
