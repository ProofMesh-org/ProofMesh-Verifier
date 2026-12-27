use pm_verifier_contract::protocol::{Receipt, Request, MAX_PREVIEW_BYTES};
use pm_verifier_contract::queue::{QueueStore, TrustPolicy};
use serde_json::json;
use std::env;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

fn read_limited_stdin(limit: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let max_read = (limit as u64).saturating_add(1);
    io::stdin()
        .take(max_read)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("read stdin failed: {err}"))?;
    if bytes.len() > limit {
        return Err(format!("stdin exceeds {limit} byte limit"));
    }
    Ok(bytes)
}

fn take_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn set_once<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate flag {flag}"));
    }
    *slot = Some(value);
    Ok(())
}

fn parse_u64_flag(args: &[String], idx: &mut usize, flag: &str) -> Result<u64, String> {
    let raw = take_value(args, idx, flag)?;
    raw.parse::<u64>()
        .map_err(|_| format!("invalid u64 value '{raw}' for {flag}"))
}

fn parse_u32_flag(args: &[String], idx: &mut usize, flag: &str) -> Result<u32, String> {
    let raw = take_value(args, idx, flag)?;
    raw.parse::<u32>()
        .map_err(|_| format!("invalid u32 value '{raw}' for {flag}"))
}

fn run_preview() -> Result<String, String> {
    let bytes = read_limited_stdin(MAX_PREVIEW_BYTES)?;
    let value = pm_verifier_contract::preview(&bytes).ok_or_else(|| "invalid input".to_string())?;
    serde_json::to_string(&value).map_err(|err| format!("serialize output failed: {err}"))
}

fn run_enqueue(args: &[String]) -> Result<String, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut max_attempts: Option<u32> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                let v = take_value(args, &mut i, "--state-dir")?;
                set_once(&mut state_dir, PathBuf::from(v), "--state-dir")?;
            }
            "--max-attempts" => {
                let v = parse_u32_flag(args, &mut i, "--max-attempts")?;
                set_once(&mut max_attempts, v, "--max-attempts")?;
            }
            other => return Err(format!("unknown or unexpected argument '{other}'")),
        }
        i += 1;
    }
    let dir = state_dir.ok_or_else(|| "missing required --state-dir".to_string())?;
    let bytes = read_limited_stdin(MAX_PREVIEW_BYTES)?;
    let req: Request =
        serde_json::from_slice(&bytes).map_err(|err| format!("invalid request JSON: {err}"))?;
    let store = match max_attempts {
        Some(n) => QueueStore::with_max_attempts(&dir, n).map_err(|err| err.to_string())?,
        None => QueueStore::in_state_dir(&dir),
    };
    let res = store
        .transact(|q| q.enqueue(req))
        .map_err(|err| err.to_string())?;
    serde_json::to_string(&res).map_err(|err| format!("serialize output failed: {err}"))
}

fn run_claim(args: &[String]) -> Result<String, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut worker: Option<String> = None;
    let mut now: Option<u64> = None;
    let mut ttl: Option<u64> = None;
    let mut capabilities: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                let v = take_value(args, &mut i, "--state-dir")?;
                set_once(&mut state_dir, PathBuf::from(v), "--state-dir")?;
            }
            "--worker" => {
                let v = take_value(args, &mut i, "--worker")?;
                set_once(&mut worker, v, "--worker")?;
            }
            "--now" => {
                let v = parse_u64_flag(args, &mut i, "--now")?;
                set_once(&mut now, v, "--now")?;
            }
            "--ttl" => {
                let v = parse_u64_flag(args, &mut i, "--ttl")?;
                set_once(&mut ttl, v, "--ttl")?;
            }
            "--capability" => {
                capabilities.push(take_value(args, &mut i, "--capability")?);
            }
            other => return Err(format!("unknown or unexpected argument '{other}'")),
        }
        i += 1;
    }
    let dir = state_dir.ok_or_else(|| "missing required --state-dir".to_string())?;
    let worker = worker.ok_or_else(|| "missing required --worker".to_string())?;
    let now = now.ok_or_else(|| "missing required --now".to_string())?;
    let ttl = ttl.ok_or_else(|| "missing required --ttl".to_string())?;

    let store = QueueStore::in_state_dir(&dir);
    let lease = store
        .transact(|q| q.claim(&worker, &capabilities, now, ttl))
        .map_err(|err| err.to_string())?;
    let out = match lease {
        Some(lease) => json!({"status": "claimed", "lease": lease}),
        None => json!({"status": "empty", "lease": null}),
    };
    serde_json::to_string(&out).map_err(|err| format!("serialize output failed: {err}"))
}

fn run_renew(args: &[String]) -> Result<String, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut request_id: Option<String> = None;
    let mut lease_id: Option<String> = None;
    let mut worker: Option<String> = None;
    let mut now: Option<u64> = None;
    let mut ttl: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                let v = take_value(args, &mut i, "--state-dir")?;
                set_once(&mut state_dir, PathBuf::from(v), "--state-dir")?;
            }
            "--request-id" => {
                let v = take_value(args, &mut i, "--request-id")?;
                set_once(&mut request_id, v, "--request-id")?;
            }
            "--lease-id" => {
                let v = take_value(args, &mut i, "--lease-id")?;
                set_once(&mut lease_id, v, "--lease-id")?;
            }
            "--worker" => {
                let v = take_value(args, &mut i, "--worker")?;
                set_once(&mut worker, v, "--worker")?;
            }
            "--now" => {
                let v = parse_u64_flag(args, &mut i, "--now")?;
                set_once(&mut now, v, "--now")?;
            }
            "--ttl" => {
                let v = parse_u64_flag(args, &mut i, "--ttl")?;
                set_once(&mut ttl, v, "--ttl")?;
            }
            other => return Err(format!("unknown or unexpected argument '{other}'")),
        }
        i += 1;
    }
    let dir = state_dir.ok_or_else(|| "missing required --state-dir".to_string())?;
    let request_id = request_id.ok_or_else(|| "missing required --request-id".to_string())?;
    let lease_id = lease_id.ok_or_else(|| "missing required --lease-id".to_string())?;
    let worker = worker.ok_or_else(|| "missing required --worker".to_string())?;
    let now = now.ok_or_else(|| "missing required --now".to_string())?;
    let ttl = ttl.ok_or_else(|| "missing required --ttl".to_string())?;

    let store = QueueStore::in_state_dir(&dir);
    let lease = store
        .transact(|q| q.renew(&request_id, &lease_id, &worker, now, ttl))
        .map_err(|err| err.to_string())?;
    serde_json::to_string(&json!({"status": "renewed", "lease": lease}))
        .map_err(|err| format!("serialize output failed: {err}"))
}

fn run_reap(args: &[String]) -> Result<String, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut now: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                let v = take_value(args, &mut i, "--state-dir")?;
                set_once(&mut state_dir, PathBuf::from(v), "--state-dir")?;
            }
            "--now" => {
                let v = parse_u64_flag(args, &mut i, "--now")?;
                set_once(&mut now, v, "--now")?;
            }
            other => return Err(format!("unknown or unexpected argument '{other}'")),
        }
        i += 1;
    }
    let dir = state_dir.ok_or_else(|| "missing required --state-dir".to_string())?;
    let now = now.ok_or_else(|| "missing required --now".to_string())?;

    let store = QueueStore::in_state_dir(&dir);
    let summary = store
        .transact(|q| q.reap_expired(now))
        .map_err(|err| err.to_string())?;
    serde_json::to_string(&summary).map_err(|err| format!("serialize output failed: {err}"))
}

fn run_complete(args: &[String]) -> Result<String, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut now: Option<u64> = None;
    let mut offline_only = false;
    let mut trusted_executor: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                let v = take_value(args, &mut i, "--state-dir")?;
                set_once(&mut state_dir, PathBuf::from(v), "--state-dir")?;
            }
            "--now" => {
                let v = parse_u64_flag(args, &mut i, "--now")?;
                set_once(&mut now, v, "--now")?;
            }
            "--offline-only" => {
                if offline_only {
                    return Err("duplicate flag --offline-only".to_string());
                }
                offline_only = true;
            }
            "--trusted-executor" => {
                let v = take_value(args, &mut i, "--trusted-executor")?;
                set_once(&mut trusted_executor, v, "--trusted-executor")?;
            }
            other => return Err(format!("unknown or unexpected argument '{other}'")),
        }
        i += 1;
    }
    if offline_only && trusted_executor.is_some() {
        return Err("--offline-only and --trusted-executor are mutually exclusive".to_string());
    }
    let dir = state_dir.ok_or_else(|| "missing required --state-dir".to_string())?;
    let now = now.ok_or_else(|| "missing required --now".to_string())?;
    let policy = match trusted_executor {
        Some(worker) => TrustPolicy::with_trusted_executor(&worker).map_err(|e| e.to_string())?,
        None => TrustPolicy::offline_only(),
    };
    let bytes = read_limited_stdin(MAX_PREVIEW_BYTES)?;
    let receipt: Receipt =
        serde_json::from_slice(&bytes).map_err(|err| format!("invalid receipt JSON: {err}"))?;

    let store = QueueStore::in_state_dir(&dir);
    let result = store
        .transact(|q| q.complete(receipt, &policy, now))
        .map_err(|err| err.to_string())?;
    serde_json::to_string(&result).map_err(|err| format!("serialize output failed: {err}"))
}

fn run_status(args: &[String]) -> Result<String, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut request_id: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                let v = take_value(args, &mut i, "--state-dir")?;
                set_once(&mut state_dir, PathBuf::from(v), "--state-dir")?;
            }
            "--request-id" => {
                let v = take_value(args, &mut i, "--request-id")?;
                set_once(&mut request_id, v, "--request-id")?;
            }
            other => return Err(format!("unknown or unexpected argument '{other}'")),
        }
        i += 1;
    }
    let dir = state_dir.ok_or_else(|| "missing required --state-dir".to_string())?;
    let request_id = request_id.ok_or_else(|| "missing required --request-id".to_string())?;

    let store = QueueStore::in_state_dir(&dir);
    let view = store
        .read(|q| q.status(&request_id))
        .map_err(|err| err.to_string())?;
    serde_json::to_string(&view).map_err(|err| format!("serialize output failed: {err}"))
}

fn dispatch(args: &[String]) -> Result<String, String> {
    if args.is_empty() {
        return run_preview();
    }
    match args[0].as_str() {
        "preview" => {
            if args.len() != 1 {
                return Err(format!("unexpected argument '{}'", args[1]));
            }
            run_preview()
        }
        "enqueue" => run_enqueue(&args[1..]),
        "claim" => run_claim(&args[1..]),
        "renew" => run_renew(&args[1..]),
        "reap" => run_reap(&args[1..]),
        "complete" => run_complete(&args[1..]),
        "status" => run_status(&args[1..]),
        other => Err(format!("unknown command '{other}'")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match dispatch(&args) {
        Ok(output) => {
            if !output.is_empty() {
                println!("{output}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}
