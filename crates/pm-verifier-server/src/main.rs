use pm_verifier_server::{redact_token, serve, Role, ServerConfig, Token};
use std::{env, net::SocketAddr, path::PathBuf, process::ExitCode};

fn next_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}
fn read_secret_file(path: &str) -> Result<String, String> {
    let metadata = std::fs::metadata(path).map_err(|_| "cannot read secret file".to_string())?;
    if !metadata.is_file() || metadata.len() > 64 * 1024 {
        return Err("invalid secret file".into());
    }
    let value = std::fs::read_to_string(path).map_err(|_| "cannot read secret file".to_string())?;
    Ok(value.trim_end_matches(['\r', '\n']).to_string())
}
fn parse_token(value: String, role: Role) -> Result<Token, String> {
    if value.is_empty() {
        Err("empty token".into())
    } else {
        Ok(Token { value, role })
    }
}
fn run() -> Result<ExitCode, String> {
    let mut args = env::args().skip(1);
    let mut bind = "127.0.0.1:8787".to_string();
    let mut state_dir = PathBuf::from("./verifier-state");
    let mut tokens = Vec::new();
    let mut allow_anon = false;
    let mut allow_non_loopback = false;
    let mut trusted = None;
    let mut hmac = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bind" => bind = next_value(&mut args, "--bind")?,
            "--state-dir" => state_dir = PathBuf::from(next_value(&mut args, "--state-dir")?),
            "--auth-token" => tokens.push(parse_token(
                next_value(&mut args, "--auth-token")?,
                Role::Admin,
            )?),
            "--submit-token" => tokens.push(parse_token(
                next_value(&mut args, "--submit-token")?,
                Role::Submit,
            )?),
            "--worker-token" => tokens.push(parse_token(
                next_value(&mut args, "--worker-token")?,
                Role::Worker,
            )?),
            "--executor-token" => tokens.push(parse_token(
                next_value(&mut args, "--executor-token")?,
                Role::Executor,
            )?),
            "--admin-token" => tokens.push(parse_token(
                next_value(&mut args, "--admin-token")?,
                Role::Admin,
            )?),
            "--trusted-executor" => trusted = Some(next_value(&mut args, "--trusted-executor")?),
            "--receipt-hmac-secret" => {
                hmac = Some(next_value(&mut args, "--receipt-hmac-secret")?.into_bytes())
            }
            "--receipt-hmac-secret-file" => {
                hmac = Some(
                    read_secret_file(&next_value(&mut args, "--receipt-hmac-secret-file")?)?
                        .into_bytes(),
                )
            }
            "--allow-anonymous-loopback" => allow_anon = true,
            "--allow-non-loopback-bind" => allow_non_loopback = true,
            "--help" | "-h" => {
                println!("pm-verifier-server --bind ADDR --state-dir DIR [--submit-token TOKEN --worker-token TOKEN --executor-token TOKEN --admin-token TOKEN] [--trusted-executor ID] [--receipt-hmac-secret SECRET]");
                return Ok(ExitCode::SUCCESS);
            }
            _ => return Err(format!("unknown argument {arg}")),
        }
    }
    for (name, file_name, role) in [
        (
            "PM_VERIFIER_SUBMIT_TOKEN",
            "PM_VERIFIER_SUBMIT_TOKEN_FILE",
            Role::Submit,
        ),
        (
            "PM_VERIFIER_WORKER_TOKEN",
            "PM_VERIFIER_WORKER_TOKEN_FILE",
            Role::Worker,
        ),
        (
            "PM_VERIFIER_EXECUTOR_TOKEN",
            "PM_VERIFIER_EXECUTOR_TOKEN_FILE",
            Role::Executor,
        ),
        (
            "PM_VERIFIER_ADMIN_TOKEN",
            "PM_VERIFIER_ADMIN_TOKEN_FILE",
            Role::Admin,
        ),
    ] {
        if !tokens.iter().any(|t| t.role == role) {
            if let Ok(path) = env::var(file_name) {
                tokens.push(parse_token(read_secret_file(&path)?, role)?);
            } else if let Ok(value) = env::var(name) {
                tokens.push(parse_token(value, role)?);
            }
        }
    }
    if hmac.is_none() {
        if let Ok(path) = env::var("PM_VERIFIER_RECEIPT_HMAC_SECRET_FILE") {
            hmac = Some(read_secret_file(&path)?.into_bytes())
        }
    }
    let bind: SocketAddr = bind
        .parse()
        .map_err(|_| "invalid bind address".to_string())?;
    let config = ServerConfig {
        bind,
        state_dir,
        tokens,
        allow_anonymous_loopback: allow_anon,
        allow_non_loopback_bind: allow_non_loopback,
        trusted_executor: trusted,
        receipt_hmac_secret: hmac,
    };
    if let Some(t) = config.tokens.first() {
        eprintln!(
            "configured {} token {}",
            t.role.name(),
            redact_token(&t.value)
        );
    }
    Ok(
        match tokio::runtime::Runtime::new()
            .map_err(|_| "runtime initialization failed".to_string())?
            .block_on(serve(config))
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        },
    )
}
fn main() {
    match run() {
        Ok(code) => std::process::exit(if code == ExitCode::SUCCESS { 0 } else { 1 }),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2)
        }
    }
}
