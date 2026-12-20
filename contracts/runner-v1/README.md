# Lab Runner Contract v1

A job carries a canonical JSON configuration and its lower-case SHA-256 digest in `config_sha256`. A result carries the canonical result digest in `result_sha256`. Artifact paths are relative, use `/`, and must contain no `.` or `..` path component. The verifier rejects an offline result that claims `passed`. Runner failures map to `failed` with a `failure_class`, while malformed or unsafe input maps to `rejected`.

The Rust contract crate exposes the same validation through `validate_runner_job` and `validate_runner_result`.
