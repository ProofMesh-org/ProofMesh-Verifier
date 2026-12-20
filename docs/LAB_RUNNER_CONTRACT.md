# Lab Runner Contract v1

`pm-verifier-server` accepts Lean jobs and external runner jobs through the same queue boundary. External runners must use the JSON schemas in `contracts/runner-v1/`. Hosts must compute SHA-256 over the canonical UTF-8 JSON bytes used for `config` and result payloads. Artifact paths are validated before any file is opened, and path traversal, absolute paths, backslashes, and malformed lower-case digests are rejected. A runner operating offline cannot create a `passed` result. The worker submits diagnostic receipts with `trusted=false`, or an HMAC-signed authoritative receipt only when it holds the separate executor token.

The durable JSON queue is the default backend. Its claim operation is one locked transaction, which is the same operation a PostgreSQL adapter must implement with `FOR UPDATE SKIP LOCKED`, lease expiry reclaim, and the request/delivery idempotency key.
