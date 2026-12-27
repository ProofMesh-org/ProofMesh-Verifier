#!/usr/bin/env python3
"""Freeze-only Rust LOC ratchet gate for ProofMesh-Verifier (C-060 / DEC-36).

Enforces:
- Every non-ratcheted or new *.rs file stays <= defaults.max_lines (1000).
- Every surviving >1000L file pinned in [ratchet] stays <= its frozen cap.
- Every [ratchet] entry points to an existing *.rs file with cap > defaults.max_lines.
- Prints a non-blocking hint to stderr when a ratcheted file shrinks by more than
  shrink_hint_margin lines (or drops to <= defaults.max_lines so it can be removed).

Stdlib-only; supports Python 3.10+ (uses tomllib on 3.11+ with a strict fallback).
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # Python 3.10 stdlib fallback
    tomllib = None

SKIP_DIRS = frozenset(
    {".git", "target", ".cargo", ".venv", "venv", "node_modules", "__pycache__"}
)
ALLOWED_SECTIONS = frozenset({"defaults", "ratchet"})
ALLOWED_DEFAULT_KEYS = frozenset({"max_lines", "shrink_hint_margin"})
BARE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")
INT_RE = re.compile(r"^[0-9](?:_?[0-9])*$")


def _strip_comment(line: str) -> str:
    in_double = False
    in_single = False
    escaped = False
    for idx, ch in enumerate(line):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "#":
                return line[:idx]
    return line


def _parse_key(raw: str, lineno: int) -> str:
    raw = raw.strip()
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        try:
            key = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {lineno}: invalid quoted key {raw!r}: {exc}") from exc
        if not isinstance(key, str):
            raise ValueError(f"line {lineno}: key must be a string")
        return key
    if raw.startswith("'") and raw.endswith("'") and len(raw) >= 2:
        inner = raw[1:-1]
        if "'" in inner:
            raise ValueError(f"line {lineno}: invalid literal key {raw!r}")
        return inner
    if BARE_KEY_RE.match(raw):
        return raw
    raise ValueError(f"line {lineno}: invalid TOML key {raw!r}")


def _split_key_value(line: str, lineno: int) -> tuple[str, str]:
    in_double = False
    in_single = False
    escaped = False
    for idx, ch in enumerate(line):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "=":
                return line[:idx], line[idx + 1 :]
    raise ValueError(f"line {lineno}: expected 'key = value'")


def _parse_simple_toml(text: str) -> dict[str, dict[str, int]]:
    data: dict[str, dict[str, int]] = {}
    current: dict[str, int] | None = None
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = _strip_comment(raw_line).strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            if not BARE_KEY_RE.match(section):
                raise ValueError(f"line {lineno}: invalid section header [{section}]")
            if section in data:
                raise ValueError(f"line {lineno}: duplicate section [{section}]")
            current = {}
            data[section] = current
            continue
        if current is None:
            raise ValueError(f"line {lineno}: key/value outside any [section]")
        raw_key, raw_val = _split_key_value(line, lineno)
        key = _parse_key(raw_key, lineno)
        val_str = raw_val.strip()
        if not INT_RE.match(val_str):
            raise ValueError(
                f"line {lineno}: expected non-negative integer for {key!r}, got {val_str!r}"
            )
        if key in current:
            raise ValueError(f"line {lineno}: duplicate key {key!r}")
        current[key] = int(val_str.replace("_", ""))
    return data


def load_config(config_path: Path) -> tuple[int, int, dict[str, int]]:
    if not config_path.is_file():
        raise ValueError(f"missing ratchet config: {config_path}")
    raw_text = config_path.read_text(encoding="utf-8")
    if tomllib is not None:
        parsed = tomllib.loads(raw_text)
    else:
        parsed = _parse_simple_toml(raw_text)

    if not isinstance(parsed, dict):
        raise ValueError("ratchet config root must be a table")
    unknown_sections = sorted(set(parsed.keys()) - ALLOWED_SECTIONS)
    if unknown_sections:
        raise ValueError(f"unknown top-level section(s): {', '.join(unknown_sections)}")

    defaults = parsed.get("defaults", {})
    if not isinstance(defaults, dict):
        raise ValueError("[defaults] must be a table")
    unknown_defaults = sorted(set(defaults.keys()) - ALLOWED_DEFAULT_KEYS)
    if unknown_defaults:
        raise ValueError(f"unknown key(s) in [defaults]: {', '.join(unknown_defaults)}")

    max_lines = defaults.get("max_lines", 1000)
    shrink_hint_margin = defaults.get("shrink_hint_margin", 50)
    if type(max_lines) is not int or max_lines <= 0:
        raise ValueError(
            f"[defaults].max_lines must be a positive integer, got {max_lines!r}"
        )
    if type(shrink_hint_margin) is not int or shrink_hint_margin < 0:
        raise ValueError(
            f"[defaults].shrink_hint_margin must be a non-negative integer, got {shrink_hint_margin!r}"
        )

    raw_ratchet = parsed.get("ratchet", {})
    if not isinstance(raw_ratchet, dict):
        raise ValueError("[ratchet] must be a table")
    ratchet: dict[str, int] = {}
    for rel_path, cap in raw_ratchet.items():
        if not isinstance(rel_path, str) or not rel_path.endswith(".rs"):
            raise ValueError(f"[ratchet] key must be a relative .rs path, got {rel_path!r}")
        if (
            rel_path.startswith("/")
            or "\\" in rel_path
            or ".." in Path(rel_path).parts
            or Path(rel_path).as_posix() != rel_path
        ):
            raise ValueError(
                f"[ratchet] key must be a normalized relative POSIX path: {rel_path!r}"
            )
        if type(cap) is not int or cap <= max_lines:
            raise ValueError(
                f"[ratchet] cap for {rel_path!r} must be an integer > {max_lines}, got {cap!r}"
            )
        ratchet[rel_path] = cap
    return max_lines, shrink_hint_margin, ratchet


def count_lines(path: Path) -> int:
    data = path.read_bytes()
    if not data:
        return 0
    return data.count(b"\n") + (0 if data.endswith(b"\n") else 1)


def collect_rust_files(root: Path) -> list[tuple[str, Path]]:
    found: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        base = Path(dirpath)
        for name in sorted(filenames):
            if name.endswith(".rs"):
                full = base / name
                rel = full.relative_to(root).as_posix()
                found.append((rel, full))
    found.sort(key=lambda item: item[0])
    return found


def check_repo(root: Path, config_path: Path) -> int:
    try:
        max_lines, shrink_hint_margin, ratchet = load_config(config_path)
    except Exception as exc:
        print(f"ERROR: invalid LOC ratchet config ({config_path}): {exc}", file=sys.stderr)
        return 1

    rust_files = collect_rust_files(root)
    if not rust_files:
        print(f"ERROR: no *.rs files found under {root}", file=sys.stderr)
        return 1

    violations: list[str] = []
    hints: list[str] = []
    seen_paths: set[str] = set()

    for rel_path, full_path in rust_files:
        seen_paths.add(rel_path)
        try:
            resolved = full_path.resolve(strict=True)
            if not resolved.is_relative_to(root):
                violations.append(f"{rel_path}: symlink resolves outside repository root")
                continue
            lines = count_lines(full_path)
        except OSError as exc:
            violations.append(f"{rel_path}: failed to read file: {exc}")
            continue

        cap = ratchet.get(rel_path, max_lines)
        if lines > cap:
            kind = "ratchet cap" if rel_path in ratchet else "default cap"
            violations.append(
                f"{rel_path}: {lines} lines exceeds {kind} {cap} (+{lines - cap})"
            )
        elif rel_path in ratchet:
            if lines <= max_lines:
                hints.append(
                    f"{rel_path}: now {lines} lines (<= default cap {max_lines}); "
                    f"remove from [ratchet] in {config_path.name}"
                )
            elif lines < cap - shrink_hint_margin:
                hints.append(
                    f"{rel_path}: shrank to {lines} lines (ratchet cap {cap}, -{cap - lines}); "
                    f"lower its cap in {config_path.name}"
                )

    for rel_path in sorted(ratchet):
        if rel_path not in seen_paths:
            violations.append(
                f"{rel_path}: stale [ratchet] entry in {config_path.name} (file no longer exists)"
            )

    for hint in hints:
        print(f"HINT: {hint}", file=sys.stderr)

    if violations:
        print("Rust LOC ratchet check FAILED:", file=sys.stderr)
        for item in violations:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(
        f"Rust LOC ratchet check OK: {len(rust_files)} *.rs files verified "
        f"(default <= {max_lines}L, {len(ratchet)} frozen >{max_lines}L file(s))."
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Enforce Rust per-file LOC ratchet.")
    parser.add_argument(
        "--root",
        type=Path,
        default=repo_root,
        help="Repository root directory to scan (default: repo root)",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to loc-ratchet.toml (default: <root>/loc-ratchet.toml)",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    config_path = (
        args.config if args.config is not None else root / "loc-ratchet.toml"
    ).resolve()
    return check_repo(root, config_path)


if __name__ == "__main__":
    raise SystemExit(main())
