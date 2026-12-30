#!/usr/bin/env python3
"""Create and update non-secret setup metadata and private runtime env files."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import tempfile
from pathlib import Path


def write_atomic(path: Path, content: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        os.replace(temporary, path)
        os.chmod(path, mode)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def read_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        values[name] = value
    return values


def render_env(values: dict[str, str], header: str) -> str:
    lines = [f"# {header}", "# Generated locally by setup.sh. Do not commit or log this file."]
    lines.extend(f"{name}={values[name]}" for name in sorted(values))
    return "\n".join(lines) + "\n"


def secret_or_existing(values: dict[str, str], name: str, byte_count: int) -> str:
    current = values.get(name, "")
    if current:
        return current
    return secrets.token_hex(byte_count)


def ensure_dvwa_env(args: argparse.Namespace) -> None:
    path = Path(args.output)
    existing = read_env(path)
    values = {
        "DVWA_DB_PASSWORD": secret_or_existing(existing, "DVWA_DB_PASSWORD", 24),
        "DVWA_DB_ROOT_PASSWORD": secret_or_existing(existing, "DVWA_DB_ROOT_PASSWORD", 24),
        "DVWA_IMAGE_REF": args.dvwa_image_ref,
        "MARIADB_IMAGE_REF": args.mariadb_image_ref,
    }
    write_atomic(path, render_env(values, "Local DVWA credentials and pinned images"), 0o600)


def get_version(args: argparse.Namespace) -> None:
    path = Path(args.file)
    if not path.exists():
        return
    data = json.loads(path.read_text(encoding="utf-8"))
    component = data.get(args.component, {})
    if isinstance(component, dict):
        value = component.get(args.key, "")
        if isinstance(value, str):
            print(value)


def record_version(args: argparse.Namespace) -> None:
    path = Path(args.file)
    data: dict[str, object] = {}
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
    component = data.setdefault(args.component, {})
    if not isinstance(component, dict):
        raise SystemExit(f"component {args.component!r} is not an object")
    for assignment in args.values:
        if "=" not in assignment:
            raise SystemExit(f"expected key=value, received {assignment!r}")
        name, value = assignment.split("=", 1)
        component[name] = value
    write_atomic(path, json.dumps(data, indent=2, sort_keys=True) + "\n", 0o600)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)

    dvwa = subparsers.add_parser("ensure-dvwa-env")
    dvwa.add_argument("--output", required=True)
    dvwa.add_argument("--dvwa-image-ref", required=True)
    dvwa.add_argument("--mariadb-image-ref", required=True)
    dvwa.set_defaults(function=ensure_dvwa_env)

    version = subparsers.add_parser("record-version")
    version.add_argument("--file", required=True)
    version.add_argument("--component", required=True)
    version.add_argument("values", nargs="+", metavar="KEY=VALUE")
    version.set_defaults(function=record_version)

    getter = subparsers.add_parser("get-version")
    getter.add_argument("--file", required=True)
    getter.add_argument("--component", required=True)
    getter.add_argument("--key", required=True)
    getter.set_defaults(function=get_version)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    args.function(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
