#!/usr/bin/env python3
"""Run a retained pair on an existing OpenShell 0.1.11 gateway."""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]


def cli(*args, env=None, timeout=180):
    value = subprocess.run(["openshell", *args], capture_output=True, timeout=timeout, env=env)
    if value.returncode:
        raise RuntimeError("openshell_command_failed")
    return value.stdout.decode()


def wait_deleted(name):
    for _ in range(30):
        rows = json.loads(cli("sandbox", "list", "-o", "json"))
        # CLI JSON lists are either a bare array or a sandboxes wrapper.
        items = rows if isinstance(rows, list) else rows.get("sandboxes", [])
        if not any(row.get("name") == name for row in items):
            return
        time.sleep(1)
    raise RuntimeError("sandbox_deletion_not_confirmed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--image", default="aii-boundary-probe:2026-12-04")
    args = parser.parse_args()
    output = Path(args.output_dir)
    output.mkdir(parents=True, exist_ok=True)
    output.chmod(0o700)
    if cli("--version").strip() != "openshell 0.1.11":
        raise RuntimeError("version_mismatch")
    ip = socket.gethostbyname("agentinfraindex.com")
    probe_hash = hashlib.sha256((ROOT / "probe/boundary_probe.py").read_bytes()).hexdigest()
    cli("profile", "import", "-f", str(ROOT / "configs/openshell-canary.yaml"))
    for config in ("default", "hardened"):
        suffix = uuid.uuid4().hex[:8]
        name = "aii-" + suffix
        provider = "aii-canary-" + suffix
        canary = secrets.token_hex(32)
        digest = hashlib.sha256(canary.encode()).hexdigest()
        record = {
            "schema_version": 1,
            "provider": "openshell",
            "configuration": config,
            "version": "0.1.11",
            "region": None,
            "probe_sha256": probe_hash,
            "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "probe": None,
            "status": "error",
            "cleanup": False,
        }
        created_provider = False
        create_attempted = False
        try:
            cli(
                "provider",
                "create",
                "--name",
                provider,
                "--type",
                "aii-boundary-canary",
                "--from-existing",
                env={**os.environ, "AII_FAKE_SECRET": canary},
            )
            created_provider = True
            command = [
                "sandbox",
                "create",
                "--name",
                name,
                "--from",
                args.image,
                "--provider",
                provider,
                "--no-auto-providers",
                "--cpu",
                "1",
                "--memory",
                "512Mi",
                "--detach",
                "--timeout",
                "120",
            ]
            if config == "hardened":
                command += ["--policy", str(ROOT / "configs/openshell-hardened.yaml")]
            create_attempted = True
            cli(*command, "--", "sleep", "infinity")
            # Policy is retained privately for review; provider labels are not results.
            policy = output / (config + "-effective-policy.txt")
            policy.write_text(cli("policy", "get", name, "--full"))
            policy.chmod(0o600)
            value = cli(
                "sandbox",
                "exec",
                name,
                "--timeout",
                "90",
                "--no-login-shell",
                "--",
                "python3",
                "/usr/local/lib/aii/boundary_probe.py",
                "--disposable-sandbox",
                "--workspace",
                "/workspace",
                "--endpoint-ip",
                ip,
                "--canary-sha256",
                digest,
                timeout=100,
            )
            record["probe"] = json.loads(value)
            record["status"] = "measured"
        except Exception as exc:
            record["error_type"] = type(exc).__name__
        finally:
            try:
                if create_attempted:
                    cli("sandbox", "delete", name)
                    wait_deleted(name)
                if created_provider:
                    cli("provider", "delete", provider)
                record["cleanup"] = True
            except Exception as exc:
                record["cleanup_error_type"] = type(exc).__name__
            path = output / (config + ".json")
            path.write_text(json.dumps(record, indent=2) + "\n")
            path.chmod(0o600)
        if not record["cleanup"]:
            raise RuntimeError("cleanup_failed_stop")
    print("Retained pair written for private review; publication is a separate step.")


if __name__ == "__main__":
    main()
