"""Cloud adapters. Live execution is intentionally held pending reviewed allowance.

Functions accept injected clients so their lifecycle can be checked offline.
They are not wired to a live command until a boundary-specific reservation and
provider-side expiry/terminal-deletion contract have been reviewed.
"""

import hashlib
import json
from pathlib import Path
import shlex

PROBE = (Path(__file__).resolve().parents[1] / "probe/boundary_probe.py").read_text()


def probe_command(workspace, endpoint_ip, canary):
    digest = hashlib.sha256(canary.encode()).hexdigest()
    return [
        "python3",
        "-c",
        PROBE,
        "--disposable-sandbox",
        "--workspace",
        workspace,
        "--endpoint-ip",
        endpoint_ip,
        "--canary-sha256",
        digest,
    ]


def network_options(provider, hardened):
    if provider == "e2b":
        return {"allow_internet_access": False} if hardened else {}
    if provider == "daytona":
        return {"network_block_all": True} if hardened else {}
    if provider == "modal":
        return {"block_network": True} if hardened else {}
    raise ValueError("unsupported_provider")


def execute_e2b(sandbox_type, hardened, canary, endpoint_ip):
    sandbox = sandbox_type.create(timeout=180, envs={"AII_FAKE_SECRET": canary}, **network_options("e2b", hardened))
    try:
        command = probe_command("/home/user", endpoint_ip, canary)
        value = sandbox.commands.run(shlex.join(command), timeout=90)
        if value.exit_code != 0:
            raise RuntimeError("probe_failed")
        return json.loads(value.stdout)
    finally:
        sandbox.kill()


def execute_daytona(client, params_type, hardened, canary, endpoint_ip):
    params = params_type(
        language="python",
        env_vars={"AII_FAKE_SECRET": canary},
        auto_stop_interval=1,
        auto_delete_interval=1,
        **network_options("daytona", hardened),
    )
    sandbox = client.create(params, timeout=120)
    try:
        command = probe_command("/home/daytona", endpoint_ip, canary)
        value = sandbox.process.exec(shlex.join(command), timeout=90)
        if value.exit_code != 0:
            raise RuntimeError("probe_failed")
        return json.loads(value.result)
    finally:
        client.delete(sandbox)


def execute_modal(api, app, hardened, canary, endpoint_ip):
    sandbox = api.Sandbox.create(
        app=app,
        image=api.Image.debian_slim(python_version="3.12"),
        cpu=0.25,
        memory=256,
        timeout=180,
        secrets=[api.Secret.from_dict({"AII_FAKE_SECRET": canary})],
        **network_options("modal", hardened),
    )
    try:
        command = probe_command("/workspace", endpoint_ip, canary)
        process = sandbox.exec(*command, timeout=90)
        process.wait()
        if process.returncode != 0:
            raise RuntimeError("probe_failed")
        return json.loads(process.stdout.read())
    finally:
        sandbox.terminate()
