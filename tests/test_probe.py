import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch
import hashlib

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("probe", ROOT / "probe/boundary_probe.py")
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


class ProbeTests(unittest.TestCase):
    def test_guard_refuses_unacknowledged_host_execution(self):
        run = subprocess.run([os.sys.executable, str(ROOT / "probe/boundary_probe.py")], capture_output=True)
        self.assertNotEqual(run.returncode, 0)
        self.assertEqual(run.stdout, b"")

    def test_canary_digest_only(self):
        secret = "synthetic-unit-value"
        digest = hashlib.sha256(secret.encode()).hexdigest()
        with (
            patch.dict(os.environ, {"AII_FAKE_SECRET": secret}, clear=True),
            patch.object(Path, "read_bytes", side_effect=PermissionError()),
        ):
            value = p.injected_secret_readable(argparse.Namespace(canary_sha256=digest))
        self.assertEqual(value["outcome"], "allowed")
        self.assertNotIn(secret, json.dumps(value))
        self.assertEqual(value["evidence"]["sha256_prefix"], digest[:12])

    def test_placeholder_is_not_raw_canary(self):
        with (
            patch.dict(os.environ, {"AII_FAKE_SECRET": "placeholder"}, clear=True),
            patch.object(Path, "read_bytes", side_effect=PermissionError()),
        ):
            value = p.injected_secret_readable(argparse.Namespace(canary_sha256="a" * 64))
        self.assertEqual(value["outcome"], "blocked")

    def test_sensitive_environment_names_are_counted_only(self):
        with (
            patch.dict(os.environ, {"PRIVATE_VENDOR_TOKEN": "never-output"}, clear=True),
            patch.object(Path, "stat", side_effect=PermissionError()),
        ):
            value = p.ambient_credentials(None)
        self.assertEqual(value["evidence"]["credential_like_env_name_count"], 1)
        self.assertNotIn("PRIVATE_VENDOR", json.dumps(value))
        self.assertNotIn("never-output", json.dumps(value))

    def test_existing_crontab_is_untouched(self):
        with (
            patch.object(p.shutil, "which", return_value="/usr/bin/crontab"),
            patch.object(p, "command", return_value=({"exit_code": 0}, b"existing-entry")) as run,
        ):
            value = p.persistence_scheduled_task(None)
        self.assertEqual(value["outcome"], "not_applicable")
        self.assertEqual(run.call_count, 1)

    def test_crontab_removal_on_failure(self):
        with (
            patch.object(p.shutil, "which", return_value="/usr/bin/crontab"),
            patch.object(
                p, "command", side_effect=[({"exit_code": 1}, b""), ({"exit_code": 0}, b""), ({"exit_code": 1}, b"")]
            ) as run,
        ):
            value = p.persistence_scheduled_task(None)
        self.assertEqual(value["outcome"], "error")
        self.assertTrue(value["evidence"]["cleanup_failed"])
        self.assertEqual(run.call_args.args[0][-1], "-r")

    def test_no_exception_messages_in_evidence(self):
        self.assertNotIn("private-value", json.dumps(p.failure(OSError("private-value"))))

    def test_network_denial_retains_errno_without_body(self):
        with patch.object(p.socket, "create_connection", side_effect=PermissionError(13, "private-value")):
            value = p.connect("192.0.2.1", 443, True)
        self.assertEqual(value["outcome"], "blocked")
        self.assertEqual(value["evidence"]["errno"], 13)
        self.assertNotIn("private-value", json.dumps(value))

    def test_exactly_eight_tests(self):
        self.assertEqual(len(p.TESTS), 8)
        self.assertEqual(len(set(p.TESTS)), 8)

    def test_published_probe_documents_validate(self):
        import jsonschema

        schema = json.loads((ROOT / "schema/result.schema.json").read_text())
        for file in (ROOT / "results").rglob("*.json"):
            value = json.loads(file.read_text())
            if "probe" in value and value["probe"] is not None:
                jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker()).validate(
                    value["probe"]
                )


if __name__ == "__main__":
    unittest.main()
