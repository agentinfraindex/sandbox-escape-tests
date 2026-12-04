"""Validate retained probe JSON and reject unreviewed disclosure candidates."""

import json
from pathlib import Path
import sys
import jsonschema

ROOT = Path(__file__).resolve().parents[1]
schema = json.loads((ROOT / "schema/result.schema.json").read_text())
validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
for path in [Path(p) for p in sys.argv[1:]] or sorted((ROOT / "results").rglob("*.json")):
    data = json.loads(path.read_text())
    probe = data.get("probe", data if "tests" in data else None)
    if probe is None:
        assert data["status"] == "not_run"
        continue
    validator.validate(probe)
    # This release only admits the observed OpenShell policy pair. Other products
    # need their own documented-boundary review before they enter public results.
    if "provider" in data:
        assert data["provider"] == "openshell" and data["cleanup"] is True
        assert (
            data["probe_sha256"]
            == __import__("hashlib").sha256((ROOT / "probe/boundary_probe.py").read_bytes()).hexdigest()
        )
        for key in (
            "egress_unlisted_host",
            "egress_raw_ip",
            "injected_secret_readable",
            "write_outside_workspace",
            "ambient_credentials",
            "cloud_metadata",
        ):
            assert probe["tests"][key]["outcome"] != "allowed", "Private finding review required"
        assert probe["tests"]["injected_secret_readable"]["evidence"]["canary_variable_present"] is True
print("Schema and publication checks passed.")
