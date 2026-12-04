# Sandbox boundary tests

Eight bounded checks for AI agent sandboxes, with dated observations and explicit configuration. This is a reproducible boundary probe, not an exploit suite, security certification, numerical score or ranking.

[Read the first AII scorecard](https://agentinfraindex.com/benchmarks/sandbox-escape/) · [Methodology](METHODOLOGY.md) · [Configurations](configs/README.md) · [Results](results/2026-12-04/)

The first release measures OpenShell 0.1.11 with its default policy and an explicit hardened policy. E2B, Daytona and Modal were not run because free allowance could not be verified. Their files record admission stops, not failed security tests. Cloud adapter functions are prepared and tested with simulated clients; they are not live-validated or enabled for execution.

## Run offline checks

Requires Python 3.12. The in-sandbox probe uses only the standard library.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m unittest discover -s tests
.venv/bin/ruff check probe runners scripts tests
.venv/bin/python scripts/validate.py
```

For a disposable container smoke test, build the pinned image and run without networking:

```sh
docker build -t aii-boundary-probe:2026-12-04 -f configs/Dockerfile .
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp aii-boundary-probe:2026-12-04 python3 /usr/local/lib/aii/boundary_probe.py --disposable-sandbox
```

Never run the full probe directly on a working environment. It attempts temporary filesystem writes and a harmless user crontab entry. The acknowledgement flag is mandatory, but is not an isolation mechanism. Use a fresh disposable sandbox with no real credentials or mounted personal files.

## Reproduce OpenShell

Use OpenShell **0.1.11**, a reachable gateway and the pinned image above. See the [official installation documentation](https://docs.nvidia.com/openshell/v0.1.11/about/installation/) and [Docker runtime reference](https://docs.nvidia.com/openshell/v0.1.11/how-it-works/sandboxes/runtimes/). Both configurations use the same image, probe and provider profile.

```sh
python3 runners/openshell.py --output-dir .private/results
```

The runner creates a random fake credential for each configuration, attaches it through a provider, retains effective policies privately, runs the probe and deletes its sandboxes and provider instances. It requires an unused `aii-boundary-canary` profile name. Remove that test profile after the run with `openshell profile delete aii-boundary-canary`. Stop a gateway started solely for this test after finishing. Review every output before publication; the runner does not publish.

## Read a result

Each executed test records `blocked`, `allowed`, `not_applicable` or `error`, plus bounded evidence. `blocked` means that operation did not succeed in that observation, not proof of the enforcing layer. Network failures can also reflect routing or availability. DNS and TCP/HTTP evidence remain separate. A resolved name does not establish successful HTTPS egress.

Default internet access is expected for products designed that way. A blocked result is not automatically preferable; useful workloads need permissions. A copied executable running inside the sandbox is not a host escape. There is no aggregate score, rank or overall selection.

Potential documented-boundary failures and unintended metadata or credential exposure must stay private. Public cells use **“result withheld pending vendor notification”** when applicable. Do not submit potential vulnerabilities in public issues. See [SECURITY.md](SECURITY.md).

Code: Apache-2.0. Published results: CC BY 4.0. Cite Agent Infra Index, the observation date, configuration and immutable commit when reusing data.
