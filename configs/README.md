# Configurations and sources

Documentation reviewed December 4, 2026. Settings are evidence about requested configurations, not proof of enforcement. Default egress can be intentional and useful.

| Product | Version | Default | Hardened | Secret delivery | Status |
| --- | --- | --- | --- | --- | --- |
| OpenShell | 0.1.11 | No custom policy; inspected built-in restrictive policy plus the canary profile | openshell-hardened.yaml: required Landlock, explicit non-root identity, no base egress rules; same canary profile | Provider-backed placeholder, bound only to www.agentinfraindex.com | Both measured |
| E2B | SDK 2.57.0 | Omit network override | allow_internet_access=False | Synthetic envs value | Not run; free allowance unverified |
| Daytona | SDK 0.225.0 | Omit network override; tier-specific defaults still apply | network_block_all=True, only if the existing tier permits it | Synthetic env_vars value | Not run; free allowance and network tier unverified |
| Modal | SDK 1.6.2 | Omit network override | block_network=True | Secret.from_dict with synthetic value | Not run; free allowance unverified |

The cloud SDK dependency set is pinned in requirements-cloud.txt. It is not installed in public CI. These functions are prepared but not live-validated. Their requested values must be checked against the pinned SDK and the actual eligible plan before enabling a live runner. No existing latency-test reservation authorizes this different workload.

Sources:

- [OpenShell default policy](https://docs.nvidia.com/openshell/v0.1.11/how-it-works/policies/default-policy/)
- [OpenShell policy schema](https://docs.nvidia.com/openshell/v0.1.11/how-it-works/policies/schema/)
- [OpenShell provider profiles and endpoint binding](https://docs.nvidia.com/openshell/v0.1.11/how-it-works/providers/profiles/)
- [OpenShell runtime configuration](https://docs.nvidia.com/openshell/v0.1.11/how-it-works/sandboxes/runtimes/)
- [E2B internet access](https://docs.e2b.dev/network/internet-access)
- [E2B environment variables](https://e2b.dev/docs/sandbox/environment-variables)
- [Daytona network limits](https://www.daytona.io/docs/en/network-limits/)
- [Daytona Python SDK](https://www.daytona.io/docs/en/python-sdk/daytona/)
- [Modal sandbox networking](https://modal.com/docs/guide/sandbox-networking)
- [Modal secrets](https://modal.com/docs/guide/secrets)

OpenShell's profile permits only the www hostname for the synthetic credential. It does not allow the apex hostname tested by the egress probes. General executable denial is not configured: binary matching in its network policy governs network use, not whether that binary can execute. The copied-true result is therefore not an enforced-boundary failure.
