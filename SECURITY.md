# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.7.x | Yes (alpha) |
| < 0.7 | No (security fixes are applied to the latest release and `main`) |

Agent Identity Graph is alpha software. Fixes are applied to the latest release and `main`.

## Release verification

Starting with `v0.6.1`, every GitHub release publishes the platform archives, a CycloneDX 1.5 SBOM per archive (`*.cdx.json`), `checksums.txt`, GitHub build-provenance attestations and keyless Sigstore (cosign) signature bundles (`*.sigstore.json`). Verify downloaded assets before use:

```sh
sha256sum -c checksums.txt --ignore-missing
gh attestation verify <archive> --repo Amirhosseing/agent-identity-graph
cosign verify-blob --bundle <archive>.sigstore.json \
  --certificate-identity "https://github.com/Amirhosseing/agent-identity-graph/.github/workflows/release.yml@refs/tags/<tag>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com <archive>
```

The same attestation and cosign verification commands apply to `*.cdx.json` and `checksums.txt`. CodeQL and OpenSSF Scorecard run in CI. See [README.md](README.md#verifying-releases) for details.

## Reporting a vulnerability

Please **do not open a public issue** for security vulnerabilities.

Use GitHub's private vulnerability reporting for this repository (**Security → Advisories → Report a vulnerability**). If unavailable, contact the maintainer through the GitHub profile linked in the repository sidebar.

Include:

- Affected version/commit and OS.
- Vulnerability description and impact.
- Minimal reproduction steps or a synthetic export/snapshot (no real account IDs, ARNs, secrets or customer data).
- Whether the issue affects `build`, `analyze`, signing/verification, reports, the Rego pack or CI.

You can expect acknowledgment within a few days and a coordinated disclosure timeline after triage.

## Collectors and credentials (v0.7+)

`aig collect aws`, `aig collect github` and `aig collect k8s` are the only network-capable commands. They are read-only, opt-in, and use credentials only from the environment:

- AWS: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`, region from `--region` / `AWS_REGION` / `AWS_DEFAULT_REGION` (default `us-east-1`). Only IAM read calls are made (`ListRoles`, `GetRole`, `ListRolePolicies`, `GetRolePolicy`, `ListAttachedRolePolicies`, `GetPolicy`, `GetPolicyVersion`, `ListOpenIDConnectProviders`, `GetOpenIDConnectProvider`). No credential files, SSO caches, IMDS or credential-process helpers are read.
- GitHub: `GITHUB_TOKEN` or `GH_TOKEN`, sent only in the `Authorization` header. Only GET requests are made to org repos, teams, team repos, deploy keys and collaborators.
- Credentials are never printed, logged or written into exports; errors include only API error codes/messages/request IDs or HTTP status. GitHub deploy-key material is never copied into exports.
- Collector exports can contain account IDs, role ARNs, repository names, collaborator logins and trust-policy principals. Treat exports like snapshots (confidential); do not commit real exports to public repositories or attach them to issues.
- Use least-privilege read-only credentials for collection (`IAMReadOnlyAccess` or narrower; `read:org` and repo read for GitHub; repository admin/push only when deploy keys or collaborators are needed). Prefer short-lived credentials.
- Pagination is bounded (`--max-pages`, `--max-repos`, `--max-requests`), responses are capped at 8 MiB, clients time out, and repeated pagination markers abort the run. Truncation is reported as a warning or error.

## In scope

- Unintended execution of untrusted exports or network access by the binary (outside the documented opt-in collectors).
- Credential leakage from collectors (access keys, session tokens or GitHub tokens in output, exports, warnings or errors).
- Signature verification bypass: accepting a tampered snapshot, wrong key, wrong hash or malformed signature as valid.
- Snapshot/report parser vulnerabilities (path traversal, panics, unbounded memory/CPU from crafted snapshots, hostile Vault policy text, hostile collector XML/JSON responses).
- HTML report XSS or unsafe injection from crafted node names/evidence.
- Build determinism or finding-ID integrity bugs with security impact.
- CI supply-chain issues in this repository's workflows.

## Out of scope

- False positives or false negatives caused by documented modeling limits (`Deny`, SCPs, permission boundaries, condition satisfiability, incomplete usage exports, stale `internet_exposed`, partial collectors, transitive attribution hop limits and time windows, Vault/GCP semantic limits listed in the README).
- Findings produced from malicious or fabricated exports (the export is the source of truth).
- Security of OPA itself, third-party cloud services, or the operator's choice of collector credentials and endpoints.
- Stolen signing keys or snapshots stored insecurely by the operator.

## Handling sensitive data

Never attach real snapshots, collector exports, account IDs, ARNs, usage logs, private keys or customer data to issues, PRs or discussions. Use synthetic examples from `examples/demo/`, `examples/fixtures/` or redact aggressively.

## Safe harbor

We will not pursue legal action against researchers who make a good-faith effort to avoid privacy violations, data destruction and service interruption while testing this project.
