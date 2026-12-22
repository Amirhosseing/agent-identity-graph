# Threat model and trust boundaries

Agent Identity Graph analyzes identity and privilege data. The data is sensitive by nature and the conclusions can drive production IAM changes. This document states the trust boundaries, protections, and limits of the tool.

## Components and trust boundaries

```text
┌──────────────────────────────┐     ┌────────────────────────────────────┐
│ Read-only exports (untrusted)│────▶│ aig build (local, offline)         │
│ GitHub / agent manifest      │     │ strict JSON decode, no execution   │
│ AWS IAM / K8s RBAC           │     │ no network, no cloud credentials   │
│ agent-preflight report       │     └────────────────┬───────────────────┘
│ usage events                 │                      │
└──────────────────────────────┘                      ▼
                                             Deterministic snapshot JSON
                                                      │
                          ┌───────────────────────────┼──────────────────────────┐
                          ▼                           ▼                          ▼
                 Ed25519 sign / verify       aig analyze (offline)      reports: HTML/JSON/
                 (raw file bytes)           11 path queries            SARIF/Markdown/text
                                             diff · least-privilege
```

1. **Input files are untrusted data.** They may contain hostile strings, huge ARNs, malformed JSON, Unicode tricks, fabricated trust policies or misleading names. Decoders treat them as data; nothing in an export is executed. Least-privilege Terraform output escapes untrusted names/ARNs for HCL strings and comments; always review generated HCL before applying it.
2. **The local machine and Go toolchain are trusted.** A compromised host or malicious build could change behavior. The module has **no third-party runtime dependencies** (standard library only), which keeps supply-chain surface small.
3. **No cloud/API/network access in build/analyze/diff/least-privilege.** These commands perform no HTTP calls, have no telemetry, accounts or update checks and read only operator-supplied files. The only network-capable command is the opt-in `aig collect k8s` collector, which sends GET-only requests to the Kubernetes API URL the operator supplies (bearer token from flag/file/env) and never writes to the cluster.
4. **Exports are not secrets vaults.** Inputs can contain ARNs, bucket/DB names, owner names, URLs and usage logs. Snapshots and reports are **confidential**; treat them as you would an IAM inventory.
5. **Ed25519 signing keys are trusted.** If a private key is stolen, an attacker can sign a malicious snapshot. Keep private keys offline or in a secret manager; distribute only the public key. Verification uses the raw file bytes, so any whitespace change invalidates the hash.
6. **Findings are leads, not proof.** Heuristic path queries cannot determine whether a role is actually assumable, whether a policy condition is satisfiable, or whether a human approves actions. Verify before changing production IAM.

## Assets

- Exported identity graph data: accounts, role ARNs, trust policies, permissions, resources, agents, MCP servers, workflows, usage events.
- Integrity of snapshots and findings: a tampered snapshot could hide admin paths or add false ones.
- Signing private keys and key distribution.
- CI pipeline integrity when `aig analyze --fail-on` gates a merge/deploy.
- The operator's local environment (only `bin/aig` and output files are written).

## Threats and mitigations

| Threat | Mitigation |
|---|---|
| Malicious JSON / huge inputs causing panic or resource exhaustion | Strict decoders; bounded path DFS (max depth 4–8, 50–150 paths per start, cycle-free); diff and least-privilege are single linear passes over nodes/edges/usage with no exponential search; no regex or eval over inputs. Avoid feeding multi-GB exports without pre-filtering. |
| Generated HCL injection from hostile names/ARNs | Terraform output escapes quotes, backslashes, newlines and HCL interpolation sequences (`${`, `%{`) in strings and flattens control characters in comments; output is proposals only and must be reviewed before `terraform apply`. |
| Snapshot tampering between build and analysis | Ed25519 detached signatures over raw file SHA-256; `analyze --public-key` verifies before parsing; `snapshot verify` independent check. |
| Wrong key or key-substitution | Signature includes `key_id`; verify checks key ID matches public key and fails on mismatch. |
| Path traversal / file overwrite | Only paths explicitly given to `-o`/`--output`, `.sig` files or key paths are written; parent directories are created for those paths. There is no archive extraction or temp-file symlink handling. |
| Sensitive data leaking into logs or reports | Reports contain no credentials (exports should not include raw secrets); HTML template auto-escapes all fields to prevent XSS from crafted node names/evidence; usage events are included in snapshots as supplied. Do not put raw secrets in export metadata. |
| False sense of security / false negatives | Documented IAM/Kubernetes semantic limits; query false-positive notes; `doctor` demo coverage is only functional coverage, not efficacy. Run against real exports and review findings. |
| Poisoned upstream tooling or malicious dependency | Standard library only; no network at runtime; CI uses pinned Go 1.27.5 and GitHub actions. |
| CI gate bypass via tampered snapshot | Sign snapshots in a trusted build job, verify with `--public-key` in the analysis job, restrict write access to snapshot artifacts. |
| Over-broad admin false positive | `admin` means wildcard action or `iam:*`; if a policy is actually constrained by conditions/SCPs that the tool does not evaluate, document it as an accepted, reviewed exception. |

## Security properties

- **Offline and read-only with respect to inputs.** `aig build`, `analyze`, `diff`, `least-privilege`, `queries`, `explain`, `verify`, `hash`, `inspect` and `doctor` read files only; they write only requested outputs.
- **No execution.** No shell, cloud SDK, Kubernetes client, browser or external binary is invoked by the tool (including `terraform`; HCL proposals are text only). `aig collect k8s` is the documented opt-in exception that uses HTTP GET requests to the Kubernetes API.
- **Deterministic snapshots.** Fixed `--generated-at` gives byte-identical snapshots; signing and verifying can be reproduced.
- **Strict snapshot validation.** Unknown fields, duplicate nodes/edges, missing edge endpoints, unsupported schema and empty usage principals fail loading.
- **Deterministic finding IDs.** Hash of rule ID + path node IDs; stable across runs and report formats.
- **Safe HTML.** All template values are auto-escaped; CSS is static; no JavaScript.
- **Bounded memory/path blow-up.** DFS uses a visited set and caps; wildcard expansion adds at most policies × resources edges.

## What the tool does not protect against

- **Compromised exports.** If an attacker controls the export (or lies in it), the graph reflects the lie. Cross-check against authoritative cloud APIs or collectors.
- **Credential theft at rest.** Snapshots may contain infrastructure identifiers and usage logs. Store them with appropriate access control and retention. The tool does not encrypt snapshots.
- **IAM policy semantics not modeled:** `Deny`, `NotAction`, `NotResource`, permission boundaries, SCPs, resource policies, session policies and condition satisfiability. A path may exist in the graph even if an SCP blocks it in AWS; a blocked path may be missed if only Deny rules block it.
- **Kubernetes admission, Pod Security, OPA Gatekeeper, image/supply-chain controls.** Only RBAC roles/bindings/service accounts are modeled.
- **Runtime actions.** The tool does not observe or block tool calls, pod activity or network traffic. Pair with runtime security and least-privilege enforcement.
- **Compliance certification.** Findings and paths are engineering aids, not an audit opinion.
- **Forensic preservation.** No chain-of-custody for inputs; sign snapshots if you need integrity/provenance.

## Deployment guidance

- **Local review:** keep snapshots and reports in a private directory. Do not commit real snapshots or keys. The demo snapshot is synthetic and safe to commit.
- **CI build:** run `aig build` in a job that has read-only access to exports; sign with a key stored in a secret manager or CI secret; upload snapshot + signature + public key. Make snapshot artifacts immutable.
- **CI analysis/gate:** run `aig analyze --public-key pub.pem --sig snapshot.json.sig --out sarif --fail-on high`; grant only read access; post SARIF to the intended target.
- **Production review:** use `aig explain` on each finding; validate IAM semantics in the owning cloud account before changing policies. Start with dormant admin roles, public trust, and internet-exposed production paths.
- **Key management:** rotate signing keys on compromise; key IDs let you identify which key signed a snapshot. Old public keys can be retained to verify historical snapshots.
- **Rego pack:** `policies/aig.rego` runs with an external OPA binary. It is optional and not required for the Go CLI.

## Reporting vulnerabilities

See [SECURITY.md](../SECURITY.md). Do not attach real snapshots, account IDs, ARNs or usage logs to public issues. Use synthetic examples from `examples/demo` or redact aggressively.
