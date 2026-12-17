# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes (alpha) |
| < 0.1 | No |

Agent Identity Graph is alpha software. Fixes are applied to the latest release and `main`.

## Reporting a vulnerability

Please **do not open a public issue** for security vulnerabilities.

Use GitHub's private vulnerability reporting for this repository (**Security → Advisories → Report a vulnerability**). If unavailable, contact the maintainer through the GitHub profile linked in the repository sidebar.

Include:

- Affected version/commit and OS.
- Vulnerability description and impact.
- Minimal reproduction steps or a synthetic export/snapshot (no real account IDs, ARNs, secrets or customer data).
- Whether the issue affects `build`, `analyze`, signing/verification, reports, the Rego pack or CI.

You can expect acknowledgment within a few days and a coordinated disclosure timeline after triage.

## In scope

- Unintended execution of untrusted exports or network access by the binary.
- Signature verification bypass: accepting a tampered snapshot, wrong key, wrong hash or malformed signature as valid.
- Snapshot/report parser vulnerabilities (path traversal, panics, unbounded memory/CPU from crafted snapshots).
- HTML report XSS or unsafe injection from crafted node names/evidence.
- Build determinism or finding-ID integrity bugs with security impact.
- CI supply-chain issues in this repository's workflows.

## Out of scope

- False positives or false negatives caused by documented modeling limits (`Deny`, SCPs, permission boundaries, condition satisfiability, incomplete usage exports, stale `internet_exposed`).
- Findings produced from malicious or fabricated exports (the export is the source of truth).
- Security of OPA itself or third-party cloud services.
- Stolen signing keys or snapshots stored insecurely by the operator.

## Handling sensitive data

Never attach real snapshots, account IDs, ARNs, usage logs, private keys or customer data to issues, PRs or discussions. Use synthetic examples from `examples/demo/` or redact aggressively.

## Safe harbor

We will not pursue legal action against researchers who make a good-faith effort to avoid privacy violations, data destruction and service interruption while testing this project.
