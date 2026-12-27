# How `aig` compares with adjacent tools

`aig` is a small, offline-first graph analyzer for **identity blast radius**: it maps AI agents, MCP servers, CI workflows, credentials, roles, policies and resources into one directed graph and runs bounded path queries over it, plus usage-aware unused-grant analysis and least-privilege proposals.

It is deliberately **not** a cloud security posture manager, an IAM policy simulator or a runtime agent firewall. The tools below overlap with parts of what `aig` does; none of them is a drop-in replacement, and `aig` does not replace any of them. Links point to the upstream projects; check their own documentation for current capabilities.

| Tool | What it is good at | How `aig` differs |
|---|---|---|
| [Cartography](https://github.com/cartography-cncf/cartography) (CNCF) | Collects cloud, SaaS, Kubernetes and identity inventory into a graph database (Neo4j) for broad asset and relationship queries. | Cartography is a broad inventory/collection platform with many providers and a database backend. `aig` is a single static binary with no database: it builds a deterministic, signable JSON snapshot from exports or three small read-only collectors and focuses on a fixed set of agent/credential blast-radius queries, unused-grant analysis and least-privilege proposals. `aig` can export Cypher for Neo4j, so the two can be combined. |
| [Cloudsplaining](https://github.com/salesforce/cloudsplaining) | AWS IAM policy risk assessment: finds wildcard and data-exfiltration permissions, privilege escalation, and generates least-privilege policy recommendations from CloudTrail usage. | Cloudsplaining is AWS-only and policy-document-centric. `aig` is cross-provider (AWS IAM, Kubernetes RBAC, GitHub org permissions, Vault policies, GCP IAM) and path-centric: it asks whether an **agent, MCP server or workflow** can reach an administrative role or sensitive resource, and attributes usage transitively from those principals. `aig` does not evaluate IAM policy semantics (`Deny`, `NotAction`, conditions, SCPs) the way Cloudsplaining does. |
| [PMapper](https://github.com/nccgroup/PMapper) | AWS IAM privilege-escalation graph: computes which principals can escalate to admin or move across accounts using AWS IAM semantics. | PMapper models AWS IAM actions and escalation techniques in depth. `aig` models a heterogeneous identity graph with AI-agent and MCP context, keeps the semantics intentionally simple (documented in [README: Limits and roadmap](../README.md#limits-and-roadmap)), and adds usage windows, multi-hop attribution and reviewable least-privilege Terraform/JSON proposals. |
| [Prowler](https://github.com/prowler-cloud/prowler) | Large multi-cloud security assessment with hundreds of compliance and hardening checks. | Prowler is a broad assessment and compliance platform with many cloud API calls. `aig` is not a compliance scanner: it runs eleven graph path queries, is offline by default, and only contacts cloud APIs in three opt-in read-only collectors. |

## What `aig` is not

- **Not an IAM policy simulator.** It records explicit `Allow` statements and trust principals; `Deny`, `NotAction`, permission boundaries, SCPs, resource policies and condition satisfiability are not evaluated. See [README: Limits and roadmap](../README.md#limits-and-roadmap) and [docs/threat-model.md](threat-model.md#what-the-tool-does-not-protect-against).
- **Not a runtime control.** It does not observe or block tool calls, network traffic or pod activity; usage is batch-imported JSON/JSONL.
- **Not a continuous inventory platform.** The collectors are intentionally partial, point-in-time and bounded; exports and snapshots are the trust boundary.
- **Not a certification or audit tool.** Findings are investigative leads with false-positive notes in [docs/queries.md](queries.md).

## Where it fits

Use `aig` when you want a fast, reproducible, offline answer to "which of my agents, MCP servers and CI workflows can reach admin or sensitive data, through which credentials and roles, and which of those grants are never used?" — in a local review, a pull request or a signed CI artifact. Pair it with an inventory platform for coverage, a policy simulator or CSPM for cloud-semantics depth, and runtime detection for enforcement.
