# Schemas

| Schema id | File | Format |
|---|---|---|
| `agent-identity-graph/v1` | [`agent-identity-graph.v1.schema.json`](agent-identity-graph.v1.schema.json) | JSON Schema draft 2020-12 |

`agent-identity-graph/v1` is the canonical snapshot document produced by `aig build`,
`aig export --format json` and `aig diff` inputs, and loaded by the strict snapshot
loader (including inside `analyze`, `explain`, `doctor`, `least-privilege` and
`snapshot inspect`). The `schema` field in every snapshot must equal this identifier.
Other commands emit their own versioned identifiers (`agent-identity-graph.signature/v1`,
`agent-identity-graph.drift/v1`, `agent-identity-graph.least-privilege/v1`,
`aig.file-signature/v1`); those are documented in [docs/graph-model.md](../docs/graph-model.md).

## What the schema describes

- Top-level object: required `schema` (const `agent-identity-graph/v1`), `nodes`, `edges`;
  optional `generated_at`, `sources`, `usage`.
- `nodes[]`: required `id`, `type`, `name`; optional `provider`, `environment`, `owner`,
  `account`, `internet_exposed`, `sensitivity`, `attributes`, `source`.
  `type` is one of `Agent`, `MCPServer`, `Tool`, `Credential`, `Identity`, `Role`,
  `Policy`, `Resource`, `Workflow`, `Cluster`.
- `edges[]`: required `from`, `to`, `type`; optional `actions`, `conditions`, `admin`,
  `write`, `read`, `wildcard`, `public`, `evidence`, `source`. `type` is one of
  `uses`, `exposes`, `has_credential`, `maps_to`, `grants`, `assumes`, `uses_identity`,
  `bound_to`, `can_assume`, `has_policy`, `allows`.
- `usage[]`: required `principal`; optional `timestamp`, `action`, `resource`, `source`.

The v0.7 collectors and importers (`--aws-iam`, `--github-org`, `--vault-policy`,
`--gcp-iam`) add **no** new node types, edge types or snapshot properties: they reuse
existing types (`Identity`, `Credential`, `Role`, `Policy`, `Resource`) and edge types
(`grants`, `assumes`, `can_assume`, `has_policy`, `allows`) with importer-specific
`attributes` keys (for example `oidc_provider`, `kind: "GitHubTeam"`, `path`,
`resource_type: "vault_path"`, `gcp_resource`), which the open `attributes` object
already permits. The additive report/plan fields (`usage_since`, `usage_until`,
`max_hops` in `agent-identity-graph.report/v1`; `attribution` in
`agent-identity-graph.least-privilege/v1`) are omitted for default analysis, so the
default output shapes are unchanged. `cmd/aig/trackc_test.go` builds a snapshot from
every fixture under `examples/fixtures/` and validates it against this schema.

The Go snapshot loader uses `json.Decoder.DisallowUnknownFields()`, so the schema sets
`additionalProperties: false` on the document, node, edge and usage-event objects
(except the free-form `attributes` map). Semantic constraints enforced only by the
loader (unique node IDs, edges referencing existing nodes, unique `(from, type, to)`
edges) are documented in [docs/graph-model.md](../docs/graph-model.md).

## Versioning and compatibility

- The schema identifier is versioned in its path segment (`/v1`). Backward-incompatible
  changes require a new identifier (for example `agent-identity-graph/v2`) and migration
  notes in the changelog.
- Within `v1`, changes are **additive and optional**: new optional node/edge fields,
  new edge types, new node types, or new `attributes` keys. Consumers should ignore
  unknown edge/node types and properties they do not understand and must not assume a
  fixed set of attributes.
- Producers keep existing field names and types stable and continue to sort nodes by
  `id`, edges by `(from, type, to)` and usage by `(timestamp, principal, action, resource)`.

## Validation in CI

The schema is validated against the committed demo snapshot
(`examples/demo/snapshot.json`, which CI verifies is a deterministic rebuild from the
demo inputs) by `go test ./...` through `internal/schemacheck`:

- `TestDemoSnapshotValidatesAgainstSchema` validates the demo snapshot against this schema.
- `TestPublishedSchemaRejectsInvalidSnapshots` mutates the demo snapshot (wrong schema id,
  unknown fields, unknown types, missing required fields) and expects rejection.
- `TestCollectorFixturesAndAdditiveSnapshotValidate` checks the v0.7 fixtures and a snapshot
  using the additive collector attributes against this schema, and the CLI contract test
  `TestFixtureBuildsValidateAgainstSchema` validates snapshots built from every fixture.
- `TestValidatorKeywords` covers the draft 2020-12 keyword subset implemented by the
  stdlib-only validator (`type`, `required`, `properties`, `items`, `enum`, `const`,
  `pattern`, `minLength`, `minimum`, `maximum`, `additionalProperties`, `allOf`, `anyOf`,
  `oneOf`, `$defs` and local `$ref`).

Run it locally with:

```sh
go test ./internal/schemacheck/
```

Update the schema together with `internal/model/model.go` whenever the snapshot format
changes.
