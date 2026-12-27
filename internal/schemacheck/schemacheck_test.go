package schemacheck

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func schemaPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(repoRoot(t), "schemas", "agent-identity-graph.v1.schema.json")
}

func demoSnapshotPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(repoRoot(t), "examples", "demo", "snapshot.json")
}

func TestDemoSnapshotValidatesAgainstSchema(t *testing.T) {
	if err := ValidateFile(schemaPath(t), demoSnapshotPath(t)); err != nil {
		t.Fatalf("demo snapshot does not match published schema: %v", err)
	}

	raw, err := os.ReadFile(schemaPath(t))
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	const wantID = "https://github.com/Amirhosseing/agent-identity-graph/blob/main/schemas/agent-identity-graph.v1.schema.json"
	if got := schema["$id"]; got != wantID {
		t.Errorf("schema $id = %v, want %s", got, wantID)
	}
	doc, err := os.ReadFile(demoSnapshotPath(t))
	if err != nil {
		t.Fatal(err)
	}
	var snap map[string]any
	if err := json.Unmarshal(doc, &snap); err != nil {
		t.Fatal(err)
	}
	if got := snap["schema"]; got != "agent-identity-graph/v1" {
		t.Errorf("demo snapshot schema = %v, want agent-identity-graph/v1", got)
	}
}

func TestPublishedSchemaRejectsInvalidSnapshots(t *testing.T) {
	schemaBytes, err := os.ReadFile(schemaPath(t))
	if err != nil {
		t.Fatal(err)
	}
	demoBytes, err := os.ReadFile(demoSnapshotPath(t))
	if err != nil {
		t.Fatal(err)
	}

	firstNode := func(doc map[string]any) map[string]any {
		return doc["nodes"].([]any)[0].(map[string]any)
	}
	firstEdge := func(doc map[string]any) map[string]any {
		return doc["edges"].([]any)[0].(map[string]any)
	}
	firstUsage := func(doc map[string]any) map[string]any {
		return doc["usage"].([]any)[0].(map[string]any)
	}

	cases := []struct {
		name   string
		mutate func(doc map[string]any)
		want   string
	}{
		{"wrong schema const", func(doc map[string]any) { doc["schema"] = "agent-identity-graph/v2" }, "const"},
		{"missing nodes", func(doc map[string]any) { delete(doc, "nodes") }, `required property "nodes"`},
		{"missing edges", func(doc map[string]any) { delete(doc, "edges") }, `required property "edges"`},
		{"unknown top-level field", func(doc map[string]any) { doc["extra"] = true }, `unknown property "extra"`},
		{"nodes not an array", func(doc map[string]any) { doc["nodes"] = "nope" }, "type"},
		{"unknown node type", func(doc map[string]any) { firstNode(doc)["type"] = "Alien" }, "enum"},
		{"empty node id", func(doc map[string]any) { firstNode(doc)["id"] = "" }, "minLength"},
		{"unknown node property", func(doc map[string]any) { firstNode(doc)["bogus"] = 1 }, `unknown property "bogus"`},
		{"bad sensitivity", func(doc map[string]any) { firstNode(doc)["sensitivity"] = "extreme" }, "enum"},
		{"node flag wrong type", func(doc map[string]any) { firstNode(doc)["internet_exposed"] = "yes" }, "type"},
		{"unknown edge type", func(doc map[string]any) { firstEdge(doc)["type"] = "owns" }, "enum"},
		{"edge missing target", func(doc map[string]any) { delete(firstEdge(doc), "to") }, `required property "to"`},
		{"edge unknown property", func(doc map[string]any) { firstEdge(doc)["weight"] = 1 }, `unknown property "weight"`},
		{"usage missing principal", func(doc map[string]any) { delete(firstUsage(doc), "principal") }, `required property "principal"`},
		{"usage unknown property", func(doc map[string]any) { firstUsage(doc)["user_agent"] = "x" }, `unknown property "user_agent"`},
		{"sources not strings", func(doc map[string]any) { doc["sources"] = []any{1} }, "type"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(demoBytes, &doc); err != nil {
				t.Fatal(err)
			}
			tc.mutate(doc)
			mutated, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			err = ValidateBytes(schemaBytes, mutated)
			if err == nil {
				t.Fatalf("expected validation error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.want)
			}
		})
	}
}

// TestCollectorFixturesAndAdditiveSnapshotValidate is a contract test: the
// synthetic collector/importer fixtures under examples/fixtures are valid JSON
// with the expected schema ids, and a snapshot using the additive attributes
// produced by the new importers validates against agent-identity-graph/v1.
// (cmd/aig tests build the fixtures through `aig build` and validate the
// snapshot structure.)
func TestCollectorFixturesAndAdditiveSnapshotValidate(t *testing.T) {
	root := repoRoot(t)
	schemaBytes, err := os.ReadFile(schemaPath(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{
		"examples/fixtures/aws-iam-export.json",
		"examples/fixtures/github-org-export.json",
		"examples/fixtures/gcp-iam.json",
	} {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("fixture %s missing: %v", rel, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatalf("fixture %s is not valid JSON: %v", rel, err)
		}
		if doc["schema"] == nil {
			t.Errorf("fixture %s missing schema field", rel)
		}
	}
	// A minimal snapshot using the additive attributes produced by the new
	// importers (GitHub team/user grants, GCP project resources, Vault paths)
	// must validate: node attributes are open, and edge types stay in the enum.
	snap := map[string]any{
		"schema":       "agent-identity-graph/v1",
		"generated_at": "2026-12-27T00:00:00Z",
		"sources":      []any{"aws-iam:examples/fixtures/aws-iam-export.json", "github-org:examples/fixtures/github-org-export.json", "gcp-iam:examples/fixtures/gcp-iam.json", "vault-policy:examples/fixtures/vault-policy.hcl"},
		"nodes": []any{
			map[string]any{"id": "identity:github:acme:team:platform", "type": "Identity", "name": "Platform", "provider": "github", "attributes": map[string]any{"kind": "GitHubTeam", "team_slug": "platform"}},
			map[string]any{"id": "credential:github-deploy-key-acme-agent-platform-7", "type": "Credential", "name": "acme/agent-platform deploy key: ci-deploy", "provider": "github", "sensitivity": "high", "attributes": map[string]any{"kind": "deploy-key", "read_only": false}},
			map[string]any{"id": "identity:aws:oidc:token-actions-githubusercontent-com", "type": "Identity", "name": "token.actions.githubusercontent.com", "provider": "aws", "attributes": map[string]any{"oidc_provider": true, "client_ids": []any{"sts.amazonaws.com"}}},
			map[string]any{"id": "resource:github:acme/agent-platform", "type": "Resource", "name": "acme/agent-platform", "provider": "github", "attributes": map[string]any{"resource_type": "repository", "visibility": "private"}},
			map[string]any{"id": "resource:vault:secret-data-ci", "type": "Resource", "name": "vault:secret/data/ci/*", "provider": "vault", "sensitivity": "high", "attributes": map[string]any{"resource_type": "vault_path", "wildcard": true}},
			map[string]any{"id": "identity:gcp:ci-deploy-acme-prod-iam-gserviceaccount-com", "type": "Identity", "name": "ci-deploy@acme-prod.iam.gserviceaccount.com", "provider": "gcp", "attributes": map[string]any{"kind": "GCPServiceAccount"}},
		},
		"edges": []any{
			map[string]any{"from": "identity:github:acme:team:platform", "to": "resource:github:acme/agent-platform", "type": "grants", "actions": []any{"repo:admin", "repo:read", "repo:write"}, "admin": true, "write": true, "read": true},
			map[string]any{"from": "credential:github-deploy-key-acme-agent-platform-7", "to": "resource:github:acme/agent-platform", "type": "grants", "actions": []any{"repo:read", "repo:write"}, "write": true, "read": true},
			map[string]any{"from": "identity:aws:oidc:token-actions-githubusercontent-com", "to": "role:aws:ci-deploy", "type": "can_assume", "conditions": []any{"StringEquals:token.actions.githubusercontent.com:aud=sts.amazonaws.com"}},
			map[string]any{"from": "workflow:acme/agent-platform:release.yml", "to": "identity:gcp:ci-deploy-acme-prod-iam-gserviceaccount-com", "type": "assumes", "conditions": []any{"workloadIdentity:github-pool/github-provider/attribute.repository/acme/agent-platform"}},
		},
		"usage": []any{
			map[string]any{"timestamp": "2026-12-20T10:00:00Z", "principal": "identity:github:acme:team:platform", "action": "repo:read", "resource": "resource:github:acme/agent-platform"},
		},
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateBytes(schemaBytes, raw); err != nil {
		t.Errorf("additive collector snapshot failed schema validation: %v", err)
	}
}

func TestValidatorKeywords(t *testing.T) {
	const defs = `"$defs":{"item":{"type":"object","required":["name"],"properties":{"name":{"type":"string","pattern":"^[a-z]+$"},"count":{"type":"integer","minimum":1,"maximum":5}}}}`
	cases := []struct {
		name   string
		schema string
		doc    string
		valid  bool
	}{
		{"type string ok", `{"type":"string"}`, `"hi"`, true},
		{"type string bad", `{"type":"string"}`, `42`, false},
		{"type union null ok", `{"type":["string","null"]}`, `null`, true},
		{"type union string ok", `{"type":["string","null"]}`, `"x"`, true},
		{"type union bad", `{"type":["string","null"]}`, `false`, false},
		{"object ok", `{"type":"object"}`, `{}`, true},
		{"array bad", `{"type":"array"}`, `{}`, false},
		{"integer accepts whole", `{"type":"integer"}`, `3`, true},
		{"integer rejects fraction", `{"type":"integer"}`, `3.5`, false},
		{"number accepts fraction", `{"type":"number"}`, `3.5`, true},
		{"boolean ok", `{"type":"boolean"}`, `true`, true},
		{"required missing", `{"type":"object","required":["a","b"]}`, `{"a":1}`, false},
		{"required present", `{"type":"object","required":["a"]}`, `{"a":null}`, true},
		{"properties typed ok", `{"type":"object","properties":{"a":{"type":"string"}}}`, `{"a":"x"}`, true},
		{"properties typed bad", `{"type":"object","properties":{"a":{"type":"string"}}}`, `{"a":7}`, false},
		{"enum ok", `{"enum":["a","b"]}`, `"b"`, true},
		{"enum bad", `{"enum":["a","b"]}`, `"c"`, false},
		{"const ok", `{"const":"agent-identity-graph/v1"}`, `"agent-identity-graph/v1"`, true},
		{"const bad", `{"const":"agent-identity-graph/v1"}`, `"other"`, false},
		{"pattern ok", `{"type":"string","pattern":"^v[0-9]+$"}`, `"v12"`, true},
		{"pattern bad", `{"type":"string","pattern":"^v[0-9]+$"}`, `"12"`, false},
		{"minLength bad", `{"type":"string","minLength":2}`, `"a"`, false},
		{"minimum bad", `{"type":"number","minimum":1}`, `0`, false},
		{"minimum ok", `{"type":"number","minimum":1}`, `1`, true},
		{"maximum bad", `{"type":"number","maximum":5}`, `6`, false},
		{"maximum ok", `{"type":"number","maximum":5}`, `5`, true},
		{"additionalProperties false rejects", `{"type":"object","properties":{"a":{}},"additionalProperties":false}`, `{"a":1,"b":2}`, false},
		{"additionalProperties false allows known", `{"type":"object","properties":{"a":{}},"additionalProperties":false}`, `{"a":1}`, true},
		{"additionalProperties true allows unknown", `{"type":"object","properties":{"a":{}},"additionalProperties":true}`, `{"a":1,"b":2}`, true},
		{"additionalProperties schema checks unknown", `{"type":"object","properties":{"a":{}},"additionalProperties":{"type":"string"}}`, `{"a":1,"b":2}`, false},
		{"items ok", `{"type":"array","items":{"type":"integer"}}`, `[1,2,3]`, true},
		{"items bad", `{"type":"array","items":{"type":"integer"}}`, `[1,"two"]`, false},
		{"anyOf ok", `{"anyOf":[{"type":"string"},{"type":"integer"}]}`, `5`, true},
		{"anyOf bad", `{"anyOf":[{"type":"string"},{"type":"integer"}]}`, `true`, false},
		{"oneOf exactly one", `{"oneOf":[{"type":"string"},{"type":"integer"}]}`, `"x"`, true},
		{"oneOf two matches", `{"oneOf":[{"type":"number"},{"type":"integer"}]}`, `4`, false},
		{"oneOf zero matches", `{"oneOf":[{"type":"string"},{"const":1}]}`, `true`, false},
		{"allOf ok", `{"allOf":[{"type":"object"},{"required":["a"]}]}`, `{"a":1}`, true},
		{"allOf bad", `{"allOf":[{"type":"object"},{"required":["a"]}]}`, `{}`, false},
		{"$ref ok", `{` + defs + `,"type":"array","items":{"$ref":"#/$defs/item"}}`, `[{"name":"abc","count":3}]`, true},
		{"$ref pattern bad", `{` + defs + `,"type":"array","items":{"$ref":"#/$defs/item"}}`, `[{"name":"ABC"}]`, false},
		{"$ref missing required", `{` + defs + `,"type":"array","items":{"$ref":"#/$defs/item"}}`, `[{"count":1}]`, false},
		{"$ref minimum bad", `{` + defs + `,"type":"array","items":{"$ref":"#/$defs/item"}}`, `[{"name":"a","count":0}]`, false},
		{"$ref maximum bad", `{` + defs + `,"type":"array","items":{"$ref":"#/$defs/item"}}`, `[{"name":"a","count":9}]`, false},
		{"unknown keyword ignored", `{"type":"object","title":"x","custom":true}`, `{}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateBytes([]byte(tc.schema), []byte(tc.doc))
			if tc.valid && err != nil {
				t.Fatalf("expected valid, got %v", err)
			}
			if !tc.valid && err == nil {
				t.Fatalf("expected invalid, got nil")
			}
		})
	}
}

func TestValidatorErrors(t *testing.T) {
	if err := ValidateBytes([]byte(`{"type":"string"}`), []byte(`not json`)); err == nil {
		t.Error("expected parse error for malformed document")
	}
	if err := ValidateBytes([]byte(`{"$schema":"http://json-schema.org/draft-07/schema#","type":"string"}`), []byte(`"x"`)); err == nil {
		t.Error("expected unsupported dialect error")
	}
	if err := ValidateBytes([]byte(`{"$ref":"#/$defs/missing"}`), []byte(`{}`)); err == nil {
		t.Error("expected unresolved $ref error")
	}
	if err := ValidateFile(filepath.Join(repoRoot(t), "schemas", "nope.json"), demoSnapshotPath(t)); err == nil {
		t.Error("expected read error for missing schema file")
	}
}
