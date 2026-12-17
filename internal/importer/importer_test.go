package importer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

func readDemo(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", "demo", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func buildDemoGraph(t *testing.T) *model.Graph {
	t.Helper()
	g := model.NewGraph()
	if err := ImportGitHub(g, readDemo(t, "github.json"), "github:demo"); err != nil {
		t.Fatal(err)
	}
	if err := ImportAWS(g, readDemo(t, "aws.json"), "aws:demo"); err != nil {
		t.Fatal(err)
	}
	if err := ImportK8s(g, readDemo(t, "k8s.json"), "k8s:demo"); err != nil {
		t.Fatal(err)
	}
	if err := ImportAgentPreflight(g, readDemo(t, "agent-preflight-report.json"), "agent-preflight:demo"); err != nil {
		t.Fatal(err)
	}
	g.Finalize()
	if err := ImportUsage(g, readDemo(t, "usage.json"), "usage:demo"); err != nil {
		t.Fatal(err)
	}
	return g
}

func TestDemoImport(t *testing.T) {
	g := buildDemoGraph(t)
	sum := g.Summarize()
	if sum.Nodes != 44 || sum.Edges != 56 || sum.UsageEvents != 7 {
		t.Fatalf("demo summary = %+v, want 44 nodes, 56 edges, 7 usage", sum)
	}
	// AWS resource merged with GitHub placeholder, not duplicated.
	res := g.Node("resource:aws:prod-docs-bucket")
	if res == nil {
		t.Fatal("missing prod-docs-bucket")
	}
	if res.Provider != "aws" || res.Environment != "prod" || res.Sensitivity != "medium" {
		t.Errorf("resource not enriched: %+v", res)
	}
	if g.HasNode("resource:prod-docs-bucket") {
		t.Errorf("legacy non-provider resource ID should not exist")
	}
	// Policy -> resource edge carries write/admin flags.
	var allows *model.Edge
	for i := range g.Edges {
		e := g.Edges[i]
		if e.From == "policy:aws:prod-deploy:prod-deploy-policy" && e.To == "resource:aws:prod-artifacts-bucket" && e.Type == "allows" {
			allows = &g.Edges[i]
		}
	}
	if allows == nil || !allows.Write || allows.Admin {
		t.Errorf("prod-deploy allows edge = %+v, want write=true admin=false", allows)
	}
	// Role IDs are canonical and not duplicated.
	role := g.Node("role:aws:partner-admin")
	if role == nil || role.Account != "222233334444" {
		t.Fatalf("partner-admin not canonical: %+v", role)
	}
	if !role.AttrBool("admin") {
		t.Errorf("partner-admin should have admin attribute")
	}
	if _, exists := g.Nodes["role:partner-admin"]; exists {
		t.Errorf("non-canonical role id role:partner-admin exists")
	}
	// Public trust edge.
	edge := findEdge(g, "identity:public-unconstrained", "can_assume", "role:aws:prod-emergency-admin")
	if edge == nil || !edge.Public {
		t.Errorf("public trust edge missing or not public: %+v", edge)
	}
	// Cross-account chain.
	if e := findEdge(g, "role:aws:cross-account-ops", "can_assume", "role:aws:partner-admin"); e == nil {
		t.Errorf("cross-account can_assume edge missing")
	}
	// K8s workload link + admin binding.
	if e := findEdge(g, "agent:release-agent", "uses_identity", "identity:k8s:prod-us-east:agents:release-agent"); e == nil {
		t.Errorf("K8s workload link missing")
	}
	if e := findEdge(g, "identity:k8s:prod-us-east:agents:release-agent", "bound_to", "role:k8s:prod-us-east:agents:agent-namespace-admin"); e == nil {
		t.Errorf("K8s role binding missing")
	}
	// K8s wildcard resources keep '*' rather than "unnamed".
	if g.HasNode("resource:k8s:prod-us-east:configmaps:*") != true {
		t.Errorf("expected wildcard configmap resource node")
	}
	// Agent-preflight import.
	ap := g.Node("agent:agent-platform")
	if ap == nil || ap.AttrString("preflight_max_severity") != "error" {
		t.Errorf("agent-preflight import missing: %+v", ap)
	}
	if e := findEdge(g, "agent:agent-platform", "uses", "mcp:docs"); e == nil {
		t.Errorf("agent-preflight MCP edge missing")
	}
	// Usage resolved and deduplicated.
	if !g.IsUsed("role:aws:partner-admin") || g.IsUsed("role:aws:prod-emergency-admin") {
		t.Errorf("usage attribution incorrect")
	}
}

func findEdge(g *model.Graph, from, typ, to string) *model.Edge {
	for i := range g.Edges {
		e := g.Edges[i]
		if e.From == from && e.Type == typ && e.To == to {
			return &g.Edges[i]
		}
	}
	return nil
}

func TestDemoGraphRoundTripAndDeterminism(t *testing.T) {
	g := buildDemoGraph(t)
	snap := g.ToSnapshot()
	b1, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	g2 := buildDemoGraph(t)
	b2, _ := json.MarshalIndent(g2.ToSnapshot(), "", "  ")
	if string(b1) != string(b2) {
		t.Fatalf("snapshot serialization is not deterministic")
	}
	loaded, err := model.FromSnapshot(snap)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Summarize(); got.Nodes != 44 || got.Edges != 56 {
		t.Fatalf("roundtrip summary = %+v", got)
	}
}

func TestStrictInputs(t *testing.T) {
	g := model.NewGraph()
	if err := ImportGitHub(g, []byte(`{"agents":[{"name":"x","typo":true}]}`), "bad"); err == nil {
		t.Error("expected unknown-field error for GitHub export")
	}
	if err := ImportAWS(g, []byte(`{"roles":[{"name":"x"}]}`), "bad"); err != nil {
		t.Errorf("minimal AWS role should decode: %v", err)
	}
	if err := ImportK8s(g, []byte(`{"environment":"prod"}`), "bad"); err == nil {
		t.Error("expected missing cluster error")
	}
	if err := ImportUsage(g, []byte(`not json`), "bad"); err == nil {
		t.Error("expected usage parse error")
	}
}

func TestUsageJSONLAndARNResolution(t *testing.T) {
	g := buildDemoGraph(t)
	before := len(g.Usage)
	usage := `{"principal":"arn:aws:sts::111122223333:assumed-role/prod-deploy/agent-session","action":"s3:GetObject","resource":"arn:aws:s3:::prod-artifacts-bucket","timestamp":"2026-12-16T10:00:00Z"}
{"principal":"prod-deploy","action":"s3:GetObject","resource":"prod-artifacts-bucket"}
`
	if err := ImportUsage(g, []byte(usage), "usage:extra"); err != nil {
		t.Fatal(err)
	}
	// Second event dedupes to the same resolved principal/action/resource except timestamp/source differ.
	if len(g.Usage) != before+2 {
		t.Fatalf("usage count = %d, want %d", len(g.Usage), before+2)
	}
	found := false
	for _, u := range g.Usage {
		if u.Principal == "role:aws:prod-deploy" && u.Resource == "resource:aws:prod-artifacts-bucket" && u.Timestamp == "2026-12-16T10:00:00Z" {
			found = true
		}
	}
	if !found {
		t.Errorf("assumed-role ARN and resource ARN were not resolved")
	}
}

func TestImportMCPMap(t *testing.T) {
	const inv = `{
  "schema": "mcpmap.inventory/v1",
  "engagement": "TEST",
  "assets": [
    {
      "id": "a1", "url": "https://mcp.example.test/mcp", "host": "mcp.example.test",
      "kind": "mcp", "state": "reachable", "status": 200, "source": "fixture", "server": "cloudflare",
      "tls": {"issuer": "CN=Demo", "self_signed": true, "hostname_valid": true, "days_until_expiry": 12},
      "mcp": {
        "server_name": "docs", "server_version": "1.2.3", "protocol_version": "2025-06-18",
        "capabilities": ["tools"], "unauthenticated": true, "auth_required": false,
        "tools": [
          {"name": "search_docs", "description": "Search docs", "read_only_hint": true},
          {"name": "run_shell", "description": "Execute", "destructive_hint": true}
        ]
      }
    },
    {
      "id": "a2", "url": "https://agent.example.test/.well-known/agent-card.json", "host": "agent.example.test",
      "kind": "a2a", "state": "reachable",
      "a2a": {"name": "release-agent", "version": "0.1", "skills": ["deploy"], "security_schemes": []}
    },
    {
      "id": "a3", "url": "https://agent.example.test/.well-known/oauth-protected-resource", "host": "agent.example.test",
      "kind": "oauth_metadata", "state": "reachable",
      "oauth": {"issuer": "https://auth.example.test", "registration_endpoint": "https://auth.example.test/register", "scopes_supported": ["mcp:read"]}
    },
    {"id": "a4", "url": "https://candidate.example.test/mcp", "host": "candidate.example.test", "kind": "mcp", "state": "candidate", "source": "ct"}
  ]
}`
	g := model.NewGraph()
	// An internal node with the same display server name must not be merged with the external endpoint.
	g.AddNode(model.Node{ID: "mcp:docs", Type: model.TypeMCPServer, Name: "docs", Provider: "mcp"})
	if err := ImportMCPMap(g, []byte(inv), "mcpmap:test.json"); err != nil {
		t.Fatal(err)
	}
	if len(g.Sources) != 1 || g.Sources[0] != "mcpmap:test.json" {
		t.Errorf("sources = %v", g.Sources)
	}
	// Internal node stays untouched and unexposed.
	if internal := g.Node("mcp:docs"); internal == nil || internal.Provider != "mcp" || internal.InternetExposed {
		t.Errorf("internal mcp:docs was modified: %+v", internal)
	}

	mcpID := "mcp:mcpmap-https-mcp-example-test-mcp"
	mcp := g.Node(mcpID)
	if mcp == nil || mcp.Type != model.TypeMCPServer || mcp.Provider != "mcpmap" || !mcp.InternetExposed {
		t.Fatalf("external MCP node = %+v", mcp)
	}
	if mcp.Name != "docs (mcp.example.test)" || mcp.AttrString("mcpmap_url") != "https://mcp.example.test/mcp" ||
		mcp.AttrString("mcpmap_state") != "reachable" || mcp.AttrBool("mcpmap_unauthenticated") != true ||
		mcp.AttrBool("mcpmap_tls_self_signed") != true || mcp.AttrString("mcpmap_server_version") != "1.2.3" {
		t.Errorf("MCP attributes = %+v", mcp.Attributes)
	}

	readToolID := "tool:mcpmap-https-mcp-example-test-mcp/search-docs"
	readTool := g.Node(readToolID)
	if readTool == nil || readTool.Type != model.TypeTool || readTool.AttrBool("read_only_hint") != true || readTool.Sensitivity != "" {
		t.Errorf("read tool = %+v", readTool)
	}
	writeToolID := "tool:mcpmap-https-mcp-example-test-mcp/run-shell"
	writeTool := g.Node(writeToolID)
	if writeTool == nil || writeTool.Sensitivity != "high" || writeTool.AttrBool("destructive_hint") != true {
		t.Errorf("destructive tool = %+v", writeTool)
	}
	var readEdge, writeEdge *model.Edge
	for i := range g.Edges {
		e := g.Edges[i]
		if e.From == mcpID && e.To == readToolID && e.Type == "exposes" {
			readEdge = &g.Edges[i]
		}
		if e.From == mcpID && e.To == writeToolID && e.Type == "exposes" {
			writeEdge = &g.Edges[i]
		}
	}
	if readEdge == nil || !readEdge.Read || readEdge.Write {
		t.Errorf("read tool edge = %+v", readEdge)
	}
	if writeEdge == nil || writeEdge.Read || !writeEdge.Write {
		t.Errorf("write tool edge = %+v", writeEdge)
	}

	a2a := g.Node("agent:mcpmap-https-agent-example-test-well-known-agent-card-json")
	if a2a == nil || a2a.Type != model.TypeAgent || !a2a.InternetExposed || a2a.Provider != "mcpmap" || a2a.Name != "release-agent (agent.example.test)" {
		t.Errorf("A2A node = %+v", a2a)
	}
	if skills, ok := a2a.Attributes["mcpmap_skills"].([]string); !ok || len(skills) != 1 || skills[0] != "deploy" {
		t.Errorf("A2A skills = %+v", a2a.Attributes)
	}

	oauth := g.Node("resource:mcpmap-https-agent-example-test-well-known-oauth-protected-resource")
	if oauth == nil || oauth.Type != model.TypeResource || !oauth.InternetExposed ||
		oauth.AttrString("mcpmap_issuer") != "https://auth.example.test" ||
		oauth.AttrString("mcpmap_registration_endpoint") != "https://auth.example.test/register" {
		t.Errorf("OAuth node = %+v", oauth)
	}

	candidate := g.Node("mcp:mcpmap-https-candidate-example-test-mcp")
	if candidate == nil || candidate.InternetExposed || candidate.AttrString("mcpmap_state") != "candidate" {
		t.Errorf("candidate node = %+v", candidate)
	}

	// Schema and JSON errors.
	if err := ImportMCPMap(model.NewGraph(), []byte(`{"schema":"wrong"}`), "bad"); err == nil || !strings.Contains(err.Error(), "unsupported MCPMap inventory schema") {
		t.Errorf("schema error = %v", err)
	}
	if err := ImportMCPMap(model.NewGraph(), []byte(`{not json`), "bad"); err == nil {
		t.Error("expected JSON parse error")
	}
}

func TestImportMCPMapCorrelatesByURL(t *testing.T) {
	g := model.NewGraph()
	g.AddNode(model.Node{ID: "mcp:docs", Type: model.TypeMCPServer, Name: "docs", Provider: "mcp", Attributes: map[string]any{"url": "https://mcp.example.test/mcp/"}})
	g.AddNode(model.Node{ID: "agent:release-agent", Type: model.TypeAgent, Name: "release-agent", Provider: "mcp", Attributes: map[string]any{"url": "https://agent.example.test/.well-known/agent-card.json"}})
	const inv = `{
  "schema": "mcpmap.inventory/v1",
  "assets": [
    {"url": "https://mcp.example.test/mcp", "host": "mcp.example.test", "kind": "mcp", "state": "reachable",
     "mcp": {"server_name": "docs", "unauthenticated": true, "tools": [{"name": "search_docs", "read_only_hint": true}]}},
    {"url": "https://agent.example.test/.well-known/agent-card.json", "host": "agent.example.test", "kind": "a2a", "state": "reachable",
     "a2a": {"name": "release-agent", "skills": ["deploy"]}},
    {"url": "https://new.example.test/mcp", "host": "new.example.test", "kind": "mcp", "state": "candidate"}
  ]
}`
	if err := ImportMCPMap(g, []byte(inv), "mcpmap:test.json"); err != nil {
		t.Fatal(err)
	}
	docs := g.Node("mcp:docs")
	if docs == nil || docs.Provider != "mcp" || !docs.InternetExposed || !docs.AttrBool("mcpmap_correlated") || !docs.AttrBool("mcpmap_unauthenticated") {
		t.Errorf("correlated MCP node = %+v", docs)
	}
	if g.HasNode("mcp:mcpmap-https-mcp-example-test-mcp") {
		t.Error("matching URL should reuse the internal node, not create an external duplicate")
	}
	if tool := g.Node("tool:docs/search-docs"); tool == nil {
		t.Error("tool was not attached to correlated server slug")
	}
	foundEdge := false
	for _, e := range g.Edges {
		if e.From == "mcp:docs" && e.To == "tool:docs/search-docs" && e.Type == "exposes" {
			foundEdge = true
		}
	}
	if !foundEdge {
		t.Error("missing exposes edge from correlated MCP node to tool")
	}
	agent := g.Node("agent:release-agent")
	if agent == nil || !agent.InternetExposed || !agent.AttrBool("mcpmap_correlated") || agent.Name != "release-agent" || agent.Provider != "mcp" {
		t.Errorf("correlated agent = %+v", agent)
	}
	if g.HasNode("agent:mcpmap-https-agent-example-test-well-known-agent-card-json") {
		t.Error("matching A2A URL should reuse the internal agent node")
	}
	// Non-matching URL still becomes a separate external node.
	if n := g.Node("mcp:mcpmap-https-new-example-test-mcp"); n == nil || n.InternetExposed {
		t.Errorf("unmatched candidate node = %+v", n)
	}
}

func TestSlugAndWorkflowID(t *testing.T) {
	if got := Slug("  Release Agent (Prod) "); got != "release-agent-prod" {
		t.Errorf("Slug = %q", got)
	}
	if got := WorkflowID("acme/agent-platform", "release.yml"); got != "workflow:acme/agent-platform:release.yml" {
		t.Errorf("WorkflowID = %q", got)
	}
}
