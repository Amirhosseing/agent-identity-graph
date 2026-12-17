package importer

import (
	"encoding/json"
	"os"
	"path/filepath"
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

func TestSlugAndWorkflowID(t *testing.T) {
	if got := Slug("  Release Agent (Prod) "); got != "release-agent-prod" {
		t.Errorf("Slug = %q", got)
	}
	if got := WorkflowID("acme/agent-platform", "release.yml"); got != "workflow:acme/agent-platform:release.yml" {
		t.Errorf("WorkflowID = %q", got)
	}
}
