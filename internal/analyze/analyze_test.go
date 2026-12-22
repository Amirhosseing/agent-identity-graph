package analyze

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
	"github.com/Amirhosseing/agent-identity-graph/internal/snapshot"
)

func demoGraph(t *testing.T) *model.Graph {
	t.Helper()
	g, _, err := snapshot.Load(filepath.Join("..", "..", "examples", "demo", "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestDemoQueriesCoverage(t *testing.T) {
	g := demoGraph(t)
	findings, err := Run(g, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 42 {
		t.Fatalf("findings = %d, want 42", len(findings))
	}
	wantCounts := map[string]int{
		"AIG-001": 2, "AIG-002": 5, "AIG-003": 2, "AIG-004": 2, "AIG-005": 1,
		"AIG-006": 5, "AIG-007": 1, "AIG-008": 2, "AIG-009": 1, "AIG-010": 1,
		"AIG-011": 20,
	}
	gotCounts := map[string]int{}
	for _, f := range findings {
		gotCounts[f.RuleID]++
		if f.ID == "" || f.Title == "" || f.Summary == "" || f.Explanation == "" || f.Remediation == "" || len(f.Steps) == 0 {
			t.Errorf("incomplete finding: %+v", f)
		}
		if f.RuleID == "AIG-008" || f.RuleID == "AIG-009" || f.RuleID == "AIG-011" {
			if !f.Unused {
				t.Errorf("%s finding %s should be marked unused", f.RuleID, f.ID)
			}
		}
		if f.RuleID == "AIG-011" && len(f.UnusedActions) == 0 {
			t.Errorf("AIG-011 finding %s should list unused_actions", f.ID)
		}
	}
	for id, want := range wantCounts {
		if gotCounts[id] != want {
			t.Errorf("%s findings = %d, want %d", id, gotCounts[id], want)
		}
	}
	if len(gotCounts) != len(wantCounts) {
		t.Errorf("unexpected query IDs in findings: %v", gotCounts)
	}
	// dev-assistant only has a low-sensitivity dev read role; it must not appear.
	for _, f := range findings {
		if strings.HasPrefix(f.Start, "agent:dev-assistant") {
			t.Errorf("dev-assistant should have no findings, got %s: %s", f.RuleID, f.Summary)
		}
	}
	// Exactly one finding per rule/start/target (shortest path dedupe).
	seen := map[string]bool{}
	for _, f := range findings {
		key := f.RuleID + "|" + f.Start + "|" + f.Target
		if seen[key] {
			t.Errorf("duplicate finding for %s", key)
		}
		seen[key] = true
	}
}

func TestSpecificQuerySemantics(t *testing.T) {
	g := demoGraph(t)
	findings, err := Run(g, "AIG-001")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("AIG-001 = %d findings, want 2", len(findings))
	}
	targets := map[string]bool{}
	for _, f := range findings {
		if f.Start != "agent:release-agent" {
			t.Errorf("AIG-001 start = %s", f.Start)
		}
		targets[f.Target] = true
		if f.Severity != "critical" {
			t.Errorf("AIG-001 severity = %s", f.Severity)
		}
	}
	if !targets["role:aws:partner-admin"] || !targets["role:k8s:prod-us-east:agents:agent-namespace-admin"] {
		t.Errorf("AIG-001 targets = %v", targets)
	}

	pub, _ := Run(g, "AIG-006")
	if len(pub) != 5 {
		t.Fatalf("AIG-006 = %d findings, want 5", len(pub))
	}
	for _, f := range pub {
		if f.Start != "identity:public-unconstrained" || !strings.Contains(f.Summary, "prod-emergency-admin") {
			t.Errorf("unexpected AIG-006 finding: %s", f.Summary)
		}
	}
	for _, step := range pub[0].Steps {
		if step.NodeID == "identity:public-unconstrained" && !strings.HasPrefix(pub[0].Steps[1].EdgeType, "can_assume") {
			t.Errorf("public finding does not traverse can_assume: %+v", pub[0].Steps)
		}
	}

	unused, _ := Run(g, "AIG-009")
	if len(unused) != 1 || unused[0].Start != "credential:mcp-docs-token" {
		t.Errorf("AIG-009 = %+v", unused)
	}
	dormant, _ := Run(g, "AIG-008")
	for _, f := range dormant {
		if f.Start == "role:aws:partner-admin" {
			t.Errorf("partner-admin is used and must not be dormant")
		}
	}

	cross, _ := Run(g, "AIG-007")
	if len(cross) != 1 || cross[0].Start != "role:aws:cross-account-ops" || cross[0].Target != "role:aws:partner-admin" {
		t.Errorf("AIG-007 = %+v", cross)
	}
	if e := findStep(cross[0], "role:aws:partner-admin"); e == nil || e.EdgeType != "can_assume" {
		t.Errorf("cross-account finding missing can_assume step")
	}
}

func TestUnusedGrantSemantics(t *testing.T) {
	g := demoGraph(t)
	findings, err := Run(g, "AIG-011")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 20 {
		t.Fatalf("AIG-011 = %d findings, want 20", len(findings))
	}
	byKey := map[string]Finding{}
	severity := map[string]int{}
	for _, f := range findings {
		byKey[f.Start+"->"+f.Target] = f
		severity[f.Severity]++
	}
	if severity["high"] != 12 || severity["medium"] != 8 {
		t.Errorf("AIG-011 severities = %v, want 12 high / 8 medium", severity)
	}
	// Partial usage: only the unexercised action is listed.
	gh := byKey["credential:github-app-release->resource:github:acme/agent-platform"]
	if len(gh.UnusedActions) != 1 || gh.UnusedActions[0] != "pull_requests:write" || gh.Severity != "medium" {
		t.Errorf("github-app-release unused grant = %+v", gh.UnusedActions)
	}
	sup := byKey["credential:support-mcp-token->resource:aws:prod-customer-db"]
	if len(sup.UnusedActions) != 1 || sup.UnusedActions[0] != "rds:StartExportTask" {
		t.Errorf("support-mcp-token unused actions = %+v", sup.UnusedActions)
	}
	// Credential usage mapping to a role counts for that role's policy.
	dev := byKey["policy:aws:dev-readonly:dev-readonly->resource:aws:dev-artifacts-bucket"]
	if len(dev.UnusedActions) != 1 || dev.UnusedActions[0] != "s3:ListBucket" {
		t.Errorf("dev-readonly unused actions = %+v (want only s3:ListBucket)", dev.UnusedActions)
	}
	// A wildcard grant exercised on one resource is not unused for that resource.
	if _, ok := byKey["policy:aws:partner-admin:partner-admin->resource:aws:prod-config-secret"]; ok {
		t.Error("partner-admin wildcard on prod-config-secret is exercised and must not be unused")
	}
	// Unexercised wildcard grants are high severity and list "*".
	pEmer := byKey["policy:aws:prod-emergency-admin:emergency-admin->resource:aws:prod-customer-db"]
	if pEmer.Severity != "high" || len(pEmer.UnusedActions) != 1 || pEmer.UnusedActions[0] != "*" {
		t.Errorf("prod-emergency-admin unused grant = sev %s actions %v", pEmer.Severity, pEmer.UnusedActions)
	}
	// Without usage events the rule stays silent (no evidence).
	noUsage := model.NewGraph()
	noUsage.AddNode(model.Node{ID: "credential:x", Type: model.TypeCredential, Name: "x"})
	noUsage.AddNode(model.Node{ID: "resource:r", Type: model.TypeResource, Name: "r"})
	noUsage.AddEdge(model.Edge{From: "credential:x", To: "resource:r", Type: "grants", Actions: []string{"s3:GetObject"}})
	if got, _ := Run(noUsage, "AIG-011"); len(got) != 0 {
		t.Errorf("AIG-011 without usage = %d findings, want 0", len(got))
	}
}

func findStep(f Finding, nodeID string) *PathStep {
	for i := range f.Steps {
		if f.Steps[i].NodeID == nodeID {
			return &f.Steps[i]
		}
	}
	return nil
}

func TestExplainAndFilter(t *testing.T) {
	g := demoGraph(t)
	all, _ := Run(g, "")
	if len(all) == 0 {
		t.Fatal("no findings")
	}
	f, ok, err := Explain(g, all[0].ID)
	if err != nil || !ok || f.ID != all[0].ID {
		t.Fatalf("Explain = %+v, %v, %v", f, ok, err)
	}
	if _, ok, _ := Explain(g, "AIG-999-deadbeef"); ok {
		t.Error("unknown finding should not be found")
	}
	if _, err := Run(g, "AIG-999"); err == nil {
		t.Error("unknown query should error")
	}
	if got, _ := Run(g, "aig-006"); len(got) != 5 {
		t.Errorf("lowercase query filter = %d, want 5", len(got))
	}
}

func TestFindingIDsStable(t *testing.T) {
	g := demoGraph(t)
	a, _ := Run(g, "")
	b, _ := Run(g, "")
	if len(a) != len(b) {
		t.Fatal("non-deterministic finding count")
	}
	for i := range a {
		if a[i].ID != b[i].ID || a[i].Summary != b[i].Summary {
			t.Fatalf("finding %d is not deterministic", i)
		}
	}
}

func TestSeverityHelpers(t *testing.T) {
	if !MeetsThreshold("critical", "high") || !MeetsThreshold("high", "high") || MeetsThreshold("medium", "high") {
		t.Error("MeetsThreshold logic incorrect")
	}
	if MeetsThreshold("critical", "none") || MeetsThreshold("critical", "") {
		t.Error("none threshold must never fail")
	}
}
