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

func TestUnusedGrantTransitiveAttribution(t *testing.T) {
	// credential -> role -> policy -> resource (3 hops from credential to policy)
	// plus a workflow that assumes the role and an agent that uses the workflow.
	g := model.NewGraph()
	g.AddNode(model.Node{ID: "agent:release", Type: model.TypeAgent, Name: "release"})
	g.AddNode(model.Node{ID: "workflow:ci", Type: model.TypeWorkflow, Name: "ci"})
	g.AddNode(model.Node{ID: "credential:deploy-key", Type: model.TypeCredential, Name: "deploy-key"})
	g.AddNode(model.Node{ID: "role:deploy", Type: model.TypeRole, Name: "deploy"})
	g.AddNode(model.Node{ID: "policy:deploy", Type: model.TypePolicy, Name: "deploy-policy", Provider: "aws"})
	g.AddNode(model.Node{ID: "resource:bucket", Type: model.TypeResource, Name: "bucket", Provider: "aws"})
	g.AddEdge(model.Edge{From: "agent:release", To: "workflow:ci", Type: "uses"})
	g.AddEdge(model.Edge{From: "workflow:ci", To: "role:deploy", Type: "assumes"})
	g.AddEdge(model.Edge{From: "credential:deploy-key", To: "role:deploy", Type: "maps_to"})
	g.AddEdge(model.Edge{From: "role:deploy", To: "policy:deploy", Type: "has_policy", Actions: []string{"s3:GetObject", "s3:PutObject"}})
	g.AddEdge(model.Edge{From: "policy:deploy", To: "resource:bucket", Type: "allows", Actions: []string{"s3:GetObject", "s3:PutObject"}})

	// Usage is emitted by the agent (3 hops to the policy), never by the role.
	g.AddUsage(model.UsageEvent{Timestamp: "2026-12-10T10:00:00Z", Principal: "agent:release", Action: "s3:GetObject", Resource: "resource:bucket"})

	// Default max-hops 3 attributes agent usage through uses->assumes->has_policy.
	findings, err := Run(g, "AIG-011")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("AIG-011 findings = %d, want 1: %+v", len(findings), findings)
	}
	if strings.Join(findings[0].UnusedActions, ",") != "s3:PutObject" {
		t.Errorf("unused actions = %v, want [s3:PutObject]", findings[0].UnusedActions)
	}
	if !strings.Contains(findings[0].Explanation, "up to 3 hop(s)") {
		t.Errorf("explanation should state the hop bound: %s", findings[0].Explanation)
	}

	// max-hops 2 stops at the workflow: the agent's usage is no longer attributed.
	limited, err := RunWithOptions(g, "AIG-011", Options{MaxHops: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(limited) != 1 || len(limited[0].UnusedActions) != 2 {
		t.Errorf("max-hops 2 = %+v, want both actions unused", limited)
	}

	// A time window containing only an out-of-window event has no usage
	// evidence, so AIG-011 stays silent (same rule as a snapshot without usage).
	before, err := RunWithOptions(g, "AIG-011", Options{UsageUntil: "2026-12-01T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != 0 {
		t.Errorf("out-of-window AIG-011 = %+v, want no findings (no in-window usage)", before)
	}
	// Add an in-window event from an unrelated identity: it proves the window
	// is populated without exercising the grant, so both actions are reported unused.
	unrelated := model.NewGraph()
	for _, n := range g.Nodes {
		unrelated.AddNode(*n)
	}
	for _, e := range g.Edges {
		unrelated.AddEdge(e)
	}
	unrelated.AddNode(model.Node{ID: "identity:other", Type: model.TypeIdentity, Name: "other"})
	// In-window usage from an unrelated identity (never attributed) plus
	// out-of-window usage from the attributed agent (2026-12-20).
	unrelated.AddUsage(model.UsageEvent{Timestamp: "2026-12-10T10:00:00Z", Principal: "identity:other", Action: "s3:PutObject", Resource: "resource:bucket"})
	unrelated.AddUsage(model.UsageEvent{Timestamp: "2026-12-20T10:00:00Z", Principal: "agent:release", Action: "s3:GetObject", Resource: "resource:bucket"})
	before, err = RunWithOptions(unrelated, "AIG-011", Options{UsageUntil: "2026-12-15T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != 1 || strings.Join(before[0].UnusedActions, ",") != "s3:GetObject,s3:PutObject" || !strings.Contains(before[0].Explanation, "until 2026-12-15T00:00:00Z") {
		t.Errorf("out-of-window = %+v", before)
	}
	// Without the window the agent's later event counts (s3:GetObject used) while
	// the unrelated identity's usage never exercises the grant.
	noWindow, _ := Run(unrelated, "AIG-011")
	if len(noWindow) != 1 || strings.Join(noWindow[0].UnusedActions, ",") != "s3:PutObject" {
		t.Errorf("unrelated-principal usage must not exercise the grant: %+v", noWindow)
	}
	// A window that includes the agent's later event sees the same partial use.
	after, _ := RunWithOptions(unrelated, "AIG-011", Options{UsageSince: "2026-12-16T00:00:00Z"})
	if len(after) != 1 || strings.Join(after[0].UnusedActions, ",") != "s3:PutObject" {
		t.Errorf("since-window = %+v", after)
	}
	within, err := RunWithOptions(g, "AIG-011", Options{UsageSince: "2026-12-10T00:00:00Z", UsageUntil: "2026-12-11T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if len(within) != 1 || strings.Join(within[0].UnusedActions, ",") != "s3:PutObject" || !strings.Contains(within[0].Explanation, "inclusive") {
		t.Errorf("in-window = %+v", within)
	}

	// Determinism: repeated runs produce identical findings.
	again, _ := Run(g, "AIG-011")
	if len(again) != 1 || again[0].ID != findings[0].ID || again[0].Explanation != findings[0].Explanation {
		t.Error("AIG-011 transitive findings are not deterministic")
	}

	// Time-windowed dormant checks: a window before the usage event makes the
	// used admin role dormant, a window containing it does not.
	admin := model.NewGraph()
	admin.AddNode(model.Node{ID: "role:admin", Type: model.TypeRole, Name: "admin", Attributes: map[string]any{"admin": true}})
	admin.AddUsage(model.UsageEvent{Timestamp: "2026-12-10T10:00:00Z", Principal: "role:admin", Action: "s3:ListBucket"})
	inside, _ := RunWithOptions(admin, "AIG-008", Options{UsageSince: "2026-12-01T00:00:00Z"})
	if len(inside) != 0 {
		t.Errorf("in-window AIG-008 = %d, want 0", len(inside))
	}
	outside, _ := RunWithOptions(admin, "AIG-008", Options{UsageSince: "2026-12-11T00:00:00Z"})
	if len(outside) != 1 {
		t.Errorf("out-of-window AIG-008 = %d, want 1", len(outside))
	}
	// Invalid window / hop options surface as errors.
	if _, err := RunWithOptions(admin, "AIG-008", Options{UsageSince: "bogus"}); err == nil {
		t.Error("invalid --since should error")
	}
	if _, err := RunWithOptions(admin, "AIG-008", Options{MaxHops: 99}); err == nil {
		t.Error("invalid --max-hops should error")
	}
}

func TestDemoTimeWindow(t *testing.T) {
	g := demoGraph(t)
	// The demo usage events are all on 2026-12-16. A window before them leaves
	// AIG-011 with no usage evidence (no findings), while AIG-008/009 flag every
	// dormant candidate.
	before, err := RunWithOptions(g, "", Options{UsageUntil: "2026-12-15T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, f := range before {
		counts[f.RuleID]++
	}
	// Before the window no usage exists: AIG-011 is silent, and all three admin
	// roles (prod-emergency-admin, partner-admin, K8s agent-namespace-admin) and
	// all five sensitive credentials are dormant.
	if counts["AIG-011"] != 0 || counts["AIG-008"] != 3 || counts["AIG-009"] != 5 {
		t.Errorf("before-window counts = %v", counts)
	}
	// A window covering the full day of demo usage produces the same findings
	// (IDs and severities) as the unwindowed analysis.
	full, err := RunWithOptions(g, "", Options{UsageSince: "2026-12-16T00:00:00Z", UsageUntil: "2026-12-17T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	base, _ := Run(g, "")
	if len(full) != len(base) {
		t.Errorf("full-day window findings = %d, unwindowed = %d", len(full), len(base))
	}
	for i := range base {
		if full[i].ID != base[i].ID || full[i].Severity != base[i].Severity || full[i].Summary != base[i].Summary {
			t.Errorf("finding %d differs under full-day window", i)
		}
	}
	// Narrow window excluding the partner-admin usage: partner-admin's wildcard
	// on prod-config-secret becomes unused too (the scope proposal disappears).
	narrow, err := RunWithOptions(g, "AIG-011", Options{UsageUntil: "2026-12-16T09:15:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	foundPartnerSecret := false
	for _, f := range narrow {
		if f.Start == "policy:aws:partner-admin:partner-admin" && f.Target == "resource:aws:prod-config-secret" {
			foundPartnerSecret = true
		}
	}
	if !foundPartnerSecret {
		t.Error("narrow window should mark partner-admin wildcard on prod-config-secret as unused")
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
