package leastpriv

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amirhosseing/agent-identity-graph/internal/grants"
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

func TestDemoPlan(t *testing.T) {
	g := demoGraph(t)
	plan := Build(g, "test")
	if plan.Schema != Schema || plan.Tool != "aig" || plan.Version != "test" {
		t.Fatalf("unexpected plan header: %+v", plan)
	}
	if plan.Nodes != 44 || plan.Edges != 56 || plan.UsageEvents != 7 {
		t.Errorf("snapshot counts = %d/%d/%d", plan.Nodes, plan.Edges, plan.UsageEvents)
	}
	if plan.Summary.Total != 21 || len(plan.Proposals) != 21 {
		t.Fatalf("proposals = %d, want 21", len(plan.Proposals))
	}
	if plan.Summary.ByType[TypeScopeAdminPolicy] != 1 || plan.Summary.ByType[TypeRemoveUnusedActions] != 4 || plan.Summary.ByType[TypeRemoveUnusedGrant] != 16 {
		t.Errorf("by_type = %v", plan.Summary.ByType)
	}
	if plan.Summary.BySeverity["high"] != 13 || plan.Summary.BySeverity["medium"] != 8 {
		t.Errorf("by_severity = %v", plan.Summary.BySeverity)
	}

	byKey := map[string]Proposal{}
	for _, p := range plan.Proposals {
		byKey[p.Type+"|"+p.Source+"->"+p.Target] = p
		if p.ID == "" || p.Rationale == "" || len(p.CurrentActions) == 0 || len(p.RemoveActions) == 0 {
			t.Errorf("incomplete proposal: %+v", p)
		}
	}
	scope, ok := byKey[TypeScopeAdminPolicy+"|policy:aws:partner-admin:partner-admin->resource:aws:prod-config-secret"]
	if !ok {
		t.Fatal("missing scope_admin_policy proposal for partner-admin -> prod-config-secret")
	}
	if scope.Severity != "high" || strings.Join(scope.KeepActions, ",") != "s3:GetObject" || strings.Join(scope.RemoveActions, ",") != "*" || strings.Join(scope.ObservedActions, ",") != "s3:GetObject" || scope.OwnerRole != "role:aws:partner-admin" || !scope.WildcardGrant {
		t.Errorf("scope proposal = %+v", scope)
	}
	github := byKey[TypeRemoveUnusedActions+"|credential:github-app-release->resource:github:acme/agent-platform"]
	if strings.Join(github.KeepActions, ",") != "contents:write" || strings.Join(github.RemoveActions, ",") != "pull_requests:write" || github.Severity != "medium" {
		t.Errorf("github proposal = %+v", github)
	}
	support := byKey[TypeRemoveUnusedActions+"|credential:support-mcp-token->resource:aws:prod-customer-db"]
	if strings.Join(support.KeepActions, ",") != "rds:DescribeDBInstances" || strings.Join(support.RemoveActions, ",") != "rds:StartExportTask" {
		t.Errorf("support proposal = %+v", support)
	}
	docs := byKey[TypeRemoveUnusedGrant+"|credential:mcp-docs-token->resource:aws:prod-docs-bucket"]
	if len(docs.KeepActions) != 0 || strings.Join(docs.RemoveActions, ",") != "s3:GetObject,s3:PutObject" {
		t.Errorf("docs proposal = %+v", docs)
	}
	if _, ok := byKey[TypeRemoveUnusedGrant+"|policy:aws:prod-emergency-admin:emergency-admin->resource:aws:prod-customer-db"]; !ok {
		t.Error("missing emergency-admin remove_unused_grant proposal")
	}
	// Deterministic ordering and output.
	plan2 := Build(g, "test")
	js1, err := RenderJSON(plan)
	if err != nil {
		t.Fatal(err)
	}
	js2, _ := RenderJSON(plan2)
	if js1 != js2 {
		t.Error("plan JSON is not deterministic")
	}
	var parsed Plan
	if err := json.Unmarshal([]byte(js1), &parsed); err != nil || parsed.Summary.Total != 21 {
		t.Errorf("plan JSON invalid: %v", err)
	}
	tf1 := RenderTerraform(g, plan)
	tf2 := RenderTerraform(g, plan2)
	if tf1 != tf2 {
		t.Error("Terraform output is not deterministic")
	}
	for _, want := range []string{
		"# schema: agent-identity-graph.least-privilege/v1",
		"# summary: 21 proposal(s)",
		"# [HIGH] " + scope.ID + "  scope_admin_policy",
		`#   rationale: Role "partner-admin" policy "partner-admin" grants wildcard/administrative access`,
		`resource "aws_iam_policy" "partner_admin"`,
		`name = "partner-admin-aig-least-privilege"`,
		`Sid      = "AllowProdConfigSecret"`,
		`Action   = ["s3:GetObject"]`,
		`Resource = ["arn:aws:secretsmanager:us-east-1:111122223333:secret:prod/config"]`,
		`resource "aws_iam_policy" "dev_readonly"`,
		`Action   = ["s3:GetObject"]`,
		`resource "aws_iam_policy" "prod_deploy_policy"`,
		`Action   = ["s3:PutObject"]`,
		`# Policy "emergency-admin"`,
		"# All grants on this policy are removed by the proposals",
		"# Manual review proposals",
		"credential:github-app-release",
		"policy:k8s:prod-us-east:agents:agent-namespace-admin",
	} {
		if !strings.Contains(tf1, want) {
			t.Errorf("Terraform output missing %q:\n%s", want, tf1)
		}
	}
	if got := strings.Count(tf1, `resource "aws_iam_policy"`); got != 3 {
		t.Errorf("aws_iam_policy resource count = %d, want 3", got)
	}
	if strings.Contains(tf1, `resource "aws_iam_policy" "emergency_admin"`) {
		t.Error("fully removed policy must not render a replacement resource")
	}
}

func TestBuildWithOptionsWindowAndHops(t *testing.T) {
	g := model.NewGraph()
	g.GeneratedAt = "2026-12-20T00:00:00Z"
	g.AddNode(model.Node{ID: "agent:a", Type: model.TypeAgent, Name: "a"})
	g.AddNode(model.Node{ID: "workflow:w", Type: model.TypeWorkflow, Name: "w"})
	g.AddNode(model.Node{ID: "role:r", Type: model.TypeRole, Name: "r"})
	g.AddNode(model.Node{ID: "policy:p", Type: model.TypePolicy, Name: "p", Provider: "aws"})
	g.AddNode(model.Node{ID: "resource:res", Type: model.TypeResource, Name: "res", Provider: "aws"})
	g.AddEdge(model.Edge{From: "agent:a", To: "workflow:w", Type: "uses"})
	g.AddEdge(model.Edge{From: "workflow:w", To: "role:r", Type: "assumes"})
	g.AddEdge(model.Edge{From: "role:r", To: "policy:p", Type: "has_policy", Actions: []string{"s3:GetObject", "s3:PutObject"}})
	g.AddEdge(model.Edge{From: "policy:p", To: "resource:res", Type: "allows", Actions: []string{"s3:GetObject", "s3:PutObject"}})
	g.AddUsage(model.UsageEvent{Timestamp: "2026-12-10T00:00:00Z", Principal: "agent:a", Action: "s3:GetObject", Resource: "resource:res"})

	// Default build: transitive attribution (3 hops) reaches the agent.
	def := Build(g, "test")
	if def.Attribution != nil {
		t.Errorf("default plan must not emit attribution metadata: %+v", def.Attribution)
	}
	if def.Summary.Total != 1 || def.Summary.ByType[TypeRemoveUnusedActions] != 1 || strings.Join(def.Proposals[0].KeepActions, ",") != "s3:GetObject" {
		t.Fatalf("default proposals = %+v", def.Proposals)
	}

	// Window that excludes the agent event: whole grant becomes unused.
	excl, err := BuildWithOptions(g, "test", grants.Options{Since: "2026-12-11T00:00:00Z", MaxHops: 3})
	if err != nil {
		t.Fatal(err)
	}
	if excl.Attribution == nil || excl.Attribution.Since != "2026-12-11T00:00:00Z" || excl.Attribution.MaxHops != 3 || excl.UsageEvents != 0 {
		t.Errorf("excluded plan metadata = %+v usage=%d", excl.Attribution, excl.UsageEvents)
	}
	if excl.Summary.Total != 0 || len(excl.Proposals) != 0 {
		t.Errorf("no in-window usage must yield no proposals: %+v", excl.Proposals)
	}

	// max-hops 1: agent usage (3 hops) is not attributed.
	shallow, err := BuildWithOptions(g, "test", grants.Options{MaxHops: 1})
	if err != nil {
		t.Fatal(err)
	}
	if shallow.Attribution == nil || shallow.Attribution.MaxHops != 1 || shallow.Summary.Total != 1 || shallow.Summary.ByType[TypeRemoveUnusedGrant] != 1 {
		t.Errorf("max-hops 1 plan = %+v attribution=%+v", shallow.Summary, shallow.Attribution)
	}
	// max-hops 2: workflow is attributed but its usage is named agent:a (3 hops), so still unused.
	shallow2, _ := BuildWithOptions(g, "test", grants.Options{MaxHops: 2})
	if shallow2.Summary.ByType[TypeRemoveUnusedGrant] != 1 {
		t.Errorf("max-hops 2 plan = %+v", shallow2.Summary)
	}
	// Determinism and Terraform attribution header.
	inWin, _ := BuildWithOptions(g, "test", grants.Options{Since: "2026-12-01T00:00:00Z", Until: "2026-12-31T00:00:00Z", MaxHops: 3})
	js1, _ := RenderJSON(inWin)
	inWin2, _ := BuildWithOptions(g, "test", grants.Options{Since: "2026-12-01T00:00:00Z", Until: "2026-12-31T00:00:00Z", MaxHops: 3})
	js2, _ := RenderJSON(inWin2)
	if js1 != js2 || !strings.Contains(js1, `"attribution"`) || !strings.Contains(js1, `"max_hops": 3`) {
		t.Errorf("windowed JSON not deterministic or missing attribution: %s", js1)
	}
	tf := RenderTerraform(g, inWin)
	if !strings.Contains(tf, "# attribution: since=2026-12-01T00:00:00Z until=2026-12-31T00:00:00Z max_hops=3") {
		t.Errorf("Terraform output missing attribution header:\n%s", tf)
	}
	if strings.Contains(RenderTerraform(g, def), "# attribution:") {
		t.Error("default Terraform output must not include an attribution header")
	}
	// Invalid options.
	if _, err := BuildWithOptions(g, "test", grants.Options{MaxHops: 42}); err == nil {
		t.Error("invalid max-hops should error")
	}
	if _, err := BuildWithOptions(g, "test", grants.Options{Since: "nope"}); err == nil {
		t.Error("invalid since should error")
	}
}

func TestNoUsageNoProposals(t *testing.T) {
	g := model.NewGraph()
	g.AddNode(model.Node{ID: "credential:c", Type: model.TypeCredential, Name: "c"})
	g.AddNode(model.Node{ID: "resource:r", Type: model.TypeResource, Name: "r"})
	g.AddEdge(model.Edge{From: "credential:c", To: "resource:r", Type: "grants", Actions: []string{"s3:GetObject"}})
	plan := Build(g, "test")
	if plan.Summary.Total != 0 || len(plan.Proposals) != 0 {
		t.Fatalf("without usage proposals = %+v", plan.Proposals)
	}
	tf := RenderTerraform(g, plan)
	if !strings.Contains(tf, "# summary: 0 proposal(s)") {
		t.Errorf("empty Terraform output missing summary:\n%s", tf)
	}
}

func TestTerraformEscapingAndSIDs(t *testing.T) {
	g := model.NewGraph()
	g.AddNode(model.Node{ID: "role:r", Type: model.TypeRole, Name: "role\"r"})
	g.AddNode(model.Node{ID: "policy:p", Type: model.TypePolicy, Name: "pol\"icy\n${var.x}", Provider: "aws"})
	g.AddNode(model.Node{ID: "resource:weird", Type: model.TypeResource, Name: "weird\"\n${var.x}", Provider: "aws", Attributes: map[string]any{"arn": `arn:aws:s3:::x"y${z}%{w}\`}})
	actions := []string{"*"}
	g.AddEdge(model.Edge{From: "role:r", To: "policy:p", Type: "has_policy", Actions: actions})
	g.AddEdge(model.Edge{From: "policy:p", To: "resource:weird", Type: "allows", Actions: actions, Admin: true})
	usedAction := `s3:Get"Obj` + "\n${x}"
	g.AddUsage(model.UsageEvent{Principal: "role:r", Action: usedAction, Resource: "resource:weird"})

	plan := Build(g, "test")
	if plan.Summary.Total != 1 || plan.Proposals[0].Type != TypeScopeAdminPolicy {
		t.Fatalf("proposals = %+v", plan.Proposals)
	}
	tf := RenderTerraform(g, plan)
	for _, want := range []string{
		`resource "aws_iam_policy" "pol_icy_var_x"`,
		`name = "pol\"icy\n$${var.x}-aig-least-privilege"`,
		`Action   = ["s3:Get\"Obj\n$${x}"]`,
		`Resource = ["arn:aws:s3:::x\"y$${z}%%{w}\\"]`,
	} {
		if !strings.Contains(tf, want) {
			t.Errorf("escaped Terraform missing %q:\n%s", want, tf)
		}
	}
	// Comment lines must not be split by untrusted newlines in names/ARNs.
	for _, line := range strings.Split(tf, "\n") {
		if strings.HasPrefix(line, "resource ") || strings.HasPrefix(line, "#") || strings.HasPrefix(line, " ") || line == "}" || line == "" {
			continue
		}
		t.Errorf("unexpected uncommented HCL line: %q", line)
	}

	// SIDs are alphanumeric, unique and reasonably short.
	used := map[string]bool{}
	s1 := uniqueSID("prod-artifacts-bucket", 1, used)
	s2 := uniqueSID("prod-artifacts-bucket", 2, used)
	if s1 != "AllowProdArtifactsBucket" || s2 == s1 || !strings.HasPrefix(s2, "AllowProdArtifactsBucket") {
		t.Errorf("uniqueSID = %q, %q", s1, s2)
	}
	if got := uniqueSID("!!!", 3, used); got != "AllowResource3" {
		t.Errorf("empty-name SID = %q", got)
	}
	// Labels are unique even for colliding policy names.
	labels := map[string]bool{}
	l1 := uniqueLabel("same name", "policy:a", labels)
	l2 := uniqueLabel("same name", "policy:b", labels)
	if l1 == l2 || l1 == "" || l2 == "" {
		t.Errorf("uniqueLabel collision not handled: %q %q", l1, l2)
	}
}
