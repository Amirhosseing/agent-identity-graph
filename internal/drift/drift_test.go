package drift

import (
	"encoding/json"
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

func TestCompareIdentical(t *testing.T) {
	g := demoGraph(t)
	d, err := Compare(g, g, NewInput("a.json", g), NewInput("b.json", g), "test")
	if err != nil {
		t.Fatal(err)
	}
	if d.Schema != Schema || d.HasDrift {
		t.Fatalf("unexpected schema/drift: %s %v", d.Schema, d.HasDrift)
	}
	if d.Summary.NodesAdded != 0 || d.Summary.EdgesChanged != 0 || d.Summary.UsageAdded != 0 || d.Summary.FindingsAdded != 0 {
		t.Errorf("identical snapshots produced changes: %+v", d.Summary)
	}
	if d.Risk.Direction != "unchanged" || d.Risk.Score.Delta != 0 || d.Risk.Score.Old != d.Risk.Score.New {
		t.Errorf("risk delta on identical snapshots = %+v", d.Risk)
	}
	if len(d.Risk.AddedFindings) != 0 || len(d.Risk.RemovedFindings) != 0 {
		t.Errorf("risk findings changed on identical snapshots")
	}
	js1, err := RenderJSON(d)
	if err != nil {
		t.Fatal(err)
	}
	js2, _ := RenderJSON(d)
	if js1 != js2 {
		t.Error("JSON drift output must be deterministic")
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(js1), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	text := RenderText(d)
	for _, want := range []string{"Drift: no", "Risk: score", "unchanged", "No node, edge, usage or risk findings changed."} {
		if !strings.Contains(text, want) {
			t.Errorf("text drift missing %q:\n%s", want, text)
		}
	}
}

func TestCompareChangesAndRiskDelta(t *testing.T) {
	oldG := model.NewGraph()
	oldG.GeneratedAt = "2026-12-01T00:00:00Z"
	oldG.AddNode(model.Node{ID: "agent:a", Type: model.TypeAgent, Name: "a", Environment: "dev", Attributes: map[string]any{"team": "core", "legacy": true}})
	oldG.AddNode(model.Node{ID: "role:r", Type: model.TypeRole, Name: "r"})
	oldG.AddNode(model.Node{ID: "policy:p", Type: model.TypePolicy, Name: "p", Provider: "aws"})
	oldG.AddNode(model.Node{ID: "resource:data", Type: model.TypeResource, Name: "data", Provider: "aws", Sensitivity: "medium"})
	oldG.AddNode(model.Node{ID: "identity:unrelated", Type: model.TypeIdentity, Name: "unrelated"})
	oldG.AddEdge(model.Edge{From: "agent:a", To: "role:r", Type: "uses", Actions: []string{"run"}})
	oldG.AddEdge(model.Edge{From: "role:r", To: "policy:p", Type: "has_policy"})
	oldG.AddEdge(model.Edge{From: "policy:p", To: "resource:data", Type: "allows", Actions: []string{"s3:GetObject"}})
	// Usage comes from an identity that is not attributed to role:r, so the
	// policy grant stays unused (AIG-011 medium).
	oldG.AddUsage(model.UsageEvent{Principal: "identity:unrelated", Action: "s3:GetObject", Resource: "resource:data"})

	newG := model.NewGraph()
	newG.GeneratedAt = "2026-12-02T00:00:00Z"
	newG.AddNode(model.Node{ID: "agent:a", Type: model.TypeAgent, Name: "a", Environment: "prod", Attributes: map[string]any{"team": "platform"}})
	newG.AddNode(model.Node{ID: "role:r", Type: model.TypeRole, Name: "r"})
	newG.AddNode(model.Node{ID: "role:admin", Type: model.TypeRole, Name: "admin", Attributes: map[string]any{"admin": true}})
	newG.AddNode(model.Node{ID: "policy:p", Type: model.TypePolicy, Name: "p", Provider: "aws"})
	newG.AddNode(model.Node{ID: "policy:admin", Type: model.TypePolicy, Name: "admin-policy", Provider: "aws", Attributes: map[string]any{"admin": true}})
	newG.AddNode(model.Node{ID: "resource:data", Type: model.TypeResource, Name: "data", Provider: "aws", Sensitivity: "critical"})
	newG.AddNode(model.Node{ID: "resource:secret", Type: model.TypeResource, Name: "secret", Provider: "aws", Environment: "prod", Sensitivity: "critical", Attributes: map[string]any{"resource_type": "secret"}})
	newG.AddNode(model.Node{ID: "identity:unrelated", Type: model.TypeIdentity, Name: "unrelated"})
	newG.AddEdge(model.Edge{From: "agent:a", To: "role:r", Type: "uses", Actions: []string{"run"}})
	newG.AddEdge(model.Edge{From: "agent:a", To: "role:admin", Type: "assumes"})
	newG.AddEdge(model.Edge{From: "role:r", To: "policy:p", Type: "has_policy"})
	newG.AddEdge(model.Edge{From: "role:admin", To: "policy:admin", Type: "has_policy", Admin: true, Actions: []string{"*"}})
	newG.AddEdge(model.Edge{From: "policy:p", To: "resource:data", Type: "allows", Actions: []string{"s3:GetObject"}})
	newG.AddEdge(model.Edge{From: "policy:admin", To: "resource:secret", Type: "allows", Actions: []string{"*"}, Admin: true, Write: true, Read: true, Wildcard: true})
	newG.AddUsage(model.UsageEvent{Principal: "identity:unrelated", Action: "s3:GetObject", Resource: "resource:data"})
	// Transitive attribution: agent:a uses role:r, which has_policy policy:p, so
	// this usage exercises policy:p's grant on resource:data (2 hops).
	newG.AddUsage(model.UsageEvent{Principal: "agent:a", Action: "s3:GetObject", Resource: "resource:data"})

	// Add an extra usage event on the new side to exercise multiset diffing,
	// and append directly so AddUsage dedupe does not collapse it.
	newG.Usage = append(newG.Usage, model.UsageEvent{Principal: "identity:unrelated", Action: "s3:ListBucket", Resource: "resource:data"})

	d, err := Compare(oldG, newG, NewInput("old.json", oldG), NewInput("new.json", newG), "test")
	if err != nil {
		t.Fatal(err)
	}
	if !d.HasDrift {
		t.Fatal("expected drift")
	}
	if d.Summary.NodesAdded != 3 || d.Summary.NodesRemoved != 0 || d.Summary.NodesChanged != 2 {
		t.Errorf("node summary = %+v", d.Summary)
	}
	if d.Summary.EdgesAdded != 3 || d.Summary.EdgesRemoved != 0 || d.Summary.EdgesChanged != 0 {
		t.Errorf("edge summary = %+v", d.Summary)
	}
	if d.Summary.UsageAdded != 2 || d.Summary.UsageRemoved != 0 {
		t.Errorf("usage summary = %+v", d.Summary)
	}
	// Node change detail: environment and attributes.
	var agentChanged, dataChanged bool
	for _, n := range d.Nodes.Changed {
		switch n.ID {
		case "agent:a":
			agentChanged = true
			fields := map[string]string{}
			for _, c := range n.Changes {
				fields[c.Field] = c.Old + "->" + c.New
			}
			if fields["environment"] != "dev->prod" || fields["attributes.team"] != "core->platform" || fields["attributes.legacy"] != "true->(absent)" {
				t.Errorf("agent:a changes = %+v", n.Changes)
			}
		case "resource:data":
			dataChanged = true
		}
	}
	if !agentChanged || !dataChanged {
		t.Errorf("changed nodes = %+v", d.Nodes.Changed)
	}

	// Risk: old had one medium AIG-011 finding on policy:p (score 2; the
	// unrelated usage principal is not attributed to role:r). New adds AIG-001
	// critical, AIG-002 critical + high, AIG-008 dormant admin medium, and a
	// high AIG-011 for the new admin grant (10+10+5+2+5 = 32); policy:p is now
	// exercised by agent:a through the transitive uses->has_policy attribution,
	// so its old medium finding is removed.
	if d.Risk.Score.Old != 2 || d.Risk.Score.New != 32 || d.Risk.Score.Delta != 30 || d.Risk.Direction != "increased" {
		t.Errorf("risk score = %+v direction=%s", d.Risk.Score, d.Risk.Direction)
	}
	if d.Risk.Findings.Old != 1 || d.Risk.Findings.New != 5 || d.Summary.FindingsAdded != 5 || d.Summary.FindingsRemoved != 1 {
		t.Errorf("risk findings = %+v added=%d removed=%d", d.Risk.Findings, d.Summary.FindingsAdded, d.Summary.FindingsRemoved)
	}
	if d.Risk.BySeverity["critical"].Delta != 2 || d.Risk.BySeverity["high"].Delta != 2 || d.Risk.BySeverity["medium"].Delta != 0 {
		t.Errorf("severity deltas = %+v", d.Risk.BySeverity)
	}
	jsonOut, err := RenderJSON(d)
	if err != nil {
		t.Fatal(err)
	}
	var parsed Drift
	if err := json.Unmarshal([]byte(jsonOut), &parsed); err != nil {
		t.Fatalf("drift JSON invalid: %v", err)
	}
	if !parsed.HasDrift || parsed.Risk.Direction != "increased" || parsed.Summary.NodesAdded != 3 {
		t.Errorf("JSON roundtrip mismatch: %+v", parsed.Summary)
	}
	text := RenderText(d)
	for _, want := range []string{
		"Drift: yes",
		"environment: dev -> prod",
		"+ [CRITICAL] AIG-001",
		"Risk: score 2 -> 32 (+30, increased)",
		"Added nodes (3):",
		"Added usage events (2):",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text drift missing %q:\n%s", want, text)
		}
	}

	// Reverse comparison decreases risk.
	rev, err := Compare(newG, oldG, NewInput("new.json", newG), NewInput("old.json", oldG), "test")
	if err != nil {
		t.Fatal(err)
	}
	if rev.Risk.Direction != "decreased" || rev.Risk.Score.Delta != -30 || rev.Summary.FindingsRemoved != 5 || rev.Summary.FindingsAdded != 1 {
		t.Errorf("reverse risk = %+v %+v", rev.Risk.Score, rev.Risk.Direction)
	}
}

func TestCompareChangedEdge(t *testing.T) {
	oldG := model.NewGraph()
	oldG.AddNode(model.Node{ID: "credential:c", Type: model.TypeCredential, Name: "c"})
	oldG.AddNode(model.Node{ID: "resource:r", Type: model.TypeResource, Name: "r"})
	oldG.AddEdge(model.Edge{From: "credential:c", To: "resource:r", Type: "grants", Actions: []string{"s3:GetObject", "s3:PutObject"}, Write: true, Read: true})

	newG := model.NewGraph()
	newG.AddNode(model.Node{ID: "credential:c", Type: model.TypeCredential, Name: "c"})
	newG.AddNode(model.Node{ID: "resource:r", Type: model.TypeResource, Name: "r"})
	newG.AddEdge(model.Edge{From: "credential:c", To: "resource:r", Type: "grants", Actions: []string{"s3:GetObject"}, Read: true})
	newG.AddNode(model.Node{ID: "resource:new", Type: model.TypeResource, Name: "new"})
	newG.AddEdge(model.Edge{From: "credential:c", To: "resource:new", Type: "grants", Actions: []string{"s3:ListBucket"}, Read: true})

	d, err := Compare(oldG, newG, NewInput("", oldG), NewInput("", newG), "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Edges.Changed) != 1 || d.Edges.Changed[0].From != "credential:c" || d.Edges.Changed[0].To != "resource:r" {
		t.Fatalf("changed edges = %+v", d.Edges.Changed)
	}
	fields := map[string]FieldChange{}
	for _, c := range d.Edges.Changed[0].Changes {
		fields[c.Field] = c
	}
	if fields["actions"].Old != `["s3:GetObject","s3:PutObject"]` || fields["actions"].New != `["s3:GetObject"]` {
		t.Errorf("actions change = %+v", fields["actions"])
	}
	if fields["write"].Old != "true" || fields["write"].New != "false" {
		t.Errorf("write change = %+v", fields["write"])
	}
	if len(d.Edges.Added) != 1 || d.Edges.Added[0].To != "resource:new" {
		t.Errorf("added edges = %+v", d.Edges.Added)
	}
	if len(d.Edges.Removed) != 0 {
		t.Errorf("removed edges = %+v", d.Edges.Removed)
	}
	if !strings.Contains(RenderText(d), "Changed edges (1):") {
		t.Errorf("text missing changed edge section")
	}
}
