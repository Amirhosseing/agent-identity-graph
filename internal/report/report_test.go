package report

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amirhosseing/agent-identity-graph/internal/analyze"
	"github.com/Amirhosseing/agent-identity-graph/internal/model"
	"github.com/Amirhosseing/agent-identity-graph/internal/snapshot"
)

func demoReport(t *testing.T) Report {
	t.Helper()
	g, _, err := snapshot.Load(filepath.Join("..", "..", "examples", "demo", "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	findings, err := analyze.Run(g, "")
	if err != nil {
		t.Fatal(err)
	}
	return Build(g, findings, "test")
}

func TestRenderFormats(t *testing.T) {
	r := demoReport(t)
	if r.Schema != "agent-identity-graph.report/v1" || len(r.Findings) != 42 || r.Queries != 11 {
		t.Fatalf("unexpected report summary: schema=%s findings=%d queries=%d", r.Schema, len(r.Findings), r.Queries)
	}
	js, err := RenderJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(js), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	text := RenderText(r)
	if !strings.Contains(text, "Findings: 42") || !strings.Contains(text, "AIG-006") || !strings.Contains(text, "AIG-011") || !strings.Contains(text, "why:") {
		t.Errorf("text report missing content")
	}
	md := RenderMarkdown(r)
	if !strings.HasPrefix(md, "# Agent Identity Graph report") || !strings.Contains(md, "critical 13") || !strings.Contains(md, "high 18") || !strings.Contains(md, "medium 11") {
		t.Errorf("unexpected markdown report")
	}
	html, err := RenderHTML(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html, "<!doctype html>") || !strings.Contains(html, "AIG-001") {
		t.Errorf("HTML report missing content")
	}
	sarif, err := RenderSARIF(r)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []any `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []any `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(sarif), &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || len(doc.Runs[0].Tool.Driver.Rules) != 11 || len(doc.Runs[0].Results) != 42 {
		t.Errorf("unexpected SARIF structure: version=%s runs=%d", doc.Version, len(doc.Runs))
	}
}

func TestReportOptionsAreAdditive(t *testing.T) {
	g, _, err := snapshot.Load(filepath.Join("..", "..", "examples", "demo", "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Default report JSON must not contain the optional attribution fields.
	def, err := RenderJSON(Build(g, nil, "test"))
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"usage_since", "usage_until", "max_hops"} {
		if strings.Contains(def, `"`+field+`"`) {
			t.Errorf("default report unexpectedly contains %q", field)
		}
	}
	// Non-default options are recorded, canonicalized to UTC.
	rep := BuildWithOptions(g, nil, "test", Options{UsageSince: "2026-12-16T03:30:00+03:30", UsageUntil: "2026-12-17T00:00:00Z", MaxHops: 5})
	if rep.UsageSince != "2026-12-16T00:00:00Z" || rep.UsageUntil != "2026-12-17T00:00:00Z" || rep.MaxHops != 5 {
		t.Errorf("report options = since %q until %q hops %d", rep.UsageSince, rep.UsageUntil, rep.MaxHops)
	}
	out, err := RenderJSON(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"usage_since": "2026-12-16T00:00:00Z"`, `"usage_until": "2026-12-17T00:00:00Z"`, `"max_hops": 5`} {
		if !strings.Contains(out, want) {
			t.Errorf("windowed report missing %s", want)
		}
	}
	// The default hop bound is omitted.
	if rep := BuildWithOptions(g, nil, "test", Options{MaxHops: 3}); rep.MaxHops != 0 {
		t.Errorf("default max hops should be omitted, got %d", rep.MaxHops)
	}
}

func TestHTMLEscapesUntrustedNodeNames(t *testing.T) {
	r := Report{
		Schema:  "agent-identity-graph.report/v1",
		Version: "test",
		Nodes:   2,
		Edges:   1,
		Queries: 10,
		Findings: []analyze.Finding{{
			ID:          "AIG-001-deadbeef",
			RuleID:      "AIG-001",
			Title:       `Title <script>alert("t")</script>`,
			Severity:    "critical",
			Summary:     "summary <b>bold</b>",
			Explanation: "explain",
			Remediation: "fix",
			Steps: []analyze.PathStep{
				{NodeID: "agent:x", NodeType: "Agent", NodeName: `<img src=x onerror=alert(1)>`},
				{NodeID: "role:y", NodeType: "Role", NodeName: "admin", EdgeType: "assumes"},
			},
		}},
	}
	out, err := RenderHTML(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, `<script>alert("t")</script>`) || strings.Contains(out, `<img src=x`) {
		t.Fatal("HTML report contains unescaped untrusted content")
	}
	if !strings.Contains(out, "&lt;img src=x") {
		t.Errorf("escaped node name missing")
	}
}

func TestEmptyReport(t *testing.T) {
	r := Report{Schema: "agent-identity-graph.report/v1", Version: "test", Queries: 10}
	if !strings.Contains(RenderText(r), "No identity risk paths found") {
		t.Errorf("empty text report wrong")
	}
	if !strings.Contains(RenderMarkdown(r), "No identity risk paths found") {
		t.Errorf("empty markdown report wrong")
	}
	if !strings.Contains(mustHTML(t, r), "No identity risk paths found") {
		t.Errorf("empty HTML report wrong")
	}
}

func TestRenderCypherDemo(t *testing.T) {
	g, _, err := snapshot.Load(filepath.Join("..", "..", "examples", "demo", "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	out := RenderCypher(g)
	if out != RenderCypher(g) {
		t.Error("Cypher export must be deterministic")
	}
	for _, want := range []string{
		"// nodes=44 edges=56 usage_events=7",
		"MERGE (n:Agent {id: 'agent:agent-platform'})",
		"SET type = 'Agent', name = 'agent-platform'",
		"MATCH (a {id: 'agent:agent-platform'}), (b {id: 'mcp:docs'})",
		"MERGE (a)-[r:USES]->(b)",
		"MERGE (u:UsageEvent {id: 'usage:1'})",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Cypher export missing %q", want)
		}
	}
	if got := strings.Count(out, "MERGE (n:"); got != 44 {
		t.Errorf("node MERGE count = %d, want 44", got)
	}
	if got := strings.Count(out, "MERGE (a)-[r:"); got != 56 {
		t.Errorf("relationship MERGE count = %d, want 56", got)
	}
	if got := strings.Count(out, "MERGE (u:UsageEvent"); got != 7 {
		t.Errorf("usage MERGE count = %d, want 7", got)
	}
	// Every MATCH must refer to a node merged above.
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "MATCH (a {id: '") {
			parts := strings.Split(line, "'")
			if len(parts) < 4 {
				t.Errorf("malformed MATCH line: %q", line)
				continue
			}
			for _, id := range []string{parts[1], parts[3]} {
				if !g.HasNode(id) {
					t.Errorf("MATCH references unknown node %q", id)
				}
			}
		}
	}
}

func TestRenderCypherEscaping(t *testing.T) {
	g := model.NewGraph()
	g.AddNode(model.Node{ID: "node:'x\\y", Type: "Agent", Name: "line1\nline2 'q'", InternetExposed: true, Attributes: map[string]any{"k": "v"}})
	g.AddNode(model.Node{ID: "role:target", Type: "Role", Name: "target"})
	g.AddEdge(model.Edge{From: "node:'x\\y", To: "role:target", Type: "weird type!", Actions: []string{"a'b", `c\d`}, Admin: true, Evidence: "line1\nline2"})
	out := RenderCypher(g)
	for _, want := range []string{
		`MERGE (n:Agent {id: 'node:\'x\\y'})`,
		`name = 'line1\nline2 \'q\''`,
		`internet_exposed = true`,
		`attributes_json = '{"k":"v"}'`,
		`MERGE (a)-[r:WEIRD_TYPE]->(b)`,
		`actions = ['a\'b', 'c\\d']`,
		`admin = true`,
		`evidence = 'line1\nline2'`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("escaped Cypher missing %q:\n%s", want, out)
		}
	}
}

func mustHTML(t *testing.T, r Report) string {
	t.Helper()
	s, err := RenderHTML(r)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
