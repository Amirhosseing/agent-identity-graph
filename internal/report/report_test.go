package report

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amirhosseing/agent-identity-graph/internal/analyze"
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
	if r.Schema != "agent-identity-graph.report/v1" || len(r.Findings) != 22 || r.Queries != 10 {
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
	if !strings.Contains(text, "Findings: 22") || !strings.Contains(text, "AIG-006") || !strings.Contains(text, "why:") {
		t.Errorf("text report missing content")
	}
	md := RenderMarkdown(r)
	if !strings.HasPrefix(md, "# Agent Identity Graph report") || !strings.Contains(md, "critical 13") || !strings.Contains(md, "high 6") {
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
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || len(doc.Runs[0].Tool.Driver.Rules) != 10 || len(doc.Runs[0].Results) != 22 {
		t.Errorf("unexpected SARIF structure: version=%s runs=%d", doc.Version, len(doc.Runs))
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

func mustHTML(t *testing.T, r Report) string {
	t.Helper()
	s, err := RenderHTML(r)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
