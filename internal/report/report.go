// Package report renders Agent Identity Graph analysis results.
package report

import (
	"encoding/json"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/analyze"
	"github.com/Amirhosseing/agent-identity-graph/internal/grants"
	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// Report is the JSON document emitted by `aig analyze --out json`.
type Report struct {
	Schema   string            `json:"schema"`
	Tool     string            `json:"tool"`
	Version  string            `json:"version"`
	Nodes    int               `json:"nodes"`
	Edges    int               `json:"edges"`
	Usage    int               `json:"usage_events"`
	ByType   map[string]int    `json:"nodes_by_type"`
	Queries  int               `json:"queries_run"`
	Findings []analyze.Finding `json:"findings"`
	// UsageSince/UsageUntil are set only when the analysis used a --since /
	// --until usage window (additive, omitted otherwise).
	UsageSince string `json:"usage_since,omitempty"`
	UsageUntil string `json:"usage_until,omitempty"`
	// MaxHops is set only when analysis used a non-default --max-hops bound
	// (additive, omitted for the default of 3).
	MaxHops int `json:"max_hops,omitempty"`
}

// Options records non-default analysis options on a Report.
type Options struct {
	UsageSince string
	UsageUntil string
	MaxHops    int
}

// Build assembles a Report with default analysis options.
func Build(g *model.Graph, findings []analyze.Finding, version string) Report {
	return BuildWithOptions(g, findings, version, Options{})
}

// BuildWithOptions assembles a Report and records non-default usage-window and
// attribution options so a saved report explains how usage was attributed.
func BuildWithOptions(g *model.Graph, findings []analyze.Finding, version string, opts Options) Report {
	sum := g.Summarize()
	if findings == nil {
		findings = []analyze.Finding{}
	}
	rep := Report{
		Schema:   "agent-identity-graph.report/v1",
		Tool:     "aig",
		Version:  version,
		Nodes:    sum.Nodes,
		Edges:    sum.Edges,
		Usage:    sum.UsageEvents,
		ByType:   sum.ByType,
		Queries:  len(analyze.Queries()),
		Findings: findings,
	}
	if norm, err := (grants.Options{Since: opts.UsageSince, Until: opts.UsageUntil, MaxHops: opts.MaxHops}).Normalize(); err == nil {
		rep.UsageSince = norm.Since
		rep.UsageUntil = norm.Until
		if norm.MaxHops != grants.DefaultMaxHops {
			rep.MaxHops = norm.MaxHops
		}
	}
	return rep
}

// Counts returns finding counts by severity.
func (r Report) Counts() map[string]int { return analyze.SeverityCounts(r.Findings) }

// RenderJSON renders the report as JSON.
func RenderJSON(r Report) (string, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

// RenderText renders a terminal-friendly report.
func RenderText(r Report) string {
	var b strings.Builder
	counts := r.Counts()
	b.WriteString("Agent Identity Graph " + r.Version + "\n")
	b.WriteString("──────────────────────────────────────────────────────────────────────\n")
	b.WriteString("Nodes: " + itoa(r.Nodes) + "   Edges: " + itoa(r.Edges) + "   Usage events: " + itoa(r.Usage) + "   Queries: " + itoa(r.Queries) + "\n")
	b.WriteString("Findings: " + itoa(len(r.Findings)) + "  (critical " + itoa(counts["critical"]) + ", high " + itoa(counts["high"]) + ", medium " + itoa(counts["medium"]) + ", low " + itoa(counts["low"]) + ")\n")
	if len(r.Findings) == 0 {
		b.WriteString("\nNo identity risk paths found.\n")
		return b.String()
	}
	b.WriteString("\n")
	for i, f := range r.Findings {
		b.WriteString("[" + strings.ToUpper(f.Severity) + "] " + f.RuleID + "  " + f.Title + "\n")
		b.WriteString("  id: " + f.ID + "\n")
		b.WriteString("  path: " + analyze.PathString(f.Steps) + "\n")
		b.WriteString("  " + f.Summary + "\n")
		b.WriteString("  why: " + f.Explanation + "\n")
		b.WriteString("  fix: " + f.Remediation + "\n")
		if len(f.Tags) > 0 {
			b.WriteString("  tags: " + strings.Join(f.Tags, ", ") + "\n")
		}
		if i < len(r.Findings)-1 {
			b.WriteString("\n")
		}
	}
	return b.String()
}

// RenderMarkdown renders a PR-comment-friendly report.
func RenderMarkdown(r Report) string {
	var b strings.Builder
	counts := r.Counts()
	b.WriteString("# Agent Identity Graph report\n\n")
	b.WriteString("| Metric | Value |\n|---|---:|\n")
	b.WriteString("| Nodes | " + itoa(r.Nodes) + " |\n")
	b.WriteString("| Edges | " + itoa(r.Edges) + " |\n")
	b.WriteString("| Usage events | " + itoa(r.Usage) + " |\n")
	b.WriteString("| Queries run | " + itoa(r.Queries) + " |\n")
	b.WriteString("| Findings | " + itoa(len(r.Findings)) + " |\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("No identity risk paths found.\n")
		return b.String()
	}
	b.WriteString("**Severity:** critical " + itoa(counts["critical"]) + " · high " + itoa(counts["high"]) + " · medium " + itoa(counts["medium"]) + " · low " + itoa(counts["low"]) + "\n\n")
	b.WriteString("| Severity | Rule | Finding | ID |\n|---|---|---|---|\n")
	for _, f := range r.Findings {
		b.WriteString("| " + mdCell(strings.ToUpper(f.Severity)) + " | " + mdCell(f.RuleID) + " | " + mdCell(f.Summary) + " | `" + mdCell(f.ID) + "` |\n")
	}
	b.WriteString("\n")
	for _, f := range r.Findings {
		b.WriteString("### " + f.RuleID + " — " + f.Title + "\n\n")
		b.WriteString("**ID:** `" + f.ID + "`  \n")
		b.WriteString("**Path:** `" + strings.ReplaceAll(analyze.PathString(f.Steps), "`", "'") + "`\n\n")
		b.WriteString(f.Explanation + "\n\n")
		b.WriteString("**Remediation:** " + f.Remediation + "\n\n")
		if len(f.Tags) > 0 {
			b.WriteString("**Tags:** " + strings.Join(f.Tags, ", ") + "\n\n")
		}
	}
	return b.String()
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
