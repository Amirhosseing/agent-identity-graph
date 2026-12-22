// Package drift compares two Agent Identity Graph snapshots and reports
// deterministic node, edge, usage and risk deltas.
package drift

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/analyze"
	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

const Schema = "agent-identity-graph.drift/v1"

// Input describes one side of a comparison.
type Input struct {
	Path        string   `json:"path,omitempty"`
	GeneratedAt string   `json:"generated_at,omitempty"`
	Nodes       int      `json:"nodes"`
	Edges       int      `json:"edges"`
	UsageEvents int      `json:"usage_events"`
	Sources     []string `json:"sources,omitempty"`
}

// NewInput builds Input metadata for a graph, optionally with its file path.
func NewInput(path string, g *model.Graph) Input {
	sum := g.Summarize()
	in := Input{
		Path:        path,
		GeneratedAt: g.GeneratedAt,
		Nodes:       sum.Nodes,
		Edges:       sum.Edges,
		UsageEvents: sum.UsageEvents,
		Sources:     append([]string(nil), g.Sources...),
	}
	sort.Strings(in.Sources)
	return in
}

// NodeRef is a compact node summary.
type NodeRef struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	Name string `json:"name"`
}

// EdgeRef is a compact edge summary.
type EdgeRef struct {
	From     string   `json:"from"`
	To       string   `json:"to"`
	Type     string   `json:"type"`
	Actions  []string `json:"actions,omitempty"`
	Admin    bool     `json:"admin,omitempty"`
	Write    bool     `json:"write,omitempty"`
	Read     bool     `json:"read,omitempty"`
	Wildcard bool     `json:"wildcard,omitempty"`
	Public   bool     `json:"public,omitempty"`
}

// FieldChange is one changed field with formatted old/new values.
type FieldChange struct {
	Field string `json:"field"`
	Old   string `json:"old"`
	New   string `json:"new"`
}

// ChangedNode is a node present on both sides whose content changed.
type ChangedNode struct {
	ID      string        `json:"id"`
	Type    string        `json:"type"`
	Name    string        `json:"name"`
	Changes []FieldChange `json:"changes"`
}

// ChangedEdge is an edge present on both sides whose content changed.
type ChangedEdge struct {
	From    string        `json:"from"`
	To      string        `json:"to"`
	Type    string        `json:"type"`
	Changes []FieldChange `json:"changes"`
}

// NodeDiff lists added, removed and changed nodes.
type NodeDiff struct {
	Added   []NodeRef     `json:"added"`
	Removed []NodeRef     `json:"removed"`
	Changed []ChangedNode `json:"changed"`
}

// EdgeDiff lists added, removed and changed edges.
type EdgeDiff struct {
	Added   []EdgeRef     `json:"added"`
	Removed []EdgeRef     `json:"removed"`
	Changed []ChangedEdge `json:"changed"`
}

// UsageDiff lists added and removed usage events.
type UsageDiff struct {
	Added   []model.UsageEvent `json:"added"`
	Removed []model.UsageEvent `json:"removed"`
}

// FindingRef is a compact finding summary used in risk deltas.
type FindingRef struct {
	ID       string `json:"id"`
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
	Start    string `json:"start"`
	Target   string `json:"target,omitempty"`
}

// SeverityChange records a finding whose severity changed between snapshots.
type SeverityChange struct {
	ID          string `json:"id"`
	RuleID      string `json:"rule_id"`
	OldSeverity string `json:"old_severity"`
	NewSeverity string `json:"new_severity"`
}

// Delta is an old/new/delta triple.
type Delta struct {
	Old   int `json:"old"`
	New   int `json:"new"`
	Delta int `json:"delta"`
}

// Risk summarizes analysis changes between the two snapshots.
type Risk struct {
	Direction       string           `json:"direction"`
	Score           Delta            `json:"score"`
	Findings        Delta            `json:"findings"`
	BySeverity      map[string]Delta `json:"by_severity"`
	AddedFindings   []FindingRef     `json:"added_findings"`
	RemovedFindings []FindingRef     `json:"removed_findings"`
	SeverityChanged []SeverityChange `json:"severity_changed"`
}

// Summary counts every kind of change.
type Summary struct {
	NodesAdded              int `json:"nodes_added"`
	NodesRemoved            int `json:"nodes_removed"`
	NodesChanged            int `json:"nodes_changed"`
	EdgesAdded              int `json:"edges_added"`
	EdgesRemoved            int `json:"edges_removed"`
	EdgesChanged            int `json:"edges_changed"`
	UsageAdded              int `json:"usage_added"`
	UsageRemoved            int `json:"usage_removed"`
	FindingsAdded           int `json:"findings_added"`
	FindingsRemoved         int `json:"findings_removed"`
	FindingsSeverityChanged int `json:"findings_severity_changed"`
}

// Drift is the full deterministic comparison document.
type Drift struct {
	Schema   string    `json:"schema"`
	Tool     string    `json:"tool"`
	Version  string    `json:"version"`
	Old      Input     `json:"old"`
	New      Input     `json:"new"`
	HasDrift bool      `json:"has_drift"`
	Summary  Summary   `json:"summary"`
	Nodes    NodeDiff  `json:"nodes"`
	Edges    EdgeDiff  `json:"edges"`
	Usage    UsageDiff `json:"usage"`
	Risk     Risk      `json:"risk"`
}

func severityWeight(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 10
	case "high":
		return 5
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func severityKeys() []string { return []string{"critical", "high", "medium", "low"} }

// Compare computes the drift between oldG and newG, including the risk delta
// from running the built-in queries on both graphs.
func Compare(oldG, newG *model.Graph, oldIn, newIn Input, version string) (Drift, error) {
	d := Drift{
		Schema:  Schema,
		Tool:    "aig",
		Version: version,
		Old:     oldIn,
		New:     newIn,
		Nodes:   NodeDiff{Added: []NodeRef{}, Removed: []NodeRef{}, Changed: []ChangedNode{}},
		Edges:   EdgeDiff{Added: []EdgeRef{}, Removed: []EdgeRef{}, Changed: []ChangedEdge{}},
		Usage:   UsageDiff{Added: []model.UsageEvent{}, Removed: []model.UsageEvent{}},
		Risk: Risk{
			BySeverity:      map[string]Delta{},
			AddedFindings:   []FindingRef{},
			RemovedFindings: []FindingRef{},
			SeverityChanged: []SeverityChange{},
		},
	}

	// Nodes.
	oldIDs := oldG.SortedNodeIDs()
	newIDs := newG.SortedNodeIDs()
	oldSet := toSet(oldIDs)
	newSet := toSet(newIDs)
	for _, id := range newIDs {
		if !oldSet[id] {
			n := newG.Node(id)
			d.Nodes.Added = append(d.Nodes.Added, NodeRef{ID: n.ID, Type: n.Type, Name: n.Name})
		}
	}
	for _, id := range oldIDs {
		if !newSet[id] {
			n := oldG.Node(id)
			d.Nodes.Removed = append(d.Nodes.Removed, NodeRef{ID: n.ID, Type: n.Type, Name: n.Name})
		}
	}
	for _, id := range oldIDs {
		if !newSet[id] {
			continue
		}
		on, nn := oldG.Node(id), newG.Node(id)
		if changes := compareNode(on, nn); len(changes) > 0 {
			d.Nodes.Changed = append(d.Nodes.Changed, ChangedNode{ID: id, Type: nn.Type, Name: nn.Name, Changes: changes})
		}
	}

	// Edges keyed by (from, type, to).
	oldEdges := edgeMap(oldG)
	newEdges := edgeMap(newG)
	oldKeys := sortedKeys(oldEdges)
	newKeys := sortedKeys(newEdges)
	for _, k := range newKeys {
		if _, ok := oldEdges[k]; !ok {
			d.Edges.Added = append(d.Edges.Added, edgeRef(newEdges[k]))
		}
	}
	for _, k := range oldKeys {
		if _, ok := newEdges[k]; !ok {
			d.Edges.Removed = append(d.Edges.Removed, edgeRef(oldEdges[k]))
		}
	}
	for _, k := range oldKeys {
		ne, ok := newEdges[k]
		if !ok {
			continue
		}
		oe := oldEdges[k]
		if changes := compareEdge(oe, ne); len(changes) > 0 {
			d.Edges.Changed = append(d.Edges.Changed, ChangedEdge{From: ne.From, To: ne.To, Type: ne.Type, Changes: changes})
		}
	}

	// Usage events as a multiset.
	oldUsage := usageCounts(oldG)
	newUsage := usageCounts(newG)
	for _, key := range sortedUsageKeys(newUsage) {
		entry := newUsage[key]
		for i := 0; i < entry.count-oldUsage[key].count; i++ {
			d.Usage.Added = append(d.Usage.Added, entry.ev)
		}
	}
	for _, key := range sortedUsageKeys(oldUsage) {
		entry := oldUsage[key]
		for i := 0; i < entry.count-newUsage[key].count; i++ {
			d.Usage.Removed = append(d.Usage.Removed, entry.ev)
		}
	}

	// Risk delta from analysis.
	oldFindings, err := analyze.Run(oldG, "")
	if err != nil {
		return Drift{}, fmt.Errorf("analyze old snapshot: %w", err)
	}
	newFindings, err := analyze.Run(newG, "")
	if err != nil {
		return Drift{}, fmt.Errorf("analyze new snapshot: %w", err)
	}
	oldMap := map[string]analyze.Finding{}
	for _, f := range oldFindings {
		oldMap[f.ID] = f
	}
	newMap := map[string]analyze.Finding{}
	for _, f := range newFindings {
		newMap[f.ID] = f
	}
	oldCounts := countSeverities(oldFindings)
	newCounts := countSeverities(newFindings)
	oldScore, newScore := 0, 0
	for _, sev := range severityKeys() {
		o, n := oldCounts[sev], newCounts[sev]
		d.Risk.BySeverity[sev] = Delta{Old: o, New: n, Delta: n - o}
		oldScore += o * severityWeight(sev)
		newScore += n * severityWeight(sev)
	}
	d.Risk.Score = Delta{Old: oldScore, New: newScore, Delta: newScore - oldScore}
	d.Risk.Findings = Delta{Old: len(oldFindings), New: len(newFindings), Delta: len(newFindings) - len(oldFindings)}
	d.Risk.Direction = "unchanged"
	if d.Risk.Score.Delta > 0 {
		d.Risk.Direction = "increased"
	} else if d.Risk.Score.Delta < 0 {
		d.Risk.Direction = "decreased"
	}
	oldFindingIDs := make([]string, 0, len(oldMap))
	for id := range oldMap {
		oldFindingIDs = append(oldFindingIDs, id)
	}
	sort.Strings(oldFindingIDs)
	newFindingIDs := make([]string, 0, len(newMap))
	for id := range newMap {
		newFindingIDs = append(newFindingIDs, id)
	}
	sort.Strings(newFindingIDs)
	for _, id := range newFindingIDs {
		if _, ok := oldMap[id]; !ok {
			d.Risk.AddedFindings = append(d.Risk.AddedFindings, findingRef(newMap[id]))
		}
	}
	for _, id := range oldFindingIDs {
		if _, ok := newMap[id]; !ok {
			d.Risk.RemovedFindings = append(d.Risk.RemovedFindings, findingRef(oldMap[id]))
		}
	}
	for _, id := range newFindingIDs {
		of, ok := oldMap[id]
		if !ok {
			continue
		}
		nf := newMap[id]
		if of.Severity != nf.Severity {
			d.Risk.SeverityChanged = append(d.Risk.SeverityChanged, SeverityChange{
				ID: id, RuleID: nf.RuleID, OldSeverity: of.Severity, NewSeverity: nf.Severity,
			})
		}
	}

	d.Summary = Summary{
		NodesAdded:              len(d.Nodes.Added),
		NodesRemoved:            len(d.Nodes.Removed),
		NodesChanged:            len(d.Nodes.Changed),
		EdgesAdded:              len(d.Edges.Added),
		EdgesRemoved:            len(d.Edges.Removed),
		EdgesChanged:            len(d.Edges.Changed),
		UsageAdded:              len(d.Usage.Added),
		UsageRemoved:            len(d.Usage.Removed),
		FindingsAdded:           len(d.Risk.AddedFindings),
		FindingsRemoved:         len(d.Risk.RemovedFindings),
		FindingsSeverityChanged: len(d.Risk.SeverityChanged),
	}
	d.HasDrift = d.Summary.NodesAdded+d.Summary.NodesRemoved+d.Summary.NodesChanged+
		d.Summary.EdgesAdded+d.Summary.EdgesRemoved+d.Summary.EdgesChanged+
		d.Summary.UsageAdded+d.Summary.UsageRemoved > 0
	return d, nil
}

func toSet(ids []string) map[string]bool {
	m := make(map[string]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

func compareNode(a, b *model.Node) []FieldChange {
	var changes []FieldChange
	add := func(field, oldV, newV string) {
		if oldV != newV {
			changes = append(changes, FieldChange{Field: field, Old: oldV, New: newV})
		}
	}
	add("type", a.Type, b.Type)
	add("name", a.Name, b.Name)
	add("provider", a.Provider, b.Provider)
	add("environment", a.Environment, b.Environment)
	add("owner", a.Owner, b.Owner)
	add("account", a.Account, b.Account)
	add("internet_exposed", fmt.Sprint(a.InternetExposed), fmt.Sprint(b.InternetExposed))
	add("sensitivity", a.Sensitivity, b.Sensitivity)
	keys := map[string]bool{}
	for k := range a.Attributes {
		keys[k] = true
	}
	for k := range b.Attributes {
		keys[k] = true
	}
	ks := make([]string, 0, len(keys))
	for k := range keys {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		av, aok := a.Attributes[k]
		bv, bok := b.Attributes[k]
		add("attributes."+k, formatAttr(av, aok), formatAttr(bv, bok))
	}
	// Provenance labels (source) are intentionally excluded: the same graph
	// built from a different checkout path must not appear as 100% drift.
	return changes
}

func formatAttr(v any, ok bool) string {
	if !ok {
		return "(absent)"
	}
	if s, isStr := v.(string); isStr {
		return s
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

func compareEdge(a, b model.Edge) []FieldChange {
	var changes []FieldChange
	add := func(field, oldV, newV string) {
		if oldV != newV {
			changes = append(changes, FieldChange{Field: field, Old: oldV, New: newV})
		}
	}
	add("actions", jsonList(a.Actions), jsonList(b.Actions))
	add("conditions", jsonList(a.Conditions), jsonList(b.Conditions))
	add("admin", fmt.Sprint(a.Admin), fmt.Sprint(b.Admin))
	add("write", fmt.Sprint(a.Write), fmt.Sprint(b.Write))
	add("read", fmt.Sprint(a.Read), fmt.Sprint(b.Read))
	add("wildcard", fmt.Sprint(a.Wildcard), fmt.Sprint(b.Wildcard))
	add("public", fmt.Sprint(a.Public), fmt.Sprint(b.Public))
	add("evidence", a.Evidence, b.Evidence)
	// Provenance labels (source) are intentionally excluded (see compareNode).
	return changes
}

func jsonList(in []string) string {
	if len(in) == 0 {
		return "[]"
	}
	b, err := json.Marshal(in)
	if err != nil {
		return fmt.Sprint(in)
	}
	return string(b)
}

func edgeKey(e model.Edge) string { return e.From + "|" + e.Type + "|" + e.To }

func edgeMap(g *model.Graph) map[string]model.Edge {
	out := make(map[string]model.Edge, len(g.Edges))
	for _, e := range g.Edges {
		out[edgeKey(e)] = e
	}
	return out
}

func sortedKeys(m map[string]model.Edge) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func edgeRef(e model.Edge) EdgeRef {
	return EdgeRef{
		From: e.From, To: e.To, Type: e.Type,
		Actions: append([]string(nil), e.Actions...),
		Admin:   e.Admin, Write: e.Write, Read: e.Read, Wildcard: e.Wildcard, Public: e.Public,
	}
}

func usageKey(u model.UsageEvent) string {
	return strings.Join([]string{u.Timestamp, u.Principal, u.Action, u.Resource, u.Source}, "\x1f")
}

type usageEntry struct {
	ev    model.UsageEvent
	count int
}

func usageCounts(g *model.Graph) map[string]usageEntry {
	out := make(map[string]usageEntry, len(g.Usage))
	for _, u := range g.Usage {
		key := usageKey(u)
		entry := out[key]
		entry.ev = u
		entry.count++
		out[key] = entry
	}
	return out
}

func sortedUsageKeys(m map[string]usageEntry) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := m[keys[i]].ev, m[keys[j]].ev
		if a.Timestamp != b.Timestamp {
			return a.Timestamp < b.Timestamp
		}
		if a.Principal != b.Principal {
			return a.Principal < b.Principal
		}
		if a.Action != b.Action {
			return a.Action < b.Action
		}
		if a.Resource != b.Resource {
			return a.Resource < b.Resource
		}
		return a.Source < b.Source
	})
	return keys
}

func countSeverities(findings []analyze.Finding) map[string]int {
	counts := map[string]int{}
	for _, f := range findings {
		counts[strings.ToLower(f.Severity)]++
	}
	return counts
}

func findingRef(f analyze.Finding) FindingRef {
	return FindingRef{ID: f.ID, RuleID: f.RuleID, Severity: f.Severity, Summary: f.Summary, Start: f.Start, Target: f.Target}
}

// RenderJSON renders the drift report as deterministic JSON.
func RenderJSON(d Drift) (string, error) {
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

// RenderText renders a human-readable drift report.
func RenderText(d Drift) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Agent Identity Graph drift (%s)\n", d.Version)
	fmt.Fprintf(&b, "──────────────────────────────────────────────────────────────────────\n")
	fmt.Fprintf(&b, "old: %s (generated_at=%s, nodes=%d, edges=%d, usage=%d)\n", labelOrDash(d.Old.Path), dashIfEmpty(d.Old.GeneratedAt), d.Old.Nodes, d.Old.Edges, d.Old.UsageEvents)
	fmt.Fprintf(&b, "new: %s (generated_at=%s, nodes=%d, edges=%d, usage=%d)\n", labelOrDash(d.New.Path), dashIfEmpty(d.New.GeneratedAt), d.New.Nodes, d.New.Edges, d.New.UsageEvents)
	fmt.Fprintf(&b, "Drift: %s\n", yesNo(d.HasDrift))
	fmt.Fprintf(&b, "Nodes: +%d -%d ~%d\n", d.Summary.NodesAdded, d.Summary.NodesRemoved, d.Summary.NodesChanged)
	fmt.Fprintf(&b, "Edges: +%d -%d ~%d\n", d.Summary.EdgesAdded, d.Summary.EdgesRemoved, d.Summary.EdgesChanged)
	fmt.Fprintf(&b, "Usage: +%d -%d\n", d.Summary.UsageAdded, d.Summary.UsageRemoved)
	fmt.Fprintf(&b, "Risk: score %d -> %d (%+d, %s); findings %d -> %d (%+d)\n", d.Risk.Score.Old, d.Risk.Score.New, d.Risk.Score.Delta, d.Risk.Direction, d.Risk.Findings.Old, d.Risk.Findings.New, d.Risk.Findings.Delta)
	fmt.Fprintf(&b, "      critical %+d, high %+d, medium %+d, low %+d\n",
		d.Risk.BySeverity["critical"].Delta, d.Risk.BySeverity["high"].Delta, d.Risk.BySeverity["medium"].Delta, d.Risk.BySeverity["low"].Delta)

	if len(d.Nodes.Added) > 0 {
		fmt.Fprintf(&b, "\nAdded nodes (%d):\n", len(d.Nodes.Added))
		for _, n := range d.Nodes.Added {
			fmt.Fprintf(&b, "  + %s (%s %q)\n", n.ID, n.Type, n.Name)
		}
	}
	if len(d.Nodes.Removed) > 0 {
		fmt.Fprintf(&b, "\nRemoved nodes (%d):\n", len(d.Nodes.Removed))
		for _, n := range d.Nodes.Removed {
			fmt.Fprintf(&b, "  - %s (%s %q)\n", n.ID, n.Type, n.Name)
		}
	}
	if len(d.Nodes.Changed) > 0 {
		fmt.Fprintf(&b, "\nChanged nodes (%d):\n", len(d.Nodes.Changed))
		for _, n := range d.Nodes.Changed {
			fmt.Fprintf(&b, "  ~ %s (%s %q)\n", n.ID, n.Type, n.Name)
			for _, c := range n.Changes {
				fmt.Fprintf(&b, "      %s: %s -> %s\n", c.Field, c.Old, c.New)
			}
		}
	}
	if len(d.Edges.Added) > 0 {
		fmt.Fprintf(&b, "\nAdded edges (%d):\n", len(d.Edges.Added))
		for _, e := range d.Edges.Added {
			fmt.Fprintf(&b, "  + %s\n", edgeRefString(e))
		}
	}
	if len(d.Edges.Removed) > 0 {
		fmt.Fprintf(&b, "\nRemoved edges (%d):\n", len(d.Edges.Removed))
		for _, e := range d.Edges.Removed {
			fmt.Fprintf(&b, "  - %s\n", edgeRefString(e))
		}
	}
	if len(d.Edges.Changed) > 0 {
		fmt.Fprintf(&b, "\nChanged edges (%d):\n", len(d.Edges.Changed))
		for _, e := range d.Edges.Changed {
			fmt.Fprintf(&b, "  ~ %s --[%s]--> %s\n", e.From, e.Type, e.To)
			for _, c := range e.Changes {
				fmt.Fprintf(&b, "      %s: %s -> %s\n", c.Field, c.Old, c.New)
			}
		}
	}
	if len(d.Usage.Added) > 0 {
		fmt.Fprintf(&b, "\nAdded usage events (%d):\n", len(d.Usage.Added))
		for _, u := range d.Usage.Added {
			fmt.Fprintf(&b, "  + %s\n", usageString(u))
		}
	}
	if len(d.Usage.Removed) > 0 {
		fmt.Fprintf(&b, "\nRemoved usage events (%d):\n", len(d.Usage.Removed))
		for _, u := range d.Usage.Removed {
			fmt.Fprintf(&b, "  - %s\n", usageString(u))
		}
	}
	if len(d.Risk.AddedFindings) > 0 {
		fmt.Fprintf(&b, "\nRisk findings added (%d):\n", len(d.Risk.AddedFindings))
		for _, f := range d.Risk.AddedFindings {
			fmt.Fprintf(&b, "  + [%s] %s %s %s\n", strings.ToUpper(f.Severity), f.RuleID, f.ID, f.Summary)
		}
	}
	if len(d.Risk.RemovedFindings) > 0 {
		fmt.Fprintf(&b, "\nRisk findings removed (%d):\n", len(d.Risk.RemovedFindings))
		for _, f := range d.Risk.RemovedFindings {
			fmt.Fprintf(&b, "  - [%s] %s %s %s\n", strings.ToUpper(f.Severity), f.RuleID, f.ID, f.Summary)
		}
	}
	if len(d.Risk.SeverityChanged) > 0 {
		fmt.Fprintf(&b, "\nRisk finding severity changed (%d):\n", len(d.Risk.SeverityChanged))
		for _, c := range d.Risk.SeverityChanged {
			fmt.Fprintf(&b, "  ~ %s %s: %s -> %s\n", c.RuleID, c.ID, c.OldSeverity, c.NewSeverity)
		}
	}
	if !d.HasDrift && len(d.Risk.AddedFindings) == 0 && len(d.Risk.RemovedFindings) == 0 && len(d.Risk.SeverityChanged) == 0 {
		b.WriteString("\nNo node, edge, usage or risk findings changed.\n")
	}
	return b.String()
}

func edgeRefString(e EdgeRef) string {
	s := fmt.Sprintf("%s --[%s]--> %s", e.From, e.Type, e.To)
	if len(e.Actions) > 0 {
		s += " actions=" + strings.Join(e.Actions, ",")
	}
	if e.Admin {
		s += " admin=true"
	}
	if e.Write {
		s += " write=true"
	}
	if e.Read {
		s += " read=true"
	}
	if e.Wildcard {
		s += " wildcard=true"
	}
	if e.Public {
		s += " public=true"
	}
	return s
}

func usageString(u model.UsageEvent) string {
	parts := []string{}
	if u.Timestamp != "" {
		parts = append(parts, u.Timestamp)
	}
	parts = append(parts, "principal="+u.Principal)
	if u.Action != "" {
		parts = append(parts, "action="+u.Action)
	}
	if u.Resource != "" {
		parts = append(parts, "resource="+u.Resource)
	}
	if u.Source != "" {
		parts = append(parts, "source="+u.Source)
	}
	return strings.Join(parts, " ")
}

func labelOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
