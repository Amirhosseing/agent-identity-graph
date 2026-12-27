// Package analyze implements the built-in path queries and findings.
package analyze

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/grants"
	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// Options configures analysis. The zero value runs every built-in query with
// default (bounded, transitive) usage attribution and no time window.
type Options struct {
	// UsageSince and UsageUntil are optional inclusive RFC3339 bounds on the
	// usage events considered by usage-aware queries (AIG-008, AIG-009, AIG-011).
	UsageSince string
	UsageUntil string
	// MaxHops bounds transitive usage attribution for AIG-011 (0 = default 3).
	MaxHops int
}

// PathStep is one node in an explained path. For steps after the first, the
// Edge* fields describe the edge used to enter this node.
type PathStep struct {
	NodeID       string   `json:"node_id"`
	NodeType     string   `json:"node_type"`
	NodeName     string   `json:"node_name"`
	Environment  string   `json:"environment,omitempty"`
	EdgeType     string   `json:"edge_type,omitempty"`
	EdgeActions  []string `json:"edge_actions,omitempty"`
	EdgeEvidence string   `json:"edge_evidence,omitempty"`
	EdgeWrite    bool     `json:"edge_write,omitempty"`
	EdgeAdmin    bool     `json:"edge_admin,omitempty"`
	EdgePublic   bool     `json:"edge_public,omitempty"`
}

// Finding is one graph-derived risk with an explainable path.
type Finding struct {
	ID            string     `json:"id"`
	RuleID        string     `json:"rule_id"`
	Title         string     `json:"title"`
	Severity      string     `json:"severity"`
	Summary       string     `json:"summary"`
	Explanation   string     `json:"explanation"`
	Remediation   string     `json:"remediation"`
	Start         string     `json:"start"`
	Target        string     `json:"target,omitempty"`
	Unused        bool       `json:"unused,omitempty"`
	UnusedActions []string   `json:"unused_actions,omitempty"`
	Tags          []string   `json:"tags,omitempty"`
	Steps         []PathStep `json:"steps"`
}

// PathString renders a compact, human-readable path.
func PathString(steps []PathStep) string {
	if len(steps) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s", steps[0].NodeType, steps[0].NodeName)
	for _, s := range steps[1:] {
		fmt.Fprintf(&b, " --[%s]--> %s %s", s.EdgeType, s.NodeType, s.NodeName)
		if s.EdgeWrite {
			b.WriteString(" (write)")
		}
		if s.EdgeAdmin {
			b.WriteString(" (admin)")
		}
	}
	return b.String()
}

func nodeStep(n *model.Node, e *model.Edge) PathStep {
	step := PathStep{
		NodeID:      n.ID,
		NodeType:    n.Type,
		NodeName:    n.Name,
		Environment: n.Environment,
	}
	if e != nil {
		step.EdgeType = e.Type
		step.EdgeActions = append([]string(nil), e.Actions...)
		step.EdgeEvidence = e.Evidence
		step.EdgeWrite = e.Write
		step.EdgeAdmin = e.Admin
		step.EdgePublic = e.Public
	}
	return step
}

func stepFor(g *model.Graph, id string) PathStep {
	if n := g.Node(id); n != nil {
		return nodeStep(n, nil)
	}
	return PathStep{NodeID: id, NodeType: "Unknown", NodeName: id}
}

type edgeFilter func(model.Edge) bool
type goalFunc func(steps []PathStep) bool

// findPaths performs bounded, cycle-free DFS from startID.
func findPaths(g *model.Graph, startID string, maxDepth int, allow edgeFilter, goal goalFunc, maxPaths int) [][]PathStep {
	start := g.Node(startID)
	if start == nil {
		return nil
	}
	if maxPaths <= 0 {
		maxPaths = 100
	}
	if maxDepth <= 0 {
		maxDepth = 8
	}
	visited := map[string]bool{startID: true}
	var paths [][]PathStep
	var dfs func(current string, steps []PathStep)
	dfs = func(current string, steps []PathStep) {
		if len(paths) >= maxPaths {
			return
		}
		if len(steps) > 1 && goal(steps) {
			cp := make([]PathStep, len(steps))
			copy(cp, steps)
			paths = append(paths, cp)
			return
		}
		if len(steps)-1 >= maxDepth {
			return
		}
		for _, e := range g.OutEdges(current) {
			if allow != nil && !allow(e) {
				continue
			}
			next := g.Node(e.To)
			if next == nil || visited[next.ID] {
				continue
			}
			visited[next.ID] = true
			dfs(next.ID, append(steps, nodeStep(next, &e)))
			delete(visited, next.ID)
			if len(paths) >= maxPaths {
				return
			}
		}
	}
	dfs(startID, []PathStep{nodeStep(start, nil)})
	return paths
}

func lastNode(g *model.Graph, steps []PathStep) *model.Node {
	if len(steps) == 0 {
		return nil
	}
	return g.Node(steps[len(steps)-1].NodeID)
}

func pathHasWrite(steps []PathStep) bool {
	for _, s := range steps[1:] {
		if s.EdgeWrite || s.EdgeAdmin {
			return true
		}
	}
	return false
}

func isProdEnv(env string) bool {
	switch strings.ToLower(strings.TrimSpace(env)) {
	case "prod", "production":
		return true
	default:
		return false
	}
}

func roleIsAdmin(g *model.Graph, roleID string) bool {
	role := g.Node(roleID)
	if role == nil || role.Type != model.TypeRole {
		return false
	}
	if role.AttrBool("admin") {
		return true
	}
	for _, e := range g.OutEdges(roleID, "has_policy") {
		if e.Admin {
			return true
		}
		if p := g.Node(e.To); p != nil && p.AttrBool("admin") {
			return true
		}
	}
	return false
}

func findingID(ruleID string, steps []PathStep) string {
	var b strings.Builder
	b.WriteString(ruleID)
	for _, s := range steps {
		b.WriteString("|")
		b.WriteString(s.NodeID)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return ruleID + "-" + hex.EncodeToString(sum[:4])
}

func newFinding(ruleID, severity, summary, explanation, remediation string, tags []string, steps []PathStep, unused bool) Finding {
	f := Finding{
		ID:          findingID(ruleID, steps),
		RuleID:      ruleID,
		Severity:    strings.ToLower(severity),
		Summary:     summary,
		Explanation: explanation,
		Remediation: remediation,
		Unused:      unused,
		Tags:        append([]string(nil), tags...),
		Steps:       append([]PathStep(nil), steps...),
	}
	if len(steps) > 0 {
		f.Start = steps[0].NodeID
		f.Target = steps[len(steps)-1].NodeID
	}
	return f
}

// Run executes all built-in queries, or only queryID when non-empty, with
// default options (transitive attribution up to grants.DefaultMaxHops hops, no
// time window).
func Run(g *model.Graph, queryID string) ([]Finding, error) {
	return RunWithOptions(g, queryID, Options{})
}

// RunWithOptions executes all built-in queries, or only queryID when non-empty,
// with the given attribution and time-window options. Usage-aware queries
// (AIG-008, AIG-009, AIG-011) evaluate only in-window usage events; without a
// window every event is considered.
func RunWithOptions(g *model.Graph, queryID string, opts Options) ([]Finding, error) {
	queryID = strings.ToUpper(strings.TrimSpace(queryID))
	if queryID != "" {
		if _, ok := queryByID(queryID); !ok {
			return nil, fmt.Errorf("unknown query %q (run `aig queries` to list queries)", queryID)
		}
	}
	gopts, err := (grants.Options{Since: opts.UsageSince, Until: opts.UsageUntil, MaxHops: opts.MaxHops}).Normalize()
	if err != nil {
		return nil, err
	}
	scoped := grants.FilterUsage(g, gopts)
	var findings []Finding
	for _, q := range Queries() {
		if queryID != "" && q.ID != queryID {
			continue
		}
		findings = append(findings, runQuery(scoped, q, gopts)...)
	}
	// One finding per rule/start/target keeps reports readable: when several
	// paths reach the same target, keep the shortest (then first) path.
	best := map[string]Finding{}
	for _, f := range findings {
		key := f.RuleID + "|" + f.Start + "|" + f.Target
		if prev, ok := best[key]; !ok || len(f.Steps) < len(prev.Steps) {
			best[key] = f
		}
	}
	out := make([]Finding, 0, len(best))
	for _, f := range best {
		out = append(out, f)
	}
	sortFindings(out)
	return out, nil
}

// Explain returns one finding by ID from the full analysis.
func Explain(g *model.Graph, findingID string) (Finding, bool, error) {
	findings, err := Run(g, "")
	if err != nil {
		return Finding{}, false, err
	}
	for _, f := range findings {
		if strings.EqualFold(f.ID, findingID) {
			return f, true, nil
		}
	}
	return Finding{}, false, nil
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if ra, rb := model.SensitivityRank(a.Severity), model.SensitivityRank(b.Severity); ra != rb {
			return ra > rb // critical > high > medium > low
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Start != b.Start {
			return a.Start < b.Start
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.ID < b.ID
	})
}

// SeverityCounts returns finding counts by severity.
func SeverityCounts(findings []Finding) map[string]int {
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	return counts
}

// MeetsThreshold reports whether severity meets or exceeds threshold.
func MeetsThreshold(severity, threshold string) bool {
	t := strings.ToLower(strings.TrimSpace(threshold))
	if t == "" || t == "none" {
		return false
	}
	return model.SensitivityRank(severity) >= model.SensitivityRank(t)
}
