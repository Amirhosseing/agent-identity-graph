// Package grants provides shared usage-attribution helpers for grant edges
// (Credential -[grants]-> Resource and Policy -[allows]-> Resource). It powers
// unused-grant analysis (AIG-011) and least-privilege proposals.
//
// Attribution is transitive and bounded: usage events naming a principal that
// reaches a grant's source through delegation edges (maps_to, assumes,
// has_policy, has_credential, uses_identity, bound_to, uses) count as
// exercising that grant, up to Options.MaxHops hops (default 3). Usage can be
// restricted to an RFC3339 time window with Options.Since/Until.
package grants

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// Edge types that carry explicit granted actions on a resource.
const (
	EdgeGrants = "grants"
	EdgeAllows = "allows"
)

// Attribution depth bounds.
const (
	// DefaultMaxHops is the default transitive attribution depth.
	DefaultMaxHops = 3
	// MaxMaxHops is the largest accepted attribution depth.
	MaxMaxHops = 10
)

// EdgeTypes are the grant edge types considered by unused-grant analysis.
func EdgeTypes() []string { return []string{EdgeGrants, EdgeAllows} }

// AttributionEdgeTypes are the edge types followed in reverse from a grant
// source to find the consumer principals whose usage counts for that grant.
// They express delegation or possession: a credential maps_to a role, a
// workflow assumes a role, a role has_policy a policy, a component
// has_credential a credential, a workload uses_identity an identity, an
// identity is bound_to a role, and an agent uses an MCP server or workflow.
//
// can_assume is deliberately NOT an attribution edge: a trust relationship
// means a role may assume another role, not that its usage events exercised
// the target role's permissions. Counting it would hide unused grants.
func AttributionEdgeTypes() []string {
	return []string{"maps_to", "assumes", "has_policy", "has_credential", "uses_identity", "bound_to", "uses"}
}

func isAttributionEdge(edgeType string) bool {
	switch edgeType {
	case "maps_to", "assumes", "has_policy", "has_credential", "uses_identity", "bound_to", "uses":
		return true
	default:
		return false
	}
}

// Options controls transitive usage attribution and time-window filtering.
type Options struct {
	// Since is an inclusive RFC3339 lower bound on usage timestamps ("" = unbounded).
	Since string `json:"since,omitempty"`
	// Until is an inclusive RFC3339 upper bound on usage timestamps ("" = unbounded).
	Until string `json:"until,omitempty"`
	// MaxHops is the maximum number of attribution edges traversed from a grant
	// source to an owning principal (0 = DefaultMaxHops; valid 1..MaxMaxHops).
	MaxHops int `json:"max_hops,omitempty"`
}

// Normalize validates options, fills the default hop bound and canonicalizes
// timestamps to UTC RFC3339.
func (o Options) Normalize() (Options, error) {
	out := o
	if out.MaxHops == 0 {
		out.MaxHops = DefaultMaxHops
	}
	if out.MaxHops < 1 || out.MaxHops > MaxMaxHops {
		return out, fmt.Errorf("max hops must be between 1 and %d (got %d)", MaxMaxHops, out.MaxHops)
	}
	var since, until time.Time
	var err error
	if s := strings.TrimSpace(out.Since); s != "" {
		since, err = time.Parse(time.RFC3339, s)
		if err != nil {
			return out, fmt.Errorf("invalid since %q (want RFC3339): %w", s, err)
		}
		out.Since = since.UTC().Format(time.RFC3339)
	} else {
		out.Since = ""
	}
	if u := strings.TrimSpace(out.Until); u != "" {
		until, err = time.Parse(time.RFC3339, u)
		if err != nil {
			return out, fmt.Errorf("invalid until %q (want RFC3339): %w", u, err)
		}
		out.Until = until.UTC().Format(time.RFC3339)
	} else {
		out.Until = ""
	}
	if !since.IsZero() && !until.IsZero() && since.After(until) {
		return out, fmt.Errorf("since %s is after until %s", out.Since, out.Until)
	}
	return out, nil
}

// HasWindow reports whether a time window is configured.
func (o Options) HasWindow() bool {
	return strings.TrimSpace(o.Since) != "" || strings.TrimSpace(o.Until) != ""
}

// InWindow reports whether a usage timestamp falls inside the configured
// window (bounds inclusive). Without a window every event is included. With a
// window, events with an empty or non-RFC3339 timestamp are excluded because
// they cannot be placed in time.
func (o Options) InWindow(ts string) bool {
	if !o.HasWindow() {
		return true
	}
	ts = strings.TrimSpace(ts)
	if ts == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return false
	}
	if s := strings.TrimSpace(o.Since); s != "" {
		if since, err := time.Parse(time.RFC3339, s); err == nil && t.Before(since) {
			return false
		}
	}
	if u := strings.TrimSpace(o.Until); u != "" {
		if until, err := time.Parse(time.RFC3339, u); err == nil && t.After(until) {
			return false
		}
	}
	return true
}

// FilterUsage returns a shallow copy of g whose usage events fall inside the
// options' time window. Without a window, or when no event is excluded, g is
// returned unchanged.
func FilterUsage(g *model.Graph, opts Options) *model.Graph {
	if g == nil || !opts.HasWindow() {
		return g
	}
	cp := *g
	cp.Usage = nil
	for _, u := range g.Usage {
		if opts.InWindow(u.Timestamp) {
			cp.Usage = append(cp.Usage, u)
		}
	}
	return &cp
}

// IsGrantEdge reports whether e represents a resource grant with actions.
func IsGrantEdge(e model.Edge) bool {
	if len(e.Actions) == 0 {
		return false
	}
	return e.Type == EdgeGrants || e.Type == EdgeAllows
}

// GrantEdges returns all grant edges sorted deterministically by (from, type, to).
func GrantEdges(g *model.Graph) []model.Edge {
	if g == nil {
		return nil
	}
	var out []model.Edge
	for _, e := range g.Edges {
		if !IsGrantEdge(e) {
			continue
		}
		cp := e
		cp.Actions = append([]string(nil), e.Actions...)
		cp.Conditions = append([]string(nil), e.Conditions...)
		out = append(out, cp)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		return a.To < b.To
	})
	return out
}

// Principals returns the node IDs whose usage events count as exercising a
// grant sourced at sourceID using the default attribution depth
// (DefaultMaxHops) and no time window.
func Principals(g *model.Graph, sourceID string) []string {
	return PrincipalsWith(g, sourceID, Options{MaxHops: DefaultMaxHops})
}

// PrincipalsWith returns the node IDs whose usage events count as exercising a
// grant sourced at sourceID:
//   - sourceID itself;
//   - every node that can reach sourceID through at most opts.MaxHops
//     attribution edges (maps_to, assumes, has_policy, has_credential,
//     uses_identity, bound_to, uses), traversed in reverse from sourceID.
//
// For example a Policy grant is attributed to the policy, its attached role
// (has_policy, 1 hop), credentials that maps_to the role (2 hops), workflows
// that assumes the role (2 hops), and agents that use those workflows or hold
// those credentials (3 hops). Traversal is cycle-safe (each node is visited
// once) and bounded by MaxHops. Results are sorted.
func PrincipalsWith(g *model.Graph, sourceID string, opts Options) []string {
	if g == nil || g.Node(sourceID) == nil {
		return nil
	}
	maxHops := opts.MaxHops
	if maxHops <= 0 {
		maxHops = DefaultMaxHops
	}
	if maxHops > MaxMaxHops {
		maxHops = MaxMaxHops
	}
	set := map[string]bool{sourceID: true}
	frontier := []string{sourceID}
	for hop := 0; hop < maxHops && len(frontier) > 0; hop++ {
		var next []string
		for _, id := range frontier {
			for _, e := range g.InEdges(id) {
				if !isAttributionEdge(e.Type) || set[e.From] {
					continue
				}
				set[e.From] = true
				next = append(next, e.From)
			}
		}
		sort.Strings(next)
		frontier = next
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// PolicyRole returns the sorted first Role that has_policy -> policyID, or "".
func PolicyRole(g *model.Graph, policyID string) string {
	if g == nil {
		return ""
	}
	for _, r := range g.NodesOfType(model.TypeRole) {
		for _, e := range g.OutEdges(r.ID, "has_policy") {
			if e.To == policyID {
				return r.ID
			}
		}
	}
	return ""
}

// IsWildcardAction reports whether an action/verb is a wildcard grant such as
// "*", "*:*" or "s3:*".
func IsWildcardAction(action string) bool {
	a := strings.ToLower(strings.TrimSpace(action))
	if a == "" {
		return false
	}
	if a == "*" || a == "*:*" {
		return true
	}
	if strings.HasPrefix(a, "*") || strings.HasSuffix(a, ":*") {
		return true
	}
	return false
}

// IsWildcardOrAdmin reports whether a grant edge is administrative or grants
// a wildcard action. A wildcard resource name with explicit read verbs (for
// example Kubernetes get/list on configmaps/*) is not treated as admin here.
func IsWildcardOrAdmin(e model.Edge) bool {
	if e.Admin {
		return true
	}
	for _, a := range e.Actions {
		if IsWildcardAction(a) {
			return true
		}
	}
	return false
}

// ActionMatches reports whether an observed usage action exercises a granted
// action. Matching is case-insensitive and exact after trimming, except that
// wildcard grant actions cover matching observed actions:
//   - "*" / "*:*" / "*..." match any non-empty action;
//   - "<service>:*" matches any observed action in the same service prefix.
func ActionMatches(used, granted string) bool {
	used = strings.TrimSpace(used)
	granted = strings.TrimSpace(granted)
	if used == "" || granted == "" {
		return false
	}
	if strings.EqualFold(used, granted) {
		return true
	}
	if !IsWildcardAction(granted) {
		return false
	}
	g := strings.ToLower(granted)
	u := strings.ToLower(used)
	if strings.HasPrefix(g, "*") {
		return true
	}
	svc := strings.TrimSuffix(g, ":*")
	if svc == "" {
		return true
	}
	if i := strings.LastIndex(u, ":"); i > 0 {
		return u[:i] == svc
	}
	return u == svc
}

// ObservedActions returns sorted unique non-empty usage actions observed for
// any of principals against resource, across all usage events.
func ObservedActions(g *model.Graph, principals []string, resource string) []string {
	return ObservedActionsWith(g, principals, resource, Options{})
}

// ObservedActionsWith returns sorted unique non-empty usage actions observed
// for any of principals against resource, restricted to the options' time
// window when one is set.
func ObservedActionsWith(g *model.Graph, principals []string, resource string, opts Options) []string {
	if g == nil || len(principals) == 0 || resource == "" {
		return nil
	}
	pset := make(map[string]bool, len(principals))
	for _, p := range principals {
		pset[p] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, u := range g.Usage {
		if !pset[u.Principal] || u.Resource != resource || !opts.InWindow(u.Timestamp) {
			continue
		}
		a := strings.TrimSpace(u.Action)
		if a == "" || seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// MatchingObservedActions returns the subset of observed actions covered by at
// least one action granted on e. Results are sorted and deduplicated.
func MatchingObservedActions(e model.Edge, observed []string) []string {
	var out []string
	for _, u := range observed {
		for _, granted := range e.Actions {
			if ActionMatches(u, granted) {
				out = append(out, u)
				break
			}
		}
	}
	return sortedUnique(out)
}

// Evaluate classifies each granted action on edge e as used or unused based on
// all observed usage events for principals on the edge's target resource.
func Evaluate(g *model.Graph, e model.Edge, principals []string) (used, unused []string) {
	return EvaluateWith(g, e, principals, Options{})
}

// EvaluateWith classifies each granted action on edge e as used or unused based
// on observed usage events for principals on the edge's target resource inside
// the options' time window.
// A wildcard action counts as used when at least one observed action matches
// it (for example "s3:*" matches an observed "s3:GetObject" but not an
// "rds:DescribeDBInstances"); with no matching observation it is reported
// unused. Results are sorted and deduplicated.
func EvaluateWith(g *model.Graph, e model.Edge, principals []string, opts Options) (used, unused []string) {
	observed := ObservedActionsWith(g, principals, e.To, opts)
	actions := sortedUnique(e.Actions)
	for _, granted := range actions {
		matched := false
		for _, u := range observed {
			if ActionMatches(u, granted) {
				matched = true
				break
			}
		}
		if matched {
			used = append(used, granted)
		} else {
			unused = append(unused, granted)
		}
	}
	return used, unused
}

// PrincipalUsageCount returns how many usage events name any of principals for
// resource, regardless of action.
func PrincipalUsageCount(g *model.Graph, principals []string, resource string) int {
	return PrincipalUsageCountWith(g, principals, resource, Options{})
}

// PrincipalUsageCountWith counts in-window usage events naming any of principals
// for resource, regardless of action.
func PrincipalUsageCountWith(g *model.Graph, principals []string, resource string, opts Options) int {
	if g == nil || len(principals) == 0 || resource == "" {
		return 0
	}
	pset := make(map[string]bool, len(principals))
	for _, p := range principals {
		pset[p] = true
	}
	n := 0
	for _, u := range g.Usage {
		if pset[u.Principal] && u.Resource == resource && opts.InWindow(u.Timestamp) {
			n++
		}
	}
	return n
}

func sortedUnique(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
