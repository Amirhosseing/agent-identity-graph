// Package grants provides shared usage-attribution helpers for grant edges
// (Credential -[grants]-> Resource and Policy -[allows]-> Resource). It powers
// unused-grant analysis (AIG-011) and least-privilege proposals.
package grants

import (
	"sort"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// Edge types that carry explicit granted actions on a resource.
const (
	EdgeGrants = "grants"
	EdgeAllows = "allows"
)

// EdgeTypes are the grant edge types considered by unused-grant analysis.
func EdgeTypes() []string { return []string{EdgeGrants, EdgeAllows} }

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
// grant sourced at sourceID:
//   - a Credential grant is exercised by usage naming the Credential;
//   - a Role grant is exercised by usage naming the Role or a Credential that
//     maps_to the Role (one-hop credential→role attribution);
//   - a Policy grant is exercised by usage naming the attached Role(s), any
//     Credential mapping to those roles, or the Policy itself.
//
// Other node types are attributed only to themselves. Results are sorted.
func Principals(g *model.Graph, sourceID string) []string {
	if g == nil || g.Node(sourceID) == nil {
		return nil
	}
	set := map[string]bool{sourceID: true}
	add := func(id string) {
		if id != "" {
			set[id] = true
		}
	}
	src := g.Node(sourceID)
	var roles []string
	switch src.Type {
	case model.TypeRole:
		roles = []string{sourceID}
	case model.TypePolicy:
		for _, r := range g.NodesOfType(model.TypeRole) {
			for _, e := range g.OutEdges(r.ID, "has_policy") {
				if e.To == sourceID {
					roles = append(roles, r.ID)
					break
				}
			}
		}
	}
	for _, roleID := range roles {
		add(roleID)
		for _, c := range g.NodesOfType(model.TypeCredential) {
			for _, e := range g.OutEdges(c.ID, "maps_to") {
				if e.To == roleID {
					add(c.ID)
					break
				}
			}
		}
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
// any of principals against resource.
func ObservedActions(g *model.Graph, principals []string, resource string) []string {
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
		if !pset[u.Principal] || u.Resource != resource {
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
// observed usage events for principals on the edge's target resource.
// A wildcard action counts as used when at least one observed action matches
// it (for example "s3:*" matches an observed "s3:GetObject" but not an
// "rds:DescribeDBInstances"); with no matching observation it is reported
// unused. Results are sorted and deduplicated.
func Evaluate(g *model.Graph, e model.Edge, principals []string) (used, unused []string) {
	observed := ObservedActions(g, principals, e.To)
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
	if g == nil || len(principals) == 0 || resource == "" {
		return 0
	}
	pset := make(map[string]bool, len(principals))
	for _, p := range principals {
		pset[p] = true
	}
	n := 0
	for _, u := range g.Usage {
		if pset[u.Principal] && u.Resource == resource {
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
