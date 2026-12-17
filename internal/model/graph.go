package model

import (
	"fmt"
	"sort"
	"strings"
)

// Graph is the in-memory identity graph.
type Graph struct {
	Nodes       map[string]*Node
	Edges       []Edge
	Usage       []UsageEvent
	Sources     []string
	GeneratedAt string
}

// NewGraph creates an empty graph.
func NewGraph() *Graph {
	return &Graph{Nodes: map[string]*Node{}}
}

// AddNode inserts a node or merges it with an existing node of the same ID.
func (g *Graph) AddNode(n Node) *Node {
	n.ID = strings.TrimSpace(n.ID)
	n.Type = strings.TrimSpace(n.Type)
	if n.ID == "" {
		return nil
	}
	if existing, ok := g.Nodes[n.ID]; ok {
		mergeNode(existing, &n)
		return existing
	}
	cp := n
	if n.Attributes != nil {
		cp.Attributes = make(map[string]any, len(n.Attributes))
		for k, v := range n.Attributes {
			cp.Attributes[k] = v
		}
	}
	g.Nodes[cp.ID] = &cp
	return &cp
}

func mergeNode(dst, src *Node) {
	if dst.Type == "" {
		dst.Type = src.Type
	}
	if dst.Name == "" {
		dst.Name = src.Name
	}
	if dst.Provider == "" {
		dst.Provider = src.Provider
	}
	if dst.Environment == "" {
		dst.Environment = src.Environment
	}
	if dst.Owner == "" {
		dst.Owner = src.Owner
	}
	if dst.Account == "" {
		dst.Account = src.Account
	}
	if dst.Source == "" {
		dst.Source = src.Source
	}
	dst.InternetExposed = dst.InternetExposed || src.InternetExposed
	if SensitivityRank(src.Sensitivity) > SensitivityRank(dst.Sensitivity) {
		dst.Sensitivity = src.Sensitivity
	}
	if len(src.Attributes) > 0 {
		if dst.Attributes == nil {
			dst.Attributes = map[string]any{}
		}
		for k, v := range src.Attributes {
			if v != nil {
				dst.Attributes[k] = v
			}
		}
	}
}

// AddEdge inserts an edge or merges it with an identical From/Type/To edge.
// Conflicting endpoints never silently replace an existing edge.
func (g *Graph) AddEdge(e Edge) {
	e.From = strings.TrimSpace(e.From)
	e.To = strings.TrimSpace(e.To)
	e.Type = strings.TrimSpace(e.Type)
	if e.From == "" || e.To == "" || e.Type == "" {
		return
	}
	for i := range g.Edges {
		cur := &g.Edges[i]
		if cur.From == e.From && cur.To == e.To && cur.Type == e.Type {
			cur.Actions = sortedUnique(append(append([]string(nil), cur.Actions...), e.Actions...))
			cur.Conditions = sortedUnique(append(append([]string(nil), cur.Conditions...), e.Conditions...))
			cur.Admin = cur.Admin || e.Admin
			cur.Write = cur.Write || e.Write
			cur.Read = cur.Read || e.Read
			cur.Wildcard = cur.Wildcard || e.Wildcard
			cur.Public = cur.Public || e.Public
			if cur.Evidence == "" {
				cur.Evidence = e.Evidence
			}
			if cur.Source == "" {
				cur.Source = e.Source
			}
			return
		}
	}
	if len(e.Actions) > 0 {
		e.Actions = sortedUnique(e.Actions)
	}
	if len(e.Conditions) > 0 {
		e.Conditions = sortedUnique(e.Conditions)
	}
	g.Edges = append(g.Edges, e)
}

// Node returns a node by ID.
func (g *Graph) Node(id string) *Node {
	if g == nil {
		return nil
	}
	return g.Nodes[id]
}

// HasNode reports whether a node exists.
func (g *Graph) HasNode(id string) bool {
	_, ok := g.Nodes[id]
	return ok
}

// NodesOfType returns nodes of a type sorted by ID.
func (g *Graph) NodesOfType(nodeType string) []*Node {
	var out []*Node
	for _, n := range g.Nodes {
		if n.Type == nodeType {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// OutEdges returns outgoing edges, optionally restricted to edge types.
func (g *Graph) OutEdges(from string, allowedTypes ...string) []Edge {
	var out []Edge
	for _, e := range g.Edges {
		if e.From != from {
			continue
		}
		if len(allowedTypes) > 0 && !containsString(allowedTypes, e.Type) {
			continue
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].To != out[j].To {
			return out[i].To < out[j].To
		}
		return out[i].Type < out[j].Type
	})
	return out
}

// InEdges returns incoming edges, optionally restricted to edge types.
func (g *Graph) InEdges(to string, allowedTypes ...string) []Edge {
	var out []Edge
	for _, e := range g.Edges {
		if e.To != to {
			continue
		}
		if len(allowedTypes) > 0 && !containsString(allowedTypes, e.Type) {
			continue
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].Type < out[j].Type
	})
	return out
}

func containsString(list []string, wanted string) bool {
	for _, s := range list {
		if s == wanted {
			return true
		}
	}
	return false
}

// Finalize expands wildcard policies into explicit Policy -> Resource edges
// after all importers have contributed nodes.
func (g *Graph) Finalize() {
	policies := g.NodesOfType(TypePolicy)
	resources := g.NodesOfType(TypeResource)
	for _, p := range policies {
		if !p.AttrBool("wildcard_resources") {
			continue
		}
		actions := p.AttrStrings("actions")
		read, write, admin := ActionFlags(actions)
		cluster := p.AttrString("cluster")
		for _, r := range resources {
			if p.Provider != "" && r.Provider != "" && p.Provider != r.Provider {
				continue
			}
			if cluster != "" && r.AttrString("cluster") != cluster {
				continue
			}
			g.AddEdge(Edge{
				From:     p.ID,
				To:       r.ID,
				Type:     "allows",
				Actions:  actions,
				Read:     read,
				Write:    write,
				Admin:    admin,
				Wildcard: true,
				Evidence: fmt.Sprintf("wildcard policy %s applies to all %s resources%s", p.ID, p.Provider, clusterSuffix(cluster)),
				Source:   p.Source,
			})
		}
	}
}

func clusterSuffix(cluster string) string {
	if cluster == "" {
		return ""
	}
	return " in cluster " + cluster
}

// ToSnapshot returns a deterministic, sorted snapshot.
func (g *Graph) ToSnapshot() Snapshot {
	s := Snapshot{
		Schema:      Schema,
		GeneratedAt: g.GeneratedAt,
		Sources:     sortedUnique(append([]string(nil), g.Sources...)),
		Nodes:       make([]Node, 0, len(g.Nodes)),
		Edges:       append([]Edge(nil), g.Edges...),
		Usage:       append([]UsageEvent(nil), g.Usage...),
	}
	if len(s.Sources) == 0 {
		s.Sources = nil
	}
	for _, n := range g.Nodes {
		cp := *n
		if len(n.Attributes) > 0 {
			cp.Attributes = make(map[string]any, len(n.Attributes))
			for k, v := range n.Attributes {
				cp.Attributes[k] = v
			}
		}
		s.Nodes = append(s.Nodes, cp)
	}
	sort.Slice(s.Nodes, func(i, j int) bool { return s.Nodes[i].ID < s.Nodes[j].ID })
	sort.Slice(s.Edges, func(i, j int) bool {
		a, b := s.Edges[i], s.Edges[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		return a.To < b.To
	})
	sort.Slice(s.Usage, func(i, j int) bool {
		a, b := s.Usage[i], s.Usage[j]
		if a.Timestamp != b.Timestamp {
			return a.Timestamp < b.Timestamp
		}
		if a.Principal != b.Principal {
			return a.Principal < b.Principal
		}
		if a.Action != b.Action {
			return a.Action < b.Action
		}
		return a.Resource < b.Resource
	})
	if len(s.Usage) == 0 {
		s.Usage = nil
	}
	return s
}

// FromSnapshot validates and loads a snapshot into a Graph.
func FromSnapshot(s Snapshot) (*Graph, error) {
	if s.Schema != Schema {
		return nil, fmt.Errorf("unsupported snapshot schema %q (want %q)", s.Schema, Schema)
	}
	g := NewGraph()
	g.GeneratedAt = s.GeneratedAt
	g.Sources = append([]string(nil), s.Sources...)
	for i, n := range s.Nodes {
		if strings.TrimSpace(n.ID) == "" {
			return nil, fmt.Errorf("node %d has an empty id", i)
		}
		if strings.TrimSpace(n.Type) == "" {
			return nil, fmt.Errorf("node %s has an empty type", n.ID)
		}
		if _, exists := g.Nodes[n.ID]; exists {
			return nil, fmt.Errorf("duplicate node id %s", n.ID)
		}
		cp := n
		if n.Attributes != nil {
			cp.Attributes = make(map[string]any, len(n.Attributes))
			for k, v := range n.Attributes {
				cp.Attributes[k] = v
			}
		}
		g.Nodes[cp.ID] = &cp
	}
	seen := map[string]bool{}
	for i, e := range s.Edges {
		if !g.HasNode(e.From) {
			return nil, fmt.Errorf("edge %d references unknown source node %q", i, e.From)
		}
		if !g.HasNode(e.To) {
			return nil, fmt.Errorf("edge %d references unknown target node %q", i, e.To)
		}
		key := e.From + "|" + e.Type + "|" + e.To
		if seen[key] {
			return nil, fmt.Errorf("duplicate edge %s", key)
		}
		seen[key] = true
		g.Edges = append(g.Edges, e)
	}
	for i, u := range s.Usage {
		if strings.TrimSpace(u.Principal) == "" {
			return nil, fmt.Errorf("usage event %d has an empty principal", i)
		}
		g.Usage = append(g.Usage, u)
	}
	return g, nil
}

// AddUsage appends a usage event, skipping exact duplicates.
func (g *Graph) AddUsage(u UsageEvent) {
	if strings.TrimSpace(u.Principal) == "" {
		return
	}
	for _, existing := range g.Usage {
		if existing == u {
			return
		}
	}
	g.Usage = append(g.Usage, u)
}

// UsedPrincipals returns node IDs that appear as a usage principal.
func (g *Graph) UsedPrincipals() map[string]bool {
	used := map[string]bool{}
	for _, u := range g.Usage {
		used[u.Principal] = true
	}
	return used
}

// IsUsed reports whether a node ID appears as a usage principal.
func (g *Graph) IsUsed(nodeID string) bool {
	for _, u := range g.Usage {
		if u.Principal == nodeID {
			return true
		}
	}
	return false
}

// UsedPairs returns "principal|resource" pairs observed in usage events.
func (g *Graph) UsedPairs() map[string]bool {
	used := map[string]bool{}
	for _, u := range g.Usage {
		if u.Principal != "" && u.Resource != "" {
			used[u.Principal+"|"+u.Resource] = true
		}
	}
	return used
}

// Summary returns counts used in reports and inspection.
type Summary struct {
	Nodes       int            `json:"nodes"`
	Edges       int            `json:"edges"`
	UsageEvents int            `json:"usage_events"`
	ByType      map[string]int `json:"by_type"`
}

// Summarize returns graph counts.
func (g *Graph) Summarize() Summary {
	s := Summary{Nodes: len(g.Nodes), Edges: len(g.Edges), UsageEvents: len(g.Usage), ByType: map[string]int{}}
	for _, n := range g.Nodes {
		s.ByType[n.Type]++
	}
	return s
}

// SortedNodeIDs returns sorted IDs.
func (g *Graph) SortedNodeIDs() []string {
	ids := make([]string, 0, len(g.Nodes))
	for id := range g.Nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
