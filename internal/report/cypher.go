package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// RenderCypher renders the graph as an idempotent Neo4j Cypher script using
// MERGE statements. Node IDs are the merge keys, node labels come from node
// types, and relationship types are upper-snake-cased edge types. Output is
// deterministic for a given graph.
func RenderCypher(g *model.Graph) string {
	var b strings.Builder
	b.WriteString("// Agent Identity Graph Cypher export\n")
	fmt.Fprintf(&b, "// nodes=%d edges=%d usage_events=%d\n", len(g.Nodes), len(g.Edges), len(g.Usage))
	if g.GeneratedAt != "" {
		fmt.Fprintf(&b, "// snapshot_generated_at=%s\n", strings.ReplaceAll(g.GeneratedAt, "\n", " "))
	}
	b.WriteString("// Load with: cypher-shell -f aig.cypher\n\n")
	b.WriteString("// Nodes\n")
	for _, id := range g.SortedNodeIDs() {
		n := g.Nodes[id]
		label := cypherIdent(n.Type)
		if label == "" {
			label = "Node"
		}
		fmt.Fprintf(&b, "MERGE (n:%s {id: %s})\n", label, cypherString(n.ID))
		props := []string{
			"type = " + cypherString(n.Type),
			"name = " + cypherString(n.Name),
		}
		for _, kv := range []struct{ key, val string }{
			{"provider", n.Provider}, {"environment", n.Environment}, {"owner", n.Owner},
			{"account", n.Account}, {"sensitivity", n.Sensitivity}, {"source", n.Source},
		} {
			if kv.val != "" {
				props = append(props, kv.key+" = "+cypherString(kv.val))
			}
		}
		if n.InternetExposed {
			props = append(props, "internet_exposed = true")
		}
		if len(n.Attributes) > 0 {
			if attrs, err := json.Marshal(n.Attributes); err == nil {
				props = append(props, "attributes_json = "+cypherString(string(attrs)))
			}
		}
		fmt.Fprintf(&b, "SET %s;\n", strings.Join(props, ", "))
	}

	edges := append([]model.Edge(nil), g.Edges...)
	sort.SliceStable(edges, func(i, j int) bool {
		a, c := edges[i], edges[j]
		if a.From != c.From {
			return a.From < c.From
		}
		if a.To != c.To {
			return a.To < c.To
		}
		if a.Type != c.Type {
			return a.Type < c.Type
		}
		if a.Evidence != c.Evidence {
			return a.Evidence < c.Evidence
		}
		return a.Source < c.Source
	})
	if len(edges) > 0 {
		b.WriteString("\n// Relationships\n")
	}
	for _, e := range edges {
		rel := cypherRelType(e.Type)
		fmt.Fprintf(&b, "MATCH (a {id: %s}), (b {id: %s})\n", cypherString(e.From), cypherString(e.To))
		fmt.Fprintf(&b, "MERGE (a)-[r:%s]->(b)\n", rel)
		props := []string{"type = " + cypherString(e.Type)}
		if len(e.Actions) > 0 {
			props = append(props, "actions = "+cypherStringList(e.Actions))
		}
		if len(e.Conditions) > 0 {
			props = append(props, "conditions = "+cypherStringList(e.Conditions))
		}
		for _, flag := range []struct {
			key string
			val bool
		}{
			{"admin", e.Admin}, {"write", e.Write}, {"read", e.Read},
			{"wildcard", e.Wildcard}, {"public", e.Public},
		} {
			if flag.val {
				props = append(props, flag.key+" = true")
			}
		}
		if e.Evidence != "" {
			props = append(props, "evidence = "+cypherString(e.Evidence))
		}
		if e.Source != "" {
			props = append(props, "source = "+cypherString(e.Source))
		}
		fmt.Fprintf(&b, "SET %s;\n", strings.Join(props, ", "))
	}

	if len(g.Usage) > 0 {
		b.WriteString("\n// Usage events\n")
		for i, u := range g.Usage {
			fmt.Fprintf(&b, "MERGE (u:UsageEvent {id: %s})\n", cypherString(fmt.Sprintf("usage:%d", i+1)))
			props := []string{"principal = " + cypherString(u.Principal)}
			if u.Action != "" {
				props = append(props, "action = "+cypherString(u.Action))
			}
			if u.Resource != "" {
				props = append(props, "resource = "+cypherString(u.Resource))
			}
			if u.Timestamp != "" {
				props = append(props, "timestamp = "+cypherString(u.Timestamp))
			}
			if u.Source != "" {
				props = append(props, "source = "+cypherString(u.Source))
			}
			fmt.Fprintf(&b, "SET %s;\n", strings.Join(props, ", "))
		}
	}
	return b.String()
}

func cypherString(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '\'':
			b.WriteString(`\'`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('\'')
	return b.String()
}

func cypherStringList(list []string) string {
	parts := make([]string, len(list))
	for i, s := range list {
		parts[i] = cypherString(s)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// cypherIdent turns an arbitrary type name into a safe Cypher label identifier.
func cypherIdent(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" {
		return ""
	}
	if out[0] >= '0' && out[0] <= '9' {
		out = "T_" + out
	}
	return out
}

// cypherRelType turns an edge type into an upper-snake-case relationship type.
func cypherRelType(s string) string {
	var b strings.Builder
	lastUnderscore := false
	for _, r := range strings.ToUpper(strings.TrimSpace(s)) {
		ok := (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if ok {
			b.WriteRune(r)
			lastUnderscore = false
		} else if !lastUnderscore && b.Len() > 0 {
			b.WriteByte('_')
			lastUnderscore = true
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "RELATED"
	}
	if out[0] >= '0' && out[0] <= '9' {
		out = "R_" + out
	}
	return out
}
