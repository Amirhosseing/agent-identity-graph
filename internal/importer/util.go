// Package importer converts read-only exports from GitHub, AWS IAM, Kubernetes
// RBAC, agent manifests, agent-preflight reports and usage logs into one graph.
package importer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// Slug lowercases a name and replaces non-alphanumeric runs with '-'.
func Slug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	dash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			b.WriteRune(r)
			dash = false
		} else {
			dash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "unnamed"
	}
	return out
}

// ID builds a canonical node ID such as "agent:release-agent".
func ID(prefix, name string) string {
	return strings.ToLower(strings.TrimSpace(prefix)) + ":" + Slug(name)
}

// WorkflowID builds workflow:<repo>:<name>. Repo slashes are preserved because
// they are part of the repository identity.
func WorkflowID(repo, name string) string {
	repo = strings.Trim(strings.TrimSpace(repo), "/")
	name = strings.TrimSpace(name)
	if name == "" {
		name = "unnamed"
	}
	// If the caller already passed a full workflow ID, keep it.
	if strings.HasPrefix(name, "workflow:") {
		return name
	}
	if repo == "" {
		return "workflow:" + name
	}
	return "workflow:" + repo + ":" + name
}

func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("unexpected trailing JSON data")
	}
	return nil
}

func providerFromID(id string) string {
	parts := strings.Split(id, ":")
	if len(parts) >= 3 {
		return strings.ToLower(strings.TrimSpace(parts[1]))
	}
	return ""
}

func nameFromID(id string) string {
	parts := strings.Split(id, ":")
	if len(parts) == 0 {
		return id
	}
	if len(parts) >= 3 && (parts[0] == "role" || parts[0] == "resource" || parts[0] == "policy" || parts[0] == "identity") {
		return strings.Join(parts[2:], ":")
	}
	return strings.Join(parts[1:], ":")
}

func baseFromARN(arn string) string {
	arn = strings.TrimSpace(arn)
	if arn == "" {
		return ""
	}
	if i := strings.LastIndex(arn, "/"); i >= 0 && i < len(arn)-1 {
		return arn[i+1:]
	}
	if i := strings.LastIndex(arn, ":"); i >= 0 && i < len(arn)-1 {
		return arn[i+1:]
	}
	return arn
}

// ensureRole creates a placeholder Role if another importer has not added it yet.
func ensureRole(g *model.Graph, id, source string) *model.Node {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	if n := g.Node(id); n != nil {
		return n
	}
	return g.AddNode(model.Node{
		ID:       id,
		Type:     model.TypeRole,
		Name:     nameFromID(id),
		Provider: providerFromID(id),
		Source:   source,
	})
}

// ensureResource creates a placeholder Resource if no importer defined it.
func ensureResource(g *model.Graph, id, source string) *model.Node {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	if n := g.Node(id); n != nil {
		return n
	}
	return g.AddNode(model.Node{
		ID:       id,
		Type:     model.TypeResource,
		Name:     nameFromID(id),
		Provider: providerFromID(id),
		Source:   source,
	})
}

func ensureCredential(g *model.Graph, id, source string) *model.Node {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	if n := g.Node(id); n != nil {
		return n
	}
	return g.AddNode(model.Node{ID: id, Type: model.TypeCredential, Name: nameFromID(id), Source: source})
}

// resourceIndex resolves resource references by node ID, name, ARN or ARN base.
type resourceIndex struct {
	byID   map[string]*model.Node
	byName map[string]*model.Node
	byARN  map[string]*model.Node
	all    []*model.Node
}

func newResourceIndex(g *model.Graph) *resourceIndex {
	idx := &resourceIndex{byID: map[string]*model.Node{}, byName: map[string]*model.Node{}, byARN: map[string]*model.Node{}}
	for _, n := range g.NodesOfType(model.TypeResource) {
		idx.add(n)
	}
	return idx
}

func (idx *resourceIndex) add(n *model.Node) {
	if n == nil {
		return
	}
	idx.all = append(idx.all, n)
	idx.byID[strings.ToLower(n.ID)] = n
	if n.Name != "" {
		idx.byName[strings.ToLower(n.Name)] = n
	}
	if arn := n.AttrString("arn"); arn != "" {
		idx.byARN[strings.ToLower(arn)] = n
		if base := baseFromARN(arn); base != "" {
			if _, exists := idx.byName[strings.ToLower(base)]; !exists {
				idx.byName[strings.ToLower(base)] = n
			}
		}
	}
}

func (idx *resourceIndex) resolve(g *model.Graph, ref, source string) *model.Node {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil
	}
	lower := strings.ToLower(ref)
	if n := idx.byID[lower]; n != nil {
		return n
	}
	if n := idx.byARN[lower]; n != nil {
		return n
	}
	if n := idx.byName[lower]; n != nil {
		return n
	}
	if base := baseFromARN(ref); base != "" {
		if n := idx.byName[strings.ToLower(base)]; n != nil {
			return n
		}
		if n := idx.byARN[strings.ToLower(base)]; n != nil {
			return n
		}
	}
	// A ref that already looks like a canonical resource ID is kept as-is;
	// otherwise derive a stable placeholder ID from the ref.
	id := ref
	if !strings.HasPrefix(lower, "resource:") {
		id = "resource:" + Slug(baseFromARN(ref))
		if baseFromARN(ref) == "" {
			id = "resource:" + Slug(ref)
		}
	}
	n := ensureResource(g, id, source)
	idx.add(n)
	return n
}

func addSource(g *model.Graph, source string) {
	for _, s := range g.Sources {
		if s == source {
			return
		}
	}
	g.Sources = append(g.Sources, source)
}

func sourceLabel(source, path string) string {
	if p := filepath.ToSlash(path); p != "" {
		return source + ":" + p
	}
	return source
}
