package importer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// UsageEventInput is one observed access event. It is intentionally flat so
// CloudTrail/GitHub audit exporters can map to it easily. See docs/input-formats.md.
type UsageEventInput struct {
	Timestamp string `json:"timestamp"`
	Principal string `json:"principal"`
	Action    string `json:"action"`
	Resource  string `json:"resource"`
	Source    string `json:"source"`
}

type usageDoc struct {
	Events []UsageEventInput `json:"events"`
}

func (in UsageEventInput) toModel() model.UsageEvent {
	return model.UsageEvent{
		Timestamp: strings.TrimSpace(in.Timestamp),
		Principal: strings.TrimSpace(in.Principal),
		Action:    strings.TrimSpace(in.Action),
		Resource:  strings.TrimSpace(in.Resource),
		Source:    strings.TrimSpace(in.Source),
	}
}

// ImportUsage merges granted-vs-used observations into the graph. It accepts a
// JSON document {"events":[...]}, a JSON array, a single event, or JSONL.
func ImportUsage(g *model.Graph, data []byte, source string) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return fmt.Errorf("usage input is empty")
	}
	addSource(g, source)
	var events []UsageEventInput
	switch trimmed[0] {
	case '[':
		if err := json.Unmarshal(trimmed, &events); err != nil {
			return fmt.Errorf("parse usage JSON array: %w", err)
		}
	case '{':
		// First try {"events":[...]} as a complete document.
		var doc usageDoc
		if err := json.Unmarshal(trimmed, &doc); err == nil && doc.Events != nil {
			events = doc.Events
			break
		}
		// Next try one complete event object (possibly pretty-printed).
		var one UsageEventInput
		if err := json.Unmarshal(trimmed, &one); err == nil && one.Principal != "" {
			events = []UsageEventInput{one}
			break
		}
		// Finally treat the input as JSONL.
		for i, line := range bytes.Split(trimmed, []byte("\n")) {
			line = bytes.TrimSpace(line)
			if len(line) == 0 {
				continue
			}
			var ev UsageEventInput
			if err := json.Unmarshal(line, &ev); err != nil {
				return fmt.Errorf("parse usage JSONL line %d: %w", i+1, err)
			}
			events = append(events, ev)
		}
	default:
		return fmt.Errorf("usage input must be JSON")
	}
	if len(events) == 0 {
		return fmt.Errorf("usage input has no events")
	}

	idx := newResourceIndex(g)
	roles := g.NodesOfType(model.TypeRole)
	for _, in := range events {
		u := in.toModel()
		if u.Principal == "" {
			return fmt.Errorf("usage event missing principal")
		}
		u.Principal = resolveUsagePrincipal(g, roles, u.Principal)
		if u.Resource != "" {
			u.Resource = resolveUsageRef(g, idx, roles, u.Resource)
		}
		if u.Source == "" {
			u.Source = source
		}
		g.AddUsage(u)
	}
	return nil
}

func resolveUsagePrincipal(g *model.Graph, roles []*model.Node, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || g.HasNode(ref) {
		return ref
	}
	// ARN or assumed-role session.
	if strings.Contains(ref, ":assumed-role/") {
		rest := ref[strings.Index(ref, ":assumed-role/")+len(":assumed-role/"):]
		if i := strings.Index(rest, "/"); i > 0 {
			ref = rest[:i]
		} else {
			ref = rest
		}
	}
	if strings.Contains(ref, ":role/") {
		name := baseFromARN(ref)
		for _, r := range roles {
			if strings.EqualFold(r.Name, name) || strings.EqualFold(r.AttrString("arn"), ref) {
				return r.ID
			}
		}
	}
	// Bare role name.
	for _, r := range roles {
		if strings.EqualFold(r.Name, ref) {
			return r.ID
		}
	}
	// Bare credential/agent/mcp name.
	for _, prefix := range []string{"credential", "agent", "workflow", "identity"} {
		cand := prefix + ":" + Slug(ref)
		if g.HasNode(cand) {
			return cand
		}
	}
	return ref
}

func resolveUsageRef(g *model.Graph, idx *resourceIndex, roles []*model.Node, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || g.HasNode(ref) {
		return ref
	}
	if strings.Contains(ref, ":role/") || strings.HasPrefix(strings.ToLower(ref), "role:") {
		name := baseFromARN(ref)
		for _, r := range roles {
			if strings.EqualFold(r.Name, name) || strings.EqualFold(r.AttrString("arn"), ref) || strings.EqualFold(r.ID, ref) {
				return r.ID
			}
		}
	}
	if strings.HasPrefix(strings.ToLower(ref), "arn:") {
		if n := idx.byARN[strings.ToLower(ref)]; n != nil {
			return n.ID
		}
		if base := baseFromARN(ref); base != "" {
			if n := idx.byName[strings.ToLower(base)]; n != nil {
				return n.ID
			}
		}
	}
	if n := idx.byName[strings.ToLower(ref)]; n != nil {
		return n.ID
	}
	return ref
}
