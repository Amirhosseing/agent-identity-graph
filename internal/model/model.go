// Package model defines the Agent Identity Graph snapshot format and graph
// operations. The graph is intentionally dependency-free and snapshot-friendly.
package model

import (
	"fmt"
	"sort"
	"strings"
)

const (
	Schema         = "agent-identity-graph/v1"
	SnapshotFormat = "agent-identity-graph.snapshot/v1"

	// Node types.
	TypeAgent      = "Agent"
	TypeMCPServer  = "MCPServer"
	TypeTool       = "Tool"
	TypeCredential = "Credential"
	TypeIdentity   = "Identity"
	TypeRole       = "Role"
	TypePolicy     = "Policy"
	TypeResource   = "Resource"
	TypeWorkflow   = "Workflow"
	TypeCluster    = "Cluster"
)

// Node is one graph entity.
type Node struct {
	ID              string         `json:"id"`
	Type            string         `json:"type"`
	Name            string         `json:"name"`
	Provider        string         `json:"provider,omitempty"`
	Environment     string         `json:"environment,omitempty"`
	Owner           string         `json:"owner,omitempty"`
	Account         string         `json:"account,omitempty"`
	InternetExposed bool           `json:"internet_exposed,omitempty"`
	Sensitivity     string         `json:"sensitivity,omitempty"`
	Attributes      map[string]any `json:"attributes,omitempty"`
	Source          string         `json:"source,omitempty"`
}

// Edge is a typed, directed relationship between two nodes.
type Edge struct {
	From       string   `json:"from"`
	To         string   `json:"to"`
	Type       string   `json:"type"`
	Actions    []string `json:"actions,omitempty"`
	Conditions []string `json:"conditions,omitempty"`
	Admin      bool     `json:"admin,omitempty"`
	Write      bool     `json:"write,omitempty"`
	Read       bool     `json:"read,omitempty"`
	Wildcard   bool     `json:"wildcard,omitempty"`
	Public     bool     `json:"public,omitempty"`
	Evidence   string   `json:"evidence,omitempty"`
	Source     string   `json:"source,omitempty"`
}

// UsageEvent is one observed use of an identity/role/credential.
type UsageEvent struct {
	Timestamp string `json:"timestamp,omitempty"`
	Principal string `json:"principal"`
	Action    string `json:"action,omitempty"`
	Resource  string `json:"resource,omitempty"`
	Source    string `json:"source,omitempty"`
}

// Snapshot is the portable, signable graph document.
type Snapshot struct {
	Schema      string       `json:"schema"`
	GeneratedAt string       `json:"generated_at,omitempty"`
	Sources     []string     `json:"sources,omitempty"`
	Nodes       []Node       `json:"nodes"`
	Edges       []Edge       `json:"edges"`
	Usage       []UsageEvent `json:"usage,omitempty"`
}

// AttrString reads a string attribute.
func (n *Node) AttrString(key string) string {
	if n == nil || n.Attributes == nil {
		return ""
	}
	v, ok := n.Attributes[key]
	if !ok || v == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

// AttrBool reads a boolean attribute.
func (n *Node) AttrBool(key string) bool {
	if n == nil || n.Attributes == nil {
		return false
	}
	switch v := n.Attributes[key].(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(strings.TrimSpace(v), "true")
	default:
		return false
	}
}

// AttrStrings reads a []string or []any attribute.
func (n *Node) AttrStrings(key string) []string {
	if n == nil || n.Attributes == nil {
		return nil
	}
	switch v := n.Attributes[key].(type) {
	case []string:
		return append([]string(nil), v...)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if item != nil {
				out = append(out, fmt.Sprint(item))
			}
		}
		return out
	default:
		return nil
	}
}

// SensitivityRank maps sensitivity labels to a comparable rank.
func SensitivityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// IsSensitiveResource reports whether a Resource is secret-like or high impact.
func IsSensitiveResource(n *Node) bool {
	if n == nil || n.Type != TypeResource {
		return false
	}
	rt := strings.ToLower(n.AttrString("resource_type"))
	if rt == "secret" || strings.Contains(rt, "secret") || rt == "database" || rt == "key" {
		return true
	}
	if SensitivityRank(n.Sensitivity) >= SensitivityRank("high") {
		return true
	}
	return false
}

// ActionFlags classifies allowed actions into read/write/admin bits. It is
// intentionally conservative: unknown actions count as write.
func ActionFlags(actions []string) (read, write, admin bool) {
	if len(actions) == 0 {
		return false, false, false
	}
	writeVerbs := []string{
		"admin", "owner", "put", "create", "update", "delete", "write", "modify", "attach", "detach",
		"assume", "passrole", "invoke", "send", "publish", "set", "add", "remove",
		"run", "execute", "start", "stop", "reboot", "terminate", "tag", "untag",
		"grant", "revoke", "enable", "disable", "import", "restore", "patch", "bind",
		"escalate", "impersonate", "deploy", "push", "sign", "upload", "post",
	}
	readVerbs := []string{
		"get", "list", "read", "describe", "query", "select", "scan", "head", "view",
		"search", "lookup", "watch", "decrypt", "download", "pull", "access",
	}
	for _, raw := range actions {
		a := strings.ToLower(strings.TrimSpace(raw))
		if a == "" {
			continue
		}
		if a == "*" || a == "*:*" || a == "iam:*" || strings.HasPrefix(a, "*") {
			return true, true, true
		}
		if strings.Contains(a, ":") {
			// Service:Action. Check only the action part after the first colon
			// so "list" in a service name cannot match.
			if idx := strings.LastIndex(a, ":"); idx >= 0 {
				a = a[idx+1:]
			}
		}
		if a == "*" {
			return true, true, true
		}
		matched := false
		for _, v := range writeVerbs {
			if strings.Contains(a, v) {
				write = true
				matched = true
				if v == "admin" || v == "owner" {
					// Explicit administrative verbs (e.g. GitHub "repo:admin",
					// GCP "gcp:owner") mark the grant as admin as well as write.
					admin = true
				}
				break
			}
		}
		for _, v := range readVerbs {
			if strings.Contains(a, v) {
				read = true
				matched = true
			}
		}
		if !matched {
			write = true
		}
	}
	return read, write, admin
}

func sortedUnique(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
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
