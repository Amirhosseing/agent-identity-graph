package importer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// VaultPolicyExport is the input for `aig build --vault-policy`. It accepts
// either a single HashiCorp Vault policy in HCL-ish policy syntax (the text
// produced by `vault policy read <name>`) or the JSON form
// {"policies":[{"name":"...","policy":"path ... { ... }"}]} / a single
// {"name":"...","policy":"..."} object. See docs/input-formats.md.
//
// Mapping:
//   - each policy -> Role role:vault:<slug(policy)> (provider "vault") and
//     Policy policy:vault:<slug(policy)> linked by Role -[has_policy]-> Policy
//   - each path rule -> Resource resource:vault:<slug(path)> with
//     attributes resource_type "vault_path", path, capabilities
//   - each capability -> Policy -[allows]-> Resource edge with actions
//     ["<capability>", ...] and read/write/admin flags. "deny" rules are skipped
//     (a deny overrides allows and is not a grant).
//
// Vault policy syntax supported: path "<pattern>" { capabilities = ["read", ...] }
// with optional "+" / "-" path prefixes (normalized to the bare path), "#" and
// "//" comments, quoted or unquoted capability strings, and multi-line blocks.
type VaultPolicyExport struct {
	Policies []VaultPolicy
}

// VaultPolicy is one named Vault policy.
type VaultPolicy struct {
	Name   string `json:"name"`
	Policy string `json:"policy"`
}

type vaultPathRule struct {
	Path         string
	Capabilities []string
}

// vaultCapabilityFlags classifies Vault capabilities into read/write/admin.
func vaultCapabilityFlags(caps []string) (read, write, admin bool) {
	for _, c := range caps {
		switch strings.ToLower(strings.TrimSpace(c)) {
		case "read", "list":
			read = true
		case "create", "update", "patch", "delete":
			write = true
		case "sudo":
			// "sudo" grants access to root-protected paths and is treated as
			// administrative, write-capable access.
			admin = true
			write = true
		}
	}
	return read, write, admin
}

// stripVaultComments removes "#" and "//" comments outside quoted strings.
func stripVaultComments(src string) string {
	var b strings.Builder
	lines := strings.Split(src, "\n")
	for _, line := range lines {
		inStr := false
		escaped := false
		cut := len(line)
		for i := 0; i < len(line); i++ {
			c := line[i]
			if inStr {
				if escaped {
					escaped = false
					continue
				}
				if c == '\\' {
					escaped = true
					continue
				}
				if c == '"' {
					inStr = false
				}
				continue
			}
			if c == '"' {
				inStr = true
				continue
			}
			if c == '#' {
				cut = i
				break
			}
			if c == '/' && i+1 < len(line) && line[i+1] == '/' {
				cut = i
				break
			}
		}
		b.WriteString(line[:cut])
		b.WriteByte('\n')
	}
	return b.String()
}

// parseVaultPolicy parses HCL-ish Vault policy text into path rules.
func parseVaultPolicy(src string) ([]vaultPathRule, error) {
	clean := stripVaultComments(src)
	var rules []vaultPathRule
	i := 0
	n := len(clean)
	skipWS := func() {
		for i < n && (clean[i] == ' ' || clean[i] == '\t' || clean[i] == '\n' || clean[i] == '\r') {
			i++
		}
	}
	readString := func() (string, error) {
		skipWS()
		if i >= n || clean[i] != '"' {
			return "", fmt.Errorf("expected quoted string at offset %d", i)
		}
		i++
		var b strings.Builder
		for i < n {
			c := clean[i]
			i++
			if c == '\\' && i < n {
				b.WriteByte(clean[i])
				i++
				continue
			}
			if c == '"' {
				return b.String(), nil
			}
			b.WriteByte(c)
		}
		return "", fmt.Errorf("unterminated string")
	}
	readBracketList := func() ([]string, error) {
		skipWS()
		if i >= n || clean[i] != '[' {
			return nil, fmt.Errorf("expected '[' at offset %d", i)
		}
		i++
		var out []string
		for {
			skipWS()
			if i >= n {
				return nil, fmt.Errorf("unterminated list")
			}
			if clean[i] == ']' {
				i++
				return out, nil
			}
			var item string
			if clean[i] == '"' {
				s, err := readString()
				if err != nil {
					return nil, err
				}
				item = s
			} else {
				start := i
				for i < n && clean[i] != ',' && clean[i] != ']' && clean[i] != ' ' && clean[i] != '\t' && clean[i] != '\n' && clean[i] != '\r' {
					i++
				}
				item = clean[start:i]
			}
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
			skipWS()
			if i < n && clean[i] == ',' {
				i++
			}
		}
	}
	for {
		skipWS()
		if i >= n {
			break
		}
		// Expect the "path" keyword.
		start := i
		for i < n && ((clean[i] >= 'a' && clean[i] <= 'z') || (clean[i] >= 'A' && clean[i] <= 'Z') || (clean[i] >= '0' && clean[i] <= '9') || clean[i] == '_') {
			i++
		}
		kw := clean[start:i]
		if kw == "" {
			return nil, fmt.Errorf("unexpected character %q at offset %d (expected path block)", clean[i], i)
		}
		if !strings.EqualFold(kw, "path") {
			return nil, fmt.Errorf("unsupported Vault policy statement %q (only path blocks are supported)", kw)
		}
		rawPath, err := readString()
		if err != nil {
			return nil, fmt.Errorf("path block: %w", err)
		}
		skipWS()
		if i >= n || clean[i] != '{' {
			return nil, fmt.Errorf("path %q: expected '{'", rawPath)
		}
		i++
		rule := vaultPathRule{Path: normalizeVaultPath(rawPath)}
		for {
			skipWS()
			if i >= n {
				return nil, fmt.Errorf("path %q: unterminated block", rawPath)
			}
			if clean[i] == '}' {
				i++
				break
			}
			keyStart := i
			for i < n && ((clean[i] >= 'a' && clean[i] <= 'z') || (clean[i] >= 'A' && clean[i] <= 'Z') || (clean[i] >= '0' && clean[i] <= '9') || clean[i] == '_') {
				i++
			}
			key := clean[keyStart:i]
			if key == "" {
				return nil, fmt.Errorf("path %q: unexpected character %q in block", rawPath, clean[i])
			}
			skipWS()
			if i >= n || clean[i] != '=' {
				return nil, fmt.Errorf("path %q: expected '=' after %q", rawPath, key)
			}
			i++
			if !strings.EqualFold(key, "capabilities") {
				// Skip unknown simple assignments (e.g. allowed_parameters) without
				// trying to interpret them.
				for i < n && clean[i] != '\n' && clean[i] != '}' {
					i++
				}
				continue
			}
			caps, err := readBracketList()
			if err != nil {
				return nil, fmt.Errorf("path %q: capabilities: %w", rawPath, err)
			}
			rule.Capabilities = append(rule.Capabilities, caps...)
		}
		if rule.Path != "" && len(rule.Capabilities) > 0 {
			rules = append(rules, rule)
		}
	}
	return rules, nil
}

// normalizeVaultPath strips Vault's "+" (prefix) and "-" (exact-match)
// modifiers and surrounding whitespace, keeping the leading slash out so IDs
// and display names are stable ("secret/data/app/*").
func normalizeVaultPath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.TrimPrefix(p, "+")
	p = strings.TrimPrefix(p, "-")
	p = strings.TrimSpace(p)
	p = strings.TrimLeft(p, "/")
	if p == "" {
		return ""
	}
	return p
}

// vaultPathSensitivity marks KV secret paths as high sensitivity so they are
// treated as secret resources by path queries. Vault mount names are
// operator-defined, so only the conventional "secret/" mount is inferred; use
// "secret/" paths for KV secrets to get secret sensitivity.
func vaultPathSensitivity(path string) string {
	l := strings.ToLower(path)
	switch {
	case strings.HasPrefix(l, "secret/") || strings.HasPrefix(l, "kv/") || strings.Contains(l, "/secret") || strings.HasPrefix(l, "transit/") || strings.HasPrefix(l, "database/"):
		return "high"
	default:
		return ""
	}
}

// vaultCapabilitiesForEdge normalizes a grant's capabilities: explicit "deny"
// is removed (deny overrides allow and is not a grant), duplicates are dropped
// and the rest sorted.
func vaultGrantCapabilities(caps []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range caps {
		c = strings.ToLower(strings.TrimSpace(c))
		if c == "" || c == "deny" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// decodeVaultPolicies accepts HCL text, a JSON array of policies, a JSON object
// with "policies", or a single JSON {"name","policy"} object.
func decodeVaultPolicies(data []byte) ([]VaultPolicy, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("vault policy input is empty")
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		var doc struct {
			Name     string        `json:"name"`
			Policy   string        `json:"policy"`
			Policies []VaultPolicy `json:"policies"`
		}
		if err := json.Unmarshal(trimmed, &doc); err == nil {
			switch {
			case len(doc.Policies) > 0:
				return doc.Policies, nil
			case strings.TrimSpace(doc.Policy) != "":
				return []VaultPolicy{{Name: doc.Name, Policy: doc.Policy}}, nil
			case trimmed[0] == '[':
				var list []VaultPolicy
				if err := json.Unmarshal(trimmed, &list); err == nil && len(list) > 0 {
					return list, nil
				}
			}
		}
	}
	return []VaultPolicy{{Name: "default", Policy: string(data)}}, nil
}

// ImportVaultPolicy merges one or more Vault policies into the graph.
func ImportVaultPolicy(g *model.Graph, data []byte, source string) error {
	policies, err := decodeVaultPolicies(data)
	if err != nil {
		return fmt.Errorf("parse Vault policy: %w", err)
	}
	if len(policies) == 0 {
		return fmt.Errorf("vault policy input contains no policies")
	}
	addSource(g, source)
	for _, p := range policies {
		name := strings.TrimSpace(p.Name)
		if name == "" {
			name = "default"
		}
		rules, err := parseVaultPolicy(p.Policy)
		if err != nil {
			return fmt.Errorf("vault policy %q: %w", name, err)
		}
		roleID := "role:vault:" + Slug(name)
		policyID := "policy:vault:" + Slug(name)
		g.AddNode(model.Node{
			ID:       roleID,
			Type:     model.TypeRole,
			Name:     name,
			Provider: "vault",
			Account:  "vault",
			Source:   source,
			Attributes: map[string]any{
				"kind": "VaultPolicy",
			},
		})
		var allCaps []string
		for _, r := range rules {
			allCaps = append(allCaps, r.Capabilities...)
		}
		read, write, admin := vaultCapabilityFlags(allCaps)
		g.AddNode(model.Node{
			ID:       policyID,
			Type:     model.TypePolicy,
			Name:     name,
			Provider: "vault",
			Account:  "vault",
			Source:   source,
			Attributes: map[string]any{
				"actions": allCaps,
				"admin":   admin,
				"role":    roleID,
			},
		})
		g.AddEdge(model.Edge{
			From:     roleID,
			To:       policyID,
			Type:     "has_policy",
			Actions:  allCaps,
			Read:     read,
			Write:    write,
			Admin:    admin,
			Evidence: fmt.Sprintf("Vault policy %s defines %d path rule(s)", name, len(rules)),
			Source:   source,
		})
		for _, r := range rules {
			caps := vaultGrantCapabilities(r.Capabilities)
			if len(caps) == 0 {
				continue
			}
			read, write, admin := vaultCapabilityFlags(caps)
			resID := "resource:vault:" + Slug(r.Path)
			res := g.AddNode(model.Node{
				ID:          resID,
				Type:        model.TypeResource,
				Name:        "vault:" + r.Path,
				Provider:    "vault",
				Account:     "vault",
				Sensitivity: vaultPathSensitivity(r.Path),
				Source:      source,
				Attributes: map[string]any{
					"resource_type": "vault_path",
					"path":          r.Path,
					"wildcard":      strings.HasSuffix(r.Path, "*"),
				},
			})
			g.AddEdge(model.Edge{
				From:     policyID,
				To:       res.ID,
				Type:     "allows",
				Actions:  caps,
				Read:     read,
				Write:    write,
				Admin:    admin,
				Wildcard: strings.HasSuffix(r.Path, "*"),
				Evidence: fmt.Sprintf("Vault policy %s grants capabilities %v on path %s", name, caps, r.Path),
				Source:   source,
			})
		}
	}
	return nil
}
