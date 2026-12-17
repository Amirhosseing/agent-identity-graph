package importer

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// AWSExport is a read-only IAM inventory export. See docs/input-formats.md.
type AWSExport struct {
	AccountID string        `json:"account_id"`
	Roles     []AWSRole     `json:"roles"`
	Resources []AWSResource `json:"resources"`
}

type AWSRole struct {
	Name        string         `json:"name"`
	ARN         string         `json:"arn"`
	Account     string         `json:"account"`
	Environment string         `json:"environment"`
	Owner       string         `json:"owner"`
	TrustPolicy map[string]any `json:"trust_policy"`
	Policies    []AWSPolicy    `json:"policies"`
}

type AWSPolicy struct {
	Name     string         `json:"name"`
	Document map[string]any `json:"document"`
}

type AWSResource struct {
	Name         string `json:"name"`
	ARN          string `json:"arn"`
	Type         string `json:"type"`
	ResourceType string `json:"resource_type"`
	Environment  string `json:"environment"`
	Owner        string `json:"owner"`
	Account      string `json:"account"`
	Sensitivity  string `json:"sensitivity"`
}

func asStringAny(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func stringListAny(v any) []string {
	switch x := v.(type) {
	case string:
		if strings.TrimSpace(x) == "" {
			return nil
		}
		return []string{strings.TrimSpace(x)}
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s := strings.TrimSpace(asStringAny(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return append([]string(nil), x...)
	default:
		return nil
	}
}

func statementsFromDocument(doc map[string]any) []map[string]any {
	if doc == nil {
		return nil
	}
	raw, ok := doc["Statement"]
	if !ok {
		return nil
	}
	var out []map[string]any
	switch x := raw.(type) {
	case map[string]any:
		out = append(out, x)
	case []any:
		for _, item := range x {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

func conditionStrings(cond map[string]any) []string {
	if len(cond) == 0 {
		return nil
	}
	keys := make([]string, 0, len(cond))
	for k := range cond {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		operator := asStringAny(cond[k])
		// Conditions are usually {operator: {key: value}}. Render compactly.
		if m, ok := cond[k].(map[string]any); ok {
			subKeys := make([]string, 0, len(m))
			for sk := range m {
				subKeys = append(subKeys, sk)
			}
			sort.Strings(subKeys)
			for _, sk := range subKeys {
				vals := stringListAny(m[sk])
				if len(vals) == 0 {
					out = append(out, k+":"+sk)
				} else {
					out = append(out, k+":"+sk+"="+strings.Join(vals, "|"))
				}
			}
			continue
		}
		if m, ok := cond[k].(map[any]any); ok {
			_ = m
		}
		out = append(out, k+"="+operator)
	}
	return out
}

func expandPrincipalValues(v any) []string {
	switch x := v.(type) {
	case string:
		if strings.TrimSpace(x) == "" {
			return nil
		}
		return []string{strings.TrimSpace(x)}
	case []any:
		var out []string
		for _, item := range x {
			if s := strings.TrimSpace(asStringAny(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func principalKinds(principal any) (aws, service, federated []string, wildcard bool) {
	switch x := principal.(type) {
	case string:
		if strings.TrimSpace(x) == "*" {
			wildcard = true
		} else if strings.TrimSpace(x) != "" {
			aws = []string{strings.TrimSpace(x)}
		}
	case map[string]any:
		for k, v := range x {
			switch strings.ToLower(k) {
			case "aws":
				for _, p := range expandPrincipalValues(v) {
					if p == "*" {
						wildcard = true
					} else {
						aws = append(aws, p)
					}
				}
			case "service":
				service = append(service, expandPrincipalValues(v)...)
			case "federated":
				federated = append(federated, expandPrincipalValues(v)...)
			}
		}
	}
	return
}

func isAccountRoot(principal string) bool {
	if strings.HasPrefix(principal, "arn:aws:iam::") && strings.HasSuffix(principal, ":root") {
		return true
	}
	if len(principal) == 12 {
		allDigits := true
		for _, r := range principal {
			if r < '0' || r > '9' {
				allDigits = false
				break
			}
		}
		return allDigits
	}
	return false
}

func awsRoleID(name string) string {
	return "role:aws:" + Slug(name)
}

func accountFromARN(arn string) string {
	parts := strings.Split(arn, ":")
	if len(parts) >= 5 && parts[0] == "arn" {
		return parts[4]
	}
	return ""
}

// ImportAWS merges an AWS IAM export into the graph.
func ImportAWS(g *model.Graph, data []byte, source string) error {
	var ex AWSExport
	if err := decodeStrict(data, &ex); err != nil {
		return fmt.Errorf("parse AWS export: %w", err)
	}
	addSource(g, source)

	// Resources first so policies can resolve them.
	for _, r := range ex.Resources {
		if strings.TrimSpace(r.Name) == "" {
			return fmt.Errorf("resources entry missing name")
		}
		rt := r.ResourceType
		if rt == "" {
			rt = r.Type
		}
		acct := r.Account
		if acct == "" {
			acct = ex.AccountID
		}
		resID := "resource:aws:" + Slug(r.Name)
		g.AddNode(model.Node{
			ID:          resID,
			Type:        model.TypeResource,
			Name:        r.Name,
			Provider:    "aws",
			Environment: r.Environment,
			Owner:       r.Owner,
			Account:     acct,
			Sensitivity: r.Sensitivity,
			Source:      source,
			Attributes: map[string]any{
				"arn":           r.ARN,
				"resource_type": rt,
			},
		})
	}

	// Roles first, so trust policies can link role-to-role chains.
	for _, r := range ex.Roles {
		if strings.TrimSpace(r.Name) == "" {
			return fmt.Errorf("roles entry missing name")
		}
		acct := r.Account
		if acct == "" {
			acct = accountFromARN(r.ARN)
		}
		if acct == "" {
			acct = ex.AccountID
		}
		roleID := awsRoleID(r.Name)
		ensureRole(g, roleID, source)
		node := g.Node(roleID)
		node.Name = r.Name
		node.Provider = "aws"
		node.Environment = r.Environment
		node.Owner = r.Owner
		node.Account = acct
		if r.ARN != "" {
			if node.Attributes == nil {
				node.Attributes = map[string]any{}
			}
			node.Attributes["arn"] = r.ARN
		}
	}

	// Resolve helper indexes across all resources (including those from other importers).
	idx := newResourceIndex(g)
	roleByARN := map[string]*model.Node{}
	for _, role := range g.NodesOfType(model.TypeRole) {
		if arn := role.AttrString("arn"); arn != "" {
			roleByARN[strings.ToLower(arn)] = role
		}
	}
	roleByID := map[string]*model.Node{}
	for _, role := range g.NodesOfType(model.TypeRole) {
		roleByID[role.ID] = role
	}

	// Trust policies.
	for _, r := range ex.Roles {
		roleID := awsRoleID(r.Name)
		for _, st := range statementsFromDocument(r.TrustPolicy) {
			if strings.EqualFold(asStringAny(st["Effect"]), "Deny") {
				continue
			}
			conditions := conditionStrings(asMapAny(st["Condition"]))
			awsPrincipals, services, federated, wildcard := principalKinds(st["Principal"])
			if wildcard {
				if len(conditions) == 0 {
					pub := g.AddNode(model.Node{
						ID:              "identity:public-unconstrained",
						Type:            model.TypeIdentity,
						Name:            "Public (unconstrained)",
						Provider:        "aws",
						InternetExposed: true,
						Source:          source,
						Attributes:      map[string]any{"public": true, "constrained": false},
					})
					if pub != nil {
						g.AddEdge(model.Edge{
							From:     pub.ID,
							To:       roleID,
							Type:     "can_assume",
							Public:   true,
							Evidence: fmt.Sprintf("trust policy allows Principal \"*\" with no conditions on role %s", r.Name),
							Source:   source,
						})
					}
				} else {
					pub := g.AddNode(model.Node{
						ID:              "identity:aws-public-constrained",
						Type:            model.TypeIdentity,
						Name:            "Public (constrained)",
						Provider:        "aws",
						InternetExposed: true,
						Source:          source,
						Attributes:      map[string]any{"public": true, "constrained": true},
					})
					if pub != nil {
						g.AddEdge(model.Edge{
							From:       pub.ID,
							To:         roleID,
							Type:       "can_assume",
							Public:     false,
							Conditions: conditions,
							Evidence:   fmt.Sprintf("trust policy allows constrained Principal \"*\" on role %s", r.Name),
							Source:     source,
						})
					}
				}
			}
			for _, p := range awsPrincipals {
				switch {
				case isAccountRoot(p):
					acct := p
					if strings.HasPrefix(p, "arn:") {
						acct = accountFromARN(p)
					}
					id := "identity:aws:account:" + acct
					g.AddNode(model.Node{ID: id, Type: model.TypeIdentity, Name: "AWS account " + acct, Provider: "aws", Account: acct, Source: source, Attributes: map[string]any{"account_root": true}})
					g.AddEdge(model.Edge{From: id, To: roleID, Type: "can_assume", Conditions: conditions, Evidence: fmt.Sprintf("account %s is trusted by role %s", acct, r.Name), Source: source})
				default:
					trusted := roleByARN[strings.ToLower(p)]
					if trusted == nil {
						for _, cand := range g.NodesOfType(model.TypeRole) {
							if strings.EqualFold(cand.Name, baseFromARN(p)) && strings.HasPrefix(strings.ToLower(p), "arn:") && strings.Contains(strings.ToLower(p), ":role/") {
								if cand.AttrString("arn") == "" || strings.EqualFold(cand.AttrString("arn"), p) {
									trusted = cand
									break
								}
							}
						}
					}
					if trusted != nil {
						if trusted.ID == roleID {
							continue
						}
						roleByID[trusted.ID] = trusted
						g.AddEdge(model.Edge{
							From:       trusted.ID,
							To:         roleID,
							Type:       "can_assume",
							Conditions: conditions,
							Evidence:   fmt.Sprintf("role %s trusts principal %s", r.Name, p),
							Source:     source,
						})
						continue
					}
					id := "identity:aws:principal:" + Slug(p)
					g.AddNode(model.Node{ID: id, Type: model.TypeIdentity, Name: baseFromARN(p), Provider: "aws", Account: accountFromARN(p), Source: source, Attributes: map[string]any{"arn": p, "principal": true}})
					g.AddEdge(model.Edge{From: id, To: roleID, Type: "can_assume", Conditions: conditions, Evidence: fmt.Sprintf("trust policy principal %s can assume role %s", p, r.Name), Source: source})
				}
			}
			for _, svc := range services {
				id := "identity:aws:service:" + Slug(svc)
				g.AddNode(model.Node{ID: id, Type: model.TypeIdentity, Name: svc, Provider: "aws", Source: source, Attributes: map[string]any{"service": true}})
				g.AddEdge(model.Edge{From: id, To: roleID, Type: "can_assume", Conditions: conditions, Evidence: fmt.Sprintf("service %s is trusted by role %s", svc, r.Name), Source: source})
			}
			for _, fed := range federated {
				id := "identity:aws:federated:" + Slug(fed)
				g.AddNode(model.Node{ID: id, Type: model.TypeIdentity, Name: fed, Provider: "aws", Source: source, Attributes: map[string]any{"federated": true}})
				g.AddEdge(model.Edge{From: id, To: roleID, Type: "can_assume", Conditions: conditions, Evidence: fmt.Sprintf("federated principal %s is trusted by role %s", fed, r.Name), Source: source})
			}
		}
	}

	// Permission policies.
	for _, r := range ex.Roles {
		roleID := awsRoleID(r.Name)
		role := g.Node(roleID)
		for _, p := range r.Policies {
			if strings.TrimSpace(p.Name) == "" {
				return fmt.Errorf("role %s has a policy with no name", r.Name)
			}
			var actions, resourceRefs []string
			for _, st := range statementsFromDocument(p.Document) {
				if strings.EqualFold(asStringAny(st["Effect"]), "Deny") {
					continue
				}
				actions = append(actions, stringListAny(st["Action"])...)
				resourceRefs = append(resourceRefs, stringListAny(st["Resource"])...)
			}
			read, write, admin := model.ActionFlags(actions)
			policyID := "policy:aws:" + Slug(r.Name) + ":" + Slug(p.Name)
			wildcard := false
			var resolved []*model.Node
			for _, ref := range resourceRefs {
				if strings.TrimSpace(ref) == "*" {
					wildcard = true
					continue
				}
				res := idx.resolve(g, ref, source)
				if res != nil {
					resolved = append(resolved, res)
				}
			}
			g.AddNode(model.Node{
				ID:          policyID,
				Type:        model.TypePolicy,
				Name:        p.Name,
				Provider:    "aws",
				Account:     role.Account,
				Environment: role.Environment,
				Owner:       role.Owner,
				Source:      source,
				Attributes: map[string]any{
					"actions":            actions,
					"admin":              admin,
					"wildcard_resources": wildcard,
					"role":               roleID,
				},
			})
			g.AddEdge(model.Edge{
				From:     roleID,
				To:       policyID,
				Type:     "has_policy",
				Actions:  actions,
				Admin:    admin,
				Write:    write,
				Read:     read,
				Evidence: fmt.Sprintf("role %s has policy %s", r.Name, p.Name),
				Source:   source,
			})
			if admin {
				if role.Attributes == nil {
					role.Attributes = map[string]any{}
				}
				role.Attributes["admin"] = true
			}
			for _, res := range resolved {
				g.AddEdge(model.Edge{
					From:     policyID,
					To:       res.ID,
					Type:     "allows",
					Actions:  actions,
					Read:     read,
					Write:    write,
					Admin:    admin,
					Evidence: fmt.Sprintf("policy %s allows %v on %s", p.Name, actions, res.Name),
					Source:   source,
				})
			}
		}
	}
	return nil
}

func asMapAny(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}
