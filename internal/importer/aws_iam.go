package importer

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// AWSIAMExportSchema identifies live-collected AWS IAM exports produced by
// `aig collect aws` and consumed by `aig build --aws-iam`.
const AWSIAMExportSchema = "aws-iam-export/v1"

// AWSIAMExport is a read-only IAM inventory gathered from IAM API calls. It is
// additive to the hand-authored --aws export: roles carry inline and attached
// managed policies, and account-level OIDC providers are included.
type AWSIAMExport struct {
	Schema        string               `json:"schema"`
	AccountID     string               `json:"account_id"`
	Region        string               `json:"region"`
	Roles         []AWSIAMRole         `json:"roles"`
	OIDCProviders []AWSIAMOIDCProvider `json:"oidc_providers"`
}

// AWSIAMRole mirrors one IAM role with its trust policy and permission policies.
type AWSIAMRole struct {
	Name             string         `json:"name"`
	ARN              string         `json:"arn"`
	Account          string         `json:"account"`
	Path             string         `json:"path,omitempty"`
	RoleID           string         `json:"role_id,omitempty"`
	Description      string         `json:"description,omitempty"`
	Environment      string         `json:"environment,omitempty"`
	Owner            string         `json:"owner,omitempty"`
	TrustPolicy      map[string]any `json:"trust_policy,omitempty"`
	InlinePolicies   []AWSIAMPolicy `json:"inline_policies,omitempty"`
	AttachedPolicies []AWSIAMPolicy `json:"attached_policies,omitempty"`
}

// AWSIAMPolicy is an inline or attached managed permission policy.
type AWSIAMPolicy struct {
	Name     string         `json:"name"`
	ARN      string         `json:"arn,omitempty"`
	Document map[string]any `json:"document"`
}

// AWSIAMOIDCProvider is an account-level IAM OIDC identity provider.
type AWSIAMOIDCProvider struct {
	ARN            string   `json:"arn"`
	URL            string   `json:"url"`
	ClientIDList   []string `json:"client_id_list,omitempty"`
	ThumbprintList []string `json:"thumbprint_list,omitempty"`
	Account        string   `json:"account,omitempty"`
}

func awsOIDCID(url string) string {
	return "identity:aws:oidc:" + Slug(url)
}

// oidcURLFromARN extracts the provider URL from an IAM OIDC provider ARN such
// as arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com.
func oidcURLFromARN(arn string) string {
	if i := strings.Index(arn, ":oidc-provider/"); i >= 0 {
		return arn[i+len(":oidc-provider/"):]
	}
	return ""
}

func awsIAMPolicyID(roleName, policyName string) string {
	return "policy:aws:" + Slug(roleName) + ":" + Slug(policyName)
}

// ImportAWSIAM merges an aws-iam-export/v1 document (from `aig collect aws`)
// into the graph. Mapping:
//   - account: Identity identity:aws:account:<account_id> (attributes.account_root)
//   - each OIDC provider: Identity identity:aws:oidc:<slug(url)> with attributes
//     oidc_provider, arn, url, client_ids
//   - each role: Role role:aws:<slug(name)> with arn/account/path attributes
//   - trust policy: same semantics as --aws (public/account/role/service/federated
//     can_assume edges); a Federated principal matching an OIDC provider URL
//     resolves to that provider's Identity node
//   - inline and attached policies: Policy policy:aws:<role>:<policy> nodes with
//     has_policy (role -> policy) and allows (policy -> resource) edges; "*"
//     resources are expanded by Graph.Finalize across AWS resources in the graph
//
// Resources referenced by policy documents resolve against resources already
// present in the graph (for example from --aws); unresolved references become
// placeholder Resource nodes, exactly like the --aws importer.
func ImportAWSIAM(g *model.Graph, data []byte, source string) error {
	var ex AWSIAMExport
	if err := decodeStrict(data, &ex); err != nil {
		return fmt.Errorf("parse AWS IAM export: %w", err)
	}
	if ex.Schema != AWSIAMExportSchema {
		return fmt.Errorf("unsupported AWS IAM export schema %q (want %q)", ex.Schema, AWSIAMExportSchema)
	}
	addSource(g, source)

	accountID := strings.TrimSpace(ex.AccountID)
	if accountID == "" {
		for _, r := range ex.Roles {
			if acct := accountFromARN(r.ARN); acct != "" {
				accountID = acct
				break
			}
		}
	}
	if accountID != "" {
		g.AddNode(model.Node{
			ID:       "identity:aws:account:" + accountID,
			Type:     model.TypeIdentity,
			Name:     "AWS account " + accountID,
			Provider: "aws",
			Account:  accountID,
			Source:   source,
			Attributes: map[string]any{
				"account_root": true,
				"kind":         "AWSAccount",
			},
		})
	}

	// OIDC providers first so trust policies can resolve Federated principals.
	oidcByURL := map[string]*model.Node{}
	for _, p := range ex.OIDCProviders {
		urlStr := strings.TrimSpace(p.URL)
		if urlStr == "" {
			urlStr = oidcURLFromARN(p.ARN)
		}
		if urlStr == "" {
			continue
		}
		acct := strings.TrimSpace(p.Account)
		if acct == "" {
			acct = accountFromARN(p.ARN)
		}
		if acct == "" {
			acct = accountID
		}
		clients := append([]string(nil), p.ClientIDList...)
		sort.Strings(clients)
		n := g.AddNode(model.Node{
			ID:       awsOIDCID(urlStr),
			Type:     model.TypeIdentity,
			Name:     urlStr,
			Provider: "aws",
			Account:  acct,
			Source:   source,
			Attributes: map[string]any{
				"kind":          "OIDCProvider",
				"oidc_provider": true,
				"arn":           p.ARN,
				"url":           urlStr,
				"client_ids":    clients,
			},
		})
		if n != nil {
			oidcByURL[strings.ToLower(strings.TrimSpace(urlStr))] = n
		}
	}

	// Roles before trust policies so role-to-role trust resolves.
	for _, r := range ex.Roles {
		if strings.TrimSpace(r.Name) == "" {
			return fmt.Errorf("roles entry missing name")
		}
		acct := strings.TrimSpace(r.Account)
		if acct == "" {
			acct = accountFromARN(r.ARN)
		}
		if acct == "" {
			acct = accountID
		}
		roleID := awsRoleID(r.Name)
		ensureRole(g, roleID, source)
		node := g.Node(roleID)
		node.Name = r.Name
		node.Provider = "aws"
		node.Account = acct
		if r.Environment != "" {
			node.Environment = r.Environment
		}
		if r.Owner != "" {
			node.Owner = r.Owner
		}
		attrs := map[string]any{}
		if r.ARN != "" {
			attrs["arn"] = r.ARN
		}
		if r.Path != "" {
			attrs["path"] = r.Path
		}
		if r.Description != "" {
			attrs["description"] = r.Description
		}
		if len(attrs) > 0 {
			if node.Attributes == nil {
				node.Attributes = map[string]any{}
			}
			for k, v := range attrs {
				node.Attributes[k] = v
			}
		}
	}

	idx := newResourceIndex(g)
	roleByARN := map[string]*model.Node{}
	for _, role := range g.NodesOfType(model.TypeRole) {
		if arn := role.AttrString("arn"); arn != "" {
			roleByARN[strings.ToLower(arn)] = role
		}
	}

	// Trust policies: same semantics as the --aws importer, plus OIDC lookup.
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
							From: pub.ID, To: roleID, Type: "can_assume", Public: true,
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
							From: pub.ID, To: roleID, Type: "can_assume", Conditions: conditions,
							Evidence: fmt.Sprintf("trust policy allows constrained Principal \"*\" on role %s", r.Name),
							Source:   source,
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
						g.AddEdge(model.Edge{
							From: trusted.ID, To: roleID, Type: "can_assume", Conditions: conditions,
							Evidence: fmt.Sprintf("role %s trusts principal %s", r.Name, p),
							Source:   source,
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
				key := strings.ToLower(strings.TrimSpace(fed))
				if prov := oidcByURL[key]; prov != nil {
					g.AddEdge(model.Edge{
						From: prov.ID, To: roleID, Type: "can_assume", Conditions: conditions,
						Evidence: fmt.Sprintf("OIDC provider %s is trusted by role %s", prov.Name, r.Name),
						Source:   source,
					})
					continue
				}
				id := "identity:aws:federated:" + Slug(fed)
				g.AddNode(model.Node{ID: id, Type: model.TypeIdentity, Name: fed, Provider: "aws", Source: source, Attributes: map[string]any{"federated": true}})
				g.AddEdge(model.Edge{From: id, To: roleID, Type: "can_assume", Conditions: conditions, Evidence: fmt.Sprintf("federated principal %s is trusted by role %s", fed, r.Name), Source: source})
			}
		}
	}

	// Permission policies: inline first, then attached managed policies.
	for _, r := range ex.Roles {
		roleID := awsRoleID(r.Name)
		role := g.Node(roleID)
		policies := make([]AWSIAMPolicy, 0, len(r.InlinePolicies)+len(r.AttachedPolicies))
		policies = append(policies, r.InlinePolicies...)
		policies = append(policies, r.AttachedPolicies...)
		seen := map[string]bool{}
		for _, p := range policies {
			if strings.TrimSpace(p.Name) == "" {
				return fmt.Errorf("role %s has a policy with no name", r.Name)
			}
			policyID := awsIAMPolicyID(r.Name, p.Name)
			if seen[policyID] {
				continue
			}
			seen[policyID] = true
			var actions, resourceRefs []string
			for _, st := range statementsFromDocument(p.Document) {
				if strings.EqualFold(asStringAny(st["Effect"]), "Deny") {
					continue
				}
				actions = append(actions, stringListAny(st["Action"])...)
				resourceRefs = append(resourceRefs, stringListAny(st["Resource"])...)
			}
			actions = dedupeStrings(actions)
			read, write, admin := model.ActionFlags(actions)
			wildcard := false
			var resolved []*model.Node
			seenRes := map[string]bool{}
			for _, ref := range resourceRefs {
				if strings.TrimSpace(ref) == "*" {
					wildcard = true
					continue
				}
				res := idx.resolve(g, ref, source)
				if res != nil && !seenRes[res.ID] {
					seenRes[res.ID] = true
					resolved = append(resolved, res)
				}
			}
			sort.Slice(resolved, func(i, j int) bool { return resolved[i].ID < resolved[j].ID })
			attrs := map[string]any{
				"actions":            actions,
				"admin":              admin,
				"wildcard_resources": wildcard,
				"role":               roleID,
			}
			if p.ARN != "" {
				attrs["arn"] = p.ARN
				attrs["managed"] = true
			} else {
				attrs["inline"] = true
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
				Attributes:  attrs,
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

func dedupeStrings(in []string) []string {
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
	return out
}
