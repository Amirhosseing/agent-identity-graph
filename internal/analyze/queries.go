package analyze

import (
	"fmt"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/grants"
	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// Query describes one built-in graph query.
type Query struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Severity    string   `json:"severity"`
	Remediation string   `json:"remediation"`
	Tags        []string `json:"tags,omitempty"`
}

var queryList = []Query{
	{
		ID:          "AIG-001",
		Title:       "Agent can reach an administrative role",
		Description: "An AI agent has a graph path to a role with an administrative policy (wildcard action or iam:*).",
		Severity:    "critical",
		Remediation: "Remove the administrative policy from the role, scope permissions to the resources the agent actually needs, and rotate any credential on the path.",
		Tags:        []string{"agent", "admin", "blast-radius"},
	},
	{
		ID:          "AIG-002",
		Title:       "Agent can reach a secret or sensitive resource",
		Description: "An AI agent has a graph path to a secret, database, key or high/critical-sensitivity resource.",
		Severity:    "high",
		Remediation: "Break the path by removing the credential grant, narrowing the policy to non-sensitive resources, or isolating the agent from the credential.",
		Tags:        []string{"agent", "secret-access", "data-exposure"},
	},
	{
		ID:          "AIG-003",
		Title:       "Internet-exposed agent or MCP server can reach a production resource",
		Description: "An internet-exposed agent or MCP server has a graph path to a production resource.",
		Severity:    "critical",
		Remediation: "Remove public exposure or require authenticated access, split production credentials from internet-facing components, and add human approval for production actions.",
		Tags:        []string{"internet-exposed", "production", "mcp"},
	},
	{
		ID:          "AIG-004",
		Title:       "MCP server has write access to a production resource",
		Description: "An MCP server has a graph path with a write or admin grant to a production resource.",
		Severity:    "high",
		Remediation: "Replace the write-capable credential with a read-only or environment-scoped credential; require approval for production writes.",
		Tags:        []string{"mcp", "write-access", "production"},
	},
	{
		ID:          "AIG-005",
		Title:       "CI workflow can assume an administrative role",
		Description: "A CI workflow has a path to an administrative role, usually through OIDC role assumption.",
		Severity:    "critical",
		Remediation: "Scope the workflow to a deployment role with least privilege, add environment protection and branch restrictions, and remove admin permissions from the assumed role.",
		Tags:        []string{"ci-cd", "admin", "oidc"},
	},
	{
		ID:          "AIG-006",
		Title:       "Publicly trusted principal can reach production",
		Description: "An unconstrained public trust principal can assume a role and reach a production resource.",
		Severity:    "critical",
		Remediation: "Remove the wildcard Principal, or add strict conditions on audience, subject, repository, environment and source account; never allow unconstrained public role assumption.",
		Tags:        []string{"public-trust", "production", "cross-account"},
	},
	{
		ID:          "AIG-007",
		Title:       "Role can assume a role in another account",
		Description: "A role has a trust path (can_assume) to a role in a different cloud account.",
		Severity:    "high",
		Remediation: "Replace broad role chaining with direct, tightly conditioned trust, require external IDs or source-account conditions, and remove unused cross-account paths.",
		Tags:        []string{"cross-account", "role-chaining", "trust"},
	},
	{
		ID:          "AIG-008",
		Title:       "Dormant administrative role",
		Description: "A role with administrative permissions has no usage events and should be reviewed or removed.",
		Severity:    "medium",
		Remediation: "Remove administrative permissions, delete the role, or make it break-glass-only with approval, expiry and alerting.",
		Tags:        []string{"dormant", "admin", "least-privilege"},
	},
	{
		ID:          "AIG-009",
		Title:       "Sensitive credential is never used",
		Description: "A credential marked sensitive has no observed usage events.",
		Severity:    "medium",
		Remediation: "Revoke or rotate the credential if it is obsolete; remove it from agents and MCP servers that do not need it.",
		Tags:        []string{"dormant", "credential", "least-privilege"},
	},
	{
		ID:          "AIG-010",
		Title:       "Credential can reach an administrative role",
		Description: "A credential maps to a role with administrative permissions.",
		Severity:    "high",
		Remediation: "Replace the credential with a scoped role, rotate it, and monitor its use for privilege escalation.",
		Tags:        []string{"credential", "admin", "blast-radius"},
	},
	{
		ID:          "AIG-011",
		Title:       "Granted permission is never used",
		Description: "When usage events exist, a credential grant or role policy grants actions on a resource that no usage event exercises. Actions are matched per principal, resource and action name; usage is attributed transitively (bounded hops) from consuming agents, workflows and credentials through maps_to/assumes/has_policy edges, optionally restricted to a --since/--until time window.",
		Severity:    "medium",
		Remediation: "Remove the unused actions from the credential grant or role policy, or scope wildcard/admin grants to the actions and resources observed in usage; then re-run analysis after a full usage window.",
		Tags:        []string{"usage", "least-privilege", "unused-grant"},
	},
}

// Queries returns metadata for every built-in query.
func Queries() []Query {
	out := make([]Query, len(queryList))
	copy(out, queryList)
	return out
}

func queryByID(id string) (Query, bool) {
	for _, q := range queryList {
		if q.ID == id {
			return q, true
		}
	}
	return Query{}, false
}

// runQuery executes query q. g is the usage-filtered graph (usage events
// outside the configured time window removed) and opts carries the normalized
// attribution options (hop bound and window bounds).
func runQuery(g *model.Graph, q Query, opts grants.Options) []Finding {
	switch q.ID {
	case "AIG-001":
		return queryAgentAdmin(g, q)
	case "AIG-002":
		return queryAgentSecret(g, q)
	case "AIG-003":
		return queryInternetToProd(g, q)
	case "AIG-004":
		return queryMCPWriteProd(g, q)
	case "AIG-005":
		return queryWorkflowAdmin(g, q)
	case "AIG-006":
		return queryPublicTrustToProd(g, q)
	case "AIG-007":
		return queryCrossAccount(g, q)
	case "AIG-008":
		return queryDormantAdmin(g, q)
	case "AIG-009":
		return queryUnusedCredential(g, q)
	case "AIG-010":
		return queryCredentialAdmin(g, q)
	case "AIG-011":
		return queryUnusedGrant(g, q, opts)
	default:
		return nil
	}
}

type findingOpts struct {
	severity      string
	summary       string
	explanation   string
	tags          []string
	unused        bool
	unusedActions []string
}

func makeFinding(g *model.Graph, q Query, steps []PathStep, opt findingOpts) Finding {
	sev := opt.severity
	if sev == "" {
		sev = q.Severity
	}
	rem := q.Remediation
	if rem == "" {
		rem = q.Description
	}
	f := newFinding(q.ID, sev, opt.summary, opt.explanation, rem, append(append([]string{}, q.Tags...), opt.tags...), steps, opt.unused)
	f.Title = q.Title
	f.UnusedActions = append([]string(nil), opt.unusedActions...)
	return f
}

func queryAgentAdmin(g *model.Graph, q Query) []Finding {
	var out []Finding
	goal := func(steps []PathStep) bool {
		last := lastNode(g, steps)
		return last != nil && last.Type == model.TypeRole && roleIsAdmin(g, last.ID)
	}
	for _, agent := range g.NodesOfType(model.TypeAgent) {
		for _, steps := range findPaths(g, agent.ID, 8, nil, goal, 100) {
			last := lastNode(g, steps)
			out = append(out, makeFinding(g, q, steps, findingOpts{
				severity:    "critical",
				summary:     fmt.Sprintf("Agent %q can reach administrative role %q", agent.Name, last.Name),
				explanation: fmt.Sprintf("The graph contains a %d-hop path from agent %q to role %q, which has an administrative policy (wildcard action or iam:*). Any agent, MCP server, workflow or credential on this path inherits administrative blast radius.", len(steps)-1, agent.Name, last.Name),
			}))
		}
	}
	return out
}

func queryAgentSecret(g *model.Graph, q Query) []Finding {
	var out []Finding
	goal := func(steps []PathStep) bool {
		last := lastNode(g, steps)
		return last != nil && last.Type == model.TypeResource && model.IsSensitiveResource(last)
	}
	for _, agent := range g.NodesOfType(model.TypeAgent) {
		for _, steps := range findPaths(g, agent.ID, 8, nil, goal, 150) {
			last := lastNode(g, steps)
			sev := "high"
			label := strings.TrimSpace(last.Sensitivity)
			if label == "" {
				label = "sensitive"
			}
			if isProdEnv(last.Environment) {
				if model.SensitivityRank(last.Sensitivity) >= model.SensitivityRank("critical") {
					sev = "critical"
				}
				label = "production " + label
			}
			out = append(out, makeFinding(g, q, steps, findingOpts{
				severity:    sev,
				summary:     fmt.Sprintf("Agent %q can reach %s resource %q", agent.Name, label, last.Name),
				explanation: fmt.Sprintf("The graph shows a %d-hop path from agent %q to resource %q (%s, environment %q, sensitivity %q). If the agent, an MCP server it uses, or the credential on this path is compromised, the resource can be reached.", len(steps)-1, agent.Name, last.Name, last.AttrString("resource_type"), last.Environment, last.Sensitivity),
				tags:        []string{"secret-access"},
			}))
		}
	}
	return out
}

func queryInternetToProd(g *model.Graph, q Query) []Finding {
	var out []Finding
	goal := func(steps []PathStep) bool {
		last := lastNode(g, steps)
		return last != nil && last.Type == model.TypeResource && isProdEnv(last.Environment)
	}
	var starts []*model.Node
	for _, n := range g.NodesOfType(model.TypeAgent) {
		if n.InternetExposed {
			starts = append(starts, n)
		}
	}
	for _, n := range g.NodesOfType(model.TypeMCPServer) {
		if n.InternetExposed {
			starts = append(starts, n)
		}
	}
	for _, start := range starts {
		for _, steps := range findPaths(g, start.ID, 8, nil, goal, 100) {
			last := lastNode(g, steps)
			out = append(out, makeFinding(g, q, steps, findingOpts{
				severity:    "critical",
				summary:     fmt.Sprintf("Internet-exposed %s %q can reach production resource %q", start.Type, start.Name, last.Name),
				explanation: fmt.Sprintf("%s %q is marked internet-exposed and has a %d-hop graph path to production resource %q (%s). Untrusted input reaching this component, or a compromised tool/credential on the path, can be converted into production impact.", start.Type, start.Name, len(steps)-1, last.Name, last.AttrString("resource_type")),
			}))
		}
	}
	return out
}

func queryMCPWriteProd(g *model.Graph, q Query) []Finding {
	var out []Finding
	goal := func(steps []PathStep) bool {
		last := lastNode(g, steps)
		return last != nil && last.Type == model.TypeResource && isProdEnv(last.Environment) && pathHasWrite(steps)
	}
	for _, mcp := range g.NodesOfType(model.TypeMCPServer) {
		for _, steps := range findPaths(g, mcp.ID, 8, nil, goal, 100) {
			last := lastNode(g, steps)
			out = append(out, makeFinding(g, q, steps, findingOpts{
				severity:    "high",
				summary:     fmt.Sprintf("MCP server %q has write-capable access to production resource %q", mcp.Name, last.Name),
				explanation: fmt.Sprintf("MCP server %q reaches production resource %q through a %d-hop path that includes a write or administrative grant. A malicious or prompt-injected tool call could modify or delete production data.", mcp.Name, last.Name, len(steps)-1),
			}))
		}
	}
	return out
}

func queryWorkflowAdmin(g *model.Graph, q Query) []Finding {
	var out []Finding
	goal := func(steps []PathStep) bool {
		last := lastNode(g, steps)
		return last != nil && last.Type == model.TypeRole && roleIsAdmin(g, last.ID)
	}
	for _, wf := range g.NodesOfType(model.TypeWorkflow) {
		for _, steps := range findPaths(g, wf.ID, 8, nil, goal, 100) {
			last := lastNode(g, steps)
			out = append(out, makeFinding(g, q, steps, findingOpts{
				severity:    "critical",
				summary:     fmt.Sprintf("CI workflow %q can assume administrative role %q", wf.Name, last.Name),
				explanation: fmt.Sprintf("Workflow %q has a %d-hop path to role %q with administrative permissions. A compromised dependency, workflow injection or untrusted pull request on this pipeline could obtain admin access.", wf.Name, len(steps)-1, last.Name),
			}))
		}
	}
	return out
}

func queryPublicTrustToProd(g *model.Graph, q Query) []Finding {
	var out []Finding
	goal := func(steps []PathStep) bool {
		last := lastNode(g, steps)
		return last != nil && last.Type == model.TypeResource && isProdEnv(last.Environment)
	}
	for _, id := range g.NodesOfType(model.TypeIdentity) {
		if !id.AttrBool("public") || id.AttrBool("constrained") {
			continue
		}
		for _, steps := range findPaths(g, id.ID, 8, nil, goal, 100) {
			last := lastNode(g, steps)
			out = append(out, makeFinding(g, q, steps, findingOpts{
				severity:    "critical",
				summary:     fmt.Sprintf("Publicly trusted principal reaches production resource %q via role %q", last.Name, taskRoleName(g, steps)),
				explanation: fmt.Sprintf("Unconstrained public principal %q can assume a role that reaches production resource %q (%d hops). Anyone on the internet who can satisfy the role's assume-role API call could obtain the same path.", id.Name, last.Name, len(steps)-1),
			}))
		}
	}
	return out
}

func taskRoleName(g *model.Graph, steps []PathStep) string {
	for _, s := range steps[1:] {
		if n := g.Node(s.NodeID); n != nil && n.Type == model.TypeRole {
			return n.Name
		}
	}
	return "unknown"
}

func queryCrossAccount(g *model.Graph, q Query) []Finding {
	var out []Finding
	allow := func(e model.Edge) bool { return e.Type == "can_assume" }
	for _, start := range g.NodesOfType(model.TypeRole) {
		startAcct := strings.TrimSpace(start.Account)
		if startAcct == "" {
			continue
		}
		goal := func(steps []PathStep) bool {
			if len(steps) < 2 {
				return false
			}
			last := lastNode(g, steps)
			if last == nil || last.Type != model.TypeRole || last.ID == start.ID {
				return false
			}
			acct := strings.TrimSpace(last.Account)
			return acct != "" && acct != startAcct
		}
		for _, steps := range findPaths(g, start.ID, 6, allow, goal, 50) {
			last := lastNode(g, steps)
			out = append(out, makeFinding(g, q, steps, findingOpts{
				severity:    "high",
				summary:     fmt.Sprintf("Role %q in account %s can assume role %q in account %s", start.Name, startAcct, last.Name, last.Account),
				explanation: fmt.Sprintf("The trust graph contains a %d-hop can_assume chain from role %q (account %s) to role %q (account %s). Cross-account role chaining expands blast radius and is a common path to privilege escalation when a role is compromised.", len(steps)-1, start.Name, startAcct, last.Name, last.Account),
			}))
		}
	}
	return out
}

func queryDormantAdmin(g *model.Graph, q Query) []Finding {
	var out []Finding
	for _, role := range g.NodesOfType(model.TypeRole) {
		if !roleIsAdmin(g, role.ID) || g.IsUsed(role.ID) {
			continue
		}
		steps := []PathStep{stepFor(g, role.ID)}
		out = append(out, makeFinding(g, q, steps, findingOpts{
			severity:    "medium",
			unused:      true,
			summary:     fmt.Sprintf("Administrative role %q has no observed usage", role.Name),
			explanation: fmt.Sprintf("Role %q has administrative permissions but no usage event names it as a principal. Unused privilege is unnecessary exposure and a high-value persistence target if an attacker obtains assume-role access.", role.Name),
			tags:        []string{"dormant"},
		}))
	}
	return out
}

func queryUnusedCredential(g *model.Graph, q Query) []Finding {
	var out []Finding
	for _, cred := range g.NodesOfType(model.TypeCredential) {
		sensitive := cred.AttrBool("sensitive") || model.SensitivityRank(cred.Sensitivity) >= model.SensitivityRank("high")
		if !sensitive || g.IsUsed(cred.ID) {
			continue
		}
		steps := []PathStep{stepFor(g, cred.ID)}
		out = append(out, makeFinding(g, q, steps, findingOpts{
			severity:    "medium",
			unused:      true,
			summary:     fmt.Sprintf("Sensitive credential %q has no observed usage", cred.Name),
			explanation: fmt.Sprintf("Credential %q is marked sensitive but no usage event names it as a principal. Dormant credentials should be revoked, rotated or removed from agents and MCP servers.", cred.Name),
			tags:        []string{"dormant", "credential"},
		}))
	}
	return out
}

func queryUnusedGrant(g *model.Graph, q Query, opts grants.Options) []Finding {
	// Without usage events there is no evidence about which grants are exercised.
	if len(g.Usage) == 0 {
		return nil
	}
	maxHops := opts.MaxHops
	if maxHops <= 0 {
		maxHops = grants.DefaultMaxHops
	}
	window := "in the exported usage window"
	if opts.HasWindow() {
		switch {
		case opts.Since != "" && opts.Until != "":
			window = fmt.Sprintf("in the usage window %s .. %s (inclusive)", opts.Since, opts.Until)
		case opts.Since != "":
			window = fmt.Sprintf("since %s (inclusive)", opts.Since)
		default:
			window = fmt.Sprintf("until %s (inclusive)", opts.Until)
		}
	}
	var out []Finding
	for _, e := range grants.GrantEdges(g) {
		src := g.Node(e.From)
		tgt := g.Node(e.To)
		if src == nil || tgt == nil {
			continue
		}
		principals := grants.PrincipalsWith(g, e.From, opts)
		_, unused := grants.EvaluateWith(g, e, principals, opts)
		if len(unused) == 0 {
			continue
		}
		sev := q.Severity
		var extraTags []string
		if grants.IsWildcardOrAdmin(e) {
			sev = "high"
			extraTags = append(extraTags, "wildcard")
		}
		if src.Type == model.TypeCredential {
			extraTags = append(extraTags, "credential")
		}
		steps := []PathStep{nodeStep(src, nil), nodeStep(tgt, &e)}
		owner := grantOwnerLabel(g, src)
		summary := fmt.Sprintf("%s has %d unused granted action%s on resource %q: %s", owner, len(unused), pluralS(len(unused)), tgt.Name, strings.Join(unused, ", "))
		explanation := fmt.Sprintf("No usage event for the principal(s) attributed to this grant exercised %s against resource %q (%s) %s. Granted actions are matched per attributed principal, resource and action name; usage is attributed transitively through maps_to, assumes, has_policy, has_credential, uses_identity, bound_to and uses edges up to %d hop(s), so agents and workflows that hold or use a credential/role count for its grants. Dormant grants widen blast radius without observed value and should be removed unless covered by a documented break-glass process.", strings.Join(unused, ", "), tgt.Name, tgt.ID, window, maxHops)
		f := makeFinding(g, q, steps, findingOpts{
			severity:      sev,
			unused:        true,
			unusedActions: unused,
			summary:       summary,
			explanation:   explanation,
			tags:          extraTags,
		})
		out = append(out, f)
	}
	return out
}

func grantOwnerLabel(g *model.Graph, src *model.Node) string {
	if src == nil {
		return "Grant"
	}
	switch src.Type {
	case model.TypePolicy:
		if roleID := grants.PolicyRole(g, src.ID); roleID != "" {
			if role := g.Node(roleID); role != nil {
				return fmt.Sprintf("Role %q policy %q", role.Name, src.Name)
			}
		}
		return fmt.Sprintf("Policy %q", src.Name)
	default:
		return fmt.Sprintf("%s %q", src.Type, src.Name)
	}
}

func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func queryCredentialAdmin(g *model.Graph, q Query) []Finding {
	var out []Finding
	goal := func(steps []PathStep) bool {
		last := lastNode(g, steps)
		return last != nil && last.Type == model.TypeRole && roleIsAdmin(g, last.ID)
	}
	for _, cred := range g.NodesOfType(model.TypeCredential) {
		for _, steps := range findPaths(g, cred.ID, 4, nil, goal, 50) {
			last := lastNode(g, steps)
			out = append(out, makeFinding(g, q, steps, findingOpts{
				severity:    "high",
				summary:     fmt.Sprintf("Credential %q can reach administrative role %q", cred.Name, last.Name),
				explanation: fmt.Sprintf("Credential %q has a graph path to administrative role %q. Possession of the credential is equivalent to administrative access along this path.", cred.Name, last.Name),
			}))
		}
	}
	return out
}
