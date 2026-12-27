// Package leastpriv derives deterministic least-privilege proposals from a
// snapshot graph and its exported usage events, and renders them as JSON or
// reviewable Terraform HCL.
package leastpriv

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/grants"
	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

const (
	Schema = "agent-identity-graph.least-privilege/v1"

	// Proposal types.
	TypeScopeAdminPolicy    = "scope_admin_policy"
	TypeRemoveUnusedActions = "remove_unused_actions"
	TypeRemoveUnusedGrant   = "remove_unused_grant"
)

// SnapshotInfo records non-path snapshot metadata for reproducible output.
type SnapshotInfo struct {
	GeneratedAt string   `json:"generated_at,omitempty"`
	Sources     []string `json:"sources,omitempty"`
}

// Proposal is one deterministic, reviewable least-privilege change.
type Proposal struct {
	ID              string   `json:"id"`
	Type            string   `json:"type"`
	Severity        string   `json:"severity"`
	Rationale       string   `json:"rationale"`
	Source          string   `json:"source"`
	SourceType      string   `json:"source_type"`
	SourceName      string   `json:"source_name"`
	Target          string   `json:"target"`
	TargetName      string   `json:"target_name"`
	Provider        string   `json:"provider,omitempty"`
	OwnerRole       string   `json:"owner_role,omitempty"`
	CurrentActions  []string `json:"current_actions"`
	KeepActions     []string `json:"keep_actions"`
	RemoveActions   []string `json:"remove_actions"`
	ObservedActions []string `json:"observed_actions,omitempty"`
	WildcardGrant   bool     `json:"wildcard_grant,omitempty"`
}

// Summary counts proposals by type and severity.
type Summary struct {
	Total      int            `json:"total"`
	ByType     map[string]int `json:"by_type"`
	BySeverity map[string]int `json:"by_severity"`
}

// Plan is the JSON document emitted by `aig least-privilege --out json`.
type Plan struct {
	Schema      string       `json:"schema"`
	Tool        string       `json:"tool"`
	Version     string       `json:"version"`
	Snapshot    SnapshotInfo `json:"snapshot"`
	Attribution *Attribution `json:"attribution,omitempty"`
	Nodes       int          `json:"nodes"`
	Edges       int          `json:"edges"`
	UsageEvents int          `json:"usage_events"`
	Summary     Summary      `json:"summary"`
	Proposals   []Proposal   `json:"proposals"`
}

// Attribution records the usage-attribution options a plan was built with. It
// is emitted only when non-default options (a time window or a non-default hop
// bound) were requested, keeping default output unchanged.
type Attribution struct {
	Since   string `json:"since,omitempty"`
	Until   string `json:"until,omitempty"`
	MaxHops int    `json:"max_hops"`
}

// Build derives least-privilege proposals from g with default attribution
// options (transitive attribution up to grants.DefaultMaxHops hops, no window).
func Build(g *model.Graph, version string) Plan {
	plan, _ := BuildWithOptions(g, version, grants.Options{})
	return plan
}

// BuildWithOptions derives least-privilege proposals from g using transitive
// usage attribution and optional time-window filtering. Usage events outside
// the window are excluded from the plan and from its usage_events count.
func BuildWithOptions(g *model.Graph, version string, opts grants.Options) (Plan, error) {
	norm, err := opts.Normalize()
	if err != nil {
		return Plan{}, err
	}
	scoped := grants.FilterUsage(g, norm)
	sum := scoped.Summarize()
	sources := append([]string(nil), g.Sources...)
	sort.Strings(sources)
	plan := Plan{
		Schema:      Schema,
		Tool:        "aig",
		Version:     version,
		Snapshot:    SnapshotInfo{GeneratedAt: g.GeneratedAt, Sources: sources},
		Nodes:       sum.Nodes,
		Edges:       sum.Edges,
		UsageEvents: sum.UsageEvents,
		Summary: Summary{
			ByType:     map[string]int{},
			BySeverity: map[string]int{},
		},
		Proposals: []Proposal{},
	}
	if norm.HasWindow() || norm.MaxHops != grants.DefaultMaxHops {
		plan.Attribution = &Attribution{Since: norm.Since, Until: norm.Until, MaxHops: norm.MaxHops}
	}
	if len(scoped.Usage) == 0 {
		// Without in-window usage events no grant can be shown to be exercised or unused.
		return plan, nil
	}
	for _, e := range grants.GrantEdges(scoped) {
		src := scoped.Node(e.From)
		tgt := scoped.Node(e.To)
		if src == nil || tgt == nil {
			continue
		}
		principals := grants.PrincipalsWith(scoped, e.From, norm)
		used, unused := grants.EvaluateWith(scoped, e, principals, norm)
		observed := grants.MatchingObservedActions(e, grants.ObservedActionsWith(scoped, principals, e.To, norm))
		wildcard := grants.IsWildcardOrAdmin(e)
		// An exercised wildcard grant is still over-broad: emit a scoping
		// proposal that replaces it with the actions observed in usage.
		if len(unused) == 0 && !(wildcard && len(observed) > 0) {
			continue
		}
		p := Proposal{
			Source:         src.ID,
			SourceType:     src.Type,
			SourceName:     src.Name,
			Target:         tgt.ID,
			TargetName:     tgt.Name,
			Provider:       firstNonEmpty(tgt.Provider, src.Provider),
			CurrentActions: sortedCopy(e.Actions),
			KeepActions:    []string{},
			RemoveActions:  sortedCopy(unused),
			WildcardGrant:  wildcard,
		}
		if src.Type == model.TypePolicy {
			p.OwnerRole = grants.PolicyRole(g, src.ID)
		}
		switch {
		case wildcard && len(observed) > 0:
			p.Type = TypeScopeAdminPolicy
			p.Severity = "high"
			p.KeepActions = sortedCopy(observed)
			p.ObservedActions = sortedCopy(observed)
			p.RemoveActions = scopeRemoveActions(e, unused)
		case wildcard:
			p.Type = TypeRemoveUnusedGrant
			p.Severity = "high"
		case len(used) > 0:
			p.Type = TypeRemoveUnusedActions
			p.Severity = "medium"
			p.KeepActions = sortedCopy(used)
		default:
			p.Type = TypeRemoveUnusedGrant
			p.Severity = "medium"
		}
		p.Rationale = rationale(scoped, p)
		p.ID = proposalID(p)
		plan.Proposals = append(plan.Proposals, p)
	}
	sort.SliceStable(plan.Proposals, func(i, j int) bool {
		a, b := plan.Proposals[i], plan.Proposals[j]
		if ra, rb := model.SensitivityRank(a.Severity), model.SensitivityRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		return a.ID < b.ID
	})
	for _, p := range plan.Proposals {
		plan.Summary.ByType[p.Type]++
		plan.Summary.BySeverity[p.Severity]++
	}
	plan.Summary.Total = len(plan.Proposals)
	return plan, nil
}

// scopeRemoveActions lists the wildcard actions being replaced, plus any
// explicit actions that were unused on the same edge.
func scopeRemoveActions(e model.Edge, unused []string) []string {
	set := map[string]bool{}
	for _, a := range unused {
		set[a] = true
	}
	found := false
	for _, a := range e.Actions {
		if grants.IsWildcardAction(a) {
			set[a] = true
			found = true
		}
	}
	if !found && e.Admin {
		set["*"] = true
	}
	out := make([]string, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func sourceLabel(g *model.Graph, p Proposal) string {
	switch p.SourceType {
	case model.TypePolicy:
		if p.OwnerRole != "" {
			if role := g.Node(p.OwnerRole); role != nil {
				return fmt.Sprintf("Role %q policy %q", role.Name, p.SourceName)
			}
		}
		return fmt.Sprintf("Policy %q", p.SourceName)
	default:
		return fmt.Sprintf("%s %q", p.SourceType, p.SourceName)
	}
}

func rationale(g *model.Graph, p Proposal) string {
	label := sourceLabel(g, p)
	switch p.Type {
	case TypeScopeAdminPolicy:
		return fmt.Sprintf("%s grants wildcard/administrative access to resource %q; usage shows only %s on this resource. Replace the wildcard grant with the observed action(s) on this resource and remove the rest.", label, p.TargetName, quoteList(p.KeepActions))
	case TypeRemoveUnusedActions:
		return fmt.Sprintf("%s grants %s on resource %q, but no usage event exercises %s against this resource in the exported window. Keep the observed action(s) %s and remove the unused ones.", label, quoteList(p.CurrentActions), p.TargetName, quoteList(p.RemoveActions), quoteList(p.KeepActions))
	default:
		if p.WildcardGrant {
			return fmt.Sprintf("%s holds an administrative/wildcard grant on resource %q that no usage event exercises in the exported window. Remove this grant (or delete the policy if all grants are unused).", label, p.TargetName)
		}
		return fmt.Sprintf("%s grants %s on resource %q, but no usage event exercises any of them against this resource in the exported window. Remove this unused grant.", label, quoteList(p.RemoveActions), p.TargetName)
	}
}

func quoteList(in []string) string {
	parts := make([]string, len(in))
	for i, s := range in {
		parts[i] = fmt.Sprintf("%q", s)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func proposalID(p Proposal) string {
	b := strings.Builder{}
	for _, part := range []string{
		p.Type, p.Source, p.Target,
		strings.Join(p.KeepActions, "\x1f"),
		strings.Join(p.RemoveActions, "\x1f"),
	} {
		b.WriteString(part)
		b.WriteString("|")
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "LP-" + hex.EncodeToString(sum[:4])
}

// RenderJSON renders the plan as deterministic JSON.
func RenderJSON(plan Plan) (string, error) {
	b, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

// RenderTerraform renders reviewable Terraform HCL: commented proposals for
// every change, replacement aws_iam_policy resources for affected AWS policies,
// and manual-review comments for credential/non-AWS proposals.
func RenderTerraform(g *model.Graph, plan Plan) string {
	var b strings.Builder
	b.WriteString("# Agent Identity Graph least-privilege proposals\n")
	fmt.Fprintf(&b, "# schema: %s\n", Schema)
	fmt.Fprintf(&b, "# generated offline by aig %s (no cloud calls, no state changes)\n", commentSafe(plan.Version))
	fmt.Fprintf(&b, "# snapshot: generated_at=%s nodes=%d edges=%d usage_events=%d\n", dashIfEmpty(plan.Snapshot.GeneratedAt), plan.Nodes, plan.Edges, plan.UsageEvents)
	if a := plan.Attribution; a != nil {
		since, until := a.Since, a.Until
		if since == "" {
			since = "-"
		}
		if until == "" {
			until = "-"
		}
		fmt.Fprintf(&b, "# attribution: since=%s until=%s max_hops=%d\n", commentSafe(since), commentSafe(until), a.MaxHops)
	}
	fmt.Fprintf(&b, "# summary: %d proposal(s)", plan.Summary.Total)
	typeKeys := sortedMapKeys(plan.Summary.ByType)
	for _, k := range typeKeys {
		fmt.Fprintf(&b, " %s=%d", k, plan.Summary.ByType[k])
	}
	b.WriteString("\n#\n")
	b.WriteString("# REVIEW BEFORE APPLYING. Proposals are derived from the snapshot graph and\n")
	b.WriteString("# exported usage events; validate them against the owning accounts, roles and\n")
	b.WriteString("# policies before changing production IAM.\n\n")

	// Proposal detail comments.
	b.WriteString("# ===========================================================================\n")
	b.WriteString("# Proposal details\n")
	b.WriteString("# ===========================================================================\n\n")
	for _, p := range plan.Proposals {
		writeProposalComments(&b, g, p)
	}

	// AWS IAM policy replacement resources.
	awsPolicies := affectedAWSPolicies(g, plan.Proposals)
	if len(awsPolicies) > 0 {
		b.WriteString("# ===========================================================================\n")
		b.WriteString("# AWS IAM policy replacements (generated from all remaining grants on each policy)\n")
		b.WriteString("# ===========================================================================\n\n")
		usedLabels := map[string]bool{}
		for _, policyID := range awsPolicies {
			writeAWSPolicy(&b, g, plan, policyID, usedLabels)
		}
	}

	// Non-AWS / credential proposals are documented manually.
	var manual []Proposal
	for _, p := range plan.Proposals {
		if !isAWSPolicySource(g, p.Source) {
			manual = append(manual, p)
		}
	}
	if len(manual) > 0 {
		b.WriteString("# ===========================================================================\n")
		b.WriteString("# Manual review proposals (credential grants and non-AWS policies are not\n")
		b.WriteString("# rendered as Terraform resources automatically; apply with your IaC modules)\n")
		b.WriteString("# ===========================================================================\n\n")
		for _, p := range manual {
			fmt.Fprintf(&b, "# [%s] %s %s: %s --[%s]--> %s\n", strings.ToUpper(p.Severity), p.ID, p.Type, commentSafe(p.Source), "grant", commentSafe(p.Target))
			fmt.Fprintf(&b, "#   current_actions = %s; keep_actions = %s; remove_actions = %s\n\n",
				jsonListComment(p.CurrentActions), jsonListComment(p.KeepActions), jsonListComment(p.RemoveActions))
		}
	}
	return b.String()
}

func writeProposalComments(b *strings.Builder, g *model.Graph, p Proposal) {
	fmt.Fprintf(b, "# [%s] %s  %s\n", strings.ToUpper(p.Severity), p.ID, p.Type)
	fmt.Fprintf(b, "#   source: %s (%s %q)\n", commentSafe(p.Source), commentSafe(p.SourceType), commentSafe(p.SourceName))
	if p.OwnerRole != "" {
		owner := p.OwnerRole
		if role := g.Node(p.OwnerRole); role != nil {
			owner = fmt.Sprintf("%s %q", role.ID, role.Name)
		}
		fmt.Fprintf(b, "#   owner role: %s\n", commentSafe(owner))
	}
	fmt.Fprintf(b, "#   target: %s (%s %q)\n", commentSafe(p.Target), "Resource", commentSafe(p.TargetName))
	fmt.Fprintf(b, "#   current actions: %s\n", jsonListComment(p.CurrentActions))
	fmt.Fprintf(b, "#   keep actions:    %s\n", jsonListComment(p.KeepActions))
	fmt.Fprintf(b, "#   remove actions:  %s\n", jsonListComment(p.RemoveActions))
	fmt.Fprintf(b, "#   rationale: %s\n\n", commentSafe(p.Rationale))
}

func affectedAWSPolicies(g *model.Graph, proposals []Proposal) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range proposals {
		if !isAWSPolicySource(g, p.Source) || seen[p.Source] {
			continue
		}
		seen[p.Source] = true
		out = append(out, p.Source)
	}
	sort.Strings(out)
	return out
}

func isAWSPolicySource(g *model.Graph, sourceID string) bool {
	n := g.Node(sourceID)
	if n == nil || n.Type != model.TypePolicy {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(n.Provider), "aws")
}

func writeAWSPolicy(b *strings.Builder, g *model.Graph, plan Plan, policyID string, usedLabels map[string]bool) {
	policy := g.Node(policyID)
	if policy == nil {
		return
	}
	props := map[string]Proposal{}
	propIDs := []string{}
	for _, p := range plan.Proposals {
		if p.Source == policyID && p.SourceType == model.TypePolicy {
			props[p.Target] = p
			propIDs = append(propIDs, p.ID)
		}
	}
	type statement struct {
		sid      string
		actions  []string
		resource string
	}
	var statements []statement
	var removed []string
	usedSIDs := map[string]bool{}
	index := 0
	for _, e := range g.OutEdges(policyID, grants.EdgeAllows) {
		if len(e.Actions) == 0 {
			continue
		}
		tgt := g.Node(e.To)
		if tgt == nil {
			continue
		}
		index++
		actions := sortedCopy(e.Actions)
		if p, ok := props[e.To]; ok {
			if len(p.KeepActions) == 0 {
				removed = append(removed, fmt.Sprintf("%s (%s)", tgt.Name, p.ID))
				continue
			}
			actions = sortedCopy(p.KeepActions)
		}
		statements = append(statements, statement{
			sid:      uniqueSID(tgt.Name, index, usedSIDs),
			actions:  actions,
			resource: resourcePattern(tgt),
		})
	}
	b.WriteString("# ---------------------------------------------------------------------------\n")
	fmt.Fprintf(b, "# Policy %q (%s)\n", commentSafe(policy.Name), commentSafe(policy.ID))
	if len(propIDs) > 0 {
		fmt.Fprintf(b, "# Proposals: %s\n", commentSafe(strings.Join(propIDs, ", ")))
	}
	if roleID := grants.PolicyRole(g, policyID); roleID != "" {
		if role := g.Node(roleID); role != nil {
			fmt.Fprintf(b, "# Attached role: %q (%s)\n", commentSafe(role.Name), commentSafe(role.ID))
		}
	}
	if len(removed) > 0 {
		fmt.Fprintf(b, "# Removed grants: %s\n", commentSafe(strings.Join(removed, ", ")))
	}
	if len(statements) == 0 {
		b.WriteString("# All grants on this policy are removed by the proposals; no replacement\n")
		b.WriteString("# aws_iam_policy is rendered. Detach and delete the existing policy.\n\n")
		return
	}
	label := uniqueLabel(policy.Name, policy.ID, usedLabels)
	b.WriteString("# ---------------------------------------------------------------------------\n")
	fmt.Fprintf(b, "resource \"aws_iam_policy\" %q {\n", label)
	fmt.Fprintf(b, "  name = %s\n\n", hclQuote(policy.Name+"-aig-least-privilege"))
	b.WriteString("  policy = jsonencode({\n")
	b.WriteString("    Version = \"2012-10-17\"\n")
	b.WriteString("    Statement = [\n")
	for _, st := range statements {
		b.WriteString("      {\n")
		fmt.Fprintf(b, "        Sid      = %s\n", hclQuote(st.sid))
		b.WriteString("        Effect   = \"Allow\"\n")
		fmt.Fprintf(b, "        Action   = %s\n", hclList(st.actions))
		fmt.Fprintf(b, "        Resource = [%s]\n", hclQuote(st.resource))
		b.WriteString("      },\n")
	}
	b.WriteString("    ]\n")
	b.WriteString("  })\n")
	b.WriteString("}\n\n")
}

func resourcePattern(target *model.Node) string {
	if arn := target.AttrString("arn"); arn != "" {
		return arn
	}
	if target.AttrBool("wildcard") {
		return "*"
	}
	return target.ID
}

func uniqueSID(name string, index int, used map[string]bool) string {
	var b strings.Builder
	b.WriteString("Allow")
	wordStart := true
	for _, r := range name {
		isLetter := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		isDigit := r >= '0' && r <= '9'
		if isLetter {
			if wordStart && r >= 'a' && r <= 'z' {
				r = r - 'a' + 'A'
			} else if !wordStart && r >= 'A' && r <= 'Z' {
				r = r - 'A' + 'a'
			}
			b.WriteRune(r)
			wordStart = false
			continue
		}
		if isDigit {
			b.WriteRune(r)
			wordStart = false
			continue
		}
		wordStart = true
	}
	base := b.String()
	if base == "Allow" {
		base = fmt.Sprintf("AllowResource%d", index)
	}
	if len(base) > 120 {
		base = base[:120]
	}
	sid := base
	for n := 2; used[strings.ToLower(sid)]; n++ {
		sid = fmt.Sprintf("%s%d", base, n)
		if len(sid) > 128 {
			sid = sid[:128]
		}
	}
	used[strings.ToLower(sid)] = true
	return sid
}

func uniqueLabel(name, sourceID string, used map[string]bool) string {
	var b strings.Builder
	prevUnderscore := false
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevUnderscore = false
		} else if !prevUnderscore && b.Len() > 0 {
			b.WriteByte('_')
			prevUnderscore = true
		}
	}
	label := strings.Trim(b.String(), "_")
	if label == "" {
		label = "policy"
	}
	if label[0] >= '0' && label[0] <= '9' {
		label = "p_" + label
	}
	if used[label] {
		sum := sha256.Sum256([]byte(sourceID))
		label = label + "_" + hex.EncodeToString(sum[:3])
	}
	used[label] = true
	return label
}

func hclQuote(s string) string {
	r := strings.NewReplacer(
		"\\", "\\\\",
		"\"", "\\\"",
		"\n", "\\n",
		"\r", "\\r",
		"\t", "\\t",
		"${", "$${",
		"%{", "%%{",
	)
	return "\"" + r.Replace(s) + "\""
}

func hclList(in []string) string {
	parts := make([]string, len(in))
	for i, s := range in {
		parts[i] = hclQuote(s)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func jsonListComment(in []string) string {
	if len(in) == 0 {
		return "[]"
	}
	b, err := json.Marshal(in)
	if err != nil {
		return fmt.Sprint(in)
	}
	return string(b)
}

func commentSafe(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\n', '\r', '\t':
			b.WriteByte(' ')
		default:
			if r < 0x20 {
				continue
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return strings.TrimSpace(s)
}

func sortedMapKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
