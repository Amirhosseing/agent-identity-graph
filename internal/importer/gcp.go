package importer

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// GCPIAMExportSchema identifies the `--gcp-iam` input document.
const GCPIAMExportSchema = "gcp-iam-export/v1"

// GCPIAMExport is a read-only GCP IAM inventory: service accounts, their IAM
// policy bindings, Workload Identity Federation bindings and optional explicit
// grants. See docs/input-formats.md for the exact graph mapping.
type GCPIAMExport struct {
	Schema           string               `json:"schema"`
	Project          string               `json:"project"`
	ProjectNumber    string               `json:"project_number,omitempty"`
	ServiceAccounts  []GCPServiceAccount  `json:"service_accounts"`
	WorkloadBindings []GCPWorkloadBinding `json:"workload_identity_bindings,omitempty"`
	Bindings         []GCPBinding         `json:"bindings,omitempty"`
	Grants           []GCPGrant           `json:"grants,omitempty"`
}

// GCPServiceAccount is a GCP service account (an agent/CI identity).
type GCPServiceAccount struct {
	Email       string `json:"email"`
	DisplayName string `json:"display_name,omitempty"`
	Disabled    bool   `json:"disabled,omitempty"`
	Owner       string `json:"owner,omitempty"`
	Environment string `json:"environment,omitempty"`
}

// GCPWorkloadBinding maps an external workload principal (for example a GitHub
// Actions workflow) to a service account via Workload Identity Federation.
type GCPWorkloadBinding struct {
	// Principal is a canonical node ID (workflow:..., agent:..., credential:...)
	// or a bare name; optional when Pool/Provider/Attribute are given.
	Principal      string `json:"principal,omitempty"`
	Pool           string `json:"pool,omitempty"`
	Provider       string `json:"provider,omitempty"`
	Attribute      string `json:"attribute,omitempty"`
	ServiceAccount string `json:"service_account"`
	Owner          string `json:"owner,omitempty"`
	Environment    string `json:"environment,omitempty"`
}

// GCPBinding is an IAM policy binding: members + role + optional resources.
// When Resources is empty the binding applies to the project.
type GCPBinding struct {
	Role      string   `json:"role"`
	Members   []string `json:"members"`
	Resources []string `json:"resources,omitempty"`
}

// GCPGrant is an explicit resource-level grant (for example a service account
// key or token with direct access to a bucket or secret).
type GCPGrant struct {
	Principal string   `json:"principal"`
	Resource  string   `json:"resource"`
	Actions   []string `json:"actions"`
}

func gcpServiceAccountID(email string) string {
	return "identity:gcp:" + Slug(email)
}

func gcpMemberIdentity(member string) (id, name, kind string) {
	member = strings.TrimSpace(member)
	lower := strings.ToLower(member)
	switch {
	case strings.HasPrefix(lower, "serviceaccount:"):
		email := strings.TrimSpace(member[len("serviceaccount:"):])
		return "identity:gcp:" + Slug(email), email, "GCPServiceAccount"
	case strings.HasPrefix(lower, "group:"):
		name := strings.TrimSpace(member[len("group:"):])
		return "identity:gcp:group:" + Slug(name), name, "GCPGroup"
	case strings.HasPrefix(lower, "domain:"):
		name := strings.TrimSpace(member[len("domain:"):])
		return "identity:gcp:domain:" + Slug(name), name, "GCPDomain"
	case strings.HasPrefix(lower, "user:"):
		email := strings.TrimSpace(member[len("user:"):])
		return "identity:gcp:user:" + Slug(email), email, "GCPUser"
	case strings.HasPrefix(lower, "principal:"):
		// Workload Identity principal, e.g. principal://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool/subject/attribute
		rest := strings.TrimSpace(member[len("principal:"):])
		return "identity:gcp:principal:" + Slug(rest), rest, "GCPWorkloadPrincipal"
	default:
		if member == "" {
			return "", "", ""
		}
		return "identity:gcp:principal:" + Slug(member), member, "GCPPrincipal"
	}
}

// gcpRoleActions maps well-known GCP predefined roles to synthetic actions so
// read/write/admin classification is meaningful. Unknown roles fall back to the
// role name itself, which ActionFlags conservatively classifies as write.
func gcpRoleActions(role string) []string {
	short := strings.TrimSpace(role)
	short = strings.TrimPrefix(short, "roles/")
	switch short {
	case "owner":
		return []string{"gcp:owner", "*"}
	case "editor":
		return []string{"gcp:editor", "gcp:create", "gcp:update", "gcp:delete", "gcp:get"}
	case "viewer":
		return []string{"gcp:viewer", "gcp:get", "gcp:list"}
	case "iam.serviceAccountTokenCreator":
		return []string{"iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt", "iam.serviceAccounts.implicitDelegation"}
	case "iam.serviceAccountUser":
		return []string{"iam.serviceAccounts.actAs"}
	case "iam.serviceAccountKeyAdmin":
		return []string{"iam.serviceAccountKeys.create", "iam.serviceAccountKeys.delete", "iam.serviceAccountKeys.get", "iam.serviceAccountKeys.list"}
	case "iam.workloadIdentityUser":
		return []string{"iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.getOpenIdToken"}
	case "cloudfunctions.invoker":
		return []string{"cloudfunctions.functions.invoke"}
	case "run.invoker":
		return []string{"run.routes.invoke"}
	case "storage.objectViewer":
		return []string{"storage.objects.get", "storage.objects.list"}
	case "storage.objectAdmin":
		return []string{"storage.objects.get", "storage.objects.list", "storage.objects.create", "storage.objects.update", "storage.objects.delete"}
	case "storage.admin":
		return []string{"storage.buckets.get", "storage.buckets.create", "storage.buckets.delete", "storage.objects.get", "storage.objects.create", "storage.objects.delete"}
	case "secretmanager.secretAccessor":
		return []string{"secretmanager.versions.access"}
	case "secretmanager.admin":
		return []string{"secretmanager.secrets.create", "secretmanager.secrets.delete", "secretmanager.versions.access", "secretmanager.versions.add"}
	case "container.developer":
		return []string{"container.pods.create", "container.pods.delete", "container.pods.get"}
	case "container.viewer":
		return []string{"container.pods.get", "container.pods.list"}
	default:
		return []string{role}
	}
}

func gcpResourceType(ref string) string {
	l := strings.ToLower(ref)
	switch {
	case strings.HasPrefix(l, "//secretmanager.googleapis.com/") || strings.HasPrefix(l, "projects/") && strings.Contains(l, "/secrets/"):
		return "secret"
	case strings.HasPrefix(l, "//storage.googleapis.com/") || strings.HasPrefix(l, "gs://"):
		return "bucket"
	case strings.HasPrefix(l, "//cloudsql.googleapis.com/") || strings.Contains(l, "cloudsql"):
		return "database"
	case strings.HasPrefix(l, "//run.googleapis.com/") || strings.HasPrefix(l, "//cloudfunctions.googleapis.com/"):
		return "service"
	case strings.HasPrefix(l, "//pubsub.googleapis.com/"):
		return "topic"
	case strings.HasPrefix(l, "//bigquery.googleapis.com/"):
		return "dataset"
	default:
		return "resource"
	}
}

func gcpResourceID(ref string) string {
	ref = strings.TrimSpace(ref)
	base := ref
	base = strings.TrimPrefix(base, "//")
	base = strings.ReplaceAll(base, "https://", "")
	return "resource:gcp:" + Slug(base)
}

func gcpResourceSensitivity(rt string) string {
	switch rt {
	case "secret", "database":
		return "high"
	default:
		return ""
	}
}

func gcpIsProjectRef(ref string) bool {
	l := strings.ToLower(strings.TrimSpace(ref))
	return l == "project" || l == "projects" || strings.HasPrefix(l, "projects/") && !strings.Contains(l, "/secrets/")
}

func gcpProjectID(project string) string {
	return "resource:gcp:" + Slug(project)
}

// isCrossProviderNodeRef reports whether ref is a canonical node ID owned by
// another importer (agent:, workflow:, credential:, role:), as opposed to a
// bare GCP workload name.
func isCrossProviderNodeRef(ref string) bool {
	prefix := ref
	if i := strings.Index(ref, ":"); i > 0 {
		prefix = ref[:i]
	}
	switch strings.ToLower(prefix) {
	case "agent", "workflow", "credential", "role":
		return len(ref) > len(prefix)+1
	default:
		return false
	}
}

// ImportGCPIAM merges a gcp-iam-export/v1 document into the graph.
//
// Mapping:
//   - project -> Resource resource:gcp:<slug(project)> (resource_type "project")
//   - service account -> Identity identity:gcp:<slug(email)> (kind
//     "GCPServiceAccount", attributes email, display_name, disabled)
//   - workload identity binding -> Principal -[assumes]-> Identity (service account)
//     with conditions/evidence carrying pool, provider and attribute
//   - IAM binding (role + members + optional resources) -> one Policy
//     policy:gcp:<project>:<slug(role)> per role, Identity -[has_policy]-> Policy
//     for each member (serviceAccount:/user:/group:/domain:/principal:), and
//     Policy -[allows]-> Resource for each listed resource (or the project when
//     none is listed) with actions derived from the role (well-known predefined
//     roles are mapped to synthetic actions; other roles use the role name and
//     are conservatively classified as write)
//   - explicit grant -> Principal -[grants]-> Resource with the listed actions.
//
// Resources named in bindings/grants resolve by existing node ID or slug;
// unresolved references become placeholder Resource nodes with a resource_type
// guessed from the reference (secret, bucket, database, service, topic,
// dataset or resource).
func ImportGCPIAM(g *model.Graph, data []byte, source string) error {
	var ex GCPIAMExport
	if err := decodeStrict(data, &ex); err != nil {
		return fmt.Errorf("parse GCP IAM export: %w", err)
	}
	if ex.Schema != GCPIAMExportSchema {
		return fmt.Errorf("unsupported GCP IAM export schema %q (want %q)", ex.Schema, GCPIAMExportSchema)
	}
	project := strings.TrimSpace(ex.Project)
	if project == "" {
		return fmt.Errorf("GCP IAM export missing project")
	}
	addSource(g, source)
	projectID := gcpProjectID(project)
	g.AddNode(model.Node{
		ID:       projectID,
		Type:     model.TypeResource,
		Name:     project,
		Provider: "gcp",
		Account:  project,
		Owner:    project,
		Source:   source,
		Attributes: map[string]any{
			"resource_type":  "project",
			"project":        project,
			"project_number": ex.ProjectNumber,
		},
	})

	// Service accounts first.
	for _, sa := range ex.ServiceAccounts {
		email := strings.TrimSpace(sa.Email)
		if email == "" {
			return fmt.Errorf("service_accounts entry missing email")
		}
		g.AddNode(model.Node{
			ID:          gcpServiceAccountID(email),
			Type:        model.TypeIdentity,
			Name:        email,
			Provider:    "gcp",
			Account:     project,
			Owner:       firstNonEmpty(sa.Owner, project),
			Environment: sa.Environment,
			Source:      source,
			Attributes: map[string]any{
				"kind":         "GCPServiceAccount",
				"email":        email,
				"display_name": sa.DisplayName,
				"disabled":     sa.Disabled,
				"project":      project,
			},
		})
	}

	ensureSA := func(email string) *model.Node {
		email = strings.TrimSpace(email)
		id := gcpServiceAccountID(email)
		if n := g.Node(id); n != nil {
			return n
		}
		return g.AddNode(model.Node{
			ID:       id,
			Type:     model.TypeIdentity,
			Name:     email,
			Provider: "gcp",
			Account:  project,
			Source:   source,
			Attributes: map[string]any{
				"kind":    "GCPServiceAccount",
				"email":   email,
				"project": project,
			},
		})
	}

	// Workload Identity Federation bindings: external workload -> service account.
	for _, wb := range ex.WorkloadBindings {
		saEmail := strings.TrimSpace(wb.ServiceAccount)
		if saEmail == "" {
			return fmt.Errorf("workload_identity_bindings entry missing service_account")
		}
		saNode := ensureSA(saEmail)
		var principalID string
		switch {
		case strings.TrimSpace(wb.Principal) != "":
			ref := strings.TrimSpace(wb.Principal)
			if g.HasNode(ref) {
				principalID = ref
			} else if isCrossProviderNodeRef(ref) {
				// The referenced agent/workflow/credential comes from another
				// importer; link the binding to it directly so the path merges.
				principalID = ref
				typ := model.TypeIdentity
				switch strings.ToLower(strings.SplitN(ref, ":", 2)[0]) {
				case "credential":
					typ = model.TypeCredential
				case "agent":
					typ = model.TypeAgent
				case "workflow":
					typ = model.TypeWorkflow
				}
				g.AddNode(model.Node{
					ID:       principalID,
					Type:     typ,
					Name:     nameFromID(ref),
					Provider: providerFromID(ref),
					Source:   source,
				})
			} else {
				principalID = "identity:gcp:workload:" + Slug(ref)
				g.AddNode(model.Node{
					ID:       principalID,
					Type:     model.TypeIdentity,
					Name:     ref,
					Provider: "gcp",
					Account:  project,
					Source:   source,
					Attributes: map[string]any{
						"kind":      "GCPWorkloadIdentity",
						"pool":      wb.Pool,
						"provider":  wb.Provider,
						"attribute": wb.Attribute,
					},
				})
			}
		default:
			key := firstNonEmpty(wb.Pool, "default") + "|" + firstNonEmpty(wb.Provider, "default") + "|" + firstNonEmpty(wb.Attribute, "*")
			principalID = "identity:gcp:workload:" + Slug(key)
			g.AddNode(model.Node{
				ID:          principalID,
				Type:        model.TypeIdentity,
				Name:        firstNonEmpty(wb.Pool, "workload-identity") + "/" + firstNonEmpty(wb.Attribute, "*"),
				Provider:    "gcp",
				Account:     project,
				Owner:       wb.Owner,
				Environment: wb.Environment,
				Source:      source,
				Attributes: map[string]any{
					"kind":      "GCPWorkloadIdentity",
					"pool":      wb.Pool,
					"provider":  wb.Provider,
					"attribute": wb.Attribute,
				},
			})
		}
		cond := ""
		if wb.Pool != "" || wb.Provider != "" || wb.Attribute != "" {
			cond = "workloadIdentity:" + strings.Join([]string{wb.Pool, wb.Provider, wb.Attribute}, "/")
		}
		ev := fmt.Sprintf("workload identity binding lets %s impersonate service account %s", principalID, saEmail)
		if wb.Attribute != "" {
			ev = fmt.Sprintf("workload identity binding (attribute %s) lets %s impersonate service account %s", wb.Attribute, principalID, saEmail)
		}
		edge := model.Edge{
			From:     principalID,
			To:       saNode.ID,
			Type:     "assumes",
			Evidence: ev,
			Source:   source,
		}
		if cond != "" {
			edge.Conditions = []string{cond}
		}
		g.AddEdge(edge)
	}

	// Resource resolution helper.
	resolveGCPResource := func(ref string) *model.Node {
		ref = strings.TrimSpace(ref)
		if ref == "" || gcpIsProjectRef(ref) {
			return g.Node(projectID)
		}
		if g.HasNode(ref) {
			return g.Node(ref)
		}
		id := gcpResourceID(ref)
		if n := g.Node(id); n != nil {
			return n
		}
		rt := gcpResourceType(ref)
		display := ref
		if i := strings.LastIndex(strings.TrimRight(display, "/"), "/"); i >= 0 && i < len(display)-1 {
			display = strings.TrimRight(display, "/")[i+1:]
		}
		return g.AddNode(model.Node{
			ID:          id,
			Type:        model.TypeResource,
			Name:        display,
			Provider:    "gcp",
			Account:     project,
			Sensitivity: gcpResourceSensitivity(rt),
			Source:      source,
			Attributes: map[string]any{
				"resource_type": rt,
				"gcp_resource":  ref,
				"project":       project,
			},
		})
	}

	ensureMember := func(member string) *model.Node {
		id, name, kind := gcpMemberIdentity(member)
		if id == "" {
			return nil
		}
		if n := g.Node(id); n != nil {
			return n
		}
		return g.AddNode(model.Node{
			ID:       id,
			Type:     model.TypeIdentity,
			Name:     name,
			Provider: "gcp",
			Account:  project,
			Source:   source,
			Attributes: map[string]any{
				"kind":    kind,
				"member":  member,
				"project": project,
			},
		})
	}

	// IAM policy bindings: one Policy per role, shared across resources.
	bindings := append([]GCPBinding(nil), ex.Bindings...)
	sort.SliceStable(bindings, func(i, j int) bool { return bindings[i].Role < bindings[j].Role })
	for _, b := range bindings {
		role := strings.TrimSpace(b.Role)
		if role == "" {
			return fmt.Errorf("bindings entry missing role")
		}
		actions := gcpRoleActions(role)
		read, write, admin := model.ActionFlags(actions)
		policyID := "policy:gcp:" + Slug(project) + ":" + Slug(role)
		g.AddNode(model.Node{
			ID:       policyID,
			Type:     model.TypePolicy,
			Name:     role,
			Provider: "gcp",
			Account:  project,
			Owner:    project,
			Source:   source,
			Attributes: map[string]any{
				"actions": actions,
				"admin":   admin,
				"role":    role,
				"project": project,
			},
		})
		members := append([]string(nil), b.Members...)
		sort.Strings(members)
		for _, m := range members {
			n := ensureMember(m)
			if n == nil {
				continue
			}
			g.AddEdge(model.Edge{
				From:     n.ID,
				To:       policyID,
				Type:     "has_policy",
				Actions:  actions,
				Read:     read,
				Write:    write,
				Admin:    admin,
				Evidence: fmt.Sprintf("GCP IAM binding grants role %s to %s on project %s", role, m, project),
				Source:   source,
			})
		}
		targets := b.Resources
		if len(targets) == 0 {
			targets = []string{""}
		}
		for _, ref := range targets {
			res := resolveGCPResource(ref)
			if res == nil {
				continue
			}
			g.AddEdge(model.Edge{
				From:     policyID,
				To:       res.ID,
				Type:     "allows",
				Actions:  actions,
				Read:     read,
				Write:    write,
				Admin:    admin,
				Evidence: fmt.Sprintf("GCP role %s allows %v on %s", role, actions, res.Name),
				Source:   source,
			})
		}
	}

	// Explicit grants.
	for _, gr := range ex.Grants {
		principal := strings.TrimSpace(gr.Principal)
		resource := strings.TrimSpace(gr.Resource)
		if principal == "" || resource == "" {
			return fmt.Errorf("grants entry needs principal and resource")
		}
		var srcNode *model.Node
		switch {
		case g.HasNode(principal):
			srcNode = g.Node(principal)
		case isCrossProviderNodeRef(principal):
			// Canonical IDs of other importers (credential:, agent:, workflow:,
			// role:) are referenced directly so grants merge onto those nodes.
			typ := model.TypeIdentity
			switch strings.ToLower(strings.SplitN(principal, ":", 2)[0]) {
			case "credential":
				typ = model.TypeCredential
			case "agent":
				typ = model.TypeAgent
			case "workflow":
				typ = model.TypeWorkflow
			case "role":
				typ = model.TypeRole
			}
			srcNode = g.AddNode(model.Node{
				ID:       principal,
				Type:     typ,
				Name:     nameFromID(principal),
				Provider: providerFromID(principal),
				Source:   source,
			})
		default:
			srcNode = ensureMember(principal)
		}
		if srcNode == nil {
			continue
		}
		res := resolveGCPResource(resource)
		if res == nil {
			continue
		}
		actions := dedupeStrings(gr.Actions)
		read, write, admin := model.ActionFlags(actions)
		g.AddEdge(model.Edge{
			From:     srcNode.ID,
			To:       res.ID,
			Type:     "grants",
			Actions:  actions,
			Read:     read,
			Write:    write,
			Admin:    admin,
			Evidence: fmt.Sprintf("%s is granted %v on %s", srcNode.ID, actions, res.Name),
			Source:   source,
		})
	}
	return nil
}
