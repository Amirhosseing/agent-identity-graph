package importer

import (
	"fmt"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// K8sExport is a read-only Kubernetes RBAC export.
type K8sExport struct {
	Cluster         string              `json:"cluster"`
	Environment     string              `json:"environment"`
	Owner           string              `json:"owner"`
	ServiceAccounts []K8sServiceAccount `json:"service_accounts"`
	Roles           []K8sRole           `json:"roles"`
	Bindings        []K8sBinding        `json:"bindings"`
}

type K8sServiceAccount struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Workload  string `json:"workload"`
	Owner     string `json:"owner"`
}

type K8sRole struct {
	Kind      string    `json:"kind"`
	Namespace string    `json:"namespace"`
	Name      string    `json:"name"`
	Rules     []K8sRule `json:"rules"`
}

type K8sRule struct {
	APIGroups       []string `json:"apiGroups"`
	Resources       []string `json:"resources"`
	ResourceNames   []string `json:"resourceNames"`
	Verbs           []string `json:"verbs"`
	NonResourceURLs []string `json:"nonResourceURLs"`
}

type K8sBinding struct {
	Name      string       `json:"name"`
	Namespace string       `json:"namespace"`
	RoleKind  string       `json:"role_kind"`
	RoleName  string       `json:"role_name"`
	Subjects  []K8sSubject `json:"subjects"`
}

type K8sSubject struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

func k8sNamespaceForBinding(b K8sBinding) string {
	return strings.TrimSpace(b.Namespace)
}

func k8sRoleScope(role K8sRole, kind string) string {
	if strings.EqualFold(kind, "ClusterRole") || strings.EqualFold(role.Kind, "ClusterRole") {
		return "cluster"
	}
	if ns := strings.TrimSpace(role.Namespace); ns != "" {
		return Slug(ns)
	}
	return "default"
}

func k8sRoleID(cluster string, role K8sRole) string {
	kind := role.Kind
	if kind == "" {
		if role.Namespace != "" {
			kind = "Role"
		} else {
			kind = "ClusterRole"
		}
	}
	return "role:k8s:" + Slug(cluster) + ":" + k8sRoleScope(role, kind) + ":" + Slug(role.Name)
}

func k8sBindingRoleID(cluster string, b K8sBinding) string {
	kind := b.RoleKind
	if kind == "" {
		kind = "Role"
	}
	scope := "cluster"
	if strings.EqualFold(kind, "Role") {
		scope = Slug(b.Namespace)
		if scope == "" {
			scope = "default"
		}
	}
	return "role:k8s:" + Slug(cluster) + ":" + scope + ":" + Slug(b.RoleName)
}

func k8sResourceType(resource string) string {
	r := strings.ToLower(strings.TrimSpace(resource))
	switch r {
	case "secrets":
		return "secret"
	case "configmaps":
		return "configmap"
	case "serviceaccounts":
		return "serviceaccount"
	case "persistentvolumeclaims":
		return "persistentvolumeclaim"
	case "pods", "pods/exec", "pods/attach", "pods/portforward":
		return "pod"
	case "deployments", "daemonsets", "statefulsets", "jobs", "cronjobs":
		return "workload"
	case "roles", "clusterroles", "rolebindings", "clusterrolebindings":
		return "rbac"
	default:
		return r
	}
}

func k8sResourceID(cluster, resourceType, name string) string {
	key := Slug(name)
	if strings.TrimSpace(name) == "*" {
		key = "*"
	}
	return "resource:k8s:" + Slug(cluster) + ":" + Slug(resourceType) + ":" + key
}

func k8sSensitivity(resourceType string) string {
	if strings.Contains(resourceType, "secret") {
		return "critical"
	}
	return ""
}

func ensureWorkloadNode(g *model.Graph, id, env, owner, source string) *model.Node {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	if n := g.Node(id); n != nil {
		return n
	}
	typ := model.TypeIdentity
	prefix := id
	if i := strings.Index(id, ":"); i > 0 {
		prefix = strings.ToLower(id[:i])
	}
	switch prefix {
	case "agent":
		typ = model.TypeAgent
	case "workflow":
		typ = model.TypeWorkflow
	case "credential":
		typ = model.TypeCredential
	default:
		typ = model.TypeIdentity
	}
	return g.AddNode(model.Node{ID: id, Type: typ, Name: nameFromID(id), Environment: env, Owner: owner, Source: source})
}

// ImportK8s merges Kubernetes RBAC data into the graph.
func ImportK8s(g *model.Graph, data []byte, source string) error {
	var ex K8sExport
	if err := decodeStrict(data, &ex); err != nil {
		return fmt.Errorf("parse Kubernetes export: %w", err)
	}
	if strings.TrimSpace(ex.Cluster) == "" {
		return fmt.Errorf("kubernetes export missing cluster")
	}
	addSource(g, source)
	clusterSlug := Slug(ex.Cluster)
	g.AddNode(model.Node{
		ID:          "cluster:" + clusterSlug,
		Type:        model.TypeCluster,
		Name:        ex.Cluster,
		Provider:    "kubernetes",
		Environment: ex.Environment,
		Owner:       ex.Owner,
		Account:     ex.Cluster,
		Source:      source,
	})

	// Service accounts become Identity nodes, optionally linked to a workload.
	for _, sa := range ex.ServiceAccounts {
		if strings.TrimSpace(sa.Namespace) == "" || strings.TrimSpace(sa.Name) == "" {
			return fmt.Errorf("service_accounts entry needs namespace and name")
		}
		id := "identity:k8s:" + clusterSlug + ":" + Slug(sa.Namespace) + ":" + Slug(sa.Name)
		owner := sa.Owner
		if owner == "" {
			owner = ex.Owner
		}
		g.AddNode(model.Node{
			ID:          id,
			Type:        model.TypeIdentity,
			Name:        sa.Namespace + "/" + sa.Name,
			Provider:    "kubernetes",
			Environment: ex.Environment,
			Owner:       owner,
			Account:     ex.Cluster,
			Source:      source,
			Attributes: map[string]any{
				"kind":      "ServiceAccount",
				"namespace": sa.Namespace,
				"cluster":   ex.Cluster,
				"workload":  sa.Workload,
			},
		})
		if strings.TrimSpace(sa.Workload) != "" {
			w := ensureWorkloadNode(g, sa.Workload, ex.Environment, owner, source)
			if w != nil {
				g.AddEdge(model.Edge{
					From:     w.ID,
					To:       id,
					Type:     "uses_identity",
					Evidence: fmt.Sprintf("%s runs as service account %s/%s", w.ID, sa.Namespace, sa.Name),
					Source:   source,
				})
			}
		}
	}

	// Roles and their permission policies.
	for _, role := range ex.Roles {
		if strings.TrimSpace(role.Name) == "" {
			return fmt.Errorf("roles entry missing name")
		}
		roleID := k8sRoleID(ex.Cluster, role)
		kind := role.Kind
		if kind == "" {
			if role.Namespace != "" {
				kind = "Role"
			} else {
				kind = "ClusterRole"
			}
		}
		g.AddNode(model.Node{
			ID:          roleID,
			Type:        model.TypeRole,
			Name:        role.Name,
			Provider:    "kubernetes",
			Environment: ex.Environment,
			Owner:       ex.Owner,
			Account:     ex.Cluster,
			Source:      source,
			Attributes: map[string]any{
				"kind":      kind,
				"namespace": role.Namespace,
				"cluster":   ex.Cluster,
			},
		})
		policyID := "policy:k8s:" + clusterSlug + ":" + strings.TrimPrefix(roleID, "role:k8s:"+clusterSlug+":")
		var allActions []string
		wildcard := false
		for _, rule := range role.Rules {
			actions := append([]string(nil), rule.Verbs...)
			allActions = append(allActions, actions...)
			read, write, admin := model.ActionFlags(actions)
			resourceTypes := rule.Resources
			if len(resourceTypes) == 0 && len(rule.NonResourceURLs) > 0 {
				resourceTypes = []string{"nonresourceurl"}
			}
			for _, rt := range resourceTypes {
				rt = strings.TrimSpace(rt)
				if rt == "" {
					continue
				}
				if rt == "*" && len(rule.ResourceNames) == 0 {
					wildcard = true
					continue
				}
				names := rule.ResourceNames
				if len(names) == 0 {
					names = []string{"*"}
				}
				for _, n := range names {
					rawType := strings.ToLower(rt)
					rType := k8sResourceType(rt)
					resID := k8sResourceID(ex.Cluster, rawType, n)
					res := g.AddNode(model.Node{
						ID:          resID,
						Type:        model.TypeResource,
						Name:        ex.Cluster + "/" + rawType + "/" + n,
						Provider:    "kubernetes",
						Environment: ex.Environment,
						Owner:       ex.Owner,
						Account:     ex.Cluster,
						Sensitivity: k8sSensitivity(rType),
						Source:      source,
						Attributes: map[string]any{
							"cluster":       ex.Cluster,
							"namespace":     role.Namespace,
							"resource":      rawType,
							"resource_type": rType,
							"wildcard":      n == "*",
						},
					})
					g.AddEdge(model.Edge{
						From:     policyID,
						To:       res.ID,
						Type:     "allows",
						Actions:  actions,
						Read:     read,
						Write:    write,
						Admin:    admin,
						Wildcard: n == "*",
						Evidence: fmt.Sprintf("Kubernetes %s %s/%s allows verbs %v on %s/%s", kind, role.Namespace, role.Name, actions, rawType, n),
						Source:   source,
					})
				}
			}
		}
		read, write, admin := model.ActionFlags(allActions)
		if admin {
			if rn := g.Node(roleID); rn != nil {
				if rn.Attributes == nil {
					rn.Attributes = map[string]any{}
				}
				rn.Attributes["admin"] = true
			}
		}
		g.AddNode(model.Node{
			ID:          policyID,
			Type:        model.TypePolicy,
			Name:        role.Name + " permissions",
			Provider:    "kubernetes",
			Environment: ex.Environment,
			Owner:       ex.Owner,
			Account:     ex.Cluster,
			Source:      source,
			Attributes: map[string]any{
				"actions":            allActions,
				"admin":              admin,
				"wildcard_resources": wildcard,
				"cluster":            ex.Cluster,
				"role":               roleID,
			},
		})
		g.AddEdge(model.Edge{
			From:     roleID,
			To:       policyID,
			Type:     "has_policy",
			Actions:  allActions,
			Read:     read,
			Write:    write,
			Admin:    admin,
			Evidence: fmt.Sprintf("Kubernetes %s %s has permissions %v", kind, role.Name, allActions),
			Source:   source,
		})
	}

	// Bindings connect identities to roles.
	for _, b := range ex.Bindings {
		if strings.TrimSpace(b.RoleName) == "" {
			return fmt.Errorf("binding %q missing role_name", b.Name)
		}
		roleID := k8sBindingRoleID(ex.Cluster, b)
		if !g.HasNode(roleID) {
			ensureRole(g, roleID, source)
			rn := g.Node(roleID)
			rn.Name = b.RoleName
			rn.Provider = "kubernetes"
			rn.Environment = ex.Environment
			rn.Account = ex.Cluster
		}
		for _, subj := range b.Subjects {
			var identityID string
			ns := strings.TrimSpace(subj.Namespace)
			if ns == "" {
				ns = k8sNamespaceForBinding(b)
			}
			switch strings.ToLower(subj.Kind) {
			case "serviceaccount":
				identityID = "identity:k8s:" + clusterSlug + ":" + Slug(ns) + ":" + Slug(subj.Name)
				if !g.HasNode(identityID) {
					g.AddNode(model.Node{
						ID:          identityID,
						Type:        model.TypeIdentity,
						Name:        ns + "/" + subj.Name,
						Provider:    "kubernetes",
						Environment: ex.Environment,
						Owner:       ex.Owner,
						Account:     ex.Cluster,
						Source:      source,
						Attributes: map[string]any{
							"kind":      "ServiceAccount",
							"namespace": ns,
							"cluster":   ex.Cluster,
						},
					})
				}
			default:
				kind := strings.ToLower(strings.TrimSpace(subj.Kind))
				if kind == "" {
					kind = "user"
				}
				identityID = "identity:k8s:" + clusterSlug + ":" + kind + ":" + Slug(subj.Name)
				if !g.HasNode(identityID) {
					g.AddNode(model.Node{
						ID:          identityID,
						Type:        model.TypeIdentity,
						Name:        subj.Name,
						Provider:    "kubernetes",
						Environment: ex.Environment,
						Owner:       ex.Owner,
						Account:     ex.Cluster,
						Source:      source,
						Attributes:  map[string]any{"kind": subj.Kind, "cluster": ex.Cluster},
					})
				}
			}
			g.AddEdge(model.Edge{
				From:     identityID,
				To:       roleID,
				Type:     "bound_to",
				Evidence: fmt.Sprintf("binding %s binds %s to %s", b.Name, identityID, roleID),
				Source:   source,
			})
		}
	}
	return nil
}
