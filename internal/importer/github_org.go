package importer

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// GitHubOrgExport is a read-only GitHub organization inventory produced by
// `aig collect github` and consumed by `aig build --github-org`. See
// docs/input-formats.md for the exact graph mapping.
type GitHubOrgExport struct {
	Schema        string                  `json:"schema"`
	Org           string                  `json:"org"`
	Repos         []GitHubOrgRepo         `json:"repos"`
	Teams         []GitHubOrgTeam         `json:"teams"`
	DeployKeys    []GitHubOrgDeployKey    `json:"deploy_keys"`
	Collaborators []GitHubOrgCollaborator `json:"collaborators"`
}

type GitHubOrgRepo struct {
	Name          string `json:"name"`
	FullName      string `json:"full_name"`
	Private       bool   `json:"private"`
	Visibility    string `json:"visibility,omitempty"`
	Archived      bool   `json:"archived,omitempty"`
	Fork          bool   `json:"fork,omitempty"`
	DefaultBranch string `json:"default_branch,omitempty"`
	HTMLURL       string `json:"html_url,omitempty"`
}

type GitHubOrgTeam struct {
	Slug       string              `json:"slug"`
	Name       string              `json:"name"`
	Permission string              `json:"permission,omitempty"`
	Privacy    string              `json:"privacy,omitempty"`
	Repos      []GitHubOrgTeamRepo `json:"repos"`
}

type GitHubOrgTeamRepo struct {
	Repo       string `json:"repo"`
	Permission string `json:"permission"`
}

type GitHubOrgDeployKey struct {
	Repo      string `json:"repo"`
	ID        int    `json:"id"`
	Title     string `json:"title"`
	ReadOnly  bool   `json:"read_only"`
	KeyType   string `json:"key_type,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
}

type GitHubOrgCollaborator struct {
	Repo     string `json:"repo"`
	Login    string `json:"login"`
	Type     string `json:"type,omitempty"`
	RoleName string `json:"role_name"`
}

// githubOrgRepoID returns the canonical Resource ID for an org repository.
// Repository names keep their slash because it is part of the identity.
func githubOrgRepoID(fullName string) string {
	fullName = strings.Trim(strings.TrimSpace(fullName), "/")
	return "resource:github:" + strings.ToLower(fullName)
}

// githubRepoResourceID matches the ID the --github importer derives from a
// bare grant reference such as "acme/agent-platform": resourceRef() runs
// Slug() over the reference, which collapses the slash to a dash. Using the
// same ID here lets org-collected grants merge with existing repository
// resources instead of creating a duplicate placeholder node.
func githubRepoResourceID(fullName string) string {
	return "resource:" + Slug(fullName)
}

func githubOrgTeamID(org, slug string) string {
	return "identity:github:" + Slug(org) + ":team:" + Slug(slug)
}

func githubOrgUserID(login string) string {
	return "identity:github:user:" + Slug(login)
}

// githubOrgDeployKeyID returns a canonical ID that contains no slashes, so it
// is safe in URL-like contexts and identical to Slug() of the full key name.
func githubOrgDeployKeyID(repo string, id int, title string) string {
	base := Slug(repo)
	if id > 0 {
		return fmt.Sprintf("credential:github-deploy-key-%s-%d", base, id)
	}
	return "credential:github-deploy-key-" + Slug(repo+"-"+title)
}

// githubRoleActions maps GitHub repository permission names to synthetic
// action names so read/write/admin flags are meaningful.
func githubRoleActions(role string) []string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "admin":
		return []string{"repo:admin", "repo:write", "repo:read"}
	case "maintain":
		return []string{"repo:maintain", "repo:write", "repo:read"}
	case "write", "push":
		return []string{"repo:write", "repo:read"}
	case "triage":
		return []string{"repo:triage", "repo:read"}
	case "pull", "read":
		return []string{"repo:read"}
	default:
		if strings.TrimSpace(role) == "" {
			return []string{"repo:read"}
		}
		return []string{"repo:" + Slug(role)}
	}
}

// ImportGitHubOrg merges a github-org-export/v1 document into the graph.
//
// Mapping (all nodes use provider "github"):
//   - Repository -> Resource resource:github:<org>/<repo> (resource_type "repository",
//     attributes private, visibility, archived, fork, default_branch, url, org)
//   - Team -> Identity identity:github:<org>:team:<slug> (kind "GitHubTeam")
//   - Team repository permission -> Identity (team) -[grants]-> Resource with actions
//     derived from the permission (read/pull, triage, write/push, maintain, admin).
//   - Repository collaborator -> Identity identity:github:user:<login> (kind
//     "GitHubUser", or "GitHubBot" for Bot accounts) -[grants]-> Resource carrying
//     actions repo:read|write|admin and flags derived from the collaborator role.
//   - Deploy key -> Credential credential:github-deploy-key-<slug(org/repo)>-<id>
//     (kind "deploy-key", sensitive true) -[grants]-> Resource with actions
//     ["repo:read"] (read_only) or ["repo:write", "repo:read"] (write-enabled).
//
// These grants are ordinary Credential/Policy grant edges, so AIG-011 and
// `aig least-privilege` treat them like any other granted permission.
func ImportGitHubOrg(g *model.Graph, data []byte, source string) error {
	var ex GitHubOrgExport
	if err := decodeStrict(data, &ex); err != nil {
		return fmt.Errorf("parse GitHub org export: %w", err)
	}
	if ex.Schema != "github-org-export/v1" {
		return fmt.Errorf("unsupported GitHub org export schema %q (want %q)", ex.Schema, "github-org-export/v1")
	}
	org := strings.TrimSpace(ex.Org)
	if org == "" {
		return fmt.Errorf("GitHub org export missing org")
	}
	addSource(g, source)

	repoNodes := map[string]*model.Node{}
	ensureRepo := func(fullName string) *model.Node {
		fullName = strings.Trim(strings.TrimSpace(fullName), "/")
		if fullName == "" {
			return nil
		}
		if !strings.Contains(fullName, "/") {
			fullName = org + "/" + fullName
		}
		key := strings.ToLower(fullName)
		if n := repoNodes[key]; n != nil {
			return n
		}
		// Reuse an existing repository node from the --github importer (either
		// ID form), then fall back to the slash-preserving canonical ID.
		for _, cand := range []string{githubRepoResourceID(fullName), githubOrgRepoID(fullName)} {
			if n := g.Node(cand); n != nil && n.Type == model.TypeResource {
				repoNodes[key] = n
				return n
			}
		}
		n := g.AddNode(model.Node{
			ID:       githubOrgRepoID(fullName),
			Type:     model.TypeResource,
			Name:     fullName,
			Provider: "github",
			Owner:    org,
			Account:  org,
			Source:   source,
			Attributes: map[string]any{
				"resource_type": "repository",
				"org":           org,
				"repo":          fullName,
			},
		})
		repoNodes[key] = n
		return n
	}

	for _, r := range ex.Repos {
		full := strings.TrimSpace(r.FullName)
		if full == "" {
			full = org + "/" + strings.TrimSpace(r.Name)
		}
		if strings.TrimSpace(r.Name) == "" && strings.TrimSpace(r.FullName) == "" {
			return fmt.Errorf("repos entry missing name")
		}
		visibility := strings.TrimSpace(r.Visibility)
		if visibility == "" {
			if r.Private {
				visibility = "private"
			} else {
				visibility = "public"
			}
		}
		n := ensureRepo(full)
		if n == nil {
			continue
		}
		attrs := n.Attributes
		if attrs == nil {
			attrs = map[string]any{}
			n.Attributes = attrs
		}
		attrs["resource_type"] = "repository"
		attrs["org"] = org
		attrs["repo"] = full
		attrs["private"] = r.Private
		attrs["visibility"] = visibility
		attrs["archived"] = r.Archived
		attrs["fork"] = r.Fork
		if r.DefaultBranch != "" {
			attrs["default_branch"] = r.DefaultBranch
		}
		if r.HTMLURL != "" {
			attrs["url"] = r.HTMLURL
		}
	}

	// Teams and their repository permissions.
	teamNodes := map[string]*model.Node{}
	for _, t := range ex.Teams {
		slug := strings.TrimSpace(t.Slug)
		if slug == "" {
			return fmt.Errorf("teams entry missing slug")
		}
		id := githubOrgTeamID(org, slug)
		name := strings.TrimSpace(t.Name)
		if name == "" {
			name = slug
		}
		n := g.AddNode(model.Node{
			ID:       id,
			Type:     model.TypeIdentity,
			Name:     name,
			Provider: "github",
			Owner:    org,
			Account:  org,
			Source:   source,
			Attributes: map[string]any{
				"kind":       "GitHubTeam",
				"org":        org,
				"team_slug":  slug,
				"privacy":    t.Privacy,
				"permission": t.Permission,
			},
		})
		teamNodes[strings.ToLower(slug)] = n
		for _, tr := range t.Repos {
			repo := ensureRepo(tr.Repo)
			if repo == nil || n == nil {
				continue
			}
			actions := githubRoleActions(tr.Permission)
			read, write, admin := model.ActionFlags(actions)
			g.AddEdge(model.Edge{
				From:     n.ID,
				To:       repo.ID,
				Type:     "grants",
				Actions:  actions,
				Read:     read,
				Write:    write,
				Admin:    admin,
				Evidence: fmt.Sprintf("GitHub team %s has %s permission on repository %s", name, firstNonEmpty(tr.Permission, "read"), repo.Name),
				Source:   source,
			})
		}
	}

	// Deploy keys become credentials that grant repository access.
	for _, k := range ex.DeployKeys {
		repo := ensureRepo(k.Repo)
		if repo == nil {
			continue
		}
		title := strings.TrimSpace(k.Title)
		if title == "" {
			title = fmt.Sprintf("deploy-key-%d", k.ID)
		}
		credID := githubOrgDeployKeyID(repo.Name, k.ID, title)
		actions := []string{"repo:write", "repo:read"}
		if k.ReadOnly {
			actions = []string{"repo:read"}
		}
		read, write, admin := model.ActionFlags(actions)
		g.AddNode(model.Node{
			ID:          credID,
			Type:        model.TypeCredential,
			Name:        repo.Name + " deploy key: " + title,
			Provider:    "github",
			Owner:       org,
			Account:     org,
			Sensitivity: "high",
			Source:      source,
			Attributes: map[string]any{
				"kind":       "deploy-key",
				"org":        org,
				"repo":       repo.Name,
				"title":      title,
				"key_id":     k.ID,
				"read_only":  k.ReadOnly,
				"key_type":   k.KeyType,
				"created_at": k.CreatedAt,
				"sensitive":  true,
			},
		})
		g.AddEdge(model.Edge{
			From:     credID,
			To:       repo.ID,
			Type:     "grants",
			Actions:  actions,
			Read:     read,
			Write:    write,
			Admin:    admin,
			Evidence: fmt.Sprintf("deploy key %q (%s, read_only=%v) grants access to repository %s", title, k.KeyType, k.ReadOnly, repo.Name),
			Source:   source,
		})
	}

	// Repository collaborators become user identities with direct grants.
	sort.SliceStable(ex.Collaborators, func(i, j int) bool {
		if ex.Collaborators[i].Repo != ex.Collaborators[j].Repo {
			return ex.Collaborators[i].Repo < ex.Collaborators[j].Repo
		}
		return ex.Collaborators[i].Login < ex.Collaborators[j].Login
	})
	for _, c := range ex.Collaborators {
		login := strings.TrimSpace(c.Login)
		if login == "" {
			return fmt.Errorf("collaborators entry missing login")
		}
		repo := ensureRepo(c.Repo)
		if repo == nil {
			continue
		}
		userID := githubOrgUserID(login)
		kind := "GitHubUser"
		if strings.EqualFold(strings.TrimSpace(c.Type), "Bot") {
			kind = "GitHubBot"
		}
		g.AddNode(model.Node{
			ID:       userID,
			Type:     model.TypeIdentity,
			Name:     login,
			Provider: "github",
			Owner:    org,
			Account:  org,
			Source:   source,
			Attributes: map[string]any{
				"kind":  kind,
				"login": login,
				"org":   org,
			},
		})
		actions := githubRoleActions(c.RoleName)
		read, write, admin := model.ActionFlags(actions)
		g.AddEdge(model.Edge{
			From:     userID,
			To:       repo.ID,
			Type:     "grants",
			Actions:  actions,
			Read:     read,
			Write:    write,
			Admin:    admin,
			Evidence: fmt.Sprintf("GitHub collaborator %s has %s access to repository %s", login, firstNonEmpty(c.RoleName, "read"), repo.Name),
			Source:   source,
		})
	}
	return nil
}
