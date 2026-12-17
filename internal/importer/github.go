package importer

import (
	"fmt"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// GitHubExport is a read-only export of repositories, coding agents, MCP
// servers, CI workflows and credentials. See docs/input-formats.md.
type GitHubExport struct {
	Org         string             `json:"org"`
	Agents      []GitHubAgent      `json:"agents"`
	MCPServers  []GitHubMCPServer  `json:"mcp_servers"`
	Workflows   []GitHubWorkflow   `json:"workflows"`
	Credentials []GitHubCredential `json:"credentials"`
}

type GitHubAgent struct {
	Name            string   `json:"name"`
	Harness         string   `json:"harness"`
	Repo            string   `json:"repo"`
	Owner           string   `json:"owner"`
	Environment     string   `json:"environment"`
	InternetExposed bool     `json:"internet_exposed"`
	MCPServers      []string `json:"mcp_servers"`
	Credentials     []string `json:"credentials"`
	Workflows       []string `json:"workflows"`
	Description     string   `json:"description"`
}

type GitHubMCPServer struct {
	Name            string          `json:"name"`
	Transport       string          `json:"transport"`
	URL             string          `json:"url"`
	Auth            string          `json:"auth"`
	Owner           string          `json:"owner"`
	Environment     string          `json:"environment"`
	InternetExposed bool            `json:"internet_exposed"`
	Tools           []GitHubMCPTool `json:"tools"`
	Credentials     []string        `json:"credentials"`
	Description     string          `json:"description"`
}

type GitHubMCPTool struct {
	Name        string `json:"name"`
	ReadOnly    bool   `json:"read_only"`
	Write       bool   `json:"write"`
	Sensitive   bool   `json:"sensitive"`
	Description string `json:"description"`
}

type GitHubWorkflow struct {
	Repo         string            `json:"repo"`
	Name         string            `json:"name"`
	Path         string            `json:"path"`
	Owner        string            `json:"owner"`
	Environment  string            `json:"environment"`
	Triggers     []string          `json:"triggers"`
	OIDC         bool              `json:"oidc"`
	Permissions  map[string]string `json:"permissions"`
	AssumesRoles []string          `json:"assumes_roles"`
	Credentials  []string          `json:"credentials"`
}

type GitHubCredential struct {
	Name        string        `json:"name"`
	Kind        string        `json:"kind"`
	Provider    string        `json:"provider"`
	Owner       string        `json:"owner"`
	Environment string        `json:"environment"`
	Scope       string        `json:"scope"`
	MapsTo      string        `json:"maps_to"`
	Grants      []GitHubGrant `json:"grants"`
	Sensitive   bool          `json:"sensitive"`
}

type GitHubGrant struct {
	Resource string   `json:"resource"`
	Actions  []string `json:"actions"`
}

func refWithPrefix(ref, prefix string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	if strings.Contains(ref, ":") {
		return ref
	}
	return prefix + ":" + Slug(ref)
}

func roleRefDefaultAWS(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	if strings.Contains(ref, ":") {
		return ref
	}
	return "role:aws:" + Slug(ref)
}

func credentialRef(ref string) string {
	return refWithPrefix(ref, "credential")
}

func resourceRef(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(ref), "resource:") {
		return ref
	}
	return "resource:" + Slug(ref)
}

// ImportGitHub merges a GitHub/agent-manifest export into the graph.
func ImportGitHub(g *model.Graph, data []byte, source string) error {
	var ex GitHubExport
	if err := decodeStrict(data, &ex); err != nil {
		return fmt.Errorf("parse GitHub export: %w", err)
	}
	addSource(g, source)

	// MCPServers and tools first so agent references resolve to rich nodes.
	for _, s := range ex.MCPServers {
		if strings.TrimSpace(s.Name) == "" {
			return fmt.Errorf("mcp_servers entry missing name")
		}
		mcpID := ID("mcp", s.Name)
		g.AddNode(model.Node{
			ID:              mcpID,
			Type:            model.TypeMCPServer,
			Name:            s.Name,
			Provider:        "mcp",
			Environment:     s.Environment,
			Owner:           s.Owner,
			InternetExposed: s.InternetExposed,
			Source:          source,
			Attributes: map[string]any{
				"transport":   s.Transport,
				"url":         s.URL,
				"auth":        s.Auth,
				"org":         ex.Org,
				"description": s.Description,
			},
		})
		for _, t := range s.Tools {
			if strings.TrimSpace(t.Name) == "" {
				continue
			}
			toolID := "tool:" + Slug(s.Name) + "/" + Slug(t.Name)
			read := t.ReadOnly || !t.Write
			write := t.Write || !t.ReadOnly
			if t.ReadOnly && !t.Write {
				write = false
			}
			sens := ""
			if t.Sensitive {
				sens = "high"
			}
			g.AddNode(model.Node{
				ID:          toolID,
				Type:        model.TypeTool,
				Name:        s.Name + "/" + t.Name,
				Provider:    "mcp",
				Environment: s.Environment,
				Owner:       s.Owner,
				Sensitivity: sens,
				Source:      source,
				Attributes: map[string]any{
					"server":      s.Name,
					"read_only":   t.ReadOnly,
					"write":       write,
					"sensitive":   t.Sensitive,
					"description": t.Description,
				},
			})
			g.AddEdge(model.Edge{
				From:     mcpID,
				To:       toolID,
				Type:     "exposes",
				Read:     read,
				Write:    write,
				Evidence: fmt.Sprintf("MCP server %s exposes tool %s", s.Name, t.Name),
				Source:   source,
			})
		}
		for _, c := range s.Credentials {
			cid := credentialRef(c)
			if cid == "" {
				continue
			}
			ensureCredential(g, cid, source)
			g.AddEdge(model.Edge{
				From:     mcpID,
				To:       cid,
				Type:     "has_credential",
				Evidence: fmt.Sprintf("MCP server %s is configured with credential %s", s.Name, cid),
				Source:   source,
			})
		}
	}

	for _, c := range ex.Credentials {
		if strings.TrimSpace(c.Name) == "" {
			return fmt.Errorf("credentials entry missing name")
		}
		cid := ID("credential", c.Name)
		provider := c.Provider
		if provider == "" {
			provider = "custom"
		}
		g.AddNode(model.Node{
			ID:          cid,
			Type:        model.TypeCredential,
			Name:        c.Name,
			Provider:    provider,
			Environment: c.Environment,
			Owner:       c.Owner,
			Account:     ex.Org,
			Sensitivity: sensitiveLabel(c.Sensitive),
			Source:      source,
			Attributes: map[string]any{
				"kind":      c.Kind,
				"scope":     c.Scope,
				"sensitive": c.Sensitive,
			},
		})
		if c.MapsTo != "" {
			rid := roleRefDefaultAWS(c.MapsTo)
			ensureRole(g, rid, source)
			g.AddEdge(model.Edge{
				From:     cid,
				To:       rid,
				Type:     "maps_to",
				Evidence: fmt.Sprintf("credential %s maps to role %s", c.Name, rid),
				Source:   source,
			})
		}
		for _, grant := range c.Grants {
			resID := resourceRef(grant.Resource)
			if resID == "" {
				continue
			}
			res := ensureResource(g, resID, source)
			read, write, admin := model.ActionFlags(grant.Actions)
			g.AddEdge(model.Edge{
				From:     cid,
				To:       res.ID,
				Type:     "grants",
				Actions:  grant.Actions,
				Read:     read,
				Write:    write,
				Admin:    admin,
				Evidence: fmt.Sprintf("credential %s grants %v on %s", c.Name, grant.Actions, res.ID),
				Source:   source,
			})
		}
	}

	for _, w := range ex.Workflows {
		if strings.TrimSpace(w.Name) == "" && strings.TrimSpace(w.Path) == "" {
			return fmt.Errorf("workflows entry missing name")
		}
		wName := w.Name
		if wName == "" {
			wName = w.Path
		}
		wid := WorkflowID(w.Repo, wName)
		env := w.Environment
		g.AddNode(model.Node{
			ID:          wid,
			Type:        model.TypeWorkflow,
			Name:        wName,
			Provider:    "github",
			Environment: env,
			Owner:       w.Owner,
			Account:     ex.Org,
			Source:      source,
			Attributes: map[string]any{
				"repo":        w.Repo,
				"path":        w.Path,
				"triggers":    w.Triggers,
				"oidc":        w.OIDC,
				"permissions": w.Permissions,
			},
		})
		for _, r := range w.AssumesRoles {
			rid := roleRefDefaultAWS(r)
			ensureRole(g, rid, source)
			g.AddEdge(model.Edge{
				From:     wid,
				To:       rid,
				Type:     "assumes",
				Evidence: fmt.Sprintf("workflow %s assumes role %s", wName, rid),
				Source:   source,
			})
		}
		for _, c := range w.Credentials {
			cid := credentialRef(c)
			if cid == "" {
				continue
			}
			ensureCredential(g, cid, source)
			g.AddEdge(model.Edge{
				From:     wid,
				To:       cid,
				Type:     "has_credential",
				Evidence: fmt.Sprintf("workflow %s can access credential %s", wName, cid),
				Source:   source,
			})
		}
	}

	for _, a := range ex.Agents {
		if strings.TrimSpace(a.Name) == "" {
			return fmt.Errorf("agents entry missing name")
		}
		aid := ID("agent", a.Name)
		env := a.Environment
		g.AddNode(model.Node{
			ID:              aid,
			Type:            model.TypeAgent,
			Name:            a.Name,
			Provider:        "github",
			Environment:     env,
			Owner:           a.Owner,
			Account:         ex.Org,
			InternetExposed: a.InternetExposed,
			Source:          source,
			Attributes: map[string]any{
				"harness":     a.Harness,
				"repo":        a.Repo,
				"description": a.Description,
			},
		})
		for _, m := range a.MCPServers {
			mid := refWithPrefix(m, "mcp")
			if mid == "" {
				continue
			}
			if !g.HasNode(mid) {
				g.AddNode(model.Node{ID: mid, Type: model.TypeMCPServer, Name: nameFromID(mid), Provider: "mcp", Source: source})
			}
			g.AddEdge(model.Edge{
				From:     aid,
				To:       mid,
				Type:     "uses",
				Evidence: fmt.Sprintf("agent %s uses MCP server %s", a.Name, mid),
				Source:   source,
			})
		}
		for _, c := range a.Credentials {
			cid := credentialRef(c)
			if cid == "" {
				continue
			}
			ensureCredential(g, cid, source)
			g.AddEdge(model.Edge{
				From:     aid,
				To:       cid,
				Type:     "has_credential",
				Evidence: fmt.Sprintf("agent %s has credential %s", a.Name, cid),
				Source:   source,
			})
		}
		for _, w := range a.Workflows {
			wid := refWithPrefix(w, "workflow")
			if wid == "" {
				continue
			}
			if !g.HasNode(wid) {
				g.AddNode(model.Node{ID: wid, Type: model.TypeWorkflow, Name: nameFromID(wid), Provider: "github", Environment: env, Source: source})
			}
			g.AddEdge(model.Edge{
				From:     aid,
				To:       wid,
				Type:     "uses",
				Evidence: fmt.Sprintf("agent %s uses workflow %s", a.Name, wid),
				Source:   source,
			})
		}
	}
	return nil
}

func sensitiveLabel(sensitive bool) string {
	if sensitive {
		return "high"
	}
	return ""
}
