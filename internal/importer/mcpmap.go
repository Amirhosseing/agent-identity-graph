package importer

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// ImportMCPMap imports an MCPMap inventory (mcpmap.inventory/v1) as external
// attack-surface nodes: MCP servers + discovered tools, A2A agents and OAuth
// metadata resources. Imported nodes use an "mcpmap-" ID prefix so external
// endpoints are never silently merged with internal graph nodes that happen to
// share a display name. Reachable (probed) assets are marked internet_exposed.
func ImportMCPMap(g *model.Graph, data []byte, source string) error {
	var inv mcpmapInventory
	if err := json.Unmarshal(data, &inv); err != nil {
		return fmt.Errorf("parse MCPMap inventory: %w", err)
	}
	if inv.Schema != "mcpmap.inventory/v1" {
		return fmt.Errorf("unsupported MCPMap inventory schema %q (want mcpmap.inventory/v1)", inv.Schema)
	}
	addSource(g, source)
	// Exact URL matches against already-imported internal MCP servers/agents are
	// the only automatic correlation performed; otherwise external nodes keep
	// their mcpmap- prefix and are never merged by display name alone.
	mcpByURL := map[string][]string{}
	agentByURL := map[string][]string{}
	for id, n := range g.Nodes {
		key := normalizeURL(n.AttrString("url"))
		if key == "" {
			continue
		}
		switch n.Type {
		case model.TypeMCPServer:
			mcpByURL[key] = append(mcpByURL[key], id)
		case model.TypeAgent:
			agentByURL[key] = append(agentByURL[key], id)
		}
	}
	for k := range mcpByURL {
		sort.Strings(mcpByURL[k])
	}
	for k := range agentByURL {
		sort.Strings(agentByURL[k])
	}
	for _, a := range inv.Assets {
		if strings.TrimSpace(a.URL) == "" && strings.TrimSpace(a.Host) == "" {
			continue
		}
		key := strings.TrimSpace(a.URL)
		if key == "" {
			key = strings.TrimSpace(a.Host)
		}
		exposed := a.State == "reachable"
		base := mcpmapBaseAttributes(a)
		switch strings.ToLower(strings.TrimSpace(a.Kind)) {
		case "mcp":
			serverName := ""
			if a.MCP != nil {
				serverName = strings.TrimSpace(a.MCP.ServerName)
			}
			display := serverName
			if display == "" {
				display = firstNonEmpty(a.Host, a.URL)
			} else if a.Host != "" && !strings.EqualFold(a.Host, display) {
				display = display + " (" + a.Host + ")"
			}
			mcpID := ID("mcp", "mcpmap-"+key)
			targetID := mcpID
			serverSlug := Slug("mcpmap-" + key)
			correlated := false
			if ids := mcpByURL[normalizeURL(a.URL)]; len(ids) > 0 {
				targetID = ids[0]
				correlated = true
				if existing := g.Node(targetID); existing != nil && strings.TrimSpace(existing.Name) != "" {
					serverSlug = Slug(existing.Name)
				}
			}
			attrs := cloneAttrs(base)
			if correlated {
				attrs["mcpmap_correlated"] = true
			}
			if a.MCP != nil {
				if a.MCP.ServerName != "" {
					attrs["mcpmap_server_name"] = a.MCP.ServerName
				}
				if a.MCP.ServerVersion != "" {
					attrs["mcpmap_server_version"] = a.MCP.ServerVersion
				}
				if a.MCP.ProtocolVersion != "" {
					attrs["mcpmap_protocol_version"] = a.MCP.ProtocolVersion
				}
				if len(a.MCP.Capabilities) > 0 {
					attrs["mcpmap_capabilities"] = a.MCP.Capabilities
				}
				if len(a.MCP.AuthSchemes) > 0 {
					attrs["mcpmap_auth_schemes"] = a.MCP.AuthSchemes
				}
				attrs["mcpmap_auth_required"] = a.MCP.AuthRequired
				attrs["mcpmap_unauthenticated"] = a.MCP.Unauthenticated
			}
			if correlated {
				g.AddNode(model.Node{
					ID: targetID, Type: model.TypeMCPServer, InternetExposed: exposed, Source: source, Attributes: attrs,
				})
			} else {
				g.AddNode(model.Node{
					ID: mcpID, Type: model.TypeMCPServer, Name: display, Provider: "mcpmap",
					InternetExposed: exposed, Source: source, Attributes: attrs,
				})
			}
			if a.MCP == nil {
				continue
			}
			for _, t := range a.MCP.Tools {
				toolName := strings.TrimSpace(t.Name)
				if toolName == "" {
					continue
				}
				read, write := false, false
				toolAttrs := map[string]any{
					"server":      targetID,
					"mcpmap_url":  a.URL,
					"description": t.Description,
				}
				if t.ReadOnlyHint != nil {
					toolAttrs["read_only_hint"] = *t.ReadOnlyHint
					if *t.ReadOnlyHint {
						read = true
					}
				}
				if t.DestructiveHint != nil {
					toolAttrs["destructive_hint"] = *t.DestructiveHint
					if *t.DestructiveHint {
						write = true
					}
				}
				sensitivity := ""
				if t.DestructiveHint != nil && *t.DestructiveHint {
					sensitivity = "high"
				}
				toolID := "tool:" + serverSlug + "/" + Slug(toolName)
				g.AddNode(model.Node{
					ID: toolID, Type: model.TypeTool, Name: serverSlug + "/" + toolName,
					Provider: "mcpmap", Sensitivity: sensitivity, Source: source, Attributes: toolAttrs,
				})
				g.AddEdge(model.Edge{
					From: targetID, To: toolID, Type: "exposes", Read: read, Write: write,
					Evidence: fmt.Sprintf("MCPMap observed tool %q on %s", toolName, a.URL), Source: source,
				})
			}

		case "a2a":
			display := firstNonEmpty(a.Host, a.URL)
			attrs := cloneAttrs(base)
			if a.A2A != nil {
				if a.A2A.Name != "" {
					display = a.A2A.Name
					if a.Host != "" && !strings.EqualFold(a.Host, display) {
						display = display + " (" + a.Host + ")"
					}
					attrs["mcpmap_a2a_name"] = a.A2A.Name
				}
				if a.A2A.Version != "" {
					attrs["mcpmap_a2a_version"] = a.A2A.Version
				}
				if a.A2A.URL != "" {
					attrs["mcpmap_a2a_url"] = a.A2A.URL
				}
				if len(a.A2A.Skills) > 0 {
					attrs["mcpmap_skills"] = a.A2A.Skills
				}
				if len(a.A2A.SecuritySchemes) > 0 {
					attrs["mcpmap_security_schemes"] = a.A2A.SecuritySchemes
				}
				if len(a.A2A.SecurityRequirements) > 0 {
					attrs["mcpmap_security_requirements"] = a.A2A.SecurityRequirements
				}
			}
			attrs["mcpmap_url"] = a.URL
			if ids := agentByURL[normalizeURL(a.URL)]; len(ids) > 0 {
				attrs["mcpmap_correlated"] = true
				g.AddNode(model.Node{ID: ids[0], Type: model.TypeAgent, InternetExposed: exposed, Source: source, Attributes: attrs})
			} else {
				g.AddNode(model.Node{
					ID: ID("agent", "mcpmap-"+key), Type: model.TypeAgent, Name: display, Provider: "mcpmap",
					InternetExposed: exposed, Source: source, Attributes: attrs,
				})
			}

		case "oauth_metadata":
			attrs := cloneAttrs(base)
			if a.OAuth != nil {
				if a.OAuth.Issuer != "" {
					attrs["mcpmap_issuer"] = a.OAuth.Issuer
				}
				if len(a.OAuth.AuthorizationServers) > 0 {
					attrs["mcpmap_authorization_servers"] = a.OAuth.AuthorizationServers
				}
				if len(a.OAuth.ScopesSupported) > 0 {
					attrs["mcpmap_scopes_supported"] = a.OAuth.ScopesSupported
				}
				if a.OAuth.RegistrationEndpoint != "" {
					attrs["mcpmap_registration_endpoint"] = a.OAuth.RegistrationEndpoint
				}
			}
			g.AddNode(model.Node{
				ID: ID("resource", "mcpmap-"+key), Type: model.TypeResource, Name: firstNonEmpty(a.Host, a.URL),
				Provider: "mcpmap", InternetExposed: exposed, Source: source, Attributes: attrs,
			})
		}
	}
	return nil
}

func mcpmapBaseAttributes(a mcpmapAsset) map[string]any {
	attrs := map[string]any{
		"mcpmap_url":   a.URL,
		"mcpmap_host":  a.Host,
		"mcpmap_kind":  a.Kind,
		"mcpmap_state": a.State,
	}
	if a.Status != 0 {
		attrs["mcpmap_status"] = a.Status
	}
	if len(a.IPs) > 0 {
		attrs["mcpmap_ips"] = a.IPs
	}
	if a.Server != "" {
		attrs["mcpmap_http_server"] = a.Server
	}
	if a.Source != "" {
		attrs["mcpmap_discovery_source"] = a.Source
	}
	if a.ObservedAt != "" {
		attrs["mcpmap_observed_at"] = a.ObservedAt
	}
	if a.Error != "" {
		attrs["mcpmap_error"] = a.Error
	}
	if a.TLS != nil {
		attrs["mcpmap_tls_self_signed"] = a.TLS.SelfSigned
		attrs["mcpmap_tls_expired"] = a.TLS.Expired
		attrs["mcpmap_tls_hostname_valid"] = a.TLS.HostnameValid
		if a.TLS.DaysUntilExpiry != 0 {
			attrs["mcpmap_tls_days_until_expiry"] = a.TLS.DaysUntilExpiry
		}
		if a.TLS.Issuer != "" {
			attrs["mcpmap_tls_issuer"] = a.TLS.Issuer
		}
		if a.TLS.NotAfter != "" {
			attrs["mcpmap_tls_not_after"] = a.TLS.NotAfter
		}
	}
	return attrs
}

func cloneAttrs(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func normalizeURL(u string) string {
	u = strings.TrimSpace(u)
	if u == "" {
		return ""
	}
	return strings.ToLower(strings.TrimRight(u, "/"))
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

type mcpmapInventory struct {
	Schema      string        `json:"schema"`
	GeneratedAt string        `json:"generated_at,omitempty"`
	Engagement  string        `json:"engagement,omitempty"`
	Assets      []mcpmapAsset `json:"assets"`
}

type mcpmapAsset struct {
	ID         string       `json:"id,omitempty"`
	URL        string       `json:"url"`
	Host       string       `json:"host"`
	IPs        []string     `json:"ips,omitempty"`
	Scheme     string       `json:"scheme,omitempty"`
	Port       int          `json:"port,omitempty"`
	Path       string       `json:"path,omitempty"`
	Kind       string       `json:"kind"`
	State      string       `json:"state"`
	Status     int          `json:"status,omitempty"`
	Source     string       `json:"source,omitempty"`
	Server     string       `json:"server,omitempty"`
	ObservedAt string       `json:"observed_at,omitempty"`
	Error      string       `json:"error,omitempty"`
	TLS        *mcpmapTLS   `json:"tls,omitempty"`
	MCP        *mcpmapMCP   `json:"mcp,omitempty"`
	A2A        *mcpmapA2A   `json:"a2a,omitempty"`
	OAuth      *mcpmapOAuth `json:"oauth,omitempty"`
}

type mcpmapTLS struct {
	Issuer          string `json:"issuer,omitempty"`
	NotAfter        string `json:"not_after,omitempty"`
	SelfSigned      bool   `json:"self_signed,omitempty"`
	Expired         bool   `json:"expired,omitempty"`
	HostnameValid   bool   `json:"hostname_valid"`
	DaysUntilExpiry int    `json:"days_until_expiry,omitempty"`
}

type mcpmapMCP struct {
	ServerName      string       `json:"server_name,omitempty"`
	ServerVersion   string       `json:"server_version,omitempty"`
	ProtocolVersion string       `json:"protocol_version,omitempty"`
	Capabilities    []string     `json:"capabilities,omitempty"`
	Tools           []mcpmapTool `json:"tools,omitempty"`
	AuthRequired    bool         `json:"auth_required"`
	Unauthenticated bool         `json:"unauthenticated,omitempty"`
	AuthSchemes     []string     `json:"auth_schemes,omitempty"`
}

type mcpmapTool struct {
	Name            string `json:"name"`
	Description     string `json:"description,omitempty"`
	ReadOnlyHint    *bool  `json:"read_only_hint,omitempty"`
	DestructiveHint *bool  `json:"destructive_hint,omitempty"`
}

type mcpmapA2A struct {
	Name                 string   `json:"name,omitempty"`
	URL                  string   `json:"url,omitempty"`
	Version              string   `json:"version,omitempty"`
	Skills               []string `json:"skills,omitempty"`
	SecuritySchemes      []string `json:"security_schemes,omitempty"`
	SecurityRequirements []string `json:"security_requirements,omitempty"`
}

type mcpmapOAuth struct {
	Issuer               string   `json:"issuer,omitempty"`
	AuthorizationServers []string `json:"authorization_servers,omitempty"`
	ScopesSupported      []string `json:"scopes_supported,omitempty"`
	RegistrationEndpoint string   `json:"registration_endpoint,omitempty"`
}
