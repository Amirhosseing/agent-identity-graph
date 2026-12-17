package importer

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// AgentPreflightReport mirrors the JSON report emitted by `agent-preflight`.
type AgentPreflightReport struct {
	Target   string             `json:"target"`
	Files    []string           `json:"files"`
	Summary  json.RawMessage    `json:"summary"`
	Findings []PreflightFinding `json:"findings"`
}

type PreflightFinding struct {
	RuleID     string `json:"rule_id"`
	Title      string `json:"title"`
	Severity   string `json:"severity"`
	Message    string `json:"message"`
	Suggestion string `json:"suggestion"`
	File       string `json:"file"`
	Line       int    `json:"line"`
	Server     string `json:"server"`
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 5
	case "high", "error":
		return 4
	case "medium", "warning":
		return 3
	case "low", "note":
		return 2
	default:
		return 1
	}
}

// ImportAgentPreflight imports an agent-preflight JSON report. It creates the
// scanned Agent node and one MCPServer node per server named in findings.
func ImportAgentPreflight(g *model.Graph, data []byte, source string) error {
	var rep AgentPreflightReport
	if err := decodeStrict(data, &rep); err != nil {
		return fmt.Errorf("parse agent-preflight report: %w", err)
	}
	target := strings.TrimSpace(rep.Target)
	base := filepath.Base(filepath.ToSlash(target))
	if base == "." || base == "/" || base == "" || base == "\\" {
		base = "workspace"
	}
	agentID := ID("agent", base)
	maxSev := ""
	maxRank := 0
	servers := map[string]bool{}
	for _, f := range rep.Findings {
		if r := severityRank(f.Severity); r > maxRank {
			maxRank = r
			maxSev = strings.ToLower(strings.TrimSpace(f.Severity))
		}
		if s := strings.TrimSpace(f.Server); s != "" {
			servers[ID("mcp", s)] = true
		}
	}
	addSource(g, source)
	sevs := make([]string, 0, len(servers))
	for s := range servers {
		sevs = append(sevs, s)
	}
	// Deterministic attributes.
	sortStrings(sevs)
	g.AddNode(model.Node{
		ID:       agentID,
		Type:     model.TypeAgent,
		Name:     base,
		Provider: "agent-preflight",
		Source:   source,
		Attributes: map[string]any{
			"preflight_target":       target,
			"preflight_files":        rep.Files,
			"preflight_findings":     len(rep.Findings),
			"preflight_max_severity": maxSev,
			"discovered_mcp_servers": sevs,
		},
	})
	for _, mcpID := range sevs {
		if !g.HasNode(mcpID) {
			g.AddNode(model.Node{
				ID:       mcpID,
				Type:     model.TypeMCPServer,
				Name:     nameFromID(mcpID),
				Provider: "mcp",
				Source:   source,
				Attributes: map[string]any{
					"discovered_by": "agent-preflight",
				},
			})
		}
		g.AddEdge(model.Edge{
			From:     agentID,
			To:       mcpID,
			Type:     "uses",
			Evidence: fmt.Sprintf("agent-preflight report for %s names MCP server %s", target, nameFromID(mcpID)),
			Source:   source,
		})
	}
	return nil
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
