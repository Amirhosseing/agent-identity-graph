package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/analyze"
)

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string          `json:"name"`
	Version        string          `json:"version"`
	InformationURI string          `json:"informationUri,omitempty"`
	Rules          []sarifRuleDesc `json:"rules"`
}

type sarifRuleDesc struct {
	ID                   string          `json:"id"`
	Name                 string          `json:"name,omitempty"`
	ShortDescription     sarifMessage    `json:"shortDescription"`
	FullDescription      sarifMessage    `json:"fullDescription,omitempty"`
	DefaultConfiguration sarifRuleConfig `json:"defaultConfiguration"`
	Properties           map[string]any  `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

func sarifLevel(sev string) string {
	switch strings.ToLower(sev) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	case "low":
		return "note"
	default:
		return "none"
	}
}

// RenderSARIF renders SARIF 2.1.0 for graph findings.
func RenderSARIF(r Report) (string, error) {
	queries := analyze.Queries()
	ruleIndex := map[string]int{}
	descs := make([]sarifRuleDesc, 0, len(queries))
	for i, q := range queries {
		ruleIndex[q.ID] = i
		descs = append(descs, sarifRuleDesc{
			ID:                   q.ID,
			Name:                 q.ID,
			ShortDescription:     sarifMessage{Text: q.Title},
			FullDescription:      sarifMessage{Text: q.Description},
			DefaultConfiguration: sarifRuleConfig{Level: sarifLevel(q.Severity)},
			Properties: map[string]any{
				"severity": q.Severity,
				"tags":     q.Tags,
			},
		})
	}
	results := make([]sarifResult, 0, len(r.Findings))
	for _, f := range r.Findings {
		idx, ok := ruleIndex[f.RuleID]
		if !ok {
			continue
		}
		sum := sha256.Sum256([]byte(f.ID + "|" + f.Start + "|" + f.Target))
		results = append(results, sarifResult{
			RuleID:    f.RuleID,
			RuleIndex: idx,
			Level:     sarifLevel(f.Severity),
			Message:   sarifMessage{Text: f.Summary + " — " + analyze.PathString(f.Steps)},
			PartialFingerprints: map[string]string{
				"agentIdentityGraph/v1": hex.EncodeToString(sum[:8]),
			},
			Properties: map[string]any{
				"findingId":   f.ID,
				"severity":    f.Severity,
				"path":        analyze.PathString(f.Steps),
				"start":       f.Start,
				"target":      f.Target,
				"remediation": f.Remediation,
				"tags":        f.Tags,
				"steps":       f.Steps,
			},
		})
	}
	log := sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "agent-identity-graph",
				Version:        r.Version,
				InformationURI: "https://github.com/Amirhosseing/agent-identity-graph",
				Rules:          descs,
			}},
			Results: results,
		}},
	}
	b, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}
