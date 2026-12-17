package report

import (
	"bytes"
	"html/template"
	"strings"

	"github.com/Amirhosseing/agent-identity-graph/internal/analyze"
)

type htmlFinding struct {
	ID          string
	Severity    string
	RuleID      string
	Title       string
	Summary     string
	Path        string
	Explanation string
	Remediation string
	Tags        []string
}

type htmlData struct {
	Version  string
	Nodes    int
	Edges    int
	Usage    int
	Queries  int
	Findings int
	Critical int
	High     int
	Medium   int
	Low      int
	Items    []htmlFinding
}

var htmlTemplate = template.Must(template.New("aig").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Agent Identity Graph Report</title>
<style>
:root { --bg:#0b1020; --panel:#121a2f; --line:#24304f; --text:#e7ecf7; --muted:#93a1c0; --crit:#ff5d6c; --high:#ff9252; --med:#ffd166; --low:#6ecbff; --accent:#7dd3fc; --ok:#4ade80; }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--text); font:15px/1.55 ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif; }
main { max-width: 1060px; margin: 0 auto; padding: 40px 24px 80px; }
header { display:flex; justify-content:space-between; align-items:baseline; gap:16px; flex-wrap:wrap; border-bottom:1px solid var(--line); padding-bottom:18px; margin-bottom:24px; }
h1 { margin:0; font-size:26px; letter-spacing:-0.02em; }
.brand { color:var(--accent); }
.version { color:var(--muted); font-size:13px; }
.stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:12px; margin-bottom:26px; }
.stat { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:14px 16px; }
.stat b { display:block; font-size:24px; }
.stat span { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:0.08em; }
.bar { display:flex; gap:8px; flex-wrap:wrap; margin: 0 0 26px; }
.pill { border-radius:999px; padding:4px 10px; font-size:12px; font-weight:700; border:1px solid var(--line); }
.critical { color:var(--crit); border-color:rgba(255,93,108,.4); background:rgba(255,93,108,.08); }
.high { color:var(--high); border-color:rgba(255,146,82,.4); background:rgba(255,146,82,.08); }
.medium { color:var(--med); border-color:rgba(255,209,102,.4); background:rgba(255,209,102,.08); }
.low { color:var(--low); border-color:rgba(110,203,255,.4); background:rgba(110,203,255,.08); }
.finding { background:var(--panel); border:1px solid var(--line); border-left:4px solid var(--line); border-radius:10px; padding:18px 20px; margin-bottom:14px; }
.finding.critical { border-left-color:var(--crit); }
.finding.high { border-left-color:var(--high); }
.finding.medium { border-left-color:var(--med); }
.finding.low { border-left-color:var(--low); }
.finding h2 { margin:0 0 6px; font-size:17px; }
.finding h2 .id { color:var(--accent); font-family:ui-monospace, SFMono-Regular, Consolas, monospace; margin-right:8px; }
.path { margin:10px 0; padding:10px 12px; border-radius:8px; background:#0a0f1c; border:1px solid var(--line); font-family:ui-monospace, SFMono-Regular, Consolas, monospace; font-size:12.5px; overflow-wrap:anywhere; }
.fid { color:var(--muted); font-size:12px; font-family:ui-monospace, SFMono-Regular, Consolas, monospace; }
.meta { color:var(--muted); font-size:12.5px; margin:4px 0 8px; }
.tags { display:flex; gap:6px; flex-wrap:wrap; margin-top:10px; }
.tag { font-size:11.5px; color:#b7c5e3; background:#0a0f1c; border:1px solid var(--line); border-radius:6px; padding:2px 7px; }
.fix { margin-top:10px; padding:10px 12px; border-radius:8px; background:rgba(74,222,128,.06); border:1px solid rgba(74,222,128,.25); }
.fix strong { color:var(--ok); }
.empty { background:rgba(74,222,128,.08); border:1px solid rgba(74,222,128,.35); color:#b9f6ca; border-radius:10px; padding:18px; }
footer { margin-top:32px; color:var(--muted); font-size:12px; border-top:1px solid var(--line); padding-top:14px; }
</style>
</head>
<body>
<main>
<header>
  <h1><span class="brand">Agent Identity</span> Graph</h1>
  <div class="version">v{{.Version}} · blast-radius report</div>
</header>
<section class="stats">
  <div class="stat"><b>{{.Findings}}</b><span>Findings</span></div>
  <div class="stat"><b>{{.Critical}}</b><span>Critical</span></div>
  <div class="stat"><b>{{.High}}</b><span>High</span></div>
  <div class="stat"><b>{{.Nodes}}</b><span>Nodes</span></div>
  <div class="stat"><b>{{.Edges}}</b><span>Edges</span></div>
  <div class="stat"><b>{{.Usage}}</b><span>Usage events</span></div>
</section>
{{if .Findings}}
<div class="bar">
  {{if .Critical}}<span class="pill critical">CRITICAL {{.Critical}}</span>{{end}}
  {{if .High}}<span class="pill high">HIGH {{.High}}</span>{{end}}
  {{if .Medium}}<span class="pill medium">MEDIUM {{.Medium}}</span>{{end}}
  {{if .Low}}<span class="pill low">LOW {{.Low}}</span>{{end}}
</div>
{{range .Items}}
<article class="finding {{.Severity}}">
  <h2><span class="id">{{.RuleID}}</span>{{.Title}}</h2>
  <div class="fid">finding id: {{.ID}}</div>
  <div class="meta">{{.Summary}}</div>
  <div class="path">{{.Path}}</div>
  <p>{{.Explanation}}</p>
  <div class="fix"><strong>Remediation:</strong> {{.Remediation}}</div>
  {{if .Tags}}<div class="tags">{{range .Tags}}<span class="tag">{{.}}</span>{{end}}</div>{{end}}
</article>
{{end}}
{{else}}
<div class="empty">No identity risk paths found across {{.Queries}} queries and {{.Nodes}} graph nodes.</div>
{{end}}
<footer>Generated offline by Agent Identity Graph. Findings are graph-derived leads for authorized security review; verify before changing production IAM.</footer>
</main>
</body>
</html>
`))

// RenderHTML renders a self-contained HTML report.
func RenderHTML(r Report) (string, error) {
	counts := r.Counts()
	data := htmlData{
		Version:  r.Version,
		Nodes:    r.Nodes,
		Edges:    r.Edges,
		Usage:    r.Usage,
		Queries:  r.Queries,
		Findings: len(r.Findings),
		Critical: counts["critical"],
		High:     counts["high"],
		Medium:   counts["medium"],
		Low:      counts["low"],
	}
	for _, f := range r.Findings {
		data.Items = append(data.Items, htmlFinding{
			ID:          f.ID,
			Severity:    f.Severity,
			RuleID:      f.RuleID,
			Title:       f.Title,
			Summary:     f.Summary,
			Path:        analyze.PathString(f.Steps),
			Explanation: f.Explanation,
			Remediation: f.Remediation,
			Tags:        f.Tags,
		})
	}
	var buf bytes.Buffer
	if err := htmlTemplate.Execute(&buf, data); err != nil {
		return "", err
	}
	return strings.TrimLeft(buf.String(), "\n"), nil
}
