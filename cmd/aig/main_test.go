package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amirhosseing/agent-identity-graph/internal/snapshot"
)

func demo(name string) string {
	return filepath.Join("..", "..", "examples", "demo", name)
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code := run(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func buildDemo(t *testing.T, outPath string) {
	t.Helper()
	code, _, errOut := runCLI(t,
		"build",
		"--github", demo("github.json"),
		"--aws", demo("aws.json"),
		"--k8s", demo("k8s.json"),
		"--agent-preflight", demo("agent-preflight-report.json"),
		"--usage", demo("usage.json"),
		"--generated-at", "2026-12-17T00:00:00Z",
		"-o", outPath,
	)
	if code != 0 {
		t.Fatalf("build failed: code=%d stderr=%s", code, errOut)
	}
}

func TestBuildAnalyzeExplainDoctor(t *testing.T) {
	dir := t.TempDir()
	snap1 := filepath.Join(dir, "snap1.json")
	snap2 := filepath.Join(dir, "snap2.json")
	buildDemo(t, snap1)
	buildDemo(t, snap2)
	b1, _ := os.ReadFile(snap1)
	b2, _ := os.ReadFile(snap2)
	if string(b1) != string(b2) {
		t.Fatal("build is not deterministic with fixed --generated-at")
	}

	// Default fail-on=high exits 2 on the demo.
	code, _, _ := runCLI(t, "analyze", snap1)
	if code != exitFindings {
		t.Fatalf("default analyze exit = %d, want %d", code, exitFindings)
	}
	code, out, errOut := runCLI(t, "analyze", snap1, "--out", "json", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("analyze code=%d stderr=%s", code, errOut)
	}
	var rep struct {
		Schema   string `json:"schema"`
		Nodes    int    `json:"nodes"`
		Edges    int    `json:"edges"`
		Queries  int    `json:"queries_run"`
		Findings []struct {
			ID       string `json:"id"`
			RuleID   string `json:"rule_id"`
			Severity string `json:"severity"`
			Title    string `json:"title"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid analyze JSON: %v", err)
	}
	if rep.Schema != "agent-identity-graph.report/v1" || rep.Nodes != 44 || rep.Edges != 56 || rep.Queries != 11 || len(rep.Findings) != 42 {
		t.Fatalf("unexpected analyze report: schema=%s nodes=%d edges=%d queries=%d findings=%d", rep.Schema, rep.Nodes, rep.Edges, rep.Queries, len(rep.Findings))
	}
	findingID := rep.Findings[0].ID
	var publicID string
	for _, f := range rep.Findings {
		if f.RuleID == "AIG-006" {
			publicID = f.ID
		}
	}
	if publicID == "" {
		t.Fatal("no AIG-006 finding in JSON report")
	}

	// Query filter.
	code, out, errOut = runCLI(t, "analyze", snap1, "--query", "AIG-006", "--out", "json", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("filtered analyze code=%d stderr=%s", code, errOut)
	}
	var filtered struct {
		Findings []any `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &filtered); err != nil || len(filtered.Findings) != 5 {
		t.Fatalf("filtered findings = %d, err=%v", len(filtered.Findings), err)
	}

	// Other formats and output files.
	for _, format := range []string{"sarif", "html", "markdown", "text"} {
		code, out, errOut = runCLI(t, "analyze", snap1, "--out", format, "--fail-on", "none")
		if code != 0 {
			t.Errorf("%s analyze code=%d stderr=%s", format, code, errOut)
		}
		if format == "sarif" && !strings.Contains(out, `"version": "2.1.0"`) {
			t.Errorf("SARIF missing version")
		}
		if format == "html" && !strings.Contains(out, "<!doctype html>") {
			t.Errorf("HTML missing doctype")
		}
	}
	htmlPath := filepath.Join(dir, "report.html")
	code, _, errOut = runCLI(t, "analyze", snap1, "--out", "html", "--output", htmlPath, "--fail-on", "none")
	if code != 0 {
		t.Fatalf("html file output code=%d stderr=%s", code, errOut)
	}
	if data, err := os.ReadFile(htmlPath); err != nil || !strings.Contains(string(data), "Agent Identity") {
		t.Errorf("HTML file not written")
	}

	// Explain known and unknown findings.
	code, out, errOut = runCLI(t, "explain", snap1, findingID)
	if code != 0 || !strings.Contains(out, "Path (") || !strings.Contains(out, "Why:") || !strings.Contains(out, "Remediation:") {
		t.Errorf("explain code=%d stderr=%s out=%s", code, errOut, out)
	}
	code, out, _ = runCLI(t, "explain", snap1, publicID, "--json")
	if code != 0 || !strings.Contains(out, `"rule_id": "AIG-006"`) {
		t.Errorf("explain JSON failed: code=%d out=%s", code, out)
	}
	code, _, _ = runCLI(t, "explain", snap1, "AIG-006-00000000")
	if code != exitError {
		t.Errorf("unknown finding exit = %d, want %d", code, exitError)
	}

	// Queries.
	code, out, _ = runCLI(t, "queries")
	if code != 0 || !strings.Contains(out, "AIG-010") || !strings.Contains(out, "AIG-011") || !strings.Contains(out, "11 built-in path queries") {
		t.Errorf("queries output:\n%s", out)
	}
	code, out, _ = runCLI(t, "queries", "--json")
	var qs []map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &qs) != nil || len(qs) != 11 {
		t.Errorf("queries --json bad: code=%d", code)
	}

	// Doctor, inspect, hash.
	code, out, errOut = runCLI(t, "doctor", "--snapshot", snap1)
	if code != 0 || !strings.Contains(out, "query coverage on demo: 11/11") || !strings.Contains(out, "status:     OK") {
		t.Errorf("doctor code=%d stderr=%s\n%s", code, errOut, out)
	}
	code, out, _ = runCLI(t, "snapshot", "inspect", snap1, "--json")
	var insp struct {
		Summary struct {
			Nodes int `json:"nodes"`
			Edges int `json:"edges"`
		} `json:"summary"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &insp) != nil || insp.Summary.Nodes != 44 || insp.Summary.Edges != 56 {
		t.Errorf("inspect output: %s", out)
	}
	code, out, _ = runCLI(t, "snapshot", "hash", snap1)
	if code != 0 || len(strings.TrimSpace(out)) != 64 {
		t.Errorf("hash output = %q (code %d)", out, code)
	}
}

func TestSignVerifyAndVerifiedAnalyze(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "snapshot.json")
	buildDemo(t, snap)
	priv := filepath.Join(dir, "priv.pem")
	pub := filepath.Join(dir, "pub.pem")
	code, out, errOut := runCLI(t, "snapshot", "keygen", "--private", priv, "--public", pub)
	if code != 0 || !strings.Contains(out, "ed25519:") {
		t.Fatalf("keygen code=%d stderr=%s out=%s", code, errOut, out)
	}
	if code, _, _ = runCLI(t, "snapshot", "keygen", "--private", priv, "--public", pub); code != exitError {
		t.Errorf("keygen overwrite should fail without --force")
	}
	code, out, errOut = runCLI(t, "snapshot", "sign", snap, "--key", priv, "--signed-at", "2026-12-17T01:02:03Z")
	if code != 0 || !strings.Contains(out, "signed ") {
		t.Fatalf("sign code=%d stderr=%s out=%s", code, errOut, out)
	}
	code, out, errOut = runCLI(t, "snapshot", "verify", snap, "--key", pub)
	if code != 0 || !strings.Contains(out, "OK:") {
		t.Fatalf("verify code=%d stderr=%s out=%s", code, errOut, out)
	}
	// analyze verifies automatically when --public-key is set and --sig omitted.
	code, _, errOut = runCLI(t, "analyze", snap, "--public-key", pub, "--query", "AIG-006")
	if code != exitFindings {
		t.Errorf("verified analyze exit = %d stderr=%s, want %d", code, errOut, exitFindings)
	}
	// Tamper with the snapshot: both verify and verified analyze must fail.
	data, _ := os.ReadFile(snap)
	tampered := append(data, []byte(" ")...)
	if err := os.WriteFile(snap, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, _ = runCLI(t, "snapshot", "verify", snap, "--key", pub)
	if code != exitError {
		t.Errorf("tampered verify exit = %d, want %d", code, exitError)
	}
	code, _, _ = runCLI(t, "analyze", snap, "--public-key", pub, "--fail-on", "none")
	if code != exitError {
		t.Errorf("tampered verified analyze exit = %d, want %d", code, exitError)
	}
	// --sig without --public-key is ambiguous and must error.
	code, _, _ = runCLI(t, "analyze", snap, "--sig", snap+".sig")
	if code != exitError {
		t.Errorf("sig without public-key exit = %d", code)
	}
}

func TestBuildWithMCPMap(t *testing.T) {
	dir := t.TempDir()
	invPath := filepath.Join(dir, "inventory.json")
	const inv = `{"schema":"mcpmap.inventory/v1","engagement":"TEST","assets":[
	  {"url":"https://mcp.example.test/mcp","host":"mcp.example.test","kind":"mcp","state":"reachable",
	   "mcp":{"server_name":"docs","unauthenticated":true,"tools":[{"name":"search_docs","read_only_hint":true}]}}
	]}`
	if err := os.WriteFile(invPath, []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(dir, "snapshot.json")
	code, _, errOut := runCLI(t, "build", "--mcpmap", invPath, "--generated-at", "2026-12-17T00:00:00Z", "-o", snap)
	if code != 0 {
		t.Fatalf("build --mcpmap code=%d stderr=%s", code, errOut)
	}
	code, out, errOut := runCLI(t, "export", snap, "--format", "cypher")
	if code != 0 {
		t.Fatalf("export code=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{
		"MERGE (n:MCPServer {id: 'mcp:mcpmap-https-mcp-example-test-mcp'})",
		"MERGE (n:Tool {id: 'tool:mcpmap-https-mcp-example-test-mcp/search-docs'})",
		"MERGE (a)-[r:EXPOSES]->(b)",
		"internet_exposed = true",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("cypher export missing %q:\n%s", want, out)
		}
	}
	if code, _, _ := runCLI(t, "build", "--mcpmap", invPath, "-o", filepath.Join(dir, "x.json"), "--mcpmap", filepath.Join(dir, "missing.json")); code != exitError {
		t.Errorf("missing mcpmap file exit = %d", code)
	}
}

func TestExportSigning(t *testing.T) {
	dir := t.TempDir()
	priv := filepath.Join(dir, "aig-private.pem")
	pub := filepath.Join(dir, "aig-public.pem")
	if code, _, errOut := runCLI(t, "snapshot", "keygen", "--private", priv, "--public", pub); code != 0 {
		t.Fatalf("keygen code=%d stderr=%s", code, errOut)
	}
	snap := demo("snapshot.json")
	outFile := filepath.Join(dir, "aig.cypher")
	code, _, errOut := runCLI(t, "export", snap, "--format", "cypher", "-o", outFile, "--sign-key", priv, "--signed-at", "2026-12-17T00:00:00Z")
	if code != 0 {
		t.Fatalf("signed export code=%d stderr=%s", code, errOut)
	}
	sigPath := outFile + ".sig"
	rawSig, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatalf("export signature file missing: %v", err)
	}
	var sig struct {
		Schema    string `json:"schema"`
		Algorithm string `json:"algorithm"`
		KeyID     string `json:"key_id"`
		SignedAt  string `json:"signed_at"`
		File      string `json:"file"`
		SHA256    string `json:"sha256"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(rawSig, &sig); err != nil {
		t.Fatal(err)
	}
	if sig.Schema != "aig.file-signature/v1" || sig.Algorithm != "ed25519" || sig.KeyID == "" || sig.SignedAt != "2026-12-17T00:00:00Z" || sig.File != "aig.cypher" || sig.SHA256 == "" || sig.Signature == "" {
		t.Errorf("export signature = %+v", sig)
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := snapshot.VerifyBytes(data, pub, rawSig)
	if err != nil || verified.KeyID != sig.KeyID {
		t.Errorf("VerifyBytes = %+v, %v", verified, err)
	}
	tampered := append(append([]byte(nil), data...), '\n')
	if _, err := snapshot.VerifyBytes(tampered, pub, rawSig); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Errorf("tampered export error = %v", err)
	}
	// Signing requires a file output.
	if code, _, _ := runCLI(t, "export", snap, "--sign-key", priv); code != exitError {
		t.Errorf("--sign-key without --output exit = %d", code)
	}
	// Invalid format and snapshot signing still work alongside.
	if code, _, _ := runCLI(t, "export", snap, "--format", "xml", "-o", filepath.Join(dir, "x.xml"), "--sign-key", priv); code != exitError {
		t.Errorf("invalid format with sign-key exit = %d", code)
	}
}

func TestCollectK8sCLI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cli-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/apis/rbac.authorization.k8s.io/v1/clusterroles":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"cluster-admin"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}]}`))
		case "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"release-admin"},"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"ServiceAccount","name":"release-agent","namespace":"prod"}]}]}`))
		case "/apis/rbac.authorization.k8s.io/v1/roles", "/apis/rbac.authorization.k8s.io/v1/rolebindings", "/api/v1/serviceaccounts":
			_, _ = w.Write([]byte(`{"items":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	exportPath := filepath.Join(dir, "k8s.json")
	code, _, errOut := runCLI(t, "collect", "k8s", "--api-url", srv.URL, "--token", "cli-token", "--cluster", "prod-cluster", "--environment", "prod", "--owner", "platform", "-o", exportPath)
	if code != 0 {
		t.Fatalf("collect k8s code=%d stderr=%s", code, errOut)
	}
	snapPath := filepath.Join(dir, "snapshot.json")
	code, _, errOut = runCLI(t, "build", "--k8s", exportPath, "--generated-at", "2026-12-17T00:00:00Z", "-o", snapPath)
	if code != 0 {
		t.Fatalf("build from collected k8s code=%d stderr=%s", code, errOut)
	}
	code, out, errOut := runCLI(t, "export", snapPath, "--format", "cypher")
	if code != 0 {
		t.Fatalf("export code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "role:k8s:prod-cluster:cluster:cluster-admin") {
		t.Errorf("collected RBAC role missing from graph:\n%s", out)
	}
	if code, _, _ := runCLI(t, "collect"); code != exitError {
		t.Errorf("collect without subcommand exit = %d", code)
	}
	if code, _, _ := runCLI(t, "collect", "nope"); code != exitError {
		t.Errorf("collect unknown exit = %d", code)
	}
	if code, _, _ := runCLI(t, "collect", "k8s", "--api-url", srv.URL, "--token", "cli-token", "extra"); code != exitError {
		t.Errorf("collect k8s positional exit = %d", code)
	}
	if code, _, _ := runCLI(t, "collect", "k8s", "--api-url", srv.URL, "-o", filepath.Join(dir, "denied.json")); code != exitError {
		t.Errorf("collect k8s unauthorized exit = %d", code)
	}
}

func TestExport(t *testing.T) {
	snap := demo("snapshot.json")
	code, out, errOut := runCLI(t, "export", snap, "--format", "cypher")
	if code != 0 {
		t.Fatalf("export cypher code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "// nodes=44 edges=56 usage_events=7") || strings.Count(out, "MERGE (a)-[r:") != 56 || strings.Count(out, "MERGE (n:") != 44 {
		t.Errorf("cypher export counts wrong:\n%s", out[:min(len(out), 300)])
	}
	outFile := filepath.Join(t.TempDir(), "aig.cypher")
	code, _, errOut = runCLI(t, "export", snap, "--format", "cypher", "-o", outFile)
	if code != 0 {
		t.Fatalf("export file code=%d stderr=%s", code, errOut)
	}
	if data, err := os.ReadFile(outFile); err != nil || string(data) != out {
		t.Errorf("cypher file differs from stdout export: err=%v", err)
	}
	code, out, errOut = runCLI(t, "export", snap, "--format", "json")
	if code != 0 {
		t.Fatalf("export json code=%d stderr=%s", code, errOut)
	}
	var snapOut struct {
		Schema string `json:"schema"`
		Nodes  []any  `json:"nodes"`
		Edges  []any  `json:"edges"`
	}
	if err := json.Unmarshal([]byte(out), &snapOut); err != nil || len(snapOut.Nodes) != 44 || len(snapOut.Edges) != 56 || snapOut.Schema == "" {
		t.Errorf("json export invalid: err=%v nodes=%d edges=%d", err, len(snapOut.Nodes), len(snapOut.Edges))
	}
	if code, _, _ := runCLI(t, "export", snap, "--format", "xml"); code != exitError {
		t.Errorf("invalid format exit = %d", code)
	}
	if code, _, _ := runCLI(t, "export"); code != exitError {
		t.Errorf("export without snapshot exit = %d", code)
	}
	if code, _, _ := runCLI(t, "export", "missing.json"); code != exitError {
		t.Errorf("export missing snapshot exit = %d", code)
	}
	if code, _, _ := runCLI(t, "export", snap, "--sig", snap+".sig"); code != exitError {
		t.Errorf("export --sig without --public-key exit = %d", code)
	}
}

func TestDiffCLI(t *testing.T) {
	dir := t.TempDir()
	oldSnap := filepath.Join(dir, "old.json")
	code, _, errOut := runCLI(t,
		"build",
		"--github", demo("github.json"),
		"--aws", demo("aws.json"),
		"--k8s", demo("k8s.json"),
		"--agent-preflight", demo("agent-preflight-report.json"),
		"--generated-at", "2026-12-17T00:00:00Z",
		"-o", oldSnap,
	)
	if code != 0 {
		t.Fatalf("build without usage failed: code=%d stderr=%s", code, errOut)
	}
	newSnap := demo("snapshot.json")

	// Legacy snapshot (no usage) -> demo snapshot: usage and findings appear.
	code, out, errOut := runCLI(t, "diff", oldSnap, newSnap, "--out", "json")
	if code != 0 {
		t.Fatalf("diff json code=%d stderr=%s", code, errOut)
	}
	var rep struct {
		Schema   string `json:"schema"`
		HasDrift bool   `json:"has_drift"`
		Summary  struct {
			UsageAdded      int `json:"usage_added"`
			FindingsAdded   int `json:"findings_added"`
			NodesAdded      int `json:"nodes_added"`
			FindingsRemoved int `json:"findings_removed"`
		} `json:"summary"`
		Risk struct {
			Direction string `json:"direction"`
			Score     struct {
				Old, New, Delta int
			} `json:"score"`
		} `json:"risk"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid diff JSON: %v\n%s", err, out)
	}
	if rep.Schema != "agent-identity-graph.drift/v1" || !rep.HasDrift || rep.Summary.UsageAdded != 7 || rep.Summary.FindingsAdded != 20 || rep.Summary.FindingsRemoved != 5 || rep.Summary.NodesAdded != 0 {
		t.Errorf("unexpected diff summary: %+v", rep)
	}
	if rep.Risk.Direction != "increased" || rep.Risk.Score.Delta <= 0 {
		t.Errorf("expected increased risk, got %+v", rep.Risk)
	}
	code2, out2, _ := runCLI(t, "diff", oldSnap, newSnap, "--out", "json")
	if code2 != 0 || out2 != out {
		t.Errorf("diff JSON is not deterministic")
	}
	// Text output and gates.
	code, out, errOut = runCLI(t, "diff", oldSnap, newSnap)
	if code != 0 || !strings.Contains(out, "Drift: yes") || !strings.Contains(out, "Added usage events (7):") || !strings.Contains(out, "Risk findings added (20):") || !strings.Contains(out, "Risk findings removed (5):") {
		t.Errorf("diff text code=%d stderr=%s\n%s", code, errOut, out)
	}
	if code, _, _ = runCLI(t, "diff", oldSnap, newSnap, "--fail-on-drift"); code != exitFindings {
		t.Errorf("--fail-on-drift exit = %d, want %d", code, exitFindings)
	}
	if code, _, _ = runCLI(t, "diff", oldSnap, newSnap, "--fail-on-risk"); code != exitFindings {
		t.Errorf("--fail-on-risk exit = %d, want %d", code, exitFindings)
	}
	// Reverse direction: risk decreased, so only --fail-on-drift trips.
	code, out, errOut = runCLI(t, "diff", newSnap, oldSnap, "--out", "json", "--fail-on-risk")
	if code != 0 {
		t.Errorf("reverse --fail-on-risk exit = %d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, `"direction": "decreased"`) {
		t.Errorf("reverse diff should report decreased risk:\n%s", out)
	}
	if code, _, _ = runCLI(t, "diff", newSnap, oldSnap, "--fail-on-drift"); code != exitFindings {
		t.Errorf("reverse --fail-on-drift exit = %d, want %d", code, exitFindings)
	}
	// Identical snapshots: no drift, no failure.
	code, out, errOut = runCLI(t, "diff", newSnap, newSnap, "--out", "json", "--fail-on-drift", "--fail-on-risk")
	if code != 0 || !strings.Contains(out, `"has_drift": false`) || !strings.Contains(out, `"direction": "unchanged"`) {
		t.Errorf("self diff code=%d stderr=%s\n%s", code, errOut, out)
	}
	outFile := filepath.Join(dir, "drift.json")
	code, _, errOut = runCLI(t, "diff", oldSnap, newSnap, "--out", "json", "-o", outFile)
	if code != 0 {
		t.Fatalf("diff file output code=%d stderr=%s", code, errOut)
	}
	if data, err := os.ReadFile(outFile); err != nil || !strings.Contains(string(data), `"agent-identity-graph.drift/v1"`) {
		t.Errorf("diff file not written: %v", err)
	}
	// Usage errors.
	if code, _, _ := runCLI(t, "diff", newSnap, "--out", "json"); code != exitError {
		t.Errorf("diff with one positional exit = %d", code)
	}
	if code, _, _ := runCLI(t, "diff", newSnap, newSnap, "--out", "yaml"); code != exitError {
		t.Errorf("diff invalid --out exit = %d", code)
	}
	if code, _, _ := runCLI(t, "diff", filepath.Join(dir, "missing.json"), newSnap); code != exitError {
		t.Errorf("diff missing snapshot exit = %d", code)
	}
}

func TestLeastPrivilegeCLI(t *testing.T) {
	snap := demo("snapshot.json")
	code, out, errOut := runCLI(t, "least-privilege", snap, "--out", "json")
	if code != 0 {
		t.Fatalf("least-privilege json code=%d stderr=%s", code, errOut)
	}
	var plan struct {
		Schema  string `json:"schema"`
		Tool    string `json:"tool"`
		Summary struct {
			Total      int            `json:"total"`
			ByType     map[string]int `json:"by_type"`
			BySeverity map[string]int `json:"by_severity"`
		} `json:"summary"`
		Proposals []struct {
			ID              string   `json:"id"`
			Type            string   `json:"type"`
			Severity        string   `json:"severity"`
			Rationale       string   `json:"rationale"`
			Source          string   `json:"source"`
			Target          string   `json:"target"`
			KeepActions     []string `json:"keep_actions"`
			RemoveActions   []string `json:"remove_actions"`
			ObservedActions []string `json:"observed_actions"`
		} `json:"proposals"`
	}
	if err := json.Unmarshal([]byte(out), &plan); err != nil {
		t.Fatalf("invalid least-privilege JSON: %v", err)
	}
	if plan.Schema != "agent-identity-graph.least-privilege/v1" || plan.Tool != "aig" || plan.Summary.Total != 21 || len(plan.Proposals) != 21 {
		t.Fatalf("unexpected plan: schema=%s total=%d proposals=%d", plan.Schema, plan.Summary.Total, len(plan.Proposals))
	}
	if plan.Summary.ByType["scope_admin_policy"] != 1 || plan.Summary.ByType["remove_unused_actions"] != 4 || plan.Summary.ByType["remove_unused_grant"] != 16 {
		t.Errorf("by_type = %v", plan.Summary.ByType)
	}
	foundScope := false
	for _, p := range plan.Proposals {
		if p.Type == "scope_admin_policy" && p.Source == "policy:aws:partner-admin:partner-admin" && p.Target == "resource:aws:prod-config-secret" {
			foundScope = true
			if strings.Join(p.KeepActions, ",") != "s3:GetObject" || strings.Join(p.RemoveActions, ",") != "*" || p.Rationale == "" || p.Severity != "high" {
				t.Errorf("scope proposal = %+v", p)
			}
		}
	}
	if !foundScope {
		t.Error("scope_admin_policy proposal for partner-admin not found")
	}
	code2, out2, _ := runCLI(t, "least-privilege", snap, "--out", "json")
	if code2 != 0 || out2 != out {
		t.Error("least-privilege JSON is not deterministic")
	}

	// Default output is Terraform HCL.
	code, tf, errOut := runCLI(t, "least-privilege", snap)
	if code != 0 {
		t.Fatalf("least-privilege terraform code=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{
		"# schema: agent-identity-graph.least-privilege/v1",
		`resource "aws_iam_policy" "partner_admin"`,
		`Action   = ["s3:GetObject"]`,
		`resource "aws_iam_policy" "prod_deploy_policy"`,
		"# [HIGH]", "rationale:",
	} {
		if !strings.Contains(tf, want) {
			t.Errorf("terraform output missing %q", want)
		}
	}
	code, tf2, _ := runCLI(t, "least-privilege", snap, "--out", "terraform")
	if code != 0 || tf2 != tf {
		t.Error("terraform output is not deterministic")
	}
	outFile := filepath.Join(t.TempDir(), "proposals.tf")
	code, _, errOut = runCLI(t, "least-privilege", snap, "--out", "terraform", "-o", outFile)
	if code != 0 || !strings.Contains(errOut, "21 least-privilege proposal(s)") {
		t.Errorf("file output code=%d stderr=%s", code, errOut)
	}
	if data, err := os.ReadFile(outFile); err != nil || string(data) != tf {
		t.Errorf("terraform file differs from stdout: %v", err)
	}

	// Signature verification hook.
	dir := t.TempDir()
	priv := filepath.Join(dir, "priv.pem")
	pub := filepath.Join(dir, "pub.pem")
	if code, _, errOut := runCLI(t, "snapshot", "keygen", "--private", priv, "--public", pub); code != 0 {
		t.Fatalf("keygen failed: %s", errOut)
	}
	snapCopy := filepath.Join(dir, "snapshot.json")
	data, err := os.ReadFile(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snapCopy, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI(t, "snapshot", "sign", snapCopy, "--key", priv, "--signed-at", "2026-12-17T01:02:03Z"); code != 0 {
		t.Fatalf("sign failed: %s", errOut)
	}
	if code, _, errOut := runCLI(t, "least-privilege", snapCopy, "--public-key", pub, "--out", "json"); code != 0 {
		t.Errorf("verified least-privilege code=%d stderr=%s", code, errOut)
	}
	if err := os.WriteFile(snapCopy, append(data, ' '), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, "least-privilege", snapCopy, "--public-key", pub, "--out", "json"); code != exitError {
		t.Errorf("tampered verified least-privilege exit = %d", code)
	}
	if code, _, _ := runCLI(t, "least-privilege", snapCopy, "--sig", snapCopy+".sig"); code != exitError {
		t.Errorf("--sig without --public-key exit = %d", code)
	}

	// Usage errors.
	if code, _, _ := runCLI(t, "least-privilege"); code != exitError {
		t.Errorf("least-privilege without snapshot exit = %d", code)
	}
	if code, _, _ := runCLI(t, "least-privilege", snap, "extra", "--out", "json"); code != exitError {
		t.Errorf("least-privilege extra positional exit = %d", code)
	}
	if code, _, _ := runCLI(t, "least-privilege", snap, "--out", "yaml"); code != exitError {
		t.Errorf("least-privilege invalid --out exit = %d", code)
	}
	if code, _, _ := runCLI(t, "least-privilege", filepath.Join(dir, "missing.json")); code != exitError {
		t.Errorf("least-privilege missing snapshot exit = %d", code)
	}
}

func TestUsageErrors(t *testing.T) {
	if code, _, _ := runCLI(t, "nope"); code != exitError {
		t.Errorf("unknown command exit = %d", code)
	}
	if code, _, _ := runCLI(t, "build"); code != exitError {
		t.Errorf("build without inputs exit = %d", code)
	}
	if code, _, _ := runCLI(t, "analyze"); code != exitError {
		t.Errorf("analyze without snapshot exit = %d", code)
	}
	if code, _, _ := runCLI(t, "analyze", "missing.json"); code != exitError {
		t.Errorf("missing snapshot exit = %d", code)
	}
	if code, out, _ := runCLI(t, "version"); code != 0 || !strings.Contains(out, "aig 0.6.0") {
		t.Errorf("version output: %q", out)
	}
	if code, out, _ := runCLI(t, "help"); code != 0 || !strings.Contains(out, "aig build") || !strings.Contains(out, "diff") || !strings.Contains(out, "least-privilege") {
		t.Errorf("help output missing usage")
	}
}
