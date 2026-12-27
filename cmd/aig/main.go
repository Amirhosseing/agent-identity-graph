// Command aig builds, signs, verifies and analyzes Agent Identity Graph snapshots.
package main

import (
	stdctx "context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Amirhosseing/agent-identity-graph/internal/analyze"
	"github.com/Amirhosseing/agent-identity-graph/internal/collect"
	"github.com/Amirhosseing/agent-identity-graph/internal/drift"
	"github.com/Amirhosseing/agent-identity-graph/internal/grants"
	"github.com/Amirhosseing/agent-identity-graph/internal/importer"
	"github.com/Amirhosseing/agent-identity-graph/internal/leastpriv"
	"github.com/Amirhosseing/agent-identity-graph/internal/model"
	"github.com/Amirhosseing/agent-identity-graph/internal/report"
	"github.com/Amirhosseing/agent-identity-graph/internal/snapshot"
	"github.com/Amirhosseing/agent-identity-graph/internal/version"
)

const (
	exitOK       = 0
	exitError    = 1
	exitFindings = 2
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stdout)
		return exitOK
	}
	cmd := strings.ToLower(args[0])
	rest := args[1:]
	switch cmd {
	case "help", "--help", "-h":
		usage(stdout)
		return exitOK
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "aig "+version.String())
		return exitOK
	case "build":
		return cmdBuild(rest, stdout, stderr)
	case "collect":
		return cmdCollect(rest, stdout, stderr)
	case "analyze":
		return cmdAnalyze(rest, stdout, stderr)
	case "diff":
		return cmdDiff(rest, stdout, stderr)
	case "least-privilege":
		return cmdLeastPrivilege(rest, stdout, stderr)
	case "queries":
		return cmdQueries(rest, stdout, stderr)
	case "export":
		return cmdExport(rest, stdout, stderr)
	case "explain":
		return cmdExplain(rest, stdout, stderr)
	case "snapshot":
		return cmdSnapshot(rest, stdout, stderr)
	case "doctor":
		return cmdDoctor(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "aig: unknown command %q\n\n", args[0])
		usage(stderr)
		return exitError
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `aig — Agent Identity Graph: blast-radius analysis for AI agents and NHIs

Usage:
  aig <command> [flags] [arguments]

Commands:
  build      Build a signed-ready graph snapshot from read-only exports
  collect    Read-only live collectors: k8s, aws (IAM), github (org)
  analyze    Run built-in path queries against a snapshot and render findings
             (optional --since/--until RFC3339 usage window and --max-hops N)
  diff       Compare two snapshots and report node/edge/usage/risk drift
  least-privilege
             Derive scoped policy and unused-grant proposals (Terraform or JSON);
             supports --since/--until and --max-hops like analyze
  queries    List built-in identity path queries
  export     Export a snapshot for Neo4j (Cypher) or canonical snapshot JSON
  explain    Explain one finding and its full graph path
  snapshot   keygen | sign | verify | hash | inspect
  doctor     Validate the example snapshot, queries and demo coverage
  version    Print version information

Build inputs (repeatable flags):
  --github FILE            GitHub/agent manifest export (JSON)
  --aws FILE               AWS IAM roles, trust policies and resources (JSON)
  --aws-iam FILE           AWS IAM collector export (aws-iam-export/v1 from 'aig collect aws')
  --k8s FILE               Kubernetes RBAC export (JSON)
  --agent FILE             Agent/MCP manifest (same schema as GitHub sections)
  --agent-preflight FILE   agent-preflight JSON report
  --mcpmap FILE            MCPMap inventory JSON (mcpmap.inventory/v1; external ASM nodes)
  --github-org FILE        GitHub org collector export (github-org-export/v1 from 'aig collect github')
  --vault-policy FILE      HashiCorp Vault policy (HCL-ish text or JSON)
  --gcp-iam FILE           GCP IAM export (gcp-iam-export/v1: service accounts, workload identity, bindings)
  --usage FILE             Usage events JSON or JSONL (granted vs used)
  -o, --output FILE        Snapshot path (default snapshot.json)
  --generated-at TIME      Fixed RFC3339 timestamp for reproducible snapshots

Examples:
  aig build --github examples/demo/github.json --aws examples/demo/aws.json \
            --k8s examples/demo/k8s.json --usage examples/demo/usage.json \
            -o snapshot.json
  aig snapshot keygen --private aig-private.pem --public aig-public.pem
  aig snapshot sign snapshot.json --key aig-private.pem
  aig analyze snapshot.json --public-key aig-public.pem --sig snapshot.json.sig \
            --out html --output report.html --fail-on high
  aig analyze snapshot.json --out sarif --output aig.sarif --fail-on none
  aig export snapshot.json --format cypher --output aig.cypher
  aig explain snapshot.json AIG-001-xxxxxxxx
  aig diff old-snapshot.json new-snapshot.json --out json --fail-on-drift
  aig least-privilege snapshot.json --out terraform --output proposals.tf

Exit codes:
  0  success
  1  usage/runtime error, failed verification, or unknown finding
  2  analyze findings met the --fail-on threshold, or "aig diff" met
     --fail-on-drift / --fail-on-risk
`)
}

// ---------- helpers ----------

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// parseCommand parses flags and positionals in any order, e.g.
// `analyze snapshot.json --out json` and `analyze --out json snapshot.json`.
func parseCommand(fs *flag.FlagSet, args []string) ([]string, int, error) {
	var flagArgs, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			if strings.Contains(a, "=") {
				continue
			}
			name := strings.TrimLeft(a, "-")
			f := fs.Lookup(name)
			if f == nil {
				continue
			}
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				continue
			}
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		positional = append(positional, a)
	}
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, exitOK, err
		}
		return nil, exitError, err
	}
	return positional, -1, nil
}

func fail(stderr io.Writer, err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	fmt.Fprintf(stderr, "aig: %v\n", err)
	return exitError
}

func writeOutput(path, content string, stdout io.Writer) error {
	if path == "" || path == "-" {
		_, err := io.WriteString(stdout, content)
		return err
	}
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

func readInput(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return data, nil
}

func validFailOn(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "none", "critical", "high", "medium", "low", "info":
		return true
	default:
		return false
	}
}

func validFormat(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "text", "json", "sarif", "markdown", "md", "html":
		return true
	default:
		return false
	}
}

// ---------- build ----------

func cmdBuild(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("build", stderr)
	var githubFiles, awsFiles, awsIAMFiles, k8sFiles, agentFiles, preflightFiles, mcpmapFiles, usageFiles stringList
	var githubOrgFiles, vaultPolicyFiles, gcpIAMFiles stringList
	fs.Var(&githubFiles, "github", "GitHub/agent manifest export JSON (repeatable)")
	fs.Var(&awsFiles, "aws", "AWS IAM export JSON (repeatable)")
	fs.Var(&awsIAMFiles, "aws-iam", "AWS IAM collector export (aws-iam-export/v1; repeatable)")
	fs.Var(&k8sFiles, "k8s", "Kubernetes RBAC export JSON (repeatable)")
	fs.Var(&agentFiles, "agent", "agent/MCP manifest JSON (repeatable)")
	fs.Var(&preflightFiles, "agent-preflight", "agent-preflight JSON report (repeatable)")
	fs.Var(&mcpmapFiles, "mcpmap", "MCPMap inventory JSON (repeatable)")
	fs.Var(&githubOrgFiles, "github-org", "GitHub org collector export (github-org-export/v1; repeatable)")
	fs.Var(&vaultPolicyFiles, "vault-policy", "HashiCorp Vault policy HCL or JSON (repeatable)")
	fs.Var(&gcpIAMFiles, "gcp-iam", "GCP IAM export (gcp-iam-export/v1; repeatable)")
	fs.Var(&usageFiles, "usage", "usage events JSON/JSONL (repeatable)")
	output := fs.String("output", "", "snapshot output path (default snapshot.json)")
	fs.StringVar(output, "o", "", "snapshot output path (alias for --output)")
	generatedAt := fs.String("generated-at", "", "fixed RFC3339 generated_at timestamp for reproducible snapshots")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aig build [flags]")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) > 0 {
		return fail(stderr, fmt.Errorf("build takes no positional arguments (got %q); use --github/--aws/--aws-iam/--k8s/--agent/--agent-preflight/--mcpmap/--github-org/--vault-policy/--gcp-iam/--usage", positional[0]))
	}
	if len(githubFiles)+len(awsFiles)+len(awsIAMFiles)+len(k8sFiles)+len(agentFiles)+len(preflightFiles)+len(mcpmapFiles)+len(githubOrgFiles)+len(vaultPolicyFiles)+len(gcpIAMFiles)+len(usageFiles) == 0 {
		fs.Usage()
		return fail(stderr, fmt.Errorf("no inputs provided"))
	}
	if *output == "" {
		*output = "snapshot.json"
	}
	g := model.NewGraph()
	g.GeneratedAt = strings.TrimSpace(*generatedAt)
	if g.GeneratedAt == "" {
		g.GeneratedAt = time.Now().UTC().Format(time.RFC3339)
	} else if _, err := time.Parse(time.RFC3339, g.GeneratedAt); err != nil {
		return fail(stderr, fmt.Errorf("invalid --generated-at %q (want RFC3339): %w", g.GeneratedAt, err))
	}

	type source struct {
		flag  string
		files []string
		fn    func(*model.Graph, []byte, string) error
	}
	sources := []source{
		{"github", githubFiles, importer.ImportGitHub},
		{"aws", awsFiles, importer.ImportAWS},
		{"aws-iam", awsIAMFiles, importer.ImportAWSIAM},
		{"k8s", k8sFiles, importer.ImportK8s},
		{"agent", agentFiles, importer.ImportGitHub},
		{"agent-preflight", preflightFiles, importer.ImportAgentPreflight},
		{"mcpmap", mcpmapFiles, importer.ImportMCPMap},
		{"github-org", githubOrgFiles, importer.ImportGitHubOrg},
		{"vault-policy", vaultPolicyFiles, importer.ImportVaultPolicy},
		{"gcp-iam", gcpIAMFiles, importer.ImportGCPIAM},
		{"usage", usageFiles, importer.ImportUsage},
	}
	// Usage events resolve ARNs/names against the graph, so import them last.
	for _, src := range sources[:len(sources)-1] {
		for _, file := range src.files {
			data, err := readInput(file)
			if err != nil {
				return fail(stderr, err)
			}
			if err := src.fn(g, data, src.flag+":"+filepath.ToSlash(file)); err != nil {
				return fail(stderr, fmt.Errorf("%s %s: %w", src.flag, file, err))
			}
		}
	}
	g.Finalize()
	for _, file := range usageFiles {
		data, err := readInput(file)
		if err != nil {
			return fail(stderr, err)
		}
		if err := importer.ImportUsage(g, data, "usage:"+filepath.ToSlash(file)); err != nil {
			return fail(stderr, fmt.Errorf("usage %s: %w", file, err))
		}
	}
	if err := snapshot.Save(g, *output); err != nil {
		return fail(stderr, err)
	}
	sum := g.Summarize()
	fmt.Fprintf(stderr, "aig: built snapshot %s — %d nodes, %d edges, %d usage events from %d source(s)\n", *output, sum.Nodes, sum.Edges, sum.UsageEvents, len(g.Sources))
	return exitOK
}

// ---------- collect ----------

func cmdCollect(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: aig collect <collector> [flags]")
		fmt.Fprintln(stderr, "Collectors (all read-only, GET/POST read APIs only, bounded pagination):")
		fmt.Fprintln(stderr, "  k8s     Kubernetes RBAC + ServiceAccounts (writes a --k8s export)")
		fmt.Fprintln(stderr, "  aws     AWS IAM roles, trust/inline/attached policies, OIDC providers (writes an aws-iam-export/v1 for --aws-iam)")
		fmt.Fprintln(stderr, "  github  GitHub org repos, teams, deploy keys and collaborators (writes a github-org-export/v1 for --github-org)")
		return exitError
	}
	switch strings.ToLower(args[0]) {
	case "k8s", "kubernetes":
		return cmdCollectK8s(args[1:], stdout, stderr)
	case "aws", "aws-iam":
		return cmdCollectAWS(args[1:], stdout, stderr)
	case "github", "github-org":
		return cmdCollectGitHub(args[1:], stdout, stderr)
	case "help", "--help", "-h":
		fmt.Fprintln(stdout, "Usage: aig collect <k8s|aws|github> [flags]")
		return exitOK
	default:
		return fail(stderr, fmt.Errorf("unknown collector %q (available: k8s, aws, github)", args[0]))
	}
}

func cmdCollectAWS(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("collect aws", stderr)
	region := fs.String("region", "", "AWS region used for SigV4 signing (default AWS_REGION, then us-east-1)")
	endpoint := fs.String("endpoint", "", "IAM API endpoint override (default https://iam.amazonaws.com; for tests/proxies)")
	environment := fs.String("environment", "", "environment label recorded on imported roles")
	owner := fs.String("owner", "", "owner label recorded on imported roles")
	output := fs.String("output", "aws-iam-export.json", "output export path ('-' for stdout)")
	fs.StringVar(output, "o", "aws-iam-export.json", "output export path (alias for --output)")
	fs.StringVar(output, "out", "aws-iam-export.json", "output export path (alias for --output)")
	maxPages := fs.Int("max-pages", 10, "maximum pages per paginated IAM list call")
	maxRequests := fs.Int("max-requests", 500, "maximum total IAM API requests per run")
	timeout := fs.Duration("timeout", 120*time.Second, "overall collection timeout")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aig collect aws [flags]")
		fmt.Fprintln(stderr, "Read-only AWS IAM collection. Credentials are read only from AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and optional AWS_SESSION_TOKEN; they are never printed or written to the export.")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) > 0 {
		return fail(stderr, fmt.Errorf("collect aws takes no positional arguments (got %q)", positional[0]))
	}
	if *timeout <= 0 {
		return fail(stderr, fmt.Errorf("--timeout must be positive"))
	}
	ctx, cancel := stdctx.WithTimeout(stdctx.Background(), *timeout)
	defer cancel()
	data, warnings, err := collect.CollectAWSIAM(ctx, collect.AWSIAMOptions{
		Region: *region, Endpoint: *endpoint, Environment: *environment, Owner: *owner,
		MaxPages: *maxPages, MaxRequests: *maxRequests,
	})
	for _, w := range warnings {
		fmt.Fprintln(stderr, "warning: "+w)
	}
	if err != nil {
		return fail(stderr, err)
	}
	if err := writeOutput(*output, string(data), stdout); err != nil {
		return fail(stderr, err)
	}
	if *output != "" && *output != "-" {
		fmt.Fprintf(stderr, "aig: wrote read-only AWS IAM export (aws-iam-export/v1) to %s; build it with: aig build --aws-iam %s\n", *output, *output)
	}
	return exitOK
}

func cmdCollectGitHub(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("collect github", stderr)
	org := fs.String("org", "", "GitHub organization login (required)")
	apiURL := fs.String("api-url", "", "GitHub REST API base URL (default https://api.github.com; for GHES or tests)")
	output := fs.String("output", "github-org-export.json", "output export path ('-' for stdout)")
	fs.StringVar(output, "o", "github-org-export.json", "output export path (alias for --output)")
	fs.StringVar(output, "out", "github-org-export.json", "output export path (alias for --output)")
	maxPages := fs.Int("max-pages", 10, "maximum pages for org repos/teams pagination")
	maxRepos := fs.Int("max-repos", 200, "maximum repositories inspected for deploy keys and collaborators")
	maxRequests := fs.Int("max-requests", 1500, "maximum total GitHub API requests per run")
	timeout := fs.Duration("timeout", 180*time.Second, "overall collection timeout")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aig collect github --org NAME [flags]")
		fmt.Fprintln(stderr, "Read-only GitHub organization collection. The token is read only from GITHUB_TOKEN or GH_TOKEN and is never printed or written to the export.")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) > 0 {
		return fail(stderr, fmt.Errorf("collect github takes no positional arguments (got %q)", positional[0]))
	}
	if strings.TrimSpace(*org) == "" {
		return fail(stderr, fmt.Errorf("--org is required"))
	}
	if *timeout <= 0 {
		return fail(stderr, fmt.Errorf("--timeout must be positive"))
	}
	ctx, cancel := stdctx.WithTimeout(stdctx.Background(), *timeout)
	defer cancel()
	data, warnings, err := collect.CollectGitHubOrg(ctx, collect.GitHubOrgOptions{
		Org: *org, APIURL: *apiURL, MaxPages: *maxPages, MaxRepos: *maxRepos, MaxRequests: *maxRequests,
	})
	for _, w := range warnings {
		fmt.Fprintln(stderr, "warning: "+w)
	}
	if err != nil {
		return fail(stderr, err)
	}
	if err := writeOutput(*output, string(data), stdout); err != nil {
		return fail(stderr, err)
	}
	if *output != "" && *output != "-" {
		fmt.Fprintf(stderr, "aig: wrote read-only GitHub org export (github-org-export/v1) to %s; build it with: aig build --github-org %s\n", *output, *output)
	}
	return exitOK
}

func cmdCollectK8s(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("collect k8s", stderr)
	apiURL := fs.String("api-url", "", "Kubernetes API URL (default KUBERNETES_API or in-cluster https://kubernetes.default.svc)")
	token := fs.String("token", "", "bearer token (prefer --token-file or KUBERNETES_TOKEN)")
	tokenFile := fs.String("token-file", "", "file containing a bearer token (default in-cluster service account token when present)")
	caCert := fs.String("ca-cert", "", "PEM CA bundle for the Kubernetes API")
	cluster := fs.String("cluster", "cluster", "cluster name recorded in the export")
	environment := fs.String("environment", "", "environment label recorded in the export")
	owner := fs.String("owner", "", "owner label recorded in the export")
	output := fs.String("output", "k8s-export.json", "output export path ('-' for stdout)")
	fs.StringVar(output, "o", "k8s-export.json", "output export path (alias for --output)")
	fs.StringVar(output, "out", "k8s-export.json", "output export path (alias for --output)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aig collect k8s [flags]")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) > 0 {
		return fail(stderr, fmt.Errorf("collect k8s takes no positional arguments (got %q)", positional[0]))
	}
	data, warnings, err := collect.CollectK8s(stdctx.Background(), collect.K8sOptions{
		APIURL: *apiURL, Token: *token, TokenFile: *tokenFile, CACertFile: *caCert,
		Cluster: *cluster, Environment: *environment, Owner: *owner,
	})
	for _, w := range warnings {
		fmt.Fprintln(stderr, "warning: "+w)
	}
	if err != nil {
		return fail(stderr, err)
	}
	if err := writeOutput(*output, string(data), stdout); err != nil {
		return fail(stderr, err)
	}
	if *output != "" && *output != "-" {
		fmt.Fprintf(stderr, "aig: wrote read-only Kubernetes RBAC export to %s\n", *output)
	}
	return exitOK
}

// ---------- queries ----------

func cmdQueries(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("queries", stderr)
	asJSON := fs.Bool("json", false, "emit JSON")
	output := fs.String("output", "", "write output to file")
	fs.StringVar(output, "o", "", "write output to file (alias)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aig queries [flags]")
		fs.PrintDefaults()
	}
	if _, code, err := parseCommand(fs, args); err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	queries := analyze.Queries()
	if *asJSON {
		b, _ := json.MarshalIndent(queries, "", "  ")
		if err := writeOutput(*output, string(b)+"\n", stdout); err != nil {
			return fail(stderr, err)
		}
		return exitOK
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%-8s %-9s %s\n", "ID", "SEVERITY", "TITLE")
	for _, q := range queries {
		fmt.Fprintf(&b, "%-8s %-9s %s\n", q.ID, q.Severity, q.Title)
	}
	fmt.Fprintf(&b, "\n%d built-in path quer%s\n", len(queries), map[bool]string{true: "y", false: "ies"}[len(queries) == 1])
	if err := writeOutput(*output, b.String(), stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

// ---------- analyze ----------

func loadVerified(snapshotPath, pubKey, sigPath string) (*model.Graph, error) {
	if (pubKey == "") != (sigPath == "") {
		return nil, fmt.Errorf("--public-key and --sig must be provided together")
	}
	if pubKey != "" {
		if _, err := snapshot.VerifyFile(snapshotPath, pubKey, sigPath); err != nil {
			return nil, fmt.Errorf("snapshot signature verification failed: %w", err)
		}
	}
	g, _, err := snapshot.Load(snapshotPath)
	if err != nil {
		return nil, err
	}
	return g, nil
}

func cmdExport(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("export", stderr)
	format := fs.String("format", "cypher", "export format: cypher (Neo4j script) or json (canonical snapshot)")
	output := fs.String("output", "", "write export to file instead of stdout")
	fs.StringVar(output, "o", "", "write export to file (alias for --output)")
	pubKey := fs.String("public-key", "", "verify snapshot signature with this Ed25519 public key before export")
	sigPath := fs.String("sig", "", "detached signature file (default: <snapshot>.sig when --public-key is set)")
	signKey := fs.String("sign-key", "", "optional Ed25519 private key: write a detached signature for the export file (<output>.sig)")
	signedAt := fs.String("signed-at", "", "fixed RFC3339 signing time for --sign-key")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aig export [flags] <snapshot.json>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 1 {
		fs.Usage()
		return exitError
	}
	g, err := loadVerified(positional[0], *pubKey, *sigPath)
	if err != nil {
		return fail(stderr, err)
	}
	if strings.TrimSpace(*signKey) != "" && (strings.TrimSpace(*output) == "" || *output == "-") {
		return fail(stderr, fmt.Errorf("--sign-key requires --output FILE (the export is signed as written)"))
	}
	var content string
	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "cypher", "neo4j":
		content = report.RenderCypher(g)
	case "json":
		b, err := snapshot.Marshal(g)
		if err != nil {
			return fail(stderr, err)
		}
		content = string(b)
	default:
		return fail(stderr, fmt.Errorf("invalid --format %q (want cypher or json)", *format))
	}
	if err := writeOutput(*output, content, stdout); err != nil {
		return fail(stderr, err)
	}
	if strings.TrimSpace(*signKey) != "" {
		now := time.Now().UTC()
		if strings.TrimSpace(*signedAt) != "" {
			t, err := time.Parse(time.RFC3339, *signedAt)
			if err != nil {
				return fail(stderr, fmt.Errorf("invalid --signed-at: %w", err))
			}
			now = t
		}
		sig, err := snapshot.SignBytes(filepath.Base(*output), []byte(content), *signKey, now)
		if err != nil {
			return fail(stderr, err)
		}
		sigFile := *output + ".sig"
		if err := snapshot.WriteFileSignature(sig, sigFile); err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintf(stderr, "aig: export signed (%s), signature written to %s\n", sig.KeyID, sigFile)
	}
	return exitOK
}

func cmdAnalyze(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("analyze", stderr)
	outFmt := fs.String("out", "text", "output format: text, json, sarif, markdown, html")
	output := fs.String("output", "", "write report to file instead of stdout")
	fs.StringVar(output, "o", "", "write report to file (alias for --output)")
	failOn := fs.String("fail-on", "high", "exit 2 if findings meet this severity: critical, high, medium, low, info, none")
	query := fs.String("query", "", "run only one query ID (e.g. AIG-001)")
	pubKey := fs.String("public-key", "", "verify snapshot signature with this Ed25519 public key before analysis")
	sigPath := fs.String("sig", "", "detached signature file (default: <snapshot>.sig when --public-key is set)")
	since := fs.String("since", "", "only consider usage events at or after this RFC3339 timestamp")
	until := fs.String("until", "", "only consider usage events at or before this RFC3339 timestamp")
	maxHops := fs.Int("max-hops", 3, "maximum attribution hops from a grant to owning principals (1-10)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aig analyze [flags] <snapshot.json>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 1 {
		fs.Usage()
		return exitError
	}
	if !validFormat(*outFmt) {
		return fail(stderr, fmt.Errorf("invalid --out %q (want text, json, sarif, markdown or html)", *outFmt))
	}
	if !validFailOn(*failOn) {
		return fail(stderr, fmt.Errorf("invalid --fail-on %q", *failOn))
	}
	snapPath := positional[0]
	verifyPub := strings.TrimSpace(*pubKey)
	verifySig := strings.TrimSpace(*sigPath)
	if verifyPub != "" && verifySig == "" {
		verifySig = snapPath + ".sig"
	}
	if _, err := (grants.Options{Since: *since, Until: *until, MaxHops: *maxHops}).Normalize(); err != nil {
		return fail(stderr, err)
	}
	g, err := loadVerified(snapPath, verifyPub, verifySig)
	if err != nil {
		return fail(stderr, err)
	}
	findings, err := analyze.RunWithOptions(g, *query, analyze.Options{UsageSince: *since, UsageUntil: *until, MaxHops: *maxHops})
	if err != nil {
		return fail(stderr, err)
	}
	rep := report.BuildWithOptions(g, findings, version.Version, report.Options{UsageSince: *since, UsageUntil: *until, MaxHops: *maxHops})
	var content string
	switch strings.ToLower(*outFmt) {
	case "text":
		content = report.RenderText(rep)
	case "json":
		content, err = report.RenderJSON(rep)
	case "sarif":
		content, err = report.RenderSARIF(rep)
	case "markdown", "md":
		content = report.RenderMarkdown(rep)
	case "html":
		content, err = report.RenderHTML(rep)
	}
	if err != nil {
		return fail(stderr, err)
	}
	if err := writeOutput(*output, content, stdout); err != nil {
		return fail(stderr, err)
	}
	if *output != "" && *output != "-" {
		fmt.Fprintf(stderr, "aig: %d finding(s) from %d node(s) and %d edge(s); report written to %s\n", len(findings), rep.Nodes, rep.Edges, *output)
	}
	for _, f := range findings {
		if analyze.MeetsThreshold(f.Severity, *failOn) {
			return exitFindings
		}
	}
	return exitOK
}

// ---------- diff ----------

func validDiffFormat(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "text", "json":
		return true
	default:
		return false
	}
}

func cmdDiff(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("diff", stderr)
	outFmt := fs.String("out", "text", "output format: text or json")
	output := fs.String("output", "", "write report to file instead of stdout")
	fs.StringVar(output, "o", "", "write report to file (alias for --output)")
	failOnDrift := fs.Bool("fail-on-drift", false, "exit 2 if nodes, edges, usage or risk findings changed")
	failOnRisk := fs.Bool("fail-on-risk", false, "exit 2 if the weighted risk score increased")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aig diff [flags] <old.json> <new.json>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 2 {
		fs.Usage()
		return exitError
	}
	if !validDiffFormat(*outFmt) {
		return fail(stderr, fmt.Errorf("invalid --out %q (want text or json)", *outFmt))
	}
	oldG, _, err := snapshot.Load(positional[0])
	if err != nil {
		return fail(stderr, err)
	}
	newG, _, err := snapshot.Load(positional[1])
	if err != nil {
		return fail(stderr, err)
	}
	rep, err := drift.Compare(oldG, newG, drift.NewInput(positional[0], oldG), drift.NewInput(positional[1], newG), version.Version)
	if err != nil {
		return fail(stderr, err)
	}
	var content string
	if strings.EqualFold(strings.TrimSpace(*outFmt), "json") {
		content, err = drift.RenderJSON(rep)
		if err != nil {
			return fail(stderr, err)
		}
	} else {
		content = drift.RenderText(rep)
	}
	if err := writeOutput(*output, content, stdout); err != nil {
		return fail(stderr, err)
	}
	if *output != "" && *output != "-" {
		fmt.Fprintf(stderr, "aig: drift=%v findings %+d; report written to %s\n", rep.HasDrift, rep.Summary.FindingsAdded-rep.Summary.FindingsRemoved, *output)
	}
	if *failOnDrift && (rep.HasDrift || rep.Summary.FindingsAdded > 0 || rep.Summary.FindingsRemoved > 0 || rep.Summary.FindingsSeverityChanged > 0) {
		return exitFindings
	}
	if *failOnRisk && rep.Risk.Direction == "increased" {
		return exitFindings
	}
	return exitOK
}

// ---------- least-privilege ----------

func cmdLeastPrivilege(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("least-privilege", stderr)
	outFmt := fs.String("out", "terraform", "output format: terraform or json")
	output := fs.String("output", "", "write proposals to file instead of stdout")
	fs.StringVar(output, "o", "", "write proposals to file (alias for --output)")
	pubKey := fs.String("public-key", "", "verify snapshot signature with this Ed25519 public key before generating proposals")
	sigPath := fs.String("sig", "", "detached signature file (default: <snapshot>.sig when --public-key is set)")
	since := fs.String("since", "", "only consider usage events at or after this RFC3339 timestamp")
	until := fs.String("until", "", "only consider usage events at or before this RFC3339 timestamp")
	maxHops := fs.Int("max-hops", 3, "maximum attribution hops from a grant to owning principals (1-10)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aig least-privilege [flags] <snapshot.json>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 1 {
		fs.Usage()
		return exitError
	}
	format := strings.ToLower(strings.TrimSpace(*outFmt))
	if format != "terraform" && format != "json" {
		return fail(stderr, fmt.Errorf("invalid --out %q (want terraform or json)", *outFmt))
	}
	snapPath := positional[0]
	verifyPub := strings.TrimSpace(*pubKey)
	verifySig := strings.TrimSpace(*sigPath)
	if verifyPub != "" && verifySig == "" {
		verifySig = snapPath + ".sig"
	}
	g, err := loadVerified(snapPath, verifyPub, verifySig)
	if err != nil {
		return fail(stderr, err)
	}
	plan, err := leastpriv.BuildWithOptions(g, version.Version, grants.Options{Since: *since, Until: *until, MaxHops: *maxHops})
	if err != nil {
		return fail(stderr, err)
	}
	var content string
	if format == "json" {
		content, err = leastpriv.RenderJSON(plan)
		if err != nil {
			return fail(stderr, err)
		}
	} else {
		content = leastpriv.RenderTerraform(g, plan)
	}
	if err := writeOutput(*output, content, stdout); err != nil {
		return fail(stderr, err)
	}
	if *output != "" && *output != "-" {
		fmt.Fprintf(stderr, "aig: %d least-privilege proposal(s); output written to %s\n", plan.Summary.Total, *output)
	}
	return exitOK
}

// ---------- explain ----------

func cmdExplain(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("explain", stderr)
	asJSON := fs.Bool("json", false, "emit finding JSON")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aig explain [flags] <snapshot.json> <finding-id>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 2 {
		fs.Usage()
		return exitError
	}
	g, _, err := snapshot.Load(positional[0])
	if err != nil {
		return fail(stderr, err)
	}
	finding, ok, err := analyze.Explain(g, positional[1])
	if err != nil {
		return fail(stderr, err)
	}
	if !ok {
		return fail(stderr, fmt.Errorf("finding %q not found in snapshot (run analyze --out json to list finding ids)", positional[1]))
	}
	if *asJSON {
		b, _ := json.MarshalIndent(finding, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return exitOK
	}
	fmt.Fprintf(stdout, "%s — %s  %s\n", finding.ID, finding.RuleID, finding.Title)
	fmt.Fprintf(stdout, "Severity: %s\n", finding.Severity)
	if finding.Unused {
		fmt.Fprintln(stdout, "Unused: true")
	}
	fmt.Fprintf(stdout, "\nPath (%d hop%s):\n  %s\n", len(finding.Steps)-1, map[bool]string{true: "", false: "s"}[len(finding.Steps)-1 == 1], analyze.PathString(finding.Steps))
	fmt.Fprintf(stdout, "\nSummary:\n  %s\n", finding.Summary)
	fmt.Fprintf(stdout, "\nWhy:\n  %s\n", finding.Explanation)
	fmt.Fprintf(stdout, "\nRemediation:\n  %s\n", finding.Remediation)
	if len(finding.Tags) > 0 {
		fmt.Fprintf(stdout, "\nTags: %s\n", strings.Join(finding.Tags, ", "))
	}
	fmt.Fprintf(stdout, "\nSteps:\n")
	for i, s := range finding.Steps {
		if i == 0 {
			fmt.Fprintf(stdout, "  %d. %s %q (%s)\n", i+1, s.NodeType, s.NodeName, s.NodeID)
			continue
		}
		extra := ""
		if len(s.EdgeActions) > 0 {
			extra += " actions=" + strings.Join(s.EdgeActions, ",")
		}
		if s.EdgeWrite {
			extra += " write=true"
		}
		if s.EdgeAdmin {
			extra += " admin=true"
		}
		if s.EdgePublic {
			extra += " public=true"
		}
		fmt.Fprintf(stdout, "  %d. --[%s%s]--> %s %q (%s)\n", i+1, s.EdgeType, extra, s.NodeType, s.NodeName, s.NodeID)
		if s.EdgeEvidence != "" {
			fmt.Fprintf(stdout, "       evidence: %s\n", s.EdgeEvidence)
		}
	}
	return exitOK
}

// ---------- snapshot ----------

func cmdSnapshot(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: aig snapshot <keygen|sign|verify|hash|inspect> [flags]")
		return exitError
	}
	sub := strings.ToLower(args[0])
	switch sub {
	case "keygen":
		return cmdSnapshotKeygen(args[1:], stdout, stderr)
	case "sign":
		return cmdSnapshotSign(args[1:], stdout, stderr)
	case "verify":
		return cmdSnapshotVerify(args[1:], stdout, stderr)
	case "hash":
		return cmdSnapshotHash(args[1:], stdout, stderr)
	case "inspect":
		return cmdSnapshotInspect(args[1:], stdout, stderr)
	default:
		return fail(stderr, fmt.Errorf("unknown snapshot subcommand %q", args[0]))
	}
}

func cmdSnapshotKeygen(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("snapshot keygen", stderr)
	priv := fs.String("private", "aig-private.pem", "private key output path (PKCS#8 PEM)")
	pub := fs.String("public", "aig-public.pem", "public key output path (PKIX PEM)")
	force := fs.Bool("force", false, "overwrite existing key files")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aig snapshot keygen [flags]")
		fs.PrintDefaults()
	}
	if _, code, err := parseCommand(fs, args); err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if !*force {
		for _, p := range []string{*priv, *pub} {
			if _, err := os.Stat(p); err == nil {
				return fail(stderr, fmt.Errorf("%s already exists (use --force to overwrite)", p))
			}
		}
	}
	keyID, err := snapshot.GenerateKeypair(*priv, *pub)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "generated Ed25519 keypair\n  private: %s\n  public:  %s\n  key id:  %s\n", *priv, *pub, keyID)
	return exitOK
}

func cmdSnapshotSign(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("snapshot sign", stderr)
	key := fs.String("key", "aig-private.pem", "Ed25519 private key PEM")
	sig := fs.String("sig", "", "signature output path (default <snapshot>.sig)")
	signedAt := fs.String("signed-at", "", "fixed RFC3339 signed_at timestamp")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aig snapshot sign [flags] <snapshot.json>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 1 {
		fs.Usage()
		return exitError
	}
	sigPath := *sig
	if sigPath == "" {
		sigPath = positional[0] + ".sig"
	}
	now := time.Now().UTC()
	if *signedAt != "" {
		t, err := time.Parse(time.RFC3339, *signedAt)
		if err != nil {
			return fail(stderr, fmt.Errorf("invalid --signed-at: %w", err))
		}
		now = t
	}
	out, err := snapshot.SignFile(positional[0], *key, sigPath, now)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "signed %s\n  sig:    %s\n  sha256: %s\n  key id: %s\n", positional[0], sigPath, out.SnapshotSHA256, out.KeyID)
	return exitOK
}

func cmdSnapshotVerify(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("snapshot verify", stderr)
	key := fs.String("key", "aig-public.pem", "Ed25519 public key PEM")
	sig := fs.String("sig", "", "detached signature path (default <snapshot>.sig)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aig snapshot verify [flags] <snapshot.json>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 1 {
		fs.Usage()
		return exitError
	}
	sigPath := *sig
	if sigPath == "" {
		sigPath = positional[0] + ".sig"
	}
	out, err := snapshot.VerifyFile(positional[0], *key, sigPath)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "OK: %s is signed by %s\n  sha256: %s\n  signed: %s\n", positional[0], out.KeyID, out.SnapshotSHA256, out.SignedAt)
	return exitOK
}

func cmdSnapshotHash(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("snapshot hash", stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aig snapshot hash <snapshot.json>")
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 1 {
		fs.Usage()
		return exitError
	}
	data, err := readInput(positional[0])
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintln(stdout, snapshot.HashBytes(data))
	return exitOK
}

func cmdSnapshotInspect(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("snapshot inspect", stderr)
	asJSON := fs.Bool("json", false, "emit JSON summary")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aig snapshot inspect [flags] <snapshot.json>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 1 {
		fs.Usage()
		return exitError
	}
	g, snap, err := snapshot.Load(positional[0])
	if err != nil {
		return fail(stderr, err)
	}
	sum := g.Summarize()
	if *asJSON {
		out := map[string]any{
			"schema":       snap.Schema,
			"generated_at": snap.GeneratedAt,
			"sources":      snap.Sources,
			"summary":      sum,
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return exitOK
	}
	fmt.Fprintf(stdout, "schema:       %s\n", snap.Schema)
	fmt.Fprintf(stdout, "generated_at: %s\n", snap.GeneratedAt)
	fmt.Fprintf(stdout, "sources:      %s\n", strings.Join(snap.Sources, ", "))
	fmt.Fprintf(stdout, "nodes:        %d\n", sum.Nodes)
	for _, typ := range sortedKeys(sum.ByType) {
		fmt.Fprintf(stdout, "  %-12s %d\n", typ+":", sum.ByType[typ])
	}
	fmt.Fprintf(stdout, "edges:        %d\n", sum.Edges)
	fmt.Fprintf(stdout, "usage events: %d\n", sum.UsageEvents)
	return exitOK
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ---------- doctor ----------

func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("doctor", stderr)
	snapPath := fs.String("snapshot", filepath.Join("examples", "demo", "snapshot.json"), "example snapshot to validate")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aig doctor [flags]")
		fs.PrintDefaults()
	}
	if _, code, err := parseCommand(fs, args); err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	g, _, err := snapshot.Load(*snapPath)
	if err != nil {
		fmt.Fprintf(stdout, "FAIL snapshot: %v\n", err)
		return exitError
	}
	findings, err := analyze.Run(g, "")
	if err != nil {
		fmt.Fprintf(stdout, "FAIL analysis: %v\n", err)
		return exitError
	}
	sum := g.Summarize()
	queries := analyze.Queries()
	byQuery := map[string]int{}
	for _, f := range findings {
		byQuery[f.RuleID]++
	}
	fmt.Fprintf(stdout, "snapshot:   %s\n", *snapPath)
	fmt.Fprintf(stdout, "graph:      %d nodes, %d edges, %d usage events\n", sum.Nodes, sum.Edges, sum.UsageEvents)
	fmt.Fprintf(stdout, "queries:    %d built-in\n", len(queries))
	for _, q := range queries {
		fmt.Fprintf(stdout, "  %-8s %-8s findings=%-3d %s\n", q.ID, q.Severity, byQuery[q.ID], q.Title)
	}
	covered := 0
	for _, q := range queries {
		if byQuery[q.ID] > 0 {
			covered++
		}
	}
	fmt.Fprintf(stdout, "query coverage on demo: %d/%d\n", covered, len(queries))
	if covered != len(queries) {
		fmt.Fprintln(stdout, "status:     FAIL (some built-in queries have no demo finding)")
		return exitError
	}
	fmt.Fprintln(stdout, "status:     OK")
	return exitOK
}
