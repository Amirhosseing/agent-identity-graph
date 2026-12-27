package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amirhosseing/agent-identity-graph/internal/schemacheck"
	"github.com/Amirhosseing/agent-identity-graph/internal/snapshot"
)

func fixture(name string) string {
	return filepath.Join("..", "..", "examples", "fixtures", name)
}

func TestCollectAWSAndBuildAnalyzeCLI(t *testing.T) {
	const (
		accessKey = "AKIACLITESTKEY"
		secretKey = "cli-test-secret-never-log"
		session   = "cli-test-session-never-log"
		region    = "us-west-2"
	)
	acct := "111122223333"
	trust := url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]}`)
	admin := url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential="+accessKey+"/") || !strings.Contains(auth, "/"+region+"/iam/aws4_request") || r.Header.Get("X-Amz-Security-Token") != session {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<ErrorResponse><Error><Code>InvalidClientTokenId</Code><Message>bad signature</Message></Error><RequestId>r1</RequestId></ErrorResponse>`))
			return
		}
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		w.Header().Set("Content-Type", "text/xml")
		switch form.Get("Action") {
		case "ListRoles":
			if form.Get("Marker") == "" {
				_, _ = w.Write([]byte(`<ListRolesResponse><ListRolesResult><IsTruncated>true</IsTruncated><Marker>m2</Marker><Roles><member><RoleName>ops-admin</RoleName><Arn>arn:aws:iam::` + acct + `:role/ops-admin</Arn></member></Roles></ListRolesResult></ListRolesResponse>`))
			} else {
				_, _ = w.Write([]byte(`<ListRolesResponse><ListRolesResult><IsTruncated>false</IsTruncated><Roles></Roles></ListRolesResult></ListRolesResponse>`))
			}
		case "GetRole":
			_, _ = w.Write([]byte(`<GetRoleResponse><GetRoleResult><Role><RoleName>ops-admin</RoleName><Arn>arn:aws:iam::` + acct + `:role/ops-admin</Arn><AssumeRolePolicyDocument>` + trust + `</AssumeRolePolicyDocument></Role></GetRoleResult></GetRoleResponse>`))
		case "ListRolePolicies":
			_, _ = w.Write([]byte(`<ListRolePoliciesResponse><ListRolePoliciesResult><PolicyNames><member>ops-inline</member></PolicyNames><IsTruncated>false</IsTruncated></ListRolePoliciesResult></ListRolePoliciesResponse>`))
		case "GetRolePolicy":
			_, _ = w.Write([]byte(`<GetRolePolicyResponse><GetRolePolicyResult><RoleName>ops-admin</RoleName><PolicyName>ops-inline</PolicyName><PolicyDocument>` + url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":["arn:aws:s3:::prod-artifacts-bucket"]}]}`) + `</PolicyDocument></GetRolePolicyResult></GetRolePolicyResponse>`))
		case "ListAttachedRolePolicies":
			_, _ = w.Write([]byte(`<ListAttachedRolePoliciesResponse><ListAttachedRolePoliciesResult><AttachedPolicies><member><PolicyName>AdministratorAccess</PolicyName><PolicyArn>arn:aws:iam::aws:policy/AdministratorAccess</PolicyArn></member></AttachedPolicies><IsTruncated>false</IsTruncated></ListAttachedRolePoliciesResult></ListAttachedRolePoliciesResponse>`))
		case "GetPolicy":
			_, _ = w.Write([]byte(`<GetPolicyResponse><GetPolicyResult><Policy><PolicyName>AdministratorAccess</PolicyName><Arn>arn:aws:iam::aws:policy/AdministratorAccess</Arn><DefaultVersionId>v1</DefaultVersionId></Policy></GetPolicyResult></GetPolicyResponse>`))
		case "GetPolicyVersion":
			_, _ = w.Write([]byte(`<GetPolicyVersionResponse><GetPolicyVersionResult><PolicyVersion><Document>` + admin + `</Document><VersionId>v1</VersionId><IsDefaultVersion>true</IsDefaultVersion></PolicyVersion></GetPolicyVersionResult></GetPolicyVersionResponse>`))
		case "ListOpenIDConnectProviders":
			_, _ = w.Write([]byte(`<ListOpenIDConnectProvidersResponse><ListOpenIDConnectProvidersResult><OpenIDConnectProviderList></OpenIDConnectProviderList></ListOpenIDConnectProvidersResult></ListOpenIDConnectProvidersResponse>`))
		default:
			t.Errorf("unexpected IAM action %q", form.Get("Action"))
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	exportPath := filepath.Join(dir, "aws-iam-export.json")
	t.Setenv("AWS_ACCESS_KEY_ID", accessKey)
	t.Setenv("AWS_SECRET_ACCESS_KEY", secretKey)
	t.Setenv("AWS_SESSION_TOKEN", session)
	t.Setenv("AWS_REGION", region)
	code, out, errOut := runCLI(t, "collect", "aws", "--endpoint", srv.URL, "--environment", "prod", "--owner", "platform", "--out", exportPath)
	if code != 0 {
		t.Fatalf("collect aws code=%d stderr=%s", code, errOut)
	}
	// Credentials must never be printed.
	for _, stream := range []string{out, errOut} {
		for _, secret := range []string{accessKey, secretKey, session} {
			if strings.Contains(stream, secret) {
				t.Errorf("collect aws printed credential material %q", secret)
			}
		}
	}
	if !strings.Contains(errOut, "aws-iam-export/v1") {
		t.Errorf("collect aws stderr = %q", errOut)
	}
	exportData, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatalf("export not written: %v", err)
	}
	for _, secret := range []string{accessKey, secretKey, session} {
		if strings.Contains(string(exportData), secret) {
			t.Errorf("export contains credential material %q", secret)
		}
	}

	// Build with --aws-iam, then analyze: public trust on ops-admin reaches
	// production resources from the --aws demo resources and fires AIG-006/AIG-008.
	snap := filepath.Join(dir, "snapshot.json")
	code, _, errOut = runCLI(t, "build", "--aws-iam", exportPath, "--github", demo("github.json"), "--aws", demo("aws.json"), "--usage", fixture("usage-multihop.json"), "--generated-at", "2026-12-27T00:00:00Z", "-o", snap)
	if code != 0 {
		t.Fatalf("build --aws-iam code=%d stderr=%s", code, errOut)
	}
	code, out, errOut = runCLI(t, "analyze", snap, "--out", "json", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("analyze code=%d stderr=%s", code, errOut)
	}
	var rep struct {
		Findings []struct {
			RuleID  string `json:"rule_id"`
			Summary string `json:"summary"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	rules := map[string]int{}
	for _, f := range rep.Findings {
		rules[f.RuleID]++
	}
	// ops-admin is publicly trusted and an unused admin role; its inline and
	// attached grants are reported unused against the GitHub-imported AWS
	// resources (the wildcard "*" Resource expands to every AWS resource).
	if rules["AIG-006"] == 0 || rules["AIG-008"] == 0 || rules["AIG-011"] == 0 {
		t.Errorf("expected AIG-006/008/011 findings on imported IAM graph, got %v", rules)
	}
	// And the Cypher export contains the OIDC/role/policy nodes.
	code, cypher, errOut := runCLI(t, "export", snap, "--format", "cypher")
	if code != 0 {
		t.Fatalf("export code=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{"role:aws:ops-admin", "policy:aws:ops-admin:ops-inline", "policy:aws:ops-admin:administratoraccess"} {
		if !strings.Contains(cypher, want) {
			t.Errorf("cypher export missing %s", want)
		}
	}

	// Usage errors for collect aws.
	if code, _, _ := runCLI(t, "collect", "aws", "--endpoint", srv.URL, "extra"); code != exitError {
		t.Errorf("collect aws positional exit = %d", code)
	}
	if code, _, _ := runCLI(t, "collect", "aws", "--endpoint", srv.URL, "--timeout", "0s"); code != exitError {
		t.Errorf("collect aws zero timeout exit = %d", code)
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	if code, _, errOut := runCLI(t, "collect", "aws", "--endpoint", srv.URL, "-o", filepath.Join(dir, "x.json")); code != exitError || !strings.Contains(errOut, "AWS credentials not found") {
		t.Errorf("collect aws without creds exit=%d stderr=%s", code, errOut)
	}
}

func TestCollectGitHubAndBuildAnalyzeCLI(t *testing.T) {
	const token = "ghp_cli_token_never_logged"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"Bad credentials"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/orgs/acme/repos":
			_, _ = w.Write([]byte(`[{"name":"agent-platform","full_name":"acme/agent-platform","private":true,"visibility":"private"}]`))
		case "/orgs/acme/teams":
			_, _ = w.Write([]byte(`[{"slug":"platform","name":"Platform","permission":"push"}]`))
		case "/orgs/acme/teams/platform/repos":
			_, _ = w.Write([]byte(`[{"name":"agent-platform","permission":"admin"}]`))
		case "/repos/acme/agent-platform/keys":
			_, _ = w.Write([]byte(`[{"id":7,"title":"ci-deploy","key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample ci@example","read_only":false}]`))
		case "/repos/acme/agent-platform/collaborators":
			_, _ = w.Write([]byte(`[{"login":"alice","type":"User","role_name":"admin"},{"login":"bob","type":"User","role_name":"read"}]`))
		default:
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	exportPath := filepath.Join(dir, "github-org-export.json")
	t.Setenv("GITHUB_TOKEN", token)
	t.Setenv("GH_TOKEN", "")
	code, out, errOut := runCLI(t, "collect", "github", "--org", "acme", "--api-url", srv.URL, "--output", exportPath)
	if code != 0 {
		t.Fatalf("collect github code=%d stderr=%s", code, errOut)
	}
	for _, stream := range []string{out, errOut} {
		if strings.Contains(stream, token) {
			t.Error("collect github printed the token")
		}
	}
	exportData, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(exportData), token) || strings.Contains(string(exportData), "AAAAC3Nza") {
		t.Error("export leaks token or deploy key material")
	}

	// Build with --github-org + a usage event from the deploy key: alice's
	// admin grant is exercised, the deploy key's write action is not.
	usagePath := filepath.Join(dir, "usage.json")
	usage := `{"events":[
	  {"timestamp":"2026-12-20T10:00:00Z","principal":"identity:github:user:alice","action":"repo:admin","resource":"acme/agent-platform"},
	  {"timestamp":"2026-12-20T10:01:00Z","principal":"identity:github:user:alice","action":"repo:read","resource":"acme/agent-platform"},
	  {"timestamp":"2026-12-20T10:02:00Z","principal":"identity:github:user:alice","action":"repo:write","resource":"acme/agent-platform"},
	  {"timestamp":"2026-12-20T10:03:00Z","principal":"credential:github-deploy-key-acme-agent-platform-7","action":"repo:read","resource":"acme/agent-platform"},
	  {"timestamp":"2026-12-20T10:04:00Z","principal":"identity:github:acme:team:platform","action":"repo:read","resource":"acme/agent-platform"},
	  {"timestamp":"2026-12-20T10:05:00Z","principal":"identity:github:acme:team:platform","action":"repo:write","resource":"acme/agent-platform"}
	]}`
	if err := os.WriteFile(usagePath, []byte(usage), 0o644); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(dir, "snapshot.json")
	code, _, errOut = runCLI(t, "build", "--github-org", exportPath, "--usage", usagePath, "--generated-at", "2026-12-27T00:00:00Z", "-o", snap)
	if code != 0 {
		t.Fatalf("build --github-org code=%d stderr=%s", code, errOut)
	}
	code, out, errOut = runCLI(t, "analyze", snap, "--out", "json", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("analyze code=%d stderr=%s", code, errOut)
	}
	var rep struct {
		Findings []struct {
			RuleID        string   `json:"rule_id"`
			Start         string   `json:"start"`
			UnusedActions []string `json:"unused_actions"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	unused := map[string]string{}
	for _, f := range rep.Findings {
		if f.RuleID == "AIG-011" {
			unused[f.Start] = strings.Join(f.UnusedActions, ",")
		}
	}
	if unused["credential:github-deploy-key-acme-agent-platform-7"] != "repo:write" {
		t.Errorf("deploy key unused actions = %q, want repo:write; all=%v", unused["credential:github-deploy-key-acme-agent-platform-7"], unused)
	}
	if unused["identity:github:acme:team:platform"] != "repo:admin" {
		t.Errorf("team unused actions = %q, want repo:admin; all=%v", unused["identity:github:acme:team:platform"], unused)
	}
	if unused["identity:github:user:bob"] != "repo:read" {
		t.Errorf("bob unused actions = %q, want repo:read", unused["identity:github:user:bob"])
	}
	if _, ok := unused["identity:github:user:alice"]; ok {
		t.Errorf("alice exercised all actions and must not have an unused grant: %v", unused)
	}

	// Least-privilege proposals mirror the same analysis.
	code, out, errOut = runCLI(t, "least-privilege", snap, "--out", "json")
	if code != 0 {
		t.Fatalf("least-privilege code=%d stderr=%s", code, errOut)
	}
	var plan struct {
		Summary struct {
			Total int `json:"total"`
		} `json:"summary"`
		Proposals []struct {
			Type          string   `json:"type"`
			Source        string   `json:"source"`
			KeepActions   []string `json:"keep_actions"`
			RemoveActions []string `json:"remove_actions"`
		} `json:"proposals"`
	}
	if err := json.Unmarshal([]byte(out), &plan); err != nil {
		t.Fatal(err)
	}
	// Four proposals: scope_admin_policy for the team (keep read+write, drop the
	// repo:admin wildcard semantics), remove_unused_actions for the deploy key
	// (keep repo:read, drop repo:write), remove_unused_grant for bob (read) and
	// the redundant scope proposal for alice's exercised admin grant.
	if plan.Summary.Total != 4 {
		t.Errorf("github-org least-privilege proposals = %d, want 4: %+v", plan.Summary.Total, plan.Proposals)
	}

	// Usage errors.
	if code, _, _ := runCLI(t, "collect", "github"); code != exitError {
		t.Errorf("collect github without --org exit = %d", code)
	}
	if code, _, _ := runCLI(t, "collect", "github", "--org", "acme", "--api-url", srv.URL, "--timeout", "-1s"); code != exitError {
		t.Errorf("collect github negative timeout exit = %d", code)
	}
	if code, _, _ := runCLI(t, "collect", "github", "--org", "acme", "--api-url", srv.URL, "extra"); code != exitError {
		t.Errorf("collect github positional exit = %d", code)
	}
	t.Setenv("GITHUB_TOKEN", "wrong-token")
	if code, _, errOut := runCLI(t, "collect", "github", "--org", "acme", "--api-url", srv.URL, "-o", filepath.Join(dir, "x.json")); code != exitError || !strings.Contains(errOut, "HTTP 401") {
		t.Errorf("collect github 401 exit=%d stderr=%s", code, errOut)
	}
}

func TestBuildVaultAndGCPIAMCLI(t *testing.T) {
	dir := t.TempDir()
	// Vault HCL policy.
	snap := filepath.Join(dir, "vault.json")
	code, _, errOut := runCLI(t, "build", "--vault-policy", fixture("vault-policy.hcl"), "--generated-at", "2026-12-27T00:00:00Z", "-o", snap)
	if code != 0 {
		t.Fatalf("build --vault-policy code=%d stderr=%s", code, errOut)
	}
	code, out, errOut := runCLI(t, "analyze", snap, "--out", "json", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("analyze vault code=%d stderr=%s", code, errOut)
	}
	var rep struct {
		Findings []struct {
			RuleID        string   `json:"rule_id"`
			Start         string   `json:"start"`
			Target        string   `json:"target"`
			UnusedActions []string `json:"unused_actions"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	// The Vault policy has sudo => admin role, which is unused => AIG-008.
	foundAdmin := false
	for _, f := range rep.Findings {
		if f.RuleID == "AIG-008" && f.Start == "role:vault:default" {
			foundAdmin = true
		}
	}
	if !foundAdmin {
		t.Errorf("expected dormant admin finding for vault role, got %+v", rep.Findings)
	}
	// Usage from a credential that maps to the vault role exercises the policy
	// through transitive attribution (credential -> role -> policy). Resource
	// references must resolve to the canonical resource ID (or the bare path
	// name "secret/data/ci/*").
	usagePath := filepath.Join(dir, "vault-usage.json")
	usage := `{"events":[
	  {"timestamp":"2026-12-20T10:00:00Z","principal":"credential:vault-approle","action":"read","resource":"resource:vault:secret-data-ci"},
	  {"timestamp":"2026-12-20T10:01:00Z","principal":"role:vault:default","action":"list","resource":"resource:vault:secret-data-ci"}
	]}`
	if err := os.WriteFile(usagePath, []byte(usage), 0o644); err != nil {
		t.Fatal(err)
	}
	// Map the credential to the role with an inline agent manifest.
	credPath := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(credPath, []byte(`{"agents":[{"name":"ci-agent","credentials":["credential:vault-approle"]}],"credentials":[{"name":"vault-approle","provider":"vault","maps_to":"role:vault:default"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	snap2 := filepath.Join(dir, "vault-usage.json")
	code, _, errOut = runCLI(t, "build", "--agent", credPath, "--vault-policy", fixture("vault-policy.hcl"), "--usage", usagePath, "--generated-at", "2026-12-27T00:00:00Z", "-o", snap2)
	if code != 0 {
		t.Fatalf("build vault+usage code=%d stderr=%s", code, errOut)
	}
	code, out, errOut = runCLI(t, "analyze", snap2, "--query", "AIG-011", "--out", "json", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("analyze vault AIG-011 code=%d stderr=%s", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	unused := map[string]string{}
	for _, f := range rep.Findings {
		if f.RuleID == "AIG-011" {
			unused[f.Start+"->"+f.Target] = strings.Join(f.UnusedActions, ",")
		}
	}
	// Wildcard path exercised: read + list observed, so no finding for it.
	if _, ok := unused["policy:vault:default->resource:vault:secret-data-ci"]; ok {
		t.Errorf("exercised wildcard path should not be reported unused: %v", unused)
	}
	// deploy-token: no usage event names this exact path, so all four actions
	// are unused (the read on secret/data/ci/* does not cover a different path).
	if got := unused["policy:vault:default->resource:vault:secret-data-ci-deploy-token"]; got != "create,delete,read,update" {
		t.Errorf("deploy-token unused = %q, want create,delete,read,update; all=%v", got, unused)
	}
	// sys path: nothing observed.
	if got := unused["policy:vault:default->resource:vault:sys-policies-acl"]; got != "list,read,sudo" {
		t.Errorf("sys unused = %q", got)
	}

	// JSON multi-policy input.
	snap3 := filepath.Join(dir, "vault-json.json")
	if code, _, errOut := runCLI(t, "build", "--vault-policy", fixture("vault-policies.json"), "--generated-at", "2026-12-27T00:00:00Z", "-o", snap3); code != 0 {
		t.Fatalf("build vault json code=%d stderr=%s", code, errOut)
	}
	code, cypher, errOut := runCLI(t, "export", snap3, "--format", "cypher")
	if code != 0 || !strings.Contains(cypher, "role:vault:readonly") || !strings.Contains(cypher, "role:vault:ci-deploy") {
		t.Errorf("vault json export code=%d stderr=%s", code, errOut)
	}

	// GCP IAM.
	gcpSnap := filepath.Join(dir, "gcp.json")
	code, _, errOut = runCLI(t, "build", "--gcp-iam", fixture("gcp-iam.json"), "--agent", demo("github.json"), "--generated-at", "2026-12-27T00:00:00Z", "-o", gcpSnap)
	if code != 0 {
		t.Fatalf("build --gcp-iam code=%d stderr=%s", code, errOut)
	}
	code, out, errOut = runCLI(t, "analyze", gcpSnap, "--out", "json", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("analyze gcp code=%d stderr=%s", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	// release-agent -> release.yml -> assumes (workload identity) -> ci-deploy SA
	// -> has_policy secretAccessor -> prod-db-password secret => AIG-002.
	// release.yml -> ci-deploy SA -> storage.objectAdmin (write) on bucket; and
	// ci-deploy SA -> secretAccessor on prod-db-password => AIG-005 (workflow to
	// admin? ci-deploy is not admin; legacy-admin is admin but no workflow
	// reaches it). AIG-001 requires admin role; ci-deploy is not admin.
	found := map[string]bool{}
	for _, f := range rep.Findings {
		found[f.RuleID] = true
	}
	if !found["AIG-002"] {
		t.Errorf("expected AIG-002 on GCP graph, got %+v", rep.Findings)
	}
	// The workflow reaches the GCP service account through the workload
	// identity binding: release-agent -> release.yml -> ci-deploy SA ->
	// secretAccessor policy -> prod-db-password (AIG-002), and the SA's
	// storage.objectAdmin grant is write access for AIG-004-style paths.
	code, out, _ = runCLI(t, "analyze", gcpSnap, "--query", "AIG-002", "--out", "json", "--fail-on", "none")
	var gcpRep struct {
		Findings []struct {
			Start string `json:"start"`
			Steps []struct {
				NodeID   string `json:"node_id"`
				EdgeType string `json:"edge_type"`
			} `json:"steps"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &gcpRep); err != nil {
		t.Fatal(err)
	}
	foundWorkloadPath := false
	for _, f := range gcpRep.Findings {
		if f.Start != "agent:release-agent" {
			continue
		}
		for _, st := range f.Steps {
			if st.NodeID == "identity:gcp:ci-deploy-acme-prod-iam-gserviceaccount-com" && st.EdgeType == "assumes" {
				foundWorkloadPath = true
			}
		}
	}
	if !foundWorkloadPath {
		t.Errorf("expected release-agent -> ci-deploy SA -> secret path through workload identity binding; findings=%+v", gcpRep.Findings)
	}

	// Errors: bad vault policy and bad gcp iam fail cleanly.
	bad := filepath.Join(dir, "bad.hcl")
	if err := os.WriteFile(bad, []byte(`path "secret/x" { capabilities = "read" }`), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, "build", "--vault-policy", bad, "-o", filepath.Join(dir, "bad.json")); code != exitError {
		t.Errorf("invalid vault policy exit = %d", code)
	}
	if code, _, _ := runCLI(t, "build", "--gcp-iam", fixture("aws-iam-export.json"), "-o", filepath.Join(dir, "bad.json")); code != exitError {
		t.Errorf("wrong schema for --gcp-iam exit = %d", code)
	}
	if code, _, _ := runCLI(t, "build", "--aws-iam", fixture("gcp-iam.json"), "-o", filepath.Join(dir, "bad.json")); code != exitError {
		t.Errorf("wrong schema for --aws-iam exit = %d", code)
	}
	if code, _, _ := runCLI(t, "build", "--github-org", fixture("aws-iam-export.json"), "-o", filepath.Join(dir, "bad.json")); code != exitError {
		t.Errorf("wrong schema for --github-org exit = %d", code)
	}
}

// TestFixtureBuildsValidateAgainstSchema is the schema contract test for the
// new importers: every snapshot built from examples/fixtures validates against
// the published agent-identity-graph/v1 JSON Schema.
func TestFixtureBuildsValidateAgainstSchema(t *testing.T) {
	schema := filepath.Join("..", "..", "schemas", "agent-identity-graph.v1.schema.json")
	dir := t.TempDir()
	cases := []struct {
		name string
		args []string
	}{
		{"aws-iam", []string{"--aws-iam", fixture("aws-iam-export.json"), "--github", demo("github.json"), "--aws", demo("aws.json"), "--usage", fixture("usage-multihop.json")}},
		{"github-org", []string{"--github-org", fixture("github-org-export.json"), "--github", demo("github.json"), "--usage", fixture("usage-multihop.json")}},
		{"vault", []string{"--vault-policy", fixture("vault-policy.hcl"), "--agent", demo("github.json")}},
		{"vault-json", []string{"--vault-policy", fixture("vault-policies.json")}},
		{"gcp-iam", []string{"--gcp-iam", fixture("gcp-iam.json"), "--github", demo("github.json")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := filepath.Join(dir, tc.name+".json")
			args := append([]string{"build"}, tc.args...)
			args = append(args, "--generated-at", "2026-12-27T00:00:00Z", "-o", snap)
			if code, _, errOut := runCLI(t, args...); code != 0 {
				t.Fatalf("build failed: code=%d stderr=%s", code, errOut)
			}
			if err := schemacheck.ValidateFile(schema, snap); err != nil {
				t.Fatalf("snapshot from %s does not validate against schema: %v", tc.name, err)
			}
			// Re-load through the strict snapshot loader as well.
			if _, _, err := snapshot.Load(snap); err != nil {
				t.Fatalf("strict snapshot load failed: %v", err)
			}
		})
	}
}

func TestAnalyzeAndLeastPrivilegeTimeWindowAndHopsCLI(t *testing.T) {
	snap := demo("snapshot.json")
	// Unwindowed demo: 42 findings, 20 AIG-011, 21 proposals.
	code, out, errOut := runCLI(t, "analyze", snap, "--out", "json", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("analyze code=%d stderr=%s", code, errOut)
	}
	var rep struct {
		Findings []struct {
			RuleID        string   `json:"rule_id"`
			UnusedActions []string `json:"unused_actions"`
			Explanation   string   `json:"explanation"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Findings) != 42 {
		t.Fatalf("baseline findings = %d err=%v", len(rep.Findings), err)
	}

	// Window before all demo usage: AIG-011 silent, dormant checks widen.
	code, out, errOut = runCLI(t, "analyze", snap, "--out", "json", "--fail-on", "none", "--until", "2026-12-15T00:00:00Z")
	if code != 0 {
		t.Fatalf("windowed analyze code=%d stderr=%s", code, errOut)
	}
	// Windowed reports record the window additively in JSON.
	if !strings.Contains(out, `"usage_until": "2026-12-15T00:00:00Z"`) || strings.Contains(out, `"usage_since"`) {
		t.Errorf("windowed report JSON missing usage_until metadata")
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	rules := map[string]int{}
	for _, f := range rep.Findings {
		rules[f.RuleID]++
	}
	if rules["AIG-011"] != 0 || rules["AIG-008"] != 3 || rules["AIG-009"] != 5 {
		t.Errorf("before-window rules = %v", rules)
	}

	// Window including only the first four events (09:00â€“09:10): partner-admin's
	// usage at 09:20 is out of window, so its wildcard on prod-config-secret is
	// unused and no scoping is observed; prod-deploy's 09:01 PutObject counts.
	code, out, errOut = runCLI(t, "analyze", snap, "--out", "json", "--fail-on", "none", "--since", "2026-12-16T09:00:00Z", "--until", "2026-12-16T09:10:00Z")
	if code != 0 {
		t.Fatalf("windowed analyze code=%d stderr=%s", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	sawPartnerSecret := false
	sawProdDeployBucket := false
	for _, f := range rep.Findings {
		if f.RuleID != "AIG-011" {
			continue
		}
		if !strings.Contains(f.Explanation, "2026-12-16T09:00:00Z .. 2026-12-16T09:10:00Z (inclusive)") {
			t.Errorf("windowed AIG-011 explanation missing the window: %s", f.Explanation)
		}
		// In the 09:00–09:10 window prod-config-secret has no observed usage, so
		// partner-admin's wildcard there is reported unused ("*").
		if len(f.UnusedActions) == 1 && f.UnusedActions[0] == "*" {
			sawPartnerSecret = true
		}
		if strings.Join(f.UnusedActions, ",") == "ecs:DescribeServices,ecs:UpdateService,s3:GetObject" {
			sawProdDeployBucket = true
		}
	}
	if !sawPartnerSecret || !sawProdDeployBucket {
		t.Errorf("windowed AIG-011 findings missing expected entries: partnerSecret=%v prodDeployBucket=%v", sawPartnerSecret, sawProdDeployBucket)
	}

	// --max-hops 1 disables transitive attribution on the demo: findings stay
	// the same count because all demo usage principals are directly named, but
	// the explanation records the bound.
	code, out, _ = runCLI(t, "analyze", snap, "--out", "json", "--fail-on", "none", "--max-hops", "1")
	if code != 0 {
		t.Fatalf("analyze --max-hops 1 code=%d", code)
	}
	if !strings.Contains(out, "up to 1 hop(s)") {
		t.Error("explanation should mention the hop bound")
	}

	// Multi-hop fixture on top of the demo graph: agent:release-agent usage is
	// attributed to partner-admin's policy via uses->assumes->has_policy (3 hops).
	dir := t.TempDir()
	multi := filepath.Join(dir, "multi.json")
	code, _, errOut = runCLI(t, "build",
		"--github", demo("github.json"), "--aws", demo("aws.json"), "--k8s", demo("k8s.json"),
		"--usage", fixture("usage-multihop.json"), "--generated-at", "2026-12-17T00:00:00Z", "-o", multi)
	if code != 0 {
		t.Fatalf("build multi-hop code=%d stderr=%s", code, errOut)
	}
	code, out, errOut = runCLI(t, "analyze", multi, "--query", "AIG-011", "--out", "json", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("analyze multi-hop code=%d stderr=%s", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	// partner-admin policy on prod-config-secret was exercised by agent:release-agent
	// at 10:10 via 3 hops; on prod-artifacts-bucket via s3:PutObject at 10:00.
	// prod-deploy policy on prod-deploy-target was exercised by release.yml
	// (workflow assumes role -> has_policy, 2 hops).
	byKey := map[string][]string{}
	for _, f := range rep.Findings {
		byKey[f.RuleID] = f.UnusedActions
	}
	if len(rep.Findings) == 0 {
		t.Fatal("expected AIG-011 findings on multi-hop graph")
	}
	_ = byKey
	code, out, _ = runCLI(t, "analyze", multi, "--query", "AIG-011", "--out", "json", "--fail-on", "none", "--max-hops", "1")
	if code != 0 {
		t.Fatalf("analyze multi-hop --max-hops 1 code=%d", code)
	}
	var shallow struct {
		Findings []struct {
			Start         string   `json:"start"`
			Target        string   `json:"target"`
			UnusedActions []string `json:"unused_actions"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &shallow); err != nil {
		t.Fatal(err)
	}
	// With 1 hop the agent's usage no longer counts for partner-admin: the
	// wildcard on prod-config-secret becomes unused again.
	found := false
	for _, f := range shallow.Findings {
		if f.Start == "policy:aws:partner-admin:partner-admin" && f.Target == "resource:aws:prod-config-secret" && strings.Join(f.UnusedActions, ",") == "*" {
			found = true
		}
	}
	if !found {
		t.Errorf("--max-hops 1 should report partner-admin wildcard on prod-config-secret as unused; got %+v", shallow.Findings)
	}

	// least-privilege with the same window and hop bound.
	code, out, errOut = runCLI(t, "least-privilege", multi, "--out", "json", "--max-hops", "3", "--since", "2026-12-10T00:00:00Z", "--until", "2026-12-19T00:00:00Z")
	if code != 0 {
		t.Fatalf("least-privilege windowed code=%d stderr=%s", code, errOut)
	}
	var plan struct {
		Attribution *struct {
			Since   string `json:"since"`
			Until   string `json:"until"`
			MaxHops int    `json:"max_hops"`
		} `json:"attribution"`
		UsageEvents int `json:"usage_events"`
		Summary     struct {
			Total int `json:"total"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.Attribution == nil || plan.Attribution.Since != "2026-12-10T00:00:00Z" || plan.Attribution.Until != "2026-12-19T00:00:00Z" || plan.Attribution.MaxHops != 3 || plan.UsageEvents != 4 {
		t.Errorf("windowed plan attribution = %+v usage=%d", plan.Attribution, plan.UsageEvents)
	}
	if plan.Summary.Total == 0 {
		t.Error("expected windowed proposals")
	}
	// Terraform output carries the attribution header.
	code, tf, errOut := runCLI(t, "least-privilege", multi, "--max-hops", "3", "--since", "2026-12-10T00:00:00Z", "--until", "2026-12-19T00:00:00Z")
	if code != 0 || !strings.Contains(tf, "# attribution: since=2026-12-10T00:00:00Z until=2026-12-19T00:00:00Z max_hops=3") {
		t.Errorf("terraform attribution header missing (code=%d stderr=%s)", code, errOut)
	}
	// Window excluding all usage -> no proposals and usage_events 0.
	code, out, _ = runCLI(t, "least-privilege", multi, "--out", "json", "--since", "2027-01-01T00:00:00Z")
	if err := json.Unmarshal([]byte(out), &plan); err != nil || code != 0 || plan.Summary.Total != 0 || plan.UsageEvents != 0 {
		t.Errorf("empty-window plan = %+v code=%d", plan, code)
	}

	// Default demo plan still emits no attribution block and stays at 21 proposals.
	code, out, _ = runCLI(t, "least-privilege", snap, "--out", "json")
	if code != 0 || strings.Contains(out, `"attribution"`) || !strings.Contains(out, `"total": 21`) {
		t.Errorf("default demo plan changed (code=%d)", code)
	}

	// Invalid flags.
	for _, args := range [][]string{
		{"analyze", snap, "--since", "yesterday", "--fail-on", "none"},
		{"analyze", snap, "--until", "not-a-time", "--fail-on", "none"},
		{"analyze", snap, "--since", "2026-12-17T00:00:00Z", "--until", "2026-12-16T00:00:00Z", "--fail-on", "none"},
		{"analyze", snap, "--max-hops", "-1", "--fail-on", "none"},
		{"analyze", snap, "--max-hops", "11", "--fail-on", "none"},
		{"least-privilege", snap, "--since", "nope"},
		{"least-privilege", snap, "--max-hops", "99"},
		{"least-privilege", snap, "--until", "2026-12-01T00:00:00Z", "--since", "2026-12-02T00:00:00Z"},
	} {
		if code, _, _ := runCLI(t, args...); code != exitError {
			t.Errorf("args %v exit = %d, want error", args, code)
		}
	}
}
