package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Amirhosseing/agent-identity-graph/internal/importer"
	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

func TestNextPageFromLink(t *testing.T) {
	cases := []struct {
		link    string
		current int
		want    int
	}{
		{`<https://api.github.com/orgs/acme/repos?page=2&per_page=100>; rel="next", <https://api.github.com/orgs/acme/repos?page=5&per_page=100>; rel="last"`, 1, 2},
		{`<https://api.github.com/orgs/acme/repos?per_page=100&page=3>; rel="next"`, 2, 3},
		{`<https://api.github.com/orgs/acme/repos?per_page=100>; rel="next"`, 1, 2},
		{`<https://api.github.com/orgs/acme/repos?page=1>; rel="prev"`, 1, 0},
		{``, 1, 0},
		{`garbage`, 2, 0},
	}
	for _, tc := range cases {
		if got := nextPageFromLink(tc.link, tc.current); got != tc.want {
			t.Errorf("nextPageFromLink(%q, %d) = %d, want %d", tc.link, tc.current, got, tc.want)
		}
	}
}

func TestKeyType(t *testing.T) {
	cases := map[string]string{
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample deploy@ci": "ssh-ed25519",
		"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ example":         "ssh-rsa",
		"ecdsa-sha2-nistp256 AAAAE2VjZHNh example":               "ecdsa-sha2-nistp256",
		"":         "",
		"nonsense": "",
	}
	for in, want := range cases {
		if got := keyType(in); got != want {
			t.Errorf("keyType(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCollectGitHubOrg(t *testing.T) {
	const token = "ghp_test_token_never_logged"
	var mu sync.Mutex
	var paths []string
	var authOK = true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("collector used %s (must be GET only)", r.Method)
			http.Error(w, "read-only", http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		paths = append(paths, r.URL.Path+"?"+r.URL.RawQuery)
		if r.Header.Get("Authorization") != "Bearer "+token {
			authOK = false
		}
		mu.Unlock()
		if r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" {
			t.Errorf("missing API version header")
		}
		if r.URL.Query().Get("per_page") != "100" {
			t.Errorf("per_page = %q, want 100", r.URL.Query().Get("per_page"))
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/orgs/acme/repos":
			// Two pages via Link header.
			if r.URL.Query().Get("page") == "" || r.URL.Query().Get("page") == "1" {
				w.Header().Set("Link", `<`+r.URL.Scheme+`://`+r.Host+`/orgs/acme/repos?page=2&per_page=100>; rel="next"`)
				_, _ = w.Write([]byte(`[{"name":"agent-platform","full_name":"acme/agent-platform","private":true,"visibility":"private","default_branch":"main","html_url":"https://github.com/acme/agent-platform"},{"name":"docs","full_name":"acme/docs","private":false,"visibility":"public"}]`))
				return
			}
			_, _ = w.Write([]byte(`[{"name":"infra","full_name":"acme/infra","private":true,"visibility":"private","archived":true}]`))
		case "/orgs/acme/teams":
			_, _ = w.Write([]byte(`[{"slug":"platform","name":"Platform","privacy":"closed","permission":"push"},{"slug":"readers","name":"Readers","permission":"pull"}]`))
		case "/orgs/acme/teams/platform/repos":
			_, _ = w.Write([]byte(`[{"name":"agent-platform","permission":"admin"},{"name":"infra","permission":"push"}]`))
		case "/orgs/acme/teams/readers/repos":
			_, _ = w.Write([]byte(`[{"name":"docs","permission":"pull"}]`))
		case "/repos/acme/agent-platform/keys":
			_, _ = w.Write([]byte(`[{"id":7,"title":"ci-deploy","key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample ci@example","read_only":false,"created_at":"2026-01-02T00:00:00Z"}]`))
		case "/repos/acme/docs/keys":
			_, _ = w.Write([]byte(`[]`))
		case "/repos/acme/infra/keys":
			_, _ = w.Write([]byte(`[{"id":9,"title":"readonly-mirror","key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample2 mirror@example","read_only":true}]`))
		case "/repos/acme/agent-platform/collaborators":
			_, _ = w.Write([]byte(`[{"login":"alice","type":"User","role_name":"admin","permissions":{"admin":true,"push":true,"pull":true}},{"login":"dependabot[bot]","type":"Bot","permissions":{"push":true,"pull":true}}]`))
		case "/repos/acme/docs/collaborators":
			_, _ = w.Write([]byte(`[{"login":"bob","type":"User","role_name":"read"}]`))
		case "/repos/acme/infra/collaborators":
			// Missing permission on an archived repo: 403 must degrade to a warning.
			http.Error(w, `{"message":"Must have push access to view repository collaborators."}`, http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	out, warnings, err := CollectGitHubOrg(context.Background(), GitHubOrgOptions{Org: "acme", APIURL: srv.URL, Token: token, Client: srv.Client()})
	if err != nil {
		t.Fatalf("CollectGitHubOrg: %v", err)
	}
	if !authOK {
		t.Error("collector did not send the bearer token on every request")
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "collaborators for acme/infra were not collected (HTTP 403") {
		t.Errorf("warnings = %v", warnings)
	}
	text := string(out)
	if strings.Contains(text, token) {
		t.Error("export leaks the GitHub token")
	}
	if strings.Contains(text, "AAAAC3Nza") {
		t.Error("export must not copy deploy key material")
	}
	var ex importer.GitHubOrgExport
	if err := json.Unmarshal(out, &ex); err != nil {
		t.Fatalf("invalid export JSON: %v", err)
	}
	if ex.Schema != "github-org-export/v1" || ex.Org != "acme" {
		t.Errorf("export header = %s/%s", ex.Schema, ex.Org)
	}
	if len(ex.Repos) != 3 || ex.Repos[0].Name != "agent-platform" || ex.Repos[1].Name != "docs" || ex.Repos[2].Name != "infra" {
		t.Fatalf("repos = %+v", ex.Repos)
	}
	if len(ex.Teams) != 2 || ex.Teams[0].Slug != "platform" || len(ex.Teams[0].Repos) != 2 || ex.Teams[1].Repos[0].Permission != "pull" {
		t.Errorf("teams = %+v", ex.Teams)
	}
	if len(ex.DeployKeys) != 2 || ex.DeployKeys[0].Repo != "acme/agent-platform" || ex.DeployKeys[0].ReadOnly || ex.DeployKeys[0].KeyType != "ssh-ed25519" || !ex.DeployKeys[1].ReadOnly {
		t.Errorf("deploy keys = %+v", ex.DeployKeys)
	}
	if len(ex.Collaborators) != 3 {
		t.Errorf("collaborators = %+v", ex.Collaborators)
	}
	// Collaborator without role_name falls back to permissions.
	for _, c := range ex.Collaborators {
		if c.Login == "dependabot[bot]" && c.RoleName != "write" {
			t.Errorf("bot role_name = %q, want write from permissions", c.RoleName)
		}
	}
	// Pagination: repos page 2 was requested.
	joined := strings.Join(paths, "\n")
	if !strings.Contains(joined, "/orgs/acme/repos?page=2") {
		t.Errorf("second repos page was not requested:\n%s", joined)
	}

	// Round-trip into the graph importer.
	g := model.NewGraph()
	if err := importer.ImportGitHubOrg(g, out, "github-org:test"); err != nil {
		t.Fatalf("ImportGitHubOrg rejected collector output: %v", err)
	}
	if n := g.Node("resource:github:acme/agent-platform"); n == nil || n.Type != model.TypeResource {
		t.Errorf("repo node missing: %+v", n)
	}
}

func TestCollectGitHubOrgErrorsAndBounds(t *testing.T) {
	const token = "ghp_secret_token_xyz"
	ctx := context.Background()

	// 401 on org repos aborts and never echoes the token.
	srv401 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"Bad credentials"}`))
	}))
	defer srv401.Close()
	_, _, err := CollectGitHubOrg(ctx, GitHubOrgOptions{Org: "acme", APIURL: srv401.URL, Token: token, Client: srv401.Client()})
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") || !strings.Contains(err.Error(), "Bad credentials") {
		t.Errorf("401 error = %v", err)
	}
	if strings.Contains(err.Error(), token) {
		t.Error("error leaks the token")
	}

	// 403 on teams degrades to a warning; repos are still collected.
	srvTeams403 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/orgs/acme/repos":
			_, _ = w.Write([]byte(`[{"name":"r1","full_name":"acme/r1"}]`))
		case "/orgs/acme/teams":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource not accessible by personal access token"}`))
		default:
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	defer srvTeams403.Close()
	out, warnings, err := CollectGitHubOrg(ctx, GitHubOrgOptions{Org: "acme", APIURL: srvTeams403.URL, Client: srvTeams403.Client()})
	if err != nil {
		t.Fatalf("teams 403 should not abort: %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "teams were not collected (HTTP 403") {
		t.Errorf("warnings = %v", warnings)
	}
	var ex importer.GitHubOrgExport
	if err := json.Unmarshal(out, &ex); err != nil || len(ex.Repos) != 1 || len(ex.Teams) != 0 {
		t.Errorf("repos=%d teams=%d err=%v", len(ex.Repos), len(ex.Teams), err)
	}

	// Pagination cap: repos always advertise a next page; MaxPages=2 stops with a warning.
	var repoCalls int
	srvCap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/orgs/acme/repos":
			repoCalls++
			page := r.URL.Query().Get("page")
			if page == "" {
				page = "1"
			}
			w.Header().Set("Link", fmt.Sprintf(`<http://%s/orgs/acme/repos?page=%s&per_page=100>; rel="next"`, r.Host, increment(page)))
			_, _ = w.Write([]byte(`[{"name":"r` + page + `","full_name":"acme/r` + page + `"}]`))
		case "/orgs/acme/teams":
			_, _ = w.Write([]byte(`[]`))
		default:
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	defer srvCap.Close()
	out, warnings, err = CollectGitHubOrg(ctx, GitHubOrgOptions{Org: "acme", APIURL: srvCap.URL, Client: srvCap.Client(), MaxPages: 2})
	if err != nil {
		t.Fatalf("capped repos: %v", err)
	}
	if repoCalls != 2 {
		t.Errorf("repo calls = %d, want 2", repoCalls)
	}
	if len(warnings) == 0 || !strings.Contains(warnings[0], "pagination capped at 2 pages") {
		t.Errorf("cap warnings = %v", warnings)
	}
	if err := json.Unmarshal(out, &ex); err != nil || len(ex.Repos) != 2 {
		t.Errorf("capped repos = %d err=%v", len(ex.Repos), err)
	}

	// MaxRepos bounds the per-repository work.
	var keyCalls int
	srvRepos := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/orgs/acme/repos":
			_, _ = w.Write([]byte(`[{"name":"a","full_name":"acme/a"},{"name":"b","full_name":"acme/b"},{"name":"c","full_name":"acme/c"}]`))
		case "/orgs/acme/teams":
			_, _ = w.Write([]byte(`[]`))
		default:
			if strings.HasSuffix(r.URL.Path, "/keys") {
				keyCalls++
			}
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	defer srvRepos.Close()
	out, warnings, err = CollectGitHubOrg(ctx, GitHubOrgOptions{Org: "acme", APIURL: srvRepos.URL, Client: srvRepos.Client(), MaxRepos: 2})
	if err != nil {
		t.Fatalf("max repos: %v", err)
	}
	if keyCalls != 2 {
		t.Errorf("deploy key calls = %d, want 2 (one per inspected repo)", keyCalls)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "only the first 2") {
		t.Errorf("max-repos warnings = %v", warnings)
	}
	if err := json.Unmarshal(out, &ex); err != nil || len(ex.Repos) != 2 {
		t.Errorf("inspected repos = %d err=%v", len(ex.Repos), err)
	}

	// Request budget stops the run.
	srvBudget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/orgs/acme/repos" {
			_, _ = w.Write([]byte(`[{"name":"a","full_name":"acme/a"},{"name":"b","full_name":"acme/b"}]`))
			return
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srvBudget.Close()
	_, _, err = CollectGitHubOrg(ctx, GitHubOrgOptions{Org: "acme", APIURL: srvBudget.URL, Client: srvBudget.Client(), MaxRequests: 2})
	if err == nil || !strings.Contains(err.Error(), "request budget exceeded") {
		t.Errorf("budget error = %v", err)
	}

	// Argument validation.
	if _, _, err := CollectGitHubOrg(ctx, GitHubOrgOptions{}); err == nil || !strings.Contains(err.Error(), "--org") {
		t.Errorf("missing org error = %v", err)
	}
	if _, _, err := CollectGitHubOrg(ctx, GitHubOrgOptions{Org: "bad/org"}); err == nil || !strings.Contains(err.Error(), "invalid GitHub organization") {
		t.Errorf("bad org error = %v", err)
	}
	if _, _, err := CollectGitHubOrg(ctx, GitHubOrgOptions{Org: "acme", APIURL: "::bad"}); err == nil || !strings.Contains(err.Error(), "invalid GitHub API URL") {
		t.Errorf("bad URL error = %v", err)
	}
	// Token from environment (GH_TOKEN fallback) when options omit it.
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "gh-token-from-env")
	var sawEnvToken bool
	srvEnv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer gh-token-from-env" {
			sawEnvToken = true
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/orgs/acme/repos":
			_, _ = w.Write([]byte(`[]`))
		case "/orgs/acme/teams":
			_, _ = w.Write([]byte(`[]`))
		default:
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	defer srvEnv.Close()
	if _, _, err := CollectGitHubOrg(ctx, GitHubOrgOptions{Org: "acme", APIURL: srvEnv.URL, Client: srvEnv.Client()}); err != nil {
		t.Fatalf("env token run: %v", err)
	}
	if !sawEnvToken {
		t.Error("GH_TOKEN from environment was not sent")
	}
}

func increment(page string) string {
	n := 0
	for _, r := range page {
		if r >= '0' && r <= '9' {
			n = n*10 + int(r-'0')
		}
	}
	return fmt.Sprintf("%d", n+1)
}
