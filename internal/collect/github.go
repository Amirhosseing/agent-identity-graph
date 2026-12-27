package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Amirhosseing/agent-identity-graph/internal/importer"
)

const (
	// DefaultGitHubAPIURL is the public GitHub REST API base URL.
	DefaultGitHubAPIURL = "https://api.github.com"
	// GitHubOrgExportSchema identifies github-org-export/v1 documents.
	GitHubOrgExportSchema = "github-org-export/v1"

	githubPerPage          = 100
	defaultGitHubMaxPages  = 10
	defaultGitHubMaxRepos  = 200
	maxGitHubRepos         = 1000
	defaultGitHubMaxReqs   = 1500
	MaxGitHubRequests      = 5000
	defaultGitHubTeamPages = 3
)

// GitHubOrgOptions configures the read-only GitHub organization collector.
type GitHubOrgOptions struct {
	Org      string
	APIURL   string
	Token    string
	Client   *http.Client
	MaxPages int // max pages for org repos and teams (default 10, max 50)
	MaxRepos int // max repositories inspected (default 200, max 1000)
	// MaxRequests bounds total HTTP requests (default 1500, max MaxGitHubRequests).
	MaxRequests int
	// MaxTeamPages bounds pages of /teams/{team}/repos per team (default 3).
	MaxTeamPages int
}

// GitHubTokenFromEnv reads GITHUB_TOKEN, then GH_TOKEN. No token files or
// credential helpers are consulted, and the token is never logged.
func GitHubTokenFromEnv() string {
	if t := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); t != "" {
		return t
	}
	return strings.TrimSpace(os.Getenv("GH_TOKEN"))
}

type githubClient struct {
	base        string
	token       string
	http        *http.Client
	maxRequests int
	requests    int
}

type githubHTTPError struct {
	Status  int
	Message string
	URL     string
	Rate    string
}

func (e *githubHTTPError) Error() string {
	msg := fmt.Sprintf("GET %s: HTTP %d", e.URL, e.Status)
	if e.Rate != "" {
		msg += " (" + e.Rate + ")"
	}
	if e.Message != "" {
		msg += ": " + e.Message
	}
	return msg
}

func (c *githubClient) get(ctx context.Context, path string, query url.Values, out any) (nextPage int, linkHeader string, err error) {
	if c.requests >= c.maxRequests {
		return 0, "", fmt.Errorf("GET %s: GitHub request budget exceeded (%d requests); raise --max-requests or reduce --max-repos", path, c.maxRequests)
	}
	u := c.base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, "", fmt.Errorf("GET %s: build request: %w", path, err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", collectorUserAgent)
	if c.token != "" {
		// The token travels only in this header; errors never include headers.
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	c.requests++
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, "", fmt.Errorf("GET %s: request failed: %w", path, err)
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if readErr != nil {
		return 0, "", fmt.Errorf("GET %s: read response: %w", path, readErr)
	}
	if len(body) > maxResponseBytes {
		return 0, "", fmt.Errorf("GET %s: response exceeds %d bytes", path, maxResponseBytes)
	}
	if resp.StatusCode != http.StatusOK {
		var ghErr struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(body, &ghErr)
		msg := strings.TrimSpace(ghErr.Message)
		if len(msg) > 160 {
			msg = msg[:160] + "…"
		}
		rate := ""
		if resp.Header.Get("X-RateLimit-Remaining") == "0" {
			rate = "rate limit exhausted"
			if reset := resp.Header.Get("X-RateLimit-Reset"); reset != "" {
				rate += ", resets at " + reset
			}
		} else if ra := resp.Header.Get("Retry-After"); ra != "" {
			rate = "retry after " + ra + "s"
		}
		return 0, "", &githubHTTPError{Status: resp.StatusCode, Message: msg, URL: path, Rate: rate}
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return 0, "", fmt.Errorf("GET %s: decode JSON: %w", path, err)
		}
	}
	link := resp.Header.Get("Link")
	return nextPageFromLink(link, 1), link, nil
}

var linkNextRe = regexp.MustCompile(`<([^>]+)>\s*;\s*rel="next"`)

// nextPageFromLink returns the page number of the rel="next" Link target, or 0
// when there is no next page. current is used when the next URL omits page.
func nextPageFromLink(link string, current int) int {
	m := linkNextRe.FindStringSubmatch(link)
	if m == nil {
		return 0
	}
	u, err := url.Parse(m[1])
	if err != nil {
		return current + 1
	}
	if p := u.Query().Get("page"); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > current {
			return n
		}
	}
	return current + 1
}

func isForbiddenOrMissing(err error) (int, bool) {
	he, ok := err.(*githubHTTPError)
	if !ok {
		return 0, false
	}
	return he.Status, he.Status == http.StatusForbidden || he.Status == http.StatusNotFound
}

// CollectGitHubOrg performs read-only GET requests against the GitHub REST API
// for one organization and returns a github-org-export/v1 JSON document
// suitable for `aig build --github-org`. Endpoints used:
//
//	GET /orgs/{org}/repos                          (paginated, bounded)
//	GET /orgs/{org}/teams                          (paginated, bounded)
//	GET /orgs/{org}/teams/{team_slug}/repos        (paginated, bounded per team)
//	GET /repos/{org}/{repo}/keys                   (deploy keys, paginated, bounded)
//	GET /repos/{org}/{repo}/collaborators          (paginated, bounded)
//
// Repositories are always collected; a 403/404 on teams, team repositories,
// deploy keys or collaborators is recorded as a warning (missing permission)
// and the collector continues. Authentication (401), rate-limit exhaustion
// and other errors abort the collection. The token is never logged.
func CollectGitHubOrg(ctx context.Context, opts GitHubOrgOptions) ([]byte, []string, error) {
	org := strings.TrimSpace(opts.Org)
	if org == "" {
		return nil, nil, fmt.Errorf("GitHub organization name is required (--org)")
	}
	if strings.ContainsAny(org, "/?#& ") {
		return nil, nil, fmt.Errorf("invalid GitHub organization name %q", org)
	}
	base := strings.TrimRight(strings.TrimSpace(opts.APIURL), "/")
	if base == "" {
		base = DefaultGitHubAPIURL
	}
	if parsed, err := url.ParseRequestURI(base); err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, nil, fmt.Errorf("invalid GitHub API URL %q", base)
	}
	token := strings.TrimSpace(opts.Token)
	if token == "" {
		token = GitHubTokenFromEnv()
	}
	httpClient := opts.Client
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}
	maxPages := opts.MaxPages
	if maxPages <= 0 {
		maxPages = defaultGitHubMaxPages
	}
	if maxPages > 50 {
		maxPages = 50
	}
	maxRepos := opts.MaxRepos
	if maxRepos <= 0 {
		maxRepos = defaultGitHubMaxRepos
	}
	if maxRepos > maxGitHubRepos {
		maxRepos = maxGitHubRepos
	}
	maxRequests := opts.MaxRequests
	if maxRequests <= 0 {
		maxRequests = defaultGitHubMaxReqs
	}
	if maxRequests > MaxGitHubRequests {
		maxRequests = MaxGitHubRequests
	}
	maxTeamPages := opts.MaxTeamPages
	if maxTeamPages <= 0 {
		maxTeamPages = defaultGitHubTeamPages
	}
	if maxTeamPages > maxPages {
		maxTeamPages = maxPages
	}
	c := &githubClient{base: base, token: token, http: httpClient, maxRequests: maxRequests}
	var warnings []string

	export := importer.GitHubOrgExport{
		Schema:        GitHubOrgExportSchema,
		Org:           org,
		Repos:         []importer.GitHubOrgRepo{},
		Teams:         []importer.GitHubOrgTeam{},
		DeployKeys:    []importer.GitHubOrgDeployKey{},
		Collaborators: []importer.GitHubOrgCollaborator{},
	}

	// 1. Org repositories.
	type rawRepo struct {
		Name          string `json:"name"`
		FullName      string `json:"full_name"`
		Private       bool   `json:"private"`
		Visibility    string `json:"visibility"`
		Archived      bool   `json:"archived"`
		Fork          bool   `json:"fork"`
		DefaultBranch string `json:"default_branch"`
		HTMLURL       string `json:"html_url"`
	}
	var repos []rawRepo
	page := 1
	repoPages := 0
	for page > 0 && repoPages < maxPages {
		var batch []rawRepo
		next, link, err := c.get(ctx, "/orgs/"+url.PathEscape(org)+"/repos", url.Values{
			"per_page": {strconv.Itoa(githubPerPage)},
			"type":     {"all"},
			"page":     {strconv.Itoa(page)},
		}, &batch)
		if err != nil {
			return nil, warnings, err
		}
		repos = append(repos, batch...)
		repoPages++
		if next == 0 && link == "" && len(batch) == githubPerPage {
			next = page + 1
		}
		if next == 0 || len(batch) == 0 {
			break
		}
		if repoPages >= maxPages {
			warnings = append(warnings, fmt.Sprintf("GET /orgs/%s/repos: pagination capped at %d pages; remaining repositories were not collected", org, maxPages))
			break
		}
		page = next
	}
	sort.SliceStable(repos, func(i, j int) bool { return repos[i].Name < repos[j].Name })
	if len(repos) > maxRepos {
		warnings = append(warnings, fmt.Sprintf("organization has %d repositories; only the first %d (alphabetical) were inspected (raise --max-repos to include more)", len(repos), maxRepos))
		repos = repos[:maxRepos]
	}

	// 2. Teams and their repository permissions.
	page = 1
	teamPages := 0
	type rawTeam struct {
		Slug        string `json:"slug"`
		Name        string `json:"name"`
		Description string `json:"description"`
		Privacy     string `json:"privacy"`
		Permission  string `json:"permission"`
	}
	teamsCollected := true
	for page > 0 && teamPages < maxPages {
		var batch []rawTeam
		next, link, err := c.get(ctx, "/orgs/"+url.PathEscape(org)+"/teams", url.Values{
			"per_page": {strconv.Itoa(githubPerPage)},
			"page":     {strconv.Itoa(page)},
		}, &batch)
		if err != nil {
			if status, ok := isForbiddenOrMissing(err); ok {
				warnings = append(warnings, fmt.Sprintf("teams were not collected (HTTP %d: token lacks organization read:org permission): %v", status, err))
				teamsCollected = false
				break
			}
			return nil, warnings, err
		}
		teamPages++
		for _, t := range batch {
			slug := strings.TrimSpace(t.Slug)
			if slug == "" {
				continue
			}
			team := importer.GitHubOrgTeam{Slug: slug, Name: firstNonEmptyString(t.Name, slug), Permission: strings.TrimSpace(t.Permission), Privacy: t.Privacy, Repos: []importer.GitHubOrgTeamRepo{}}
			tpage := 1
			tp := 0
			for tpage > 0 && tp < maxTeamPages {
				var rbatch []struct {
					Name       string `json:"name"`
					Permission string `json:"permission"`
				}
				tnext, tlink, terr := c.get(ctx, "/orgs/"+url.PathEscape(org)+"/teams/"+url.PathEscape(slug)+"/repos", url.Values{
					"per_page": {strconv.Itoa(githubPerPage)},
					"page":     {strconv.Itoa(tpage)},
				}, &rbatch)
				if terr != nil {
					if status, ok := isForbiddenOrMissing(terr); ok {
						warnings = append(warnings, fmt.Sprintf("repositories for team %s were not collected (HTTP %d): %v", slug, status, terr))
						break
					}
					return nil, warnings, terr
				}
				tp++
				for _, r := range rbatch {
					if strings.TrimSpace(r.Name) == "" {
						continue
					}
					team.Repos = append(team.Repos, importer.GitHubOrgTeamRepo{Repo: org + "/" + r.Name, Permission: strings.TrimSpace(r.Permission)})
				}
				if tnext == 0 && tlink == "" && len(rbatch) == githubPerPage {
					tnext = tpage + 1
				}
				if tnext == 0 || len(rbatch) == 0 {
					break
				}
				if tp >= maxTeamPages {
					warnings = append(warnings, fmt.Sprintf("team %s: repository pagination capped at %d pages; remaining repositories were not collected", slug, maxTeamPages))
					break
				}
				tpage = tnext
			}
			sort.SliceStable(team.Repos, func(i, j int) bool { return team.Repos[i].Repo < team.Repos[j].Repo })
			export.Teams = append(export.Teams, team)
		}
		if next == 0 && link == "" && len(batch) == githubPerPage {
			next = page + 1
		}
		if next == 0 || len(batch) == 0 {
			break
		}
		if teamPages >= maxPages {
			warnings = append(warnings, fmt.Sprintf("GET /orgs/%s/teams: pagination capped at %d pages; remaining teams were not collected", org, maxPages))
			break
		}
		page = next
	}
	if teamsCollected {
		sort.SliceStable(export.Teams, func(i, j int) bool { return export.Teams[i].Slug < export.Teams[j].Slug })
	}

	// 3. Per repository: deploy keys and collaborators.
	for _, r := range repos {
		full := strings.TrimSpace(r.FullName)
		if full == "" {
			full = org + "/" + r.Name
		}
		export.Repos = append(export.Repos, importer.GitHubOrgRepo{
			Name: r.Name, FullName: full, Private: r.Private, Visibility: r.Visibility,
			Archived: r.Archived, Fork: r.Fork, DefaultBranch: r.DefaultBranch, HTMLURL: r.HTMLURL,
		})
		repoPath := "/repos/" + url.PathEscape(org) + "/" + url.PathEscape(r.Name)

		// Deploy keys.
		page = 1
		pages := 0
		for page > 0 && pages < maxTeamPages {
			var batch []struct {
				ID        int    `json:"id"`
				Title     string `json:"title"`
				Key       string `json:"key"`
				ReadOnly  bool   `json:"read_only"`
				CreatedAt string `json:"created_at"`
			}
			next, link, err := c.get(ctx, repoPath+"/keys", url.Values{
				"per_page": {strconv.Itoa(githubPerPage)},
				"page":     {strconv.Itoa(page)},
			}, &batch)
			if err != nil {
				if status, ok := isForbiddenOrMissing(err); ok {
					warnings = append(warnings, fmt.Sprintf("deploy keys for %s were not collected (HTTP %d: requires admin repository permission): %v", full, status, err))
					break
				}
				return nil, warnings, err
			}
			pages++
			for _, k := range batch {
				export.DeployKeys = append(export.DeployKeys, importer.GitHubOrgDeployKey{
					Repo: full, ID: k.ID, Title: k.Title, ReadOnly: k.ReadOnly, CreatedAt: k.CreatedAt,
					// Only the key type and fingerprint suffix are recorded; the key
					// material itself is never copied into the export.
					KeyType: keyType(k.Key),
				})
			}
			if next == 0 && link == "" && len(batch) == githubPerPage {
				next = page + 1
			}
			if next == 0 || len(batch) == 0 {
				break
			}
			if pages >= maxTeamPages {
				warnings = append(warnings, fmt.Sprintf("deploy keys for %s: pagination capped at %d pages; remaining keys were not collected", full, maxTeamPages))
				break
			}
			page = next
		}

		// Collaborators (direct collaborators, including outside collaborators).
		page = 1
		pages = 0
		for page > 0 && pages < maxTeamPages {
			var batch []struct {
				Login       string          `json:"login"`
				Type        string          `json:"type"`
				RoleName    string          `json:"role_name"`
				Permissions map[string]bool `json:"permissions"`
			}
			next, link, err := c.get(ctx, repoPath+"/collaborators", url.Values{
				"per_page":    {strconv.Itoa(githubPerPage)},
				"page":        {strconv.Itoa(page)},
				"affiliation": {"all"},
			}, &batch)
			if err != nil {
				if status, ok := isForbiddenOrMissing(err); ok {
					warnings = append(warnings, fmt.Sprintf("collaborators for %s were not collected (HTTP %d: requires push/admin repository permission): %v", full, status, err))
					break
				}
				return nil, warnings, err
			}
			pages++
			for _, col := range batch {
				login := strings.TrimSpace(col.Login)
				if login == "" {
					continue
				}
				roleName := strings.TrimSpace(col.RoleName)
				if roleName == "" {
					switch {
					case col.Permissions["admin"]:
						roleName = "admin"
					case col.Permissions["maintain"]:
						roleName = "maintain"
					case col.Permissions["push"]:
						roleName = "write"
					case col.Permissions["triage"]:
						roleName = "triage"
					default:
						roleName = "read"
					}
				}
				export.Collaborators = append(export.Collaborators, importer.GitHubOrgCollaborator{
					Repo: full, Login: login, Type: col.Type, RoleName: roleName,
				})
			}
			if next == 0 && link == "" && len(batch) == githubPerPage {
				next = page + 1
			}
			if next == 0 || len(batch) == 0 {
				break
			}
			if pages >= maxTeamPages {
				warnings = append(warnings, fmt.Sprintf("collaborators for %s: pagination capped at %d pages; remaining collaborators were not collected", full, maxTeamPages))
				break
			}
			page = next
		}
	}

	sort.SliceStable(export.DeployKeys, func(i, j int) bool {
		a, b := export.DeployKeys[i], export.DeployKeys[j]
		if a.Repo != b.Repo {
			return a.Repo < b.Repo
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Title < b.Title
	})
	sort.SliceStable(export.Collaborators, func(i, j int) bool {
		a, b := export.Collaborators[i], export.Collaborators[j]
		if a.Repo != b.Repo {
			return a.Repo < b.Repo
		}
		return a.Login < b.Login
	})

	out, err := json.MarshalIndent(export, "", "  ")
	if err != nil {
		return nil, warnings, err
	}
	return append(out, '\n'), warnings, nil
}

// keyType returns the SSH key type token (for example "ssh-ed25519") from an
// authorized-key line without copying the key material.
func keyType(key string) string {
	fields := strings.Fields(strings.TrimSpace(key))
	if len(fields) == 0 {
		return ""
	}
	if len(fields) >= 2 && strings.HasPrefix(fields[1], "AAAA") {
		return fields[0]
	}
	if strings.HasPrefix(fields[0], "ssh-") || strings.HasPrefix(fields[0], "ecdsa-") || strings.HasPrefix(fields[0], "sk-") {
		return fields[0]
	}
	return ""
}
