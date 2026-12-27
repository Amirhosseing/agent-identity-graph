package importer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", "fixtures", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func outEdge(g *model.Graph, from, typ, to string) *model.Edge {
	for i := range g.Edges {
		e := g.Edges[i]
		if e.From == from && e.Type == typ && e.To == to {
			return &g.Edges[i]
		}
	}
	return nil
}

func TestImportAWSIAM(t *testing.T) {
	g := model.NewGraph()
	// Existing resource from a hand-written --aws export: policy resources resolve to it.
	g.AddNode(model.Node{ID: "resource:aws:prod-artifacts-bucket", Type: model.TypeResource, Name: "prod-artifacts-bucket", Provider: "aws", Environment: "prod", Sensitivity: "high", Attributes: map[string]any{"arn": "arn:aws:s3:::prod-artifacts-bucket"}})
	g.AddNode(model.Node{ID: "resource:aws:prod-docs-bucket", Type: model.TypeResource, Name: "prod-docs-bucket", Provider: "aws", Environment: "prod"})
	if err := ImportAWSIAM(g, readFixture(t, "aws-iam-export.json"), "aws-iam:fixture"); err != nil {
		t.Fatal(err)
	}
	g.Finalize()
	sum := g.Summarize()
	// account + oidc + 2 roles + public identity + 3 policies (inline, ReadOnlyAccess,
	// AdministratorAccess) + 2 resources (existing bucket + existing docs bucket)
	if sum.ByType[model.TypeRole] != 2 || sum.ByType[model.TypePolicy] != 3 || sum.ByType[model.TypeIdentity] != 3 || sum.ByType[model.TypeResource] != 2 {
		t.Fatalf("by type = %v", sum.ByType)
	}
	if g.Node("identity:aws:account:111122223333") == nil || g.Node("identity:aws:oidc:token-actions-githubusercontent-com") == nil || g.Node("identity:public-unconstrained") == nil {
		t.Errorf("missing account, OIDC or public identity nodes")
	}
	oidc := g.Node("identity:aws:oidc:token-actions-githubusercontent-com")
	if oidc.Type != model.TypeIdentity || oidc.AttrString("url") != "token.actions.githubusercontent.com" || !oidc.AttrBool("oidc_provider") {
		t.Errorf("oidc node = %+v", oidc)
	}
	if e := outEdge(g, oidc.ID, "can_assume", "role:aws:ci-deploy"); e == nil || len(e.Conditions) == 0 {
		t.Errorf("OIDC -> ci-deploy can_assume edge = %+v", e)
	}
	if e := outEdge(g, "identity:public-unconstrained", "can_assume", "role:aws:legacy-admin"); e == nil || !e.Public {
		t.Errorf("public -> legacy-admin edge = %+v", e)
	}
	role := g.Node("role:aws:ci-deploy")
	if role == nil || role.Account != "111122223333" || role.AttrString("arn") != "arn:aws:iam::111122223333:role/ci-deploy" || role.AttrBool("admin") {
		t.Errorf("ci-deploy role = %+v", role)
	}
	inline := g.Node("policy:aws:ci-deploy:ci-deploy-inline")
	if inline == nil || !inline.AttrBool("inline") || inline.AttrBool("admin") {
		t.Errorf("inline policy = %+v", inline)
	}
	// Inline policy resolved the existing bucket resource.
	allows := outEdge(g, "policy:aws:ci-deploy:ci-deploy-inline", "allows", "resource:aws:prod-artifacts-bucket")
	if allows == nil || !allows.Write || !allows.Read || allows.Admin || strings.Join(allows.Actions, ",") != "s3:GetObject,s3:PutObject" {
		t.Errorf("inline allows edge = %+v", allows)
	}
	// Attached ReadOnlyAccess uses Resource "*" and is expanded by Finalize to every AWS resource.
	ro := g.Node("policy:aws:ci-deploy:readonlyaccess")
	if ro == nil || !ro.AttrBool("wildcard_resources") || !ro.AttrBool("managed") {
		t.Errorf("attached ReadOnlyAccess = %+v", ro)
	}
	for _, res := range []string{"resource:aws:prod-artifacts-bucket", "resource:aws:prod-docs-bucket"} {
		if e := outEdge(g, "policy:aws:ci-deploy:readonlyaccess", "allows", res); e == nil || !e.Wildcard {
			t.Errorf("wildcard ReadOnlyAccess -> %s missing: %+v", res, e)
		}
	}
	// legacy-admin is admin via attached AdministratorAccess.
	legacy := g.Node("role:aws:legacy-admin")
	if legacy == nil || !legacy.AttrBool("admin") {
		t.Errorf("legacy-admin should be admin: %+v", legacy)
	}
	adminPol := g.Node("policy:aws:legacy-admin:administratoraccess")
	if adminPol == nil || !adminPol.AttrBool("admin") {
		t.Errorf("AdministratorAccess policy = %+v", adminPol)
	}

	// Strict decoding and schema validation.
	bad := model.NewGraph()
	if err := ImportAWSIAM(bad, []byte(`{"schema":"aws-iam-export/v1","roles":[{"name":"r","typo":1}]}`), "bad"); err == nil {
		t.Error("expected unknown-field error")
	}
	if err := ImportAWSIAM(bad, []byte(`{"schema":"other/v1","roles":[]}`), "bad"); err == nil || !strings.Contains(err.Error(), "unsupported AWS IAM export schema") {
		t.Errorf("schema error = %v", err)
	}
	if err := ImportAWSIAM(bad, []byte(`{"schema":"aws-iam-export/v1","roles":[{"arn":"arn:aws:iam::111122223333:role/x"}]}`), "bad"); err == nil || !strings.Contains(err.Error(), "missing name") {
		t.Errorf("missing name error = %v", err)
	}
	if err := ImportAWSIAM(bad, []byte(`not json`), "bad"); err == nil {
		t.Error("expected JSON parse error")
	}
}

func TestImportGitHubOrg(t *testing.T) {
	g := model.NewGraph()
	if err := ImportGitHubOrg(g, readFixture(t, "github-org-export.json"), "github-org:fixture"); err != nil {
		t.Fatal(err)
	}
	if g.Node("resource:github:acme/agent-platform") == nil || g.Node("resource:github:acme/docs") == nil {
		t.Fatalf("repo resources missing")
	}
	repo := g.Node("resource:github:acme/agent-platform")
	if repo.Provider != "github" || repo.AttrString("resource_type") != "repository" || repo.AttrString("visibility") != "private" || repo.AttrString("default_branch") != "main" || repo.Account != "acme" {
		t.Errorf("repo node = %+v attrs=%v", repo, repo.Attributes)
	}
	team := g.Node("identity:github:acme:team:platform")
	if team == nil || team.Type != model.TypeIdentity || team.AttrString("kind") != "GitHubTeam" {
		t.Fatalf("team node = %+v", team)
	}
	// Team admin grant on the repo.
	e := outEdge(g, team.ID, "grants", repo.ID)
	if e == nil || !e.Admin || !e.Write || !e.Read || strings.Join(e.Actions, ",") != "repo:admin,repo:read,repo:write" {
		t.Errorf("team grant = %+v", e)
	}
	// Read-only team grant on docs.
	if e := outEdge(g, "identity:github:acme:team:readers", "grants", "resource:github:acme/docs"); e == nil || e.Write || e.Admin || !e.Read {
		t.Errorf("readers grant = %+v", e)
	}
	// Deploy key credential with write actions.
	key := g.Node("credential:github-deploy-key-acme-agent-platform-7")
	if key == nil || key.Type != model.TypeCredential || key.Sensitivity != "high" || key.AttrString("kind") != "deploy-key" || key.AttrString("key_type") != "ssh-ed25519" || !key.AttrBool("sensitive") {
		t.Fatalf("deploy key node = %+v", key)
	}
	ke := outEdge(g, key.ID, "grants", repo.ID)
	if ke == nil || !ke.Write || !ke.Read || ke.Admin || strings.Join(ke.Actions, ",") != "repo:read,repo:write" {
		t.Errorf("deploy key grant = %+v", ke)
	}
	// Collaborator identities with grants.
	alice := g.Node("identity:github:user:alice")
	if alice == nil || alice.AttrString("kind") != "GitHubUser" {
		t.Fatalf("alice = %+v", alice)
	}
	if e := outEdge(g, alice.ID, "grants", repo.ID); e == nil || !e.Admin || strings.Join(e.Actions, ",") != "repo:admin,repo:read,repo:write" {
		t.Errorf("alice grant = %+v", e)
	}
	if e := outEdge(g, "identity:github:user:bob", "grants", "resource:github:acme/docs"); e == nil || e.Write || e.Admin || !e.Read {
		t.Errorf("bob grant = %+v", e)
	}
	// Merge safety: an existing internal repo resource from --github is enriched, not duplicated.
	g2 := model.NewGraph()
	g2.AddNode(model.Node{ID: "resource:github:acme/agent-platform", Type: model.TypeResource, Name: "acme/agent-platform", Provider: "github", Owner: "platform", Sensitivity: "high"})
	if err := ImportGitHubOrg(g2, readFixture(t, "github-org-export.json"), "github-org:fixture"); err != nil {
		t.Fatal(err)
	}
	merged := g2.Node("resource:github:acme/agent-platform")
	if merged.Owner != "platform" || merged.Sensitivity != "high" || merged.AttrString("resource_type") != "repository" {
		t.Errorf("merged repo node = %+v", merged)
	}
	// The --github importer stores bare repository grants as resource:<slug>
	// (resource:acme-agent-platform). The org importer reuses that node and
	// attaches its team/deploy-key/collaborator grants to it.
	g3 := model.NewGraph()
	if err := ImportGitHub(g3, []byte(`{"org":"acme","credentials":[{"name":"github-app-release","grants":[{"resource":"acme/agent-platform","actions":["contents:write"]}]}]}`), "github:test"); err != nil {
		t.Fatal(err)
	}
	if !g3.HasNode("resource:acme-agent-platform") {
		t.Fatalf("expected bare grant placeholder resource:acme-agent-platform, ids=%v", g3.SortedNodeIDs())
	}
	if err := ImportGitHubOrg(g3, readFixture(t, "github-org-export.json"), "github-org:fixture"); err != nil {
		t.Fatal(err)
	}
	if g3.HasNode("resource:github:acme/agent-platform") {
		t.Errorf("org importer should merge into the existing resource:acme-agent-platform node; ids=%v", g3.SortedNodeIDs())
	}
	if e := outEdge(g3, "credential:github-deploy-key-acme-agent-platform-7", "grants", "resource:acme-agent-platform"); e == nil {
		t.Error("deploy key grant should target the merged repository resource")
	}
	if e := outEdge(g3, "credential:github-app-release", "grants", "resource:acme-agent-platform"); e == nil {
		t.Error("existing github-app grant lost after merge")
	}
	if e := outEdge(g3, "identity:github:acme:team:platform", "grants", "resource:acme-agent-platform"); e == nil || !e.Admin {
		t.Error("team grant should target the merged repository resource")
	}
	// Strict/schema errors.
	bad := model.NewGraph()
	if err := ImportGitHubOrg(bad, []byte(`{"schema":"github-org-export/v1","org":"acme","repos":[{"name":"x","typo":true}]}`), "bad"); err == nil {
		t.Error("expected unknown-field error")
	}
	if err := ImportGitHubOrg(bad, []byte(`{"schema":"wrong","org":"acme"}`), "bad"); err == nil || !strings.Contains(err.Error(), "unsupported GitHub org export schema") {
		t.Errorf("schema error = %v", err)
	}
	if err := ImportGitHubOrg(bad, []byte(`{"schema":"github-org-export/v1"}`), "bad"); err == nil || !strings.Contains(err.Error(), "missing org") {
		t.Errorf("missing org error = %v", err)
	}
	if err := ImportGitHubOrg(bad, []byte(`{"schema":"github-org-export/v1","org":"acme","teams":[{"name":"no slug"}]}`), "bad"); err == nil || !strings.Contains(err.Error(), "missing slug") {
		t.Errorf("missing slug error = %v", err)
	}
}

func TestImportVaultPolicy(t *testing.T) {
	g := model.NewGraph()
	if err := ImportVaultPolicy(g, readFixture(t, "vault-policy.hcl"), "vault-policy:fixture"); err != nil {
		t.Fatal(err)
	}
	role := g.Node("role:vault:default")
	pol := g.Node("policy:vault:default")
	if role == nil || pol == nil {
		t.Fatalf("role/policy nodes missing: %v", g.SortedNodeIDs())
	}
	// sudo marks the policy admin.
	if !pol.AttrBool("admin") {
		t.Errorf("policy with sudo should be admin: %+v", pol.Attributes)
	}
	// secret/data/ci/* -> read, list
	wild := g.Node("resource:vault:secret-data-ci")
	if wild == nil || wild.AttrString("path") != "secret/data/ci/*" || !wild.AttrBool("wildcard") || wild.Sensitivity != "high" {
		t.Errorf("wildcard resource = %+v", wild)
	}
	e := outEdge(g, pol.ID, "allows", wild.ID)
	if e == nil || !e.Read || e.Write || e.Admin || !e.Wildcard || strings.Join(e.Actions, ",") != "list,read" {
		t.Errorf("wildcard allows = %+v", e)
	}
	// secret/data/ci/deploy-token -> read + create/update/delete (write, not admin)
	tok := g.Node("resource:vault:secret-data-ci-deploy-token")
	te := outEdge(g, pol.ID, "allows", tok.ID)
	if te == nil || !te.Read || !te.Write || te.Admin || strings.Join(te.Actions, ",") != "create,delete,read,update" {
		t.Errorf("deploy-token allows = %+v", te)
	}
	// sys/policies/acl/* -> sudo => admin
	sys := g.Node("resource:vault:sys-policies-acl")
	se := outEdge(g, pol.ID, "allows", sys.ID)
	if se == nil || !se.Admin || !se.Write || !se.Read {
		t.Errorf("sys allows = %+v", se)
	}
	// deny-only path is not imported as a grant.
	if g.HasNode("resource:vault:secret-data-forbidden") {
		t.Error("deny-only path must not become a resource grant")
	}

	// JSON multi-policy form and HCL "+"/"-" path prefixes, inline comments, unquoted capabilities.
	g2 := model.NewGraph()
	if err := ImportVaultPolicy(g2, readFixture(t, "vault-policies.json"), "vault-policy:fixture.json"); err != nil {
		t.Fatal(err)
	}
	if g2.Node("role:vault:ci-deploy") == nil || g2.Node("role:vault:readonly") == nil {
		t.Fatalf("multi-policy nodes missing: %v", g2.SortedNodeIDs())
	}
	g3 := model.NewGraph()
	hcl := "path \"+secret/data/app/*\" {\n  capabilities = [read, list] // inline comment\n  # hash comment\n}\npath \"-secret/exact/item\" {\n  capabilities = [\"read\"]\n}\npath \"kv/other/*\" { capabilities = [\"create\"] }\n"
	if err := ImportVaultPolicy(g3, []byte(hcl), "vault:inline"); err != nil {
		t.Fatal(err)
	}
	if n := g3.Node("resource:vault:secret-exact-item"); n == nil || n.AttrString("path") != "secret/exact/item" {
		t.Errorf("exact path resource = %+v", n)
	}
	if n := g3.Node("resource:vault:secret-data-app"); n == nil || n.AttrString("path") != "secret/data/app/*" {
		t.Errorf("prefix '+' path should normalize to bare path: %+v", n)
	}
	if n := g3.Node("resource:vault:kv-other"); n == nil || n.Sensitivity != "high" || n.AttrString("resource_type") != "vault_path" {
		t.Errorf("kv path resource = %+v", n)
	}

	// Errors.
	for _, bad := range []string{
		`path "secret/x" { capabilities = ["read" ]`,
		`path "secret/x" { capabilities = "read" }`,
		`grant "x" { capabilities = ["read"] }`,
		`path secret/x { capabilities = ["read"] }`,
		`path "secret/x" capabilities = ["read"]`,
		``,
	} {
		if err := ImportVaultPolicy(model.NewGraph(), []byte(bad), "bad"); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestImportGCPIAM(t *testing.T) {
	g := model.NewGraph()
	if err := ImportGCPIAM(g, readFixture(t, "gcp-iam.json"), "gcp-iam:fixture"); err != nil {
		t.Fatal(err)
	}
	// Project node.
	proj := g.Node("resource:gcp:acme-prod")
	if proj == nil || proj.AttrString("resource_type") != "project" || proj.Provider != "gcp" {
		t.Fatalf("project node = %+v", proj)
	}
	// Service accounts.
	ci := g.Node("identity:gcp:ci-deploy-acme-prod-iam-gserviceaccount-com")
	if ci == nil || ci.Type != model.TypeIdentity || ci.AttrString("kind") != "GCPServiceAccount" || ci.Account != "acme-prod" {
		t.Fatalf("ci service account = %+v", ci)
	}
	legacy := g.Node("identity:gcp:legacy-admin-acme-prod-iam-gserviceaccount-com")
	if legacy == nil {
		t.Fatal("legacy service account missing")
	}
	// Workload identity binding: workflow -> service account (assumes, with condition).
	we := outEdge(g, "workflow:acme/agent-platform:release.yml", "assumes", ci.ID)
	if we == nil || len(we.Conditions) != 1 || !strings.Contains(we.Conditions[0], "github-pool") || !strings.Contains(we.Evidence, "attribute.repository/acme/agent-platform") {
		t.Errorf("workload identity edge = %+v", we)
	}
	// storage.objectAdmin binding: policy -> bucket resource, ci has_policy policy.
	bucket := g.Node("resource:gcp:storage-googleapis-com-projects-buckets-prod-artifacts-bucket")
	if bucket == nil || bucket.AttrString("resource_type") != "bucket" {
		t.Fatalf("bucket resource = %+v (ids=%v)", bucket, g.SortedNodeIDs())
	}
	pol := g.Node("policy:gcp:acme-prod:roles-storage-objectadmin")
	if pol == nil {
		t.Fatalf("storage policy missing: %v", g.SortedNodeIDs())
	}
	if e := outEdge(g, ci.ID, "has_policy", pol.ID); e == nil || !e.Write || e.Admin || !e.Read {
		t.Errorf("ci has_policy = %+v", e)
	}
	if e := outEdge(g, pol.ID, "allows", bucket.ID); e == nil || !e.Write || e.Admin || !e.Read {
		t.Errorf("objectAdmin allows = %+v", e)
	}
	// secretAccessor on a secret resource: high sensitivity.
	secret := g.Node("resource:gcp:secretmanager-googleapis-com-projects-123456789012-secrets-prod-db-password")
	if secret == nil || secret.Sensitivity != "high" || secret.AttrString("resource_type") != "secret" {
		t.Fatalf("secret resource = %+v", secret)
	}
	secPol := g.Node("policy:gcp:acme-prod:roles-secretmanager-secretaccessor")
	if secPol == nil {
		t.Fatal("secret accessor policy missing")
	}
	if e := outEdge(g, secPol.ID, "allows", secret.ID); e == nil || !e.Read || e.Write {
		t.Errorf("secretAccessor allows = %+v", e)
	}
	if outEdge(g, legacy.ID, "has_policy", secPol.ID) == nil {
		t.Error("legacy service account should be bound to secretAccessor")
	}
	// roles/owner on the project: admin wildcard actions.
	ownerPol := g.Node("policy:gcp:acme-prod:roles-owner")
	if ownerPol == nil || !ownerPol.AttrBool("admin") {
		t.Fatalf("owner policy = %+v", ownerPol)
	}
	if e := outEdge(g, legacy.ID, "has_policy", ownerPol.ID); e == nil || !e.Admin {
		t.Errorf("legacy owner binding = %+v", e)
	}
	if e := outEdge(g, ownerPol.ID, "allows", proj.ID); e == nil || !e.Admin || !e.Write || !e.Read {
		t.Errorf("owner allows project = %+v", e)
	}
	// Group member -> viewer policy -> project (read only).
	group := g.Node("identity:gcp:group:platform-readers-acme-example")
	if group == nil || group.AttrString("kind") != "GCPGroup" {
		t.Fatalf("group identity = %+v", group)
	}
	viewer := g.Node("policy:gcp:acme-prod:roles-viewer")
	if viewer == nil {
		t.Fatal("viewer policy missing")
	}
	if e := outEdge(g, viewer.ID, "allows", proj.ID); e == nil || !e.Read || e.Write || e.Admin {
		t.Errorf("viewer allows = %+v", e)
	}
	if e := outEdge(g, group.ID, "has_policy", viewer.ID); e == nil || e.Write {
		t.Errorf("group has_policy = %+v", e)
	}
	// Explicit grant: credential:gcp-ci-key -> bucket with read+write.
	key := g.Node("credential:gcp-ci-key")
	if key == nil || key.Type != model.TypeCredential {
		t.Fatalf("gcp-ci-key = %+v", key)
	}
	if e := outEdge(g, key.ID, "grants", bucket.ID); e == nil || !e.Read || !e.Write || e.Admin || strings.Join(e.Actions, ",") != "storage.objects.create,storage.objects.get" {
		t.Errorf("explicit grant = %+v", e)
	}

	// Workload binding without explicit principal gets a synthetic workload identity.
	g2 := model.NewGraph()
	wl := `{"schema":"gcp-iam-export/v1","project":"p1","service_accounts":[{"email":"sa@p1.iam.gserviceaccount.com"}],"workload_identity_bindings":[{"pool":"pool-a","provider":"prov-a","attribute":"attribute.sub","service_account":"sa@p1.iam.gserviceaccount.com"}],"bindings":[{"role":"roles/custom.unknown","members":["user:dev@example.com"]}]}`
	if err := ImportGCPIAM(g2, []byte(wl), "gcp:inline"); err != nil {
		t.Fatal(err)
	}
	synth := g2.Node("identity:gcp:workload:pool-a-prov-a-attribute-sub")
	if synth == nil || synth.AttrString("kind") != "GCPWorkloadIdentity" {
		t.Errorf("synthetic workload identity = %+v (ids=%v)", synth, g2.SortedNodeIDs())
	}
	user := g2.Node("identity:gcp:user:dev-example-com")
	if user == nil || user.AttrString("kind") != "GCPUser" {
		t.Errorf("user identity = %+v", user)
	}
	// Unknown role falls back to the role name and is conservatively write
	// (not admin, because it is not a wildcard or administrative verb).
	custom := g2.Node("policy:gcp:p1:roles-custom-unknown")
	if custom == nil || custom.AttrBool("admin") {
		t.Errorf("custom policy = %+v", custom)
	}
	if e := outEdge(g2, "identity:gcp:user:dev-example-com", "has_policy", custom.ID); e == nil || !e.Write || e.Admin || e.Read {
		t.Errorf("custom role binding = %+v", e)
	}

	// Errors.
	bad := model.NewGraph()
	if err := ImportGCPIAM(bad, []byte(`{"schema":"gcp-iam-export/v1","project":"p","service_accounts":[{"email":"a@b","typo":1}]}`), "bad"); err == nil {
		t.Error("expected unknown-field error")
	}
	if err := ImportGCPIAM(bad, []byte(`{"schema":"wrong","project":"p"}`), "bad"); err == nil || !strings.Contains(err.Error(), "unsupported GCP IAM export schema") {
		t.Errorf("schema error = %v", err)
	}
	if err := ImportGCPIAM(bad, []byte(`{"schema":"gcp-iam-export/v1"}`), "bad"); err == nil || !strings.Contains(err.Error(), "missing project") {
		t.Errorf("missing project error = %v", err)
	}
	if err := ImportGCPIAM(bad, []byte(`{"schema":"gcp-iam-export/v1","project":"p","bindings":[{"members":["user:a@b"]}]}`), "bad"); err == nil || !strings.Contains(err.Error(), "missing role") {
		t.Errorf("missing role error = %v", err)
	}
	if err := ImportGCPIAM(bad, []byte(`{"schema":"gcp-iam-export/v1","project":"p","grants":[{"principal":"user:a@b"}]}`), "bad"); err == nil || !strings.Contains(err.Error(), "needs principal and resource") {
		t.Errorf("bad grant error = %v", err)
	}
}

func TestMultiHopUsageFixture(t *testing.T) {
	g := model.NewGraph()
	for _, f := range []struct {
		name string
		fn   func(*model.Graph, []byte, string) error
	}{
		{"github.json", ImportGitHub},
		{"aws.json", ImportAWS},
	} {
		data, err := os.ReadFile(filepath.Join("..", "..", "examples", "demo", f.name))
		if err != nil {
			t.Fatal(err)
		}
		if err := f.fn(g, data, "demo:"+f.name); err != nil {
			t.Fatal(err)
		}
	}
	g.Finalize()
	if err := ImportUsage(g, readFixture(t, "usage-multihop.json"), "usage:multihop"); err != nil {
		t.Fatal(err)
	}
	// agent:release-agent usage was attributed through uses -> assumes -> has_policy
	// to partner-admin's policy, and to prod-deploy's policy via uses -> assumes.
	agentUsage := 0
	for _, u := range g.Usage {
		if u.Principal == "agent:release-agent" {
			agentUsage++
		}
	}
	if agentUsage != 3 {
		t.Errorf("agent usage events = %d, want 3", agentUsage)
	}
	if !g.IsUsed("workflow:acme/agent-platform:release.yml") {
		t.Error("workflow usage event missing")
	}
}
