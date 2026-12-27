package collect

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amirhosseing/agent-identity-graph/internal/importer"
	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// TestSignAWSRequestKnownAnswer checks the SigV4 implementation against the
// published AWS "get-vanilla" test-suite vector (service "service", region
// us-east-1, 2015-08-30T12:36:00Z).
func TestSignAWSRequestKnownAnswer(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	creds := AWSCredentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
	now := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	if err := SignAWSRequest(req, nil, creds, "us-east-1", "service", now); err != nil {
		t.Fatal(err)
	}
	const want = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := req.Header.Get("Authorization"); got != want {
		t.Errorf("Authorization =\n  %s\nwant\n  %s", got, want)
	}
	if got := req.Header.Get("X-Amz-Date"); got != "20150830T123600Z" {
		t.Errorf("X-Amz-Date = %q", got)
	}
	// Missing credentials must error without echoing the secret.
	if err := SignAWSRequest(req, nil, AWSCredentials{AccessKeyID: "AKID"}, "us-east-1", "iam", now); err == nil {
		t.Error("incomplete credentials should fail")
	}
}

// independentSigV4 recomputes the SigV4 signature from a received request using
// only the standard library, independently of SignAWSRequest's helpers.
func independentSigV4(t *testing.T, r *http.Request, body []byte, secret, region, service string) string {
	t.Helper()
	amzDate := r.Header.Get("X-Amz-Date")
	if len(amzDate) != 16 {
		t.Fatalf("bad X-Amz-Date %q", amzDate)
	}
	date := amzDate[:8]
	host := r.Host
	headers := map[string]string{"host": host, "x-amz-date": amzDate}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		headers["content-type"] = ct
	}
	if tok := r.Header.Get("X-Amz-Security-Token"); tok != "" {
		headers["x-amz-security-token"] = tok
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var ch strings.Builder
	for _, k := range keys {
		ch.WriteString(k + ":" + headers[k] + "\n")
	}
	bodySum := sha256.Sum256(body)
	canonical := r.Method + "\n" + r.URL.EscapedPath() + "\n" + canonicalQueryString(r.URL) + "\n" + ch.String() + "\n" + strings.Join(keys, ";") + "\n" + hex.EncodeToString(bodySum[:])
	canonicalSum := sha256.Sum256([]byte(canonical))
	scope := date + "/" + region + "/" + service + "/aws4_request"
	sts := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(canonicalSum[:])
	mac := func(key, data []byte) []byte {
		h := hmac.New(sha256.New, key)
		h.Write(data)
		return h.Sum(nil)
	}
	k := mac([]byte("AWS4"+secret), []byte(date))
	k = mac(k, []byte(region))
	k = mac(k, []byte(service))
	k = mac(k, []byte("aws4_request"))
	return hex.EncodeToString(mac(k, []byte(sts)))
}

var authHeaderRe = regexp.MustCompile(`^AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/([^/]+)/aws4_request, SignedHeaders=([a-z0-9;-]+), Signature=([0-9a-f]{64})$`)

func TestCollectAWSIAM(t *testing.T) {
	const (
		accessKey = "AKIAEXAMPLEACCESSKEY"
		secretKey = "test-secret-key-value-never-log"
		session   = "test-session-token-never-log"
		region    = "eu-west-1"
	)
	acct := "111122223333"
	trustDoc := url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}},{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}]}`)
	inlineDoc := url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":["arn:aws:s3:::prod-artifacts-bucket"]}]}`)
	adminDoc := url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`)

	var mu sync.Mutex
	var actions []string
	var authOK []bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		auth := r.Header.Get("Authorization")
		m := authHeaderRe.FindStringSubmatch(auth)
		if m == nil {
			t.Errorf("malformed Authorization header: %q", auth)
			http.Error(w, "bad auth", http.StatusBadRequest)
			return
		}
		scopeOK := m[1] == accessKey && m[3] == region && m[4] == "iam" && r.Header.Get("X-Amz-Security-Token") == session
		expected := independentSigV4(t, r, body, secretKey, region, "iam")
		sigOK := m[6] == expected
		mu.Lock()
		authOK = append(authOK, scopeOK && sigOK)
		mu.Unlock()
		if !scopeOK || !sigOK {
			w.Header().Set("Content-Type", "text/xml")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code><Message>The request signature we calculated does not match</Message></Error><RequestId>req-sig</RequestId></ErrorResponse>`))
			return
		}
		form, _ := url.ParseQuery(string(body))
		action := form.Get("Action")
		mu.Lock()
		actions = append(actions, action)
		mu.Unlock()
		if form.Get("Version") != "2010-05-08" {
			t.Errorf("action %s: Version = %q", action, form.Get("Version"))
		}
		w.Header().Set("Content-Type", "text/xml")
		role := func(name string) string {
			return `<member><Path>/</Path><RoleName>` + name + `</RoleName><RoleId>AROA` + name + `</RoleId><Arn>arn:aws:iam::` + acct + `:role/` + name + `</Arn><CreateDate>2026-01-01T00:00:00Z</CreateDate></member>`
		}
		switch action {
		case "ListRoles":
			if form.Get("Marker") == "" {
				_, _ = w.Write([]byte(`<ListRolesResponse><ListRolesResult><IsTruncated>true</IsTruncated><Marker>page-2</Marker><Roles>` + role("ci-deploy") + `</Roles></ListRolesResult></ListRolesResponse>`))
			} else if form.Get("Marker") == "page-2" {
				_, _ = w.Write([]byte(`<ListRolesResponse><ListRolesResult><IsTruncated>false</IsTruncated><Roles>` + role("legacy-admin") + `</Roles></ListRolesResult></ListRolesResponse>`))
			} else {
				t.Errorf("unexpected ListRoles marker %q", form.Get("Marker"))
			}
		case "GetRole":
			name := form.Get("RoleName")
			if name == "ci-deploy" {
				_, _ = w.Write([]byte(`<GetRoleResponse><GetRoleResult><Role><RoleName>ci-deploy</RoleName><Arn>arn:aws:iam::` + acct + `:role/ci-deploy</Arn><AssumeRolePolicyDocument>` + trustDoc + `</AssumeRolePolicyDocument></Role></GetRoleResult></GetRoleResponse>`))
			} else {
				_, _ = w.Write([]byte(`<GetRoleResponse><GetRoleResult><Role><RoleName>legacy-admin</RoleName><Arn>arn:aws:iam::` + acct + `:role/legacy-admin</Arn><AssumeRolePolicyDocument>` + url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]}`) + `</AssumeRolePolicyDocument></Role></GetRoleResult></GetRoleResponse>`))
			}
		case "ListRolePolicies":
			if form.Get("RoleName") == "ci-deploy" {
				_, _ = w.Write([]byte(`<ListRolePoliciesResponse><ListRolePoliciesResult><PolicyNames><member>ci-deploy-inline</member></PolicyNames><IsTruncated>false</IsTruncated></ListRolePoliciesResult></ListRolePoliciesResponse>`))
			} else {
				_, _ = w.Write([]byte(`<ListRolePoliciesResponse><ListRolePoliciesResult><PolicyNames></PolicyNames><IsTruncated>false</IsTruncated></ListRolePoliciesResult></ListRolePoliciesResponse>`))
			}
		case "GetRolePolicy":
			if form.Get("RoleName") != "ci-deploy" || form.Get("PolicyName") != "ci-deploy-inline" {
				t.Errorf("unexpected GetRolePolicy params %v", form)
			}
			_, _ = w.Write([]byte(`<GetRolePolicyResponse><GetRolePolicyResult><RoleName>ci-deploy</RoleName><PolicyName>ci-deploy-inline</PolicyName><PolicyDocument>` + inlineDoc + `</PolicyDocument></GetRolePolicyResult></GetRolePolicyResponse>`))
		case "ListAttachedRolePolicies":
			if form.Get("RoleName") == "ci-deploy" {
				_, _ = w.Write([]byte(`<ListAttachedRolePoliciesResponse><ListAttachedRolePoliciesResult><AttachedPolicies><member><PolicyName>ReadOnlyAccess</PolicyName><PolicyArn>arn:aws:iam::aws:policy/ReadOnlyAccess</PolicyArn></member><member><PolicyName>AdministratorAccess</PolicyName><PolicyArn>arn:aws:iam::aws:policy/AdministratorAccess</PolicyArn></member></AttachedPolicies><IsTruncated>false</IsTruncated></ListAttachedRolePoliciesResult></ListAttachedRolePoliciesResponse>`))
			} else {
				_, _ = w.Write([]byte(`<ListAttachedRolePoliciesResponse><ListAttachedRolePoliciesResult><AttachedPolicies><member><PolicyName>AdministratorAccess</PolicyName><PolicyArn>arn:aws:iam::aws:policy/AdministratorAccess</PolicyArn></member></AttachedPolicies><IsTruncated>false</IsTruncated></ListAttachedRolePoliciesResult></ListAttachedRolePoliciesResponse>`))
			}
		case "GetPolicy":
			arn := form.Get("PolicyArn")
			if arn == "arn:aws:iam::aws:policy/AdministratorAccess" {
				_, _ = w.Write([]byte(`<GetPolicyResponse><GetPolicyResult><Policy><PolicyName>AdministratorAccess</PolicyName><Arn>` + arn + `</Arn><DefaultVersionId>v3</DefaultVersionId></Policy></GetPolicyResult></GetPolicyResponse>`))
			} else {
				_, _ = w.Write([]byte(`<GetPolicyResponse><GetPolicyResult><Policy><PolicyName>ReadOnlyAccess</PolicyName><Arn>` + arn + `</Arn><DefaultVersionId>v5</DefaultVersionId></Policy></GetPolicyResult></GetPolicyResponse>`))
			}
		case "GetPolicyVersion":
			arn := form.Get("PolicyArn")
			if arn == "arn:aws:iam::aws:policy/AdministratorAccess" {
				if form.Get("VersionId") != "v3" {
					t.Errorf("AdministratorAccess version = %q", form.Get("VersionId"))
				}
				_, _ = w.Write([]byte(`<GetPolicyVersionResponse><GetPolicyVersionResult><PolicyVersion><Document>` + adminDoc + `</Document><VersionId>v3</VersionId><IsDefaultVersion>true</IsDefaultVersion></PolicyVersion></GetPolicyVersionResult></GetPolicyVersionResponse>`))
			} else {
				_, _ = w.Write([]byte(`<GetPolicyVersionResponse><GetPolicyVersionResult><PolicyVersion><Document>` + url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"*"}]}`) + `</Document><VersionId>v5</VersionId><IsDefaultVersion>true</IsDefaultVersion></PolicyVersion></GetPolicyVersionResult></GetPolicyVersionResponse>`))
			}
		case "ListOpenIDConnectProviders":
			_, _ = w.Write([]byte(`<ListOpenIDConnectProvidersResponse><ListOpenIDConnectProvidersResult><OpenIDConnectProviderList><member><Arn>arn:aws:iam::` + acct + `:oidc-provider/token.actions.githubusercontent.com</Arn></member></OpenIDConnectProviderList></ListOpenIDConnectProvidersResult></ListOpenIDConnectProvidersResponse>`))
		case "GetOpenIDConnectProvider":
			if form.Get("OpenIDConnectProviderArn") != "arn:aws:iam::"+acct+":oidc-provider/token.actions.githubusercontent.com" {
				t.Errorf("unexpected OIDC ARN %q", form.Get("OpenIDConnectProviderArn"))
			}
			_, _ = w.Write([]byte(`<GetOpenIDConnectProviderResponse><GetOpenIDConnectProviderResult><Url>token.actions.githubusercontent.com</Url><ClientIDList><member>sts.amazonaws.com</member></ClientIDList><ThumbprintList><member>6938fd4d98bab03faadb97b34396831e3780aea1</member></ThumbprintList></GetOpenIDConnectProviderResult></GetOpenIDConnectProviderResponse>`))
		default:
			t.Errorf("unexpected IAM action %q", action)
			http.Error(w, "unknown", http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	now := func() time.Time { return time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC) }
	out, warnings, err := CollectAWSIAM(context.Background(), AWSIAMOptions{
		Region: region, Endpoint: srv.URL, Environment: "prod", Owner: "platform",
		Credentials: AWSCredentials{AccessKeyID: accessKey, SecretAccessKey: secretKey, SessionToken: session},
		HTTPClient:  srv.Client(), Now: now,
	})
	if err != nil {
		t.Fatalf("CollectAWSIAM: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v", warnings)
	}
	// Every request must have carried a valid SigV4 signature with iam scope.
	if len(authOK) == 0 {
		t.Fatal("no requests recorded")
	}
	for i, ok := range authOK {
		if !ok {
			t.Errorf("request %d failed SigV4 verification", i)
		}
	}
	// Pagination: ListRoles must have been called twice (Marker page-2).
	if got := strings.Join(actions, ","); !strings.HasPrefix(got, "ListRoles,ListRoles,") {
		t.Errorf("action order = %s", got)
	}
	// Managed policy documents are fetched once per ARN and cached across roles.
	getPolicyVersionCount := 0
	for _, a := range actions {
		if a == "GetPolicyVersion" {
			getPolicyVersionCount++
		}
	}
	if getPolicyVersionCount != 2 {
		t.Errorf("GetPolicyVersion calls = %d, want 2 (cached across roles)", getPolicyVersionCount)
	}
	// Credentials must never appear in the output.
	text := string(out)
	for _, secret := range []string{secretKey, session, accessKey} {
		if strings.Contains(text, secret) {
			t.Errorf("export leaks credential material %q", secret)
		}
	}

	var ex importer.AWSIAMExport
	if err := json.Unmarshal(out, &ex); err != nil {
		t.Fatalf("invalid export JSON: %v", err)
	}
	if ex.Schema != "aws-iam-export/v1" || ex.AccountID != acct || ex.Region != region {
		t.Errorf("export header = %s/%s/%s", ex.Schema, ex.AccountID, ex.Region)
	}
	if len(ex.Roles) != 2 || ex.Roles[0].Name != "ci-deploy" || ex.Roles[1].Name != "legacy-admin" {
		t.Fatalf("roles = %+v", ex.Roles)
	}
	ci := ex.Roles[0]
	if ci.Account != acct || ci.Environment != "prod" || ci.Owner != "platform" || ci.TrustPolicy == nil {
		t.Errorf("ci-deploy role = %+v", ci)
	}
	if len(ci.InlinePolicies) != 1 || ci.InlinePolicies[0].Name != "ci-deploy-inline" || len(ci.AttachedPolicies) != 2 {
		t.Errorf("ci-deploy policies = inline %+v attached %+v", ci.InlinePolicies, ci.AttachedPolicies)
	}
	if len(ex.OIDCProviders) != 1 || ex.OIDCProviders[0].URL != "token.actions.githubusercontent.com" || len(ex.OIDCProviders[0].ClientIDList) != 1 {
		t.Errorf("oidc providers = %+v", ex.OIDCProviders)
	}

	// The export must round-trip into the graph importer and produce the
	// expected nodes/edges.
	g := model.NewGraph()
	if err := importer.ImportAWSIAM(g, out, "aws-iam:test"); err != nil {
		t.Fatalf("ImportAWSIAM rejected collector output: %v", err)
	}
	if g.Node("role:aws:ci-deploy") == nil || g.Node("identity:aws:oidc:token-actions-githubusercontent-com") == nil {
		t.Error("expected role and OIDC provider nodes")
	}
}

func TestCollectAWSIAMPaginationCapAndErrors(t *testing.T) {
	const secret = "secret-must-not-leak"
	var calls int
	var mode string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		m := mode
		mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		w.Header().Set("Content-Type", "text/xml")
		switch m {
		case "cap":
			if form.Get("Action") == "ListRoles" {
				next := "next-1"
				if form.Get("Marker") != "" {
					next = form.Get("Marker") + "+1"
				}
				_, _ = w.Write([]byte(`<ListRolesResponse><ListRolesResult><IsTruncated>true</IsTruncated><Marker>` + next + `</Marker><Roles><member><RoleName>r` + form.Get("Marker") + `</RoleName><Arn>arn:aws:iam::111122223333:role/r</Arn></member></Roles></ListRolesResult></ListRolesResponse>`))
				return
			}
		case "same-marker":
			if form.Get("Action") == "ListRoles" {
				_, _ = w.Write([]byte(`<ListRolesResponse><ListRolesResult><IsTruncated>true</IsTruncated><Marker>loop</Marker><Roles></Roles></ListRolesResult></ListRolesResponse>`))
				return
			}
		case "xml-error":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<ErrorResponse><Error><Code>AccessDenied</Code><Message>User is not authorized to perform: iam:ListRoles</Message></Error><RequestId>abc-123</RequestId></ErrorResponse>`))
			return
		case "plain-error":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`upstream unavailable`))
			return
		case "budget":
			// Return roles forever with fresh markers, forcing the request budget to trip.
			next := "more-1"
			if form.Get("Marker") != "" {
				next = form.Get("Marker") + "+1"
			}
			_, _ = w.Write([]byte(`<ListRolesResponse><ListRolesResult><IsTruncated>true</IsTruncated><Marker>` + next + `</Marker><Roles><member><RoleName>r</RoleName><Arn>arn:aws:iam::111122223333:role/r</Arn></member></Roles></ListRolesResult></ListRolesResponse>`))
			return
		case "bad-doc":
			if form.Get("Action") == "ListRoles" {
				_, _ = w.Write([]byte(`<ListRolesResponse><ListRolesResult><IsTruncated>false</IsTruncated><Roles><member><RoleName>r</RoleName><Arn>arn:aws:iam::111122223333:role/r</Arn></member></Roles></ListRolesResult></ListRolesResponse>`))
				return
			}
			if form.Get("Action") == "GetRole" {
				_, _ = w.Write([]byte(`<GetRoleResponse><GetRoleResult><Role><RoleName>r</RoleName><AssumeRolePolicyDocument>%7Bnot-json</AssumeRolePolicyDocument></Role></GetRoleResult></GetRoleResponse>`))
				return
			}
		}
		_, _ = w.Write([]byte(`<Empty/>`))
	}))
	defer srv.Close()
	creds := AWSCredentials{AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: secret}
	ctx := context.Background()

	// Pagination cap: 2 pages allowed, server keeps returning markers -> warning, no error.
	mode = "cap"
	calls = 0
	out, warnings, err := CollectAWSIAM(ctx, AWSIAMOptions{Endpoint: srv.URL, Credentials: creds, HTTPClient: srv.Client(), MaxPages: 2})
	if err != nil {
		t.Fatalf("capped pagination should warn, not fail: %v", err)
	}
	if len(warnings) == 0 || !strings.Contains(warnings[0], "pagination capped at 2 pages") {
		t.Errorf("warnings = %v", warnings)
	}
	var ex importer.AWSIAMExport
	if err := json.Unmarshal(out, &ex); err != nil || len(ex.Roles) != 2 {
		t.Errorf("capped roles = %d err=%v", len(ex.Roles), err)
	}

	// Same marker twice -> explicit loop error.
	mode = "same-marker"
	_, _, err = CollectAWSIAM(ctx, AWSIAMOptions{Endpoint: srv.URL, Credentials: creds, HTTPClient: srv.Client()})
	if err == nil || !strings.Contains(err.Error(), "same pagination marker") {
		t.Errorf("loop error = %v", err)
	}

	// XML error -> code/message/request id surfaced, secret absent.
	mode = "xml-error"
	_, _, err = CollectAWSIAM(ctx, AWSIAMOptions{Endpoint: srv.URL, Credentials: creds, HTTPClient: srv.Client()})
	if err == nil || !strings.Contains(err.Error(), "IAM error AccessDenied") || !strings.Contains(err.Error(), "not authorized") || !strings.Contains(err.Error(), "abc-123") {
		t.Errorf("xml error = %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Error("error leaks the secret access key")
	}

	// Non-XML error -> HTTP status + snippet.
	mode = "plain-error"
	_, _, err = CollectAWSIAM(ctx, AWSIAMOptions{Endpoint: srv.URL, Credentials: creds, HTTPClient: srv.Client()})
	if err == nil || !strings.Contains(err.Error(), "HTTP 502") || !strings.Contains(err.Error(), "upstream unavailable") {
		t.Errorf("plain error = %v", err)
	}

	// Request budget -> clear error before exceeding the budget.
	mode = "budget"
	calls = 0
	_, _, err = CollectAWSIAM(ctx, AWSIAMOptions{Endpoint: srv.URL, Credentials: creds, HTTPClient: srv.Client(), MaxPages: 50, MaxRequests: 3})
	if err == nil || !strings.Contains(err.Error(), "request budget exceeded") {
		t.Errorf("budget error = %v", err)
	}
	if calls > 3 {
		t.Errorf("server saw %d requests, budget was 3", calls)
	}

	// Unparseable trust policy document -> error naming the action.
	mode = "bad-doc"
	_, _, err = CollectAWSIAM(ctx, AWSIAMOptions{Endpoint: srv.URL, Credentials: creds, HTTPClient: srv.Client()})
	if err == nil || !strings.Contains(err.Error(), "GetRole r") {
		t.Errorf("bad document error = %v", err)
	}

	// Missing credentials and bad endpoint fail before any request.
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_SESSION_TOKEN", "")
	if _, _, err := CollectAWSIAM(ctx, AWSIAMOptions{Endpoint: srv.URL, HTTPClient: srv.Client()}); err == nil || !strings.Contains(err.Error(), "AWS credentials not found") {
		t.Errorf("missing credentials error = %v", err)
	}
	if _, _, err := CollectAWSIAM(ctx, AWSIAMOptions{Endpoint: "::bad", Credentials: creds}); err == nil || !strings.Contains(err.Error(), "invalid IAM endpoint URL") {
		t.Errorf("bad endpoint error = %v", err)
	}
	// Credentials from the environment are picked up when options are empty.
	mode = "xml-error"
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAFROMENV")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "env-secret")
	t.Setenv("AWS_REGION", "ap-south-1")
	_, _, err = CollectAWSIAM(ctx, AWSIAMOptions{Endpoint: srv.URL, HTTPClient: srv.Client()})
	if err == nil || !strings.Contains(err.Error(), "IAM error AccessDenied") {
		t.Errorf("env credentials run error = %v (want the server's XML error, proving creds were sent)", err)
	}
}

func TestCanonicalQueryStringAndPercentEncode(t *testing.T) {
	u, _ := url.Parse("https://iam.amazonaws.com/?b=2&a=hello%20world&a=1&c=x~y*z")
	if got := canonicalQueryString(u); got != "a=1&a=hello%20world&b=2&c=x~y%2Az" {
		t.Errorf("canonicalQueryString = %q", got)
	}
	if got := awsPercentEncode("a-b_c.d~e f/g"); got != "a-b_c.d~e%20f%2Fg" {
		t.Errorf("awsPercentEncode = %q", got)
	}
	if got := canonicalQueryString(nil); got != "" {
		t.Errorf("nil query = %q", got)
	}
}
