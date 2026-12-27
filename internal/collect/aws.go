package collect

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Amirhosseing/agent-identity-graph/internal/importer"
)

const (
	// DefaultAWSIAMEndpoint is the global AWS IAM API endpoint.
	DefaultAWSIAMEndpoint = "https://iam.amazonaws.com"
	// DefaultAWSIAMRegion is the signing region used when none is configured.
	DefaultAWSIAMRegion = "us-east-1"

	awsSigV4Algorithm     = "AWS4-HMAC-SHA256"
	awsIAMService         = "iam"
	awsIAMAPIVersion      = "2010-05-08"
	defaultAWSMaxPages    = 10
	defaultAWSMaxRequests = 500
	// MaxAWSRequests caps the total number of IAM API calls per collection run.
	MaxAWSRequests = 2000
	// MaxAWSPages caps pagination per list call.
	MaxAWSPages = 50
)

// AWSCredentials holds temporary or long-lived AWS credentials. They are only
// ever read from the process environment by the CLI; nothing here is logged.
type AWSCredentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

// Complete reports whether the access key pair is present.
func (c AWSCredentials) Complete() bool {
	return strings.TrimSpace(c.AccessKeyID) != "" && strings.TrimSpace(c.SecretAccessKey) != ""
}

// AWSCredentialsFromEnv reads AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and the
// optional AWS_SESSION_TOKEN from the environment. No credential files, IMDS
// or credential-process helpers are consulted.
func AWSCredentialsFromEnv() AWSCredentials {
	return AWSCredentials{
		AccessKeyID:     strings.TrimSpace(os.Getenv("AWS_ACCESS_KEY_ID")),
		SecretAccessKey: strings.TrimSpace(os.Getenv("AWS_SECRET_ACCESS_KEY")),
		SessionToken:    strings.TrimSpace(os.Getenv("AWS_SESSION_TOKEN")),
	}
}

// AWSIAMOptions configures the read-only AWS IAM collector.
type AWSIAMOptions struct {
	Region      string
	Endpoint    string
	Environment string
	Owner       string
	Credentials AWSCredentials
	HTTPClient  *http.Client
	// MaxPages bounds pagination per list call (default 10, max MaxAWSPages).
	MaxPages int
	// MaxRequests bounds the total number of API calls (default 500, max MaxAWSRequests).
	MaxRequests int
	// Now returns the signing time; defaults to time.Now (overridable in tests).
	Now func() time.Time
}

// sha256Hex returns the lowercase hex SHA-256 of data.
func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

// deriveSigningKey computes the SigV4 signing key:
// HMAC(HMAC(HMAC(HMAC("AWS4"+secret, date), region), service), "aws4_request").
func deriveSigningKey(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

// canonicalQueryString encodes query parameters in SigV4 canonical form
// (sorted by key, then value, RFC 3986 percent-encoding).
func canonicalQueryString(u *url.URL) string {
	if u == nil || u.RawQuery == "" {
		return ""
	}
	values, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return ""
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), values[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, awsPercentEncode(k)+"="+awsPercentEncode(v))
		}
	}
	return strings.Join(parts, "&")
}

// awsPercentEncode implements the RFC 3986 encoding SigV4 requires: unreserved
// characters A-Z a-z 0-9 - _ . ~ are kept, everything else is %XX (uppercase).
func awsPercentEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

// SignAWSRequest signs req in place with AWS Signature Version 4 for the given
// service and region. payload must be the exact request body bytes. It sets
// Host, X-Amz-Date, X-Amz-Security-Token (when a session token is present) and
// Authorization. Errors never contain credential material.
func SignAWSRequest(req *http.Request, payload []byte, creds AWSCredentials, region, service string, now time.Time) error {
	if req == nil || req.URL == nil {
		return fmt.Errorf("sign: nil request")
	}
	if !creds.Complete() {
		return fmt.Errorf("sign: AWS access key id and secret access key are required")
	}
	if strings.TrimSpace(region) == "" {
		region = DefaultAWSIAMRegion
	}
	if strings.TrimSpace(service) == "" {
		service = awsIAMService
	}
	now = now.UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	if host == "" {
		return fmt.Errorf("sign: request has no host")
	}
	req.Host = host
	req.Header.Set("X-Amz-Date", amzDate)
	if tok := strings.TrimSpace(creds.SessionToken); tok != "" {
		req.Header.Set("X-Amz-Security-Token", tok)
	}

	headers := map[string]string{
		"host":       host,
		"x-amz-date": amzDate,
	}
	if ct := strings.TrimSpace(req.Header.Get("Content-Type")); ct != "" {
		headers["content-type"] = ct
	}
	if tok := strings.TrimSpace(creds.SessionToken); tok != "" {
		headers["x-amz-security-token"] = tok
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonicalHeaders strings.Builder
	for _, name := range names {
		canonicalHeaders.WriteString(name + ":" + headers[name] + "\n")
	}
	signedHeaders := strings.Join(names, ";")

	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalRequest := strings.Join([]string{
		method,
		canonicalURI,
		canonicalQueryString(req.URL),
		canonicalHeaders.String(),
		signedHeaders,
		sha256Hex(payload),
	}, "\n")
	scope := dateStamp + "/" + strings.TrimSpace(region) + "/" + strings.TrimSpace(service) + "/aws4_request"
	stringToSign := strings.Join([]string{
		awsSigV4Algorithm,
		amzDate,
		scope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")
	signingKey := deriveSigningKey(creds.SecretAccessKey, dateStamp, strings.TrimSpace(region), strings.TrimSpace(service))
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))
	req.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		awsSigV4Algorithm, creds.AccessKeyID, scope, signedHeaders, signature))
	return nil
}

// ---------- IAM XML shapes ----------

type iamErrorResponse struct {
	XMLName xml.Name `xml:"ErrorResponse"`
	Error   struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	} `xml:"Error"`
	RequestID string `xml:"RequestId"`
}

type rawIAMRole struct {
	Path                     string `xml:"Path"`
	RoleName                 string `xml:"RoleName"`
	RoleID                   string `xml:"RoleId"`
	Arn                      string `xml:"Arn"`
	CreateDate               string `xml:"CreateDate"`
	AssumeRolePolicyDocument string `xml:"AssumeRolePolicyDocument"`
	Description              string `xml:"Description"`
	MaxSessionDuration       int    `xml:"MaxSessionDuration"`
}

type listRolesResponse struct {
	Result struct {
		Roles struct {
			Member []rawIAMRole `xml:"member"`
		} `xml:"Roles"`
		IsTruncated bool   `xml:"IsTruncated"`
		Marker      string `xml:"Marker"`
	} `xml:"ListRolesResult"`
}

type getRoleResponse struct {
	Result struct {
		Role rawIAMRole `xml:"Role"`
	} `xml:"GetRoleResult"`
}

type listRolePoliciesResponse struct {
	Result struct {
		PolicyNames struct {
			Member []string `xml:"member"`
		} `xml:"PolicyNames"`
		IsTruncated bool   `xml:"IsTruncated"`
		Marker      string `xml:"Marker"`
	} `xml:"ListRolePoliciesResult"`
}

type getRolePolicyResponse struct {
	Result struct {
		RoleName       string `xml:"RoleName"`
		PolicyName     string `xml:"PolicyName"`
		PolicyDocument string `xml:"PolicyDocument"`
	} `xml:"GetRolePolicyResult"`
}

type rawAttachedPolicy struct {
	PolicyName string `xml:"PolicyName"`
	PolicyArn  string `xml:"PolicyArn"`
}

type listAttachedRolePoliciesResponse struct {
	Result struct {
		AttachedPolicies struct {
			Member []rawAttachedPolicy `xml:"member"`
		} `xml:"AttachedPolicies"`
		IsTruncated bool   `xml:"IsTruncated"`
		Marker      string `xml:"Marker"`
	} `xml:"ListAttachedRolePoliciesResult"`
}

type getPolicyResponse struct {
	Result struct {
		Policy struct {
			PolicyName       string `xml:"PolicyName"`
			PolicyID         string `xml:"PolicyId"`
			Arn              string `xml:"Arn"`
			Path             string `xml:"Path"`
			DefaultVersionID string `xml:"DefaultVersionId"`
			Description      string `xml:"Description"`
		} `xml:"Policy"`
	} `xml:"GetPolicyResult"`
}

type getPolicyVersionResponse struct {
	Result struct {
		PolicyVersion struct {
			Document         string `xml:"Document"`
			VersionID        string `xml:"VersionId"`
			IsDefaultVersion bool   `xml:"IsDefaultVersion"`
		} `xml:"PolicyVersion"`
	} `xml:"GetPolicyVersionResult"`
}

type listOIDCProvidersResponse struct {
	Result struct {
		List struct {
			Member []struct {
				Arn string `xml:"Arn"`
			} `xml:"member"`
		} `xml:"OpenIDConnectProviderList"`
	} `xml:"ListOpenIDConnectProvidersResult"`
}

type getOIDCProviderResponse struct {
	Result struct {
		Url            string   `xml:"Url"`
		ClientIDList   []string `xml:"ClientIDList>member"`
		ThumbprintList []string `xml:"ThumbprintList>member"`
	} `xml:"GetOpenIDConnectProviderResult"`
}

// ---------- IAM client ----------

type awsIAMClient struct {
	endpoint    string
	region      string
	creds       AWSCredentials
	httpClient  *http.Client
	now         func() time.Time
	maxPages    int
	maxRequests int
	requests    int
}

func (c *awsIAMClient) do(ctx context.Context, action string, params url.Values, out any) error {
	if c.requests >= c.maxRequests {
		return fmt.Errorf("%s: IAM request budget exceeded (%d requests); narrow the account or raise --max-requests", action, c.maxRequests)
	}
	params.Set("Action", action)
	params.Set("Version", awsIAMAPIVersion)
	body := []byte(params.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%s: build request: %w", action, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	req.Header.Set("Accept", "application/xml")
	req.Header.Set("User-Agent", collectorUserAgent)
	if err := SignAWSRequest(req, body, c.creds, c.region, awsIAMService, c.now()); err != nil {
		return fmt.Errorf("%s: %w", action, err)
	}
	c.requests++
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s: request failed: %w", action, err)
	}
	defer resp.Body.Close()
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if readErr != nil {
		return fmt.Errorf("%s: read response: %w", action, readErr)
	}
	if len(data) > maxResponseBytes {
		return fmt.Errorf("%s: response exceeds %d bytes", action, maxResponseBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return iamHTTPError(action, resp.StatusCode, data)
	}
	if out != nil {
		if err := xml.Unmarshal(data, out); err != nil {
			return fmt.Errorf("%s: decode IAM XML response: %w", action, err)
		}
	}
	return nil
}

// iamHTTPError formats an IAM error response. Only the IAM error code, message
// and request ID are included; request headers (and therefore credentials) are
// never part of the error.
func iamHTTPError(action string, status int, body []byte) error {
	var parsed iamErrorResponse
	if err := xml.Unmarshal(body, &parsed); err == nil && (parsed.Error.Code != "" || parsed.Error.Message != "") {
		code := strings.TrimSpace(parsed.Error.Code)
		if code == "" {
			code = "UnknownError"
		}
		msg := strings.TrimSpace(parsed.Error.Message)
		if reqID := strings.TrimSpace(parsed.RequestID); reqID != "" {
			return fmt.Errorf("%s: IAM error %s: %s (HTTP %d, request %s)", action, code, msg, status, reqID)
		}
		return fmt.Errorf("%s: IAM error %s: %s (HTTP %d)", action, code, msg, status)
	}
	snippet := strings.TrimSpace(string(body))
	if len(snippet) > 200 {
		snippet = snippet[:200] + "…"
	}
	if snippet == "" {
		return fmt.Errorf("%s: HTTP %d with empty body", action, status)
	}
	return fmt.Errorf("%s: HTTP %d: %s", action, status, snippet)
}

// parseIAMPolicyDocument decodes an IAM URL-encoded JSON policy document.
func parseIAMPolicyDocument(raw string) (map[string]any, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	decoded, err := url.QueryUnescape(raw)
	if err != nil {
		decoded = raw
	}
	decoded = strings.TrimSpace(decoded)
	if decoded == "" {
		return nil, nil
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(decoded), &doc); err != nil {
		return nil, fmt.Errorf("decode policy document JSON: %w", err)
	}
	return doc, nil
}

func accountFromIAMARN(arn string) string {
	parts := strings.Split(arn, ":")
	if len(parts) >= 5 && parts[0] == "arn" {
		return parts[4]
	}
	return ""
}

func oidcURLFromARN(arn string) string {
	if i := strings.Index(arn, ":oidc-provider/"); i >= 0 {
		return arn[i+len(":oidc-provider/"):]
	}
	return ""
}

// CollectAWSIAM performs read-only IAM API calls (ListRoles, GetRole,
// ListRolePolicies, GetRolePolicy, ListAttachedRolePolicies, GetPolicy,
// GetPolicyVersion, ListOpenIDConnectProviders, GetOpenIDConnectProvider) and
// returns an aws-iam-export/v1 JSON document suitable for `aig build --aws-iam`.
// Credentials come only from opts or the environment; they are never logged or
// written to the export.
func CollectAWSIAM(ctx context.Context, opts AWSIAMOptions) ([]byte, []string, error) {
	region := strings.TrimSpace(opts.Region)
	if region == "" {
		region = strings.TrimSpace(os.Getenv("AWS_REGION"))
	}
	if region == "" {
		region = strings.TrimSpace(os.Getenv("AWS_DEFAULT_REGION"))
	}
	if region == "" {
		region = DefaultAWSIAMRegion
	}
	endpoint := strings.TrimRight(strings.TrimSpace(opts.Endpoint), "/")
	if endpoint == "" {
		endpoint = DefaultAWSIAMEndpoint
	}
	parsed, err := url.ParseRequestURI(endpoint)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, nil, fmt.Errorf("invalid IAM endpoint URL %q", endpoint)
	}
	creds := opts.Credentials
	if !creds.Complete() {
		creds = AWSCredentialsFromEnv()
	}
	if !creds.Complete() {
		return nil, nil, fmt.Errorf("AWS credentials not found: set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (and AWS_SESSION_TOKEN for temporary credentials) in the environment; the collector reads no credential files")
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	maxPages := opts.MaxPages
	if maxPages <= 0 {
		maxPages = defaultAWSMaxPages
	}
	if maxPages > MaxAWSPages {
		maxPages = MaxAWSPages
	}
	maxRequests := opts.MaxRequests
	if maxRequests <= 0 {
		maxRequests = defaultAWSMaxRequests
	}
	if maxRequests > MaxAWSRequests {
		maxRequests = MaxAWSRequests
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	c := &awsIAMClient{
		endpoint: endpoint, region: region, creds: creds, httpClient: client,
		now: now, maxPages: maxPages, maxRequests: maxRequests,
	}
	var warnings []string

	// 1. ListRoles (paginated via IsTruncated/Marker, capped at maxPages).
	var rawRoles []rawIAMRole
	marker := ""
	for p := 0; p < maxPages; p++ {
		params := url.Values{"MaxItems": {"1000"}}
		if marker != "" {
			params.Set("Marker", marker)
		}
		var resp listRolesResponse
		if err := c.do(ctx, "ListRoles", params, &resp); err != nil {
			return nil, warnings, err
		}
		rawRoles = append(rawRoles, resp.Result.Roles.Member...)
		if !resp.Result.IsTruncated || resp.Result.Marker == "" {
			break
		}
		if resp.Result.Marker == marker {
			return nil, warnings, fmt.Errorf("ListRoles: IAM returned the same pagination marker twice; aborting to avoid a loop")
		}
		marker = resp.Result.Marker
		if p == maxPages-1 {
			warnings = append(warnings, fmt.Sprintf("ListRoles: pagination capped at %d pages; remaining roles were not collected", maxPages))
		}
	}
	sort.SliceStable(rawRoles, func(i, j int) bool { return rawRoles[i].RoleName < rawRoles[j].RoleName })

	accountID := ""
	for _, r := range rawRoles {
		if acct := accountFromIAMARN(r.Arn); acct != "" {
			accountID = acct
			break
		}
	}

	export := importer.AWSIAMExport{
		Schema:        importer.AWSIAMExportSchema,
		AccountID:     accountID,
		Region:        region,
		Roles:         []importer.AWSIAMRole{},
		OIDCProviders: []importer.AWSIAMOIDCProvider{},
	}

	// 2. OIDC providers.
	var oidcList listOIDCProvidersResponse
	if err := c.do(ctx, "ListOpenIDConnectProviders", url.Values{}, &oidcList); err != nil {
		return nil, warnings, err
	}
	oidcARNs := make([]string, 0, len(oidcList.Result.List.Member))
	for _, m := range oidcList.Result.List.Member {
		if arn := strings.TrimSpace(m.Arn); arn != "" {
			oidcARNs = append(oidcARNs, arn)
		}
	}
	sort.Strings(oidcARNs)
	for _, arn := range oidcARNs {
		var resp getOIDCProviderResponse
		if err := c.do(ctx, "GetOpenIDConnectProvider", url.Values{"OpenIDConnectProviderArn": {arn}}, &resp); err != nil {
			return nil, warnings, err
		}
		export.OIDCProviders = append(export.OIDCProviders, importer.AWSIAMOIDCProvider{
			ARN:            arn,
			URL:            strings.TrimSpace(resp.Result.Url),
			ClientIDList:   append([]string(nil), resp.Result.ClientIDList...),
			ThumbprintList: append([]string(nil), resp.Result.ThumbprintList...),
			Account:        accountFromIAMARN(arn),
		})
	}

	// 3. Roles: trust policy, inline policies, attached managed policies.
	managedPolicyCache := map[string]*importer.AWSIAMPolicy{}
	for _, raw := range rawRoles {
		name := strings.TrimSpace(raw.RoleName)
		if name == "" {
			continue
		}
		role := importer.AWSIAMRole{
			Name:        name,
			ARN:         raw.Arn,
			Account:     accountFromIAMARN(raw.Arn),
			Path:        raw.Path,
			RoleID:      raw.RoleID,
			Description: raw.Description,
			Environment: strings.TrimSpace(opts.Environment),
			Owner:       strings.TrimSpace(opts.Owner),
		}
		if role.Account == "" {
			role.Account = accountID
		}

		// GetRole -> AssumeRolePolicyDocument (trust policy).
		var gr getRoleResponse
		if err := c.do(ctx, "GetRole", url.Values{"RoleName": {name}}, &gr); err != nil {
			return nil, warnings, err
		}
		if doc := strings.TrimSpace(gr.Result.Role.AssumeRolePolicyDocument); doc != "" {
			trust, err := parseIAMPolicyDocument(doc)
			if err != nil {
				return nil, warnings, fmt.Errorf("GetRole %s: assume role policy document: %w", name, err)
			}
			role.TrustPolicy = trust
		}

		// ListRolePolicies + GetRolePolicy (inline policies).
		inlineNames := []string{}
		marker := ""
		for p := 0; p < maxPages; p++ {
			params := url.Values{"RoleName": {name}}
			if marker != "" {
				params.Set("Marker", marker)
			}
			var resp listRolePoliciesResponse
			if err := c.do(ctx, "ListRolePolicies", params, &resp); err != nil {
				return nil, warnings, err
			}
			inlineNames = append(inlineNames, resp.Result.PolicyNames.Member...)
			if !resp.Result.IsTruncated || resp.Result.Marker == "" {
				break
			}
			if resp.Result.Marker == marker {
				return nil, warnings, fmt.Errorf("ListRolePolicies %s: IAM returned the same pagination marker twice; aborting to avoid a loop", name)
			}
			marker = resp.Result.Marker
			if p == maxPages-1 {
				warnings = append(warnings, fmt.Sprintf("ListRolePolicies %s: pagination capped at %d pages; remaining inline policies were not collected", name, maxPages))
			}
		}
		sort.Strings(inlineNames)
		for _, pname := range inlineNames {
			pname = strings.TrimSpace(pname)
			if pname == "" {
				continue
			}
			var gp getRolePolicyResponse
			if err := c.do(ctx, "GetRolePolicy", url.Values{"RoleName": {name}, "PolicyName": {pname}}, &gp); err != nil {
				return nil, warnings, err
			}
			doc, err := parseIAMPolicyDocument(gp.Result.PolicyDocument)
			if err != nil {
				return nil, warnings, fmt.Errorf("GetRolePolicy %s/%s: %w", name, pname, err)
			}
			role.InlinePolicies = append(role.InlinePolicies, importer.AWSIAMPolicy{Name: pname, Document: doc})
		}

		// ListAttachedRolePolicies + GetPolicy + GetPolicyVersion (managed policies).
		var attached []rawAttachedPolicy
		marker = ""
		for p := 0; p < maxPages; p++ {
			params := url.Values{"RoleName": {name}, "MaxItems": {"1000"}}
			if marker != "" {
				params.Set("Marker", marker)
			}
			var resp listAttachedRolePoliciesResponse
			if err := c.do(ctx, "ListAttachedRolePolicies", params, &resp); err != nil {
				return nil, warnings, err
			}
			attached = append(attached, resp.Result.AttachedPolicies.Member...)
			if !resp.Result.IsTruncated || resp.Result.Marker == "" {
				break
			}
			if resp.Result.Marker == marker {
				return nil, warnings, fmt.Errorf("ListAttachedRolePolicies %s: IAM returned the same pagination marker twice; aborting to avoid a loop", name)
			}
			marker = resp.Result.Marker
			if p == maxPages-1 {
				warnings = append(warnings, fmt.Sprintf("ListAttachedRolePolicies %s: pagination capped at %d pages; remaining attached policies were not collected", name, maxPages))
			}
		}
		sort.SliceStable(attached, func(i, j int) bool {
			if attached[i].PolicyArn != attached[j].PolicyArn {
				return attached[i].PolicyArn < attached[j].PolicyArn
			}
			return attached[i].PolicyName < attached[j].PolicyName
		})
		for _, ap := range attached {
			arn := strings.TrimSpace(ap.PolicyArn)
			pname := strings.TrimSpace(ap.PolicyName)
			if arn == "" {
				continue
			}
			if cached, ok := managedPolicyCache[arn]; ok {
				cp := *cached
				if pname != "" && cp.Name == "" {
					cp.Name = pname
				}
				role.AttachedPolicies = append(role.AttachedPolicies, cp)
				continue
			}
			var gp getPolicyResponse
			if err := c.do(ctx, "GetPolicy", url.Values{"PolicyArn": {arn}}, &gp); err != nil {
				return nil, warnings, err
			}
			versionID := strings.TrimSpace(gp.Result.Policy.DefaultVersionID)
			if versionID == "" {
				versionID = "v1"
			}
			var gv getPolicyVersionResponse
			if err := c.do(ctx, "GetPolicyVersion", url.Values{"PolicyArn": {arn}, "VersionId": {versionID}}, &gv); err != nil {
				return nil, warnings, err
			}
			doc, err := parseIAMPolicyDocument(gv.Result.PolicyVersion.Document)
			if err != nil {
				return nil, warnings, fmt.Errorf("GetPolicyVersion %s (%s): %w", arn, versionID, err)
			}
			pol := &importer.AWSIAMPolicy{
				Name:     firstNonEmptyString(gp.Result.Policy.PolicyName, pname, arnBaseName(arn)),
				ARN:      arn,
				Document: doc,
			}
			managedPolicyCache[arn] = pol
			role.AttachedPolicies = append(role.AttachedPolicies, *pol)
		}
		export.Roles = append(export.Roles, role)
	}

	sort.SliceStable(export.Roles, func(i, j int) bool { return export.Roles[i].Name < export.Roles[j].Name })
	sort.SliceStable(export.OIDCProviders, func(i, j int) bool { return export.OIDCProviders[i].ARN < export.OIDCProviders[j].ARN })

	out, err := json.MarshalIndent(export, "", "  ")
	if err != nil {
		return nil, warnings, err
	}
	return append(out, '\n'), warnings, nil
}

func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func arnBaseName(arn string) string {
	arn = strings.TrimSpace(arn)
	if i := strings.LastIndex(arn, "/"); i >= 0 && i < len(arn)-1 {
		return arn[i+1:]
	}
	if i := strings.LastIndex(arn, ":"); i >= 0 && i < len(arn)-1 {
		return arn[i+1:]
	}
	return arn
}
