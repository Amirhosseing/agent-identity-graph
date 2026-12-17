// Package collect implements read-only live collectors that emit exports in
// the existing Agent Identity Graph input formats. Collectors never mutate
// remote state and never require write permissions.
package collect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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
	// DefaultK8sAPIURL is the in-cluster Kubernetes API endpoint.
	DefaultK8sAPIURL = "https://kubernetes.default.svc"
	// DefaultK8sTokenFile is the standard in-cluster service account token path.
	DefaultK8sTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	collectorUserAgent  = "aig-readonly-collector"
	maxListPages        = 5
	maxResponseBytes    = 8 << 20
)

// K8sOptions configures the read-only Kubernetes RBAC collector.
type K8sOptions struct {
	APIURL      string
	Token       string
	TokenFile   string
	CACertFile  string
	Cluster     string
	Environment string
	Owner       string
	HTTPClient  *http.Client
}

type rawList struct {
	Items    []json.RawMessage `json:"items"`
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
}

type rawRole struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Rules []struct {
		APIGroups       []string `json:"apiGroups"`
		Resources       []string `json:"resources"`
		ResourceNames   []string `json:"resourceNames"`
		Verbs           []string `json:"verbs"`
		NonResourceURLs []string `json:"nonResourceURLs"`
	} `json:"rules"`
}

type rawBinding struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	RoleRef struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"roleRef"`
	Subjects []struct {
		Kind      string `json:"kind"`
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"subjects"`
}

type rawServiceAccount struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
}

// CollectK8s reads RBAC and ServiceAccount objects with GET requests only and
// returns a K8sExport JSON document suitable for `aig build --k8s`.
func CollectK8s(ctx context.Context, opts K8sOptions) ([]byte, []string, error) {
	api := strings.TrimRight(strings.TrimSpace(opts.APIURL), "/")
	if api == "" {
		if env := strings.TrimSpace(os.Getenv("KUBERNETES_API")); env != "" {
			api = strings.TrimRight(env, "/")
		} else {
			api = DefaultK8sAPIURL
		}
	}
	if _, err := url.ParseRequestURI(api); err != nil {
		return nil, nil, fmt.Errorf("invalid Kubernetes API URL %q: %w", api, err)
	}
	token := strings.TrimSpace(opts.Token)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("KUBERNETES_TOKEN"))
	}
	if token == "" {
		path := strings.TrimSpace(opts.TokenFile)
		if path == "" {
			path = DefaultK8sTokenFile
		}
		if data, err := os.ReadFile(path); err == nil {
			token = strings.TrimSpace(string(data))
		}
	}
	client := opts.HTTPClient
	if client == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		if certFile := strings.TrimSpace(opts.CACertFile); certFile != "" {
			pemData, err := os.ReadFile(certFile)
			if err != nil {
				return nil, nil, fmt.Errorf("read CA certificate: %w", err)
			}
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pemData) {
				return nil, nil, fmt.Errorf("CA certificate %s contains no valid certificates", certFile)
			}
			tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		}
		client = &http.Client{Timeout: 20 * time.Second, Transport: tr}
	}
	cluster := strings.TrimSpace(opts.Cluster)
	if cluster == "" {
		cluster = "cluster"
	}
	var warnings []string
	getList := func(path string) ([]json.RawMessage, error) {
		var all []json.RawMessage
		cont := ""
		for page := 0; page < maxListPages; page++ {
			u := api + path + "?limit=500"
			if cont != "" {
				u += "&continue=" + url.QueryEscape(cont)
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Accept", "application/json")
			req.Header.Set("User-Agent", collectorUserAgent)
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			resp, err := client.Do(req)
			if err != nil {
				return nil, err
			}
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
			resp.Body.Close()
			if readErr != nil {
				return nil, readErr
			}
			if len(body) > maxResponseBytes {
				return nil, fmt.Errorf("GET %s: response exceeds %d bytes", path, maxResponseBytes)
			}
			if resp.StatusCode != http.StatusOK {
				return nil, fmt.Errorf("GET %s: HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
			}
			var list rawList
			if err := json.Unmarshal(body, &list); err != nil {
				return nil, fmt.Errorf("GET %s: decode list: %w", path, err)
			}
			all = append(all, list.Items...)
			cont = list.Metadata.Continue
			if cont == "" || len(list.Items) == 0 {
				break
			}
			if page == maxListPages-1 {
				warnings = append(warnings, fmt.Sprintf("GET %s: pagination capped at %d pages; remaining items were not collected", path, maxListPages))
			}
		}
		return all, nil
	}

	export := importer.K8sExport{
		Cluster: cluster, Environment: strings.TrimSpace(opts.Environment), Owner: strings.TrimSpace(opts.Owner),
		ServiceAccounts: []importer.K8sServiceAccount{},
		Roles:           []importer.K8sRole{},
		Bindings:        []importer.K8sBinding{},
	}

	clusterRoles, err := getList("/apis/rbac.authorization.k8s.io/v1/clusterroles")
	if err != nil {
		return nil, warnings, err
	}
	for _, raw := range clusterRoles {
		var r rawRole
		if json.Unmarshal(raw, &r) != nil || r.Metadata.Name == "" {
			continue
		}
		role := importer.K8sRole{Kind: "ClusterRole", Name: r.Metadata.Name}
		for _, rule := range r.Rules {
			role.Rules = append(role.Rules, importer.K8sRule{
				APIGroups: rule.APIGroups, Resources: rule.Resources, ResourceNames: rule.ResourceNames,
				Verbs: rule.Verbs, NonResourceURLs: rule.NonResourceURLs,
			})
		}
		export.Roles = append(export.Roles, role)
	}

	namespacedRoles, err := getList("/apis/rbac.authorization.k8s.io/v1/roles")
	if err != nil {
		return nil, warnings, err
	}
	for _, raw := range namespacedRoles {
		var r rawRole
		if json.Unmarshal(raw, &r) != nil || r.Metadata.Name == "" {
			continue
		}
		role := importer.K8sRole{Kind: "Role", Namespace: r.Metadata.Namespace, Name: r.Metadata.Name}
		for _, rule := range r.Rules {
			role.Rules = append(role.Rules, importer.K8sRule{
				APIGroups: rule.APIGroups, Resources: rule.Resources, ResourceNames: rule.ResourceNames,
				Verbs: rule.Verbs, NonResourceURLs: rule.NonResourceURLs,
			})
		}
		export.Roles = append(export.Roles, role)
	}

	clusterBindings, err := getList("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings")
	if err != nil {
		return nil, warnings, err
	}
	for _, raw := range clusterBindings {
		var b rawBinding
		if json.Unmarshal(raw, &b) != nil || b.Metadata.Name == "" {
			continue
		}
		binding := importer.K8sBinding{Name: b.Metadata.Name, RoleKind: b.RoleRef.Kind, RoleName: b.RoleRef.Name}
		if binding.RoleKind == "" {
			binding.RoleKind = "ClusterRole"
		}
		for _, s := range b.Subjects {
			binding.Subjects = append(binding.Subjects, importer.K8sSubject{Kind: s.Kind, Name: s.Name, Namespace: s.Namespace})
		}
		export.Bindings = append(export.Bindings, binding)
	}

	roleBindings, err := getList("/apis/rbac.authorization.k8s.io/v1/rolebindings")
	if err != nil {
		return nil, warnings, err
	}
	for _, raw := range roleBindings {
		var b rawBinding
		if json.Unmarshal(raw, &b) != nil || b.Metadata.Name == "" {
			continue
		}
		binding := importer.K8sBinding{Name: b.Metadata.Name, Namespace: b.Metadata.Namespace, RoleKind: b.RoleRef.Kind, RoleName: b.RoleRef.Name}
		if binding.RoleKind == "" {
			binding.RoleKind = "Role"
		}
		for _, s := range b.Subjects {
			binding.Subjects = append(binding.Subjects, importer.K8sSubject{Kind: s.Kind, Name: s.Name, Namespace: s.Namespace})
		}
		export.Bindings = append(export.Bindings, binding)
	}

	sas, err := getList("/api/v1/serviceaccounts")
	if err != nil {
		return nil, warnings, err
	}
	for _, raw := range sas {
		var sa rawServiceAccount
		if json.Unmarshal(raw, &sa) != nil || sa.Metadata.Name == "" {
			continue
		}
		export.ServiceAccounts = append(export.ServiceAccounts, importer.K8sServiceAccount{Namespace: sa.Metadata.Namespace, Name: sa.Metadata.Name})
	}

	sort.Slice(export.Roles, func(i, j int) bool {
		a, b := export.Roles[i], export.Roles[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	sort.Slice(export.Bindings, func(i, j int) bool {
		a, b := export.Bindings[i], export.Bindings[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.RoleKind != b.RoleKind {
			return a.RoleKind < b.RoleKind
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.RoleName < b.RoleName
	})
	sort.Slice(export.ServiceAccounts, func(i, j int) bool {
		a, b := export.ServiceAccounts[i], export.ServiceAccounts[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	out, err := json.MarshalIndent(export, "", "  ")
	if err != nil {
		return nil, warnings, err
	}
	return append(out, '\n'), warnings, nil
}
