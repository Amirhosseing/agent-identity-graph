package collect

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Amirhosseing/agent-identity-graph/internal/importer"
	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

func TestCollectK8s(t *testing.T) {
	var sawAuth bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "read-only collector", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") == "Bearer test-token" {
			sawAuth = true
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/apis/rbac.authorization.k8s.io/v1/clusterroles":
			_, _ = w.Write([]byte(`{"items":[
			  {"metadata":{"name":"cluster-admin"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]},
			  {"metadata":{"name":"view"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["get","list"]}]}
			]}`))
		case "/apis/rbac.authorization.k8s.io/v1/roles":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"secret-reader","namespace":"prod"},"rules":[{"apiGroups":[""],"resources":["secrets"],"verbs":["get"]}]}]}`))
		case "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"release-admin"},"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"ServiceAccount","name":"release-agent","namespace":"prod"}]}]}`))
		case "/apis/rbac.authorization.k8s.io/v1/rolebindings":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"read-secrets","namespace":"prod"},"roleRef":{"kind":"Role","name":"secret-reader"},"subjects":[{"kind":"ServiceAccount","name":"release-agent","namespace":"prod"}]}]}`))
		case "/api/v1/serviceaccounts":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"release-agent","namespace":"prod"}},{"metadata":{"name":"default","namespace":"default"}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	out, warnings, err := CollectK8s(context.Background(), K8sOptions{
		APIURL: srv.URL, Token: "test-token", Cluster: "prod-cluster", Environment: "prod", Owner: "platform", HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !sawAuth {
		t.Error("collector did not send bearer token")
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v", warnings)
	}
	var exp importer.K8sExport
	if err := json.Unmarshal(out, &exp); err != nil {
		t.Fatal(err)
	}
	if exp.Cluster != "prod-cluster" || exp.Environment != "prod" || exp.Owner != "platform" {
		t.Errorf("header = %+v", exp)
	}
	if len(exp.Roles) != 3 || len(exp.Bindings) != 2 || len(exp.ServiceAccounts) != 2 {
		t.Fatalf("counts roles=%d bindings=%d sas=%d", len(exp.Roles), len(exp.Bindings), len(exp.ServiceAccounts))
	}
	// Deterministic ordering: ClusterRole before Role, names sorted.
	if exp.Roles[0].Kind != "ClusterRole" || exp.Roles[0].Name != "cluster-admin" || exp.Roles[1].Name != "view" || exp.Roles[2].Kind != "Role" || exp.Roles[2].Namespace != "prod" {
		t.Errorf("role ordering = %+v", exp.Roles)
	}
	if len(exp.Roles[0].Rules) != 1 || exp.Roles[0].Rules[0].Verbs[0] != "*" || exp.Roles[2].Rules[0].Resources[0] != "secrets" {
		t.Errorf("rules = %+v / %+v", exp.Roles[0].Rules, exp.Roles[2].Rules)
	}
	if exp.Bindings[0].Namespace != "" || exp.Bindings[0].RoleKind != "ClusterRole" || exp.Bindings[0].RoleName != "cluster-admin" || len(exp.Bindings[0].Subjects) != 1 {
		t.Errorf("cluster binding = %+v", exp.Bindings[0])
	}
	if exp.Bindings[1].Namespace != "prod" || exp.Bindings[1].RoleKind != "Role" || exp.Bindings[1].RoleName != "secret-reader" {
		t.Errorf("role binding = %+v", exp.Bindings[1])
	}
	if exp.ServiceAccounts[0].Namespace != "default" || exp.ServiceAccounts[1].Name != "release-agent" {
		t.Errorf("service accounts = %+v", exp.ServiceAccounts)
	}
	// Output must round-trip into the existing K8s importer.
	if err := importer.ImportK8s(model.NewGraph(), out, "k8s:test"); err != nil {
		t.Errorf("ImportK8s rejected collector output: %v", err)
	}
}

func TestCollectK8sErrors(t *testing.T) {
	if _, _, err := CollectK8s(context.Background(), K8sOptions{APIURL: "::bad"}); err == nil || !strings.Contains(err.Error(), "invalid Kubernetes API URL") {
		t.Errorf("bad URL error = %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer srv.Close()
	if _, _, err := CollectK8s(context.Background(), K8sOptions{APIURL: srv.URL, HTTPClient: srv.Client()}); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Errorf("403 error = %v", err)
	}
	if _, _, err := CollectK8s(context.Background(), K8sOptions{APIURL: srv.URL, CACertFile: "missing-ca.pem"}); err == nil || !strings.Contains(err.Error(), "read CA certificate") {
		t.Errorf("CA error = %v", err)
	}
}
