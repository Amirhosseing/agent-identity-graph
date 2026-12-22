package grants

import (
	"reflect"
	"testing"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

func TestActionMatches(t *testing.T) {
	cases := []struct {
		used, granted string
		want          bool
	}{
		{"s3:GetObject", "s3:GetObject", true},
		{"S3:GETOBJECT", "s3:GetObject", true},
		{"s3:PutObject", "s3:GetObject", false},
		{"s3:GetObject", "*", true},
		{"s3:GetObject", "*:*", true},
		{"s3:GetObject", "s3:*", true},
		{"rds:DescribeDBInstances", "s3:*", false},
		{"get", "s3:*", false},
		{"", "*", false},
		{"s3:GetObject", "", false},
	}
	for _, tc := range cases {
		if got := ActionMatches(tc.used, tc.granted); got != tc.want {
			t.Errorf("ActionMatches(%q, %q) = %v, want %v", tc.used, tc.granted, got, tc.want)
		}
	}
}

func TestPrincipalsAndEvaluate(t *testing.T) {
	g := model.NewGraph()
	g.AddNode(model.Node{ID: "credential:c", Type: model.TypeCredential, Name: "c"})
	g.AddNode(model.Node{ID: "role:r", Type: model.TypeRole, Name: "r"})
	g.AddNode(model.Node{ID: "policy:p", Type: model.TypePolicy, Name: "p"})
	g.AddNode(model.Node{ID: "resource:res", Type: model.TypeResource, Name: "res"})
	g.AddEdge(model.Edge{From: "credential:c", To: "role:r", Type: "maps_to"})
	g.AddEdge(model.Edge{From: "role:r", To: "policy:p", Type: "has_policy", Actions: []string{"s3:GetObject", "s3:ListBucket"}})
	g.AddEdge(model.Edge{From: "policy:p", To: "resource:res", Type: "allows", Actions: []string{"s3:GetObject", "s3:ListBucket"}})
	g.AddUsage(model.UsageEvent{Principal: "credential:c", Action: "s3:GetObject", Resource: "resource:res"})

	if got, want := Principals(g, "policy:p"), []string{"credential:c", "policy:p", "role:r"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Principals(policy:p) = %v, want %v", got, want)
	}
	if got, want := Principals(g, "credential:c"), []string{"credential:c"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Principals(credential:c) = %v, want %v", got, want)
	}
	edges := GrantEdges(g)
	if len(edges) != 1 {
		t.Fatalf("GrantEdges = %d, want 1", len(edges))
	}
	used, unused := Evaluate(g, edges[0], Principals(g, edges[0].From))
	if !reflect.DeepEqual(used, []string{"s3:GetObject"}) || !reflect.DeepEqual(unused, []string{"s3:ListBucket"}) {
		t.Errorf("Evaluate = used %v unused %v", used, unused)
	}
	if got := ObservedActions(g, Principals(g, "policy:p"), "resource:res"); !reflect.DeepEqual(got, []string{"s3:GetObject"}) {
		t.Errorf("ObservedActions = %v", got)
	}
	if got := PrincipalUsageCount(g, Principals(g, "policy:p"), "resource:res"); got != 1 {
		t.Errorf("PrincipalUsageCount = %d, want 1", got)
	}
	// Usage on a different resource does not exercise the grant.
	g.AddUsage(model.UsageEvent{Principal: "role:r", Action: "s3:ListBucket", Resource: "resource:other"})
	used, unused = Evaluate(g, edges[0], Principals(g, edges[0].From))
	if !reflect.DeepEqual(used, []string{"s3:GetObject"}) || !reflect.DeepEqual(unused, []string{"s3:ListBucket"}) {
		t.Errorf("Evaluate after other-resource usage = used %v unused %v", used, unused)
	}
}

func TestWildcardGrantMatching(t *testing.T) {
	g := model.NewGraph()
	g.AddNode(model.Node{ID: "credential:c", Type: model.TypeCredential, Name: "c"})
	g.AddNode(model.Node{ID: "resource:r", Type: model.TypeResource, Name: "r"})
	g.AddUsage(model.UsageEvent{Principal: "credential:c", Action: "rds:DescribeDBInstances", Resource: "resource:r"})
	// Observed action does not match the service-scoped wildcard grant.
	e := model.Edge{From: "credential:c", To: "resource:r", Type: "grants", Actions: []string{"s3:*"}}
	used, unused := Evaluate(g, e, Principals(g, "credential:c"))
	if len(used) != 0 || !reflect.DeepEqual(unused, []string{"s3:*"}) {
		t.Errorf("s3:* with only rds usage = used %v unused %v", used, unused)
	}
	if got := MatchingObservedActions(e, ObservedActions(g, Principals(g, "credential:c"), "resource:r")); len(got) != 0 {
		t.Errorf("MatchingObservedActions = %v, want none", got)
	}
	// Matching observed action exercises s3:*.
	g.AddUsage(model.UsageEvent{Principal: "credential:c", Action: "s3:GetObject", Resource: "resource:r"})
	used, unused = Evaluate(g, e, Principals(g, "credential:c"))
	if !reflect.DeepEqual(used, []string{"s3:*"}) || len(unused) != 0 {
		t.Errorf("s3:* with s3 usage = used %v unused %v", used, unused)
	}
	if got := MatchingObservedActions(e, ObservedActions(g, Principals(g, "credential:c"), "resource:r")); !reflect.DeepEqual(got, []string{"s3:GetObject"}) {
		t.Errorf("MatchingObservedActions = %v", got)
	}
}

func TestWildcardHelpers(t *testing.T) {
	for _, a := range []string{"*", "*:*", "s3:*", "*Get"} {
		if !IsWildcardAction(a) {
			t.Errorf("IsWildcardAction(%q) = false", a)
		}
	}
	for _, a := range []string{"", "s3:GetObject", "get", "contents:write"} {
		if IsWildcardAction(a) {
			t.Errorf("IsWildcardAction(%q) = true", a)
		}
	}
	if IsWildcardOrAdmin(model.Edge{Actions: []string{"get", "list"}, Wildcard: true}) {
		t.Error("explicit read actions with wildcard resource name must not be admin")
	}
	if !IsWildcardOrAdmin(model.Edge{Actions: []string{"get"}, Admin: true}) {
		t.Error("admin edge must be admin")
	}
}
