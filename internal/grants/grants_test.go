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

func TestTransitiveAttributionAndHopBound(t *testing.T) {
	g := model.NewGraph()
	g.AddNode(model.Node{ID: "agent:a", Type: model.TypeAgent, Name: "a"})
	g.AddNode(model.Node{ID: "workflow:w", Type: model.TypeWorkflow, Name: "w"})
	g.AddNode(model.Node{ID: "credential:c", Type: model.TypeCredential, Name: "c"})
	g.AddNode(model.Node{ID: "role:r", Type: model.TypeRole, Name: "r"})
	g.AddNode(model.Node{ID: "role:other", Type: model.TypeRole, Name: "other"})
	g.AddNode(model.Node{ID: "policy:p", Type: model.TypePolicy, Name: "p"})
	g.AddNode(model.Node{ID: "resource:res", Type: model.TypeResource, Name: "res"})
	g.AddEdge(model.Edge{From: "agent:a", To: "workflow:w", Type: "uses"})
	g.AddEdge(model.Edge{From: "workflow:w", To: "role:r", Type: "assumes"})
	g.AddEdge(model.Edge{From: "credential:c", To: "role:r", Type: "maps_to"})
	g.AddEdge(model.Edge{From: "role:r", To: "policy:p", Type: "has_policy"})
	g.AddEdge(model.Edge{From: "policy:p", To: "resource:res", Type: "allows", Actions: []string{"s3:GetObject", "s3:PutObject"}})
	// A trust edge must not attribute usage: role:other can_assume role:r but
	// its usage does not exercise role:r's policy.
	g.AddEdge(model.Edge{From: "role:other", To: "role:r", Type: "can_assume"})
	g.AddUsage(model.UsageEvent{Principal: "role:other", Action: "s3:PutObject", Resource: "resource:res"})

	// 3 hops: policy <- role <- workflow <- agent.
	if got, want := PrincipalsWith(g, "policy:p", Options{MaxHops: 3}), []string{"agent:a", "credential:c", "policy:p", "role:r", "workflow:w"}; !reflect.DeepEqual(got, want) {
		t.Errorf("PrincipalsWith(3) = %v, want %v", got, want)
	}
	// 2 hops: policy <- role <- workflow / credential (agent not reached).
	if got, want := PrincipalsWith(g, "policy:p", Options{MaxHops: 2}), []string{"credential:c", "policy:p", "role:r", "workflow:w"}; !reflect.DeepEqual(got, want) {
		t.Errorf("PrincipalsWith(2) = %v, want %v", got, want)
	}
	// 1 hop: policy <- role only.
	if got, want := PrincipalsWith(g, "policy:p", Options{MaxHops: 1}), []string{"policy:p", "role:r"}; !reflect.DeepEqual(got, want) {
		t.Errorf("PrincipalsWith(1) = %v, want %v", got, want)
	}
	// Usage from the workflow (2 hops from the policy) counts at max-hops 2.
	edges := GrantEdges(g)
	g.AddUsage(model.UsageEvent{Principal: "workflow:w", Action: "s3:GetObject", Resource: "resource:res"})
	used, unused := EvaluateWith(g, edges[0], PrincipalsWith(g, "policy:p", Options{MaxHops: 2}), Options{MaxHops: 2})
	if !reflect.DeepEqual(used, []string{"s3:GetObject"}) || !reflect.DeepEqual(unused, []string{"s3:PutObject"}) {
		t.Errorf("transitive evaluate = used %v unused %v", used, unused)
	}
	// With max-hops 1 the workflow usage is not attributed.
	used, unused = EvaluateWith(g, edges[0], PrincipalsWith(g, "policy:p", Options{MaxHops: 1}), Options{MaxHops: 1})
	if len(used) != 0 || len(unused) != 2 {
		t.Errorf("max-hops 1 evaluate = used %v unused %v", used, unused)
	}

	// Cycles must terminate and not duplicate principals.
	cyc := model.NewGraph()
	cyc.AddNode(model.Node{ID: "role:x", Type: model.TypeRole, Name: "x"})
	cyc.AddNode(model.Node{ID: "role:y", Type: model.TypeRole, Name: "y"})
	cyc.AddEdge(model.Edge{From: "role:x", To: "role:y", Type: "can_assume"})
	cyc.AddEdge(model.Edge{From: "role:y", To: "role:x", Type: "can_assume"})
	if got := PrincipalsWith(cyc, "role:x", Options{MaxHops: 10}); !reflect.DeepEqual(got, []string{"role:x"}) {
		t.Errorf("cycle principals = %v", got)
	}
}

func TestTimeWindowFiltering(t *testing.T) {
	g := model.NewGraph()
	g.AddNode(model.Node{ID: "credential:c", Type: model.TypeCredential, Name: "c"})
	g.AddNode(model.Node{ID: "resource:res", Type: model.TypeResource, Name: "res"})
	g.AddEdge(model.Edge{From: "credential:c", To: "resource:res", Type: "grants", Actions: []string{"s3:GetObject", "s3:PutObject"}})
	g.AddUsage(model.UsageEvent{Timestamp: "2026-12-01T00:00:00Z", Principal: "credential:c", Action: "s3:GetObject", Resource: "resource:res"})
	g.AddUsage(model.UsageEvent{Timestamp: "2026-12-15T00:00:00Z", Principal: "credential:c", Action: "s3:PutObject", Resource: "resource:res"})
	g.AddUsage(model.UsageEvent{Timestamp: "2026-12-31T00:00:00Z", Principal: "credential:c", Action: "s3:GetObject", Resource: "resource:res"})

	// Default: all three events count, both actions used.
	opts, err := Options{}.Normalize()
	if err != nil || opts.MaxHops != DefaultMaxHops || opts.HasWindow() {
		t.Fatalf("default normalize = %+v, %v", opts, err)
	}
	used, unused := EvaluateWith(g, GrantEdges(g)[0], Principals(g, "credential:c"), opts)
	if len(used) != 2 || len(unused) != 0 {
		t.Errorf("no-window evaluate = used %v unused %v", used, unused)
	}

	// Window covering only the December 1 event: s3:PutObject is unused.
	win, err := (Options{Since: "2026-12-01T00:00:00Z", Until: "2026-12-10T00:00:00Z"}).Normalize()
	if err != nil {
		t.Fatal(err)
	}
	scoped := FilterUsage(g, win)
	if len(scoped.Usage) != 1 || len(g.Usage) != 3 {
		t.Fatalf("filtered usage = %d, original = %d", len(scoped.Usage), len(g.Usage))
	}
	used, unused = EvaluateWith(scoped, GrantEdges(scoped)[0], PrincipalsWith(scoped, "credential:c", win), win)
	if !reflect.DeepEqual(used, []string{"s3:GetObject"}) || !reflect.DeepEqual(unused, []string{"s3:PutObject"}) {
		t.Errorf("window evaluate = used %v unused %v", used, unused)
	}
	// Bounds are inclusive.
	inclusive := Options{Since: "2026-12-15T00:00:00Z", Until: "2026-12-15T00:00:00Z"}
	if !inclusive.InWindow("2026-12-15T00:00:00Z") || inclusive.InWindow("2026-12-15T00:00:01Z") || inclusive.InWindow("2026-12-14T23:59:59Z") {
		t.Error("inclusive window bounds incorrect")
	}
	// Events without a parseable timestamp are excluded once a window is set.
	if inclusive.InWindow("") || inclusive.InWindow("yesterday") {
		t.Error("unparseable timestamps must be excluded inside a window")
	}
	// Empty window: no events in range.
	empty := FilterUsage(g, Options{Since: "2027-01-01T00:00:00Z"})
	if len(empty.Usage) != 0 {
		t.Errorf("empty window usage = %d", len(empty.Usage))
	}
	// Invalid options.
	for _, bad := range []Options{
		{MaxHops: -1}, {MaxHops: MaxMaxHops + 1},
		{Since: "not-a-time"}, {Until: "2026-13-01T00:00:00Z"},
		{Since: "2026-12-10T00:00:00Z", Until: "2026-12-01T00:00:00Z"},
	} {
		if _, err := bad.Normalize(); err == nil {
			t.Errorf("Normalize(%+v) should fail", bad)
		}
	}
	// Normalize canonicalizes offsets to UTC.
	norm, err := (Options{Since: "2026-12-01T03:30:00+03:30"}).Normalize()
	if err != nil || norm.Since != "2026-12-01T00:00:00Z" {
		t.Errorf("normalized since = %q, %v", norm.Since, err)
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
