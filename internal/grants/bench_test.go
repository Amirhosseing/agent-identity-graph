package grants

import (
	"fmt"
	"testing"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

// benchGraph builds a synthetic layered graph:
//
//	agents -> workflows -> roles -> policies -> resources
//	agents -> credentials -> roles
//
// with 50 of each principal node and 50 resources, 5 granted actions each.
func benchGraph() *model.Graph {
	g := model.NewGraph()
	for i := 0; i < 50; i++ {
		a := fmt.Sprintf("agent:a%d", i)
		w := fmt.Sprintf("workflow:w%d", i)
		c := fmt.Sprintf("credential:c%d", i)
		r := fmt.Sprintf("role:r%d", i)
		p := fmt.Sprintf("policy:p%d", i)
		g.AddNode(model.Node{ID: a, Type: model.TypeAgent, Name: a})
		g.AddNode(model.Node{ID: w, Type: model.TypeWorkflow, Name: w})
		g.AddNode(model.Node{ID: c, Type: model.TypeCredential, Name: c})
		g.AddNode(model.Node{ID: r, Type: model.TypeRole, Name: r})
		g.AddNode(model.Node{ID: p, Type: model.TypePolicy, Name: p})
		g.AddEdge(model.Edge{From: a, To: w, Type: "uses"})
		g.AddEdge(model.Edge{From: a, To: c, Type: "has_credential"})
		g.AddEdge(model.Edge{From: w, To: r, Type: "assumes"})
		g.AddEdge(model.Edge{From: c, To: r, Type: "maps_to"})
		g.AddEdge(model.Edge{From: r, To: p, Type: "has_policy"})
		for j := 0; j < 5; j++ {
			res := fmt.Sprintf("resource:res%d", j)
			if !g.HasNode(res) {
				g.AddNode(model.Node{ID: res, Type: model.TypeResource, Name: res})
			}
			g.AddEdge(model.Edge{From: p, To: res, Type: "allows", Actions: []string{"s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:DeleteObject", "ec2:DescribeInstances"}})
			g.AddUsage(model.UsageEvent{Timestamp: "2026-12-16T10:00:00Z", Principal: a, Action: "s3:GetObject", Resource: res})
		}
	}
	return g
}

func BenchmarkPrincipalsWith(b *testing.B) {
	g := benchGraph()
	for _, hops := range []int{1, 3, 10} {
		b.Run(fmt.Sprintf("hops=%d", hops), func(b *testing.B) {
			opts := Options{MaxHops: hops}
			b.ReportAllocs()
			b.ResetTimer()
			// hops=1: policy + role; hops>=2: policy, role, credential, workflow;
			// hops>=3: plus the agent (5 principals).
			want := 2
			if hops >= 2 {
				want = 4
			}
			if hops >= 3 {
				want = 5
			}
			for i := 0; i < b.N; i++ {
				if got := PrincipalsWith(g, "policy:p0", opts); len(got) != want {
					b.Fatalf("principals = %v (want %d)", got, want)
				}
			}
		})
	}
}

func BenchmarkEvaluateWith(b *testing.B) {
	g := benchGraph()
	edges := GrantEdges(g)
	opts := Options{MaxHops: 3}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e := edges[i%len(edges)]
		principals := PrincipalsWith(g, e.From, opts)
		used, unused := EvaluateWith(g, e, principals, opts)
		if len(used) == 0 || len(unused) == 0 {
			b.Fatalf("used=%v unused=%v", used, unused)
		}
	}
}

func BenchmarkFilterUsage(b *testing.B) {
	g := benchGraph()
	opts := Options{Since: "2026-12-16T09:00:00Z", Until: "2026-12-16T11:00:00Z"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := FilterUsage(g, opts); len(got.Usage) != len(g.Usage) {
			b.Fatalf("usage = %d", len(got.Usage))
		}
	}
}
