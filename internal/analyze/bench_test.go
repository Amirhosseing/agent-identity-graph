package analyze

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
	"github.com/Amirhosseing/agent-identity-graph/internal/snapshot"
)

// benchGraph loads the demo snapshot once for benchmark runs.
func benchGraph(b *testing.B) *model.Graph {
	b.Helper()
	g, _, err := snapshot.Load(filepath.Join("..", "..", "examples", "demo", "snapshot.json"))
	if err != nil {
		b.Fatal(err)
	}
	return g
}

func BenchmarkRunDemo(b *testing.B) {
	g := benchGraph(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		findings, err := Run(g, "")
		if err != nil || len(findings) != 42 {
			b.Fatalf("findings=%d err=%v", len(findings), err)
		}
	}
}

func BenchmarkRunDemoWindowed(b *testing.B) {
	g := benchGraph(b)
	opts := Options{UsageSince: "2026-12-16T09:00:00Z", UsageUntil: "2026-12-16T09:10:00Z", MaxHops: 3}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := RunWithOptions(g, "", opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRunAIG011MaxHops(b *testing.B) {
	g := benchGraph(b)
	for _, hops := range []int{1, 3, 10} {
		b.Run(fmt.Sprintf("hops=%d", hops), func(b *testing.B) {
			opts := Options{MaxHops: hops}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := RunWithOptions(g, "AIG-011", opts); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
