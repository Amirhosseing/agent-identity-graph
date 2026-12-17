package snapshot

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

func smallGraph() *model.Graph {
	g := model.NewGraph()
	g.GeneratedAt = "2026-12-17T00:00:00Z"
	g.Sources = []string{"test:b", "test:a"}
	g.AddNode(model.Node{ID: "agent:release", Type: model.TypeAgent, Name: "release", Environment: "prod"})
	g.AddNode(model.Node{ID: "role:aws:deploy", Type: model.TypeRole, Name: "deploy", Provider: "aws"})
	g.AddEdge(model.Edge{From: "agent:release", To: "role:aws:deploy", Type: "assumes", Actions: []string{"sts:AssumeRole"}})
	g.AddUsage(model.UsageEvent{Principal: "agent:release", Action: "deploy", Resource: "role:aws:deploy"})
	return g
}

func TestSaveLoadDeterministic(t *testing.T) {
	dir := t.TempDir()
	p1 := filepath.Join(dir, "a.json")
	p2 := filepath.Join(dir, "b.json")
	if err := Save(smallGraph(), p1); err != nil {
		t.Fatal(err)
	}
	if err := Save(smallGraph(), p2); err != nil {
		t.Fatal(err)
	}
	b1, _ := os.ReadFile(p1)
	b2, _ := os.ReadFile(p2)
	if string(b1) != string(b2) {
		t.Fatal("snapshot output is not deterministic")
	}
	if !strings.HasSuffix(string(b1), "\n") {
		t.Error("snapshot should end with newline")
	}
	g, snap, err := Load(p1)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Schema != model.Schema || len(snap.Sources) != 2 || snap.Sources[0] != "test:a" {
		t.Errorf("unexpected snapshot metadata: %+v", snap)
	}
	if got := g.Summarize(); got.Nodes != 2 || got.Edges != 1 || got.UsageEvents != 1 {
		t.Errorf("summary = %+v", got)
	}
}

func TestLoadRejectsInvalidSnapshots(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"unknown field", `{"schema":"agent-identity-graph/v1","nodes":[],"edges":[],"bogus":1}`},
		{"bad schema", `{"schema":"other/v1","nodes":[],"edges":[]}`},
		{"unknown edge endpoint", `{"schema":"agent-identity-graph/v1","nodes":[],"edges":[{"from":"a","to":"b","type":"uses"}]}`},
		{"empty node id", `{"schema":"agent-identity-graph/v1","nodes":[{"id":"","type":"Agent"}],"edges":[]}`},
		{"empty principal", `{"schema":"agent-identity-graph/v1","nodes":[],"edges":[],"usage":[{"principal":""}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := LoadBytes([]byte(tc.body)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestSignVerifyAndTamper(t *testing.T) {
	dir := t.TempDir()
	priv := filepath.Join(dir, "priv.pem")
	pub := filepath.Join(dir, "pub.pem")
	keyID, err := GenerateKeypair(priv, pub)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(keyID, "ed25519:") {
		t.Errorf("key id = %q", keyID)
	}
	snapPath := filepath.Join(dir, "snapshot.json")
	sigPath := snapPath + ".sig"
	if err := Save(smallGraph(), snapPath); err != nil {
		t.Fatal(err)
	}
	fixed := time.Date(2026, 12, 17, 1, 2, 3, 0, time.UTC)
	sig, err := SignFile(snapPath, priv, sigPath, fixed)
	if err != nil {
		t.Fatal(err)
	}
	if sig.KeyID != keyID || sig.SignedAt != "2026-12-17T01:02:03Z" || sig.Schema != SignatureSchema {
		t.Errorf("unexpected signature: %+v", sig)
	}
	verified, err := VerifyFile(snapPath, pub, sigPath)
	if err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	if verified.SnapshotSHA256 != HashBytes(mustRead(t, snapPath)) {
		t.Errorf("sha256 mismatch")
	}

	// Any byte change invalidates the signature.
	orig := mustRead(t, snapPath)
	tampered := strings.Replace(string(orig), `"name": "release"`, `"name": "tampered"`, 1)
	tamperedPath := filepath.Join(dir, "tampered.json")
	if err := os.WriteFile(tamperedPath, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(tamperedPath, pub, sigPath); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Errorf("tampered snapshot verify error = %v, want hash mismatch", err)
	}

	// Wrong public key is rejected.
	priv2 := filepath.Join(dir, "priv2.pem")
	pub2 := filepath.Join(dir, "pub2.pem")
	if _, err := GenerateKeypair(priv2, pub2); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(snapPath, pub2, sigPath); err == nil || !strings.Contains(err.Error(), "key mismatch") {
		t.Errorf("wrong key verify error = %v, want key mismatch", err)
	}

	// Tampered signature payload is rejected by crypto verification.
	rawSig := mustRead(t, sigPath)
	badSig := strings.Replace(string(rawSig), `"signature": "`, `"signature": "AAAA`, 1)
	badSigPath := filepath.Join(dir, "bad.sig")
	if err := os.WriteFile(badSigPath, []byte(badSig), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(snapPath, pub, badSigPath); err == nil {
		t.Error("tampered signature should not verify")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
