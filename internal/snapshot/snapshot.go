// Package snapshot handles loading, saving, hashing and Ed25519 signing of
// Agent Identity Graph snapshots.
package snapshot

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Amirhosseing/agent-identity-graph/internal/model"
)

const SignatureSchema = "agent-identity-graph.signature/v1"

// Signature is a detached Ed25519 signature over the SHA-256 of a snapshot file.
type Signature struct {
	Schema         string `json:"schema"`
	Algorithm      string `json:"algorithm"`
	SnapshotSHA256 string `json:"snapshot_sha256"`
	KeyID          string `json:"key_id"`
	Signature      string `json:"signature"`
	SignedAt       string `json:"signed_at,omitempty"`
}

// Marshal serializes a graph to deterministic, pretty-printed snapshot JSON.
func Marshal(g *model.Graph) ([]byte, error) {
	snap := g.ToSnapshot()
	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Save writes a deterministic snapshot file.
func Save(g *model.Graph, path string) error {
	b, err := Marshal(g)
	if err != nil {
		return err
	}
	return writeFile(path, b, 0o644)
}

// LoadBytes parses and validates snapshot bytes.
func LoadBytes(data []byte) (*model.Graph, model.Snapshot, error) {
	var snap model.Snapshot
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&snap); err != nil {
		return nil, snap, fmt.Errorf("parse snapshot: %w", err)
	}
	if dec.More() {
		return nil, snap, fmt.Errorf("parse snapshot: unexpected trailing data")
	}
	g, err := model.FromSnapshot(snap)
	if err != nil {
		return nil, snap, err
	}
	return g, snap, nil
}

// Load reads and validates a snapshot file.
func Load(path string) (*model.Graph, model.Snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, model.Snapshot{}, err
	}
	return LoadBytes(data)
}

// HashBytes returns the lowercase hex SHA-256 digest.
func HashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// KeyID returns a short fingerprint for an Ed25519 public key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "ed25519:" + hex.EncodeToString(sum[:8])
}

// GenerateKeypair writes a new Ed25519 private/public PEM pair.
func GenerateKeypair(privPath, pubPath string) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	if err := writeFile(privPath, privPEM, 0o600); err != nil {
		return "", err
	}
	if err := writeFile(pubPath, pubPEM, 0o644); err != nil {
		return "", err
	}
	return KeyID(pub), nil
}

// LoadPrivateKey reads a PKCS#8 Ed25519 private key PEM.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM block found", path)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an Ed25519 private key", path)
	}
	return priv, nil
}

// LoadPublicKey reads a PKIX Ed25519 public key PEM.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM block found", path)
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an Ed25519 public key", path)
	}
	return pub, nil
}

// SignFile creates a detached signature for snapshotPath.
func SignFile(snapshotPath, privPath, sigPath string, now time.Time) (Signature, error) {
	data, err := os.ReadFile(snapshotPath)
	if err != nil {
		return Signature{}, err
	}
	priv, err := LoadPrivateKey(privPath)
	if err != nil {
		return Signature{}, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	digest := HashBytes(data)
	sig := ed25519.Sign(priv, []byte(digest))
	out := Signature{
		Schema:         SignatureSchema,
		Algorithm:      "ed25519",
		SnapshotSHA256: digest,
		KeyID:          KeyID(pub),
		Signature:      base64.StdEncoding.EncodeToString(sig),
		SignedAt:       now.UTC().Format(time.RFC3339),
	}
	if err := writeSignature(out, sigPath); err != nil {
		return Signature{}, err
	}
	return out, nil
}

func writeSignature(sig Signature, sigPath string) error {
	b, err := json.MarshalIndent(sig, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(sigPath, append(b, '\n'), 0o644)
}

// VerifyFile verifies a detached signature against the raw snapshot bytes.
func VerifyFile(snapshotPath, pubPath, sigPath string) (Signature, error) {
	data, err := os.ReadFile(snapshotPath)
	if err != nil {
		return Signature{}, err
	}
	rawSig, err := os.ReadFile(sigPath)
	if err != nil {
		return Signature{}, err
	}
	return verifyBytes(data, pubPath, rawSig)
}

func verifyBytes(data []byte, pubPath string, rawSig []byte) (Signature, error) {
	var sig Signature
	dec := json.NewDecoder(bytes.NewReader(rawSig))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sig); err != nil {
		return Signature{}, fmt.Errorf("parse signature: %w", err)
	}
	if sig.Schema != SignatureSchema || sig.Algorithm != "ed25519" {
		return Signature{}, fmt.Errorf("unsupported signature schema/algorithm: %q/%q", sig.Schema, sig.Algorithm)
	}
	digest := HashBytes(data)
	if !strings.EqualFold(sig.SnapshotSHA256, digest) {
		return Signature{}, fmt.Errorf("snapshot hash mismatch: file is %s, signature is for %s", digest, sig.SnapshotSHA256)
	}
	pub, err := LoadPublicKey(pubPath)
	if err != nil {
		return Signature{}, err
	}
	if sig.KeyID != KeyID(pub) {
		return Signature{}, fmt.Errorf("key mismatch: signature key %s, public key %s", sig.KeyID, KeyID(pub))
	}
	raw, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil {
		return Signature{}, fmt.Errorf("decode signature: %w", err)
	}
	if !ed25519.Verify(pub, []byte(digest), raw) {
		return Signature{}, fmt.Errorf("ed25519 signature verification failed")
	}
	return sig, nil
}

// FileSigner signs arbitrary files/bytes (for example export JSON or CSV) as
// detached signatures. Snapshots keep their own format via SignFile; this uses
// the same Ed25519 key material with a generic file digest field.
type FileSignature struct {
	Schema    string `json:"schema"`
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	SignedAt  string `json:"signed_at"`
	File      string `json:"file"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
}

// SignBytes creates a detached FileSignature over data.
func SignBytes(name string, data []byte, privPath string, now time.Time) (FileSignature, error) {
	priv, err := LoadPrivateKey(privPath)
	if err != nil {
		return FileSignature{}, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	digest := HashBytes(data)
	return FileSignature{
		Schema: "aig.file-signature/v1", Algorithm: "ed25519", KeyID: KeyID(pub),
		SignedAt: now.UTC().Format(time.RFC3339), File: name, SHA256: digest,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte("aig-file:"+digest))),
	}, nil
}

// VerifyBytes validates a generic FileSignature (aig.file-signature/v1) over data.
func VerifyBytes(data []byte, pubPath string, rawSig []byte) (FileSignature, error) {
	var sig FileSignature
	if err := json.Unmarshal(rawSig, &sig); err != nil {
		return FileSignature{}, fmt.Errorf("parse signature: %w", err)
	}
	if sig.Schema != "aig.file-signature/v1" || sig.Algorithm != "ed25519" {
		return FileSignature{}, fmt.Errorf("unsupported signature schema/algorithm: %q/%q", sig.Schema, sig.Algorithm)
	}
	pub, err := LoadPublicKey(pubPath)
	if err != nil {
		return FileSignature{}, err
	}
	if sig.KeyID != KeyID(pub) {
		return FileSignature{}, fmt.Errorf("key mismatch: signature key %s, public key %s", sig.KeyID, KeyID(pub))
	}
	digest := HashBytes(data)
	if !strings.EqualFold(sig.SHA256, digest) {
		return FileSignature{}, fmt.Errorf("file hash mismatch: file is %s, signature is for %s", digest, sig.SHA256)
	}
	raw, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil {
		return FileSignature{}, fmt.Errorf("decode signature: %w", err)
	}
	if !ed25519.Verify(pub, []byte("aig-file:"+digest), raw) {
		return FileSignature{}, fmt.Errorf("ed25519 signature verification failed")
	}
	return sig, nil
}

// WriteFileSignature writes a generic file signature to path.
func WriteFileSignature(sig FileSignature, path string) error {
	b, err := json.MarshalIndent(sig, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(b, '\n'), 0o644)
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, mode)
}
