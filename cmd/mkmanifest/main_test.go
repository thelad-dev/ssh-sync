package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/thelad-dev/ssh-sync/internal/releaseverify"
)

func TestPlatformFromFilename(t *testing.T) {
	cases := []struct {
		name string
		want string
	}{
		{"ssh-sync-linux-amd64", "linux-amd64"},
		{"ssh-sync-linux-arm64", "linux-arm64"},
		{"ssh-sync-darwin-amd64", "darwin-amd64"},
		{"ssh-sync-darwin-arm64", "darwin-arm64"},
		{"ssh-sync-windows-amd64.exe", "windows-amd64"},
	}
	for _, tc := range cases {
		got, err := platformFromFilename(tc.name)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != tc.want {
			t.Fatalf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
	if _, err := platformFromFilename("SHA256SUMS"); err == nil {
		t.Fatal("expected error for SHA256SUMS")
	}
	got, err := platformFromFilename("ssh-sync-windows-amd64.zip")
	if err != nil {
		t.Fatalf("zip must be listed: %v", err)
	}
	if got != "windows-amd64" {
		t.Fatalf("zip platform=%q", got)
	}
}

func TestWriteManifest(t *testing.T) {
	dir := t.TempDir()
	body := []byte("fake-binary-content")
	name := "ssh-sync-linux-amd64"
	if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ssh-sync-windows-amd64.zip"), []byte("z"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := writeManifest(dir, "1.2.3", "1.0.0", "2026-11-22T12:00:00Z"); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(filepath.Join(dir, manifestName))
	if err != nil {
		t.Fatal(err)
	}
	var got manifest
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Version != "1.2.3" || got.MinVersion != "1.0.0" || got.Timestamp != "2026-11-22T12:00:00Z" {
		t.Fatalf("meta: %+v", got)
	}
	if len(got.Artifacts) != 2 {
		t.Fatalf("artifacts: %d (linux binary + windows zip)", len(got.Artifacts))
	}
	sum := sha256.Sum256(body)
	wantHash := hex.EncodeToString(sum[:])
	byName := map[string]artifact{}
	for _, a := range got.Artifacts {
		byName[a.Filename] = a
	}
	a := byName[name]
	if a.Platform != "linux-amd64" || a.Filename != name || a.SHA256 != wantHash || a.Size != int64(len(body)) {
		t.Fatalf("artifact: %+v", a)
	}
	z := byName["ssh-sync-windows-amd64.zip"]
	if z.Platform != "windows-amd64" || z.Filename != "ssh-sync-windows-amd64.zip" {
		t.Fatalf("zip artifact: %+v", z)
	}
}

func TestWriteManifestRequiresBinaries(t *testing.T) {
	dir := t.TempDir()
	if err := writeManifest(dir, "1.0.0", "", "2026-11-22T12:00:00Z"); err == nil {
		t.Fatal("expected error without binaries")
	}
}

// ssh-sync update liest das Manifest mit releaseverify. Weichen die Feldnamen ab,
// lehnt der Client jedes Release ab, obwohl die Signatur stimmt.
func TestWriteManifestIsReadableByClient(t *testing.T) {
	dir := t.TempDir()
	names := []string{"ssh-sync-linux-amd64", "ssh-sync-windows-amd64.exe"}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("inhalt "+name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeManifest(dir, "1.2.3", "", "2026-11-22T12:00:00Z"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, releaseverify.ManifestName))
	if err != nil {
		t.Fatal(err)
	}
	m, err := releaseverify.ParseManifest(data)
	if err != nil {
		t.Fatalf("Client lehnt das Manifest ab: %v", err)
	}
	if err := releaseverify.CheckUpgrade(m, "1.2.2", false); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if err := releaseverify.VerifyAssetHash(m, name, filepath.Join(dir, name)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, names[1]), []byte("verändert"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := releaseverify.VerifyAssetHash(m, names[1], filepath.Join(dir, names[1])); err == nil {
		t.Error("veränderte Datei wurde angenommen")
	}
}
