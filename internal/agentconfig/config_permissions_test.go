//go:build !windows

package agentconfig

import (
	"os"
	"path/filepath"
	"testing"
)

const permissionsFixture = `{"server_url":"https://example.test","device_id":"fixture","jwt":"fixture"}`

func writeWithMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(permissionsFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	// Chmod, damit die umask des Testlaufs keine Rolle spielt.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func wantMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("Modus %o, will %o", got, want)
	}
}

func TestLoadRestrictsPermissions(t *testing.T) {
	tests := []struct {
		name       string
		mode, want os.FileMode
	}{
		{"für alle lesbar", 0o644, 0o600},
		{"für die Gruppe lesbar", 0o640, 0o600},
		{"schon privat", 0o600, 0o600},
		{"strenger bleibt", 0o400, 0o400},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			writeWithMode(t, path, tt.mode)
			for i := 0; i < 2; i++ {
				if _, err := Load(path); err != nil {
					t.Fatal(err)
				}
				wantMode(t, path, tt.want)
			}
		})
	}
}

func TestLoadRestrictsLinkTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.json")
	link := filepath.Join(dir, "config.json")
	writeWithMode(t, target, 0o644)
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link); err != nil {
		t.Fatal(err)
	}
	wantMode(t, target, 0o600)
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("Link muss bestehen bleiben, err=%v", err)
	}
}

func TestSaveRestrictsExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	writeWithMode(t, path, 0o644)
	if err := Save(path, &Config{ServerURL: "https://example.test"}); err != nil {
		t.Fatal(err)
	}
	wantMode(t, path, 0o600)
}
