//go:build !windows

package agentpurge

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/thelad-dev/ssh-sync/internal/sshconfig"
)

// Purge-Sicherungen sind privat (0600); die vorhandene Config behaelt beim
// Neuschreiben ihren Modus.
func TestManagedPurgeBackupPrivateConfigModeKept(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(sshDir, "config")
	content := "Host local\n  HostName localhost\n\n" + sshconfig.ManagedBegin +
		"\nHost h\n  HostName x\n  IdentityFile id_ed25519\n" + sshconfig.ManagedEnd + "\n"
	if err := os.WriteFile(configPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(configPath, 0o644); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(sshDir, "id_ed25519")
	if err := os.WriteFile(keyPath, []byte("key"), 0o644); err != nil {
		t.Fatal(err)
	}

	backupDir := filepath.Join(home, "purge-backup")
	if err := backupManaged(sshDir, backupDir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"config.managed", "id_ed25519"} {
		st, err := os.Stat(filepath.Join(backupDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: Modus %o, will 600", name, st.Mode().Perm())
		}
	}

	if err := wipeManagedOnly(sshDir); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o644 {
		t.Fatalf("Config-Modus %o, will unveraendert 644", st.Mode().Perm())
	}
}
