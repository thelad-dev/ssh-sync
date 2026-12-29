package agentconfig

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/thelad-dev/ssh-sync/internal/privfile"
	"github.com/thelad-dev/ssh-sync/internal/releaseverify"
)

type Config struct {
	ServerURL          string `json:"server_url"`
	DeviceID           string `json:"device_id"`
	JWT                string `json:"jwt"`
	SSHDir             string `json:"ssh_dir,omitempty"`
	AccessClientID     string `json:"access_client_id,omitempty"`
	AccessClientSecret string `json:"access_client_secret,omitempty"`
	PollIntervalSec    int    `json:"poll_interval_sec,omitempty"`
}

func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".config", "ssh-sync")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "config.json")
	if _, err := os.Stat(path); err == nil {
		return path, nil
	}
	// Soft-migration: take over old agent config without a second enroll.
	// Legacy file stays in place as fallback.
	if err := migrateLegacyConfig(home, path); err != nil {
		return "", err
	}
	return path, nil
}

// LegacyConfigPath is the config path used by ssh-profile-syncer (Linux, Windows, macOS).
func LegacyConfigPath(home string) string {
	return filepath.Join(home, ".config", "ssh-profile-syncer", "config.json")
}

func migrateLegacyConfig(home, newPath string) error {
	oldPath := LegacyConfigPath(home)
	data, err := os.ReadFile(oldPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("legacy config %s: %w", oldPath, err)
	}
	if err := releaseverify.CheckServerURL(strings.TrimSpace(cfg.ServerURL), false); err != nil {
		return fmt.Errorf("legacy config server_url: %w", err)
	}
	if err := os.WriteFile(newPath, data, 0o600); err != nil {
		return err
	}
	return nil
}

// restrictPermissions nimmt Gruppe und anderen den Zugriff auf die Config, weil
// sie das Geräte-Token enthält. Ein Link wird verfolgt, es zählt die Zieldatei.
// Ein Fehler wird nur gemeldet, der Agent arbeitet weiter.
//
// Windows bleibt aus: Der Dienst darf dort unter einem anderen Konto laufen als
// der Profilinhaber und verlöre sonst den Zugriff.
func restrictPermissions(path string) {
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 == 0 {
		return
	}
	if err := privfile.Restrict(path); err != nil {
		fmt.Fprintf(os.Stderr, "WARNUNG: Rechte der Config nicht eingeschränkt, andere Benutzer können das Geräte-Token womöglich lesen: %v\n", err)
	}
}

func Load(path string) (*Config, error) {
	restrictPermissions(path)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w (Kommas zwischen Feldern, kein Komma nach letztem Feld, nur doppelte Anführungszeichen)", path, err)
	}
	cfg.ServerURL = strings.TrimSpace(cfg.ServerURL)
	cfg.DeviceID = strings.TrimSpace(cfg.DeviceID)
	cfg.JWT = strings.TrimSpace(cfg.JWT)
	cfg.AccessClientID = strings.TrimSpace(cfg.AccessClientID)
	cfg.AccessClientSecret = strings.TrimSpace(cfg.AccessClientSecret)
	return &cfg, nil
}

func Save(path string, cfg *Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	// Vor dem Schreiben: WriteFile setzt den Modus nur bei neuen Dateien.
	restrictPermissions(path)
	return os.WriteFile(path, data, 0o600)
}

func (c *Config) ResolveSSHDir() string {
	if c.SSHDir != "" {
		return c.SSHDir
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".ssh")
}
