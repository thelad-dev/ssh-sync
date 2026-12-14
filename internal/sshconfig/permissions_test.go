package sshconfig

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/thelad-dev/ssh-sync/internal/keygen"
	"github.com/thelad-dev/ssh-sync/internal/store"
)

type ensureCall struct {
	path string
	dry  bool
}

// stubEnsure ersetzt privfile.Ensure: result bestimmt je Dateiname changed/err.
func stubEnsure(t *testing.T, result func(base string) (bool, error)) *[]ensureCall {
	t.Helper()
	var calls []ensureCall
	orig := ensurePrivate
	ensurePrivate = func(path string, dry bool) (bool, error) {
		calls = append(calls, ensureCall{path: path, dry: dry})
		return result(filepath.Base(path))
	}
	t.Cleanup(func() { ensurePrivate = orig })
	return &calls
}

func hasLine(lines []string, sub string) bool {
	for _, l := range lines {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

// Vorhandener, unveraenderter Schluessel und Config: Rechte werden trotzdem geprueft;
// ein Fehler wird Warnung und bricht den Abgleich nicht ab.
func TestApplyEnsuresExistingPrivateFiles(t *testing.T) {
	dir := t.TempDir()
	kp, err := keygen.Generate(keygen.TypeEd25519, "same")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(keyPath, ensureTrailingNewline(kp.PrivatePEM), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config")
	if err := os.WriteFile(configPath, []byte(managedBegin+"\n"+managedEnd+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	id := "i1"
	bundle := &store.SyncBundle{Identities: []store.Identity{{ID: id, Name: "id_ed25519"}}}

	calls := stubEnsure(t, func(base string) (bool, error) {
		switch base {
		case "id_ed25519":
			return true, nil
		case "config":
			return false, errors.New("Zugriff verweigert")
		}
		return false, nil
	})

	res, err := Apply(dir, bundle, map[string][]byte{id: kp.PrivatePEM}, ApplyOptions{})
	if err != nil {
		t.Fatalf("Rechtefehler darf Apply nicht abbrechen: %v", err)
	}
	if !hasLine(res.Plans, "rechte id_ed25519: korrigiert (nur Profilinhaber, SYSTEM, Administratoren)") {
		t.Fatalf("Plan-Zeile fuer Schluessel fehlt: %v", res.Plans)
	}
	want := "WARNUNG: Rechte von " + configPath + " nicht korrigiert: Zugriff verweigert - OpenSSH ignoriert die Datei sonst"
	if !hasLine(res.Warnings, want) {
		t.Fatalf("Warnung fehlt: %v", res.Warnings)
	}
	seen := map[string]bool{}
	for _, c := range *calls {
		if c.dry {
			t.Fatalf("kein Trockenlauf erwartet: %+v", c)
		}
		seen[c.path] = true
	}
	if !seen[keyPath] || !seen[configPath] {
		t.Fatalf("Ensure fuer Schluessel und Config erwartet: %+v", *calls)
	}
}

// Neu geschriebene Dateien (Schluessel, Sicherung) werden geprueft, bekommen aber
// keine Plan-Zeile; im Trockenlauf heisst es "wuerde korrigiert".
func TestApplyEnsureNewFilesAndDryRun(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config")
	if err := os.WriteFile(configPath, []byte("Host local\n  HostName localhost\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	kp, err := keygen.Generate(keygen.TypeEd25519, "x")
	if err != nil {
		t.Fatal(err)
	}
	id := "i1"
	bundle := &store.SyncBundle{
		Identities: []store.Identity{{ID: id, Name: "deploy"}},
		Hosts:      []store.Host{{ID: "h1", Alias: "srv", HostName: "ex", IdentityID: &id}},
	}

	calls := stubEnsure(t, func(string) (bool, error) { return true, nil })
	dry, err := Apply(dir, bundle, map[string][]byte{id: kp.PrivatePEM}, ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !dry.DryRun {
		t.Fatal("erster Lauf ohne AllowFirstWrite muss Trockenlauf sein")
	}
	if !hasLine(dry.Plans, "rechte config: wuerde korrigiert") {
		t.Fatalf("Trockenlauf-Zeile fehlt: %v", dry.Plans)
	}
	for _, c := range *calls {
		if !c.dry {
			t.Fatalf("Trockenlauf muss Ensure mit dryRun aufrufen: %+v", c)
		}
	}

	*calls = nil
	res, err := Apply(dir, bundle, map[string][]byte{id: kp.PrivatePEM}, ApplyOptions{AllowFirstWrite: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.BackupPath == "" {
		t.Fatal("Sicherung erwartet")
	}
	seen := map[string]bool{}
	for _, c := range *calls {
		seen[c.path] = true
	}
	keyPath := filepath.Join(dir, "deploy")
	for _, p := range []string{keyPath, configPath, res.BackupPath} {
		if !seen[p] {
			t.Fatalf("Ensure fuer %s erwartet: %+v", p, *calls)
		}
	}
	if hasLine(res.Plans, "rechte deploy:") || hasLine(res.Plans, "rechte "+filepath.Base(res.BackupPath)) {
		t.Fatalf("neu angelegte Dateien ohne Rechte-Zeile erwartet: %v", res.Plans)
	}
	if !hasLine(res.Plans, "rechte config: korrigiert") {
		t.Fatalf("vorhandene Config muss als korrigiert erscheinen: %v", res.Plans)
	}
}

func skipUnlessPermissionsEnforced(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("chmod 000 sperrt unter Windows nicht")
	}
	if os.Geteuid() == 0 {
		t.Skip("root liest trotz chmod 000")
	}
}

func writeUnreadable(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
}

func assertKeptUnreadable(t *testing.T, res *WriteResult, dir, kept string) {
	t.Helper()
	if len(res.KeyPaths) != 1 || res.KeyPaths[0] != kept {
		t.Fatalf("KeyPaths %v, will %s", res.KeyPaths, kept)
	}
	if !hasLine(res.Warnings, "WARNUNG: "+kept+" nicht lesbar fuer den Agent (Zugriff verweigert) - unveraendert gelassen") {
		t.Fatalf("Warnung fehlt: %v", res.Warnings)
	}
	cfg, err := os.ReadFile(filepath.Join(dir, "config"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cfg), "IdentityFile "+filepath.ToSlash(kept)+"\n") {
		t.Fatalf("IdentityFile auf %s erwartet:\n%s", kept, cfg)
	}
}

// Nicht lesbarer Schluessel (etwa nach Einschraenken unter Windows, Agent jetzt
// ohne Erhoehung) ist keine Kollision: keine Ausweichdatei, IdentityFile bleibt.
func TestApplyUnreadablePrimaryKeptWithoutAlternate(t *testing.T) {
	skipUnlessPermissionsEnforced(t)
	dir := t.TempDir()
	kp, err := keygen.Generate(keygen.TypeEd25519, "x")
	if err != nil {
		t.Fatal(err)
	}
	primary := filepath.Join(dir, "deploy")
	writeUnreadable(t, primary, ensureTrailingNewline(kp.PrivatePEM))
	id := "i1"
	bundle := &store.SyncBundle{
		Identities: []store.Identity{{ID: id, Name: "deploy"}},
		Hosts:      []store.Host{{ID: "h1", Alias: "srv", HostName: "ex", IdentityID: &id}},
	}
	res, err := Apply(dir, bundle, map[string][]byte{id: kp.PrivatePEM}, ApplyOptions{AllowFirstWrite: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(primary + keyConflictSuffix); !os.IsNotExist(err) {
		t.Fatalf("keine Ausweichdatei erwartet: %v", err)
	}
	assertKeptUnreadable(t, res, dir, primary)
}

func TestApplyUnreadableAlternateKept(t *testing.T) {
	skipUnlessPermissionsEnforced(t)
	dir := t.TempDir()
	server, err := keygen.Generate(keygen.TypeEd25519, "server")
	if err != nil {
		t.Fatal(err)
	}
	local, err := keygen.Generate(keygen.TypeEd25519, "local")
	if err != nil {
		t.Fatal(err)
	}
	primary := filepath.Join(dir, "deploy")
	if err := os.WriteFile(primary, ensureTrailingNewline(local.PrivatePEM), 0o600); err != nil {
		t.Fatal(err)
	}
	alternate := primary + keyConflictSuffix
	writeUnreadable(t, alternate, ensureTrailingNewline(server.PrivatePEM))
	id := "i1"
	bundle := &store.SyncBundle{
		Identities: []store.Identity{{ID: id, Name: "deploy"}},
		Hosts:      []store.Host{{ID: "h1", Alias: "srv", HostName: "ex", IdentityID: &id}},
	}
	res, err := Apply(dir, bundle, map[string][]byte{id: server.PrivatePEM}, ApplyOptions{AllowFirstWrite: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.SkippedIdentities) != 0 {
		t.Fatalf("Identity darf nicht uebersprungen werden: %v", res.SkippedIdentities)
	}
	assertKeptUnreadable(t, res, dir, alternate)
}

func TestApplyUnreadablePassphraseLocalKept(t *testing.T) {
	skipUnlessPermissionsEnforced(t)
	dir := t.TempDir()
	passPEM, _, _ := passphrasePEM(t, "git", "secret-pass")
	primary := filepath.Join(dir, "deploy")
	writeUnreadable(t, primary, passPEM)
	id := "i1"
	bundle := &store.SyncBundle{
		Identities: []store.Identity{{ID: id, Name: "deploy"}},
		Hosts:      []store.Host{{ID: "h1", Alias: "srv", HostName: "ex", IdentityID: &id}},
	}
	res, err := Apply(dir, bundle, map[string][]byte{id: passPEM}, ApplyOptions{AllowFirstWrite: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.SkippedIdentities) != 0 {
		t.Fatalf("Identity darf nicht uebersprungen werden: %v", res.SkippedIdentities)
	}
	assertKeptUnreadable(t, res, dir, primary)
}

// Aeltere Config-Sicherungen werden mitgeprueft, auch wenn die Config unveraendert bleibt.
func TestApplyEnsuresOlderConfigBackups(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte(managedBegin+"\n"+managedEnd+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(dir, configBakPrefix+"20200101T000000Z")
	if err := os.WriteFile(old, []byte("Host alt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := stubEnsure(t, func(base string) (bool, error) {
		return strings.HasPrefix(base, configBakPrefix), nil
	})
	res, err := Apply(dir, &store.SyncBundle{}, map[string][]byte{}, ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range *calls {
		if c.path == old {
			found = true
		}
	}
	if !found {
		t.Fatalf("Ensure fuer aeltere Sicherung erwartet: %+v", *calls)
	}
	if !hasLine(res.Plans, "rechte "+filepath.Base(old)+": korrigiert") {
		t.Fatalf("Plan-Zeile fuer korrigierte Sicherung fehlt: %v", res.Plans)
	}
}
