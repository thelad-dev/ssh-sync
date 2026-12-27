package sshconfig

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/thelad-dev/ssh-sync/internal/privfile"
	"github.com/thelad-dev/ssh-sync/internal/store"
)

const (
	managedBegin = "# --- BEGIN ssh-sync (managed) ---"
	managedEnd   = "# --- END ssh-sync (managed) ---"
	ManagedBegin = managedBegin
	ManagedEnd   = managedEnd

	keyConflictSuffix = ".ssh-sync"
	configBakPrefix   = "config.ssh-sync-bak-"
	configBakKeep     = 10
)

// ApplyOptions steuert Trockenlauf und den ersten Schreibvorgang.
type ApplyOptions struct {
	// DryRun plant Aenderungen ohne Dateien zu schreiben.
	DryRun bool
	// AllowFirstWrite erlaubt Schreiben, wenn noch kein managed Block existiert.
	// Fehlt das Flag und es gibt keinen Block, wird nur geplant (NeedsConfirm).
	AllowFirstWrite bool
}

type WriteResult struct {
	Hosts             int // Hosts im managed Block (im Trockenlauf geplant)
	ConfigPath        string
	KeyPaths          []string
	BackupPath        string // letzte zeitgestempelte Sicherung, falls geschrieben
	Warnings          []string
	Plans             []string // geplante bzw. ausgefuehrte Aktionen
	SkippedIdentities []string // z.B. "id_ed25519-git (Passphrase)"
	DryRun            bool
	NeedsConfirm      bool // true: erster Lauf ohne AllowFirstWrite, nichts geschrieben
}

// HasManagedBlock meldet, ob ~/.ssh/config schon den verwalteten Block enthaelt.
func HasManagedBlock(sshDir string) bool {
	data, err := os.ReadFile(filepath.Join(sshDir, "config"))
	if err != nil {
		return false
	}
	s := string(data)
	return strings.Contains(s, managedBegin) && strings.Contains(s, managedEnd)
}

// Apply schreibt Keys sicher und merged den managed Block in die vorhandene ssh config.
func Apply(sshDir string, bundle *store.SyncBundle, decryptedKeys map[string][]byte, opts ApplyOptions) (*WriteResult, error) {
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return nil, err
	}

	for _, id := range bundle.Identities {
		if err := ValidateKeyBasename(id.Name); err != nil {
			return nil, err
		}
	}

	first := !HasManagedBlock(sshDir)
	dry := opts.DryRun || (first && !opts.AllowFirstWrite)

	result := &WriteResult{
		ConfigPath:   filepath.Join(sshDir, "config"),
		DryRun:       dry,
		NeedsConfirm: first && !opts.AllowFirstWrite,
	}

	identityFiles := map[string]string{}
	var keyPaths []string
	var skipped []string
	created := map[string]bool{} // in diesem Lauf neu angelegte Dateien

	for _, id := range bundle.Identities {
		plain, ok := decryptedKeys[id.ID]
		if !ok {
			return nil, fmt.Errorf("entschlüsselter Key für Identity %q fehlt", id.Name)
		}
		filename := KeyFileBasename(id.Name)
		decision, err := planPrivateKey(sshDir, filename, plain)
		if err != nil {
			return nil, fmt.Errorf("identity %q: %w", id.Name, err)
		}
		result.Warnings = append(result.Warnings, decision.Warnings...)
		result.Plans = append(result.Plans, decision.Plan)
		if decision.Skipped {
			label := id.Name
			if decision.SkipReason != "" {
				label = id.Name + " (" + decision.SkipReason + ")"
			}
			skipped = append(skipped, label)
		}
		if decision.Path == "" {
			continue
		}
		if !dry && decision.Write {
			if err := writePrivateKey(decision.Path, plain); err != nil {
				return nil, fmt.Errorf("identity %q schreiben: %w", id.Name, err)
			}
			created[decision.Path] = true
		}
		identityFiles[id.ID] = decision.Path
		keyPaths = append(keyPaths, decision.Path)
	}
	result.KeyPaths = keyPaths
	result.SkippedIdentities = skipped
	if n := len(skipped); n > 0 {
		word := "Identity"
		if n != 1 {
			word = "Identities"
		}
		result.Warnings = append(result.Warnings, fmt.Sprintf(
			"%d %s uebersprungen: %s", n, word, strings.Join(skipped, ", "),
		))
	}

	configPath := result.ConfigPath
	existing := ""
	configExists := true
	if data, err := os.ReadFile(configPath); err == nil {
		existing = string(data)
	} else if os.IsNotExist(err) {
		configExists = false
	} else {
		return nil, err
	}
	block, skippedLocal, rejected := renderConfigBlock(bundle, identityFiles, existing)
	result.Hosts = len(bundle.Hosts) - len(skippedLocal) - len(rejected)
	for _, r := range rejected {
		result.Warnings = append(result.Warnings, "WARNUNG: "+r)
	}
	if len(skippedLocal) > 0 {
		result.Plans = append(result.Plans, "lokal definiert, uebersprungen: "+strings.Join(skippedLocal, ", "))
	}
	merged := spliceManagedBlock(existing, block)
	configChanged := merged != existing
	if configChanged {
		result.Plans = append(result.Plans, "config: managed Block einfuegen/ersetzen (Host local und sonstige lokale Eintraege bleiben)")
	} else {
		result.Plans = append(result.Plans, "config: unveraendert")
	}

	if !dry && configChanged {
		bak, err := writeTimestampedConfigBackup(configPath, existing)
		if err != nil {
			return nil, err
		}
		result.BackupPath = bak
		if bak != "" {
			created[bak] = true
		}
		if err := pruneConfigBackups(filepath.Dir(configPath), configBakKeep); err != nil {
			return nil, err
		}
		if err := os.WriteFile(configPath, []byte(merged), 0o600); err != nil {
			return nil, err
		}
		if err := chmodPrivate(configPath); err != nil {
			return nil, err
		}
		if !configExists {
			created[configPath] = true
		}
	}

	privatePaths := append(append([]string{}, keyPaths...), configPath)
	if result.BackupPath != "" {
		privatePaths = append(privatePaths, result.BackupPath)
	}
	// Auch aeltere Sicherungen (nach dem Aufraeumen) enthalten die Config.
	if names, err := configBackupNames(sshDir); err == nil {
		for _, name := range names {
			privatePaths = append(privatePaths, filepath.Join(sshDir, name))
		}
	} else {
		result.Warnings = append(result.Warnings, fmt.Sprintf("WARNUNG: Config-Sicherungen nicht gelistet: %v", err))
	}
	ensurePrivatePermissions(result, privatePaths, created, dry)

	return result, nil
}

// ensurePrivate ist fuer Tests austauschbar.
var ensurePrivate = privfile.Ensure

// ensurePrivatePermissions prueft und korrigiert die Rechte der Dateien, die
// OpenSSH als privat prueft (unter Windows; anderswo no-op). Auch unveraenderte,
// schon vorhandene Dateien werden so beim naechsten Lauf korrigiert. Ein Fehler
// wird Warnung und bricht den Abgleich nicht ab. Fuer in diesem Lauf neu
// angelegte Dateien entfaellt die Plan-Zeile, ihre Rechte sind Teil des Anlegens.
func ensurePrivatePermissions(result *WriteResult, paths []string, created map[string]bool, dry bool) {
	seen := map[string]bool{}
	for _, path := range paths {
		if path == "" || seen[path] {
			continue
		}
		seen[path] = true
		changed, err := ensurePrivate(path, dry)
		if err != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf(
				"WARNUNG: Rechte von %s nicht korrigiert: %v - OpenSSH ignoriert die Datei sonst", path, err,
			))
			continue
		}
		if !changed || created[path] {
			continue
		}
		verb := "korrigiert"
		if dry {
			verb = "wuerde korrigiert"
		}
		result.Plans = append(result.Plans, fmt.Sprintf(
			"rechte %s: %s (nur Profilinhaber, SYSTEM, Administratoren)", filepath.Base(path), verb,
		))
	}
}

type keyDecision struct {
	Path       string
	Write      bool
	Plan       string
	Warnings   []string
	Skipped    bool
	SkipReason string // z.B. "Passphrase", "unlesbar"
}

func planPrivateKey(sshDir, basename string, serverPEM []byte) (*keyDecision, error) {
	serverFP, protected, err := inspectPrivateKey(serverPEM)
	if err != nil {
		reason := "unlesbar"
		if protected {
			reason = "Passphrase"
		}
		return &keyDecision{
			Plan:       fmt.Sprintf("key %s: uebersprungen (%s)", basename, reason),
			Warnings:   []string{fmt.Sprintf("WARNUNG: Identity %s uebersprungen (%s): %v", basename, reason, err)},
			Skipped:    true,
			SkipReason: reason,
		}, nil
	}
	if protected {
		return planPassphraseProtectedKey(sshDir, basename, serverFP)
	}

	primary := filepath.Join(sshDir, basename)
	alternate := primary + keyConflictSuffix

	dec := &keyDecision{}

	if _, err := os.Stat(primary); os.IsNotExist(err) {
		dec.Path = primary
		dec.Write = true
		dec.Plan = fmt.Sprintf("key %s: neu anlegen (fp %s)", basename, serverFP)
		return dec, nil
	} else if err != nil {
		return nil, err
	}

	warnPubMismatch(primary, &dec.Warnings)

	existingFP, err := filePrivateKeyFingerprint(primary)
	if err == nil && existingFP == serverFP {
		dec.Path = primary
		dec.Write = false
		dec.Plan = fmt.Sprintf("key %s: unveraendert (gleicher Fingerabdruck %s)", basename, serverFP)
		return dec, nil
	}
	if errors.Is(err, fs.ErrPermission) {
		keepUnreadable(dec, primary, basename)
		return dec, nil
	}

	msg := fmt.Sprintf(
		"WARNUNG: vorhandener Private Key %s weicht ab (lokal %s, server %s) - nicht ueberschrieben",
		primary, fpOrErr(existingFP, err), serverFP,
	)
	dec.Warnings = append(dec.Warnings, msg)

	if _, err := os.Stat(alternate); os.IsNotExist(err) {
		dec.Path = alternate
		dec.Write = true
		dec.Plan = fmt.Sprintf("key %s: Kollision -> schreibe %s (fp %s)", basename, filepath.Base(alternate), serverFP)
		return dec, nil
	} else if err != nil {
		return nil, err
	}

	warnPubMismatch(alternate, &dec.Warnings)

	altFP, altErr := filePrivateKeyFingerprint(alternate)
	if altErr == nil && altFP == serverFP {
		dec.Path = alternate
		dec.Write = false
		dec.Plan = fmt.Sprintf("key %s: Ausweichdatei %s schon passend (fp %s)", basename, filepath.Base(alternate), serverFP)
		return dec, nil
	}
	if errors.Is(altErr, fs.ErrPermission) {
		keepUnreadable(dec, alternate, basename)
		return dec, nil
	}

	dec.Warnings = append(dec.Warnings, fmt.Sprintf(
		"WARNUNG: Ausweichdatei %s weicht ebenfalls ab (lokal %s, server %s) - nicht ueberschrieben, IdentityFile ausgelassen",
		alternate, fpOrErr(altFP, altErr), serverFP,
	))
	dec.Plan = fmt.Sprintf("key %s: uebersprungen (Kollision an %s und %s)", basename, basename, filepath.Base(alternate))
	dec.Path = ""
	dec.Write = false
	dec.Skipped = true
	dec.SkipReason = "Kollision"
	return dec, nil
}

// planPassphraseProtectedKey schreibt die Server-PEM nie; lokaler Key bleibt unberuehrt.
// Bei gleichem Fingerabdruck bleibt IdentityFile auf der lokalen Datei.
func planPassphraseProtectedKey(sshDir, basename, serverFP string) (*keyDecision, error) {
	primary := filepath.Join(sshDir, basename)
	dec := &keyDecision{SkipReason: "Passphrase"}

	if _, err := os.Stat(primary); os.IsNotExist(err) {
		dec.Skipped = true
		dec.Plan = fmt.Sprintf("key %s: uebersprungen (Passphrase)", basename)
		dec.Warnings = []string{fmt.Sprintf(
			"WARNUNG: Identity %s passphrase-geschuetzt - nicht geschrieben (lokal fehlt)", basename,
		)}
		return dec, nil
	} else if err != nil {
		return nil, err
	}

	warnPubMismatch(primary, &dec.Warnings)

	existingFP, err := filePrivateKeyFingerprint(primary)
	if err == nil && existingFP == serverFP {
		dec.Path = primary
		dec.Write = false
		dec.SkipReason = ""
		dec.Plan = fmt.Sprintf(
			"key %s: unveraendert (Passphrase-Server-Key, gleicher Fingerabdruck %s)", basename, serverFP,
		)
		return dec, nil
	}
	if errors.Is(err, fs.ErrPermission) {
		dec.SkipReason = ""
		keepUnreadable(dec, primary, basename)
		return dec, nil
	}

	dec.Skipped = true
	dec.Path = ""
	dec.Write = false
	dec.Plan = fmt.Sprintf("key %s: uebersprungen (Passphrase)", basename)
	dec.Warnings = append(dec.Warnings, fmt.Sprintf(
		"WARNUNG: Identity %s passphrase-geschuetzt - lokal unberuehrt (%s), nicht geschrieben",
		basename, fpOrErr(existingFP, err),
	))
	return dec, nil
}

// keepUnreadable behaelt eine vorhandene, fuer den Agent nicht lesbare Datei als
// IdentityFile und schreibt nichts. Typisch unter Windows, wenn ein frueherer Lauf
// mit Adminrechten die Datei auf Profilinhaber, SYSTEM und Administratoren
// eingeschraenkt hat und der Agent jetzt ohne Erhoehung laeuft: Ein Lesefehler ist
// dann keine Abweichung und darf keine Ausweichdatei mit dem Schluessel erzeugen.
func keepUnreadable(dec *keyDecision, path, basename string) {
	dec.Path = path
	dec.Write = false
	dec.Plan = fmt.Sprintf("key %s: unveraendert (%s nicht lesbar fuer den Agent)", basename, filepath.Base(path))
	dec.Warnings = append(dec.Warnings, fmt.Sprintf(
		"WARNUNG: %s nicht lesbar fuer den Agent (Zugriff verweigert) - unveraendert gelassen", path,
	))
}

func fpOrErr(fp string, err error) string {
	if err != nil {
		return "unlesbar:" + err.Error()
	}
	return fp
}

func writePrivateKey(path string, data []byte) error {
	data = ensureTrailingNewline(data)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	return chmodPrivate(path)
}

// chmodPrivate setzt unter Unix 0600 wie bisher. Unter Windows uebernimmt
// ensurePrivatePermissions am Ende von Apply, damit ein Rechtefehler nur warnt.
func chmodPrivate(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	return privfile.Restrict(path)
}

// renderConfigBlock baut den managed Block. Hosts, die lokal schon definiert sind
// (ausserhalb der Marker), entfallen; bei lokalem Host * mit IdentityFile entfallen
// nur IdentityFile/IdentitiesOnly. skipped listet die vollstaendig ausgelassenen Aliase,
// rejected je ungueltigem Host eine Meldung mit Alias und Grund.
func renderConfigBlock(bundle *store.SyncBundle, identityFiles map[string]string, existingConfig string) (block string, skipped, rejected []string) {
	stanzas := parseLocalHostStanzas(stripManagedBlock(existingConfig))
	hostOrder := orderedHosts(bundle)
	var b strings.Builder
	b.WriteString(managedBegin)
	b.WriteString("\n")
	b.WriteString("# Nicht manuell bearbeiten - wird vom ssh-sync Agent ueberschrieben.\n")
	for _, h := range hostOrder {
		extra, err := NormalizeExtra(h.Extra)
		if err == nil {
			err = ValidateHost(h)
		}
		if err != nil {
			rejected = append(rejected, fmt.Sprintf("Host %q nicht geschrieben: %v", h.Alias, err))
			continue
		}
		pol := policyForAlias(stanzas, h.Alias)
		if pol.skipEntire {
			skipped = append(skipped, h.Alias)
			continue
		}
		b.WriteString("\nHost ")
		b.WriteString(h.Alias)
		b.WriteString("\n")
		b.WriteString("  HostName ")
		b.WriteString(h.HostName)
		b.WriteString("\n")
		if h.Port != 0 && h.Port != 22 {
			b.WriteString(fmt.Sprintf("  Port %d\n", h.Port))
		}
		if h.User != "" {
			b.WriteString("  User ")
			b.WriteString(configUser(h.User))
			b.WriteString("\n")
		}
		if !pol.omitIdentity {
			if h.IdentityID != nil {
				if p, ok := identityFiles[*h.IdentityID]; ok {
					for _, path := range identityFileOrder(p) {
						b.WriteString("  IdentityFile ")
						b.WriteString(filepath.ToSlash(path))
						b.WriteString("\n")
					}
				}
			}
			if h.IdentitiesOnly {
				b.WriteString("  IdentitiesOnly yes\n")
			}
		}
		if h.ProxyJump != "" {
			b.WriteString("  ProxyJump ")
			b.WriteString(h.ProxyJump)
			b.WriteString("\n")
		}
		if extra != "" {
			for _, line := range strings.Split(extra, "\n") {
				// OpenSSH vor 8.5 kennt nur den alten Namen und verwirft sonst die ganze
				// Config, neuere Fassungen nehmen ihn als Alias.
				if val, ok := strings.CutPrefix(line, pubkeyAcceptedAlgorithms+" "); ok {
					line = "PubkeyAcceptedKeyTypes " + val
				}
				b.WriteString("  ")
				b.WriteString(line)
				b.WriteString("\n")
			}
		}
	}
	b.WriteString(managedEnd)
	b.WriteString("\n")
	return b.String(), skipped, rejected
}

// configUser schreibt DOMAENE\\name mit einem Backslash. Den laesst OpenSSH vor einem
// gewoehnlichen Zeichen stehen; \\ loesen nur neuere Fassungen auf.
func configUser(user string) string {
	return strings.ReplaceAll(user, `\\`, `\`)
}

// orderedHosts stellt explizite Hosts vor Muster-Hosts (* und ?).
// OpenSSH nimmt pro Option den ersten Wert, daher haben explizite Eintraege Vorrang.
// Innerhalb jeder Gruppe bleiben sort_order und Alias.
func orderedHosts(bundle *store.SyncBundle) []store.Host {
	hosts := make([]store.Host, len(bundle.Hosts))
	copy(hosts, bundle.Hosts)
	sort.Slice(hosts, func(i, j int) bool {
		pi := hostAliasIsPattern(hosts[i].Alias)
		pj := hostAliasIsPattern(hosts[j].Alias)
		if pi != pj {
			return !pi
		}
		if hosts[i].SortOrder != hosts[j].SortOrder {
			return hosts[i].SortOrder < hosts[j].SortOrder
		}
		return hosts[i].Alias < hosts[j].Alias
	})
	return hosts
}

func hostAliasIsPattern(alias string) bool {
	return strings.ContainsAny(alias, "*?")
}

// identityFileOrder stellt sicher, dass eine Ausweichdatei (*.ssh-sync) nie vor
// der lokal vorhandenen Datei gleichen Namens steht. OpenSSH sammelt IdentityFile
// ueber alle passenden Bloecke; die lokale Datei muss zuerst kommen.
func identityFileOrder(path string) []string {
	if !strings.HasSuffix(path, keyConflictSuffix) {
		return []string{path}
	}
	primary := strings.TrimSuffix(path, keyConflictSuffix)
	if primary == "" {
		return []string{path}
	}
	if _, err := os.Stat(primary); err != nil {
		return []string{path}
	}
	return []string{primary, path}
}

// spliceManagedBlock ersetzt den managed Block oder fuegt ihn am Ende ein.
// Lokale Eintraege ausserhalb der Marker bleiben erhalten; ein schon vorhandener
// Block bleibt an seiner Stelle und wird dort ersetzt.
func spliceManagedBlock(existing, managedBlock string) string {
	beginIdx := strings.Index(existing, managedBegin)
	endIdx := strings.Index(existing, managedEnd)
	if beginIdx >= 0 && endIdx > beginIdx {
		end := endIdx + len(managedEnd)
		rest := existing[end:]
		if strings.HasPrefix(rest, "\r\n") {
			rest = rest[2:]
		} else if strings.HasPrefix(rest, "\n") {
			rest = rest[1:]
		}
		prefix := existing[:beginIdx]
		return prefix + managedBlock + rest
	}
	if strings.TrimSpace(existing) == "" {
		return managedBlock
	}
	// Erster Einfuegevorgang: Block ans Ende, lokale Hosts behalten Vorrang.
	if !strings.HasSuffix(existing, "\n") {
		existing += "\n"
	}
	return existing + "\n" + managedBlock
}

func writeTimestampedConfigBackup(configPath, content string) (string, error) {
	if strings.TrimSpace(content) == "" {
		return "", nil
	}
	dir := filepath.Dir(configPath)
	stamp := time.Now().UTC().Format("20060102T150405Z")
	bak := filepath.Join(dir, configBakPrefix+stamp)
	// Kollision in derselben Sekunde: Suffix anhaengen.
	if _, err := os.Stat(bak); err == nil {
		bak = bak + "-1"
	}
	if err := os.WriteFile(bak, []byte(content), 0o600); err != nil {
		return "", err
	}
	if err := chmodPrivate(bak); err != nil {
		return "", err
	}
	return bak, nil
}

// configBackupNames listet die zeitgestempelten Config-Sicherungen, aelteste zuerst.
func configBackupNames(sshDir string) ([]string, error) {
	entries, err := os.ReadDir(sshDir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasPrefix(e.Name(), configBakPrefix) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

func pruneConfigBackups(sshDir string, keep int) error {
	names, err := configBackupNames(sshDir)
	if err != nil {
		return err
	}
	if len(names) <= keep {
		return nil
	}
	for _, name := range names[:len(names)-keep] {
		if err := os.Remove(filepath.Join(sshDir, name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func sanitizeFilename(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "identity"
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		case r == ' ':
			b.WriteRune('_')
		default:
			b.WriteRune('_')
		}
	}
	return b.String()
}
