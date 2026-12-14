//go:build windows

package privfile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/sys/windows"
)

// prepareLooseFile legt eine Datei mit vererbter DACL und zusaetzlichem
// Lesezugriff fuer die Gruppe Benutzer (S-1-5-32-545) an.
func prepareLooseFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "id_test")
	if err := os.WriteFile(path, []byte("geheim\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:(A;;FR;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	// UNPROTECTED: die vom Ordner geerbten Eintraege bleiben zusaetzlich bestehen.
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil)
	runtime.KeepAlive(sd)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func currentOwner(t *testing.T, path string) string {
	t.Helper()
	processSID, err := processUserSID()
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := loadProfiles()
	if err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := ProfileOwner(longPathName(abs), profiles, processSID)
	if err != nil {
		t.Fatal(err)
	}
	return owner
}

func setOwner(t *testing.T, path, sid string) {
	t.Helper()
	owner, err := windows.StringToSid(sid)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil); err != nil {
		t.Fatalf("Besitzer %s setzen: %v", sid, err)
	}
}

func hasAllow(info SecurityInfo, sid string) bool {
	for _, ace := range info.ACEs {
		if ace.Kind == ACEAllow && sidEqual(ace.SID, sid) {
			return true
		}
	}
	return false
}

func TestEnsureCorrectsLooseFile(t *testing.T) {
	path := prepareLooseFile(t)
	owner := currentOwner(t, path)

	before, err := readSecurityInfo(path)
	if err != nil {
		t.Fatal(err)
	}
	if before.Protected || !hasAllow(before, "S-1-5-32-545") || Compliant(before, owner) {
		t.Fatalf("Vorbedingung: vererbte DACL mit Benutzer-Eintrag erwartet, got %+v", before)
	}

	changed, err := Ensure(path, true)
	if err != nil || !changed {
		t.Fatalf("Trockenlauf: changed=%v err=%v, will true/nil", changed, err)
	}
	if dry, err := readSecurityInfo(path); err != nil || Compliant(dry, owner) {
		t.Fatalf("Trockenlauf darf nichts aendern: %+v err=%v", dry, err)
	}

	changed, err = Ensure(path, false)
	if err != nil || !changed {
		t.Fatalf("erster Lauf: changed=%v err=%v, will true/nil", changed, err)
	}
	after, err := readSecurityInfo(path)
	if err != nil {
		t.Fatal(err)
	}
	if !after.Protected {
		t.Fatalf("DACL muss geschuetzt sein: %+v", after)
	}
	for _, ace := range after.ACEs {
		if ace.Kind != ACEAllow {
			continue
		}
		if !sidEqual(ace.SID, owner) && !sidEqual(ace.SID, SIDSystem) && !sidEqual(ace.SID, SIDAdministrators) {
			t.Fatalf("unerlaubter Eintrag %s: %+v", ace.SID, after)
		}
	}
	if !hasAllow(after, owner) || !hasAllow(after, SIDSystem) || !hasAllow(after, SIDAdministrators) {
		t.Fatalf("Profilinhaber, SYSTEM und Administratoren muessen Zugriff haben: %+v", after)
	}
	if !Compliant(after, owner) {
		t.Fatalf("nach Ensure nicht konform: %+v", after)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "geheim\n" {
		t.Fatalf("Datei nach Ensure nicht lesbar: %q err=%v", data, err)
	}

	changed, err = Ensure(path, false)
	if err != nil || changed {
		t.Fatalf("zweiter Lauf: changed=%v err=%v, will false/nil", changed, err)
	}
}

func TestRestrictNewFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte("Host x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Restrict(path); err != nil {
		t.Fatal(err)
	}
	info, err := readSecurityInfo(path)
	if err != nil {
		t.Fatal(err)
	}
	if !Compliant(info, currentOwner(t, path)) {
		t.Fatalf("nach Restrict nicht konform: %+v", info)
	}
}

func TestEnsureMissingFile(t *testing.T) {
	changed, err := Ensure(filepath.Join(t.TempDir(), "fehlt"), false)
	if err != nil || changed {
		t.Fatalf("fehlende Datei: changed=%v err=%v, will false/nil", changed, err)
	}
}

// Der eigentliche Fall: Der Agent laeuft unter einem anderen Konto als dem
// Profilinhaber. Die Gruppe Benutzer (S-1-5-32-545) steht hier fuer das fremde
// Profilkonto; der Ordner der Datei gilt als dessen Profil.
func TestEnsureForeignProfileOwner(t *testing.T) {
	const foreign = "S-1-5-32-545"
	path := prepareLooseFile(t)
	processSID, err := processUserSID()
	if err != nil {
		t.Fatal(err)
	}
	// Das Prozesskonto als Besitzer erzwingt den Besitzerwechsel.
	setOwner(t, path, processSID)
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	profiles := map[string]string{foreign: longPathName(filepath.Dir(abs))}

	if !processIsAdmin() {
		changed, err := ensureWith(path, false, profiles, processSID)
		if err == nil || changed {
			t.Fatalf("ohne Adminrechte muss der Aussperr-Schutz greifen: changed=%v err=%v", changed, err)
		}
		t.Skip("Prozess ohne wirksame Administratorrechte: nur Aussperr-Schutz geprueft")
	}

	changed, err := ensureWith(path, false, profiles, processSID)
	if err != nil || !changed {
		t.Fatalf("erster Lauf: changed=%v err=%v, will true/nil", changed, err)
	}
	after, err := readSecurityInfo(path)
	if err != nil {
		t.Fatal(err)
	}
	if !sidEqual(after.Owner, foreign) {
		t.Fatalf("Besitzer %s, will fremden Profilinhaber %s", after.Owner, foreign)
	}
	if !after.Protected {
		t.Fatalf("DACL muss geschuetzt sein: %+v", after)
	}
	for _, ace := range after.ACEs {
		if ace.Kind != ACEAllow {
			t.Fatalf("nur Allow-Eintraege erwartet: %+v", after)
		}
		if sidEqual(ace.SID, processSID) {
			t.Fatalf("Prozesskonto darf nicht mehr in der DACL stehen: %+v", after)
		}
		if !sidEqual(ace.SID, foreign) && !sidEqual(ace.SID, SIDSystem) && !sidEqual(ace.SID, SIDAdministrators) {
			t.Fatalf("unerlaubter Eintrag %s: %+v", ace.SID, after)
		}
	}
	if !hasAllow(after, foreign) || !Compliant(after, foreign) {
		t.Fatalf("nach Ensure nicht konform: %+v", after)
	}

	changed, err = ensureWith(path, false, profiles, processSID)
	if err != nil || changed {
		t.Fatalf("zweiter Lauf: changed=%v err=%v, will false/nil", changed, err)
	}
}
