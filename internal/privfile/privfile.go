// Package privfile schraenkt die Rechte von Dateien ein, die OpenSSH als privat
// prueft (private Schluessel, SSH-Config und deren Sicherungen).
//
// Unix: Modus 0600. Windows: geschuetzte DACL nur fuer Profilinhaber, SYSTEM und
// Administratoren, wie OpenSSH for Windows sie verlangt; sonst ignoriert OpenSSH
// einen privaten Schluessel ("Bad permissions") bzw. die Config ("Bad owner or
// permissions").
//
// Die Pruef- und Zuordnungslogik in dieser Datei ist plattformneutral und unter
// Linux testbar; die Windows-Anbindung steht in privfile_windows.go.
package privfile

import (
	"fmt"
	"sort"
	"strings"
)

const (
	// SIDSystem ist das lokale Systemkonto (NT AUTHORITY\SYSTEM).
	SIDSystem = "S-1-5-18"
	// SIDAdministrators ist die lokale Gruppe Administratoren (BUILTIN\Administrators).
	SIDAdministrators = "S-1-5-32-544"
)

// ACEKind unterscheidet die DACL-Eintraege, die fuer die Pruefung zaehlen.
type ACEKind int

const (
	// ACEAllow ist ein ACCESS_ALLOWED-Eintrag.
	ACEAllow ACEKind = iota
	// ACEDeny ist ein ACCESS_DENIED-Eintrag; die Soll-DACL hat keinen, er gilt als nicht konform.
	ACEDeny
	// ACEOther ist jeder andere Typ (Objekt-, Callback-Eintraege); er gilt als nicht konform.
	ACEOther
)

// ACE ist ein DACL-Eintrag. SID ist bei ACEOther leer.
type ACE struct {
	Kind ACEKind
	SID  string
}

// SecurityInfo ist der fuer OpenSSH relevante Teil einer Sicherheitsbeschreibung.
type SecurityInfo struct {
	// Owner ist die SID des Besitzers (leer, wenn unbekannt).
	Owner string
	// DACLPresent ist false, wenn die Datei keine DACL oder eine NULL-DACL hat
	// (beides heisst Vollzugriff fuer alle).
	DACLPresent bool
	// Protected ist true, wenn die DACL nichts vom Ordner erbt.
	Protected bool
	ACEs      []ACE
}

// Compliant meldet, ob info den Regeln genuegt: DACL vorhanden und geschuetzt,
// Besitzer ist Profilinhaber, SYSTEM oder Administratoren, jeder Eintrag ist ein
// Allow-Eintrag fuer einen dieser drei, und der Profilinhaber hat einen.
// Deny- und sonstige Eintraege gelten als nicht konform, weil die Soll-DACL
// (DACLSDDL) keine enthaelt; so bleibt die Korrektur idempotent.
func Compliant(info SecurityInfo, ownerSID string) bool {
	if !info.DACLPresent || !info.Protected {
		return false
	}
	if !allowedSID(info.Owner, ownerSID) {
		return false
	}
	ownerHasAllow := false
	for _, ace := range info.ACEs {
		if ace.Kind != ACEAllow || !allowedSID(ace.SID, ownerSID) {
			return false
		}
		if sidEqual(ace.SID, ownerSID) {
			ownerHasAllow = true
		}
	}
	return ownerHasAllow
}

// DACLSDDL liefert die geschuetzte DACL als SDDL: Vollzugriff fuer den
// Profilinhaber, SYSTEM und Administratoren, sonst nichts.
func DACLSDDL(ownerSID string) string {
	var b strings.Builder
	b.WriteString("D:P")
	if !sidEqual(ownerSID, SIDSystem) && !sidEqual(ownerSID, SIDAdministrators) {
		b.WriteString("(A;;FA;;;")
		b.WriteString(ownerSID)
		b.WriteString(")")
	}
	b.WriteString("(A;;FA;;;SY)(A;;FA;;;BA)")
	return b.String()
}

// ProfileOwner liefert die SID des Profils, in dem path liegt. profiles bildet
// SID auf Profilpfad ab (ProfileImagePath, Umgebungsvariablen schon expandiert).
// Es gewinnt der laengste Profilpfad, der an einer Pfadgrenze Praefix von path ist;
// Gross/Klein und / gegen \ spielen keine Rolle. Liegt path in keinem Profil,
// gilt processSID. Teilen sich mehrere SIDs den laengsten Profilpfad, gewinnt
// processSID, wenn sie darunter ist; sonst ist der Inhaber unklar (Fehler).
func ProfileOwner(path string, profiles map[string]string, processSID string) (string, error) {
	p := normalizeWindowsPath(path)
	var best []string
	bestLen := -1
	for sid, dir := range profiles {
		d := normalizeWindowsPath(dir)
		if d == "" || !hasPathPrefix(p, d) {
			continue
		}
		switch {
		case len(d) > bestLen:
			best = []string{sid}
			bestLen = len(d)
		case len(d) == bestLen:
			best = append(best, sid)
		}
	}
	switch len(best) {
	case 0:
		return processSID, nil
	case 1:
		return best[0], nil
	}
	for _, sid := range best {
		if sidEqual(sid, processSID) {
			return sid, nil
		}
	}
	return "", fmt.Errorf("Profilinhaber unklar: mehrere Profile mit demselben Pfad (%s)", strings.Join(sortedCopy(best), ", "))
}

// CheckNoLockout entscheidet, ob Einschraenken den laufenden Prozess aussperren
// wuerde: Danach kommen nur Profilinhaber, SYSTEM und Administratoren an die
// Datei. processIsAdmin meint wirksame Mitgliedschaft (bei UAC nur erhoeht).
// Ohne diese Pruefung liest der naechste Lauf den Schluessel nicht mehr.
func CheckNoLockout(processSID, ownerSID string, processIsAdmin bool) error {
	if sidEqual(processSID, ownerSID) || sidEqual(processSID, SIDSystem) || processIsAdmin {
		return nil
	}
	return fmt.Errorf("nicht eingeschraenkt, weil der Agent (Konto %s) sonst selbst den Zugriff verliert - "+
		"ssh-sync unter dem Profilinhaber (%s) oder einem Administratorkonto ausfuehren", processSID, ownerSID)
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func allowedSID(sid, ownerSID string) bool {
	if sid == "" {
		return false
	}
	return sidEqual(sid, ownerSID) || sidEqual(sid, SIDSystem) || sidEqual(sid, SIDAdministrators)
}

func sidEqual(a, b string) bool {
	return a != "" && strings.EqualFold(a, b)
}

func normalizeWindowsPath(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "/", `\`)
	return strings.TrimRight(p, `\`)
}

// hasPathPrefix prueft, ob dir an einer Pfadgrenze Praefix von p ist:
// C:\Users\ab ist kein Praefix von C:\Users\abc\.ssh.
func hasPathPrefix(p, dir string) bool {
	if len(p) < len(dir) || !strings.EqualFold(p[:len(dir)], dir) {
		return false
	}
	return len(p) == len(dir) || p[len(dir)] == '\\'
}
