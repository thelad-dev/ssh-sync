//go:build windows

package privfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const profileListKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`

// Restrict schraenkt die DACL ein, falls sie OpenSSH nicht genuegt.
func Restrict(path string) error {
	if _, err := ensure(path, false); err != nil {
		return fmt.Errorf("rechte von %s einschraenken: %w", path, err)
	}
	return nil
}

// Ensure prueft die Rechte von path und korrigiert sie, wenn sie OpenSSH nicht
// genuegen (im Trockenlauf nur pruefen). changed meldet, ob korrigiert wurde bzw.
// wuerde. Eine fehlende Datei ist kein Fehler.
func Ensure(path string, dryRun bool) (changed bool, err error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return ensure(path, dryRun)
}

func ensure(path string, dryRun bool) (bool, error) {
	processSID, err := processUserSID()
	if err != nil {
		return false, err
	}
	profiles, err := loadProfiles()
	if err != nil {
		return false, fmt.Errorf("Profilliste lesen: %w", err)
	}
	return ensureWith(path, dryRun, profiles, processSID)
}

// ensureWith ist der Kern von Ensure mit vorgegebener Profilliste und
// Prozess-SID, damit Tests ein fremdes Konto als Profilinhaber einsetzen koennen.
func ensureWith(path string, dryRun bool, profiles map[string]string, processSID string) (bool, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false, err
	}
	abs = longPathName(abs)

	owner, err := ProfileOwner(abs, profiles, processSID)
	if err != nil {
		return false, err
	}

	info, err := readSecurityInfo(abs)
	if err != nil {
		return false, err
	}
	if Compliant(info, owner) {
		return false, nil
	}
	if dryRun {
		return true, nil
	}
	if err := CheckNoLockout(processSID, owner, processIsAdmin()); err != nil {
		return false, err
	}
	if err := writeRestricted(abs, owner, !allowedSID(info.Owner, owner)); err != nil {
		return false, err
	}
	return true, nil
}

// readSecurityInfo liest Besitzer, Kontrollbits und DACL von path.
func readSecurityInfo(path string) (SecurityInfo, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return SecurityInfo{}, fmt.Errorf("Sicherheitsbeschreibung lesen: %w", err)
	}
	if sd == nil {
		return SecurityInfo{}, nil
	}
	defer runtime.KeepAlive(sd)

	var info SecurityInfo
	if owner, _, err := sd.Owner(); err == nil && owner != nil {
		info.Owner = owner.String()
	}
	control, _, err := sd.Control()
	if err != nil {
		return SecurityInfo{}, fmt.Errorf("Kontrollbits lesen: %w", err)
	}
	info.Protected = control&windows.SE_DACL_PROTECTED != 0

	dacl, _, err := sd.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		return info, nil
	}
	if err != nil {
		return SecurityInfo{}, fmt.Errorf("DACL lesen: %w", err)
	}
	if dacl == nil {
		// NULL-DACL: Vollzugriff fuer alle.
		return info, nil
	}
	info.DACLPresent = true
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return SecurityInfo{}, fmt.Errorf("DACL-Eintrag %d lesen: %w", i, err)
		}
		entry := ACE{Kind: ACEOther}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			entry.Kind = ACEAllow
		case windows.ACCESS_DENIED_ACE_TYPE:
			entry.Kind = ACEDeny
		}
		if entry.Kind != ACEOther {
			entry.SID = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		}
		info.ACEs = append(info.ACEs, entry)
	}
	return info, nil
}

// writeRestricted setzt in einem Aufruf die geschuetzte DACL und, falls noetig,
// den Profilinhaber als Besitzer.
func writeRestricted(path, ownerSID string, setOwner bool) error {
	sd, err := windows.SecurityDescriptorFromString(DACLSDDL(ownerSID))
	if err != nil {
		return fmt.Errorf("DACL bauen: %w", err)
	}
	defer runtime.KeepAlive(sd)
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("DACL bauen: %w", err)
	}
	secInfo := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if !setOwner {
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, secInfo, nil, nil, dacl, nil); err != nil {
			return fmt.Errorf("DACL setzen: %w", err)
		}
		return nil
	}
	owner, err := windows.StringToSid(ownerSID)
	if err != nil {
		return fmt.Errorf("Besitzer-SID %s: %w", ownerSID, err)
	}
	secInfo |= windows.OWNER_SECURITY_INFORMATION
	// Ein fremdes Konto als Besitzer setzen verlangt SeRestorePrivilege.
	err = withPrivilege("SeRestorePrivilege", func() error {
		return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, secInfo, owner, nil, dacl, nil)
	})
	if err != nil {
		return fmt.Errorf("Besitzer %s und DACL setzen: %w", ownerSID, err)
	}
	return nil
}

// processIsAdmin meldet wirksame Mitgliedschaft bei den Administratoren.
// Token 0 ist das wirksame Token des Threads; unter UAC zaehlt die Gruppe also
// nur bei erhoehtem Prozess.
func processIsAdmin() bool {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}
	member, err := windows.Token(0).IsMember(admins)
	return err == nil && member
}

func processUserSID() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("Prozesskonto ermitteln: %w", err)
	}
	return user.User.Sid.String(), nil
}

// loadProfiles liest SID -> Profilpfad aus der ProfileList der Registry.
// Schluessel, die keine SID sind (etwa *.bak nach Profilfehlern), entfallen.
func loadProfiles() (map[string]string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, profileListKey, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	profiles := make(map[string]string, len(names))
	for _, name := range names {
		if _, err := windows.StringToSid(name); err != nil {
			continue
		}
		sub, err := registry.OpenKey(k, name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		dir, _, err := sub.GetStringValue("ProfileImagePath")
		sub.Close()
		if err != nil || dir == "" {
			continue
		}
		if expanded, err := registry.ExpandString(dir); err == nil {
			dir = expanded
		}
		profiles[name] = longPathName(dir)
	}
	return profiles, nil
}

// longPathName loest 8.3-Kurznamen auf (C:\Users\ABCDEF~1 -> C:\Users\abcdefghij),
// damit die Profilzuordnung greift. Bei Fehlern bleibt der Pfad unveraendert.
func longPathName(p string) string {
	src, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetLongPathName(src, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 {
			return p
		}
		if int(n) <= len(buf) {
			return windows.UTF16ToString(buf[:n])
		}
		buf = make([]uint16, n)
	}
}

// withPrivilege fuehrt fn mit aktiviertem Privileg name aus, beschraenkt auf
// den aktuellen Thread (Impersonation), damit das Prozess-Token unveraendert
// bleibt. Laesst sich das Privileg nicht aktivieren, laeuft fn trotzdem; ein
// dann fehlendes Recht meldet fn selbst.
func withPrivilege(name string, fn func() error) error {
	runtime.LockOSThread()
	if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
		runtime.UnlockOSThread()
		return fn()
	}
	defer func() {
		if err := windows.RevertToSelf(); err != nil {
			// Thread bleibt an diese Goroutine gebunden: Sie laeuft darauf mit
			// dem Impersonations-Token weiter, und an ihrem Ende beendet die
			// Laufzeit den Thread, statt ihn anderen Goroutinen zu geben.
			return
		}
		runtime.UnlockOSThread()
	}()
	enableThreadPrivilege(name)
	return fn()
}

func enableThreadPrivilege(name string) {
	thread, err := windows.GetCurrentThread()
	if err != nil {
		return
	}
	var tok windows.Token
	if err := windows.OpenThreadToken(thread, windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, false, &tok); err != nil {
		return
	}
	defer tok.Close()
	privName, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, privName, &luid); err != nil {
		return
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	_ = windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
}
