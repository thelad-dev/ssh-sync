package privfile

import (
	"strings"
	"testing"
)

const (
	userA = "S-1-5-21-1000000001-1000000002-1000000003-1001"
	userB = "S-1-5-21-1000000001-1000000002-1000000003-1002"
	proc  = "S-1-5-21-1000000001-1000000002-1000000003-1003"
	users = "S-1-5-32-545"
)

func TestProfileOwner(t *testing.T) {
	profiles := map[string]string{
		SIDSystem: `C:\Windows\system32\config\systemprofile`,
		userA:     `C:\Users\ab`,
		userB:     `C:\Users\abc`,
		users:     `C:\Users\ab\nested`,
	}
	tests := []struct {
		name string
		path string
		want string
	}{
		{"einfacher Treffer", `C:\Users\ab\.ssh\id_ed25519`, userA},
		{"Pfadgrenze", `C:\Users\abc\.ssh\id_ed25519`, userB},
		{"laengster Praefix", `C:\Users\ab\nested\.ssh\config`, users},
		{"Gross/Klein", `c:\USERS\AB\.ssh\config`, userA},
		{"Schraegstriche", `C:/Users/abc/.ssh/config`, userB},
		{"Profilordner selbst", `C:\Users\ab`, userA},
		{"Systemprofil", `C:\Windows\System32\config\systemprofile\.ssh\id_rsa`, SIDSystem},
		{"kein Profil", `D:\keys\id_ed25519`, proc},
		{"nur Namenspraefix", `C:\Users\abx\.ssh\config`, proc},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ProfileOwner(tt.path, profiles, proc)
			if err != nil || got != tt.want {
				t.Fatalf("ProfileOwner(%q) = %q, %v, will %q", tt.path, got, err, tt.want)
			}
		})
	}
}

func TestProfileOwnerTrailingSeparator(t *testing.T) {
	profiles := map[string]string{userA: `C:\Users\ab\`}
	if got, err := ProfileOwner(`C:\Users\ab\.ssh\config`, profiles, proc); err != nil || got != userA {
		t.Fatalf("got %q, %v, will %q", got, err, userA)
	}
	if got, err := ProfileOwner(`C:\Users\abc\.ssh\config`, profiles, proc); err != nil || got != proc {
		t.Fatalf("got %q, %v, will Prozesskonto", got, err)
	}
}

func TestProfileOwnerNoProfiles(t *testing.T) {
	if got, err := ProfileOwner(`C:\Users\ab\.ssh\config`, nil, proc); err != nil || got != proc {
		t.Fatalf("got %q, %v, will Prozesskonto", got, err)
	}
}

func TestProfileOwnerTiePrefersProcess(t *testing.T) {
	profiles := map[string]string{
		userA: `C:\Users\shared`,
		proc:  `c:\users\SHARED\`,
	}
	if got, err := ProfileOwner(`C:\Users\shared\.ssh\id_rsa`, profiles, proc); err != nil || got != proc {
		t.Fatalf("Gleichstand mit Prozesskonto: got %q, %v, will %q", got, err, proc)
	}
}

func TestProfileOwnerTieWithoutProcessFails(t *testing.T) {
	profiles := map[string]string{
		userA: `C:\Users\shared`,
		userB: `C:\Users\shared`,
		users: `C:\Users`, // kuerzer, zaehlt nicht zum Gleichstand
	}
	got, err := ProfileOwner(`C:\Users\shared\.ssh\id_rsa`, profiles, proc)
	if err == nil {
		t.Fatalf("Gleichstand ohne Prozesskonto muss Fehler sein, got %q", got)
	}
	if !strings.Contains(err.Error(), userA) || !strings.Contains(err.Error(), userB) {
		t.Fatalf("Fehler soll beide SIDs nennen: %v", err)
	}
	// Ein kuerzerer Pfad unterhalb bleibt eindeutig.
	if got, err := ProfileOwner(`C:\Users\other\.ssh\id_rsa`, profiles, proc); err != nil || got != users {
		t.Fatalf("got %q, %v, will %q", got, err, users)
	}
}

func TestCheckNoLockout(t *testing.T) {
	tests := []struct {
		name    string
		process string
		admin   bool
		wantErr bool
	}{
		{"Profilinhaber selbst", userA, false, false},
		{"SYSTEM", SIDSystem, false, false},
		{"fremdes Konto mit Adminrechten", userB, true, false},
		{"fremdes Konto ohne Adminrechte", userB, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckNoLockout(tt.process, userA, tt.admin)
			if (err != nil) != tt.wantErr {
				t.Fatalf("CheckNoLockout(%s, admin=%v) = %v, will Fehler=%v", tt.process, tt.admin, err, tt.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), "Administratorkonto") {
				t.Fatalf("Fehler soll den Ausweg nennen: %v", err)
			}
		})
	}
}

func conformInfo() SecurityInfo {
	return SecurityInfo{
		Owner:       userA,
		DACLPresent: true,
		Protected:   true,
		ACEs: []ACE{
			{Kind: ACEAllow, SID: userA},
			{Kind: ACEAllow, SID: SIDSystem},
			{Kind: ACEAllow, SID: SIDAdministrators},
		},
	}
}

func TestCompliant(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*SecurityInfo)
		want   bool
	}{
		{"konform", func(*SecurityInfo) {}, true},
		{"nur Profilinhaber", func(i *SecurityInfo) { i.ACEs = []ACE{{Kind: ACEAllow, SID: userA}} }, true},
		{"Besitzer SYSTEM", func(i *SecurityInfo) { i.Owner = SIDSystem }, true},
		{"Besitzer Administratoren", func(i *SecurityInfo) { i.Owner = SIDAdministrators }, true},
		{"SID in Kleinschrift", func(i *SecurityInfo) { i.Owner = "s-1-5-32-544" }, true},
		{"Deny-Eintrag fremdes Konto", func(i *SecurityInfo) {
			i.ACEs = append(i.ACEs, ACE{Kind: ACEDeny, SID: userB})
		}, false},
		{"Deny-Eintrag erlaubtes Konto", func(i *SecurityInfo) {
			i.ACEs = append([]ACE{{Kind: ACEDeny, SID: SIDAdministrators}}, i.ACEs...)
		}, false},
		{"vererbte Eintraege", func(i *SecurityInfo) { i.Protected = false }, false},
		{"fremdes Konto", func(i *SecurityInfo) {
			i.ACEs = append(i.ACEs, ACE{Kind: ACEAllow, SID: userB})
		}, false},
		{"Gruppe Benutzer", func(i *SecurityInfo) {
			i.ACEs = append(i.ACEs, ACE{Kind: ACEAllow, SID: users})
		}, false},
		{"fremder Besitzer", func(i *SecurityInfo) { i.Owner = userB }, false},
		{"Besitzer unbekannt", func(i *SecurityInfo) { i.Owner = "" }, false},
		{"Profilinhaber fehlt", func(i *SecurityInfo) {
			i.ACEs = []ACE{{Kind: ACEAllow, SID: SIDSystem}, {Kind: ACEAllow, SID: SIDAdministrators}}
		}, false},
		{"Profilinhaber nur Deny", func(i *SecurityInfo) {
			i.ACEs = []ACE{{Kind: ACEDeny, SID: userA}, {Kind: ACEAllow, SID: SIDSystem}}
		}, false},
		{"leere DACL", func(i *SecurityInfo) { i.ACEs = nil }, false},
		{"keine DACL", func(i *SecurityInfo) { i.DACLPresent = false }, false},
		{"unbekannter Eintragstyp", func(i *SecurityInfo) {
			i.ACEs = append(i.ACEs, ACE{Kind: ACEOther})
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := conformInfo()
			tt.mutate(&info)
			if got := Compliant(info, userA); got != tt.want {
				t.Fatalf("Compliant(%+v) = %v, will %v", info, got, tt.want)
			}
		})
	}
}

// Beispiel aus dem Befund: vom Ordner geerbt, mit zweitem Konto.
func TestCompliantInheritedFolderACL(t *testing.T) {
	info := SecurityInfo{
		Owner:       userB,
		DACLPresent: true,
		Protected:   false,
		ACEs: []ACE{
			{Kind: ACEAllow, SID: SIDSystem},
			{Kind: ACEAllow, SID: SIDAdministrators},
			{Kind: ACEAllow, SID: userA},
			{Kind: ACEAllow, SID: userB},
		},
	}
	if Compliant(info, userA) {
		t.Fatal("geerbte DACL mit zweitem Konto darf nicht konform sein")
	}
}

func TestCompliantSystemOwnedOutsideProfile(t *testing.T) {
	info := SecurityInfo{
		Owner:       SIDSystem,
		DACLPresent: true,
		Protected:   true,
		ACEs:        []ACE{{Kind: ACEAllow, SID: SIDSystem}, {Kind: ACEAllow, SID: SIDAdministrators}},
	}
	if !Compliant(info, SIDSystem) {
		t.Fatal("DACLSDDL(SYSTEM) muss konform sein")
	}
}

func TestDACLSDDL(t *testing.T) {
	tests := []struct {
		owner string
		want  string
	}{
		{userA, "D:P(A;;FA;;;" + userA + ")(A;;FA;;;SY)(A;;FA;;;BA)"},
		{SIDSystem, "D:P(A;;FA;;;SY)(A;;FA;;;BA)"},
		{SIDAdministrators, "D:P(A;;FA;;;SY)(A;;FA;;;BA)"},
	}
	for _, tt := range tests {
		if got := DACLSDDL(tt.owner); got != tt.want {
			t.Fatalf("DACLSDDL(%q) = %q, will %q", tt.owner, got, tt.want)
		}
	}
}
