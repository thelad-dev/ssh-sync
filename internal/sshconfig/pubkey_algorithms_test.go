package sshconfig

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thelad-dev/ssh-sync/internal/store"
)

func TestPubkeyAcceptedAlgorithmsValues(t *testing.T) {
	cases := []struct {
		value string
		ok    bool
	}{
		{"+ssh-rsa", true},
		{"-ssh-rsa", true},
		{"^rsa-sha2-512,rsa-sha2-256", true},
		{"ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521", true},
		{"+", false},
		{"++ssh-rsa", false},
		{"+ssh-rsa,", false},
		{",ssh-rsa", false},
		{"ssh-rsa,,ssh-ed25519", false},
		{"ssh-rsa,+ssh-ed25519", false},
		{"ssh-rsa, ssh-ed25519", false},
		{"+ssh-rsa # alt", false},
		{"+ssh-rsaa", false},
		{"+SSH-RSA", false},
		{"+ssh-*", false},
		{"+ssh-dss", false},
		{"= +ssh-rsa", false},
		{"+ssh-rsa\rProxyCommand sh", false},
		{"+ssh-rsa\nProxyCommand sh", false},
		{"+ssh-rsa\x00", false},
		{"+ssh-rsa\x1b[31m", false},
		{"\t+ssh-rsa", true},
		{`"+ssh-rsa"`, true},
		{`"+ssh-rsa" "ssh-rsa"`, false},
	}
	for _, tc := range cases {
		t.Run(tc.value, func(t *testing.T) {
			err := ValidateHostFields("db", "db.example", "", "", "PubkeyAcceptedAlgorithms "+tc.value)
			if (err == nil) != tc.ok {
				t.Fatalf("erlaubt = %v, erwartet %v (%v)", err == nil, tc.ok, err)
			}
		})
	}
	if err := ValidateHostFields("db", "db.example", "", "", "PubkeyAcceptedAlgorithms"); err == nil {
		t.Fatal("Direktive ohne Wert muss abgelehnt werden")
	}
}

func TestPubkeyAcceptedAlgorithmsEffectiveInOpenSSH(t *testing.T) {
	dir := t.TempDir()
	bundle := &store.SyncBundle{Hosts: []store.Host{
		{Alias: "old", HostName: "old.example", Extra: "pubkeyacceptedalgorithms +ssh-rsa\nConnectTimeout 5"},
		{Alias: "new", HostName: "new.example"},
		// U+0130 wird beim Kleinschreiben zu i, OpenSSH kennt den Namen so nicht.
		{Alias: "unicode", HostName: "unicode.example", Extra: "PubkeyAcceptedAlgor\u0130thms +ssh-rsa"},
	}}
	res, err := Apply(dir, bundle, nil, ApplyOptions{AllowFirstWrite: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Hosts != 3 || len(res.Warnings) != 0 {
		t.Fatalf("erwartet 3 Hosts ohne Warnung: %+v", res)
	}
	data, err := os.ReadFile(filepath.Join(dir, "config"))
	if err != nil {
		t.Fatal(err)
	}
	// OpenSSH vor 8.5 bricht bei der neuen Schreibweise fuer jeden Host ab.
	if !strings.Contains(string(data), "\n  PubkeyAcceptedKeyTypes +ssh-rsa\n  ConnectTimeout 5\n") {
		t.Fatalf("Direktive fehlt oder steht in der neuen Schreibweise:\n%s", data)
	}

	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh nicht im PATH")
	}
	algorithms := func(alias string) string {
		out := realSSHG(t, dir, alias)
		if v := sshGField(out, "pubkeyacceptedalgorithms"); v != "" {
			return v
		}
		return sshGField(out, "pubkeyacceptedkeytypes")
	}
	if got := algorithms("old"); !strings.Contains(","+got+",", ",ssh-rsa,") {
		t.Errorf("ssh -G old: ssh-rsa fehlt (%s)", got)
	}
	if got, want := algorithms("new"), algorithms("unknown.example"); got != want {
		t.Errorf("ssh -G new: Vorgabe veraendert: %s, erwartet %s", got, want)
	}
}
