package sshconfig

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thelad-dev/ssh-sync/internal/store"
)

func TestApplyWritesDomainUsersAndReportsRejectedHosts(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config")
	if err := os.WriteFile(configPath, []byte("Host mine\n  HostName mine.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle := &store.SyncBundle{Hosts: []store.Host{
		{Alias: "single", HostName: "single.example", User: `EXAMPLE\deploy`},
		{Alias: "double", HostName: "double.example", User: `EXAMPLE\\deploy`},
		{Alias: "plain", HostName: "plain.example", User: "deploy"},
		{Alias: "mine", HostName: "server.example", User: "deploy"},
		{Alias: "bad-extra", HostName: "extra.example", Extra: "ProxyCommand sh"},
		{Alias: "bad-user", HostName: "user.example", User: `EXAMPLE\`},
		{Alias: "bad\x1b[31m", HostName: "alias.example"},
		{Alias: "bad-key", HostName: "key.example", Extra: "Foo\x1b[31m bar"},
	}}

	res, err := Apply(dir, bundle, nil, ApplyOptions{AllowFirstWrite: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Hosts != 3 {
		t.Errorf("geschriebene Hosts = %d, erwartet 3", res.Hosts)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	config := string(data)
	for _, alias := range []string{"single", "double"} {
		if got := parseSSHEffective(config, alias).User; got != `EXAMPLE\deploy` {
			t.Errorf("Host %s: User %q, erwartet EXAMPLE\\deploy\n%s", alias, got, config)
		}
	}
	if strings.Contains(config, "bad") {
		t.Errorf("abgelehnte Hosts duerfen nicht in der Config stehen:\n%s", config)
	}

	if len(res.Warnings) != 4 {
		t.Errorf("erwartet eine Warnung je abgelehntem Host (4): %q", res.Warnings)
	}
	for _, want := range []string{
		`Host "bad-extra" nicht geschrieben: extra Direktive nicht erlaubt: "ProxyCommand"`,
		`Host "bad-user" nicht geschrieben: user ungueltig`,
	} {
		if !hasLine(res.Warnings, want) {
			t.Errorf("Warnung fehlt: %s\n%q", want, res.Warnings)
		}
	}
	if strings.Contains(strings.Join(res.Warnings, ""), "\x1b") {
		t.Errorf("Warnungen enthalten Steuerzeichen: %q", res.Warnings)
	}

	again, err := Apply(dir, bundle, nil, ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if again.BackupPath != "" || again.Hosts != 3 || len(again.Warnings) != 4 {
		t.Errorf("zweiter Lauf muss unveraendert sein und weiter melden: %+v", again)
	}
}

func TestDomainUserEffectiveInOpenSSH(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh nicht im PATH")
	}
	dir := t.TempDir()
	bundle := &store.SyncBundle{Hosts: []store.Host{
		{Alias: "single", HostName: "single.example", User: `EXAMPLE\deploy`},
		{Alias: "double", HostName: "double.example", User: `EXAMPLE\\deploy`},
	}}
	if _, err := Apply(dir, bundle, nil, ApplyOptions{AllowFirstWrite: true}); err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"single", "double"} {
		if got := sshGField(realSSHG(t, dir, alias), "user"); got != `EXAMPLE\deploy` {
			t.Errorf("ssh -G %s: user %q, erwartet EXAMPLE\\deploy", alias, got)
		}
	}
}
