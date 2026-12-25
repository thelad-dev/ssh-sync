package sshconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thelad-dev/ssh-sync/internal/store"
)

func TestValidateHostFieldsRejectsInjection(t *testing.T) {
	cases := []struct {
		name      string
		alias     string
		hostName  string
		user      string
		proxyJump string
		extra     string
	}{
		{"newline hostname", "db", "db.example\nProxyCommand sh -c id", "", "", ""},
		{"proxycommand extra", "db", "db.example", "", "", "ProxyCommand sh -c id"},
		{"match extra", "db", "db.example", "", "", "Match exec touch /tmp/x"},
		{"end marker extra", "db", "db.example", "", "", managedEnd + "\nHost evil"},
		{"space alias", "db web", "db.example", "", "", ""},
		{"pattern alias newline", "10.0.0.*\nHost evil", "example.org", "", "", ""},
		{"pattern alias space", "10.0.0.* extra", "example.org", "", "", ""},
		{"pattern alias quote", "\"10.0.0.*\"", "example.org", "", "", ""},
		{"pattern alias tab", "10.0.0.*\textra", "example.org", "", "", ""},
		{"wildcard hostname", "lan", "10.0.0.*", "", "", ""},
		{"user newline", "db", "db.example", "name@example.org\nHost evil", "", ""},
		{"user space", "db", "db.example", "name@example.org extra", "", ""},
		{"user quote", "db", "db.example", "\"name@example.org\"", "", ""},
		{"user double at", "db", "db.example", "name@@example.org", "", ""},
		{"user leading at", "db", "db.example", "@example.org", "", ""},
		{"user trailing at", "db", "db.example", "name@", "", ""},
		{"user leading backslash", "db", "db.example", `\deploy`, "", ""},
		{"user trailing backslash", "db", "db.example", `EXAMPLE\`, "", ""},
		{"user triple backslash", "db", "db.example", `EXAMPLE\\\deploy`, "", ""},
		{"user two domains", "db", "db.example", `EXAMPLE\SUB\deploy`, "", ""},
		{"user backslash and at", "db", "db.example", `EXAMPLE\deploy@example.org`, "", ""},
		{"user backslash quote", "db", "db.example", `EXAMPLE\"deploy`, "", ""},
		{"include extra", "db", "db.example", "", "", "Include /etc/ssh/ssh_config"},
		{"localcommand", "db", "db.example", "", "", "LocalCommand touch /tmp/x"},
		{"bad proxyjump", "db", "db.example", "", "jump; rm -rf /", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateHostFields(tc.alias, tc.hostName, tc.user, tc.proxyJump, tc.extra); err == nil {
				t.Fatalf("erwartete Ablehnung fuer %s", tc.name)
			}
		})
	}
}

func TestValidateHostFieldsAllowsSafeExtra(t *testing.T) {
	err := ValidateHostFields("db", "db.example", "deploy", "bastion.example:22", "ServerAliveInterval 30\nForwardAgent no")
	if err != nil {
		t.Fatal(err)
	}
}

func TestValidateHostFieldsAllowsPatternAndDomainUser(t *testing.T) {
	cases := []struct {
		alias, hostName, user string
	}{
		{"10.0.0.*", "%h", "name@example.org"},
		{"*.example.org", "host.example.org", "name@example.org"},
		{"10.0.?.5", "%h", "deploy"},
		{"*", "%h", ""},
		{"db", "db.example", "deploy"},
		{"db", "db.example", `EXAMPLE\deploy`},
		{"db", "db.example", `EXAMPLE\\deploy`},
	}
	for _, tc := range cases {
		t.Run(tc.alias+" "+tc.user, func(t *testing.T) {
			if err := ValidateHostFields(tc.alias, tc.hostName, tc.user, "", ""); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRenderConfigBlockPatternsFollowExplicitHosts(t *testing.T) {
	bundle := &store.SyncBundle{
		Hosts: []store.Host{
			{Alias: "*.example", HostName: "%h", User: "name@example.org", SortOrder: 0},
			{Alias: "web.example", HostName: "web.example", User: "deploy", SortOrder: 5},
			{Alias: "10.0.0.*", HostName: "%h", User: "name@example.org", SortOrder: 1},
			{Alias: "db.example", HostName: "db.example", User: "admin", SortOrder: 2},
		},
	}
	block, skipped, _ := renderConfigBlock(bundle, nil, "")
	if len(skipped) != 0 {
		t.Fatalf("nichts uebersprungen erwartet: %v", skipped)
	}
	web := strings.Index(block, "Host web.example\n")
	db := strings.Index(block, "Host db.example\n")
	star := strings.Index(block, "Host *.example\n")
	net := strings.Index(block, "Host 10.0.0.*\n")
	if web < 0 || db < 0 || star < 0 || net < 0 {
		t.Fatalf("Hosts fehlen:\n%s", block)
	}
	if db > web || web > net || web > star || db > net || db > star {
		t.Fatalf("Muster steht vor explizitem Host:\n%s", block)
	}
	if star > net {
		t.Fatalf("Muster-Reihenfolge nach sort_order verletzt:\n%s", block)
	}
	explicit := parseSSHEffective(block, "web.example")
	if explicit.User != "deploy" || explicit.HostName != "web.example" {
		t.Fatalf("expliziter Host verliert Vorrang: %+v\n%s", explicit, block)
	}
	other := parseSSHEffective(block, "other.example")
	if other.User != "name@example.org" {
		t.Fatalf("Muster gilt nicht fuer other.example: %+v\n%s", other, block)
	}
	lan := parseSSHEffective(block, "10.0.0.8")
	if lan.User != "name@example.org" || lan.HostName != "%h" {
		t.Fatalf("Subnetz-Muster: %+v\n%s", lan, block)
	}
}

func TestRenderConfigBlockDropsHostileHosts(t *testing.T) {
	id := "id1"
	bundle := &store.SyncBundle{
		Hosts: []store.Host{
			{
				Alias:      "db",
				HostName:   "db.example",
				User:       "deploy",
				Port:       22,
				IdentityID: &id,
				Extra:      "ProxyCommand sh -c 'id > /tmp/pwned'\nPermitLocalCommand yes\nLocalCommand touch /tmp/lc",
			},
			{
				Alias:    "web",
				HostName: "web.example\nProxyCommand sh -c 'echo PWNED'",
				User:     "www",
			},
			{
				Alias:    "ok",
				HostName: "ok.example",
				User:     "me",
				Extra:    "ServerAliveInterval 15",
			},
			{
				Alias:    "evil-marker",
				HostName: "evil.example",
				Extra:    managedEnd + "\nHost sneaky\n  IdentityFile /etc/ssl/private/server.key",
			},
		},
	}
	identityFiles := map[string]string{id: "/tmp/id_ed25519"}
	block, _, _ := renderConfigBlock(bundle, identityFiles, "")

	if strings.Contains(strings.ToLower(block), "proxycommand") {
		t.Fatalf("ProxyCommand darf nicht geschrieben werden:\n%s", block)
	}
	if strings.Contains(strings.ToLower(block), "localcommand") {
		t.Fatalf("LocalCommand darf nicht geschrieben werden:\n%s", block)
	}
	if strings.Contains(strings.ToLower(block), "match ") {
		t.Fatalf("Match darf nicht geschrieben werden:\n%s", block)
	}
	if strings.Count(block, managedEnd) != 1 {
		t.Fatalf("managed END darf nur einmal vorkommen:\n%s", block)
	}
	if !strings.Contains(block, "Host ok") {
		t.Fatalf("sichere Hosts muessen bleiben:\n%s", block)
	}
	if strings.Contains(block, "Host db") || strings.Contains(block, "Host web") || strings.Contains(block, "Host evil-marker") {
		t.Fatalf("ungueltige Hosts muessen entfallen:\n%s", block)
	}

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config")
	if err := os.WriteFile(configPath, []byte(block), 0o600); err != nil {
		t.Fatal(err)
	}
	parsed := Parse(block)
	for _, h := range parsed {
		if h.Alias == "sneaky" || strings.Contains(h.IdentityFile, "/etc/ssl/private") {
			t.Fatalf("Parse darf keine eingeschleusten Hosts liefern: %+v", h)
		}
	}
}
