package api

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Ein exportiertes ZDOTDIR wuerde Installer-Tests in echte zsh-Dateien schreiben lassen.
func init() { _ = os.Unsetenv("ZDOTDIR") }

// pathTestInstall richtet den Installer mit eigenem HOME und Attrappen ein. run
// startet ihn wie aus einem Terminal, in dessen PATH der Zielordner fehlt.
func pathTestInstall(t *testing.T, shell, installDir string) (home string, run func(extraEnv ...string) string) {
	t.Helper()
	scriptPath, _, binDir, _, _ := installScriptFakeEnv(t, bytesFilled(2048, 'P'), true, strings.Repeat("f", 64))
	home = filepath.Join(filepath.Dir(scriptPath), "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if installDir == "" {
		installDir = filepath.Join(home, ".local", "bin")
	}
	return home, func(extraEnv ...string) string {
		t.Helper()
		cmd := exec.Command("sh", scriptPath)
		cmd.Env = append([]string{
			"PATH=" + binDir + ":/usr/bin:/bin",
			"HOME=" + home,
			"SHELL=" + shell,
			"INSTALL_DIR=" + installDir,
			"SSH_SYNC_RELEASE_URL=http://127.0.0.1:9/rel",
		}, extraEnv...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("Installer: %v\n%s", err, out)
		}
		return string(out)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// newShellFinds startet eine frische Shell und liefert, was sie als ssh-sync findet.
func newShellFinds(t *testing.T, home, shell, flags string) string {
	t.Helper()
	if _, err := exec.LookPath(shell); err != nil {
		t.Skipf("%s nicht installiert", shell)
	}
	cmd := exec.Command(shell, flags, "command -v ssh-sync")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home}
	out, _ := cmd.Output()
	return strings.TrimSpace(string(out))
}

func TestLinuxInstallScriptPathBash(t *testing.T) {
	home, run := pathTestInstall(t, "/bin/bash", "")
	profile := filepath.Join(home, ".profile")
	bashrc := filepath.Join(home, ".bashrc")
	writeFile(t, profile, "# eigenes Profil")
	writeFile(t, bashrc, "alias x=y\n")

	out := run()
	if !strings.Contains(out, "Neues Terminal") {
		t.Fatalf("Hinweis auf neues Terminal fehlt:\n%s", out)
	}
	want := filepath.Join(home, ".local", "bin", "ssh-sync")
	for _, flags := range []string{"-lc", "-ic", "-lic"} {
		if got := newShellFinds(t, home, "bash", flags); got != want {
			t.Fatalf("bash %s findet %q, erwartet %q", flags, got, want)
		}
	}
	p1, b1 := readFile(t, profile), readFile(t, bashrc)
	if !strings.HasPrefix(p1, "# eigenes Profil\n") || !strings.HasPrefix(b1, "alias x=y\n") {
		t.Fatalf("vorhandener Inhalt veraendert:\n%s\n%s", p1, b1)
	}
	for _, name := range []string{".bash_profile", ".zshrc", ".zprofile"} {
		if _, err := os.Lstat(filepath.Join(home, name)); err == nil {
			t.Fatalf("%s darf nicht entstehen", name)
		}
	}

	run()
	if readFile(t, profile) != p1 || readFile(t, bashrc) != b1 {
		t.Fatal("zweiter Lauf hat die Startdateien veraendert")
	}
}

func TestLinuxInstallScriptPathZsh(t *testing.T) {
	home, run := pathTestInstall(t, "/bin/zsh", "")
	run()
	for _, name := range []string{".profile", ".zprofile", ".zshrc"} {
		if n := strings.Count(readFile(t, filepath.Join(home, name)), "# ssh-sync\n"); n != 1 {
			t.Fatalf("%s: %d Eintraege, erwartet 1", name, n)
		}
	}
	want := filepath.Join(home, ".local", "bin", "ssh-sync")
	for _, flags := range []string{"-lc", "-ic"} {
		if got := newShellFinds(t, home, "zsh", flags); got != want {
			t.Fatalf("zsh %s findet %q, erwartet %q", flags, got, want)
		}
	}
}

func TestLinuxInstallScriptPathKeepsBashProfileAndSymlink(t *testing.T) {
	home, run := pathTestInstall(t, "/bin/bash", "")
	target := filepath.Join(home, "dotfiles-bashrc")
	bashrc := filepath.Join(home, ".bashrc")
	writeFile(t, target, "# verlinkt\n")
	if err := os.Symlink(target, bashrc); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(home, ".bash_profile"), "# login\n")
	writeFile(t, filepath.Join(home, ".profile"), "# posix\n")

	run()
	if fi, err := os.Lstat(bashrc); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf(".bashrc ist kein Symlink mehr: %v", err)
	}
	if !strings.Contains(readFile(t, target), "# ssh-sync\n") {
		t.Fatal("Eintrag fehlt im Ziel des Symlinks")
	}
	if !strings.Contains(readFile(t, filepath.Join(home, ".bash_profile")), "# ssh-sync\n") {
		t.Fatal("bash liest .bash_profile zuerst, dort fehlt der Eintrag")
	}
	if got := readFile(t, filepath.Join(home, ".profile")); got != "# posix\n" {
		t.Fatalf(".profile veraendert:\n%s", got)
	}
}

func TestLinuxInstallScriptPathQuoting(t *testing.T) {
	dir := filepath.Join(t.TempDir(), `a b'c"$(touch PWNED)*\n;`)
	home, run := pathTestInstall(t, "/bin/bash", dir)
	out := run()
	run()
	if got, want := newShellFinds(t, home, "bash", "-lc"), filepath.Join(dir, "ssh-sync"); got != want {
		t.Fatalf("findet %q, erwartet %q", got, want)
	}
	if n := strings.Count(readFile(t, filepath.Join(home, ".profile")), "# ssh-sync\n"); n != 1 {
		t.Fatalf("%d Eintraege, erwartet 1", n)
	}

	// Die ausgegebene Zeile muss sich in die laufende Shell kopieren lassen.
	var line string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "export PATH=") {
			line = l
		}
	}
	cmd := exec.Command("sh", "-c", line+"\ncommand -v ssh-sync")
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	got, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(got)) != filepath.Join(dir, "ssh-sync") {
		t.Fatalf("Zeile %q: %v\n%s", line, err, got)
	}
}

func TestLinuxInstallScriptPathAlreadySet(t *testing.T) {
	home, run := pathTestInstall(t, "/bin/bash", "")
	bashrc := filepath.Join(home, ".bashrc")
	writeFile(t, bashrc, "# unberuehrt\n")
	binDir := filepath.Join(filepath.Dir(home), "bin")
	out := run("PATH=" + binDir + ":" + filepath.Join(home, ".local", "bin") + ":/usr/bin:/bin")
	if strings.Contains(out, "Neues Terminal") || strings.Contains(out, "PATH eingetragen") {
		t.Fatalf("PATH ist schon gesetzt, trotzdem Eintrag:\n%s", out)
	}
	if got := readFile(t, bashrc); got != "# unberuehrt\n" {
		t.Fatalf(".bashrc veraendert:\n%s", got)
	}
	if _, err := os.Stat(filepath.Join(home, ".profile")); err == nil {
		t.Fatal(".profile darf nicht entstehen")
	}
}

func TestLinuxInstallScriptPathReadOnlyStartupFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root darf immer schreiben")
	}
	home, run := pathTestInstall(t, "/bin/bash", "")
	bashrc := filepath.Join(home, ".bashrc")
	writeFile(t, bashrc, "# fest\n")
	if err := os.Chmod(bashrc, 0o444); err != nil {
		t.Fatal(err)
	}
	out := run()
	if !strings.Contains(out, bashrc+" nicht beschreibbar") || !strings.Contains(out, "Fertig.") {
		t.Fatalf("erwartet Hinweis und fertige Installation, got:\n%s", out)
	}
	if strings.Contains(out, "Neues Terminal") || !strings.Contains(out, "export PATH=") {
		t.Fatalf("neues Terminal versprochen, obwohl der Eintrag fehlt:\n%s", out)
	}
}

func TestLinuxInstallScriptPathOtherShell(t *testing.T) {
	_, run := pathTestInstall(t, "/usr/bin/fish", "")
	out := run()
	if !strings.Contains(out, "fish liest diese Dateien nicht") || strings.Contains(out, "Neues Terminal") {
		t.Fatalf("erwartet nur den Hinweis zu fish, got:\n%s", out)
	}
}
