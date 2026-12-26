package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// Nachgestelltes systemctl: merkt sich den Zustand und schreibt jeden Aufruf mit.
// Nur Shell-Builtins, denn im PATH des Tests liegt sonst nichts (auch kein pkill).
const fakeSystemctl = `#!/bin/sh
echo "$2" >> "$FAKE_DIR/log"
read -r state < "$FAKE_DIR/state"
case "$2" in
  is-active) echo "$state"; [ "$state" = active ] ;;
  stop) echo inactive > "$FAKE_DIR/state" ;;
  restart) echo active > "$FAKE_DIR/state" ;;
esac
`

func TestFailedUpdateRestoresService(t *testing.T) {
	home := t.TempDir()
	exe := filepath.Join(home, ".local", "bin", "ssh-sync")
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	for _, tc := range []struct{ before, args, after string }{
		{before: "active", after: "active"},
		{before: "inactive", after: "inactive"},
		{before: "active", args: "--no-restart", after: "active"},
	} {
		t.Run(strings.TrimSpace(tc.before+" "+tc.args), func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/downloads/manifest.json" {
					hits.Add(1)
				}
				http.NotFound(w, r)
			}))
			defer srv.Close()

			fake := t.TempDir()
			for name, body := range map[string]string{"systemctl": fakeSystemctl, "state": tc.before + "\n", "log": ""} {
				if err := os.WriteFile(filepath.Join(fake, name), []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}

			args := append([]string{"update"}, strings.Fields(tc.args)...)
			cmd := exec.Command(exe, append(args, "--server", srv.URL)...)
			cmd.Env = []string{"HOME=" + home, "PATH=" + fake, "FAKE_DIR=" + fake}
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("Update gegen 404 meldet Erfolg:\n%s", out)
			}
			if hits.Load() != 1 {
				t.Errorf("Manifest %d-mal angefragt, erwartet 1:\n%s", hits.Load(), out)
			}
			state, _ := os.ReadFile(filepath.Join(fake, "state"))
			calls, _ := os.ReadFile(filepath.Join(fake, "log"))
			if got := strings.TrimSpace(string(state)); got != tc.after {
				t.Errorf("Dienst danach %q, erwartet %q\nAufrufe: %q\n%s", got, tc.after, strings.Fields(string(calls)), out)
			}
			if tc.args == "--no-restart" && len(calls) != 0 {
				t.Errorf("--no-restart rührt den Dienst an: %q", calls)
			}
		})
	}
}
