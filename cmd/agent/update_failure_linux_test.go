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
  stop) echo inactive > "$FAKE_DIR/state"; [ -z "$FAKE_STOP_FAILS" ] ;;
  restart) echo active > "$FAKE_DIR/state" ;;
esac
`

func TestFailedUpdateRestoresService(t *testing.T) {
	home := t.TempDir()
	exe := filepath.Join(home, ".local", "bin", "ssh-sync")
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	for _, tc := range []struct {
		name, before, args, after, stopFails string
		hits                                 int32
	}{
		{name: "läuft", before: "active", after: "active", hits: 1},
		{name: "lief nicht", before: "inactive", after: "inactive", hits: 1},
		{name: "no-restart", before: "active", args: "--no-restart", after: "active", hits: 1},
		{name: "Stopp meldet Fehler", before: "active", after: "active", stopFails: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			cmd := exec.Command(exe, append(args, "--server", srv.URL, "--dest", exe)...)
			cmd.Env = []string{"HOME=" + home, "PATH=" + fake, "FAKE_DIR=" + fake, "FAKE_STOP_FAILS=" + tc.stopFails}
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("Update gegen 404 meldet Erfolg:\n%s", out)
			}
			if hits.Load() != tc.hits {
				t.Errorf("Manifest %d-mal angefragt, erwartet %d:\n%s", hits.Load(), tc.hits, out)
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
