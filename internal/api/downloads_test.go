package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/thelad-dev/ssh-sync/internal/releaseverify"
)

// ssh-sync update braucht neben dem Binary genau Manifest und Sigstore-Bundle.
// Die Namen kommen aus releaseverify, damit Client und Portal nicht auseinanderlaufen.
func TestDownloadsHandlerServesUpdateFiles(t *testing.T) {
	dir := t.TempDir()
	served := []string{releaseverify.ManifestName, releaseverify.BundleName, "ssh-sync-windows-amd64.exe"}
	hidden := []string{"SHA256SUMS", "manifest.sig", "notizen.txt"}
	for _, name := range append(append([]string{}, served...), hidden...) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("inhalt "+name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	h := DownloadsHandler(dir)
	get := func(name string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/downloads/"+name, nil))
		return rec
	}

	for _, name := range served {
		rec := get(name)
		if rec.Code != http.StatusOK || rec.Body.String() != "inhalt "+name {
			t.Errorf("%s: Status %d, Inhalt %q", name, rec.Code, rec.Body.String())
		}
	}
	for _, name := range []string{releaseverify.ManifestName, releaseverify.BundleName} {
		if ct := get(name).Header().Get("Content-Type"); ct != "application/json" {
			t.Errorf("%s: Content-Type %q", name, ct)
		}
	}
	for _, name := range hidden {
		if rec := get(name); rec.Code != http.StatusNotFound {
			t.Errorf("%s: Status %d, erwartet 404", name, rec.Code)
		}
	}
}
