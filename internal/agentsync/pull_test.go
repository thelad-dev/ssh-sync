package agentsync

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/thelad-dev/ssh-sync/internal/agentconfig"
	"github.com/thelad-dev/ssh-sync/internal/store"
)

func TestPullCountsWrittenHostsAndReportsRejected(t *testing.T) {
	bundle := store.SyncBundle{Hosts: []store.Host{
		{Alias: "win", HostName: "win.example", User: `EXAMPLE\\deploy`},
		{Alias: "plain", HostName: "plain.example", User: "deploy"},
		{Alias: "bad", HostName: "bad.example", Extra: "ProxyCommand sh"},
	}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/sync" {
			_ = json.NewEncoder(w).Encode(bundle)
			return
		}
		_, _ = w.Write([]byte(`{"kdf_salt":"000102030405060708090a0b0c0d0e0f"}`))
	}))
	defer srv.Close()

	cfg := &agentconfig.Config{ServerURL: srv.URL, SSHDir: t.TempDir()}
	res, err := Pull(cfg, "test-master-password", PullOptions{AllowFirstWrite: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Hosts != 2 {
		t.Errorf("Hosts = %d, erwartet 2 geschriebene von 3", res.Hosts)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], `Host "bad" nicht geschrieben`) {
		t.Errorf("erwartet eine Warnung zu Host bad: %q", res.Warnings)
	}
}
