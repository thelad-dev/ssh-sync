package api

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/thelad-dev/ssh-sync/internal/auth"
	"github.com/thelad-dev/ssh-sync/internal/crypto"
	"github.com/thelad-dev/ssh-sync/internal/store"
)

func TestPutHostAcceptsPatternAndDomainUser(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/host.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	salt := bytesRepeat()
	keys := crypto.DeriveKeys("master-password-12", salt)
	hash, _ := auth.HashPassword(hex.EncodeToString(keys.AuthKey))
	if err := st.CreateUserWithScheme(hash, salt, store.AuthSchemeV1); err != nil {
		t.Fatal(err)
	}
	secret := []byte("test-secret-for-jwt-signing-ok")
	srv := NewServer(st, secret)
	token, err := auth.IssueUserToken(secret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	put := func(id, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/api/hosts/"+id, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	explicit := put("0123456789abcdef0123456789abcdef", `{"alias":"db.example","host_name":"db.example","user":"deploy","sort_order":2}`)
	if explicit.Code != http.StatusOK {
		t.Fatalf("expliziter Host: %d %s", explicit.Code, explicit.Body.String())
	}
	pattern := put("abcdef0123456789abcdef0123456789", `{"alias":"10.0.0.*","host_name":"%h","user":"name@example.org","sort_order":0}`)
	if pattern.Code != http.StatusOK {
		t.Fatalf("Muster-Host: %d %s", pattern.Code, pattern.Body.String())
	}
	injected := put("fedcba9876543210fedcba9876543210", `{"alias":"10.0.0.*\nHost evil","host_name":"example.org","user":"name@example.org"}`)
	if injected.Code != http.StatusBadRequest {
		t.Fatalf("Zeilenumbruch: %d %s", injected.Code, injected.Body.String())
	}
	quoted := put("0123456789abcdef0123456789abcdee", "{\"alias\":\"\\\"10.0.0.*\\\"\",\"host_name\":\"example.org\",\"user\":\"\\\"name@example.org\\\"\"}")
	if quoted.Code != http.StatusBadRequest {
		t.Fatalf("Anfuehrungszeichen: %d %s", quoted.Code, quoted.Body.String())
	}
	spaced := put("0123456789abcdef0123456789abcded", `{"alias":"10.0.0.* extra","host_name":"example.org","user":"name@example.org extra"}`)
	if spaced.Code != http.StatusBadRequest {
		t.Fatalf("Leerzeichen: %d %s", spaced.Code, spaced.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "/api/hosts", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("liste: %d %s", rec.Code, rec.Body.String())
	}
	var hosts []store.Host
	if err := json.Unmarshal(rec.Body.Bytes(), &hosts); err != nil {
		t.Fatal(err)
	}
	foundPattern := false
	foundExplicit := false
	for _, h := range hosts {
		if h.Alias == "10.0.0.*" && h.User == "name@example.org" && h.HostName == "%h" {
			foundPattern = true
		}
		if h.Alias == "db.example" && h.User == "deploy" && h.HostName == "db.example" {
			foundExplicit = true
		}
	}
	if !foundPattern || !foundExplicit || len(hosts) != 2 {
		t.Fatalf("liste: %+v", hosts)
	}

	bundle, err := st.SyncBundleForDevice("any-device")
	if err != nil {
		t.Fatal(err)
	}
	inBundle := false
	for _, h := range bundle.Hosts {
		if h.Alias == "10.0.0.*" && h.User == "name@example.org" {
			inBundle = true
		}
	}
	if !inBundle {
		t.Fatalf("Muster fehlt im Sync-Bundle: %+v", bundle.Hosts)
	}
}

func bytesRepeat() []byte {
	return []byte{
		0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
		0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
	}
}
