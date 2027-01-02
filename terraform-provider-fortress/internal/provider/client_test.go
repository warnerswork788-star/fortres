package provider

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// mockAdmin stands in for the Fortress admin API: it records the last request and serves a small tenant set.
func mockAdmin(t *testing.T) (*httptest.Server, *map[string]any) {
	t.Helper()
	last := map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		last["method"], last["path"], last["auth"] = r.Method, r.URL.Path, r.Header.Get("Authorization")
		if r.Body != nil {
			b, _ := io.ReadAll(r.Body)
			last["body"] = string(b)
		}
		switch r.URL.Path {
		case "/.fortress/admin/tenants":
			_ = json.NewEncoder(w).Encode(map[string]any{"tenants": []Tenant{
				{ID: "acme", Hostnames: []string{"acme.example.com"}},
				{ID: "globex", Hostnames: []string{"globex.example.com"}},
			}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &last
}

func TestUpsertTenantSendsRightRequest(t *testing.T) {
	srv, last := mockAdmin(t)
	c := NewClient(srv.URL, "admintok")
	err := c.UpsertTenant(Tenant{ID: "acme", Hostnames: []string{"acme.example.com"}, Secret: "s3cret-key-0123456789abcdef"})
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if (*last)["method"] != "POST" || (*last)["path"] != "/.fortress/admin/tenant" {
		t.Fatalf("wrong request: %v %v", (*last)["method"], (*last)["path"])
	}
	if (*last)["auth"] != "Bearer admintok" {
		t.Fatalf("missing/wrong auth: %v", (*last)["auth"])
	}
	var body Tenant
	if err := json.Unmarshal([]byte((*last)["body"].(string)), &body); err != nil || body.ID != "acme" {
		t.Fatalf("bad body: %v (%v)", (*last)["body"], err)
	}
}

func TestGetTenantFindsAndMisses(t *testing.T) {
	srv, _ := mockAdmin(t)
	c := NewClient(srv.URL, "t")
	got, err := c.GetTenant("globex")
	if err != nil || got == nil || got.ID != "globex" {
		t.Fatalf("expected globex, got %v (%v)", got, err)
	}
	missing, err := c.GetTenant("nope")
	if err != nil || missing != nil {
		t.Fatalf("expected nil for missing tenant, got %v (%v)", missing, err)
	}
}

func TestRemoveTenantSendsID(t *testing.T) {
	srv, last := mockAdmin(t)
	c := NewClient(srv.URL, "t")
	if err := c.RemoveTenant("acme"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if (*last)["path"] != "/.fortress/admin/tenant-remove" {
		t.Fatalf("wrong path: %v", (*last)["path"])
	}
	if (*last)["body"].(string) == "" || (*last)["body"].(string)[0] != '{' {
		t.Fatalf("expected JSON body with id, got %v", (*last)["body"])
	}
}

func TestErrorStatusIsReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		_, _ = w.Write([]byte(`{"detail":"nope"}`))
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "t")
	if err := c.UpsertTenant(Tenant{ID: "x"}); err == nil {
		t.Fatal("expected an error on HTTP 403")
	}
}
