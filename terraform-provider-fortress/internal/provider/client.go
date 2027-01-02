// Package provider implements the Terraform provider for Fortress. The Client here is the real logic -- it talks
// to the Fortress control-plane admin API -- and is unit-tested against an httptest mock, so the provider's
// behaviour is verified without needing a live gateway or the terraform binary.
package provider

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client calls the Fortress admin API (Bearer ADMIN_TOKEN) to manage tenants.
type Client struct {
	Endpoint string
	Token    string
	HTTP     *http.Client
}

func NewClient(endpoint, token string) *Client {
	return &Client{Endpoint: strings.TrimRight(endpoint, "/"), Token: token, HTTP: &http.Client{Timeout: 15 * time.Second}}
}

// Tenant mirrors a control-plane tenant entry (the admin POST body / list element).
type Tenant struct {
	ID        string         `json:"id"`
	Hostnames []string       `json:"hostnames"`
	Secret    string         `json:"secret,omitempty"`
	Policy    map[string]any `json:"policy,omitempty"`
}

func (c *Client) do(method, path string, body, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.Endpoint+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// UpsertTenant creates or updates a tenant (the admin API upserts on POST /tenant).
func (c *Client) UpsertTenant(t Tenant) error {
	return c.do(http.MethodPost, "/.fortress/admin/tenant", t, nil)
}

// RemoveTenant deletes a tenant by id.
func (c *Client) RemoveTenant(id string) error {
	return c.do(http.MethodPost, "/.fortress/admin/tenant-remove", map[string]string{"id": id}, nil)
}

// ListTenants returns every tenant (without secrets, as the admin API redacts them).
func (c *Client) ListTenants() ([]Tenant, error) {
	var out struct {
		Tenants []Tenant `json:"tenants"`
	}
	if err := c.do(http.MethodGet, "/.fortress/admin/tenants", nil, &out); err != nil {
		return nil, err
	}
	return out.Tenants, nil
}

// GetTenant returns the tenant with the given id, or (nil, nil) if it does not exist.
func (c *Client) GetTenant(id string) (*Tenant, error) {
	list, err := c.ListTenants()
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			return &list[i], nil
		}
	}
	return nil, nil
}
