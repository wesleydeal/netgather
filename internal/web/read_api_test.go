package web

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wesleydeal/netgather/internal/config"
	"github.com/wesleydeal/netgather/internal/db"
	"github.com/wesleydeal/netgather/internal/ingest"
)

func newReadAPITestServer(t *testing.T, readToken string) (http.Handler, *ingest.Service) {
	t.Helper()
	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })

	cfg := config.Config{
		ProxySecret:            "test-proxy-secret",
		ProxyAuthHeader:        "X-Proxy-Auth",
		ProxyEmailHeader:       "X-Auth-Email",
		AllowedAdmins:          []string{"it-admin@example.org"},
		ReadAPIToken:           readToken,
		IngestRequireRFC1918:   true,
		IngestMaxBodyBytes:     1 << 20,
		IngestRateLimitPerMin:  30,
		TrustForwardedForCount: 1,
		RetentionAllDays:       7,
		RetentionDailyDays:     30,
		RetentionWeeklyDays:    730,
	}
	svc := ingest.NewService(sqldb)
	if err := svc.EnsureBootstrapAdmins(ctx, cfg.AllowedAdmins); err != nil {
		t.Fatal(err)
	}
	if err := svc.AddUserAlias(ctx, "strip_prefix", `CORP\`, "", "test AD domain"); err != nil {
		t.Fatal(err)
	}
	if err := svc.AddUserAlias(ctx, "strip_suffix", "@example.org", "", "test UPN domain"); err != nil {
		t.Fatal(err)
	}
	// Seed subnet + devices directly so we test ranking, filtering, and shared detection cleanly.
	now := time.Now().UTC().Format(time.RFC3339)
	_, err = sqldb.ExecContext(ctx, `INSERT INTO subnets (cidr, vlan, building, label) VALUES ('10.10.20.0/24', '20', 'HQ', 'Staff VLAN')`)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO devices (id, hostname, role_detected, room, model, primary_ip, os_name, os_version, disk_total_bytes, disk_free_bytes, primary_user_computed, current_user, retired, first_seen_at, last_seen_at)
		 VALUES ('dev-cur', 'DSK-2227-0', 'desktop', '2227', 'HP ProDesk 600', '10.10.20.88', 'Microsoft Windows 11 Pro', '24H2', 256000000000, 128000000000, 'CORP\Other.User', 'CORP\Alice.Smith', 0, '` + now + `', '` + now + `')`,
		`INSERT INTO devices (id, hostname, role_detected, room, model, primary_ip, os_name, os_version, disk_total_bytes, disk_free_bytes, primary_user_computed, current_user, retired, first_seen_at, last_seen_at)
		 VALUES ('dev-prim', 'DSK-2202', 'desktop', '', 'HP EliteDesk 800', '10.10.20.111', 'Microsoft Windows 11 Pro', '24H2', 256000000000, 10000000000, 'CORP\alice.smith', '', 0, '` + now + `', '` + now + `')`,
		`INSERT INTO devices (id, hostname, role_detected, room, model, primary_ip, os_name, os_version, disk_total_bytes, disk_free_bytes, primary_user_computed, current_user, retired, first_seen_at, last_seen_at)
		 VALUES ('dev-srv', 'APP-ACCT01', 'server', '', 'Virtual Machine', '10.10.1.84', 'Microsoft Windows Server 2022', '21H2', 256000000000, 128000000000, 'CORP\admin.ops', '', 0, '` + now + `', '` + now + `')`,
		`INSERT INTO devices (id, hostname, role_detected, room, model, primary_ip, os_name, os_version, disk_total_bytes, disk_free_bytes, primary_user_computed, current_user, retired, first_seen_at, last_seen_at)
		 VALUES ('dev-ret', 'DSK-OLD', 'desktop', '', 'Old PC', '10.10.20.99', 'Microsoft Windows 10 Pro', '22H2', 256000000000, 128000000000, 'CORP\Alice.Smith', '', 1, '` + now + `', '` + now + `')`,
		`INSERT INTO device_profiles (device_id, username, last_use_at, recent_logon_count, is_ignored) VALUES
		 ('dev-cur', 'CORP\Alice.Smith', '2026-12-28T20:00:00Z', 5, 0),
		 ('dev-cur', 'CORP\Other.User', '2026-12-27T20:00:00Z', 10, 0),
		 ('dev-cur', 'CORP\Third.User', '2026-12-26T20:00:00Z', 2, 0),
		 ('dev-prim', 'CORP\alice.smith', '2026-12-28T18:00:00Z', 12, 0),
		 ('dev-srv', 'CORP\alice.smith', '2026-12-28T21:00:00Z', 99, 0),
		 ('dev-ret', 'CORP\Alice.Smith', '2026-12-28T21:00:00Z', 99, 0)`,
	} {
		if _, err := sqldb.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}

	srv, err := NewServer(cfg, sqldb, svc, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler(), svc
}

func TestReadAPIAuthAndDisabled(t *testing.T) {
	// Disabled when token unset -> 404
	hDisabled, _ := newReadAPITestServer(t, "")
	rec := httptest.NewRecorder()
	hDisabled.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/users/devices?username=alice.smith", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when disabled, got %d", rec.Code)
	}

	const tok = "read-api-secret-token-1234567890"
	h, svc := newReadAPITestServer(t, tok)

	newReq := func(target string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		r.RemoteAddr = "172.22.0.5:43210"
		return r
	}

	// Missing auth -> 401
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newReq("/api/v1/users/devices?username=alice.smith"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// Proxied external request with X-Forwarded-For -> 403
	req := newReq("/api/v1/users/devices?username=alice.smith")
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for proxied request, got %d", rec.Code)
	}

	// Ingest token must NOT authorize read API -> 401
	_, ingestTok, _, err := svc.CreateToken(context.Background(), "collector", "admin@example.org")
	if err != nil {
		t.Fatal(err)
	}
	req = newReq("/api/v1/users/devices?username=alice.smith")
	req.Header.Set("Authorization", "Bearer "+ingestTok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for ingest token on read API, got %d", rec.Code)
	}
}

func TestReadAPIUserDevicesRankingAndFiltering(t *testing.T) {
	const tok = "read-api-secret-token-1234567890"
	h, _ := newReadAPITestServer(t, tok)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/users/devices?username=Alice.Smith@example.org", nil)
	req.RemoteAddr = "172.22.0.5:43210"
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Username string      `json:"username"`
		Devices  []apiDevice `json:"devices"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Username != "alice.smith" {
		t.Fatalf("unexpected normalized username %q", resp.Username)
	}
	if len(resp.Devices) != 2 {
		t.Fatalf("expected 2 non-server non-retired devices, got %d: %+v", len(resp.Devices), resp.Devices)
	}
	// Current device ranks first, primary second.
	if resp.Devices[0].Hostname != "DSK-2227-0" || !resp.Devices[0].IsCurrent || !resp.Devices[0].IsShared || resp.Devices[0].Building != "HQ" {
		t.Fatalf("unexpected first device: %+v", resp.Devices[0])
	}
	if resp.Devices[1].Hostname != "DSK-2202" || !resp.Devices[1].IsPrimary || !resp.Devices[1].LowDisk || resp.Devices[1].CurrentUser != "" {
		t.Fatalf("unexpected second device: %+v", resp.Devices[1])
	}
}

func TestReadAPIDeviceLookup(t *testing.T) {
	const tok = "read-api-secret-token-1234567890"
	h, _ := newReadAPITestServer(t, tok)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/devices/lookup?q=2227", nil)
	req.RemoteAddr = "172.22.0.5:43210"
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Devices []apiDevice `json:"devices"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Devices) != 1 || resp.Devices[0].Hostname != "DSK-2227-0" || resp.Devices[0].CurrentUser != "Alice.Smith" {
		t.Fatalf("unexpected lookup result: %+v", resp.Devices)
	}
}
