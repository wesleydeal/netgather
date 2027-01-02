package web

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wesleydeal/netgather/internal/config"
	"github.com/wesleydeal/netgather/internal/db"
	"github.com/wesleydeal/netgather/internal/ingest"
	"github.com/wesleydeal/netgather/internal/network"
)

func newTestServer(t *testing.T, devMode bool) (http.Handler, *ingest.Service) {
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
		DevMode:                devMode,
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
	srv, err := NewServer(cfg, sqldb, svc, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler(), svc
}

func fetchCSRF(t *testing.T, h http.Handler, proxyAuth, email string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/ui/bootstrap", nil)
	if proxyAuth != "" {
		req.Header.Set("X-Proxy-Auth", proxyAuth)
	}
	if email != "" {
		req.Header.Set("X-Auth-Email", email)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/ui/bootstrap status = %d (%s)", rec.Code, rec.Body.String())
	}
	var payload struct {
		CSRFToken string `json:"csrfToken"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil || payload.CSRFToken == "" {
		t.Fatalf("expected csrfToken in bootstrap JSON, got %s", rec.Body.String())
	}
	return payload.CSRFToken
}

func TestAdminAuthAndCSRFLifecycle(t *testing.T) {
	h, _ := newTestServer(t, false)

	// Spoofed email without proxy proof -> 401
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Auth-Email", "it-admin@example.org")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without proxy proof, got %d", rec.Code)
	}

	// Valid proxy proof, unauthorized employee -> 403
	req = httptest.NewRequest(http.MethodGet, "/api/ui/bootstrap", nil)
	req.Header.Set("X-Proxy-Auth", "test-proxy-secret")
	req.Header.Set("X-Auth-Email", "teacher@example.org")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin employee, got %d", rec.Code)
	}

	// Authorized admin gets SPA HTML on / and bootstrap JSON with CSRF token (no cookies).
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Proxy-Auth", "test-proxy-secret")
	req.Header.Set("X-Auth-Email", "it-admin@example.org")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "/static/spa/assets/") {
		t.Fatalf("expected 200 SPA HTML for admin, got %d", rec.Code)
	}
	csrf := fetchCSRF(t, h, "test-proxy-secret", "it-admin@example.org")

	// POST JSON without CSRF header -> 403
	req = httptest.NewRequest(http.MethodPost, "/api/ui/settings/tokens", bytes.NewBufferString(`{"label":"NoCSRF"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Proxy-Auth", "test-proxy-secret")
	req.Header.Set("X-Auth-Email", "it-admin@example.org")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without X-CSRF-Token, got %d", rec.Code)
	}

	// Cross-origin POST with valid CSRF -> 403
	req = httptest.NewRequest(http.MethodPost, "https://netgather.example.org/api/ui/settings/tokens", bytes.NewBufferString(`{"label":"Evil"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.example.com")
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set("X-Proxy-Auth", "test-proxy-secret")
	req.Header.Set("X-Auth-Email", "it-admin@example.org")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", rec.Code)
	}

	// Valid same-origin POST creates token with no-store.
	req = httptest.NewRequest(http.MethodPost, "https://netgather.example.org/api/ui/settings/tokens", bytes.NewBufferString(`{"label":"GPO Fleet"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://netgather.example.org")
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set("X-Proxy-Auth", "test-proxy-secret")
	req.Header.Set("X-Auth-Email", "it-admin@example.org")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Body.String(), "ng_") {
		t.Fatalf("expected 200 no-store with generated token, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestIngestProxyMatrixAndTokenRevocation(t *testing.T) {
	h, svc := newTestServer(t, false)
	tokID, plaintext, _, err := svc.CreateToken(context.Background(), "Test Fleet", "it-admin@example.org")
	if err != nil {
		t.Fatal(err)
	}
	body := `{"schema_version":1,"platform":"windows","device_identity":{"hostname":"LAB-01","smbios_uuid":"4c4c4544-0001-3010-8034-c2c04f323301"}}`

	cases := []struct {
		name     string
		proof    string
		xffs     []string
		remote   string
		token    string
		payload  string
		wantCode int
	}{
		{"missing proof from private peer", "", []string{"10.10.20.41"}, "172.18.0.2:1234", plaintext, body, http.StatusUnauthorized},
		{"invalid proof", "bad", []string{"10.10.20.41"}, "172.18.0.2:1234", plaintext, body, http.StatusUnauthorized},
		{"missing XFF", "test-proxy-secret", nil, "10.10.0.2:1234", plaintext, body, http.StatusForbidden},
		{"duplicate XFF headers", "test-proxy-secret", []string{"10.10.20.41", "10.10.20.42"}, "10.10.0.2:1234", plaintext, body, http.StatusForbidden},
		{"malformed XFF", "test-proxy-secret", []string{"not-an-ip"}, "10.10.0.2:1234", plaintext, body, http.StatusForbidden},
		{"public IP", "test-proxy-secret", []string{"198.51.100.25"}, "10.10.0.2:1234", plaintext, body, http.StatusForbidden},
		{"bad token", "test-proxy-secret", []string{"10.10.20.41"}, "10.10.0.2:1234", "wrong-token", body, http.StatusUnauthorized},
		{"unknown JSON field", "test-proxy-secret", []string{"10.10.20.41"}, "10.10.0.2:1234", plaintext, `{"schema_version":1,"evil":true}`, http.StatusBadRequest},
		{"valid RFC1918", "test-proxy-secret", []string{"10.10.20.41"}, "10.10.0.2:1234", plaintext, body, http.StatusAccepted},
		{"valid IPv4-mapped IPv6 RFC1918", "test-proxy-secret", []string{"::ffff:10.10.20.41"}, "10.10.0.2:1234", plaintext, body, http.StatusAccepted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/ingest", bytes.NewBufferString(tc.payload))
			req.RemoteAddr = tc.remote
			if tc.proof != "" {
				req.Header.Set("X-Proxy-Auth", tc.proof)
			}
			for _, x := range tc.xffs {
				req.Header.Add("X-Forwarded-For", x)
			}
			req.Header.Set("Authorization", "Bearer "+tc.token)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("%s: expected %d, got %d (%s)", tc.name, tc.wantCode, rec.Code, rec.Body.String())
			}
		})
	}

	if err := svc.RevokeToken(context.Background(), tokID, "it-admin@example.org"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ingest", bytes.NewBufferString(body))
	req.Header.Set("X-Proxy-Auth", "test-proxy-secret")
	req.Header.Set("X-Forwarded-For", "10.10.20.41")
	req.Header.Set("Authorization", "Bearer "+plaintext)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked token, got %d", rec.Code)
	}
}

func TestCSVExportFiltersTokensAndFormulaSanitization(t *testing.T) {
	h, svc := newTestServer(t, true)
	now := time.Now().UTC()
	_, _ = svc.Process(context.Background(), &ingest.Payload{
		SchemaVersion:  1,
		CollectedAt:    now.Format(time.RFC3339),
		DeviceIdentity: ingest.DeviceIdentity{Hostname: "ALPHA-PC", SMBIOSUUID: "11111111-1111-1111-1111-111111111111"},
		OS:             ingest.OSInfo{Name: "Microsoft Windows 11 Pro", Version: "24H2", Build: "26100"},
		Users:          ingest.UsersInfo{Profiles: []ingest.Profile{{Username: "  =SUM(1,2)", LastUseAt: now.Format(time.RFC3339), RecentLogonCount: 1}}},
	}, now)
	_, _ = svc.Process(context.Background(), &ingest.Payload{
		SchemaVersion:  1,
		CollectedAt:    now.Format(time.RFC3339),
		DeviceIdentity: ingest.DeviceIdentity{Hostname: "BETA-PC", SMBIOSUUID: "22222222-2222-2222-2222-222222222222"},
		OS:             ingest.OSInfo{Name: "Microsoft Windows 10 Pro", Version: "22H2", Build: "19045"},
	}, now)

	// Confirm CSV returns only ALPHA-PC and neutralizes whitespace-prefixed formula.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/devices.csv?col=all&q=ALPHA", nil))
	csvBody := rec.Body.String()
	if !strings.Contains(csvBody, "ALPHA-PC") || strings.Contains(csvBody, "BETA-PC") {
		t.Fatalf("CSV export did not filter correctly: %s", csvBody)
	}
	if !strings.Contains(csvBody, "'=SUM(1,2)") && !strings.Contains(csvBody, "'  =SUM(1,2)") {
		t.Fatalf("CSV formula guard failed: %s", csvBody)
	}

	// Confirm ?f= token filter works on CSV export.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/devices.csv?col=all&f=os:24H2", nil))
	csvTok := rec.Body.String()
	if !strings.Contains(csvTok, "ALPHA-PC") || strings.Contains(csvTok, "BETA-PC") {
		t.Fatalf("CSV ?f= token filter failed: %s", csvTok)
	}
}

func TestClockDriftRetiredNumericIPAndDevicePatch(t *testing.T) {
	if isClockDrift(sqlNullInt(1), sqlNullFloat(59000)) {
		t.Fatal("59s offset should NOT trigger clock drift alert")
	}
	if !isClockDrift(sqlNullInt(1), sqlNullFloat(61000)) {
		t.Fatal("61s offset MUST trigger clock drift alert")
	}
	if cmpIP("10.10.2.2", "10.10.2.10") >= 0 {
		t.Fatal("expected numeric IP sort: 10.10.2.2 < 10.10.2.10")
	}

	h, svc := newTestServer(t, true)
	now := time.Now().UTC()
	devID, err := svc.Process(context.Background(), &ingest.Payload{
		SchemaVersion:  1,
		CollectedAt:    now.Format(time.RFC3339),
		DeviceIdentity: ingest.DeviceIdentity{Hostname: "RET-PC", SMBIOSUUID: "ffffffff-0000-0000-0000-000000000001"},
		OS:             ingest.OSInfo{Name: "Microsoft Windows 11 Education", Build: "22000"},
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	csrf := fetchCSRF(t, h, "", "")
	patchBody := `{"roleOverride":"lab","room":"Room 101","owner":"IT","notes":"  One\r\n\r\nTwo <test>","retired":true}`
	req := httptest.NewRequest(http.MethodPatch, "/api/ui/devices/"+devID, bytes.NewBufferString(patchBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH device status = %d (%s)", rec.Code, rec.Body.String())
	}
	// Reopen the device so a successful response alone cannot mask a lost edit.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/ui/devices/"+devID, nil))
	var detail struct {
		Device struct {
			Retired     bool
			Room, Notes string
		}
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if d := detail.Device; !d.Retired || d.Room != "Room 101" || d.Notes != "  One\n\nTwo <test>" {
		t.Fatalf("unexpected saved device: %+v", d)
	}

	// Retired device reporting appears under att:retired_reporting and NOT att:eol.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/devices.csv?col=att:eol", nil))
	if strings.Contains(rec.Body.String(), "RET-PC") {
		t.Fatal("retired device should not appear in EOL attention queue")
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/devices.csv?col=att:retired_reporting", nil))
	if !strings.Contains(rec.Body.String(), "RET-PC") {
		t.Fatal("recently active retired device should appear in Retired Reporting")
	}
}

func TestHyperVHostLinkingAndStaticCaching(t *testing.T) {
	h, svc := newTestServer(t, true)
	now := time.Now().UTC()

	hostID, err := svc.Process(context.Background(), &ingest.Payload{
		SchemaVersion:  1,
		CollectedAt:    now.Format(time.RFC3339),
		DeviceIdentity: ingest.DeviceIdentity{Hostname: "HV01", FQDN: "HV01.example.local", Domain: "example.local", SMBIOSUUID: "10000000-0000-0000-0000-000000000001", ProductType: 3},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	vmID, err := svc.Process(context.Background(), &ingest.Payload{
		SchemaVersion:  1,
		CollectedAt:    now.Format(time.RFC3339),
		DeviceIdentity: ingest.DeviceIdentity{Hostname: "APP-VM01", FQDN: "APP-VM01.example.local", Domain: "example.local", SMBIOSUUID: "20000000-0000-0000-0000-000000000002", ProductType: 3, IsVirtual: true, HypervisorHost: "hv01.example.local", VMName: "App VM 01"},
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/ui/devices/"+vmID, nil))
	if !strings.Contains(rec.Body.String(), hostID) || !strings.Contains(rec.Body.String(), "App VM 01") {
		t.Fatal("guest VM API detail did not link to Hyper-V host")
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/ui/devices/"+hostID, nil))
	if !strings.Contains(rec.Body.String(), vmID) || !strings.Contains(rec.Body.String(), `"hostedVms":[{`) {
		t.Fatal("Hyper-V host API detail did not list hosted VM")
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/fonts/figtree-latin-wght-normal.woff2", nil))
	if !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("expected immutable Cache-Control on static assets, got %q", rec.Header().Get("Cache-Control"))
	}
}

func TestUserLookupAPIAndAliases(t *testing.T) {
	h, svc := newTestServer(t, true)
	now := time.Now().UTC()

	for _, dev := range []struct {
		host, uuid string
		users      []string
	}{
		{"DSK-01", "30000000-0000-0000-0000-000000000001", []string{`EXAMPLE\Beta.User`, `EXAMPLE\al.user`}},
		{"DSK-02", "30000000-0000-0000-0000-000000000002", []string{`EXAMPLE\al.user`}},
	} {
		profiles := make([]ingest.Profile, 0, len(dev.users))
		for _, u := range dev.users {
			profiles = append(profiles, ingest.Profile{Username: u, LastUseAt: now.Format(time.RFC3339), RecentLogonCount: 2})
		}
		if _, err := svc.Process(context.Background(), &ingest.Payload{
			SchemaVersion:  1,
			CollectedAt:    now.Format(time.RFC3339),
			DeviceIdentity: ingest.DeviceIdentity{Hostname: dev.host, Domain: "example.local", SMBIOSUUID: dev.uuid, ProductType: 1},
			Users:          ingest.UsersInfo{Profiles: profiles},
		}, now); err != nil {
			t.Fatal(err)
		}
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/ui/users", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/ui/users status = %d", rec.Code)
	}
	body := rec.Body.String()
	alIdx := strings.Index(body, `"short":"al.user"`)
	betaIdx := strings.Index(body, `"short":"beta.user"`)
	if alIdx < 0 || betaIdx < 0 || alIdx > betaIdx {
		t.Fatalf("expected case-insensitive account sort (al.user before beta.user): %s", body)
	}
	if !strings.Contains(body, `"deviceCount":2`) {
		t.Fatal("expected deviceCount:2 for al.user")
	}

	rules := []ingest.UserAliasRule{
		{Kind: "strip_prefix", Pattern: `CORP\`},
		{Kind: "strip_suffix", Pattern: "@corp.example.org"},
		{Kind: "strip_suffix", Pattern: "@sso.example.org"},
	}
	for _, raw := range []string{`CORP\jdoe`, "jdoe@corp.example.org", "jdoe@sso.example.org"} {
		if got := ingest.CanonicalizeUser(raw, rules); got != "jdoe" {
			t.Fatalf("CanonicalizeUser(%q) = %q, want jdoe", raw, got)
		}
	}
}

func TestNetworkAPIsAndProxmoxLinking(t *testing.T) {
	h, svc := newTestServer(t, true)
	now := time.Now().UTC()

	csrf := fetchCSRF(t, h, "", "")
	req := httptest.NewRequest(http.MethodPost, "/api/ui/settings/network", bytes.NewBufferString(`{"name":"SW-HS-MDF","host":"10.4.50.10","kind":"switch","profile":"default","building":"1000","modelHint":"J9729A"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/ui/settings/network status = %d (%s)", rec.Code, rec.Body.String())
	}

	for _, route := range []string{"/api/ui/network", "/api/ui/network/topology", "/api/ui/network/topology?aps=1", "/api/ui/network/endpoints", "/api/ui/software", "/api/ui/quarantine", "/api/ui/settings"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, route, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d", route, rec.Code)
		}
	}

	// Proxmox guest auto-linking
	pveID, err := svc.Process(context.Background(), &ingest.Payload{
		SchemaVersion:  1,
		Platform:       "linux",
		CollectedAt:    now.Format(time.RFC3339),
		DeviceIdentity: ingest.DeviceIdentity{Hostname: "pve01", FQDN: "pve01.example.local", SMBIOSUUID: "50000000-0000-0000-0000-000000000001", ProductType: 3},
		OS:             ingest.OSInfo{Name: "Debian GNU/Linux 13 (trixie)", Version: "13", Build: "6.12.0"},
		HostedVMs:      []ingest.HostedVM{{SMBIOSUUID: "50000000-0000-0000-0000-000000000002", VMName: "app-vm", GuestKind: "qemu"}},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	guestID, err := svc.Process(context.Background(), &ingest.Payload{
		SchemaVersion:  1,
		Platform:       "linux",
		CollectedAt:    now.Format(time.RFC3339),
		DeviceIdentity: ingest.DeviceIdentity{Hostname: "app01", SMBIOSUUID: "50000000-0000-0000-0000-000000000002", ProductType: 3, IsVirtual: true},
		OS:             ingest.OSInfo{Name: "Ubuntu 24.04 LTS", Version: "24.04", Build: "6.8.0"},
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/ui/devices/"+guestID, nil))
	if !strings.Contains(rec.Body.String(), pveID) || !strings.Contains(rec.Body.String(), `"hypervisorKind":"proxmox"`) {
		t.Fatalf("expected Linux guest to link to Proxmox host: %s", rec.Body.String())
	}
}

func sqlNullInt(v int64) sql.NullInt64       { return sql.NullInt64{Int64: v, Valid: true} }
func sqlNullFloat(v float64) sql.NullFloat64 { return sql.NullFloat64{Float64: v, Valid: true} }

func TestInventoryFacets(t *testing.T) {
	devices := []DeviceSummary{
		{ID: "a", Role: "server", Building: "North & West", Status: "active", DiskTotal: 100, DiskFree: 10, OSName: "Microsoft Windows Server", OSVersion: "2022"},
	}
	for _, field := range []string{"status", "role", "building", "disk", "os"} {
		d := devices[0]
		d.ID = field
		switch field {
		case "status":
			d.Status = "stale"
		case "role":
			d.Role = "desktop"
		case "building":
			d.Building = "South"
		case "disk":
			d.DiskFree = 20
		case "os":
			d.OSVersion = "2019"
		}
		devices = append(devices, d)
	}
	req := httptest.NewRequest("GET", "/devices?col=os:Windows+Server+2022&building=North+%26+West&status=active&issue=disk&role=server", nil)
	rows := new(Server).filterDevices(req, devices)
	if len(rows) != 1 || rows[0].ID != "a" {
		t.Fatalf("unexpected matches: %v", rows)
	}
}

func BenchmarkUIBootstrap(b *testing.B) {
	for _, n := range []int{1000, 5000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			ctx := context.Background()
			database, err := db.Open(ctx, ":memory:")
			if err != nil {
				b.Fatal(err)
			}
			defer database.Close()
			_, err = database.Exec(`WITH RECURSIVE seq(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i<?)
 INSERT INTO devices(id,hostname,platform,first_seen_at,last_seen_at)
 SELECT 'id-'||i,'PC-'||i,'windows',datetime('now'),datetime('now') FROM seq`, n)
			if err != nil {
				b.Fatal(err)
			}
			s := Server{db: database, netStore: network.NewStore(database)}
			req := httptest.NewRequest("GET", "/api/ui/bootstrap", nil)
			var size int
			for b.Loop() {
				rec := httptest.NewRecorder()
				s.handleUIBootstrap(rec, req)
				if rec.Code != 200 {
					b.Fatal(rec.Body.String())
				}
				size = rec.Body.Len()
			}
			b.ReportMetric(float64(size), "bytes/response")
		})
	}
}
