package intune

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/wesleydeal/netgather/internal/config"
	"github.com/wesleydeal/netgather/internal/db"
)

func TestSyncFiltersDefenderAndMergesCollectorDevice(t *testing.T) {
	ctx := context.Background()
	sqldb, err := db.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer func() { _ = sqldb.Close() }()

	// Seed example username alias rule so canonicalization is tested independently of defaults.
	if _, err := sqldb.ExecContext(ctx, `INSERT INTO user_aliases (kind, pattern, target, note, created_at) VALUES ('strip_suffix', '@example.org', '', 'test domain', datetime('now'))`); err != nil {
		t.Fatalf("seed user alias: %v", err)
	}

	// Seed an existing collector-reported device that matches WS-101 by serial.
	_, err = sqldb.ExecContext(ctx, `
		INSERT INTO devices (id, serial, hostname, platform, agent_name, agent_version, primary_ip, first_seen_at, last_seen_at, disk_total_bytes)
		VALUES ('col-1', 'EX-SERIAL-001', 'WS-101', 'windows', 'win-ps1', '0.3.0', '10.10.1.99', '2026-12-01T00:00:00Z', '2026-12-28T20:00:00Z', 512000000000)`)
	if err != nil {
		t.Fatalf("seed collector device: %v", err)
	}

	encTrue := true
	encFalse := false
	regTrue := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok-123", "expires_in": 3600})
		case "/graph/deviceManagement/managedDevices":
			if r.URL.Query().Get("$filter") != "" {
				t.Errorf("unexpected $filter query %q (Graph ne filter bug)", r.URL.Query().Get("$filter"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []ManagedDevice{
					{
						// Defender-only junk record must be skipped.
						ID:              "defender-1",
						DeviceName:      "M-C02G10WPQ6L4",
						OperatingSystem: "macOS",
						ManagementAgent: "msSense",
					},
					{
						// Matches existing collector device by serial.
						ID:                        "intune-1",
						DeviceName:                "WS-101",
						OperatingSystem:           "Windows",
						OSVersion:                 "10.0.26100.10251",
						ManagementAgent:           "mdm",
						ManagedDeviceOwnerType:    "company",
						ComplianceState:           "compliant",
						IsEncrypted:               &encFalse,
						AzureADRegistered:         &regTrue,
						AzureADDeviceID:           "aad-1138",
						SerialNumber:              "EX-SERIAL-001",
						UserPrincipalName:         "alice.smith@example.org",
						LastSyncDateTime:          "2026-12-28T21:00:00Z",
						DeviceCategoryDisplayName: "Workstation",
					},
					{
						// Brand new Intune-only laptop with placeholder serial Defaultstring.
						ID:                        "intune-2",
						DeviceName:                "LPT-Acct02",
						OperatingSystem:           "Windows",
						OSVersion:                 "10.0.26300.10251",
						ManagementAgent:           "mdm",
						ManagedDeviceOwnerType:    "company",
						ComplianceState:           "noncompliant",
						IsEncrypted:               &encTrue,
						AzureADRegistered:         &regTrue,
						AzureADDeviceID:           "aad-acct02",
						SerialNumber:              "Defaultstring",
						Manufacturer:              "Lenovo",
						Model:                     "ThinkPad T14",
						WiFiMACAddress:            "020000102007",
						UserPrincipalName:         "bob.jones@example.org",
						LastSyncDateTime:          "2026-12-28T22:00:00Z",
						EnrolledDateTime:          "2026-06-01T00:00:00Z",
						TotalStorageSpaceInBytes:  256000000000,
						FreeStorageSpaceInBytes:   128000000000,
						DeviceCategoryDisplayName: "Staff Laptop",
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Config{
		IntuneTenantID:        "tenant",
		IntuneClientID:        "client",
		IntuneClientSecret:    "secret",
		IntunePollIntervalMin: 30,
	}
	poller := NewPoller(cfg, sqldb, slog.New(slog.NewTextHandler(io.Discard, nil)))
	poller.TokenURL = srv.URL + "/token"
	poller.GraphBaseURL = srv.URL + "/graph"

	if err := poller.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}

	st := GetSyncState(ctx, sqldb)
	if st.DevicesSeen != 3 || st.DevicesSynced != 2 || st.DevicesSkipped != 1 {
		t.Fatalf("unexpected sync state: %+v", st)
	}

	// Ensure collector device kept its agent_name, disk, and last_seen_at while gaining Intune metadata.
	var agent, lastSeen, comp string
	var disk int64
	var enc int64
	if err := sqldb.QueryRowContext(ctx, `SELECT agent_name, last_seen_at, disk_total_bytes, intune_compliance_state, intune_encrypted FROM devices WHERE id = 'col-1'`).
		Scan(&agent, &lastSeen, &disk, &comp, &enc); err != nil {
		t.Fatalf("query col-1: %v", err)
	}
	if agent != "win-ps1" || lastSeen != "2026-12-28T20:00:00Z" || disk != 512000000000 || comp != "compliant" || enc != 0 {
		t.Fatalf("unexpected col-1 state: agent=%s lastSeen=%s disk=%d comp=%s enc=%d", agent, lastSeen, disk, comp, enc)
	}

	// Ensure new laptop has cleaned serial (NULL), formatted MAC, canonical profile, and laptop role.
	var serial, mac, role, osName, canon string
	if err := sqldb.QueryRowContext(ctx, `
		SELECT COALESCE(d.serial,''), COALESCE(d.primary_mac,''), d.role_detected, COALESCE(d.os_name,''), COALESCE(p.canonical_user,'')
		FROM devices d
		LEFT JOIN device_profiles p ON p.device_id = d.id
		WHERE d.hostname = 'LPT-Acct02'`).Scan(&serial, &mac, &role, &osName, &canon); err != nil {
		t.Fatalf("query LPT-Acct02: %v", err)
	}
	if serial != "" || mac != "02:00:00:10:20:07" || role != "laptop" || osName != "Microsoft Windows 11" || canon != "bob.jones" {
		t.Fatalf("unexpected LPT-Acct02 state: serial=%q mac=%q role=%q os=%q canon=%q", serial, mac, role, osName, canon)
	}
}
