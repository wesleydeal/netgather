package ingest

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wesleydeal/netgather/internal/db"
)

func TestIngestDedupRenameAndPrimaryUser(t *testing.T) {
	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer func() { _ = sqldb.Close() }()

	svc := NewService(sqldb)
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	p1 := &Payload{
		SchemaVersion:  1,
		Platform:       "windows",
		CollectedAt:    now.Format(time.RFC3339),
		DeviceIdentity: DeviceIdentity{Hostname: "OLD-NAME", Domain: "example.local", SMBIOSUUID: "4C4C4544-0001-3010-8034-C2C04F323301", Serial: "EX-01", ProductType: 1},
		Network:        []NIC{{Name: "Intel Ethernet I217-LM", MAC: "02-00-00-10-20-41", LinkUp: true, IPv4: []string{"10.10.20.41/24"}}},
		Software: []Software{
			{Name: "Google Chrome", Version: "131.0.1", Publisher: "Google LLC", Scope: "machine"},
			{Name: "VS Code", Version: "1.96.2", Publisher: "Microsoft", Scope: "user", InstallUser: `EXAMPLE\mchen`},
			{Name: "Microsoft Visual C++ 2022 X64 Runtime", Version: "14.42", Publisher: "Microsoft", Scope: "machine"},
		},
		Users: UsersInfo{
			Profiles: []Profile{
				{Username: "LocalAdmin", LastUseAt: now.Format(time.RFC3339), RecentLogonCount: 99},
				{Username: `EXAMPLE\mchen`, LastUseAt: now.Add(-2 * time.Hour).Format(time.RFC3339), RecentLogonCount: 12},
			},
		},
	}

	id1, err := svc.Process(ctx, p1, now)
	if err != nil {
		t.Fatalf("process p1: %v", err)
	}

	// Second report renames host and updates Chrome — same SMBIOS UUID must reuse device ID.
	p2 := *p1
	p2.CollectedAt = now.Add(time.Hour).Format(time.RFC3339)
	p2.DeviceIdentity.Hostname = "NEW-NAME"
	p2.Software = []Software{
		{Name: "Google Chrome", Version: "131.0.2", Publisher: "Google LLC", Scope: "machine"},
		{Name: "VS Code", Version: "1.96.2", Publisher: "Microsoft", Scope: "user", InstallUser: `EXAMPLE\mchen`},
	}
	id2, err := svc.Process(ctx, &p2, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("process p2: %v", err)
	}
	if id1 != id2 {
		t.Fatalf("expected same device id after rename, got %s vs %s", id1, id2)
	}

	var hostname, mac, primUser string
	var count int
	if err := sqldb.QueryRowContext(ctx, `SELECT COUNT(1) FROM devices`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("expected 1 device, got %d", count)
	}
	if err := sqldb.QueryRowContext(ctx, `SELECT hostname, primary_mac, primary_user_computed FROM devices WHERE id = ?`, id1).Scan(&hostname, &mac, &primUser); err != nil {
		t.Fatal(err)
	}
	if hostname != "NEW-NAME" {
		t.Fatalf("expected NEW-NAME, got %s", hostname)
	}
	if mac != "02:00:00:10:20:41" {
		t.Fatalf("expected normalized mac, got %s", mac)
	}
	if primUser != `EXAMPLE\mchen` {
		t.Fatalf("expected primary user EXAMPLE\\mchen, got %s", primUser)
	}
}

func TestIdentityConflictsQuarantined(t *testing.T) {
	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqldb.Close() }()

	svc := NewService(sqldb)
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	_, err = svc.Process(ctx, &Payload{
		SchemaVersion:  1,
		CollectedAt:    now.Format(time.RFC3339),
		DeviceIdentity: DeviceIdentity{Hostname: "PC-A", Domain: "example.local", SMBIOSUUID: "aaaaaaaa-0000-0000-0000-000000000001", Serial: "SER-A"},
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	// Same UUID, conflicting serial -> quarantined
	_, err = svc.Process(ctx, &Payload{
		SchemaVersion:  1,
		CollectedAt:    now.Add(time.Minute).Format(time.RFC3339),
		DeviceIdentity: DeviceIdentity{Hostname: "PC-B", Domain: "example.local", SMBIOSUUID: "aaaaaaaa-0000-0000-0000-000000000001", Serial: "SER-B"},
	}, now.Add(time.Minute))
	var cErr IdentityConflictError
	if !errors.As(err, &cErr) {
		t.Fatalf("expected IdentityConflictError, got %v", err)
	}

	// Hostname reuse with conflicting UUID -> quarantined
	_, err = svc.Process(ctx, &Payload{
		SchemaVersion:  1,
		CollectedAt:    now.Add(2 * time.Minute).Format(time.RFC3339),
		DeviceIdentity: DeviceIdentity{Hostname: "PC-A", Domain: "example.local", SMBIOSUUID: "bbbbbbbb-0000-0000-0000-000000000002", Serial: "SER-X"},
	}, now.Add(2*time.Minute))
	if !errors.As(err, &cErr) {
		t.Fatalf("expected IdentityConflictError on hostname reuse, got %v", err)
	}

	var qCount int
	if err := sqldb.QueryRowContext(ctx, `SELECT COUNT(1) FROM ingest_quarantine`).Scan(&qCount); err != nil {
		t.Fatal(err)
	}
	if qCount != 2 {
		t.Fatalf("expected 2 quarantined reports, got %d", qCount)
	}
}

func TestIncompleteAndOutOfOrderAndSnapshotDedup(t *testing.T) {
	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqldb.Close() }()

	svc := NewService(sqldb)
	t1 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	off1 := 10.0
	off2 := 25.0

	// Initial full report
	id, err := svc.Process(ctx, &Payload{
		SchemaVersion:  1,
		CollectedAt:    t1.Format(time.RFC3339),
		DeviceIdentity: DeviceIdentity{Hostname: "DEDUP-PC", Domain: "example.local", SMBIOSUUID: "cccccccc-0000-0000-0000-000000000001"},
		Hardware:       Hardware{Volumes: []Volume{{MountPoint: "C:", SizeBytes: 200 << 30, FreeBytes: 100 << 30}}},
		Network:        []NIC{{Name: "Ethernet", MAC: "02:00:00:00:00:01", LinkUp: true, IPv4: []string{"10.10.20.5/24"}}},
		Software: []Software{
			{Name: "AppA", Version: "1.0", Scope: "machine"},
			{Name: "AppB", Version: "2.0", Scope: "machine"},
		},
		Time: TimeInfo{OffsetMS: &off1},
	}, t1)
	if err != nil {
		t.Fatal(err)
	}

	// Second report changes ONLY collected_at, free_bytes, clock offset, and software slice ordering -> NO new snapshot!
	t2 := t1.Add(time.Hour)
	_, err = svc.Process(ctx, &Payload{
		SchemaVersion:  1,
		CollectedAt:    t2.Format(time.RFC3339),
		DeviceIdentity: DeviceIdentity{Hostname: "DEDUP-PC", Domain: "example.local", SMBIOSUUID: "cccccccc-0000-0000-0000-000000000001"},
		Hardware:       Hardware{Volumes: []Volume{{MountPoint: "C:", SizeBytes: 200 << 30, FreeBytes: 98 << 30}}},
		Network:        []NIC{{Name: "Ethernet", MAC: "02:00:00:00:00:01", LinkUp: true, IPv4: []string{"10.10.20.5/24"}}},
		Software: []Software{
			{Name: "AppB", Version: "2.0", Scope: "machine"},
			{Name: "AppA", Version: "1.0", Scope: "machine"},
		},
		Time: TimeInfo{OffsetMS: &off2},
	}, t2)
	if err != nil {
		t.Fatal(err)
	}

	var snaps int
	if err := sqldb.QueryRowContext(ctx, `SELECT COUNT(1) FROM device_snapshots WHERE device_id = ?`, id).Scan(&snaps); err != nil {
		t.Fatal(err)
	}
	if snaps != 1 {
		t.Fatalf("expected 1 deduplicated snapshot, got %d", snaps)
	}

	// Incomplete report (Software == nil, Network == nil) must NOT wipe existing rows!
	t3 := t2.Add(time.Hour)
	_, err = svc.Process(ctx, &Payload{
		SchemaVersion:  1,
		CollectedAt:    t3.Format(time.RFC3339),
		DeviceIdentity: DeviceIdentity{Hostname: "DEDUP-PC", Domain: "example.local", SMBIOSUUID: "cccccccc-0000-0000-0000-000000000001"},
	}, t3)
	if err != nil {
		t.Fatal(err)
	}
	var swCount, nicCount int
	_ = sqldb.QueryRowContext(ctx, `SELECT COUNT(1) FROM device_software WHERE device_id = ?`, id).Scan(&swCount)
	_ = sqldb.QueryRowContext(ctx, `SELECT COUNT(1) FROM device_nics WHERE device_id = ?`, id).Scan(&nicCount)
	if swCount != 2 || nicCount != 1 {
		t.Fatalf("expected omitted sections preserved (sw=2 nic=1), got sw=%d nic=%d", swCount, nicCount)
	}

	// Out-of-order delayed report (collected_at older than t3) must NOT overwrite hostname.
	_, err = svc.Process(ctx, &Payload{
		SchemaVersion:  1,
		CollectedAt:    t1.Format(time.RFC3339),
		DeviceIdentity: DeviceIdentity{Hostname: "STALE-NAME", Domain: "example.local", SMBIOSUUID: "cccccccc-0000-0000-0000-000000000001"},
		Software:       []Software{},
	}, t3.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	var host string
	_ = sqldb.QueryRowContext(ctx, `SELECT hostname FROM devices WHERE id = ?`, id).Scan(&host)
	if host != "DEDUP-PC" {
		t.Fatalf("out-of-order report overwrote hostname to %s", host)
	}
}

func TestBootstrapTokenAndIgnoreWildcards(t *testing.T) {
	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqldb.Close() }()

	svc := NewService(sqldb)
	if err := svc.EnsureBootstrapToken(ctx, "short"); err == nil {
		t.Fatal("expected error for short bootstrap token")
	}
	if err := svc.EnsureBootstrapToken(ctx, "0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatalf("valid bootstrap token failed: %v", err)
	}
	var prefix string
	_ = sqldb.QueryRowContext(ctx, `SELECT token_prefix FROM ingest_tokens LIMIT 1`).Scan(&prefix)
	if !strings.HasPrefix(prefix, "sha256:") || strings.Contains(prefix, "0123456789") {
		t.Fatalf("expected nonsecret sha256 fingerprint prefix, got %q", prefix)
	}

	// Windows domain backslash must NOT be treated as escape char.
	if !IsIgnoredUser(`EXAMPLE\kiosk_01`, []string{`example\kiosk*`}) {
		t.Fatal("expected backslash wildcard pattern to match Windows username")
	}
}

func TestPrimaryIPAndMACSameAdapter(t *testing.T) {
	ip, mac := PrimaryIPAndMAC([]NIC{
		{Name: "NIC-A", MAC: "02:00:00:00:00:aa", LinkUp: false, IPv4: nil},
		{Name: "NIC-B", MAC: "02:00:00:00:00:bb", LinkUp: false, IPv4: []string{"10.10.20.99/24"}},
	})
	if ip != "10.10.20.99" || mac != "02:00:00:00:00:bb" {
		t.Fatalf("expected IP and MAC from NIC-B, got ip=%s mac=%s", ip, mac)
	}

	// Proxmox host: physical NIC has no IP, vmbr0 holds mgmt IP, docker0 should be ignored.
	ip, mac = PrimaryIPAndMAC([]NIC{
		{Name: "eno1", MAC: "aa:bb:cc:00:00:01", LinkUp: true},
		{Name: "docker0", MAC: "02:42:ac:11:00:01", IsVirtual: true, AdapterType: "virtual", LinkUp: true, IPv4: []string{"172.17.0.1/16"}},
		{Name: "vmbr0", MAC: "aa:bb:cc:00:00:02", IsVirtual: true, AdapterType: "virtual", LinkUp: true, IPv4: []string{"10.4.100.20/16"}},
	})
	if ip != "10.4.100.20" || mac != "aa:bb:cc:00:00:01" {
		t.Fatalf("expected vmbr0 IP with physical eno1 MAC, got ip=%s mac=%s", ip, mac)
	}

	// Hyper-V host: Hyper-V Virtual Ethernet Adapter holds mgmt IP while disconnected physical NICs have APIPA 169.254.x.x.
	ip, mac = PrimaryIPAndMAC([]NIC{
		{Name: "Intel I350", MAC: "a0:36:bc:ce:77:5e", LinkUp: false, IPv4: []string{"169.254.21.44/16"}},
		{Name: "Broadcom 10Gb", MAC: "14:23:f3:f4:70:10", LinkUp: true},
		{Name: "Hyper-V Virtual Ethernet Adapter", MAC: "14:23:f3:f4:70:10", IsVirtual: true, AdapterType: "virtual", LinkUp: true, Gateway: "10.4.100.1", IPv4: []string{"10.4.100.71/16"}},
	})
	if ip != "10.4.100.71" || mac != "14:23:f3:f4:70:10" {
		t.Fatalf("expected Hyper-V Virtual Ethernet IP with active physical MAC, got ip=%s mac=%s", ip, mac)
	}
}

func TestRetentionPrunerAcrossNewYear(t *testing.T) {
	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqldb.Close() }()

	svc := NewService(sqldb)
	// Anchor date well after 2026/2027 New Year so 2026-12-30 and 2027-01-02 are in the weekly bucket (30d..730d).
	now := time.Date(2027, 4, 15, 12, 0, 0, 0, time.UTC)
	devID, err := svc.Process(ctx, &Payload{
		SchemaVersion:  1,
		Platform:       "windows",
		CollectedAt:    now.Format(time.RFC3339),
		DeviceIdentity: DeviceIdentity{Hostname: "PRUNE-PC", SMBIOSUUID: "11111111-2222-3333-4444-555555555555"},
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	_, _ = sqldb.ExecContext(ctx, `DELETE FROM device_heartbeats`)
	insertHB := func(t time.Time) {
		if _, err := sqldb.ExecContext(ctx, `INSERT INTO device_heartbeats (device_id, captured_at, free_disk_bytes) VALUES (?, ?, 1)`, devID, t.Format(time.RFC3339)); err != nil {
			panic(err)
		}
	}

	// Recent (< 7d): keep both
	insertHB(now.Add(-2 * time.Hour))
	insertHB(now.Add(-4 * time.Hour))
	// 15 days ago (same day): keep 1
	insertHB(now.AddDate(0, 0, -15).Add(-1 * time.Hour))
	insertHB(now.AddDate(0, 0, -15).Add(-3 * time.Hour))
	// Same ISO week spanning New Year (Wed 2026-12-30 & Sat 2027-01-02): keep 1!
	insertHB(time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC))
	insertHB(time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC))
	// 800 days ago (> 2y): delete
	insertHB(now.AddDate(0, 0, -800))

	deleted, err := Prune(ctx, sqldb, RetentionPolicy{AllDays: 7, DailyDays: 30, WeeklyDays: 730}, now)
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 3 {
		t.Fatalf("expected 3 deleted rows (including ISO week across New Year), got %d", deleted)
	}
	var remaining int
	if err := sqldb.QueryRowContext(ctx, `SELECT COUNT(1) FROM device_heartbeats`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 4 {
		t.Fatalf("expected 4 remaining rows, got %d", remaining)
	}
}

func TestScopedUserOnlyAppXAndProfilePruning(t *testing.T) {
	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqldb.Close() }()

	svc := NewService(sqldb)
	t1 := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)

	// Full report: machine Chrome + Alice (registry + appx) + Bob (registry)
	id, err := svc.Process(ctx, &Payload{
		SchemaVersion:  1,
		CollectedAt:    t1.Format(time.RFC3339),
		DeviceIdentity: DeviceIdentity{Hostname: "SCOPED-PC", Domain: "example.local", SMBIOSUUID: "dddddddd-0000-0000-0000-000000000001"},
		SoftwareScopeInfo: &SoftwareScopeInfo{
			Machine: true,
			Users:   []string{`EXAMPLE\alice`, `EXAMPLE\bob`},
			AppX:    true,
		},
		Software: []Software{
			{Name: "Google Chrome", Version: "131.0", Scope: "machine", Source: "registry"},
			{Name: "VS Code", Version: "1.96", Scope: "user", InstallUser: `EXAMPLE\alice`, Source: "registry_hive"},
			{Name: "AliceStoreApp", Version: "2.0", Scope: "user", InstallUser: `EXAMPLE\alice`, Source: "appx"},
			{Name: "BobZoom", Version: "6.0", Scope: "user", InstallUser: `EXAMPLE\bob`, Source: "registry_hive"},
		},
		Users: UsersInfo{Profiles: []Profile{
			{Username: `EXAMPLE\alice`, LastUseAt: t1.Format(time.RFC3339), RecentLogonCount: 5},
			{Username: `EXAMPLE\bob`, LastUseAt: t1.Format(time.RFC3339), RecentLogonCount: 2},
		}},
	}, t1)
	if err != nil {
		t.Fatal(err)
	}

	// User-only login report for Alice with AppX failed (appx: false):
	// Must keep Chrome, keep BobZoom, keep AliceStoreApp (appx!), and replace only Alice's registry app.
	t2 := t1.Add(time.Hour)
	_, err = svc.Process(ctx, &Payload{
		SchemaVersion:  1,
		CollectedAt:    t2.Format(time.RFC3339),
		DeviceIdentity: DeviceIdentity{Hostname: "SCOPED-PC", Domain: "example.local", SMBIOSUUID: "dddddddd-0000-0000-0000-000000000001"},
		SoftwareScopeInfo: &SoftwareScopeInfo{
			Machine: false,
			Users:   []string{`EXAMPLE\alice`},
			AppX:    false,
		},
		Software: []Software{
			{Name: "VS Code", Version: "1.97", Scope: "user", InstallUser: `EXAMPLE\alice`, Source: "registry_hive"},
		},
		Users: UsersInfo{CurrentUser: `EXAMPLE\alice`},
	}, t2)
	if err != nil {
		t.Fatal(err)
	}

	var names []string
	rows, err := sqldb.QueryContext(ctx, `SELECT c.name || ':' || c.version FROM device_software ds JOIN software_catalog c ON c.id = ds.software_id WHERE ds.device_id = ? ORDER BY c.name`, id)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		names = append(names, s)
	}
	_ = rows.Close()
	got := strings.Join(names, ",")
	want := "AliceStoreApp:2.0,BobZoom:6.0,Google Chrome:131.0,VS Code:1.97"
	if got != want {
		t.Fatalf("scoped update mismatch:\ngot:  %s\nwant: %s", got, want)
	}

	// Confirm last_reported_at stayed at t1 (not bumped by user-only report).
	var lastRep, lastUserRep string
	_ = sqldb.QueryRowContext(ctx, `SELECT last_reported_at, last_user_reported_at FROM devices WHERE id = ?`, id).Scan(&lastRep, &lastUserRep)
	if lastRep != t1.Format(time.RFC3339) || lastUserRep != t2.Format(time.RFC3339) {
		t.Fatalf("unexpected timestamps: last_reported_at=%s last_user_reported_at=%s", lastRep, lastUserRep)
	}

	// Full profile scan without Bob prunes BobZoom.
	t3 := t2.Add(time.Hour)
	_, err = svc.Process(ctx, &Payload{
		SchemaVersion:  1,
		CollectedAt:    t3.Format(time.RFC3339),
		DeviceIdentity: DeviceIdentity{Hostname: "SCOPED-PC", Domain: "example.local", SMBIOSUUID: "dddddddd-0000-0000-0000-000000000001"},
		Users: UsersInfo{Profiles: []Profile{
			{Username: `EXAMPLE\alice`, LastUseAt: t3.Format(time.RFC3339), RecentLogonCount: 6},
		}},
	}, t3)
	if err != nil {
		t.Fatal(err)
	}
	var bobCnt int
	_ = sqldb.QueryRowContext(ctx, `SELECT COUNT(1) FROM device_software WHERE device_id = ? AND install_user = 'EXAMPLE\bob'`, id).Scan(&bobCnt)
	if bobCnt != 0 {
		t.Fatalf("expected removed profile Bob software pruned, got %d rows", bobCnt)
	}
}

func TestExtendedPruningAndQuarantineResolution(t *testing.T) {
	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqldb.Close() }()

	svc := NewService(sqldb)
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	// Orphan software catalog row
	_, _ = sqldb.ExecContext(ctx, `INSERT INTO software_catalog (name, version, publisher, arch, is_component) VALUES ('OrphanApp', '1.0', '', '', 0)`)
	// Old audit / change / quarantine rows
	old := now.AddDate(-3, 0, 0).Format(time.RFC3339)
	_, _ = sqldb.ExecContext(ctx, `INSERT INTO audit_log (created_at, actor, action) VALUES (?, 'a', 'b')`, old)
	_, _ = sqldb.ExecContext(ctx, `INSERT INTO ingest_quarantine (received_at, hostname, reason, payload_gzip) VALUES (?, 'OLD-Q', 'test', X'00')`, old)

	deleted, err := Prune(ctx, sqldb, RetentionPolicy{AllDays: 7, DailyDays: 30, WeeklyDays: 730}, now)
	if err != nil {
		t.Fatal(err)
	}
	if deleted < 3 {
		t.Fatalf("expected at least 3 pruned secondary/orphan rows, got %d", deleted)
	}

	// Quarantine accept-as-new flow
	_, _ = svc.Process(ctx, &Payload{
		SchemaVersion:  1,
		CollectedAt:    now.Format(time.RFC3339),
		DeviceIdentity: DeviceIdentity{Hostname: "Q-A", SMBIOSUUID: "eeeeeeee-0000-0000-0000-000000000001", Serial: "S1"},
	}, now)
	_, err = svc.Process(ctx, &Payload{
		SchemaVersion:  1,
		CollectedAt:    now.Add(time.Minute).Format(time.RFC3339),
		DeviceIdentity: DeviceIdentity{Hostname: "Q-B", SMBIOSUUID: "eeeeeeee-0000-0000-0000-000000000001", Serial: "S2"},
	}, now.Add(time.Minute))
	var cErr IdentityConflictError
	if !errors.As(err, &cErr) {
		t.Fatalf("expected conflict error, got %v", err)
	}
	var qID int64
	_ = sqldb.QueryRowContext(ctx, `SELECT id FROM ingest_quarantine WHERE resolved_at IS NULL LIMIT 1`).Scan(&qID)
	newDevID, err := svc.AcceptQuarantineAsNew(ctx, qID, "admin@example.org")
	if err != nil || newDevID == "" {
		t.Fatalf("AcceptQuarantineAsNew failed: %v", err)
	}
	var resolved string
	_ = sqldb.QueryRowContext(ctx, `SELECT resolution FROM ingest_quarantine WHERE id = ?`, qID).Scan(&resolved)
	if !strings.HasPrefix(resolved, "accepted_new:") {
		t.Fatalf("expected resolved status accepted_new, got %q", resolved)
	}
}

func TestSanitizeBulkProfileTimes(t *testing.T) {
	profs := []Profile{
		{Username: `CORP\alice.smith`, LastUseAt: "2026-12-29T00:23:16Z", LastProfileWriteAt: "2026-10-20T15:39:25Z", RecentLogonCount: 0},
		{Username: `DSK-1117\LocalAdmin`, LastUseAt: "2026-12-14T19:38:54Z", LastProfileWriteAt: "2023-09-14T16:14:15Z", RecentLogonCount: 0},
		{Username: `CORP\bob.jones`, LastUseAt: "2026-12-14T19:38:54Z", LastProfileWriteAt: "2021-09-24T17:23:38Z", RecentLogonCount: 0},
		{Username: `CORP\carol`, LastUseAt: "2026-12-14T19:38:52Z", LastProfileWriteAt: "2020-11-09T23:14:19Z", RecentLogonCount: 0},
	}
	SanitizeBulkProfileTimes(profs)
	if profs[0].LastUseAt != "2026-12-29T00:23:16Z" {
		t.Fatalf("lone active profile was altered: %+v", profs[0])
	}
	if profs[1].LastUseAt != "2023-09-14T16:14:15Z" || profs[2].LastUseAt != "2021-09-24T17:23:38Z" || profs[3].LastUseAt != "2020-11-09T23:14:19Z" {
		t.Fatalf("bulk-touched cluster did not fall back to LastProfileWriteAt: %+v", profs[1:])
	}
}
