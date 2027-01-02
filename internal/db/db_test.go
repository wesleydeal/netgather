package db_test

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/wesleydeal/netgather/internal/db"
	"github.com/wesleydeal/netgather/internal/ingest"
)

func TestFileBackedWALMigrateConcurrentAndBackupRestore(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "netgather.db")
	backupPath := filepath.Join(tmp, "backup.db")

	sqldb, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open file db: %v", err)
	}
	defer func() { _ = sqldb.Close() }()

	// Confirm WAL mode is active on file-backed DB.
	var mode string
	if err := sqldb.QueryRowContext(ctx, `PRAGMA journal_mode;`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" {
		t.Fatalf("expected WAL journal mode, got %s", mode)
	}

	// Re-running Migrate must be idempotent.
	if err := db.Migrate(ctx, sqldb); err != nil {
		t.Fatalf("migration replay failed: %v", err)
	}

	svc := ingest.NewService(sqldb)
	now := time.Now().UTC()

	// Concurrent ingests + reads must not trigger SQLITE_BUSY.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := "00000000-0000-0000-0000-00000000000" + string(rune('1'+idx))
			host := "CONC-PC-" + string(rune('1'+idx))
			if _, err := svc.Process(ctx, &ingest.Payload{
				SchemaVersion:  1,
				CollectedAt:    now.Format(time.RFC3339),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: host, SMBIOSUUID: id},
			}, now); err != nil {
				t.Errorf("concurrent ingest %d failed: %v", idx, err)
			}
			var n int
			if err := sqldb.QueryRowContext(ctx, `SELECT COUNT(1) FROM devices`).Scan(&n); err != nil {
				t.Errorf("concurrent read %d failed: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	// Backup using VACUUM INTO and verify restored copy opens cleanly with all 6 devices.
	if err := db.Backup(ctx, sqldb, backupPath); err != nil {
		t.Fatalf("backup failed: %v", err)
	}
	restored, err := db.Open(ctx, backupPath)
	if err != nil {
		t.Fatalf("open restored db: %v", err)
	}
	defer func() { _ = restored.Close() }()

	var restoredCount int
	if err := restored.QueryRowContext(ctx, `SELECT COUNT(1) FROM devices`).Scan(&restoredCount); err != nil {
		t.Fatal(err)
	}
	if restoredCount != 6 {
		t.Fatalf("expected 6 devices in restored backup, got %d", restoredCount)
	}
}
