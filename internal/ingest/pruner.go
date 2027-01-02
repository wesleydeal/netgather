package ingest

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

type RetentionPolicy struct {
	AllDays        int
	DailyDays      int
	WeeklyDays     int
	AuditDays      int
	ChangesDays    int
	QuarantineDays int
}

// Prune enforces tiered retention on heartbeats/snapshots and bounds secondary tables
// (audit_log, device_changes, ingest_quarantine, and orphaned software_catalog rows).
func Prune(ctx context.Context, db *sql.DB, policy RetentionPolicy, now time.Time) (int64, error) {
	if policy.AuditDays <= 0 {
		policy.AuditDays = 180
	}
	if policy.ChangesDays <= 0 {
		policy.ChangesDays = 730
	}
	if policy.QuarantineDays <= 0 {
		policy.QuarantineDays = 90
	}

	cutoffAll := now.UTC().AddDate(0, 0, -policy.AllDays).Format(time.RFC3339)
	cutoffDaily := now.UTC().AddDate(0, 0, -policy.DailyDays).Format(time.RFC3339)
	cutoffWeekly := now.UTC().AddDate(0, 0, -policy.WeeklyDays).Format(time.RFC3339)

	var totalDeleted int64
	for _, table := range []string{"device_heartbeats", "device_snapshots"} {
		// 1. Hard delete rows older than WeeklyDays
		res, err := db.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE captured_at < ?`, table), cutoffWeekly)
		if err != nil {
			return totalDeleted, err
		}
		n, _ := res.RowsAffected()
		totalDeleted += n

		// 2. Keep latest row per device per day inside [DailyDays, AllDays)
		res, err = db.ExecContext(ctx, fmt.Sprintf(`
			DELETE FROM %s
			WHERE id IN (
				SELECT id FROM (
					SELECT id,
						ROW_NUMBER() OVER (
							PARTITION BY device_id, substr(captured_at, 1, 10)
							ORDER BY captured_at DESC, id DESC
						) AS rn
					FROM %s
					WHERE captured_at < ? AND captured_at >= ?
				)
				WHERE rn > 1
			)`, table, table), cutoffAll, cutoffDaily)
		if err != nil {
			return totalDeleted, err
		}
		n, _ = res.RowsAffected()
		totalDeleted += n

		// 3. Keep latest row per device per ISO Monday-date bucket inside [WeeklyDays, DailyDays)
		res, err = db.ExecContext(ctx, fmt.Sprintf(`
			DELETE FROM %s
			WHERE id IN (
				SELECT id FROM (
					SELECT id,
						ROW_NUMBER() OVER (
							PARTITION BY device_id, date(substr(captured_at, 1, 10), 'weekday 0', '-6 days')
							ORDER BY captured_at DESC, id DESC
						) AS rn
					FROM %s
					WHERE captured_at < ? AND captured_at >= ?
				)
				WHERE rn > 1
			)`, table, table), cutoffDaily, cutoffWeekly)
		if err != nil {
			return totalDeleted, err
		}
		n, _ = res.RowsAffected()
		totalDeleted += n
	}

	// 4. Trim secondary tables to keep SQLite lean.
	secondary := []struct {
		query  string
		cutoff string
	}{
		{`DELETE FROM audit_log WHERE created_at < ?`, now.UTC().AddDate(0, 0, -policy.AuditDays).Format(time.RFC3339)},
		{`DELETE FROM device_changes WHERE detected_at < ?`, now.UTC().AddDate(0, 0, -policy.ChangesDays).Format(time.RFC3339)},
		{`DELETE FROM ingest_quarantine WHERE received_at < ?`, now.UTC().AddDate(0, 0, -policy.QuarantineDays).Format(time.RFC3339)},
	}
	for _, s := range secondary {
		res, err := db.ExecContext(ctx, s.query, s.cutoff)
		if err != nil {
			return totalDeleted, err
		}
		n, _ := res.RowsAffected()
		totalDeleted += n
	}

	// 5. Remove unreferenced software_catalog rows.
	res, err := db.ExecContext(ctx, `
		DELETE FROM software_catalog
		WHERE id NOT IN (SELECT DISTINCT software_id FROM device_software)`)
	if err != nil {
		return totalDeleted, err
	}
	n, _ := res.RowsAffected()
	totalDeleted += n

	return totalDeleted, nil
}
