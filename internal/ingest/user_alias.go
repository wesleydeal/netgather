package ingest

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// UserAliasRule defines a normalization rule mapping raw OS/MDM/AD usernames
// (e.g. CORP\alice, alice@corp.example.org, alice@sso.example.org) to one canonical base username.
type UserAliasRule struct {
	ID        int64
	Kind      string // "strip_prefix", "strip_suffix", "exact"
	Pattern   string
	Target    string // used when Kind == "exact"
	Note      string
	CreatedAt string
}

// CanonicalizeUser returns the lowercased canonical username after applying alias rules.
func CanonicalizeUser(raw string, rules []UserAliasRule) string {
	u := strings.ToLower(strings.TrimSpace(raw))
	if u == "" {
		return ""
	}
	// Exact matches win first.
	for _, r := range rules {
		if r.Kind == "exact" && strings.ToLower(strings.TrimSpace(r.Pattern)) == u {
			if t := strings.ToLower(strings.TrimSpace(r.Target)); t != "" {
				return t
			}
		}
	}
	for _, r := range rules {
		pat := strings.ToLower(strings.TrimSpace(r.Pattern))
		if pat == "" {
			continue
		}
		switch r.Kind {
		case "strip_prefix":
			if strings.HasPrefix(u, pat) {
				u = strings.TrimPrefix(u, pat)
			}
		case "strip_suffix":
			if strings.HasSuffix(u, pat) {
				u = strings.TrimSuffix(u, pat)
			}
		}
	}
	// Fall back to stripping any remaining NetBIOS prefix? Keep explicit rules authoritative so
	// unrelated local accounts (e.g. DESKTOP-123\LocalAdmin) stay distinct unless aliased.
	return strings.TrimSpace(u)
}

func LoadUserAliasRules(ctx context.Context, db *sql.DB) ([]UserAliasRule, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, kind, pattern, target, note, created_at FROM user_aliases ORDER BY CASE kind WHEN 'exact' THEN 0 WHEN 'strip_prefix' THEN 1 ELSE 2 END, length(pattern) DESC, pattern ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []UserAliasRule
	for rows.Next() {
		var r UserAliasRule
		if err := rows.Scan(&r.ID, &r.Kind, &r.Pattern, &r.Target, &r.Note, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func loadUserAliasRulesTx(ctx context.Context, tx *sql.Tx) ([]UserAliasRule, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, kind, pattern, target, note, created_at FROM user_aliases ORDER BY CASE kind WHEN 'exact' THEN 0 WHEN 'strip_prefix' THEN 1 ELSE 2 END, length(pattern) DESC, pattern ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []UserAliasRule
	for rows.Next() {
		var r UserAliasRule
		if err := rows.Scan(&r.ID, &r.Kind, &r.Pattern, &r.Target, &r.Note, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RecomputeUserAliases updates canonical_user across all device_profiles rows.
func (s *Service) RecomputeUserAliases(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	rules, err := loadUserAliasRulesTx(ctx, tx)
	if err != nil {
		return err
	}

	type row struct {
		id       int64
		username string
		current  string
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, username, canonical_user FROM device_profiles`)
	if err != nil {
		return err
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.username, &r.current); err != nil {
			_ = rows.Close()
			return err
		}
		all = append(all, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	for _, r := range all {
		next := CanonicalizeUser(r.username, rules)
		if next != r.current {
			if _, err := tx.ExecContext(ctx, `UPDATE device_profiles SET canonical_user = ? WHERE id = ?`, next, r.id); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// EnsureUserAliases backfills canonical_user for any pre-migration profiles on startup.
func (s *Service) EnsureUserAliases(ctx context.Context) error {
	var empty int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM device_profiles WHERE canonical_user = '' AND username <> ''`).Scan(&empty); err != nil {
		return err
	}
	if empty == 0 {
		return nil
	}
	return s.RecomputeUserAliases(ctx)
}

func (s *Service) AddUserAlias(ctx context.Context, kind, pattern, target, note string) error {
	kind = strings.ToLower(strings.TrimSpace(kind))
	pattern = strings.TrimSpace(pattern)
	target = strings.TrimSpace(target)
	note = strings.TrimSpace(note)
	if kind != "strip_prefix" && kind != "strip_suffix" && kind != "exact" {
		return fmt.Errorf("invalid alias kind %q", kind)
	}
	if pattern == "" {
		return fmt.Errorf("pattern is required")
	}
	if kind == "exact" && target == "" {
		return fmt.Errorf("target is required for exact aliases")
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO user_aliases (kind, pattern, target, note, created_at)
		VALUES (?, ?, ?, ?, ?)`,
		kind, pattern, target, note, time.Now().UTC().Format(time.RFC3339),
	); err != nil {
		return err
	}
	return s.RecomputeUserAliases(ctx)
}

func (s *Service) DeleteUserAlias(ctx context.Context, id int64) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM user_aliases WHERE id = ?`, id); err != nil {
		return err
	}
	return s.RecomputeUserAliases(ctx)
}
