package ingest

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

type Service struct {
	db *sql.DB
}

func NewService(db *sql.DB) *Service {
	return &Service{db: db}
}

func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// TokenFingerprint returns a nonsecret display identifier derived from the token hash.
func TokenFingerprint(hash string) string {
	if len(hash) >= 10 {
		return "sha256:" + hash[:10]
	}
	return "sha256:" + hash
}

// EnsureBootstrapAdmins seeds admin_users from env ONLY if the table is currently empty.
func (s *Service) EnsureBootstrapAdmins(ctx context.Context, emails []string) error {
	if len(emails) == 0 {
		return nil
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM admin_users`).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for _, raw := range emails {
		e := strings.ToLower(strings.TrimSpace(raw))
		if e == "" {
			continue
		}
		if _, err := s.db.ExecContext(ctx, `
			INSERT OR IGNORE INTO admin_users (email, added_by, created_at)
			VALUES (?, 'bootstrap', ?)`, e, now); err != nil {
			return err
		}
	}
	return nil
}

// IsAdmin checks whether email exists in admin_users.
func (s *Service) IsAdmin(ctx context.Context, email string) (bool, error) {
	e := strings.ToLower(strings.TrimSpace(email))
	if e == "" {
		return false, nil
	}
	var exists int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM admin_users WHERE lower(email) = ?`, e).Scan(&exists)
	if err != nil {
		return false, err
	}
	return exists > 0, nil
}

// VerifyAndTouchToken validates a bearer token against non-revoked hashed tokens in SQLite.
func (s *Service) VerifyAndTouchToken(ctx context.Context, raw string) (string, bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false, nil
	}
	h := HashToken(raw)
	var id string
	err := s.db.QueryRowContext(ctx,
		`SELECT id FROM ingest_tokens WHERE token_hash = ? AND revoked_at IS NULL`, h,
	).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE ingest_tokens SET last_used_at = ? WHERE id = ?`, time.Now().UTC().Format(time.RFC3339), id)
	return id, true, nil
}

// EnsureBootstrapToken seeds an initial ingest token only if no tokens exist.
func (s *Service) EnsureBootstrapToken(ctx context.Context, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if len(raw) < 24 {
		return errors.New("bootstrap ingest token must be at least 24 characters")
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM ingest_tokens`).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	h := HashToken(raw)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO ingest_tokens (id, label, token_prefix, token_hash, created_at, created_by)
		VALUES (?, ?, ?, ?, ?, 'bootstrap')`,
		uuid.NewString(), "Bootstrap Token", TokenFingerprint(h), h, time.Now().UTC().Format(time.RFC3339),
	)
	return err
}

// CreateToken creates a new rotatable bearer token and returns the plaintext ONCE.
func (s *Service) CreateToken(ctx context.Context, label, actor string) (id, plaintext, fingerprint string, err error) {
	buf := make([]byte, 24)
	if _, err = rand.Read(buf); err != nil {
		return "", "", "", err
	}
	plaintext = "ng_" + base64.RawURLEncoding.EncodeToString(buf)
	h := HashToken(plaintext)
	fingerprint = TokenFingerprint(h)
	id = uuid.NewString()
	now := time.Now().UTC().Format(time.RFC3339)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", "", err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO ingest_tokens (id, label, token_prefix, token_hash, created_at, created_by)
		VALUES (?, ?, ?, ?, ?, ?)`,
		id, strings.TrimSpace(label), fingerprint, h, now, actor,
	); err != nil {
		_ = tx.Rollback()
		return "", "", "", err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_log (created_at, actor, action, target, detail)
		VALUES (?, ?, 'token.create', ?, ?)`,
		now, actor, id, label,
	); err != nil {
		_ = tx.Rollback()
		return "", "", "", err
	}
	return id, plaintext, fingerprint, tx.Commit()
}

// RevokeToken revokes an ingest token and records an audit event atomically.
func (s *Service) RevokeToken(ctx context.Context, id, actor string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE ingest_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, now, id)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	if n == 0 {
		_ = tx.Rollback()
		return sql.ErrNoRows
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_log (created_at, actor, action, target, detail)
		VALUES (?, ?, 'token.revoke', ?, '')`,
		now, actor, id,
	); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// Process validates, matches (quarantining conflicts), stores, diffs, and snapshots one ingest report.
func (s *Service) Process(ctx context.Context, p *Payload, now time.Time) (string, error) {
	return s.processInternal(ctx, p, now, "", false)
}

func (s *Service) processInternal(ctx context.Context, p *Payload, now time.Time, forceDeviceID string, forceNew bool) (string, error) {
	if err := p.Validate(now); err != nil {
		return "", err
	}
	receivedAt := now.UTC().Format(time.RFC3339)
	reportedAt := p.CollectedAt
	userOnly := p.IsUserOnly()

	rawJSON, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	invHash, err := CanonicalInventoryHash(p)
	if err != nil {
		return "", err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	ignoredPatterns, err := loadIgnoredPatterns(ctx, tx)
	if err != nil {
		return "", err
	}

	var deviceID string
	var prev prevDevice
	var exists bool
	var conflictReason string

	if forceNew {
		exists = false
	} else if forceDeviceID != "" {
		matches, qErr := queryDeviceMatches(ctx, tx, `id = ?`, forceDeviceID)
		if qErr != nil {
			return "", qErr
		}
		if len(matches) == 0 {
			return "", sql.ErrNoRows
		}
		deviceID = matches[0].id
		prev = matches[0]
		exists = true
	} else {
		deviceID, prev, exists, conflictReason, err = matchDeviceStrict(ctx, tx, p.DeviceIdentity)
		if err != nil {
			return "", err
		}
	}

	if conflictReason != "" {
		gz, err := gzipBytes(rawJSON)
		if err != nil {
			return "", err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO ingest_quarantine (received_at, hostname, smbios_uuid, serial, reason, payload_gzip)
			VALUES (?, ?, ?, ?, ?, ?)`,
			receivedAt, p.DeviceIdentity.Hostname, nullIfEmpty(p.DeviceIdentity.SMBIOSUUID), nullIfEmpty(p.DeviceIdentity.Serial), conflictReason, gz,
		); err != nil {
			return "", fmt.Errorf("quarantine report: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return "", err
		}
		return "", IdentityConflictError{Reason: conflictReason}
	}

	// Partial user-only report path (triggered at user logon as SYSTEM):
	// never touches full hardware/OS/last_reported_at ordering or full snapshots.
	if userOnly && exists {
		if prev.lastUserReportedAt != "" && reportedAt < prev.lastUserReportedAt {
			if err := tx.Commit(); err != nil {
				return "", err
			}
			return deviceID, nil
		}
		if p.Software != nil && p.SoftwareScopeInfo != nil {
			if err := recordScopedSoftwareDiffs(ctx, tx, deviceID, receivedAt, p.Software, p.SoftwareScopeInfo); err != nil {
				return "", err
			}
			if err := replaceScopedSoftware(ctx, tx, deviceID, p.Software, p.SoftwareScopeInfo); err != nil {
				return "", err
			}
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE devices SET
				current_user = COALESCE(?, current_user),
				last_seen_at = ?,
				last_user_reported_at = ?
			WHERE id = ?`,
			nullIfEmpty(p.Users.CurrentUser), receivedAt, reportedAt, deviceID,
		); err != nil {
			return "", err
		}
		// A -UserOnly report fires at real interactive logon: stamp last_use_at for that user if newer.
		seenUsers := make(map[string]bool)
		if u := strings.TrimSpace(p.Users.CurrentUser); u != "" {
			seenUsers[strings.ToLower(u)] = true
		}
		if p.SoftwareScopeInfo != nil {
			for _, u := range p.SoftwareScopeInfo.Users {
				if su := strings.TrimSpace(u); su != "" {
					seenUsers[strings.ToLower(su)] = true
				}
			}
		}
		for lu := range seenUsers {
			_, _ = tx.ExecContext(ctx, `
				UPDATE device_profiles
				SET last_use_at = ?
				WHERE device_id = ? AND lower(username) = ?
				  AND (last_use_at IS NULL OR last_use_at < ?)`,
				reportedAt, deviceID, lu, reportedAt,
			)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO device_heartbeats (device_id, captured_at, primary_ip, current_user, free_disk_bytes, time_offset_ms)
			VALUES (?, ?, ?, ?, ?, NULL)`,
			deviceID, receivedAt, nullIfEmpty(prev.primaryIP), nullIfEmpty(p.Users.CurrentUser), prev.diskFreeBytes,
		); err != nil {
			return "", err
		}
		if err := tx.Commit(); err != nil {
			return "", err
		}
		return deviceID, nil
	}

	// Out-of-order full report check (separate from last_user_reported_at).
	if exists && prev.lastReportedAt != "" && reportedAt < prev.lastReportedAt {
		_, diskFree := primaryDiskTotals(p.Hardware.Volumes)
		var primaryIP string
		if p.Network != nil {
			primaryIP, _ = PrimaryIPAndMAC(p.Network)
		}
		var timeOffsetVal any
		if p.Time.OffsetMS != nil {
			timeOffsetVal = *p.Time.OffsetMS
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO device_heartbeats (device_id, captured_at, primary_ip, current_user, free_disk_bytes, time_offset_ms)
			VALUES (?, ?, ?, ?, ?, ?)`,
			deviceID, receivedAt, nullIfEmpty(primaryIP), nullIfEmpty(p.Users.CurrentUser), diskFree, timeOffsetVal,
		); err != nil {
			return "", err
		}
		if err := tx.Commit(); err != nil {
			return "", err
		}
		return deviceID, nil
	}

	detectedRole := DetectRole(p.DeviceIdentity)
	var primaryIP, primaryMAC string
	hasNet := p.Network != nil
	if hasNet {
		primaryIP, primaryMAC = PrimaryIPAndMAC(p.Network)
	}
	hasVols := p.Hardware.Volumes != nil
	var diskTotal, diskFree int64
	if hasVols {
		diskTotal, diskFree = primaryDiskTotals(p.Hardware.Volumes)
	}
	hasUpdates := p.Updates != nil
	var latestKB, latestKBDate string
	if hasUpdates {
		latestKB, latestKBDate = latestUpdate(p.Updates)
	}
	hasProfiles := p.Users.Profiles != nil
	var primaryUser string
	if hasProfiles {
		primaryUser = computePrimaryUser(p.Users.Profiles, ignoredPatterns)
	}

	var secureBootVal any
	if p.OS.SecureBoot != nil {
		secureBootVal = boolInt(*p.OS.SecureBoot)
	}
	var timeSyncOKVal any
	if p.Time.SyncOK != nil {
		timeSyncOKVal = boolInt(*p.Time.SyncOK)
	}
	var timeOffsetVal any
	if p.Time.OffsetMS != nil {
		timeOffsetVal = *p.Time.OffsetMS
	}

	// If this is a virtual guest without an explicit hypervisor_host, resolve from Proxmox/hypervisor_guests by SMBIOS UUID.
	if p.DeviceIdentity.IsVirtual && p.DeviceIdentity.HypervisorHost == "" && p.DeviceIdentity.SMBIOSUUID != "" {
		var hHost, hVMName string
		if err := tx.QueryRowContext(ctx, `
			SELECT lower(COALESCE(NULLIF(d.fqdn,''), d.hostname)), hg.vm_name
			FROM hypervisor_guests hg
			JOIN devices d ON d.id = hg.host_device_id
			WHERE hg.vm_uuid = ?
			LIMIT 1`, p.DeviceIdentity.SMBIOSUUID).Scan(&hHost, &hVMName); err == nil && hHost != "" {
			p.DeviceIdentity.HypervisorHost = hHost
			if p.DeviceIdentity.HypervisorKind == "" {
				p.DeviceIdentity.HypervisorKind = "proxmox"
			}
			if p.DeviceIdentity.VMName == "" && hVMName != "" {
				p.DeviceIdentity.VMName = hVMName
			}
		}
	}

	if !exists {
		deviceID = uuid.NewString()
		_, err = tx.ExecContext(ctx, `
			INSERT INTO devices (
				id, smbios_uuid, serial, hostname, fqdn, domain, domain_joined,
				platform, is_virtual, hypervisor_host, hypervisor_kind, vm_name, manufacturer, model, sku, bios_version,
				cpu_model, cpu_cores, cpu_threads, ram_bytes,
				os_name, os_version, os_build, os_arch, os_product_type,
				os_license_status, os_license_channel, boot_mode, secure_boot, last_boot_at,
				role_detected, primary_user_computed, current_user,
				primary_ip, primary_mac, disk_total_bytes, disk_free_bytes,
				latest_kb, latest_kb_date, time_timezone, time_source, time_offset_ms, time_sync_ok,
				agent_name, agent_version, first_seen_at, last_seen_at, last_reported_at, last_user_reported_at, last_snapshot_hash, last_snapshot_at
			) VALUES (
				?, ?, ?, ?, ?, ?, ?,
				?, ?, ?, ?, ?, ?, ?, ?, ?,
				?, ?, ?, ?,
				?, ?, ?, ?, ?,
				?, ?, ?, ?, ?,
				?, ?, ?,
				?, ?, ?, ?,
				?, ?, ?, ?, ?, ?,
				?, ?, ?, ?, ?, ?, ?, ?
			)`,
			deviceID, nullIfEmpty(p.DeviceIdentity.SMBIOSUUID), nullIfEmpty(p.DeviceIdentity.Serial),
			p.DeviceIdentity.Hostname, nullIfEmpty(p.DeviceIdentity.FQDN), nullIfEmpty(p.DeviceIdentity.Domain), boolInt(p.DeviceIdentity.DomainJoined),
			p.Platform, boolInt(p.DeviceIdentity.IsVirtual), nullIfEmpty(p.DeviceIdentity.HypervisorHost), p.DeviceIdentity.HypervisorKind, nullIfEmpty(p.DeviceIdentity.VMName), nullIfEmpty(p.DeviceIdentity.Manufacturer), nullIfEmpty(p.DeviceIdentity.Model), nullIfEmpty(p.DeviceIdentity.SKU), nullIfEmpty(p.Hardware.BIOSVersion),
			nullIfEmpty(p.Hardware.CPUModel), p.Hardware.CPUCores, p.Hardware.CPUThreads, p.Hardware.RAMBytes,
			nullIfEmpty(p.OS.Name), nullIfEmpty(p.OS.Version), nullIfEmpty(p.OS.Build), nullIfEmpty(p.OS.Arch), p.DeviceIdentity.ProductType,
			nullIfEmpty(p.OS.LicenseStatus), nullIfEmpty(p.OS.LicenseChannel), nullIfEmpty(p.OS.BootMode), secureBootVal, nullIfEmpty(p.OS.LastBootAt),
			detectedRole, nullIfEmpty(primaryUser), nullIfEmpty(p.Users.CurrentUser),
			nullIfEmpty(primaryIP), nullIfEmpty(primaryMAC), diskTotal, diskFree,
			nullIfEmpty(latestKB), nullIfEmpty(latestKBDate), nullIfEmpty(p.Time.Timezone), nullIfEmpty(p.Time.Source), timeOffsetVal, timeSyncOKVal,
			nullIfEmpty(p.Collector.Name), nullIfEmpty(p.Collector.Version), receivedAt, receivedAt, reportedAt, nullIfEmpty(condStr(userOnly, reportedAt)), invHash, receivedAt,
		)
		if err != nil {
			return "", fmt.Errorf("insert device: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_changes (device_id, detected_at, category, summary) VALUES (?, ?, 'device', ?)`,
			deviceID, receivedAt, fmt.Sprintf("First check-in as %s", p.DeviceIdentity.Hostname)); err != nil {
			return "", err
		}
	} else {
		var diffs []struct{ cat, sum string }
		if prev.hostname != p.DeviceIdentity.Hostname {
			diffs = append(diffs, struct{ cat, sum string }{"identity", fmt.Sprintf("Hostname changed %s to %s", prev.hostname, p.DeviceIdentity.Hostname)})
		}
		if prev.osBuild != "" && p.OS.Build != "" && prev.osBuild != p.OS.Build {
			diffs = append(diffs, struct{ cat, sum string }{"os", fmt.Sprintf("OS build changed %s to %s", prev.osBuild, p.OS.Build)})
		}
		if prev.ramBytes > 0 && p.Hardware.RAMBytes > 0 && prev.ramBytes != p.Hardware.RAMBytes {
			diffs = append(diffs, struct{ cat, sum string }{"hardware", fmt.Sprintf("RAM changed %d GiB to %d GiB", prev.ramBytes>>30, p.Hardware.RAMBytes>>30)})
		}
		if hasNet && prev.primaryIP != "" && primaryIP != "" && prev.primaryIP != primaryIP {
			diffs = append(diffs, struct{ cat, sum string }{"network", fmt.Sprintf("IP changed %s to %s", prev.primaryIP, primaryIP)})
		}
		if hasUpdates && prev.latestKB != "" && latestKB != "" && prev.latestKB != latestKB {
			diffs = append(diffs, struct{ cat, sum string }{"updates", fmt.Sprintf("Latest update %s (%s)", latestKB, latestKBDate)})
		}
		for _, d := range diffs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO device_changes (device_id, detected_at, category, summary) VALUES (?, ?, ?, ?)`,
				deviceID, receivedAt, d.cat, d.sum); err != nil {
				return "", err
			}
		}

		if p.Software != nil {
			if p.SoftwareScopeInfo != nil {
				if err := recordScopedSoftwareDiffs(ctx, tx, deviceID, receivedAt, p.Software, p.SoftwareScopeInfo); err != nil {
					return "", err
				}
			} else {
				if err := recordSoftwareDiffs(ctx, tx, deviceID, receivedAt, p.Software); err != nil {
					return "", err
				}
			}
		}

		_, err = tx.ExecContext(ctx, `
			UPDATE devices SET
				smbios_uuid = COALESCE(?, smbios_uuid),
				serial = COALESCE(?, serial),
				hostname = ?,
				fqdn = COALESCE(?, fqdn),
				domain = COALESCE(?, domain),
				domain_joined = ?,
				platform = ?,
				is_virtual = ?,
				hypervisor_host = COALESCE(?, hypervisor_host),
				hypervisor_kind = CASE WHEN ? <> '' THEN ? ELSE hypervisor_kind END,
				vm_name = COALESCE(?, vm_name),
				manufacturer = COALESCE(?, manufacturer),
				model = COALESCE(?, model),
				sku = COALESCE(?, sku),
				bios_version = COALESCE(?, bios_version),
				cpu_model = COALESCE(?, cpu_model),
				cpu_cores = CASE WHEN ? > 0 THEN ? ELSE cpu_cores END,
				cpu_threads = CASE WHEN ? > 0 THEN ? ELSE cpu_threads END,
				ram_bytes = CASE WHEN ? > 0 THEN ? ELSE ram_bytes END,
				os_name = COALESCE(?, os_name),
				os_version = COALESCE(?, os_version),
				os_build = COALESCE(?, os_build),
				os_arch = COALESCE(?, os_arch),
				os_product_type = ?,
				os_license_status = COALESCE(?, os_license_status),
				os_license_channel = COALESCE(?, os_license_channel),
				boot_mode = COALESCE(?, boot_mode),
				secure_boot = COALESCE(?, secure_boot),
				last_boot_at = COALESCE(?, last_boot_at),
				role_detected = ?,
				primary_user_computed = CASE WHEN ? THEN ? ELSE primary_user_computed END,
				current_user = COALESCE(?, current_user),
				primary_ip = CASE WHEN ? THEN ? ELSE primary_ip END,
				primary_mac = CASE WHEN ? THEN ? ELSE primary_mac END,
				disk_total_bytes = CASE WHEN ? THEN ? ELSE disk_total_bytes END,
				disk_free_bytes = CASE WHEN ? THEN ? ELSE disk_free_bytes END,
				latest_kb = CASE WHEN ? THEN ? ELSE latest_kb END,
				latest_kb_date = CASE WHEN ? THEN ? ELSE latest_kb_date END,
				time_timezone = COALESCE(?, time_timezone),
				time_source = COALESCE(?, time_source),
				time_offset_ms = COALESCE(?, time_offset_ms),
				time_sync_ok = COALESCE(?, time_sync_ok),
				agent_name = COALESCE(?, agent_name),
				agent_version = COALESCE(?, agent_version),
				last_seen_at = ?,
				last_reported_at = ?,
				last_snapshot_hash = ?,
				last_snapshot_at = CASE WHEN ? THEN ? ELSE last_snapshot_at END
			WHERE id = ?`,
			nullIfEmpty(p.DeviceIdentity.SMBIOSUUID), nullIfEmpty(p.DeviceIdentity.Serial),
			p.DeviceIdentity.Hostname,
			nullIfEmpty(p.DeviceIdentity.FQDN), nullIfEmpty(p.DeviceIdentity.Domain), boolInt(p.DeviceIdentity.DomainJoined),
			p.Platform, boolInt(p.DeviceIdentity.IsVirtual),
			nullIfEmpty(p.DeviceIdentity.HypervisorHost), p.DeviceIdentity.HypervisorKind, p.DeviceIdentity.HypervisorKind, nullIfEmpty(p.DeviceIdentity.VMName),
			nullIfEmpty(p.DeviceIdentity.Manufacturer), nullIfEmpty(p.DeviceIdentity.Model), nullIfEmpty(p.DeviceIdentity.SKU), nullIfEmpty(p.Hardware.BIOSVersion),
			nullIfEmpty(p.Hardware.CPUModel),
			p.Hardware.CPUCores, p.Hardware.CPUCores,
			p.Hardware.CPUThreads, p.Hardware.CPUThreads,
			p.Hardware.RAMBytes, p.Hardware.RAMBytes,
			nullIfEmpty(p.OS.Name), nullIfEmpty(p.OS.Version), nullIfEmpty(p.OS.Build), nullIfEmpty(p.OS.Arch), p.DeviceIdentity.ProductType,
			nullIfEmpty(p.OS.LicenseStatus), nullIfEmpty(p.OS.LicenseChannel), nullIfEmpty(p.OS.BootMode), secureBootVal, nullIfEmpty(p.OS.LastBootAt),
			detectedRole,
			hasProfiles, nullIfEmpty(primaryUser),
			nullIfEmpty(p.Users.CurrentUser),
			hasNet, nullIfEmpty(primaryIP),
			hasNet, nullIfEmpty(primaryMAC),
			hasVols, diskTotal,
			hasVols, diskFree,
			hasUpdates, nullIfEmpty(latestKB),
			hasUpdates, nullIfEmpty(latestKBDate),
			nullIfEmpty(p.Time.Timezone), nullIfEmpty(p.Time.Source), timeOffsetVal, timeSyncOKVal,
			nullIfEmpty(p.Collector.Name), nullIfEmpty(p.Collector.Version),
			receivedAt, reportedAt,
			invHash, prev.lastSnapshotHash != invHash, receivedAt,
			deviceID,
		)
		if err != nil {
			return "", fmt.Errorf("update device: %w", err)
		}
	}

	if err := replaceIncludedSections(ctx, tx, deviceID, receivedAt, p, ignoredPatterns); err != nil {
		return "", err
	}

	// On a full profiles scan, remove per-user software belonging to deleted profiles.
	if hasProfiles && !userOnly {
		if err := pruneRemovedUserSoftware(ctx, tx, deviceID, p.Users.Profiles); err != nil {
			return "", err
		}
	}

	hbDisk := diskFree
	if !hasVols && exists {
		hbDisk = prev.diskFreeBytes
	}
	hbIP := primaryIP
	if !hasNet && exists {
		hbIP = prev.primaryIP
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO device_heartbeats (device_id, captured_at, primary_ip, current_user, free_disk_bytes, time_offset_ms)
		VALUES (?, ?, ?, ?, ?, ?)`,
		deviceID, receivedAt, nullIfEmpty(hbIP), nullIfEmpty(p.Users.CurrentUser), hbDisk, timeOffsetVal,
	); err != nil {
		return "", fmt.Errorf("insert heartbeat: %w", err)
	}

	if !exists || prev.lastSnapshotHash != invHash {
		gz, err := gzipBytes(rawJSON)
		if err != nil {
			return "", err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO device_snapshots (device_id, captured_at, payload_hash, payload_gzip)
			VALUES (?, ?, ?, ?)`,
			deviceID, receivedAt, invHash, gz,
		); err != nil {
			return "", fmt.Errorf("insert snapshot: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return "", err
	}
	return deviceID, nil
}

// DismissQuarantine marks a quarantined report dismissed with an audit entry.
func (s *Service) DismissQuarantine(ctx context.Context, id int64, actor string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE ingest_quarantine SET resolved_at = ?, resolution = 'dismissed' WHERE id = ? AND resolved_at IS NULL`, now, id)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		_ = tx.Rollback()
		return sql.ErrNoRows
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_log (created_at, actor, action, target, detail) VALUES (?, ?, 'quarantine.dismiss', ?, '')`,
		now, actor, fmt.Sprint(id)); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// AcceptQuarantineAsNew replays a quarantined payload as a brand-new device.
func (s *Service) AcceptQuarantineAsNew(ctx context.Context, id int64, actor string) (string, error) {
	p, err := s.loadQuarantinePayload(ctx, id)
	if err != nil {
		return "", err
	}
	devID, err := s.processInternal(ctx, p, time.Now().UTC(), "", true)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, _ = s.db.ExecContext(ctx, `UPDATE ingest_quarantine SET resolved_at = ?, resolution = ? WHERE id = ?`, now, "accepted_new:"+devID, id)
	_, _ = s.db.ExecContext(ctx, `INSERT INTO audit_log (created_at, actor, action, target, detail) VALUES (?, ?, 'quarantine.accept_new', ?, ?)`,
		now, actor, fmt.Sprint(id), devID)
	return devID, nil
}

// AssignQuarantineToDevice replays a quarantined payload onto an existing device ID.
func (s *Service) AssignQuarantineToDevice(ctx context.Context, id int64, targetDeviceID, actor string) error {
	p, err := s.loadQuarantinePayload(ctx, id)
	if err != nil {
		return err
	}
	if _, err := s.processInternal(ctx, p, time.Now().UTC(), targetDeviceID, false); err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, _ = s.db.ExecContext(ctx, `UPDATE ingest_quarantine SET resolved_at = ?, resolution = ? WHERE id = ?`, now, "assigned:"+targetDeviceID, id)
	_, _ = s.db.ExecContext(ctx, `INSERT INTO audit_log (created_at, actor, action, target, detail) VALUES (?, ?, 'quarantine.assign', ?, ?)`,
		now, actor, fmt.Sprint(id), targetDeviceID)
	return nil
}

func (s *Service) loadQuarantinePayload(ctx context.Context, id int64) (*Payload, error) {
	var gz []byte
	var resolved sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT payload_gzip, resolved_at FROM ingest_quarantine WHERE id = ?`, id).Scan(&gz, &resolved)
	if err != nil {
		return nil, err
	}
	if resolved.Valid && resolved.String != "" {
		return nil, sql.ErrNoRows
	}
	gr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	defer func() { _ = gr.Close() }()
	raw, err := io.ReadAll(io.LimitReader(gr, 2<<20))
	if err != nil {
		return nil, err
	}
	var p Payload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// RecomputeIgnoredProfiles updates is_ignored flags and recomputes primary_user_computed
// for all existing devices whenever ignored-user rules change (preserving manual overrides).
func (s *Service) RecomputeIgnoredProfiles(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := recomputeIgnoredProfilesTx(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

func recomputeIgnoredProfilesTx(ctx context.Context, tx *sql.Tx) error {
	patterns, err := loadIgnoredPatterns(ctx, tx)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, device_id, username, COALESCE(last_use_at,''), recent_logon_count FROM device_profiles`)
	if err != nil {
		return err
	}
	type pRow struct {
		id       int64
		deviceID string
		prof     Profile
		ignored  bool
	}
	var all []pRow
	byDev := make(map[string][]Profile)
	for rows.Next() {
		var r pRow
		if err := rows.Scan(&r.id, &r.deviceID, &r.prof.Username, &r.prof.LastUseAt, &r.prof.RecentLogonCount); err != nil {
			_ = rows.Close()
			return err
		}
		r.ignored = IsIgnoredUser(r.prof.Username, patterns)
		all = append(all, r)
		byDev[r.deviceID] = append(byDev[r.deviceID], r.prof)
	}
	_ = rows.Close()

	for _, r := range all {
		if _, err := tx.ExecContext(ctx, `UPDATE device_profiles SET is_ignored = ? WHERE id = ?`, boolInt(r.ignored), r.id); err != nil {
			return err
		}
	}
	for devID, profs := range byDev {
		prim := computePrimaryUser(profs, patterns)
		if _, err := tx.ExecContext(ctx, `UPDATE devices SET primary_user_computed = ? WHERE id = ?`, nullIfEmpty(prim), devID); err != nil {
			return err
		}
	}
	return nil
}

type prevDevice struct {
	id                 string
	smbiosUUID         string
	serial             string
	hostname           string
	osBuild            string
	ramBytes           int64
	primaryIP          string
	diskFreeBytes      int64
	latestKB           string
	lastSnapshotHash   string
	lastReportedAt     string
	lastUserReportedAt string
}

func queryDeviceMatches(ctx context.Context, tx *sql.Tx, where string, args ...any) ([]prevDevice, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT id, COALESCE(smbios_uuid,''), COALESCE(serial,''), hostname,
		       COALESCE(os_build,''), ram_bytes, COALESCE(primary_ip,''), disk_free_bytes,
		       COALESCE(latest_kb,''), COALESCE(last_snapshot_hash,''), COALESCE(last_reported_at,''), COALESCE(last_user_reported_at,'')
		FROM devices WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []prevDevice
	for rows.Next() {
		var d prevDevice
		if err := rows.Scan(&d.id, &d.smbiosUUID, &d.serial, &d.hostname, &d.osBuild, &d.ramBytes, &d.primaryIP, &d.diskFreeBytes, &d.latestKB, &d.lastSnapshotHash, &d.lastReportedAt, &d.lastUserReportedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func matchDeviceStrict(ctx context.Context, tx *sql.Tx, id DeviceIdentity) (string, prevDevice, bool, string, error) {
	var uuidMatches, serialMatches []prevDevice
	var err error

	if id.SMBIOSUUID != "" {
		uuidMatches, err = queryDeviceMatches(ctx, tx, `smbios_uuid = ?`, id.SMBIOSUUID)
		if err != nil {
			return "", prevDevice{}, false, "", err
		}
		if len(uuidMatches) > 1 {
			return "", prevDevice{}, false, fmt.Sprintf("ambiguous smbios_uuid matches %d devices", len(uuidMatches)), nil
		}
	}
	if id.Serial != "" {
		serialMatches, err = queryDeviceMatches(ctx, tx, `serial = ?`, id.Serial)
		if err != nil {
			return "", prevDevice{}, false, "", err
		}
		if len(serialMatches) > 1 {
			return "", prevDevice{}, false, fmt.Sprintf("ambiguous serial matches %d devices", len(serialMatches)), nil
		}
	}

	if len(uuidMatches) == 1 && len(serialMatches) == 1 && uuidMatches[0].id != serialMatches[0].id {
		return "", prevDevice{}, false, fmt.Sprintf("conflicting identifiers: smbios_uuid matches %s while serial matches %s", uuidMatches[0].hostname, serialMatches[0].hostname), nil
	}
	if len(uuidMatches) == 1 {
		m := uuidMatches[0]
		if id.Serial != "" && m.serial != "" && !strings.EqualFold(id.Serial, m.serial) {
			return "", prevDevice{}, false, fmt.Sprintf("serial mismatch for smbios_uuid (%s vs %s)", m.serial, id.Serial), nil
		}
		return m.id, m, true, "", nil
	}
	if len(serialMatches) == 1 {
		m := serialMatches[0]
		if id.SMBIOSUUID != "" && m.smbiosUUID != "" && !strings.EqualFold(id.SMBIOSUUID, m.smbiosUUID) {
			return "", prevDevice{}, false, fmt.Sprintf("smbios_uuid mismatch for serial (%s vs %s)", m.smbiosUUID, id.SMBIOSUUID), nil
		}
		return m.id, m, true, "", nil
	}

	hostMatches, err := queryDeviceMatches(ctx, tx, `lower(hostname) = lower(?) AND COALESCE(lower(domain),'') = lower(?)`, id.Hostname, id.Domain)
	if err != nil {
		return "", prevDevice{}, false, "", err
	}
	if len(hostMatches) > 1 {
		return "", prevDevice{}, false, fmt.Sprintf("ambiguous hostname matches %d devices", len(hostMatches)), nil
	}
	if len(hostMatches) == 1 {
		m := hostMatches[0]
		if id.SMBIOSUUID != "" && m.smbiosUUID != "" && !strings.EqualFold(id.SMBIOSUUID, m.smbiosUUID) {
			return "", prevDevice{}, false, fmt.Sprintf("hostname %s reused with conflicting smbios_uuid", id.Hostname), nil
		}
		if id.Serial != "" && m.serial != "" && !strings.EqualFold(id.Serial, m.serial) {
			return "", prevDevice{}, false, fmt.Sprintf("hostname %s reused with conflicting serial", id.Hostname), nil
		}
		return m.id, m, true, "", nil
	}
	return "", prevDevice{}, false, "", nil
}

type swKey struct {
	name, version, arch, scope, installUser string
}

func inScope(scope, installUser, source string, si *SoftwareScopeInfo) bool {
	if si == nil {
		return true
	}
	if source == "appx" && !si.AppX {
		return false
	}
	if scope == "machine" {
		return si.Machine
	}
	lu := strings.ToLower(strings.TrimSpace(installUser))
	for _, u := range si.Users {
		if strings.ToLower(strings.TrimSpace(u)) == lu {
			return true
		}
	}
	return false
}

func recordScopedSoftwareDiffs(ctx context.Context, tx *sql.Tx, deviceID, detectedAt string, incoming []Software, si *SoftwareScopeInfo) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT c.name, c.version, c.arch, c.is_component, ds.scope, ds.install_user, COALESCE(ds.source,'')
		FROM device_software ds
		JOIN software_catalog c ON c.id = ds.software_id
		WHERE ds.device_id = ?`, deviceID)
	if err != nil {
		return err
	}
	oldSet := make(map[swKey]bool)
	for rows.Next() {
		var k swKey
		var isComp int
		var src string
		if err := rows.Scan(&k.name, &k.version, &k.arch, &isComp, &k.scope, &k.installUser, &src); err != nil {
			_ = rows.Close()
			return err
		}
		if isComp == 0 && inScope(k.scope, k.installUser, src, si) {
			oldSet[k] = true
		}
	}
	_ = rows.Close()

	newSet := make(map[swKey]bool)
	for _, s := range incoming {
		if s.Name == "" || IsLikelyComponent(s) || !inScope(s.Scope, s.InstallUser, s.Source, si) {
			continue
		}
		newSet[swKey{name: s.Name, version: s.Version, arch: s.Arch, scope: s.Scope, installUser: s.InstallUser}] = true
	}
	return insertSoftwareDiffMsgs(ctx, tx, deviceID, detectedAt, oldSet, newSet)
}

func recordSoftwareDiffs(ctx context.Context, tx *sql.Tx, deviceID, detectedAt string, incoming []Software) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT c.name, c.version, c.arch, c.is_component, ds.scope, ds.install_user
		FROM device_software ds
		JOIN software_catalog c ON c.id = ds.software_id
		WHERE ds.device_id = ?`, deviceID)
	if err != nil {
		return err
	}
	oldSet := make(map[swKey]bool)
	for rows.Next() {
		var k swKey
		var isComp int
		if err := rows.Scan(&k.name, &k.version, &k.arch, &isComp, &k.scope, &k.installUser); err != nil {
			_ = rows.Close()
			return err
		}
		if isComp == 0 {
			oldSet[k] = true
		}
	}
	_ = rows.Close()

	newSet := make(map[swKey]bool)
	for _, s := range incoming {
		if s.Name == "" || IsLikelyComponent(s) {
			continue
		}
		newSet[swKey{name: s.Name, version: s.Version, arch: s.Arch, scope: s.Scope, installUser: s.InstallUser}] = true
	}
	return insertSoftwareDiffMsgs(ctx, tx, deviceID, detectedAt, oldSet, newSet)
}

func insertSoftwareDiffMsgs(ctx context.Context, tx *sql.Tx, deviceID, detectedAt string, oldSet, newSet map[swKey]bool) error {
	var msgs []string
	for k := range newSet {
		if !oldSet[k] {
			suffix := ""
			if k.scope == "user" && k.installUser != "" {
				suffix = " (" + k.installUser + ")"
			}
			msgs = append(msgs, fmt.Sprintf("Installed %s %s%s", k.name, k.version, suffix))
		}
	}
	for k := range oldSet {
		if !newSet[k] {
			suffix := ""
			if k.scope == "user" && k.installUser != "" {
				suffix = " (" + k.installUser + ")"
			}
			msgs = append(msgs, fmt.Sprintf("Removed %s %s%s", k.name, k.version, suffix))
		}
	}
	sort.Strings(msgs)
	if len(msgs) > 12 {
		extra := len(msgs) - 12
		msgs = append(msgs[:12], fmt.Sprintf("…and %d more software changes", extra))
	}
	for _, msg := range msgs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_changes (device_id, detected_at, category, summary) VALUES (?, ?, 'software', ?)`, deviceID, detectedAt, msg); err != nil {
			return err
		}
	}
	return nil
}

func replaceScopedSoftware(ctx context.Context, tx *sql.Tx, deviceID string, incoming []Software, si *SoftwareScopeInfo) error {
	if si.Machine {
		if si.AppX {
			if _, err := tx.ExecContext(ctx, `DELETE FROM device_software WHERE device_id = ? AND scope = 'machine'`, deviceID); err != nil {
				return err
			}
		} else {
			if _, err := tx.ExecContext(ctx, `DELETE FROM device_software WHERE device_id = ? AND scope = 'machine' AND COALESCE(source,'') <> 'appx'`, deviceID); err != nil {
				return err
			}
		}
	}
	for _, u := range si.Users {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if si.AppX {
			if _, err := tx.ExecContext(ctx, `DELETE FROM device_software WHERE device_id = ? AND scope = 'user' AND lower(install_user) = lower(?)`, deviceID, u); err != nil {
				return err
			}
		} else {
			if _, err := tx.ExecContext(ctx, `DELETE FROM device_software WHERE device_id = ? AND scope = 'user' AND lower(install_user) = lower(?) AND COALESCE(source,'') <> 'appx'`, deviceID, u); err != nil {
				return err
			}
		}
	}

	for _, sw := range incoming {
		if sw.Name == "" || !inScope(sw.Scope, sw.InstallUser, sw.Source, si) {
			continue
		}
		if err := insertDeviceSoftware(ctx, tx, deviceID, sw); err != nil {
			return err
		}
	}
	return nil
}

func insertDeviceSoftware(ctx context.Context, tx *sql.Tx, deviceID string, sw Software) error {
	isComp := boolInt(IsLikelyComponent(sw))
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO software_catalog (name, version, publisher, arch, is_component)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(name, version, publisher, arch) DO NOTHING`,
		sw.Name, sw.Version, sw.Publisher, sw.Arch, isComp,
	); err != nil {
		return err
	}
	var swID int64
	if err := tx.QueryRowContext(ctx, `
		SELECT id FROM software_catalog WHERE name = ? AND version = ? AND publisher = ? AND arch = ?`,
		sw.Name, sw.Version, sw.Publisher, sw.Arch,
	).Scan(&swID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO device_software (device_id, software_id, scope, install_user, install_date, source)
		VALUES (?, ?, ?, ?, ?, ?)`,
		deviceID, swID, sw.Scope, sw.InstallUser, nullIfEmpty(sw.InstallDate), nullIfEmpty(sw.Source),
	)
	return err
}

func pruneRemovedUserSoftware(ctx context.Context, tx *sql.Tx, deviceID string, profiles []Profile) error {
	present := make(map[string]bool, len(profiles)*2)
	for _, pr := range profiles {
		u := normalizeMatchText(pr.Username)
		if u == "" {
			continue
		}
		present[u] = true
		if i := strings.LastIndex(u, "/"); i >= 0 {
			present[u[i+1:]] = true
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, install_user FROM device_software WHERE device_id = ? AND scope = 'user'`, deviceID)
	if err != nil {
		return err
	}
	var toDelete []int64
	for rows.Next() {
		var id int64
		var u string
		if err := rows.Scan(&id, &u); err != nil {
			_ = rows.Close()
			return err
		}
		nu := normalizeMatchText(u)
		short := nu
		if i := strings.LastIndex(nu, "/"); i >= 0 {
			short = nu[i+1:]
		}
		if !present[nu] && !present[short] {
			toDelete = append(toDelete, id)
		}
	}
	_ = rows.Close()
	for _, id := range toDelete {
		if _, err := tx.ExecContext(ctx, `DELETE FROM device_software WHERE id = ?`, id); err != nil {
			return err
		}
	}
	return nil
}

func replaceIncludedSections(ctx context.Context, tx *sql.Tx, deviceID, capturedAt string, p *Payload, ignored []string) error {
	if p.Network != nil {
		if _, err := tx.ExecContext(ctx, `DELETE FROM device_nics WHERE device_id = ?`, deviceID); err != nil {
			return err
		}
		for _, n := range p.Network {
			ipv4JSON, _ := json.Marshal(nonNilSlice(n.IPv4))
			ipv6JSON, _ := json.Marshal(nonNilSlice(n.IPv6))
			dnsJSON, _ := json.Marshal(nonNilSlice(n.DNSServers))
			var primIP string
			if len(n.IPv4) > 0 {
				primIP = stripCIDR(n.IPv4[0])
			}
			var speed any
			if n.LinkSpeedMbps != nil {
				speed = *n.LinkSpeedMbps
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO device_nics (device_id, name, mac_normalized, adapter_type, is_virtual, link_up, link_speed_mbps, ipv4_json, ipv6_json, primary_ipv4, gateway, dhcp_server, dns_servers_json, dns_domain, last_seen_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				deviceID, n.Name, nullIfEmpty(n.MAC), n.AdapterType, boolInt(n.IsVirtual), boolInt(n.LinkUp), speed,
				string(ipv4JSON), string(ipv6JSON), nullIfEmpty(primIP), nullIfEmpty(n.Gateway), nullIfEmpty(n.DHCPServer), string(dnsJSON), nullIfEmpty(n.DNSDomain), capturedAt,
			); err != nil {
				return err
			}
		}
	}

	if p.Hardware.DIMMs != nil {
		if _, err := tx.ExecContext(ctx, `DELETE FROM device_dimms WHERE device_id = ?`, deviceID); err != nil {
			return err
		}
		for _, dm := range p.Hardware.DIMMs {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO device_dimms (device_id, slot, capacity_bytes, manufacturer, part_number)
				VALUES (?, ?, ?, ?, ?)`,
				deviceID, dm.Slot, dm.CapacityBytes, nullIfEmpty(dm.Manufacturer), nullIfEmpty(dm.PartNumber),
			); err != nil {
				return err
			}
		}
	}

	if p.Hardware.Disks != nil {
		if _, err := tx.ExecContext(ctx, `DELETE FROM device_disks WHERE device_id = ?`, deviceID); err != nil {
			return err
		}
		for _, dk := range p.Hardware.Disks {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO device_disks (device_id, disk_index, model, serial, media_type, size_bytes, health_status)
				VALUES (?, ?, ?, ?, ?, ?, ?)`,
				deviceID, dk.Index, nullIfEmpty(dk.Model), nullIfEmpty(dk.Serial), nullIfEmpty(dk.MediaType), dk.SizeBytes, nullIfEmpty(dk.HealthStatus),
			); err != nil {
				return err
			}
		}
	}

	if p.Hardware.Volumes != nil {
		if _, err := tx.ExecContext(ctx, `DELETE FROM device_volumes WHERE device_id = ?`, deviceID); err != nil {
			return err
		}
		for _, v := range p.Hardware.Volumes {
			var idx any
			if v.DiskIndex != nil {
				idx = *v.DiskIndex
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO device_volumes (device_id, disk_index, mount_point, label, filesystem, size_bytes, free_bytes)
				VALUES (?, ?, ?, ?, ?, ?, ?)`,
				deviceID, idx, v.MountPoint, nullIfEmpty(v.Label), nullIfEmpty(v.Filesystem), v.SizeBytes, v.FreeBytes,
			); err != nil {
				return err
			}
		}
	}

	if p.Updates != nil {
		if _, err := tx.ExecContext(ctx, `DELETE FROM device_updates WHERE device_id = ?`, deviceID); err != nil {
			return err
		}
		for _, u := range p.Updates {
			if strings.TrimSpace(u.KBID) == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO device_updates (device_id, kb_id, installed_on) VALUES (?, ?, ?)`,
				deviceID, strings.TrimSpace(u.KBID), nullIfEmpty(u.InstalledOn),
			); err != nil {
				return err
			}
		}
	}

	if p.Users.Profiles != nil {
		if p.Platform == "windows" {
			SanitizeBulkProfileTimes(p.Users.Profiles)
		}
		aliasRules, _ := loadUserAliasRulesTx(ctx, tx)
		if _, err := tx.ExecContext(ctx, `DELETE FROM device_profiles WHERE device_id = ?`, deviceID); err != nil {
			return err
		}
		for _, pr := range p.Users.Profiles {
			if strings.TrimSpace(pr.Username) == "" {
				continue
			}
			ig := boolInt(IsIgnoredUser(pr.Username, ignored))
			canon := CanonicalizeUser(pr.Username, aliasRules)
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO device_profiles (device_id, username, canonical_user, sid, last_use_at, last_profile_write_at, recent_logon_count, is_ignored)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				deviceID, pr.Username, canon, nullIfEmpty(pr.SID), nullIfEmpty(pr.LastUseAt), nullIfEmpty(pr.LastProfileWriteAt), pr.RecentLogonCount, ig,
			); err != nil {
				return err
			}
		}
	}

	if p.HostedVMs != nil {
		if _, err := tx.ExecContext(ctx, `DELETE FROM hypervisor_guests WHERE host_device_id = ?`, deviceID); err != nil {
			return err
		}
		hostLabel := strings.ToLower(p.DeviceIdentity.FQDN)
		if hostLabel == "" {
			hostLabel = strings.ToLower(p.DeviceIdentity.Hostname)
		}
		now := time.Now().UTC().Format(time.RFC3339)
		for _, vm := range p.HostedVMs {
			if vm.SMBIOSUUID == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT OR REPLACE INTO hypervisor_guests (host_device_id, vm_uuid, vm_name, guest_kind, updated_at)
				VALUES (?, ?, ?, ?, ?)`,
				deviceID, vm.SMBIOSUUID, vm.VMName, vm.GuestKind, now,
			); err != nil {
				return err
			}
			// Backfill already-reported guests matching this VM UUID.
			if _, err := tx.ExecContext(ctx, `
				UPDATE devices
				SET hypervisor_host = ?,
				    hypervisor_kind = CASE WHEN hypervisor_kind = '' THEN 'proxmox' ELSE hypervisor_kind END,
				    vm_name = CASE WHEN vm_name IS NULL OR vm_name = '' THEN NULLIF(?, '') ELSE vm_name END,
				    is_virtual = 1
				WHERE smbios_uuid = ? AND id <> ?`,
				hostLabel, vm.VMName, vm.SMBIOSUUID, deviceID,
			); err != nil {
				return err
			}
		}
	}

	if p.Software != nil {
		if p.SoftwareScopeInfo != nil {
			if err := replaceScopedSoftware(ctx, tx, deviceID, p.Software, p.SoftwareScopeInfo); err != nil {
				return err
			}
		} else {
			if _, err := tx.ExecContext(ctx, `DELETE FROM device_software WHERE device_id = ?`, deviceID); err != nil {
				return err
			}
			for _, sw := range p.Software {
				if sw.Name == "" {
					continue
				}
				if err := insertDeviceSoftware(ctx, tx, deviceID, sw); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

func loadIgnoredPatterns(ctx context.Context, tx *sql.Tx) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT pattern FROM ignored_users`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out = append(out, strings.ToLower(strings.TrimSpace(p)))
	}
	return out, rows.Err()
}

func ValidateIgnorePattern(raw string) error {
	p := normalizeMatchText(raw)
	if p == "" {
		return errors.New("pattern is required")
	}
	if _, err := path.Match(p, "test"); err != nil {
		return err
	}
	return nil
}

func IsIgnoredUser(username string, patterns []string) bool {
	u := normalizeMatchText(username)
	short := u
	if i := strings.LastIndex(u, "/"); i >= 0 {
		short = u[i+1:]
	}
	for _, rawPat := range patterns {
		pat := normalizeMatchText(rawPat)
		if pat == "" {
			continue
		}
		if m, err := path.Match(pat, u); err == nil && m {
			return true
		}
		if m, err := path.Match(pat, short); err == nil && m {
			return true
		}
	}
	return false
}

func normalizeMatchText(s string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), `\`, `/`)
}

func computePrimaryUser(profiles []Profile, ignored []string) string {
	type cand struct {
		name  string
		score int64
		last  string
	}
	var cands []cand
	for _, p := range profiles {
		if p.Username == "" || IsIgnoredUser(p.Username, ignored) {
			continue
		}
		var score int64 = int64(p.RecentLogonCount) * 10
		if t, err := time.Parse(time.RFC3339, p.LastUseAt); err == nil {
			score += t.Unix() / 86400
		}
		cands = append(cands, cand{name: p.Username, score: score, last: p.LastUseAt})
	}
	if len(cands) == 0 {
		return ""
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score > cands[j].score
		}
		return cands[i].last > cands[j].last
	})
	return cands[0].name
}

func primaryDiskTotals(vols []Volume) (total, free int64) {
	for _, v := range vols {
		if strings.EqualFold(strings.TrimSpace(v.MountPoint), "C:") {
			return v.SizeBytes, v.FreeBytes
		}
	}
	for _, v := range vols {
		total += v.SizeBytes
		free += v.FreeBytes
	}
	return total, free
}

func latestUpdate(updates []Update) (kb, date string) {
	for _, u := range updates {
		if u.InstalledOn > date {
			date = u.InstalledOn
			kb = u.KBID
		}
	}
	return kb, date
}

func gzipBytes(in []byte) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(in); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func nullIfEmpty(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}

func condStr(cond bool, s string) string {
	if cond {
		return s
	}
	return ""
}

// SanitizeBulkProfileTimes guards against Windows Update / Defender / ProfSvc bulk-touching
// Win32_UserProfile.LastUseTime across many profiles at once. When >= 3 profiles without backed
// logon events fall within 120 seconds of each other, fall back to LastProfileWriteAt if older.
func SanitizeBulkProfileTimes(profiles []Profile) {
	if len(profiles) < 3 {
		return
	}
	times := make([]time.Time, len(profiles))
	valid := make([]bool, len(profiles))
	for i, pr := range profiles {
		if pr.RecentLogonCount > 0 || pr.LastUseAt == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339, pr.LastUseAt); err == nil {
			times[i] = t
			valid[i] = true
		}
	}
	bulk := make([]bool, len(profiles))
	for i := range profiles {
		if !valid[i] {
			continue
		}
		near := 0
		for j := range profiles {
			if !valid[j] {
				continue
			}
			diff := times[i].Sub(times[j])
			if diff < 0 {
				diff = -diff
			}
			if diff <= 120*time.Second {
				near++
			}
		}
		if near >= 3 {
			bulk[i] = true
		}
	}
	for i := range profiles {
		if !bulk[i] {
			continue
		}
		if profiles[i].LastProfileWriteAt != "" && profiles[i].LastProfileWriteAt < profiles[i].LastUseAt {
			profiles[i].LastUseAt = profiles[i].LastProfileWriteAt
		}
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
