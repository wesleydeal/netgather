package intune

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wesleydeal/netgather/internal/config"
	"github.com/wesleydeal/netgather/internal/ingest"
)

const (
	AgentName      = "intune-graph"
	AgentVersion   = "v1.0"
	ExternalSource = "intune"

	defaultGraphBase = "https://graph.microsoft.com/v1.0"
	deviceSelect     = "id,deviceName,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,managedDeviceOwnerType,complianceState,isEncrypted,azureADRegistered,azureADDeviceId,serialNumber,manufacturer,model,wiFiMacAddress,ethernetMacAddress,userPrincipalName,lastSyncDateTime,enrolledDateTime,totalStorageSpaceInBytes,freeStorageSpaceInBytes,deviceCategoryDisplayName,userId"
)

// ManagedDevice mirrors the subset of Microsoft Graph's deviceManagement/managedDevices entity we consume.
type ManagedDevice struct {
	ID                        string `json:"id"`
	DeviceName                string `json:"deviceName"`
	OperatingSystem           string `json:"operatingSystem"`
	OSVersion                 string `json:"osVersion"`
	ManagementAgent           string `json:"managementAgent"`
	DeviceEnrollmentType      string `json:"deviceEnrollmentType"`
	ManagedDeviceOwnerType    string `json:"managedDeviceOwnerType"`
	ComplianceState           string `json:"complianceState"`
	IsEncrypted               *bool  `json:"isEncrypted"`
	AzureADRegistered         *bool  `json:"azureADRegistered"`
	AzureADDeviceID           string `json:"azureADDeviceId"`
	SerialNumber              string `json:"serialNumber"`
	Manufacturer              string `json:"manufacturer"`
	Model                     string `json:"model"`
	WiFiMACAddress            string `json:"wiFiMacAddress"`
	EthernetMACAddress        string `json:"ethernetMacAddress"`
	UserPrincipalName         string `json:"userPrincipalName"`
	UserID                    string `json:"userId"`
	LastSyncDateTime          string `json:"lastSyncDateTime"`
	EnrolledDateTime          string `json:"enrolledDateTime"`
	TotalStorageSpaceInBytes  int64  `json:"totalStorageSpaceInBytes"`
	FreeStorageSpaceInBytes   int64  `json:"freeStorageSpaceInBytes"`
	DeviceCategoryDisplayName string `json:"deviceCategoryDisplayName"`
}

// SyncState reflects the latest background or manual Intune sync attempt.
type SyncState struct {
	LastAttemptAt  string
	LastSuccessAt  string
	LastError      string
	DevicesSeen    int
	DevicesSynced  int
	DevicesSkipped int
}

// Poller periodically pulls MDM-managed devices from Microsoft Graph Intune API.
type Poller struct {
	cfg          config.Config
	db           *sql.DB
	logger       *slog.Logger
	httpClient   *http.Client
	TokenURL     string
	GraphBaseURL string

	mu          sync.Mutex
	running     bool
	cachedToken string
	tokenExpiry time.Time
}

func NewPoller(cfg config.Config, db *sql.DB, logger *slog.Logger) *Poller {
	tokenURL := ""
	if cfg.IntuneTenantID != "" {
		tokenURL = fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", url.PathEscape(cfg.IntuneTenantID))
	}
	return &Poller{
		cfg:          cfg,
		db:           db,
		logger:       logger,
		httpClient:   &http.Client{Timeout: 30 * time.Second},
		TokenURL:     tokenURL,
		GraphBaseURL: defaultGraphBase,
	}
}

func (p *Poller) Configured() bool {
	return p.cfg.IntuneConfigured()
}

// Start launches the periodic Intune sync loop until ctx is canceled.
func (p *Poller) Start(ctx context.Context) {
	if !p.Configured() {
		p.logger.Info("intune sync disabled (missing credentials)")
		return
	}
	if p.cfg.IntunePollIntervalMin <= 0 {
		p.logger.Info("intune sync disabled (interval <= 0)")
		return
	}
	interval := time.Duration(p.cfg.IntunePollIntervalMin) * time.Minute
	p.logger.Info("intune poller started", "interval", interval.String())

	// Initial pass shortly after startup.
	timer := time.NewTimer(20 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
		if err := p.SyncOnce(ctx); err != nil {
			p.logger.Warn("intune sync failed", "err", err)
		}
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := p.SyncOnce(ctx); err != nil {
				p.logger.Warn("intune sync failed", "err", err)
			}
		}
	}
}

// TriggerAsync starts a non-blocking Intune sync if one is not already running.
func (p *Poller) TriggerAsync(parentCtx context.Context) bool {
	if !p.Configured() {
		return false
	}
	p.mu.Lock()
	if p.running {
		p.mu.Unlock()
		return false
	}
	p.mu.Unlock()

	go func() {
		if err := p.SyncOnce(parentCtx); err != nil {
			p.logger.Warn("manual intune sync failed", "err", err)
		}
	}()
	return true
}

// GetSyncState reads the latest Intune sync status row.
func GetSyncState(ctx context.Context, db *sql.DB) SyncState {
	var s SyncState
	_ = db.QueryRowContext(ctx, `
		SELECT COALESCE(last_attempt_at,''), COALESCE(last_success_at,''), COALESCE(last_error,''),
		       devices_seen, devices_synced, devices_skipped
		FROM intune_sync_state WHERE id = 1`).Scan(
		&s.LastAttemptAt, &s.LastSuccessAt, &s.LastError,
		&s.DevicesSeen, &s.DevicesSynced, &s.DevicesSkipped,
	)
	return s
}

func (p *Poller) SyncOnce(ctx context.Context) error {
	if !p.Configured() {
		return errors.New("intune credentials not configured")
	}
	p.mu.Lock()
	if p.running {
		p.mu.Unlock()
		return errors.New("intune sync already in progress")
	}
	p.running = true
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.running = false
		p.mu.Unlock()
	}()

	now := time.Now().UTC().Format(time.RFC3339)
	devices, err := p.fetchManagedDevices(ctx)
	if err != nil {
		p.recordSyncError(ctx, now, err.Error())
		return err
	}

	rules, err := ingest.LoadUserAliasRules(ctx, p.db)
	if err != nil {
		p.recordSyncError(ctx, now, err.Error())
		return fmt.Errorf("load user aliases: %w", err)
	}

	synced := 0
	skipped := 0
	for _, d := range devices {
		if !isIncludedDevice(d) {
			skipped++
			continue
		}
		if err := p.upsertDevice(ctx, d, rules, now); err != nil {
			p.logger.Warn("intune device upsert failed", "device", d.DeviceName, "intune_id", d.ID, "err", err)
			skipped++
			continue
		}
		synced++
	}

	_, err = p.db.ExecContext(ctx, `
		INSERT INTO intune_sync_state (id, last_attempt_at, last_success_at, last_error, devices_seen, devices_synced, devices_skipped)
		VALUES (1, ?, ?, '', ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			last_attempt_at = excluded.last_attempt_at,
			last_success_at = excluded.last_success_at,
			last_error = '',
			devices_seen = excluded.devices_seen,
			devices_synced = excluded.devices_synced,
			devices_skipped = excluded.devices_skipped`,
		now, now, len(devices), synced, skipped,
	)
	if err == nil {
		p.logger.Info("intune sync completed", "seen", len(devices), "synced", synced, "skipped", skipped)
	}
	return err
}

func (p *Poller) recordSyncError(ctx context.Context, attemptedAt, msg string) {
	if len(msg) > 500 {
		msg = msg[:500]
	}
	_, _ = p.db.ExecContext(ctx, `
		INSERT INTO intune_sync_state (id, last_attempt_at, last_error)
		VALUES (1, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			last_attempt_at = excluded.last_attempt_at,
			last_error = excluded.last_error`, attemptedAt, msg)
}

func (p *Poller) accessToken(ctx context.Context) (string, error) {
	p.mu.Lock()
	if p.cachedToken != "" && time.Now().Before(p.tokenExpiry) {
		tok := p.cachedToken
		p.mu.Unlock()
		return tok, nil
	}
	p.mu.Unlock()

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", p.cfg.IntuneClientID)
	form.Set("client_secret", p.cfg.IntuneClientSecret)
	form.Set("scope", "https://graph.microsoft.com/.default")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("request entra token: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("entra token HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tokResp); err != nil {
		return "", fmt.Errorf("decode entra token: %w", err)
	}
	if tokResp.AccessToken == "" {
		return "", errors.New("entra token response missing access_token")
	}
	ttl := time.Duration(tokResp.ExpiresIn-120) * time.Second
	if ttl < time.Minute {
		ttl = time.Minute
	}
	p.mu.Lock()
	p.cachedToken = tokResp.AccessToken
	p.tokenExpiry = time.Now().Add(ttl)
	p.mu.Unlock()
	return tokResp.AccessToken, nil
}

func (p *Poller) fetchManagedDevices(ctx context.Context) ([]ManagedDevice, error) {
	tok, err := p.accessToken(ctx)
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	// Do NOT use $filter=managementAgent ne 'msSense': Microsoft Graph's managedDevices
	// endpoint has a quirk where `ne 'msSense'` returns ONLY msSense records. Filter client-side.
	q.Set("$top", "100")
	q.Set("$select", deviceSelect)
	nextURL := strings.TrimRight(p.GraphBaseURL, "/") + "/deviceManagement/managedDevices?" + q.Encode()

	var out []ManagedDevice
	for pages := 0; nextURL != "" && pages < 100; pages++ {
		body, err := p.graphGet(ctx, nextURL, tok)
		if err != nil {
			return nil, err
		}
		var page struct {
			Value    []ManagedDevice `json:"value"`
			NextLink string          `json:"@odata.nextLink"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("decode managedDevices: %w", err)
		}
		out = append(out, page.Value...)
		nextURL = page.NextLink
	}
	return out, nil
}

func (p *Poller) graphGet(ctx context.Context, targetURL, bearer string) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Accept", "application/json")

		resp, err := p.httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return body, nil
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			wait := 2 * time.Second
			if ra := strings.TrimSpace(resp.Header.Get("Retry-After")); ra != "" {
				if secs, err := strconv.Atoi(ra); err == nil && secs > 0 && secs <= 30 {
					wait = time.Duration(secs) * time.Second
				}
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(wait):
			}
			lastErr = fmt.Errorf("graph HTTP %d", resp.StatusCode)
			continue
		}
		return nil, fmt.Errorf("graph HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil, lastErr
}

// isIncludedDevice filters out Microsoft Defender-only (msSense) and non-MDM records.
func isIncludedDevice(d ManagedDevice) bool {
	if strings.TrimSpace(d.ID) == "" || strings.TrimSpace(d.DeviceName) == "" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(d.ManagementAgent)) {
	case "mdm", "easmdm", "configurationmanagerclientmdm", "configurationmanagerclientmdmeas":
	default:
		return false
	}
	// Exclude Windows devices explicitly not Entra-registered.
	if strings.EqualFold(d.OperatingSystem, "windows") && d.AzureADRegistered != nil && !*d.AzureADRegistered {
		return false
	}
	return true
}

func (p *Poller) upsertDevice(ctx context.Context, d ManagedDevice, rules []ingest.UserAliasRule, now string) error {
	hostname := strings.TrimSpace(d.DeviceName)
	serial := cleanSerial(d.SerialNumber)
	aadID := strings.ToLower(strings.TrimSpace(d.AzureADDeviceID))
	extID := strings.ToLower(strings.TrimSpace(d.ID))
	platform := mapPlatform(d.OperatingSystem)
	osName, osBuild := formatOS(d.OperatingSystem, d.OSVersion)
	role := inferRole(hostname, d.OperatingSystem, d.Model, d.DeviceCategoryDisplayName)
	ethMAC := normalizeMAC(d.EthernetMACAddress)
	wifiMAC := normalizeMAC(d.WiFiMACAddress)
	primaryMAC := ethMAC
	if primaryMAC == "" {
		primaryMAC = wifiMAC
	}
	rawUser := strings.TrimSpace(d.UserPrincipalName)
	canonUser := ingest.CanonicalizeUser(rawUser, rules)

	var encSQL sql.NullInt64
	if d.IsEncrypted != nil {
		encSQL.Valid = true
		if *d.IsEncrypted {
			encSQL.Int64 = 1
		}
	}
	syncAt := parseRFC3339OrFallback(d.LastSyncDateTime, now)
	firstAt := parseRFC3339OrFallback(d.EnrolledDateTime, syncAt)
	compState := strings.ToLower(strings.TrimSpace(d.ComplianceState))
	ownership := strings.ToLower(strings.TrimSpace(d.ManagedDeviceOwnerType))
	category := strings.TrimSpace(d.DeviceCategoryDisplayName)
	mfg := strings.TrimSpace(d.Manufacturer)
	model := strings.TrimSpace(d.Model)

	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	devID, agentName, existingLastSeen, found, err := findMatchingDevice(ctx, tx, extID, aadID, serial, hostname)
	if err != nil {
		return err
	}

	if found {
		isIntuneOnly := agentName == "" || agentName == AgentName
		if isIntuneOnly {
			lastSeen := syncAt
			if existingLastSeen != "" && existingLastSeen > syncAt {
				lastSeen = existingLastSeen
			}
			_, err = tx.ExecContext(ctx, `
				UPDATE devices SET
					hostname = ?,
					serial = COALESCE(NULLIF(?, ''), serial),
					platform = ?,
					manufacturer = COALESCE(NULLIF(?, ''), manufacturer),
					model = COALESCE(NULLIF(?, ''), model),
					os_name = ?,
					os_version = ?,
					os_build = ?,
					primary_mac = COALESCE(NULLIF(?, ''), primary_mac),
					primary_user_computed = COALESCE(NULLIF(?, ''), primary_user_computed),
					disk_total_bytes = CASE WHEN ? > 0 THEN ? ELSE disk_total_bytes END,
					disk_free_bytes = CASE WHEN ? > 0 THEN ? ELSE disk_free_bytes END,
					external_source = ?,
					external_device_id = ?,
					azure_ad_device_id = COALESCE(NULLIF(?, ''), azure_ad_device_id),
					intune_compliance_state = ?,
					intune_encrypted = ?,
					intune_last_sync_at = ?,
					ownership = ?,
					device_category = ?,
					agent_name = ?,
					agent_version = ?,
					last_seen_at = ?
				WHERE id = ?`,
				hostname, serial, platform, mfg, model,
				nullIfEmpty(osName), nullIfEmpty(strings.TrimSpace(d.OSVersion)), nullIfEmpty(osBuild),
				primaryMAC, rawUser,
				d.TotalStorageSpaceInBytes, d.TotalStorageSpaceInBytes,
				d.FreeStorageSpaceInBytes, d.FreeStorageSpaceInBytes,
				ExternalSource, extID, aadID, compState, encSQL, syncAt, ownership, category,
				AgentName, AgentVersion, lastSeen, devID,
			)
			if err != nil {
				return err
			}
			if err := upsertIntuneNICs(ctx, tx, devID, ethMAC, wifiMAC, syncAt); err != nil {
				return err
			}
			if rawUser != "" {
				if err := upsertIntuneProfile(ctx, tx, devID, rawUser, canonUser, d.UserID, syncAt); err != nil {
					return err
				}
			}
		} else {
			// Device already reports via a local collector; enrich Intune metadata only.
			_, err = tx.ExecContext(ctx, `
				UPDATE devices SET
					serial = CASE WHEN serial IS NULL OR serial = '' THEN NULLIF(?, '') ELSE serial END,
					manufacturer = CASE WHEN manufacturer IS NULL OR manufacturer = '' THEN NULLIF(?, '') ELSE manufacturer END,
					model = CASE WHEN model IS NULL OR model = '' THEN NULLIF(?, '') ELSE model END,
					primary_user_computed = CASE WHEN primary_user_computed IS NULL OR primary_user_computed = '' THEN NULLIF(?, '') ELSE primary_user_computed END,
					external_source = ?,
					external_device_id = ?,
					azure_ad_device_id = COALESCE(NULLIF(?, ''), azure_ad_device_id),
					intune_compliance_state = ?,
					intune_encrypted = ?,
					intune_last_sync_at = ?,
					ownership = ?,
					device_category = ?
				WHERE id = ?`,
				serial, mfg, model, rawUser,
				ExternalSource, extID, aadID, compState, encSQL, syncAt, ownership, category, devID,
			)
			if err != nil {
				return err
			}
		}
		return tx.Commit()
	}

	// Insert new Intune-only device.
	devID = newID()
	_, err = tx.ExecContext(ctx, `
		INSERT INTO devices (
			id, serial, hostname, domain_joined, platform, is_virtual,
			manufacturer, model, os_name, os_version, os_build, role_detected,
			primary_user_computed, primary_mac, disk_total_bytes, disk_free_bytes,
			external_source, external_device_id, azure_ad_device_id,
			intune_compliance_state, intune_encrypted, intune_last_sync_at,
			ownership, device_category, agent_name, agent_version,
			first_seen_at, last_seen_at
		) VALUES (?, ?, ?, 0, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		devID, nullIfEmpty(serial), hostname, platform,
		nullIfEmpty(mfg), nullIfEmpty(model), nullIfEmpty(osName), nullIfEmpty(strings.TrimSpace(d.OSVersion)), nullIfEmpty(osBuild), role,
		nullIfEmpty(rawUser), nullIfEmpty(primaryMAC), d.TotalStorageSpaceInBytes, d.FreeStorageSpaceInBytes,
		ExternalSource, extID, aadID,
		compState, encSQL, syncAt,
		ownership, category, AgentName, AgentVersion,
		firstAt, syncAt,
	)
	if err != nil {
		return err
	}
	if err := upsertIntuneNICs(ctx, tx, devID, ethMAC, wifiMAC, syncAt); err != nil {
		return err
	}
	if rawUser != "" {
		if err := upsertIntuneProfile(ctx, tx, devID, rawUser, canonUser, d.UserID, syncAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func findMatchingDevice(ctx context.Context, tx *sql.Tx, extID, aadID, serial, hostname string) (id, agentName, lastSeen string, found bool, err error) {
	if extID != "" {
		err = tx.QueryRowContext(ctx, `SELECT id, COALESCE(agent_name,''), last_seen_at FROM devices WHERE external_device_id = ? LIMIT 1`, extID).Scan(&id, &agentName, &lastSeen)
		if err == nil {
			return id, agentName, lastSeen, true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return "", "", "", false, err
		}
	}
	if aadID != "" {
		err = tx.QueryRowContext(ctx, `SELECT id, COALESCE(agent_name,''), last_seen_at FROM devices WHERE azure_ad_device_id = ? LIMIT 1`, aadID).Scan(&id, &agentName, &lastSeen)
		if err == nil {
			return id, agentName, lastSeen, true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return "", "", "", false, err
		}
	}
	if serial != "" {
		err = tx.QueryRowContext(ctx, `SELECT id, COALESCE(agent_name,''), last_seen_at FROM devices WHERE upper(serial) = upper(?) LIMIT 1`, serial).Scan(&id, &agentName, &lastSeen)
		if err == nil {
			return id, agentName, lastSeen, true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return "", "", "", false, err
		}
	}
	if hostname != "" {
		var existingSerial string
		err = tx.QueryRowContext(ctx, `SELECT id, COALESCE(agent_name,''), last_seen_at, COALESCE(serial,'') FROM devices WHERE lower(hostname) = lower(?) LIMIT 1`, hostname).Scan(&id, &agentName, &lastSeen, &existingSerial)
		if err == nil {
			es := cleanSerial(existingSerial)
			if serial == "" || es == "" || strings.EqualFold(es, serial) {
				return id, agentName, lastSeen, true, nil
			}
			return "", "", "", false, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return "", "", "", false, err
		}
	}
	return "", "", "", false, nil
}

func upsertIntuneNICs(ctx context.Context, tx *sql.Tx, devID, ethMAC, wifiMAC, seenAt string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM device_nics WHERE device_id = ?`, devID); err != nil {
		return err
	}
	if ethMAC != "" {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO device_nics (device_id, name, mac_normalized, adapter_type, is_virtual, link_up, last_seen_at)
			VALUES (?, 'Ethernet (Intune)', ?, 'ethernet', 0, 1, ?)`, devID, ethMAC, seenAt); err != nil {
			return err
		}
	}
	if wifiMAC != "" {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO device_nics (device_id, name, mac_normalized, adapter_type, is_virtual, link_up, last_seen_at)
			VALUES (?, 'Wi-Fi (Intune)', ?, 'wifi', 0, 1, ?)`, devID, wifiMAC, seenAt); err != nil {
			return err
		}
	}
	return nil
}

func upsertIntuneProfile(ctx context.Context, tx *sql.Tx, devID, rawUser, canonUser, userID, seenAt string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM device_profiles WHERE device_id = ?`, devID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO device_profiles (device_id, username, canonical_user, sid, last_use_at, recent_logon_count, is_ignored)
		VALUES (?, ?, ?, ?, ?, 0, 0)`, devID, rawUser, canonUser, nullIfEmpty(strings.TrimSpace(userID)), seenAt)
	return err
}

func cleanSerial(raw string) string {
	s := strings.TrimSpace(raw)
	switch strings.ToLower(s) {
	case "", "to be filled by o.e.m.", "default string", "defaultstring", "system serial number", "none", "0", "0123456789":
		return ""
	}
	return s
}

func normalizeMAC(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') {
			b.WriteRune(r)
		}
	}
	s := b.String()
	if len(s) != 12 || s == "000000000000" || s == "ffffffffffff" {
		return ""
	}
	return s[0:2] + ":" + s[2:4] + ":" + s[4:6] + ":" + s[6:8] + ":" + s[8:10] + ":" + s[10:12]
}

func mapPlatform(osName string) string {
	switch strings.ToLower(strings.TrimSpace(osName)) {
	case "windows":
		return "windows"
	case "macos", "mac os x", "osx":
		return "macos"
	case "ios", "ipados":
		return "ios"
	case "android", "android enterprise":
		return "android"
	case "linux":
		return "linux"
	default:
		if strings.TrimSpace(osName) == "" {
			return "unknown"
		}
		return strings.ToLower(strings.TrimSpace(osName))
	}
}

func formatOS(osName, osVer string) (string, string) {
	name := strings.TrimSpace(osName)
	ver := strings.TrimSpace(osVer)
	if strings.EqualFold(name, "windows") {
		parts := strings.Split(ver, ".")
		build := ""
		if len(parts) >= 3 {
			build = parts[2]
			if n, err := strconv.Atoi(build); err == nil && n >= 22000 {
				return "Microsoft Windows 11", build
			}
			return "Microsoft Windows 10", build
		}
		return "Microsoft Windows", build
	}
	if name == "" {
		return "Unknown", ""
	}
	return name, ver
}

func inferRole(hostname, osName, model, category string) string {
	h := strings.ToLower(hostname)
	m := strings.ToLower(model)
	c := strings.ToLower(category)
	if strings.EqualFold(osName, "ios") || strings.Contains(m, "ipad") {
		return "tablet"
	}
	if strings.HasPrefix(h, "lpt-") || strings.Contains(c, "laptop") || strings.Contains(m, "laptop") || strings.Contains(m, "notebook") || strings.Contains(m, "macbook") || strings.Contains(m, "latitude") || strings.Contains(m, "thinkpad") || strings.Contains(m, "surface") {
		return "laptop"
	}
	return "desktop"
}

func parseRFC3339OrFallback(raw, fallback string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "0001-01-01") {
		return fallback
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC().Format(time.RFC3339)
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC().Format(time.RFC3339)
	}
	return fallback
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	hx := hex.EncodeToString(b[:])
	return hx[0:8] + "-" + hx[8:12] + "-" + hx[12:16] + "-" + hx[16:20] + "-" + hx[20:32]
}
