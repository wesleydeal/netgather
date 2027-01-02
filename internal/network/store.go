package network

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/wesleydeal/netgather/internal/ingest"
)

const macRetentionDays = 7

// Store manages persistence and correlation queries for switches, APs, and MAC sightings.
type Store struct {
	db *sql.DB
}

func NewStore(db *sql.DB) *Store {
	return &Store{db: db}
}

func (s *Store) ListDevices(ctx context.Context) ([]Device, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, host, kind, profile, port, building, model_hint, enabled,
		       sys_name, sys_descr, model, firmware, uptime_seconds,
		       COALESCE(last_polled_at,''), COALESCE(last_success_at,''), last_error,
		       port_count, up_port_count, mac_count, ap_count, client_count, created_at
		FROM network_devices
		ORDER BY kind DESC, building ASC, CASE WHEN name <> '' THEN lower(name) WHEN sys_name <> '' THEN lower(sys_name) ELSE lower(host) END`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Device
	for rows.Next() {
		var d Device
		var en int
		if err := rows.Scan(
			&d.ID, &d.Name, &d.Host, &d.Kind, &d.Profile, &d.Port, &d.Building, &d.ModelHint, &en,
			&d.SysName, &d.SysDescr, &d.Model, &d.Firmware, &d.UptimeSeconds,
			&d.LastPolledAt, &d.LastSuccessAt, &d.LastError,
			&d.PortCount, &d.UpPortCount, &d.MACCount, &d.APCount, &d.ClientCount, &d.CreatedAt,
		); err != nil {
			return nil, err
		}
		d.Enabled = en == 1
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) GetDevice(ctx context.Context, id int64) (Device, error) {
	var d Device
	var en int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, host, kind, profile, port, building, model_hint, enabled,
		       sys_name, sys_descr, model, firmware, uptime_seconds,
		       COALESCE(last_polled_at,''), COALESCE(last_success_at,''), last_error,
		       port_count, up_port_count, mac_count, ap_count, client_count, created_at
		FROM network_devices WHERE id = ?`, id).Scan(
		&d.ID, &d.Name, &d.Host, &d.Kind, &d.Profile, &d.Port, &d.Building, &d.ModelHint, &en,
		&d.SysName, &d.SysDescr, &d.Model, &d.Firmware, &d.UptimeSeconds,
		&d.LastPolledAt, &d.LastSuccessAt, &d.LastError,
		&d.PortCount, &d.UpPortCount, &d.MACCount, &d.APCount, &d.ClientCount, &d.CreatedAt,
	)
	d.Enabled = en == 1
	return d, err
}

func (s *Store) AddDevice(ctx context.Context, d Device) (int64, error) {
	d.Host = strings.TrimSpace(d.Host)
	d.Name = strings.TrimSpace(d.Name)
	d.Building = strings.TrimSpace(d.Building)
	d.ModelHint = strings.TrimSpace(d.ModelHint)
	d.Profile = strings.ToLower(strings.TrimSpace(d.Profile))
	if d.Profile == "" {
		d.Profile = "default"
	}
	if d.Kind != KindSwitch && d.Kind != KindSmartZone {
		return 0, fmt.Errorf("invalid kind %q", d.Kind)
	}
	if d.Host == "" {
		return 0, fmt.Errorf("host is required")
	}
	if d.Port < 0 || d.Port > 65535 {
		return 0, fmt.Errorf("invalid port %d", d.Port)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO network_devices (name, host, kind, profile, port, building, model_hint, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)`,
		d.Name, d.Host, d.Kind, d.Profile, d.Port, d.Building, d.ModelHint, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) DeleteDevice(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM network_devices WHERE id = ?`, id)
	return err
}

func (s *Store) ToggleDevice(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE network_devices SET enabled = CASE WHEN enabled = 1 THEN 0 ELSE 1 END WHERE id = ?`, id)
	return err
}

func (s *Store) RecordPollError(ctx context.Context, id int64, errMsg string) {
	if len(errMsg) > 400 {
		errMsg = errMsg[:400]
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, _ = s.db.ExecContext(ctx, `UPDATE network_devices SET last_polled_at = ?, last_error = ? WHERE id = ?`, now, errMsg, id)
}

func (s *Store) SaveSwitchResult(ctx context.Context, deviceID int64, res *SwitchPollResult) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Load known AP MACs first so we can mark switch ports connected to APs as uplinks.
	apNames := make(map[string]string)
	if rows, err := tx.QueryContext(ctx, `SELECT ap_mac, name FROM network_aps`); err == nil {
		for rows.Next() {
			var m, nm string
			if rows.Scan(&m, &nm) == nil && m != "" {
				apNames[m] = nm
			}
		}
		_ = rows.Close()
	}
	apByIf := make(map[int]string)
	for _, sgt := range res.Sightings {
		if nm, ok := apNames[sgt.MAC]; ok {
			apByIf[sgt.IfIndex] = nm
		}
	}

	now := time.Now().UTC().Format(time.RFC3339)
	cutoff := time.Now().UTC().Add(-macRetentionDays * 24 * time.Hour).Format(time.RFC3339)

	// Mark ports with known APs as uplinks and count up ports.
	upCount := 0
	uplinkIf := make(map[int]bool)
	for i := range res.Ports {
		p := &res.Ports[i]
		if apName, ok := apByIf[p.IfIndex]; ok && !p.IsUplink {
			p.IsUplink = true
			if apName != "" {
				p.UplinkReason = "ap:" + apName
			} else {
				p.UplinkReason = "ap"
			}
		}
		if p.IsUplink {
			uplinkIf[p.IfIndex] = true
		}
		if p.LinkUp {
			upCount++
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM network_ports WHERE device_id = ?`, deviceID); err != nil {
		return err
	}
	for _, p := range res.Ports {
		adm, lnk, upl := 0, 0, 0
		if p.AdminUp {
			adm = 1
		}
		if p.LinkUp {
			lnk = 1
		}
		if p.IsUplink {
			upl = 1
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO network_ports (
				device_id, if_index, if_name, if_alias, admin_up, link_up, speed_mbps,
				pvid, vlan_name, is_uplink, uplink_reason, lldp_sys_name, lldp_port_id, lldp_port_desc,
				mac_count, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			deviceID, p.IfIndex, p.IfName, p.IfAlias, adm, lnk, p.SpeedMbps,
			p.PVID, p.VLANName, upl, p.UplinkReason, p.LLDPSysName, p.LLDPPortID, p.LLDPPortDesc,
			p.MACCount, now,
		); err != nil {
			return err
		}
	}

	uniqueMACs := make(map[string]bool)
	for _, sgt := range res.Sightings {
		upl := 0
		if sgt.IsUplink || uplinkIf[sgt.IfIndex] {
			upl = 1
		}
		uniqueMACs[sgt.MAC] = true
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO mac_sightings (
				mac_normalized, source_kind, net_device_id, port_name, if_index, vlan_id,
				ap_mac, ssid, radio, rssi, ip, hostname, is_uplink, port_mac_count,
				first_seen_at, last_seen_at
			) VALUES (?, ?, ?, ?, ?, ?, '', '', '', 0, ?, '', ?, ?, ?, ?)
			ON CONFLICT(mac_normalized, source_kind, net_device_id, port_name) DO UPDATE SET
				if_index = excluded.if_index,
				vlan_id = excluded.vlan_id,
				ip = CASE WHEN excluded.ip <> '' THEN excluded.ip ELSE mac_sightings.ip END,
				is_uplink = excluded.is_uplink,
				port_mac_count = excluded.port_mac_count,
				last_seen_at = excluded.last_seen_at`,
			sgt.MAC, KindSwitch, deviceID, sgt.PortName, sgt.IfIndex, sgt.VLANID,
			sgt.IP, upl, sgt.PortMACCount, now, now,
		); err != nil {
			return err
		}
	}

	for _, arp := range res.ARPEntries {
		if arp.MAC == "" || arp.IP == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO mac_arp (mac_normalized, ip, source_switch_id, last_seen_at)
			VALUES (?, ?, ?, ?)
			ON CONFLICT(mac_normalized) DO UPDATE SET
				ip = excluded.ip,
				source_switch_id = excluded.source_switch_id,
				last_seen_at = excluded.last_seen_at`,
			arp.MAC, arp.IP, deviceID, now,
		); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM mac_arp WHERE last_seen_at < ?`, cutoff); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM mac_sightings WHERE source_kind = 'switch' AND net_device_id = ? AND last_seen_at < ?`, deviceID, cutoff); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE network_devices
		SET sys_name = ?, sys_descr = ?, model = ?, firmware = ?, uptime_seconds = ?,
		    last_polled_at = ?, last_success_at = ?, last_error = '',
		    port_count = ?, up_port_count = ?, mac_count = ?
		WHERE id = ?`,
		res.SysName, res.SysDescr, res.Model, res.Firmware, res.UptimeSeconds,
		now, now, len(res.Ports), upCount, len(uniqueMACs), deviceID,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SaveSmartZoneResult(ctx context.Context, controllerID int64, res *SmartZonePollResult) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC().Format(time.RFC3339)
	cutoff := time.Now().UTC().Add(-macRetentionDays * 24 * time.Hour).Format(time.RFC3339)

	if _, err := tx.ExecContext(ctx, `DELETE FROM network_aps WHERE controller_id = ?`, controllerID); err != nil {
		return err
	}
	apNames := make(map[string]string, len(res.APs))
	for _, ap := range res.APs {
		apNames[ap.APMAC] = ap.Name
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO network_aps (
				controller_id, ap_mac, name, model, serial, ip, zone_name, ap_group, status, firmware, client_count, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			controllerID, ap.APMAC, ap.Name, ap.Model, ap.Serial, ap.IP, ap.ZoneName, ap.APGroup, ap.Status, ap.Firmware, ap.ClientCount, now,
		); err != nil {
			return err
		}
	}

	// Mark switch ports carrying any newly discovered AP MACs as uplinks.
	for mac, nm := range apNames {
		reason := "ap"
		if nm != "" {
			reason = "ap:" + nm
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE network_ports
			SET is_uplink = 1, uplink_reason = CASE WHEN uplink_reason = '' THEN ? ELSE uplink_reason END
			WHERE (device_id, if_index) IN (
				SELECT net_device_id, if_index FROM mac_sightings
				WHERE source_kind = 'switch' AND mac_normalized = ?
			)`, reason, mac); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE mac_sightings SET is_uplink = 1
			WHERE source_kind = 'switch' AND (net_device_id, if_index) IN (
				SELECT net_device_id, if_index FROM mac_sightings
				WHERE source_kind = 'switch' AND mac_normalized = ?
			)`, mac); err != nil {
			return err
		}
	}

	for _, sgt := range res.Sightings {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO mac_sightings (
				mac_normalized, source_kind, net_device_id, port_name, if_index, vlan_id,
				ap_mac, ssid, radio, rssi, ip, hostname, is_uplink, port_mac_count,
				first_seen_at, last_seen_at
			) VALUES (?, 'wireless', ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, 0, 1, ?, ?)
			ON CONFLICT(mac_normalized, source_kind, net_device_id, port_name) DO UPDATE SET
				vlan_id = excluded.vlan_id,
				ap_mac = excluded.ap_mac,
				ssid = excluded.ssid,
				radio = excluded.radio,
				rssi = excluded.rssi,
				ip = excluded.ip,
				hostname = excluded.hostname,
				last_seen_at = excluded.last_seen_at`,
			sgt.MAC, controllerID, sgt.PortName, sgt.VLANID,
			sgt.APMAC, sgt.SSID, sgt.Radio, sgt.RSSI, sgt.IP, sgt.Hostname, now, now,
		); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM mac_sightings WHERE source_kind = 'wireless' AND net_device_id = ? AND last_seen_at < ?`, controllerID, cutoff); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE network_devices
		SET model = ?, firmware = ?, last_polled_at = ?, last_success_at = ?, last_error = '',
		    ap_count = ?, client_count = ?
		WHERE id = ?`,
		res.Model, res.Firmware, now, now, len(res.APs), len(res.Sightings), controllerID,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListPorts(ctx context.Context, deviceID int64) ([]Port, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, device_id, if_index, if_name, if_alias, admin_up, link_up, speed_mbps,
		       pvid, vlan_name, is_uplink, uplink_reason, lldp_sys_name, lldp_port_id, lldp_port_desc,
		       mac_count, updated_at
		FROM network_ports WHERE device_id = ?`, deviceID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Port
	for rows.Next() {
		var p Port
		var adm, lnk, upl int
		if err := rows.Scan(
			&p.ID, &p.DeviceID, &p.IfIndex, &p.IfName, &p.IfAlias, &adm, &lnk, &p.SpeedMbps,
			&p.PVID, &p.VLANName, &upl, &p.UplinkReason, &p.LLDPSysName, &p.LLDPPortID, &p.LLDPPortDesc,
			&p.MACCount, &p.UpdatedAt,
		); err != nil {
			return nil, err
		}
		p.AdminUp = adm == 1
		p.LinkUp = lnk == 1
		p.IsUplink = upl == 1
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sortPorts(out)
	return out, nil
}

func (s *Store) ListAPs(ctx context.Context, controllerID int64) ([]AP, error) {
	query := `
		SELECT a.id, a.controller_id, COALESCE(NULLIF(nd.name,''), NULLIF(nd.sys_name,''), nd.host),
		       a.ap_mac, a.name, a.model, a.serial, a.ip, a.zone_name, a.ap_group, a.status, a.firmware, a.client_count, a.updated_at
		FROM network_aps a
		JOIN network_devices nd ON nd.id = a.controller_id`
	var args []any
	if controllerID > 0 {
		query += ` WHERE a.controller_id = ?`
		args = append(args, controllerID)
	}
	query += ` ORDER BY lower(a.zone_name), lower(a.name), a.ap_mac`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var out []AP
	var macs []string
	for rows.Next() {
		var a AP
		if err := rows.Scan(&a.ID, &a.ControllerID, &a.ControllerName, &a.APMAC, &a.Name, &a.Model, &a.Serial, &a.IP, &a.ZoneName, &a.APGroup, &a.Status, &a.Firmware, &a.ClientCount, &a.UpdatedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, a)
		macs = append(macs, a.APMAC)
	}
	rowsErr := rows.Err()
	_ = rows.Close()
	if rowsErr != nil {
		return nil, rowsErr
	}

	// Best-effort switch port lookup for each AP MAC (prefers edge ports with fewest MACs).
	if len(macs) > 0 {
		locs, _ := s.ResolveMACLocations(ctx, macs)
		for i := range out {
			if loc, ok := locs[out[i].APMAC]; ok && loc.SourceKind == KindSwitch {
				out[i].SwitchID = loc.NetDeviceID
				out[i].SwitchName = loc.NetDeviceName
				out[i].SwitchPort = loc.PortName
			}
		}
	}
	return out, nil
}

// ResolveMACLocations returns the best attachment point per normalized MAC.
// Preference order:
//  1. Active wireless AP association (within 2h)
//  2. Non-uplink switch access port (most recent, then lowest port_mac_count)
//  3. Fallback uplink sighting (only if no non-uplink sighting exists)
func (s *Store) ResolveMACLocations(ctx context.Context, macs []string) (map[string]LocationMatch, error) {
	out := make(map[string]LocationMatch)
	if len(macs) == 0 {
		return out, nil
	}
	normSet := make(map[string]bool, len(macs))
	args := make([]any, 0, len(macs))
	for _, m := range macs {
		n := ingest.NormalizeMAC(m)
		if n != "" && !normSet[n] {
			normSet[n] = true
			args = append(args, n)
		}
	}
	if len(args) == 0 {
		return out, nil
	}

	// Query in chunks so SQLite parameter limits are never approached.
	recentWireless := time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339)
	const chunk = 400
	for start := 0; start < len(args); start += chunk {
		end := start + chunk
		if end > len(args) {
			end = len(args)
		}
		ph := strings.Repeat("?,", end-start)
		ph = ph[:len(ph)-1]
		q := fmt.Sprintf(`
			SELECT s.mac_normalized, s.source_kind, s.net_device_id,
			       COALESCE(NULLIF(nd.name,''), NULLIF(nd.sys_name,''), nd.host),
			       s.port_name, s.vlan_id, s.ssid, s.radio, s.rssi,
			       COALESCE(NULLIF(s.ip,''), COALESCE(a.ip,'')),
			       s.is_uplink, s.port_mac_count, s.last_seen_at
			FROM mac_sightings s
			JOIN network_devices nd ON nd.id = s.net_device_id
			LEFT JOIN mac_arp a ON a.mac_normalized = s.mac_normalized
			WHERE s.mac_normalized IN (%s)`, ph)
		rows, err := s.db.QueryContext(ctx, q, args[start:end]...)
		if err != nil {
			return nil, err
		}
		type cand struct {
			loc          LocationMatch
			isUplink     bool
			portMACCount int
			score        int
		}
		best := make(map[string]cand)
		for rows.Next() {
			var c cand
			var upl int
			if err := rows.Scan(
				&c.loc.MAC, &c.loc.SourceKind, &c.loc.NetDeviceID, &c.loc.NetDeviceName,
				&c.loc.PortName, &c.loc.VLANID, &c.loc.SSID, &c.loc.Radio, &c.loc.RSSI,
				&c.loc.IP, &upl, &c.portMACCount, &c.loc.LastSeenAt,
			); err != nil {
				_ = rows.Close()
				return nil, err
			}
			c.isUplink = upl == 1
			// Higher score wins.
			switch {
			case c.loc.SourceKind == "wireless" && c.loc.LastSeenAt >= recentWireless:
				c.score = 400
			case c.loc.SourceKind == KindSwitch && !c.isUplink:
				c.score = 300
			case c.loc.SourceKind == "wireless":
				c.score = 200
			default:
				c.score = 100
			}
			prev, exists := best[c.loc.MAC]
			replace := !exists ||
				c.score > prev.score ||
				(c.score == prev.score && c.portMACCount < prev.portMACCount) ||
				(c.score == prev.score && c.portMACCount == prev.portMACCount && c.loc.LastSeenAt > prev.loc.LastSeenAt)
			if replace {
				best[c.loc.MAC] = c
			}
		}
		rowsErr := rows.Err()
		_ = rows.Close()
		if rowsErr != nil {
			return nil, rowsErr
		}
		for mac, c := range best {
			if c.loc.SourceKind == "wireless" {
				if c.loc.SSID != "" {
					c.loc.ShortLabel = fmt.Sprintf("%s (%s)", c.loc.PortName, c.loc.SSID)
				} else {
					c.loc.ShortLabel = c.loc.PortName
				}
			} else {
				c.loc.ShortLabel = fmt.Sprintf("%s · %s", c.loc.NetDeviceName, c.loc.PortName)
			}
			out[mac] = c.loc
		}
	}
	return out, nil
}

// LookupARPIPs returns the latest known IPv4 per normalized MAC from switch ARP tables.
func (s *Store) LookupARPIPs(ctx context.Context, macs []string) (map[string]string, error) {
	out := make(map[string]string)
	if len(macs) == 0 {
		return out, nil
	}
	normSet := make(map[string]bool, len(macs))
	args := make([]any, 0, len(macs))
	for _, m := range macs {
		n := ingest.NormalizeMAC(m)
		if n != "" && !normSet[n] {
			normSet[n] = true
			args = append(args, n)
		}
	}
	if len(args) == 0 {
		return out, nil
	}
	const chunk = 400
	for start := 0; start < len(args); start += chunk {
		end := start + chunk
		if end > len(args) {
			end = len(args)
		}
		ph := strings.Repeat("?,", end-start)
		ph = ph[:len(ph)-1]
		q := fmt.Sprintf(`SELECT mac_normalized, ip FROM mac_arp WHERE mac_normalized IN (%s)`, ph)
		rows, err := s.db.QueryContext(ctx, q, args[start:end]...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var m, ip string
			if err := rows.Scan(&m, &ip); err == nil && ip != "" {
				out[m] = ip
			}
		}
		rowsErr := rows.Err()
		_ = rows.Close()
		if rowsErr != nil {
			return nil, rowsErr
		}
	}
	return out, nil
}

// ListDeviceSightings returns MAC sightings belonging directly to one switch or SmartZone controller,
// enriched with managed device matches, ARP IPs, and IEEE OUI vendors.
func (s *Store) ListDeviceSightings(ctx context.Context, deviceID int64, sourceKind string, limit int) ([]MACSighting, error) {
	if limit <= 0 || limit > 5000 {
		limit = 2000
	}
	query := `
		SELECT s.mac_normalized, s.source_kind, s.net_device_id,
		       COALESCE(NULLIF(nd.name,''), NULLIF(nd.sys_name,''), nd.host),
		       s.port_name, s.if_index, s.vlan_id,
		       s.ap_mac, s.ssid, s.radio, s.rssi, COALESCE(NULLIF(s.ip,''), COALESCE(a.ip,'')), s.hostname, s.is_uplink, s.port_mac_count,
		       s.first_seen_at, s.last_seen_at,
		       COALESCE(d.id, ''), COALESCE(d.hostname, '')
		FROM mac_sightings s
		JOIN network_devices nd ON nd.id = s.net_device_id
		LEFT JOIN mac_arp a ON a.mac_normalized = s.mac_normalized
		LEFT JOIN (
			SELECT mac_normalized, device_id FROM device_nics WHERE mac_normalized <> '' GROUP BY mac_normalized
		) n ON n.mac_normalized = s.mac_normalized
		LEFT JOIN devices d ON d.id = n.device_id
		WHERE s.net_device_id = ?`
	args := []any{deviceID}
	if sourceKind != "" {
		query += ` AND s.source_kind = ?`
		args = append(args, sourceKind)
	}
	query += ` ORDER BY s.is_uplink ASC, s.last_seen_at DESC, s.mac_normalized ASC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []MACSighting
	for rows.Next() {
		var sgt MACSighting
		var upl int
		if err := rows.Scan(
			&sgt.MAC, &sgt.SourceKind, &sgt.NetDeviceID, &sgt.NetDeviceName,
			&sgt.PortName, &sgt.IfIndex, &sgt.VLANID,
			&sgt.APMAC, &sgt.SSID, &sgt.Radio, &sgt.RSSI, &sgt.IP, &sgt.Hostname, &upl, &sgt.PortMACCount,
			&sgt.FirstSeenAt, &sgt.LastSeenAt,
			&sgt.WindowsDeviceID, &sgt.WindowsDeviceHost,
		); err != nil {
			return nil, err
		}
		sgt.IsUplink = upl == 1
		sgt.Vendor = LookupOUI(sgt.MAC)
		out = append(out, sgt)
	}
	return out, rows.Err()
}

// ListPortSightings returns MACs seen on a specific switch port, enriched with managed device matches and ARP IPs.
func (s *Store) ListPortSightings(ctx context.Context, deviceID int64, ifIndex int) ([]MACSighting, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT s.mac_normalized, s.source_kind, s.net_device_id, s.port_name, s.if_index, s.vlan_id,
		       s.ap_mac, s.ssid, s.radio, s.rssi, COALESCE(NULLIF(s.ip,''), COALESCE(a.ip,'')), s.hostname, s.is_uplink, s.port_mac_count,
		       s.first_seen_at, s.last_seen_at,
		       COALESCE(d.id, ''), COALESCE(d.hostname, '')
		FROM mac_sightings s
		LEFT JOIN mac_arp a ON a.mac_normalized = s.mac_normalized
		LEFT JOIN (
			SELECT mac_normalized, device_id FROM device_nics WHERE mac_normalized <> '' GROUP BY mac_normalized
		) n ON n.mac_normalized = s.mac_normalized
		LEFT JOIN devices d ON d.id = n.device_id
		WHERE s.source_kind = 'switch' AND s.net_device_id = ? AND s.if_index = ?
		ORDER BY s.last_seen_at DESC, s.mac_normalized ASC
		LIMIT 200`, deviceID, ifIndex)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []MACSighting
	for rows.Next() {
		var sgt MACSighting
		var upl int
		if err := rows.Scan(
			&sgt.MAC, &sgt.SourceKind, &sgt.NetDeviceID, &sgt.PortName, &sgt.IfIndex, &sgt.VLANID,
			&sgt.APMAC, &sgt.SSID, &sgt.Radio, &sgt.RSSI, &sgt.IP, &sgt.Hostname, &upl, &sgt.PortMACCount,
			&sgt.FirstSeenAt, &sgt.LastSeenAt,
			&sgt.WindowsDeviceID, &sgt.WindowsDeviceHost,
		); err != nil {
			return nil, err
		}
		sgt.IsUplink = upl == 1
		sgt.Vendor = LookupOUI(sgt.MAC)
		out = append(out, sgt)
	}
	return out, rows.Err()
}

// ListEndpoints returns one deduplicated best-location row per unique MAC across
// mac_sightings and mac_arp, filtered by EndpointFilter, along with summary counts.
func (s *Store) ListEndpoints(ctx context.Context, f EndpointFilter) ([]MACSighting, EndpointSummary, error) {
	var sum EndpointSummary
	recentWireless := time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339)

	type cand struct {
		sgt   MACSighting
		score int
	}
	byMAC := make(map[string]cand)

	rows, err := s.db.QueryContext(ctx, `
		SELECT s.mac_normalized, s.source_kind, s.net_device_id,
		       COALESCE(NULLIF(nd.name,''), NULLIF(nd.sys_name,''), nd.host),
		       s.port_name, s.if_index, s.vlan_id, s.ap_mac, s.ssid, s.radio, s.rssi,
		       COALESCE(NULLIF(s.ip,''), COALESCE(a.ip,'')), s.hostname, s.is_uplink, s.port_mac_count,
		       s.first_seen_at, s.last_seen_at,
		       COALESCE(d.id, ''), COALESCE(d.hostname, '')
		FROM mac_sightings s
		JOIN network_devices nd ON nd.id = s.net_device_id
		LEFT JOIN mac_arp a ON a.mac_normalized = s.mac_normalized
		LEFT JOIN (
			SELECT mac_normalized, device_id FROM device_nics WHERE mac_normalized <> '' GROUP BY mac_normalized
		) n ON n.mac_normalized = s.mac_normalized
		LEFT JOIN devices d ON d.id = n.device_id`)
	if err != nil {
		return nil, sum, err
	}
	for rows.Next() {
		var sgt MACSighting
		var upl int
		if err := rows.Scan(
			&sgt.MAC, &sgt.SourceKind, &sgt.NetDeviceID, &sgt.NetDeviceName,
			&sgt.PortName, &sgt.IfIndex, &sgt.VLANID, &sgt.APMAC, &sgt.SSID, &sgt.Radio, &sgt.RSSI,
			&sgt.IP, &sgt.Hostname, &upl, &sgt.PortMACCount, &sgt.FirstSeenAt, &sgt.LastSeenAt,
			&sgt.WindowsDeviceID, &sgt.WindowsDeviceHost,
		); err != nil {
			_ = rows.Close()
			return nil, sum, err
		}
		sgt.IsUplink = upl == 1
		score := 100
		switch {
		case sgt.SourceKind == "wireless" && sgt.LastSeenAt >= recentWireless:
			score = 400
		case sgt.SourceKind == KindSwitch && !sgt.IsUplink:
			score = 300
		case sgt.SourceKind == "wireless":
			score = 200
		}
		prev, exists := byMAC[sgt.MAC]
		replace := !exists ||
			score > prev.score ||
			(score == prev.score && sgt.PortMACCount < prev.sgt.PortMACCount) ||
			(score == prev.score && sgt.PortMACCount == prev.sgt.PortMACCount && sgt.LastSeenAt > prev.sgt.LastSeenAt)
		if replace {
			byMAC[sgt.MAC] = cand{sgt: sgt, score: score}
		}
	}
	rowsErr := rows.Err()
	_ = rows.Close()
	if rowsErr != nil {
		return nil, sum, rowsErr
	}

	// Include ARP-only MACs that have no sighting row yet.
	arpRows, err := s.db.QueryContext(ctx, `
		SELECT a.mac_normalized, a.ip, COALESCE(a.source_switch_id, 0),
		       COALESCE(NULLIF(nd.name,''), NULLIF(nd.sys_name,''), COALESCE(nd.host,'')),
		       a.last_seen_at, COALESCE(d.id, ''), COALESCE(d.hostname, '')
		FROM mac_arp a
		LEFT JOIN network_devices nd ON nd.id = a.source_switch_id
		LEFT JOIN (
			SELECT mac_normalized, device_id FROM device_nics WHERE mac_normalized <> '' GROUP BY mac_normalized
		) n ON n.mac_normalized = a.mac_normalized
		LEFT JOIN devices d ON d.id = n.device_id`)
	if err != nil {
		return nil, sum, err
	}
	for arpRows.Next() {
		var sgt MACSighting
		if err := arpRows.Scan(
			&sgt.MAC, &sgt.IP, &sgt.NetDeviceID, &sgt.NetDeviceName,
			&sgt.LastSeenAt, &sgt.WindowsDeviceID, &sgt.WindowsDeviceHost,
		); err != nil {
			_ = arpRows.Close()
			return nil, sum, err
		}
		if _, exists := byMAC[sgt.MAC]; !exists {
			sgt.SourceKind = "arp"
			sgt.FirstSeenAt = sgt.LastSeenAt
			byMAC[sgt.MAC] = cand{sgt: sgt, score: 50}
		}
	}
	arpErr := arpRows.Err()
	_ = arpRows.Close()
	if arpErr != nil {
		return nil, sum, arpErr
	}

	q := strings.ToLower(strings.TrimSpace(f.Query))
	qStripped := strings.NewReplacer(":", "", "-", "", ".", "").Replace(q)
	scope := strings.ToLower(strings.TrimSpace(f.Scope))
	source := strings.ToLower(strings.TrimSpace(f.Source))
	vlanSet := make(map[int]bool)

	out := make([]MACSighting, 0, len(byMAC))
	for _, c := range byMAC {
		sgt := c.sgt
		sgt.Vendor = LookupOUI(sgt.MAC)

		sum.Total++
		if sgt.WindowsDeviceID != "" {
			sum.Managed++
		} else {
			sum.Unmanaged++
		}
		switch sgt.SourceKind {
		case KindSwitch:
			sum.Wired++
		case "wireless":
			sum.Wireless++
		case "arp":
			sum.ARPOnly++
		}
		if sgt.VLANID > 0 {
			vlanSet[sgt.VLANID] = true
		}

		if scope == "managed" && sgt.WindowsDeviceID == "" {
			continue
		}
		if scope == "unmanaged" && sgt.WindowsDeviceID != "" {
			continue
		}
		if source == "wired" && sgt.SourceKind != KindSwitch {
			continue
		}
		if source == "wireless" && sgt.SourceKind != "wireless" {
			continue
		}
		if source == "arp" && sgt.SourceKind != "arp" {
			continue
		}
		if f.VLAN > 0 && sgt.VLANID != f.VLAN {
			continue
		}
		if f.NetDeviceID > 0 && sgt.NetDeviceID != f.NetDeviceID {
			continue
		}
		if q != "" {
			macNoSep := strings.ReplaceAll(sgt.MAC, ":", "")
			matched := strings.Contains(sgt.MAC, q) ||
				(qStripped != "" && strings.Contains(macNoSep, qStripped)) ||
				strings.Contains(strings.ToLower(sgt.IP), q) ||
				strings.Contains(strings.ToLower(sgt.Vendor), q) ||
				strings.Contains(strings.ToLower(sgt.Hostname), q) ||
				strings.Contains(strings.ToLower(sgt.WindowsDeviceHost), q) ||
				strings.Contains(strings.ToLower(sgt.NetDeviceName), q) ||
				strings.Contains(strings.ToLower(sgt.PortName), q) ||
				strings.Contains(strings.ToLower(sgt.SSID), q) ||
				(sgt.VLANID > 0 && fmt.Sprintf("%d", sgt.VLANID) == q)
			if !matched {
				continue
			}
		}
		out = append(out, sgt)
	}

	sum.VLANs = make([]int, 0, len(vlanSet))
	for v := range vlanSet {
		sum.VLANs = append(sum.VLANs, v)
	}
	sort.Ints(sum.VLANs)

	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeenAt != out[j].LastSeenAt {
			return out[i].LastSeenAt > out[j].LastSeenAt
		}
		if out[i].IP != out[j].IP {
			if out[i].IP == "" {
				return false
			}
			if out[j].IP == "" {
				return true
			}
			return out[i].IP < out[j].IP
		}
		return out[i].MAC < out[j].MAC
	})
	return out, sum, nil
}

// SearchSightings searches MAC sightings by MAC, IP, hostname, port, AP name, or SSID.
func (s *Store) SearchSightings(ctx context.Context, query string, limit int) ([]MACSighting, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil, nil
	}
	if limit <= 0 || limit > 300 {
		limit = 150
	}
	// Strip separators for MAC fragment matching too.
	stripped := strings.NewReplacer(":", "", "-", "", ".", "").Replace(q)
	rows, err := s.db.QueryContext(ctx, `
		SELECT s.mac_normalized, s.source_kind, s.net_device_id,
		       COALESCE(NULLIF(nd.name,''), NULLIF(nd.sys_name,''), nd.host),
		       s.port_name, s.if_index, s.vlan_id, s.ap_mac, s.ssid, s.radio, s.rssi,
		       COALESCE(NULLIF(s.ip,''), COALESCE(a.ip,'')), s.hostname, s.is_uplink, s.port_mac_count, s.first_seen_at, s.last_seen_at,
		       COALESCE(d.id, ''), COALESCE(d.hostname, '')
		FROM mac_sightings s
		JOIN network_devices nd ON nd.id = s.net_device_id
		LEFT JOIN mac_arp a ON a.mac_normalized = s.mac_normalized
		LEFT JOIN (
			SELECT mac_normalized, device_id FROM device_nics WHERE mac_normalized <> '' GROUP BY mac_normalized
		) n ON n.mac_normalized = s.mac_normalized
		LEFT JOIN devices d ON d.id = n.device_id
		WHERE lower(s.mac_normalized) LIKE '%' || ? || '%'
		   OR replace(s.mac_normalized, ':', '') LIKE '%' || ? || '%'
		   OR lower(s.port_name) LIKE '%' || ? || '%'
		   OR lower(COALESCE(NULLIF(s.ip,''), COALESCE(a.ip,''))) LIKE '%' || ? || '%'
		   OR lower(s.hostname) LIKE '%' || ? || '%'
		   OR lower(s.ssid) LIKE '%' || ? || '%'
		   OR lower(COALESCE(d.hostname,'')) LIKE '%' || ? || '%'
		   OR lower(COALESCE(nd.name, nd.sys_name, nd.host)) LIKE '%' || ? || '%'
		ORDER BY s.is_uplink ASC, (s.source_kind = 'wireless') DESC, s.port_mac_count ASC, s.last_seen_at DESC
		LIMIT ?`, q, stripped, q, q, q, q, q, q, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []MACSighting
	for rows.Next() {
		var sgt MACSighting
		var upl int
		if err := rows.Scan(
			&sgt.MAC, &sgt.SourceKind, &sgt.NetDeviceID, &sgt.NetDeviceName,
			&sgt.PortName, &sgt.IfIndex, &sgt.VLANID, &sgt.APMAC, &sgt.SSID, &sgt.Radio, &sgt.RSSI,
			&sgt.IP, &sgt.Hostname, &upl, &sgt.PortMACCount, &sgt.FirstSeenAt, &sgt.LastSeenAt,
			&sgt.WindowsDeviceID, &sgt.WindowsDeviceHost,
		); err != nil {
			return nil, err
		}
		sgt.IsUplink = upl == 1
		sgt.Vendor = LookupOUI(sgt.MAC)
		out = append(out, sgt)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].IsUplink != out[j].IsUplink {
			return !out[i].IsUplink
		}
		return out[i].LastSeenAt > out[j].LastSeenAt
	})
	return out, rows.Err()
}
