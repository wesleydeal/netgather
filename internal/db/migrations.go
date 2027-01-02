package db

import (
	"context"
	"database/sql"
	"fmt"
)

type migration struct {
	version int
	name    string
	sql     string
}

var migrations = []migration{
	{
		version: 1,
		name:    "initial_schema",
		sql: `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version    INTEGER PRIMARY KEY,
	name       TEXT NOT NULL,
	applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
	id                    TEXT PRIMARY KEY,
	smbios_uuid           TEXT,
	serial                TEXT,
	hostname              TEXT NOT NULL,
	fqdn                  TEXT,
	domain                TEXT,
	domain_joined         INTEGER NOT NULL DEFAULT 0,
	platform              TEXT NOT NULL DEFAULT 'windows',
	is_virtual            INTEGER NOT NULL DEFAULT 0,
	manufacturer          TEXT,
	model                 TEXT,
	sku                   TEXT,
	bios_version          TEXT,
	cpu_model             TEXT,
	cpu_cores             INTEGER NOT NULL DEFAULT 0,
	cpu_threads           INTEGER NOT NULL DEFAULT 0,
	ram_bytes             INTEGER NOT NULL DEFAULT 0,
	os_name               TEXT,
	os_version            TEXT,
	os_build              TEXT,
	os_arch               TEXT,
	os_product_type       INTEGER NOT NULL DEFAULT 1,
	os_license_status     TEXT,
	os_license_channel    TEXT,
	boot_mode             TEXT,
	secure_boot           INTEGER,
	last_boot_at          TEXT,
	role_detected         TEXT NOT NULL DEFAULT 'desktop',
	role_override         TEXT,
	room                  TEXT NOT NULL DEFAULT '',
	owner                 TEXT NOT NULL DEFAULT '',
	notes                 TEXT NOT NULL DEFAULT '',
	primary_user_computed TEXT,
	primary_user_override TEXT,
	current_user          TEXT,
	primary_ip            TEXT,
	primary_mac           TEXT,
	disk_total_bytes      INTEGER NOT NULL DEFAULT 0,
	disk_free_bytes       INTEGER NOT NULL DEFAULT 0,
	latest_kb             TEXT,
	latest_kb_date        TEXT,
	time_timezone         TEXT,
	time_source           TEXT,
	time_offset_ms        REAL,
	time_sync_ok          INTEGER,
	retired               INTEGER NOT NULL DEFAULT 0,
	agent_name            TEXT,
	agent_version         TEXT,
	first_seen_at         TEXT NOT NULL,
	last_seen_at          TEXT NOT NULL,
	last_snapshot_hash    TEXT,
	last_snapshot_at      TEXT
);

CREATE INDEX IF NOT EXISTS idx_devices_uuid ON devices(smbios_uuid) WHERE smbios_uuid IS NOT NULL AND smbios_uuid <> '';
CREATE INDEX IF NOT EXISTS idx_devices_serial ON devices(serial) WHERE serial IS NOT NULL AND serial <> '';
CREATE INDEX IF NOT EXISTS idx_devices_hostname ON devices(hostname);
CREATE INDEX IF NOT EXISTS idx_devices_last_seen ON devices(last_seen_at);
CREATE INDEX IF NOT EXISTS idx_devices_primary_mac ON devices(primary_mac);

CREATE TABLE IF NOT EXISTS device_nics (
	id              INTEGER PRIMARY KEY AUTOINCREMENT,
	device_id       TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	name            TEXT NOT NULL,
	mac_normalized  TEXT,
	adapter_type    TEXT NOT NULL DEFAULT 'other',
	is_virtual      INTEGER NOT NULL DEFAULT 0,
	link_up         INTEGER NOT NULL DEFAULT 0,
	link_speed_mbps INTEGER,
	ipv4_json       TEXT NOT NULL DEFAULT '[]',
	ipv6_json       TEXT NOT NULL DEFAULT '[]',
	primary_ipv4    TEXT,
	gateway         TEXT,
	dhcp_server     TEXT,
	dns_servers_json TEXT NOT NULL DEFAULT '[]',
	dns_domain      TEXT,
	last_seen_at    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_nics_device ON device_nics(device_id);
CREATE INDEX IF NOT EXISTS idx_nics_mac ON device_nics(mac_normalized) WHERE mac_normalized IS NOT NULL AND mac_normalized <> '';

CREATE TABLE IF NOT EXISTS device_dimms (
	id             INTEGER PRIMARY KEY AUTOINCREMENT,
	device_id      TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	slot           TEXT NOT NULL,
	capacity_bytes INTEGER NOT NULL DEFAULT 0,
	manufacturer   TEXT,
	part_number    TEXT
);
CREATE INDEX IF NOT EXISTS idx_dimms_device ON device_dimms(device_id);

CREATE TABLE IF NOT EXISTS device_disks (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	device_id     TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	disk_index    INTEGER NOT NULL,
	model         TEXT,
	serial        TEXT,
	media_type    TEXT,
	size_bytes    INTEGER NOT NULL DEFAULT 0,
	health_status TEXT
);
CREATE INDEX IF NOT EXISTS idx_disks_device ON device_disks(device_id);

CREATE TABLE IF NOT EXISTS device_volumes (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	device_id   TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	disk_index  INTEGER,
	mount_point TEXT NOT NULL,
	label       TEXT,
	filesystem  TEXT,
	size_bytes  INTEGER NOT NULL DEFAULT 0,
	free_bytes  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_volumes_device ON device_volumes(device_id);

CREATE TABLE IF NOT EXISTS device_updates (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	device_id    TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	kb_id        TEXT NOT NULL,
	installed_on TEXT
);
CREATE INDEX IF NOT EXISTS idx_updates_device ON device_updates(device_id);

CREATE TABLE IF NOT EXISTS device_profiles (
	id                    INTEGER PRIMARY KEY AUTOINCREMENT,
	device_id             TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	username              TEXT NOT NULL,
	sid                   TEXT,
	last_use_at           TEXT,
	last_profile_write_at TEXT,
	recent_logon_count    INTEGER NOT NULL DEFAULT 0,
	is_ignored            INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_profiles_device ON device_profiles(device_id);
CREATE INDEX IF NOT EXISTS idx_profiles_username ON device_profiles(username);

CREATE TABLE IF NOT EXISTS software_catalog (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	name         TEXT NOT NULL,
	version      TEXT NOT NULL,
	publisher    TEXT NOT NULL DEFAULT '',
	arch         TEXT NOT NULL DEFAULT '',
	is_component INTEGER NOT NULL DEFAULT 0,
	UNIQUE(name, version, publisher, arch)
);
CREATE INDEX IF NOT EXISTS idx_sw_catalog_name ON software_catalog(name);

CREATE TABLE IF NOT EXISTS device_software (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	device_id    TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	software_id  INTEGER NOT NULL REFERENCES software_catalog(id) ON DELETE CASCADE,
	scope        TEXT NOT NULL DEFAULT 'machine',
	install_user TEXT NOT NULL DEFAULT '',
	install_date TEXT,
	source       TEXT
);
CREATE INDEX IF NOT EXISTS idx_dev_sw_device ON device_software(device_id);
CREATE INDEX IF NOT EXISTS idx_dev_sw_software ON device_software(software_id);
CREATE INDEX IF NOT EXISTS idx_dev_sw_user ON device_software(install_user) WHERE install_user <> '';

CREATE TABLE IF NOT EXISTS subnets (
	id       INTEGER PRIMARY KEY AUTOINCREMENT,
	cidr     TEXT NOT NULL UNIQUE,
	vlan     TEXT NOT NULL DEFAULT '',
	building TEXT NOT NULL,
	label    TEXT NOT NULL,
	notes    TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS ignored_users (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	pattern    TEXT NOT NULL UNIQUE,
	reason     TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ingest_tokens (
	id           TEXT PRIMARY KEY,
	label        TEXT NOT NULL,
	token_prefix TEXT NOT NULL,
	token_hash   TEXT NOT NULL UNIQUE,
	created_at   TEXT NOT NULL,
	created_by   TEXT NOT NULL DEFAULT '',
	last_used_at TEXT,
	revoked_at   TEXT
);

CREATE TABLE IF NOT EXISTS device_heartbeats (
	id              INTEGER PRIMARY KEY AUTOINCREMENT,
	device_id       TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	captured_at     TEXT NOT NULL,
	primary_ip      TEXT,
	current_user    TEXT,
	free_disk_bytes INTEGER NOT NULL DEFAULT 0,
	time_offset_ms  REAL
);
CREATE INDEX IF NOT EXISTS idx_heartbeats_dev_time ON device_heartbeats(device_id, captured_at);

CREATE TABLE IF NOT EXISTS device_snapshots (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	device_id    TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	captured_at  TEXT NOT NULL,
	payload_hash TEXT NOT NULL,
	payload_gzip BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snapshots_dev_time ON device_snapshots(device_id, captured_at);

CREATE TABLE IF NOT EXISTS device_changes (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	device_id   TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	detected_at TEXT NOT NULL,
	category    TEXT NOT NULL,
	summary     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_changes_dev_time ON device_changes(device_id, detected_at);

CREATE TABLE IF NOT EXISTS audit_log (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	created_at TEXT NOT NULL,
	actor      TEXT NOT NULL,
	action     TEXT NOT NULL,
	target     TEXT NOT NULL DEFAULT '',
	detail     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_log(created_at);

-- Default ignored accounts for primary-user heuristic
INSERT OR IGNORE INTO ignored_users (pattern, reason, created_at) VALUES
	('LocalAdmin', 'Local admin account', datetime('now')),
	('Administrator', 'Built-in admin', datetime('now')),
	('Default*', 'Windows template profile', datetime('now')),
	('Public', 'Shared system profile', datetime('now')),
	('signage', 'Digital signage account', datetime('now')),
	('kiosk*', 'Kiosk account', datetime('now'));
`,
	},
	{
		version: 2,
		name:    "quarantine_and_reported_time",
		sql: `
ALTER TABLE devices ADD COLUMN last_reported_at TEXT;

CREATE TABLE IF NOT EXISTS ingest_quarantine (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	received_at  TEXT NOT NULL,
	hostname     TEXT NOT NULL,
	smbios_uuid  TEXT,
	serial       TEXT,
	reason       TEXT NOT NULL,
	payload_gzip BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_quarantine_time ON ingest_quarantine(received_at);
`,
	},
	{
		version: 3,
		name:    "admins_lifecycle_user_reported",
		sql: `
ALTER TABLE devices ADD COLUMN last_user_reported_at TEXT;
ALTER TABLE ingest_quarantine ADD COLUMN resolved_at TEXT;
ALTER TABLE ingest_quarantine ADD COLUMN resolution TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS admin_users (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	email      TEXT NOT NULL UNIQUE,
	added_by   TEXT NOT NULL DEFAULT 'bootstrap',
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS os_lifecycle_rules (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	os_match   TEXT NOT NULL,
	build      TEXT NOT NULL,
	is_eol     INTEGER NOT NULL DEFAULT 1,
	note       TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL,
	UNIQUE(os_match, build)
);

INSERT OR IGNORE INTO os_lifecycle_rules (os_match, build, is_eol, note, updated_at) VALUES
	('server', '14393', 1, 'Windows Server 2016', datetime('now')),
	('server', '9600', 1, 'Windows Server 2012 R2', datetime('now')),
	('server', '7601', 1, 'Windows Server 2008 R2', datetime('now')),
	('windows 11', '22000', 1, 'Windows 11 21H2', datetime('now')),
	('windows 11', '22621', 1, 'Windows 11 22H2', datetime('now')),
	('windows 10', '19045', 1, 'Windows 10 22H2 (non-LTSC)', datetime('now')),
	('windows 10', '19044', 1, 'Windows 10 21H2 (non-LTSC)', datetime('now')),
	('windows 10', '19043', 1, 'Windows 10 21H1', datetime('now')),
	('windows 10', '18363', 1, 'Windows 10 1909', datetime('now')),
	('windows 10', '18362', 1, 'Windows 10 1903', datetime('now'));
`,
	},
	{
		version: 4,
		name:    "hyperv_host_links",
		sql: `
ALTER TABLE devices ADD COLUMN hypervisor_host TEXT;
ALTER TABLE devices ADD COLUMN vm_name TEXT;
CREATE INDEX IF NOT EXISTS idx_devices_hypervisor_host ON devices(lower(hypervisor_host)) WHERE hypervisor_host IS NOT NULL AND hypervisor_host <> '';
`,
	},
	{
		version: 5,
		name:    "network_polling",
		sql: `
CREATE TABLE IF NOT EXISTS network_devices (
	id             INTEGER PRIMARY KEY AUTOINCREMENT,
	name           TEXT NOT NULL DEFAULT '',
	host           TEXT NOT NULL UNIQUE,
	kind           TEXT NOT NULL,
	profile        TEXT NOT NULL DEFAULT 'default',
	port           INTEGER NOT NULL DEFAULT 0,
	building       TEXT NOT NULL DEFAULT '',
	model_hint     TEXT NOT NULL DEFAULT '',
	enabled        INTEGER NOT NULL DEFAULT 1,
	sys_name       TEXT NOT NULL DEFAULT '',
	sys_descr      TEXT NOT NULL DEFAULT '',
	model          TEXT NOT NULL DEFAULT '',
	firmware       TEXT NOT NULL DEFAULT '',
	uptime_seconds INTEGER NOT NULL DEFAULT 0,
	last_polled_at TEXT,
	last_success_at TEXT,
	last_error     TEXT NOT NULL DEFAULT '',
	port_count     INTEGER NOT NULL DEFAULT 0,
	up_port_count  INTEGER NOT NULL DEFAULT 0,
	mac_count      INTEGER NOT NULL DEFAULT 0,
	ap_count       INTEGER NOT NULL DEFAULT 0,
	client_count   INTEGER NOT NULL DEFAULT 0,
	created_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS network_ports (
	id             INTEGER PRIMARY KEY AUTOINCREMENT,
	device_id      INTEGER NOT NULL REFERENCES network_devices(id) ON DELETE CASCADE,
	if_index       INTEGER NOT NULL,
	if_name        TEXT NOT NULL,
	if_alias       TEXT NOT NULL DEFAULT '',
	admin_up       INTEGER NOT NULL DEFAULT 1,
	link_up        INTEGER NOT NULL DEFAULT 0,
	speed_mbps     INTEGER NOT NULL DEFAULT 0,
	pvid           INTEGER NOT NULL DEFAULT 0,
	vlan_name      TEXT NOT NULL DEFAULT '',
	is_uplink      INTEGER NOT NULL DEFAULT 0,
	uplink_reason  TEXT NOT NULL DEFAULT '',
	lldp_sys_name  TEXT NOT NULL DEFAULT '',
	lldp_port_id   TEXT NOT NULL DEFAULT '',
	lldp_port_desc TEXT NOT NULL DEFAULT '',
	mac_count      INTEGER NOT NULL DEFAULT 0,
	updated_at     TEXT NOT NULL,
	UNIQUE(device_id, if_index)
);
CREATE INDEX IF NOT EXISTS idx_net_ports_device ON network_ports(device_id);

CREATE TABLE IF NOT EXISTS network_aps (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	controller_id INTEGER NOT NULL REFERENCES network_devices(id) ON DELETE CASCADE,
	ap_mac        TEXT NOT NULL,
	name          TEXT NOT NULL DEFAULT '',
	model         TEXT NOT NULL DEFAULT '',
	serial        TEXT NOT NULL DEFAULT '',
	ip            TEXT NOT NULL DEFAULT '',
	zone_name     TEXT NOT NULL DEFAULT '',
	ap_group      TEXT NOT NULL DEFAULT '',
	status        TEXT NOT NULL DEFAULT '',
	firmware      TEXT NOT NULL DEFAULT '',
	client_count  INTEGER NOT NULL DEFAULT 0,
	updated_at    TEXT NOT NULL,
	UNIQUE(controller_id, ap_mac)
);
CREATE INDEX IF NOT EXISTS idx_net_aps_ctrl ON network_aps(controller_id);
CREATE INDEX IF NOT EXISTS idx_net_aps_mac ON network_aps(ap_mac);

CREATE TABLE IF NOT EXISTS mac_sightings (
	mac_normalized TEXT NOT NULL,
	source_kind    TEXT NOT NULL,
	net_device_id  INTEGER NOT NULL REFERENCES network_devices(id) ON DELETE CASCADE,
	port_name      TEXT NOT NULL DEFAULT '',
	if_index       INTEGER NOT NULL DEFAULT 0,
	vlan_id        INTEGER NOT NULL DEFAULT 0,
	ap_mac         TEXT NOT NULL DEFAULT '',
	ssid           TEXT NOT NULL DEFAULT '',
	radio          TEXT NOT NULL DEFAULT '',
	rssi           INTEGER NOT NULL DEFAULT 0,
	ip             TEXT NOT NULL DEFAULT '',
	hostname       TEXT NOT NULL DEFAULT '',
	is_uplink      INTEGER NOT NULL DEFAULT 0,
	port_mac_count INTEGER NOT NULL DEFAULT 0,
	first_seen_at  TEXT NOT NULL,
	last_seen_at   TEXT NOT NULL,
	PRIMARY KEY (mac_normalized, source_kind, net_device_id, port_name)
);
CREATE INDEX IF NOT EXISTS idx_mac_sightings_mac ON mac_sightings(mac_normalized);
CREATE INDEX IF NOT EXISTS idx_mac_sightings_dev ON mac_sightings(net_device_id);
CREATE INDEX IF NOT EXISTS idx_mac_sightings_seen ON mac_sightings(last_seen_at);
CREATE INDEX IF NOT EXISTS idx_mac_sightings_ap ON mac_sightings(ap_mac) WHERE ap_mac <> '';
`,
	},
	{
		version: 6,
		name:    "user_aliases_platforms_hypervisors",
		sql: `
ALTER TABLE device_profiles ADD COLUMN canonical_user TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_device_profiles_canonical ON device_profiles(lower(canonical_user));

ALTER TABLE os_lifecycle_rules ADD COLUMN platform TEXT NOT NULL DEFAULT 'windows';

ALTER TABLE devices ADD COLUMN hypervisor_kind TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS user_aliases (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	kind       TEXT NOT NULL,
	pattern    TEXT NOT NULL,
	target     TEXT NOT NULL DEFAULT '',
	note       TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	UNIQUE(kind, pattern)
);

-- Configure environment-specific username normalization rules in Settings -> User Aliases.

CREATE TABLE IF NOT EXISTS hypervisor_guests (
	host_device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	vm_uuid        TEXT NOT NULL,
	vm_name        TEXT NOT NULL DEFAULT '',
	guest_kind     TEXT NOT NULL DEFAULT 'qemu',
	updated_at     TEXT NOT NULL,
	PRIMARY KEY (host_device_id, vm_uuid)
);
CREATE INDEX IF NOT EXISTS idx_hypervisor_guests_uuid ON hypervisor_guests(vm_uuid);
`,
	},
	{
		version: 7,
		name:    "intune_device_metadata",
		sql: `
ALTER TABLE devices ADD COLUMN external_source TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN external_device_id TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN azure_ad_device_id TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN intune_compliance_state TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN intune_encrypted INTEGER;
ALTER TABLE devices ADD COLUMN intune_last_sync_at TEXT;
ALTER TABLE devices ADD COLUMN ownership TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN device_category TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_devices_external_id ON devices(external_source, external_device_id) WHERE external_device_id <> '';
CREATE INDEX IF NOT EXISTS idx_devices_aad_id ON devices(azure_ad_device_id) WHERE azure_ad_device_id <> '';

CREATE TABLE IF NOT EXISTS intune_sync_state (
	id              INTEGER PRIMARY KEY CHECK (id = 1),
	last_attempt_at TEXT,
	last_success_at TEXT,
	last_error      TEXT NOT NULL DEFAULT '',
	devices_seen    INTEGER NOT NULL DEFAULT 0,
	devices_synced  INTEGER NOT NULL DEFAULT 0,
	devices_skipped INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO intune_sync_state (id) VALUES (1);
`,
	},
	{
		version: 8,
		name:    "mac_arp_table",
		sql: `
CREATE TABLE IF NOT EXISTS mac_arp (
	mac_normalized   TEXT PRIMARY KEY,
	ip               TEXT NOT NULL,
	source_switch_id INTEGER REFERENCES network_devices(id) ON DELETE SET NULL,
	last_seen_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mac_arp_ip ON mac_arp(ip);
CREATE INDEX IF NOT EXISTS idx_mac_arp_seen ON mac_arp(last_seen_at);
`,
	},
}

func Migrate(ctx context.Context, sqldb *sql.DB) error {
	if _, err := sqldb.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version    INTEGER PRIMARY KEY,
			name       TEXT NOT NULL,
			applied_at TEXT NOT NULL
		);`); err != nil {
		return err
	}

	for _, m := range migrations {
		var exists int
		if err := sqldb.QueryRowContext(ctx, `SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, m.version).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			continue
		}
		tx, err := sqldb.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("apply migration %d (%s): %w", m.version, m.name, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, datetime('now'))`, m.version, m.name); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}
