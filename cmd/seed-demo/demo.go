package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/wesleydeal/netgather/internal/ingest"
)

// SeedDemo populates an empty database with a rich, representative IT inventory
// covering endpoints (Windows, Linux, macOS), VMs linked to hypervisors, Intune metadata,
// software version drift, canonicalized user aliases, hierarchical switches & SmartZone APs,
// MAC/ARP sightings, change history, sample tokens, and quarantine conflicts.
func SeedDemo(ctx context.Context, db *sql.DB, svc *ingest.Service) error {
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM devices`).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}

	now := time.Now().UTC()
	ts := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	day := func(days int) string { return now.AddDate(0, 0, -days).Format("2006-01-02") }

	// 1. Subnets / Buildings
	subnets := []struct{ cidr, vlan, bldg, label string }{
		{"10.10.1.0/24", "10", "Data Center", "Core Servers"},
		{"10.10.10.0/24", "10", "Data Center", "Hypervisors & Storage"},
		{"10.10.20.0/24", "20", "High School", "HS Computer Labs"},
		{"10.10.22.0/24", "22", "High School", "HS Faculty & Staff"},
		{"10.10.28.0/22", "28", "High School", "HS Signage & Media"},
		{"10.10.30.0/24", "30", "Middle School", "MS Classrooms & Staff"},
		{"10.10.40.0/24", "40", "Elementary", "ES Admin & Teachers"},
		{"10.10.50.0/23", "50", "Campus Wi-Fi", "Staff & Faculty Wireless"},
		{"10.10.60.0/24", "60", "Fine Arts", "AV & Printers"},
	}
	for _, s := range subnets {
		_, _ = db.ExecContext(ctx, `INSERT OR IGNORE INTO subnets (cidr, vlan, building, label) VALUES (?, ?, ?, ?)`,
			s.cidr, s.vlan, s.bldg, s.label)
	}

	// Helpers
	bT, bF := true, false
	okT, okF := true, false
	f := func(v float64) *float64 { return &v }
	i := func(v int) *int { return &v }
	d0 := 0
	spd1000 := 1000
	spd10000 := 10000

	sw := func(name, ver, pub, arch, scope, user string) ingest.Software {
		src := ""
		if scope == "user" {
			src = "registry_hive"
		}
		return ingest.Software{Name: name, Version: ver, Publisher: pub, Arch: arch, Scope: scope, InstallUser: user, Source: src}
	}

	coreStaffApps := []ingest.Software{
		sw("Google Chrome", "131.0.6778.205", "Google LLC", "x64", "machine", ""),
		sw("Microsoft 365 Apps", "16.0.18324.20168", "Microsoft Corporation", "x64", "machine", ""),
		sw("Adobe Acrobat Reader", "24.005.20320", "Adobe Inc.", "x64", "machine", ""),
		sw("7-Zip", "24.08", "Igor Pavlov", "x64", "machine", ""),
		sw("Zoom Workplace", "6.2.11", "Zoom Video Communications", "x64", "machine", ""),
		sw("Microsoft Visual C++ 2022 X64 Additional Runtime", "14.42.34433", "Microsoft Corporation", "x64", "machine", ""),
		sw("Microsoft Edge WebView2 Runtime", "131.0.2903.112", "Microsoft Corporation", "x64", "machine", ""),
	}

	type demoDev struct {
		payload      *ingest.Payload
		processAt    time.Time
		room         string
		owner        string
		notes        string
		retired      bool
		roleOverride string
		primOverride string
		intuneComp   string
		intuneEnc    *int
		intuneCat    string
		ownership    string
		changes      []struct {
			ago      time.Duration
			category string
			summary  string
		}
	}

	enc1, enc0 := 1, 0

	devs := []demoDev{
		// --- Data Center Physical Hosts & Servers ---
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-3 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "HV-01", FQDN: "hv-01.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d1000000-0001-4000-8000-000000000001", Serial: "DL-R750-001", ProductType: 3, Manufacturer: "Dell Inc.", Model: "PowerEdge R750"},
				Hardware: ingest.Hardware{
					BIOSVersion: "1.14.2", CPUModel: "Intel Xeon Silver 4316 (x2)", CPUCores: 40, CPUThreads: 80, RAMBytes: 256 << 30,
					Disks:   []ingest.Disk{{Index: 0, Model: "DELL PERC H755 RAID10", Serial: "RAID-HV01", MediaType: "SSD", SizeBytes: 4 << 40, HealthStatus: "Healthy"}},
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "OS", Filesystem: "NTFS", SizeBytes: 480 << 30, FreeBytes: 312 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows Server 2022 Datacenter", Version: "21H2", Build: "20348", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bT, LicenseStatus: "Licensed", LicenseChannel: "VOLUME_KMSCLIENT"},
				Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "time.nist.gov", OffsetMS: f(1.2), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "vSwitch-Trunk", MAC: "18:66:DA:10:01:01", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd10000, IPv4: []string{"10.10.10.11/24"}, Gateway: "10.10.10.1"}},
				Updates:  []ingest.Update{{KBID: "KB5048663", InstalledOn: day(11)}, {KBID: "KB5046617", InstalledOn: day(41)}},
				Software: []ingest.Software{sw("7-Zip", "24.08", "Igor Pavlov", "x64", "machine", ""), sw("Dell OpenManage Server Administrator", "11.0.1", "Dell Inc.", "x64", "machine", ""), sw("Veeam Agent", "6.1.2", "Veeam Software", "x64", "machine", "")},
				Users:    ingest.UsersInfo{Profiles: []ingest.Profile{{Username: `CORP\jdoe`, LastUseAt: ts(-4 * time.Hour), RecentLogonCount: 9}, {Username: `CORP\mlee`, LastUseAt: ts(-36 * time.Hour), RecentLogonCount: 4}}},
			},
			processAt: now.Add(-3 * time.Minute), room: "MDF Rack A · U12", owner: "Infrastructure",
			notes: "Primary Hyper-V host for AD, print, and SIS application VMs.\nMaintenance window: Sundays 02:00–04:00 ET.",
			changes: []struct {
				ago      time.Duration
				category string
				summary  string
			}{
				{11 * 24 * time.Hour, "updates", "Installed KB5048663 (Cumulative Update)"},
				{48 * 24 * time.Hour, "hardware", "RAM upgraded from 128 GB to 256 GB (4x32 GB RDIMM)"},
			},
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "linux",
				Collector:      ingest.CollectorInfo{Name: "netgather-linux", Version: "0.3.0", RunContext: "systemd_timer"},
				CollectedAt:    ts(-4 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "PVE-01", FQDN: "pve-01.example.local", Domain: "example.local", DomainJoined: false, SMBIOSUUID: "d1000000-0002-4000-8000-000000000002", Serial: "HP-DL380-009", ProductType: 3, Manufacturer: "HPE", Model: "ProLiant DL380 Gen10"},
				Hardware: ingest.Hardware{
					BIOSVersion: "U30 v2.90", CPUModel: "Intel Xeon Gold 5218R", CPUCores: 20, CPUThreads: 40, RAMBytes: 128 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "/", Label: "root", Filesystem: "ext4", SizeBytes: 240 << 30, FreeBytes: 164 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Debian GNU/Linux 12 (bookworm)", Version: "12.8", Build: "6.8.12", Arch: "x86_64", BootMode: "UEFI", SecureBoot: &bT},
				Time:     ingest.TimeInfo{Timezone: "America/New_York", Source: "chrony / pool.ntp.org", OffsetMS: f(0.8), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "vmbr0", MAC: "3C:D9:2B:10:01:02", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd10000, IPv4: []string{"10.10.10.12/24"}, Gateway: "10.10.10.1"}},
				Software: []ingest.Software{sw("proxmox-ve", "8.2.7", "Proxmox Server Solutions", "amd64", "machine", ""), sw("docker-ce", "27.3.1", "Docker Inc.", "amd64", "machine", "")},
				HostedVMs: []ingest.HostedVM{
					{SMBIOSUUID: "d1000000-0006-4000-8000-000000000006", VMName: "app01-vm", GuestKind: "qemu"},
					{SMBIOSUUID: "d1000000-0007-4000-8000-000000000007", VMName: "grafana-mon", GuestKind: "qemu"},
				},
				Users: ingest.UsersInfo{Profiles: []ingest.Profile{{Username: "mlee", LastUseAt: ts(-2 * time.Hour), RecentLogonCount: 14}}},
			},
			processAt: now.Add(-4 * time.Minute), room: "MDF Rack A · U16", owner: "Infrastructure",
			notes: "Proxmox VE hypervisor hosting NetGather, Grafana, and internal Docker stacks.",
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-2 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "DC01", FQDN: "dc01.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d1000000-0003-4000-8000-000000000003", Serial: "VM-DC01-001", ProductType: 2, IsVirtual: true, HypervisorHost: "hv-01.example.local", HypervisorKind: "hyperv", VMName: "DC01-VM", Manufacturer: "Microsoft Corporation", Model: "Virtual Machine"},
				Hardware: ingest.Hardware{
					BIOSVersion: "Hyper-V UEFI v4.1", CPUModel: "Intel Xeon Silver 4316", CPUCores: 4, CPUThreads: 4, RAMBytes: 16 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "OS", Filesystem: "NTFS", SizeBytes: 120 << 30, FreeBytes: 62 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows Server 2022 Standard", Version: "21H2", Build: "20348", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bT, LicenseStatus: "Licensed", LicenseChannel: "VOLUME_KMSCLIENT"},
				Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "time.nist.gov", OffsetMS: f(1.9), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "Ethernet", MAC: "00:15:5D:01:10:10", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd10000, IPv4: []string{"10.10.1.10/24"}, Gateway: "10.10.1.1", DNSServers: []string{"127.0.0.1"}}},
				Updates:  []ingest.Update{{KBID: "KB5048663", InstalledOn: day(11)}, {KBID: "KB5046617", InstalledOn: day(41)}},
				Software: []ingest.Software{sw("7-Zip", "24.08", "Igor Pavlov", "x64", "machine", ""), sw("Notepad++", "8.7.4", "Don Ho", "x64", "machine", "")},
				Users:    ingest.UsersInfo{Profiles: []ingest.Profile{{Username: `CORP\jdoe`, LastUseAt: ts(-6 * time.Hour), RecentLogonCount: 7}}},
			},
			processAt: now.Add(-2 * time.Minute), room: "MDF Virtual", owner: "Infrastructure", notes: "Primary Active Directory domain controller, DNS, and DHCP.",
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-9 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "APP-PRINT-01", FQDN: "app-print-01.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d1000000-0004-4000-8000-000000000004", Serial: "VM-PRT-001", ProductType: 3, IsVirtual: true, HypervisorHost: "hv-01.example.local", HypervisorKind: "hyperv", VMName: "PaperCut-Print", Manufacturer: "Microsoft Corporation", Model: "Virtual Machine"},
				Hardware: ingest.Hardware{
					BIOSVersion: "Hyper-V UEFI v4.1", CPUModel: "Intel Xeon Silver 4316", CPUCores: 4, CPUThreads: 4, RAMBytes: 12 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "OS", Filesystem: "NTFS", SizeBytes: 100 << 30, FreeBytes: 11 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows Server 2019 Standard", Version: "1809", Build: "17763", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bF, LicenseStatus: "Licensed", LicenseChannel: "VOLUME_KMSCLIENT"},
				Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "Local CMOS Clock", OffsetMS: f(412500), SyncOK: &okF},
				Network:  []ingest.NIC{{Name: "Ethernet", MAC: "00:15:5D:01:10:31", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd10000, IPv4: []string{"10.10.1.31/24"}, Gateway: "10.10.1.1"}},
				Updates:  []ingest.Update{{KBID: "KB5044277", InstalledOn: day(112)}},
				Software: []ingest.Software{sw("PaperCut MF", "24.0.7", "PaperCut Software", "x64", "machine", ""), sw("7-Zip", "23.01", "Igor Pavlov", "x64", "machine", "")},
				Users:    ingest.UsersInfo{Profiles: []ingest.Profile{{Username: `CORP\jdoe`, LastUseAt: ts(-3 * 24 * time.Hour), RecentLogonCount: 3}}},
			},
			processAt: now.Add(-9 * time.Minute), room: "MDF Virtual", owner: "Infrastructure",
			notes: "Spooler disk fills up periodically due to PaperCut archive logs.\nPlanned migration to Server 2022 in Q1.",
			changes: []struct {
				ago      time.Duration
				category string
				summary  string
			}{
				{4 * 24 * time.Hour, "disk", "Free space on C: dropped below 15% (11 GB free)"},
				{12 * 24 * time.Hour, "time", "Clock drift exceeded 60s (unsynced against dc01)"},
			},
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-24 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "FILE-LEGACY-01", FQDN: "file-legacy-01.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d1000000-0005-4000-8000-000000000005", Serial: "VM-FS-OLD", ProductType: 3, IsVirtual: true, HypervisorHost: "hv-01.example.local", HypervisorKind: "hyperv", VMName: "Legacy-Files", Manufacturer: "Microsoft Corporation", Model: "Virtual Machine"},
				Hardware: ingest.Hardware{
					BIOSVersion: "Hyper-V UEFI v4.1", CPUModel: "Intel Xeon Silver 4316", CPUCores: 2, CPUThreads: 2, RAMBytes: 8 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "OS", Filesystem: "NTFS", SizeBytes: 200 << 30, FreeBytes: 18 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows Server 2016 Standard", Version: "1607", Build: "14393", Arch: "64-bit", BootMode: "BIOS", SecureBoot: &bF, LicenseStatus: "Licensed", LicenseChannel: "VOLUME_KMSCLIENT"},
				Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: f(4.5), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "Ethernet", MAC: "00:15:5D:01:10:42", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd1000, IPv4: []string{"10.10.1.42/24"}, Gateway: "10.10.1.1"}},
				Updates:  []ingest.Update{{KBID: "KB5041578", InstalledOn: day(145)}},
				Software: []ingest.Software{sw("7-Zip", "23.01", "Igor Pavlov", "x64", "machine", ""), sw("WinSCP", "6.3.4", "Martin Prikryl", "x64", "machine", "")},
				Users:    ingest.UsersInfo{Profiles: []ingest.Profile{{Username: `CORP\mlee`, LastUseAt: ts(-5 * 24 * time.Hour), RecentLogonCount: 2}}},
			},
			processAt: now.Add(-24 * time.Minute), room: "MDF Virtual", owner: "Business Office",
			notes: "Read-only historical archive share. Scheduled for decommission after audit completes.",
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "linux",
				Collector:      ingest.CollectorInfo{Name: "netgather-linux", Version: "0.3.0", RunContext: "systemd_timer"},
				CollectedAt:    ts(-6 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "app01", FQDN: "app01.example.local", Domain: "example.local", SMBIOSUUID: "d1000000-0006-4000-8000-000000000006", Serial: "QEMU-APP01", ProductType: 3, IsVirtual: true, Manufacturer: "QEMU", Model: "Standard PC (Q35)"},
				Hardware: ingest.Hardware{
					BIOSVersion: "SeaBIOS", CPUModel: "Intel Xeon Gold 5218R", CPUCores: 4, CPUThreads: 4, RAMBytes: 16 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "/", Label: "root", Filesystem: "ext4", SizeBytes: 160 << 30, FreeBytes: 108 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Ubuntu 24.04.1 LTS", Version: "24.04", Build: "6.8.0", Arch: "x86_64", BootMode: "UEFI", SecureBoot: &bF},
				Time:     ingest.TimeInfo{Timezone: "America/New_York", Source: "systemd-timesyncd", OffsetMS: f(1.4), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "eth0", MAC: "BC:24:11:10:01:20", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd10000, IPv4: []string{"10.10.1.20/24"}, Gateway: "10.10.1.1"}},
				Software: []ingest.Software{sw("docker-ce", "27.3.1", "Docker Inc.", "amd64", "machine", ""), sw("caddy", "2.8.4", "Stack Holdings", "amd64", "machine", ""), sw("sqlite3", "3.45.1", "SQLite", "amd64", "machine", "")},
				Users:    ingest.UsersInfo{Profiles: []ingest.Profile{{Username: "mlee", LastUseAt: ts(-1 * time.Hour), RecentLogonCount: 22}}},
			},
			processAt: now.Add(-6 * time.Minute), room: "MDF Virtual", owner: "Infrastructure", notes: "Hosts NetGather, reverse proxy (Caddy), and internal utility containers.",
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "linux",
				Collector:      ingest.CollectorInfo{Name: "netgather-linux", Version: "0.3.0", RunContext: "systemd_timer"},
				CollectedAt:    ts(-12 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "mon01", FQDN: "mon01.example.local", Domain: "example.local", SMBIOSUUID: "d1000000-0007-4000-8000-000000000007", Serial: "QEMU-MON01", ProductType: 3, IsVirtual: true, Manufacturer: "QEMU", Model: "Standard PC (Q35)"},
				Hardware: ingest.Hardware{
					BIOSVersion: "SeaBIOS", CPUModel: "Intel Xeon Gold 5218R", CPUCores: 2, CPUThreads: 2, RAMBytes: 8 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "/", Label: "root", Filesystem: "ext4", SizeBytes: 80 << 30, FreeBytes: 51 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Ubuntu 24.04.1 LTS", Version: "24.04", Build: "6.8.0", Arch: "x86_64", BootMode: "UEFI", SecureBoot: &bF},
				Time:     ingest.TimeInfo{Timezone: "America/New_York", Source: "systemd-timesyncd", OffsetMS: f(2.2), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "eth0", MAC: "BC:24:11:10:01:25", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd10000, IPv4: []string{"10.10.1.25/24"}, Gateway: "10.10.1.1"}},
				Software: []ingest.Software{sw("grafana", "11.3.0", "Grafana Labs", "amd64", "machine", ""), sw("prometheus", "2.55.1", "CNCF", "amd64", "machine", "")},
				Users:    ingest.UsersInfo{Profiles: []ingest.Profile{{Username: "mlee", LastUseAt: ts(-2 * 24 * time.Hour), RecentLogonCount: 5}}},
			},
			processAt: now.Add(-12 * time.Minute), room: "MDF Virtual", owner: "Infrastructure", notes: "Prometheus & Grafana metrics stack.",
		},

		// --- High School Labs ---
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-7 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "HS-LAB-204-01", FQDN: "hs-lab-204-01.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d2000000-0001-4000-8000-000000000001", Serial: "DL-7010-011", ProductType: 1, Manufacturer: "Dell Inc.", Model: "OptiPlex 7010 SFF"},
				Hardware: ingest.Hardware{
					BIOSVersion: "1.18.0", CPUModel: "Intel Core i5-13500", CPUCores: 14, CPUThreads: 20, RAMBytes: 16 << 30,
					DIMMs:   []ingest.DIMM{{Slot: "DIMM1", CapacityBytes: 8 << 30, Manufacturer: "Samsung", PartNumber: "M378A1G44AB0"}, {Slot: "DIMM2", CapacityBytes: 8 << 30, Manufacturer: "Samsung", PartNumber: "M378A1G44AB0"}},
					Disks:   []ingest.Disk{{Index: 0, Model: "SK hynix BC901 512GB", Serial: "HXY-20401", MediaType: "SSD", SizeBytes: 512 << 30, HealthStatus: "Healthy"}},
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 476 << 30, FreeBytes: 291 << 30}},
				},
				OS:      ingest.OSInfo{Name: "Microsoft Windows 11 Education", Version: "24H2", Build: "26100", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bT, LicenseStatus: "Licensed", LicenseChannel: "VOLUME_KMSCLIENT"},
				Time:    ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: f(6.4), SyncOK: &okT},
				Network: []ingest.NIC{{Name: "Ethernet", MAC: "18:66:DA:20:04:01", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd1000, IPv4: []string{"10.10.20.41/24"}, Gateway: "10.10.20.1", DHCPServer: "10.10.1.10"}},
				Updates: []ingest.Update{{KBID: "KB5049622", InstalledOn: day(10)}, {KBID: "KB5048667", InstalledOn: day(38)}},
				Software: append(append([]ingest.Software{}, coreStaffApps...),
					sw("Visual Studio Code", "1.96.2", "Microsoft Corporation", "x64", "user", `CORP\mchen`),
					sw("Python 3.12", "3.12.7", "Python Software Foundation", "x64", "machine", ""),
					sw("Git", "2.47.1", "The Git Development Community", "x64", "machine", ""),
					sw("Wireshark", "4.4.2", "Wireshark Foundation", "x64", "machine", ""),
				),
				Users: ingest.UsersInfo{
					CurrentUser: `CORP\mchen`,
					Profiles: []ingest.Profile{
						{Username: `CORP\mchen`, LastUseAt: ts(-12 * time.Minute), RecentLogonCount: 24},
						{Username: `CORP\rpatel`, LastUseAt: ts(-4 * 24 * time.Hour), RecentLogonCount: 9},
						{Username: "LocalAdmin", LastUseAt: ts(-28 * 24 * time.Hour), RecentLogonCount: 1},
					},
				},
			},
			processAt: now.Add(-7 * time.Minute), room: "HS 204", owner: "STEM Lab", roleOverride: "lab",
			intuneComp: "compliant", intuneEnc: &enc1, intuneCat: "Lab Desktop", ownership: "company",
			changes: []struct {
				ago      time.Duration
				category string
				summary  string
			}{
				{2 * 24 * time.Hour, "software", "Added Visual Studio Code 1.96.2 (user: mchen)"},
				{10 * 24 * time.Hour, "updates", "Installed KB5049622"},
			},
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-19 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "HS-LAB-204-02", FQDN: "hs-lab-204-02.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d2000000-0002-4000-8000-000000000002", Serial: "DL-7010-012", ProductType: 1, Manufacturer: "Dell Inc.", Model: "OptiPlex 7010 SFF"},
				Hardware: ingest.Hardware{
					BIOSVersion: "1.18.0", CPUModel: "Intel Core i5-13500", CPUCores: 14, CPUThreads: 20, RAMBytes: 16 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 476 << 30, FreeBytes: 58 << 30}},
				},
				OS:      ingest.OSInfo{Name: "Microsoft Windows 11 Education", Version: "24H2", Build: "26100", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bT, LicenseStatus: "Licensed", LicenseChannel: "VOLUME_KMSCLIENT"},
				Time:    ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: f(8.1), SyncOK: &okT},
				Network: []ingest.NIC{{Name: "Ethernet", MAC: "18:66:DA:20:04:02", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd1000, IPv4: []string{"10.10.20.42/24"}, Gateway: "10.10.20.1"}},
				Updates: []ingest.Update{{KBID: "KB5049622", InstalledOn: day(10)}},
				Software: []ingest.Software{
					sw("Google Chrome", "130.0.6723.117", "Google LLC", "x64", "machine", ""),
					sw("Microsoft 365 Apps", "16.0.18324.20168", "Microsoft Corporation", "x64", "machine", ""),
					sw("Python 3.12", "3.12.7", "Python Software Foundation", "x64", "machine", ""),
					sw("Git", "2.47.1", "The Git Development Community", "x64", "machine", ""),
					sw("Blender", "4.2.3", "Blender Foundation", "x64", "machine", ""),
					sw("VLC media player", "3.0.21", "VideoLAN", "x64", "machine", ""),
				},
				Users: ingest.UsersInfo{Profiles: []ingest.Profile{{Username: `CORP\rpatel`, LastUseAt: ts(-1 * time.Hour), RecentLogonCount: 15}, {Username: `CORP\mchen`, LastUseAt: ts(-3 * 24 * time.Hour), RecentLogonCount: 4}}},
			},
			processAt: now.Add(-19 * time.Minute), room: "HS 204", owner: "STEM Lab", roleOverride: "lab",
			intuneComp: "compliant", intuneEnc: &enc1, intuneCat: "Lab Desktop", ownership: "company",
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-32 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "HS-LAB-204-03", FQDN: "hs-lab-204-03.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d2000000-0003-4000-8000-000000000003", Serial: "DL-7010-013", ProductType: 1, Manufacturer: "Dell Inc.", Model: "OptiPlex 7010 SFF"},
				Hardware: ingest.Hardware{
					BIOSVersion: "1.17.1", CPUModel: "Intel Core i5-13500", CPUCores: 14, CPUThreads: 20, RAMBytes: 16 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 476 << 30, FreeBytes: 44 << 30}},
				},
				OS:      ingest.OSInfo{Name: "Microsoft Windows 11 Education", Version: "23H2", Build: "22631", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bT, LicenseStatus: "Licensed", LicenseChannel: "VOLUME_KMSCLIENT"},
				Time:    ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: f(11.3), SyncOK: &okT},
				Network: []ingest.NIC{{Name: "Ethernet", MAC: "18:66:DA:20:04:03", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd1000, IPv4: []string{"10.10.20.43/24"}, Gateway: "10.10.20.1"}},
				Updates: []ingest.Update{{KBID: "KB5048685", InstalledOn: day(21)}},
				Software: []ingest.Software{
					sw("Google Chrome", "131.0.6778.205", "Google LLC", "x64", "machine", ""),
					sw("Microsoft 365 Apps", "16.0.18324.20168", "Microsoft Corporation", "x64", "machine", ""),
					sw("Adobe Acrobat Reader", "24.004.20272", "Adobe Inc.", "x64", "machine", ""),
					sw("Blender", "4.2.3", "Blender Foundation", "x64", "machine", ""),
					sw("7-Zip", "24.08", "Igor Pavlov", "x64", "machine", ""),
				},
				Users: ingest.UsersInfo{Profiles: []ingest.Profile{{Username: `CORP\lrodriguez`, LastUseAt: ts(-2 * time.Hour), RecentLogonCount: 11}}},
			},
			processAt: now.Add(-32 * time.Minute), room: "HS 204", owner: "STEM Lab", roleOverride: "lab",
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-41 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "HS-LAB-204-04", FQDN: "hs-lab-204-04.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d2000000-0004-4000-8000-000000000004", Serial: "DL-7010-014", ProductType: 1, Manufacturer: "Dell Inc.", Model: "OptiPlex 7010 SFF"},
				Hardware: ingest.Hardware{
					BIOSVersion: "1.17.1", CPUModel: "Intel Core i5-13500", CPUCores: 14, CPUThreads: 20, RAMBytes: 16 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 476 << 30, FreeBytes: 31 << 30}},
				},
				OS:      ingest.OSInfo{Name: "Microsoft Windows 11 Education", Version: "24H2", Build: "26100", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bT, LicenseStatus: "Licensed", LicenseChannel: "VOLUME_KMSCLIENT"},
				Time:    ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: f(4.9), SyncOK: &okT},
				Network: []ingest.NIC{{Name: "Ethernet", MAC: "18:66:DA:20:04:04", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd1000, IPv4: []string{"10.10.20.44/24"}, Gateway: "10.10.20.1"}},
				Updates: []ingest.Update{{KBID: "KB5049622", InstalledOn: day(10)}},
				Software: []ingest.Software{
					sw("Google Chrome", "131.0.6778.205", "Google LLC", "x64", "machine", ""),
					sw("Autodesk Fusion", "2.0.20981", "Autodesk", "x64", "machine", ""),
					sw("7-Zip", "24.08", "Igor Pavlov", "x64", "machine", ""),
				},
				Users: ingest.UsersInfo{Profiles: []ingest.Profile{{Username: `CORP\rpatel`, LastUseAt: ts(-5 * time.Hour), RecentLogonCount: 19}}},
			},
			processAt: now.Add(-41 * time.Minute), room: "HS 204", owner: "STEM Lab", roleOverride: "lab",
		},

		// --- High School Staff & Signage ---
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-15 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "HS-STAFF-102", FQDN: "hs-staff-102.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d3000000-0001-4000-8000-000000000001", Serial: "LN-T14-102", ProductType: 1, Manufacturer: "Lenovo", Model: "ThinkPad T14 Gen 4"},
				Hardware: ingest.Hardware{
					BIOSVersion: "N3XET52W", CPUModel: "Intel Core i7-1365U", CPUCores: 10, CPUThreads: 12, RAMBytes: 32 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 512 << 30, FreeBytes: 332 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows 11 Pro", Version: "24H2", Build: "26100", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bT, LicenseStatus: "Licensed", LicenseChannel: "OEM_DM"},
				Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: f(3.1), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "Wi-Fi", MAC: "A4:34:D9:22:10:02", AdapterType: "wifi", LinkUp: true, LinkSpeedMbps: i(866), IPv4: []string{"10.10.50.102/23"}, Gateway: "10.10.50.1"}},
				Updates:  []ingest.Update{{KBID: "KB5049622", InstalledOn: day(10)}},
				Software: append(append([]ingest.Software{}, coreStaffApps...), sw("Visual Studio Code", "1.96.2", "Microsoft Corporation", "x64", "user", `CORP\sbrown`), sw("Slack", "4.41.97", "Salesforce", "x64", "user", `CORP\sbrown`)),
				Users:    ingest.UsersInfo{CurrentUser: `CORP\sbrown`, Profiles: []ingest.Profile{{Username: `CORP\sbrown`, LastUseAt: ts(-15 * time.Minute), RecentLogonCount: 44}}},
			},
			processAt: now.Add(-15 * time.Minute), room: "HS 102", owner: "High School Dean",
			intuneComp: "compliant", intuneEnc: &enc1, intuneCat: "Faculty Laptop", ownership: "company",
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-28 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "HS-STAFF-118", FQDN: "hs-staff-118.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d3000000-0002-4000-8000-000000000002", Serial: "DL-5440-118", ProductType: 1, Manufacturer: "Dell Inc.", Model: "Latitude 5440"},
				Hardware: ingest.Hardware{
					BIOSVersion: "1.12.0", CPUModel: "Intel Core i5-1345U", CPUCores: 10, CPUThreads: 12, RAMBytes: 16 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 256 << 30, FreeBytes: 24 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows 11 Education", Version: "23H2", Build: "22631", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bT, LicenseStatus: "Licensed", LicenseChannel: "VOLUME_KMSCLIENT"},
				Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: f(14.2), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "Wi-Fi", MAC: "A4:34:D9:22:11:18", AdapterType: "wifi", LinkUp: true, LinkSpeedMbps: i(576), IPv4: []string{"10.10.50.118/23"}, Gateway: "10.10.50.1"}},
				Updates:  []ingest.Update{{KBID: "KB5048685", InstalledOn: day(21)}},
				Software: append(append([]ingest.Software{}, coreStaffApps...), sw("Zoom Workplace", "6.1.6", "Zoom Video Communications", "x64", "machine", "")),
				Users:    ingest.UsersInfo{CurrentUser: "kthomas@corp.example.org", Profiles: []ingest.Profile{{Username: "kthomas@corp.example.org", LastUseAt: ts(-40 * time.Minute), RecentLogonCount: 31}}},
			},
			processAt: now.Add(-28 * time.Minute), room: "HS 118", owner: "English Dept",
			intuneComp: "noncompliant", intuneEnc: &enc0, intuneCat: "Faculty Laptop", ownership: "company",
			notes: "Pending BitLocker escrow verification after re-image.",
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-22 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "HS-WORKROOM-TV", FQDN: "hs-workroom-tv.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d3000000-0003-4000-8000-000000000003", Serial: "LN-M83-204", ProductType: 1, Manufacturer: "Lenovo", Model: "ThinkCentre M83 Tiny"},
				Hardware: ingest.Hardware{
					BIOSVersion: "FBKTDBAUS", CPUModel: "Intel Core i5-4590T", CPUCores: 4, CPUThreads: 4, RAMBytes: 8 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 256 << 30, FreeBytes: 198 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows 11 Education", Version: "21H2", Build: "22000", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bF, LicenseStatus: "Licensed", LicenseChannel: "RETAIL"},
				Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "Local CMOS Clock", OffsetMS: f(96400), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "Ethernet", MAC: "54:E1:AD:28:00:76", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd1000, IPv4: []string{"10.10.28.176/22"}, Gateway: "10.10.28.1"}},
				Updates:  []ingest.Update{{KBID: "KB5044280", InstalledOn: day(150)}},
				Software: []ingest.Software{sw("Google Chrome", "129.0.6668.90", "Google LLC", "x64", "machine", ""), sw("AirServer Universal", "5.6.3", "App Dynamic", "x64", "machine", ""), sw("SumatraPDF", "3.4.6", "Krzysztof Kowalczyk", "x64", "machine", "")},
				Users:    ingest.UsersInfo{CurrentUser: "signage", Profiles: []ingest.Profile{{Username: "signage", LastUseAt: ts(-5 * time.Minute), RecentLogonCount: 92}}},
			},
			processAt: now.Add(-22 * time.Minute), room: "HS Faculty Workroom", owner: "Communications", roleOverride: "appliance",
			notes: "Digital signage player behind TV. Hardware unsupported for Win11 24H2 — slated for Chromebox swap.",
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "macos",
				Collector:      ingest.CollectorInfo{Name: "mosyle-sync", Version: "1.1.0", RunContext: "mdm_sync"},
				CollectedAt:    ts(-35 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "HS-MEDIA-MAC01", FQDN: "hs-media-mac01.local", SMBIOSUUID: "d3000000-0004-4000-8000-000000000004", Serial: "C02YW4ABJGH5", ProductType: 1, Manufacturer: "Apple Inc.", Model: "Mac Studio (M2 Max)"},
				Hardware: ingest.Hardware{
					BIOSVersion: "11881.41.5", CPUModel: "Apple M2 Max", CPUCores: 12, CPUThreads: 12, RAMBytes: 64 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "/", Label: "Macintosh HD", Filesystem: "APFS", SizeBytes: 1 << 40, FreeBytes: 640 << 30}},
				},
				OS:       ingest.OSInfo{Name: "macOS Sequoia", Version: "15.1", Build: "24B83", Arch: "arm64", BootMode: "UEFI", SecureBoot: &bT},
				Time:     ingest.TimeInfo{Timezone: "America/New_York", Source: "time.apple.com", OffsetMS: f(0.9), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "en0", MAC: "AC:DE:48:28:01:01", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd10000, IPv4: []string{"10.10.28.50/22"}, Gateway: "10.10.28.1"}},
				Software: []ingest.Software{sw("Final Cut Pro", "10.8.1", "Apple Inc.", "arm64", "machine", ""), sw("Adobe Creative Cloud", "6.4.0", "Adobe Inc.", "arm64", "machine", ""), sw("Google Chrome", "131.0.6778.205", "Google LLC", "arm64", "machine", ""), sw("Slack", "4.41.97", "Salesforce", "arm64", "user", "hmiller@sso.example.org")},
				Users:    ingest.UsersInfo{CurrentUser: "hmiller@sso.example.org", Profiles: []ingest.Profile{{Username: "hmiller@sso.example.org", LastUseAt: ts(-35 * time.Minute), RecentLogonCount: 28}}},
			},
			processAt: now.Add(-35 * time.Minute), room: "HS Broadcast Booth", owner: "Media Arts",
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "macos",
				Collector:      ingest.CollectorInfo{Name: "mosyle-sync", Version: "1.1.0", RunContext: "mdm_sync"},
				CollectedAt:    ts(-52 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "HS-ART-IMAC02", FQDN: "hs-art-imac02.local", SMBIOSUUID: "d3000000-0005-4000-8000-000000000005", Serial: "C02ZN1CDMD6R", ProductType: 1, Manufacturer: "Apple Inc.", Model: "iMac 24-inch (M3)"},
				Hardware: ingest.Hardware{
					BIOSVersion: "11881.41.5", CPUModel: "Apple M3", CPUCores: 8, CPUThreads: 8, RAMBytes: 16 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "/", Label: "Macintosh HD", Filesystem: "APFS", SizeBytes: 512 << 30, FreeBytes: 288 << 30}},
				},
				OS:       ingest.OSInfo{Name: "macOS Sonoma", Version: "14.7.1", Build: "23H222", Arch: "arm64", BootMode: "UEFI", SecureBoot: &bT},
				Time:     ingest.TimeInfo{Timezone: "America/New_York", Source: "time.apple.com", OffsetMS: f(1.6), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "en0", MAC: "AC:DE:48:60:02:02", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd1000, IPv4: []string{"10.10.60.22/24"}, Gateway: "10.10.60.1"}},
				Software: []ingest.Software{sw("Adobe Photoshop", "26.1.0", "Adobe Inc.", "arm64", "machine", ""), sw("Adobe Illustrator", "29.1.0", "Adobe Inc.", "arm64", "machine", ""), sw("Google Chrome", "131.0.6778.205", "Google LLC", "arm64", "machine", "")},
				Users:    ingest.UsersInfo{CurrentUser: "hmiller@sso.example.org", Profiles: []ingest.Profile{{Username: "hmiller@sso.example.org", LastUseAt: ts(-4 * time.Hour), RecentLogonCount: 16}, {Username: "cjackson@sso.example.org", LastUseAt: ts(-2 * 24 * time.Hour), RecentLogonCount: 6}}},
			},
			processAt: now.Add(-52 * time.Minute), room: "FA 108", owner: "Fine Arts",
		},

		// --- Middle School ---
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-48 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "MS-ROOM-305", FQDN: "ms-room-305.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d4000000-0001-4000-8000-000000000001", Serial: "DL-5090-305", ProductType: 1, Manufacturer: "Dell Inc.", Model: "OptiPlex 5090 SFF"},
				Hardware: ingest.Hardware{
					BIOSVersion: "1.21.0", CPUModel: "Intel Core i5-11500", CPUCores: 6, CPUThreads: 12, RAMBytes: 16 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 256 << 30, FreeBytes: 142 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows 11 Education", Version: "23H2", Build: "22631", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bT, LicenseStatus: "Licensed", LicenseChannel: "VOLUME_KMSCLIENT"},
				Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: f(7.0), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "Ethernet", MAC: "18:66:DA:30:05:01", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd1000, IPv4: []string{"10.10.30.15/24"}, Gateway: "10.10.30.1"}},
				Updates:  []ingest.Update{{KBID: "KB5048685", InstalledOn: day(21)}},
				Software: coreStaffApps,
				Users:    ingest.UsersInfo{CurrentUser: `CORP\ewilson`, Profiles: []ingest.Profile{{Username: `CORP\ewilson`, LastUseAt: ts(-48 * time.Minute), RecentLogonCount: 27}}},
			},
			processAt: now.Add(-48 * time.Minute), room: "MS 305", owner: "Middle School Science",
			intuneComp: "compliant", intuneEnc: &enc1, intuneCat: "Classroom PC", ownership: "company",
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-3 * time.Hour),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "MS-ROOM-312", FQDN: "ms-room-312.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d4000000-0002-4000-8000-000000000002", Serial: "DL-5090-312", ProductType: 1, Manufacturer: "Dell Inc.", Model: "OptiPlex 5090 SFF"},
				Hardware: ingest.Hardware{
					BIOSVersion: "1.20.0", CPUModel: "Intel Core i5-11500", CPUCores: 6, CPUThreads: 12, RAMBytes: 16 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 256 << 30, FreeBytes: 138 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows 10 Enterprise", Version: "22H2", Build: "19045", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bT, LicenseStatus: "Licensed", LicenseChannel: "VOLUME_KMSCLIENT"},
				Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: f(19.2), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "Ethernet", MAC: "18:66:DA:30:12:01", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd1000, IPv4: []string{"10.10.30.22/24"}, Gateway: "10.10.30.1"}},
				Updates:  []ingest.Update{{KBID: "KB5046613", InstalledOn: day(48)}},
				Software: []ingest.Software{sw("Google Chrome", "130.0.6723.117", "Google LLC", "x64", "machine", ""), sw("Microsoft 365 Apps", "16.0.18324.20168", "Microsoft Corporation", "x64", "machine", ""), sw("VLC media player", "3.0.18", "VideoLAN", "x64", "machine", ""), sw("7-Zip", "23.01", "Igor Pavlov", "x64", "machine", "")},
				Users:    ingest.UsersInfo{Profiles: []ingest.Profile{{Username: `CORP\dmartin`, LastUseAt: ts(-6 * time.Hour), RecentLogonCount: 19}}},
			},
			processAt: now.Add(-3 * time.Hour), room: "MS 312", owner: "Middle School Math",
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-11 * 24 * time.Hour),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "MS-CART-L04", FQDN: "ms-cart-l04.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d4000000-0003-4000-8000-000000000003", Serial: "LN-L14-004", ProductType: 1, Manufacturer: "Lenovo", Model: "ThinkPad L14 Gen 3"},
				Hardware: ingest.Hardware{
					BIOSVersion: "R1XET41W", CPUModel: "Intel Core i5-1235U", CPUCores: 10, CPUThreads: 12, RAMBytes: 16 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 256 << 30, FreeBytes: 169 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows 11 Education", Version: "23H2", Build: "22631", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bT},
				Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: f(14.5), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "Wi-Fi", MAC: "A4:34:D9:50:00:04", AdapterType: "wifi", LinkUp: true, IPv4: []string{"10.10.50.144/23"}, Gateway: "10.10.50.1"}},
				Updates:  []ingest.Update{{KBID: "KB5046633", InstalledOn: day(58)}},
				Software: []ingest.Software{sw("Google Chrome", "129.0.6668.90", "Google LLC", "x64", "machine", ""), sw("Microsoft 365 Apps", "16.0.18324.20168", "Microsoft Corporation", "x64", "machine", "")},
				Users:    ingest.UsersInfo{Profiles: []ingest.Profile{{Username: `CORP\ewilson`, LastUseAt: ts(-11 * 24 * time.Hour), RecentLogonCount: 6}}},
			},
			processAt: now.Add(-11 * 24 * time.Hour), room: "MS Cart B", owner: "Middle School", notes: "Loaner laptop — probably sitting in charging cart powered off.",
		},

		// --- Elementary ---
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-2 * time.Hour),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "ES-FRONT-01", FQDN: "es-front-01.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d5000000-0001-4000-8000-000000000001", Serial: "DL-5080-012", ProductType: 1, Manufacturer: "Dell Inc.", Model: "OptiPlex 5080 SFF"},
				Hardware: ingest.Hardware{
					BIOSVersion: "1.24.0", CPUModel: "Intel Core i5-10500", CPUCores: 6, CPUThreads: 12, RAMBytes: 16 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 256 << 30, FreeBytes: 141 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows 11 Education", Version: "24H2", Build: "26100", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bT, LicenseStatus: "Licensed", LicenseChannel: "VOLUME_KMSCLIENT"},
				Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: f(5.1), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "Ethernet", MAC: "18:66:DA:40:00:22", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd1000, IPv4: []string{"10.10.40.22/24"}, Gateway: "10.10.40.1"}},
				Updates:  []ingest.Update{{KBID: "KB5049622", InstalledOn: day(10)}},
				Software: coreStaffApps,
				Users:    ingest.UsersInfo{CurrentUser: `CORP\adavis`, Profiles: []ingest.Profile{{Username: `CORP\adavis`, LastUseAt: ts(-2 * time.Hour), RecentLogonCount: 51}}},
			},
			processAt: now.Add(-2 * time.Hour), room: "ES Reception", owner: "Elementary Office",
			intuneComp: "compliant", intuneEnc: &enc1, intuneCat: "Admin Desktop", ownership: "company",
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-9 * 24 * time.Hour),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "ES-NURSE-01", FQDN: "es-nurse-01.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d5000000-0002-4000-8000-000000000002", Serial: "HP-400G9-02", ProductType: 1, Manufacturer: "HP", Model: "ProDesk 400 G9"},
				Hardware: ingest.Hardware{
					BIOSVersion: "U03 v02.11", CPUModel: "Intel Core i3-12100", CPUCores: 4, CPUThreads: 8, RAMBytes: 8 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 256 << 30, FreeBytes: 29 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows 10 Enterprise", Version: "22H2", Build: "19045", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bF, LicenseStatus: "Licensed", LicenseChannel: "VOLUME_KMSCLIENT"},
				Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: f(8.7), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "Ethernet", MAC: "3C:D9:2B:40:00:31", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd1000, IPv4: []string{"10.10.40.31/24"}, Gateway: "10.10.40.1"}},
				Updates:  []ingest.Update{{KBID: "KB5044273", InstalledOn: day(104)}},
				Software: []ingest.Software{sw("Google Chrome", "130.0.6723.117", "Google LLC", "x64", "machine", ""), sw("Microsoft 365 Apps", "16.0.18324.20168", "Microsoft Corporation", "x64", "machine", ""), sw("SumatraPDF", "3.4.6", "Krzysztof Kowalczyk", "x64", "machine", "")},
				Users:    ingest.UsersInfo{Profiles: []ingest.Profile{{Username: `CORP\cjackson`, LastUseAt: ts(-9 * 24 * time.Hour), RecentLogonCount: 12}}},
			},
			processAt: now.Add(-9 * 24 * time.Hour), room: "ES Clinic", owner: "Health Services",
			notes: "Upgrade candidate for Win11 24H2 before fall term.",
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-39 * 24 * time.Hour),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "ES-KIOSK-02", FQDN: "es-kiosk-02.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d5000000-0003-4000-8000-000000000003", Serial: "DL-3070-099", ProductType: 1, Manufacturer: "Dell Inc.", Model: "OptiPlex 3070 Micro"},
				Hardware: ingest.Hardware{
					BIOSVersion: "1.19.0", CPUModel: "Intel Core i3-9100T", CPUCores: 4, CPUThreads: 4, RAMBytes: 8 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 128 << 30, FreeBytes: 74 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows 10 Enterprise", Version: "22H2", Build: "19045", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bT},
				Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: f(15.0), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "Ethernet", MAC: "18:66:DA:40:00:55", AdapterType: "ethernet", LinkUp: true, IPv4: []string{"10.10.40.55/24"}, Gateway: "10.10.40.1"}},
				Updates:  []ingest.Update{{KBID: "KB5044273", InstalledOn: day(115)}},
				Software: []ingest.Software{sw("Google Chrome", "128.0.6613.138", "Google LLC", "x64", "machine", "")},
				Users:    ingest.UsersInfo{Profiles: []ingest.Profile{{Username: "kiosk-visitor", LastUseAt: ts(-39 * 24 * time.Hour), RecentLogonCount: 40}}},
			},
			processAt: now.Add(-39 * 24 * time.Hour), room: "ES Lobby", owner: "Elementary Office", roleOverride: "appliance",
			notes: "Visitor check-in kiosk — offline since Thanksgiving break; verify power strip.",
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-44 * 24 * time.Hour),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "ATH-FIELDHOUSE-PC", FQDN: "ath-fieldhouse-pc.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d5000000-0004-4000-8000-000000000004", Serial: "DL-5070-441", ProductType: 1, Manufacturer: "Dell Inc.", Model: "OptiPlex 5070 SFF"},
				Hardware: ingest.Hardware{
					BIOSVersion: "1.22.0", CPUModel: "Intel Core i5-9500", CPUCores: 6, CPUThreads: 6, RAMBytes: 16 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 256 << 30, FreeBytes: 121 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows 11 Education", Version: "23H2", Build: "22631", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bT},
				Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: f(4.2), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "Ethernet", MAC: "18:66:DA:60:00:88", AdapterType: "ethernet", LinkUp: true, IPv4: []string{"10.10.60.88/24"}, Gateway: "10.10.60.1"}},
				Updates:  []ingest.Update{{KBID: "KB5046633", InstalledOn: day(65)}},
				Software: []ingest.Software{sw("Google Chrome", "130.0.6723.117", "Google LLC", "x64", "machine", ""), sw("VLC media player", "3.0.21", "VideoLAN", "x64", "machine", "")},
				Users:    ingest.UsersInfo{Profiles: []ingest.Profile{{Username: `CORP\dmartin`, LastUseAt: ts(-44 * 24 * time.Hour), RecentLogonCount: 8}}},
			},
			processAt: now.Add(-44 * 24 * time.Hour), room: "Fieldhouse Press Box", owner: "Athletics",
		},
		// --- Retired Devices (one still reporting!) ---
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-2 * 24 * time.Hour),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "HS-OLD-LAB-09", FQDN: "hs-old-lab-09.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d6000000-0001-4000-8000-000000000001", Serial: "DL-3040-009", ProductType: 1, Manufacturer: "Dell Inc.", Model: "OptiPlex 3040 SFF"},
				Hardware: ingest.Hardware{
					BIOSVersion: "1.14.0", CPUModel: "Intel Core i3-6100", CPUCores: 2, CPUThreads: 4, RAMBytes: 8 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 256 << 30, FreeBytes: 180 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows 10 Education", Version: "22H2", Build: "19045", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bF},
				Network:  []ingest.NIC{{Name: "Ethernet", MAC: "18:66:DA:20:09:09", AdapterType: "ethernet", LinkUp: true, IPv4: []string{"10.10.20.99/24"}, Gateway: "10.10.20.1"}},
				Software: []ingest.Software{sw("Google Chrome", "128.0.6613.138", "Google LLC", "x64", "machine", "")},
				Users:    ingest.UsersInfo{Profiles: []ingest.Profile{{Username: `CORP\rpatel`, LastUseAt: ts(-20 * 24 * time.Hour), RecentLogonCount: 2}}},
			},
			processAt: now.Add(-2 * 24 * time.Hour), room: "IT Storage Closet", owner: "IT Surplus", retired: true,
			notes: "Marked retired in August — unexpectedly checked in 2d ago. Locate and pull from service.",
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.0", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-68 * 24 * time.Hour),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "MS-OLD-CART-01", FQDN: "ms-old-cart-01.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d6000000-0002-4000-8000-000000000002", Serial: "HP-840G3-01", ProductType: 1, Manufacturer: "HP", Model: "EliteBook 840 G3"},
				Hardware: ingest.Hardware{
					BIOSVersion: "N75 v01.52", CPUModel: "Intel Core i5-6300U", CPUCores: 2, CPUThreads: 4, RAMBytes: 8 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 256 << 30, FreeBytes: 112 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows 10 Enterprise", Version: "22H2", Build: "19045", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bT},
				Software: []ingest.Software{sw("Google Chrome", "127.0.6533.120", "Google LLC", "x64", "machine", "")},
			},
			processAt: now.Add(-68 * 24 * time.Hour), room: "Recycled", owner: "IT Surplus", retired: true,
		},
		// --- Extra staff devices for richer fleet density ---
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-18 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "HS-STAFF-210", FQDN: "hs-staff-210.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d3000000-0006-4000-8000-000000000006", Serial: "DL-5440-210", ProductType: 1, Manufacturer: "Dell Inc.", Model: "Latitude 5440"},
				Hardware: ingest.Hardware{
					BIOSVersion: "1.12.0", CPUModel: "Intel Core i5-1345U", CPUCores: 10, CPUThreads: 12, RAMBytes: 16 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 512 << 30, FreeBytes: 311 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows 11 Education", Version: "24H2", Build: "26100", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bT},
				Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: f(4.0), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "Wi-Fi", MAC: "A4:34:D9:22:12:10", AdapterType: "wifi", LinkUp: true, LinkSpeedMbps: i(866), IPv4: []string{"10.10.50.210/23"}, Gateway: "10.10.50.1"}},
				Updates:  []ingest.Update{{KBID: "KB5049622", InstalledOn: day(10)}},
				Software: coreStaffApps,
				Users:    ingest.UsersInfo{CurrentUser: `CORP\lrodriguez`, Profiles: []ingest.Profile{{Username: `CORP\lrodriguez`, LastUseAt: ts(-20 * time.Minute), RecentLogonCount: 38}}},
			},
			processAt: now.Add(-18 * time.Minute), room: "HS 210", owner: "World Languages",
			intuneComp: "compliant", intuneEnc: &enc1, intuneCat: "Faculty Laptop", ownership: "company",
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-31 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "BUS-FINANCE-01", FQDN: "bus-finance-01.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d3000000-0007-4000-8000-000000000007", Serial: "LN-T14-215", ProductType: 1, Manufacturer: "Lenovo", Model: "ThinkPad T14 Gen 4"},
				Hardware: ingest.Hardware{
					BIOSVersion: "N3XET52W", CPUModel: "Intel Core i7-1365U", CPUCores: 10, CPUThreads: 12, RAMBytes: 32 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 512 << 30, FreeBytes: 405 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows 11 Pro", Version: "24H2", Build: "26100", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bT},
				Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: f(2.8), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "Ethernet", MAC: "54:E1:AD:22:00:15", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd1000, IPv4: []string{"10.10.22.15/24"}, Gateway: "10.10.22.1"}},
				Updates:  []ingest.Update{{KBID: "KB5049622", InstalledOn: day(10)}},
				Software: append(append([]ingest.Software{}, coreStaffApps...), sw("QuickBooks Desktop", "34.0.4008", "Intuit Inc.", "x64", "machine", "")),
				Users:    ingest.UsersInfo{CurrentUser: `CORP\kthomas`, Profiles: []ingest.Profile{{Username: `CORP\kthomas`, LastUseAt: ts(-31 * time.Minute), RecentLogonCount: 52}}},
			},
			processAt: now.Add(-31 * time.Minute), room: "Admin 104", owner: "Business Office",
			intuneComp: "compliant", intuneEnc: &enc1, intuneCat: "Admin Laptop", ownership: "company",
		},
		{
			payload: &ingest.Payload{
				SchemaVersion: 1, Platform: "windows",
				Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.4.2", RunContext: "system_scheduled_task"},
				CollectedAt:    ts(-40 * time.Minute),
				DeviceIdentity: ingest.DeviceIdentity{Hostname: "IT-ADMIN-WS01", FQDN: "it-admin-ws01.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "d3000000-0008-4000-8000-000000000008", Serial: "DL-3660-001", ProductType: 1, Manufacturer: "Dell Inc.", Model: "Precision 3660 Tower"},
				Hardware: ingest.Hardware{
					BIOSVersion: "2.17.0", CPUModel: "Intel Core i9-13900", CPUCores: 24, CPUThreads: 32, RAMBytes: 64 << 30,
					Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 1 << 40, FreeBytes: 712 << 30}},
				},
				OS:       ingest.OSInfo{Name: "Microsoft Windows 11 Pro", Version: "24H2", Build: "26100", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bT},
				Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: f(1.1), SyncOK: &okT},
				Network:  []ingest.NIC{{Name: "Ethernet", MAC: "18:66:DA:22:01:99", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd1000, IPv4: []string{"10.10.22.99/24"}, Gateway: "10.10.22.1"}},
				Updates:  []ingest.Update{{KBID: "KB5049622", InstalledOn: day(10)}},
				Software: append(append([]ingest.Software{}, coreStaffApps...), sw("Visual Studio Code", "1.96.2", "Microsoft Corporation", "x64", "user", `CORP\mlee`), sw("Wireshark", "4.4.2", "Wireshark Foundation", "x64", "machine", ""), sw("PuTTY", "0.81", "Simon Tatham", "x64", "machine", ""), sw("Git", "2.47.1", "The Git Development Community", "x64", "machine", "")),
				Users:    ingest.UsersInfo{CurrentUser: `CORP\mlee`, Profiles: []ingest.Profile{{Username: `CORP\mlee`, LastUseAt: ts(-40 * time.Minute), RecentLogonCount: 68}, {Username: `CORP\jdoe`, LastUseAt: ts(-4 * 24 * time.Hour), RecentLogonCount: 11}}},
			},
			processAt: now.Add(-40 * time.Minute), room: "IT Office 101", owner: "IT Department",
			intuneComp: "compliant", intuneEnc: &enc1, intuneCat: "IT Workstation", ownership: "company",
		},
	}

	devIDs := make(map[string]string)
	for _, dd := range devs {
		id, err := svc.Process(ctx, dd.payload, dd.processAt)
		if err != nil {
			return fmt.Errorf("seed device %s: %w", dd.payload.DeviceIdentity.Hostname, err)
		}
		devIDs[dd.payload.DeviceIdentity.Hostname] = id
		retInt := 0
		if dd.retired {
			retInt = 1
		}
		var rolePtr, primPtr, encPtr, syncPtr any
		if dd.roleOverride != "" {
			rolePtr = dd.roleOverride
		}
		if dd.primOverride != "" {
			primPtr = dd.primOverride
		}
		if dd.intuneEnc != nil {
			encPtr = *dd.intuneEnc
		}
		if dd.intuneComp != "" {
			syncPtr = ts(-25 * time.Minute)
		}
		_, _ = db.ExecContext(ctx, `
			UPDATE devices SET room = ?, owner = ?, notes = ?, retired = ?,
			       role_override = COALESCE(?, role_override),
			       primary_user_override = COALESCE(?, primary_user_override),
			       external_source = CASE WHEN ? <> '' THEN 'intune' ELSE external_source END,
			       intune_compliance_state = ?, intune_encrypted = ?, device_category = ?, ownership = ?,
			       intune_last_sync_at = ?
			WHERE id = ?`,
			dd.room, dd.owner, dd.notes, retInt, rolePtr, primPtr,
			dd.intuneComp, dd.intuneComp, encPtr, dd.intuneCat, dd.ownership, syncPtr, id)

		// Preserve realistic last_seen_at for stale/missing devices
		_, _ = db.ExecContext(ctx, `UPDATE devices SET last_seen_at = ?, first_seen_at = ? WHERE id = ?`,
			dd.payload.CollectedAt, ts(-180*24*time.Hour), id)

		for _, ch := range dd.changes {
			_, _ = db.ExecContext(ctx, `INSERT INTO device_changes (device_id, detected_at, category, summary) VALUES (?, ?, ?, ?)`,
				id, ts(-ch.ago), ch.category, ch.summary)
		}
	}

	// Ensure canonical aliases are computed on all profiles
	_ = svc.EnsureUserAliases(ctx)

	// Intune sync state
	_, _ = db.ExecContext(ctx, `
		UPDATE intune_sync_state SET last_attempt_at = ?, last_success_at = ?, last_error = '',
		       devices_seen = 148, devices_synced = 142, devices_skipped = 6
		WHERE id = 1`, ts(-25*time.Minute), ts(-25*time.Minute))

	// 2. Network devices (hierarchical switches + SmartZone controller)
	insNet := func(name, host, kind, bldg, model, fw, sysName, lastErr string, uptime int64, ports, upPorts, macs, aps, clients int) int64 {
		lastSucc := ts(-3 * time.Minute)
		if lastErr != "" {
			lastSucc = ts(-2 * time.Hour)
		}
		res, err := db.ExecContext(ctx, `
			INSERT INTO network_devices (name, host, kind, profile, building, model_hint, enabled, sys_name, sys_descr, model, firmware, uptime_seconds, last_polled_at, last_success_at, last_error, port_count, up_port_count, mac_count, ap_count, client_count, created_at)
			VALUES (?, ?, ?, 'default', ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			name, host, kind, bldg, model, sysName, model+" "+fw, model, fw, uptime, ts(-3*time.Minute), lastSucc, lastErr, ports, upPorts, macs, aps, clients, ts(-120*24*time.Hour))
		if err != nil {
			return 0
		}
		id, _ := res.LastInsertId()
		return id
	}

	swCore := insNet("SW-CORE-01", "10.10.1.2", "switch", "Data Center", "Aruba 5412Rzl2", "KB.16.11.0016", "SW-CORE-01.example.local", "", 8294400, 48, 34, 214, 0, 0)
	swHSMdf := insNet("SW-HS-MDF-A", "10.10.20.2", "switch", "High School", "Aruba 2930F-48G", "WC.16.11.0015", "SW-HS-MDF-A.example.local", "", 5443200, 48, 38, 92, 0, 0)
	swHS200 := insNet("SW-HS-200", "10.10.20.3", "switch", "High School", "Aruba 2930F-24G", "WC.16.11.0015", "SW-HS-200.example.local", "", 4147200, 24, 19, 41, 0, 0)
	swMSMdf := insNet("SW-MS-MDF", "10.10.30.2", "switch", "Middle School", "Ruckus ICX 7150-48P", "SPR09010h", "SW-MS-MDF.example.local", "", 2764800, 48, 31, 64, 0, 0)
	swESMdf := insNet("SW-ES-MDF", "10.10.40.2", "switch", "Elementary", "HP J9729A 2920-48G", "WB.16.11.0012", "SW-ES-MDF.example.local", "SNMP timeout after 15s (check PoE UPS)", 1036800, 48, 22, 38, 0, 0)
	szID := insNet("SZ-CAMPUS-01", "10.10.1.5", "smartzone", "Data Center", "Ruckus SmartZone 100", "6.1.2.0.441", "SZ-CAMPUS-01", "", 11232000, 0, 0, 0, 9, 134)

	insPort := func(devID int64, ifIdx int, ifName, alias string, adminUp, linkUp bool, speed, pvid int, vlanName string, isUplink bool, upReason, lldpSys, lldpPort string, macCnt int) {
		a, l, u := 0, 0, 0
		if adminUp {
			a = 1
		}
		if linkUp {
			l = 1
		}
		if isUplink {
			u = 1
		}
		_, _ = db.ExecContext(ctx, `
			INSERT OR REPLACE INTO network_ports (device_id, if_index, if_name, if_alias, admin_up, link_up, speed_mbps, pvid, vlan_name, is_uplink, uplink_reason, lldp_sys_name, lldp_port_id, mac_count, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			devID, ifIdx, ifName, alias, a, l, speed, pvid, vlanName, u, upReason, lldpSys, lldpPort, macCnt, ts(-3*time.Minute))
	}

	// Core ports (modular A/B)
	for p := 1; p <= 24; p++ {
		ifIdx := p
		ifName := fmt.Sprintf("A%d", p)
		switch p {
		case 1:
			insPort(swCore, ifIdx, ifName, "Uplink to FW-EDGE-01", true, true, 10000, 10, "Servers", true, "LLDP firewall", "FW-EDGE-01", "port1", 18)
		case 2:
			insPort(swCore, ifIdx, ifName, "HV-01 vSwitch-Trunk", true, true, 10000, 10, "Servers", false, "", "HV-01", "vSwitch-Trunk", 4)
		case 3:
			insPort(swCore, ifIdx, ifName, "PVE-01 vmbr0", true, true, 10000, 10, "Servers", false, "", "PVE-01", "vmbr0", 3)
		case 4:
			insPort(swCore, ifIdx, ifName, "SZ-CAMPUS-01", true, true, 1000, 10, "Servers", false, "", "SZ-CAMPUS-01", "eth0", 1)
		case 5:
			insPort(swCore, ifIdx, ifName, "Fiber to SW-HS-MDF-A", true, true, 10000, 20, "HS Labs", true, "LLDP switch", "SW-HS-MDF-A.example.local", "49", 92)
		case 6:
			insPort(swCore, ifIdx, ifName, "Fiber to SW-MS-MDF", true, true, 10000, 30, "MS Staff", true, "LLDP switch", "SW-MS-MDF.example.local", "1/2/1", 64)
		case 7:
			insPort(swCore, ifIdx, ifName, "Fiber to SW-ES-MDF", true, true, 1000, 40, "ES Admin", true, "LLDP switch", "SW-ES-MDF.example.local", "49", 38)
		case 8:
			insPort(swCore, ifIdx, ifName, "Fiber to SW-HS-200", true, true, 10000, 20, "HS Labs", true, "LLDP switch", "SW-HS-200.example.local", "25", 41)
		default:
			up := p <= 16
			sp := 0
			mc := 0
			if up {
				sp = 1000
				mc = 1
			}
			insPort(swCore, ifIdx, ifName, "", true, up, sp, 10, "Servers", false, "", "", "", mc)
		}
	}

	// HS-MDF-A ports
	for p := 1; p <= 24; p++ {
		ifName := fmt.Sprintf("%d", p)
		switch p {
		case 1:
			insPort(swHSMdf, p, ifName, "IT-ADMIN-WS01", true, true, 1000, 22, "HS Staff", false, "", "", "", 1)
		case 2:
			insPort(swHSMdf, p, ifName, "BUS-FINANCE-01", true, true, 1000, 22, "HS Staff", false, "", "", "", 1)
		case 3:
			insPort(swHSMdf, p, ifName, "HS-WORKROOM-TV", true, true, 1000, 28, "HS Signage", false, "", "", "", 1)
		case 4:
			insPort(swHSMdf, p, ifName, "HS-MEDIA-MAC01", true, true, 10000, 28, "HS Signage", false, "", "", "", 1)
		case 5:
			insPort(swHSMdf, p, ifName, "HS-ART-IMAC02", true, true, 1000, 60, "Fine Arts", false, "", "", "", 1)
		case 6:
			insPort(swHSMdf, p, ifName, "AP-HS-102", true, true, 1000, 50, "Wi-Fi", false, "", "AP-HS-102", "eth0", 18)
		case 7:
			insPort(swHSMdf, p, ifName, "AP-HS-118", true, true, 1000, 50, "Wi-Fi", false, "", "AP-HS-118", "eth0", 22)
		case 8:
			insPort(swHSMdf, p, ifName, "AP-HS-GYM", true, true, 1000, 50, "Wi-Fi", false, "", "AP-HS-GYM", "eth0", 14)
		case 9:
			insPort(swHSMdf, p, ifName, "Workroom Copier", true, true, 1000, 60, "Printers", false, "", "", "", 1)
		case 10:
			insPort(swHSMdf, p, ifName, "Front Lobby Cam", true, true, 100, 60, "Security", false, "", "", "", 1)
		case 23:
			insPort(swHSMdf, p, ifName, "Legacy Wall Jack", false, false, 0, 22, "HS Staff", false, "", "", "", 0)
		case 24:
			insPort(swHSMdf, p, ifName, "Unused", true, false, 0, 22, "HS Staff", false, "", "", "", 0)
		default:
			up := p <= 18
			sp := 0
			mc := 0
			if up {
				sp = 1000
				mc = 1
			}
			insPort(swHSMdf, p, ifName, fmt.Sprintf("HS Drop %d", p), true, up, sp, 22, "HS Staff", false, "", "", "", mc)
		}
	}
	insPort(swHSMdf, 49, "49", "Uplink to SW-CORE-01", true, true, 10000, 20, "HS Labs", true, "LLDP switch", "SW-CORE-01.example.local", "A5", 120)

	// HS-200 Lab switch
	for p := 1; p <= 24; p++ {
		ifName := fmt.Sprintf("%d", p)
		switch p {
		case 1:
			insPort(swHS200, p, ifName, "HS-LAB-204-01", true, true, 1000, 20, "HS Labs", false, "", "", "", 1)
		case 2:
			insPort(swHS200, p, ifName, "HS-LAB-204-02", true, true, 1000, 20, "HS Labs", false, "", "", "", 1)
		case 3:
			insPort(swHS200, p, ifName, "HS-LAB-204-03", true, true, 1000, 20, "HS Labs", false, "", "", "", 1)
		case 4:
			insPort(swHS200, p, ifName, "HS-LAB-204-04", true, true, 1000, 20, "HS Labs", false, "", "", "", 1)
		case 5:
			insPort(swHS200, p, ifName, "AP-HS-204", true, true, 1000, 50, "Wi-Fi", false, "", "AP-HS-204", "eth0", 24)
		case 6:
			insPort(swHS200, p, ifName, "STEM 3D Printer", true, true, 100, 60, "IoT", false, "", "", "", 1)
		default:
			up := p <= 16
			sp := 0
			mc := 0
			if up {
				sp = 1000
				mc = 1
			}
			insPort(swHS200, p, ifName, fmt.Sprintf("Lab Bench %d", p), true, up, sp, 20, "HS Labs", false, "", "", "", mc)
		}
	}
	insPort(swHS200, 25, "25", "Uplink to SW-CORE-01", true, true, 10000, 20, "HS Labs", true, "LLDP switch", "SW-CORE-01.example.local", "A8", 85)

	// MS-MDF switch
	for p := 1; p <= 24; p++ {
		ifName := fmt.Sprintf("1/1/%d", p)
		switch p {
		case 1:
			insPort(swMSMdf, p, ifName, "MS-ROOM-305", true, true, 1000, 30, "MS Staff", false, "", "", "", 1)
		case 2:
			insPort(swMSMdf, p, ifName, "MS-ROOM-312", true, true, 1000, 30, "MS Staff", false, "", "", "", 1)
		case 3:
			insPort(swMSMdf, p, ifName, "AP-MS-305", true, true, 1000, 50, "Wi-Fi", false, "", "AP-MS-305", "eth0", 19)
		case 4:
			insPort(swMSMdf, p, ifName, "AP-MS-COMMONS", true, true, 1000, 50, "Wi-Fi", false, "", "AP-MS-COMMONS", "eth0", 16)
		default:
			up := p <= 15
			sp := 0
			mc := 0
			if up {
				sp = 1000
				mc = 1
			}
			insPort(swMSMdf, p, ifName, fmt.Sprintf("MS Jack %d", p), true, up, sp, 30, "MS Staff", false, "", "", "", mc)
		}
	}
	insPort(swMSMdf, 101, "1/2/1", "Uplink to SW-CORE-01", true, true, 10000, 30, "MS Staff", true, "LLDP switch", "SW-CORE-01.example.local", "A6", 90)

	// ES-MDF switch
	for p := 1; p <= 24; p++ {
		ifName := fmt.Sprintf("%d", p)
		switch p {
		case 1:
			insPort(swESMdf, p, ifName, "ES-FRONT-01", true, true, 1000, 40, "ES Admin", false, "", "", "", 1)
		case 2:
			insPort(swESMdf, p, ifName, "ES-NURSE-01", true, true, 1000, 40, "ES Admin", false, "", "", "", 1)
		case 3:
			insPort(swESMdf, p, ifName, "AP-ES-LOBBY", true, true, 1000, 50, "Wi-Fi", false, "", "AP-ES-LOBBY", "eth0", 11)
		case 4:
			insPort(swESMdf, p, ifName, "AP-ES-MEDIA", true, true, 1000, 50, "Wi-Fi", false, "", "AP-ES-MEDIA", "eth0", 9)
		default:
			up := p <= 12
			sp := 0
			mc := 0
			if up {
				sp = 1000
				mc = 1
			}
			insPort(swESMdf, p, ifName, "", true, up, sp, 40, "ES Admin", false, "", "", "", mc)
		}
	}
	insPort(swESMdf, 49, "49", "Uplink to SW-CORE-01", true, true, 1000, 40, "ES Admin", true, "LLDP switch", "SW-CORE-01.example.local", "A7", 54)

	// 3. Managed APs
	aps := []struct {
		mac, name, model, serial, ip, zone, group, status string
		clients                                           int
		swID                                              int64
		swPort                                            string
		ifIdx                                             int
	}{
		{"C4:10:8A:01:01:02", "AP-HS-102", "R650", "RK-650-102", "10.10.50.11", "High School", "HS-1st", "Online", 18, swHSMdf, "6", 6},
		{"C4:10:8A:01:01:18", "AP-HS-118", "R650", "RK-650-118", "10.10.50.12", "High School", "HS-1st", "Online", 22, swHSMdf, "7", 7},
		{"C4:10:8A:01:02:04", "AP-HS-204", "R750", "RK-750-204", "10.10.50.13", "High School", "HS-2nd", "Online", 24, swHS200, "5", 5},
		{"C4:10:8A:01:09:01", "AP-HS-GYM", "R650", "RK-650-GYM", "10.10.50.14", "Athletics", "Gym", "Online", 14, swHSMdf, "8", 8},
		{"C4:10:8A:02:03:05", "AP-MS-305", "R550", "RK-550-305", "10.10.50.21", "Middle School", "MS-Main", "Online", 19, swMSMdf, "1/1/3", 3},
		{"C4:10:8A:02:03:99", "AP-MS-COMMONS", "R650", "RK-650-MSC", "10.10.50.22", "Middle School", "MS-Main", "Online", 16, swMSMdf, "1/1/4", 4},
		{"C4:10:8A:03:01:01", "AP-ES-LOBBY", "R550", "RK-550-ESL", "10.10.50.31", "Elementary", "ES-Main", "Online", 11, swESMdf, "3", 3},
		{"C4:10:8A:03:01:08", "AP-ES-MEDIA", "R550", "RK-550-ESM", "10.10.50.32", "Elementary", "ES-Main", "Online", 9, swESMdf, "4", 4},
		{"C4:10:8A:03:02:04", "AP-FA-LOBBY", "R550", "RK-550-FAL", "10.10.50.41", "Fine Arts", "FA-Main", "Flagged / Offline", 1, swHSMdf, "11", 11},
	}
	for _, ap := range aps {
		mac := strings.ToLower(ap.mac)
		_, _ = db.ExecContext(ctx, `
			INSERT INTO network_aps (controller_id, ap_mac, name, model, serial, ip, zone_name, ap_group, status, firmware, client_count, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '6.1.2.0.441', ?, ?)`,
			szID, mac, ap.name, ap.model, ap.serial, ap.ip, ap.zone, ap.group, ap.status, ap.clients, ts(-3*time.Minute))
		// Place AP MAC sighting on its switch port so topology & AP table link together.
		_, _ = db.ExecContext(ctx, `
			INSERT OR REPLACE INTO mac_sightings (mac_normalized, source_kind, net_device_id, port_name, if_index, vlan_id, ip, hostname, is_uplink, port_mac_count, first_seen_at, last_seen_at)
			VALUES (?, 'switch', ?, ?, ?, 50, ?, ?, 0, 1, ?, ?)`,
			mac, ap.swID, ap.swPort, ap.ifIdx, ap.ip, ap.name, ts(-90*24*time.Hour), ts(-3*time.Minute))
	}

	// 4. MAC sightings & ARP entries for managed + unmanaged endpoints
	insMAC := func(mac, source string, netDevID int64, portName string, ifIdx, vlan int, apMAC, ssid, radio string, rssi int, ip, host string) {
		mac = strings.ToLower(mac)
		apMAC = strings.ToLower(apMAC)
		_, _ = db.ExecContext(ctx, `
			INSERT OR REPLACE INTO mac_sightings (mac_normalized, source_kind, net_device_id, port_name, if_index, vlan_id, ap_mac, ssid, radio, rssi, ip, hostname, is_uplink, port_mac_count, first_seen_at, last_seen_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, ?, ?)`,
			mac, source, netDevID, portName, ifIdx, vlan, apMAC, ssid, radio, rssi, ip, host, ts(-30*24*time.Hour), ts(-3*time.Minute))
		if ip != "" {
			_, _ = db.ExecContext(ctx, `INSERT OR REPLACE INTO mac_arp (mac_normalized, ip, source_switch_id, last_seen_at) VALUES (?, ?, ?, ?)`,
				mac, ip, swCore, ts(-3*time.Minute))
		}
	}

	// Wired managed devices
	insMAC("18:66:DA:10:01:01", "switch", swCore, "A2", 2, 10, "", "", "", 0, "10.10.10.11", "HV-01")
	insMAC("3C:D9:2B:10:01:02", "switch", swCore, "A3", 3, 10, "", "", "", 0, "10.10.10.12", "PVE-01")
	insMAC("00:15:5D:01:10:10", "switch", swCore, "A2", 2, 10, "", "", "", 0, "10.10.1.10", "DC01")
	insMAC("00:15:5D:01:10:31", "switch", swCore, "A2", 2, 10, "", "", "", 0, "10.10.1.31", "APP-PRINT-01")
	insMAC("BC:24:11:10:01:20", "switch", swCore, "A3", 3, 10, "", "", "", 0, "10.10.1.20", "app01")
	insMAC("18:66:DA:20:04:01", "switch", swHS200, "1", 1, 20, "", "", "", 0, "10.10.20.41", "HS-LAB-204-01")
	insMAC("18:66:DA:20:04:02", "switch", swHS200, "2", 2, 20, "", "", "", 0, "10.10.20.42", "HS-LAB-204-02")
	insMAC("18:66:DA:20:04:03", "switch", swHS200, "3", 3, 20, "", "", "", 0, "10.10.20.43", "HS-LAB-204-03")
	insMAC("18:66:DA:20:04:04", "switch", swHS200, "4", 4, 20, "", "", "", 0, "10.10.20.44", "HS-LAB-204-04")
	insMAC("18:66:DA:22:01:99", "switch", swHSMdf, "1", 1, 22, "", "", "", 0, "10.10.22.99", "IT-ADMIN-WS01")
	insMAC("54:E1:AD:22:00:15", "switch", swHSMdf, "2", 2, 22, "", "", "", 0, "10.10.22.15", "BUS-FINANCE-01")
	insMAC("54:E1:AD:28:00:76", "switch", swHSMdf, "3", 3, 28, "", "", "", 0, "10.10.28.176", "HS-WORKROOM-TV")
	insMAC("AC:DE:48:28:01:01", "switch", swHSMdf, "4", 4, 28, "", "", "", 0, "10.10.28.50", "HS-MEDIA-MAC01")
	insMAC("AC:DE:48:60:02:02", "switch", swHSMdf, "5", 5, 60, "", "", "", 0, "10.10.60.22", "HS-ART-IMAC02")
	insMAC("18:66:DA:30:05:01", "switch", swMSMdf, "1/1/1", 1, 30, "", "", "", 0, "10.10.30.15", "MS-ROOM-305")
	insMAC("18:66:DA:30:12:01", "switch", swMSMdf, "1/1/2", 2, 30, "", "", "", 0, "10.10.30.22", "MS-ROOM-312")
	insMAC("18:66:DA:40:00:22", "switch", swESMdf, "1", 1, 40, "", "", "", 0, "10.10.40.22", "ES-FRONT-01")
	insMAC("3C:D9:2B:40:00:31", "switch", swESMdf, "2", 2, 40, "", "", "", 0, "10.10.40.31", "ES-NURSE-01")

	// Wireless managed devices
	insMAC("A4:34:D9:22:10:02", "wireless", szID, "AP-HS-102", 0, 50, "C4:10:8A:01:01:02", "Campus-Staff", "5GHz", -54, "10.10.50.102", "HS-STAFF-102")
	insMAC("A4:34:D9:22:11:18", "wireless", szID, "AP-HS-118", 0, 50, "C4:10:8A:01:01:18", "Campus-Staff", "5GHz", -61, "10.10.50.118", "HS-STAFF-118")
	insMAC("A4:34:D9:22:12:10", "wireless", szID, "AP-HS-204", 0, 50, "C4:10:8A:01:02:04", "Campus-Staff", "5GHz", -49, "10.10.50.210", "HS-STAFF-210")

	// Unmanaged endpoints (printers, cameras, Apple TV, Chromebooks, VoIP phones, IoT)
	insMAC("30:05:5C:AA:11:01", "switch", swHSMdf, "9", 9, 60, "", "", "", 0, "10.10.60.11", "PRN-HS-WORKROOM")
	insMAC("AC:CC:8E:BB:22:01", "switch", swHSMdf, "10", 10, 60, "", "", "", 0, "10.10.60.101", "CAM-HS-LOBBY")
	insMAC("AC:CC:8E:BB:22:02", "switch", swMSMdf, "1/1/8", 8, 60, "", "", "", 0, "10.10.60.102", "CAM-MS-ENTRY")
	insMAC("00:04:F2:CC:33:01", "switch", swESMdf, "5", 5, 40, "", "", "", 0, "10.10.40.80", "VOIP-ES-DESK")
	insMAC("00:04:F2:CC:33:02", "switch", swHSMdf, "12", 12, 22, "", "", "", 0, "10.10.22.81", "VOIP-HS-CONF")
	insMAC("F4:F5:D8:DD:44:01", "wireless", szID, "AP-HS-204", 0, 50, "C4:10:8A:01:02:04", "Campus-Guest", "5GHz", -58, "10.10.51.44", "chromebook-hs-104")
	insMAC("F4:F5:D8:DD:44:02", "wireless", szID, "AP-MS-305", 0, 50, "C4:10:8A:02:03:05", "Campus-Guest", "5GHz", -63, "10.10.51.89", "chromebook-ms-202")
	insMAC("AC:DE:48:EE:55:01", "wireless", szID, "AP-HS-118", 0, 50, "C4:10:8A:01:01:18", "Campus-Staff", "5GHz", -46, "10.10.50.195", "apple-tv-hs118")
	insMAC("90:6C:AC:FF:66:01", "switch", swCore, "A1", 1, 10, "", "", "", 0, "10.10.1.1", "FW-EDGE-01")
	insMAC("3C:D9:2B:60:77:01", "switch", swHS200, "6", 6, 60, "", "", "", 0, "10.10.60.45", "bambu-x1c-stem")
	// ARP-only entry
	_, _ = db.ExecContext(ctx, `INSERT OR REPLACE INTO mac_arp (mac_normalized, ip, source_switch_id, last_seen_at) VALUES (?, ?, ?, ?)`,
		"a2:4b:19:88:99:01", "10.10.50.251", swCore, ts(-19*time.Minute))

	// 5. Quarantine conflicts
	qPayloads := []struct {
		hostname, uuid, serial, reason string
		ago                            time.Duration
	}{
		{"HS-LAB-204-01", "d2000000-0001-4000-8000-000000000001", "DL-7010-999-SWAP", "SMBIOS UUID matches HS-LAB-204-01 but serial changed (possible motherboard swap or cloned image)", 42 * time.Minute},
		{"MS-STAFF-NEW", "d4000000-0001-4000-8000-000000000001", "DL-5090-305", "Serial DL-5090-305 matches MS-ROOM-305 under different hostname MS-STAFF-NEW", 6 * time.Hour},
	}
	for _, qp := range qPayloads {
		p := ingest.Payload{
			SchemaVersion:  1,
			Platform:       "windows",
			CollectedAt:    ts(-qp.ago),
			DeviceIdentity: ingest.DeviceIdentity{Hostname: qp.hostname, SMBIOSUUID: qp.uuid, Serial: qp.serial, ProductType: 1, Manufacturer: "Dell Inc.", Model: "OptiPlex 7010 SFF"},
		}
		raw, _ := json.Marshal(p)
		var gz bytes.Buffer
		zw := gzip.NewWriter(&gz)
		_, _ = zw.Write(raw)
		_ = zw.Close()
		_, _ = db.ExecContext(ctx, `
			INSERT INTO ingest_quarantine (received_at, hostname, smbios_uuid, serial, reason, payload_gzip)
			VALUES (?, ?, ?, ?, ?, ?)`,
			ts(-qp.ago), qp.hostname, qp.uuid, qp.serial, qp.reason, gz.Bytes())
	}

	// 6. Sample hashed ingest token metadata (demo only)
	sum := sha256.Sum256([]byte("demo-placeholder-token-1"))
	_, _ = db.ExecContext(ctx, `
		INSERT OR IGNORE INTO ingest_tokens (id, label, token_prefix, token_hash, created_at, created_by, last_used_at)
		VALUES ('tok-demo-1', 'GPO Fleet — Campus Windows', 'ng_8f2a…d41c', ?, ?, 'admin@example.org', ?)`,
		hex.EncodeToString(sum[:]), ts(-90*24*time.Hour), ts(-3*time.Minute))
	sum2 := sha256.Sum256([]byte("demo-placeholder-token-2"))
	_, _ = db.ExecContext(ctx, `
		INSERT OR IGNORE INTO ingest_tokens (id, label, token_prefix, token_hash, created_at, created_by, last_used_at)
		VALUES ('tok-demo-2', 'Linux Servers (systemd)', 'ng_3c91…a70e', ?, ?, 'admin@example.org', ?)`,
		hex.EncodeToString(sum2[:]), ts(-45*24*time.Hour), ts(-6*time.Minute))

	_ = devIDs
	return nil
}
